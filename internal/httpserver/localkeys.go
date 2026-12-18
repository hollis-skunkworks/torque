package httpserver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hollis-labs/libs/security/auth"
)

// LocalKeysFileName is the provider-owned named-key store inside Torque's
// config directory (TORQUE_LOCAL_KEYS_FILE overrides the path).
//
// A local key is a named, revocable bearer credential that this Torque mints
// for one caller (an app, a machine, an agent). It follows the shared
// Substrate identity contract (substrate modules/identity), so Ops, Connect,
// Events and Studio use one client for every provider:
//
//   - the bearer is "key_<secret>"; only auth.HashKey(<secret>) is stored, the
//     sha256-hex of the part after "key_" (byte-identical to Substrate's);
//   - the key is looked up per request, so a revoke is immediate;
//   - the principal is "key:<id>" with Display = the key's name;
//   - one-use pairing: POST /api/identity/pairing-codes -> POST /api/pair;
//   - management: GET|POST /api/identity/keys, DELETE /api/identity/keys/{id}.
//
// Nothing outside Torque is needed to mint, verify or revoke one: no hub
// token, no parent credential, no online issuer.
//
// The store is a JSON file written atomically (0600) under a file lock. The
// verifier re-reads it when it changes (a stat per request), so a revoke made
// by `torque auth-key revoke` or the admin API in another process stops the key
// on its next request, with no restart and no refresh interval.
const LocalKeysFileName = "local-keys.json"

const (
	// LocalKeyPrefix starts every local key, as in Substrate identity.
	LocalKeyPrefix = "key_"
	// PairCodePrefix starts a pairing code.
	PairCodePrefix = "pair_"
	// KeyIDPrefix starts a credential id; the principal id is "key:<id>".
	KeyIDPrefix = "k_"

	defaultPairTTL = 10 * time.Minute
	maxPairTTL     = 24 * time.Hour
	// pairRetention is how long a used or expired code stays in the file
	// (so a replay is refused as used, not just unknown) before it is pruned.
	pairRetention = 24 * time.Hour
)

// DefaultLocalKeyScopes is what a key gets when its minter names none: the
// homelab posture, the full Torque set (read, write, dispatch, routine admin).
// A key can mint only scopes it holds, so narrowing is always possible.
var DefaultLocalKeyScopes = []string{AuthApp + ".read", AuthApp + ".write", AuthApp + ".dispatch", AuthApp + ".admin"}

// Errors of the key store.
var (
	ErrLocalKeyNotFound = errors.New("local key not found")
	ErrPairCodeInvalid  = errors.New("the pairing code is not valid")
	// ErrKeyNotLive is rotating a key that is revoked, expired or already rotated.
	ErrKeyNotLive = errors.New("the key is revoked, expired or already rotated")
)

// MaxRotateOverlap is the longest overlap a rotation may ask for.
const MaxRotateOverlap = 366 * 24 * time.Hour

// LocalKey is one stored credential. The JSON field names of the exported
// subset match Substrate's Credential, so management clients need no special case.
type LocalKey struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Scopes     []string  `json:"scopes"`
	Audiences  []string  `json:"audiences,omitempty"`
	CreatedBy  string    `json:"created_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"` // not maintained: the audit log records use
	// Replaces is the key this one succeeded by rotation; RotatedAt is set on the
	// predecessor when it was rotated (its ExpiresAt is then the end of the
	// overlap, or unchanged when the overlap is 0: it lives until revoked).
	Replaces  string    `json:"replaces,omitempty"`
	RotatedAt time.Time `json:"rotated_at,omitzero"`
	Note      string    `json:"note,omitempty"`

	// RevokedAt is set by Revoke. The record stays (the audit trail reads it);
	// the management API lists only active keys.
	RevokedAt time.Time `json:"revoked_at,omitzero"`
	// Hash is auth.HashKey of the secret after "key_". Never sent over the API.
	Hash string `json:"hash,omitempty"`
}

// Active reports whether k may authenticate at t.
func (k LocalKey) Active(t time.Time) bool {
	if !k.RevokedAt.IsZero() {
		return false
	}
	return k.ExpiresAt.IsZero() || t.Before(k.ExpiresAt)
}

// Principal is "key:<id>", the id every Substrate-contract provider uses.
func (k LocalKey) Principal() string { return "key:" + k.ID }

// pairCode is a one-use code another app redeems for a key.
type pairCode struct {
	ID          string    `json:"id"`
	Hash        string    `json:"hash"`
	Name        string    `json:"name"`
	Scopes      []string  `json:"scopes"`
	Audiences   []string  `json:"audiences,omitempty"`
	KeyTTLHours int       `json:"key_ttl_hours,omitempty"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	UsedAt      time.Time `json:"used_at,omitzero"`
}

type localKeyFile struct {
	Version int        `json:"version"`
	Keys    []LocalKey `json:"keys"`
	Codes   []pairCode `json:"pairing_codes,omitempty"`
}

var localKeyNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@ -]{0,119}$`)

// LocalKeys is the store and the auth.Verifier over it.
type LocalKeys struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	mu     sync.Mutex
	byHash map[string]LocalKey
	sig    fileSig
	loaded bool // a successful read (or a confirmed absent file) happened
}

type fileSig struct {
	exists bool
	size   int64
	mtime  int64
	ino    uint64
}

// NewLocalKeys opens the store at path. The file need not exist yet.
func NewLocalKeys(path string, log *slog.Logger) *LocalKeys {
	if log == nil {
		log = slog.Default()
	}
	return &LocalKeys{path: path, log: log, now: time.Now, byHash: map[string]LocalKey{}}
}

// LocalKeysPath is the store path for configDir, honouring TORQUE_LOCAL_KEYS_FILE.
func LocalKeysPath(configDir string, getenv func(string) string) string {
	if p := strings.TrimSpace(getenv("TORQUE_LOCAL_KEYS_FILE")); p != "" {
		return p
	}
	return filepath.Join(configDir, LocalKeysFileName)
}

// Path is the store file.
func (s *LocalKeys) Path() string { return s.path }

// Verify implements auth.Verifier. An unknown, revoked or expired key, and
// anything without the "key_" prefix, is ErrInvalidToken.
func (s *LocalKeys) Verify(_ context.Context, token string) (auth.Principal, error) {
	secret, ok := strings.CutPrefix(token, LocalKeyPrefix)
	if !ok || len(secret) < 32 {
		return auth.Principal{}, auth.ErrInvalidToken
	}
	h := auth.HashKey(secret)
	s.mu.Lock()
	s.refreshLocked()
	k, found := s.byHash[h]
	s.mu.Unlock()
	if !found || subtle.ConstantTimeCompare([]byte(k.Hash), []byte(h)) != 1 || !k.Active(s.now()) {
		return auth.Principal{}, auth.ErrInvalidToken
	}
	return auth.Principal{Verified: true, ID: k.Principal(), Kind: auth.KindService, Display: k.Name,
		Scopes: append([]string(nil), k.Scopes...), TokenID: k.ID, ExpiresAt: k.ExpiresAt}, nil
}

// refreshLocked re-reads the file when it changed since the last read. A file
// that is present but unreadable or malformed keeps the last good list (a bad
// manual edit must not lock every caller out) and logs once per change; an
// absent file is an empty list, so deleting the file revokes everything.
func (s *LocalKeys) refreshLocked() {
	sig := statSig(s.path)
	if s.loaded && sig == s.sig {
		return
	}
	if !sig.exists {
		s.byHash, s.sig, s.loaded = map[string]LocalKey{}, sig, true
		return
	}
	f, err := readLocalKeyFile(s.path)
	if err != nil {
		s.sig, s.loaded = sig, true // do not log again until the file changes
		s.log.Error("local keys: keeping the last good list", "file", s.path, "err", err.Error())
		return
	}
	m := make(map[string]LocalKey, len(f.Keys))
	for _, k := range f.Keys {
		m[k.Hash] = k
	}
	s.byHash, s.sig, s.loaded = m, sig, true
}

func readLocalKeyFile(path string) (*localKeyFile, error) {
	fh, err := os.Open(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	fi, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing a group- or world-accessible key store (mode %04o); chmod 600", fi.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(fh, 4<<20))
	if err != nil {
		return nil, err
	}
	var f localKeyFile
	if len(strings.TrimSpace(string(b))) == 0 {
		return &f, nil
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported key store version %d", f.Version)
	}
	for _, k := range f.Keys {
		if k.ID == "" || k.Hash == "" {
			return nil, fmt.Errorf("key %q is missing id or hash", k.Name)
		}
	}
	return &f, nil
}

// MintOpts describes a new key.
type MintOpts struct {
	Name      string // required
	Scopes    []string
	Audiences []string
	Note      string
	CreatedBy string        // who is minting: the OS user, or the calling key's principal
	TTL       time.Duration // 0 = no expiry
	// Ceiling, when set, is the minting caller's own principal: the new key
	// may hold only scopes the caller holds (a key can never mint a broader one).
	Ceiling *auth.Principal
}

func checkName(name string) (string, error) {
	n := strings.TrimSpace(name)
	if !localKeyNameRE.MatchString(n) {
		return "", fmt.Errorf("invalid key name %q: 1-120 of letters, digits . _ @ - and space, starting with a letter or digit", name)
	}
	return n, nil
}

// grantable resolves scopes (default: the full set) and refuses any that is
// not a torque scope or that the ceiling does not hold.
func grantable(scopes []string, ceiling *auth.Principal) ([]string, error) {
	if len(scopes) == 0 {
		scopes = DefaultLocalKeyScopes
	}
	var out []string
	seen := map[string]bool{}
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" || seen[sc] {
			continue
		}
		seen[sc] = true
		if sc != "*" && !strings.HasPrefix(sc, AuthApp+".") {
			return nil, fmt.Errorf("scope %q is not a torque scope (torque.read, torque.write, torque.dispatch, torque.admin, torque.*)", sc)
		}
		if ceiling != nil && !ceiling.HasScope(sc) {
			return nil, fmt.Errorf("scope %q exceeds the caller's own scopes", sc)
		}
		out = append(out, sc)
	}
	return out, nil
}

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func newID(prefix string) (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *LocalKeys) mintInto(f *localKeyFile, name string, scopes, aud []string, note, by string, ttl time.Duration) (key string, k LocalKey, err error) {
	id, err := newID(KeyIDPrefix)
	if err != nil {
		return "", LocalKey{}, err
	}
	secret, err := newSecret()
	if err != nil {
		return "", LocalKey{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	k = LocalKey{ID: id, Name: name, Scopes: scopes, Audiences: aud, CreatedBy: by, CreatedAt: now, Note: note, Hash: auth.HashKey(secret)}
	if ttl > 0 {
		k.ExpiresAt = now.Add(ttl)
	}
	f.Keys = append(f.Keys, k)
	return LocalKeyPrefix + secret, k, nil
}

// Mint creates a key and returns it (the "key_<secret>" bearer) exactly once.
// Only the hash is stored.
func (s *LocalKeys) Mint(o MintOpts) (key string, k LocalKey, err error) {
	name, err := checkName(o.Name)
	if err != nil {
		return "", LocalKey{}, err
	}
	scopes, err := grantable(o.Scopes, o.Ceiling)
	if err != nil {
		return "", LocalKey{}, err
	}
	err = s.update(func(f *localKeyFile) (e error) {
		key, k, e = s.mintInto(f, name, scopes, cleanList(o.Audiences), o.Note, o.CreatedBy, o.TTL)
		return e
	})
	if err != nil {
		return "", LocalKey{}, err
	}
	k.Hash = ""
	return key, k, nil
}

// NewPairCode makes a one-use code, valid for ttl (default 10 minutes, at most
// 24 hours), that POST /api/pair redeems for a key named o.Name. o.TTL is the
// lifetime of the key the code will mint (0 = none).
func (s *LocalKeys) NewPairCode(o MintOpts, ttl time.Duration) (code string, expires time.Time, err error) {
	name, err := checkName(o.Name)
	if err != nil {
		return "", time.Time{}, err
	}
	scopes, err := grantable(o.Scopes, o.Ceiling)
	if err != nil {
		return "", time.Time{}, err
	}
	if ttl <= 0 {
		ttl = defaultPairTTL
	}
	if ttl > maxPairTTL {
		return "", time.Time{}, fmt.Errorf("the code lives at most %s", maxPairTTL)
	}
	secret, err := newSecret()
	if err != nil {
		return "", time.Time{}, err
	}
	id, err := newID("pc_")
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	pc := pairCode{ID: id, Hash: auth.HashKey(secret), Name: name, Scopes: scopes, Audiences: cleanList(o.Audiences),
		KeyTTLHours: int(o.TTL / time.Hour), CreatedBy: o.CreatedBy, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	if err := s.update(func(f *localKeyFile) error {
		f.Codes = append(f.Codes, pc)
		return nil
	}); err != nil {
		return "", time.Time{}, err
	}
	return PairCodePrefix + secret, pc.ExpiresAt, nil
}

// Redeem spends a pairing code and returns the new key. The code is single use
// across processes (the check and the mint happen under the file lock). Every
// failure to redeem, whatever the cause, is ErrPairCodeInvalid.
func (s *LocalKeys) Redeem(code string) (key string, k LocalKey, err error) {
	secret, ok := strings.CutPrefix(strings.TrimSpace(code), PairCodePrefix)
	if !ok || secret == "" {
		return "", LocalKey{}, ErrPairCodeInvalid
	}
	h := auth.HashKey(secret)
	err = s.update(func(f *localKeyFile) error {
		now := s.now().UTC()
		for i := range f.Codes {
			pc := &f.Codes[i]
			if subtle.ConstantTimeCompare([]byte(pc.Hash), []byte(h)) != 1 {
				continue
			}
			if !pc.UsedAt.IsZero() || !now.Before(pc.ExpiresAt) {
				return ErrPairCodeInvalid
			}
			var ttl time.Duration
			if pc.KeyTTLHours > 0 {
				ttl = time.Duration(pc.KeyTTLHours) * time.Hour
			}
			var e error
			key, k, e = s.mintInto(f, pc.Name, pc.Scopes, pc.Audiences, "paired", pc.CreatedBy, ttl)
			if e != nil {
				return e
			}
			pc.UsedAt = now.Truncate(time.Second)
			return nil
		}
		return ErrPairCodeInvalid
	})
	if errors.Is(err, ErrPairCodeInvalid) {
		return "", LocalKey{}, ErrPairCodeInvalid
	}
	if err != nil {
		return "", LocalKey{}, err
	}
	k.Hash = ""
	return key, k, nil
}

// Rotate replaces the live key id with a successor of the same name, scopes and
// creator and returns the successor's key (shown once), the successor and the
// predecessor. The predecessor stays valid for overlap (0: until it is revoked),
// so the caller can switch without a gap. ceiling, when set, is the rotating
// caller: it must hold every scope of the key (a rotation cannot widen anyone).
func (s *LocalKeys) Rotate(id string, overlap time.Duration, ceiling *auth.Principal) (key string, succ, pred LocalKey, err error) {
	if overlap < 0 || overlap > MaxRotateOverlap {
		return "", LocalKey{}, LocalKey{}, errors.New("overlap must be between 0 and 366 days")
	}
	err = s.update(func(f *localKeyFile) error {
		idx := -1
		for i, k := range f.Keys {
			if k.ID == id {
				idx = i
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: %q", ErrLocalKeyNotFound, id)
		}
		p := &f.Keys[idx]
		now := s.now().UTC().Truncate(time.Second)
		if !p.Active(now) || !p.RotatedAt.IsZero() {
			return ErrKeyNotLive
		}
		if _, err := grantable(p.Scopes, ceiling); err != nil {
			return err
		}
		var ttl time.Duration
		if !p.ExpiresAt.IsZero() {
			ttl = p.ExpiresAt.Sub(p.CreatedAt)
		}
		var e error
		key, succ, e = s.mintInto(f, p.Name, p.Scopes, p.Audiences, p.Note, p.CreatedBy, ttl)
		if e != nil {
			return e
		}
		f.Keys[len(f.Keys)-1].Replaces = p.ID
		succ.Replaces = p.ID
		p = &f.Keys[idx] // the slice may have grown
		p.RotatedAt = now
		if overlap > 0 {
			if end := now.Add(overlap); p.ExpiresAt.IsZero() || end.Before(p.ExpiresAt) {
				p.ExpiresAt = end
			}
		}
		pred = *p
		return nil
	})
	if err != nil {
		return "", LocalKey{}, LocalKey{}, err
	}
	succ.Hash, pred.Hash = "", ""
	return key, succ, pred, nil
}

// Revoke marks the key with this id (or, failing that, the one active key with
// this name) revoked. Revoking an already revoked key succeeds and changes nothing.
func (s *LocalKeys) Revoke(idOrName string) (LocalKey, error) {
	var out LocalKey
	err := s.update(func(f *localKeyFile) error {
		idx := -1
		for i, k := range f.Keys {
			if k.ID == idOrName {
				idx = i
				break
			}
		}
		if idx < 0 {
			// By name: only when exactly one active key has it (a rotation
			// overlap has two; then the id says which).
			n := 0
			for i, k := range f.Keys {
				if k.Name == idOrName && k.Active(s.now()) {
					idx, n = i, n+1
				}
			}
			if n > 1 {
				return fmt.Errorf("%d active keys are named %q: revoke by id (see `torque auth-key list`)", n, idOrName)
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: %q", ErrLocalKeyNotFound, idOrName)
		}
		if f.Keys[idx].RevokedAt.IsZero() {
			f.Keys[idx].RevokedAt = s.now().UTC().Truncate(time.Second)
		}
		out = f.Keys[idx]
		return nil
	})
	out.Hash = ""
	return out, err
}

// List returns every key (revoked and expired included), oldest first,
// without hashes.
func (s *LocalKeys) List() ([]LocalKey, error) {
	f, err := readLocalKeyFile(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := append([]LocalKey(nil), f.Keys...)
	for i := range out {
		out[i].Hash = ""
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func cleanList(in []string) []string {
	var out []string
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" && !strings.ContainsAny(v, " \t\n") {
			out = append(out, v)
		}
	}
	return out
}

// update runs fn on the current file contents under an exclusive file lock
// and writes the result atomically (temp file, fsync, rename) with mode 0600.
// If fn fails nothing is written. Pairing codes long used or expired are
// pruned on every write.
func (s *LocalKeys) update(fn func(*localKeyFile) error) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f := &localKeyFile{Version: 1}
	if cur, err := readLocalKeyFile(s.path); err == nil {
		f = cur
		f.Version = 1
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read key store: %w", err)
	}
	if err := fn(f); err != nil {
		return err
	}
	keep := f.Codes[:0]
	for _, c := range f.Codes {
		if s.now().Before(c.ExpiresAt.Add(pairRetention)) {
			keep = append(keep, c)
		}
	}
	f.Codes = keep
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".local-keys-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		return err
	}
	s.mu.Lock()
	s.loaded = false // the next Verify re-reads
	s.mu.Unlock()
	return nil
}
