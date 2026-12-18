package httpserver

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/torque/internal/mcpscopes"
)

// The identity routes are the Substrate identity contract (modules/identity),
// served by Torque itself so Ops, Connect and Events use one client:
//
//	POST   /api/identity/pairing-codes  {name, scopes, audiences?, ttl_hours?, ttl_minutes?} -> 201 {code: "pair_...", expires_at}
//	POST   /api/pair                    {code} -> 201 {key: "key_...", credential}   (public: the code is the credential)
//	GET    /api/identity/keys           -> {keys: [credential]}                      (active keys, no hashes)
//	POST   /api/identity/keys           {name, scopes, audiences?, ttl_hours?} -> 201 {key, credential}
//	DELETE /api/identity/keys/{id}      -> 204
//
// All but /api/pair need a bearer holding torque.admin; the scope is checked
// here in every auth mode, because minting a credential must not depend on a
// mode's leniency. A caller can only hand out scopes it holds. Rotation with an
// overlap (POST /api/identity/keys/{id}/rotate) is not here yet: mint the new
// key, switch the caller, revoke the old one.

type keyRequest struct {
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	Audiences  []string `json:"audiences"`
	TTLHours   int      `json:"ttl_hours"`
	TTLMinutes int      `json:"ttl_minutes"`
}

// adminCaller reports the caller and whether it may manage keys. A verified
// principal needs torque.admin. With no verified principal the request got
// here by the legacy rules (the static token compared equal, or the
// loopback-only no-token mode), which are full access already.
func adminCaller(r *http.Request) (p auth.Principal, createdBy string, ok bool) {
	if p, found := auth.FromContext(r.Context()); found && p.Verified {
		return p, p.ID, p.HasScope(mcpscopes.Admin)
	}
	return auth.Principal{}, "legacy-access", true
}

func (s *Server) keyStore(w http.ResponseWriter) *LocalKeys {
	if s.security.LocalKeys == nil {
		writeError(w, http.StatusServiceUnavailable, "local keys are not configured on this Torque")
		return nil
	}
	return s.security.LocalKeys
}

func (s *Server) opts(p auth.Principal, by string, req keyRequest) MintOpts {
	o := MintOpts{Name: req.Name, Scopes: req.Scopes, Audiences: req.Audiences, CreatedBy: by,
		TTL: time.Duration(req.TTLHours) * time.Hour}
	if p.Verified {
		o.Ceiling = &p
	}
	return o
}

func (s *Server) createLocalKey(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	p, by, ok := adminCaller(r)
	if !ok {
		writeError(w, http.StatusForbidden, "managing keys needs torque.admin")
		return
	}
	var req keyRequest
	if err := readJSON(r, &req); err != nil || req.TTLHours < 0 {
		writeError(w, http.StatusBadRequest, "give a name, and scopes the caller itself holds")
		return
	}
	key, k, err := ks.Mint(s.opts(p, by, req))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "credential": k})
}

func (s *Server) listLocalKeys(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	if _, _, ok := adminCaller(r); !ok {
		writeError(w, http.StatusForbidden, "managing keys needs torque.admin")
		return
	}
	all, err := ks.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	keys := []LocalKey{}
	for _, k := range all {
		if k.Active(time.Now()) {
			keys = append(keys, k)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) revokeLocalKey(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	if _, _, ok := adminCaller(r); !ok {
		writeError(w, http.StatusForbidden, "managing keys needs torque.admin")
		return
	}
	id := chi.URLParam(r, "id")
	// The API takes an id only (a name can be shared during a rotation).
	if !strings.HasPrefix(id, KeyIDPrefix) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if _, err := ks.Revoke(id); err != nil {
		if errors.Is(err, ErrLocalKeyNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) rotateLocalKey(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	p, _, ok := adminCaller(r)
	if !ok {
		writeError(w, http.StatusForbidden, "managing keys needs torque.admin")
		return
	}
	var in struct {
		OverlapMinutes int `json:"overlap_minutes"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &in); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}
	if in.OverlapMinutes < 0 || time.Duration(in.OverlapMinutes)*time.Minute > MaxRotateOverlap {
		writeError(w, http.StatusBadRequest, "overlap_minutes is 0 (the old key stays until revoked) to 527040 (366 days)")
		return
	}
	var ceiling *auth.Principal
	if p.Verified {
		ceiling = &p
	}
	key, succ, pred, err := ks.Rotate(chi.URLParam(r, "id"), time.Duration(in.OverlapMinutes)*time.Minute, ceiling)
	switch {
	case errors.Is(err, ErrLocalKeyNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, ErrKeyNotLive):
		writeError(w, http.StatusConflict, ErrKeyNotLive.Error())
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusCreated, map[string]any{"key": key, "credential": succ, "replaced": pred})
	}
}

func (s *Server) createPairingCode(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	p, by, ok := adminCaller(r)
	if !ok {
		writeError(w, http.StatusForbidden, "managing keys needs torque.admin")
		return
	}
	var req keyRequest
	if err := readJSON(r, &req); err != nil || req.TTLHours < 0 || req.TTLMinutes < 0 || req.TTLMinutes > 1440 {
		writeError(w, http.StatusBadRequest, "give a name, and scopes the caller itself holds; the code lives at most 24 hours")
		return
	}
	code, exp, err := ks.NewPairCode(s.opts(p, by, req), time.Duration(req.TTLMinutes)*time.Minute)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"code": code, "expires_at": exp})
}

// pair is the other app's side: a code in, a key out. It is public (the caller
// has no identity yet) and rate limited by address.
func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	ks := s.keyStore(w)
	if ks == nil {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	addr := clientAddr(r)
	now := time.Now()
	if wait := s.pairLimit.wait(addr, now); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many attempts; wait and try again")
		return
	}
	key, k, err := ks.Redeem(in.Code)
	if err != nil {
		if errors.Is(err, ErrPairCodeInvalid) {
			s.pairLimit.fail(addr, now)
			writeError(w, http.StatusUnauthorized, ErrPairCodeInvalid.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "could not complete pairing")
		return
	}
	ks.audit(AuditRecord{Time: now.UTC(), KeyID: k.ID, Key: k.Name, Actor: "pair:" + k.CreatedBy, Method: r.Method, Path: r.URL.Path, Status: http.StatusCreated})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "credential": k})
}

// clientAddr is the caller's address for rate limiting: the TCP peer, or, when
// the peer is a loopback proxy on this host (Caddy in front of Torque), the
// last X-Forwarded-For entry, which that trusted proxy appended. Nothing else
// is believed: a non-loopback peer cannot name its own address.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if IsLoopbackHost(host) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	return host
}

// pairLimiter allows pairFailures failed redemptions per address per window,
// then answers 429 until the oldest ages out.
type pairLimiter struct {
	mu     sync.Mutex
	failed map[string][]time.Time
}

const (
	pairFailures = 5
	pairWindow   = time.Minute
)

func (l *pairLimiter) wait(addr string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	fs := l.prune(addr, now)
	if len(fs) < pairFailures {
		return 0
	}
	return fs[0].Add(pairWindow).Sub(now)
}

func (l *pairLimiter) fail(addr string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed == nil {
		l.failed = map[string][]time.Time{}
	}
	l.failed[addr] = append(l.prune(addr, now), now)
	if len(l.failed) > 4096 { // bounded: drop idle addresses
		for a := range l.failed {
			if len(l.prune(a, now)) == 0 {
				delete(l.failed, a)
			}
		}
	}
}

func (l *pairLimiter) prune(addr string, now time.Time) []time.Time {
	fs := l.failed[addr]
	i := 0
	for i < len(fs) && !now.Before(fs[i].Add(pairWindow)) {
		i++
	}
	fs = fs[i:]
	if len(fs) == 0 {
		delete(l.failed, addr)
		return nil
	}
	l.failed[addr] = fs
	return fs
}

// ---- attribution ---------------------------------------------------------

// AuditRecord is one line of the local-key audit log.
type AuditRecord struct {
	Time   time.Time `json:"time"`
	KeyID  string    `json:"key_id"`
	Key    string    `json:"key"`   // the key's name
	Actor  string    `json:"actor"` // "key:<id>"; "pair:<minter>" for a redeemed code
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
}

// AuditPath is the audit log next to the key store.
func (s *LocalKeys) AuditPath() string {
	return strings.TrimSuffix(s.path, filepath.Ext(s.path)) + "-audit.jsonl"
}

var auditMu sync.Mutex

func (s *LocalKeys) audit(rec AuditRecord) {
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	f, err := os.OpenFile(s.AuditPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304
	if err != nil {
		s.log.Error("local key audit write failed", "err", err.Error())
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(b, '\n'))
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// auditLocalKey records every state-changing request a local key makes: which
// key, the actor URN it stamps, the method, path and result. Reads are not
// logged per request (the admission log samples them). It runs after
// requireToken, so the principal in the context is verified.
func (s *Server) auditLocalKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ks := s.security.LocalKeys
		p, ok := auth.FromContext(r.Context())
		if ks == nil || !ok || !p.Verified || !strings.HasPrefix(p.TokenID, KeyIDPrefix) ||
			r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		ks.audit(AuditRecord{Time: time.Now().UTC(), KeyID: p.TokenID, Key: p.Display, Actor: p.ID,
			Method: r.Method, Path: r.URL.Path, Status: sw.status})
	})
}
