package httpserver_test

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hollis-labs/torque/internal/httpserver"
)

// Local keys: the provider's own named, hashed, revocable credentials in the
// Substrate identity shape. These tests run the whole chain with NO static
// token and NO JWT issuer, which is the standalone posture.

func newKeyServer(t *testing.T) (*httpserver.LocalKeys, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := httpserver.AuthConfig{Mode: auth.ModeEnforce, Addr: "127.0.0.1:0", LocalKeysFile: filepath.Join(dir, httpserver.LocalKeysFileName)}
	a, err := httpserver.NewAuth(guardContext(t), cfg)
	require.NoError(t, err)
	require.NotNil(t, a.LocalKeys)
	ts := setupSecuredServer(t, httpserver.Security{Guard: a.Guard, LocalKeys: a.LocalKeys})
	return a.LocalKeys, ts, dir
}

func mint(t *testing.T, ks *httpserver.LocalKeys, name string, scopes ...string) (string, httpserver.LocalKey) {
	t.Helper()
	key, k, err := ks.Mint(httpserver.MintOpts{Name: name, Scopes: scopes})
	require.NoError(t, err)
	return key, k
}

func bodyOf(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	return string(b)
}

func TestLocalKeyIsTheSubstrateContract(t *testing.T) {
	ks, _, dir := newKeyServer(t)
	key, k := mint(t, ks, "tachyon-v2@home-laptop")
	assert.True(t, strings.HasPrefix(key, "key_"))
	assert.True(t, strings.HasPrefix(k.ID, "k_"))
	assert.Equal(t, "key:"+k.ID, k.Principal())
	assert.Equal(t, httpserver.DefaultLocalKeyScopes, k.Scopes, "the homelab default is the full set")

	secret := strings.TrimPrefix(key, "key_")
	raw, err := os.ReadFile(filepath.Join(dir, httpserver.LocalKeysFileName))
	require.NoError(t, err)
	assert.Contains(t, string(raw), auth.HashKey(secret), "stored as libs auth.HashKey of the part after key_")
	assert.NotContains(t, string(raw), secret, "the key itself is never stored")

	p, err := ks.Verify(t.Context(), key)
	require.NoError(t, err)
	assert.True(t, p.Verified)
	assert.Equal(t, "key:"+k.ID, p.ID)
	assert.Equal(t, "tachyon-v2@home-laptop", p.Display)
	assert.Equal(t, k.ID, p.TokenID)
}

func TestLocalKeyReadsWritesAndIsAttributed(t *testing.T) {
	ks, ts, dir := newKeyServer(t)
	key, k := mint(t, ks, "tachyon-v2@home-laptop")
	hh := bearerH(key)

	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, ""), "no credential")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, "s3cret"), "a legacy-looking token is not accepted: none is configured")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, key), "read")

	resp := doJSON(t, "POST", ts.URL+"/api/v1/tasks", `{"title":"disposable"}`, hh)
	cb := bodyOf(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, cb)
	var created map[string]any
	require.NoError(t, json.Unmarshal([]byte(cb), &created))
	id, _ := created["id"].(string)
	if id == "" {
		if m, ok := created["task"].(map[string]any); ok {
			id, _ = m["id"].(string)
		}
	}
	require.NotEmpty(t, id, "created task id")
	resp = doJSON(t, "PUT", ts.URL+"/api/v1/tasks/"+id, `{"title":"disposable renamed"}`, hh)
	require.Equal(t, http.StatusOK, resp.StatusCode, bodyOf(t, resp))

	f, err := os.Open(filepath.Join(dir, "local-keys-audit.jsonl"))
	require.NoError(t, err)
	defer f.Close()
	var recs []httpserver.AuditRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r httpserver.AuditRecord
		require.NoError(t, json.Unmarshal(sc.Bytes(), &r))
		recs = append(recs, r)
	}
	require.Len(t, recs, 2, "one line per mutation, none for the reads")
	assert.Equal(t, k.ID, recs[1].KeyID)
	assert.Equal(t, "tachyon-v2@home-laptop", recs[1].Key)
	assert.Equal(t, "key:"+k.ID, recs[1].Actor)
	assert.Equal(t, "PUT", recs[1].Method)
	assert.Equal(t, http.StatusOK, recs[1].Status)
	raw, _ := os.ReadFile(filepath.Join(dir, "local-keys-audit.jsonl"))
	assert.NotContains(t, string(raw), strings.TrimPrefix(key, "key_"), "the secret is never logged")
}

func TestLocalKeyScopeIsEnforcedAndNeverWidened(t *testing.T) {
	ks, ts, _ := newKeyServer(t)
	ro, _ := mint(t, ks, "reader", "torque.read")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, ro))
	resp := doJSON(t, "POST", ts.URL+"/api/v1/tasks", `{"title":"x"}`, bearerH(ro))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "a read key cannot write")

	rw, _ := mint(t, ks, "writer", "torque.read", "torque.write")
	resp = doJSON(t, "POST", ts.URL+"/api/v1/scheduler/toggle", `{}`, bearerH(rw))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "no admin without the scope")
	for _, c := range []struct{ m, p, b string }{
		{"POST", "/api/identity/keys", `{"name":"sneaky","scopes":["torque.admin"]}`},
		{"POST", "/api/identity/pairing-codes", `{"name":"sneaky"}`},
		{"GET", "/api/identity/keys", ``},
	} {
		resp = doJSON(t, c.m, ts.URL+c.p, c.b, bearerH(rw))
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, c.m+" "+c.p+": a non-admin key cannot manage keys")
	}

	full, _ := mint(t, ks, "full") // default: the full set
	resp = doJSON(t, "POST", ts.URL+"/api/v1/scheduler/toggle", `{"enabled":false}`, bearerH(full))
	assert.NotEqual(t, http.StatusForbidden, resp.StatusCode, "the default key holds admin")
	assert.NotEqual(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestLocalKeyRevokeIsImmediateAcrossProcesses(t *testing.T) {
	ks, ts, dir := newKeyServer(t)
	key, k := mint(t, ks, "peer")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, key))

	// Another process: a second handle on the same file, as the CLI is.
	cli := httpserver.NewLocalKeys(filepath.Join(dir, httpserver.LocalKeysFileName), nil)
	_, err := cli.Revoke(k.Name)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, key), "the very next request, no restart, no refresh")

	key2, _ := mint(t, ks, "peer")
	assert.NotEqual(t, key, key2)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, key))
	assert.Equal(t, http.StatusOK, listTasks(t, ts, key2))
}

func TestLocalKeyRotationOverlapAndAmbiguousName(t *testing.T) {
	ks, ts, _ := newKeyServer(t)
	old, oldK := mint(t, ks, "app")
	fresh, newK := mint(t, ks, "app") // same name: both active during the switch
	assert.Equal(t, http.StatusOK, listTasks(t, ts, old))
	assert.Equal(t, http.StatusOK, listTasks(t, ts, fresh))
	_, err := ks.Revoke("app")
	require.Error(t, err, "two active keys share the name: say which")
	assert.Contains(t, err.Error(), "revoke by id")
	_, err = ks.Revoke(oldK.ID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, old))
	assert.Equal(t, http.StatusOK, listTasks(t, ts, fresh))
	_, err = ks.Revoke("app") // now exactly one
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, fresh))
	_ = newK
}

func TestLocalKeySurvivesARestartAndStoresOnlyAHash(t *testing.T) {
	ks, _, dir := newKeyServer(t)
	key, _ := mint(t, ks, "durable")
	fi, err := os.Stat(filepath.Join(dir, httpserver.LocalKeysFileName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	cfg := httpserver.AuthConfig{Mode: auth.ModeEnforce, Addr: "127.0.0.1:0", LocalKeysFile: filepath.Join(dir, httpserver.LocalKeysFileName)}
	a, err := httpserver.NewAuth(guardContext(t), cfg)
	require.NoError(t, err)
	ts2 := setupSecuredServer(t, httpserver.Security{Guard: a.Guard, LocalKeys: a.LocalKeys})
	assert.Equal(t, http.StatusOK, listTasks(t, ts2, key))
}

func TestLocalKeyRejectsTamperExpiryAndBadStore(t *testing.T) {
	ks, ts, dir := newKeyServer(t)
	key, _ := mint(t, ks, "victim")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, key+"x"), "altered secret")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, key[:len(key)-1]), "truncated secret")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, "key_"+strings.Repeat("a", 43)), "unknown key")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, strings.TrimPrefix(key, "key_")), "the secret without the prefix")

	short, _, err := ks.Mint(httpserver.MintOpts{Name: "short-lived", TTL: time.Second})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, listTasks(t, ts, short))
	time.Sleep(1100 * time.Millisecond)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, short), "expired")

	// A malformed hand edit keeps the last good list rather than locking everyone out.
	path := filepath.Join(dir, httpserver.LocalKeysFileName)
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	assert.Equal(t, http.StatusOK, listTasks(t, ts, key), "last good kept")
	// Deleting the store revokes everything.
	require.NoError(t, os.Remove(path))
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, key), "no store, no keys")
}

func TestLocalKeyAdminAPIMintsHeadlesslyWithinTheCallersScopes(t *testing.T) {
	ks, ts, _ := newKeyServer(t)
	admin, adminK := mint(t, ks, "setup-agent", "torque.read", "torque.write", "torque.admin")

	resp := doJSON(t, "POST", ts.URL+"/api/identity/keys", `{"name":"app-one","scopes":["torque.read"]}`, bearerH(admin))
	mb := bodyOf(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, mb)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	var got struct {
		Key        string              `json:"key"`
		Credential httpserver.LocalKey `json:"credential"`
	}
	require.NoError(t, json.Unmarshal([]byte(mb), &got))
	assert.True(t, strings.HasPrefix(got.Key, "key_"))
	assert.Empty(t, got.Credential.Hash)
	assert.Equal(t, "key:"+adminK.ID, got.Credential.CreatedBy, "attributed to the minting key")
	assert.Equal(t, []string{"torque.read"}, got.Credential.Scopes)
	assert.Equal(t, http.StatusOK, listTasks(t, ts, got.Key))

	resp = doJSON(t, "POST", ts.URL+"/api/identity/keys", `{"name":"greedy","scopes":["torque.dispatch"]}`, bearerH(admin))
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "a key cannot mint scopes it does not hold: "+bodyOf(t, resp))

	resp = do(t, "GET", ts.URL+"/api/identity/keys", bearerH(admin))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := bodyOf(t, resp)
	assert.Contains(t, body, `"keys"`)
	assert.Contains(t, body, "app-one")
	assert.NotContains(t, body, strings.TrimPrefix(got.Key, "key_"))
	assert.NotContains(t, body, `"hash"`)

	resp = do(t, "DELETE", ts.URL+"/api/identity/keys/"+got.Credential.ID, bearerH(admin))
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, got.Key), "revoked over the API: immediate")
	resp = do(t, "GET", ts.URL+"/api/identity/keys", bearerH(admin))
	assert.NotContains(t, bodyOf(t, resp), "app-one", "the list shows active keys")
	resp = do(t, "DELETE", ts.URL+"/api/identity/keys/k_nope", bearerH(admin))
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func pair(t *testing.T, ts *httptest.Server, code string, hdr map[string]string) (int, string) {
	t.Helper()
	resp := doJSON(t, "POST", ts.URL+"/api/pair", `{"code":"`+code+`"}`, hdr)
	return resp.StatusCode, bodyOf(t, resp)
}

func TestPairingIsOneUsePublicAndRateLimited(t *testing.T) {
	ks, ts, _ := newKeyServer(t)
	admin, _ := mint(t, ks, "setup-agent")

	resp := doJSON(t, "POST", ts.URL+"/api/identity/pairing-codes", `{"name":"studio","scopes":["torque.read","torque.write"],"ttl_minutes":5}`, bearerH(admin))
	cb := bodyOf(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, cb)
	var pc struct {
		Code      string    `json:"code"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	require.NoError(t, json.Unmarshal([]byte(cb), &pc))
	assert.True(t, strings.HasPrefix(pc.Code, "pair_"))
	assert.WithinDuration(t, time.Now().Add(5*time.Minute), pc.ExpiresAt, 10*time.Second)

	// Public: the code is the credential. No bearer, under enforce.
	status, body := pair(t, ts, pc.Code, nil)
	require.Equal(t, http.StatusCreated, status, body)
	var paired struct {
		Key        string              `json:"key"`
		Credential httpserver.LocalKey `json:"credential"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &paired))
	assert.True(t, strings.HasPrefix(paired.Key, "key_"))
	assert.Equal(t, "studio", paired.Credential.Name)
	assert.Equal(t, []string{"torque.read", "torque.write"}, paired.Credential.Scopes)
	assert.Equal(t, http.StatusOK, listTasks(t, ts, paired.Key))
	assert.Equal(t, http.StatusForbidden, do(t, "GET", ts.URL+"/api/identity/keys", bearerH(paired.Key)).StatusCode, "the paired key got only what the code allowed")

	status, _ = pair(t, ts, pc.Code, nil)
	assert.Equal(t, http.StatusUnauthorized, status, "a code is good once")

	// A non-admin cannot make a code, and a code cannot exceed its maker.
	rw, _ := mint(t, ks, "writer", "torque.read", "torque.write")
	resp = doJSON(t, "POST", ts.URL+"/api/identity/pairing-codes", `{"name":"x"}`, bearerH(rw))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp = doJSON(t, "POST", ts.URL+"/api/identity/pairing-codes", `{"name":"x","scopes":["torque.dispatch"]}`, bearerH(admin))
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "admin here holds the full default set")

	// Rate limit: five failures from one address, then 429, while another
	// address (via the trusted loopback proxy's X-Forwarded-For) is unaffected.
	a := map[string]string{"X-Forwarded-For": "198.51.100.7"}
	for i := 0; i < 5; i++ {
		status, _ = pair(t, ts, "pair_wrong", a)
		assert.Equal(t, http.StatusUnauthorized, status)
	}
	status, _ = pair(t, ts, "pair_wrong", a)
	assert.Equal(t, http.StatusTooManyRequests, status)
	status, _ = pair(t, ts, "pair_wrong", map[string]string{"X-Forwarded-For": "198.51.100.8"})
	assert.Equal(t, http.StatusUnauthorized, status, "another address has its own bucket")
}

func TestPairingCodeExpiresAndRedeemsOnceAcrossProcesses(t *testing.T) {
	ks, _, dir := newKeyServer(t)
	code, _, err := ks.NewPairCode(httpserver.MintOpts{Name: "once"}, time.Second)
	require.NoError(t, err)
	other := httpserver.NewLocalKeys(filepath.Join(dir, httpserver.LocalKeysFileName), nil)

	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for _, s := range []*httpserver.LocalKeys{ks, other, ks, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.Redeem(code); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, wins, "exactly one redemption wins, whichever process it came from")

	code2, _, err := ks.NewPairCode(httpserver.MintOpts{Name: "late"}, time.Second)
	require.NoError(t, err)
	time.Sleep(1100 * time.Millisecond)
	_, _, err = ks.Redeem(code2)
	assert.ErrorIs(t, err, httpserver.ErrPairCodeInvalid, "expired")
	_, _, err = ks.Redeem("pair_")
	assert.ErrorIs(t, err, httpserver.ErrPairCodeInvalid)
	_, _, err = ks.NewPairCode(httpserver.MintOpts{Name: "long"}, 25*time.Hour)
	assert.Error(t, err, "at most 24 hours")
}

func TestLocalKeyNameAndScopeValidation(t *testing.T) {
	ks, _, _ := newKeyServer(t)
	for _, bad := range []string{"", " ", "-lead", "has/slash", strings.Repeat("a", 121)} {
		_, _, err := ks.Mint(httpserver.MintOpts{Name: bad})
		assert.Error(t, err, "name %q", bad)
	}
	_, _, err := ks.Mint(httpserver.MintOpts{Name: "ok", Scopes: []string{"warden.admin"}})
	assert.Error(t, err, "foreign scope")
}

func TestLocalKeyRotationWithOverlap(t *testing.T) {
	ks, ts, _ := newKeyServer(t)
	admin, adminK := mint(t, ks, "setup-agent")
	old, oldK := mint(t, ks, "app", "torque.read", "torque.write")

	resp := doJSON(t, "POST", ts.URL+"/api/identity/keys/"+oldK.ID+"/rotate", `{"overlap_minutes":5}`, bearerH(admin))
	body := bodyOf(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, body)
	var got struct {
		Key        string              `json:"key"`
		Credential httpserver.LocalKey `json:"credential"`
		Replaced   httpserver.LocalKey `json:"replaced"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	assert.True(t, strings.HasPrefix(got.Key, "key_"))
	assert.Equal(t, "app", got.Credential.Name)
	assert.Equal(t, []string{"torque.read", "torque.write"}, got.Credential.Scopes, "the successor inherits scopes; it is never wider")
	assert.Equal(t, oldK.ID, got.Credential.Replaces)
	assert.Equal(t, oldK.ID, got.Replaced.ID)
	assert.WithinDuration(t, time.Now().Add(5*time.Minute), got.Replaced.ExpiresAt, 10*time.Second, "the old key ends with the overlap")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, old), "overlap: both work")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, got.Key))

	resp = doJSON(t, "POST", ts.URL+"/api/identity/keys/"+oldK.ID+"/rotate", `{}`, bearerH(admin))
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "already rotated")
	resp = doJSON(t, "POST", ts.URL+"/api/identity/keys/k_nope/rotate", `{}`, bearerH(admin))
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp = doJSON(t, "POST", ts.URL+"/api/identity/keys/"+got.Credential.ID+"/rotate", `{"overlap_minutes":-1}`, bearerH(admin))
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	rw, _ := mint(t, ks, "writer", "torque.read", "torque.write")
	resp = doJSON(t, "POST", ts.URL+"/api/identity/keys/"+got.Credential.ID+"/rotate", `{}`, bearerH(rw))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "rotation needs torque.admin")

	// overlap 0: the old key lives until revoked; revoking it leaves the successor.
	_, succ2, pred2, err := ks.Rotate(got.Credential.ID, 0, nil)
	require.NoError(t, err)
	assert.True(t, pred2.ExpiresAt.IsZero())
	assert.Equal(t, http.StatusOK, listTasks(t, ts, got.Key))
	_, err = ks.Revoke(got.Credential.ID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, got.Key))
	_ = succ2
	_ = adminK
}

func TestRotationCannotWidenTheCaller(t *testing.T) {
	ks, _, _ := newKeyServer(t)
	_, k := mint(t, ks, "wide") // full set
	narrow := auth.Principal{Verified: true, ID: "key:k_x", Scopes: []string{"torque.admin"}}
	_, _, _, err := ks.Rotate(k.ID, 0, &narrow)
	assert.Error(t, err, "a caller that lacks the key's scopes cannot rotate it into a successor that has them")
}
