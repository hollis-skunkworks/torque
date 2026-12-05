package httpserver_test

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hollis-labs/torque/internal/httpserver"
)

// Additional issuers: Torque trusts Warden beside Tether. A token is routed by
// its "iss" to the verifier for that issuer, and each admission is logged with
// the issuer that admitted it.

const (
	tetherIss = "https://tether.test"
	wardenIss = "https://warden.test"
)

func (i *jwtIssuer) token(iss, sub, aud, scope, jti string) string {
	return i.mint(map[string]any{"iss": iss, "sub": sub, "aud": aud, "scope": scope, "jti": jti,
		"exp": time.Now().Add(time.Hour).Unix()})
}

func twoIssuerConfig(tether, warden *jwtIssuer, mode auth.Mode) httpserver.AuthConfig {
	return httpserver.AuthConfig{
		Mode: mode, Issuer: tetherIss, BootstrapKeyFile: tether.keyFile, StaticToken: "s3cret",
		JWKSURL: "http://127.0.0.1:1/jwks.json",
		// The primary issuer's default deny-list and JWKS URLs point at
		// tether.test, which does not resolve: the bootstrap key verifies,
		// and an unreachable deny-list keeps an empty list.
		DenyListURL: "http://127.0.0.1:1/denylist",
		AdditionalIssuers: []httpserver.IssuerConfig{{
			Issuer: wardenIss, BootstrapKeyFile: warden.keyFile, JWKSURL: "http://127.0.0.1:1/jwks.json",
		}},
	}
}

func TestAdditionalIssuerIsAdmittedBesideThePrimary(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	_, ts := newAuthServer(t, twoIssuerConfig(tether, warden, auth.ModeEnforce))

	tetherTok := tether.token(tetherIss, "msg://service/local/agent-os", "torque", "torque.read", "t-1")
	wardenTok := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-1")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, tetherTok), "a Tether token still works")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, wardenTok), "a Warden token is admitted")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, "s3cret"), "the static token still works")

	// Each key only speaks for its own issuer.
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, warden.token(tetherIss, "x", "torque", "torque.read", "w-2")),
		"a Warden key cannot mint a Tether token")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, tether.token(wardenIss, "x", "torque", "torque.read", "t-2")),
		"a Tether key cannot mint a Warden token")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, warden.token(wardenIss, "x", "tesseract", "torque.read", "w-3")),
		"another audience is refused")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, warden.token("https://other.test", "x", "torque", "torque.read", "w-4")),
		"an unknown issuer is refused")
}

func TestAdditionalIssuerScopesUseTorqueScopeNames(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	_, ts := newAuthServer(t, twoIssuerConfig(tether, warden, auth.ModeEnforce))
	readOnly := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-r")
	writer := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read torque.write", "w-w")
	const body = `{"title":"created by a warden token"}`
	assert.Equal(t, http.StatusForbidden, doJSON(t, "POST", ts.URL+"/api/v1/tasks", body, bearerH(readOnly)).StatusCode)
	assert.Less(t, doJSON(t, "POST", ts.URL+"/api/v1/tasks", body, bearerH(writer)).StatusCode, 300)
}

func TestAdditionalIssuerDenyListRevokes(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	d := newDeny(t, "w-revoked")
	cfg := twoIssuerConfig(tether, warden, auth.ModeEnforce)
	cfg.DenyListInterval = 25 * time.Millisecond
	cfg.AdditionalIssuers[0].DenyListURL = d.srv.URL
	_, ts := newAuthServer(t, cfg)
	revoked := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-revoked")
	fine := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-fine")
	require.Eventually(t, func() bool { return listTasks(t, ts, revoked) == http.StatusUnauthorized },
		5*time.Second, 20*time.Millisecond, "the Warden revocation to be learned")
	assert.Equal(t, http.StatusOK, listTasks(t, ts, fine))
}

func TestAdditionalIssuerReloadAddsAndRemovesIt(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	only := twoIssuerConfig(tether, warden, auth.ModeEnforce)
	only.AdditionalIssuers = nil
	a, ts := newAuthServer(t, only)
	wardenTok := warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-1")
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, wardenTok))

	both := twoIssuerConfig(tether, warden, auth.ModeEnforce)
	require.NoError(t, a.Reload(both))
	assert.Equal(t, http.StatusOK, listTasks(t, ts, wardenTok), "after adding Warden")
	require.NoError(t, a.Reload(only))
	assert.Equal(t, http.StatusUnauthorized, listTasks(t, ts, wardenTok), "after removing Warden")
}

func TestAdditionalIssuerConfigErrors(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	cfg := twoIssuerConfig(tether, warden, auth.ModeEnforce)
	cfg.AdditionalIssuers[0].Issuer = ""
	_, err := httpserver.NewAuth(guardContext(t), cfg)
	require.Error(t, err, "an additional issuer needs its issuer")

	cfg = twoIssuerConfig(tether, warden, auth.ModeEnforce)
	cfg.AdditionalIssuers[0].Issuer = tetherIss
	_, err = httpserver.NewAuth(guardContext(t), cfg)
	require.Error(t, err, "the primary issuer cannot be repeated")
}

func TestAdmissionsAreLoggedWithTheirIssuer(t *testing.T) {
	tether, warden := newJWTIssuer(t), newJWTIssuer(t)
	var buf syncBuf
	cfg := twoIssuerConfig(tether, warden, auth.ModeEnforce)
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	_, ts := newAuthServer(t, cfg)
	require.Equal(t, http.StatusOK, listTasks(t, ts, tether.token(tetherIss, "msg://service/local/agent-os", "torque", "torque.read", "t-1")))
	require.Equal(t, http.StatusOK, listTasks(t, ts, warden.token(wardenIss, "agent:agent-system/seat-1", "torque", "torque.read", "w-1")))
	require.Equal(t, http.StatusOK, listTasks(t, ts, "s3cret"))
	out := buf.String()
	assert.Contains(t, out, `msg="auth admitted" issuer=https://tether.test sub=msg://service/local/agent-os`)
	assert.Contains(t, out, `msg="auth admitted" issuer=https://warden.test sub=agent:agent-system/seat-1`)
	assert.Contains(t, out, `msg="auth admitted" issuer=static-token sub=torque/static-token`)
}

func TestLoadAuthFileAdditionalIssuers(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.yaml")
	require.NoError(t, os.WriteFile(p, []byte(`mode: permissive
jwt:
  issuer: tether
  audience: torque
additional_issuers:
  - issuer: https://warden.nanite.cloud
    audience: torque
    jwks_url: https://warden.nanite.cloud/.well-known/jwks.json
    deny_list_url: https://warden.nanite.cloud/v1/denylist
`), 0o600))
	cfg, _, err := httpserver.LoadAuthConfigAt(p, func(string) string { return "" })
	require.NoError(t, err)
	assert.Equal(t, "tether", cfg.Issuer)
	assert.Equal(t, []httpserver.IssuerConfig{{Issuer: "https://warden.nanite.cloud", Audience: "torque",
		JWKSURL: "https://warden.nanite.cloud/.well-known/jwks.json", DenyListURL: "https://warden.nanite.cloud/v1/denylist"}},
		cfg.AdditionalIssuers)

	fc, _, err := httpserver.LoadAuthFile(p)
	require.NoError(t, err)
	assert.Len(t, fc.AdditionalIssuers, 1)

	require.NoError(t, os.WriteFile(p, []byte("additional_issuers:\n  - issuer: x\n    typo: y\n"), 0o600))
	_, _, err = httpserver.LoadAuthConfigAt(p, func(string) string { return "" })
	require.Error(t, err, "unknown keys inside an entry are refused")
}
