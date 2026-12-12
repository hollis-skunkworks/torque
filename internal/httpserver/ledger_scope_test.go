package httpserver_test

import (
	"net/http"
	"testing"

	"github.com/hollis-labs/libs/security/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hollis-labs/torque/internal/httpserver"
)

// A ledger grant (torque.read + torque.write) records work over REST but
// cannot start it: the routes that dispatch units, run the claim loop, launch
// sessions, start plans or change the scheduler and settings need
// torque.dispatch or torque.admin, as their MCP tools do.
func TestLedgerGrantCannotStartWorkOverREST(t *testing.T) {
	iss := newJWTIssuer(t)
	ledger := iss.serviceToken("torque.read torque.write", "svc-ledger")
	dispatcher := iss.serviceToken("torque.read torque.write torque.dispatch", "svc-dispatch")
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

	g, err := httpserver.NewGuard(guardContext(t), httpserver.AuthConfig{Mode: auth.ModeEnforce, BootstrapKeyFile: iss.keyFile, StaticToken: "s3cret"})
	require.NoError(t, err)
	ts := setupSecuredServer(t, httpserver.Security{Token: "s3cret", Guard: g})

	resp := doJSON(t, "POST", ts.URL+"/api/v1/tasks", `{"title":"manual ledger record"}`, bearer(ledger))
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "the ledger grant creates a task")

	execution := []struct{ method, path string }{
		{"POST", "/api/v1/units/dispatch"},
		{"POST", "/api/v1/workstreams/claim"},
		{"POST", "/api/v1/workstreams/claims/c1/heartbeat"},
		{"POST", "/api/v1/workstreams/claims/c1/release"},
		{"POST", "/api/v1/scheduler/toggle"},
		{"PUT", "/api/v1/settings"},
		{"PUT", "/api/v1/settings/scheduler.enabled"},
		{"POST", "/api/v1/sessions/launch"},
		{"POST", "/api/v1/sessions/s1/stop"},
		{"POST", "/api/v1/sessions/s1/resume"},
		{"POST", "/api/v1/plans/p1/start"},
	}
	for _, e := range execution {
		got := doJSON(t, e.method, ts.URL+e.path, `{}`, bearer(ledger)).StatusCode
		assert.Equal(t, http.StatusForbidden, got, "ledger grant: %s %s", e.method, e.path)
	}

	// The dispatch scope and the startup token (torque.*) still reach the dispatch routes.
	for _, tok := range []string{dispatcher, "s3cret"} {
		for _, path := range []string{"/api/v1/units/dispatch", "/api/v1/workstreams/claim"} {
			got := doJSON(t, "POST", ts.URL+path, `{}`, bearer(tok)).StatusCode
			assert.NotEqual(t, http.StatusForbidden, got, "%s with dispatch scope", path)
			assert.NotEqual(t, http.StatusUnauthorized, got, "%s with dispatch scope", path)
		}
	}
}
