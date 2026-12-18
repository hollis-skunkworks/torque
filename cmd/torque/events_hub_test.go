package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/libs/mesh/eventbus"
	"github.com/hollis-labs/torque/internal/config"
	"github.com/hollis-labs/torque/internal/persistence/sqlstore"
	"github.com/hollis-labs/torque/internal/testutil/sqlitetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With the relay switched on but no HOLLIS_EVENTS_URL there is no hub: nothing
// starts, and the daemon runs as it did.
func TestStartHubRelayDoesNothingWithoutAURL(t *testing.T) {
	t.Setenv(eventbus.EnvURL, "")
	var wg sync.WaitGroup
	startHubRelay(t.Context(), &wg, sqlitetest.OpenStore(t), t.TempDir())
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a goroutine was started although there is no hub URL")
	}
}

// The Events service relay is a second target: it needs a URL, sends the bearer from the token file, and with
// no saved position ships only what happens after it started.
func TestStartServiceRelayShipsNewEventsWithTheKey(t *testing.T) {
	var mu sync.Mutex
	var auth []string
	var ids []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Events []struct {
				ID string `json:"id"`
			} `json:"events"`
		}
		_ = json.Unmarshal(raw, &req)
		var out []map[string]string
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		for i, e := range req.Events {
			ids = append(ids, e.ID)
			out = append(out, map[string]string{"id": e.ID, "status": "accepted", "cursor": fmt.Sprint(len(ids), "-", i)})
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
	}))
	defer hub.Close()

	store := sqlitetest.OpenStore(t)
	require.NoError(t, store.CreateTask(&sqlstore.TaskRecord{ID: "CW-SVC-1", Title: "before", Priority: 2}))
	require.NoError(t, store.TransitionTask("CW-SVC-1", "doing"))
	before, err := store.OutboxHead(t.Context())
	require.NoError(t, err)
	require.Positive(t, before)

	tok := filepath.Join(t.TempDir(), "events.token")
	require.NoError(t, os.WriteFile(tok, []byte("evk_testkey\n"), 0o600))
	var wg sync.WaitGroup
	startServiceRelay(t.Context(), &wg, store, t.TempDir(), config.EventsConfig{ServiceURL: hub.URL + "/v1/events", ServiceTokenFile: tok})

	require.NoError(t, store.CreateTask(&sqlstore.TaskRecord{ID: "CW-SVC-2", Title: "after", Priority: 2}))
	require.NoError(t, store.TransitionTask("CW-SVC-2", "doing"))
	after, err := store.OutboxAfter(t.Context(), before, 100)
	require.NoError(t, err)
	require.NotEmpty(t, after)
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(ids) == len(after) }, 10*time.Second, 10*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for i, e := range after {
		assert.Equal(t, e.Event.ID, ids[i], "only events after the start, in order")
	}
	for _, a := range auth {
		assert.Equal(t, "Bearer evk_testkey", a)
	}
}

func TestStartServiceRelayDoesNothingWithoutAURL(t *testing.T) {
	var wg sync.WaitGroup
	startServiceRelay(t.Context(), &wg, sqlitetest.OpenStore(t), t.TempDir(), config.EventsConfig{})
	wg.Wait()
}
