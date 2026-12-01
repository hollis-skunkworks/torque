package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hollis-labs/libs/harness/core/adapters/runtimeevents"
	"github.com/hollis-labs/libs/harness/core/adapters/runtimeevents/catalog"
	"github.com/hollis-labs/libs/mesh/eventbus"
	"github.com/hollis-labs/torque/internal/ledger"
)

func TestEventDelivery(t *testing.T) {
	_, l := setup(t)
	mutated, err := l.Create(t.Context(), ledger.Input{Title: "send"})
	if err != nil {
		t.Fatal(err)
	}

	hub := make(chan runtimeevents.Event, 1)
	webhook := make(chan runtimeevents.Event, 1)
	stream := make(chan runtimeevents.Event, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			var body struct {
				Events []runtimeevents.Event `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Events) != 1 {
				t.Error("invalid shared event batch", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case hub <- body.Events[0]:
			default:
			}
			_, _ = fmt.Fprintf(w, `{"results":[{"id":%q,"status":"accepted","cursor":"1"}]}`, body.Events[0].ID)
		case "/webhook":
			var event runtimeevents.Event
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil || r.Header.Get("Idempotency-Key") != event.ID {
				t.Error("invalid webhook payload or idempotency key", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case webhook <- event:
			default:
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer receiver.Close()

	t.Setenv(eventbus.EnvURL, receiver.URL)
	t.Setenv(eventbus.EnvSpoolDir, t.TempDir())
	t.Setenv(eventbus.TokenFileEnv("torque"), "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var got = map[string]runtimeevents.Event{}
	err = withRelay(ctx, l, receiver.URL+"/webhook", func(ctx context.Context, e ledger.Event) error {
		select {
		case stream <- e.Event:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}, func(ctx context.Context) error {
		for name, receiver := range map[string]<-chan runtimeevents.Event{"hub": hub, "webhook": webhook, "stream": stream} {
			select {
			case got[name] = <-receiver:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		for {
			var settled int
			err := l.Store.Reader().QueryRowContext(ctx, "SELECT count(*) FROM ledger_events WHERE hub_sent=1 AND webhook_sent=1 AND local_sent=1").Scan(&settled)
			if err != nil || settled == 1 {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, event := range got {
		if err := event.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if event.ID != got["hub"].ID || event.Scope == nil || event.Scope.TaskID != mutated.ID {
			t.Errorf("%s: unexpected scope or event ID: %v", name, event)
		}
	}
	if got["hub"].Kind != catalog.KindTaskStateChanged || got["webhook"].Kind != "task.created" {
		t.Errorf("unexpected event kinds: %v", got)
	}
}
