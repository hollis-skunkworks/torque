package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/hollis-labs/libs/harness/core/adapters/runtimeevents"
	"github.com/hollis-labs/libs/harness/core/adapters/runtimeevents/catalog"
)

type Event struct {
	runtimeevents.Event
	From string `json:"-"`
	To   string `json:"-"`
}

type Sink string

const (
	Local   Sink = "local_sent"
	Hub     Sink = "hub_sent"
	Webhook Sink = "webhook_sent"
)

// Relay runs one ordered outbox consumer. Sinks advance independently, and a
// failed delivery is retried with the same event ID after a bounded pause.
func (l Ledger) Relay(ctx context.Context, sink Sink, deliver func(context.Context, Event) error) {
	var pending, settle string
	switch sink {
	case Local, Hub, Webhook:
		pending = "SELECT id,event_id,kind,task_id,created_at,from_status,to_status FROM ledger_events WHERE " + string(sink) + "=0 ORDER BY id LIMIT 100"
		settle = "UPDATE ledger_events SET " + string(sink) + "=1 WHERE id=?"
	default:
		return
	}
	for {
		n, err := l.deliverBatch(ctx, pending, settle, deliver)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("event delivery pending", "sink", sink, "error", err)
		} else if n == 100 {
			continue
		}
		pause := time.Second
		if err != nil {
			pause = 5 * time.Second
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (l Ledger) deliverBatch(ctx context.Context, query, settle string, deliver func(context.Context, Event) error) (int, error) {
	rows, err := l.Store.Reader().QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	batch := []Event{}
	for rows.Next() {
		var e Event
		var task string
		var ms int64
		if err := rows.Scan(&e.Sequence, &e.ID, &e.Kind, &task, &ms, &e.From, &e.To); err != nil {
			return 0, err
		}
		e.Time = time.UnixMilli(ms).UTC()
		e.SchemaVersion = runtimeevents.SchemaVersion
		e.App = "torque"
		e.Subject = "msg://task/torque/" + task
		e.Source = runtimeevents.Source{Channel: "torque", Confidence: runtimeevents.ConfidenceExact}
		e.Scope = &runtimeevents.Scope{TaskID: task}
		e.Class = &runtimeevents.Class{Category: "state", Visibility: "environment", Sanitized: true}
		e.Payload, err = json.Marshal(map[string]string{"from": e.From, "to": e.To})
		if err != nil {
			return 0, err
		}
		batch = append(batch, e)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, e := range batch {
		attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := deliver(attempt, e)
		cancel()
		if err != nil {
			return 0, err
		}
		if _, err := l.Store.ExecContext(ctx, settle, e.Sequence); err != nil {
			return 0, err
		}
	}
	return len(batch), nil
}

func ValidateWebhook(target string) error {
	if target == "" {
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return fmt.Errorf("TORQUE_WEBHOOK_URL must be an HTTP(S) endpoint without userinfo")
	}
	return nil
}

func WebhookDelivery(target string) func(context.Context, Event) error {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, event Event) error {
		body, err := json.Marshal(event.Event)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("prepare webhook request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", event.ID)
		response, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("webhook transport failed")
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("webhook returned HTTP %d", response.StatusCode)
		}
		return nil
	}
}

func (e Event) HubEnvelope() (runtimeevents.Event, error) {
	env := e.Event
	env.Kind = catalog.KindTaskStateChanged
	env.Class = &runtimeevents.Class{Category: "state", Visibility: "environment", PayloadSchema: "urn:hollis-labs:events:state_changed@1", Sanitized: true}
	payload, err := json.Marshal(struct {
		Entity  map[string]string `json:"entity"`
		From    string            `json:"from,omitempty"`
		To      string            `json:"to"`
		Trigger map[string]string `json:"trigger"`
	}{
		Entity: map[string]string{"type": "task", "id": e.Scope.TaskID},
		From:   e.From, To: e.To,
		Trigger: map[string]string{"kind": "system", "ref": string(e.Kind)},
	})
	if err != nil {
		return env, err
	}
	env.Payload = payload
	return env, env.Validate()
}
