package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/hollis-labs/libs/mesh/eventbus"
	"github.com/hollis-labs/torque/internal/ledger"
)

type eventDelivery func(context.Context, ledger.Event) error

func withRelay(ctx context.Context, l ledger.Ledger, target string, publish eventDelivery, serve func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	pub, err := eventbus.FromEnv("torque", eventbus.Config{})
	if err != nil {
		cancel()
		return err
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		closeCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = pub.Close(closeCtx)
	}()
	start := func(sink ledger.Sink, send eventDelivery) {
		workers.Go(func() { l.Relay(ctx, sink, send) })
	}
	start(ledger.Local, publish)
	if target != "" {
		start(ledger.Webhook, ledger.WebhookDelivery(target))
	}
	if client, ok := pub.(*eventbus.Client); ok {
		start(ledger.Hub, func(ctx context.Context, e ledger.Event) error {
			if e.From == e.To {
				return nil
			}
			envelope, err := e.HubEnvelope()
			if err != nil {
				return err
			}
			body, err := json.Marshal(envelope)
			if err != nil {
				return err
			}
			disposition := client.Deliver(ctx, []eventbus.Item{{ID: e.ID, Priority: eventbus.PriorityHigh, Body: body}})
			if len(disposition) == 1 {
				switch disposition[0].Disposition {
				case eventbus.DispositionSent:
					return nil
				case eventbus.DispositionQuarantined:
					slog.Error("event hub permanently rejected an event; check quarantine", "event_id", e.ID,
						"reason", disposition[0].Reason, "code", disposition[0].Code)
					return nil
				}
			}
			return fmt.Errorf("event hub has not settled event %s", e.ID)
		})
	}
	return serve(ctx)
}
