package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/hollis-labs/torque/internal/config"
	"github.com/hollis-labs/torque/internal/persistence/appdb"
	"github.com/hollis-labs/torque/internal/persistence/sqlstore"
	"github.com/hollis-labs/torque/internal/persistence/sqlstore/migrations"
	"github.com/hollis-labs/torque/internal/service"
	"github.com/spf13/cobra"
)

// workstreamLinkCmd links existing coordination threads to their Registry workstream (S23b).
func workstreamLinkCmd() *cobra.Command {
	var dryRun, force bool
	var file string
	var maps []string
	cmd := &cobra.Command{
		Use:   "workstream-link",
		Short: "Link existing tasks to their Registry workstream (backfill)",
		Long: `Link existing tasks to a Registry workstream by setting metadata.workstream_id, so their status events
and Torque comments appear in that workstream's activity.

Give pairs as --map CW-...=workstream:<ULID> (repeatable) and/or --file with one "CW-... workstream:<ULID>"
pair per line (# comments allowed). It is idempotent: a task already linked to the workstream is left alone,
and a task linked to a different one is refused unless --force. --dry-run logs what would change and writes
nothing. A legacy Ops item slug in metadata.workstream_id is kept as metadata.ops_id.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			pairs, err := parseLinkPairs(maps, file)
			if err != nil {
				return err
			}
			return runWorkstreamLink(cmd.Context(), pairs, dryRun, force)
		},
	}
	cmd.Flags().StringArrayVar(&maps, "map", nil, "TASK=workstream:<ULID> (repeatable)")
	cmd.Flags().StringVar(&file, "file", "", "file with one 'TASK workstream:<ULID>' pair per line")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "log what would change; write nothing")
	cmd.Flags().BoolVar(&force, "force", false, "relink a task that is linked to a different workstream")
	return cmd
}

type linkPair struct{ task, workstream string }

func parseLinkPairs(maps []string, file string) ([]linkPair, error) {
	var pairs []linkPair
	for _, m := range maps {
		task, ws, ok := strings.Cut(m, "=")
		if !ok || strings.TrimSpace(task) == "" || strings.TrimSpace(ws) == "" {
			return nil, fmt.Errorf("--map %q: want TASK=workstream:<ULID>", m)
		}
		pairs = append(pairs, linkPair{strings.TrimSpace(task), strings.TrimSpace(ws)})
	}
	if file != "" {
		f, err := os.Open(file) //nolint:gosec // operator-chosen path
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			line, _, _ := strings.Cut(sc.Text(), "#")
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) != 2 {
				return nil, fmt.Errorf("%s:%d: want 'TASK workstream:<ULID>'", file, n)
			}
			pairs = append(pairs, linkPair{fields[0], fields[1]})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if len(pairs) == 0 {
		return nil, fmt.Errorf("give --map TASK=workstream:<ULID> or --file")
	}
	return pairs, nil
}

func runWorkstreamLink(ctx context.Context, pairs []linkPair, dryRun, force bool) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	db, driver, err := appdb.Open(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	if err := migrations.Run(db); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	store, err := sqlstore.New(db, driver)
	if err != nil {
		return fmt.Errorf("create store: %w", err)
	}
	defer store.Close()
	return linkWorkstreams(service.New(store).Task, pairs, dryRun, force)
}

// linkWorkstreams applies the pairs and logs each decision; any conflict, missing task or error
// makes the command fail after the rest have been processed.
func linkWorkstreams(tasks *service.TaskService, pairs []linkPair, dryRun, force bool) error {
	failed := 0
	for _, p := range pairs {
		res, err := tasks.LinkWorkstream(p.task, p.workstream, dryRun, force)
		switch {
		case err != nil:
			log.Printf("[workstream-link] %s -> %s: error: %v", p.task, p.workstream, err)
			failed++
		case res.Action == service.LinkConflict || res.Action == service.LinkMissing:
			log.Printf("[workstream-link] %s -> %s: %s: %s", p.task, p.workstream, res.Action, res.Detail)
			failed++
		default:
			verb := string(res.Action)
			if dryRun && res.Action == service.LinkLinked {
				verb = "would link"
			}
			log.Printf("[workstream-link] %s -> %s: %s: %s", p.task, p.workstream, verb, res.Detail)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d links failed or were refused", failed, len(pairs))
	}
	return nil
}
