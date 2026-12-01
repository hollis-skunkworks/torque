package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/hollis-labs/substrate/boot"
	"github.com/hollis-labs/substrate/module"
	"github.com/hollis-labs/substrate/modules/cli"
	"github.com/hollis-labs/substrate/modules/database"
	"github.com/hollis-labs/substrate/modules/events"
	"github.com/hollis-labs/substrate/modules/httphost"
	"github.com/hollis-labs/substrate/modules/identity"
	"github.com/hollis-labs/substrate/modules/mcp"
	"github.com/spf13/cobra"

	"github.com/hollis-labs/torque/internal/ledger"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := execute(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "torque:", err)
		os.Exit(1)
	}
}

func execute(ctx context.Context, args []string) (result error) {
	database.UseMigrationFS(ledger.Migrations, "migrations")
	run, err := boot.StartWith(ctx, substrateApp, substrateModules, substrateConfigJSON, boot.Options{
		Before: map[string]boot.Hook{"database": checkDestination},
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, run.Stop(context.Background())) }()
	l := ledger.Ledger{Store: database.From(run.App)}
	root := cli.Root(run.App)
	root.SilenceUsage, root.SilenceErrors = true, true
	serve := func(cmd *cobra.Command, _ []string) error {
		return serveHTTP(cmd.Context(), run.App, l)
	}
	root.RunE = serve
	root.AddCommand(&cobra.Command{Use: "serve", Args: cobra.NoArgs, RunE: serve})
	var tokenFile string
	mcpCommand := &cobra.Command{Use: "mcp", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := registerTools(run.App, l); err != nil {
			return err
		}
		return mcp.ServeStdio(cmd.Context(), run.App, mcp.StdioOptions{TokenFile: tokenFile})
	}}
	mcpCommand.Flags().StringVar(&tokenFile, "token-file", "", "path to the MCP caller bearer token")
	root.AddCommand(mcpCommand)
	root.AddCommand(&cobra.Command{Use: "migrate-from SNAPSHOT", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		counts, err := l.Import(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		return writeJSON(cmd.OutOrStdout(), counts)
	}})
	root.SetArgs(args)
	return root.ExecuteContext(ctx)
}

func serveHTTP(ctx context.Context, app *module.App, l ledger.Ledger) error {
	if err := registerTools(app, l); err != nil {
		return err
	}
	h, err := httphost.Handler(app, httphost.Options{Routes: routes(app, l)})
	if err != nil {
		return err
	}
	return runEvents(ctx, app, l, func(ctx context.Context) error {
		return httphost.Serve(ctx, app, identity.From(app).Middleware(h), httphost.ServeOptions{})
	})
}

func runEvents(ctx context.Context, app *module.App, l ledger.Ledger, serve func(context.Context) error) error {
	target := os.Getenv("TORQUE_WEBHOOK_URL")
	if err := ledger.ValidateWebhook(target); err != nil {
		return err
	}
	return withRelay(ctx, l, target, func(ctx context.Context, event ledger.Event) error {
		body, err := jsonBody(event)
		if err != nil {
			return err
		}
		_, err = events.Publish(ctx, app, "torque.tasks", string(event.Kind), body)
		return err
	}, serve)
}

func checkDestination(ctx context.Context, app *module.App) error {
	cfg, _ := app.Config["database"].(map[string]any)
	if driver, _ := cfg["driver"].(string); driver != "" && driver != "sqlite" {
		return fmt.Errorf("Torque v2 requires database.driver: sqlite")
	}
	sqlite, _ := cfg["sqlite"].(map[string]any)
	path, _ := sqlite["path"].(string)
	return ledger.GuardDestination(ctx, path)
}

func writeFailure(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "internal"
	message := "request failed"
	switch {
	case errors.Is(err, ledger.ErrInvalid):
		status, code, message = http.StatusBadRequest, "invalid_request", err.Error()
	case errors.Is(err, ledger.ErrNotFound):
		status, code, message = http.StatusNotFound, "not_found", err.Error()
	case errors.Is(err, ledger.ErrConflict):
		status, code, message = http.StatusConflict, "conflict", err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = writeJSON(w, map[string]string{"code": code, "message": message})
}
