package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	libauth "github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/torque/internal/ledger"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Re-enter the app's command-line entry point in a real subprocess so the
// test covers Substrate boot, stdio handshake, credentials and tool scopes.
func TestTorqueMCPProcess(t *testing.T) {
	if os.Getenv("TORQUE_TEST_MCP_PROCESS") != "1" {
		return
	}
	i := slices.Index(os.Args, "--")
	if i == -1 {
		os.Exit(2)
	}
	if err := execute(context.Background(), os.Args[i+1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestEnforcedStdio(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	config := filepath.Join(dir, "config.json")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var keys []map[string]any
	for _, key := range []struct {
		file, actor string
		scopes      []string
	}{
		{"worker", "worker", []string{"torque.mcp", "torque.write"}},
		{"worker-review", "worker", []string{"torque.mcp", "torque.review"}},
		{"evaluator", "evaluator", []string{"torque.mcp", "torque.review"}},
		{"no-transport", "external", []string{"torque.read"}},
	} {
		token := "test-token-" + key.file
		keys = append(keys, map[string]any{"id": key.actor, "hash": libauth.HashKey(token), "scopes": key.scopes})
		write(filepath.Join(dir, key.file), []byte(token))
	}
	write(filepath.Join(dir, "invalid"), []byte("test-token-invalid"))
	cfg, err := json.Marshal(map[string]any{
		"auth":     map[string]any{"mode": "enforce", "api_keys": keys},
		"identity": map[string]any{"key_file": filepath.Join(dir, "key")},
		"database": map[string]any{"sqlite": map[string]any{"path": filepath.Join(dir, "state.db")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(config, cfg)
	command := func(token string) *exec.Cmd {
		args := []string{"-test.run=^TestTorqueMCPProcess$", "--", "mcp"}
		if token != "" {
			args = append(args, "--token-file", filepath.Join(dir, token))
		}
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "TORQUE_TEST_MCP_PROCESS=1", "SUBSTRATE_CONFIG="+config, "GORACE=atexit_sleep_ms=0")
		return cmd
	}
	for token, reason := range map[string]string{"": "needs a token", "invalid": "was not accepted", "no-transport": "lacks the scope"} {
		out, err := command(token).CombinedOutput()
		if err == nil || !strings.Contains(string(out), reason) {
			t.Fatalf("token case %q: expected %q, got %v: %s", token, reason, err, out)
		}
	}

	connect := func(token string) *mcpsdk.ClientSession {
		t.Helper()
		client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "auth-test", Version: "1"}, nil)
		session, err := client.Connect(ctx, &mcpsdk.CommandTransport{Command: command(token)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session
	}
	call := func(session *mcpsdk.ClientSession, tool string, args map[string]any, failure string, out any) {
		t.Helper()
		got, err := session.CallTool(ctx, &mcpsdk.CallToolParams{Name: "torque_task_" + tool, Arguments: args})
		if failure != "" {
			message := ""
			if err != nil {
				message = err.Error()
			}
			if got != nil && got.IsError && len(got.Content) > 0 {
				if text, ok := got.Content[0].(*mcpsdk.TextContent); ok {
					message = text.Text
				}
			}
			if !strings.Contains(message, failure) {
				t.Fatalf("%s: wanted %q, got %q", tool, failure, message)
			}
			return
		}
		if err != nil || got.IsError {
			t.Fatalf("%s: %v, %v", tool, got, err)
		}
		if out != nil {
			raw, err := json.Marshal(got.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	worker := connect("worker")
	var task ledger.Task
	call(worker, "create", map[string]any{"title": "verify scoped review"}, "", &task)
	var claim ledger.Claim
	call(worker, "claim", map[string]any{"task_id": task.ID, "executor": "invented-worker"}, "", &claim)
	call(worker, "result", map[string]any{"task_id": task.ID, "claim_token": claim.Token}, "", nil)
	review := map[string]any{"task_id": task.ID, "status": "done", "executor": "invented-evaluator"}
	call(worker, "review", review, "torque.review", nil)
	call(connect("worker-review"), "review", review, "evaluator must differ", nil)
	call(connect("evaluator"), "review", review, "", &task)
	if task.Status != "done" {
		t.Fatalf("expected done, got %q", task.Status)
	}
}
