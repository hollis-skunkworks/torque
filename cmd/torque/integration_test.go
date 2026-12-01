package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hollis-labs/substrate/boot"
	"github.com/hollis-labs/substrate/module"
	"github.com/hollis-labs/substrate/modules/database"
	"github.com/hollis-labs/substrate/modules/httphost"
	"github.com/hollis-labs/substrate/modules/identity"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hollis-labs/torque/internal/ledger"
)

func setup(t *testing.T) (*module.App, ledger.Ledger) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "state.db")
	config, err := json.Marshal(map[string]any{
		"database": map[string]any{"sqlite": map[string]any{"path": db}},
		"auth":     map[string]any{"mode": "off"},
		"identity": map[string]any{"setup": "offline", "key_file": filepath.Join(t.TempDir(), "key")},
	})
	if err != nil {
		t.Fatal(err)
	}
	database.UseMigrationFS(ledger.Migrations, "migrations")
	run, err := boot.StartWith(t.Context(), substrateApp, substrateModules, string(config), boot.Options{
		Before: map[string]boot.Hook{"database": checkDestination},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := run.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return run.App, ledger.Ledger{Store: database.From(run.App)}
}

func TestExecutorLifecycle(t *testing.T) {
	app, l := setup(t)
	if err := registerTools(app, l); err != nil {
		t.Fatal(err)
	}
	h, err := httphost.Handler(app, httphost.Options{Routes: routes(app, l)})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(identity.From(app).Middleware(h))
	defer httpServer.Close()
	client := httpServer.Client()
	call := func(method, path, body string, want int, out any) {
		t.Helper()
		resp, err := makeRequest(client, method, httpServer.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s got %d want %d: %s", method, path, resp.StatusCode, want, raw)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var created ledger.Task
	const tasks = "/api/v1/tasks"
	call("POST", tasks, `{"title":"Port the ledger","status":"ready_for_pickup","done_when":[{"id":"tests","text":"Tests pass"}]}`, 201, &created)
	base := tasks + "/" + created.ID
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for _, name := range []string{"worker-a", "worker-b"} {
		wg.Go(func() {
			resp, err := makeRequest(client, "POST", httpServer.URL+base+"/claim", fmt.Sprintf(`{"executor":%q}`, name))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			statuses <- resp.StatusCode
		})
	}
	wg.Wait()
	close(statuses)
	counts := map[int]int{}
	for status := range statuses {
		counts[status]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatalf("claim statuses: %v", counts)
	}
	// Move the lease clock without sleeping, then exercise the retry path.
	if _, err := l.Store.ExecContext(t.Context(), "UPDATE ledger_claims SET expires_at=0"); err != nil {
		t.Fatal(err)
	}
	var claim ledger.Claim
	call("POST", base+"/claim", `{"executor":"worker"}`, 200, &claim)
	if len(claim.Entries) != 1 || claim.Entries[0].Kind != "claim" {
		t.Fatalf("resume entries: %+v", claim.Entries)
	}
	claimBody := fmt.Sprintf(`{"executor":"worker","claim_token":%q}`, claim.Token)
	call("POST", base+"/heartbeat", claimBody, 200, nil)
	call("POST", base+"/progress", fmt.Sprintf(`{"executor":"other","claim_token":%q}`, claim.Token), 409, nil)
	call("POST", base+"/progress", fmt.Sprintf(`{"executor":"worker","claim_token":%q,"results":{"unknown":"pass"}}`, claim.Token), 400, nil)
	call("POST", base+"/result", fmt.Sprintf(`{"executor":"worker","claim_token":%q,"message":"checks passed","results":{"tests":"pass"}}`, claim.Token), 200, nil)
	call("POST", base+"/review", `{"executor":"worker","status":"done"}`, 409, nil)
	var accepted ledger.Task
	call("POST", base+"/review", `{"executor":"reviewer","status":"done"}`, 200, &accepted)
	if accepted.Status != "done" || accepted.DoneWhen[0].Result != "pass" {
		t.Fatalf("accepted task: %+v", accepted)
	}
	call("POST", base+"/claim", `{"executor":"worker"}`, 409, nil)
	var listed []ledger.Task
	call("GET", tasks+"?status=done", "", 200, &listed)
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("list result: %+v", listed)
	}

	mcpClient := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "torque-test", Version: "1"}, nil)
	mcpSession, err := mcpClient.Connect(t.Context(), &mcpsdk.StreamableClientTransport{Endpoint: httpServer.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mcpSession.Close()
	tools, err := mcpSession.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != len(endpoints) {
		t.Fatalf("tools: got %d want %d", len(tools.Tools), len(endpoints))
	}
	result, err := mcpSession.CallTool(t.Context(), &mcpsdk.CallToolParams{Name: "torque_task_get", Arguments: map[string]any{"task_id": created.ID}})
	if err != nil || result.IsError {
		t.Fatalf("MCP task get: result=%v, error=%v", result, err)
	}
}

func makeRequest(c *http.Client, method, path, body string) (*http.Response, error) {
	req, err := http.NewRequest(method, path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.Do(req)
}

func TestImport(t *testing.T) {
	_, l := setup(t)
	path := filepath.Join(t.TempDir(), "snapshot.db")
	src, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.Exec(`
	CREATE TABLE tasks(id TEXT PRIMARY KEY,title TEXT,status TEXT, description TEXT, priority INTEGER, tags TEXT,project_id TEXT,created_at TEXT,updated_at TEXT);
	INSERT INTO tasks VALUES('CW-1','old','custom_old','details',3,'["keep"]','PRJ-1','2026-10-01 12:00:00','2026-10-01T12:15:00Z');
	CREATE TABLE comments(id INTEGER,entity_type TEXT,entity_id TEXT,author TEXT,content TEXT,created_at TEXT);
	INSERT INTO comments VALUES(10,'task','CW-1','operator','memo','2026-10-01 12:01:00');
	CREATE TABLE projects(id TEXT,data BLOB);
	INSERT INTO projects VALUES('PRJ-1',X'6162');
	CREATE TABLE runs(id INTEGER,task_id TEXT,executor TEXT,started_at TEXT);
	INSERT INTO runs VALUES(19,'CW-1','worker','2026-10-01 12:02:00');
	`)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ledger.GuardDestination(t.Context(), path); err == nil {
		t.Fatal("legacy database accepted as v2 destination")
	}
	counts, err := l.Import(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"tasks", "runs", "projects", "comments"} {
		if counts[table] != 1 {
			t.Fatalf("import counts: %v", counts)
		}
	}
	task, err := l.Get(t.Context(), "CW-1")
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "custom_old" || string(task.Extra["legacy_project_id"]) != `"PRJ-1"` || task.UpdatedAt.IsZero() {
		t.Fatalf("imported task: %+v", task)
	}
	history, err := l.Entries(t.Context(), "CW-1")
	if err != nil || len(history) != 2 || history[0].Actor != "operator" {
		t.Fatalf("imported history: %+v: %v", history, err)
	}
	if _, err := l.Import(t.Context(), path); err == nil {
		t.Fatal("duplicate import accepted")
	}
}
