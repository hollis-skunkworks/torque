package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	gmcp "github.com/hollis-labs/libs/mcp/plugin-mcp/go-mcp/server"
	libauth "github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/substrate/module"
	"github.com/hollis-labs/substrate/modules/auth"
	"github.com/hollis-labs/substrate/modules/mcp"

	"github.com/hollis-labs/torque/internal/ledger"
)

//go:embed openapi.json
var openAPI []byte

type endpoint struct {
	method, path, name, operation, description string
	read                                       bool
	required                                   []string
}

var endpoints = []endpoint{
	{"POST", "/api/v1/tasks", "torque_task_create", "create", "Create a task and fix its done-when criteria", false, []string{"title"}},
	{"GET", "/api/v1/tasks", "torque_task_list", "list", "List tasks, optionally filtered by status", true, nil},
	{"GET", "/api/v1/tasks/{id}", "torque_task_get", "get", "Get a task", true, []string{"task_id"}},
	{"GET", "/api/v1/tasks/{id}/entries", "torque_task_entries", "entries", "Read the append-only task log", true, []string{"task_id"}},
	{"POST", "/api/v1/tasks/{id}/transition", "torque_task_transition", "transition", "Move an unclaimed task to an operator-defined status", false, []string{"task_id", "status"}},
	{"POST", "/api/v1/tasks/{id}/claim", "torque_task_claim", "claim", "Claim an available task and read its prior activity", false, []string{"task_id"}},
	{"POST", "/api/v1/tasks/{id}/heartbeat", "torque_task_heartbeat", "heartbeat", "Renew a claim", false, []string{"task_id", "claim_token"}},
	{"POST", "/api/v1/tasks/{id}/progress", "torque_task_progress", "progress", "Append a progress entry and record criterion results", false, []string{"task_id", "claim_token"}},
	{"POST", "/api/v1/tasks/{id}/result", "torque_task_result", "result", "Submit a result and release the task for independent review", false, []string{"task_id", "claim_token"}},
	{"POST", "/api/v1/tasks/{id}/release", "torque_task_release", "release", "Release a task for another executor", false, []string{"task_id", "claim_token"}},
	{"POST", "/api/v1/tasks/{id}/review", "torque_task_review", "review", "Accept a result or send it back for changes", false, []string{"task_id", "status"}},
}

func (e endpoint) scope() string {
	if e.read {
		return "torque.read"
	}
	if e.operation == "review" {
		return "torque.review"
	}
	return "torque.write"
}

func (e endpoint) call(ctx context.Context, l ledger.Ledger, in ledger.Input) (any, error) {
	switch e.operation {
	case "create":
		return l.Create(ctx, in)
	case "list":
		return l.List(ctx, in)
	case "get":
		return l.Get(ctx, in.ID)
	case "entries":
		return l.Entries(ctx, in.ID)
	}
	actor := strings.TrimSpace(in.Executor)
	if principal, ok := libauth.FromContext(ctx); ok && principal.Verified && principal.ID != "" {
		actor = principal.ID
	}
	if actor == "" {
		return nil, fmt.Errorf("%w: executor is required in local mode", ledger.ErrInvalid)
	}
	if e.operation == "claim" {
		return l.Claim(ctx, in, actor)
	}
	return l.Mutate(ctx, in, actor, e.operation)
}

func routes(app *module.App, l ledger.Ledger) *http.ServeMux {
	mux := http.NewServeMux()
	for _, e := range endpoints {
		auth.ScopeTable(app).Route(e.method, e.path, e.scope())
		mux.HandleFunc(e.method+" "+e.path, func(w http.ResponseWriter, r *http.Request) {
			var in ledger.Input
			if err := parseRequest(w, r, &in); err != nil {
				writeFailure(w, err)
				return
			}
			out, err := e.call(r.Context(), l, in)
			if err != nil {
				writeFailure(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if e.operation == "create" {
				w.WriteHeader(http.StatusCreated)
			}
			_ = writeJSON(w, out)
		})
	}
	auth.ScopeTable(app).Route("GET", "/api/v1/openapi.json", "torque.read")
	mux.HandleFunc("GET /api/v1/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAPI)
	})
	return mux
}

func parseRequest(w http.ResponseWriter, r *http.Request, in *ledger.Input) error {
	if r.Method == http.MethodPost {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(in); err != nil && err != io.EOF {
			return fmt.Errorf("%w: %v", ledger.ErrInvalid, err)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return fmt.Errorf("%w: expected a single JSON object", ledger.ErrInvalid)
		}
	}
	if id := r.PathValue("id"); id != "" {
		in.ID = id
	}
	if r.Method == http.MethodGet {
		in.Status = r.URL.Query().Get("status")
		for key, dest := range map[string]*int{"limit": &in.Limit, "offset": &in.Offset} {
			if raw := r.URL.Query().Get(key); raw != "" {
				value, err := strconv.Atoi(raw)
				if err != nil {
					return fmt.Errorf("%w: %s must be an integer", ledger.ErrInvalid, key)
				}
				*dest = value
			}
		}
	}
	return nil
}

func writeJSON(w io.Writer, value any) error { return json.NewEncoder(w).Encode(value) }
func jsonBody(value any) ([]byte, error)     { return json.Marshal(value) }

func registerTools(app *module.App, l ledger.Ledger) error {
	for _, e := range endpoints {
		schema, err := toolSchema(e.operation)
		if err != nil {
			return err
		}
		behavior := gmcp.Writes()
		if e.read {
			behavior = gmcp.Reads("reads the current work ledger")
		}
		mcp.Server(app).RegisterChecked(gmcp.Tool{
			Name: e.name, Description: e.description, InputSchema: schema,
			Handler: func(ctx context.Context, args map[string]any) (any, error) {
				if err := mcp.Authorize(ctx, app, e.name); err != nil {
					return nil, err
				}
				raw, err := json.Marshal(args)
				if err != nil {
					return nil, err
				}
				var in ledger.Input
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, fmt.Errorf("%w: %v", ledger.ErrInvalid, err)
				}
				return e.call(ctx, l, in)
			},
		}, behavior)
		auth.ScopeTable(app).Tool(e.name, e.scope())
	}
	return nil
}

func toolSchema(operation string) (map[string]any, error) {
	var spec struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPI, &spec); err != nil {
		return nil, err
	}
	var schema map[string]any
	if err := json.Unmarshal(spec.Components.Schemas[operation+"Input"], &schema); err != nil {
		return nil, err
	}
	return schema, nil
}
