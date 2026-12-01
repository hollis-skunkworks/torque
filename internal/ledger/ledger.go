package ledger

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hollis-labs/libs/core/store"
	"github.com/hollis-labs/libs/harness/core/adapters/runtimeevents"
)

//go:embed migrations/sqlite/*.sql
var Migrations embed.FS

var (
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("task not found")
	ErrConflict = errors.New("task state conflicts with request")
	taskStatus  = regexp.MustCompile("^[a-z][a-z0-9_:-]{0,63}$")
)

type Criterion struct {
	ID     string `json:"id"`
	Text   string `json:"text"`
	Result string `json:"result,omitempty"`
}

type Task struct {
	ID          string                     `json:"id"`
	Version     int                        `json:"schema_version"`
	Title       string                     `json:"title"`
	Description string                     `json:"description"`
	Status      string                     `json:"status"`
	Priority    int                        `json:"priority"`
	Tags        []string                   `json:"tags,omitempty"`
	Extra       map[string]json.RawMessage `json:"extra,omitempty"`
	DoneWhen    []Criterion                `json:"done_when,omitempty"`
	CreatedAt   time.Time                  `json:"created_at"`
	UpdatedAt   time.Time                  `json:"updated_at"`
}

type Entry struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	Actor     string          `json:"actor"`
	Body      json.RawMessage `json:"body"`
	CreatedAt time.Time       `json:"created_at"`
}

type Claim struct {
	Task      Task      `json:"task"`
	Token     string    `json:"claim_token"`
	ExpiresAt time.Time `json:"expires_at"`
	Entries   []Entry   `json:"entries"`
}

type Input struct {
	ID          string                     `json:"task_id,omitempty"`
	Title       string                     `json:"title,omitempty"`
	Description string                     `json:"description,omitempty"`
	Status      string                     `json:"status,omitempty"`
	Priority    *int                       `json:"priority,omitempty"`
	Tags        []string                   `json:"tags,omitempty"`
	Extra       map[string]json.RawMessage `json:"extra,omitempty"`
	DoneWhen    []Criterion                `json:"done_when,omitempty"`
	Executor    string                     `json:"executor,omitempty"`
	Token       string                     `json:"claim_token,omitempty"`
	Message     string                     `json:"message,omitempty"`
	Results     map[string]string          `json:"results,omitempty"`
	Limit       int                        `json:"limit,omitempty"`
	Offset      int                        `json:"offset,omitempty"`
}

type Ledger struct {
	Store *store.Store
}

const leaseDuration = 2 * time.Minute

func terminal(status string) bool { return status == "done" || status == "archived" }

func readTask(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (Task, error) {
	var raw []byte
	err := db.QueryRowContext(ctx, "SELECT body FROM ledger_tasks WHERE id = ?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	var t Task
	if err == nil {
		err = json.Unmarshal(raw, &t)
	}
	return t, err
}

func writeTask(ctx context.Context, tx store.Tx, task Task) error {
	raw, err := json.Marshal(task)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ledger_tasks (id,status,updated_at,body) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at, body=excluded.body`,
		task.ID, task.Status, task.UpdatedAt.UnixMilli(), string(raw))
	return err
}

func appendEntry(ctx context.Context, tx store.Tx, id, kind, actor string, value any, now time.Time) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ledger_entries(task_id,kind,actor,body,created_at) VALUES (?,?,?,?,?)`,
		id, kind, actor, string(raw), now.UnixMilli())
	return err
}

func emit(ctx context.Context, tx store.Tx, id, kind, from, to string, now time.Time) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO ledger_events(kind,task_id,created_at,event_id,from_status,to_status) VALUES (?,?,?,?,?,?)", "task."+kind, id, now.UnixMilli(), runtimeevents.NewEventID(), from, to)
	return err
}

func (l Ledger) Create(ctx context.Context, in Input) (Task, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return Task{}, fmt.Errorf("%w: title is required", ErrInvalid)
	}
	status := in.Status
	if status == "" {
		status = "todo"
	}
	if !taskStatus.MatchString(status) || terminal(status) {
		return Task{}, fmt.Errorf("%w: invalid initial status", ErrInvalid)
	}
	seen := map[string]bool{}
	for _, criterion := range in.DoneWhen {
		if strings.TrimSpace(criterion.ID) == "" || strings.TrimSpace(criterion.Text) == "" || criterion.Result != "" || seen[criterion.ID] {
			return Task{}, fmt.Errorf("%w: each criterion needs a unique ID and text", ErrInvalid)
		}
		seen[criterion.ID] = true
	}
	priority := 2
	if in.Priority != nil {
		priority = *in.Priority
	}
	now := time.Now().UTC()
	t := Task{ID: uuid.NewString(), Version: 1, Title: title, Description: in.Description, Status: status,
		Priority: priority, Tags: in.Tags, Extra: in.Extra, DoneWhen: in.DoneWhen, CreatedAt: now, UpdatedAt: now}
	err := l.Store.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		if err := writeTask(ctx, tx, t); err != nil {
			return err
		}
		return emit(ctx, tx, t.ID, "created", "", t.Status, now)
	})
	return t, err
}

func (l Ledger) Get(ctx context.Context, id string) (Task, error) {
	return readTask(ctx, l.Store.Reader(), id)
}

func (l Ledger) List(ctx context.Context, in Input) ([]Task, error) {
	limit := in.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 500 || in.Offset < 0 {
		return nil, fmt.Errorf("%w: invalid limit or offset", ErrInvalid)
	}
	rows, err := l.Store.Reader().QueryContext(ctx, `
		SELECT body FROM ledger_tasks WHERE (? = '' OR status = ?) ORDER BY updated_at DESC, id LIMIT ? OFFSET ?`,
		in.Status, in.Status, limit, in.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := []Task{}
	for rows.Next() {
		var raw []byte
		var task Task
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &task); err != nil {
			return nil, err
		}
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

func (l Ledger) Entries(ctx context.Context, id string) ([]Entry, error) {
	if _, err := l.Get(ctx, id); err != nil {
		return nil, err
	}
	return entries(ctx, l.Store.Reader(), id)
}

func entries(ctx context.Context, tx interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) ([]Entry, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id,kind,actor,body,created_at FROM ledger_entries WHERE task_id=? ORDER BY id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Entry{}
	for rows.Next() {
		var entry Entry
		var raw []byte
		var millis int64
		if err := rows.Scan(&entry.ID, &entry.Kind, &entry.Actor, &raw, &millis); err != nil {
			return nil, err
		}
		entry.Body = raw
		entry.CreatedAt = time.UnixMilli(millis).UTC()
		result = append(result, entry)
	}
	return result, rows.Err()
}

func (l Ledger) Claim(ctx context.Context, in Input, actor string) (Claim, error) {
	result := Claim{Token: uuid.NewString()}
	err := l.Store.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		now := time.Now().UTC()
		result.ExpiresAt = now.Add(leaseDuration)
		t, err := readTask(ctx, tx, in.ID)
		if err != nil {
			return err
		}
		if terminal(t.Status) || t.Status == "review" {
			return ErrConflict
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO ledger_claims(task_id,token,executor,expires_at) VALUES(?,?,?,?)
			ON CONFLICT(task_id) DO UPDATE SET token=excluded.token, executor=excluded.executor,expires_at=excluded.expires_at
			WHERE ledger_claims.expires_at <= ?`, t.ID, result.Token, actor, result.ExpiresAt.UnixMilli(), now.UnixMilli())
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrConflict
		}
		result.Entries, err = entries(ctx, tx, t.ID)
		if err != nil {
			return err
		}
		prior := t.Status
		t.Status, t.UpdatedAt = "in_progress", now
		result.Task = t
		if err := writeTask(ctx, tx, t); err != nil {
			return err
		}
		if err := appendEntry(ctx, tx, t.ID, "claim", actor, map[string]string{}, now); err != nil {
			return err
		}
		return emit(ctx, tx, t.ID, "claimed", prior, t.Status, now)
	})
	return result, err
}

func (l Ledger) Mutate(ctx context.Context, in Input, actor, operation string) (Task, error) {
	var t Task
	err := l.Store.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		now := time.Now().UTC()
		var err error
		t, err = readTask(ctx, tx, in.ID)
		if err != nil {
			return err
		}
		prior := t.Status
		switch operation {
		case "review":
			if t.Status != "review" {
				return ErrConflict
			}
			var executor string
			err := tx.QueryRowContext(ctx, "SELECT actor FROM ledger_entries WHERE task_id=? AND kind='result' ORDER BY id DESC LIMIT 1", t.ID).Scan(&executor)
			if err != nil {
				return err
			}
			if actor == executor {
				return fmt.Errorf("%w: evaluator must differ from executor", ErrConflict)
			}
			if in.Status != "done" && in.Status != "needs_changes" {
				return fmt.Errorf("%w: review status must be done or needs_changes", ErrInvalid)
			}
			if in.Status == "done" {
				for _, criterion := range t.DoneWhen {
					if criterion.Result != "pass" {
						return fmt.Errorf("%w: all criteria must pass", ErrConflict)
					}
				}
			}
			t.Status = in.Status
		case "transition":
			if !taskStatus.MatchString(in.Status) || in.Status == "done" || in.Status == "review" {
				return fmt.Errorf("%w: invalid transition status", ErrInvalid)
			}
			var claims int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM ledger_claims WHERE task_id=? AND expires_at>?", t.ID, now.UnixMilli()).Scan(&claims); err != nil {
				return err
			}
			if terminal(t.Status) || t.Status == "review" || claims != 0 {
				return ErrConflict
			}
			t.Status = in.Status
		case "heartbeat", "progress", "result", "release":
			var token, executor string
			var expiry int64
			err := tx.QueryRowContext(ctx, "SELECT token,executor,expires_at FROM ledger_claims WHERE task_id=?", t.ID).Scan(&token, &executor, &expiry)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			if token != in.Token || executor != actor || expiry <= now.UnixMilli() {
				return ErrConflict
			}
			if operation == "heartbeat" {
				_, err := tx.ExecContext(ctx, "UPDATE ledger_claims SET expires_at=? WHERE task_id=?", now.Add(leaseDuration).UnixMilli(), t.ID)
				return err
			}
			if operation == "progress" || operation == "result" {
				for id, result := range in.Results {
					matched := false
					for i := range t.DoneWhen {
						if t.DoneWhen[i].ID == id && (result == "pass" || result == "fail") {
							t.DoneWhen[i].Result, matched = result, true
							break
						}
					}
					if !matched {
						return fmt.Errorf("%w: invalid criterion result %q", ErrInvalid, id)
					}
				}
			}
			if operation == "result" || operation == "release" {
				if _, err := tx.ExecContext(ctx, "DELETE FROM ledger_claims WHERE task_id=?", t.ID); err != nil {
					return err
				}
				t.Status = "todo"
				if operation == "result" {
					t.Status = "review"
				}
			}
		default:
			return ErrInvalid
		}
		if err := appendEntry(ctx, tx, t.ID, operation, actor, struct {
			Message string            `json:"message"`
			Results map[string]string `json:"results,omitempty"`
			Status  string            `json:"status"`
		}{in.Message, in.Results, t.Status}, now); err != nil {
			return err
		}
		t.UpdatedAt = now
		if err := writeTask(ctx, tx, t); err != nil {
			return err
		}
		return emit(ctx, tx, t.ID, operation, prior, t.Status, now)
	})
	return t, err
}
