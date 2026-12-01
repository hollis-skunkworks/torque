package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/libs/core/store"
)

func sqliteReadOnly(path string) (*sql.DB, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	return sql.Open("sqlite", dsn.String())
}

// GuardDestination runs before Substrate has a chance to migrate the file.
func GuardDestination(ctx context.Context, path string) error {
	if path == "" || path == ":memory:" {
		return nil
	}
	if strings.HasPrefix(path, "file:") {
		return errors.New("configure database.sqlite.path as a filesystem path")
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	src, err := sqliteReadOnly(path)
	if err != nil {
		return err
	}
	defer src.Close()
	var legacy int
	if err := src.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='tasks'").Scan(&legacy); err != nil {
		return err
	}
	if legacy != 0 {
		return errors.New("legacy Torque database at destination: select a fresh v2 database path and run migrate-from on an offline snapshot")
	}
	return nil
}

// Import copies every legacy user table row and maps tasks and task history
// into the v2 ledger atomically. The caller supplies an offline SQLite copy.
func (l Ledger) Import(ctx context.Context, path string) (map[string]int, error) {
	src, err := sqliteReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	var integrity string
	if err := src.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return nil, err
	}
	if integrity != "ok" {
		return nil, errors.New("legacy snapshot failed integrity check")
	}
	rows, err := src.QueryContext(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY (name='tasks') DESC,name`)
	if err != nil {
		return nil, err
	}
	tables := []string{}
	foundTasks := false
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, table)
		foundTasks = foundTasks || table == "tasks"
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return nil, err
	}
	if !foundTasks {
		return nil, errors.New("legacy snapshot has no tasks table")
	}
	var counts map[string]int
	err = l.Store.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		counts = map[string]int{}
		var existing int
		if err := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM ledger_tasks)+(SELECT count(*) FROM ledger_legacy)").Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			return errors.New("migration requires an empty v2 database")
		}
		for _, table := range tables {
			n, err := importTable(ctx, src, tx, table)
			if err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
			var saved int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM ledger_legacy WHERE source_table=?", table).Scan(&saved); err != nil {
				return err
			}
			if saved != n {
				return errors.New("snapshot row count mismatch")
			}
			counts[table] = n
		}
		var taskCount int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM ledger_tasks").Scan(&taskCount); err != nil {
			return err
		}
		if taskCount != counts["tasks"] {
			return errors.New("task row count mismatch")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

func importTable(ctx context.Context, src *sql.DB, tx store.Tx, table string) (int, error) {
	rows, err := src.QueryContext(ctx, `SELECT * FROM "`+strings.ReplaceAll(table, `"`, `""`)+`"`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	values := make([]any, len(columns))
	dest := make([]any, len(columns))
	for i := range values {
		dest[i] = &values[i]
	}
	ordinal := 0
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return 0, err
		}
		ordinal++
		obj := make(map[string]any, len(columns))
		for i, column := range columns {
			obj[column] = values[i]
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO ledger_legacy(source_table,ordinal,body) VALUES(?,?,?)", table, ordinal, string(raw)); err != nil {
			return 0, err
		}
		if err := materialize(ctx, tx, table, obj, raw); err != nil {
			return 0, err
		}
	}
	return ordinal, rows.Err()
}

func materialize(ctx context.Context, tx store.Tx, table string, obj map[string]any, raw []byte) error {
	asString := func(k string) string { v, _ := obj[k].(string); return v }
	when := func(k string) time.Time {
		if ts, ok := obj[k].(time.Time); ok {
			return ts.UTC()
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999"} {
			if ts, err := time.Parse(layout, asString(k)); err == nil {
				return ts.UTC()
			}
		}
		return time.Time{}
	}
	switch table {
	case "tasks":
		id := asString("id")
		if id == "" {
			return errors.New("legacy task ID is missing")
		}
		priority, _ := obj["priority"].(int64)
		t := Task{ID: id, Version: 1, Title: asString("title"), Description: asString("description"),
			Status: asString("status"), Priority: int(priority), CreatedAt: when("created_at"), UpdatedAt: when("updated_at"),
			Extra: legacyMetadata(obj)}
		if err := json.Unmarshal([]byte(asString("tags")), &t.Tags); err != nil {
			t.Tags = nil
		}
		return writeTask(ctx, tx, t)
	case "comments", "checkpoints", "artifacts", "runs", "plan_phases":
		id := asString("task_id")
		if table == "plan_phases" {
			id = asString("plan_id")
		}
		if table == "comments" && asString("entity_type") == "task" {
			id = asString("entity_id")
		}
		if id == "" {
			return nil
		}
		if _, err := readTask(ctx, tx, id); err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		t := when("created_at")
		switch table {
		case "runs":
			t = when("started_at")
		case "checkpoints":
			t = when("emitted_at")
		}
		return appendEntry(ctx, tx, id, "legacy."+table, asString("author"), json.RawMessage(raw), t)
	}
	return nil
}

// Keep grouping metadata discoverable. The complete old row, including
// executor settings, is retained in ledger_legacy for offline inspection.
func legacyMetadata(obj map[string]any) map[string]json.RawMessage {
	result := map[string]json.RawMessage{}
	for _, key := range []string{"project_id", "sprint_id", "epic_id", "collection_id", "parent_id", "phase_id", "kind"} {
		if value, ok := obj[key].(string); ok && value != "" {
			s, _ := json.Marshal(value)
			result["legacy_"+key] = s
		}
	}
	return result
}
