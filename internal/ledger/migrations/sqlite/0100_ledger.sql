-- +goose Up
CREATE TABLE ledger_tasks (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body))
);
CREATE INDEX ledger_tasks_status ON ledger_tasks(status, updated_at, id);

CREATE TABLE ledger_claims (
    task_id TEXT PRIMARY KEY REFERENCES ledger_tasks(id),
    token TEXT NOT NULL,
    executor TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE ledger_entries (
    id INTEGER PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES ledger_tasks(id),
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body)),
    created_at INTEGER NOT NULL
);
CREATE INDEX ledger_entries_task ON ledger_entries(task_id, id);

CREATE TABLE ledger_events (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    task_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    local_sent INTEGER NOT NULL DEFAULT 0,
    hub_sent INTEGER NOT NULL DEFAULT 0,
    webhook_sent INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE ledger_legacy (
    source_table TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body)),
    PRIMARY KEY(source_table, ordinal)
);
