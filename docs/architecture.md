# Torque v2 architecture

The service uses Substrate's config, health, HTTP host, identity, auth,
database, CLI, MCP, and event-stream modules. The application uses SQLite
and owns the task schema and transaction boundaries. An external issuer
or locally bootstrapped identity can authorize HTTP and MCP calls. Peer
apps remain optional consumers or executors.

## Task record and protocol

`schema_version: 1` identifies the typed v2 task document. A named
`extra` field carries consumer-specific JSON metadata. Status names use
lowercase identifiers and may be defined by consumers. `done` and
`archived` are terminal. An unclaimed task can enter a consumer status
through transition. `review` and the transition to `done` belong to the
review workflow.

Claim creates a two-minute lease, returns a random claim token, and
includes the task and its ordered history. Only the current actor and
token can renew, report progress, submit the result, or release. An
expired claim can be replaced atomically. Progress and result can change
only the pass or fail value for an existing criterion. Result closes
the lease and enters review. An evaluator with an identity distinct
from the executor can move it to `done` if every criterion passes, or to
`needs_changes` for another attempt. Use `message` on progress for
milestone checkpoints. Review decisions and executor reports are stored
as ordered task entries.

The HTTP and MCP scopes are `torque.read`, `torque.write`, and
`torque.review`. The SSE scope is `torque.events`; Substrate also enforces
the transport scope for MCP. In enforced mode the authenticated principal
identifies the executor or evaluator. Give evaluators credentials distinct
from the executor. In auth-off mode, the caller self-reports its actor label
in the `executor` field. The separation check on those labels exercises the
workflow in a local test and provides no authenticated separation.
Stdio under enforce mode requires a token file from `--token-file` or
`mcp.stdio_token_file`. The verified identity and scopes apply to its tools.
Only the HTTP service runs outbound relays; stdio writes use the same
durable outbox for the service to consume.

## Delivery

Each task mutation except lease renewal inserts an outbox row in the
same transaction. The HTTP service fans out independently to its local
Substrate SSE stream, the shared event hub, and one configured webhook.
The shared hub receives status changes in its canonical
`task.state_changed` envelope through the eventbus client. Webhooks and
the local stream also receive progress events that keep the same status. Set `HOLLIS_EVENTS_URL` and
`HOLLIS_AUTH_TOKEN_FILE_TORQUE` to configure it. Configure
`HOLLIS_EVENTS_SPOOL_DIR` for durable quarantine of permanent upstream
rejections. The relay logs a quarantined event ID and rejection code before
advancing. Recover quarantined records from the spool after correcting the
upstream configuration. Without a durable quarantine, a permanently
rejected row remains pending. Set `TORQUE_WEBHOOK_URL` for an HTTP(S) receiver. Receivers
should deduplicate on the event ID supplied in `Idempotency-Key`.
Optional sinks retain a delivery backlog until configured and acknowledged.
Run one service per database to avoid concurrent duplicate dispatch.
The local SSE replay window is in-memory and can report gaps after restart.
Control the outbox file growth at the storage level until retention exists.

## Legacy mapping

Every source table row is kept in `ledger_legacy` with its source table name and
ordinal. Work-oriented rows are also materialized for the v2 API.

| Legacy data | v2 |
| --- | --- |
| Task | Same ID, title, description, status, priority, tags and timestamps |
| Project, epic, sprint, collection, parent plan and phase references | `extra.legacy_*` on the task and full reference records in `ledger_legacy` |
| Task comments, checkpoints, artifacts, runs, plan phases | Typed task-log entries with full legacy records in their bodies |
| Unattached or other grouping rows | Full source records in `ledger_legacy` |
| Old schedules, sessions, settings, enqueue and assignment state | Offline history in `ledger_legacy` |
| Old events | Offline history in `ledger_legacy`; the new outbox begins separately |

The importer leaves previously issued leases in the archive. Establish
new leases on v2 after stopping legacy assignment at cutover.

## MCP client mapping

`torque_task_create`, `torque_task_get`, `torque_task_list`, and
`torque_task_transition` keep their role. Use the v2 OpenAPI schemas for
supported inputs and response fields. Read historical records through
`torque_task_entries`. Executors use `torque_task_claim`,
`torque_task_heartbeat`, `torque_task_progress`, `torque_task_result`,
`torque_task_release` and `torque_task_review`. Clients that previously
launched, enqueued or managed sessions need an external executor. Grouping
is now consumer metadata.
