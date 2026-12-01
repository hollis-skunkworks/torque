# Torque v2 cutover

This runbook is for Cerberus. Rehearse on an operator-provided offline
snapshot. Ask Chrispian to review the data migration plan before a live
run.

## Rehearsal

1. Build and test the reviewed v2 commit. Use a separate working directory,
   data directory, listener, and identity signing key.
2. Obtain an authorized legacy SQLite snapshot created with `VACUUM INTO`
   or another SQLite-consistent backup. Keep it outside both runtime
   directories and give it restrictive access. Use that snapshot for rehearsal.
3. Set `SUBSTRATE_CONFIG` with an absolute, fresh `database.sqlite.path`,
   separate `identity.key_file`, and an unused loopback `httphost.addr`.
   Run `torque migrate-from SNAPSHOT`. The command checks source integrity,
   imports in one transaction, and prints the count of copied rows for every
   user table. Retain that count report with the rehearsal evidence.
4. Independently compare source table counts with the import report. Run
   `PRAGMA integrity_check` and `PRAGMA foreign_key_check` against the destination.
   Check representative task IDs, grouping metadata, and ordered comment,
   checkpoint, artifact and run entries via the v2 API. Verify that each
   source table appears in the count report, including empty tables.
5. Bootstrap identity offline or configure the desired external issuer.
   Exercise the demo executor, MCP discovery and get, webhook/hub receipt,
   and SSE on disposable endpoints. Keep outbound configuration isolated
   from production during rehearsal.
6. Practice rollback by stopping the throwaway service and restoring the
   source snapshot into a separate legacy instance. Record any schema, caller
   or count mismatch before requesting cutover.

## Callers to inventory and switch

Verify actual callers and credentials before scheduling cutover. Start with
the shared MCP gateway and every agent receiving `torque_*` tools, Tether and
agent-system launch definitions, Exo and other task executors, Surface and
Ops task readers, Tachyon portfolio automation, Tesseract sync consumers,
Cerberus health checks, CLI and scripts, and shared event-hub consumers.

Update each using the v2 API and tool mapping. Scheduling, legacy GUI, and
legacy Tesseract sync functions need a separate owner before retiring v1.
Check external executors against the new lease and result protocol.

## Promotion and rollback

Pause legacy writes and let existing runs finish or account for every
in-flight assignment. Take and verify a fresh SQLite snapshot, import to
an empty v2 database, and repeat the rehearsal checks. Start v2 in
parallel and switch callers in a controlled window. Keep v1 and its
database in standby. Keep its credentials, configuration and routes
available to restore.

For rollback, stop new v2 writes, move routes and registrations back to v1,
then resume v1. Preserve v2 data and inventory work recorded after the
switch. A one-way import cannot replay those writes automatically. Reconcile
them with the owner before discarding any state.
