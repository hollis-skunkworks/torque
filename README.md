# Torque v2

Torque is a headless work ledger on Substrate. Operators record tasks with
fixed done-when criteria. External executors claim tasks, renew their leases,
and report results. A separate evaluator accepts completed work or sends it
back for another attempt.

```sh
make lint test build
bin/torque serve
```

The default database is `torque-v2.db` in the working directory. Read
`bin/torque config` for the framework defaults. Use a `SUBSTRATE_CONFIG` YAML
overlay for a separate data path and listener. Auth defaults to off for local
testing. Set `auth.mode: enforce` for shared use and bootstrap Substrate
identity offline with the `identity` CLI or configure an external JWKS issuer.

## Interfaces

- HTTP requests use `/api/v1/tasks`; the service exposes its
  [OpenAPI document](cmd/torque/openapi.json) at `/api/v1/openapi.json`.
- MCP is served through HTTP at `/mcp` or stdio via `bin/torque mcp`. Use
  `mcp --token-file FILE` with enforced auth.
- A Substrate SSE observer can subscribe at `/api/events?topic=torque.tasks`.
  The shared event hub and webhook targets are independently optional.
- The [sample executor](examples/executor.py) exercises the HTTP protocol against
  a throwaway instance.
- [Architecture](docs/architecture.md) describes lease ownership, scopes,
  status and the migration mapping. Use the [cutover runbook](docs/cutover.md)
  to plan a parallel rehearsal and rollout.
