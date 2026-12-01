# Torque v2

Torque is a Substrate service that stores work and accepts reports from
external executors. See [README.md](README.md), [architecture](docs/architecture.md),
and the [cutover runbook](docs/cutover.md).

- `cmd/torque/substrate.yaml` selects the Substrate modules. Regenerate the
  wiring with `go run github.com/hollis-labs/substrate/cmd/substrate generate -f cmd/torque/substrate.yaml`.
- `internal/ledger` owns the typed task document, claim protocol, event outbox
  and SQLite snapshot import. Use a Substrate store write transaction for
  changes spanning multiple tables, and close read cursors before writing.
- `cmd/torque/openapi.json` documents HTTP and supplies the MCP input schemas.
  Change it with the HTTP and tool dispatch in `cmd/torque/api.go`.
- Run `make lint`, `make test`, and `make build` on an isolated checkout.
- Development and rehearsal use a disposable database. The legacy service lives
  on `main` until Cerberus manages cutover.
