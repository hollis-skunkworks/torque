# Security policy

Send vulnerability reports privately through GitHub's repository security
flow or a maintainer's published contact. Include the affected commit,
surface, conditions and impact. Keep credentials and database contents
out of public issues.

For shared use, configure Substrate auth in enforce mode and bind behind
a TLS endpoint. Grant distinct read, write, and review scopes to the
clients that need them. Configure identity bootstrap offline or use an
external issuer. The loopback auth-off defaults are for local development.
Local MCP stdio trusts the invoking user with access to the configuration
and database, and can use the supplied actor name for offline work.

A migration snapshot and its v2 database contain historical data,
including legacy settings and task records. Restrict filesystem access
to both. Keep signing keys and event-hub credentials in protected files.
See [the cutover runbook](docs/cutover.md).
