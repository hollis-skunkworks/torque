# Contributing to Torque v2

Start from the `v2` branch and use a topic branch. Read [AGENTS.md](AGENTS.md)
for the app layout and [architecture](docs/architecture.md) for the contract.

Run `make lint test build` before opening a PR. Include the commands and
results in the PR, any changed client contract, and migration evidence if
the change touches storage. Add future schema changes as a numbered
migration. Rehearse those changes on an offline SQLite database.
