# Local keys: Torque's own named API keys

A **local key** is a named, revocable bearer credential that *this* Torque
mints for one caller: an app (Tachyon v2), a machine, an agent. It is the
standalone way in. Minting, pairing, verifying and revoking need nothing outside
Torque: no hub token, no parent credential, no online issuer, no Tether,
Registry, Warden or Ops. Use it over the transport the deployment already trusts
(Tailscale; HTTPS where it is exposed).

It is the **Substrate identity contract** (`substrate/modules/identity`), served
by Torque itself, so Ops, Connect, Events and Studio use one client for every provider:

| | |
|---|---|
| Bearer | `Authorization: Bearer key_<secret>` on `/api/v1` and `/mcp` |
| Stored | `auth.HashKey(<secret>)`: sha256-hex of the part after `key_`. The key is never stored |
| Principal | `key:<id>` (id `k_...`), Display = the key's name |
| Lookup | per request, by hash: a revoke is immediate |
| Pairing | `POST /api/identity/pairing-codes` -> one-use `pair_...` -> `POST /api/pair` -> `{key, credential}` |
| Management | `GET\|POST /api/identity/keys`, `DELETE /api/identity/keys/{id}` |

```sh
torque auth-key create tachyon-v2@home-laptop --out ./tachyon-v2.key   # 0600, shown nowhere else
torque auth-key pair-code tachyon-v2@home-laptop                        # a code for POST /api/pair
torque auth-key list
torque auth-key revoke tachyon-v2@home-laptop                           # or the key id, k_...
```

The CLI works on the store file directly, so it is also the recovery path when
no key can reach the API.

## What is stored, what is checked

- `local-keys.json` in the config directory (override: `TORQUE_LOCAL_KEYS_FILE`),
  mode `0600`, replaced atomically under a file lock; it holds each key's id,
  name, scopes, hash, creator, creation, expiry and revocation, and the pending
  pairing codes (as hashes). A store that is group- or world-accessible is refused.
- The verifier stats the file on each request and re-reads it when it changed, so
  a revoke made by the CLI (another process) or the API stops the key on its
  **next request**: no restart, no refresh interval. Deleting the file revokes all
  keys. A file that is present but malformed keeps the last good list and logs an
  error (a bad hand edit must not lock every caller out).
- A revoked, expired or unknown key is a 401. There is no fallback to a broader
  credential.
- Names are labels: two active keys may share one (a rotation overlap). Revoke by
  id then; `torque auth-key revoke <name>` refuses when the name is ambiguous.

## Scopes

Default: the full set, `torque.read`, `torque.write`, `torque.dispatch`,
`torque.admin` (the homelab posture: a trusted connection gets full read/write
and routine admin). Narrow with `--scopes` or the `scopes` field, for example
`torque.read,torque.write` for a caller that only records work (Ops
`session_close` comments). Scopes map as for other bearers (`scopeTable`). A
caller can mint, or make a pairing code for, only scopes it holds itself.

## Pairing (one-use)

`POST /api/identity/pairing-codes` `{name, scopes?, audiences?, ttl_hours?, ttl_minutes?}`
(needs `torque.admin`) returns `{code, expires_at}`; the code lives 10 minutes by
default, at most 24 hours, and `ttl_hours` is the lifetime of the key it will mint.
`POST /api/pair` `{code}` is public (the code is the credential) and returns
`201 {key, credential}`. A code works once, also across processes and under
concurrent attempts (spent under the file lock); expired, used and unknown codes
are the same 401. Failures are rate limited per address (5 per minute, then 429
with Retry-After). Behind a loopback proxy such as Caddy the address is the last
`X-Forwarded-For` entry the proxy appended; from any other peer headers are ignored.

## Who did it

- Durable state events (`task.transitioned`, ...) carry `actor.urn` =
  `msg://service/key/<id>` on `/api/v1/events` (the stable id, not the name).
- Every state-changing request a key makes, and every pairing, is appended to
  `local-keys-audit.jsonl` next to the store: time, key id and name, `key:<id>`,
  method, path, status. Reads are not logged per request (the admission log
  samples them). The audit log is not rotated yet.

## Running with local keys only

```sh
HOLLIS_AUTH_TORQUE=enforce torque serve --addr 127.0.0.1:8990   # no TORQUE_API_TOKEN
```

Under `enforce` with no static token and no `auth.yaml` issuer, only local keys
(and any configured JWT issuer) get in. Without `enforce`, the legacy token rules
still decide admission for everyone else; a verified local key is admitted by its
scopes either way. `/api/identity/*` checks `torque.admin` itself in every mode.

## Rotation

`POST /api/identity/keys/{id}/rotate` `{overlap_minutes}` (or `torque auth-key rotate <id> --overlap 10m --out FILE`)
returns `201 {key, credential, replaced}`: a successor with the same name, scopes and creator (a caller
must hold the key's scopes to rotate it, so rotation never widens anyone). The old key keeps working for the overlap
(0 = until revoked, at most 366 days), so the caller switches without a gap. A revoked, expired or already
rotated key is `409`.

Not here yet: a browser pairing page and `last_used_at`.

The proof is `scripts/local-keys-proof.sh <torque-binary> <evidence-dir>`: a
disposable Torque in a clean environment (no tokens, own HOME/XDG): mint, pair,
deny, read, rename, transition, restore, re-read, attribution, restart, revoke,
headless provisioning.
