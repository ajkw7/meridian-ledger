# Meridian Ledger

Double-entry ledger in Rust backed by SQLite WAL with per-currency zero-sum balancing, atomic multi-currency postings, holds/reversals, idempotency keys, OCC versioning, a SHA-256 audit log, and outbox webhooks.

## Quick start

```bash
cargo run --offline -p meridian-cli -- demo --db meridian-demo.db  # add --force to replace an existing file
cargo run --offline -p meridian-cli -- chaos --ops 400 --workers 8 --fault-rate 0.15 --seed 42
cargo run --offline -p meridian-cli -- reconcile --db meridian-demo.db --json
cargo run --offline -p meridian-cli -- audit-verify --db meridian-demo.db
cargo run --offline -p meridian-cli -- serve --db meridian.db --bind 127.0.0.1:8080
```

## Access

The server only serves loopback without authentication. Set `MERIDIAN_AUTH_TOKEN` to require `Authorization: Bearer <token>` on every `/v1` route; `serve` refuses a non-loopback `--bind` without it. Webhook secrets are write-only: no response returns them. Webhooks to loopback, private or link-local addresses are refused unless `serve` runs with `--allow-internal-webhooks`, and redirects are never followed.

## API

Every request that posts takes an idempotency key. Retrying `reverse`, `capture` or `void` with the same key and different `expected_versions` is safe: if the first attempt went through, its original result is returned and nothing is posted again; if it did not, the new versions are checked. Changing anything else under the same key returns 409.

- A hold (`"pending": true` on `POST /v1/entries`) may carry `expires_at`, an RFC 3339 time in the future; without it the hold stays open until captured or voided. From `expires_at` on, capturing it returns 409 `hold_expired`. `serve` releases the funds within `--hold-expiry-interval-ms` (default 500) or, if it was not running, when it next starts; until then they stay reserved and the hold is still listed. The hold becomes `voided` with `void_reason` `expired`, and webhooks receive `hold.expired` instead of `hold.voided`, so endpoints registered for specific event types must add it. The expiry cannot be changed later. When embedding the crates without `serve`, run `HoldExpirer`.
- `GET /v1/holds` lists open holds, oldest first. A voided hold carries its `void_reason`.
- `POST /v1/webhooks/{id}/disable` stops a webhook and `/enable` resumes it. Events that happen while it is disabled are never sent to it; deliveries queued before that wait until it is enabled.
- Lists return everything by default. `?limit=N` (1-1000) returns one page, and the `X-Next-Cursor` response header, present while more items follow, is the `after` value for the next page.

## Database upgrades

Opening a database with an older schema upgrades it in place, in one transaction; back up the file first if you may need to go back. The version is kept in SQLite's `user_version`, and a file from a newer build is refused.

## PostgreSQL

Build with `--features postgres`. `serve` and `demo` use SQLite only; `reconcile`, `audit-verify` and `cdc` can read a ledger that a program using `meridian-storage` keeps in PostgreSQL. They take `--database-url` or `MERIDIAN_DATABASE_URL`.

- `meridian migrate` creates the ledger tables, or upgrades those of an older version in one transaction. No other command changes the tables.
- `meridian cdc` prints changes from the outbox and the audit log as NDJSON. It needs `wal_level=logical`, and creates its publication and replication slot itself.

## Layout

- `meridian-core` — domain types, invariants, canonical JSON hashing, audit chain, HMAC webhook signing, reconciliation models, `FaultInjector`.
- `meridian-storage` — SQLite WAL (`BEGIN IMMEDIATE`), CAS versions, immutability triggers, idempotency keys, append-only audit log, outbox.
- `meridian-engine` — `WebhookDispatcher`, `HoldExpirer`, `Reconciler`, concurrent chaos runner.
- `meridian-server` — `axum` REST API with `Idempotency-Key` support.
- `meridian-cli` — `meridian` CLI (`serve`, `demo`, `reconcile`, `audit-verify`, `chaos`; `migrate` and `cdc` with the feature `postgres`).

## Testing

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
