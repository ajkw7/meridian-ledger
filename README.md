# Meridian Ledger

Double-entry ledger in Rust backed by SQLite WAL with per-currency zero-sum balancing, atomic multi-currency postings, holds/reversals, idempotency keys, OCC versioning, a SHA-256 audit log, and outbox webhooks.

- `meridian-core` — domain types, invariants, canonical JSON hashing, audit chain, HMAC webhook signing, reconciliation models, `FaultInjector`.
- `meridian-storage` — SQLite WAL (`BEGIN IMMEDIATE`), CAS versions, immutability triggers, idempotency keys, append-only audit log, outbox.
- `meridian-engine` — `WebhookDispatcher`, `Reconciler`, concurrent chaos runner.
- `meridian-server` — `axum` REST API with `Idempotency-Key` support.
- `meridian-cli` — `meridian` CLI (`serve`, `demo`, `reconcile`, `audit-verify`, `chaos`).

```bash
cargo run --offline -p meridian-cli -- demo --db meridian-demo.db
cargo run --offline -p meridian-cli -- chaos --ops 400 --workers 8 --fault-rate 0.15 --seed 42
cargo run --offline -p meridian-cli -- reconcile --db meridian-demo.db --json
cargo run --offline -p meridian-cli -- audit-verify --db meridian-demo.db
cargo run --offline -p meridian-cli -- serve --db meridian.db --bind 127.0.0.1:8080
```
