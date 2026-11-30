# ADR 0005: PostgreSQL storage adapter

## Status

Accepted for the initial PostgreSQL adapter.

## Context

Redline's core exposes a synchronous storage contract. A PostgreSQL backend must preserve
that contract without introducing database or serialization dependencies into the core.
The revision comparison must remain atomic even when two independent clients attempt the
first write to an empty store.

## Decision

- Implement a separate `redline-storage-postgres` crate using the synchronous
  `postgres` client.
- Keep SQL, native TLS, and JSON serialization dependencies inside the adapter.
- Store metadata-only snapshots as JSONB in a dedicated `redline` schema.
- Track the physical schema version and application identity separately from the logical
  TaintSnapshot schema version.
- Reject unknown application identities, future schema versions, and incompatible table
  layouts rather than attempting automatic repair.
- Validate snapshots before writes and after reads; reject unknown persisted DTO fields.
- Serialize commits with a transaction-scoped advisory lock, then lock an existing row
  with `SELECT ... FOR UPDATE`, compare the expected revision, and upsert in the same
  transaction.
- Use native TLS certificate validation by default. Local test services may explicitly
  disable TLS because they run in an isolated CI network.
- Run the reusable storage conformance suite and PostgreSQL-specific independent-client
  and reconnect tests in CI.

## Consequences

The adapter supports PostgreSQL deployments while preserving the synchronous core API.
The advisory lock serializes writes to this adapter's singleton snapshot, including the
empty-store case. The initial schema version is 1; no migration from unknown legacy
layouts is attempted. Server durability, backups, replication, and availability depend
on PostgreSQL configuration and the operator's infrastructure. Migration-upgrade and
injected transaction-failure tests remain future hardening requirements.
