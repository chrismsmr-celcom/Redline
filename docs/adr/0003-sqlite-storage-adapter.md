# ADR 0003: SQLite taint snapshot adapter

## Status

Accepted.

## Context

P3 introduced a versioned, metadata-only snapshot and a storage contract without
coupling redline-core to persistence or serialization. P4 needs a concrete durable
implementation that can recover state after process restart and enforce revision
compare-and-swap across independent connections.

## Decision

Implement SQLite in a separate redline-storage-sqlite crate.

- Keep rusqlite, serde, and serde_json out of redline-core.
- Store one complete snapshot and revision in a dedicated Redline table.
- Validate snapshots before writing and after reading.
- Perform revision comparison and replacement in one IMMEDIATE transaction.
- Use WAL mode, FULL synchronous commits, and a bounded busy timeout.
- Keep persistence caller-driven and outside the policy decision critical path.

## Consequences

The first backend supports local durable storage and deterministic revision conflicts.
The adapter-private JSON representation is not a public wire contract. PostgreSQL,
retention/deletion policy, schema migration tooling, and asynchronous persistence
workers remain separate future work.
