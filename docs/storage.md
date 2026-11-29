# Storage design

## Current status

No persistent storage adapter is implemented yet. SQLite and PostgreSQL are target
adapters, not current capabilities.

## Intended abstraction

A customer-provided `RedlineStorage` interface should expose explicit capabilities:

- transactional writes
- durable writes
- batching
- versioned records
- retention and deletion

The engine must not assume that a custom adapter supports transactions or durable
writes unless the adapter declares and passes conformance tests.

## Data model

The default persisted record set should be limited to:

- security decisions and reason codes
- event metadata needed for audit
- taint and provenance metadata
- policy identifiers and versions

Raw payloads, credentials, secrets, and complete file contents are excluded by default.

## Adapter isolation

- SQLite uses a dedicated Redline table namespace.
- PostgreSQL uses a dedicated schema where practical.
- Adapters must not modify customer business tables.
- Use least-privilege credentials.
- Migrations are versioned and reversible where feasible.
- Define deduplication, ordering, retry, partial-failure, and crash-recovery semantics.

## Critical path

Policy decisions must not wait for a synchronous database write. Persistence should be
queued and bounded, with explicit durability modes and observable queue saturation.
A storage outage must not silently turn BLOCK or REVIEW into ALLOW.
