# Storage design

## Current status

The core now defines a versioned, metadata-only taint snapshot and a storage adapter
contract. No persistent backend is implemented yet. SQLite and PostgreSQL remain
planned adapters.

## Contract

The core exposes:

- `TaintSnapshot`: complete records and provenance edges, with an explicit schema version.
- `TaintRegistry::snapshot()`: deterministic export; records are sorted by stable ID and
  provenance edges retain insertion order.
- `TaintRegistry::from_snapshot()`: restore only after structural validation.
- `TaintStorage`: adapter interface for loading and atomically committing snapshots.
- `StoredTaintSnapshot`: committed snapshot plus a monotonically increasing revision.

Revision zero represents an empty store. The first successful commit advances it to one.
Every subsequent commit must compare the caller's expected revision and atomically advance
it. A revision conflict must not modify the stored snapshot. The comparison and write must
occur in the same backend transaction so separate adapter instances cannot overwrite one
another silently.

Adapters must validate snapshots before writing. Validation rejects unsupported snapshot
versions, duplicate IDs, missing graph references, duplicate parents or children, invalid
transformation/status combinations, and cyclic provenance graphs.

Validation rejects unsupported snapshot versions, duplicate IDs, missing graph references, duplicate parents or children, invalid transformation/status combinations, cyclic lineage, and any child record whose classification or trust is weaker than its parent-derived value.

See [ADR 0002](adr/0002-versioned-taint-storage.md) for the architectural decision.

## Persisted data

The default persisted record set is limited to:

- taint records: stable IDs, classification, trust, source identifier, owner agent,
  timestamp, and labels
- provenance edges: parent/child IDs, transformation, agent, timestamp, and status

Raw payloads, credentials, secrets, and complete file contents are excluded from this
contract. A source identifier must not itself contain a raw secret or sensitive payload.

## Adapter isolation

- SQLite uses a dedicated Redline table namespace.
- PostgreSQL uses a dedicated schema where practical.
- Adapters must not modify customer business tables.
- Use least-privilege credentials.
- Migrations are versioned and reversible where feasible.
- Define ordering, retry, crash-recovery, retention, and deletion semantics.

## Critical path

The storage trait is synchronous and does not perform I/O itself. Integrations must keep
storage operations outside the security decision critical path or execute them through a
bounded asynchronous worker. A storage outage must never silently turn BLOCK or REVIEW
into ALLOW. Persistence failure must be surfaced separately from the security decision.
