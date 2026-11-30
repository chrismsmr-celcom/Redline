# Storage design

## Current status

The core defines a versioned, metadata-only taint snapshot and the storage adapter
contract. The separate redline-storage-sqlite crate implements the first durable backend.
PostgreSQL remains a planned adapter.

## Contract

The core exposes:

- TaintSnapshot: complete records and provenance edges, with an explicit schema version.
- TaintRegistry::snapshot(): deterministic export; records are sorted by stable ID and
  provenance edges retain insertion order.
- TaintRegistry::from_snapshot(): restore only after structural validation.
- TaintStorage: adapter interface for loading and atomically committing snapshots.
- StoredTaintSnapshot: committed snapshot plus a monotonically increasing revision.

Revision zero represents an empty store. The first successful commit advances it to one.
Every subsequent commit compares the caller's expected revision and advances it atomically.
A revision conflict must not modify the stored snapshot. The comparison and write must
occur in the same backend transaction so separate adapter instances cannot overwrite one
another silently.

Adapters validate snapshots before writing. Validation rejects unsupported snapshot
versions, duplicate IDs, missing graph references, duplicate parents or children, invalid
transformation/status combinations, cyclic lineage, and any child record whose
classification or trust is weaker than its parent-derived value.

See ADR 0002 (adr/0002-versioned-taint-storage.md) for the storage contract decision and
ADR 0003 (adr/0003-sqlite-storage-adapter.md) for the first backend.

## Persisted data

The default persisted record set is limited to:

- taint records: stable IDs, classification, trust, source identifier, owner agent,
  timestamp, and labels
- provenance edges: parent/child IDs, transformation, agent, timestamp, and status

Raw payloads, credentials, secrets, and complete file contents are excluded from this
contract. A source identifier must not itself contain a raw secret or sensitive payload.

## SQLite implementation

The redline-storage-sqlite crate owns rusqlite, serde, and serde_json dependencies. The
core crate has no database or serialization dependencies.

- Uses a dedicated redline_taint_snapshot table.
- Uses SQLite WAL mode and FULL synchronous commits.
- Uses an IMMEDIATE transaction so revision comparison and replacement are serialized.
- Stores one complete JSON snapshot and its monotonically increasing revision.
- Validates snapshots before serialization and again after loading.
- Uses a five-second SQLite busy timeout.
- Does not write to the agent decision path; callers control when persistence runs.

The JSON representation is an adapter-private storage format. The snapshot schema version
is validated by redline-core. Future incompatible format changes require an explicit
adapter migration strategy; unknown or malformed stored data returns an error.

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
