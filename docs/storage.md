# Storage design

## Current status

The core defines a versioned, metadata-only taint snapshot and the storage adapter
contract. The separate redline-storage-sqlite crate implements the first durable backend.
The `redline-storage-postgres` crate now implements the same contract using a dedicated `redline` schema.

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

## Adapter conformance suite

The workspace includes the reusable `redline-storage-test-suite` crate. Adapter crates
can invoke its backend-independent checks from integration tests by providing a factory
for a fresh, empty `TaintStorage` implementation.

The shared suite verifies:
- empty stores return no snapshot
- the first and subsequent commits advance revisions monotonically
- committed snapshots round-trip without changing metadata or provenance
- stale expected revisions return a conflict and preserve the latest committed state
- invalid snapshot versions are rejected without changing committed state

Backend-specific guarantees are tested separately by each adapter. SQLite covers file
reopen, independent-connection conflicts, migration behavior, integrity checks,
transaction rollback, and process-crash recovery. PostgreSQL runs the shared suite and
adds independent-connection revision checks and reconnect recovery. Further PostgreSQL
coverage for migration upgrades and injected transaction failures remains required before
making stronger operational durability claims.

See ADR 0002 (adr/0002-versioned-taint-storage.md) for the storage contract decision,
ADR 0003 (adr/0003-sqlite-storage-adapter.md) for the first backend, and ADR 0004
(adr/0004-sqlite-hardening.md) for migration and integrity policy.

## PostgreSQL implementation

The `redline-storage-postgres` crate owns the synchronous `postgres` client, native TLS,
Serde, and JSON dependencies. It does not add database dependencies to `redline-core`.

- Uses a dedicated `redline` schema with `metadata` and `taint_snapshot` tables.
- Stores a single JSONB snapshot and a monotonically increasing BIGINT revision.
- Uses a transaction-scoped PostgreSQL advisory lock before reading the current revision;
  this also serializes first commits when no snapshot row exists to lock.
- Locks an existing snapshot row with `SELECT ... FOR UPDATE` and compares the expected
  revision in the same transaction as the upsert.
- Validates snapshots before writing and after loading; persisted DTOs reject unknown fields.
- Tracks a separate physical schema version and application identity, and rejects newer
  versions, unknown identities, and incompatible table layouts.
- Uses native TLS certificate validation by default. Connection policy and server-side
  durability settings remain deployment responsibilities.

The initial PostgreSQL schema version is 1. No automatic migration from an unknown or
older layout is attempted; the adapter fails rather than guessing or rewriting data.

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
- Enables foreign-key enforcement and disables trusted schema objects.
- Uses an IMMEDIATE transaction so revision comparison and replacement are serialized.
- Stores one complete JSON snapshot and its monotonically increasing revision.
- Validates snapshots before serialization and again after loading.
- Rejects unknown JSON object fields in the adapter's persisted representation.
- Uses a five-second SQLite busy timeout.
- Uses SQLite application_id to reject databases identified as belonging to another
  application.
- Uses user_version for transactional database schema migrations.
- Migrates the existing version-zero snapshot table in place without rewriting payloads.
- Rejects newer schema versions and incompatible table layouts instead of guessing.
- Runs PRAGMA quick_check(1) when opening a database and exposes verify_integrity() for
  explicit checks.

The database schema version is distinct from the TaintSnapshot schema version. Database
migrations change SQLite's physical layout; snapshot validation governs the logical
taint/provenance contract. A migration must preserve existing committed data or fail
without marking itself complete.

The JSON representation is an adapter-private storage format. Unknown or malformed
stored data returns an error. No automatic destructive repair is attempted.

## Failure and recovery semantics

- A failed write transaction is rolled back; the last committed snapshot and revision
  remain unchanged.
- A revision conflict does not modify stored state.
- A malformed snapshot returns an error; it is never silently replaced with an empty one.
- A database with a newer schema or foreign application identity is rejected.
- SQLite integrity failures are surfaced as backend errors.
- Recovery from a process interruption relies on SQLite's transaction and WAL recovery;
  the adapter does not claim protection against physical media failure or guarantee
  restoration of an externally corrupted file.

## Adapter isolation

- SQLite uses a dedicated Redline table namespace.
- PostgreSQL uses the dedicated `redline` schema.
- Adapters must not modify customer business tables.
- Use least-privilege credentials.
- Migrations are versioned and reversible where feasible.
- Define ordering, retry, crash-recovery, retention, and deletion semantics.

## Critical path

The storage trait is synchronous and does not perform I/O itself. Integrations must keep
storage operations outside the security decision critical path or execute them through a
bounded asynchronous worker. A storage outage must never silently turn BLOCK or REVIEW
into ALLOW. Persistence failure must be surfaced separately from the security decision.
