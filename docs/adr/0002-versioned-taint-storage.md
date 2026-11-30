# ADR 0002: Versioned taint snapshots and atomic storage contract

- Status: Accepted
- Date: 2026-11-30

## Context

The taint registry currently lives in memory. Persistent backends must be replaceable
without coupling the security core to SQLite, PostgreSQL, or a particular serialization
library. Restoring malformed or stale state must not weaken inherited classification or
trust.

## Decision

The core defines a versioned, metadata-only `TaintSnapshot` and a `TaintStorage` trait.
Snapshots contain taint records and provenance edges, but never raw payloads. The core
exports records in stable ID order and retains edge insertion order.

A snapshot must pass validation before restoration or storage. Validation checks schema
version, unique IDs, graph references, edge status consistency, acyclic lineage, and
non-downgrade of inherited classification and trust.

Storage adapters expose load and atomic compare-and-swap commit operations. Revision zero
represents an empty store. A successful commit increments the revision. A conflict must
leave the previous snapshot unchanged. Adapters must perform revision comparison and
replacement in one backend transaction.

No concrete backend is included in this decision. SQLite and PostgreSQL adapters will be
implemented separately and tested against the same conformance requirements.

## Consequences

- The core remains free of database and serialization dependencies.
- Storage adapters own encoding, transactions, migrations, durability, and backend errors.
- Snapshot format evolution is explicit and versioned.
- Persistent storage is not yet available until a concrete adapter is implemented.
- Integrations must keep blocking security decisions independent from persistence failures.
