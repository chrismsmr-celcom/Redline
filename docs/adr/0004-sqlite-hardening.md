# ADR 0004: SQLite schema migration and integrity policy

## Status

Accepted.

## Context

The first SQLite adapter persisted a versioned taint snapshot but did not version its
physical database schema. Future releases need a deterministic way to evolve the table
without silently opening a newer or incompatible database. Opening a database must also
surface structural corruption and must not mistake another application's SQLite file for
a Redline store.

## Decision

- Track the physical database schema with SQLite PRAGMA user_version.
- Identify Redline databases with a stable PRAGMA application_id.
- Apply schema changes in a transaction and validate the resulting table layout before
  committing the migration.
- Preserve the existing version-zero snapshot table in place; do not rewrite snapshot
  payloads as part of the initial migration.
- Reject newer schema versions, foreign application IDs, and incompatible table layouts.
- Run PRAGMA quick_check(1) when opening a database and expose an explicit integrity
  verification method.
- Enable foreign-key enforcement and disable trusted schema objects.
- Reject unknown fields in the adapter-private JSON representation.
- On write failure, rely on SQLite transaction rollback and preserve the last committed
  snapshot and revision.

## Consequences

The adapter now has a separate physical database schema version in addition to the
logical TaintSnapshot schema version. Unknown future layouts fail closed and require an
explicit migration implementation. The adapter does not attempt destructive repair,
automatic salvage, or backup restoration. Physical media failure and externally corrupted
database files remain outside the guarantees of this adapter.
