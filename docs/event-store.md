# Persistent Security Event Store

## Purpose

The `redline-events-sqlite` crate persists the normalized `SecurityEvent` contract
using SQLite. It is an optional storage adapter: `redline-events` remains independent
of database details, and the event store is not part of policy evaluation.

## Capabilities

- Append one event or atomically ingest a batch.
- Deduplicate retries by the caller-supplied event ID.
- Query newest-first with filters for integration, agent, session, event kind,
  minimum severity, and inclusive timestamp bounds.
- Paginate with limit/offset (limit is clamped to 1–500).
- Inspect total count and explicitly delete events older than a retention cutoff.
- Reopen the database after process restart and verify SQLite integrity.

The schema stores indexed metadata columns and a serialized copy of the versioned event.
It does not accept raw secret values or file excerpts because those are absent from the
`SecurityEvent` contract. Keyed fingerprints remain correlation identifiers.

## Example

```rust
use redline_events_sqlite::{EventQuery, SqliteEventStore};
use redline_events::Severity;

let store = SqliteEventStore::open("redline-events.sqlite")?;
let page = store.query(&EventQuery {
    agent_id: Some("agent-01".into()),
    minimum_severity: Some(Severity::High),
    limit: 50,
    ..EventQuery::default()
})?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Operational boundaries

- The adapter is local SQLite storage, not a hosted multi-tenant service.
- Event IDs and timestamps remain the integration's responsibility.
- Duplicate IDs are ignored; the first stored event remains authoritative.
- Retention is explicit and caller-triggered; no background deletion runs.
- Pagination uses offset semantics; high-volume consumers may later need cursor pagination.
- Storage calls must run outside the security decision's critical path. A database error
  must never be interpreted as an ALLOW decision.
- SQLite database-file access control and encryption-at-rest are deployment concerns.
- This crate does not expose HTTP APIs, a dashboard, or SIEM delivery.
