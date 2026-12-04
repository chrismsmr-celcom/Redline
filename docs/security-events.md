# Security Event Engine

## Purpose

`redline-events` normalizes metadata-only observations from the detection, lineage,
Git monitoring, and policy modules into one versioned event contract. It provides a
common shape for future dashboards, alert routing, audit history, and storage adapters.

## Event contract

Every `SecurityEvent` includes:
- schema version;
- stable event ID and Unix-millisecond timestamp;
- source component, event kind, severity, and observed outcome;
- integration ID and optional agent/session identifiers;
- a resource/location identifier;
- a typed metadata payload.

Schema version 1 supports:
- `SecretDetected`: detector rule, category, confidence, keyed fingerprint, location,
  and detector catalogue version;
- `SecretObserved`: lineage taint ID, keyed fingerprint, location, and whether a new
  graph record was created;
- `GitSecretChanged`: changed path, rule, category, keyed fingerprint, Git change
  classification, and optional caller-supplied actor label;
- `PolicyDecision`: ALLOW/BLOCK/REVIEW and reason code.

No event payload accepts raw secret values, matched source excerpts, or complete file
contents. Fingerprints are correlation identifiers, not reversible encryption and not
proof that two observations came from the same process.

## Ingestion and deduplication

Integrations construct an `EventContext` with:
- a unique `event_id_prefix` for each emitted batch;
- the event timestamp in Unix milliseconds;
- a stable integration ID;
- optional agent and session IDs when those identities are actually known.

Batch adapters append a zero-based item index to the prefix. Reusing the same prefix on a
retry produces the same event IDs and allows the `EventLedger` to deduplicate delivery.

The in-memory `EventLedger` validates events, rejects invalid schema/required fields,
deduplicates by event ID, and supports basic kind/severity filtering. The optional
`redline-events-sqlite` adapter adds durable storage, transactional batch ingestion,
event-ID deduplication, indexed filters, pagination, and explicit retention without
coupling the event contract to a specific database.

## Policy and enforcement semantics

A policy event records the evaluator's decision. It does not prove that the host actually
blocked or allowed an operation. Integrations must emit a separate enforcement result
only when they control and can verify the enforcement point.

Likewise, a Git actor label is caller-supplied metadata, not verified process attribution.
A Git change classification cannot distinguish a move from a copy when the underlying
snapshot evidence does not support that distinction.

## Current boundaries

- The event engine is a Rust library; no dashboard or HTTP ingestion service is included.
- The ledger is in-memory and does not survive process restarts.
- The engine does not generate IDs or timestamps; integrations supply them.
- The engine does not change policy decisions if event ingestion fails.
- Exporters, OpenTelemetry, SIEM delivery, durable retention, and multi-tenant controls
  are future work.
