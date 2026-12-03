# Architecture

## Current implementation

Redline currently starts as a Rust library workspace. The `redline-core` crate contains
normalized event types, validation, a deterministic policy evaluator, an in-memory
taint/provenance registry, and a versioned metadata-only snapshot/storage contract. The
separate `redline-storage-sqlite` crate provides SQLite persistence. The
`redline-detection` crate scans caller-provided UTF-8 text using a deterministic,
versioned rule catalogue and returns metadata-only findings with keyed fingerprints.
Core remains free of database, serialization, network, telemetry, framework, and LLM
dependencies.

The core is the single policy decision implementation. Future bindings and the optional
local service must call this same engine rather than reimplementing policy logic.

## Intended component boundaries

- **Core:** versioned event validation, classification/trust types, policy evaluation, decisions.
- **Detection:** deterministic secret rules, evidence locations, confidence, and keyed
  fingerprints. It processes caller-provided text in memory and does not return matched
  values or source excerpts.
- **Event contract:** schema version, UTC event timestamp, agent/session/integration identity,
  operation, resource, destination, and provenance metadata.
- **Taint and provenance:** deterministic in-memory registry, stable caller-supplied taint IDs,
  source records, and parent-to-child transformation edges. Multi-parent propagation takes
  the maximum confidentiality and least-trusted trust value independently. Unknown
  transformations retain taint and mark lineage UNKNOWN; derivations retain taint and mark
  lineage PARTIAL.
- **Storage contract:** versioned metadata-only snapshots, structural graph validation,
  optimistic revision checks, and an atomic commit requirement.
- **SQLite adapter:** isolated crate using WAL, FULL synchronous commits, a dedicated
  snapshot table, IMMEDIATE transactions for compare-and-swap writes, versioned schema
  migrations, database identity checks, and integrity verification.
- **Enforcement:** integration-specific allow, block, or review behavior at a verified
  enforcement point.
- **Storage adapters:** SQLite is implemented; PostgreSQL and customer-defined backends remain planned.
- **Telemetry:** customer-configured, asynchronous export with redaction.
- **Bindings:** native Rust API, stable C ABI, then language bindings.
- **Local service:** optional loopback service for integrations that cannot load a library.

These are architectural boundaries, not claims that those components already exist.

## Runtime constraints

1. No mandatory cloud endpoint, account, external LLM, or network connection.
2. No synchronous database write or telemetry export in the decision path.
3. No raw secret or complete payload persistence by default.
4. The local service binds to loopback by default and requires authentication.
5. Storage and telemetry failures must not silently convert a block into an allow.
6. An integration must declare its observation and enforcement capabilities.
7. Secret fingerprints use a caller-managed key; key management is outside the detector.

## Decision flow

1. An integration creates a normalized event before a supported operation.
2. The core validates the event.
3. Detection and provenance metadata are attached by components that can observe them.
4. Policy evaluation returns ALLOW, BLOCK, or REVIEW with a stable reason code.
5. The integration enforces the decision only if it owns a real enforcement point.
6. Audit persistence and telemetry run outside the critical decision path.

A library cannot intercept arbitrary process, filesystem, or network activity by itself.
Coverage depends on the integration and operating-system enforcement available.
