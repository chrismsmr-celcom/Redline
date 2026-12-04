# Architecture

## Current implementation

Redline is a Rust library workspace. The `redline-core` crate contains normalized event
types, validation, a deterministic policy evaluator, an in-memory taint/provenance
registry, and a versioned metadata-only snapshot/storage contract. The
`redline-storage-sqlite` crate provides SQLite persistence. The `redline-detection`
crate scans caller-provided UTF-8 text and returns metadata-only findings with keyed
fingerprints. The `redline-lineage` crate connects those findings to the core taint graph
and exposes ancestor/descendant queries. The `redline-git` crate observes staged and
working-tree changes. The `redline-events` crate translates detector, lineage, Git watcher,
and policy observations into a versioned metadata-only event contract and an in-memory
validating/deduplicating ledger. The `redline-events-sqlite` crate provides optional durable
storage, indexed filtering, pagination, and explicit retention.

Core remains free of database, serialization, network, telemetry, framework, and LLM
dependencies. The core is the single policy decision implementation. Future bindings
and the optional local service must call this same engine rather than reimplementing
policy logic.

## Component boundaries

- **Core:** versioned event validation, classification/trust types, policy evaluation,
  taint propagation, observed-location metadata, and decisions.
- **Detection:** deterministic secret rules, evidence locations, confidence, and keyed
  fingerprints. It processes caller-provided text in memory and does not return matched
  values or source excerpts.
- **Lineage:** maps keyed detection fingerprints to stable taint identities, records
  additional observed locations as child occurrences, and queries validated provenance
  snapshots. It does not scan files or observe agent activity itself.
- **Agent event contract:** normalized operation, resource, destination, agent/session/integration identity, and provenance metadata.
- **Security Event Engine:** versioned event source/kind/severity/outcome, resource, actor context, and typed metadata payloads from detection, lineage, Git monitoring, and policy decisions. The in-memory ledger validates and deduplicates by event ID.
- **Taint and provenance:** deterministic in-memory registry, stable taint IDs, source
  records, and parent-to-child transformation edges. Multi-parent propagation takes
  the maximum confidentiality and least-trusted trust value independently. An
  integration can record the location of each observed occurrence without storing
  its contents.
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

## Runtime constraints

1. No mandatory cloud endpoint, account, external LLM, or network connection.
2. No synchronous database write or telemetry export in the decision path.
3. No raw secret or complete payload persistence by default.
4. The local service binds to loopback by default and requires authentication.
5. Storage and telemetry failures must not silently convert a block into an allow.
6. An integration must declare its observation and enforcement capabilities.
7. Secret fingerprints use a caller-managed key; key management is outside the detector.
8. Lineage edges must only represent observations or transformations an integration can
   substantiate. A matching keyed fingerprint correlates values; it does not prove that
   a runtime copy operation was intercepted.

## Decision flow

1. An integration creates a normalized event before a supported operation.
2. Detection scans caller-provided text in memory.
3. The lineage adapter converts metadata-only findings into taint records and observed
   occurrence edges.
4. The core validates events and evaluates policy.
5. The integration enforces the decision only if it owns a real enforcement point.
6. The Security Event Engine normalizes observations for audit and dashboard consumers.
7. Durable audit persistence and telemetry run outside the critical decision path.

A library cannot intercept arbitrary process, filesystem, or network activity by itself.
Coverage depends on the integration and operating-system enforcement available.
