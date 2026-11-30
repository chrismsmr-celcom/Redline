# Testing strategy

Every feature must ship with tests and documentation in the same change.

## Required layers

- **Unit:** schema-version validation, required event identity, timestamp representation,
  destination invariants, classification, taint propagation, snapshot validation, and policy rules.
- **Integration:** complete event-to-decision flow and real enforcement adapters.
- **Storage conformance:** atomic snapshot replacement, revision conflicts, deduplication,
  ordering, retries, retention, deletion, partial failure, and adapter capability declarations.
- **Adversarial:** split secrets, encoded data, concatenation, unknown transformations,
  malicious sources, stale approvals, invalid snapshot references, cycles, and attempted fail-open behavior.
- **Fuzzing:** parsers, event validation, snapshot validation, serialization boundaries, and FFI inputs.
- **Benchmarks:** detector, provenance lookup, policy evaluation, and end-to-end hook
  latency measured separately.

## Current baseline

The initial core crate includes deterministic unit tests for secret egress blocking,
partial/unknown provenance review, preserved-provenance allow behavior, independent
confidentiality/trust dimensions, event schema rejection, missing identity rejection,
destination validation, source registration, multi-parent taint merging, copy/encode
propagation, derivation uncertainty, unknown transformations, invalid lineage references,
deterministic snapshot export, snapshot restoration, unsupported snapshot versions,
missing references, classification/trust downgrade attempts, and cyclic provenance rejection.

The shared redline-storage-test-suite is run against SQLite through an integration
test. It verifies empty-store behavior, revision progression, snapshot round trips,
stale-revision conflict handling, and preservation of committed state after rejected
writes.

The SQLite adapter also includes backend-specific tests for recovery after reopening a
file-backed database, conflicts across independent connections, version-zero migration
without data loss, future-schema rejection, foreign-database rejection, incompatible-table
rejection, rollback after a simulated write failure, and process-crash recovery.
SQLite integrity verification is exercised on open. Process-level crash tests launch
a child test process that aborts during an uncommitted WAL transaction and immediately
after a committed replacement. A marker confirms the child reached the intentional abort
point. Reopening must recover the prior committed snapshot in the first case and the new
committed snapshot in the second; both paths run an integrity check and validate the
recovered revision and payload. PostgreSQL runs the same shared suite against the PostgreSQL 16 CI service and also checks
revision conflicts across independent connections and recovery after opening a new
connection. PostgreSQL schema migration upgrades and injected transaction-failure tests
remain additional hardening work.

Run locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Do not publish performance numbers until they are measured on a documented machine
and workload.
