# Testing strategy

Every feature must ship with tests and documentation in the same change.

## Required layers

- **Unit:** schema-version validation, required event identity, timestamp representation,
  destination invariants, classification, taint propagation, snapshot validation, and policy rules.
- **Detection:** provider token fixtures, credential assignment patterns, private-key
  markers, location offsets, deterministic ordering, keyed fingerprint stability, and
  assertions that finding debug output never includes matched values.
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

The detection crate uses synthetic-only fixtures for supported provider token patterns,
credential assignments, private-key markers, line and byte-column reporting, keyed
fingerprints, deterministic ordering, and ensuring matched values are absent from
finding metadata.

The shared redline-storage-test-suite is run against SQLite through an integration
test. It verifies empty-store behavior, revision progression, snapshot round trips,
stale-revision conflict handling, and preservation of committed state after rejected
writes.

The SQLite adapter also includes backend-specific tests for recovery after reopening a
file-backed database, conflicts across independent connections, version-zero migration
without data loss, future-schema rejection, foreign-database rejection, incompatible-table
rejection, rollback after a simulated write failure, and process-crash recovery. Process
crash tests must remain isolated from ordinary production operations.

Run locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Do not publish performance numbers until they are measured on a documented machine
and workload. Never use real credentials in test fixtures.
