# Testing strategy

Every feature must ship with tests and documentation in the same change.

## Required layers

- **Unit:** schema-version validation, required event identity, destination invariants,
  classification, taint propagation, snapshot validation, and policy rules.
- **Detection:** provider token fixtures, credential assignment patterns, private-key
  markers, location offsets, deterministic ordering, keyed fingerprint stability, and
  assertions that finding metadata never includes matched values.
- **Lineage:** first-observation registration, repeated-location idempotency,
  cross-location fingerprint correlation, occurrence edges, explicit trust handling,
  snapshot graph queries, unknown targets, and absence of raw values in graph metadata.
- **Integration:** complete event-to-decision flow and real enforcement adapters.
- **Storage conformance:** atomic snapshot replacement, revision conflicts, deduplication,
  ordering, retries, retention, deletion, partial failure, and adapter capability declarations.
- **Adversarial:** split secrets, encoded data, concatenation, unknown transformations,
  malicious sources, stale approvals, invalid snapshot references, cycles, and attempted fail-open behavior.
- **Fuzzing:** parsers, event validation, snapshot validation, serialization boundaries, and FFI inputs.
- **Benchmarks:** detector, provenance lookup, policy evaluation, and end-to-end hook
  latency measured separately.

## Current baseline

The core crate includes deterministic tests for secret egress blocking, partial/unknown
provenance review, confidentiality/trust separation, event validation, source registration,
multi-parent taint merging, propagation, snapshot export/restoration, downgrade rejection,
and cyclic graph rejection.

The detection crate uses synthetic-only fixtures for supported provider token patterns,
credential assignments, private-key markers, line and byte-column reporting, keyed
fingerprints, deterministic ordering, and ensuring matched values are absent from
finding metadata.

The lineage crate tests first-observation registration, explicit source trust, repeated
scan idempotency, same-fingerprint observations across locations, child occurrence
creation, and ancestor/descendant graph queries.

The shared storage conformance suite is run against SQLite through an integration test.
SQLite-specific tests cover recovery, revision conflicts, migrations, identity checks,
rollback, and integrity verification.

Run locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Never use real credentials in test fixtures.
