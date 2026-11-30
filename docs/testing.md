# Testing strategy

Every feature must ship with tests and documentation in the same change.

## Required layers

- **Unit:** schema-version validation, required event identity, timestamp representation,
  destination invariants, classification, taint propagation, and policy rules.
- **Integration:** complete event-to-decision flow and real enforcement adapters.
- **Storage conformance:** deduplication, ordering, retries, retention, deletion,
  partial failure, and adapter capability declarations.
- **Adversarial:** split secrets, encoded data, concatenation, unknown transformations,
  malicious sources, stale approvals, and attempted fail-open behavior.
- **Fuzzing:** parsers, event validation, serialization boundaries, and FFI inputs.
- **Benchmarks:** detector, provenance lookup, policy evaluation, and end-to-end hook
  latency measured separately.

## Current baseline

The initial core crate includes deterministic unit tests for secret egress blocking,
partial/unknown provenance review, preserved-provenance allow behavior, independent
confidentiality/trust dimensions, event schema rejection, missing identity rejection,
destination validation, source registration, multi-parent taint merging, copy/encode
propagation, derivation uncertainty, unknown transformations, and invalid lineage
references.

Run locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Do not publish performance numbers until they are measured on a documented machine
and workload.
