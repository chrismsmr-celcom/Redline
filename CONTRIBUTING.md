# Contributing

## Working principles

- Keep the security core independent from storage, telemetry, network, and frameworks.
- Every feature must include tests and documentation in the same change.
- Do not claim coverage or enforcement that an integration cannot demonstrate.
- Do not add raw payload or secret persistence by default.
- Prefer small, reviewable changes with explicit failure semantics.

## Before opening a pull request

Run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Describe the threat or behavior addressed, the enforcement point, failure behavior,
test coverage, and any known coverage gaps.

## Security-sensitive changes

Changes to classification, taint propagation, provenance, policy evaluation, approval,
storage, or enforcement require adversarial tests. Include negative tests that prove
sensitive data cannot be silently downgraded or converted to ALLOW.
