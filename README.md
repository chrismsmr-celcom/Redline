# Redline

**Local-first data protection runtime for AI agents.**

Redline is being built as an embeddable security runtime for tracking sensitive data,
evaluating policy, and enforcing decisions at supported AI-agent integration points.
It is designed to run inside the customer's environment.

The repository is at an early stage. The current implementation is a Rust core with
normalized event types, input validation, and a small deterministic policy evaluator.
The broader capabilities described in the architecture documents are planned boundaries,
not features that should be assumed to exist today.

## Design principles

- **Customer-controlled execution:** no mandatory Redline cloud, account, or external LLM.
- **Library-first:** the security engine is embedded by integrations; a local service is
  optional for integrations that cannot load the library.
- **Data minimization:** raw secrets and complete payloads are not persisted or exported
  by default.
- **Explicit uncertainty:** unknown provenance does not erase taint or become an implicit
  allow.
- **Honest coverage:** enforcement is claimed only where an integration has a verified
  interception point.
- **One decision engine:** bindings and services call the same core policy implementation.

## Current implementation

- Rust workspace and `redline-core` crate
- Normalized agent event model
- Separate confidentiality and trust dimensions
- Provenance status model
- Deterministic ALLOW / BLOCK / REVIEW decisions
- Unit tests and GitHub Actions checks

Not implemented yet: secret-detection pipeline, persistent taint graph, SQLite or
PostgreSQL adapters, telemetry exporters, language bindings, local service, and agent
framework integrations.

## Quick start

Requires a stable Rust toolchain.

```sh
git clone https://github.com/chrismsmr-celcom/Redline.git
cd Redline
cargo test --workspace
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security-model.md)
- [Testing strategy](docs/testing.md)
- [Architecture decision records](docs/adr/)

## Development checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

## Security

Do not submit real credentials, secrets, customer data, or sensitive payloads in issues
or pull requests. See [SECURITY.md](SECURITY.md) for reporting guidance.

## License

Apache-2.0. See [LICENSE](LICENSE).
