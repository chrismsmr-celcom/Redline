# Redline

<p align="center">
  <strong>Protect the data. Not just the agent.</strong>
  <br />
  Local-first data protection runtime for AI coding agents.
</p>

<p align="center">
  <a href="https://github.com/chrismsmr-celcom/Redline/actions/workflows/ci.yml"><img src="https://github.com/chrismsmr-celcom/Redline/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/language-Rust-orange?logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license" />
  <img src="https://img.shields.io/badge/development-early_stage-lightgrey" alt="Early development" />
  <img src="https://img.shields.io/badge/deployment-local--first-2ea44f" alt="Local first" />
</p>

Redline is an embeddable security runtime being built to track sensitive data, understand
where it flows, evaluate security policies, and enforce decisions at supported AI-agent
integration points.

It is designed to run inside the customer's environment. No mandatory Redline cloud,
external LLM, or remote policy service.

> **Project status:** early development. The current repository contains the initial Rust
> core, deterministic policy evaluator, in-memory taint/provenance registry, and a
> versioned metadata-only storage contract, and a SQLite persistence adapter. Agent
> integrations and PostgreSQL storage are not yet implemented.

## Why Redline

AI coding agents can read files, call tools, execute commands, and move information between
systems. Prompt instructions alone are not a reliable security boundary.

Redline is being designed to provide a runtime layer between agents and the operations
they perform:

- Track sensitive data and its provenance across observable operations.
- Evaluate the destination before sensitive data leaves a trusted boundary.
- Apply explicit **ALLOW**, **BLOCK**, or **REVIEW** decisions.
- Preserve uncertainty when a transformation or data flow cannot be observed.
- Keep policy evaluation and customer data inside the customer's environment.

## Design principles

| Principle | What it means |
| --- | --- |
| Local-first | No mandatory cloud account, hosted database, or external LLM. |
| Library-first | Embed the core directly; use an optional local service when needed. |
| Data minimization | No raw secrets or complete payloads persisted by default. |
| Explicit provenance | Unknown lineage never silently clears taint. |
| Verifiable enforcement | Claim blocking only where an integration has a real enforcement point. |
| One security engine | Native bindings and the local service use the same policy engine. |

## Integration targets

The following ecosystems are **planned integration targets**, not currently supported
integrations. Each adapter will need documented observation and enforcement coverage.

<p align="center">
  <img src="https://img.shields.io/badge/Claude_Code-planned-6B5B95?logo=anthropic&logoColor=white" alt="Claude Code planned" />
  <img src="https://img.shields.io/badge/OpenAI_Codex-planned-555555?logo=openai&logoColor=white" alt="OpenAI Codex planned" />
  <img src="https://img.shields.io/badge/Cursor-planned-222222?logo=cursor&logoColor=white" alt="Cursor planned" />
  <img src="https://img.shields.io/badge/MCP-planned-444444?logo=modelcontextprotocol&logoColor=white" alt="MCP planned" />
</p>

## How it fits

```text
       AI agent
          |
          v
  Supported integration
          |
          v
  +---------------------+
  |   Redline runtime   |
  |                     |
  |  Event validation   |
  |  Detection          |
  |  Taint & provenance |
  |  Policy evaluation  |
  +---------------------+
          |
          v
   ALLOW / BLOCK / REVIEW
          |
          v
   Enforced operation
   (where supported)
```

This is the intended architecture. Detection, persistent provenance, storage adapters,
bindings, and agent integrations are still under development.

## Current implementation

- Rust workspace and `redline-core` crate.
- Normalized agent event model.
- Separate confidentiality and trust dimensions.
- Separate source and destination trust fields.
- Provenance visibility states.
- Deterministic `ALLOW`, `BLOCK`, and `REVIEW` decisions.
- In-memory taint propagation and provenance graph.
- Versioned metadata-only taint snapshots with validation and restoration.
- Storage adapter contract with atomic commit and revision-conflict semantics.
- SQLite adapter with WAL, durable commits, restart recovery, revision compare-and-swap, schema migrations, database identity checks, and integrity verification.
- Reusable storage adapter conformance suite, currently exercised by SQLite.
- Unit tests for propagation, lineage, snapshot validation, and event/policy behavior.
- GitHub Actions checks for formatting, linting, tests, and Rust documentation.

### Planned components

| Component | Status |
| --- | --- |
| Rust core and decision model | Initial implementation |
| In-memory taint propagation and provenance | Implemented |
| Versioned snapshot and storage contract | Implemented |
| Secret detection pipeline | Planned |
| SQLite adapter | Implemented |
| PostgreSQL adapter | Planned |
| Custom storage backend implementations | Planned |
| Python and Node.js bindings | Planned |
| Stable C ABI | Planned |
| Optional local service | Planned |
| MCP and coding-agent adapters | Planned |

## Quick start

Requires a stable Rust toolchain.

```sh
git clone https://github.com/chrismsmr-celcom/Redline.git
cd Redline
cargo test --workspace
```

The current command runs the core test suite. It does not install an agent integration or
enable system-wide interception.

## Development

Run the complete local checks before submitting a change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Every security-sensitive feature should include unit tests, adversarial tests where
applicable, and documentation in the same change.

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security-model.md)
- [API contracts](docs/api-contracts.md)
- [Storage design](docs/storage.md)
- [Telemetry](docs/telemetry.md)
- [Integration model](docs/integrations.md)
- [Testing strategy](docs/testing.md)
- [Architecture decision records](docs/adr/)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks and contribution guidance.

## Security

Do not submit real credentials, secrets, customer data, or sensitive payloads in issues or
pull requests. See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance.

## License

Apache-2.0. See [LICENSE](LICENSE).
