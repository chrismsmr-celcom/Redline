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

> **Project status:** early development. The repository includes the initial Rust core,
> deterministic policy evaluator, in-memory taint/provenance registry, metadata-only
> storage contract, SQLite persistence adapter, secret detection crate, detection-to-lineage
> bridge, Git snapshot analysis, staged-index scanning, and a polling working-tree watcher
> with optional JSONL event history. Native filesystem notifications, agent integrations,
> dashboard, and PostgreSQL storage are not yet implemented.

## Why Redline

AI coding agents can read files, call tools, execute commands, and move information between
systems. Prompt instructions alone are not a reliable security boundary.

Redline is being designed to provide a runtime layer between agents and the operations
they perform:

- Detect known credential patterns in caller-provided text.
- Correlate repeated detections using locally keyed fingerprints.
- Track observed secret occurrences and their provenance metadata.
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
  <img src="https://img.shields.io/badge/Cursor-planned-222222?logo=cursor" alt="Cursor planned" />
  <img src="https://img.shields.io/badge/MCP-planned-444444?logo=modelcontextprotocol" alt="MCP planned" />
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
  |  Secret detection   |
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

This is the intended architecture. Detection, initial provenance, detection-to-lineage,
caller-provided Git snapshot analysis, staged-index scanning, and a polling working-tree
watcher are implemented as a library and CLI. Native filesystem notifications, managed
hook installation, bindings, dashboard, and agent integrations remain under development.

## Current implementation

- Rust workspace and `redline-core` crate.
- Normalized agent event model and deterministic policy decisions.
- Separate confidentiality and trust dimensions.
- In-memory taint propagation and provenance graph.
- Observed-location propagation without storing file contents.
- Versioned metadata-only taint snapshots and validation.
- SQLite persistence adapter and storage conformance suite.
- `redline-detection`: deterministic rules for common provider tokens, JWT-shaped values,
  private-key markers, and credential assignments.
- Keyed BLAKE3 fingerprints; detection findings contain no matched values or excerpts.
- `redline-lineage`: links detections to taint records, correlates repeated fingerprints,
  creates observed-occurrence edges, and queries ancestor/descendant lineage.
- `redline-git`: compares caller-provided snapshots, reads staged Git index blobs, and
  polls Git-reported working-tree changes with optional JSONL event history; its
  `check-staged` CLI can act as a manually configured local pre-commit gate.
- `redline-events`: normalizes detection, lineage, Git watcher, and policy decisions into
  versioned metadata-only events; includes an in-memory ledger with validation and ID deduplication.
- `redline-events-sqlite`: persists normalized events with ID deduplication, indexed filters,
  pagination, explicit retention, and integrity checks.
- `redline-api`: authenticated loopback HTTP service for event ingestion, filtering, and
  statistics, with bounded request bodies and per-client rate limiting.
- Tests for detection, idempotent ingestion, cross-location correlation, and graph queries.
- GitHub Actions checks for formatting, linting, tests, and Rust documentation.

### Planned components

| Component | Status |
| --- | --- |
| Rust core and decision model | Initial implementation |
| In-memory taint propagation and provenance | Implemented |
| Detection-to-lineage bridge and graph queries | Initial implementation |
| Versioned snapshot and storage contract | Implemented |
| Initial secret detection catalogue | Implemented; coverage is not exhaustive |
| SQLite adapter | Implemented |
| Git snapshot analysis library | Initial implementation |
| Polling Git working-tree watcher | Initial implementation |
| Normalized security event contract and in-memory ledger | Initial implementation |
| Persistent SQLite security event store | Initial implementation |
| PostgreSQL adapter | Planned |
| Python and Node.js bindings | Planned |
| Stable C ABI | Planned |
| Authenticated loopback event API | Initial implementation |
| Dashboard | Planned |
| Claude Code, Codex, Cursor and MCP adapters | Planned |

## Quick start

Requires a stable Rust toolchain.

```sh
git clone https://github.com/chrismsmr-celcom/Redline.git
cd Redline
cargo test --workspace
```

The detector, lineage, and Git snapshot analysis components are library APIs. The
`redline-git` binary also provides `check-staged` and `watch` commands. The watcher polls
Git status; it does not install hooks or attribute changes to an agent automatically.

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
- [Secret detection](docs/detection.md)
- [Secret lineage](docs/lineage.md)
- [Git change monitoring](docs/git-monitoring.md)
- [Security Event Engine](docs/security-events.md)
- [Persistent Event Store](docs/event-store.md)
- [Local Security API](docs/local-api.md)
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
