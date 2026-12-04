# Redline

<p align="center">
  <strong>Know where your secrets go. Not just where they are found.</strong>
  <br />
  Sensitive-data lineage and security intelligence for software development.
</p>

<p align="center">
  <a href="https://github.com/chrismsmr-celcom/Redline/actions/workflows/ci.yml"><img src="https://github.com/chrismsmr-celcom/Redline/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/language-Rust-orange?logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license" />
  <img src="https://img.shields.io/badge/development-early_stage-lightgrey" alt="Early development" />
  <img src="https://img.shields.io/badge/deployment-local--first-2ea44f" alt="Local first" />
</p>

Redline is a local-first security project for discovering sensitive data, tracing its
observable movement, and understanding where it may be exposed across software
repositories and AI-assisted development workflows.

It is designed for code written by people and code produced or modified by AI agents.
Redline aims to connect three things that are often investigated separately:

- **Data:** what sensitive information was found.
- **Lineage:** where that information was observed and how it may have moved.
- **Actor and context:** which developer workflow, integration, or agent supplied the
  observation.

The long-term product is a developer security experience built around evidence and
traceability: repository findings, source-to-sink analysis, agent activity, and
contextual pull-request reviews.

> **Project status:** early development. The current Rust workspace includes a
> deterministic policy core, in-memory taint/provenance registry, metadata-only storage
> contract, SQLite persistence, an initial secret detector, a detection-to-lineage bridge,
> Git snapshot and staged-index scanning, a polling working-tree watcher, normalized
> security events, SQLite event storage, and an authenticated loopback HTTP API.
> These are foundational components, not a complete end-to-end product. Semantic
> cross-function code analysis, native filesystem notifications, verified agent
> attribution, agent adapters, GitHub App / pull-request review, dashboard, Python and
> Node.js bindings, and PostgreSQL storage are not yet implemented.

## The problem

Finding a credential in a file is useful, but it does not explain the full risk.

A secret may be introduced in a configuration file, copied into another module,
serialized into a payload, included in a log, or sent to an external service. AI coding
agents add another source of activity: they can read project files, edit code, invoke
tools, and move information across workflow boundaries.

Existing secret scanners and static-analysis tools already cover important parts of this
problem. Redline is not trying to replace every scanner or general-purpose code-review
tool. Its product direction is to connect sensitive-data discovery with provenance and
observable propagation, then explain that context to developers.

## Product direction

Redline has two complementary analysis surfaces backed by one shared data model and
lineage engine.

| Surface | What Redline aims to understand |
| --- | --- |
| **Code security** | Sensitive data in repositories, files, commits, branches, and pull requests; code-level source-to-sink paths and changes over time. |
| **AI-agent security** | Sensitive data observed during agent sessions, file operations, prompts, tool calls, MCP interactions, and other supported integration events. |

The two surfaces must not become separate products. Repository scanners and runtime
integrations should emit normalized observations that can be correlated in the same
lineage model.

### The questions Redline should answer

1. What sensitive data was discovered, and where?
2. Where did the data originate?
3. In which files, variables, functions, or operations was it observed?
4. Was it copied, transformed, serialized, logged, or sent to another destination?
5. Which developer workflow, process, or AI-agent integration supplied the evidence?
6. What is known, what is inferred, and what remains unobserved?

Redline must distinguish a statically possible flow from a transfer actually observed at
runtime. A correlation or matching fingerprint is not proof that a particular copy
operation was intercepted.

### Intended developer experience

The target experience is a focused security review, not a general-purpose AI code review.
For a finding, Redline should explain:

- the sensitive-data source;
- the observed or statically identified propagation path;
- the destination or sink and why it matters;
- the relevant commit, pull request, or agent-session context;
- evidence, confidence, coverage limitations, and a practical remediation.

GitHub pull-request comments and a dashboard are planned product surfaces, not current
capabilities.

## Design principles

| Principle | What it means |
| --- | --- |
| **Local-first** | No mandatory Redline cloud, hosted database, or external LLM. |
| **One shared engine** | Repository collectors and runtime adapters use the same event, classification, and lineage contracts. |
| **Evidence before claims** | Clearly distinguish static possibilities, observed events, and inferred correlations. |
| **Data minimization** | Do not persist raw secrets or complete payloads by default. |
| **Explicit provenance** | Unknown or partial lineage never silently becomes clean or trusted. |
| **Honest coverage** | Report unsupported files, transformations, tools, and integration boundaries as coverage gaps. |
| **Composable** | Integrate with existing scanners, static-analysis engines, Git providers, and telemetry systems rather than reimplementing all of them. |
| **Observe by default** | Initial product behavior is visibility and investigation; automatic blocking is not the V1 goal. |

## Architecture

The intended architecture has a shared core with multiple collectors:

```text
                  CODE WORKFLOWS
       Git / files / commits / pull requests
                         |
                  Code collectors
          Git diffs / scanners / AST analysis
                         |
                         v
+------------------------------------------------+
|             NORMALIZED EVENT CONTRACT          |
+------------------------------------------------+
                         ^
                         |
                Runtime collectors
       SDK / agent hooks / MCP / tool events
                         |
                 AI-AGENT WORKFLOWS

                         |
                         v
+------------------------------------------------+
|          SENSITIVE-DATA INTELLIGENCE           |
|                                                |
|  Detection  |  Classification  |  Taint        |
|  Lineage    |  Correlation      |  Risk analysis|
+------------------------------------------------+
                         |
                         v
+------------------------------------------------+
|       Findings / Evidence / Lineage Graph      |
+------------------------------------------------+
             |                    |
             v                    v
       Local storage        Developer surfaces
       SQLite / PG*         CLI / API / PR / UI*
```

`*` Planned components.

The current implementation is a Rust library workspace. The core owns the shared
classification, provenance, event-validation, and deterministic policy primitives.
Collectors and adapters must provide only observations they can substantiate.

### Important architectural distinction

Redline combines two kinds of evidence:

- **Static analysis:** identifies a possible path through code, based on supported
  language and analysis rules. It does not prove the path executed.
- **Runtime observation:** records activity seen at a supported integration boundary.
  It cannot reveal operations outside that boundary.

When both are available, Redline can correlate them using project, revision, source,
actor/session, and privacy-preserving identifiers. It must preserve the origin and
confidence of each piece of evidence.

## Current implementation

The repository currently contains:

- Rust workspace and `redline-core` crate.
- Normalized agent event model and deterministic policy decisions.
- Separate confidentiality and trust dimensions.
- In-memory taint propagation and provenance graph.
- Observed-location propagation without storing file contents.
- Versioned metadata-only taint snapshots and structural validation.
- SQLite persistence adapter and storage conformance suite.
- `redline-detection`: deterministic rules for selected provider tokens, JWT-shaped
  values, private-key markers, and credential assignments.
- Keyed BLAKE3 fingerprints; detection findings contain no matched values or excerpts.
- `redline-lineage`: links detections to taint records, correlates repeated fingerprints,
  creates observed-occurrence edges, and queries ancestor/descendant lineage.
- `redline-git`: caller-provided Git snapshot analysis, staged-index scanning, and a
  polling working-tree watcher with optional JSONL event history.
- `redline-events`: versioned metadata-only events for detection, lineage, Git watcher,
  and policy observations, with validation and ID deduplication.
- `redline-events-sqlite`: durable event storage, indexed filtering, pagination,
  explicit retention, and integrity checks.
- `redline-api`: authenticated loopback HTTP service for event ingestion, filtering, and
  statistics, with bounded request bodies and per-client rate limiting.
- Tests for detection, idempotent ingestion, cross-location correlation, and graph queries.
- GitHub Actions checks for formatting, linting, tests, and Rust documentation.

The current lineage graph records observations delivered to Redline. A matching keyed
fingerprint can correlate the same value across observations made with the same key; it
does not prove that Redline intercepted the copy or knows every intermediate operation.

### Current component status

| Component | Status |
| --- | --- |
| Rust core, event validation, and decision model | Initial implementation |
| Confidentiality and trust classification | Implemented |
| In-memory taint and provenance registry | Implemented |
| Metadata-only snapshot and storage contract | Implemented |
| Initial secret detection catalogue | Implemented; limited coverage |
| Detection-to-lineage bridge and graph queries | Initial implementation |
| SQLite snapshot adapter | Implemented |
| Git snapshot analysis | Initial implementation |
| Staged Git index scanner | Initial implementation |
| Polling working-tree watcher | Initial implementation |
| Normalized security event contract and in-memory ledger | Initial implementation |
| Persistent SQLite event store | Initial implementation |
| Authenticated loopback event API | Initial implementation |
| Semantic source-to-sink code analysis | Planned |
| Native filesystem notifications and managed hook installer | Planned |
| Python and Node.js bindings | Planned |
| Claude Code, Codex, Cursor, and MCP adapters | Planned |
| Verifiable agent/process attribution | Planned |
| GitHub App and pull-request review | Planned |
| Dashboard | Planned |
| PostgreSQL adapter | Planned |

## Quick start

Requires a stable Rust toolchain.

```sh
git clone https://github.com/chrismsmr-celcom/Redline.git
cd Redline
cargo test --workspace
```

The detector, lineage, and Git analysis components are currently library APIs. The
`redline-git` binary provides `check-staged` and `watch` commands.

The watcher polls Git status. It does not install hooks or automatically verify which
process or AI agent introduced a change.

### Scan staged changes

Build or install the Git scanner:

```sh
cargo install --path crates/redline-git
```

Set a stable 32-byte fingerprint key as 64 hexadecimal characters. Keep it outside the
repository and out of CI logs.

Linux/macOS:

```sh
export REDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY"
redline-git check-staged
```

PowerShell:

```powershell
$env:REDLINE_FINGERPRINT_KEY = "YOUR_64_HEX_CHAR_KEY"
redline-git check-staged
```

The staged scanner evaluates the Git index, not unstaged working-tree edits. See
[Git change monitoring](docs/git-monitoring.md) for the watcher, exit codes, and optional
manual Git hook setup.

## Development

Run the complete local checks before submitting a change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Every security-sensitive feature should include unit tests, adversarial tests where
applicable, and documentation in the same change. Tests must use synthetic credentials
only.

## Roadmap

The product should be developed in this order:

1. **Harden the foundation:** stabilize event contracts, storage semantics, fingerprint
   handling, classification, and reproducible tests.
2. **Improve code intelligence:** add supported-language analysis, Git diff context,
   source/sink models, propagators, sanitizers, and explicit static-flow evidence.
3. **Add runtime integrations:** introduce SDK and agent/MCP adapters with documented
   observation boundaries and verified attribution where available.
4. **Correlate evidence:** connect repository revisions, static paths, runtime events,
   and agent sessions without overstating what the data proves.
5. **Build the developer experience:** add GitHub pull-request findings, investigation
   workflows, and a dashboard once the underlying findings are reliable.
6. **Expand carefully:** add more languages, integrations, storage backends, and optional
   advanced analysis only when benchmarks justify the complexity.

Redline should integrate with established scanners and analysis engines where practical.
Its differentiation must come from the quality of its cross-workflow provenance,
correlation, evidence, and developer experience—not from claiming to replace every
existing security tool.

## Relationship to Cerbere AG

Redline and Cerbere AG are complementary but independent projects.

- **Redline — visibility and intelligence:** discover sensitive data, trace provenance,
  correlate observations, and support investigation.
- **Cerbere AG — runtime protection and governance:** evaluate agent actions against
  policies and enforce allow, block, or review decisions at supported integration points.

Redline may provide context or evidence to Cerbere AG through documented interfaces in
the future. Neither product should require the other to operate.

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
