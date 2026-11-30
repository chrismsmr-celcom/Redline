# API contracts

## Agent event

The current Rust type is `redline_core::AgentEvent`. It is intentionally small while
the contract is being established.

Required fields:

- `event_id`: stable identifier for deduplication.
- `agent_id`: identity assigned to the agent by the integration or customer.
- `operation`: normalized operation category.
- `resource`: resource being accessed or acted on.
- `classification`: confidentiality label.
- `trust`: trust label for the observed source or content.
- `destination_trust`: optional trust label for the destination; missing destination trust is treated conservatively for secret egress.
- `provenance`: lineage visibility state.

`destination` is optional because not every operation has a destination.

A production wire contract still needs a schema version, timestamp, session and
framework metadata, integration capability declaration, trace context, and a stable
serialization format. Those fields must be added with compatibility and migration
rules before the event is treated as a public API.

## Decision

The current `Decision` includes:

- `event_id`
- `action`: ALLOW, BLOCK, or REVIEW
- `reason`: stable reason category

A versioned external contract must additionally include a decision ID, policy ID and
version, timestamp, enforcement requirement, and provenance status.

The initial evaluator returns `REVIEW` for `PARTIAL`, `UNKNOWN`, or `LOST` provenance.
`PARTIAL` uses the `PartialProvenance` reason; `UNKNOWN` and `LOST` use
`UnknownProvenance`. This is a conservative default until a policy configuration
model can express narrower, evidence-backed exceptions.

## Compatibility rules

- Never silently reinterpret an existing enum value.
- Additive fields require documented defaults and schema-version rules.
- Breaking changes require a major contract version.
- Unknown enum values must produce an explicit compatibility error or conservative
  handling; they must not silently become ALLOW.
- Event identifiers must be suitable for deduplication across retries.
