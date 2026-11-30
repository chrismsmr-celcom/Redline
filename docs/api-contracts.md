# API contracts

## Agent event

The current Rust type is `redline_core::AgentEvent`. It is the normalized input
contract shared by integrations and the core evaluator.

Required fields:

- `schema_version`: currently `1`; must equal
  `CURRENT_EVENT_SCHEMA_VERSION`.
- `event_id`: stable identifier for deduplication across retries.
- `timestamp_unix_ms`: event time as Unix milliseconds in UTC.
- `agent_id`: identity assigned to the agent by the integration or customer.
- `session_id`: identifier for the agent execution session.
- `integration_id`: stable identifier for the integration emitting the event.
- `operation`: normalized operation category.
- `resource`: resource being accessed or acted on.
- `classification`: confidentiality label.
- `trust`: trust label for the observed source or content.
- `provenance`: lineage visibility state.

Optional fields:

- `framework`: agent framework or host product identifier.
- `destination`: destination of the operation, when applicable.
- `destination_trust`: trust label for the destination; missing destination trust
  is treated conservatively for secret egress.

Validation rejects unsupported schema versions, blank required identifiers, blank
resources, blank optional destination/framework values, and network-send events
without a destination. The core does not rewrite timestamps or guess missing
identities. Integrations must supply these values from their own execution context.

## Decision

The current `Decision` includes:

- `event_id`
- `action`: ALLOW, BLOCK, or REVIEW
- `reason`: stable reason category

A versioned external decision contract must additionally include a decision ID,
policy ID and version, timestamp, enforcement requirement, and provenance status.

The initial evaluator returns `REVIEW` for `PARTIAL`, `UNKNOWN`, or `LOST`
provenance. `PARTIAL` uses the `PartialProvenance` reason; `UNKNOWN` and
`LOST` use `UnknownProvenance`.

## Compatibility rules

- Never silently reinterpret an existing enum value.
- Additive fields require documented defaults and schema-version rules.
- Breaking changes require a new major contract version.
- Unknown schema versions must be rejected explicitly; they must not silently become
  ALLOW.
- Event identifiers must be suitable for deduplication across retries.
