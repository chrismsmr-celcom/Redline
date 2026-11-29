# Integration model

## Current status

No agent-framework adapter, language binding, or local service is implemented yet.

## Integration responsibilities

An adapter must declare:

- which operations it can observe
- whether it runs before or after the operation
- whether it can reliably block the operation
- which payload and metadata fields it can inspect
- which transformations it can observe
- how approvals and timeouts are handled

Do not claim enforcement for an operation that the adapter cannot intercept.

## Planned integration surfaces

1. Rust library API.
2. Stable C ABI with explicit ownership, versioning, error handling, thread-safety, and
   panic containment.
3. Python and Node.js bindings.
4. Optional local service for integrations that cannot load native code.
5. MCP and coding-agent hooks.

The local service must bind to loopback by default, require local authentication, apply
request limits, and expose a versioned API. It must call the same core engine as native
bindings.

## Integration test requirements

Each adapter needs tests for normal operation, denied operation, review timeout,
duplicate events, malformed input, unavailable core, and unsupported operations.
Coverage limitations must be documented alongside the adapter.
