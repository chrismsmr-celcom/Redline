# ADR 0001: Rust library-first architecture

- Status: Accepted
- Date: 2026-11-29

## Context

Redline needs a small, reusable security decision engine that can be embedded by
multiple agent integrations. A mandatory service or cloud dependency would reduce
deployability and place customer data outside the customer's control.

## Decision

Use Rust for the security core and make the library the primary runtime. Add native
bindings and an optional local service for integrations that cannot load the library.
All entry points must share one policy engine.

## Consequences

- The core remains independent from storage, telemetry, and agent frameworks.
- The C ABI must define versioning, ownership, errors, thread safety, and panic
  containment before it is considered stable.
- The local service binds to loopback by default and requires local authentication.
- Integration coverage and enforcement limits must be documented per adapter.
