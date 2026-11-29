# Telemetry

## Current status

No telemetry exporter is implemented yet.

## Design requirements

Telemetry is customer-configured and disabled unless explicitly enabled. OpenTelemetry
(OTLP) is the preferred integration boundary, allowing the customer to route data to
their own collector and onward to their observability or SIEM systems.

- Export asynchronously outside the decision path.
- Redact before enqueueing or exporting.
- Do not export raw secrets or complete payloads by default.
- Use bounded queues and explicit backpressure/drop behavior.
- Expose queue saturation and dropped-event counters.
- Telemetry failure must never change a security decision.
- No default export to a Cerbere- or Redline-operated endpoint.

Telemetry configuration and retention remain under customer control.
