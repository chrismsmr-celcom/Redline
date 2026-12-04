# Local Security API

## Scope

The optional redline-api service exposes the persistent metadata-only event store to local
dashboard clients. It does not replace the Rust library, perform detection, or enforce
agent operations. API or storage failures are never policy decisions.

## Security defaults

- Binds to 127.0.0.1:8765 by default and rejects non-loopback configured addresses.
- Requires a bearer token for every endpoint.
- Requires REDLINE_API_TOKEN to contain at least 32 bytes.
- Compares tokens with a constant-time equality primitive after checking length.
- Applies a per-client-IP limit of 120 requests per rolling 60-second window.
- Limits request bodies to 256 KiB and ingestion batches to 100 events.
- Clamps query page size to 1–500.
- Accepts only the typed SecurityEvent contract; raw secrets and source excerpts are absent.
- Returns generic errors without database details or submitted payloads.

Loopback binding is not a substitute for authentication: any local process able to reach
the port can attempt requests. Treat the token as a credential. Do not place it in URLs,
logs, shell history, screenshots, or source control. Restrict access to the database file
at the operating-system level.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| REDLINE_API_TOKEN | Required | Random bearer token, at least 32 bytes |
| REDLINE_API_ADDR | 127.0.0.1:8765 | Must use a loopback IP |
| REDLINE_EVENTS_DB | redline-events.sqlite | SQLite event database path |

PowerShell example:

    $env:REDLINE_API_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $env:REDLINE_EVENTS_DB = ".\redline-events.sqlite"
    cargo run -p redline-api

Keep the token in the process environment or an OS secret manager. Do not commit it.

## Endpoints

All endpoints require the HTTP header Authorization: Bearer <token>.

### GET /health

Returns a minimal liveness response. It does not disclose database status or event counts.

### POST /v1/events

Atomically ingest a batch of 1–100 normalized events. Request body:

    {
      "events": [
        {
          "schema_version": 1,
          "event_id": "integration-batch:0",
          "timestamp_unix_ms": 1796380000000,
          "source": "detection",
          "kind": "secret_detected",
          "severity": "high",
          "outcome": "observed",
          "integration_id": "local-agent",
          "agent_id": "agent-01",
          "session_id": "session-01",
          "resource": "src/config.rs",
          "data": {
            "type": "detection",
            "rule_id": "credential-assignment",
            "secret_kind": "credential_assignment",
            "confidence": "high",
            "fingerprint": "keyed-fingerprint-only",
            "line": 12,
            "column": 1,
            "catalogue_version": "1"
          }
        }
      ]
    }

The fingerprint is illustrative, not a real credential. Replayed event IDs are ignored.
The response reports received, inserted, and duplicate counts.

### GET /v1/events

Filters: integration_id, agent_id, session_id, kind, minimum_severity, since_unix_ms,
until_unix_ms, limit, and offset. Event kinds are secret_detected, secret_observed,
git_secret_changed, and policy_decision. Severity values are info, low, medium, high,
and critical. Results are newest first; limit is clamped to 1–500.

### GET /v1/stats

Returns the total retained event count and kind/severity breakdowns for the latest 500
events. The response includes sampled_events and a note so clients do not mistake the
recent breakdown for lifetime totals.

## Limitations

This is an initial local API, not a hardened multi-user network service. It does not
support TLS, remote binding, CORS, user roles, per-token scopes, distributed rate
limiting, cursor pagination, or encrypted SQLite files. Do not expose it through a
reverse proxy or network interface. The in-memory rate limiter resets on restart.
