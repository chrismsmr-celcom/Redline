# Security policy

## Reporting a vulnerability

Do not open a public issue for an exploitable vulnerability or include credentials,
secrets, customer data, or sensitive payloads in a report.

Use GitHub's private vulnerability reporting feature for this repository. Include:

- affected commit or version
- environment and integration involved
- reproducible steps or a minimal proof of concept
- expected and observed security behavior
- impact and any known mitigations

## Scope

Security reports are especially relevant to event validation, secret detection,
taint/provenance propagation, policy evaluation, approval handling, storage, FFI,
local-service authentication, and enforcement adapters.

## Disclosure

Please allow maintainers reasonable time to investigate and prepare a fix before
public disclosure. Do not test against systems or data you do not own or have
permission to assess.
