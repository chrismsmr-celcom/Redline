# Secret detection

## Scope

The first detector catalogue is intentionally conservative and deterministic. It scans
caller-provided UTF-8 text in memory and reports metadata for known credential formats
and credential-like assignments.

Initial rules:

| Rule | Category | Confidence |
| --- | --- | --- |
| aws-access-key-id | AWS access key ID | High |
| github-token | GitHub token | High |
| slack-token | Slack token | High |
| stripe-secret-key | Stripe secret key | High |
| google-api-key | Google API key | High |
| json-web-token | JWT-shaped value | Medium |
| private-key-marker | Private key header marker | High |
| credential-assignment | Common credential assignment | Medium |

A match is an indicator, not proof that a credential is active or valid. The private-key
rule detects the PEM header marker only; it does not parse or validate key material.
The initial release does not claim exhaustive detection and does not include generic
entropy scanning.

## Data handling

- The scanner accepts text from its caller; it does not read files or traverse a repository.
- Findings contain a source identifier, byte range, one-based line and byte column,
  rule identifier, category, confidence, and keyed fingerprint.
- Findings never contain the matched value or surrounding source excerpt.
- The crate does not write files, send network requests, or persist scan contents.
- Callers must avoid logging the original input or error context containing secrets.

## Fingerprints

Each finding includes a keyed BLAKE3 fingerprint. The caller supplies a 32-byte key.
Using the same key allows correlation of the same value across scans; using different
keys prevents straightforward cross-environment correlation.

The key is not stored by the detector. Integrations must generate, protect, rotate, and
scope it locally. Do not commit it to Git or share it between unrelated tenants.
A keyed fingerprint is an identifier, not encryption and not a replacement for secret
rotation after exposure.

## Rust usage

```rust
use redline_detection::scan_text;

let fingerprint_key = [7_u8; 32]; // Example only; load a protected local key in production.
let report = scan_text(
    "src/config.rs",
    "let token = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\";",
    &fingerprint_key,
);

for finding in report.findings {
    println!(
        "{}:{} rule={} fingerprint={}",
        finding.source, finding.line, finding.rule_id, finding.fingerprint
    );
}
```

## Known limitations

- Only the built-in catalogue is scanned; provider formats evolve.
- Obfuscated, split, encrypted, encoded, or dynamically assembled secrets may not match.
- A detected value may be a fixture or a revoked credential.
- The scanner does not yet watch Git changes or integrate with an agent runtime.
- Detection alone does not block an operation. Enforcement requires a supported integration
  with a verified enforcement point.

## Test policy

Tests use synthetic fixtures only. Never add a real credential, even if it has been revoked.
