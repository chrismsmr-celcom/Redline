# Security model

## Two independent dimensions

Confidentiality labels describe sensitivity:

- `PUBLIC`
- `INTERNAL`
- `CONFIDENTIAL`
- `SECRET`

Trust labels describe source trustworthiness:

- `TRUSTED`
- `UNTRUSTED`
- `MALICIOUS`

These dimensions must not be collapsed. For example, data may be
`CONFIDENTIAL + UNTRUSTED`.

## Detection and fingerprints

The initial detection crate scans caller-provided text in memory and reports only
metadata: rule identifier, category, confidence, source identifier, byte range, line,
column, and keyed fingerprint. It does not return matched secret values or source
excerpts and does not persist input.

Fingerprints are keyed BLAKE3 values. The caller supplies and manages the 32-byte key.
The key must remain outside the repository and should be scoped per environment or
tenant. Fingerprints are correlation identifiers, not encryption. A finding does not
prove that a credential is valid; rotate exposed credentials rather than relying on
fingerprinting.

Detection coverage is deliberately limited and cannot guarantee discovery of every
secret. Encoded, split, transformed, or dynamically assembled values may not match.

## Destination trust and egress

Source trust and destination trust are separate facts. A source marked UNTRUSTED does not automatically mean every destination is untrusted, and a TRUSTED source does not make an external destination safe. Secret egress policy must evaluate the destination explicitly. If destination trust is missing, secret network egress is treated conservatively as untrusted.

## Taint and provenance

A taint record is expected to identify the data lineage without requiring the raw
payload to be stored. Provenance edges should record parent and child identifiers,
transformation, agent, and timestamp.

Initial transformation vocabulary:

- Copy, Read, Write
- Concatenate
- Encode, Decode
- Serialize, Deserialize
- Derive
- Transfer

Lineage states are PRESERVED, PARTIAL, UNKNOWN, and LOST. The current in-memory
registry propagates the most sensitive parent classification and the least trustworthy
parent trust independently. COPY, READ, WRITE, CONCATENATE, ENCODE, DECODE,
SERIALIZE, DESERIALIZE, and TRANSFER retain PRESERVED lineage; DERIVE retains taint
but marks lineage PARTIAL; UNKNOWN retains taint and marks lineage UNKNOWN. The
registry stores identifiers and metadata only, never payloads. PRESERVED may proceed
to normal policy evaluation. PARTIAL, UNKNOWN, and LOST lineage require REVIEW in the
initial policy engine; an integration must pause or reject the operation until an
authorized approval is received. An unsupported or unobservable transformation must
not erase taint. Redline must report uncertainty rather than claim semantic tracking
it cannot prove.

## Enforcement semantics

- **ALLOW:** the integration may proceed.
- **BLOCK:** the integration must stop the operation.
- **REVIEW:** the operation must pause or be rejected until an authorized approval
  is received. Timeout behavior must be explicit; it must not silently become ALLOW.

Fail-closed behavior is meaningful only where an integration has a reliable
enforcement point. Elsewhere Redline reports a coverage gap; it must not claim to
block an operation it cannot intercept.

## Data minimization

Raw payloads, secrets, and complete file contents are not persisted or exported by
default. Persist decision metadata and lineage metadata only. Any future content
retention must be an explicit customer configuration with documented encryption,
access-control, retention, and deletion semantics.

## Threats and limitations

The design targets accidental or malicious data movement by supported AI-agent
integrations. It does not currently claim protection against arbitrary kernel-level
activity, unsupported tools, compromised hosts, or operations outside observed
integration boundaries.
