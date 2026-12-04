# Git change monitoring

## Current scope

The `redline-git` crate provides a first, library-level Git change analysis API.
A caller supplies before/after text snapshots for changed paths. Redline scans those
snapshots in memory and compares keyed fingerprints to classify secret findings.

It currently does **not**:
- invoke the Git executable or parse Git diffs;
- traverse a working tree or watch filesystem events;
- install Git hooks or CI workflows automatically;
- block commits or modify repository files;
- identify which process or AI agent introduced a change.

Those capabilities require explicit adapters and verified enforcement points.

## Findings

| Status | Meaning |
| --- | --- |
| `Introduced` | Fingerprint appears in the supplied after-snapshots, but not before. |
| `Retained` | Fingerprint remains at the same path. |
| `RelocatedOrCopied` | Fingerprint existed before and is now observed at a different path. |
| `Removed` | Fingerprint existed before and is absent from all supplied after-snapshots. |

A move and a copy cannot be distinguished from snapshots alone. The report therefore
uses the combined status `RelocatedOrCopied`. The comparison is only as complete as
the paths supplied by the caller. To detect a move/copy across files, pass both source
and destination paths in the same call.

## Rust usage

```rust
use redline_git::{analyze_changes, GitFileChange};

let key = [11_u8; 32]; // Example only; load a protected local key in production.
let changes = vec![GitFileChange {
    path: "config.env".into(),
    before: None,
    after: Some("TOKEN=synthetic-fixture-value".into()),
}];

let report = analyze_changes(&changes, &key);
for finding in report.findings {
    println!(
        "{}:{} status={:?} rule={} fingerprint={}",
        finding.path, finding.line, finding.status, finding.rule_id, finding.fingerprint
    );
}
```

## Security and data handling

- The caller supplies file contents; this crate does not retain them in its report.
- Findings contain paths, line/column positions, rule metadata, and keyed fingerprints only.
- The fingerprint key must be stable for intended correlation and protected outside Git.
- A different key intentionally prevents correlation across environments.
- Do not log input contents or attach source excerpts to security reports.
- A fingerprint is not encryption and does not make an exposed credential safe. Rotate
  credentials that may have been exposed.

## Next integration steps

A Git adapter can later obtain changed paths and snapshots from Git, while a pre-commit
adapter can optionally evaluate findings before a local commit. Such an adapter must
clearly distinguish advisory findings from an actual blocked commit. CI integration
can provide a separate repository policy gate. None of these integrations is claimed
by the current crate.
