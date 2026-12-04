# Git change monitoring

## Current scope

The `redline-git` crate provides two ways to analyze Git changes:

- A library API for caller-provided before/after snapshots.
- `scan_staged_changes`, which reads the Git index and the corresponding `HEAD` blobs
  directly from a local repository using Git subprocesses.

The `redline-git` binary exposes `check-staged`, a small command suitable for a local
pre-commit hook. It evaluates the staged index, not unstaged working-tree edits.

It currently does **not**:
- receive native filesystem notifications (the watcher polls Git status instead);
- identify which process or AI agent introduced a change;
- install hooks automatically;
- scan binary or non-UTF-8 file content;
- guarantee that a remote branch or CI pipeline is protected.

## Continuous repository watcher\n\nStart a local polling watcher (default interval: 1 second):\n\n```sh\nREDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY" redline-git watch\n```\n\nOptional arguments are repository path, polling interval in milliseconds, and an\noptional JSONL history path:\n\n```sh\nREDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY" \\\n  redline-git watch . 1000 ../redline-events.jsonl\n```\n\nSet `REDLINE_ACTOR_LABEL` to attach an integration-supplied label to emitted events.\nThis label is caller-provided metadata, not verified attribution: the watcher cannot\nprove which process or AI agent made a change. Keep history outside the repository and\nprotect it according to your local security policy. Stop the watcher with Ctrl+C.\n\nThe watcher monitors Git-reported modified, added, deleted, renamed, and untracked paths.\nIt uses a polling loop rather than native filesystem events. It scans a path when its\nworking-tree content signature changes and compares the current text with its `HEAD`\nversion. It does not yet provide a dashboard, long-term event database, or process-level\nattribution. Binary/non-UTF-8 files are reported as skipped on stderr and are not scanned;\ntreat those paths as coverage gaps, never as clean results.\n\nHistory records contain timestamps, optional actor labels, paths, line/column positions,\nrule IDs, keyed fingerprints, and statuses only. They do not contain raw secrets or file\ncontents.\n\n## Findings

| Status | Meaning |
| --- | --- |
| `Introduced` | Fingerprint appears in the staged snapshot, but not in `HEAD`. |
| `Retained` | Fingerprint remains at the same path. |
| `RelocatedOrCopied` | Fingerprint existed in `HEAD`, but is now observed at another path. |
| `Removed` | Fingerprint existed in `HEAD` and is absent from the staged snapshot. |

A move and a copy cannot be distinguished from snapshots alone. The report therefore
uses the combined status `RelocatedOrCopied`. The current adapter expands renames into
delete/add paths so keyed fingerprints can correlate the old and new locations.

## CLI: staged pre-commit check

Build or install the binary:

```sh
cargo install --path crates/redline-git
```

Provide a stable 32-byte key as 64 hexadecimal characters through the environment
variable `REDLINE_FINGERPRINT_KEY`. Keep this key in an OS secret manager or a protected
shell environment; do not commit it, put it in a tracked `.env` file, or print it in CI
logs. A different key will produce different fingerprints and cannot correlate findings
with previous scans.

Run a staged scan manually:

```sh
REDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY" redline-git check-staged
```

The command prints metadata-only findings. It exits with:
- `0` when no newly introduced or relocated/copied secret is detected;
- `1` when a new or relocated/copied secret is detected;
- `2` when the scan cannot be completed safely (for example, Git is unavailable,
  the index has unresolved merge entries, or staged text is not UTF-8).

Existing secrets that remain at the same path are reported but do not currently block
the commit. Removed findings are informational.

### Optional local Git hook

After installing the binary, create `.githooks/pre-commit` in the repository:

```sh
#!/bin/sh
set -eu
: "${REDLINE_FINGERPRINT_KEY:?REDLINE_FINGERPRINT_KEY must be configured}"
exec redline-git check-staged
```

Then activate it locally:

```sh
chmod +x .githooks/pre-commit
git config core.hooksPath .githooks
```

The hook runs only on machines where the user has configured this Git hook path, installed
the binary, and made the key available to the Git process. It is not automatically
installed for other contributors. On Windows, use Git Bash or an equivalent compatible
shell for this example.

## Rust library usage

```rust
use redline_git::scan_staged_changes;

let key = [11_u8; 32]; // Example only; load a protected local key in production.
let report = scan_staged_changes(".", &key)?;

for finding in report.findings {
    println!(
        "{}:{} status={:?} fingerprint={}",
        finding.path, finding.line, finding.status, finding.fingerprint
    );
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Security and data handling

- Git blob contents are read into memory for scanning and are not included in reports.
- Findings contain paths, line/column positions, rule metadata, and keyed fingerprints only.
- The fingerprint key must be stable for intended correlation and protected outside Git.
- A different key intentionally prevents correlation across environments.
- The adapter invokes Git with argument arrays and does not execute a shell command.
- Current detection supports UTF-8 text only; non-UTF-8 staged content fails the scan
  rather than being silently treated as clean.
- A fingerprint is not encryption and does not make an exposed credential safe. Rotate
  credentials that may have been exposed.

## Remaining integration work

The staged scanner is a local repository adapter and the CLI can serve as a manually
configured local pre-commit gate. A future release can add a managed installer, CI
integration, binary-aware scanning, and agent-specific attribution. None of those
capabilities is claimed by the current implementation.
