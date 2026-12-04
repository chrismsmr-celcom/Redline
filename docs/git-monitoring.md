# Git change monitoring

## Current scope

The `redline-git` crate provides:
- A library API for caller-provided before/after snapshots.
- `scan_staged_changes`, which reads staged Git index blobs and their corresponding
  `HEAD` versions.
- A polling watcher for Git-reported working-tree changes, with optional JSONL history.

The staged scanner evaluates the Git index, not unstaged working-tree edits. The watcher
evaluates the current working-tree copy of changed paths.

Current limitations:
- The watcher polls Git status; it does not receive native filesystem notifications.
- It cannot independently identify which process or AI agent introduced a change.
- Hooks are not installed automatically.
- Binary and non-UTF-8 content is not scanned.
- It does not guarantee that a remote branch or CI pipeline is protected.

## Continuous repository watcher

Start a local polling watcher (default interval: 1 second):

```sh
REDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY" redline-git watch
```

Optional arguments are repository path, polling interval in milliseconds, and an
optional JSONL history path:

```sh
REDLINE_FINGERPRINT_KEY="$YOUR_64_HEX_CHAR_KEY" \
  redline-git watch . 1000 ../redline-events.jsonl
```

Set `REDLINE_ACTOR_LABEL` to attach an integration-supplied label to emitted events.
This label is caller-provided metadata, not verified attribution: the watcher cannot
prove which process or AI agent made a change. Keep history outside the repository and
protect it according to your local security policy. Stop the watcher with Ctrl+C.

The watcher monitors Git-reported modified, added, deleted, renamed, and untracked paths.
It uses a polling loop rather than native filesystem events. It scans a path when its
working-tree content signature changes and compares the current text with its `HEAD`
version. It does not yet provide a dashboard, long-term event database, or process-level
attribution.

Binary/non-UTF-8 files are reported as skipped on stderr and are not scanned; treat those
paths as coverage gaps, never as clean results.

History records contain timestamps, optional actor labels, paths, line/column positions,
rule IDs, keyed fingerprints, and statuses only. They do not contain raw secrets or file
contents.

## Findings

| Status | Meaning |
| --- | --- |
| `Introduced` | Fingerprint appears in the new snapshot, but not in `HEAD`. |
| `Retained` | Fingerprint remains at the same path. |
| `RelocatedOrCopied` | Fingerprint existed in `HEAD`, but is now observed at another path. |
| `Removed` | Fingerprint existed in `HEAD` and is absent from the new snapshot. |

A move and a copy cannot be distinguished from snapshots alone. The report therefore
uses the combined status `RelocatedOrCopied`.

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
- Current detection supports UTF-8 text only; non-UTF-8 content is a coverage gap, not a clean result.
- A fingerprint is not encryption and does not make an exposed credential safe. Rotate
  credentials that may have been exposed.

## Remaining integration work

The polling watcher adds continuous observation of Git-reported working-tree changes and
optional JSONL event history. A future release can add native filesystem notifications,
a managed hook installer, CI integration, binary-aware scanning, and verifiable
agent-specific attribution. None of those capabilities is claimed by the current
implementation.
