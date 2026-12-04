//! Polling-based working-tree monitor for local Git repositories.
//!
//! The watcher inspects Git-reported changed paths and emits metadata-only findings.
//! It does not attribute changes to a process or agent unless the caller supplies a label.

use crate::{analyze_changes, GitFileChange, GitScanError, GitSecretFinding};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A metadata-only event emitted when a changed working-tree file is scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    pub observed_at_unix_ms: u128,
    pub actor: Option<String>,
    pub finding: GitSecretFinding,
}

/// Options for the polling watcher.
#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// Polling interval. Values below 250 ms are clamped to 250 ms.
    pub interval: Duration,
    /// Optional JSONL history file. Prefer a path outside the monitored repository.
    pub history_file: Option<PathBuf>,
    /// Optional integration-supplied actor label. This is a caller assertion, not
    /// independently verified process attribution.
    pub actor: Option<String>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1),
            history_file: None,
            actor: None,
        }
    }
}

/// Continuously monitor changed tracked and untracked paths in a local Git repository.
///
/// The callback receives only finding metadata. The optional JSONL history contains
/// timestamps, actor labels, paths, rule IDs, keyed fingerprints, and change statuses;
/// it never contains file contents or matched secret values. Stop the process with
/// the operating system's normal interrupt mechanism.
pub fn watch_repository(
    repository: impl AsRef<Path>,
    fingerprint_key: &[u8; 32],
    options: WatchOptions,
    mut on_event: impl FnMut(&WatchEvent),
) -> Result<(), GitScanError> {
    let repository = repository.as_ref();
    let root = super::git_output(repository, ["rev-parse", "--show-toplevel"])?;
    if !root.status.success() {
        return Err(GitScanError::NotARepository);
    }

    let interval = options.interval.max(Duration::from_millis(250));
    let mut signatures: HashMap<String, u64> = HashMap::new();
    let mut history = match &options.history_file {
        Some(path) => Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|error| {
                    GitScanError::GitCommandFailed(format!("could not open history file: {error}"))
                })?,
        ),
        None => None,
    };

    eprintln!(
        "REDLINE watch active; polling every {} ms",
        interval.as_millis()
    );
    loop {
        let changed = changed_paths(repository)?;
        let mut changes = Vec::new();
        let mut next_signatures = HashSet::new();

        for path in changed {
            let absolute = repository.join(&path);
            let after_bytes = match fs::read(&absolute) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    eprintln!("REDLINE: cannot read changed path {path}: {error}");
                    continue;
                }
            };

            let signature = signature_for(after_bytes.as_deref());
            next_signatures.insert(path.clone());
            if signatures.get(&path) == Some(&signature) {
                continue;
            }
            signatures.insert(path.clone(), signature);

            let before_spec = format!("HEAD:{path}");
            let before = if super::object_exists(repository, &before_spec)? {
                match super::read_git_text(repository, &before_spec, &path) {
                    Ok(text) => Some(text),
                    Err(GitScanError::InvalidUtf8Content(_)) => {
                        eprintln!("REDLINE: skipped non-UTF-8 HEAD content: {path}");
                        None
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };

            let after = match after_bytes {
                Some(bytes) => match String::from_utf8(bytes) {
                    Ok(text) => Some(text),
                    Err(_) => {
                        eprintln!("REDLINE: skipped non-UTF-8 working-tree content: {path}");
                        None
                    }
                },
                None => None,
            };

            // A binary or unreadable side is not treated as a clean scan. The path is
            // skipped and reported to stderr so operators know coverage is incomplete.
            if before.is_none() && after.is_none() && absolute.exists() {
                continue;
            }
            changes.push(GitFileChange {
                path,
                before,
                after,
            });
        }

        // Forget signatures for paths no longer reported as changed, allowing a later
        // edit to the same path to produce a fresh observation.
        signatures.retain(|path, _| next_signatures.contains(path));

        if !changes.is_empty() {
            let report = analyze_changes(&changes, fingerprint_key);
            for finding in report.findings {
                let event = WatchEvent {
                    observed_at_unix_ms: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis(),
                    actor: options.actor.clone(),
                    finding,
                };
                if let Some(file) = history.as_mut() {
                    writeln!(file, "{}", event_json(&event)).map_err(|error| {
                        GitScanError::GitCommandFailed(format!(
                            "could not append history event: {error}"
                        ))
                    })?;
                    file.flush().map_err(|error| {
                        GitScanError::GitCommandFailed(format!(
                            "could not flush history event: {error}"
                        ))
                    })?;
                }
                on_event(&event);
            }
        }
        thread::sleep(interval);
    }
}

fn changed_paths(repository: &Path) -> Result<Vec<String>, GitScanError> {
    let output = super::git_output(
        repository,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    super::ensure_success(&output, "could not read working-tree status")?;

    let records: Vec<&[u8]> = output.stdout.split(|byte| *byte == 0).collect();
    let mut paths = Vec::new();
    let mut index = 0;
    while index < records.len() {
        let record = records[index];
        index += 1;
        if record.is_empty() {
            continue;
        }
        if record.len() < 4 || record[2] != b' ' {
            return Err(GitScanError::GitCommandFailed(
                "Git returned an invalid porcelain status record".to_owned(),
            ));
        }
        let path = std::str::from_utf8(&record[3..])
            .map_err(|_| GitScanError::InvalidUtf8Path)?
            .to_owned();
        paths.push(path);

        // In -z porcelain output, a rename/copy record is followed by the source path.
        if record[0] == b'R' || record[0] == b'C' || record[1] == b'R' || record[1] == b'C' {
            index += 1;
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn signature_for(bytes: Option<&[u8]>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn event_json(event: &WatchEvent) -> String {
    let actor = event
        .actor
        .as_deref()
        .map(json_string)
        .unwrap_or_else(|| "null".to_owned());
    format!(
        "{{\"observed_at_unix_ms\":{},\"actor\":{},\"path\":{},\"line\":{},\"column\":{},\"rule_id\":{},\"fingerprint\":{},\"status\":{}}}",
        event.observed_at_unix_ms,
        actor,
        json_string(&event.finding.path),
        event.finding.line,
        event.finding.column,
        json_string(event.finding.rule_id),
        json_string(&event.finding.fingerprint),
        json_string(&format!("{:?}", event.finding.status)),
    )
}

fn json_string(value: &str) -> String {
    let mut output = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escaping_keeps_paths_on_one_line() {
        assert_eq!(json_string("simple"), r#""simple""#);
    }

    #[test]
    fn signatures_change_when_content_changes() {
        assert_ne!(signature_for(Some(b"one")), signature_for(Some(b"two")));
        assert_eq!(signature_for(None), signature_for(None));
    }
}
