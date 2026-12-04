//! Git staged-change analysis for Redline.
//!
//! The library can analyze caller-provided snapshots or read staged snapshots from a
//! local Git repository. The companion CLI exposes an optional pre-commit check.
//! No raw file contents or matched secret values are included in reports.\n\nmod watch;\npub use watch::{watch_repository, WatchEvent, WatchOptions};

use redline_detection::{scan_text, Confidence, SecretKind};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::{Command, Output};

/// Before/after text for one path reported by a Git integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFileChange {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// How a finding in the compared snapshots changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeStatus {
    Introduced,
    Retained,
    /// Content comparison cannot distinguish a move from a copy.
    RelocatedOrCopied,
    Removed,
}

/// One metadata-only finding associated with a Git change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSecretFinding {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub rule_id: &'static str,
    pub kind: SecretKind,
    pub confidence: Confidence,
    pub fingerprint: String,
    pub status: ChangeStatus,
}

/// Summary of scanning a caller-supplied set of changed file snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitScanReport {
    pub scanned_files: usize,
    pub findings: Vec<GitSecretFinding>,
}

/// Errors returned while obtaining staged content from Git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitScanError {
    GitUnavailable,
    NotARepository,
    GitCommandFailed(String),
    InvalidUtf8Path,
    InvalidUtf8Content(String),
    UnmergedPath(String),
}

impl std::fmt::Display for GitScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GitUnavailable => write!(formatter, "Git could not be started"),
            Self::NotARepository => write!(formatter, "the supplied path is not a Git repository"),
            Self::GitCommandFailed(message) => write!(formatter, "Git command failed: {message}"),
            Self::InvalidUtf8Path => write!(formatter, "a changed path is not valid UTF-8"),
            Self::InvalidUtf8Content(path) => {
                write!(formatter, "staged file is not UTF-8 text: {path}")
            }
            Self::UnmergedPath(path) => {
                write!(formatter, "path has unresolved merge stages: {path}")
            }
        }
    }
}

impl std::error::Error for GitScanError {}

/// Analyze before/after contents for a set of changed paths.
///
/// Fingerprints correlate only when the caller uses the same protected 32-byte key.
/// The result contains no file contents or matched secret values. Provide all relevant
/// changed paths together to identify cross-file moves/copies.
pub fn analyze_changes(changes: &[GitFileChange], fingerprint_key: &[u8; 32]) -> GitScanReport {
    let mut before_by_fingerprint: HashMap<String, HashSet<String>> = HashMap::new();
    let mut after_by_fingerprint: HashMap<String, HashSet<String>> = HashMap::new();
    let mut before_findings = Vec::new();
    let mut after_findings = Vec::new();

    for change in changes {
        if let Some(contents) = &change.before {
            let report = scan_text(change.path.clone(), contents, fingerprint_key);
            for finding in report.findings {
                before_by_fingerprint
                    .entry(finding.fingerprint.clone())
                    .or_default()
                    .insert(change.path.clone());
                before_findings.push(to_git_finding(finding));
            }
        }

        if let Some(contents) = &change.after {
            let report = scan_text(change.path.clone(), contents, fingerprint_key);
            for finding in report.findings {
                after_by_fingerprint
                    .entry(finding.fingerprint.clone())
                    .or_default()
                    .insert(change.path.clone());
                after_findings.push(to_git_finding(finding));
            }
        }
    }

    let mut findings = Vec::new();
    for mut finding in after_findings {
        finding.status = match before_by_fingerprint.get(&finding.fingerprint) {
            None => ChangeStatus::Introduced,
            Some(paths) if paths.contains(&finding.path) => ChangeStatus::Retained,
            Some(_) => ChangeStatus::RelocatedOrCopied,
        };
        findings.push(finding);
    }

    for mut finding in before_findings {
        if !after_by_fingerprint.contains_key(&finding.fingerprint) {
            finding.status = ChangeStatus::Removed;
            findings.push(finding);
        }
    }

    findings.sort_by(|left, right| {
        (
            &left.path,
            left.line,
            left.column,
            left.rule_id,
            status_order(left.status),
        )
            .cmp(&(
                &right.path,
                right.line,
                right.column,
                right.rule_id,
                status_order(right.status),
            ))
    });

    GitScanReport {
        scanned_files: changes.len(),
        findings,
    }
}

/// Read the staged (index) version and the current HEAD version of every changed path.
///
/// Uses Git subprocesses with argument arrays (never a shell). Renames are expanded into
/// delete/add path pairs so that fingerprint correlation can identify a relocation.
/// Only UTF-8 text files are supported by the current detector; non-UTF-8 content causes
/// an explicit error rather than being silently skipped.
///
/// The working-tree copy is intentionally ignored: this checks exactly what is staged
/// for the next commit. The caller must supply and protect the fingerprint key.
pub fn scan_staged_changes(
    repository: impl AsRef<Path>,
    fingerprint_key: &[u8; 32],
) -> Result<GitScanReport, GitScanError> {
    let repository = repository.as_ref();
    let root = git_output(repository, ["rev-parse", "--show-toplevel"])?;
    if !root.status.success() {
        return Err(GitScanError::NotARepository);
    }

    let paths_output = git_output(
        repository,
        [
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--no-renames",
            "--diff-filter=ACMRDT",
        ],
    )?;
    ensure_success(&paths_output, "could not list staged paths")?;

    let mut changes = Vec::new();
    for raw_path in paths_output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
    {
        let path = std::str::from_utf8(raw_path)
            .map_err(|_| GitScanError::InvalidUtf8Path)?
            .to_owned();

        let unmerged = git_output(repository, ["ls-files", "--unmerged", "--", &path])?;
        ensure_success(&unmerged, "could not inspect merge state")?;
        if !unmerged.stdout.is_empty() {
            return Err(GitScanError::UnmergedPath(path));
        }

        let before_spec = format!("HEAD:{path}");
        let before = if object_exists(repository, &before_spec)? {
            Some(read_git_text(repository, &before_spec, &path)?)
        } else {
            None
        };

        let index_spec = format!(":{path}");
        let after = if object_exists(repository, &index_spec)? {
            Some(read_git_text(repository, &index_spec, &path)?)
        } else {
            None
        };

        changes.push(GitFileChange {
            path,
            before,
            after,
        });
    }

    Ok(analyze_changes(&changes, fingerprint_key))
}

fn object_exists(repository: &Path, object: &str) -> Result<bool, GitScanError> {
    let output = git_output(repository, ["cat-file", "-e", object])?;
    Ok(output.status.success())
}

fn read_git_text(repository: &Path, object: &str, path: &str) -> Result<String, GitScanError> {
    let output = git_output(repository, ["show", object])?;
    ensure_success(&output, "could not read a Git blob")?;
    String::from_utf8(output.stdout).map_err(|_| GitScanError::InvalidUtf8Content(path.to_owned()))
}

fn git_output<const N: usize>(
    repository: &Path,
    arguments: [&str; N],
) -> Result<Output, GitScanError> {
    Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .output()
        .map_err(|_| GitScanError::GitUnavailable)
}

fn ensure_success(output: &Output, context: &str) -> Result<(), GitScanError> {
    if output.status.success() {
        Ok(())
    } else {
        let details = String::from_utf8_lossy(&output.stderr);
        Err(GitScanError::GitCommandFailed(format!(
            "{context}: {}",
            details.trim()
        )))
    }
}

fn to_git_finding(finding: redline_detection::DetectionFinding) -> GitSecretFinding {
    GitSecretFinding {
        path: finding.source,
        line: finding.line,
        column: finding.column,
        rule_id: finding.rule_id,
        kind: finding.kind,
        confidence: finding.confidence,
        fingerprint: finding.fingerprint,
        status: ChangeStatus::Retained,
    }
}

fn status_order(status: ChangeStatus) -> u8 {
    match status {
        ChangeStatus::Introduced => 0,
        ChangeStatus::RelocatedOrCopied => 1,
        ChangeStatus::Retained => 2,
        ChangeStatus::Removed => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [11; 32];
    const TOKEN: &str = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";

    fn change(path: &str, before: Option<&str>, after: Option<&str>) -> GitFileChange {
        GitFileChange {
            path: path.to_owned(),
            before: before.map(str::to_owned),
            after: after.map(str::to_owned),
        }
    }

    #[test]
    fn identifies_a_new_secret_in_a_new_file() {
        let report = analyze_changes(
            &[change("config.env", None, Some(&format!("TOKEN={TOKEN}")))],
            &KEY,
        );
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status, ChangeStatus::Introduced);
        assert_eq!(report.findings[0].path, "config.env");
        assert!(!format!("{report:?}").contains(TOKEN));
    }

    #[test]
    fn identifies_a_retained_secret() {
        let contents = format!("TOKEN={TOKEN}");
        let report = analyze_changes(
            &[change("config.env", Some(&contents), Some(&contents))],
            &KEY,
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status, ChangeStatus::Retained);
    }

    #[test]
    fn identifies_a_secret_moved_or_copied_between_changed_paths() {
        let old = format!("TOKEN={TOKEN}");
        let report = analyze_changes(
            &[
                change("old.env", Some(&old), None),
                change("new.env", None, Some(&old)),
            ],
            &KEY,
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status, ChangeStatus::RelocatedOrCopied);
        assert_eq!(report.findings[0].path, "new.env");
    }

    #[test]
    fn identifies_a_removed_secret() {
        let old = format!("TOKEN={TOKEN}");
        let report = analyze_changes(&[change("config.env", Some(&old), Some(""))], &KEY);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status, ChangeStatus::Removed);
    }

    #[test]
    fn same_value_with_different_key_does_not_correlate() {
        let old = format!("TOKEN={TOKEN}");
        let before = analyze_changes(&[change("config.env", Some(&old), Some(&old))], &KEY);
        let other_key = [12; 32];
        let after = analyze_changes(&[change("config.env", Some(&old), Some(&old))], &other_key);
        assert_ne!(
            before.findings[0].fingerprint,
            after.findings[0].fingerprint
        );
    }

    #[test]
    fn empty_changes_produce_an_empty_report() {
        let report = analyze_changes(&[], &KEY);
        assert_eq!(report.scanned_files, 0);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn scans_the_staged_index_in_a_real_git_repository() {
        use std::fs;
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let repository =
            std::env::temp_dir().join(format!("redline-git-test-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&repository).unwrap();

        let run_git = |arguments: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(&repository)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };

        run_git(&["init", "--quiet"]);
        run_git(&["config", "user.name", "Redline Test"]);
        run_git(&["config", "user.email", "redline-test@example.invalid"]);
        fs::write(repository.join("settings.env"), "APP_MODE=local\\n").unwrap();
        run_git(&["add", "settings.env"]);
        run_git(&["commit", "--quiet", "-m", "baseline"]);

        let token = format!("TOKEN={TOKEN}\\n");
        fs::write(repository.join("settings.env"), &token).unwrap();
        run_git(&["add", "settings.env"]);

        // The scanner must read the index, not a later unstaged working-tree edit.
        fs::write(repository.join("settings.env"), "APP_MODE=unstaged\\n").unwrap();

        let report = scan_staged_changes(&repository, &KEY).unwrap();
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status, ChangeStatus::Introduced);
        assert_eq!(report.findings[0].path, "settings.env");
        assert!(!format!("{report:?}").contains(TOKEN));

        fs::remove_dir_all(repository).unwrap();
    }
}
