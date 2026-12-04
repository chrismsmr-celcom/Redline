//! Metadata-only analysis of caller-provided Git file snapshots.
//!
//! This crate does not invoke Git, traverse repositories, install hooks, or block commits.
//! Callers provide before/after text for changed files; contents are scanned in memory and
//! are not included in the returned report.

use redline_detection::{scan_text, Confidence, SecretKind};
use std::collections::{HashMap, HashSet};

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
    /// Fingerprint did not occur in any supplied before-snapshot.
    Introduced,
    /// Fingerprint existed at this same path before and remains here.
    Retained,
    /// Fingerprint existed before, but is now observed at another path.
    /// This can indicate a move or copy; content comparison alone cannot distinguish them.
    RelocatedOrCopied,
    /// Fingerprint existed before and is absent from all supplied after-snapshots.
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

/// Analyze before/after contents for a set of changed paths.
///
/// Fingerprints correlate only when the caller uses the same protected 32-byte key as
/// previous scans. The result contains no file contents or matched secret values.
/// Provide all relevant changed paths together to identify cross-file moves/copies.
///
/// This is an analysis library, not a Git watcher or pre-commit hook. It makes no claim
/// that a commit was blocked or that an AI agent performed a particular operation.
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
        let before = analyze_changes(
            &[change("config.env", Some(&old), Some(&old))],
            &KEY,
        );
        let other_key = [12; 32];
        let after = analyze_changes(
            &[change("config.env", Some(&old), Some(&old))],
            &other_key,
        );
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
}
