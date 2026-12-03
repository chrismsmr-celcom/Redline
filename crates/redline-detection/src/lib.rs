//! Local-first secret detection for Redline.
//!
//! The scanner processes caller-provided text in memory. Findings contain locations,
//! rule metadata, and keyed fingerprints only; matched secret values and source
//! excerpts are never returned or persisted by this crate.

use blake3::keyed_hash;
use regex::Regex;
use std::sync::OnceLock;

/// Current version of the detector rule catalogue.
pub const DETECTOR_CATALOGUE_VERSION: &str = "1";

/// Confidence assigned by a detector rule, not a guarantee that a value is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Medium,
    High,
}

/// Broad category assigned to a detected value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    AwsAccessKeyId,
    GitHubToken,
    SlackToken,
    StripeSecretKey,
    GoogleApiKey,
    JsonWebToken,
    PrivateKeyMarker,
    CredentialAssignment,
}

/// A metadata-only detection result.
///
/// No matched value, surrounding source text, or raw payload is included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionFinding {
    pub rule_id: &'static str,
    pub kind: SecretKind,
    pub confidence: Confidence,
    pub source: String,
    /// One-based line number.
    pub line: usize,
    /// One-based byte column. This is a byte offset, not a Unicode character count.
    pub column: usize,
    /// Zero-based byte range in the scanned UTF-8 input.
    pub byte_start: usize,
    pub byte_end: usize,
    /// Keyed BLAKE3 fingerprint. The key is supplied by the caller and is not retained.
    pub fingerprint: String,
}

/// Summary of one in-memory scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionReport {
    pub catalogue_version: &'static str,
    pub source: String,
    pub scanned_bytes: usize,
    pub findings: Vec<DetectionFinding>,
}

struct Rule {
    id: &'static str,
    kind: SecretKind,
    confidence: Confidence,
    pattern: Regex,
    capture_group: Option<usize>,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        [
            (
                "aws-access-key-id",
                SecretKind::AwsAccessKeyId,
                Confidence::High,
                r"\bAKIA[0-9A-Z]{16}\b",
                None,
            ),
            (
                "github-token",
                SecretKind::GitHubToken,
                Confidence::High,
                r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b",
                None,
            ),
            (
                "slack-token",
                SecretKind::SlackToken,
                Confidence::High,
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
                None,
            ),
            (
                "stripe-secret-key",
                SecretKind::StripeSecretKey,
                Confidence::High,
                r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b",
                None,
            ),
            (
                "google-api-key",
                SecretKind::GoogleApiKey,
                Confidence::High,
                r"\bAIza[0-9A-Za-z_-]{30,}\b",
                None,
            ),
            (
                "json-web-token",
                SecretKind::JsonWebToken,
                Confidence::Medium,
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                None,
            ),
            (
                "private-key-marker",
                SecretKind::PrivateKeyMarker,
                Confidence::High,
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
                None,
            ),
            (
                "credential-assignment",
                SecretKind::CredentialAssignment,
                Confidence::Medium,
                r#"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{12,})"#,
                Some(1),
            ),
        ]
        .into_iter()
        .map(
            |(id, kind, confidence, pattern, capture_group)| Rule {
                id,
                kind,
                confidence,
                pattern: Regex::new(pattern).expect("built-in detector regex must compile"),
                capture_group,
            },
        )
        .collect()
    })
}

/// Scan UTF-8 text without retaining it.
///
/// fingerprint_key must be a stable, locally managed 32-byte key if fingerprints
/// need to correlate the same secret across scans. Keep this key outside the
/// repository and do not reuse it across unrelated customers or tenants.
pub fn scan_text(
    source: impl Into<String>,
    text: &str,
    fingerprint_key: &[u8; 32],
) -> DetectionReport {
    let source = source.into();
    let mut findings = Vec::new();

    for rule in rules() {
        for captures in rule.pattern.captures_iter(text) {
            let Some(matched) = rule
                .capture_group
                .and_then(|group| captures.get(group))
                .or_else(|| captures.get(0))
            else {
                continue;
            };

            let start = matched.start();
            let end = matched.end();
            let prefix = &text[..start];
            let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
            let column = prefix
                .rsplit('\n')
                .next()
                .map_or(1, |last_line| last_line.len() + 1);
            let digest = keyed_hash(fingerprint_key, matched.as_str().as_bytes());

            findings.push(DetectionFinding {
                rule_id: rule.id,
                kind: rule.kind,
                confidence: rule.confidence,
                source: source.clone(),
                line,
                column,
                byte_start: start,
                byte_end: end,
                fingerprint: to_hex(digest.as_bytes()),
            });
        }
    }

    findings.sort_by(|left, right| {
        (left.byte_start, left.byte_end, left.rule_id).cmp(&(
            right.byte_start,
            right.byte_end,
            right.rule_id,
        ))
    });

    DetectionReport {
        catalogue_version: DETECTOR_CATALOGUE_VERSION,
        source,
        scanned_bytes: text.len(),
        findings,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [7; 32];

    #[test]
    fn detects_common_provider_tokens_without_returning_values() {
        let source = "src/config.rs";
        let token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        let input = format!("let credential = \"{token}\";");
        let report = scan_text(source, &input, &TEST_KEY);

        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.rule_id, "github-token");
        assert_eq!(finding.kind, SecretKind::GitHubToken);
        assert_eq!(finding.line, 1);
        assert_eq!(&input[finding.byte_start..finding.byte_end], token);
        assert!(!format!("{finding:?}").contains(token));
        assert_eq!(finding.fingerprint.len(), 64);
    }

    #[test]
    fn detects_multiple_secret_families_in_deterministic_order() {
        let input = concat!(
            "AWS=AKIAABCDEFGHIJKLMNOP\n",
            "STRIPE=sk_live_1234567890abcdefghijkl\n",
            "SLACK=xoxb-1234567890-abcdefghijkl"
        );
        let report = scan_text("fixture.env", input, &TEST_KEY);

        assert_eq!(report.findings.len(), 3);
        assert!(report
            .findings
            .windows(2)
            .all(|pair| pair[0].byte_start <= pair[1].byte_start));
    }

    #[test]
    fn detects_credential_assignment_value_only() {
        let value = "local-test-password-value";
        let input = format!("password=\"{value}\"");
        let report = scan_text("settings.toml", &input, &TEST_KEY);

        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "credential-assignment")
            .expect("credential assignment should be detected");
        assert_eq!(&input[finding.byte_start..finding.byte_end], value);
    }

    #[test]
    fn reports_correct_line_and_byte_column() {
        let input = "first line\n  token=AKIAABCDEFGHIJKLMNOP";
        let report = scan_text("fixture.txt", input, &TEST_KEY);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "aws-access-key-id")
            .unwrap();

        assert_eq!(finding.line, 2);
        assert_eq!(finding.column, 9);
    }

    #[test]
    fn fingerprints_are_keyed_and_stable_for_the_same_key() {
        let input = "token=AKIAABCDEFGHIJKLMNOP";
        let first = scan_text("a", input, &TEST_KEY);
        let second = scan_text("b", input, &TEST_KEY);
        let other_key = [9; 32];
        let third = scan_text("a", input, &other_key);

        assert_eq!(
            first.findings[0].fingerprint,
            second.findings[0].fingerprint
        );
        assert_ne!(
            first.findings[0].fingerprint,
            third.findings[0].fingerprint
        );
    }

    #[test]
    fn does_not_report_plain_text_without_matching_patterns() {
        let report = scan_text(
            "README.md",
            "This project protects application data.",
            &TEST_KEY,
        );
        assert!(report.findings.is_empty());
    }

    #[test]
    fn detects_private_key_markers_without_capturing_key_material() {
        let input = "-----BEGIN PRIVATE KEY-----\nexample-material";
        let report = scan_text("key.pem", input, &TEST_KEY);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.kind == SecretKind::PrivateKeyMarker)
            .unwrap();

        assert_eq!(
            &input[finding.byte_start..finding.byte_end],
            "-----BEGIN PRIVATE KEY-----"
        );
        assert!(!format!("{finding:?}").contains("example-material"));
    }
}
