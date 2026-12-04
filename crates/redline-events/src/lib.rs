//! Normalized, metadata-only security events for Redline.
//!
//! This crate translates observations from detection, lineage, Git monitoring, and
//! policy evaluation into one versioned event contract. It never accepts raw payloads
//! or matched secret values. Event IDs and timestamps are supplied by the integration.

use redline_core::{Decision, DecisionAction, ReasonCode};
use redline_detection::{Confidence, DetectionReport, SecretKind};
use redline_git::{ChangeStatus, WatchEvent};
use redline_lineage::SecretObservation;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// Current version of the normalized security event schema.
pub const CURRENT_SECURITY_EVENT_SCHEMA_VERSION: u16 = 1;

/// Component that produced the observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Detection,
    Lineage,
    GitWatcher,
    PolicyEngine,
}

/// Normalized category for dashboards, alert routing, and aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    SecretDetected,
    SecretObserved,
    GitSecretChanged,
    PolicyDecision,
}

/// Severity is a triage hint, not a statement that an operation was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// What the producing component actually did or observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOutcome {
    Observed,
    Allowed,
    Blocked,
    ReviewRequired,
}

/// Typed metadata payload. No variant can contain a source excerpt or raw secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventData {
    Detection {
        rule_id: String,
        secret_kind: String,
        confidence: String,
        fingerprint: String,
        line: usize,
        column: usize,
        catalogue_version: String,
    },
    Lineage {
        rule_id: String,
        secret_kind: String,
        fingerprint: String,
        taint_id: String,
        location: String,
        newly_recorded: bool,
    },
    Git {
        path: String,
        rule_id: String,
        secret_kind: String,
        fingerprint: String,
        line: usize,
        column: usize,
        change_status: String,
        actor_label: Option<String>,
    },
    Policy {
        action: String,
        reason: String,
    },
}

/// Context supplied by the integration when translating observations.
///
/// The prefix must be unique for the producing batch. The engine appends a stable
/// per-item index, allowing retries to deduplicate when the same prefix is reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventContext {
    pub event_id_prefix: String,
    pub timestamp_unix_ms: u64,
    pub integration_id: String,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
}

impl EventContext {
    pub fn validate(&self) -> Result<(), EventValidationError> {
        if self.event_id_prefix.trim().is_empty() {
            return Err(EventValidationError::MissingEventId);
        }
        if self.integration_id.trim().is_empty() {
            return Err(EventValidationError::MissingIntegrationId);
        }
        if self
            .agent_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(EventValidationError::EmptyAgentId);
        }
        if self
            .session_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(EventValidationError::EmptySessionId);
        }
        Ok(())
    }

    fn event_id(&self, index: usize) -> String {
        format!("{}:{index}", self.event_id_prefix)
    }
}

/// One normalized security event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    pub schema_version: u16,
    pub event_id: String,
    pub timestamp_unix_ms: u64,
    pub source: EventSource,
    pub kind: EventKind,
    pub severity: Severity,
    pub outcome: EventOutcome,
    pub integration_id: String,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    /// Resource or location identifier, never file contents.
    pub resource: String,
    pub data: EventData,
}

impl SecurityEvent {
    pub fn validate(&self) -> Result<(), EventValidationError> {
        if self.schema_version != CURRENT_SECURITY_EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::UnsupportedSchemaVersion);
        }
        if self.event_id.trim().is_empty() {
            return Err(EventValidationError::MissingEventId);
        }
        if self.integration_id.trim().is_empty() {
            return Err(EventValidationError::MissingIntegrationId);
        }
        if self.resource.trim().is_empty() {
            return Err(EventValidationError::MissingResource);
        }
        if self
            .agent_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(EventValidationError::EmptyAgentId);
        }
        if self
            .session_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(EventValidationError::EmptySessionId);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventValidationError {
    UnsupportedSchemaVersion,
    MissingEventId,
    MissingIntegrationId,
    MissingResource,
    EmptyAgentId,
    EmptySessionId,
}

impl fmt::Display for EventValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedSchemaVersion => "unsupported security event schema version",
            Self::MissingEventId => "event ID must not be empty",
            Self::MissingIntegrationId => "integration ID must not be empty",
            Self::MissingResource => "event resource must not be empty",
            Self::EmptyAgentId => "agent ID must not be empty when provided",
            Self::EmptySessionId => "session ID must not be empty when provided",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for EventValidationError {}

/// Translate a detector report into one event per finding.
pub fn events_from_detection(
    report: &DetectionReport,
    context: &EventContext,
) -> Result<Vec<SecurityEvent>, EventValidationError> {
    context.validate()?;
    report
        .findings
        .iter()
        .enumerate()
        .map(|(index, finding)| {
            let event = SecurityEvent {
                schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
                event_id: context.event_id(index),
                timestamp_unix_ms: context.timestamp_unix_ms,
                source: EventSource::Detection,
                kind: EventKind::SecretDetected,
                severity: severity_for_confidence(finding.confidence),
                outcome: EventOutcome::Observed,
                integration_id: context.integration_id.clone(),
                agent_id: context.agent_id.clone(),
                session_id: context.session_id.clone(),
                resource: finding.source.clone(),
                data: EventData::Detection {
                    rule_id: finding.rule_id.to_owned(),
                    secret_kind: secret_kind_name(finding.kind).to_owned(),
                    confidence: confidence_name(finding.confidence).to_owned(),
                    fingerprint: finding.fingerprint.clone(),
                    line: finding.line,
                    column: finding.column,
                    catalogue_version: report.catalogue_version.to_owned(),
                },
            };
            event.validate()?;
            Ok(event)
        })
        .collect()
}

/// Translate lineage observations. Existing observations are retained as events too:
/// they are useful for audit history, while newly_recorded distinguishes graph changes.
pub fn events_from_lineage(
    observations: &[SecretObservation],
    context: &EventContext,
) -> Result<Vec<SecurityEvent>, EventValidationError> {
    context.validate()?;
    observations
        .iter()
        .enumerate()
        .map(|(index, observation)| {
            let event = SecurityEvent {
                schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
                event_id: context.event_id(index),
                timestamp_unix_ms: context.timestamp_unix_ms,
                source: EventSource::Lineage,
                kind: EventKind::SecretObserved,
                severity: severity_for_confidence(observation.confidence),
                outcome: EventOutcome::Observed,
                integration_id: context.integration_id.clone(),
                agent_id: context.agent_id.clone(),
                session_id: context.session_id.clone(),
                resource: observation.location.clone(),
                data: EventData::Lineage {
                    rule_id: observation.rule_id.to_owned(),
                    secret_kind: secret_kind_name(observation.kind).to_owned(),
                    fingerprint: observation.fingerprint.clone(),
                    taint_id: observation.taint_id.0.clone(),
                    location: observation.location.clone(),
                    newly_recorded: observation.newly_recorded,
                },
            };
            event.validate()?;
            Ok(event)
        })
        .collect()
}

/// Translate one Git watcher finding. A supplied actor label remains an unverified
/// label and is never upgraded to verified agent attribution.
pub fn event_from_git_watch(
    watch_event: &WatchEvent,
    context: &EventContext,
) -> Result<SecurityEvent, EventValidationError> {
    context.validate()?;
    let finding = &watch_event.finding;
    let event = SecurityEvent {
        schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
        event_id: context.event_id(0),
        timestamp_unix_ms: watch_event.observed_at_unix_ms.min(u64::MAX as u128) as u64,
        source: EventSource::GitWatcher,
        kind: EventKind::GitSecretChanged,
        severity: severity_for_confidence(finding.confidence),
        outcome: EventOutcome::Observed,
        integration_id: context.integration_id.clone(),
        agent_id: context.agent_id.clone(),
        session_id: context.session_id.clone(),
        resource: finding.path.clone(),
        data: EventData::Git {
            path: finding.path.clone(),
            rule_id: finding.rule_id.to_owned(),
            secret_kind: secret_kind_name(finding.kind).to_owned(),
            fingerprint: finding.fingerprint.clone(),
            line: finding.line,
            column: finding.column,
            change_status: change_status_name(finding.status).to_owned(),
            actor_label: watch_event.actor.clone(),
        },
    };
    event.validate()?;
    Ok(event)
}

/// Translate a policy decision. This records the decision, not proof that a host
/// integration actually enforced it.
pub fn event_from_decision(
    decision: &Decision,
    resource: impl Into<String>,
    context: &EventContext,
) -> Result<SecurityEvent, EventValidationError> {
    context.validate()?;
    let (outcome, severity) = match decision.action {
        DecisionAction::Allow => (EventOutcome::Allowed, Severity::Info),
        DecisionAction::Block => (EventOutcome::Blocked, Severity::High),
        DecisionAction::Review => (EventOutcome::ReviewRequired, Severity::Medium),
    };
    let event = SecurityEvent {
        schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
        event_id: context.event_id(0),
        timestamp_unix_ms: context.timestamp_unix_ms,
        source: EventSource::PolicyEngine,
        kind: EventKind::PolicyDecision,
        severity,
        outcome,
        integration_id: context.integration_id.clone(),
        agent_id: context.agent_id.clone(),
        session_id: context.session_id.clone(),
        resource: resource.into(),
        data: EventData::Policy {
            action: decision_action_name(decision.action).to_owned(),
            reason: reason_name(decision.reason).to_owned(),
        },
    };
    event.validate()?;
    Ok(event)
}

/// In-memory event ledger with validation and event-ID deduplication.
///
/// This is an ingestion primitive, not durable storage. Persisting events is a separate
/// adapter concern; the ledger never changes security decisions if ingestion fails.
#[derive(Debug, Default)]
pub struct EventLedger {
    events: Vec<SecurityEvent>,
    event_ids: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestResult {
    Inserted,
    Duplicate,
}

impl EventLedger {
    pub fn ingest(&mut self, event: SecurityEvent) -> Result<IngestResult, EventValidationError> {
        event.validate()?;
        if !self.event_ids.insert(event.event_id.clone()) {
            return Ok(IngestResult::Duplicate);
        }
        self.events.push(event);
        Ok(IngestResult::Inserted)
    }

    pub fn events(&self) -> &[SecurityEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.event_ids.clear();
    }

    pub fn by_kind(&self, kind: EventKind) -> Vec<&SecurityEvent> {
        self.events
            .iter()
            .filter(|event| event.kind == kind)
            .collect()
    }

    pub fn by_severity(&self, minimum: Severity) -> Vec<&SecurityEvent> {
        self.events
            .iter()
            .filter(|event| event.severity >= minimum)
            .collect()
    }
}

fn severity_for_confidence(confidence: Confidence) -> Severity {
    match confidence {
        Confidence::Medium => Severity::Medium,
        Confidence::High => Severity::High,
    }
}

fn confidence_name(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

fn secret_kind_name(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::AwsAccessKeyId => "aws_access_key_id",
        SecretKind::GitHubToken => "github_token",
        SecretKind::SlackToken => "slack_token",
        SecretKind::StripeSecretKey => "stripe_secret_key",
        SecretKind::GoogleApiKey => "google_api_key",
        SecretKind::JsonWebToken => "json_web_token",
        SecretKind::PrivateKeyMarker => "private_key_marker",
        SecretKind::CredentialAssignment => "credential_assignment",
    }
}

fn change_status_name(status: ChangeStatus) -> &'static str {
    match status {
        ChangeStatus::Introduced => "introduced",
        ChangeStatus::Retained => "retained",
        ChangeStatus::RelocatedOrCopied => "relocated_or_copied",
        ChangeStatus::Removed => "removed",
    }
}

fn decision_action_name(action: DecisionAction) -> &'static str {
    match action {
        DecisionAction::Allow => "allow",
        DecisionAction::Block => "block",
        DecisionAction::Review => "review",
    }
}

fn reason_name(reason: ReasonCode) -> &'static str {
    match reason {
        ReasonCode::PolicyAllowed => "policy_allowed",
        ReasonCode::SecretToUntrustedDestination => "secret_to_untrusted_destination",
        ReasonCode::MaliciousSource => "malicious_source",
        ReasonCode::UnknownProvenance => "unknown_provenance",
        ReasonCode::PartialProvenance => "partial_provenance",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(prefix: &str) -> EventContext {
        EventContext {
            event_id_prefix: prefix.to_owned(),
            timestamp_unix_ms: 1_735_000_000_000,
            integration_id: "test-integration".to_owned(),
            agent_id: Some("test-agent".to_owned()),
            session_id: Some("test-session".to_owned()),
        }
    }

    fn sample_event(id: &str) -> SecurityEvent {
        SecurityEvent {
            schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
            event_id: id.to_owned(),
            timestamp_unix_ms: 1,
            source: EventSource::Detection,
            kind: EventKind::SecretDetected,
            severity: Severity::High,
            outcome: EventOutcome::Observed,
            integration_id: "test-integration".to_owned(),
            agent_id: None,
            session_id: None,
            resource: "config/settings.toml".to_owned(),
            data: EventData::Detection {
                rule_id: "github-token".to_owned(),
                secret_kind: "github_token".to_owned(),
                confidence: "high".to_owned(),
                fingerprint: "keyed-fingerprint".to_owned(),
                line: 4,
                column: 2,
                catalogue_version: "1".to_owned(),
            },
        }
    }

    #[test]
    fn ledger_validates_and_deduplicates_event_ids() {
        let mut ledger = EventLedger::default();
        assert_eq!(
            ledger.ingest(sample_event("event-1")).unwrap(),
            IngestResult::Inserted
        );
        assert_eq!(
            ledger.ingest(sample_event("event-1")).unwrap(),
            IngestResult::Duplicate
        );
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn ledger_filters_by_kind_and_minimum_severity() {
        let mut ledger = EventLedger::default();
        ledger.ingest(sample_event("event-1")).unwrap();
        assert_eq!(ledger.by_kind(EventKind::SecretDetected).len(), 1);
        assert_eq!(ledger.by_severity(Severity::Critical).len(), 0);
        assert_eq!(ledger.by_severity(Severity::High).len(), 1);
    }

    #[test]
    fn invalid_events_are_rejected() {
        let mut event = sample_event("event-1");
        event.resource.clear();
        assert_eq!(event.validate(), Err(EventValidationError::MissingResource));
    }

    #[test]
    fn event_context_requires_stable_ids() {
        let mut value = context("batch");
        value.integration_id.clear();
        assert_eq!(
            value.validate(),
            Err(EventValidationError::MissingIntegrationId)
        );
    }

    #[test]
    fn detector_findings_become_normalized_events() {
        let report = DetectionReport {
            catalogue_version: "1",
            source: "src/config.rs".to_owned(),
            scanned_bytes: 120,
            findings: vec![redline_detection::DetectionFinding {
                rule_id: "github-token",
                kind: SecretKind::GitHubToken,
                confidence: Confidence::High,
                source: "src/config.rs".to_owned(),
                line: 8,
                column: 4,
                byte_start: 10,
                byte_end: 30,
                fingerprint: "keyed-fingerprint".to_owned(),
            }],
        };
        let events = events_from_detection(&report, &context("detect-batch")).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::SecretDetected);
        assert_eq!(events[0].source, EventSource::Detection);
        assert_eq!(events[0].resource, "src/config.rs");
    }

    #[test]
    fn lineage_observations_become_normalized_events() {
        let observation = SecretObservation {
            rule_id: "github-token",
            kind: SecretKind::GitHubToken,
            confidence: Confidence::High,
            fingerprint: "keyed-fingerprint".to_owned(),
            taint_id: redline_core::TaintId("secret:abc".to_owned()),
            location: "src/config.rs#L8:C4".to_owned(),
            newly_recorded: true,
        };
        let events = events_from_lineage(&[observation], &context("lineage-batch")).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::SecretObserved);
        assert_eq!(events[0].source, EventSource::Lineage);
    }

    #[test]
    fn git_watcher_findings_become_normalized_events() {
        let watch_event = WatchEvent {
            observed_at_unix_ms: 1_735_000_000_000,
            actor: Some("editor-session".to_owned()),
            finding: redline_git::GitSecretFinding {
                path: "src/config.rs".to_owned(),
                line: 8,
                column: 4,
                rule_id: "github-token",
                kind: SecretKind::GitHubToken,
                confidence: Confidence::High,
                fingerprint: "keyed-fingerprint".to_owned(),
                status: ChangeStatus::Introduced,
            },
        };
        let event = event_from_git_watch(&watch_event, &context("git-event")).unwrap();
        assert_eq!(event.kind, EventKind::GitSecretChanged);
        assert_eq!(event.source, EventSource::GitWatcher);
        assert_eq!(
            event.timestamp_unix_ms,
            watch_event.observed_at_unix_ms as u64
        );
    }

    #[test]
    fn decision_events_distinguish_policy_from_enforcement() {
        let decision = Decision {
            event_id: "agent-event-1".to_owned(),
            action: DecisionAction::Block,
            reason: ReasonCode::SecretToUntrustedDestination,
        };
        let event =
            event_from_decision(&decision, "network:api.example", &context("policy")).unwrap();
        assert_eq!(event.outcome, EventOutcome::Blocked);
        assert_eq!(event.source, EventSource::PolicyEngine);
        assert!(matches!(event.data, EventData::Policy { .. }));
    }
}
