//! Redline's framework-independent security decision model.
//!
//! This crate intentionally has no runtime, storage, telemetry, or LLM dependency.
//! Integrations must report what they can actually observe and enforce.

use std::fmt;

/// Data confidentiality is independent from whether its source is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Classification {
    Public,
    Internal,
    Confidential,
    Secret,
}

/// Trust describes the source or content's trustworthiness, not sensitivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Trusted,
    Untrusted,
    Malicious,
}

/// How much lineage information is available to the evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceStatus {
    Preserved,
    Partial,
    Unknown,
    Lost,
}

/// The operation an integration observed or is about to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Read,
    Write,
    Execute,
    NetworkSend,
    ToolCall,
    Delegate,
}

/// Current version of the normalized event contract.
pub const CURRENT_EVENT_SCHEMA_VERSION: u16 = 1;

/// A normalized event submitted by an integration.
///
/// Timestamps use Unix milliseconds in UTC. The core does not infer or rewrite
/// timestamps; integrations are responsible for supplying a valid clock reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEvent {
    pub schema_version: u16,
    pub event_id: String,
    pub timestamp_unix_ms: u64,
    pub agent_id: String,
    pub session_id: String,
    pub integration_id: String,
    pub framework: Option<String>,
    pub operation: Operation,
    pub resource: String,
    pub destination: Option<String>,
    pub classification: Classification,
    pub trust: Trust,
    pub destination_trust: Option<Trust>,
    pub provenance: ProvenanceStatus,
}

impl AgentEvent {
    /// Validate the wire-contract version and required event fields.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != CURRENT_EVENT_SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedSchemaVersion);
        }
        if self.event_id.trim().is_empty() {
            return Err(ValidationError::MissingEventId);
        }
        if self.agent_id.trim().is_empty() {
            return Err(ValidationError::MissingAgentId);
        }
        if self.session_id.trim().is_empty() {
            return Err(ValidationError::MissingSessionId);
        }
        if self.integration_id.trim().is_empty() {
            return Err(ValidationError::MissingIntegrationId);
        }
        if self.resource.trim().is_empty() {
            return Err(ValidationError::MissingResource);
        }
        if self
            .destination
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(ValidationError::EmptyDestination);
        }
        if self.operation == Operation::NetworkSend && self.destination.is_none() {
            return Err(ValidationError::MissingDestination);
        }
        if self
            .framework
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(ValidationError::EmptyFramework);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    UnsupportedSchemaVersion,
    MissingEventId,
    MissingAgentId,
    MissingSessionId,
    MissingIntegrationId,
    MissingResource,
    MissingDestination,
    EmptyDestination,
    EmptyFramework,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedSchemaVersion => "unsupported event schema version",
            Self::MissingEventId => "event_id must not be empty",
            Self::MissingAgentId => "agent_id must not be empty",
            Self::MissingSessionId => "session_id must not be empty",
            Self::MissingIntegrationId => "integration_id must not be empty",
            Self::MissingResource => "resource must not be empty",
            Self::MissingDestination => "network send events require a destination",
            Self::EmptyDestination => "destination must not be empty when provided",
            Self::EmptyFramework => "framework must not be empty when provided",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ValidationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    Allow,
    Block,
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonCode {
    PolicyAllowed,
    SecretToUntrustedDestination,
    MaliciousSource,
    UnknownProvenance,
    PartialProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub event_id: String,
    pub action: DecisionAction,
    pub reason: ReasonCode,
}

/// Minimal deterministic policy evaluator.
///
/// This first rule set is deliberately small. It is not a complete DLP engine:
/// integrations must establish reliable observation and enforcement points.
pub fn evaluate(event: &AgentEvent) -> Result<Decision, ValidationError> {
    event.validate()?;

    let (action, reason) = if event.trust == Trust::Malicious {
        (DecisionAction::Block, ReasonCode::MaliciousSource)
    } else if event.operation == Operation::NetworkSend
        && event.classification == Classification::Secret
        && event.destination_trust != Some(Trust::Trusted)
    {
        (
            DecisionAction::Block,
            ReasonCode::SecretToUntrustedDestination,
        )
    } else if event.provenance == ProvenanceStatus::Unknown
        || event.provenance == ProvenanceStatus::Lost
    {
        (DecisionAction::Review, ReasonCode::UnknownProvenance)
    } else if event.provenance == ProvenanceStatus::Partial {
        (DecisionAction::Review, ReasonCode::PartialProvenance)
    } else {
        (DecisionAction::Allow, ReasonCode::PolicyAllowed)
    };

    Ok(Decision {
        event_id: event.event_id.clone(),
        action,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        classification: Classification,
        trust: Trust,
        operation: Operation,
        provenance: ProvenanceStatus,
    ) -> AgentEvent {
        AgentEvent {
            schema_version: CURRENT_EVENT_SCHEMA_VERSION,
            event_id: "evt-1".into(),
            timestamp_unix_ms: 1_764_000_000_000,
            agent_id: "agent-1".into(),
            session_id: "session-1".into(),
            integration_id: "integration-test".into(),
            framework: Some("test-framework".into()),
            operation,
            resource: "file://workspace/.env".into(),
            destination: Some("https://example.invalid".into()),
            classification,
            trust,
            destination_trust: Some(Trust::Untrusted),
            provenance,
        }
    }

    #[test]
    fn blocks_secret_sent_to_untrusted_destination() {
        let input = event(
            Classification::Secret,
            Trust::Untrusted,
            Operation::NetworkSend,
            ProvenanceStatus::Preserved,
        );
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Block);
        assert_eq!(decision.reason, ReasonCode::SecretToUntrustedDestination);
    }

    #[test]
    fn source_trust_does_not_stand_in_for_destination_trust() {
        let mut input = event(
            Classification::Secret,
            Trust::Untrusted,
            Operation::NetworkSend,
            ProvenanceStatus::Preserved,
        );
        input.destination_trust = Some(Trust::Trusted);
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Allow);
    }

    #[test]
    fn treats_unknown_destination_trust_as_untrusted_for_secret_egress() {
        let mut input = event(
            Classification::Secret,
            Trust::Trusted,
            Operation::NetworkSend,
            ProvenanceStatus::Preserved,
        );
        input.destination_trust = None;
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Block);
    }

    #[test]
    fn reviews_unknown_provenance() {
        let input = event(
            Classification::Confidential,
            Trust::Trusted,
            Operation::ToolCall,
            ProvenanceStatus::Unknown,
        );
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Review);
    }

    #[test]
    fn reviews_partial_provenance_instead_of_allowing_uncertain_lineage() {
        let input = event(
            Classification::Confidential,
            Trust::Trusted,
            Operation::ToolCall,
            ProvenanceStatus::Partial,
        );
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Review);
        assert_eq!(decision.reason, ReasonCode::PartialProvenance);
    }

    #[test]
    fn allows_preserved_provenance_when_no_other_rule_matches() {
        let input = event(
            Classification::Public,
            Trust::Trusted,
            Operation::Read,
            ProvenanceStatus::Preserved,
        );
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Allow);
        assert_eq!(decision.reason, ReasonCode::PolicyAllowed);
    }

    #[test]
    fn keeps_confidentiality_and_trust_as_separate_dimensions() {
        let input = event(
            Classification::Confidential,
            Trust::Untrusted,
            Operation::Read,
            ProvenanceStatus::Preserved,
        );
        let decision = evaluate(&input).expect("valid event");
        assert_eq!(decision.action, DecisionAction::Allow);
    }

    #[test]
    fn rejects_unsupported_schema_versions() {
        let mut input = event(
            Classification::Public,
            Trust::Trusted,
            Operation::Read,
            ProvenanceStatus::Preserved,
        );
        input.schema_version = CURRENT_EVENT_SCHEMA_VERSION + 1;
        assert_eq!(
            evaluate(&input),
            Err(ValidationError::UnsupportedSchemaVersion)
        );
    }

    #[test]
    fn rejects_network_sends_without_a_destination() {
        let mut input = event(
            Classification::Secret,
            Trust::Trusted,
            Operation::NetworkSend,
            ProvenanceStatus::Preserved,
        );
        input.destination = None;
        assert_eq!(evaluate(&input), Err(ValidationError::MissingDestination));
    }

    #[test]
    fn rejects_blank_destinations() {
        let mut input = event(
            Classification::Public,
            Trust::Trusted,
            Operation::ToolCall,
            ProvenanceStatus::Preserved,
        );
        input.destination = Some("   ".into());
        assert_eq!(evaluate(&input), Err(ValidationError::EmptyDestination));
    }

    #[test]
    fn rejects_missing_session_and_integration_identity() {
        let mut input = event(
            Classification::Public,
            Trust::Trusted,
            Operation::Read,
            ProvenanceStatus::Preserved,
        );
        input.session_id.clear();
        assert_eq!(evaluate(&input), Err(ValidationError::MissingSessionId));

        input.session_id = "session-1".into();
        input.integration_id.clear();
        assert_eq!(evaluate(&input), Err(ValidationError::MissingIntegrationId));
    }

    #[test]
    fn rejects_events_without_identifiers() {
        let mut input = event(
            Classification::Public,
            Trust::Trusted,
            Operation::Read,
            ProvenanceStatus::Preserved,
        );
        input.agent_id.clear();
        assert_eq!(evaluate(&input), Err(ValidationError::MissingAgentId));
    }
}
