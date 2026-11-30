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

/// A normalized event submitted by an integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEvent {
    pub event_id: String,
    pub agent_id: String,
    pub operation: Operation,
    pub resource: String,
    pub destination: Option<String>,
    pub classification: Classification,
    pub trust: Trust,
    pub destination_trust: Option<Trust>,
    pub provenance: ProvenanceStatus,
}

impl AgentEvent {
    /// Validate required identifiers before policy evaluation.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.event_id.trim().is_empty() {
            return Err(ValidationError::MissingEventId);
        }
        if self.agent_id.trim().is_empty() {
            return Err(ValidationError::MissingAgentId);
        }
        if self.resource.trim().is_empty() {
            return Err(ValidationError::MissingResource);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    MissingEventId,
    MissingAgentId,
    MissingResource,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingEventId => "event_id must not be empty",
            Self::MissingAgentId => "agent_id must not be empty",
            Self::MissingResource => "resource must not be empty",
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
            event_id: "evt-1".into(),
            agent_id: "agent-1".into(),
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
