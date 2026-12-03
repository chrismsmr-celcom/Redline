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

/// Stable identifier for a tracked piece of data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TaintId(pub String);

/// A taint label attached to data at an observed source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintRecord {
    pub id: TaintId,
    pub classification: Classification,
    pub trust: Trust,
    pub source: String,
    pub owner_agent_id: String,
    pub created_at_unix_ms: u64,
    pub labels: Vec<String>,
}

/// Transformations that an integration can report between data objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transformation {
    Copy,
    Read,
    Write,
    Concatenate,
    Encode,
    Decode,
    Serialize,
    Deserialize,
    Derive,
    Transfer,
    Unknown,
}

/// A directed lineage edge from one or more parent records to a child record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceEdge {
    pub parents: Vec<TaintId>,
    pub child: TaintId,
    pub transformation: Transformation,
    pub agent_id: String,
    pub timestamp_unix_ms: u64,
    pub status: ProvenanceStatus,
}

/// Result of propagating taint to a newly observed data object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationResult {
    pub record: TaintRecord,
    pub provenance: ProvenanceStatus,
}

/// Additional metadata for a newly observed child location.
#[derive(Debug, Clone, Copy)]
pub struct ObservationMetadata<'a> {
    pub agent_id: &'a str,
    pub timestamp_unix_ms: u64,
    pub source: &'a str,
    pub labels: &'a [String],
}

/// Errors returned by the in-memory taint registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintError {
    EmptyIdentifier,
    EmptySource,
    EmptyAgentId,
    NoParents,
    DuplicateTaintId,
    UnknownParent(TaintId),
    UnsupportedSnapshotVersion,
    MissingSnapshotChild(TaintId),
    DuplicateProvenanceChild(TaintId),
    InvalidProvenanceEdge,
    CyclicProvenance,
    TaintDowngrade,
}

/// Version of the persisted taint/provenance snapshot format.
pub const CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION: u16 = 1;

/// Complete metadata-only state required to restore a taint registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSnapshot {
    pub schema_version: u16,
    /// Records are sorted by stable taint ID when produced by the registry.
    pub records: Vec<TaintRecord>,
    /// Edges retain insertion order to preserve observed lineage chronology.
    pub edges: Vec<ProvenanceEdge>,
}

impl TaintSnapshot {
    /// Validate identifiers and graph references before accepting stored state.
    pub fn validate(&self) -> Result<(), TaintError> {
        if self.schema_version != CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION {
            return Err(TaintError::UnsupportedSnapshotVersion);
        }

        let mut ids = std::collections::HashSet::with_capacity(self.records.len());
        for record in &self.records {
            if record.id.0.trim().is_empty() {
                return Err(TaintError::EmptyIdentifier);
            }
            if record.source.trim().is_empty() {
                return Err(TaintError::EmptySource);
            }
            if record.owner_agent_id.trim().is_empty() {
                return Err(TaintError::EmptyAgentId);
            }
            if !ids.insert(record.id.clone()) {
                return Err(TaintError::DuplicateTaintId);
            }
        }

        let mut children = std::collections::HashSet::with_capacity(self.edges.len());
        let mut outgoing: std::collections::HashMap<TaintId, Vec<TaintId>> =
            std::collections::HashMap::new();
        let mut indegree: std::collections::HashMap<TaintId, usize> =
            ids.iter().cloned().map(|id| (id, 0)).collect();

        for edge in &self.edges {
            if edge.parents.is_empty() || edge.agent_id.trim().is_empty() {
                return Err(TaintError::InvalidProvenanceEdge);
            }
            if !ids.contains(&edge.child) {
                return Err(TaintError::MissingSnapshotChild(edge.child.clone()));
            }
            if !children.insert(edge.child.clone()) {
                return Err(TaintError::DuplicateProvenanceChild(edge.child.clone()));
            }

            let mut parents = std::collections::HashSet::with_capacity(edge.parents.len());
            for parent in &edge.parents {
                if !ids.contains(parent) || parent == &edge.child || !parents.insert(parent.clone())
                {
                    return Err(TaintError::InvalidProvenanceEdge);
                }
                outgoing
                    .entry(parent.clone())
                    .or_default()
                    .push(edge.child.clone());
                *indegree.get_mut(&edge.child).expect("child exists") += 1;
            }

            let expected_status = match edge.transformation {
                Transformation::Unknown => ProvenanceStatus::Unknown,
                Transformation::Derive => ProvenanceStatus::Partial,
                _ => ProvenanceStatus::Preserved,
            };
            if edge.status != expected_status {
                return Err(TaintError::InvalidProvenanceEdge);
            }

            let child = self
                .records
                .iter()
                .find(|record| record.id == edge.child)
                .expect("child was checked above");
            let parent_records: Vec<_> = edge
                .parents
                .iter()
                .map(|parent| {
                    self.records
                        .iter()
                        .find(|record| record.id == *parent)
                        .expect("parent was checked above")
                })
                .collect();
            let expected_classification = parent_records
                .iter()
                .map(|record| record.classification)
                .max()
                .expect("edge parents are non-empty");
            let expected_trust = if parent_records
                .iter()
                .any(|record| record.trust == Trust::Malicious)
            {
                Trust::Malicious
            } else if parent_records
                .iter()
                .any(|record| record.trust == Trust::Untrusted)
            {
                Trust::Untrusted
            } else {
                Trust::Trusted
            };
            let trust_was_weakened = match expected_trust {
                Trust::Trusted => false,
                Trust::Untrusted => child.trust == Trust::Trusted,
                Trust::Malicious => child.trust != Trust::Malicious,
            };
            if child.classification < expected_classification || trust_was_weakened {
                return Err(TaintError::TaintDowngrade);
            }
        }

        let mut ready: std::collections::VecDeque<_> = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree == 0).then_some(id.clone()))
            .collect();
        let mut visited = 0;
        while let Some(parent) = ready.pop_front() {
            visited += 1;
            if let Some(children) = outgoing.get(&parent) {
                for child in children {
                    let degree = indegree.get_mut(child).expect("child exists");
                    *degree -= 1;
                    if *degree == 0 {
                        ready.push_back(child.clone());
                    }
                }
            }
        }
        if visited != self.records.len() {
            return Err(TaintError::CyclicProvenance);
        }
        Ok(())
    }
}

/// A versioned, complete snapshot returned by a storage adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTaintSnapshot {
    /// Monotonically increasing storage revision. Revision zero means no commit yet.
    pub revision: u64,
    pub snapshot: TaintSnapshot,
}

/// Storage contract errors. Backend-specific failures remain opaque to the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintStorageError {
    RevisionConflict { expected: u64, actual: u64 },
    InvalidSnapshot(TaintError),
    Backend(String),
}

/// Adapter contract for durable taint/provenance state.
///
/// Implementations must commit the complete snapshot atomically, validate it before
/// writing, and compare the expected revision in the same transaction as the write.
/// A conflict must leave the previously stored state unchanged. Implementations must
/// store metadata only; raw payloads and secret contents are outside this contract.
pub trait TaintStorage {
    /// Load the latest committed snapshot, or return no value when the store is empty.
    fn load(&self) -> Result<Option<StoredTaintSnapshot>, TaintStorageError>;

    /// Atomically replace the snapshot if the current revision matches expected_revision.
    ///
    /// Use revision zero for the first commit. On success, return the new revision.
    fn commit(
        &mut self,
        expected_revision: u64,
        snapshot: &TaintSnapshot,
    ) -> Result<u64, TaintStorageError>;
}

/// Deterministic in-memory taint and provenance registry.
///
/// The registry stores metadata only. It never receives or persists raw payloads.
/// Callers provide stable identifiers so persistence and deduplication can be
/// implemented by a separate adapter without coupling the security core to storage.
#[derive(Debug, Default)]
pub struct TaintRegistry {
    records: std::collections::HashMap<TaintId, TaintRecord>,
    edges: Vec<ProvenanceEdge>,
}

impl TaintRegistry {
    /// Register a source record observed by an integration.
    pub fn register_source(&mut self, record: TaintRecord) -> Result<(), TaintError> {
        if record.id.0.trim().is_empty() {
            return Err(TaintError::EmptyIdentifier);
        }
        if record.source.trim().is_empty() {
            return Err(TaintError::EmptySource);
        }
        if record.owner_agent_id.trim().is_empty() {
            return Err(TaintError::EmptyAgentId);
        }
        if self.records.contains_key(&record.id) {
            return Err(TaintError::DuplicateTaintId);
        }
        self.records.insert(record.id.clone(), record);
        Ok(())
    }

    /// Propagate all parent taints to a child without ever lowering sensitivity.
    ///
    /// Classification is merged using the most sensitive parent. Trust is merged
    /// independently using the least trustworthy parent. Derive is marked PARTIAL;
    /// an unknown transformation is marked UNKNOWN. Both retain the inherited taint.
    pub fn propagate(
        &mut self,
        child_id: TaintId,
        parents: &[TaintId],
        transformation: Transformation,
        agent_id: &str,
        timestamp_unix_ms: u64,
    ) -> Result<PropagationResult, TaintError> {
        if child_id.0.trim().is_empty() {
            return Err(TaintError::EmptyIdentifier);
        }
        if agent_id.trim().is_empty() {
            return Err(TaintError::EmptyAgentId);
        }
        if parents.is_empty() {
            return Err(TaintError::NoParents);
        }
        if self.records.contains_key(&child_id) {
            return Err(TaintError::DuplicateTaintId);
        }

        let mut parent_records = Vec::with_capacity(parents.len());
        for parent_id in parents {
            let record = self
                .records
                .get(parent_id)
                .ok_or_else(|| TaintError::UnknownParent(parent_id.clone()))?;
            parent_records.push(record);
        }

        let classification = parent_records
            .iter()
            .map(|record| record.classification)
            .max()
            .expect("parents are non-empty");
        let trust = if parent_records
            .iter()
            .any(|record| record.trust == Trust::Malicious)
        {
            Trust::Malicious
        } else if parent_records
            .iter()
            .any(|record| record.trust == Trust::Untrusted)
        {
            Trust::Untrusted
        } else {
            Trust::Trusted
        };

        let status = match transformation {
            Transformation::Unknown => ProvenanceStatus::Unknown,
            Transformation::Derive => ProvenanceStatus::Partial,
            _ => ProvenanceStatus::Preserved,
        };
        let source = if parent_records.len() == 1 {
            parent_records[0].source.clone()
        } else {
            "derived_from_multiple_sources".to_owned()
        };
        let mut labels = Vec::new();
        for record in &parent_records {
            for label in &record.labels {
                if !labels.contains(label) {
                    labels.push(label.clone());
                }
            }
        }

        let record = TaintRecord {
            id: child_id.clone(),
            classification,
            trust,
            source,
            owner_agent_id: agent_id.to_owned(),
            created_at_unix_ms: timestamp_unix_ms,
            labels,
        };
        self.records.insert(child_id.clone(), record.clone());
        self.edges.push(ProvenanceEdge {
            parents: parents.to_vec(),
            child: child_id,
            transformation,
            agent_id: agent_id.to_owned(),
            timestamp_unix_ms,
            status,
        });

        Ok(PropagationResult {
            record,
            provenance: status,
        })
    }

    /// Propagate taint while recording the newly observed location.
    ///
    /// This is useful when an integration observes the same sensitive value at a
    /// new file, resource, or component. The parent-child edge records lineage;
    /// `observed_source` records the new location without storing its contents.
    pub fn propagate_with_observation(
        &mut self,
        child_id: TaintId,
        parents: &[TaintId],
        transformation: Transformation,
        observation: ObservationMetadata<'_>,
    ) -> Result<PropagationResult, TaintError> {
        if observation.source.trim().is_empty() {
            return Err(TaintError::EmptySource);
        }

        let mut result = self.propagate(
            child_id,
            parents,
            transformation,
            observation.agent_id,
            observation.timestamp_unix_ms,
        )?;

        let record = self
            .records
            .get_mut(&result.record.id)
            .expect("propagate inserted the child record");
        record.source = observation.source.to_owned();
        for label in observation.labels {
            if !label.trim().is_empty() && !record.labels.contains(label) {
                record.labels.push(label.clone());
            }
        }
        result.record = record.clone();
        Ok(result)
    }

    /// Export a deterministic metadata-only snapshot for a storage adapter.
    pub fn snapshot(&self) -> TaintSnapshot {
        let mut records: Vec<_> = self.records.values().cloned().collect();
        records.sort_by(|left, right| left.id.0.cmp(&right.id.0));
        TaintSnapshot {
            schema_version: CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION,
            records,
            edges: self.edges.clone(),
        }
    }

    /// Restore a registry only from a structurally valid snapshot.
    pub fn from_snapshot(snapshot: TaintSnapshot) -> Result<Self, TaintError> {
        snapshot.validate()?;
        let records = snapshot
            .records
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        Ok(Self {
            records,
            edges: snapshot.edges,
        })
    }

    /// Retrieve a taint record by its stable identifier.
    pub fn get(&self, id: &TaintId) -> Option<&TaintRecord> {
        self.records.get(id)
    }

    /// Return the recorded lineage edges in insertion order.
    pub fn edges(&self) -> &[ProvenanceEdge] {
        &self.edges
    }

    /// Number of registered source and propagated records.
    pub fn record_count(&self) -> usize {
        self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source_record(id: &str, classification: Classification, trust: Trust) -> TaintRecord {
        TaintRecord {
            id: TaintId(id.into()),
            classification,
            trust,
            source: "file://workspace/input.txt".into(),
            owner_agent_id: "agent-a".into(),
            created_at_unix_ms: 1_764_000_000_000,
            labels: vec!["customer-data".into()],
        }
    }

    #[test]
    fn propagates_secret_taint_through_copy_and_encode() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "secret-1",
                Classification::Secret,
                Trust::Trusted,
            ))
            .unwrap();

        let copied = registry
            .propagate(
                TaintId("copy-1".into()),
                &[TaintId("secret-1".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        let encoded = registry
            .propagate(
                TaintId("encoded-1".into()),
                &[TaintId("copy-1".into())],
                Transformation::Encode,
                "agent-b",
                1_764_000_000_200,
            )
            .unwrap();

        assert_eq!(copied.record.classification, Classification::Secret);
        assert_eq!(encoded.record.classification, Classification::Secret);
        assert_eq!(encoded.provenance, ProvenanceStatus::Preserved);
        assert_eq!(registry.edges().len(), 2);
    }

    #[test]
    fn concatenation_uses_most_sensitive_classification_and_least_trusted_source() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "public-1",
                Classification::Public,
                Trust::Trusted,
            ))
            .unwrap();
        registry
            .register_source(source_record(
                "secret-1",
                Classification::Secret,
                Trust::Untrusted,
            ))
            .unwrap();

        let result = registry
            .propagate(
                TaintId("joined-1".into()),
                &[TaintId("public-1".into()), TaintId("secret-1".into())],
                Transformation::Concatenate,
                "agent-c",
                1_764_000_000_300,
            )
            .unwrap();

        assert_eq!(result.record.classification, Classification::Secret);
        assert_eq!(result.record.trust, Trust::Untrusted);
        assert_eq!(result.provenance, ProvenanceStatus::Preserved);
        assert_eq!(result.record.labels, vec!["customer-data"]);
    }

    #[test]
    fn unknown_transform_preserves_taint_and_marks_lineage_unknown() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "secret-1",
                Classification::Secret,
                Trust::Trusted,
            ))
            .unwrap();

        let result = registry
            .propagate(
                TaintId("unknown-output".into()),
                &[TaintId("secret-1".into())],
                Transformation::Unknown,
                "agent-b",
                1_764_000_000_400,
            )
            .unwrap();

        assert_eq!(result.record.classification, Classification::Secret);
        assert_eq!(result.provenance, ProvenanceStatus::Unknown);
    }

    #[test]
    fn derive_keeps_taint_and_marks_lineage_partial() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "confidential-1",
                Classification::Confidential,
                Trust::Trusted,
            ))
            .unwrap();

        let result = registry
            .propagate(
                TaintId("derived-1".into()),
                &[TaintId("confidential-1".into())],
                Transformation::Derive,
                "agent-b",
                1_764_000_000_500,
            )
            .unwrap();

        assert_eq!(result.record.classification, Classification::Confidential);
        assert_eq!(result.provenance, ProvenanceStatus::Partial);
    }

    #[test]
    fn rejects_unknown_parents_without_creating_a_child_record() {
        let mut registry = TaintRegistry::default();
        let result = registry.propagate(
            TaintId("child-1".into()),
            &[TaintId("missing-parent".into())],
            Transformation::Copy,
            "agent-b",
            1_764_000_000_600,
        );

        assert_eq!(
            result,
            Err(TaintError::UnknownParent(TaintId("missing-parent".into())))
        );
        assert_eq!(registry.record_count(), 0);
        assert!(registry.edges().is_empty());
    }

    #[test]
    fn rejects_duplicate_taint_ids() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "source-1",
                Classification::Internal,
                Trust::Trusted,
            ))
            .unwrap();
        let result = registry.register_source(source_record(
            "source-1",
            Classification::Secret,
            Trust::Trusted,
        ));
        assert_eq!(result, Err(TaintError::DuplicateTaintId));
    }

    #[test]
    fn snapshot_round_trip_preserves_records_and_lineage() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "secret-1",
                Classification::Secret,
                Trust::Untrusted,
            ))
            .unwrap();
        registry
            .propagate(
                TaintId("copy-1".into()),
                &[TaintId("secret-1".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();

        let snapshot = registry.snapshot();
        snapshot.validate().unwrap();
        let restored = TaintRegistry::from_snapshot(snapshot.clone()).unwrap();

        assert_eq!(restored.snapshot(), snapshot);
        assert_eq!(
            restored
                .get(&TaintId("copy-1".into()))
                .unwrap()
                .classification,
            Classification::Secret
        );
        assert_eq!(restored.edges().len(), 1);
    }

    #[test]
    fn snapshot_records_are_sorted_for_deterministic_exports() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "z-source",
                Classification::Public,
                Trust::Trusted,
            ))
            .unwrap();
        registry
            .register_source(source_record(
                "a-source",
                Classification::Internal,
                Trust::Trusted,
            ))
            .unwrap();

        let snapshot = registry.snapshot();
        assert_eq!(snapshot.records[0].id, TaintId("a-source".into()));
        assert_eq!(snapshot.records[1].id, TaintId("z-source".into()));
    }

    #[test]
    fn snapshot_rejects_unknown_parent_references() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "source-1",
                Classification::Secret,
                Trust::Trusted,
            ))
            .unwrap();
        registry
            .propagate(
                TaintId("child-1".into()),
                &[TaintId("source-1".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        let mut snapshot = registry.snapshot();
        snapshot.edges[0].parents[0] = TaintId("missing".into());

        assert!(matches!(
            TaintRegistry::from_snapshot(snapshot),
            Err(TaintError::InvalidProvenanceEdge)
        ));
    }

    #[test]
    fn snapshot_rejects_cycles() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "source-1",
                Classification::Secret,
                Trust::Trusted,
            ))
            .unwrap();
        registry
            .propagate(
                TaintId("child-1".into()),
                &[TaintId("source-1".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        registry
            .propagate(
                TaintId("child-2".into()),
                &[TaintId("child-1".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_200,
            )
            .unwrap();
        let mut snapshot = registry.snapshot();
        snapshot.edges[0].parents[0] = TaintId("child-2".into());

        assert!(matches!(
            TaintRegistry::from_snapshot(snapshot),
            Err(TaintError::CyclicProvenance)
        ));
    }

    #[test]
    fn snapshot_rejects_classification_downgrades() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "secret-source",
                Classification::Secret,
                Trust::Trusted,
            ))
            .unwrap();
        registry
            .propagate(
                TaintId("child-1".into()),
                &[TaintId("secret-source".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        let mut snapshot = registry.snapshot();
        snapshot
            .records
            .iter_mut()
            .find(|record| record.id == TaintId("child-1".into()))
            .unwrap()
            .classification = Classification::Public;

        assert!(matches!(
            TaintRegistry::from_snapshot(snapshot),
            Err(TaintError::TaintDowngrade)
        ));
    }

    #[test]
    fn snapshot_rejects_trust_downgrades() {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(source_record(
                "untrusted-source",
                Classification::Internal,
                Trust::Untrusted,
            ))
            .unwrap();
        registry
            .propagate(
                TaintId("child-1".into()),
                &[TaintId("untrusted-source".into())],
                Transformation::Copy,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        let mut snapshot = registry.snapshot();
        snapshot
            .records
            .iter_mut()
            .find(|record| record.id == TaintId("child-1".into()))
            .unwrap()
            .trust = Trust::Trusted;

        assert!(matches!(
            TaintRegistry::from_snapshot(snapshot),
            Err(TaintError::TaintDowngrade)
        ));
    }

    #[test]
    fn snapshot_rejects_unsupported_versions() {
        let registry = TaintRegistry::default();
        let mut snapshot = registry.snapshot();
        snapshot.schema_version += 1;
        assert!(matches!(
            TaintRegistry::from_snapshot(snapshot),
            Err(TaintError::UnsupportedSnapshotVersion)
        ));
    }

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
