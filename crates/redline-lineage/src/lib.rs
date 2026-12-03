//! Secret observation ingestion and lineage queries.
//!
//! This crate bridges metadata-only secret detections into Redline's taint graph.
//! It never receives or stores matched secret values.

use redline_core::{
    Classification, ObservationMetadata, ProvenanceEdge, TaintError, TaintId, TaintRecord,
    TaintRegistry, TaintSnapshot, Transformation, Trust,
};
use redline_detection::{Confidence, DetectionFinding, DetectionReport, SecretKind};
use std::collections::{HashMap, HashSet, VecDeque};

/// Errors returned while ingesting a detection report or querying lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageError {
    EmptyAgentId,
    EmptySourceLocation,
    EmptyFingerprint,
    UnknownTaint(TaintId),
    InvalidSnapshot(TaintError),
}

impl From<TaintError> for LineageError {
    fn from(value: TaintError) -> Self {
        Self::InvalidSnapshot(value)
    }
}

/// Metadata describing one secret observation. No matched value is included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretObservation {
    pub rule_id: &'static str,
    pub kind: SecretKind,
    pub confidence: Confidence,
    pub fingerprint: String,
    pub taint_id: TaintId,
    pub location: String,
    /// True when this call added a new source or occurrence to the registry.
    pub newly_recorded: bool,
}

/// Ingest all findings from a detector report into the taint registry.
///
/// The caller explicitly supplies source trust because a detected credential's
/// sensitivity does not tell Redline whether the file or source is trustworthy.
/// Matching fingerprints correlate observations only when the detector uses the
/// same locally managed key.
pub fn ingest_detection_report(
    registry: &mut TaintRegistry,
    report: &DetectionReport,
    source_trust: Trust,
    agent_id: &str,
    timestamp_unix_ms: u64,
) -> Result<Vec<SecretObservation>, LineageError> {
    if agent_id.trim().is_empty() {
        return Err(LineageError::EmptyAgentId);
    }
    if report.source.trim().is_empty() {
        return Err(LineageError::EmptySourceLocation);
    }

    let mut observations = Vec::with_capacity(report.findings.len());
    for finding in &report.findings {
        observations.push(ingest_finding(
            registry,
            report,
            finding,
            source_trust,
            agent_id,
            timestamp_unix_ms,
        )?);
    }
    Ok(observations)
}

fn ingest_finding(
    registry: &mut TaintRegistry,
    report: &DetectionReport,
    finding: &DetectionFinding,
    source_trust: Trust,
    agent_id: &str,
    timestamp_unix_ms: u64,
) -> Result<SecretObservation, LineageError> {
    if finding.fingerprint.trim().is_empty() {
        return Err(LineageError::EmptyFingerprint);
    }

    let location = format!("{}#L{}:C{}", report.source, finding.line, finding.column);
    let root_id = TaintId(format!("secret:{}", finding.fingerprint));
    let root_exists = registry.get(&root_id).is_some();

    if !root_exists {
        let record = TaintRecord {
            id: root_id.clone(),
            classification: Classification::Secret,
            trust: source_trust,
            source: location.clone(),
            owner_agent_id: agent_id.to_owned(),
            created_at_unix_ms: timestamp_unix_ms,
            labels: finding_labels(finding, report),
        };
        registry.register_source(record)?;
        return Ok(SecretObservation {
            rule_id: finding.rule_id,
            kind: finding.kind,
            confidence: finding.confidence,
            fingerprint: finding.fingerprint.clone(),
            taint_id: root_id,
            location,
            newly_recorded: true,
        });
    }

    let root = registry.get(&root_id).expect("root existence was checked");
    if root.source == location {
        return Ok(SecretObservation {
            rule_id: finding.rule_id,
            kind: finding.kind,
            confidence: finding.confidence,
            fingerprint: finding.fingerprint.clone(),
            taint_id: root_id,
            location,
            newly_recorded: false,
        });
    }

    let occurrence_id = occurrence_id(finding, report);
    if registry.get(&occurrence_id).is_some() {
        return Ok(SecretObservation {
            rule_id: finding.rule_id,
            kind: finding.kind,
            confidence: finding.confidence,
            fingerprint: finding.fingerprint.clone(),
            taint_id: occurrence_id,
            location,
            newly_recorded: false,
        });
    }

    let labels = finding_labels(finding, report);
    registry.propagate_with_observation(
        occurrence_id.clone(),
        &[root_id],
        Transformation::Copy,
        ObservationMetadata {
            agent_id,
            timestamp_unix_ms,
            source: &location,
            labels: &labels,
        },
    )?;

    Ok(SecretObservation {
        rule_id: finding.rule_id,
        kind: finding.kind,
        confidence: finding.confidence,
        fingerprint: finding.fingerprint.clone(),
        taint_id: occurrence_id,
        location,
        newly_recorded: true,
    })
}

fn finding_labels(finding: &DetectionFinding, report: &DetectionReport) -> Vec<String> {
    vec![
        format!("detector-rule:{}", finding.rule_id),
        format!("secret-kind:{:?}", finding.kind),
        format!("detector-catalogue:{}", report.catalogue_version),
    ]
}

fn occurrence_id(finding: &DetectionFinding, report: &DetectionReport) -> TaintId {
    let material = format!(
        "{}\n{}\n{}\n{}\n{}",
        finding.fingerprint, report.source, finding.byte_start, finding.byte_end, finding.rule_id
    );
    let digest = blake3::hash(material.as_bytes());
    TaintId(format!("occurrence:{}", to_hex(digest.as_bytes())))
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

/// A query result containing the anchor and all observable lineage connected to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageTrace {
    pub anchor: TaintRecord,
    /// Records that can reach the anchor through parent-to-child edges.
    pub ancestors: Vec<TaintRecord>,
    /// Records reachable from the anchor through parent-to-child edges.
    pub descendants: Vec<TaintRecord>,
    /// Edges connecting the returned records.
    pub edges: Vec<ProvenanceEdge>,
}

/// Query all known ancestors and descendants of a taint record.
///
/// The snapshot is validated before traversal. Returned records are ordered by
/// creation timestamp and then stable ID, not by a guessed wall-clock sequence.
pub fn trace_lineage(
    snapshot: &TaintSnapshot,
    target: &TaintId,
) -> Result<LineageTrace, LineageError> {
    snapshot.validate()?;

    let records: HashMap<_, _> = snapshot
        .records
        .iter()
        .map(|record| (record.id.clone(), record))
        .collect();
    let anchor = records
        .get(target)
        .ok_or_else(|| LineageError::UnknownTaint(target.clone()))?;

    let mut incoming: HashMap<TaintId, Vec<TaintId>> = HashMap::new();
    let mut outgoing: HashMap<TaintId, Vec<TaintId>> = HashMap::new();
    for edge in &snapshot.edges {
        for parent in &edge.parents {
            outgoing
                .entry(parent.clone())
                .or_default()
                .push(edge.child.clone());
            incoming
                .entry(edge.child.clone())
                .or_default()
                .push(parent.clone());
        }
    }

    let ancestors = traverse(target, &incoming);
    let descendants = traverse(target, &outgoing);
    let related: HashSet<_> = ancestors
        .iter()
        .chain(std::iter::once(target))
        .chain(descendants.iter())
        .cloned()
        .collect();

    let mut ancestor_records: Vec<_> = ancestors
        .iter()
        .filter_map(|id| records.get(id).map(|record| (*record).clone()))
        .collect();
    let mut descendant_records: Vec<_> = descendants
        .iter()
        .filter_map(|id| records.get(id).map(|record| (*record).clone()))
        .collect();
    sort_records(&mut ancestor_records);
    sort_records(&mut descendant_records);

    let edges = snapshot
        .edges
        .iter()
        .filter(|edge| {
            related.contains(&edge.child)
                && edge.parents.iter().all(|parent| related.contains(parent))
        })
        .cloned()
        .collect();

    Ok(LineageTrace {
        anchor: (*anchor).clone(),
        ancestors: ancestor_records,
        descendants: descendant_records,
        edges,
    })
}

fn traverse(start: &TaintId, adjacency: &HashMap<TaintId, Vec<TaintId>>) -> HashSet<TaintId> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([start.clone()]);
    while let Some(current) = queue.pop_front() {
        if let Some(neighbors) = adjacency.get(&current) {
            for neighbor in neighbors {
                if neighbor != start && visited.insert(neighbor.clone()) {
                    queue.push_back(neighbor.clone());
                }
            }
        }
    }
    visited
}

fn sort_records(records: &mut [TaintRecord]) {
    records.sort_by(|left, right| {
        (left.created_at_unix_ms, &left.id.0).cmp(&(right.created_at_unix_ms, &right.id.0))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(
        source: &str,
        fingerprint: &str,
        line: usize,
        column: usize,
        start: usize,
    ) -> DetectionReport {
        DetectionReport {
            catalogue_version: "1",
            source: source.to_owned(),
            scanned_bytes: start + 30,
            findings: vec![DetectionFinding {
                rule_id: "github-token",
                kind: SecretKind::GitHubToken,
                confidence: Confidence::High,
                source: source.to_owned(),
                line,
                column,
                byte_start: start,
                byte_end: start + 36,
                fingerprint: fingerprint.to_owned(),
            }],
        }
    }

    #[test]
    fn first_detection_registers_secret_metadata_only() {
        let mut registry = TaintRegistry::default();
        let result = ingest_detection_report(
            &mut registry,
            &report("src/config.rs", "fingerprint-a", 4, 12, 90),
            Trust::Untrusted,
            "agent-a",
            100,
        )
        .unwrap();

        assert_eq!(result.len(), 1);
        assert!(result[0].newly_recorded);
        let record = registry.get(&result[0].taint_id).unwrap();
        assert_eq!(record.classification, Classification::Secret);
        assert_eq!(record.trust, Trust::Untrusted);
        assert!(record.source.contains("src/config.rs#L4:C12"));
        assert_eq!(record.labels[0], "detector-rule:github-token");
        assert_eq!(registry.record_count(), 1);
    }

    #[test]
    fn same_fingerprint_in_another_location_creates_a_lineage_edge() {
        let mut registry = TaintRegistry::default();
        let first = ingest_detection_report(
            &mut registry,
            &report("src/config.rs", "fingerprint-a", 4, 12, 90),
            Trust::Trusted,
            "agent-a",
            100,
        )
        .unwrap();
        let second = ingest_detection_report(
            &mut registry,
            &report("tests/fixture.env", "fingerprint-a", 2, 8, 15),
            Trust::Trusted,
            "agent-a",
            200,
        )
        .unwrap();

        assert_ne!(first[0].taint_id, second[0].taint_id);
        assert_eq!(registry.edges().len(), 1);
        assert_eq!(registry.edges()[0].transformation, Transformation::Copy);
        assert_eq!(
            registry.get(&second[0].taint_id).unwrap().source,
            "tests/fixture.env#L2:C8"
        );
        assert_eq!(
            registry.get(&second[0].taint_id).unwrap().classification,
            Classification::Secret
        );

        let trace = trace_lineage(&registry.snapshot(), &first[0].taint_id).unwrap();
        assert_eq!(trace.descendants.len(), 1);
        assert_eq!(trace.descendants[0].id, second[0].taint_id);
        assert_eq!(trace.edges.len(), 1);
    }

    #[test]
    fn repeated_scan_of_same_location_is_idempotent() {
        let mut registry = TaintRegistry::default();
        let input = report("src/config.rs", "fingerprint-a", 4, 12, 90);
        let first =
            ingest_detection_report(&mut registry, &input, Trust::Trusted, "agent-a", 100).unwrap();
        let second =
            ingest_detection_report(&mut registry, &input, Trust::Trusted, "agent-a", 200).unwrap();

        assert!(first[0].newly_recorded);
        assert!(!second[0].newly_recorded);
        assert_eq!(registry.record_count(), 1);
        assert!(registry.edges().is_empty());
    }

    #[test]
    fn trace_from_occurrence_includes_its_source_ancestor() {
        let mut registry = TaintRegistry::default();
        ingest_detection_report(
            &mut registry,
            &report("a.env", "fingerprint-a", 1, 1, 0),
            Trust::Trusted,
            "agent-a",
            100,
        )
        .unwrap();
        let occurrence = ingest_detection_report(
            &mut registry,
            &report("b.env", "fingerprint-a", 1, 1, 0),
            Trust::Trusted,
            "agent-a",
            200,
        )
        .unwrap();

        let trace = trace_lineage(&registry.snapshot(), &occurrence[0].taint_id).unwrap();
        assert_eq!(trace.ancestors.len(), 1);
        assert!(trace.descendants.is_empty());
        assert_eq!(trace.edges.len(), 1);
    }

    #[test]
    fn rejects_empty_agent_and_unknown_trace_target() {
        let mut registry = TaintRegistry::default();
        let input = report("a.env", "fingerprint-a", 1, 1, 0);
        assert_eq!(
            ingest_detection_report(&mut registry, &input, Trust::Trusted, " ", 100),
            Err(LineageError::EmptyAgentId)
        );
        assert_eq!(
            trace_lineage(&registry.snapshot(), &TaintId("missing".into())),
            Err(LineageError::UnknownTaint(TaintId("missing".into())))
        );
    }
}
