//! PostgreSQL persistence adapter for Redline metadata-only taint snapshots.
//!
//! The adapter owns SQL, connection, TLS, and serialization dependencies. The core
//! remains synchronous and database-independent.

use native_tls::TlsConnector;
use postgres::Client;
use postgres_native_tls::MakeTlsConnector;
use redline_core::{
    Classification, ProvenanceEdge, ProvenanceStatus, StoredTaintSnapshot, TaintId,
    TaintSnapshot, TaintStorage, TaintStorageError, Transformation, Trust,
};
use serde::{Deserialize, Serialize};

const SCHEMA: &str = "redline";
const CURRENT_DATABASE_SCHEMA_VERSION: i64 = 1;
const APPLICATION_ID: &str = "redline-taint-storage";
const ADVISORY_LOCK_KEY: i64 = 0x5244_4C4E;

/// PostgreSQL-backed implementation of the core storage contract.
pub struct PostgresTaintStorage {
    client: Client,
}

impl PostgresTaintStorage {
    /// Connect using a PostgreSQL connection string and initialize the Redline schema.
    ///
    /// TLS uses the platform's native certificate store. Set sslmode=disable only for
    /// trusted local networks or isolated test services.
    pub fn connect(connection_string: &str) -> Result<Self, TaintStorageError> {
        let tls = TlsConnector::builder().build().map_err(backend_error)?;
        let connector = MakeTlsConnector::new(tls);
        let mut client = Client::connect(connection_string, connector).map_err(backend_error)?;
        migrate_schema(&mut client)?;
        Ok(Self { client })
    }

    /// Verify that the adapter schema and its identity/version metadata are valid.
    pub fn verify_schema(&mut self) -> Result<(), TaintStorageError> {
        let row = self
            .client
            .query_one(
                "SELECT application_id, schema_version FROM redline.metadata WHERE singleton = TRUE",
                &[],
            )
            .map_err(backend_error)?;
        let application_id: String = row.get(0);
        let version: i64 = row.get(1);
        if application_id != APPLICATION_ID {
            return Err(TaintStorageError::Backend(
                "PostgreSQL schema belongs to a different application".into(),
            ));
        }
        if version != CURRENT_DATABASE_SCHEMA_VERSION {
            return Err(TaintStorageError::Backend(format!(
                "unsupported PostgreSQL schema version {version}"
            )));
        }
        Ok(())
    }
}

fn migrate_schema(client: &mut Client) -> Result<(), TaintStorageError> {
    let mut transaction = client.transaction().map_err(backend_error)?;
    transaction
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])
        .map_err(backend_error)?;
    transaction
        .batch_execute(&format!(
            "CREATE SCHEMA IF NOT EXISTS {SCHEMA};
             CREATE TABLE IF NOT EXISTS {SCHEMA}.metadata (
                 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                 application_id TEXT NOT NULL,
                 schema_version BIGINT NOT NULL CHECK (schema_version > 0)
             );
             CREATE TABLE IF NOT EXISTS {SCHEMA}.taint_snapshot (
                 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                 revision BIGINT NOT NULL CHECK (revision >= 0),
                 payload JSONB NOT NULL
             );"
        ))
        .map_err(backend_error)?;

    let existing = transaction
        .query_opt(
            "SELECT application_id, schema_version FROM redline.metadata WHERE singleton = TRUE",
            &[],
        )
        .map_err(backend_error)?;

    match existing {
        Some(row) => {
            let application_id: String = row.get(0);
            let version: i64 = row.get(1);
            if application_id != APPLICATION_ID {
                return Err(TaintStorageError::Backend(
                    "PostgreSQL schema belongs to a different application".into(),
                ));
            }
            if version > CURRENT_DATABASE_SCHEMA_VERSION {
                return Err(TaintStorageError::Backend(format!(
                    "database schema version {version} is newer than supported version {CURRENT_DATABASE_SCHEMA_VERSION}"
                )));
            }
            if version < CURRENT_DATABASE_SCHEMA_VERSION {
                return Err(TaintStorageError::Backend(format!(
                    "no migration path from PostgreSQL schema version {version}"
                )));
            }
        }
        None => {
            transaction
                .execute(
                    "INSERT INTO redline.metadata (singleton, application_id, schema_version)
                     VALUES (TRUE, $1, $2)",
                    &[&APPLICATION_ID, &CURRENT_DATABASE_SCHEMA_VERSION],
                )
                .map_err(backend_error)?;
        }
    }

    validate_table_layout(&mut transaction)?;
    transaction.commit().map_err(backend_error)?;
    Ok(())
}

fn validate_table_layout(
    transaction: &mut postgres::Transaction<'_>,
) -> Result<(), TaintStorageError> {
    let metadata_columns = transaction
        .query(
            "SELECT column_name, data_type, is_nullable
             FROM information_schema.columns
             WHERE table_schema = 'redline' AND table_name = 'metadata'
             ORDER BY ordinal_position",
            &[],
        )
        .map_err(backend_error)?;
    let snapshot_columns = transaction
        .query(
            "SELECT column_name, data_type, is_nullable
             FROM information_schema.columns
             WHERE table_schema = 'redline' AND table_name = 'taint_snapshot'
             ORDER BY ordinal_position",
            &[],
        )
        .map_err(backend_error)?;

    let metadata_expected = [
        ("singleton", "boolean", "NO"),
        ("application_id", "text", "NO"),
        ("schema_version", "bigint", "NO"),
    ];
    let snapshot_expected = [
        ("singleton", "boolean", "NO"),
        ("revision", "bigint", "NO"),
        ("payload", "jsonb", "NO"),
    ];
    if !columns_match(&metadata_columns, &metadata_expected)
        || !columns_match(&snapshot_columns, &snapshot_expected)
    {
        return Err(TaintStorageError::Backend(
            "PostgreSQL Redline tables have an incompatible schema".into(),
        ));
    }
    Ok(())
}

fn columns_match(
    actual: &[postgres::Row],
    expected: &[(&str, &str, &str)],
) -> bool {
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(row, expected)| {
            let name: String = row.get(0);
            let data_type: String = row.get(1);
            let nullable: String = row.get(2);
            name == expected.0 && data_type == expected.1 && nullable == expected.2
        })
}

impl TaintStorage for PostgresTaintStorage {
    fn load(&self) -> Result<Option<StoredTaintSnapshot>, TaintStorageError> {
        let stored = self
            .client
            .query_opt(
                "SELECT revision, payload FROM redline.taint_snapshot WHERE singleton = TRUE",
                &[],
            )
            .map_err(backend_error)?;

        stored
            .map(|row| {
                let revision: i64 = row.get(0);
                let revision = u64::try_from(revision)
                    .map_err(|_| TaintStorageError::Backend("negative stored revision".into()))?;
                let payload: serde_json::Value = row.get(1);
                let dto: SnapshotDto = serde_json::from_value(payload).map_err(backend_error)?;
                let snapshot = TaintSnapshot::try_from(dto).map_err(backend_error)?;
                snapshot
                    .validate()
                    .map_err(TaintStorageError::InvalidSnapshot)?;
                Ok(StoredTaintSnapshot { revision, snapshot })
            })
            .transpose()
    }

    fn commit(
        &mut self,
        expected_revision: u64,
        snapshot: &TaintSnapshot,
    ) -> Result<u64, TaintStorageError> {
        snapshot
            .validate()
            .map_err(TaintStorageError::InvalidSnapshot)?;
        let payload = serde_json::to_value(SnapshotDto::from(snapshot)).map_err(backend_error)?;
        let mut transaction = self.client.transaction().map_err(backend_error)?;

        // The advisory transaction lock serializes first-writer races when the snapshot
        // row does not exist yet. Row locking alone cannot lock a missing row.
        transaction
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])
            .map_err(backend_error)?;

        let current = transaction
            .query_opt(
                "SELECT revision FROM redline.taint_snapshot WHERE singleton = TRUE FOR UPDATE",
                &[],
            )
            .map_err(backend_error)?;
        let actual = current
            .map(|row| {
                let revision: i64 = row.get(0);
                u64::try_from(revision)
                    .map_err(|_| TaintStorageError::Backend("negative stored revision".into()))
            })
            .transpose()?
            .unwrap_or(0);

        if actual != expected_revision {
            return Err(TaintStorageError::RevisionConflict {
                expected: expected_revision,
                actual,
            });
        }

        let next = actual
            .checked_add(1)
            .ok_or_else(|| TaintStorageError::Backend("revision overflow".into()))?;
        let sql_revision = i64::try_from(next).map_err(|_| {
            TaintStorageError::Backend("revision exceeds PostgreSQL BIGINT range".into())
        })?;

        transaction
            .execute(
                "INSERT INTO redline.taint_snapshot (singleton, revision, payload)
                 VALUES (TRUE, $1, $2)
                 ON CONFLICT (singleton) DO UPDATE
                 SET revision = EXCLUDED.revision, payload = EXCLUDED.payload",
                &[&sql_revision, &payload],
            )
            .map_err(backend_error)?;
        transaction.commit().map_err(backend_error)?;
        Ok(next)
    }
}

fn backend_error(error: impl std::fmt::Display) -> TaintStorageError {
    TaintStorageError::Backend(error.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotDto {
    schema_version: u16,
    records: Vec<RecordDto>,
    edges: Vec<EdgeDto>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDto {
    id: String,
    classification: ClassificationDto,
    trust: TrustDto,
    source: String,
    owner_agent_id: String,
    created_at_unix_ms: u64,
    labels: Vec<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeDto {
    parents: Vec<String>,
    child: String,
    transformation: TransformationDto,
    agent_id: String,
    timestamp_unix_ms: u64,
    status: ProvenanceDto,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClassificationDto { Public, Internal, Confidential, Secret }
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TrustDto { Trusted, Untrusted, Malicious }
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProvenanceDto { Preserved, Partial, Unknown, Lost }
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TransformationDto {
    Copy, Read, Write, Concatenate, Encode, Decode, Serialize, Deserialize, Derive, Transfer, Unknown,
}

impl From<&TaintSnapshot> for SnapshotDto {
    fn from(value: &TaintSnapshot) -> Self {
        Self {
            schema_version: value.schema_version,
            records: value.records.iter().map(RecordDto::from).collect(),
            edges: value.edges.iter().map(EdgeDto::from).collect(),
        }
    }
}
impl From<&redline_core::TaintRecord> for RecordDto {
    fn from(value: &redline_core::TaintRecord) -> Self {
        Self {
            id: value.id.0.clone(),
            classification: match value.classification {
                Classification::Public => ClassificationDto::Public,
                Classification::Internal => ClassificationDto::Internal,
                Classification::Confidential => ClassificationDto::Confidential,
                Classification::Secret => ClassificationDto::Secret,
            },
            trust: value.trust.into(),
            source: value.source.clone(),
            owner_agent_id: value.owner_agent_id.clone(),
            created_at_unix_ms: value.created_at_unix_ms,
            labels: value.labels.clone(),
        }
    }
}
impl From<&ProvenanceEdge> for EdgeDto {
    fn from(value: &ProvenanceEdge) -> Self {
        Self {
            parents: value.parents.iter().map(|id| id.0.clone()).collect(),
            child: value.child.0.clone(),
            transformation: value.transformation.into(),
            agent_id: value.agent_id.clone(),
            timestamp_unix_ms: value.timestamp_unix_ms,
            status: value.status.into(),
        }
    }
}
impl From<Trust> for TrustDto {
    fn from(value: Trust) -> Self {
        match value { Trust::Trusted => Self::Trusted, Trust::Untrusted => Self::Untrusted, Trust::Malicious => Self::Malicious }
    }
}
impl From<ProvenanceStatus> for ProvenanceDto {
    fn from(value: ProvenanceStatus) -> Self {
        match value { ProvenanceStatus::Preserved => Self::Preserved, ProvenanceStatus::Partial => Self::Partial, ProvenanceStatus::Unknown => Self::Unknown, ProvenanceStatus::Lost => Self::Lost }
    }
}
impl From<Transformation> for TransformationDto {
    fn from(value: Transformation) -> Self {
        match value {
            Transformation::Copy => Self::Copy, Transformation::Read => Self::Read,
            Transformation::Write => Self::Write, Transformation::Concatenate => Self::Concatenate,
            Transformation::Encode => Self::Encode, Transformation::Decode => Self::Decode,
            Transformation::Serialize => Self::Serialize, Transformation::Deserialize => Self::Deserialize,
            Transformation::Derive => Self::Derive, Transformation::Transfer => Self::Transfer,
            Transformation::Unknown => Self::Unknown,
        }
    }
}
impl TryFrom<SnapshotDto> for TaintSnapshot {
    type Error = String;
    fn try_from(value: SnapshotDto) -> Result<Self, Self::Error> {
        let records = value.records.into_iter().map(|record| redline_core::TaintRecord {
            id: TaintId(record.id),
            classification: match record.classification {
                ClassificationDto::Public => Classification::Public,
                ClassificationDto::Internal => Classification::Internal,
                ClassificationDto::Confidential => Classification::Confidential,
                ClassificationDto::Secret => Classification::Secret,
            },
            trust: record.trust.into(),
            source: record.source,
            owner_agent_id: record.owner_agent_id,
            created_at_unix_ms: record.created_at_unix_ms,
            labels: record.labels,
        }).collect();
        let edges = value.edges.into_iter().map(|edge| ProvenanceEdge {
            parents: edge.parents.into_iter().map(TaintId).collect(),
            child: TaintId(edge.child),
            transformation: edge.transformation.into(),
            agent_id: edge.agent_id,
            timestamp_unix_ms: edge.timestamp_unix_ms,
            status: edge.status.into(),
        }).collect();
        Ok(Self { schema_version: value.schema_version, records, edges })
    }
}
impl From<TrustDto> for Trust {
    fn from(value: TrustDto) -> Self {
        match value { TrustDto::Trusted => Self::Trusted, TrustDto::Untrusted => Self::Untrusted, TrustDto::Malicious => Self::Malicious }
    }
}
impl From<ProvenanceDto> for ProvenanceStatus {
    fn from(value: ProvenanceDto) -> Self {
        match value { ProvenanceDto::Preserved => Self::Preserved, ProvenanceDto::Partial => Self::Partial, ProvenanceDto::Unknown => Self::Unknown, ProvenanceDto::Lost => Self::Lost }
    }
}
impl From<TransformationDto> for Transformation {
    fn from(value: TransformationDto) -> Self {
        match value {
            TransformationDto::Copy => Self::Copy, TransformationDto::Read => Self::Read,
            TransformationDto::Write => Self::Write, TransformationDto::Concatenate => Self::Concatenate,
            TransformationDto::Encode => Self::Encode, TransformationDto::Decode => Self::Decode,
            TransformationDto::Serialize => Self::Serialize, TransformationDto::Deserialize => Self::Deserialize,
            TransformationDto::Derive => Self::Derive, TransformationDto::Transfer => Self::Transfer,
            TransformationDto::Unknown => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dto_rejects_unknown_fields() {
        let payload = serde_json::json!({
            "schema_version": 1, "records": [], "edges": [], "unexpected": true
        });
        assert!(serde_json::from_value::<SnapshotDto>(payload).is_err());
    }
}
