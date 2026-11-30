//! SQLite persistence adapter for Redline metadata-only taint snapshots.
//!
//! Serialization and database dependencies live here, not in redline-core.

use std::path::Path;
use std::time::Duration;

use redline_core::{
    Classification, ProvenanceEdge, ProvenanceStatus, StoredTaintSnapshot, TaintId, TaintSnapshot,
    TaintStorage, TaintStorageError, Transformation, Trust,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const CURRENT_DATABASE_SCHEMA_VERSION: i64 = 1;
const REDLINE_APPLICATION_ID: i64 = 0x5244_4C4E;

/// SQLite-backed implementation of the core storage contract.
pub struct SqliteTaintStorage {
    connection: Connection,
}

impl SqliteTaintStorage {
    /// Open or create a database and initialize the adapter table.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TaintStorageError> {
        let connection = Connection::open(path).map_err(backend_error)?;
        Self::from_connection(connection)
    }

    /// Create an in-memory SQLite store.
    pub fn in_memory() -> Result<Self, TaintStorageError> {
        Self::from_connection(Connection::open_in_memory().map_err(backend_error)?)
    }

    fn from_connection(connection: Connection) -> Result<Self, TaintStorageError> {
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(backend_error)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA foreign_keys = ON;
                 PRAGMA trusted_schema = OFF;",
            )
            .map_err(backend_error)?;
        migrate_schema(&connection)?;
        let storage = Self { connection };
        storage.verify_integrity()?;
        Ok(storage)
    }

    /// Run SQLite's quick integrity check against the complete database.
    ///
    /// This checks SQLite page and index consistency. Snapshot JSON and provenance
    /// semantics are validated separately when load is called.
    pub fn verify_integrity(&self) -> Result<(), TaintStorageError> {
        let result: String = self
            .connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(backend_error)?;
        if result != "ok" {
            return Err(TaintStorageError::Backend(format!(
                "SQLite integrity check failed: {result}"
            )));
        }
        Ok(())
    }
}

fn migrate_schema(connection: &Connection) -> Result<(), TaintStorageError> {
    let transaction = connection.unchecked_transaction().map_err(backend_error)?;
    let application_id: i64 = transaction
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(backend_error)?;
    if application_id != 0 && application_id != REDLINE_APPLICATION_ID {
        return Err(TaintStorageError::Backend(
            "database belongs to a different SQLite application".into(),
        ));
    }

    let version: i64 = transaction
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(backend_error)?;

    if version > CURRENT_DATABASE_SCHEMA_VERSION {
        return Err(TaintStorageError::Backend(format!(
            "database schema version {version} is newer than supported version {CURRENT_DATABASE_SCHEMA_VERSION}"
        )));
    }

    if version == 0 {
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS redline_taint_snapshot (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    revision INTEGER NOT NULL CHECK (revision >= 0),
                    payload TEXT NOT NULL
                );
                PRAGMA user_version = 1;
                PRAGMA application_id = 1380207694;",
            )
            .map_err(backend_error)?;
    }

    validate_table_schema(&transaction)?;
    transaction.commit().map_err(backend_error)?;
    Ok(())
}

fn validate_table_schema(connection: &Connection) -> Result<(), TaintStorageError> {
    let mut statement = connection
        .prepare("PRAGMA table_info(redline_taint_snapshot)")
        .map_err(backend_error)?;
    let columns = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(backend_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(backend_error)?;

    let expected = [
        ("singleton", "INTEGER", 0, 1),
        ("revision", "INTEGER", 1, 0),
        ("payload", "TEXT", 1, 0),
    ];
    if columns.len() != expected.len()
        || columns
            .iter()
            .zip(expected.iter())
            .any(|(actual, expected)| {
                actual.0 != expected.0
                    || !actual.1.eq_ignore_ascii_case(expected.1)
                    || actual.2 != expected.2
                    || actual.3 != expected.3
            })
    {
        return Err(TaintStorageError::Backend(
            "redline_taint_snapshot has an incompatible schema".into(),
        ));
    }
    Ok(())
}

impl TaintStorage for SqliteTaintStorage {
    fn load(&self) -> Result<Option<StoredTaintSnapshot>, TaintStorageError> {
        let stored: Option<(i64, String)> = self
            .connection
            .query_row(
                "SELECT revision, payload FROM redline_taint_snapshot WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(backend_error)?;

        stored
            .map(|(revision, payload)| {
                let revision = u64::try_from(revision)
                    .map_err(|_| TaintStorageError::Backend("negative stored revision".into()))?;
                let dto: SnapshotDto = serde_json::from_str(&payload).map_err(backend_error)?;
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
        let payload = serde_json::to_string(&SnapshotDto::from(snapshot)).map_err(backend_error)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(backend_error)?;

        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM redline_taint_snapshot WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(backend_error)?;
        let actual = current
            .map(|value| {
                u64::try_from(value)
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
            TaintStorageError::Backend("revision exceeds SQLite integer range".into())
        })?;

        transaction
            .execute(
                "INSERT INTO redline_taint_snapshot (singleton, revision, payload)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE
                 SET revision = excluded.revision, payload = excluded.payload",
                params![sql_revision, payload],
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
enum ClassificationDto {
    Public,
    Internal,
    Confidential,
    Secret,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TrustDto {
    Trusted,
    Untrusted,
    Malicious,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProvenanceDto {
    Preserved,
    Partial,
    Unknown,
    Lost,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TransformationDto {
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
        match value {
            Trust::Trusted => Self::Trusted,
            Trust::Untrusted => Self::Untrusted,
            Trust::Malicious => Self::Malicious,
        }
    }
}
impl From<ProvenanceStatus> for ProvenanceDto {
    fn from(value: ProvenanceStatus) -> Self {
        match value {
            ProvenanceStatus::Preserved => Self::Preserved,
            ProvenanceStatus::Partial => Self::Partial,
            ProvenanceStatus::Unknown => Self::Unknown,
            ProvenanceStatus::Lost => Self::Lost,
        }
    }
}
impl From<Transformation> for TransformationDto {
    fn from(value: Transformation) -> Self {
        match value {
            Transformation::Copy => Self::Copy,
            Transformation::Read => Self::Read,
            Transformation::Write => Self::Write,
            Transformation::Concatenate => Self::Concatenate,
            Transformation::Encode => Self::Encode,
            Transformation::Decode => Self::Decode,
            Transformation::Serialize => Self::Serialize,
            Transformation::Deserialize => Self::Deserialize,
            Transformation::Derive => Self::Derive,
            Transformation::Transfer => Self::Transfer,
            Transformation::Unknown => Self::Unknown,
        }
    }
}
impl TryFrom<SnapshotDto> for TaintSnapshot {
    type Error = String;
    fn try_from(value: SnapshotDto) -> Result<Self, Self::Error> {
        let records = value
            .records
            .into_iter()
            .map(|record| redline_core::TaintRecord {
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
            })
            .collect();
        let edges = value
            .edges
            .into_iter()
            .map(|edge| ProvenanceEdge {
                parents: edge.parents.into_iter().map(TaintId).collect(),
                child: TaintId(edge.child),
                transformation: edge.transformation.into(),
                agent_id: edge.agent_id,
                timestamp_unix_ms: edge.timestamp_unix_ms,
                status: edge.status.into(),
            })
            .collect();
        Ok(Self {
            schema_version: value.schema_version,
            records,
            edges,
        })
    }
}
impl From<TrustDto> for Trust {
    fn from(value: TrustDto) -> Self {
        match value {
            TrustDto::Trusted => Self::Trusted,
            TrustDto::Untrusted => Self::Untrusted,
            TrustDto::Malicious => Self::Malicious,
        }
    }
}
impl From<ProvenanceDto> for ProvenanceStatus {
    fn from(value: ProvenanceDto) -> Self {
        match value {
            ProvenanceDto::Preserved => Self::Preserved,
            ProvenanceDto::Partial => Self::Partial,
            ProvenanceDto::Unknown => Self::Unknown,
            ProvenanceDto::Lost => Self::Lost,
        }
    }
}
impl From<TransformationDto> for Transformation {
    fn from(value: TransformationDto) -> Self {
        match value {
            TransformationDto::Copy => Self::Copy,
            TransformationDto::Read => Self::Read,
            TransformationDto::Write => Self::Write,
            TransformationDto::Concatenate => Self::Concatenate,
            TransformationDto::Encode => Self::Encode,
            TransformationDto::Decode => Self::Decode,
            TransformationDto::Serialize => Self::Serialize,
            TransformationDto::Deserialize => Self::Deserialize,
            TransformationDto::Derive => Self::Derive,
            TransformationDto::Transfer => Self::Transfer,
            TransformationDto::Unknown => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redline_core::{TaintRecord, TaintRegistry};
    use tempfile::tempdir;

    fn snapshot() -> TaintSnapshot {
        let mut registry = TaintRegistry::default();
        registry
            .register_source(TaintRecord {
                id: TaintId("source-1".into()),
                classification: Classification::Secret,
                trust: Trust::Trusted,
                source: "file://workspace/.env".into(),
                owner_agent_id: "agent-a".into(),
                created_at_unix_ms: 1_764_000_000_000,
                labels: vec!["credential".into()],
            })
            .unwrap();
        registry
            .propagate(
                TaintId("child-1".into()),
                &[TaintId("source-1".into())],
                Transformation::Encode,
                "agent-b",
                1_764_000_000_100,
            )
            .unwrap();
        registry.snapshot()
    }

    #[test]
    fn commits_and_loads_snapshot() {
        let mut store = SqliteTaintStorage::in_memory().unwrap();
        let expected = snapshot();
        assert_eq!(store.commit(0, &expected).unwrap(), 1);
        assert_eq!(
            store.load().unwrap(),
            Some(StoredTaintSnapshot {
                revision: 1,
                snapshot: expected
            })
        );
    }

    #[test]
    fn recovers_snapshot_after_reopening_database() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("redline.sqlite");
        let expected = snapshot();
        {
            let mut store = SqliteTaintStorage::open(&path).unwrap();
            store.commit(0, &expected).unwrap();
        }
        let reopened = SqliteTaintStorage::open(&path).unwrap();
        assert_eq!(reopened.load().unwrap().unwrap().snapshot, expected);
    }

    #[test]
    fn stale_revision_does_not_overwrite_existing_snapshot() {
        let mut store = SqliteTaintStorage::in_memory().unwrap();
        let original = snapshot();
        store.commit(0, &original).unwrap();
        let mut replacement = original.clone();
        replacement.records[0].labels = vec!["modified".into()];
        assert_eq!(
            store.commit(0, &replacement),
            Err(TaintStorageError::RevisionConflict {
                expected: 0,
                actual: 1
            })
        );
        assert_eq!(store.load().unwrap().unwrap().snapshot, original);
    }

    #[test]
    fn invalid_snapshot_is_rejected_before_write() {
        let mut store = SqliteTaintStorage::in_memory().unwrap();
        let mut invalid = snapshot();
        invalid.schema_version += 1;
        assert!(matches!(
            store.commit(0, &invalid),
            Err(TaintStorageError::InvalidSnapshot(_))
        ));
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn successful_replacements_advance_the_revision() {
        let mut store = SqliteTaintStorage::in_memory().unwrap();
        let original = snapshot();
        assert_eq!(store.commit(0, &original).unwrap(), 1);

        let mut replacement = original.clone();
        replacement.records[0].labels = vec!["updated".into()];
        assert_eq!(store.commit(1, &replacement).unwrap(), 2);
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.revision, 2);
        assert_eq!(loaded.snapshot, replacement);
    }

    #[test]
    fn malformed_persisted_json_returns_an_error() {
        let store = SqliteTaintStorage::in_memory().unwrap();
        store
            .connection
            .execute(
                "INSERT INTO redline_taint_snapshot (singleton, revision, payload)
                 VALUES (1, 1, '{invalid-json')",
                [],
            )
            .unwrap();

        assert!(matches!(store.load(), Err(TaintStorageError::Backend(_))));
    }

    #[test]
    fn fresh_database_records_current_schema_version() {
        let store = SqliteTaintStorage::in_memory().unwrap();
        let version: i64 = store
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, CURRENT_DATABASE_SCHEMA_VERSION);
        let application_id: i64 = store
            .connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(application_id, REDLINE_APPLICATION_ID);
        store.verify_integrity().unwrap();
    }

    #[test]
    fn migrates_existing_version_zero_database_without_losing_snapshot() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.sqlite");
        let expected = snapshot();
        {
            let mut store = SqliteTaintStorage::open(&path).unwrap();
            store.commit(0, &expected).unwrap();
            store
                .connection
                .pragma_update(None, "user_version", 0)
                .unwrap();
        }

        let migrated = SqliteTaintStorage::open(&path).unwrap();
        let version: i64 = migrated
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, CURRENT_DATABASE_SCHEMA_VERSION);
        assert_eq!(migrated.load().unwrap().unwrap().snapshot, expected);
    }

    #[test]
    fn refuses_database_owned_by_another_application() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "application_id", 123_456)
            .unwrap();
        let result = SqliteTaintStorage::from_connection(connection);
        assert!(matches!(
            result,
            Err(TaintStorageError::Backend(message))
                if message.contains("different SQLite application")
        ));
    }

    #[test]
    fn refuses_database_schema_newer_than_supported() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "user_version", CURRENT_DATABASE_SCHEMA_VERSION + 1)
            .unwrap();
        let result = SqliteTaintStorage::from_connection(connection);
        assert!(
            matches!(result, Err(TaintStorageError::Backend(message)) if message.contains("newer than supported"))
        );
    }

    #[test]
    fn refuses_incompatible_existing_table_without_marking_migration_complete() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE redline_taint_snapshot (
                    singleton INTEGER PRIMARY KEY,
                    revision TEXT NOT NULL,
                    payload TEXT NOT NULL
                );",
            )
            .unwrap();

        assert!(matches!(
            SqliteTaintStorage::from_connection(connection),
            Err(TaintStorageError::Backend(message))
                if message.contains("incompatible schema")
        ));
    }

    #[test]
    fn failed_write_rolls_back_and_preserves_committed_snapshot() {
        let mut store = SqliteTaintStorage::in_memory().unwrap();
        let original = snapshot();
        store.commit(0, &original).unwrap();
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_snapshot_update
                 BEFORE UPDATE ON redline_taint_snapshot
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated write failure');
                 END;",
            )
            .unwrap();

        let mut replacement = original.clone();
        replacement.records[0].labels = vec!["must-not-persist".into()];
        assert!(matches!(
            store.commit(1, &replacement),
            Err(TaintStorageError::Backend(_))
        ));
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.snapshot, original);
    }

    fn run_crashing_child(path: &std::path::Path, mode: &str) {
        let marker = path.with_extension(format!("{mode}.reached"));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::crash_child_entrypoint")
            .arg("--nocapture")
            .env("REDLINE_SQLITE_CRASH_TEST_PATH", path)
            .env("REDLINE_SQLITE_CRASH_TEST_MODE", mode)
            .env("REDLINE_SQLITE_CRASH_TEST_MARKER", &marker)
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "crash child unexpectedly exited successfully"
        );
        assert!(
            marker.exists(),
            "crash child did not reach the intentional abort point"
        );
    }

    // This test is inert in the parent test process. The parent starts this exact
    // test in a subprocess with an explicit mode; abort simulates process loss.
    #[test]
    fn crash_child_entrypoint() {
        let Ok(mode) = std::env::var("REDLINE_SQLITE_CRASH_TEST_MODE") else {
            return;
        };
        let path = std::env::var("REDLINE_SQLITE_CRASH_TEST_PATH").unwrap();
        let marker = std::env::var("REDLINE_SQLITE_CRASH_TEST_MARKER").unwrap();
        if mode == "uncommitted" {
            let connection = Connection::open(path).unwrap();
            let transaction = connection.unchecked_transaction().unwrap();
            transaction
                .execute(
                    "UPDATE redline_taint_snapshot SET revision = 99, payload = 'partial' WHERE singleton = 1",
                    [],
                )
                .unwrap();
            std::fs::write(marker, b"reached abort after uncommitted update").unwrap();
            std::process::abort();
        } else if mode == "committed" {
            let mut store = SqliteTaintStorage::open(path).unwrap();
            store.commit(1, &snapshot()).unwrap();
            std::fs::write(marker, b"reached abort after committed update").unwrap();
            std::process::abort();
        } else {
            panic!("unknown crash test mode");
        }
    }

    #[test]
    fn recovers_last_committed_snapshot_after_process_crash_during_write() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("uncommitted-crash.sqlite");
        let original = snapshot();
        {
            let mut store = SqliteTaintStorage::open(&path).unwrap();
            store.commit(0, &original).unwrap();
        }

        run_crashing_child(&path, "uncommitted");

        let reopened = SqliteTaintStorage::open(&path).unwrap();
        reopened.verify_integrity().unwrap();
        let recovered = reopened.load().unwrap().unwrap();
        assert_eq!(recovered.revision, 1);
        assert_eq!(recovered.snapshot, original);
    }

    #[test]
    fn recovers_committed_snapshot_after_process_crash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("committed-crash.sqlite");
        let original = snapshot();
        {
            let mut store = SqliteTaintStorage::open(&path).unwrap();
            store.commit(0, &original).unwrap();
        }

        run_crashing_child(&path, "committed");

        let reopened = SqliteTaintStorage::open(&path).unwrap();
        reopened.verify_integrity().unwrap();
        let recovered = reopened.load().unwrap().unwrap();
        assert_eq!(recovered.revision, 2);
        assert_eq!(recovered.snapshot, original);
    }

    #[test]
    fn independent_connections_cannot_overwrite_a_newer_revision() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("concurrent.sqlite");
        let mut first = SqliteTaintStorage::open(&path).unwrap();
        let mut second = SqliteTaintStorage::open(&path).unwrap();
        let expected = snapshot();
        first.commit(0, &expected).unwrap();
        assert_eq!(
            second.commit(0, &expected),
            Err(TaintStorageError::RevisionConflict {
                expected: 0,
                actual: 1
            })
        );
    }
}
