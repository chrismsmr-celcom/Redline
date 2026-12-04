//! Durable SQLite storage for Redline's normalized security events.
//!
//! This adapter stores only the metadata-only event contract. It does not participate
//! in policy evaluation and must be called outside the security decision's critical path.

use redline_events::{EventKind, EventOutcome, EventSource, SecurityEvent, Severity};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// SQLite-backed append-only event store.
pub struct SqliteEventStore {
    connection: Connection,
}

/// Optional filters for chronological event queries.
#[derive(Debug, Clone)]
pub struct EventQuery {
    pub integration_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub kind: Option<EventKind>,
    pub minimum_severity: Option<Severity>,
    pub since_unix_ms: Option<u64>,
    pub until_unix_ms: Option<u64>,
    /// Maximum number of rows. Values are clamped to 1..=500.
    pub limit: u32,
    /// Number of matching rows to skip.
    pub offset: u64,
}

impl Default for EventQuery {
    fn default() -> Self {
        Self {
            integration_id: None,
            agent_id: None,
            session_id: None,
            kind: None,
            minimum_severity: None,
            since_unix_ms: None,
            until_unix_ms: None,
            limit: 100,
            offset: 0,
        }
    }
}

/// One page of events, ordered newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<SecurityEvent>,
    pub limit: u32,
    pub offset: u64,
}

#[derive(Debug)]
pub enum EventStoreError {
    Validation(redline_events::EventValidationError),
    Backend(String),
    TimestampOutOfRange,
}

impl std::fmt::Display for EventStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(error) => write!(f, "invalid event: {error}"),
            Self::Backend(message) => write!(f, "event store error: {message}"),
            Self::TimestampOutOfRange => {
                f.write_str("event timestamp exceeds SQLite integer range")
            }
        }
    }
}
impl std::error::Error for EventStoreError {}
impl From<redline_events::EventValidationError> for EventStoreError {
    fn from(value: redline_events::EventValidationError) -> Self {
        Self::Validation(value)
    }
}

impl SqliteEventStore {
    /// Open or create an event database. Existing unrelated tables are preserved.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EventStoreError> {
        let connection = Connection::open(path).map_err(backend)?;
        Self::from_connection(connection)
    }

    /// Create an in-memory event store, useful for tests.
    pub fn in_memory() -> Result<Self, EventStoreError> {
        Self::from_connection(Connection::open_in_memory().map_err(backend)?)
    }

    fn from_connection(connection: Connection) -> Result<Self, EventStoreError> {
        connection.busy_timeout(BUSY_TIMEOUT).map_err(backend)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS redline_security_events (
                event_id TEXT PRIMARY KEY NOT NULL,
                timestamp_unix_ms INTEGER NOT NULL CHECK (timestamp_unix_ms >= 0),
                source TEXT NOT NULL,
                kind TEXT NOT NULL,
                severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
                outcome TEXT NOT NULL,
                integration_id TEXT NOT NULL,
                agent_id TEXT,
                session_id TEXT,
                resource TEXT NOT NULL,
                event_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_redline_events_time
                ON redline_security_events(timestamp_unix_ms DESC, event_id);
             CREATE INDEX IF NOT EXISTS idx_redline_events_agent
                ON redline_security_events(agent_id, timestamp_unix_ms DESC);
             CREATE INDEX IF NOT EXISTS idx_redline_events_session
                ON redline_security_events(session_id, timestamp_unix_ms DESC);
             CREATE INDEX IF NOT EXISTS idx_redline_events_integration
                ON redline_security_events(integration_id, timestamp_unix_ms DESC);",
            )
            .map_err(backend)?;
        Ok(Self { connection })
    }

    /// Insert one event. Replaying an existing event ID is a harmless duplicate.
    pub fn insert(&mut self, event: &SecurityEvent) -> Result<bool, EventStoreError> {
        self.insert_batch(std::slice::from_ref(event))
            .map(|count| count == 1)
    }

    /// Atomically insert a batch. Every event is validated before the transaction starts.
    /// Returns the number of newly inserted rows; duplicate IDs are ignored.
    pub fn insert_batch(&mut self, events: &[SecurityEvent]) -> Result<usize, EventStoreError> {
        for event in events {
            event.validate()?;
            i64::try_from(event.timestamp_unix_ms)
                .map_err(|_| EventStoreError::TimestampOutOfRange)?;
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(backend)?;
        let mut inserted = 0;
        {
            let mut statement = tx
                .prepare(
                    "INSERT OR IGNORE INTO redline_security_events
                 (event_id, timestamp_unix_ms, source, kind, severity, outcome,
                  integration_id, agent_id, session_id, resource, event_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(backend)?;
            for event in events {
                let payload = serde_json::to_string(event).map_err(backend)?;
                inserted += statement
                    .execute(params![
                        event.event_id,
                        event.timestamp_unix_ms as i64,
                        source_name(event.source),
                        kind_name(event.kind),
                        severity_rank(event.severity),
                        outcome_name(event.outcome),
                        event.integration_id,
                        event.agent_id,
                        event.session_id,
                        event.resource,
                        payload
                    ])
                    .map_err(backend)?;
            }
        }
        tx.commit().map_err(backend)?;
        Ok(inserted)
    }

    /// Query newest-first with optional identity, kind, severity, and time filters.
    pub fn query(&self, query: &EventQuery) -> Result<EventPage, EventStoreError> {
        let limit = query.limit.clamp(1, 500);
        let offset = i64::try_from(query.offset).unwrap_or(i64::MAX);
        let since = query
            .since_unix_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| EventStoreError::TimestampOutOfRange)?;
        let until = query
            .until_unix_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| EventStoreError::TimestampOutOfRange)?;
        let minimum = query.minimum_severity.map(severity_rank);
        let mut statement = self
            .connection
            .prepare(
                "SELECT event_json FROM redline_security_events
             WHERE (?1 IS NULL OR integration_id = ?1)
               AND (?2 IS NULL OR agent_id = ?2)
               AND (?3 IS NULL OR session_id = ?3)
               AND (?4 IS NULL OR kind = ?4)
               AND (?5 IS NULL OR severity >= ?5)
               AND (?6 IS NULL OR timestamp_unix_ms >= ?6)
               AND (?7 IS NULL OR timestamp_unix_ms <= ?7)
             ORDER BY timestamp_unix_ms DESC, event_id DESC
             LIMIT ?8 OFFSET ?9",
            )
            .map_err(backend)?;
        let rows = statement
            .query_map(
                params![
                    query.integration_id,
                    query.agent_id,
                    query.session_id,
                    query.kind.map(kind_name),
                    minimum,
                    since,
                    until,
                    i64::from(limit),
                    offset
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(backend)?;
        let mut events = Vec::new();
        for row in rows {
            let payload = row.map_err(backend)?;
            let event: SecurityEvent = serde_json::from_str(&payload).map_err(backend)?;
            event.validate().map_err(EventStoreError::Validation)?;
            events.push(event);
        }
        Ok(EventPage {
            events,
            limit,
            offset: query.offset,
        })
    }

    /// Return the number of events currently retained in the store.
    pub fn count(&self) -> Result<u64, EventStoreError> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM redline_security_events", [], |row| {
                row.get(0)
            })
            .map_err(backend)?;
        u64::try_from(count).map_err(backend)
    }

    /// Delete events strictly older than the supplied Unix-millisecond cutoff.
    /// Retention is explicit; this method is never run automatically.
    pub fn delete_before(&mut self, cutoff_unix_ms: u64) -> Result<usize, EventStoreError> {
        let cutoff =
            i64::try_from(cutoff_unix_ms).map_err(|_| EventStoreError::TimestampOutOfRange)?;
        self.connection
            .execute(
                "DELETE FROM redline_security_events WHERE timestamp_unix_ms < ?1",
                [cutoff],
            )
            .map_err(backend)
    }

    /// Verify the underlying SQLite database pages and indexes.
    pub fn verify_integrity(&self) -> Result<(), EventStoreError> {
        let result: String = self
            .connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(backend)?;
        if result == "ok" {
            Ok(())
        } else {
            Err(EventStoreError::Backend(format!(
                "SQLite integrity check failed: {result}"
            )))
        }
    }

    /// Check whether an event ID already exists.
    pub fn contains(&self, event_id: &str) -> Result<bool, EventStoreError> {
        let found: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM redline_security_events WHERE event_id = ?1",
                [event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(backend)?;
        Ok(found.is_some())
    }
}

fn backend(error: impl std::fmt::Display) -> EventStoreError {
    EventStoreError::Backend(error.to_string())
}
fn source_name(value: EventSource) -> &'static str {
    match value {
        EventSource::Detection => "detection",
        EventSource::Lineage => "lineage",
        EventSource::GitWatcher => "git_watcher",
        EventSource::PolicyEngine => "policy_engine",
    }
}
fn kind_name(value: EventKind) -> &'static str {
    match value {
        EventKind::SecretDetected => "secret_detected",
        EventKind::SecretObserved => "secret_observed",
        EventKind::GitSecretChanged => "git_secret_changed",
        EventKind::PolicyDecision => "policy_decision",
    }
}
fn severity_rank(value: Severity) -> i64 {
    match value {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}
fn outcome_name(value: EventOutcome) -> &'static str {
    match value {
        EventOutcome::Observed => "observed",
        EventOutcome::Allowed => "allowed",
        EventOutcome::Blocked => "blocked",
        EventOutcome::ReviewRequired => "review_required",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redline_events::{EventData, CURRENT_SECURITY_EVENT_SCHEMA_VERSION};
    use tempfile::tempdir;

    fn event(id: &str, timestamp: u64, agent: &str, severity: Severity) -> SecurityEvent {
        SecurityEvent {
            schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
            event_id: id.into(),
            timestamp_unix_ms: timestamp,
            source: EventSource::Detection,
            kind: EventKind::SecretDetected,
            severity,
            outcome: EventOutcome::Observed,
            integration_id: "integration-a".into(),
            agent_id: Some(agent.into()),
            session_id: Some("session-a".into()),
            resource: "src/config.rs".into(),
            data: EventData::Detection {
                rule_id: "test-rule".into(),
                secret_kind: "credential".into(),
                confidence: "high".into(),
                fingerprint: "keyed-fingerprint-only".into(),
                line: 3,
                column: 1,
                catalogue_version: "1".into(),
            },
        }
    }

    #[test]
    fn persists_events_after_reopen_and_deduplicates_ids() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("events.sqlite");
        let expected = event("event-1", 100, "agent-a", Severity::High);
        {
            let mut store = SqliteEventStore::open(&path).unwrap();
            assert!(store.insert(&expected).unwrap());
            assert!(!store.insert(&expected).unwrap());
        }
        let store = SqliteEventStore::open(&path).unwrap();
        let page = store.query(&EventQuery::default()).unwrap();
        assert_eq!(page.events, vec![expected]);
        assert_eq!(store.count().unwrap(), 1);
        store.verify_integrity().unwrap();
    }

    #[test]
    fn filters_by_agent_kind_and_minimum_severity() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .insert(&event("one", 100, "agent-a", Severity::Low))
            .unwrap();
        store
            .insert(&event("two", 200, "agent-b", Severity::Critical))
            .unwrap();
        let query = EventQuery {
            agent_id: Some("agent-b".into()),
            kind: Some(EventKind::SecretDetected),
            minimum_severity: Some(Severity::High),
            ..EventQuery::default()
        };
        let page = store.query(&query).unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].event_id, "two");
    }

    #[test]
    fn pagination_is_stable_and_newest_first() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        for index in 0..5 {
            store
                .insert(&event(
                    &format!("event-{index}"),
                    index + 1,
                    "agent-a",
                    Severity::Medium,
                ))
                .unwrap();
        }
        let first = store
            .query(&EventQuery {
                limit: 2,
                offset: 0,
                ..EventQuery::default()
            })
            .unwrap();
        let second = store
            .query(&EventQuery {
                limit: 2,
                offset: 2,
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(first.events.len(), 2);
        assert_eq!(second.events.len(), 2);
        assert!(first.events[0].timestamp_unix_ms > first.events[1].timestamp_unix_ms);
        assert_ne!(first.events[1].event_id, second.events[0].event_id);
    }

    #[test]
    fn retention_deletes_only_events_before_cutoff() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .insert(&event("old", 10, "agent-a", Severity::Low))
            .unwrap();
        store
            .insert(&event("new", 20, "agent-a", Severity::Low))
            .unwrap();
        assert_eq!(store.delete_before(20).unwrap(), 1);
        assert_eq!(store.count().unwrap(), 1);
        assert!(store.contains("new").unwrap());
    }

    #[test]
    fn invalid_batch_is_rejected_before_any_write() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        let valid = event("valid", 10, "agent-a", Severity::Low);
        let mut invalid = event("invalid", 11, "agent-a", Severity::Low);
        invalid.resource.clear();
        assert!(store.insert_batch(&[valid, invalid]).is_err());
        assert_eq!(store.count().unwrap(), 0);
    }
}
