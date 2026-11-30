//! Reusable behavioral checks for implementations of Redline's storage contract.
//!
//! Adapter crates should invoke the conformance function from an integration
//! test, supplying a factory that returns a fresh, empty storage instance. Backend-
//! specific behavior such as reopen, cross-connection contention, and crash recovery
//! remains the responsibility of each adapter's own test suite.

use redline_core::{
    Classification, StoredTaintSnapshot, TaintId, TaintRecord, TaintSnapshot, TaintStorage,
    TaintStorageError, Trust, CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION,
};

/// Run the backend-independent storage contract checks against a fresh adapter.
///
/// The factory must return a new, empty store each time this function is called.
/// The suite verifies empty reads, revision progression, round-trip fidelity,
/// compare-and-swap conflict behavior, and rejection of invalid snapshots without
/// changing the last committed state.
pub fn assert_storage_conformance<F>(mut factory: F)
where
    F: FnMut() -> Box<dyn TaintStorage>,
{
    let mut store = factory();
    assert_eq!(store.load().expect("empty load"), None);

    let first = sample_snapshot("first");
    assert_eq!(store.commit(0, &first).expect("first commit"), 1);
    assert_eq!(
        store.load().expect("load first commit"),
        Some(StoredTaintSnapshot {
            revision: 1,
            snapshot: first.clone(),
        })
    );

    let second = sample_snapshot("second");
    assert_eq!(store.commit(1, &second).expect("second commit"), 2);
    assert_eq!(
        store.load().expect("load second commit"),
        Some(StoredTaintSnapshot {
            revision: 2,
            snapshot: second.clone(),
        })
    );

    let stale_result = store.commit(1, &first);
    assert_eq!(
        stale_result,
        Err(TaintStorageError::RevisionConflict {
            expected: 1,
            actual: 2,
        })
    );
    assert_eq!(
        store.load().expect("state after revision conflict"),
        Some(StoredTaintSnapshot {
            revision: 2,
            snapshot: second.clone(),
        }),
        "a revision conflict must not mutate committed state"
    );

    let mut invalid = sample_snapshot("invalid");
    invalid.schema_version = CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION + 1;
    assert_eq!(
        store.commit(2, &invalid),
        Err(TaintStorageError::InvalidSnapshot(
            redline_core::TaintError::UnsupportedSnapshotVersion
        ))
    );
    assert_eq!(
        store.load().expect("state after invalid snapshot"),
        Some(StoredTaintSnapshot {
            revision: 2,
            snapshot: second,
        }),
        "rejecting an invalid snapshot must preserve committed state"
    );
}

fn sample_snapshot(label: &str) -> TaintSnapshot {
    TaintSnapshot {
        schema_version: CURRENT_TAINT_SNAPSHOT_SCHEMA_VERSION,
        records: vec![TaintRecord {
            id: TaintId(format!("source-{label}")),
            classification: Classification::Secret,
            trust: Trust::Trusted,
            source: format!("test://{label}"),
            owner_agent_id: "storage-conformance-suite".into(),
            created_at_unix_ms: 1_764_000_000_000,
            labels: vec![label.into()],
        }],
        edges: Vec::new(),
    }
}
