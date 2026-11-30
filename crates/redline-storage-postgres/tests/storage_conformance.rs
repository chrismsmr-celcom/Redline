use redline_core::{TaintStorage, TaintStorageError};
use redline_storage_postgres::PostgresTaintStorage;
use redline_storage_test_suite::assert_storage_conformance;

#[test]
fn postgres_implements_the_shared_contract_and_connection_recovery() {
    let connection_string = std::env::var("REDLINE_TEST_DATABASE_URL")
        .expect("REDLINE_TEST_DATABASE_URL must point to the CI PostgreSQL service");

    assert_storage_conformance(|| {
        Box::new(
            PostgresTaintStorage::connect(&connection_string)
                .expect("connect to PostgreSQL test service"),
        )
    });

    // The conformance suite leaves revision 2 committed. A second connection must
    // observe it, and a stale writer must not overwrite the latest committed state.
    let mut first = PostgresTaintStorage::connect(&connection_string).unwrap();
    let mut second = PostgresTaintStorage::connect(&connection_string).unwrap();
    let current = first.load().unwrap().expect("conformance snapshot exists");
    assert_eq!(current.revision, 2);
    assert_eq!(second.load().unwrap(), Some(current.clone()));

    let next_revision = first
        .commit(current.revision, &current.snapshot)
        .unwrap();
    assert_eq!(next_revision, 3);
    assert_eq!(
        second.commit(current.revision, &current.snapshot),
        Err(TaintStorageError::RevisionConflict {
            expected: 2,
            actual: 3,
        })
    );

    // A fresh connection must recover the last committed state.
    let mut reopened = PostgresTaintStorage::connect(&connection_string).unwrap();
    let recovered = reopened.load().unwrap().expect("committed state survives reconnect");
    assert_eq!(recovered.revision, 3);
    assert_eq!(recovered.snapshot, current.snapshot);
}
