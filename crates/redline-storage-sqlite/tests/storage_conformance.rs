use redline_storage_sqlite::SqliteTaintStorage;
use redline_storage_test_suite::assert_storage_conformance;

#[test]
fn sqlite_implements_the_shared_storage_contract() {
    assert_storage_conformance(|| {
        Box::new(SqliteTaintStorage::in_memory().expect("create in-memory SQLite store"))
    });
}
