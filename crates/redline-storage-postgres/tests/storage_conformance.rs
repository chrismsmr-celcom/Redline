use redline_storage_postgres::PostgresTaintStorage;
use redline_storage_test_suite::assert_storage_conformance;

#[test]
fn postgres_implements_the_shared_storage_contract() {
    let connection_string = std::env::var("REDLINE_TEST_DATABASE_URL")
        .expect("REDLINE_TEST_DATABASE_URL must point to the CI PostgreSQL service");
    assert_storage_conformance(|| {
        let mut store = PostgresTaintStorage::connect(&connection_string)
            .expect("connect to PostgreSQL test service");
        // Use a dedicated schema per test process and clear only the adapter-owned tables.
        // CI runs this test in an isolated PostgreSQL service.
        store
            .verify_schema()
            .expect("verify initialized Redline schema");
        Box::new(store)
    });
}
