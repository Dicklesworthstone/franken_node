use frankenengine_node::connector::canonical_serializer::canonical_bytes;
use frankenengine_node::storage::durable_adapter::DurableFrankensqliteAdapter;
use frankenengine_node::storage::models;
use serde::{Deserialize, Serialize};
use sqlmodel::SchemaBuilder;
use sqlmodel_schema::{
    DatabaseSchema, DdlGenerator, Dialect, IndexInfo, Migration, MigrationFormat, MigrationWriter,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION_V1: &str = "franken-node/sqlmodel-rust-schema/v1";
const DECLARED_V1_CONSUMER: &str = "franken-node-declared-v1-consumer";
const MIGRATION_ID_V1: &str = "00000000000001";

#[derive(sqlmodel::Model, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[sqlmodel(table = "franken_node_evidence_rows")]
struct SqlmodelEvidenceRow {
    #[sqlmodel(primary_key)]
    evidence_id: String,
    schema_version: String,
    payload_hash: String,
    canonical_payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ColumnDeclaration {
    name: String,
    column_name: String,
    sql_type: String,
    nullable: bool,
    primary_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MigrationDeclaration {
    id: String,
    description: String,
    up: String,
    down: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SqlmodelSchemaEnvelope {
    schema_version: String,
    consumer_version: String,
    table_name: String,
    primary_key: Vec<String>,
    columns: Vec<ColumnDeclaration>,
    create_statements: Vec<String>,
    migration: MigrationDeclaration,
    persisted_migration_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct DeclaredV1ConsumerEnvelope {
    schema_version: String,
    consumer_version: String,
    table_name: String,
    create_statements: Vec<String>,
    migration: MigrationDeclaration,
}

fn deterministic_migration_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock should be after UNIX_EPOCH")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "franken-node-sqlmodel-schema-integration-{}-{nanos}",
        std::process::id()
    ))
}

fn schema_columns() -> Vec<ColumnDeclaration> {
    <SqlmodelEvidenceRow as sqlmodel::Model>::fields()
        .iter()
        .map(|field| ColumnDeclaration {
            name: field.name.to_string(),
            column_name: field.column_name.to_string(),
            sql_type: field.effective_sql_type(),
            nullable: field.nullable,
            primary_key: field.primary_key,
        })
        .collect()
}

fn schema_envelope_from_persisted_migration(
    create_statements: Vec<String>,
    migration: Migration,
    persisted_migration_source: String,
) -> SqlmodelSchemaEnvelope {
    SqlmodelSchemaEnvelope {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        consumer_version: DECLARED_V1_CONSUMER.to_string(),
        table_name: <SqlmodelEvidenceRow as sqlmodel::Model>::TABLE_NAME.to_string(),
        primary_key: <SqlmodelEvidenceRow as sqlmodel::Model>::PRIMARY_KEY
            .iter()
            .map(|key| (*key).to_string())
            .collect(),
        columns: schema_columns(),
        create_statements,
        migration: MigrationDeclaration {
            id: migration.id,
            description: migration.description,
            up: migration.up,
            down: migration.down,
        },
        persisted_migration_source,
    }
}

#[test]
fn sqlmodel_rust_schema_roundtrip_uses_real_schema_builder_and_migration_writer() {
    let create_statements = SchemaBuilder::new()
        .create_table::<SqlmodelEvidenceRow>()
        .build();
    assert_eq!(create_statements.len(), 1);
    assert_eq!(
        create_statements[0],
        "CREATE TABLE IF NOT EXISTS \"franken_node_evidence_rows\" (\n  \"evidence_id\" TEXT NOT NULL,\n    \"schema_version\" TEXT NOT NULL,\n    \"payload_hash\" TEXT NOT NULL,\n    \"canonical_payload\" TEXT NOT NULL,\n  PRIMARY KEY (\"evidence_id\")\n)"
    );

    let migration = Migration::new(
        MIGRATION_ID_V1,
        "declare franken node evidence schema v1",
        format!("{};", create_statements.join(";\n")),
        "DROP TABLE \"franken_node_evidence_rows\";",
    );
    let migration_path = MigrationWriter::new(deterministic_migration_dir())
        .with_format(MigrationFormat::Rust)
        .write(&migration)
        .expect("sqlmodel_schema should persist the migration file");
    let persisted_migration_source =
        std::fs::read_to_string(&migration_path).expect("persisted migration should be readable");

    let envelope = schema_envelope_from_persisted_migration(
        create_statements,
        migration,
        persisted_migration_source,
    );
    let payload = serde_json::to_vec(&envelope).expect("schema envelope should serialize");

    let consumer: DeclaredV1ConsumerEnvelope =
        serde_json::from_slice(&payload).expect("declared v1 consumer should deserialize");
    assert_eq!(consumer.schema_version, SCHEMA_VERSION_V1);
    assert_eq!(consumer.consumer_version, DECLARED_V1_CONSUMER);
    assert_eq!(consumer.table_name, "franken_node_evidence_rows");
    assert_eq!(consumer.migration.id, MIGRATION_ID_V1);
    assert_eq!(consumer.create_statements, envelope.create_statements);

    let decoded: SqlmodelSchemaEnvelope =
        serde_json::from_slice(&payload).expect("schema envelope should deserialize");
    assert_eq!(decoded, envelope);
    let reserialized = serde_json::to_vec(&decoded).expect("decoded envelope should reserialize");
    assert_eq!(reserialized, payload);

    let envelope_value =
        serde_json::to_value(&envelope).expect("schema envelope should convert to JSON");
    let canonical = canonical_bytes(&envelope_value);
    let decoded_canonical: SqlmodelSchemaEnvelope =
        serde_json::from_slice(&canonical).expect("canonical sqlmodel payload should decode");
    assert_eq!(decoded_canonical, envelope);

    for iteration in 0..16 {
        let repeated_value = serde_json::to_value(&decoded_canonical)
            .expect("decoded canonical envelope should convert to JSON");
        let repeated = canonical_bytes(&repeated_value);
        assert_eq!(
            repeated, canonical,
            "canonical output changed on iteration {iteration}"
        );
    }
}

fn generated_schema_ddl(schema: &DatabaseSchema) -> Vec<String> {
    let empty = DatabaseSchema::new(Dialect::Sqlite);
    let diff = sqlmodel_schema::diff::schema_diff(&empty, schema);
    sqlmodel_schema::SqliteDdlGenerator.generate_all(&diff.operations)
}

fn schema_probe_index(column: &str) -> IndexInfo {
    IndexInfo {
        name: "schema_probe_index".to_string(),
        columns: vec![column.to_string()],
        native_terms: None,
        sqlite_terms: None,
        sqlite_key_collations: Vec::new(),
        unique: false,
        index_type: None,
        primary: false,
    }
}

#[test]
fn storage_schema_materialization_validates_domain_and_store_models() {
    let canonical = models::canonical_domain_database_schema();
    let report = DurableFrankensqliteAdapter::audit_materialized_schema(
        "canonical_21_domain_models",
        &models::canonical_domain_sqlite_ddl(),
        &canonical,
    )
    .expect("materialize canonical domain DDL");
    assert!(report.is_drift_free, "{:?}", report.operations_summary);
    assert_eq!(report.observed_table_count, 21);

    for (store_id, expected) in [
        ("telemetry", models::expected_telemetry_store_schema()),
        ("fleet_state", models::expected_fleet_store_schema()),
        (
            "trust_card_registry",
            models::expected_trust_card_registry_schema(),
        ),
        ("native_sessions", models::expected_native_sessions_schema()),
    ] {
        let report = DurableFrankensqliteAdapter::audit_materialized_schema(
            store_id,
            &generated_schema_ddl(&expected),
            &expected,
        )
        .expect("materialize store DDL");
        assert!(
            report.is_drift_free,
            "{store_id}: {:?}",
            report.operations_summary
        );
        assert_eq!(report.observed_table_count, expected.tables.len());
    }
}

#[test]
fn storage_schema_materialization_rejects_changed_generated_column() {
    let expected = models::expected_telemetry_store_schema();
    let mut ddl = generated_schema_ddl(&expected);
    let statement = ddl
        .iter_mut()
        .find(|statement| statement.contains("\"value\" BLOB"))
        .expect("generated adapter_store value column");
    *statement = statement.replacen("\"value\" BLOB", "\"value\" TEXT", 1);

    let report =
        DurableFrankensqliteAdapter::audit_materialized_schema("telemetry", &ddl, &expected)
            .expect("valid but drifted DDL");
    assert!(!report.is_drift_free);
    assert_eq!(
        report.event_code,
        models::EVENT_SQLMODEL_SCHEMA_DRIFT_DETECTED
    );
    assert!(
        report
            .operations_summary
            .iter()
            .any(|operation| operation.starts_with("column_type_drift:adapter_store.value:"))
    );
    assert!(!report.remediation_ddl.is_empty());
}

#[test]
fn storage_schema_materialization_rejects_changed_autoincrement_policy() {
    let expected = models::expected_telemetry_store_schema();
    let mut ddl = generated_schema_ddl(&expected);
    let statement = ddl
        .iter_mut()
        .find(|statement| {
            statement.contains("CREATE TABLE")
                && statement.contains("\"adapter_audit_journal\"")
                && statement.contains(" AUTOINCREMENT")
        })
        .expect("generated audit sequence allocator");
    *statement = statement.replacen(" AUTOINCREMENT", "", 1);
    let report =
        DurableFrankensqliteAdapter::audit_materialized_schema("telemetry", &ddl, &expected)
            .expect("changed allocator DDL is executable");
    assert!(!report.is_drift_free);
    assert_eq!(report.operation_count, 1);
    assert_eq!(
        report.operations_summary,
        ["column_auto_increment_drift:adapter_audit_journal.seq:false->true"]
    );
}

#[test]
fn storage_schema_materialization_rejects_unexpected_generated_column() {
    let expected = models::expected_telemetry_store_schema();
    let mut ddl = generated_schema_ddl(&expected);
    let statement = ddl
        .iter_mut()
        .find(|statement| statement.contains("\"value\" BLOB"))
        .expect("generated adapter_store value column");
    *statement = statement.replacen(
        "\"value\" BLOB",
        "\"value\" BLOB AS (CAST(key AS BLOB)) VIRTUAL",
        1,
    );
    let report =
        DurableFrankensqliteAdapter::audit_materialized_schema("telemetry", &ddl, &expected)
            .expect("unexpected generated expression is executable");
    assert!(!report.is_drift_free);
    assert!(
        report.operations_summary.iter().any(|operation| {
            operation.starts_with("sqlite_generated_column_drift:adapter_store.value:")
        }),
        "{:?}",
        report.operations_summary
    );
}

#[test]
fn storage_schema_materialization_rejects_changed_or_missing_generated_index() {
    let mut expected = models::expected_telemetry_store_schema();
    expected
        .tables
        .get_mut("adapter_store")
        .expect("adapter store model")
        .indexes
        .push(schema_probe_index("value"));
    let ddl = generated_schema_ddl(&expected);
    let index_ordinal = ddl
        .iter()
        .position(|statement| {
            statement.contains("CREATE INDEX") && statement.contains("\"schema_probe_index\"")
        })
        .expect("generated index statement");
    let baseline =
        DurableFrankensqliteAdapter::audit_materialized_schema("telemetry", &ddl, &expected)
            .expect("materialize unchanged index");
    assert!(baseline.is_drift_free, "{:?}", baseline.operations_summary);

    for changed_definition in [
        "CREATE INDEX schema_probe_index ON adapter_store(updated_at);",
        "CREATE INDEX schema_probe_index ON adapter_store(value DESC);",
        "CREATE INDEX schema_probe_index ON adapter_store(value COLLATE NOCASE);",
        "CREATE INDEX schema_probe_index ON adapter_store(value) WHERE class = 'audit_log';",
        "-- omitted generated index",
    ] {
        let mut changed_ddl = ddl.clone();
        changed_ddl[index_ordinal] = changed_definition.to_string();
        let report = DurableFrankensqliteAdapter::audit_materialized_schema(
            "telemetry",
            &changed_ddl,
            &expected,
        )
        .expect("edited index DDL remains executable");
        assert!(!report.is_drift_free, "{changed_definition}");
        assert!(
            report
                .operations_summary
                .iter()
                .any(|operation| operation == "missing_index:adapter_store.schema_probe_index"),
            "{changed_definition}: {:?}",
            report.operations_summary
        );
    }
}

#[test]
fn storage_schema_materialization_does_not_accept_partial_unique_as_full_uniqueness() {
    let expected = models::expected_telemetry_store_schema();
    let mut ddl = generated_schema_ddl(&expected);
    let unique = ddl
        .iter_mut()
        .find(|statement| {
            statement.contains("CREATE UNIQUE INDEX")
                && statement.contains("uk_adapter_audit_journal_key")
        })
        .expect("generated full-table unique index");
    *unique = "CREATE UNIQUE INDEX uk_adapter_audit_journal_key \
               ON adapter_audit_journal(key) WHERE class = 'audit_log';"
        .to_string();
    let report =
        DurableFrankensqliteAdapter::audit_materialized_schema("telemetry", &ddl, &expected)
            .expect("partial unique index is executable");
    assert!(!report.is_drift_free);
    assert!(
        report
            .operations_summary
            .iter()
            .any(|operation| operation == "missing_unique:adapter_audit_journal(key)")
    );
    assert!(report.operations_summary.iter().any(|operation| {
        operation == "unexpected_index:adapter_audit_journal.uk_adapter_audit_journal_key"
    }));
}

#[test]
fn storage_schema_materialization_detects_column_and_index_collation_changes() {
    let expected = models::expected_telemetry_store_schema();
    let ddl = generated_schema_ddl(&expected);

    for (table, column) in [
        ("adapter_audit_journal", "key"),
        ("adapter_store", "updated_at"),
    ] {
        let mut changed_ddl = ddl.clone();
        let statement = changed_ddl
            .iter_mut()
            .find(|statement| {
                statement.contains("CREATE TABLE") && statement.contains(&format!("\"{table}\""))
            })
            .expect("generated table statement");
        let original = format!("\"{column}\" TEXT");
        assert!(statement.contains(&original));
        *statement = statement.replacen(&original, &format!("\"{column}\" TEXT COLLATE NOCASE"), 1);
        let report = DurableFrankensqliteAdapter::audit_materialized_schema(
            "telemetry",
            &changed_ddl,
            &expected,
        )
        .expect("changed column collation is executable");
        assert!(!report.is_drift_free);
        assert!(
            report.operations_summary.iter().any(|operation| {
                operation.starts_with(&format!("column_collation_drift:{table}.{column}:"))
            }),
            "{:?}",
            report.operations_summary
        );
    }

    let mut changed_ddl = ddl.clone();
    let unique = changed_ddl
        .iter_mut()
        .find(|statement| {
            statement.contains("CREATE UNIQUE INDEX")
                && statement.contains("uk_adapter_audit_journal_key")
        })
        .expect("generated unique index statement");
    *unique = "CREATE UNIQUE INDEX uk_adapter_audit_journal_key \
               ON adapter_audit_journal(key COLLATE NOCASE);"
        .to_string();
    let report = DurableFrankensqliteAdapter::audit_materialized_schema(
        "telemetry",
        &changed_ddl,
        &expected,
    )
    .expect("changed index key collation is executable");
    assert!(!report.is_drift_free);
    assert!(
        report
            .operations_summary
            .iter()
            .any(|operation| operation == "missing_unique:adapter_audit_journal(key)"),
        "{:?}",
        report.operations_summary
    );

    // An explicitly declared NOCASE model remains valid; qualification must
    // distinguish its inherited unique-index policy from an omitted BINARY one.
    let mut nocase_expected = expected.clone();
    nocase_expected
        .tables
        .get_mut("adapter_audit_journal")
        .expect("audit model")
        .columns
        .iter_mut()
        .find(|column| column.name == "key")
        .expect("audit key")
        .sqlite_collation = Some("NOCASE".to_string());
    let nocase = DurableFrankensqliteAdapter::audit_materialized_schema(
        "telemetry",
        &generated_schema_ddl(&nocase_expected),
        &nocase_expected,
    )
    .expect("materialize explicit collation model");
    assert!(nocase.is_drift_free, "{:?}", nocase.operations_summary);
}

#[test]
fn storage_schema_materialization_reports_invalid_ddl() {
    let expected = models::expected_telemetry_store_schema();
    let error = DurableFrankensqliteAdapter::audit_materialized_schema(
        "telemetry",
        &["CREATE TABLE".to_string()],
        &expected,
    )
    .expect_err("invalid generated DDL must not pass");
    assert!(
        error
            .to_string()
            .contains("materialize telemetry DDL statement 1")
    );
}

#[test]
fn storage_schema_materialization_detects_defaults_and_generated_expressions() {
    let mut expected = DatabaseSchema::new(Dialect::Sqlite);
    let mut source = models::typed_column(
        "source",
        sqlmodel_core::SqlType::Integer,
        false,
        false,
        false,
    );
    source.default = Some("7".to_string());
    let mut computed = models::typed_column(
        "computed",
        sqlmodel_core::SqlType::Integer,
        true,
        false,
        false,
    );
    computed.sqlite_generated = Some("AS (source + 1) VIRTUAL".to_string());
    expected.tables.insert(
        "generated_probe".to_string(),
        models::typed_table(
            "generated_probe",
            vec![
                models::typed_column("id", sqlmodel_core::SqlType::Integer, true, true, false),
                source,
                computed,
            ],
            vec!["id"],
            Vec::new(),
        ),
    );
    let ddl = generated_schema_ddl(&expected);
    let baseline =
        DurableFrankensqliteAdapter::audit_materialized_schema("generated_probe", &ddl, &expected)
            .expect("materialize generated-column fixture");
    assert!(baseline.is_drift_free, "{:?}", baseline.operations_summary);

    for (original, replacement, diagnostic) in [
        (
            "DEFAULT 7",
            "DEFAULT 8",
            "column_default_drift:generated_probe.source",
        ),
        (
            "source + 1",
            "source + 2",
            "sqlite_generated_column_drift:generated_probe.computed:",
        ),
    ] {
        let mut changed_ddl = ddl.clone();
        let statement = changed_ddl
            .iter_mut()
            .find(|statement| statement.contains(original))
            .expect("generated DDL contains mutation target");
        *statement = statement.replacen(original, replacement, 1);
        let report = DurableFrankensqliteAdapter::audit_materialized_schema(
            "generated_probe",
            &changed_ddl,
            &expected,
        )
        .expect("modified DDL is executable");
        assert!(!report.is_drift_free);
        assert!(
            report
                .operations_summary
                .iter()
                .any(|operation| operation.starts_with(diagnostic)),
            "{:?}",
            report.operations_summary
        );
    }
}

#[test]
fn storage_schema_introspection_never_initializes_missing_or_empty_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing-parent/missing.db");
    assert!(DurableFrankensqliteAdapter::introspect_sqlite_file(&missing).is_err());
    assert!(!missing.parent().unwrap().exists());

    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, []).expect("reserve empty file");
    assert!(DurableFrankensqliteAdapter::introspect_sqlite_file(&empty).is_err());
    assert!(std::fs::read(&empty).unwrap().is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    let corrupt = dir.path().join("corrupt.db");
    std::fs::write(&corrupt, b"not a SQLite database").expect("write corrupt fixture");
    assert!(DurableFrankensqliteAdapter::introspect_sqlite_file(&corrupt).is_err());
    assert_eq!(std::fs::read(&corrupt).unwrap(), b"not a SQLite database");
}

#[test]
fn storage_schema_introspection_reads_committed_wal_without_modifying_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("live.db");
    let writer = fsqlite::Connection::open(path.to_str().unwrap()).expect("open live fixture");
    writer
        .query("PRAGMA journal_mode=WAL;")
        .expect("enable WAL");
    writer
        .query("PRAGMA wal_autocheckpoint=0;")
        .expect("retain live WAL");
    writer
        .execute_batch(
            "BEGIN;
             CREATE TABLE live_probe (id INTEGER PRIMARY KEY, marker TEXT NOT NULL);
             CREATE INDEX schema_probe_index ON live_probe(marker);
             COMMIT;",
        )
        .expect("commit live schema");
    let wal_path = path.with_file_name("live.db-wal");
    assert!(
        std::fs::metadata(&wal_path).unwrap().len() > 0,
        "fixture must have a live WAL"
    );
    let main_before = std::fs::read(&path).unwrap();
    let wal_before = std::fs::read(&wal_path).unwrap();

    let observed = DurableFrankensqliteAdapter::introspect_sqlite_file(&path)
        .expect("read committed schema through live WAL");
    let mut expected = DatabaseSchema::new(Dialect::Sqlite);
    let mut table = models::typed_table(
        "live_probe",
        vec![
            models::typed_column("id", sqlmodel_core::SqlType::Integer, true, true, false),
            models::typed_column("marker", sqlmodel_core::SqlType::Text, false, false, false),
        ],
        vec!["id"],
        Vec::new(),
    );
    table.indexes.push(schema_probe_index("marker"));
    expected.tables.insert("live_probe".to_string(), table);
    let audit = models::audit_database_schema("live_probe", &observed, &expected);
    assert!(audit.is_drift_free, "{:?}", audit.operations_summary);
    assert_eq!(std::fs::read(&path).unwrap(), main_before);
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal_before);
    drop(writer);
}
