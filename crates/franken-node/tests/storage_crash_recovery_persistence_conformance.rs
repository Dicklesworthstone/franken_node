//! Storage conformance for the in-memory model and the file-backed adapter.
//! Recovery in the model verifies keys in place. The final test also closes
//! and reopens the durable store to check committed values and audit replay.

use frankenengine_node::storage::durable_adapter::{
    AdapterWriteBackend, DurableFrankensqliteAdapter,
};
use frankenengine_node::storage::frankensqlite_adapter::{
    AdapterConfig, AdapterError, AuthorizationError, CallerContext, CallerRole, DurabilityTier,
    FrankensqliteAdapter, PersistenceClass,
};

fn assert_stored(
    adapter: &mut impl AdapterWriteBackend,
    caller: &CallerContext,
    class: PersistenceClass,
    key: &str,
    expected: &[u8],
) {
    let read = adapter.read(caller, class, key).expect("authorized read");
    assert!(read.found, "missing {class} entry {key}");
    assert_eq!(read.key, key);
    assert_eq!(read.persistence_class, class);
    assert_eq!(read.value.as_deref(), Some(expected), "{class} entry {key}");
}

/// Only Tier 1 keys count toward recovery. The in-memory check retains all tiers.
#[test]
fn test_crash_recovery_tier_durability_guarantees() {
    // Set up adapter with mixed-tier data
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");
    let caller = CallerContext::system("test", "crash_recovery_durability");

    // Write data across all durability tiers
    let tier1_keys = ["audit_1", "control_1", "fence_1"];
    let tier2_keys = ["snapshot_1", "crdt_1"];
    let tier3_keys = ["cache_1", "metric_1"];

    for key in tier1_keys {
        adapter
            .write(&caller, PersistenceClass::AuditLog, key, b"tier1_data")
            .expect("Tier 1 write should succeed");
    }

    for key in tier2_keys {
        adapter
            .write(&caller, PersistenceClass::Snapshot, key, b"tier2_data")
            .expect("Tier 2 write should succeed");
    }

    for key in tier3_keys {
        adapter
            .write(&caller, PersistenceClass::Cache, key, b"tier3_data")
            .expect("Tier 3 write should succeed");
    }

    let verify_tiers = |adapter: &mut FrankensqliteAdapter| {
        for key in tier1_keys {
            assert_stored(
                adapter,
                &caller,
                PersistenceClass::AuditLog,
                key,
                b"tier1_data",
            );
        }
        for key in tier2_keys {
            assert_stored(
                adapter,
                &caller,
                PersistenceClass::Snapshot,
                key,
                b"tier2_data",
            );
        }
        for key in tier3_keys {
            assert_stored(
                adapter,
                &caller,
                PersistenceClass::Cache,
                key,
                b"tier3_data",
            );
        }
    };
    verify_tiers(&mut adapter);
    assert_eq!(adapter.crash_recovery(), tier1_keys.len());
    verify_tiers(&mut adapter);

    // Restart model: a freshly constructed adapter carries no ephemeral (Tier 3) data,
    // matching the documented "Lost on restart" semantics for Tier 3.
    let mut restarted = FrankensqliteAdapter::new(AdapterConfig::default())
        .expect("adapter re-creation should succeed");
    for key in tier3_keys {
        let result = restarted.read(&caller, PersistenceClass::Cache, key);
        assert!(
            matches!(result, Ok(ref read) if !read.found),
            "Tier 3 data '{}' must be absent after adapter restart (ephemeral, lost on restart)",
            key
        );
    }
}

/// Test that replay produces deterministic state reconstruction
#[test]
fn test_replay_deterministic_state_reconstruction() {
    let config = AdapterConfig::default();
    let caller = CallerContext::system("test", "replay_deterministic");

    // Out-of-order keys distinguish journal order from key order.
    let operations: Vec<(&str, PersistenceClass, &[u8])> = vec![
        ("audit_seq_2", PersistenceClass::AuditLog, b"op2"),
        ("control_state", PersistenceClass::ControlState, b"state1"),
        ("audit_seq_1", PersistenceClass::AuditLog, b"op1"),
        ("control_state", PersistenceClass::ControlState, b"state2"),
        ("snapshot_1", PersistenceClass::Snapshot, b"snap1"),
        ("audit_seq_3", PersistenceClass::AuditLog, b"op3"),
    ];
    let expected = [
        ("audit_seq_2".to_owned(), true),
        ("audit_seq_1".to_owned(), true),
        ("audit_seq_3".to_owned(), true),
    ];

    // Execute operations multiple times and verify replay produces identical results
    for iteration in 0..5 {
        let mut adapter =
            FrankensqliteAdapter::new(config.clone()).expect("adapter creation should succeed");

        for &(key, class, data) in &operations {
            adapter
                .write(&caller, class, key, data)
                .expect("write should succeed");
        }

        assert_eq!(adapter.replay(), expected, "initial replay {iteration}");
        assert_eq!(adapter.replay(), expected, "repeated replay {iteration}");
        let summary = adapter.summary();
        assert_eq!(summary.replay_count, 2);
        assert_eq!(summary.replay_mismatches, 0);
        assert!(!summary.audit_log_truncated);
        assert_stored(
            &mut adapter,
            &caller,
            PersistenceClass::ControlState,
            "control_state",
            b"state2",
        );
    }
}

/// Test schema version consistency and migration behavior
#[test]
fn test_schema_version_migration_consistency() {
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");
    let caller = CallerContext::system("test", "schema_migration");

    // Get initial schema version
    let initial_version = adapter.schema_version();
    assert!(initial_version > 0, "Schema version must be positive");

    // Write some data
    adapter
        .write(
            &caller,
            PersistenceClass::AuditLog,
            "pre_migration",
            b"original",
        )
        .expect("write before migration should succeed");

    // Schema version should remain consistent during normal operations
    assert_eq!(
        adapter.schema_version(),
        initial_version,
        "Schema version should not change during normal operations"
    );

    // Simulate crash and recovery - schema version must be preserved
    assert_eq!(adapter.crash_recovery(), 1);
    assert_eq!(
        adapter.schema_version(),
        initial_version,
        "Schema version must be preserved across crash recovery"
    );

    let next = initial_version + 1;
    adapter.migrate(next, "version bump").expect("migration");
    assert!(matches!(
        adapter.migrate(next, "duplicate version"),
        Err(AdapterError::SchemaMigrationFailed { version, .. }) if version == next
    ));
    assert_eq!(adapter.crash_recovery(), 1);
    assert_eq!(adapter.schema_version(), next);
    assert_stored(
        &mut adapter,
        &caller,
        PersistenceClass::AuditLog,
        "pre_migration",
        b"original",
    );
}

/// Test authorization controls prevent unauthorized access
#[test]
fn test_authorization_access_controls() {
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");

    // Create contexts with different authorization levels
    let system_caller = CallerContext::system("system", "auth_test");
    let service_caller = CallerContext::service("service", "auth_test");
    let readonly_caller = CallerContext::read_only("readonly", "auth_test");

    // System caller should be able to write to all classes
    adapter
        .write(
            &system_caller,
            PersistenceClass::AuditLog,
            "system_key",
            b"data",
        )
        .expect("system caller should write to audit log");
    adapter
        .write(
            &system_caller,
            PersistenceClass::ControlState,
            "system_control",
            b"data",
        )
        .expect("system caller should write to control state");

    let denied = |caller: &str, role, operation: &str, class: &str| {
        AdapterError::AuthorizationFailed(AuthorizationError::AccessDenied {
            caller_id: caller.to_owned(),
            role,
            operation: operation.to_owned(),
            class: class.to_owned(),
        })
    };
    assert_eq!(
        adapter
            .write(
                &service_caller,
                PersistenceClass::AuditLog,
                "service_key",
                b"data",
            )
            .expect_err("ordinary services cannot append audit records"),
        denied("service", CallerRole::Service, "write", "audit_log")
    );
    assert_eq!(
        adapter
            .write(
                &readonly_caller,
                PersistenceClass::Cache,
                "readonly_key",
                b"data",
            )
            .expect_err("read-only callers cannot populate the cache"),
        denied("readonly", CallerRole::ReadOnly, "write", "cache")
    );
    assert_eq!(
        adapter
            .read(&readonly_caller, PersistenceClass::AuditLog, "system_key")
            .expect_err("read-only callers cannot inspect audit records"),
        denied("readonly", CallerRole::ReadOnly, "read", "audit_log")
    );

    // Rejected writes must leave both the live store and the journal untouched.
    for (class, key) in [
        (PersistenceClass::AuditLog, "service_key"),
        (PersistenceClass::Cache, "readonly_key"),
    ] {
        let read = adapter
            .read(&system_caller, class, key)
            .expect("system read");
        assert!(!read.found);
        assert_eq!(read.value, None);
    }
    assert_eq!(adapter.summary().total_writes, 2);
    assert_eq!(adapter.replay(), [("system_key".to_owned(), true)]);
    for caller in [&system_caller, &service_caller] {
        assert_stored(
            &mut adapter,
            caller,
            PersistenceClass::AuditLog,
            "system_key",
            b"data",
        );
    }
    assert_stored(
        &mut adapter,
        &readonly_caller,
        PersistenceClass::ControlState,
        "system_control",
        b"data",
    );
}

/// Test concurrent operations don't corrupt adapter state
#[test]
fn test_concurrent_operations_state_integrity() {
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");
    let caller = CallerContext::system("test", "concurrent_integrity");

    // Simulate concurrent writes (single-threaded simulation).
    // ControlState is last-write-wins, so `shared_key` is intentionally rewritten.
    // AuditLog is append-only (prod rejects duplicate audit keys), so each concurrent
    // audit append must use a UNIQUE key — that is the correct concurrent model for an
    // append-only log, and still exercises the concurrent-integrity property.
    let concurrent_operations: Vec<(&str, PersistenceClass, &[u8])> = vec![
        ("shared_key", PersistenceClass::ControlState, b"value_a"),
        ("shared_key", PersistenceClass::ControlState, b"value_b"),
        ("shared_key", PersistenceClass::ControlState, b"value_c"),
        ("other_key_a", PersistenceClass::AuditLog, b"other_a"),
        ("shared_key", PersistenceClass::ControlState, b"value_d"),
        ("other_key_b", PersistenceClass::AuditLog, b"other_b"),
    ];

    // Execute operations
    for &(key, class, data) in &concurrent_operations {
        adapter
            .write(&caller, class, key, data)
            .expect("concurrent write should succeed");
    }

    // Six writes produce three distinct Tier 1 keys, including the final control value.
    let verify_entries = |adapter: &mut FrankensqliteAdapter| {
        assert_stored(
            adapter,
            &caller,
            PersistenceClass::ControlState,
            "shared_key",
            b"value_d",
        );
        for (key, value) in [("other_key_a", b"other_a"), ("other_key_b", b"other_b")] {
            assert_stored(adapter, &caller, PersistenceClass::AuditLog, key, value);
        }
    };
    verify_entries(&mut adapter);
    assert_eq!(adapter.crash_recovery(), 3);
    verify_entries(&mut adapter);
}

/// Test adapter summary provides accurate state information
#[test]
fn test_adapter_summary_state_accuracy() {
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");
    let caller = CallerContext::system("test", "summary_accuracy");

    // Get baseline summary
    let initial_summary = adapter.summary();
    let initial_tier1_ops = initial_summary
        .writes_by_tier
        .get(DurabilityTier::Tier1.label())
        .copied()
        .unwrap_or(0);
    let initial_tier2_ops = initial_summary
        .writes_by_tier
        .get(DurabilityTier::Tier2.label())
        .copied()
        .unwrap_or(0);
    let initial_tier3_ops = initial_summary
        .writes_by_tier
        .get(DurabilityTier::Tier3.label())
        .copied()
        .unwrap_or(0);

    // Perform operations across tiers
    adapter
        .write(&caller, PersistenceClass::AuditLog, "audit1", b"data")
        .expect("tier1 write should succeed");
    adapter
        .write(&caller, PersistenceClass::Snapshot, "snap1", b"data")
        .expect("tier2 write should succeed");
    adapter
        .write(&caller, PersistenceClass::Cache, "cache1", b"data")
        .expect("tier3 write should succeed");

    // Get updated summary
    let updated_summary = adapter.summary();

    // CRITICAL ASSERTION: Summary must accurately reflect operations
    assert_eq!(
        updated_summary
            .writes_by_tier
            .get(DurabilityTier::Tier1.label())
            .copied()
            .unwrap_or(0),
        initial_tier1_ops + 1,
        "Summary must reflect Tier 1 operation"
    );
    assert_eq!(
        updated_summary
            .writes_by_tier
            .get(DurabilityTier::Tier2.label())
            .copied()
            .unwrap_or(0),
        initial_tier2_ops + 1,
        "Summary must reflect Tier 2 operation"
    );
    assert_eq!(
        updated_summary
            .writes_by_tier
            .get(DurabilityTier::Tier3.label())
            .copied()
            .unwrap_or(0),
        initial_tier3_ops + 1,
        "Summary must reflect Tier 3 operation"
    );

    // Summary should include schema version
    assert_eq!(
        updated_summary.schema_version,
        adapter.schema_version(),
        "Summary schema version must match adapter"
    );

    assert_eq!(adapter.crash_recovery(), 1);
    let recovered = adapter.summary();
    assert_eq!(recovered.writes_by_tier, updated_summary.writes_by_tier);
    assert_eq!(recovered.total_writes, 3);
    assert_eq!(recovered.write_failures, 0);
}

/// Test edge cases and error conditions
#[test]
fn test_error_conditions_and_edge_cases() {
    let config = AdapterConfig::default();
    let mut adapter = FrankensqliteAdapter::new(config).expect("adapter creation should succeed");
    let caller = CallerContext::system("test", "error_conditions");

    // Test reading non-existent keys
    let missing_result = adapter.read(&caller, PersistenceClass::ControlState, "non_existent_key");
    assert!(
        matches!(missing_result, Ok(ref read) if !read.found),
        "Reading non-existent key should return NotFound, not error"
    );

    // Test writing empty data
    adapter
        .write(&caller, PersistenceClass::AuditLog, "empty_key", b"")
        .expect("writing empty data should succeed");

    let empty_result = adapter.read(&caller, PersistenceClass::AuditLog, "empty_key");
    assert!(
        matches!(empty_result, Ok(ref read) if read.found && read.value.as_ref().is_some_and(|d| d.is_empty())),
        "Empty data should be retrievable"
    );

    // Test writing large data
    let large_data = vec![0u8; 1024 * 1024]; // 1MB
    adapter
        .write(
            &caller,
            PersistenceClass::Snapshot,
            "large_key",
            &large_data,
        )
        .expect("writing large data should succeed");

    let large_result = adapter.read(&caller, PersistenceClass::Snapshot, "large_key");
    assert!(
        matches!(large_result, Ok(ref read) if read.found && read.value.as_ref().is_some_and(|d| d.len() == large_data.len())),
        "Large data should be retrievable with correct size"
    );

    // Test key collision behavior
    adapter
        .write(
            &caller,
            PersistenceClass::ControlState,
            "collision_key",
            b"first",
        )
        .expect("first write should succeed");
    adapter
        .write(
            &caller,
            PersistenceClass::ControlState,
            "collision_key",
            b"second",
        )
        .expect("second write should succeed");

    let collision_result = adapter.read(&caller, PersistenceClass::ControlState, "collision_key");
    assert!(
        matches!(collision_result, Ok(ref read) if read.found && read.value.as_deref() == Some(b"second".as_slice())),
        "Last write should win for key collisions"
    );
}

/// Committed entries survive a file-backed reopen just as they survive model recovery.
#[test]
fn test_crash_recovery_metamorphic_property() {
    let caller = CallerContext::system("test", "metamorphic_crash");
    let operations: &[(&str, PersistenceClass, &[u8])] = &[
        ("key1", PersistenceClass::AuditLog, b"audit1"),
        ("key2", PersistenceClass::ControlState, b"control1"),
        ("key3", PersistenceClass::Snapshot, b"snap1"),
        ("key5", PersistenceClass::AuditLog, b"audit2"),
        ("key4", PersistenceClass::Cache, b"cache1"),
    ];

    let dir = tempfile::tempdir().expect("private store");
    let path = dir.path().join("telemetry.db");
    let mut model = FrankensqliteAdapter::new(AdapterConfig::default()).expect("open model");
    let mut durable = DurableFrankensqliteAdapter::new(&path).expect("open durable store");
    for &(key, class, data) in operations {
        model.write(&caller, class, key, data).expect("model write");
        durable.write(&caller, class, key, data).expect("commit");
    }

    // Counters belong to each open handle. Compare them before closing the writer.
    for summary in [model.summary(), durable.summary()] {
        assert_eq!(summary.total_writes, operations.len());
        assert_eq!(summary.write_failures, 0);
        assert_eq!(summary.writes_by_tier[DurabilityTier::Tier1.label()], 3);
        assert_eq!(summary.writes_by_tier[DurabilityTier::Tier2.label()], 1);
        assert_eq!(summary.writes_by_tier[DurabilityTier::Tier3.label()], 1);
        assert_eq!(summary.schema_version, model.schema_version());
    }
    drop(durable);

    let mut reopened = DurableFrankensqliteAdapter::new(&path).expect("reopen committed store");
    assert_eq!(model.crash_recovery(), 3);
    assert_eq!(reopened.crash_recovery().expect("recover"), 3);
    assert_eq!(reopened.crash_recovery().expect("repeat recovery"), 3);
    assert_eq!(
        reopened.schema_version().expect("persisted schema version"),
        i64::from(model.schema_version())
    );
    for &(key, class, data) in operations {
        if class != PersistenceClass::Cache {
            assert_stored(&mut model, &caller, class, key, data);
            assert_stored(&mut reopened, &caller, class, key, data);
        }
    }

    let journal = [("key1".to_owned(), true), ("key5".to_owned(), true)];
    assert_eq!(model.replay(), journal);
    assert_eq!(reopened.replay().expect("replay committed audit"), journal);
    assert!(matches!(
        reopened.write(&caller, PersistenceClass::AuditLog, "key1", b"replacement"),
        Err(AdapterError::WriteFailure { key, reason })
            if key == "key1" && reason.contains("append-only")
    ));
    let refused = reopened.summary();
    assert_eq!(refused.write_failures, 1);
    assert_eq!(refused.total_writes, 0);
    assert_stored(
        &mut reopened,
        &caller,
        PersistenceClass::AuditLog,
        "key1",
        b"audit1",
    );
    assert_eq!(reopened.replay().expect("replay after refusal"), journal);
}
