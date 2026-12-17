// Comprehensive conformance tests for replay bundle functionality
//
// Tests focus on:
// - Integer overflow/underflow scenarios
// - Path traversal validation edge cases
// - Memory exhaustion protection
// - JSON canonicalization determinism
// - Cryptographic integrity validation
// - Edge cases in chunking logic

use super::replay_bundle::*;
use serde_json::{Map, Value};

fn sign_test_bundle(bundle: &mut ReplayBundle) {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[43_u8; 32]);
    let signing_material = ReplayBundleSigningMaterial {
        signing_key: &signing_key,
        key_source: "env",
        signing_identity: "incident-control-plane",
    };
    sign_replay_bundle(bundle, &signing_material).expect("sign replay bundle");
}

fn trusted_test_key_id() -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[43_u8; 32]);
    crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&signing_key.verifying_key())
        .to_string()
}

/// Large application sequence values never become timeline offsets or parent indices.
#[test]
fn test_event_sequence_overflow_protection() {
    let events: Vec<_> = (u64::MAX - 100..=u64::MAX)
        .rev()
        .map(|i| {
            RawEvent::new(
                format!("2026-02-20T10:00:00.{:06}Z", i % 1_000_000),
                EventType::StateChange,
                serde_json::json!({"seq": i}),
            )
            .with_causal_parent(i)
        })
        .collect();
    let bundle = generate_replay_bundle("INC-OVERFLOW-001", &events).unwrap();
    assert_eq!(bundle.timeline.len(), 101);
    for (number, event) in (1_u64..).zip(&bundle.timeline) {
        assert_eq!(event.sequence_number, number);
        assert_eq!(
            event.payload["seq"].as_u64(),
            Some(u64::MAX - (101 - number))
        );
        assert_eq!(event.causal_parent, None);
    }
}

#[test]
fn test_evidence_ref_path_traversal_validation() {
    let mut package = negative_path_evidence_package();
    for reference in [
        "logs/event.json",
        "nested/dir/file.txt",
        "file.json",
        ".",
        "trust/artifact.json",
    ] {
        package.evidence_refs[0] = reference.to_owned();
        package.events[0].provenance_ref = reference.to_owned();
        let bundle = generate_replay_bundle_from_evidence(&package).unwrap();
        assert_eq!(bundle.evidence_refs, package.evidence_refs);
        assert!(validate_bundle_integrity(&bundle).unwrap(), "{reference}");
    }

    let mut bundle = generate_replay_bundle_from_evidence(&package).unwrap();
    for rejected in [
        "../../../etc/passwd",
        "./../../secret",
        "logs/../../../secret",
        "logs/./../../secret",
        "/etc/passwd",
        "/absolute/path",
        "",
        "   ",
        "..",
        r"C:\windows\system32",
        r"\\server\share",
        "C:/windows/system32",
        "z:other-project",
        "logs/\0event",
        "logs/event\n",
    ] {
        package.evidence_refs[0] = rejected.to_owned();
        package.events[0].provenance_ref = rejected.to_owned();
        bundle.evidence_refs[0] = rejected.to_owned();
        for error in [
            generate_replay_bundle_from_evidence(&package).unwrap_err(),
            validate_bundle_integrity(&bundle).unwrap_err(),
        ] {
            assert!(
                matches!(&error, ReplayBundleError::EvidenceRefNotRelative { reference } if reference == rejected),
                "{rejected:?} produced {error:?}"
            );
        }
    }
}

/// Test JSON canonicalization determinism
#[test]
fn test_json_canonicalization_determinism() {
    // Create objects with different key orderings
    let mut obj1 = Map::new();
    obj1.insert("z".to_string(), Value::from("last"));
    obj1.insert("a".to_string(), Value::from("first"));
    obj1.insert("m".to_string(), Value::from("middle"));

    let mut obj2 = Map::new();
    obj2.insert("a".to_string(), Value::from("first"));
    obj2.insert("z".to_string(), Value::from("last"));
    obj2.insert("m".to_string(), Value::from("middle"));

    let canonical1 = canonicalize_value(&Value::Object(obj1), "$.test1").unwrap();
    let canonical2 = canonicalize_value(&Value::Object(obj2), "$.test2").unwrap();

    // Should produce identical canonical forms despite different insertion order
    assert_eq!(canonical1, canonical2);

    // Test nested objects
    let nested1 = serde_json::json!({
        "z": {"b": 1, "a": 2},
        "a": {"z": 3, "a": 4}
    });
    let nested2 = serde_json::json!({
        "a": {"a": 4, "z": 3},
        "z": {"a": 2, "b": 1}
    });

    let canon_nested1 = canonicalize_value(&nested1, "$.nested1").unwrap();
    let canon_nested2 = canonicalize_value(&nested2, "$.nested2").unwrap();
    assert_eq!(canon_nested1, canon_nested2);
}

/// Test floating point rejection in JSON canonicalization
#[test]
fn test_float_rejection_in_canonicalization() {
    // Direct floats should be rejected
    let float_value = serde_json::json!(3.14159);
    assert!(canonicalize_value(&float_value, "$.float").is_err());

    // Nested floats should be rejected
    let nested_float = serde_json::json!({
        "data": {
            "metrics": [1, 2, 3.14, 4]
        }
    });
    assert!(canonicalize_value(&nested_float, "$.nested").is_err());

    // Integers should be OK
    let int_value = serde_json::json!(42);
    assert!(canonicalize_value(&int_value, "$.int").is_ok());

    // Large integers should be OK
    let large_int = serde_json::json!(u64::MAX);
    assert!(canonicalize_value(&large_int, "$.large").is_ok());
}

// A canonical state_change with this timestamp, a one-digit sequence, null parent
// and {"large":""} is 135 UTF-8 bytes before adding the payload characters.
fn large_event(padding: usize) -> RawEvent {
    RawEvent::new(
        "2026-02-20T10:00:00Z",
        EventType::StateChange,
        serde_json::json!({"large": "x".repeat(padding)}),
    )
}

#[test]
fn test_bundle_chunking_edge_cases() {
    // Independent SHA-256 vectors use replay_bundle_hash_v1: followed by the
    // compact, sorted-key JSON array, including its brackets and commas.
    let empty = generate_replay_bundle("INC-EMPTY", &[]).unwrap();
    assert_eq!(empty.chunks.len(), 1);
    let chunk = &empty.chunks[0];
    assert_eq!(
        (chunk.chunk_index, chunk.total_chunks, chunk.event_count),
        (0, 1, 0)
    );
    assert!(chunk.events.is_empty());
    assert_eq!(chunk.compressed_size_bytes, 0);
    assert_eq!(
        chunk.chunk_hash,
        "5a93ed848ebacfd8b22d6f4f64968c161e2c3f82f329537af338d1aaa4114e11"
    );

    let mut small = RawEvent::new(
        "2026-02-20T10:00:00Z",
        EventType::StateChange,
        serde_json::json!({"small": "payload"}),
    );
    let one = generate_replay_bundle("INC-ONE", std::slice::from_ref(&small)).unwrap();
    assert_eq!(one.chunks.len(), 1);
    assert_eq!(one.chunks[0].event_count, 1);
    assert_eq!(
        one.chunks[0].chunk_hash,
        "e9a41fc4098ade5bc31e9e91dfa6d5fb0f21c64aa60ef52ac173c53b6427136c"
    );

    let single = generate_replay_bundle("INC-LARGE", &[large_event(10_485_622)]).unwrap();
    assert_eq!(single.chunks.len(), 1);
    assert_eq!(
        single.chunks[0].chunk_hash,
        "fb47ed20d268aa86faec192675deee4d9a5b057c54a84693c3024941406deb62"
    );
    drop(single);

    // 135 + padding + 142 bytes of event data, two brackets and a comma.
    small.timestamp = "2026-02-20T10:00:00.000001Z".to_owned();
    let exact =
        generate_replay_bundle("INC-EXACT", &[large_event(10_485_480), small.clone()]).unwrap();
    assert_eq!(exact.chunks.len(), 1);
    assert_eq!(exact.chunks[0].event_count, 2);
    assert_eq!(
        exact.chunks[0].chunk_hash,
        "2abcf5c8ecfaa61638617455d3d409b40b6b3863ac0e94ac6bf31df1ebcc73d0"
    );
    drop(exact);

    let split = generate_replay_bundle("INC-SPLIT", &[large_event(10_485_481), small]).unwrap();
    assert_eq!(split.manifest.chunk_count, 2);
    assert_eq!(split.chunks.len(), 2);
    for (index, chunk) in split.chunks.iter().enumerate() {
        assert_eq!(chunk.bundle_id, split.bundle_id);
        assert_eq!(usize::try_from(chunk.chunk_index).unwrap(), index);
        assert_eq!(chunk.total_chunks, 2);
        assert_eq!(chunk.event_count, 1);
        assert_eq!(chunk.events, split.timeline[index..=index]);
    }
    assert_eq!(
        split.chunks[0].chunk_hash,
        "e610080f00b523c6de2c2b8a88fc409ae1cd3cf46ccf26925c3b4a4d5ca440f7"
    );
    assert_eq!(
        split.chunks[1].chunk_hash,
        "2c3ce805da1b01702339329c7e60f7f3d69b973a04f21ab565197994157b5776"
    );
}

#[test]
fn test_oversized_event_rejection() {
    // The per-event cutoff is exclusive even though a chunk of multiple
    // events may fill the entire 10 MiB budget.
    for padding in [10_485_623, 10_485_624, MAX_BUNDLE_BYTES + 1000] {
        let error = generate_replay_bundle("INC-OVERSIZE", &[large_event(padding)]).unwrap_err();
        assert!(matches!(
            error,
            ReplayBundleError::OversizedEvent {
                sequence_number: 1,
                size_bytes,
                max_bytes: 10_485_758,
            } if size_bytes == padding + 135
        ));
    }
}

#[test]
fn test_timestamp_normalization_edge_cases() {
    let generate = |input: &str| {
        generate_replay_bundle(
            "INC-TIME",
            &[RawEvent::new(input, EventType::StateChange, Value::Null)],
        )
    };
    let utc = "2026-02-20T10:00:00.000000Z";
    for (input, expected) in [
        (utc, utc),
        ("2026-02-20T10:00:00Z", utc),
        ("2026-02-20T10:00:00+00:00", utc),
        ("2026-02-20T10:00:00-05:00", "2026-02-20T15:00:00.000000Z"),
        ("2026-02-20T15:00:00-05:00", "2026-02-20T20:00:00.000000Z"),
        ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00.000000Z"),
        (
            "2262-04-11T23:47:16.854775807Z",
            "2262-04-11T23:47:16.854775Z",
        ),
        ("2026-02-20T10:00:00.123456Z", "2026-02-20T10:00:00.123456Z"),
        ("2026-03-01T00:00:00+01:30", "2026-02-28T22:30:00.000000Z"),
    ] {
        let bundle = generate(input).unwrap();
        assert_eq!(bundle.created_at, expected, "{input}");
        assert_eq!(bundle.timeline[0].timestamp, expected);
        assert_eq!(bundle.manifest.first_timestamp.as_deref(), Some(expected));
        assert_eq!(bundle.manifest.last_timestamp.as_deref(), Some(expected));
    }
    for input in [
        "invalid",
        "2026-13-01T10:00:00Z",
        "2026-02-30T10:00:00Z",
        "2026-02-20T25:00:00Z",
        "",
    ] {
        assert!(matches!(
            generate(input),
            Err(ReplayBundleError::TimestampParse { timestamp, .. }) if timestamp == input
        ));
    }
}

/// Test causal parent validation
#[test]
fn test_causal_parent_validation() {
    let events = vec![
        RawEvent::new(
            "2026-02-20T10:00:00.000001Z",
            EventType::ExternalSignal,
            serde_json::json!({"signal": "start"}),
        ),
        RawEvent::new(
            "2026-02-20T10:00:00.000002Z",
            EventType::PolicyEval,
            serde_json::json!({"decision": "allow"}),
        )
        .with_causal_parent(1), // Valid parent
        RawEvent::new(
            "2026-02-20T10:00:00.000003Z",
            EventType::OperatorAction,
            serde_json::json!({"action": "approve"}),
        )
        .with_causal_parent(2), // Valid parent
    ];

    let bundle = generate_replay_bundle("INC-CAUSAL-001", &events).unwrap();

    // Verify causal relationships are preserved
    assert_eq!(bundle.timeline[0].causal_parent, None);
    assert_eq!(bundle.timeline[1].causal_parent, Some(1));
    assert_eq!(bundle.timeline[2].causal_parent, Some(2));

    // Test invalid causal parent (references future event)
    let invalid_events = vec![
        RawEvent::new(
            "2026-02-20T10:00:00.000001Z",
            EventType::ExternalSignal,
            serde_json::json!({"signal": "start"}),
        )
        .with_causal_parent(2), // Invalid - references event 2 which doesn't exist yet
    ];

    let orphan = generate_replay_bundle("INC-CAUSAL-002", &invalid_events).unwrap();
    assert_eq!(orphan.timeline[0].causal_parent, None);
    assert_eq!(orphan.chunks[0].events[0].causal_parent, None);
}

/// Test incident evidence package validation edge cases
#[test]
fn test_evidence_package_validation_edge_cases() {
    let mut package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: "INC-EDGE-001".to_string(),
        collected_at: "2026-02-20T10:00:00Z".to_string(),
        trace_id: "trace-001".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "test".to_string(),
        detector: "unit-test".to_string(),
        policy_version: "1.0.0".to_string(),
        initial_state_snapshot: serde_json::json!({"state": "initial"}),
        events: vec![IncidentEvidenceEvent {
            event_id: "evt-001".to_string(),
            timestamp: "2026-02-20T10:00:00.000001Z".to_string(),
            event_type: EventType::ExternalSignal,
            payload: serde_json::json!({"signal": "test"}),
            provenance_ref: "refs/log.json".to_string(),
            parent_event_id: None,
            state_snapshot: None,
            policy_version: None,
        }],
        evidence_refs: vec!["refs/log.json".to_string()],
        metadata: IncidentEvidenceMetadata {
            title: "Test incident".to_string(),
            affected_components: vec!["test-component".to_string()],
            tags: vec!["test".to_string()],
        },
    };

    // Valid package should pass
    assert!(validate_incident_evidence_package(&package, None).is_ok());

    // Empty incident_id should fail
    package.incident_id = "".to_string();
    assert!(validate_incident_evidence_package(&package, None).is_err());
    package.incident_id = "INC-EDGE-001".to_string(); // Reset

    // Whitespace-only incident_id should fail
    package.incident_id = "   ".to_string();
    assert!(validate_incident_evidence_package(&package, None).is_err());
    package.incident_id = "INC-EDGE-001".to_string(); // Reset

    // Wrong schema version should fail
    package.schema_version = "wrong-schema".to_string();
    assert!(validate_incident_evidence_package(&package, None).is_err());
    package.schema_version = INCIDENT_EVIDENCE_SCHEMA.to_string(); // Reset

    // Empty evidence_refs should fail
    package.evidence_refs.clear();
    assert!(validate_incident_evidence_package(&package, None).is_err());
    package.evidence_refs = vec!["refs/log.json".to_string()]; // Reset

    // Empty events should fail
    package.events.clear();
    assert!(validate_incident_evidence_package(&package, None).is_err());
    package.events = vec![IncidentEvidenceEvent {
        event_id: "evt-001".to_string(),
        timestamp: "2026-02-20T10:00:00.000001Z".to_string(),
        event_type: EventType::ExternalSignal,
        payload: serde_json::json!({"signal": "test"}),
        provenance_ref: "refs/log.json".to_string(),
        parent_event_id: None,
        state_snapshot: None,
        policy_version: None,
    }]; // Reset

    // Duplicate event IDs should fail
    let duplicate_event = IncidentEvidenceEvent {
        event_id: "evt-001".to_string(), // Duplicate ID
        timestamp: "2026-02-20T10:00:00.000002Z".to_string(),
        event_type: EventType::PolicyEval,
        payload: serde_json::json!({"decision": "test"}),
        provenance_ref: "refs/log.json".to_string(),
        parent_event_id: None,
        state_snapshot: None,
        policy_version: None,
    };
    package.events.push(duplicate_event);
    assert!(validate_incident_evidence_package(&package, None).is_err());
}

/// Test integrity validation edge cases
#[test]
fn test_integrity_validation_edge_cases() {
    let events = vec![RawEvent::new(
        "2026-02-20T10:00:00.000000Z",
        EventType::StateChange,
        serde_json::json!({"test": "integrity"}),
    )];

    let mut bundle = generate_replay_bundle("INC-INTEGRITY-001", &events).unwrap();

    // Valid bundle should pass integrity check
    assert!(validate_bundle_integrity(&bundle).unwrap());

    // Tampered integrity hash should fail
    bundle.integrity_hash = "tampered".to_string();
    assert!(!validate_bundle_integrity(&bundle).unwrap());

    // Reset and tamper with timeline. The bundle id is derived from the
    // canonical timeline (self-anchoring evidence), so timeline tamper
    // surfaces as a typed BundleIdMismatch error, not a false verdict.
    bundle = generate_replay_bundle("INC-INTEGRITY-002", &events).unwrap();
    bundle.timeline[0].payload = serde_json::json!({"tampered": true});
    assert!(matches!(
        validate_bundle_integrity(&bundle),
        Err(ReplayBundleError::BundleIdMismatch)
    ));

    // Reset and tamper with manifest
    bundle = generate_replay_bundle("INC-INTEGRITY-003", &events).unwrap();
    bundle.manifest.event_count = bundle.manifest.event_count.saturating_add(1);
    let result = validate_bundle_integrity(&bundle);
    // Should fail at structure validation before integrity check
    assert!(result.is_err());
}

/// Test memory exhaustion protection in large bundle scenarios
#[test]
fn test_large_bundle_memory_protection() {
    let events: Vec<_> = (0..10_000)
        .map(|i| {
            RawEvent::new(
                format!("2026-02-20T10:00:00.{i:06}Z"),
                EventType::StateChange,
                serde_json::json!({"sequence": i}),
            )
        })
        .collect();
    for count in (1000..=events.len()).step_by(1000) {
        let bundle = generate_replay_bundle("INC-MEMORY-TEST", &events[..count]).unwrap();
        assert_eq!(bundle.timeline.len(), count);
        assert_eq!(bundle.manifest.event_count, count);
        assert_eq!(bundle.chunks.len(), 1);
        let chunk = &bundle.chunks[0];
        assert_eq!(chunk.events, bundle.timeline);
        assert_eq!(chunk.event_count, count);
        assert_eq!(chunk.first_sequence_number, 1);
        assert_eq!(chunk.last_sequence_number, u64::try_from(count).unwrap());
        assert!(chunk.compressed_size_bytes > 0);
        assert!(usize::try_from(chunk.compressed_size_bytes).unwrap() < MAX_BUNDLE_BYTES);
    }
}

#[test]
fn test_uuid_v7_determinism() {
    // Independent vectors use the first 80 bits of SHA-256 over
    // replay_bundle_seed_v1: and sorted compact JSON, with UUIDv7 version
    // and variant bits applied after prepending the 48-bit UTC millisecond.
    let first = "019c7a7d-f100-7167-81ff-7117e3bc3934";
    for (incident, input, payload, expected) in [
        ("INC-UUID-001", "2026-02-20T10:00:00.000000Z", "uuid", first),
        ("INC-UUID-001", "2026-02-20T05:00:00-05:00", "uuid", first),
        (
            "INC-UUID-002",
            "2026-02-20T10:00:00Z",
            "uuid",
            "019c7a7d-f100-74f2-a19f-1d5c200bf03a",
        ),
        (
            "INC-UUID-001",
            "2026-02-20T10:00:00Z",
            "uuid\0",
            "019c7a7d-f100-7796-9bfc-69071b604af3",
        ),
    ] {
        let events = [RawEvent::new(
            input,
            EventType::StateChange,
            serde_json::json!({"test": payload}),
        )];
        let bundle = generate_replay_bundle(incident, &events).unwrap();
        assert_eq!(bundle.bundle_id.get_version_num(), 7);
        assert_eq!(bundle.bundle_id.to_string(), expected);
        assert_eq!(generate_replay_bundle(incident, &events).unwrap(), bundle);
    }
}

/// Test atomic file write operations
#[test]
fn test_atomic_file_operations() {
    let mut bundle = generate_replay_bundle(
        "INC-ATOMIC-001",
        &[RawEvent::new(
            "2026-02-20T10:00:00Z",
            EventType::StateChange,
            serde_json::json!({"atomic": true}),
        )],
    )
    .unwrap();
    sign_test_bundle(&mut bundle);

    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("test-bundle.json");

    // Write should be atomic
    let trusted_key_id = trusted_test_key_id();
    write_bundle_to_path_with_trusted_key(&bundle, &file_path, &trusted_key_id).unwrap();
    assert!(file_path.exists());

    // Should be able to read back the same bundle
    let loaded_bundle =
        read_bundle_from_path_with_trusted_key(&file_path, Some(&trusted_key_id)).unwrap();
    assert_eq!(bundle, loaded_bundle);

    // No temp files should remain
    let temp_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(".tmp") {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    assert!(
        temp_files.is_empty(),
        "No temp files should remain: {:?}",
        temp_files
    );
}

fn negative_path_evidence_package() -> IncidentEvidencePackage {
    IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: "INC-NEG-001".to_string(),
        collected_at: "2026-02-20T10:05:00Z".to_string(),
        trace_id: "trace-negative-path".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "sandbox_escape_attempt".to_string(),
        detector: "negative-path-suite".to_string(),
        policy_version: "1.0.0".to_string(),
        initial_state_snapshot: serde_json::json!({"mode": "strict", "epoch": 17_u64}),
        events: vec![
            IncidentEvidenceEvent {
                event_id: "evt-parent".to_string(),
                timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
                event_type: EventType::ExternalSignal,
                payload: serde_json::json!({"signal": "suspicious_spawn"}),
                provenance_ref: "refs/parent.json".to_string(),
                parent_event_id: None,
                state_snapshot: None,
                policy_version: None,
            },
            IncidentEvidenceEvent {
                event_id: "evt-child".to_string(),
                timestamp: "2026-02-20T10:00:00.000200Z".to_string(),
                event_type: EventType::PolicyEval,
                payload: serde_json::json!({"decision": "quarantine"}),
                provenance_ref: "refs/child.json".to_string(),
                parent_event_id: Some("evt-parent".to_string()),
                state_snapshot: None,
                policy_version: None,
            },
        ],
        evidence_refs: vec![
            "refs/parent.json".to_string(),
            "refs/child.json".to_string(),
        ],
        metadata: IncidentEvidenceMetadata {
            title: "Negative path incident".to_string(),
            affected_components: vec!["runtime".to_string()],
            tags: vec!["negative-path".to_string()],
        },
    }
}

#[test]
fn test_empty_incident_id_is_rejected_before_bundle_derivation() {
    let err = generate_replay_bundle(
        "   ",
        &[RawEvent::new(
            "2026-02-20T10:00:00Z",
            EventType::StateChange,
            serde_json::json!({"state": "ignored"}),
        )],
    )
    .expect_err("blank incident id must be rejected");

    assert!(matches!(err, ReplayBundleError::EmptyIncidentId));
}

#[test]
fn test_evidence_expected_incident_id_mismatch_is_rejected() {
    let package = negative_path_evidence_package();
    let err = validate_incident_evidence_package(&package, Some("INC-DIFFERENT"))
        .expect_err("expected incident id mismatch must fail");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceIncidentIdMismatch { .. }
    ));
}

#[test]
fn test_evidence_unknown_provenance_ref_is_rejected() {
    let mut package = negative_path_evidence_package();
    package.events[1].provenance_ref = "refs/unlisted-child.json".to_string();

    let err = validate_incident_evidence_package(&package, None)
        .expect_err("unknown provenance ref must fail");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceUnknownProvenanceRef { .. }
    ));
}

#[test]
fn test_evidence_missing_parent_event_is_rejected() {
    let mut package = negative_path_evidence_package();
    package.events[1].parent_event_id = Some("evt-missing".to_string());

    let err = validate_incident_evidence_package(&package, None)
        .expect_err("missing parent event must fail");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceMissingParentRef { .. }
    ));
}

#[test]
fn test_evidence_self_parent_event_is_rejected() {
    let mut package = negative_path_evidence_package();
    package.events[0].parent_event_id = Some("evt-parent".to_string());

    let err = validate_incident_evidence_package(&package, None)
        .expect_err("self-parent event must fail");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceSelfParentRef { .. }
    ));
}

#[test]
fn test_evidence_unsorted_timestamps_are_rejected() {
    let mut package = negative_path_evidence_package();
    package.events[1].timestamp = "2026-02-20T09:59:59.999999Z".to_string();

    let err = validate_incident_evidence_package(&package, None)
        .expect_err("unsorted event timestamps must fail");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceEventsUnsorted { .. }
    ));
}

#[test]
fn test_evidence_future_parent_becomes_invalid_causal_parent() {
    let mut package = negative_path_evidence_package();
    package.events[0].parent_event_id = Some("evt-child".to_string());

    let err = generate_replay_bundle_from_evidence(&package)
        .expect_err("future parent must be rejected during causal mapping");

    assert!(matches!(
        err,
        ReplayBundleError::EvidenceCausalParentInvalid { .. }
    ));
}

#[test]
fn test_nested_float_payload_reports_non_deterministic_path() {
    let events = vec![RawEvent::new(
        "2026-02-20T10:00:00Z",
        EventType::PolicyEval,
        serde_json::json!({"metrics": {"risk": [1_u64, 2.5_f64]}}),
    )];

    let err = generate_replay_bundle("INC-FLOAT-NEG-001", &events)
        .expect_err("nested float payload must be rejected");

    match err {
        ReplayBundleError::NonDeterministicFloat { path } => {
            assert_eq!(path, "$.payload.metrics.risk[1]");
        }
        other => panic!("expected NonDeterministicFloat, got {other:?}"),
    }
}

#[test]
fn test_read_bundle_from_path_rejects_malformed_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_path = dir.path().join("bundle.json");
    std::fs::write(&file_path, "{not valid json").expect("write malformed bundle");

    let err = read_bundle_from_path(&file_path).expect_err("malformed JSON must fail");

    assert!(matches!(err, ReplayBundleError::Json(_)));
}
