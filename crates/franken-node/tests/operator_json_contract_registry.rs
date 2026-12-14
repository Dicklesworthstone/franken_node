use frankenengine_node::operator_json_contracts::{
    OperatorJsonContractError, OperatorJsonSurface, all_operator_json_contracts,
    operator_json_registry_report, registered_surface_names, validate_operator_json_value,
};
use frankenengine_node::schema_versions::{
    COMPATIBILITY_DASHBOARD_V1, COMPATIBILITY_DASHBOARD_V2, EXTENSION_REGISTRATION_MANIFEST_V1,
    EXTENSION_REGISTRATION_MANIFEST_V2, L1_PROOF_CARRYING_EFFECTS, L1_PROOF_CARRYING_EFFECTS_V2,
    NATIVE_REPLAY_CAPTURE_V3, NATIVE_REPLAY_CAPTURE_V4, NATIVE_SESSION_FORENSICS_V1,
    NATIVE_SESSION_FORENSICS_V2, NATIVE_SESSION_FORENSICS_V3, SchemaTransitionError,
    TRUST_CARD_COMPARE_CLI, TRUST_CARD_DIFF_CLI, TRUST_CARD_LIST_CLI, TRUST_CARD_SCHEMA,
    TRUST_LIST_CLI, TRUST_SCAN_CLI, all_schema_transitions, lookup_schema_transition,
    project_signed_artifact_preserving_bytes, transition_json_payload,
};
use serde_json::Value;
use std::error::Error;

fn snapshot_json(snapshot: &str) -> Result<Value, Box<dyn Error>> {
    let trimmed = snapshot.trim_start();
    let json_start = if let Some(stripped) = trimmed.strip_prefix("---") {
        let end = stripped
            .find("\n---")
            .ok_or("insta snapshot frontmatter terminator missing")?;
        stripped
            .get(end + "\n---".len()..)
            .ok_or("insta snapshot frontmatter terminator was not a string boundary")?
    } else {
        trimmed
    };
    Ok(serde_json::from_str(json_start.trim())?)
}

#[test]
fn registry_reports_eight_operator_contracts_with_redaction_guidance() {
    let report = operator_json_registry_report();
    assert_eq!(
        report.schema_id,
        "franken-node/operator-json-contract-registry"
    );
    assert_eq!(report.contract_count, all_operator_json_contracts().len());
    assert!(report.contract_count >= 5);
    assert!(report.redaction_guidance.len() >= 4);

    let surfaces = registered_surface_names();
    for expected in [
        "init_report",
        "doctor_report",
        "doctor_workspace_pressure_report",
        "verify_release_report",
        "fleet_reconcile_report",
        "trust_card_export",
        "trust_list_report",
        "trust_scan_report",
        "trust_card_list_report",
        "trust_card_compare_report",
        "trust_card_diff_report",
        "incident_bundle",
        "bench_run_report",
        "runtime_epoch_report",
        "remote_capability_issue_report",
    ] {
        assert!(surfaces.contains(expected), "missing {expected}");
    }
}

#[test]
fn existing_golden_json_outputs_satisfy_registered_contracts() -> Result<(), Box<dyn Error>> {
    let cases = [
        (
            OperatorJsonSurface::DoctorReport,
            include_str!("goldens/doctor_cli/doctor_json.snap"),
        ),
        (
            OperatorJsonSurface::VerifyReleaseReport,
            include_str!("goldens/verify_cli/verify_release_json.snap"),
        ),
        (
            OperatorJsonSurface::FleetReconcileReport,
            include_str!("goldens/fleet_cli/fleet_reconcile_json.snap"),
        ),
        (
            OperatorJsonSurface::TrustCardExport,
            include_str!("goldens/trust_card_cli/export_acme.json.snap"),
        ),
        (
            OperatorJsonSurface::IncidentBundle,
            include_str!("goldens/incident/bundle_basic.fnbundle.json.golden"),
        ),
        (
            OperatorJsonSurface::BenchRunReport,
            include_str!("goldens/bench_cli/bench_run_secure_extension_heavy_json.snap"),
        ),
        (
            OperatorJsonSurface::RuntimeEpochReport,
            include_str!("goldens/runtime_cli/runtime_epoch_mismatch_json.snap"),
        ),
        (
            OperatorJsonSurface::RemoteCapabilityIssueReport,
            include_str!("goldens/remotecap_cli/remotecap_issue_json.snap"),
        ),
    ];

    for (surface, raw) in cases {
        let json = snapshot_json(raw)?;
        let result = validate_operator_json_value(surface, &json);
        assert!(
            result.is_ok(),
            "{surface:?} contract errors: {:?}",
            result.err()
        );
    }
    Ok(())
}

#[test]
fn validator_fails_negative_fixture_when_required_field_is_renamed_or_dropped()
-> Result<(), Box<dyn Error>> {
    let negative = snapshot_json(include_str!(
        "../../../artifacts/operator_json_contracts/bd-mka4a_negative_fixture.json"
    ))?;
    let Err(errors) =
        validate_operator_json_value(OperatorJsonSurface::VerifyReleaseReport, &negative)
    else {
        return Err("negative fixture must fail".into());
    };
    assert_eq!(
        errors,
        vec![OperatorJsonContractError::MissingRequiredField {
            surface: OperatorJsonSurface::VerifyReleaseReport,
            field_path: "overall_pass".to_string(),
        }]
    );
    Ok(())
}

#[test]
fn additive_optional_fields_do_not_break_registered_contract() -> Result<(), Box<dyn Error>> {
    let mut value = snapshot_json(include_str!("goldens/doctor_cli/doctor_json.snap"))?;
    let Some(object) = value.as_object_mut() else {
        return Err("doctor report should be an object".into());
    };
    object.insert(
        "future_additive_diagnostic".to_string(),
        serde_json::json!({"ok": true}),
    );

    assert!(
        validate_operator_json_value(OperatorJsonSurface::DoctorReport, &value).is_ok(),
        "additive optional diagnostic field should pass"
    );
    Ok(())
}

#[test]
fn validator_rejects_unknown_version_absent_version_and_bare_legacy_array()
-> Result<(), Box<dyn Error>> {
    let mut doctor = snapshot_json(include_str!("goldens/doctor_cli/doctor_json.snap"))?;
    {
        let Some(obj) = doctor.as_object_mut() else {
            return Err("doctor snapshot should be an object".into());
        };
        obj.remove("schema_version");
    }
    assert_eq!(
        validate_operator_json_value(OperatorJsonSurface::DoctorReport, &doctor),
        Err(vec![OperatorJsonContractError::MissingRequiredField {
            surface: OperatorJsonSurface::DoctorReport,
            field_path: "schema_version".to_string(),
        }])
    );

    {
        let Some(obj) = doctor.as_object_mut() else {
            return Err("doctor snapshot should be an object".into());
        };
        obj.insert(
            "schema_version".to_string(),
            Value::String("franken-node/doctor-cli/v99".to_string()),
        );
    }
    assert_eq!(
        validate_operator_json_value(OperatorJsonSurface::DoctorReport, &doctor),
        Err(vec![OperatorJsonContractError::InvalidSchemaVersion {
            surface: OperatorJsonSurface::DoctorReport,
            field_path: "schema_version".to_string(),
            expected: "franken-node/doctor-cli/v1",
            actual: "franken-node/doctor-cli/v99".to_string(),
        }])
    );

    // Bare legacy array `[]` must be rejected — no silent compatibility shim.
    assert_eq!(
        validate_operator_json_value(OperatorJsonSurface::TrustListReport, &serde_json::json!([])),
        Err(vec![OperatorJsonContractError::NotAnObject {
            surface: OperatorJsonSurface::TrustListReport,
        }])
    );

    // Versioned empty list envelope is accepted.
    let empty_trust_list = serde_json::json!({
        "schema_version": TRUST_LIST_CLI,
        "command": "trust.list",
        "count": 0,
        "cards": []
    });
    assert!(
        validate_operator_json_value(OperatorJsonSurface::TrustListReport, &empty_trust_list)
            .is_ok()
    );

    // Versioned trust scan and trust-card envelopes validate cleanly.
    let trust_scan = serde_json::json!({
        "schema_version": TRUST_SCAN_CLI,
        "command": "trust_scan",
        "project_root": ".",
        "registry_path": ".franken-node/state/trust-card-registry.v1.json",
        "scanned_dependencies": 0,
        "created_cards": 0,
        "refreshed_cards": 0,
        "skipped_existing": 0,
        "items": []
    });
    assert!(
        validate_operator_json_value(OperatorJsonSurface::TrustScanReport, &trust_scan).is_ok()
    );

    let trust_card_list = serde_json::json!({
        "schema_version": TRUST_CARD_LIST_CLI,
        "command": "trust-card.list",
        "ok": true,
        "data": [],
        "page": {"page": 1, "per_page": 20, "total_items": 0, "total_pages": 0}
    });
    assert!(
        validate_operator_json_value(OperatorJsonSurface::TrustCardListReport, &trust_card_list)
            .is_ok()
    );

    let trust_card_compare = serde_json::json!({
        "schema_version": TRUST_CARD_COMPARE_CLI,
        "command": "trust-card.compare",
        "ok": true,
        "data": {"left_extension_id": "a", "right_extension_id": "b"},
        "page": null
    });
    assert!(
        validate_operator_json_value(
            OperatorJsonSurface::TrustCardCompareReport,
            &trust_card_compare
        )
        .is_ok()
    );

    let trust_card_diff = serde_json::json!({
        "schema_version": TRUST_CARD_DIFF_CLI,
        "command": "trust-card.diff",
        "ok": true,
        "data": {"left_extension_id": "a", "right_extension_id": "a"},
        "page": null
    });
    assert!(
        validate_operator_json_value(OperatorJsonSurface::TrustCardDiffReport, &trust_card_diff)
            .is_ok()
    );

    Ok(())
}

#[test]
fn explicit_schema_transitions_roundtrip_and_reject_lossy_unknown_absent_and_signed_mutation()
-> Result<(), Box<dyn Error>> {
    assert!(all_schema_transitions().len() >= 10);
    assert!(
        lookup_schema_transition(
            "native_replay_capture",
            NATIVE_REPLAY_CAPTURE_V3,
            NATIVE_REPLAY_CAPTURE_V4
        )
        .is_some()
    );

    // 1. Roundtrip v3 -> v4 -> v3 when additive fields remain empty.
    let capture_v3 = serde_json::json!({
        "schema_version": NATIVE_REPLAY_CAPTURE_V3,
        "entry": "app.js",
        "stdout": "ok"
    });
    let capture_v4 = transition_json_payload(
        "native_replay_capture",
        &capture_v3,
        NATIVE_REPLAY_CAPTURE_V4,
    )?;
    assert_eq!(capture_v4["schema_version"], NATIVE_REPLAY_CAPTURE_V4);
    assert_eq!(capture_v4["workspace_scope"], Value::Null);
    assert_eq!(capture_v4["staged_output_dirs"], serde_json::json!([]));
    let roundtripped_v3 = transition_json_payload(
        "native_replay_capture",
        &capture_v4,
        NATIVE_REPLAY_CAPTURE_V3,
    )?;
    assert_eq!(roundtripped_v3, capture_v3);

    // 2. Lossy downgrade v4 -> v3 rejected when workspace_scope or staged_output_dirs is populated.
    let mut populated_v4 = capture_v4.clone();
    populated_v4["staged_output_dirs"] = serde_json::json!(["out"]);
    let lossy_err = transition_json_payload(
        "native_replay_capture",
        &populated_v4,
        NATIVE_REPLAY_CAPTURE_V3,
    )
    .expect_err("lossy downgrade dropping staged_output_dirs must fail");
    assert_eq!(
        lossy_err,
        SchemaTransitionError::LossyConversionRejected {
            family: "native_replay_capture".to_string(),
            from_version: NATIVE_REPLAY_CAPTURE_V4.to_string(),
            to_version: NATIVE_REPLAY_CAPTURE_V3.to_string(),
            non_empty_fields: vec!["staged_output_dirs".to_string()],
        }
    );

    // 3. Multi-hop native_session_forensics v1 -> v2 -> v3 -> v2 -> v1 and lossy guard.
    let forensics_v1 = serde_json::json!({
        "schema_version": NATIVE_SESSION_FORENSICS_V1,
        "session_id": "sess-1"
    });
    let forensics_v2 = transition_json_payload(
        "native_session_forensics",
        &forensics_v1,
        NATIVE_SESSION_FORENSICS_V2,
    )?;
    let forensics_v3 = transition_json_payload(
        "native_session_forensics",
        &forensics_v2,
        NATIVE_SESSION_FORENSICS_V3,
    )?;
    let back_v2 = transition_json_payload(
        "native_session_forensics",
        &forensics_v3,
        NATIVE_SESSION_FORENSICS_V2,
    )?;
    let back_v1 = transition_json_payload(
        "native_session_forensics",
        &back_v2,
        NATIVE_SESSION_FORENSICS_V1,
    )?;
    assert_eq!(back_v1, forensics_v1);
    // Direct skip v1 -> v3 is unsupported unless executed explicitly step-by-step.
    assert!(matches!(
        transition_json_payload(
            "native_session_forensics",
            &forensics_v1,
            NATIVE_SESSION_FORENSICS_V3
        ),
        Err(SchemaTransitionError::UnsupportedTransition { .. })
    ));

    // 4. L1 proof-carrying effects: upgrading zero-receipt summary succeeds; non-zero fails closed.
    let l1_v1_zero = serde_json::json!({
        "schema_version": L1_PROOF_CARRYING_EFFECTS,
        "total_receipts": 0
    });
    let l1_v2 = transition_json_payload(
        "l1_proof_carrying_effects",
        &l1_v1_zero,
        L1_PROOF_CARRYING_EFFECTS_V2,
    )?;
    assert_eq!(l1_v2["receipt_chain_entries"], serde_json::json!([]));
    assert_eq!(
        transition_json_payload(
            "l1_proof_carrying_effects",
            &l1_v2,
            L1_PROOF_CARRYING_EFFECTS
        )?,
        l1_v1_zero
    );
    let l1_v1_nonzero = serde_json::json!({
        "schema_version": L1_PROOF_CARRYING_EFFECTS,
        "total_receipts": 3
    });
    assert!(matches!(
        transition_json_payload(
            "l1_proof_carrying_effects",
            &l1_v1_nonzero,
            L1_PROOF_CARRYING_EFFECTS_V2
        ),
        Err(SchemaTransitionError::LossyConversionRejected { .. })
    ));

    // 5. Bare array, absent version, unknown version, and unsupported compatibility_dashboard collapse all fail closed.
    assert_eq!(
        transition_json_payload("trust_list_cli", &serde_json::json!([]), TRUST_LIST_CLI),
        Err(SchemaTransitionError::NotAnObject)
    );
    assert_eq!(
        transition_json_payload(
            "native_replay_capture",
            &serde_json::json!({"entry": "app.js"}),
            NATIVE_REPLAY_CAPTURE_V4
        ),
        Err(SchemaTransitionError::AbsentSchemaVersion)
    );
    assert!(matches!(
        transition_json_payload(
            "native_replay_capture",
            &serde_json::json!({"schema_version": "franken-node/native-replay-capture/v99"}),
            NATIVE_REPLAY_CAPTURE_V4
        ),
        Err(SchemaTransitionError::UnknownSchemaVersion { .. })
    ));
    assert!(matches!(
        transition_json_payload(
            "compatibility_dashboard",
            &serde_json::json!({"schema_version": COMPATIBILITY_DASHBOARD_V2}),
            COMPATIBILITY_DASHBOARD_V1
        ),
        Err(SchemaTransitionError::UnsupportedTransition { .. })
    ));

    // 6. Signed artifacts forbid in-place mutation and preserve exact canonical bytes & SHA-256.
    let signed_trust_card_raw = include_str!("goldens/trust_card_cli/export_acme.json.snap");
    let signed_trust_card_json = snapshot_json(signed_trust_card_raw)?;
    assert_eq!(
        transition_json_payload("trust_card", &signed_trust_card_json, TRUST_CARD_SCHEMA),
        Err(SchemaTransitionError::SignedArtifactMutationForbidden {
            family: "trust_card".to_string(),
            version: TRUST_CARD_SCHEMA.to_string(),
        })
    );
    let canonical_bytes = signed_trust_card_raw.as_bytes();
    let projected =
        project_signed_artifact_preserving_bytes("trust_card", canonical_bytes, TRUST_CARD_SCHEMA)?;
    assert_eq!(projected.original_canonical_bytes, canonical_bytes);
    assert_eq!(projected.original_schema_version, TRUST_CARD_SCHEMA);
    assert!(projected.original_bytes_sha256.starts_with("sha256:"));
    assert_eq!(projected.original_bytes_sha256.len(), 7 + 64);

    // Signed detached-byte projection of extension_registration_manifest v1 -> v2 preserves exact v1 bytes!
    let manifest_v1_bytes = br#"{"extension_id":"npm:demo","schema_version":"franken-node/extension-registration-manifest/v1"}"#;
    let projected_manifest = project_signed_artifact_preserving_bytes(
        "extension_registration_manifest",
        manifest_v1_bytes,
        EXTENSION_REGISTRATION_MANIFEST_V2,
    )?;
    assert_eq!(
        projected_manifest.original_canonical_bytes,
        manifest_v1_bytes
    );
    assert_eq!(
        projected_manifest.original_schema_version,
        EXTENSION_REGISTRATION_MANIFEST_V1
    );
    assert_eq!(
        projected_manifest.projected_view["schema_version"],
        EXTENSION_REGISTRATION_MANIFEST_V2
    );
    assert_eq!(
        projected_manifest.projected_view["provenance_chain"],
        Value::Null
    );
    Ok(())
}
