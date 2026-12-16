//! Golden file conformance harness for incident replay bundles
//!
//! Prevents schema drift by freezing the exact structure of:
//! - Bundle JSON format (.fnbundle files)
//! - Counterfactual output JSON
//! - Replay result text output
//! - Unsupported receipt export diagnostics
//! - Error messages for corruption cases
//!
//! Addresses bd-1jybn: replace ad-hoc assertions with comprehensive
//! fixture validation that catches structural changes.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use frankenengine_node::tools::replay_bundle::{
    EventType, INCIDENT_EVIDENCE_SCHEMA, IncidentEvidenceEvent, IncidentEvidenceMetadata,
    IncidentEvidencePackage, IncidentSeverity, read_bundle_from_path_with_trusted_key,
};
use serde_json::json;

use crate::golden::assert_scrubbed_golden;

fn run_cli_in_workspace(workspace: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_franken-node"));
    // Use this fixture's profile and signing authority, even when the runner
    // has its own operator settings and forces colored diagnostics.
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"FRANKEN_NODE_") {
            command.env_remove(name);
        }
    }
    command
        .env("XDG_CONFIG_HOME", workspace.join("config"))
        .env("XDG_STATE_HOME", workspace.join("state"))
        .env("NO_COLOR", "1")
        .env("CLICOLOR", "0")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("FORCE_COLOR")
        .current_dir(workspace)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed running `{}`: {err}", args.join(" ")))
}

fn signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32])
}

fn incident_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("franken_node.toml"),
        "profile = \"balanced\"\n\n[security]\ndecision_receipt_signing_key_path = \"keys/receipt-signing.key\"\n",
    )
    .expect("write config with signing key");
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).expect("create key dir");
    let key = signing_key();
    fs::write(
        keys.join("receipt-signing.key"),
        hex::encode(key.to_bytes()),
    )
    .expect("write receipt signing key");
    fs::write(
        keys.join("anchor.pub"),
        hex::encode(key.verifying_key().to_bytes()),
    )
    .expect("write replay trust anchor");
    dir
}

fn replay_bundle_trusted_key_id() -> String {
    frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
        &signing_key().verifying_key(),
    )
    .to_string()
}

fn write_fixture_incident_evidence(path: &Path, incident_id: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-e2e".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "security".to_string(),
        detector: "incident-cli-e2e".to_string(),
        policy_version: "1.2.3".to_string(),
        initial_state_snapshot: json!({"epoch": 7_u64, "mode": "strict"}),
        events: vec![
            IncidentEvidenceEvent {
                event_id: "evt-001".to_string(),
                timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
                event_type: EventType::ExternalSignal,
                payload: json!({"signal":"anomaly","severity":"high"}),
                provenance_ref: "refs/logs/event-001.json".to_string(),
                parent_event_id: None,
                state_snapshot: Some(json!({"phase": "detected"})),
                policy_version: Some("1.2.3".to_string()),
            },
            IncidentEvidenceEvent {
                event_id: "evt-002".to_string(),
                timestamp: "2026-02-20T10:00:30.000200Z".to_string(),
                event_type: EventType::PolicyEval,
                payload: json!({"policy":"strict-security","triggered_by":"evt-001"}),
                provenance_ref: "refs/logs/event-002.json".to_string(),
                parent_event_id: Some("evt-001".to_string()),
                state_snapshot: Some(json!({"phase": "policy_evaluated"})),
                policy_version: Some("1.2.3".to_string()),
            },
            IncidentEvidenceEvent {
                event_id: "evt-003".to_string(),
                timestamp: "2026-02-20T10:01:00.000300Z".to_string(),
                event_type: EventType::OperatorAction,
                payload: json!({"action":"quarantine","target":"suspicious_process"}),
                provenance_ref: "refs/logs/event-003.json".to_string(),
                parent_event_id: Some("evt-002".to_string()),
                state_snapshot: Some(json!({"phase": "contained"})),
                policy_version: Some("1.2.3".to_string()),
            },
        ],
        evidence_refs: vec![
            "refs/logs/event-001.json".to_string(),
            "refs/logs/event-002.json".to_string(),
            "refs/logs/event-003.json".to_string(),
        ],
        metadata: IncidentEvidenceMetadata {
            title: "Golden incident evidence fixture".to_string(),
            affected_components: vec![
                "runtime".to_string(),
                "policy".to_string(),
                "fleet".to_string(),
            ],
            tags: vec![
                "automated".to_string(),
                "secure-evidence-pipeline".to_string(),
                "90-day-security-incident".to_string(),
            ],
        },
    };

    let json_str = serde_json::to_string_pretty(&package).expect("serialize evidence package");
    fs::write(path, json_str).expect("write evidence file");
}

fn generate_bundle(workspace: &Path, incident_id: &str) {
    let evidence_arg = format!("fixtures/incidents/{incident_id}/evidence.v1.json");
    write_fixture_incident_evidence(&workspace.join(&evidence_arg), incident_id);
    let output = run_cli_in_workspace(
        workspace,
        &[
            "incident",
            "bundle",
            "--id",
            incident_id,
            "--evidence-path",
            &evidence_arg,
            "--verify",
        ],
    );

    assert!(
        output.status.success(),
        "Bundle generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn golden_bundle_basic_structure_and_integrity() {
    let workspace = incident_workspace();
    generate_bundle(workspace.path(), "INC-GOLDEN-001");

    // Read and scrub the bundle JSON for golden comparison
    let bundle_path = workspace.path().join("INC-GOLDEN-001.fnbundle");
    let bundle_json = fs::read_to_string(&bundle_path).expect("read bundle file");

    assert_scrubbed_golden("incident/bundle_basic.fnbundle.json", &bundle_json);

    // Verify bundle structure via round-trip
    let trusted_key_id = replay_bundle_trusted_key_id();
    let bundle = read_bundle_from_path_with_trusted_key(&bundle_path, Some(&trusted_key_id))
        .expect("round-trip bundle read");

    // Verify critical invariants that should never change
    assert_eq!(bundle.incident_id, "INC-GOLDEN-001");
    assert_eq!(bundle.policy_version, "1.2.3");
    assert_eq!(bundle.timeline.len(), 3);
    assert!(bundle.signature.is_some());

    // Create golden for the parsed bundle structure
    let canonical_structure = serde_json::to_string_pretty(&bundle).expect("serialize bundle");
    assert_scrubbed_golden("incident/bundle_structure.json", &canonical_structure);
}

#[test]
fn golden_counterfactual_output_format() {
    let workspace = incident_workspace();
    generate_bundle(workspace.path(), "INC-CF-001");

    // The existing goldens capture clap's rejection of the positional syntax.
    let usage = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "INC-CF-001.fnbundle",
            "--counterfactual",
            "--strict",
        ],
    );

    assert_eq!(usage.status.code(), Some(2));
    let stdout_str = String::from_utf8_lossy(&usage.stdout);
    let stderr_str = String::from_utf8_lossy(&usage.stderr);
    assert_scrubbed_golden("incident/counterfactual_strict.stdout", &stdout_str);
    assert_scrubbed_golden("incident/counterfactual_strict.stderr", &stderr_str);

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "counterfactual",
            "--bundle",
            "INC-CF-001.fnbundle",
            "--trusted-public-key",
            "keys/anchor.pub",
            "--policy",
            "strict",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("counterfactual report");
    assert_eq!(
        report["schema_version"],
        "franken-node/incident-counterfactual-report/v2"
    );
    assert_eq!(report["incident_id"], "INC-CF-001");
    assert_eq!(report["policy"], "strict");
    assert_eq!(report["total_decisions"], 3);
    assert_eq!(report["changed_decisions"], 3);
}

#[test]
fn golden_replay_result_format() {
    let workspace = incident_workspace();
    generate_bundle(workspace.path(), "INC-REPLAY-001");

    let usage = run_cli_in_workspace(
        workspace.path(),
        &["incident", "replay", "INC-REPLAY-001.fnbundle"],
    );
    assert_eq!(usage.status.code(), Some(2));
    assert_scrubbed_golden(
        "incident/replay_result.txt",
        &String::from_utf8_lossy(&usage.stdout),
    );

    let replay_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "INC-REPLAY-001.fnbundle",
            "--trusted-public-key",
            "keys/anchor.pub",
        ],
    );
    assert!(
        replay_output.status.success(),
        "{}",
        String::from_utf8_lossy(&replay_output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&replay_output.stdout),
        "incident replay: incident_id=INC-REPLAY-001 kind=recorded_trace matched=true \
         timeline_events=3 (verified 3 recorded steps)\n"
    );
}

#[test]
fn golden_receipt_export_format() {
    let workspace = incident_workspace();

    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-RECEIPT-001/evidence.v1.json");
    write_fixture_incident_evidence(&evidence_path, "INC-RECEIPT-001");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let bundle_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-RECEIPT-001",
            "--evidence-path",
            &evidence_arg,
            "--export-receipt",
        ],
    );

    // This flag is unsupported. Reject it before publishing either artifact.
    assert_eq!(bundle_output.status.code(), Some(2));
    assert!(bundle_output.stdout.is_empty());
    let receipt_path = workspace.path().join("INC-RECEIPT-001.receipt.json");
    assert!(!receipt_path.exists());
    assert!(!workspace.path().join("INC-RECEIPT-001.fnbundle").exists());
    let stderr_str = String::from_utf8_lossy(&bundle_output.stderr);
    assert_scrubbed_golden("incident/receipt_export_stderr.txt", &stderr_str);
}

#[test]
fn golden_corrupt_bundle_error_messages() {
    let workspace = incident_workspace();

    // Create a corrupted bundle by writing invalid JSON
    let corrupt_bundle_path = workspace.path().join("CORRUPT.fnbundle");
    fs::write(
        &corrupt_bundle_path,
        "{\"invalid\": \"json\", \"missing\": }",
    )
    .expect("write corrupt bundle");

    let usage = run_cli_in_workspace(
        workspace.path(),
        &["incident", "replay", "CORRUPT.fnbundle"],
    );
    assert_eq!(usage.status.code(), Some(2));
    let error_text = String::from_utf8_lossy(&usage.stderr);
    assert_scrubbed_golden("incident/corrupt_error.txt", &error_text);

    // Reach the bundle parser with a valid invocation and an independent key.
    let corrupt = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "CORRUPT.fnbundle",
            "--trusted-public-key",
            "keys/anchor.pub",
            "--json",
        ],
    );
    assert_eq!(corrupt.status.code(), Some(1));
    let failure: serde_json::Value =
        serde_json::from_slice(&corrupt.stdout).expect("structured corrupt bundle error");
    assert_eq!(
        failure["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(failure["command"], "incident.replay");
    assert_eq!(failure["ok"], false);
    assert_eq!(
        failure["error"],
        "failed reading replay bundle CORRUPT.fnbundle: json serialization error: expected value at line 1 column 32"
    );
}

#[test]
fn conformance_round_trip_bundle_integrity() {
    // This test ensures that bundles can be written, read, and re-written
    // with perfect fidelity (no data loss or corruption)
    let workspace = incident_workspace();
    generate_bundle(workspace.path(), "INC-ROUND-001");

    let bundle_path = workspace.path().join("INC-ROUND-001.fnbundle");
    let trusted_key_id = replay_bundle_trusted_key_id();

    // Read bundle
    let bundle1 = read_bundle_from_path_with_trusted_key(&bundle_path, Some(&trusted_key_id))
        .expect("first read");

    // Re-serialize to temp file
    let temp_path = workspace.path().join("rewritten.fnbundle");
    let rewritten_json = serde_json::to_string_pretty(&bundle1).expect("serialize");
    fs::write(&temp_path, rewritten_json).expect("write rewritten");

    // Read again
    let bundle2 = read_bundle_from_path_with_trusted_key(&temp_path, Some(&trusted_key_id))
        .expect("second read");

    // Should be identical
    assert_eq!(bundle1.incident_id, bundle2.incident_id);
    assert_eq!(bundle1.timeline.len(), bundle2.timeline.len());
    assert_eq!(
        bundle1.initial_state_snapshot,
        bundle2.initial_state_snapshot
    );

    // Timeline order should be preserved exactly
    for (i, (event1, event2)) in bundle1
        .timeline
        .iter()
        .zip(bundle2.timeline.iter())
        .enumerate()
    {
        assert_eq!(
            event1.sequence_number, event2.sequence_number,
            "Event {} sequence mismatch",
            i
        );
        assert_eq!(
            event1.timestamp, event2.timestamp,
            "Event {} timestamp mismatch",
            i
        );
        assert_eq!(
            event1.event_type, event2.event_type,
            "Event {} type mismatch",
            i
        );
    }
}
