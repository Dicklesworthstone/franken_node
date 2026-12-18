#[cfg(all(feature = "engine", target_os = "linux"))]
#[path = "incident_support/engine_stop_replay.rs"]
mod engine_stop_replay;

#[path = "incident_support/runtime_origin_replay.rs"]
mod runtime_origin_replay;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use frankenengine_node::tools::replay_bundle::{
    EventType, INCIDENT_EVIDENCE_SCHEMA, IncidentEvidenceEvent, IncidentEvidenceMetadata,
    IncidentEvidencePackage, IncidentSeverity, ReplayBundle,
    read_bundle_from_path_with_trusted_key, sign_incident_evidence_package,
    validate_bundle_integrity,
};
use serde_json::json;

fn resolve_binary_path() -> PathBuf {
    // Cargo's compile-time path also identifies this exact build when RCH
    // relocates the target directory. Never pick an unrelated target/debug.
    PathBuf::from(env!("CARGO_BIN_EXE_franken-node"))
}

fn run_cli_in_workspace(workspace: &Path, args: &[&str]) -> Output {
    run_cli_in_workspace_with_state_home(workspace, args, None)
}

fn run_cli_in_workspace_with_state_home(
    workspace: &Path,
    args: &[&str],
    state_home: Option<&Path>,
) -> Output {
    let binary_path = resolve_binary_path();
    assert!(
        binary_path.is_file(),
        "franken-node binary not found at {}",
        binary_path.display()
    );
    let mut command = Command::new(&binary_path);
    command
        .current_dir(workspace)
        .args(args)
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH");
    if let Some(state_home) = state_home {
        command
            .env("XDG_STATE_HOME", state_home)
            .env("XDG_CONFIG_HOME", state_home.join("config"))
            .env_remove("FRANKEN_NODE_PROFILE");
    }
    command
        .output()
        .unwrap_or_else(|err| panic!("failed running `{}`: {err}", args.join(" ")))
}

/// Minimal config satisfying the fail-closed validation boundaries that
/// `Config::resolve` enforces on the incident paths: a parseable
/// `trust.registry_signing_key` (bd-2nptp; base64 of 32 deterministic 0x42
/// bytes) and explicit `security.authorized_api_keys` (bd-khzgd). A bare
/// `profile` line dies in config validation before the incident-evidence
/// errors these tests assert (bd-t4hzx). `[security]` stays LAST so
/// `configure_replay_bundle_signing_key` can append into it.
const FAIL_CLOSED_BASE_CONFIG: &str = "profile = \"balanced\"\n\
     \n\
     [trust]\n\
     registry_signing_key = \"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"\n\
     \n\
     [security]\n\
     authorized_api_keys = [\"fnode-e2e-incident-cli-key\"]\n";

fn config_only_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("franken_node.toml"),
        FAIL_CLOSED_BASE_CONFIG,
    )
    .expect("write config");
    dir
}

fn write_receipt_signing_key(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create key dir");
    }

    // Generate real ed25519 signing key for decision receipts
    // Note: Using fixed seed for test determinism, not cryptographically random
    let test_seed = [0x42_u8; 32]; // Deterministic test seed
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&test_seed);

    // Write hex-encoded seed bytes as expected by the signing key loader
    fs::write(path, hex::encode(signing_key.to_bytes())).expect("write receipt signing key");
}

fn write_replay_trust_anchor(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create key dir");
    }
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    fs::write(path, hex::encode(signing_key.verifying_key().to_bytes()))
        .expect("write replay trust anchor");
}

fn replay_bundle_trusted_key_id() -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
        &signing_key.verifying_key(),
    )
    .to_string()
}

fn configure_replay_bundle_signing_key(workspace: &Path) {
    fs::write(
        workspace.join("franken_node.toml"),
        format!(
            "{FAIL_CLOSED_BASE_CONFIG}decision_receipt_signing_key_path = \"keys/receipt-signing.key\"\n"
        ),
    )
    .expect("write config with signing key");
    write_receipt_signing_key(&workspace.join("keys/receipt-signing.key"));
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
                state_snapshot: None,
                policy_version: None,
            },
            IncidentEvidenceEvent {
                event_id: "evt-002".to_string(),
                timestamp: "2026-02-20T10:00:00.000200Z".to_string(),
                event_type: EventType::PolicyEval,
                payload: json!({"decision":"quarantine","confidence":91_u64}),
                provenance_ref: "refs/logs/event-002.json".to_string(),
                parent_event_id: Some("evt-001".to_string()),
                state_snapshot: None,
                policy_version: None,
            },
            IncidentEvidenceEvent {
                event_id: "evt-003".to_string(),
                timestamp: "2026-02-20T10:00:00.000300Z".to_string(),
                event_type: EventType::OperatorAction,
                payload: json!({"action":"seal","result":"accepted"}),
                provenance_ref: "refs/logs/event-003.json".to_string(),
                parent_event_id: Some("evt-002".to_string()),
                state_snapshot: None,
                policy_version: None,
            },
        ],
        evidence_refs: vec![
            "refs/logs/event-001.json".to_string(),
            "refs/logs/event-002.json".to_string(),
            "refs/logs/event-003.json".to_string(),
        ],
        metadata: IncidentEvidenceMetadata {
            title: "Fixture incident evidence".to_string(),
            affected_components: vec!["auth-svc".to_string()],
            tags: vec!["fixture".to_string(), "test".to_string()],
        },
    };
    fs::write(
        path,
        serde_json::to_string_pretty(&package).expect("serialize evidence package"),
    )
    .expect("write evidence package");
}

fn write_dense_fixture_incident_evidence(path: &Path, incident_id: &str, event_count: usize) {
    assert!(event_count > 0, "event_count must be non-zero");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }

    let mut events = Vec::with_capacity(event_count);
    let mut refs = Vec::with_capacity(event_count);
    for idx in 0..event_count {
        let event_id = format!("evt-{:03}", idx + 1);
        let reference = format!("refs/logs/{event_id}.json");
        let confidence = if idx.is_multiple_of(2) {
            50_u64
        } else {
            30_u64
        };
        let event_type = match idx % 3 {
            0 => EventType::ExternalSignal,
            1 => EventType::PolicyEval,
            _ => EventType::OperatorAction,
        };
        events.push(IncidentEvidenceEvent {
            event_id: event_id.clone(),
            timestamp: format!("2026-02-20T10:00:{idx:02}.000000Z"),
            event_type,
            payload: json!({
                "signal": format!("incident-step-{idx}"),
                "confidence": confidence,
                "degraded_mode": true,
                "mode": "degraded",
            }),
            provenance_ref: reference.clone(),
            parent_event_id: idx
                .checked_sub(1)
                .map(|parent| format!("evt-{:03}", parent + 1)),
            state_snapshot: None,
            policy_version: None,
        });
        refs.push(reference);
    }

    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-pipeline-e2e".to_string(),
        severity: IncidentSeverity::Critical,
        incident_type: "security".to_string(),
        detector: "incident-pipeline-e2e".to_string(),
        policy_version: "balanced".to_string(),
        initial_state_snapshot: json!({"epoch": 11_u64, "mode": "degraded"}),
        events,
        evidence_refs: refs,
        metadata: IncidentEvidenceMetadata {
            title: "Dense fixture incident evidence".to_string(),
            affected_components: vec!["auth-svc".to_string(), "edge-gateway".to_string()],
            tags: vec!["fixture".to_string(), "pipeline".to_string()],
        },
    };
    fs::write(
        path,
        serde_json::to_string_pretty(&package).expect("serialize evidence package"),
    )
    .expect("write evidence package");
}

fn replay_result_line(stderr: &str) -> &str {
    stderr
        .lines()
        .find(|line| line.starts_with("incident replay result: "))
        .unwrap_or_else(|| panic!("missing replay result line in stderr: {stderr}"))
}

fn parse_replay_result(stderr: &str) -> (bool, usize, String, String) {
    let line = replay_result_line(stderr);
    let payload = line
        .strip_prefix("incident replay result: ")
        .expect("replay result prefix");
    let mut matched = None;
    let mut event_count = None;
    let mut expected = None;
    let mut replayed = None;
    for part in payload.split_whitespace() {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key {
            "matched" => matched = Some(value == "true"),
            "event_count" => event_count = Some(value.parse::<usize>().expect("event_count")),
            "expected" => expected = Some(value.to_string()),
            "replayed" => replayed = Some(value.to_string()),
            _ => {}
        }
    }
    (
        matched.expect("matched"),
        event_count.expect("event_count"),
        expected.expect("expected"),
        replayed.expect("replayed"),
    )
}

fn replay_result_contract_json(stderr: &str) -> serde_json::Value {
    let (matched, event_count, expected, replayed) = parse_replay_result(stderr);
    json!({
        "schema_version": "franken-node/incident-replay-result-golden/v1",
        "matched": matched,
        "event_count": event_count,
        "expected_sequence_hash": expected,
        "replayed_sequence_hash": replayed,
    })
}

fn parse_counterfactual_output(stderr: &str) -> serde_json::Value {
    let line = stderr
        .lines()
        .find(|line| line.starts_with("counterfactual output: "))
        .unwrap_or_else(|| panic!("missing counterfactual output line in stderr: {stderr}"));
    let canonical = line
        .strip_prefix("counterfactual output: ")
        .expect("counterfactual prefix");
    serde_json::from_str(canonical).expect("parse counterfactual output json")
}

fn assert_incident_json_golden(name: &str, value: &serde_json::Value) {
    let golden_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/incident")
        .join(format!("{name}.golden"));
    let actual = serde_json::to_string_pretty(value).expect("serialize incident golden");

    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        if let Some(parent) = golden_path.parent() {
            fs::create_dir_all(parent).expect("create incident golden dir");
        }
        fs::write(&golden_path, format!("{actual}\n")).expect("write incident golden");
        eprintln!("[GOLDEN] Updated: {}", golden_path.display());
        return;
    }

    let expected = fs::read_to_string(&golden_path)
        .unwrap_or_else(|err| panic!("read golden {}: {err}", golden_path.display()));
    if expected.trim_end() != actual {
        let actual_path = golden_path.with_extension("actual");
        fs::write(&actual_path, format!("{actual}\n")).expect("write actual incident golden");
        panic!(
            "golden mismatch for {}; wrote actual to {}",
            golden_path.display(),
            actual_path.display()
        );
    }
}

fn incident_bundle_contract_json(bundle: &ReplayBundle) -> serde_json::Value {
    let signature = bundle.signature.as_ref().expect("signed replay bundle");
    json!({
        "schema_version": "franken-node/incident-replay-bundle-golden/v1",
        "bundle_id": bundle.bundle_id.to_string(),
        "incident_id": &bundle.incident_id,
        "created_at": &bundle.created_at,
        "policy_version": &bundle.policy_version,
        "initial_state_snapshot": &bundle.initial_state_snapshot,
        "manifest": &bundle.manifest,
        "integrity_hash": &bundle.integrity_hash,
        "signature": {
            "algorithm": &signature.algorithm,
            "public_key_hex": &signature.public_key_hex,
            "key_id": &signature.key_id,
            "key_source": &signature.key_source,
            "signing_identity": &signature.signing_identity,
            "trust_scope": &signature.trust_scope,
            "signed_payload_sha256": &signature.signed_payload_sha256,
            "signature_hex": &signature.signature_hex,
        },
        "timeline": bundle.timeline.iter().map(|event| {
            json!({
                "sequence_number": event.sequence_number,
                "timestamp": &event.timestamp,
                "event_type": &event.event_type,
                "payload": &event.payload,
                "causal_parent": event.causal_parent,
            })
        }).collect::<Vec<_>>(),
        "chunks": bundle.chunks.iter().map(|chunk| {
            json!({
                "bundle_id": chunk.bundle_id.to_string(),
                "chunk_index": chunk.chunk_index,
                "total_chunks": chunk.total_chunks,
                "event_count": chunk.event_count,
                "first_sequence_number": chunk.first_sequence_number,
                "last_sequence_number": chunk.last_sequence_number,
                "compressed_size_bytes": chunk.compressed_size_bytes,
                "chunk_hash": &chunk.chunk_hash,
                "event_sequence_numbers": chunk
                    .events
                    .iter()
                    .map(|event| event.sequence_number)
                    .collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

fn corrupt_bundle_integrity_hash(path: &Path) -> (String, String) {
    let contents = fs::read_to_string(path).expect("read bundle");
    let marker = "\"integrity_hash\":\"";
    let start = contents
        .find(marker)
        .map(|idx| idx + marker.len())
        .expect("integrity hash marker");
    let end = start
        + contents[start..]
            .find('"')
            .expect("integrity hash terminator");
    let original_hash = contents[start..end].to_string();

    let mut bytes = contents.into_bytes();
    bytes[start] = match bytes[start] {
        b'0' => b'1',
        b'1' => b'0',
        _ => b'0',
    };
    fs::write(path, &bytes).expect("write corrupted bundle");

    let updated = String::from_utf8(bytes).expect("utf8 bundle");
    let corrupted_hash = updated[start..end].to_string();
    (original_hash, corrupted_hash)
}

#[test]
fn incident_bundle_accepts_explicit_evidence_path_and_writes_bundle() {
    use ed25519_dalek::SigningKey;
    use frankenengine_node::security::decision_receipt::{SignedReceipt, verify_receipt};
    use sha2::{Digest, Sha256};

    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-E2E-001/evidence.v1.json");
    write_fixture_incident_evidence(&evidence_path, "INC-E2E-001");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-001",
            "--evidence-path",
            &evidence_arg,
            "--verify",
        ],
    );
    assert!(
        output.status.success(),
        "incident bundle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incident bundle written:"));
    assert!(stderr.contains("evidence="));

    let output_path = workspace.path().join("INC-E2E-001.fnbundle");
    assert!(output_path.is_file());

    let trusted_key_id = replay_bundle_trusted_key_id();
    let bundle = read_bundle_from_path_with_trusted_key(&output_path, Some(&trusted_key_id))
        .expect("read bundle");
    assert_eq!(bundle.incident_id, "INC-E2E-001");
    assert_eq!(
        bundle.initial_state_snapshot,
        json!({"epoch": 7_u64, "mode": "strict"})
    );
    assert_eq!(bundle.policy_version, "1.2.3");
    assert_eq!(bundle.timeline.len(), 3);
    let signature = bundle.signature.expect("signed replay bundle");
    assert_eq!(signature.algorithm, "ed25519");
    assert_eq!(signature.key_source, "config");
    assert_eq!(signature.signing_identity, "incident-control-plane");
    assert_eq!(signature.trust_scope, "incident_replay_bundle");

    let receipt_path = "receipts/incident.json";
    let json_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-001",
            "--evidence-path",
            &evidence_arg,
            "--verify",
            "--receipt-out",
            receipt_path,
            "--json",
        ],
    );
    assert!(
        json_output.status.success(),
        "incident bundle --json failed: {}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&json_output.stdout)
        .expect("incident bundle --json stdout must be JSON");
    assert_eq!(payload["schema_version"], "incident-bundle-cli-v1");
    assert_eq!(payload["command"], "incident.bundle");
    assert_eq!(payload["source_authenticated"], false);
    assert_eq!(payload["incident_id"], "INC-E2E-001");
    let saved = read_bundle_from_path_with_trusted_key(&output_path, Some(&trusted_key_id))
        .expect("verify the bundle written by the receipt-producing invocation");
    assert_eq!(payload["bundle_id"], saved.bundle_id.to_string());
    assert_eq!(payload["integrity_hash"], saved.integrity_hash);
    assert_eq!(payload["timeline_event_count"], saved.timeline.len());
    let [mut signed]: [SignedReceipt; 1] = serde_json::from_slice(
        &fs::read(workspace.path().join(receipt_path)).expect("read incident receipt"),
    )
    .expect("one signed receipt");
    let public = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    assert!(verify_receipt(&signed, &public).expect("signature and chain"));
    let wrong = SigningKey::from_bytes(&[0x43; 32]).verifying_key();
    assert!(!verify_receipt(&signed, &wrong).expect("untrusted key"));
    assert_eq!(signed.receipt.action_name, "incident_bundle");
    // Both signatures verify against the same key. The bundle format
    // length-prefixes the public key for its ID, decision receipt v1 does not.
    assert_eq!(signed.signer_key_id, "000568db3a601bdd");
    assert_eq!(trusted_key_id, "8cab4af922e0f48b");
    assert_eq!(
        saved.signature.expect("signed bundle").key_id,
        trusted_key_id
    );
    assert_eq!(
        signed.receipt.evidence_refs,
        [format!("replay-bundle:sha256:{}", saved.integrity_hash)]
    );
    let commitment = |mut value: serde_json::Value| {
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value).expect("canonical payload");
        let mut hash = Sha256::new();
        hash.update(b"decision_receipt_hash_v1:");
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
        hex::encode(hash.finalize())
    };
    assert_eq!(
        signed.receipt.input_hash,
        commitment(json!({
            "command": "incident.bundle",
            "incident_id": "INC-E2E-001",
            "evidence_path": evidence_arg,
            "verify": true,
        }))
    );
    assert_eq!(signed.receipt.output_hash, commitment(payload));
    signed.receipt.evidence_refs.clear();
    assert!(!verify_receipt(&signed, &public).expect("removed evidence"));
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("franken-node incident bundle:"),
        "--json must suppress the human progress banner: {json_stderr}"
    );
    assert!(
        !json_stderr.contains("bundle integrity:"),
        "--json must suppress the human integrity line: {json_stderr}"
    );
    assert!(
        !json_stderr.contains("incident bundle written:"),
        "--json must not dump the human write line: {json_stderr}"
    );
}

#[test]
fn receipt_collision_cannot_replace_the_evidence_or_previous_bundle() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence = workspace.path().join("evidence.json");
    write_fixture_incident_evidence(&evidence, "INC-E2E-001");
    let original = fs::read(&evidence).expect("read evidence");
    let bundle = workspace.path().join("INC-E2E-001.fnbundle");
    fs::write(&bundle, b"prior export").expect("prior export");
    for path in ["./INC-E2E-001.fnbundle", "evidence.json"] {
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "incident",
                "bundle",
                "--id",
                "INC-E2E-001",
                "--evidence-path",
                "evidence.json",
                "--receipt-summary-out",
                path,
                "--json",
            ],
        );
        assert!(!output.status.success());
        let failure: serde_json::Value = serde_json::from_slice(&output.stdout).expect("one error");
        assert_eq!(failure["command"], "incident.bundle");
        assert!(
            failure["error"]
                .as_str()
                .is_some_and(|text| text.contains("overlaps protected path"))
        );
        assert_eq!(fs::read(&evidence).expect("evidence intact"), original);
        assert_eq!(fs::read(&bundle).expect("bundle intact"), b"prior export");
    }
}

#[test]
fn incident_bundle_round_trips_evidence_refs_and_trust_artifacts() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-E2E-REFS-001/evidence.v1.json");
    write_fixture_incident_evidence(&evidence_path, "INC-E2E-REFS-001");

    let mut package: IncidentEvidencePackage =
        serde_json::from_str(&fs::read_to_string(&evidence_path).expect("read evidence package"))
            .expect("parse evidence package");
    package
        .evidence_refs
        .push("refs/trust/trust-card.json".to_string());
    fs::write(
        &evidence_path,
        serde_json::to_string_pretty(&package).expect("serialize evidence package"),
    )
    .expect("write evidence package");

    let evidence_arg = evidence_path.to_string_lossy().to_string();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-REFS-001",
            "--evidence-path",
            &evidence_arg,
            "--verify",
        ],
    );
    assert!(
        output.status.success(),
        "incident bundle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let trusted_key_id = replay_bundle_trusted_key_id();
    let bundle_path = workspace.path().join("INC-E2E-REFS-001.fnbundle");
    let bundle = read_bundle_from_path_with_trusted_key(&bundle_path, Some(&trusted_key_id))
        .expect("read bundle");
    assert_eq!(bundle.evidence_refs, package.evidence_refs);
    assert_eq!(
        bundle.trust_artifact_refs,
        vec!["refs/trust/trust-card.json".to_string()]
    );
    assert!(validate_bundle_integrity(&bundle).expect("validate bundle"));

    let wire = fs::read_to_string(&bundle_path).expect("read bundle json");
    let round_tripped: ReplayBundle = serde_json::from_str(&wire).expect("round-trip bundle json");
    assert_eq!(round_tripped.evidence_refs, package.evidence_refs);
    assert_eq!(
        round_tripped.trust_artifact_refs,
        bundle.trust_artifact_refs
    );
}

#[test]
fn incident_forensics_rejects_ambiguous_or_missing_authority_without_creating_evidence() {
    let workspace = config_only_workspace();
    let state = tempfile::tempdir().expect("empty private state");
    let nonce = "018f2c91-5eba-7a91-8150-f756af5ae782";
    let wrapped_nonce = format!(" {nonce} ");
    let cases = [
        vec!["incident", "capture", "--json"],
        vec!["incident", "capture", "--from-session", "", "--json"],
        vec![
            "incident",
            "capture",
            "--from-session",
            wrapped_nonce.as_str(),
            "--json",
        ],
        vec![
            "incident",
            "capture",
            "--from-session",
            nonce,
            "--from-run",
            "run-id",
            "--json",
        ],
        vec![
            "incident",
            "capture",
            "--from-session",
            nonce,
            "--severity",
            "critical",
            "--json",
        ],
        vec![
            "incident",
            "capture",
            "--from-run",
            "run-id",
            "--out",
            "forensics.json",
            "--json",
        ],
        vec![
            "incident",
            "capture",
            "--from-session",
            "../forged",
            "--out",
            "forensics.json",
            "--json",
        ],
        vec![
            "incident",
            "capture",
            "--from-session",
            nonce,
            "--out",
            "forensics.json",
            "--json",
        ],
    ];
    for arguments in cases {
        let output =
            run_cli_in_workspace_with_state_home(workspace.path(), &arguments, Some(state.path()));
        assert!(
            !output.status.success(),
            "{arguments:?} unexpectedly succeeded"
        );
        let error: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|failure| {
                panic!(
                    "{arguments:?}: {failure}; stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        assert_eq!(
            error["schema_version"],
            "franken-node/incident-error-cli/v1"
        );
        assert_eq!(error["command"], "incident.capture");
        assert_eq!(error["ok"], false);
        assert!(!workspace.path().join("forensics.json").exists());
        assert!(
            !workspace
                .path()
                .join(format!("INC-SESSION-{nonce}.fnforensics.json"))
                .exists()
        );
        assert!(
            !state.path().join("franken-node/runtime-evidence").exists(),
            "forensic inspection must not provision replacement authority"
        );
    }
}

#[test]
fn incident_bundle_json_fails_closed_when_id_missing() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["incident", "bundle", "--json"]);
    assert!(
        !output.status.success(),
        "incident bundle --json should fail when --id is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("incident bundle --json missing --id must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.bundle");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--id"),
        "missing --id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `incident bundle` requires --id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn incident_bundle_fails_closed_when_authoritative_evidence_is_missing() {
    let workspace = config_only_workspace();

    let output = run_cli_in_workspace(
        workspace.path(),
        &["incident", "bundle", "--id", "INC-E2E-MISSING-001"],
    );
    assert!(
        !output.status.success(),
        "incident bundle should fail when evidence is missing"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("failed reading authoritative incident evidence"));
    assert!(
        !workspace
            .path()
            .join("INC-E2E-MISSING-001.fnbundle")
            .exists()
    );

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-MISSING-001",
            "--json",
        ],
    );
    assert!(
        !json_output.status.success(),
        "incident bundle --json should fail when evidence is missing"
    );
    let payload: serde_json::Value = serde_json::from_slice(&json_output.stdout)
        .expect("incident bundle --json missing-evidence stdout must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.bundle");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("failed reading authoritative incident evidence"),
        "missing-evidence --json must name the evidence failure: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: failed reading authoritative incident evidence"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}

#[test]
fn incident_replay_json_fails_closed_when_bundle_missing() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["incident", "replay", "--json"]);
    assert!(
        !output.status.success(),
        "incident replay --json should fail when --bundle is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("incident replay --json missing --bundle must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.replay");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--bundle"),
        "missing --bundle --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `incident replay` requires --bundle"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn incident_list_keeps_escalated_bundles_visible_under_severity_filters() {
    use frankenengine_node::tools::replay_bundle::{
        RawEvent, ReplayBundleSigningMaterial, generate_replay_bundle, sign_replay_bundle,
        write_bundle_to_path_with_trusted_key,
    };

    let workspace = config_only_workspace();
    let state_home = tempfile::tempdir().expect("isolated incident listing state");
    configure_replay_bundle_signing_key(workspace.path());
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let cases = [
        (
            "INC-ESCALATED",
            "critical",
            vec![
                json!({"severity": "low"}),
                json!({"severity": "unknown"}),
                json!({"risk": " HIGH "}),
                json!({"risk_level": "Critical"}),
                json!({"severity": "low", "action": "recovered"}),
            ],
        ),
        (
            "INC-ALIASES",
            "critical",
            vec![json!({"severity": "invalid", "risk": "low", "risk_level": "critical"})],
        ),
        ("INC-HIGH", "high", vec![json!({"severity": "high"})]),
        (
            "INC-MEDIUM",
            "medium",
            vec![json!({"severity": "unknown", "risk": "medium"})],
        ),
        (
            "INC-LOW",
            "low",
            vec![json!({"severity": "low"}), json!({"risk_level": "unknown"})],
        ),
        (
            "INC-UNKNOWN",
            "unknown",
            vec![json!({"severity": 99, "risk": "unrecognized"})],
        ),
    ];
    for (id, _, payloads) in &cases {
        let mut events: Vec<_> = payloads
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                RawEvent::new(
                    format!("2026-02-20T10:00:00.{index:06}Z"),
                    EventType::ExternalSignal,
                    payload.clone(),
                )
            })
            .collect();
        events[0].state_snapshot = Some(json!({"epoch": 7}));
        events[0].policy_version = Some("1.0.0".to_string());
        let mut bundle = generate_replay_bundle(id, &events).expect("generate incident bundle");
        sign_replay_bundle(
            &mut bundle,
            &ReplayBundleSigningMaterial {
                signing_key: &key,
                key_source: "test",
                signing_identity: "incident-severity-regression",
            },
        )
        .expect("sign incident bundle");
        write_bundle_to_path_with_trusted_key(
            &bundle,
            &workspace.path().join(format!("{id}.fnbundle")),
            &replay_bundle_trusted_key_id(),
        )
        .expect("retain verified bundle");
    }
    let invoke = |args: &[&str]| {
        run_cli_in_workspace_with_state_home(workspace.path(), args, Some(state_home.path()))
    };
    let output = invoke(&["incident", "list", "--json"]);
    assert!(output.status.success(), "{output:?}");
    let all: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(all["count"], cases.len());
    for (id, severity, _) in &cases {
        let entry = all["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["incident_id"] == *id)
            .expect("signed bundle remains visible");
        assert_eq!(entry["status"], "verified");
        assert_eq!(entry["severity"], *severity, "{id}");
    }
    for severity in ["critical", "high", "medium", "low", "unknown"] {
        let output = invoke(&["incident", "list", "--severity", severity, "--json"]);
        assert!(output.status.success(), "{output:?}");
        let filtered: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let actual: std::collections::BTreeSet<_> = filtered["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["incident_id"].as_str().unwrap())
            .collect();
        let expected: std::collections::BTreeSet<_> = cases
            .iter()
            .filter(|(_, candidate, _)| *candidate == severity)
            .map(|(id, _, _)| *id)
            .collect();
        assert_eq!(actual, expected, "{severity}");
    }
    let output = invoke(&["incident", "list", "--severity", "Critical"]);
    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("INC-ESCALATED") && human.contains("INC-ALIASES"));
    assert!(!human.contains("INC-LOW"));
}

#[test]
fn incident_list_json_fails_closed_for_unknown_severity() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["incident", "list", "--severity", "apocalyptic", "--json"],
    );
    assert!(
        !output.status.success(),
        "incident list --json should fail for an unknown severity"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("incident list --json unknown-severity stdout must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.list");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid --severity `apocalyptic`"),
        "unknown-severity --json must name the invalid severity: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: invalid --severity"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn incident_counterfactual_json_fails_closed_when_policy_missing() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "counterfactual",
            "--bundle",
            "missing.fnbundle",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "incident counterfactual --json should fail when --policy is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).expect(
        "incident counterfactual --json missing --policy must be JSON, not a clap usage dump",
    );
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.counterfactual");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--policy"),
        "missing --policy --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `incident counterfactual` requires --policy"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn incident_counterfactual_json_fails_closed_when_bundle_flag_missing() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["incident", "counterfactual", "--json"]);
    assert!(
        !output.status.success(),
        "incident counterfactual --json should fail when --bundle is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).expect(
        "incident counterfactual --json missing --bundle must be JSON, not a clap usage dump",
    );
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.counterfactual");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--bundle"),
        "missing --bundle --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `incident counterfactual` requires --bundle"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

/// The production model re-decides the recorded effects of an authenticated
/// bundle, so without a trust anchor it must fail closed in the JSON error
/// contract before reading the bundle at all.
#[test]
fn incident_counterfactual_json_production_model_fails_closed_without_trust_anchor() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "counterfactual",
            "--bundle",
            "missing.fnbundle",
            "--policy",
            "strict",
            "--model",
            "production",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "incident counterfactual --json should fail for --model production"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("incident counterfactual --json production-model stdout must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.counterfactual");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("requires a trusted public key"),
        "production-model --json must name the missing trust anchor: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: incident replay requires a trusted public key"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn incident_bundle_receipt_export_fails_when_signing_key_missing() {
    let workspace = config_only_workspace();
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-E2E-NOSIGN-001/evidence.v1.json");
    write_dense_fixture_incident_evidence(&evidence_path, "INC-E2E-NOSIGN-001", 3);
    let evidence_arg = evidence_path.to_string_lossy().to_string();
    let receipt_out = workspace.path().join("receipts/bundle-receipt.json");

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-NOSIGN-001",
            "--evidence-path",
            &evidence_arg,
            "--receipt-out",
            receipt_out.to_str().expect("utf8 receipt path"),
        ],
    );
    assert!(
        !output.status.success(),
        "expected receipt export without a key to fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("receipt export requested but no signing key was configured"));
    assert!(stderr.contains(
        "fix_command=mkdir -p .franken-node/keys && openssl rand -hex 32 > .franken-node/keys/receipt-signing.key"
    ));
    assert!(
        !receipt_out.exists(),
        "receipt export should not be written on failure"
    );
    assert!(
        !workspace
            .path()
            .join("INC-E2E-NOSIGN-001.fnbundle")
            .exists(),
        "bundle should not be written when receipt export fails"
    );

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-NOSIGN-001",
            "--evidence-path",
            &evidence_arg,
            "--receipt-out",
            receipt_out.to_str().expect("utf8 receipt path"),
            "--json",
        ],
    );
    assert!(
        !json_output.status.success(),
        "incident bundle --json should fail when receipt export has no signing key"
    );
    let payload: serde_json::Value = serde_json::from_slice(&json_output.stdout)
        .expect("incident bundle --json missing-signing-key stdout must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(payload["command"], "incident.bundle");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("receipt export requested but no signing key was configured"),
        "missing-signing-key --json must name the key failure: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: receipt export requested but no signing key"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}

#[test]
fn incident_replay_seeks_beyond_the_audit_window_with_verified_effects() {
    use frankenengine_node::tools::replay_bundle::{
        RawEvent, ReplayBundleSigningMaterial, generate_replay_bundle, sign_replay_bundle,
        write_bundle_to_path_with_trusted_key,
    };
    use sha2::{Digest, Sha256};

    fn hash(bytes: &[u8]) -> String {
        let mut digest = Sha256::new();
        digest.update(b"storage_cas_content_hash_v1:");
        digest.update(u64::try_from(bytes.len()).unwrap().to_le_bytes());
        digest.update(bytes);
        format!("sha256:{}", hex::encode(digest.finalize()))
    }

    let workspace = config_only_workspace();
    let state = tempfile::tempdir().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    write_replay_trust_anchor(&workspace.path().join("publisher.pub"));
    // Three repeating payloads share result blobs. Every post-state remains
    // distinct, including the two adjacent steps after audit rollover.
    let mut events: Vec<_> = (0..4099)
        .map(|index| {
            RawEvent::new(
                format!("2026-02-20T10:00:00.{index:06}Z"),
                EventType::ExternalSignal,
                json!({"units": index % 3}),
            )
        })
        .collect();
    events[0].state_snapshot = Some(json!({"epoch": 7}));
    events[0].policy_version = Some("1.0.0".to_owned());
    let mut bundle = generate_replay_bundle("INC-CHAINED", &events).unwrap();
    sign_replay_bundle(
        &mut bundle,
        &ReplayBundleSigningMaterial {
            signing_key: &key,
            key_source: "test",
            signing_identity: "incident-seek",
        },
    )
    .unwrap();
    write_bundle_to_path_with_trusted_key(
        &bundle,
        &workspace.path().join("chained.fnbundle"),
        &replay_bundle_trusted_key_id(),
    )
    .unwrap();

    let seek = |seq: &str, inspect: bool| {
        let mut args = vec![
            "incident",
            "replay",
            "--bundle",
            "chained.fnbundle",
            "--trusted-public-key",
            "publisher.pub",
            "--step",
            seq,
            "--json",
        ];
        if inspect {
            args.push("--inspect-steps");
        }
        let output =
            run_cli_in_workspace_with_state_home(workspace.path(), &args, Some(state.path()));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), report)
    };
    let (ok, last) = seek("4098", true);
    assert!(ok, "{}", last["error"]);
    assert_eq!(
        last["authentication_scope"],
        "authenticated_recorded_incident"
    );
    assert_eq!(last["replay_result"]["matched"], true);
    assert_eq!(last["replay_result"]["event_count"], 4099);
    let view = &last["time_travel"];
    assert_eq!(view["total_steps"], 4099);
    assert_eq!(view["replay_verdict"], "identical");
    assert_eq!(view["cursor_seq"], 4098);
    assert_eq!(view["steps"].as_array().unwrap().len(), 256);
    let first = &view["steps"][0];
    let selected = &view["selected_step"];
    assert_eq!(selected["seq"], 4098);
    assert_eq!(first["pre_state_hashes"], json!([hash(br#"{"epoch":7}"#)]));
    assert_eq!(selected["result_hashes"], json!([hash(br#"{"units":0}"#)]));
    assert_eq!(selected["result_hashes"], first["result_hashes"]);
    assert_ne!(selected["post_state_hashes"], first["post_state_hashes"]);
    assert_ne!(selected["prefix_digest"], first["prefix_digest"]);

    let (ok, prior) = seek("4097", false);
    assert!(ok, "{}", prior["error"]);
    let preceding = &prior["time_travel"];
    assert_eq!(preceding["trace_digest"], view["trace_digest"]);
    assert_eq!(preceding["steps"].as_array().unwrap().len(), 1);
    assert_eq!(preceding["selected_step"]["seq"], 4097);
    assert_eq!(
        preceding["selected_step"]["result_hashes"],
        json!([hash(br#"{"units":2}"#)])
    );
    assert_eq!(
        preceding["selected_step"]["post_state_hashes"],
        selected["pre_state_hashes"]
    );
    let (ok, overflow) = seek("4099", false);
    assert!(!ok);
    assert!(
        overflow["error"]
            .as_str()
            .unwrap()
            .contains("ERR_REPLAY_STEP_OVERFLOW")
    );
    assert!(overflow.get("time_travel").is_none());
}

#[test]
fn incident_replay_counterfactual_pipeline_is_deterministic_and_fail_closed() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-E2E-PIPE-001/evidence.v1.json");
    write_dense_fixture_incident_evidence(&evidence_path, "INC-E2E-PIPE-001", 10);
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let bundle_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-PIPE-001",
            "--evidence-path",
            &evidence_arg,
            "--verify",
        ],
    );
    assert!(
        bundle_output.status.success(),
        "incident bundle failed: {}",
        String::from_utf8_lossy(&bundle_output.stderr)
    );
    let bundle_stderr = String::from_utf8_lossy(&bundle_output.stderr);
    assert!(bundle_stderr.contains("bundle integrity: valid"));
    assert!(bundle_stderr.contains("incident bundle written:"));

    let bundle_path = workspace.path().join("INC-E2E-PIPE-001.fnbundle");
    let trust_anchor_path = workspace.path().join("keys/replay-trust-anchor.pub");
    write_replay_trust_anchor(&trust_anchor_path);
    let trust_anchor_arg = trust_anchor_path.to_string_lossy().to_string();
    let trusted_key_id = replay_bundle_trusted_key_id();
    let bundle = read_bundle_from_path_with_trusted_key(&bundle_path, Some(&trusted_key_id))
        .expect("read bundle");
    assert_eq!(bundle.timeline.len(), 10);
    assert_eq!(
        bundle.initial_state_snapshot,
        json!({"epoch": 11_u64, "mode": "degraded"})
    );
    assert_incident_json_golden(
        "replay_bundle_contract",
        &incident_bundle_contract_json(&bundle),
    );

    let mut replay_hashes = Vec::new();
    let mut replay_contract = None;
    let replay_started = Instant::now();
    for _ in 0..3 {
        let replay_output = run_cli_in_workspace(
            workspace.path(),
            &[
                "incident",
                "replay",
                "--bundle",
                "INC-E2E-PIPE-001.fnbundle",
                "--trusted-public-key",
                &trust_anchor_arg,
            ],
        );
        assert!(
            replay_output.status.success(),
            "incident replay failed: {}",
            String::from_utf8_lossy(&replay_output.stderr)
        );
        let replay_stderr = String::from_utf8_lossy(&replay_output.stderr);
        if replay_contract.is_none() {
            replay_contract = Some(replay_result_contract_json(&replay_stderr));
        }
        let (matched, event_count, expected, replayed) = parse_replay_result(&replay_stderr);
        assert!(matched, "replay should match: {replay_stderr}");
        assert_eq!(event_count, 10);
        assert_eq!(expected, replayed);
        replay_hashes.push((expected, replayed));
    }
    assert!(
        replay_started.elapsed().as_secs_f64() < 5.0,
        "three sequential replays of a 10-event bundle should finish well under 5 seconds"
    );
    assert!(
        replay_hashes.windows(2).all(|pair| pair[0] == pair[1]),
        "replay hashes must be stable across repeated runs: {replay_hashes:?}"
    );
    assert_incident_json_golden(
        "replay_result_contract",
        replay_contract.as_ref().expect("replay contract"),
    );

    let replay_json = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "INC-E2E-PIPE-001.fnbundle",
            "--trusted-public-key",
            &trust_anchor_arg,
            "--json",
        ],
    );
    assert!(
        replay_json.status.success(),
        "incident replay --json failed: {}",
        String::from_utf8_lossy(&replay_json.stderr)
    );
    let replay_json_stdout = String::from_utf8_lossy(&replay_json.stdout);
    let replay_json_stderr = String::from_utf8_lossy(&replay_json.stderr);
    let replay_report: serde_json::Value = serde_json::from_str(replay_json_stdout.trim())
        .unwrap_or_else(|err| {
            panic!("incident replay --json must emit JSON on stdout ({err}):\n{replay_json_stdout}")
        });
    assert_eq!(
        replay_report["schema_version"],
        json!("incident-replay-cli-v1")
    );
    assert_eq!(replay_report["replay_result"]["matched"], json!(true));
    assert_eq!(replay_report["replay_kind"], "recorded_trace");
    assert!(replay_report["execution_result"].is_null());
    assert!(
        !replay_json_stderr.contains("franken-node incident replay:"),
        "incident replay --json must suppress the human progress banner: {replay_json_stderr}"
    );
    assert!(
        replay_json_stderr.contains("incident replay result:"),
        "incident replay --json must keep the machine-parseable result line on stderr: {replay_json_stderr}"
    );

    let missing_execution = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "INC-E2E-PIPE-001.fnbundle",
            "--trusted-public-key",
            &trust_anchor_arg,
            "--execute",
            "--json",
        ],
    );
    assert!(!missing_execution.status.success());
    let refusal: serde_json::Value =
        serde_json::from_slice(&missing_execution.stdout).expect("one structured refusal");
    assert_eq!(
        refusal["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert!(
        refusal["error"]
            .as_str()
            .expect("error")
            .contains("no captured native execution inputs"),
        "recorded trace verification must never stand in for executing a program: {refusal}"
    );

    let counterfactual_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "counterfactual",
            "--bundle",
            "INC-E2E-PIPE-001.fnbundle",
            "--trusted-public-key",
            &trust_anchor_arg,
            "--policy",
            "strict",
        ],
    );
    assert!(
        counterfactual_output.status.success(),
        "counterfactual failed: {}",
        String::from_utf8_lossy(&counterfactual_output.stderr)
    );
    let counterfactual_stderr = String::from_utf8_lossy(&counterfactual_output.stderr);
    assert!(counterfactual_stderr.contains("counterfactual summary:"));
    let counterfactual_json = parse_counterfactual_output(&counterfactual_stderr);
    assert_eq!(counterfactual_json["mode"], "single");
    assert_eq!(
        counterfactual_json["summary_statistics"]["total_decisions"],
        json!(10)
    );
    assert!(
        counterfactual_json["summary_statistics"]["changed_decisions"]
            .as_u64()
            .expect("changed decisions")
            > 0,
        "strict counterfactual should produce decision deltas: {counterfactual_json}"
    );
    assert_incident_json_golden("counterfactual_strict_contract", &counterfactual_json);

    let corrupted_path = workspace.path().join("INC-E2E-PIPE-001-corrupt.fnbundle");
    fs::copy(&bundle_path, &corrupted_path).expect("copy bundle for corruption");
    let (original_hash, corrupted_hash) = corrupt_bundle_integrity_hash(&corrupted_path);
    assert_ne!(
        original_hash, corrupted_hash,
        "single-byte corruption must change the hash"
    );

    let corrupted_bundle: ReplayBundle =
        serde_json::from_str(&fs::read_to_string(&corrupted_path).expect("corrupted bundle text"))
            .expect("parse corrupted bundle");
    assert!(
        !validate_bundle_integrity(&corrupted_bundle).expect("validate corrupted bundle"),
        "corrupted bundle should fail integrity validation"
    );

    let corrupted_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "INC-E2E-PIPE-001-corrupt.fnbundle",
            "--trusted-public-key",
            &trust_anchor_arg,
        ],
    );
    assert!(
        !corrupted_output.status.success(),
        "corrupted bundle replay should fail closed"
    );
    let corrupted_stderr = String::from_utf8_lossy(&corrupted_output.stderr);
    assert!(corrupted_stderr.contains("bundle integrity mismatch"));
}

#[test]
fn incident_counterfactual_json_promotes_signed_contracts() {
    use frankenengine_verifier_sdk::counterfactual::{
        CounterfactualIncidentError, CounterfactualIncidentTrust, CounterfactualPromotionError,
        verify_counterfactual_promotion,
    };
    use sha2::{Digest, Sha256};

    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-E2E-CF-PROMOTE-001/evidence.v1.json");
    write_dense_fixture_incident_evidence(&evidence_path, "INC-E2E-CF-PROMOTE-001", 6);
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let bundle_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-E2E-CF-PROMOTE-001",
            "--evidence-path",
            &evidence_arg,
            "--verify",
        ],
    );
    assert!(
        bundle_output.status.success(),
        "incident bundle failed: {}",
        String::from_utf8_lossy(&bundle_output.stderr)
    );

    let trust_anchor_path = workspace.path().join("keys/replay-trust-anchor.pub");
    write_replay_trust_anchor(&trust_anchor_path);
    let trust_anchor_arg = trust_anchor_path.to_string_lossy().to_string();
    // Retain the independently selected incident before receiving the report.
    // Its exporter and the promotion operator deliberately use different keys.
    let baseline_bytes = fs::read(workspace.path().join("INC-E2E-CF-PROMOTE-001.fnbundle"))
        .expect("read selected baseline");
    let baseline: serde_json::Value =
        serde_json::from_slice(&baseline_bytes).expect("parse selected baseline");
    let baseline_pin = baseline["integrity_hash"].as_str().expect("baseline pin");
    let exporter_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let operator = ed25519_dalek::SigningKey::from_bytes(&[0x67; 32]);
    let operator_key = operator.verifying_key();
    let promotion_key_path = workspace.path().join("keys/promotion-signing.key");
    fs::write(&promotion_key_path, hex::encode(operator.to_bytes()))
        .expect("write independent promotion operator key");
    let promotion_key_arg = promotion_key_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "counterfactual",
            "--bundle",
            "INC-E2E-CF-PROMOTE-001.fnbundle",
            "--trusted-public-key",
            &trust_anchor_arg,
            "--policy",
            "strict",
            "--json",
            "--promote",
            "--promotion-signing-key",
            &promotion_key_arg,
            "--operator-id",
            "incident-counterfactual-e2e",
        ],
    );
    assert!(
        output.status.success(),
        "counterfactual promotion failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("counterfactual summary:"),
        "counterfactual --json must suppress the human summary line: {stderr}"
    );
    assert!(
        !stderr.contains("counterfactual output:"),
        "counterfactual --json must not dump canonical JSON on stderr: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse structured counterfactual report");

    assert_eq!(
        report["schema_version"],
        json!("franken-node/incident-counterfactual-report/v2")
    );
    // bd-5r99w.4: the report must label which decision model produced the diff;
    // the CLI default is the sandboxed synthetic risk-score model.
    assert_eq!(report["executor"], json!("synthetic"));
    assert_eq!(report["incident_id"], json!("INC-E2E-CF-PROMOTE-001"));
    assert!(
        report["timestamp"]
            .as_str()
            .expect("timestamp")
            .contains('T')
    );
    assert!(
        report["evidence_refs"]
            .as_array()
            .expect("evidence refs")
            .len()
            >= 6
    );
    assert!(
        report["counterfactual_digest"]
            .as_str()
            .expect("counterfactual digest")
            .starts_with("sha256:")
    );

    let promotion_signature = &report["promotion_signature"];
    assert_eq!(
        promotion_signature["action_name"],
        json!("incident.counterfactual.promote")
    );
    assert_eq!(
        promotion_signature["actor_identity"],
        json!("incident-counterfactual-e2e")
    );
    assert_eq!(
        promotion_signature["input_hash"],
        report["counterfactual_digest"]
    );
    assert_eq!(
        promotion_signature["output_hash"],
        report["promotion_contract_digest"]
    );
    assert!(
        promotion_signature["signature"]
            .as_str()
            .expect("promotion signature")
            .len()
            > 40
    );

    let rollout = &report["promotion_contract"]["rollout"];
    assert!(
        rollout["expected_loss_delta"]
            .as_i64()
            .expect("expected loss delta")
            > 0
    );
    assert_eq!(
        rollout["signature"]["action_name"],
        json!("incident.counterfactual.rollout")
    );
    assert!(
        rollout["signature"]["signature"]
            .as_str()
            .expect("rollout signature")
            .len()
            > 40
    );

    let rollback = &report["promotion_contract"]["rollback"];
    assert_eq!(
        rollback["signature"]["action_name"],
        json!("incident.counterfactual.rollback")
    );
    assert!(
        rollback["signature"]["signature"]
            .as_str()
            .expect("rollback signature")
            .len()
            > 40
    );

    // Consume the exact bytes the real operator command emitted. No SDK-side
    // signature creation, report normalization or secret operator key is needed.
    let trust = CounterfactualIncidentTrust {
        expected_baseline_integrity_hash: baseline_pin,
        trusted_counterfactual_signer: &operator_key,
        trusted_bundle_signer: &exporter_key,
        trusted_run_signer: None,
        trusted_product_root: None,
    };
    let verified = verify_counterfactual_promotion(&baseline_bytes, &output.stdout, &trust)
        .expect("independent SDK accepts the real product's three signed contracts");
    assert_eq!(verified.baseline.integrity_hash, baseline_pin);
    assert_eq!(verified.baseline.incident_id, "INC-E2E-CF-PROMOTE-001");
    assert_eq!(verified.baseline.event_count, 6);
    assert_eq!(
        verified.baseline.signer_public_key_hex,
        hex::encode(exporter_key.as_bytes())
    );
    assert_eq!(
        verified.operator_public_key_hex,
        hex::encode(operator_key.as_bytes())
    );
    assert_ne!(
        verified.operator_public_key_hex,
        verified.baseline.signer_public_key_hex
    );
    assert_eq!(verified.operator_id, "incident-counterfactual-e2e");
    assert_eq!(
        (verified.executor, verified.mode, verified.result_count),
        ("synthetic", "single", 1)
    );
    assert_eq!(
        verified.report_sha256,
        hex::encode(Sha256::digest(&output.stdout))
    );
    assert_eq!(
        verified.counterfactual_digest,
        report["counterfactual_digest"].as_str().unwrap()
    );
    assert_eq!(
        verified.promotion_contract_digest,
        report["promotion_contract_digest"].as_str().unwrap()
    );
    assert_eq!(
        verified.expected_loss_delta,
        rollout["expected_loss_delta"].as_i64().unwrap()
    );
    assert!(verified.valid_until_epoch_ms > verified.valid_from_epoch_ms);
    assert!(verified.run_origin.is_none() && verified.runtime_origin.is_none());
    assert!(!verified.guest_execution_verified && !verified.rollout_authorized);

    // Possession of the bundle authority must not substitute for the operator.
    let wrong_operator = CounterfactualIncidentTrust {
        trusted_counterfactual_signer: &exporter_key,
        ..trust
    };
    assert_eq!(
        verify_counterfactual_promotion(&baseline_bytes, &output.stdout, &wrong_operator),
        Err(CounterfactualPromotionError::SignatureInvalid)
    );
    let foreign_pin = "00".repeat(32);
    let wrong_incident = CounterfactualIncidentTrust {
        expected_baseline_integrity_hash: &foreign_pin,
        ..trust
    };
    assert_eq!(
        verify_counterfactual_promotion(&baseline_bytes, &output.stdout, &wrong_incident),
        Err(CounterfactualPromotionError::Incident(
            CounterfactualIncidentError::ExpectedBaselineMismatch
        ))
    );

    // A synthetic assessment cannot be relabeled as the production model.
    let mut relabeled = report.clone();
    relabeled["executor"] = json!("production");
    assert!(matches!(
        verify_counterfactual_promotion(
            &baseline_bytes,
            &serde_json::to_vec(&relabeled).unwrap(),
            &trust
        ),
        Err(CounterfactualPromotionError::ContextMismatch { .. })
    ));
}

// Boundary testing for malformed evidence packages (bd-1wdtq)

#[test]
fn incident_bundle_rejects_empty_events_array() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-EMPTY-EVENTS/evidence.v1.json");

    // Write malformed evidence with empty events array
    write_malformed_evidence_empty_events(&evidence_path, "INC-EMPTY-EVENTS");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-EMPTY-EVENTS",
            "--evidence-path",
            &evidence_arg,
        ],
    );

    // Should fail closed with specific error
    assert!(
        !output.status.success(),
        "bundle creation should fail with empty events array"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed reading authoritative incident evidence"),
        "unexpected stderr: {stderr}"
    );
    // evidence_refs is validated before events; this fixture empties both, so
    // the refs refusal is the one that fires (both are fail-closed).
    assert!(
        stderr.contains("incident evidence evidence_refs must be non-empty")
            || stderr.contains("incident evidence events must be non-empty"),
        "unexpected stderr: {stderr}"
    );

    // Bundle file should not be created
    assert!(
        !workspace.path().join("INC-EMPTY-EVENTS.fnbundle").exists(),
        "no bundle file should be created on validation failure"
    );
}

#[test]
fn incident_bundle_rejects_mismatched_incident_id() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-MISMATCH/evidence.v1.json");

    // Write evidence with different incident_id than what CLI expects
    write_fixture_incident_evidence(&evidence_path, "INC-DIFFERENT-ID");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-MISMATCH", // CLI expects this ID
            "--evidence-path",
            &evidence_arg, // But evidence contains INC-DIFFERENT-ID
        ],
    );

    // Should fail closed with specific error
    assert!(
        !output.status.success(),
        "bundle creation should fail with mismatched incident ID"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incident evidence incident_id mismatch"));
    assert!(stderr.contains("expected `INC-MISMATCH`"));
    assert!(stderr.contains("found `INC-DIFFERENT-ID`"));

    // Bundle file should not be created
    assert!(
        !workspace.path().join("INC-MISMATCH.fnbundle").exists(),
        "no bundle file should be created on ID validation failure"
    );
}

#[test]
fn incident_bundle_rejects_duplicate_event_ids() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-DUP-EVENT/evidence.v1.json");

    // Write malformed evidence with duplicate event_id
    write_malformed_evidence_duplicate_event_id(&evidence_path, "INC-DUP-EVENT");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-DUP-EVENT",
            "--evidence-path",
            &evidence_arg,
        ],
    );

    // Should fail closed with specific error
    assert!(
        !output.status.success(),
        "bundle creation should fail with duplicate event IDs"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incident evidence contains duplicate event_id `evt-duplicate`"));

    // Bundle file should not be created
    assert!(
        !workspace.path().join("INC-DUP-EVENT.fnbundle").exists(),
        "no bundle file should be created on duplicate event validation failure"
    );
}

#[test]
fn incident_bundle_rejects_invalid_parent_event_references() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-INVALID-REF/evidence.v1.json");

    // Write malformed evidence with invalid parent_event_id reference
    write_malformed_evidence_invalid_parent_ref(&evidence_path, "INC-INVALID-REF");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-INVALID-REF",
            "--evidence-path",
            &evidence_arg,
        ],
    );

    // Should fail closed with specific error
    assert!(
        !output.status.success(),
        "bundle creation should fail with invalid parent event reference"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("references missing parent_event_id `evt-nonexistent`"));

    // Bundle file should not be created
    assert!(
        !workspace.path().join("INC-INVALID-REF.fnbundle").exists(),
        "no bundle file should be created on reference validation failure"
    );
}

#[test]
fn incident_bundle_rejects_invalid_provenance_refs() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let evidence_path = workspace
        .path()
        .join("fixtures/incidents/INC-BAD-PROV/evidence.v1.json");

    // Write malformed evidence with invalid/malicious provenance_ref
    write_malformed_evidence_invalid_provenance(&evidence_path, "INC-BAD-PROV");
    let evidence_arg = evidence_path.to_string_lossy().to_string();

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            "INC-BAD-PROV",
            "--evidence-path",
            &evidence_arg,
        ],
    );

    // Should fail closed with specific error
    assert!(
        !output.status.success(),
        "bundle creation should fail with invalid provenance reference"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(
        "incident evidence reference `../../../etc/passwd` must be relative to the incident root"
    ));

    // Bundle file should not be created
    assert!(
        !workspace.path().join("INC-BAD-PROV.fnbundle").exists(),
        "no bundle file should be created on provenance validation failure"
    );
}

// Helper functions for malformed evidence generation

fn boundary_metadata(tag: &str) -> IncidentEvidenceMetadata {
    IncidentEvidenceMetadata {
        title: "Boundary incident evidence".to_string(),
        affected_components: vec!["boundary-detector".to_string()],
        tags: vec![
            "automated".to_string(),
            "test-pipeline".to_string(),
            tag.to_string(),
        ],
    }
}

fn evidence_refs(refs: &[&str]) -> Vec<String> {
    refs.iter()
        .map(|reference| (*reference).to_string())
        .collect()
}

fn write_malformed_evidence_empty_events(path: &Path, incident_id: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-boundary".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "security".to_string(),
        detector: "boundary-test".to_string(),
        policy_version: "1.2.3".to_string(),
        initial_state_snapshot: json!({"epoch": 7_u64, "mode": "strict"}),
        events: vec![], // EMPTY EVENTS ARRAY
        evidence_refs: Vec::new(),
        metadata: boundary_metadata("empty-events"),
    };

    let json_str = serde_json::to_string_pretty(&package).expect("serialize empty events package");
    fs::write(path, json_str).expect("write malformed evidence file");
}

fn write_malformed_evidence_duplicate_event_id(path: &Path, incident_id: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-boundary".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "security".to_string(),
        detector: "boundary-test".to_string(),
        policy_version: "1.2.3".to_string(),
        initial_state_snapshot: json!({"epoch": 7_u64, "mode": "strict"}),
        events: vec![
            IncidentEvidenceEvent {
                event_id: "evt-duplicate".to_string(), // DUPLICATE ID
                timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
                event_type: EventType::ExternalSignal,
                payload: json!({"signal":"anomaly1","severity":"high"}),
                provenance_ref: "refs/logs/event-001.json".to_string(),
                parent_event_id: None,
                state_snapshot: None,
                policy_version: None,
            },
            IncidentEvidenceEvent {
                event_id: "evt-duplicate".to_string(), // SAME ID AGAIN
                timestamp: "2026-02-20T10:00:30.000200Z".to_string(),
                event_type: EventType::PolicyEval,
                payload: json!({"signal":"anomaly2","severity":"high"}),
                provenance_ref: "refs/logs/event-002.json".to_string(),
                parent_event_id: Some("evt-duplicate".to_string()),
                state_snapshot: None,
                policy_version: None,
            },
        ],
        evidence_refs: evidence_refs(&["refs/logs/event-001.json", "refs/logs/event-002.json"]),
        metadata: boundary_metadata("duplicate-event-id"),
    };

    let json_str = serde_json::to_string_pretty(&package).expect("serialize duplicate ID package");
    fs::write(path, json_str).expect("write malformed evidence file");
}

fn write_malformed_evidence_invalid_parent_ref(path: &Path, incident_id: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-boundary".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "security".to_string(),
        detector: "boundary-test".to_string(),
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
                state_snapshot: None,
                policy_version: None,
            },
            IncidentEvidenceEvent {
                event_id: "evt-002".to_string(),
                timestamp: "2026-02-20T10:00:30.000200Z".to_string(),
                event_type: EventType::PolicyEval,
                payload: json!({"policy":"strict-security"}),
                provenance_ref: "refs/logs/event-002.json".to_string(),
                parent_event_id: Some("evt-nonexistent".to_string()), // INVALID REFERENCE
                state_snapshot: None,
                policy_version: None,
            },
        ],
        evidence_refs: evidence_refs(&["refs/logs/event-001.json", "refs/logs/event-002.json"]),
        metadata: boundary_metadata("invalid-parent-ref"),
    };

    let json_str =
        serde_json::to_string_pretty(&package).expect("serialize invalid parent ref package");
    fs::write(path, json_str).expect("write malformed evidence file");
}

fn write_malformed_evidence_invalid_provenance(path: &Path, incident_id: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create evidence dir");
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: incident_id.to_string(),
        collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
        trace_id: "trace-incident-boundary".to_string(),
        severity: IncidentSeverity::High,
        incident_type: "security".to_string(),
        detector: "boundary-test".to_string(),
        policy_version: "1.2.3".to_string(),
        initial_state_snapshot: json!({"epoch": 7_u64, "mode": "strict"}),
        events: vec![IncidentEvidenceEvent {
            event_id: "evt-001".to_string(),
            timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
            event_type: EventType::ExternalSignal,
            payload: json!({"signal":"anomaly","severity":"high"}),
            provenance_ref: "../../../etc/passwd".to_string(), // PATH TRAVERSAL ATTACK
            parent_event_id: None,
            state_snapshot: None,
            policy_version: None,
        }],
        evidence_refs: evidence_refs(&["../../../etc/passwd"]),
        metadata: boundary_metadata("invalid-provenance"),
    };

    let json_str =
        serde_json::to_string_pretty(&package).expect("serialize invalid provenance package");
    fs::write(path, json_str).expect("write malformed evidence file");
}

#[test]
fn incident_store_authenticates_captures_and_rejects_signature_downgrade() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let incident_id = "INC-AUTHENTICATED-SOURCE";
    let evidence_path = workspace
        .path()
        .join(".franken-node/state/incidents/INC-AUTHENTICATED-SOURCE/evidence.v1.json");
    write_fixture_incident_evidence(&evidence_path, incident_id);
    let package: IncidentEvidencePackage =
        serde_json::from_slice(&fs::read(&evidence_path).expect("read evidence"))
            .expect("parse evidence");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    let signed =
        sign_incident_evidence_package(package, &signing_key).expect("sign captured source");
    let genuine = serde_json::to_value(&signed).expect("serialize captured source");
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&genuine).expect("encode capture"),
    )
    .expect("write signed capture");

    let bundle = || {
        run_cli_in_workspace(
            workspace.path(),
            &[
                "incident",
                "bundle",
                "--id",
                incident_id,
                "--verify",
                "--json",
            ],
        )
    };
    let valid = bundle();
    assert!(
        valid.status.success(),
        "signed source refused: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&valid.stdout).expect("bundle JSON");
    assert_eq!(report["source_authenticated"], true);
    let bundle_path = workspace.path().join(format!("{incident_id}.fnbundle"));
    let original_bundle = fs::read(&bundle_path).expect("read genuine bundle");

    let mut tampered = genuine.clone();
    tampered["events"][1]["payload"]["decision"] = json!("allow");
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&tampered).expect("encode tampered capture"),
    )
    .expect("write tampered capture");
    let refused = bundle();
    assert!(!refused.status.success(), "tampered capture was exported");
    assert_eq!(
        fs::read(&bundle_path).expect("read retained bundle"),
        original_bundle,
        "failed authentication must preserve the existing bundle"
    );

    let listing = run_cli_in_workspace(workspace.path(), &["incident", "list", "--json"]);
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let listing: serde_json::Value = serde_json::from_slice(&listing.stdout).expect("list JSON");
    let captured = listing["incidents"]
        .as_array()
        .expect("incidents")
        .iter()
        .find(|entry| entry["incident_id"] == incident_id && entry["source"] == "captured")
        .expect("invalid capture must remain visible");
    assert!(
        captured["status"]
            .as_str()
            .expect("capture status")
            .starts_with("invalid:"),
        "{captured}"
    );

    tampered
        .as_object_mut()
        .expect("capture object")
        .remove("source_signature");
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&tampered).expect("encode stripped capture"),
    )
    .expect("strip source signature");
    let evidence_arg = evidence_path.to_string_lossy().to_string();
    let downgrade = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            incident_id,
            "--evidence-path",
            &evidence_arg,
            "--verify",
            "--json",
        ],
    );
    assert!(
        !downgrade.status.success(),
        "explicit managed-store path must not downgrade a capture to unsigned input"
    );
    assert_eq!(
        fs::read(&bundle_path).expect("read retained genuine bundle"),
        original_bundle
    );
}

#[test]
fn incident_capture_source_authority_is_independent_of_export_key() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let incident_id = "INC-SOURCE-AUTHORITY";
    let evidence_path = workspace
        .path()
        .join(".franken-node/state/incidents/INC-SOURCE-AUTHORITY/evidence.v1.json");
    write_fixture_incident_evidence(&evidence_path, incident_id);
    let package: IncidentEvidencePackage =
        serde_json::from_slice(&fs::read(&evidence_path).expect("read evidence"))
            .expect("parse evidence");
    let source_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    let export_key = ed25519_dalek::SigningKey::from_bytes(&[0x24_u8; 32]);
    let export_key_path = workspace.path().join("keys/export-signing.key");
    fs::write(&export_key_path, hex::encode(export_key.to_bytes())).expect("write export key");
    let export_key_arg = export_key_path.to_string_lossy().to_string();
    let signed = sign_incident_evidence_package(package.clone(), &source_key)
        .expect("sign with configured source authority");
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&signed).expect("encode source"),
    )
    .expect("write source");

    let export = || {
        run_cli_in_workspace(
            workspace.path(),
            &[
                "incident",
                "bundle",
                "--id",
                incident_id,
                "--receipt-signing-key",
                &export_key_arg,
                "--verify",
                "--json",
            ],
        )
    };
    let valid = export();
    assert!(
        valid.status.success(),
        "an independent export signer must accept an authentic source: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&valid.stdout).expect("export JSON");
    assert_eq!(report["source_authenticated"], true);
    let bundle_path = workspace.path().join(format!("{incident_id}.fnbundle"));
    let export_key_id =
        frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &export_key.verifying_key(),
        )
        .to_string();
    read_bundle_from_path_with_trusted_key(&bundle_path, Some(&export_key_id))
        .expect("exported bundle must authenticate with the selected output key");
    let original_bundle = fs::read(&bundle_path).expect("read valid export");

    let foreign_source = sign_incident_evidence_package(package, &export_key)
        .expect("sign attacker source with output authority");
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&foreign_source).expect("encode foreign source"),
    )
    .expect("replace source authority");
    let refused = export();
    assert!(
        !refused.status.success(),
        "an export signing-key override must never replace the source trust anchor"
    );
    assert_eq!(
        fs::read(&bundle_path).expect("read retained valid export"),
        original_bundle
    );
}

#[test]
fn incident_coverage_refuses_empty_or_unreadable_populations() {
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let coverage = || {
        run_cli_in_workspace(
            workspace.path(),
            &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
        )
    };
    let empty = coverage();
    assert!(
        !empty.status.success(),
        "an empty population cannot establish full coverage"
    );
    let empty_report: serde_json::Value =
        serde_json::from_slice(&empty.stdout).expect("empty coverage JSON");
    assert!(empty_report["replay_coverage"].is_null());
    assert_eq!(empty_report["high_severity_events"], 0);

    let receipt_path = workspace
        .path()
        .join(".franken-node/state/execution-receipts/2026-10-07/corrupted.json");
    fs::create_dir_all(receipt_path.parent().expect("receipt directory"))
        .expect("create receipt directory");
    fs::write(&receipt_path, b"{ truncated").expect("write corrupt receipt");
    let unreadable = coverage();
    assert!(
        !unreadable.status.success(),
        "an unreadable receipt must not disappear from the coverage gate"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&unreadable.stdout).expect("unreadable coverage JSON");
    assert_eq!(report["unreadable_receipts"], 1);
    assert_eq!(report["population_authenticated"], false);
    assert!(
        !report["source_errors"]
            .as_array()
            .expect("source errors")
            .is_empty(),
        "{report}"
    );
}

#[test]
fn incident_coverage_preserves_distinct_zero_effect_security_decisions_without_run_files() {
    use frankenengine_node::observability::evidence_ledger::{DecisionKind, EvidenceEntry};
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    use frankenengine_node::runtime::effect_receipt::EffectReceiptChain;

    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    let store = DurableEvidenceLedger::open_default(workspace.path()).expect("open inventory");
    let genesis = EffectReceiptChain::new().head_hash();
    let nonempty_head = format!("sha256:{}", "ab".repeat(32));

    // Signed inventory contract fixtures, not native-execution proof. The
    // complete run files are deliberately unavailable: each authenticated
    // security decision must survive independently in the coverage population.
    // No new payload fields are required to interpret historical v1 decisions.
    for (receipt_id, chain_head, exit_code, denied, failure) in [
        ("zero-effect-completed", genesis.as_str(), 92, 0, None),
        (
            "zero-effect-failed",
            genesis.as_str(),
            1,
            0,
            Some("native capability denial before any host effect"),
        ),
        ("nonempty-effects", nonempty_head.as_str(), 1, 1, None),
    ] {
        let mut payload = json!({
            "runtime": "franken_engine",
            "exit_code": exit_code,
            "violation_count": 1,
            "host_effect_chain_head": chain_head,
            "host_effects_allowed": 0,
            "host_effects_denied": denied,
            "containment_verdict": if exit_code == 92 { Some("Sandbox") } else { None },
            "receipt_hash": format!("sha256:{receipt_id}"),
        });
        if let Some(failure) = failure {
            payload["execution_failure"] = json!(failure);
        }
        store
            .append_signed_chained(
                EvidenceEntry {
                    schema_version: "franken-node/run-decision-evidence/v1".to_string(),
                    entry_id: Some(receipt_id.to_string()),
                    decision_id: receipt_id.to_string(),
                    decision_kind: if exit_code == 92 {
                        DecisionKind::Escalate
                    } else {
                        DecisionKind::Deny
                    },
                    decision_time: "2026-10-07T00:00:00Z".to_string(),
                    timestamp_ms: 1_791_331_200_000,
                    trace_id: format!("trace-{receipt_id}"),
                    epoch_id: 0,
                    payload,
                    size_bytes: 0,
                    signature: String::new(),
                    prev_entry_hash: String::new(),
                },
                &signing_key,
            )
            .expect("retain signed security decision");
    }
    drop(store);

    let coverage = || {
        run_cli_in_workspace(
            workspace.path(),
            &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
        )
    };
    let expected_incidents = json!([
        "INC-RUN-9b784df9d916ac565d008f461ad138a6",
        "INC-RUN-abababababababab",
        "INC-RUN-fd7ec7dcb80fde64b48e34a1884babe2",
    ]);
    for corrupt_receipt_present in [false, true] {
        if corrupt_receipt_present {
            let receipt_dir = workspace
                .path()
                .join(".franken-node/state/execution-receipts/2026-10-07");
            fs::create_dir_all(&receipt_dir).expect("create receipt directory");
            fs::write(receipt_dir.join("zero-effect-failed.json"), b"{ truncated")
                .expect("retain unreadable failed-run receipt");
        }
        let result = coverage();
        assert!(
            !result.status.success(),
            "missing evidence cannot establish coverage"
        );
        let report: serde_json::Value =
            serde_json::from_slice(&result.stdout).expect("coverage JSON");
        assert_eq!(report["inventory_runs"], 3, "{report}");
        assert_eq!(report["high_severity_events"], 3, "{report}");
        assert_eq!(report["captured"], 0);
        assert_eq!(report["bundled"], 0);
        assert_eq!(report["replayable"], 0);
        assert_eq!(report["replay_coverage"], 0.0);
        assert_eq!(report["population_authenticated"], false);
        assert_eq!(report["uncaptured_incidents"], expected_incidents);
        assert_eq!(report["unreplayable_incidents"], expected_incidents);
        assert_eq!(
            report["unreadable_receipts"],
            usize::from(corrupt_receipt_present)
        );
        assert!(report["source_errors"].as_array().unwrap().len() >= 3);
    }
}

#[test]
fn incident_coverage_excludes_only_independently_authenticated_clean_external_runs() {
    use frankenengine_node::observability::evidence_ledger::{DecisionKind, EvidenceEntry};
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;

    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let receipt_id = "clean-node-run";
    let receipt_hash = "sha256:authenticated-external-receipt";
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
    let entry = EvidenceEntry {
        schema_version: "franken-node/run-decision-evidence/v1".to_string(),
        entry_id: Some(receipt_id.to_string()),
        decision_id: receipt_id.to_string(),
        decision_kind: DecisionKind::Admit,
        decision_time: "2026-10-07T00:00:00Z".to_string(),
        timestamp_ms: 1_791_331_200_000,
        trace_id: "trace-clean-external-coverage".to_string(),
        epoch_id: 0,
        payload: json!({
            "runtime": "node",
            "exit_code": 0,
            "violation_count": 0,
            "host_effects_denied": null,
            "containment_verdict": null,
            "receipt_hash": receipt_hash,
        }),
        size_bytes: 0,
        signature: String::new(),
        prev_entry_hash: String::new(),
    };
    DurableEvidenceLedger::open_default(workspace.path())
        .expect("open durable inventory")
        .append_signed_chained(entry, &signing_key)
        .expect("append authentic clean external decision");
    let receipt_dir = workspace
        .path()
        .join(".franken-node/state/execution-receipts/2026-10-07");
    fs::create_dir_all(&receipt_dir).expect("create receipt directory");
    fs::write(
        receipt_dir.join(format!("{receipt_id}.json")),
        serde_json::to_vec(&json!({
            "schema_version": "franken-node/run-execution-receipt/v1",
            "receipt_id": receipt_id,
            "receipt_hash": receipt_hash,
            "runtime_used": "node",
        }))
        .expect("encode external receipt selector"),
    )
    .expect("write discoverable external receipt");
    let coverage =
        || run_cli_in_workspace(workspace.path(), &["ops", "incident-coverage", "--json"]);
    let clean = coverage();
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let clean: serde_json::Value = serde_json::from_slice(&clean.stdout).expect("coverage JSON");
    assert_eq!(clean["population_authenticated"], true, "{clean}");
    assert_eq!(clean["excluded_non_native_receipts"], 1);
    assert_eq!(clean["authenticated_receipts"], 0);
    assert_eq!(clean["high_severity_events"], 0);

    fs::write(
        receipt_dir.join("forged-node-run.json"),
        serde_json::to_vec(&json!({
            "schema_version": "franken-node/run-execution-receipt/v1",
            "receipt_id": "forged-node-run",
            "receipt_hash": "sha256:untrusted",
            "runtime_used": "node",
        }))
        .expect("encode forged external receipt"),
    )
    .expect("write unsigned external claim");
    let forged = coverage();
    assert!(
        forged.status.success(),
        "ungated inspection should still return its report"
    );
    let forged: serde_json::Value =
        serde_json::from_slice(&forged.stdout).expect("forged coverage JSON");
    assert_eq!(forged["excluded_non_native_receipts"], 1);
    assert_eq!(forged["population_authenticated"], false, "{forged}");
    assert!(
        !forged["source_errors"]
            .as_array()
            .expect("source errors")
            .is_empty(),
        "an editable runtime label must not bypass source authentication"
    );
}

#[cfg(feature = "engine")]
fn native_replay_workspace(source: &str) -> (tempfile::TempDir, serde_json::Value) {
    native_replay_workspace_with_outcome(source, true)
}

#[cfg(feature = "engine")]
fn native_replay_workspace_with_outcome(
    source: &str,
    expect_success: bool,
) -> (tempfile::TempDir, serde_json::Value) {
    native_replay_workspace_with_arguments(source, "balanced", expect_success, false, &[])
}

#[cfg(feature = "engine")]
fn native_replay_workspace_with_arguments(
    source: &str,
    profile: &str,
    expect_success: bool,
    allow_process_shape: bool,
    app_args: &[&str],
) -> (tempfile::TempDir, serde_json::Value) {
    native_replay_workspace_with_arguments_in_state_home(
        source,
        profile,
        expect_success,
        allow_process_shape,
        app_args,
        None,
    )
}

#[cfg(feature = "engine")]
fn native_replay_workspace_with_arguments_in_state_home(
    source: &str,
    profile: &str,
    expect_success: bool,
    allow_process_shape: bool,
    app_args: &[&str],
    state_home: Option<&Path>,
) -> (tempfile::TempDir, serde_json::Value) {
    let workspace = tempfile::tempdir().expect("native replay workspace");
    fs::write(workspace.path().join("app.js"), source).expect("write actual guest program");
    fs::write(workspace.path().join("input.txt"), "ORIGINAL").expect("write live guest input");
    let initialized = run_cli_in_workspace_with_state_home(
        workspace.path(),
        &["init", "--profile", profile, "--out-dir", ".", "--json"],
        state_home,
    );
    assert!(
        initialized.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let mut command = Command::new(resolve_binary_path());
    command
        .current_dir(workspace.path())
        .args(["run", "app.js", "--capture-replay", "--json", "--"])
        .args(app_args)
        .env(
            "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE",
            if allow_process_shape { "true" } else { "false" },
        );
    if let Some(state_home) = state_home {
        command
            .env("XDG_STATE_HOME", state_home)
            .env("XDG_CONFIG_HOME", state_home.join("config"))
            .env_remove("FRANKEN_NODE_PROFILE")
            .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH");
    }
    let recorded = command
        .output()
        .expect("capture the native program's actual launch arguments");
    assert_eq!(
        recorded.status.success(),
        expect_success,
        "actual native capture returned the wrong guest outcome: stdout={} stderr={}",
        String::from_utf8_lossy(&recorded.stdout),
        String::from_utf8_lossy(&recorded.stderr)
    );
    if !expect_success {
        assert_eq!(recorded.status.code(), Some(1));
    }
    let report: serde_json::Value =
        serde_json::from_slice(&recorded.stdout).expect("single captured-run JSON document");
    assert_eq!(report["success"], expect_success);
    let capture = &report["dispatch"]["native_replay"];
    assert!(
        capture.is_object(),
        "certified capture must retain its inputs: {report}"
    );
    assert_eq!(
        report["receipt"]["native_replay_payload_sha256"], capture["payload_sha256"],
        "receipt must bind the exact captured execution"
    );
    (workspace, report)
}

#[cfg(feature = "engine")]
fn capture_native_run_bundle(workspace: &Path, receipt_id: &str) -> (String, serde_json::Value) {
    capture_native_run_bundle_with(workspace, receipt_id, |args| {
        run_cli_in_workspace(workspace, args)
    })
}

#[cfg(feature = "engine")]
fn capture_native_run_bundle_with(
    workspace: &Path,
    receipt_id: &str,
    mut invoke: impl FnMut(&[&str]) -> Output,
) -> (String, serde_json::Value) {
    let captured = invoke(&["incident", "capture", "--from-run", receipt_id, "--json"]);
    assert!(
        captured.status.success(),
        "authenticated run capture failed: {}",
        String::from_utf8_lossy(&captured.stderr)
    );
    let capture: serde_json::Value =
        serde_json::from_slice(&captured.stdout).expect("capture JSON");
    assert_eq!(capture["native_replay_available"], true);
    let incident_id = capture["incident_id"]
        .as_str()
        .expect("incident id")
        .to_string();
    let bundled = invoke(&[
        "incident",
        "bundle",
        "--id",
        &incident_id,
        "--verify",
        "--json",
    ]);
    assert!(
        bundled.status.success(),
        "signed bundle export failed: {}",
        String::from_utf8_lossy(&bundled.stderr)
    );
    let bundle_name = format!("{incident_id}.fnbundle");
    let bundle: serde_json::Value = serde_json::from_slice(
        &fs::read(workspace.join(&bundle_name)).expect("actual exported bundle"),
    )
    .expect("bundle JSON");
    (bundle_name, bundle)
}

#[cfg(feature = "engine")]
fn execute_native_replay(workspace: &Path, bundle_name: &str) -> Output {
    execute_native_replay_with(bundle_name, |args| run_cli_in_workspace(workspace, args))
}

#[cfg(feature = "engine")]
fn execute_native_replay_with(bundle_name: &str, invoke: impl FnOnce(&[&str]) -> Output) -> Output {
    invoke(&[
        "incident",
        "replay",
        "--bundle",
        bundle_name,
        "--execute",
        "--trusted-public-key",
        ".franken-node/keys/receipt-signing.pub",
        "--json",
    ])
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn native_incident_replay_deadline_refuses_a_verdict_and_does_not_repeat_effects() {
    let (workspace, run) = native_replay_workspace_with_arguments(
        "const {writeFileSync}=require('fs');\
         writeFileSync('original-effect.txt','original-only');\
         let total=0; for(let i=0;i<2500;i++){total+=i;}\
         console.log('replay-budget:'+total);\n",
        "legacy-risky",
        true,
        false,
        &[],
    );
    let (bundle_name, _) = capture_native_run_bundle(
        workspace.path(),
        run["receipt"]["receipt_id"]
            .as_str()
            .expect("native receipt"),
    );
    fs::rename(
        workspace.path().join("original-effect.txt"),
        workspace.path().join("preserved-original-effect.txt"),
    )
    .expect("retain the original effect outside its replayed path");

    let started = std::time::Instant::now();
    let timed_out = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--execute",
            "--timeout-ms",
            "1",
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ],
    );
    assert_eq!(
        timed_out.status.code(),
        Some(1),
        "deadline must be a contained failure: {timed_out:?}"
    );
    let refused: serde_json::Value =
        serde_json::from_slice(&timed_out.stdout).expect("one structured deadline refusal");
    assert_eq!(
        refused["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert_eq!(refused["command"], "incident.replay");
    assert_eq!(refused["ok"], false);
    assert!(
        refused["error"].as_str().unwrap().contains("timed out"),
        "{refused}"
    );
    assert!(refused.get("execution_result").is_none());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "timed replay must return after bounded cleanup"
    );
    assert!(
        !workspace.path().join("original-effect.txt").exists(),
        "a timed replay must not dispatch the captured write"
    );

    // The same authenticated capture still succeeds with the normal budget.
    // A timeout is not a new capture and cannot poison or certify the incident.
    let replay = execute_native_replay(workspace.path(), &bundle_name);
    assert!(replay.status.success(), "{replay:?}");
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("completed supervised replay");
    assert_eq!(replay["execution_result"]["matched"], true);
    assert_eq!(replay["execution_result"]["host_effects_match"], true);
    assert!(!workspace.path().join("original-effect.txt").exists());
    assert_eq!(
        fs::read(workspace.path().join("preserved-original-effect.txt")).unwrap(),
        b"original-only"
    );
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn native_replay_private_worker_rejects_unbound_or_incomplete_requests() {
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek as _, Write as _};

    let (_workspace, run) = native_replay_workspace("console.log('framed-replay');\n");
    let request_id = uuid::Uuid::now_v7().to_string();
    let request = serde_json::json!({
        "schema_version": "franken-node/native-replay-worker-request/v2",
        "request_id": request_id,
        "capture": run["dispatch"]["native_replay"],
        "operation": {"kind": "replay"},
    });
    // Construct the wire format independently of the private worker codec.
    let frame = |value: &serde_json::Value| {
        let body = serde_json::to_vec(value).unwrap();
        let mut bytes = b"FNRPLY2\0".to_vec();
        bytes.extend_from_slice(&(body.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&Sha256::digest(&body));
        bytes.extend_from_slice(&body);
        bytes
    };
    let valid = frame(&request);
    let mut digest_mismatch = valid.clone();
    digest_mismatch[16] ^= 1;
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut wrong_request = request.clone();
    wrong_request["request_id"] = serde_json::json!(uuid::Uuid::now_v7().to_string());
    let mut wrong_schema = request.clone();
    wrong_schema["schema_version"] = serde_json::json!("unrecognized-replay-worker");
    let mut unknown_field = request.clone();
    unknown_field["skip_verification"] = serde_json::json!(true);
    let mut unknown_operation = request.clone();
    unknown_operation["operation"] = serde_json::json!({"kind": "skip_baseline"});
    let parent_pid = std::process::id().to_string();
    for (bytes, expected) in [
        (valid[..20].to_vec(), "protocol header"),
        (digest_mismatch, "digest mismatch"),
        (trailing, "trailing bytes"),
        (frame(&wrong_request), "does not match its launch"),
        (frame(&wrong_schema), "does not match its launch"),
        (frame(&unknown_field), "invalid native replay protocol JSON"),
        (
            frame(&unknown_operation),
            "invalid native replay protocol JSON",
        ),
    ] {
        let mut input = tempfile::tempfile().expect("create private malformed request");
        input.write_all(&bytes).unwrap();
        input.rewind().unwrap();
        let output = Command::new(resolve_binary_path())
            .args([
                "__franken-native-replay-worker-v2",
                &request_id,
                &parent_pid,
            ])
            .stdin(std::process::Stdio::from(input))
            .output()
            .expect("launch the real private replay worker");
        assert!(!output.status.success(), "{expected}: {output:?}");
        assert!(
            output.stdout.is_empty(),
            "invalid request must not emit a verdict"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{expected}: {output:?}"
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_run_origin_survives_exporter_change_and_rejects_wrong_authority() {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle_with_run_key;

    let state_home = tempfile::tempdir().expect("external native evidence state");
    let (workspace, run) = native_replay_workspace_with_arguments_in_state_home(
        "const {readFileSync}=require('fs'); console.log(readFileSync('input.txt','utf8'));\n",
        "balanced",
        true,
        false,
        &[],
        Some(state_home.path()),
    );
    let receipt_id = run["receipt"]["receipt_id"]
        .as_str()
        .expect("native receipt");
    let (name, first) = capture_native_run_bundle_with(workspace.path(), receipt_id, |args| {
        run_cli_in_workspace_with_state_home(workspace.path(), args, Some(state_home.path()))
    });
    let original_record = first["initial_state_snapshot"]["run_origin"]["record_json"]
        .as_str()
        .expect("capture retains the original signed record")
        .to_string();
    let exporter = SigningKey::from_bytes(&[0x52; 32]);
    fs::write(
        workspace.path().join("exporter.key"),
        hex::encode(exporter.to_bytes()),
    )
    .unwrap();
    let export = run_cli_in_workspace_with_state_home(
        workspace.path(),
        &[
            "incident",
            "bundle",
            "--id",
            first["incident_id"].as_str().unwrap(),
            "--receipt-signing-key",
            "exporter.key",
            "--verify",
            "--json",
        ],
        Some(state_home.path()),
    );
    assert!(export.status.success(), "{export:?}");
    let exported: serde_json::Value = serde_json::from_slice(&export.stdout).unwrap();
    assert_eq!(exported["source_authenticated"], true);
    assert_eq!(exported["run_origin_authenticated"], true);
    let bytes = fs::read(workspace.path().join(&name)).unwrap();
    let bundle: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        bundle["initial_state_snapshot"]["run_origin"]["record_json"], original_record,
        "export must preserve the exact original record, including telemetry and extensions",
    );
    let run_public = fs::read_to_string(
        workspace
            .path()
            .join(".franken-node/keys/receipt-signing.pub"),
    )
    .unwrap();
    let mut run_key_bytes = [0_u8; 32];
    hex::decode_to_slice(run_public.trim(), &mut run_key_bytes).unwrap();
    let run_key = VerifyingKey::from_bytes(&run_key_bytes).unwrap();
    assert_ne!(run_key, exporter.verifying_key());
    let verified = verify_incident_bundle_with_run_key(&bytes, &exporter.verifying_key(), &run_key)
        .expect("independent SDK authenticates both actual producer signatures");
    assert_eq!(verified.run_origin.receipt_id, receipt_id);
    assert!(
        verify_incident_bundle_with_run_key(
            &bytes,
            &exporter.verifying_key(),
            &exporter.verifying_key()
        )
        .is_err(),
        "export authority cannot substitute for the original run authority",
    );

    // Replay from a separate operator project with only the public anchors and
    // bundle. None of the original receipt store, keys, source or inputs exist
    // here, and no signing capability is needed to authenticate the run.
    let operator = config_only_workspace();
    let operator_state = tempfile::tempdir().expect("independent replay state");
    fs::write(operator.path().join(&name), bytes).unwrap();
    fs::write(operator.path().join("run.pub"), run_public).unwrap();
    fs::write(
        operator.path().join("exporter.pub"),
        hex::encode(exporter.verifying_key().to_bytes()),
    )
    .unwrap();
    for (run_anchor, expected_success) in [("exporter.pub", false), ("run.pub", true)] {
        let replay = run_cli_in_workspace_with_state_home(
            operator.path(),
            &[
                "incident",
                "replay",
                "--bundle",
                &name,
                "--trusted-public-key",
                "exporter.pub",
                "--trusted-run-public-key",
                run_anchor,
                "--execute",
                "--json",
            ],
            Some(operator_state.path()),
        );
        assert_eq!(replay.status.success(), expected_success, "{replay:?}");
        let report: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        if expected_success {
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["run_origin"]["receipt_id"], receipt_id);
            assert_eq!(report["execution_result"]["matched"], true);
        } else {
            assert_eq!(report["ok"], false);
            assert!(report["error"].as_str().unwrap().contains("before replay"));
            assert!(report.get("execution_result").is_none());
        }
    }
}

#[cfg(all(feature = "engine", feature = "external-commands", target_os = "linux"))]
mod signed_process_capture {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use frankenengine_node::config::{
        ChildProcessExecutablePolicy, ChildProcessExecutionPolicy, ChildProcessResourceLimits,
        ChildProcessSpawnBackend, ChildProcessSpawnConfig, CliOverrides, Config, Profile,
    };
    use frankenengine_node::security::impossible_default::{CapabilityToken, ImpossibleCapability};
    use sha2::{Digest, Sha256};

    use super::*;

    const BWRAP: &str = "/usr/bin/bwrap";

    // Only the outer test namespace sees this key at the production trust-root
    // path. The real CLI still authenticates the signature, probes Bubblewrap,
    // and launches its own independently authenticated PID-2 session worker.
    // Nothing is installed into the host's /etc, and no test authority channel
    // or alternate process provider enters the product execution path.
    fn isolated_command(workspace: &Path, trust_directory: &Path, state_home: &Path) -> Command {
        let binary = resolve_binary_path()
            .canonicalize()
            .expect("canonical product executable exists before namespace setup");
        let mut command = Command::new(BWRAP);
        command
            .args([
                "--die-with-parent",
                "--unshare-user",
                "--uid",
                "0",
                "--gid",
                "0",
                "--ro-bind",
                "/",
                "/",
                // Keep the product's private control sockets writable without
                // exposing the host's temporary directory or trust-root path.
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/etc",
                "--bind",
            ])
            .arg(workspace)
            .arg(workspace)
            .arg("--bind")
            .arg(state_home)
            .arg(state_home)
            // Cargo/RCH may place this executable beneath /tmp. Keep its
            // exact authenticated identity visible after masking host /tmp.
            .arg("--ro-bind")
            .arg(&binary)
            .arg(&binary)
            .arg("--ro-bind")
            .arg(trust_directory)
            .arg("/etc/franken-node")
            .arg("--chdir")
            .arg(workspace)
            .arg("--")
            .env("XDG_STATE_HOME", state_home)
            .env("FRANKEN_ENGINE_TIMEOUT_SECS", "30");
        command
    }

    fn isolated_run(
        workspace: &Path,
        trust_directory: &Path,
        state_home: &Path,
        policy: &str,
    ) -> Output {
        isolated_command(workspace, trust_directory, state_home)
            .arg(
                resolve_binary_path()
                    .canonicalize()
                    .expect("canonical product executable"),
            )
            .args([
                "run",
                "app.js",
                "--policy",
                policy,
                "--runtime",
                "franken-engine",
                "--capture-replay",
                "--json",
            ])
            .output()
            .expect("launch real signed process capture in the private trust-root namespace")
    }

    fn signed_config(workspace: &Path, signing_key: &SigningKey) -> Config {
        let mut config = Config::resolve(
            Some(&workspace.join("franken_node.toml")),
            CliOverrides {
                profile: Some(Profile::Balanced),
            },
        )
        .expect("resolve the same configuration shape the CLI signs and admits")
        .config;
        // Replay capture defaults to immutable source execution. The token
        // binds the complete effective policy, so choose its source mode before
        // signing rather than relying on a later execution-time default.
        config.runtime.frozen_modules = Some(true);
        config
            .runtime
            .filesystem_write_roots
            .insert("process-output".to_string());
        let executable = Path::new("/usr/bin/touch")
            .canonicalize()
            .expect("canonical marker-writing executable");
        let now_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test clock")
                .as_millis(),
        )
        .expect("test clock fits milliseconds");
        config.security.child_process_spawn = Some(ChildProcessSpawnConfig {
            token: CapabilityToken {
                token_id: "native-incident-process-capture".to_string(),
                capability: ImpossibleCapability::ChildProcessSpawn,
                issuer: "isolated-incident-test-operator".to_string(),
                subject: String::new(),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 120_000,
                signature: String::new(),
                justification: "Exercise signed process capture through the actual worker"
                    .to_string(),
            },
            backend: ChildProcessSpawnBackend::Bubblewrap,
            binary_path: PathBuf::from(BWRAP),
            execution_policy: ChildProcessExecutionPolicy {
                allowed_executables: BTreeMap::from([(
                    "mark".to_string(),
                    ChildProcessExecutablePolicy {
                        sha256: hex::encode(Sha256::digest(
                            fs::read(&executable).expect("read exact marker executable bytes"),
                        )),
                        path: executable,
                        trusted_system: false,
                    },
                )]),
                jailed_cwd_root: workspace.to_path_buf(),
                allow_shell: false,
                shell_executable_alias: None,
                allowed_env_keys: BTreeSet::new(),
                fixed_env: BTreeMap::new(),
                limits: ChildProcessResourceLimits::default(),
            },
        });
        let subject = config
            .child_process_spawn_policy_subject()
            .expect("bind the complete resolved process policy");
        let token = &mut config.security.child_process_spawn.as_mut().unwrap().token;
        token.subject = subject;
        token.signature = hex::encode(signing_key.sign(token.content_hash().as_bytes()).to_bytes());
        config
    }

    #[test]
    fn signed_process_capture_replays_and_runs_counterfactuals_without_live_authority() {
        if !Path::new(BWRAP).is_file() {
            eprintln!("SKIP signed process capture: canonical /usr/bin/bwrap is unavailable");
            return;
        }
        let authority = tempfile::tempdir().expect("private process trust-root fixture");
        if fs::metadata(authority.path()).unwrap().uid() != 0 {
            eprintln!(
                "SKIP signed process capture: the isolated fixed trust-root fixture requires uid 0; product root-ownership checks remain enabled"
            );
            return;
        }
        let signing_key = SigningKey::from_bytes(&[0x69; 32]);
        let anchor = authority.path().join("process-spawn-trust-anchor.pub");
        fs::write(&anchor, hex::encode(signing_key.verifying_key().to_bytes())).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o444)).unwrap();
        let state_home = tempfile::tempdir().expect("private operator evidence state");

        // Test nested namespace support before invoking the feature. A failure
        // after this prerequisite succeeds is a regression, never a skip.
        let prerequisite_workspace = tempfile::tempdir().unwrap();
        let prerequisite = isolated_command(
            prerequisite_workspace.path(),
            authority.path(),
            state_home.path(),
        )
        .arg(BWRAP)
        .args([
            "--unshare-user",
            "--disable-userns",
            "--assert-userns-disabled",
            "--unshare-pid",
            "--unshare-cgroup",
            "--unshare-ipc",
            "--unshare-uts",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .expect("probe the actual nested namespace prerequisite");
        if !prerequisite.status.success() {
            eprintln!(
                "SKIP signed process capture: nested Bubblewrap namespaces are unavailable: {}",
                String::from_utf8_lossy(&prerequisite.stderr)
            );
            return;
        }

        for throws in [false, true] {
            let state_home = tempfile::tempdir().expect("independent captured runtime authority");
            let workspace = tempfile::tempdir().expect("process capture project");
            let root = workspace.path().canonicalize().unwrap();
            let initialized = run_cli_in_workspace(
                &root,
                &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
            );
            assert!(initialized.status.success(), "{initialized:?}");
            fs::write(root.join("process-before.txt"), "before-process").unwrap();
            fs::create_dir(root.join("process-output")).unwrap();
            fs::write(
                root.join("app.js"),
                format!(
                    "const fs = require('fs'); const cp = require('child_process'); console.log(fs.readFileSync('process-before.txt', 'utf8')); cp.execFileSync('mark', ['process-marker']); fs.writeFileSync('process-output/after.txt', 'after-process'); console.log('captured-process'); {}",
                    if throws { "throw 'captured-failure';" } else { "" },
                ),
            )
            .unwrap();
            let config = signed_config(&root, &signing_key);
            let mut invalid = config.clone();
            invalid
                .security
                .child_process_spawn
                .as_mut()
                .unwrap()
                .token
                .signature = "00".repeat(64);
            fs::write(root.join("franken_node.toml"), invalid.to_toml().unwrap()).unwrap();
            let rejected = isolated_run(&root, authority.path(), state_home.path(), "balanced");
            assert!(!rejected.status.success(), "invalid signature was admitted");
            let rejection = format!(
                "{} {}",
                String::from_utf8_lossy(&rejected.stdout),
                String::from_utf8_lossy(&rejected.stderr)
            );
            assert!(
                rejection.contains("ERR_IBD_INVALID_SIGNATURE"),
                "{rejection}"
            );
            assert!(!root.join("process-marker").exists());

            fs::write(root.join("franken_node.toml"), config.to_toml().unwrap()).unwrap();
            let legacy = isolated_run(&root, authority.path(), state_home.path(), "legacy-risky");
            assert!(
                !legacy.status.success(),
                "a changed effective runtime policy was admitted under the balanced token"
            );
            let legacy_error = format!(
                "{} {}",
                String::from_utf8_lossy(&legacy.stdout),
                String::from_utf8_lossy(&legacy.stderr)
            );
            assert!(
                legacy_error.contains("ERR_IBD_SUBJECT_MISMATCH"),
                "{legacy_error}"
            );
            assert!(!root.join("process-marker").exists());

            let captured = isolated_run(&root, authority.path(), state_home.path(), "balanced");
            assert_eq!(
                captured.status.code(),
                Some(if throws { 1 } else { 0 }),
                "{captured:?}"
            );
            let run: serde_json::Value = serde_json::from_slice(&captured.stdout)
                .expect("actual worker capture returns one JSON document");
            let capture = &run["dispatch"]["native_replay"];
            assert!(
                capture.is_object(),
                "worker refused or lost process capture: {run}"
            );
            assert_eq!(
                run["receipt"]["native_replay_payload_sha256"],
                capture["payload_sha256"]
            );
            assert_eq!(
                run["dispatch"]["captured_output"]["stdout"],
                "before-process\ncaptured-process\n"
            );
            assert!(
                root.join("process-marker").is_file(),
                "the admitted OS process must actually execute"
            );
            assert_eq!(
                fs::read(root.join("process-output/after.txt")).unwrap(),
                b"after-process"
            );
            let payload: serde_json::Value =
                serde_json::from_str(capture["payload_json"].as_str().unwrap()).unwrap();
            assert!(
                payload["process"]["preparation"]
                    .as_array()
                    .is_some_and(|entries| !entries.is_empty())
            );
            assert!(
                payload["process"]["journal"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["effect_family"] == "process_spawn")
            );
            assert_eq!(
                payload["process"]["journal"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|entry| entry["effect_family"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                ["host_io", "process_spawn", "host_io"],
                "the real run must retain interleaved filesystem/process order"
            );
            let terminal = if throws {
                "uncaught_exception"
            } else {
                "completed"
            };
            assert_eq!(payload["expected"]["terminal_state"], terminal);
            let receipt_id = run["receipt"]["receipt_id"].as_str().unwrap();
            let (bundle_name, bundle) = capture_native_run_bundle_with(&root, receipt_id, |args| {
                Command::new(resolve_binary_path())
                    .current_dir(&root)
                    .env("XDG_STATE_HOME", state_home.path())
                    .args(args)
                    .output()
                    .expect("capture and bundle using the run's independent operator evidence root")
            });
            assert_eq!(bundle["initial_state_snapshot"]["native_replay"], *capture);

            for name in [
                "app.js",
                "process-marker",
                "process-before.txt",
                "process-output",
            ] {
                fs::rename(root.join(name), root.join(format!("saved-{name}"))).unwrap();
            }
            let mut replay_config = config;
            replay_config.security.child_process_spawn = None;
            fs::write(
                root.join("franken_node.toml"),
                replay_config.to_toml().unwrap(),
            )
            .unwrap();
            // Replay runs outside the fixture namespace: neither the signed
            // process policy nor its private /etc trust anchor is available.
            let replayed = execute_native_replay_with(&bundle_name, |args| {
                Command::new(resolve_binary_path())
                    .current_dir(&root)
                    .env("XDG_STATE_HOME", state_home.path())
                    .args(args)
                    .output()
                    .expect("replay outside process authority with the original evidence identity")
            });
            assert!(replayed.status.success(), "{replayed:?}");
            let replayed: serde_json::Value = serde_json::from_slice(&replayed.stdout).unwrap();
            let execution = &replayed["execution_result"];
            assert_eq!(execution["matched"], true, "{replayed}");
            assert_eq!(execution["host_effects_match"], true);
            assert_eq!(execution["console_match"], true);
            assert_eq!(execution["replay_terminal_state"], terminal);
            assert!(
                !root.join("process-marker").exists(),
                "replay repeated the process effect"
            );
            assert!(
                !root.join("app.js").exists(),
                "replay recreated original source"
            );
            assert!(root.join("saved-process-marker").is_file());

            // Obtain the runtime anchor from the original operator authority,
            // then move that authority away. The bundle cannot nominate its own
            // trusted key, and counterfactual execution cannot recover live
            // process authorization or filesystem inputs from this workspace.
            let seed: [u8; 32] = fs::read(
                state_home
                    .path()
                    .join("franken-node/runtime-evidence/keys/product-root.key"),
            )
            .unwrap()
            .try_into()
            .unwrap();
            fs::write(
                root.join("counterfactual-runtime.pub"),
                hex::encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
            )
            .unwrap();
            fs::rename(
                state_home.path().join("franken-node"),
                state_home.path().join("saved-franken-node"),
            )
            .unwrap();
            let counterfactual = |denied: &str| {
                Command::new(resolve_binary_path())
                    .current_dir(&root)
                    .env("XDG_STATE_HOME", state_home.path())
                    .args([
                        "incident",
                        "counterfactual",
                        "--bundle",
                        &bundle_name,
                        "--model",
                        "native",
                        "--deny-capability",
                        denied,
                        "--trusted-public-key",
                        ".franken-node/keys/receipt-signing.pub",
                        "--trusted-run-public-key",
                        ".franken-node/keys/receipt-signing.pub",
                        "--trusted-runtime-public-key",
                        "counterfactual-runtime.pub",
                        "--timeout-ms",
                        "90000",
                        "--json",
                    ])
                    .output()
                    .expect("counterfactual outside the original process-authority namespace")
            };
            if throws {
                assert!(payload["expected"]["failure_context"].is_null());
                let refused = counterfactual("process_spawn");
                assert!(
                    !refused.status.success(),
                    "an uncertified original process failure cannot seed a branch: {refused:?}"
                );
            } else {
                for (denied, host_inputs, process_inputs, terminal) in [
                    ("network_egress", 2, 1, "completed"),
                    ("process_spawn", 1, 0, "engine_failure"),
                    ("fs_read", 0, 0, "engine_failure"),
                    ("fs_write", 1, 1, "engine_failure"),
                ] {
                    let output = counterfactual(denied);
                    assert!(output.status.success(), "{denied}: {output:?}");
                    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(
                        report["schema_version"],
                        "franken-node/incident-native-counterfactual/v4"
                    );
                    assert_eq!(report["run_origin_verified"], true);
                    assert_eq!(report["runtime_origin_verified"], true);
                    assert_eq!(report["promotion_available"], false);
                    let execution = &report["execution"];
                    assert_eq!(execution["baseline"]["matched"], true);
                    assert_eq!(execution["baseline"]["decisions_match"], true);
                    assert_eq!(execution["baseline"]["host_effects_match"], true);
                    assert_eq!(execution["terminal_state"], terminal);
                    assert_eq!(execution["captured_host_effects"], 2);
                    assert_eq!(execution["consumed_host_effects"], host_inputs);
                    assert_eq!(execution["unused_original_host_effects"], 2 - host_inputs);
                    assert_eq!(execution["replay_certified"], false);
                    assert_eq!(execution["policy_equivalence_certified"], false);
                    assert_eq!(
                        execution["denied_capabilities"],
                        serde_json::json!([denied])
                    );
                    let ordered = &execution["ordered_effects"];
                    assert_eq!(ordered["captured_effects"], 3);
                    assert_eq!(ordered["consumed_effects"], host_inputs + process_inputs);
                    assert_eq!(
                        ordered["unused_original_effects"],
                        3 - host_inputs - process_inputs
                    );
                    assert_eq!(ordered["captured_process_effects"], 1);
                    assert_eq!(ordered["consumed_process_effects"], process_inputs);
                    assert_eq!(
                        ordered["unused_original_process_effects"],
                        1 - process_inputs
                    );
                    let mut unsigned = report.clone();
                    let digest = unsigned
                        .as_object_mut()
                        .unwrap()
                        .remove("counterfactual_digest")
                        .unwrap();
                    let canonical =
                        frankenengine_node::tools::counterfactual_replay::to_canonical_json(
                            &unsigned,
                        )
                        .unwrap();
                    assert_eq!(
                        digest,
                        format!(
                            "sha256:{}",
                            hex::encode(Sha256::digest(
                                format!("incident-native-counterfactual/v4\n{canonical}")
                                    .as_bytes()
                            ))
                        )
                    );
                }
            }
            for name in ["app.js", "process-marker", "process-before.txt"] {
                assert!(
                    !root.join(name).exists(),
                    "counterfactual reopened or recreated {name}"
                );
                assert!(root.join(format!("saved-{name}")).is_file());
            }
            assert!(!root.join("process-output").exists());
            assert_eq!(
                fs::read(root.join("saved-process-output/after.txt")).unwrap(),
                b"after-process"
            );
            assert!(
                !state_home.path().join("franken-node").exists(),
                "counterfactual recovered live supervisor authority"
            );
        }
    }
}

#[cfg(feature = "engine")]
fn write_signed_native_candidate(
    workspace: &Path,
    bundle: &serde_json::Value,
    file_name: &str,
    payload_json: String,
) -> ed25519_dalek::VerifyingKey {
    use frankenengine_node::ops::native_replay::NativeReplayCapture;
    use frankenengine_node::tools::replay_bundle::{
        ReplayBundleSigningMaterial, generate_replay_bundle_from_evidence, sign_replay_bundle,
        to_canonical_json,
    };
    use sha2::{Digest, Sha256};

    let incident_id = bundle["incident_id"].as_str().expect("incident id");
    let source_path = workspace.join(format!(
        ".franken-node/state/incidents/{incident_id}/evidence.v1.json",
    ));
    let mut source: IncidentEvidencePackage = serde_json::from_slice(
        &fs::read(&source_path).expect("genuine source produced by authenticated capture"),
    )
    .expect("captured source");
    let mut capture: NativeReplayCapture =
        serde_json::from_value(source.initial_state_snapshot["native_replay"].clone())
            .expect("actual native capture");
    capture.validate().expect("actual native capture digest");
    capture.payload_sha256 = hex::encode(Sha256::digest(payload_json.as_bytes()));
    capture.payload_json = payload_json;
    capture.validate().expect("valid candidate envelope");
    source.initial_state_snapshot["native_replay"] =
        serde_json::to_value(capture).expect("candidate capture JSON");

    let mut seed = [0_u8; 32];
    hex::decode_to_slice(
        fs::read_to_string(workspace.join(".franken-node/keys/receipt-signing.key"))
            .expect("init signing key")
            .trim(),
        &mut seed,
    )
    .expect("decode init signing key");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut candidate = generate_replay_bundle_from_evidence(&source)
        .expect("derive real integrity and recorded sequence hashes");
    sign_replay_bundle(
        &mut candidate,
        &ReplayBundleSigningMaterial {
            signing_key: &signing_key,
            key_source: "configured",
            signing_identity: "adversarial-native-replay-test",
        },
    )
    .expect("authenticate the adversarial producer's claim");
    fs::write(
        workspace.join(file_name),
        to_canonical_json(&candidate).unwrap(),
    )
    .expect("write authenticated candidate");
    signing_key.verifying_key()
}

#[cfg(feature = "engine")]
fn write_authenticated_native_candidate(
    workspace: &Path,
    bundle: &serde_json::Value,
    file_name: &str,
    payload_json: String,
) {
    let verifying_key = write_signed_native_candidate(workspace, bundle, file_name, payload_json);
    frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle(
        &fs::read(workspace.join(file_name)).unwrap(),
        &verifying_key,
    )
    .expect("independent SDK accepts structure and signature before guest execution is tested");
}

#[cfg(feature = "engine")]
fn inspect_profile_swap(workspace: &Path, bundle: &str, profile: &str) -> serde_json::Value {
    let output = run_cli_in_workspace(
        workspace,
        &[
            "incident",
            "counterfactual",
            "--model",
            "production",
            "--policy",
            profile,
            "--bundle",
            bundle,
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["executor"], "production");
    assert_eq!(
        report["counterfactual"]["metadata"]["invocation_event_codes"][1],
        "HOST_POLICY_ASSUMED"
    );
    assert_eq!(report["changed_decisions"], 0, "{report}");
    assert_eq!(report["decision_deltas"], json!([]));
    let outcomes = &report["counterfactual"]["counterfactual_outcomes"];
    assert!(outcomes.as_array().unwrap().iter().any(|point| {
        point["rationale"]
            .as_str()
            .unwrap()
            .contains("determination=scope_assumed")
    }));
    report
}

#[cfg(feature = "engine")]
#[test]
fn capture_by_id_refuses_substitution_and_duplicate_receipt_fields() {
    let (workspace, report) = native_replay_workspace(
        "const fs = require('node:fs'); console.log(fs.readFileSync('input.txt', 'utf8'));",
    );
    let root = workspace.path();
    let id = report["receipt"]["receipt_id"].as_str().unwrap();
    let path = root.join(report["receipt_path"].as_str().unwrap());
    let receipt = fs::read_to_string(&path).unwrap();
    let wrong = "other-registered-receipt";
    fs::write(path.with_file_name(format!("{wrong}.json")), &receipt).unwrap();
    // The final ID is genuine and will survive a last-member-wins decoder.
    let ambiguous = receipt.replacen('{', r#"{"receipt_id":"foreign","#, 1);
    fs::write(root.join("duplicate.json"), ambiguous).unwrap();
    for (selector, why) in [
        (wrong, "identity differs"),
        ("duplicate.json", "not a run receipt"),
    ] {
        let output = run_cli_in_workspace(
            root,
            &["incident", "capture", "--from-run", selector, "--json"],
        );
        assert!(!output.status.success(), "{output:?}");
        let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(error["ok"], false);
        assert!(error["error"].as_str().unwrap().contains(why), "{error}");
        assert!(error.get("incident_id").is_none());
    }

    // A user file with the same basename cannot shadow a managed receipt.
    fs::write(root.join(id), b"unrelated user data").unwrap();
    let (_, bundle) = capture_native_run_bundle(root, id);
    assert_eq!(bundle["initial_state_snapshot"]["run_receipt_id"], id);
    assert_eq!(fs::read(root.join(id)).unwrap(), b"unrelated user data");
    assert_eq!(fs::read_to_string(path).unwrap(), receipt);
}

#[cfg(feature = "engine")]
#[test]
fn profile_swaps_keep_exact_output_and_refused_neighbor_even_after_guest_failure() {
    for profile in ["strict", "balanced"] {
        for (suffix, success, decisions) in [
            ("", true, json!(["allow"])),
            ("throw new Error('stop');", false, json!(["allow"])),
            (
                "fs.appendFileSync('neighbor.txt','y');",
                false,
                json!(["allow", "deny"]),
            ),
        ] {
            let workspace = tempfile::tempdir().unwrap();
            let root = workspace.path();
            let init = run_cli_in_workspace(
                root,
                &["init", "--profile", profile, "--out-dir", ".", "--json"],
            );
            assert!(init.status.success(), "{init:?}");
            fs::write(
                root.join("case.cjs"),
                format!("const fs=require('node:fs');fs.appendFileSync('result.txt','x');{suffix}"),
            )
            .unwrap();
            let run = run_cli_in_workspace(
                root,
                &[
                    "run",
                    "case.cjs",
                    "--capture-replay",
                    "--grant-output",
                    "result.txt",
                    "--json",
                ],
            );
            assert_eq!(run.status.success(), success, "{run:?}");
            let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
            let receipt = &report["receipt"];
            assert_eq!(
                receipt["filesystem_write_policy"]["files"],
                json!(["result.txt"])
            );
            assert!(
                receipt["host_policy"]["capabilities"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("fs_write"))
            );
            let (name, bundle) =
                capture_native_run_bundle(root, receipt["receipt_id"].as_str().unwrap());
            for alternate in ["balanced", "strict"] {
                let swap = inspect_profile_swap(root, &name, alternate);
                assert_eq!(swap["original_policy"], profile);
                for side in ["original_outcomes", "counterfactual_outcomes"] {
                    let observed: Vec<_> = swap["counterfactual"][side]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|point| point["decision"] != "no_effect")
                        .map(|point| point["decision"].clone())
                        .collect();
                    assert_eq!(json!(observed), decisions);
                }
            }
            let doctor = run_cli_in_workspace(root, &["doctor", "expected-loss-actions", "--json"]);
            assert!(doctor.status.success(), "{doctor:?}");
            let observation: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
            assert!(
                observation["workspace_telemetry"]["active_incidents"]
                    .as_array()
                    .unwrap()
                    .contains(&bundle["incident_id"])
            );
            assert_eq!(fs::read(root.join("result.txt")).unwrap(), b"x");
            assert!(!root.join("neighbor.txt").exists());
        }
    }
}

#[cfg(feature = "engine")]
#[test]
fn missing_execution_inputs_warn_about_prior_writes_without_repeating_them() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let init = run_cli_in_workspace(
        root,
        &["init", "--profile", "strict", "--out-dir", ".", "--json"],
    );
    assert!(init.status.success(), "{init:?}");
    fs::write(
        root.join("append.cjs"),
        "const fs=require('node:fs');fs.appendFileSync('result.txt','x');",
    )
    .unwrap();
    let run = run_cli_in_workspace(
        root,
        &[
            "run",
            "append.cjs",
            "--grant-output",
            "result.txt",
            "--json",
        ],
    );
    assert!(run.status.success(), "{run:?}");
    let run: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let id = run["receipt"]["receipt_id"].as_str().unwrap();
    let captured = run_cli_in_workspace(root, &["incident", "capture", "--from-run", id, "--json"]);
    assert!(captured.status.success(), "{captured:?}");
    let capture: serde_json::Value = serde_json::from_slice(&captured.stdout).unwrap();
    assert_eq!(capture["native_replay_available"], false);
    let incident = capture["incident_id"].as_str().unwrap();
    let exported = run_cli_in_workspace(
        root,
        &["incident", "bundle", "--id", incident, "--verify", "--json"],
    );
    assert!(exported.status.success(), "{exported:?}");
    let bundle = format!("{incident}.fnbundle");
    let mut args = vec![
        "incident",
        "replay",
        "--bundle",
        &bundle,
        "--trusted-public-key",
        ".franken-node/keys/receipt-signing.pub",
    ];
    let trace = run_cli_in_workspace(root, &args);
    assert!(trace.status.success(), "{trace:?}");
    args.push("--execute");
    let human = run_cli_in_workspace(root, &args);
    assert!(!human.status.success());
    args.push("--json");
    let json = run_cli_in_workspace(root, &args);
    assert!(!json.status.success());
    let error: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(error["ok"], false);
    let stderr = String::from_utf8_lossy(&human.stderr);
    for message in [stderr.as_ref(), error["error"].as_str().unwrap()] {
        assert!(
            message.contains("completed fs_write operations=1"),
            "{message}"
        );
        assert!(message.contains("read-only"), "{message}");
        assert!(message.contains("may duplicate effects"), "{message}");
        assert!(!message.contains("--capture-replay"), "{message}");
    }
    assert_eq!(fs::read(root.join("result.txt")).unwrap(), b"x");
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_preserves_explicit_environment_reads_and_private_receipts() {
    use frankenengine_node::security::lineage_tracker::secret_environment_label_set_commitment;

    let workspace = tempfile::tempdir().unwrap();
    fs::write(
        workspace.path().join("app.js"),
        "process.env.FNODE_CAPTURED_ENV;\n",
    )
    .unwrap();
    let initialized = run_cli_in_workspace(
        workspace.path(),
        &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
    );
    assert!(initialized.status.success(), "{initialized:?}");
    let config_path = workspace.path().join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    config
        .runtime
        .environment_allowlist
        .insert("FNODE_CAPTURED_ENV".into());
    fs::write(config_path, config.to_toml().unwrap()).unwrap();
    let mut commitments = std::collections::BTreeSet::new();
    for value in [None, Some(""), Some("PRIVATE-ENV-βeta")] {
        let mut command = Command::new(resolve_binary_path());
        command
            .current_dir(workspace.path())
            .args(["run", "app.js", "--capture-replay", "--json"])
            .env("FNODE_UNUSED_PRIVATE", "UNREAD-PRIVATE-SENTINEL");
        if let Some(value) = value {
            command.env("FNODE_CAPTURED_ENV", value);
        } else {
            command.env_remove("FNODE_CAPTURED_ENV");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let run: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let ledger = &run["dispatch"]["host_effect_ledger"];
        assert_eq!(ledger["effect_count"], 1, "{run}");
        let receipt = &ledger["entries"][0]["receipt"];
        assert_eq!(receipt["effect_kind"], "env_read");
        let expected_labels = secret_environment_label_set_commitment();
        assert_eq!(receipt["label_set_commitment"], expected_labels);
        commitments.insert(receipt["result_hash"].as_str().unwrap().to_owned());
        let rendered = serde_json::to_string(ledger).unwrap();
        assert!(!rendered.contains("FNODE_CAPTURED_ENV") && !rendered.contains("PRIVATE-ENV-βeta"));
        let capture = &run["dispatch"]["native_replay"];
        assert!(
            !capture["payload_json"]
                .as_str()
                .unwrap()
                .contains("UNREAD-PRIVATE-SENTINEL"),
        );
        let (bundle, _) = capture_native_run_bundle(
            workspace.path(),
            run["receipt"]["receipt_id"].as_str().unwrap(),
        );
        let names = &run["receipt"]["host_policy"]["environment_names_sha256"];
        assert_eq!(names.as_str().unwrap().len(), 64);
        for profile in ["balanced", "strict"] {
            let swap = inspect_profile_swap(workspace.path(), &bundle, profile);
            let rendered = swap.to_string();
            assert!(rendered.contains("environment_snapshot=true"));
            assert!(!rendered.contains("FNODE_CAPTURED_ENV"));
            assert!(!rendered.contains("PRIVATE-ENV-βeta"));
        }
        let replay = execute_native_replay_with(&bundle, |args| {
            Command::new(resolve_binary_path())
                .current_dir(workspace.path())
                .args(args)
                .env("FNODE_CAPTURED_ENV", "CHANGED-REPLAY-HOST")
                .output()
                .unwrap()
        });
        assert!(replay.status.success(), "{replay:?}");
        let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(replay["execution_result"]["matched"], true, "{replay}");
        assert_eq!(replay["execution_result"]["host_effects_match"], true);
        assert_eq!(replay["execution_result"]["execution_value_match"], true);
    }
    assert_eq!(
        commitments.len(),
        3,
        "absent, empty and present stay distinct",
    );
}

#[cfg(feature = "engine")]
#[test]
#[cfg(unix)]
fn native_incident_replay_restores_frozen_esm_after_the_original_project_is_moved() {
    for throws in [false, true] {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("original-project");
        let package = root.join("node_modules/replay-nested");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"replay-nested","version":"1.0.0","exports":{"import":"./index.cjs","require":"./index.cjs"}}"#,
        )
        .unwrap();
        fs::write(package.join("leaf.cjs"), "module.exports=40;").unwrap();
        fs::write(
            package.join("index.cjs"),
            "module.exports=require('./leaf.cjs')+2;",
        )
        .unwrap();
        fs::write(
            root.join("app.mjs"),
            format!(
                "import answer from 'replay-nested'; console.log(answer); process.env.FNODE_MODULE_CAPTURE; {}\n",
                if throws {
                    "throw 'CAPTURED_MODULE_EXCEPTION';"
                } else {
                    ""
                },
            ),
        )
        .unwrap();
        let initialized = run_cli_in_workspace(
            &root,
            &[
                "init",
                "--profile",
                "legacy-risky",
                "--out-dir",
                ".",
                "--json",
            ],
        );
        assert!(initialized.status.success(), "{initialized:?}");
        let config_path = root.join("franken_node.toml");
        let mut config: frankenengine_node::config::Config =
            toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        config
            .runtime
            .environment_allowlist
            .insert("FNODE_MODULE_CAPTURE".into());
        fs::write(config_path, config.to_toml().unwrap()).unwrap();
        let run = Command::new(resolve_binary_path())
            .current_dir(&root)
            .args([
                "run",
                "app.mjs",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ])
            .env("FNODE_MODULE_CAPTURE", "ORIGINAL-MODULE-ENVIRONMENT")
            .output()
            .unwrap();
        assert_eq!(run.status.success(), !throws, "{run:?}");
        let run: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(run["dispatch"]["captured_output"]["stdout"], "42\n");
        let receipt = run["receipt"]["receipt_id"].as_str().unwrap();
        let (name, bundle) = capture_native_run_bundle(&root, receipt);
        let capture = &bundle["initial_state_snapshot"]["native_replay"];
        assert_eq!(*capture, run["dispatch"]["native_replay"]);
        assert_eq!(
            capture["schema_version"],
            "franken-node/native-replay-capture/v3",
        );
        let raw = capture["payload_json"].as_str().unwrap();
        let payload: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(
            payload["host_effect_transcript"],
            json!([[{
                "kind":"env_read", "name":"FNODE_MODULE_CAPTURE"
            }, {"Ok":{"kind":"env_read", "value":"ORIGINAL-MODULE-ENVIRONMENT"}}]]),
        );
        let digest = payload["module_sources"]["capsule_digest"]
            .as_str()
            .unwrap();
        let wrong_digest = format!("sha256:{}", "0".repeat(64));
        let altered = raw.replacen(
            &format!("\"capsule_digest\":\"{digest}\""),
            &format!("\"capsule_digest\":\"{wrong_digest}\""),
            1,
        );
        assert_ne!(altered, raw);
        let verifying_key =
            write_signed_native_candidate(&root, &bundle, "wrong-capsule.fnbundle", altered);
        frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle(
            &fs::read(root.join(&name)).unwrap(),
            &verifying_key,
        )
        .expect("independent SDK accepts genuine frozen-ESM replay bundle");
        let sdk_err = frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle(
            &fs::read(root.join("wrong-capsule.fnbundle")).unwrap(),
            &verifying_key,
        )
        .expect_err("independent SDK also rejects altered source capsule digest");
        assert!(
            sdk_err
                .to_string()
                .contains("source capsule digest does not match captured bytes"),
            "{sdk_err:?}"
        );

        let replay_root = parent.path().join("replay-operator");
        fs::create_dir_all(replay_root.join(".franken-node/keys")).unwrap();
        fs::write(
            replay_root.join("franken_node.toml"),
            FAIL_CLOSED_BASE_CONFIG,
        )
        .unwrap();
        fs::copy(
            root.join(".franken-node/keys/receipt-signing.pub"),
            replay_root.join(".franken-node/keys/receipt-signing.pub"),
        )
        .unwrap();
        for file in [name.as_str(), "wrong-capsule.fnbundle"] {
            fs::copy(root.join(file), replay_root.join(file)).unwrap();
        }
        let saved = parent.path().join("saved-original-project");
        fs::rename(&root, &saved).unwrap();
        assert!(!root.exists(), "the entire original origin is unavailable");

        let replay = execute_native_replay_with(&name, |args| {
            Command::new(resolve_binary_path())
                .current_dir(&replay_root)
                .args(args)
                .env("FNODE_MODULE_CAPTURE", "CHANGED-REPLAY-ENVIRONMENT")
                .output()
                .unwrap()
        });
        assert!(replay.status.success(), "{replay:?}");
        let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        let result = &replay["execution_result"];
        assert_eq!(result["matched"], true, "{replay}");
        assert_eq!(result["module_load_disabled"], false);
        assert_eq!(result["console_match"], true);
        assert_eq!(result["host_effects_match"], true);
        assert_eq!(
            result["replay_terminal_state"],
            if throws {
                "uncaught_exception"
            } else {
                "completed"
            },
        );
        if throws {
            assert!(result["ir4_witness_match"].is_null());
            assert_eq!(result["exception_value_match"], true);
        } else {
            assert_eq!(result["ir4_witness_match"], true);
            assert_eq!(result["nondeterminism_trace_match"], true);
        }
        let rejected = execute_native_replay(&replay_root, "wrong-capsule.fnbundle");
        assert!(
            !rejected.status.success(),
            "authenticated wrong pin must not execute: {rejected:?}",
        );
        let rejection: serde_json::Value = serde_json::from_slice(&rejected.stdout)
            .expect("JSON replay refusal must remain machine-readable");
        assert_eq!(rejected.status.code(), Some(1));
        assert_eq!(
            rejection["schema_version"],
            "franken-node/incident-error-cli/v1"
        );
        assert_eq!(rejection["command"], "incident.replay");
        assert_eq!(rejection["ok"], false);
        assert!(
            rejection["error"]
                .as_str()
                .expect("typed capsule refusal diagnostic")
                .contains("invalid frozen replay module capsule"),
            "authenticated candidate must reach capsule validation: {rejection}",
        );
        // Keep the original stderr diagnostic contract for the human mode as
        // well; --json reports its structured refusal on stdout.
        let rejected_human = execute_native_replay_with("wrong-capsule.fnbundle", |args| {
            let human_args: Vec<_> = args
                .iter()
                .copied()
                .filter(|arg| *arg != "--json")
                .collect();
            run_cli_in_workspace(&replay_root, &human_args)
        });
        assert_eq!(rejected_human.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&rejected_human.stderr)
                .contains("invalid frozen replay module capsule"),
            "authenticated human-mode refusal must name capsule validation: {rejected_human:?}"
        );
        assert!(
            !replay_root.join("node_modules").exists(),
            "replay extracted the module capsule",
        );
        assert!(!root.exists(), "replay recreated the original source root");
        assert!(saved.join("app.mjs").is_file());
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_restores_process_arguments_for_completed_and_failed_runs() {
    for expect_success in [true, false] {
        let source = format!(
            "const {{ writeFileSync }} = require('fs');\n\
             console.log(process.argv.slice(2).join('|'));\n\
             console.log(process.argv[1].endsWith('app.js'));\n\
             console.log(process.platform);\nconsole.log(process.pid);\n\
             writeFileSync('output.txt', process.argv[2]);\n{}",
            if expect_success {
                ""
            } else {
                "throw process.argv[3];\n"
            }
        );
        let (workspace, run) = native_replay_workspace_with_arguments(
            &source,
            // This positive case writes output.txt. The operator must select
            // the existing write-capable profile; balanced stays read-only.
            "legacy-risky",
            expect_success,
            true,
            &["argument with spaces", "βeta"],
        );
        assert_eq!(
            run["dispatch"]["captured_output"]["stdout"],
            "argument with spaces|βeta\ntrue\nlinux\n1\n"
        );
        assert_eq!(run["receipt"]["process_shape_read_allowed"], true);
        assert_eq!(run["receipt"]["profile"], "legacy-risky");
        let receipt_id = run["receipt"]["receipt_id"].as_str().expect("receipt id");
        let (bundle_name, bundle) = capture_native_run_bundle(workspace.path(), receipt_id);
        assert_eq!(
            bundle["initial_state_snapshot"]["native_replay"],
            run["dispatch"]["native_replay"]
        );
        let payload: serde_json::Value = serde_json::from_str(
            bundle["initial_state_snapshot"]["native_replay"]["payload_json"]
                .as_str()
                .expect("signed capture payload"),
        )
        .expect("captured invocation inputs");
        assert_eq!(payload["ambient_authority"], "trusted_process_shape");
        assert!(payload["module_sources"].is_object());
        assert_eq!(payload["process_argv"][2], "argument with spaces");
        assert_eq!(payload["process_argv"][3], "βeta");
        let terminal_state = if expect_success {
            "completed"
        } else {
            "uncaught_exception"
        };
        assert_eq!(payload["expected"]["terminal_state"], terminal_state);
        for name in ["app.js", "input.txt", "output.txt"] {
            fs::rename(
                workspace.path().join(name),
                workspace.path().join(format!("saved-{name}")),
            )
            .expect("preserve original files away from their execution paths");
        }

        // This command's real process arguments differ from the original
        // program's, and the configured profile does not enable shape reads.
        // Replay must restore the authenticated grant and launch arguments.
        let replay = execute_native_replay(workspace.path(), &bundle_name);
        assert!(
            replay.status.success(),
            "captured process shape should replay: stdout={} stderr={}",
            String::from_utf8_lossy(&replay.stdout),
            String::from_utf8_lossy(&replay.stderr)
        );
        let replay: serde_json::Value =
            serde_json::from_slice(&replay.stdout).expect("native shape replay JSON");
        let execution = &replay["execution_result"];
        assert_eq!(execution["matched"], true, "{replay}");
        assert_eq!(execution["console_match"], true);
        assert_eq!(execution["host_effects_match"], true);
        assert_eq!(execution["module_load_disabled"], false);
        assert_eq!(execution["captured_terminal_state"], terminal_state);
        assert_eq!(execution["replay_terminal_state"], terminal_state);
        assert!(!workspace.path().join("output.txt").exists());
        assert_eq!(
            fs::read_to_string(workspace.path().join("saved-output.txt"))
                .expect("original effect remains intact"),
            "argument with spaces"
        );
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn configured_native_replay_retains_completion_and_failure_without_a_capture_flag() {
    for failing in [false, true] {
        let workspace = tempfile::tempdir().unwrap();
        let state_home = tempfile::tempdir().unwrap();
        let invoke = |args: &[&str]| {
            let mut command = Command::new(resolve_binary_path());
            command.current_dir(workspace.path()).args(args);
            for (name, _) in std::env::vars_os() {
                if name
                    .to_str()
                    .is_some_and(|name| name.starts_with("FRANKEN_NODE_"))
                {
                    command.env_remove(name);
                }
            }
            command
                .env("XDG_STATE_HOME", state_home.path())
                .env("XDG_CONFIG_HOME", state_home.path().join("config"))
                .output()
                .unwrap()
        };
        let initialized = invoke(&["init", "--profile", "balanced", "--out-dir", ".", "--json"]);
        assert!(
            initialized.status.success(),
            "{}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        let config_path = workspace.path().join("franken_node.toml");
        let mut config: frankenengine_node::config::Config =
            toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(config.runtime.capture_replay, None);
        config.runtime.capture_replay = Some(true);
        assert_eq!(config.runtime.frozen_modules, None);
        fs::write(&config_path, config.to_toml().unwrap()).unwrap();
        fs::write(
            workspace.path().join("lib.cjs"),
            "module.exports = value => 'configured:' + value;\n",
        )
        .unwrap();
        fs::write(workspace.path().join("input.txt"), "ORIGINAL").unwrap();
        let source = format!(
            "const {{readFileSync}} = require('fs');\n\
             const render = require('./lib.cjs');\n\
             console.log(render(readFileSync('input.txt', 'utf8')));\n{}",
            if failing {
                "throw new Error('configured replay failure');\n"
            } else {
                ""
            }
        );
        fs::write(workspace.path().join("app.cjs"), source).unwrap();

        // Neither capture nor frozen execution is selected on this command:
        // the configured opt-in must reach preflight and the actual worker.
        let recorded = invoke(&["run", "app.cjs", "--json"]);
        assert_eq!(
            recorded.status.code(),
            Some(if failing { 1 } else { 0 }),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&recorded.stdout),
            String::from_utf8_lossy(&recorded.stderr)
        );
        let run: serde_json::Value = serde_json::from_slice(&recorded.stdout).unwrap();
        assert_eq!(run["success"], !failing);
        assert_eq!(
            run["dispatch"]["captured_output"]["stdout"],
            "configured:ORIGINAL\n"
        );
        let capture = &run["dispatch"]["native_replay"];
        assert!(capture.is_object(), "{run}");
        assert_eq!(
            run["receipt"]["native_replay_payload_sha256"],
            capture["payload_sha256"]
        );
        let (bundle_name, bundle) = capture_native_run_bundle_with(
            workspace.path(),
            run["receipt"]["receipt_id"].as_str().unwrap(),
            &invoke,
        );
        assert_eq!(bundle["initial_state_snapshot"]["native_replay"], *capture);

        // Keep the originals but replace every live input. Offline replay
        // must use the configured capture's source closure and host outcomes.
        for name in ["app.cjs", "lib.cjs", "input.txt"] {
            fs::rename(
                workspace.path().join(name),
                workspace.path().join(format!("retained-{name}")),
            )
            .unwrap();
        }
        fs::write(
            workspace.path().join("app.cjs"),
            "throw new Error('LIVE_SOURCE_MUST_NOT_RUN');\n",
        )
        .unwrap();
        fs::write(
            workspace.path().join("lib.cjs"),
            "throw new Error('LIVE_MODULE_MUST_NOT_RUN');\n",
        )
        .unwrap();
        fs::write(
            workspace.path().join("input.txt"),
            "LIVE_INPUT_MUST_NOT_BE_READ",
        )
        .unwrap();
        let replay = execute_native_replay_with(&bundle_name, invoke);
        assert!(
            replay.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&replay.stdout),
            String::from_utf8_lossy(&replay.stderr)
        );
        let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(replay["execution_result"]["matched"], true, "{replay}");
        assert_eq!(replay["execution_result"]["console_match"], true);
        assert_eq!(replay["execution_result"]["host_effects_match"], true);
        assert_eq!(replay["execution_result"]["module_load_disabled"], false);
        assert_eq!(
            replay["execution_result"]["verification_scope"],
            if failing {
                "guest_failure_prefix"
            } else {
                "guest_execution"
            }
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_uses_captured_code_and_io_after_original_files_change() {
    let (workspace, run) = native_replay_workspace(
        "const { readFileSync } = require('fs');\nconsole.log('from-capture:' + readFileSync('input.txt', 'utf8'));\n",
    );
    assert_eq!(
        run["dispatch"]["captured_output"]["stdout"],
        "from-capture:ORIGINAL\n"
    );
    let receipt_id = run["receipt"]["receipt_id"].as_str().expect("receipt id");
    let (bundle_name, bundle) = capture_native_run_bundle(workspace.path(), receipt_id);
    assert_eq!(
        bundle["initial_state_snapshot"]["native_replay"], run["dispatch"]["native_replay"],
        "the signed bundle must carry the actual worker's captured bytes"
    );

    // Preserve the old files while making their original paths unavailable.
    fs::rename(
        workspace.path().join("app.js"),
        workspace.path().join("captured-app.js"),
    )
    .expect("retain original source under another name");
    fs::rename(
        workspace.path().join("input.txt"),
        workspace.path().join("captured-input.txt"),
    )
    .expect("retain original input under another name");
    for original_paths_replaced in [false, true] {
        if original_paths_replaced {
            fs::write(
                workspace.path().join("app.js"),
                "throw new Error('LIVE_SOURCE_MUST_NOT_RUN');",
            )
            .expect("write a different current program");
            fs::write(
                workspace.path().join("input.txt"),
                "LIVE_INPUT_MUST_NOT_BE_READ",
            )
            .expect("write different current input");
        }
        let replay = execute_native_replay(workspace.path(), &bundle_name);
        assert!(
            replay.status.success(),
            "captured execution must survive missing/changed originals: stdout={} stderr={}",
            String::from_utf8_lossy(&replay.stdout),
            String::from_utf8_lossy(&replay.stderr)
        );
        let replay: serde_json::Value =
            serde_json::from_slice(&replay.stdout).expect("replay JSON");
        assert_ne!(replay["replay_kind"], "recorded_trace");
        assert_eq!(replay["replay_result"]["matched"], true, "{replay}");
        for comparison in [
            "matched",
            "ir3_hash_match",
            "ir4_witness_match",
            "console_match",
            "host_effects_match",
            "nondeterminism_trace_match",
        ] {
            assert_eq!(
                replay["execution_result"][comparison], true,
                "{comparison}: {replay}"
            );
        }
        assert_eq!(
            replay["execution_result"]["verification_scope"],
            "guest_execution"
        );
        assert_eq!(replay["execution_result"]["module_load_disabled"], false);
        assert!(replay["execution_result"]["decisions_match"].is_boolean());
    }
    assert_eq!(
        fs::read_to_string(workspace.path().join("input.txt")).unwrap(),
        "LIVE_INPUT_MUST_NOT_BE_READ"
    );
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_exports_script_and_empty_file_goals_and_replays_offline() {
    let workspace = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        run_cli_in_workspace_with_state_home(workspace.path(), args, Some(state.path()))
    };
    let init = invoke(&["init", "--profile", "balanced", "--out-dir", ".", "--json"]);
    assert!(init.status.success(), "{init:?}");
    for (name, source, flag, expected) in [
        (
            "self.js",
            "console.log(this === globalThis);",
            "--script",
            "true\n",
        ),
        ("empty.js", "", "--script", ""),
        ("blank.mjs", "\r\n\t ", "--frozen-modules", ""),
        ("plain.cjs", "", "--frozen-modules", ""),
        ("hashbang.mjs", "#! franken-node", "--frozen-modules", ""),
        ("empty.ts", "", "--frozen-modules", ""),
        ("entry.mts", "#!ts\r\n ", "--frozen-modules", ""),
        (
            "types.cts",
            "export type T = number;",
            "--frozen-modules",
            "",
        ),
        (
            "interfaces.ts",
            "interface Value { ok: boolean }",
            "--frozen-modules",
            "",
        ),
    ] {
        let entry = workspace.path().join(name);
        fs::write(&entry, source).unwrap();
        let output = invoke(&["run", name, flag, "--capture-replay", "--json"]);
        assert!(output.status.success(), "{name}: {output:?}");
        let run: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(run["dispatch"]["captured_output"]["stdout"], expected);
        let receipt = run["receipt"]["receipt_id"].as_str().unwrap();
        fs::write(entry, "throw new Error('must not reopen the entry');").unwrap();
        let (bundle, _) = capture_native_run_bundle_with(workspace.path(), receipt, invoke);
        let replay = execute_native_replay_with(&bundle, |args| {
            let mut args = args.to_vec();
            args.extend([
                "--trusted-run-public-key",
                ".franken-node/keys/receipt-signing.pub",
            ]);
            invoke(&args)
        });
        assert!(replay.status.success(), "{name}: {replay:?}");
        let result: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(result["run_origin_verified"], true, "{name}");
        assert_eq!(result["run_origin"]["receipt_id"], receipt, "{name}");
        assert_eq!(result["execution_result"]["console_match"], true, "{name}");
        assert_eq!(
            result["execution_result"]["host_effects_match"], true,
            "{name}"
        );
        assert_eq!(result["execution_result"]["matched"], true, "{name}");
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_captures_pure_programs_without_inventing_host_effects() {
    let (workspace, run) = native_replay_workspace("console.log(6 * 7);\n");
    let receipt_id = run["receipt"]["receipt_id"].as_str().expect("receipt id");
    let (first_bundle_name, bundle) = capture_native_run_bundle(workspace.path(), receipt_id);
    assert_eq!(bundle["initial_state_snapshot"]["effect_count"], 0);
    let events = bundle["timeline"].as_array().expect("timeline");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "state_change");
    assert!(
        events[0]["payload"]
            .get("effect_receipt_chain_entry")
            .is_none()
    );
    assert_eq!(
        events[0]["payload"]["native_execution_completed"]["run_receipt_id"],
        receipt_id
    );
    let replay = execute_native_replay(workspace.path(), &first_bundle_name);
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("pure replay JSON");
    assert_eq!(replay["execution_result"]["matched"], true, "{replay}");

    fs::write(workspace.path().join("second.js"), "console.log(7 * 7);\n").expect("second program");
    let second = run_cli_in_workspace(
        workspace.path(),
        &["run", "second.js", "--capture-replay", "--json"],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("second run JSON");
    let (second_bundle_name, _) = capture_native_run_bundle(
        workspace.path(),
        second["receipt"]["receipt_id"]
            .as_str()
            .expect("second receipt id"),
    );
    assert_ne!(
        first_bundle_name, second_bundle_name,
        "empty host ledgers must not collapse distinct executions into one incident"
    );
    assert!(workspace.path().join(&first_bundle_name).is_file());

    fs::write(
        workspace.path().join("failure.js"),
        "throw new Error('pure failure');\n",
    )
    .expect("write zero-effect failed program");
    let failed = run_cli_in_workspace(
        workspace.path(),
        &["run", "failure.js", "--capture-replay", "--json"],
    );
    assert_eq!(failed.status.code(), Some(1));
    let failed: serde_json::Value =
        serde_json::from_slice(&failed.stdout).expect("failed run JSON");
    assert_eq!(failed["dispatch"]["host_effect_ledger"]["effect_count"], 0);
    assert!(failed["receipt"]["incident_capture"].is_null());
    let (failed_bundle_name, failed_bundle) = capture_native_run_bundle(
        workspace.path(),
        failed["receipt"]["receipt_id"]
            .as_str()
            .expect("failed receipt id"),
    );
    assert_ne!(failed_bundle_name, first_bundle_name);
    assert_ne!(failed_bundle_name, second_bundle_name);
    assert_eq!(failed_bundle["initial_state_snapshot"]["effect_count"], 0);
    assert_eq!(
        failed_bundle["timeline"][0]["payload"]["native_execution_failed"]["run_receipt_id"],
        failed["receipt"]["receipt_id"]
    );

    let coverage = run_cli_in_workspace(workspace.path(), &["ops", "incident-coverage", "--json"]);
    assert!(coverage.status.success());
    let coverage: serde_json::Value =
        serde_json::from_slice(&coverage.stdout).expect("pure-run coverage JSON");
    assert_eq!(coverage["population_authenticated"], true, "{coverage}");
    assert_eq!(coverage["authenticated_receipts"], 3);
    assert_eq!(coverage["inventory_runs"], 3);
    assert_eq!(coverage["high_severity_events"], 0);
    assert!(coverage["replay_coverage"].is_null());

    // An authenticated manual capture does not let a later edited selector
    // masquerade as the original pure failed run or disappear from coverage.
    let receipt_path = workspace.path().join(
        failed["receipt_path"]
            .as_str()
            .expect("failed receipt path"),
    );
    let mut altered_receipt = failed["receipt"].clone();
    altered_receipt["native_replay_payload_sha256"] = json!("00".repeat(32));
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&altered_receipt).unwrap(),
    )
    .expect("alter failed-run replay selector");
    let rejected = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "capture",
            "--from-run",
            failed["receipt"]["receipt_id"].as_str().unwrap(),
            "--json",
        ],
    );
    assert!(!rejected.status.success());
    let corrupted = run_cli_in_workspace(
        workspace.path(),
        &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
    );
    assert!(!corrupted.status.success());
    let corrupted: serde_json::Value =
        serde_json::from_slice(&corrupted.stdout).expect("corrupted pure-run coverage JSON");
    assert_eq!(corrupted["population_authenticated"], false, "{corrupted}");
    assert_eq!(corrupted["authenticated_receipts"], 2);
    assert_eq!(corrupted["high_severity_events"], 0);
    assert!(!corrupted["source_errors"].as_array().unwrap().is_empty());
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_capture_and_coverage_survive_clean_session_compaction() {
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;

    let state_home = tempfile::tempdir().expect("isolated runtime evidence state");
    let (workspace, run) = native_replay_workspace_with_arguments_in_state_home(
        "console.log(6 * 7);\n",
        "balanced",
        true,
        false,
        &[],
        Some(state_home.path()),
    );
    let receipt_id = run["receipt"]["receipt_id"]
        .as_str()
        .expect("native receipt id");
    let capture_path = PathBuf::from(
        run["dispatch"]["runtime_evidence_identity_capture_path"]
            .as_str()
            .expect("original protected runtime identity"),
    );
    assert!(capture_path.is_file());
    let original_capture: serde_json::Value =
        serde_json::from_slice(&fs::read(&capture_path).unwrap()).unwrap();
    let session_nonce = original_capture["session_nonce"]
        .as_str()
        .expect("original signed session nonce");
    let inventory_root = capture_path
        .parent()
        .and_then(Path::parent)
        .expect("protected identity capture directory");
    let session_filename = format!(
        "{}.json",
        hex::encode(Sha256::digest(session_nonce.as_bytes()))
    );
    // Preserve exact original evidence before the real CLI removes the SQLite
    // row. Restoring these files below models interruption after row deletion;
    // the inode-bound lease is deliberately not copied or fabricated.
    let original_hot_files: Vec<_> = [
        inventory_root
            .join("session-admission-records")
            .join(&session_filename),
        inventory_root
            .join("session-admissions")
            .join(&session_filename),
        inventory_root
            .join("session-outcomes")
            .join(&session_filename),
        capture_path.clone(),
    ]
    .into_iter()
    .map(|path| {
        let bytes = fs::read(&path).expect("original protected session evidence");
        (path, bytes)
    })
    .collect();
    let invoke = |args: &[&str]| {
        run_cli_in_workspace_with_state_home(workspace.path(), args, Some(state_home.path()))
    };
    let archive_dir = state_home.path().join("operator-archive");
    let compact_args = [
        "ops",
        "session-inventory",
        "compact",
        "--archive-dir",
        archive_dir.to_str().expect("archive path"),
        "--max-sessions",
        "1",
        "--operator-id",
        "incident-compaction-regression",
        "--reason",
        "retain recorded native execution after reclaiming hot admission capacity",
        "--json",
    ];
    let compact = invoke(&compact_args);
    assert!(compact.status.success(), "{compact:?}");
    let compact: serde_json::Value = serde_json::from_slice(&compact.stdout).unwrap();
    assert_eq!(compact["archived_clean_sessions"], 1);
    assert_eq!(compact["retired_archived_sessions"], 0);
    assert_eq!(compact["retired_archived_sidecars"], 0);
    assert_eq!(compact["after"]["retained_sessions"], 0);
    assert!(
        !capture_path.exists(),
        "the original hot identity was actually retired"
    );
    let exported = PathBuf::from(compact["archive_path"].as_str().expect("archive export"));
    let archive_bytes = fs::read(&exported).unwrap();
    let archive: serde_json::Value = serde_json::from_slice(&archive_bytes).unwrap();
    assert_eq!(
        archive["schema_version"],
        "franken-node/native-session-cold-archive/v2"
    );
    let protected_archive = PathBuf::from(
        compact["inventory_root"]
            .as_str()
            .expect("protected runtime evidence root"),
    )
    .join("session-cold-archives")
    .join(format!(
        "{}.json",
        hex::encode(Sha256::digest(&archive_bytes))
    ));
    assert_eq!(fs::read(&protected_archive).unwrap(), archive_bytes);
    fs::rename(
        exported,
        state_home.path().join("moved-operator-export.json"),
    )
    .unwrap();

    for (path, bytes) in &original_hot_files {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .expect("restore interrupted hot retirement");
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    let (admission_path, admission_bytes) = &original_hot_files[0];
    fs::write(admission_path, b"{}").unwrap();
    let conflict = invoke(&compact_args);
    assert!(!conflict.status.success(), "{conflict:?}");
    assert!(
        original_hot_files.iter().all(|(path, _)| path.is_file()),
        "one conflicting residual must prevent the batch from deleting evidence"
    );
    fs::write(admission_path, admission_bytes).unwrap();

    let recovered = invoke(&compact_args);
    assert!(recovered.status.success(), "{recovered:?}");
    let recovered: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(recovered["archived_clean_sessions"], 0);
    assert_eq!(recovered["retired_archived_sessions"], 1);
    assert_eq!(
        recovered["retired_archived_sidecars"],
        original_hot_files.len()
    );
    assert_eq!(recovered["after"]["retained_sessions"], 0);
    assert!(recovered["archive_path"].is_null());
    assert!(original_hot_files.iter().all(|(path, _)| !path.exists()));
    let repeated = invoke(&compact_args);
    assert!(repeated.status.success(), "{repeated:?}");
    let repeated: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(repeated["archived_clean_sessions"], 0);
    assert_eq!(repeated["retired_archived_sessions"], 0);
    assert_eq!(repeated["retired_archived_sidecars"], 0);
    assert_eq!(fs::read(&protected_archive).unwrap(), archive_bytes);

    let coverage = invoke(&["ops", "incident-coverage", "--json"]);
    assert!(coverage.status.success(), "{coverage:?}");
    let coverage: serde_json::Value = serde_json::from_slice(&coverage.stdout).unwrap();
    assert_eq!(coverage["authenticated_receipts"], 1, "{coverage}");
    assert_eq!(coverage["inventory_runs"], 1, "{coverage}");
    assert_eq!(coverage["population_authenticated"], true, "{coverage}");
    assert_eq!(coverage["retained_population_complete"], true, "{coverage}");
    assert_eq!(coverage["unresolved_native_sessions"], 0);
    assert_eq!(
        coverage["native_session_inventory"]["authenticated_admissions"],
        1
    );
    assert_eq!(
        coverage["native_session_inventory"]["reconciled_run_sessions"],
        1
    );
    assert_eq!(coverage["historical_completeness"], false);
    assert!(coverage["source_errors"].as_array().unwrap().is_empty());

    let (bundle_name, bundle) =
        capture_native_run_bundle_with(workspace.path(), receipt_id, |args| invoke(args));
    assert_eq!(bundle["initial_state_snapshot"]["effect_count"], 0);
    let replay = execute_native_replay_with(&bundle_name, |args| invoke(args));
    assert!(replay.status.success(), "{replay:?}");
    let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay["execution_result"]["matched"], true, "{replay}");

    let mut tampered = archive;
    tampered["reason"] = json!("edited after signature and content address were published");
    fs::write(&protected_archive, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let rejected = invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(!rejected.status.success(), "{rejected:?}");
    let rejected: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rejected["population_authenticated"], false, "{rejected}");
    assert_eq!(
        rejected["retained_population_complete"], false,
        "{rejected}"
    );
    assert!(!rejected["source_errors"].as_array().unwrap().is_empty());
    let recapture = invoke(&["incident", "capture", "--from-run", receipt_id, "--json"]);
    assert!(!recapture.status.success(), "{recapture:?}");
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_rejects_authenticated_wrong_outputs_and_unused_io() {
    use frankenengine_node::ops::native_replay::NativeReplayCapture;

    let (workspace, run) = native_replay_workspace(
        "const { readFileSync } = require('fs');\nconsole.log('from-capture:' + readFileSync('input.txt', 'utf8'));\n",
    );
    let (_, bundle) = capture_native_run_bundle(
        workspace.path(),
        run["receipt"]["receipt_id"].as_str().expect("receipt id"),
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(bundle["initial_state_snapshot"]["native_replay"].clone())
            .expect("actual native capture");
    capture.validate().expect("actual native capture digest");

    // Retain canonical typed field order while changing only the recorded
    // expected console output. The original JavaScript remains untouched.
    let genuine_console = "\"message\":\"from-capture:ORIGINAL\"";
    assert_eq!(capture.payload_json.matches(genuine_console).count(), 1);
    write_authenticated_native_candidate(
        workspace.path(),
        &bundle,
        "wrong-output.fnbundle",
        capture
            .payload_json
            .replacen(genuine_console, "\"message\":\"FORGED_EXPECTED_OUTPUT\"", 1),
    );
    let wrong_output = execute_native_replay(workspace.path(), "wrong-output.fnbundle");
    assert!(
        !wrong_output.status.success(),
        "authentic hashes must not substitute for execution"
    );
    let wrong_output: serde_json::Value =
        serde_json::from_slice(&wrong_output.stdout).expect("one native mismatch report");
    assert_eq!(
        wrong_output["execution_result"]["console_match"], false,
        "{wrong_output}"
    );
    assert_eq!(wrong_output["replay_result"]["matched"], false);
    assert_eq!(
        wrong_output["replay_result"]["expected_sequence_hash"],
        wrong_output["replay_result"]["replayed_sequence_hash"],
        "recorded trace integrity passes while the freshly executed guest differs"
    );

    let payload: serde_json::Value = serde_json::from_str(&capture.payload_json).unwrap();
    let transcript = payload["host_effect_transcript"]
        .as_array()
        .expect("real host transcript");
    assert_eq!(transcript.len(), 1, "fixture performs exactly one read");
    let extra_read: (
        frankenengine_extension_host::host_io::HostIoRequest,
        frankenengine_extension_host::host_io::HostIoOutcome,
    ) = serde_json::from_value(transcript[0].clone()).expect("typed captured host exchange");
    let extra_read = serde_json::to_string(&extra_read).unwrap();
    let transcript_field = "\"host_effect_transcript\":[";
    assert_eq!(capture.payload_json.matches(transcript_field).count(), 1);
    write_authenticated_native_candidate(
        workspace.path(),
        &bundle,
        "unused-input.fnbundle",
        capture.payload_json.replacen(
            transcript_field,
            &format!("{transcript_field}{extra_read},"),
            1,
        ),
    );
    let unused = execute_native_replay(workspace.path(), "unused-input.fnbundle");
    assert!(
        !unused.status.success(),
        "a prefix consumption is not complete replay"
    );
    let unused: serde_json::Value =
        serde_json::from_slice(&unused.stdout).expect("one replay refusal");
    assert_eq!(
        unused["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert!(
        unused["error"].as_str().expect("error").contains("unused"),
        "{unused}"
    );
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_reproduces_uncaught_exception_with_captured_io() {
    let (workspace, run) = native_replay_workspace_with_outcome(
        "const { readFileSync } = require('fs');\nconsole.log('before-throw:' + readFileSync('input.txt', 'utf8'));\nthrow 'CAPTURED_EXCEPTION';\n",
        false,
    );
    assert_eq!(
        run["schema_version"],
        "franken-node/run-failure-effect-evidence/v2"
    );
    assert_eq!(run["dispatch"]["exit_code"], 1);
    assert_eq!(run["receipt"]["exit_code"], 1);
    assert_eq!(run["captured_output"]["stdout"], "before-throw:ORIGINAL\n");
    assert_eq!(run["dispatch"]["captured_output"], run["captured_output"]);
    for failure in [&run["error"], &run["receipt"]["execution_failure"]] {
        assert!(
            failure
                .as_str()
                .expect("original guest failure")
                .contains("CAPTURED_EXCEPTION")
        );
    }
    let receipt_id = run["receipt"]["receipt_id"].as_str().expect("receipt id");
    let (bundle_name, bundle) = capture_native_run_bundle(workspace.path(), receipt_id);
    assert_eq!(
        bundle["initial_state_snapshot"]["execution_failure"],
        run["receipt"]["execution_failure"]
    );
    let payload: serde_json::Value = serde_json::from_str(
        bundle["initial_state_snapshot"]["native_replay"]["payload_json"]
            .as_str()
            .unwrap(),
    )
    .expect("captured failure payload");
    assert_eq!(payload["expected"]["terminal_state"], "uncaught_exception");
    for unavailable in [
        "ir4_witness",
        "nondeterminism_trace",
        "instructions_executed",
    ] {
        assert!(
            payload["expected"].get(unavailable).is_none(),
            "failed execution must not manufacture {unavailable}"
        );
    }
    for name in ["app.js", "input.txt"] {
        fs::rename(
            workspace.path().join(name),
            workspace.path().join(format!("saved-{name}")),
        )
        .expect("preserve original files away from their execution paths");
    }
    let replay = execute_native_replay(workspace.path(), &bundle_name);
    assert!(
        replay.status.success(),
        "matching the captured exception verifies the failure: stdout={} stderr={}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("failure replay JSON");
    assert_eq!(replay["replay_kind"], "native_reexecution");
    assert_eq!(replay["replay_result"]["matched"], true, "{replay}");
    let execution = &replay["execution_result"];
    assert_eq!(execution["verification_scope"], "guest_failure_prefix");
    assert_eq!(execution["captured_terminal_state"], "uncaught_exception");
    assert_eq!(execution["replay_terminal_state"], "uncaught_exception");
    for comparison in [
        "matched",
        "terminal_state_match",
        "exception_value_match",
        "console_match",
        "host_effects_match",
    ] {
        assert_eq!(execution[comparison], true, "{comparison}: {replay}");
    }
    for unavailable in [
        "ir3_hash_match",
        "ir4_witness_match",
        "execution_value_match",
        "instruction_count_match",
        "nondeterminism_trace_match",
        "lane_match",
        "exit_code_match",
        "decisions_match",
    ] {
        assert!(
            execution
                .get(unavailable)
                .is_some_and(serde_json::Value::is_null),
            "{unavailable} must explicitly remain unverified: {replay}"
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_records_pure_exception_as_failure_without_fake_effects() {
    let (workspace, run) = native_replay_workspace_with_outcome(
        "console.log('before-pure-throw'); throw 'PURE_CAPTURED_EXCEPTION';\n",
        false,
    );
    let receipt_id = run["receipt"]["receipt_id"].as_str().expect("receipt id");
    let (bundle_name, bundle) = capture_native_run_bundle(workspace.path(), receipt_id);
    assert_eq!(bundle["initial_state_snapshot"]["effect_count"], 0);
    let events = bundle["timeline"].as_array().expect("failure timeline");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "state_change");
    let payload = &events[0]["payload"];
    assert!(payload.get("effect_receipt_chain_entry").is_none());
    assert!(payload.get("native_execution_completed").is_none());
    assert_eq!(
        payload["native_execution_failed"]["run_receipt_id"],
        receipt_id
    );
    assert_eq!(
        payload["native_execution_failed"]["execution_failure"],
        run["receipt"]["execution_failure"]
    );
    let replay = execute_native_replay(workspace.path(), &bundle_name);
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("pure exception replay");
    assert_eq!(
        replay["execution_result"]["verification_scope"],
        "guest_failure_prefix"
    );
    assert_eq!(replay["execution_result"]["exception_value_match"], true);
    assert_eq!(replay["replay_result"]["matched"], true);
}

#[cfg(feature = "engine")]
#[test]
fn native_incident_replay_rejects_authenticated_wrong_exception_and_unused_failure_io() {
    use frankenengine_node::ops::native_replay::NativeReplayCapture;

    let (workspace, run) = native_replay_workspace_with_outcome(
        "const { readFileSync } = require('fs'); console.log(readFileSync('input.txt', 'utf8')); throw 'AUTHENTIC_EXCEPTION';\n",
        false,
    );
    let (_, bundle) = capture_native_run_bundle(
        workspace.path(),
        run["receipt"]["receipt_id"].as_str().expect("receipt id"),
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(bundle["initial_state_snapshot"]["native_replay"].clone())
            .expect("captured exception envelope");
    let payload: serde_json::Value = serde_json::from_str(&capture.payload_json).unwrap();
    let exception_value = payload["expected"]["exception_value"]
        .as_str()
        .expect("captured exception");
    assert!(exception_value.contains("AUTHENTIC_EXCEPTION"));
    let exception_field = format!(
        "\"exception_value\":{}",
        serde_json::to_string(exception_value).unwrap()
    );
    assert_eq!(capture.payload_json.matches(&exception_field).count(), 1);
    write_authenticated_native_candidate(
        workspace.path(),
        &bundle,
        "wrong-exception.fnbundle",
        capture.payload_json.replacen(
            &exception_field,
            "\"exception_value\":\"FORGED_EXCEPTION\"",
            1,
        ),
    );
    let mismatched = execute_native_replay(workspace.path(), "wrong-exception.fnbundle");
    assert!(
        !mismatched.status.success(),
        "a signed false exception claim must fail execution verification"
    );
    let mismatched: serde_json::Value =
        serde_json::from_slice(&mismatched.stdout).expect("one exception mismatch JSON");
    assert_eq!(
        mismatched["execution_result"]["exception_value_match"], false,
        "{mismatched}"
    );
    assert_eq!(mismatched["execution_result"]["console_match"], true);
    assert_eq!(mismatched["execution_result"]["host_effects_match"], true);
    assert_eq!(mismatched["replay_result"]["matched"], false);
    assert_eq!(
        mismatched["replay_result"]["expected_sequence_hash"],
        mismatched["replay_result"]["replayed_sequence_hash"]
    );

    let transcript = payload["host_effect_transcript"]
        .as_array()
        .expect("captured read before exception");
    assert_eq!(transcript.len(), 1);
    let extra_read: (
        frankenengine_extension_host::host_io::HostIoRequest,
        frankenengine_extension_host::host_io::HostIoOutcome,
    ) = serde_json::from_value(transcript[0].clone()).expect("typed captured host exchange");
    let transcript_field = "\"host_effect_transcript\":[";
    assert_eq!(capture.payload_json.matches(transcript_field).count(), 1);
    write_authenticated_native_candidate(
        workspace.path(),
        &bundle,
        "unused-failure-input.fnbundle",
        capture.payload_json.replacen(
            transcript_field,
            &format!(
                "{transcript_field}{},",
                serde_json::to_string(&extra_read).unwrap()
            ),
            1,
        ),
    );
    let unused = execute_native_replay(workspace.path(), "unused-failure-input.fnbundle");
    assert!(
        !unused.status.success(),
        "a caught prefix cannot certify an unused transcript suffix"
    );
    let unused: serde_json::Value =
        serde_json::from_slice(&unused.stdout).expect("one incomplete failure replay refusal");
    assert_eq!(
        unused["schema_version"],
        "franken-node/incident-error-cli/v1"
    );
    assert!(
        unused["error"].as_str().expect("error").contains("unused"),
        "{unused}"
    );
}

#[cfg(feature = "engine")]
#[test]
fn native_replay_capture_preserves_unsupported_failure_without_certifying_it() {
    let (workspace, _) = native_replay_workspace("console.log('initialize capture project');\n");
    fs::write(
        workspace.path().join("denied.js"),
        "console.log('before-denial'); const fs = require('fs'); fs.writeFileSync('forbidden.txt', 'must not write');\n",
    ).expect("write capability-denied fixture");
    let denied = run_cli_in_workspace(
        workspace.path(),
        &["run", "denied.js", "--capture-replay", "--json"],
    );
    assert_eq!(denied.status.code(), Some(1));
    let denied: serde_json::Value =
        serde_json::from_slice(&denied.stdout).expect("original unsupported failure JSON");
    assert_eq!(denied["success"], false);
    let capture = &denied["dispatch"]["native_replay"];
    assert!(
        capture.is_object(),
        "typed capability denial is replayable: {denied}"
    );
    assert_eq!(
        denied["receipt"]["native_replay_payload_sha256"],
        capture["payload_sha256"]
    );
    let payload: serde_json::Value = serde_json::from_str(
        capture["payload_json"]
            .as_str()
            .expect("certified denial payload"),
    )
    .expect("denial payload JSON");
    assert_eq!(payload["expected"]["terminal_state"], "engine_failure");
    assert_eq!(payload["expected"]["reason"]["kind"], "capability_denied");
    assert_eq!(payload["expected"]["reason"]["capability"], "fs:write");
    assert!(
        denied["error"]
            .as_str()
            .expect("original capability refusal")
            .contains("capability denied"),
        "{denied}"
    );
    assert!(
        denied["receipt"]["execution_failure"]
            .as_str()
            .expect("signed original failure")
            .contains("capability denied"),
        "{denied}"
    );
    assert_eq!(denied["captured_output"]["stdout"], "before-denial\n");
    assert!(!workspace.path().join("forbidden.txt").exists());

    let receipt_id = denied["receipt"]["receipt_id"]
        .as_str()
        .expect("denial receipt");
    let (bundle_name, _) = capture_native_run_bundle(workspace.path(), receipt_id);
    fs::rename(
        workspace.path().join("denied.js"),
        workspace.path().join("saved-denied.js"),
    )
    .expect("preserve original denied source away from its execution path");
    let replay = execute_native_replay(workspace.path(), &bundle_name);
    assert!(replay.status.success(), "{replay:?}");
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("denial replay JSON");
    let execution = &replay["execution_result"];
    assert_eq!(execution["matched"], true, "{replay}");
    assert_eq!(execution["console_match"], true);
    assert_eq!(execution["host_effects_match"], true);
    assert_eq!(execution["captured_terminal_state"], "engine_failure");
    assert_eq!(execution["replay_terminal_state"], "engine_failure");
    assert!(!workspace.path().join("forbidden.txt").exists());

    // Stack overflow is outside the certified failure variants. Preserve a
    // real post-console runtime failure that must not acquire replay inputs.
    let config_path = workspace.path().join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&fs::read_to_string(&config_path).expect("read runtime config"))
            .expect("parse runtime config");
    config.runtime.max_call_depth = Some(8);
    fs::write(
        config_path,
        config.to_toml().expect("serialize bounded call depth"),
    )
    .expect("set a finite small recursion limit");
    fs::write(
        workspace.path().join("unsupported.js"),
        "console.log('before-unsupported'); function recurse() { return recurse(); } recurse();\n",
    )
    .expect("write unsupported runtime failure fixture");
    let unsupported = run_cli_in_workspace(
        workspace.path(),
        &["run", "unsupported.js", "--capture-replay", "--json"],
    );
    assert_eq!(unsupported.status.code(), Some(1));
    let unsupported: serde_json::Value =
        serde_json::from_slice(&unsupported.stdout).expect("original unsupported failure JSON");
    assert_eq!(unsupported["success"], false);
    assert!(
        unsupported["dispatch"]["native_replay"].is_null(),
        "{unsupported}"
    );
    assert!(
        unsupported["receipt"]
            .get("native_replay_payload_sha256")
            .is_none()
    );
    for diagnostic in [
        &unsupported["error"],
        &unsupported["receipt"]["execution_failure"],
    ] {
        assert!(
            diagnostic
                .as_str()
                .expect("original stack overflow diagnostic")
                .contains("call stack overflow"),
            "{unsupported}"
        );
    }
    assert_eq!(
        unsupported["captured_output"]["stdout"],
        "before-unsupported\n"
    );
    assert!(!workspace.path().join("forbidden.txt").exists());
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn native_incident_replay_time_travel_inspect_tick_and_robot_e2e() {
    use std::io::Write as _;
    use std::process::Stdio;

    let (workspace, run) = native_replay_workspace_with_arguments(
        "const { writeFileSync } = require('fs');\n\
         const t1 = performance.now();\n\
         writeFileSync('tt-effect.txt', 'original-tt-effect');\n\
         const state = { marker: 'CLI_TT_STATE_MARKER', t1 };\n\
         const t2 = performance.now();\n\
         console.log('tt-cli:' + state.marker + ':' + (t2 >= t1));\n\
         state.marker;\n",
        "legacy-risky",
        true,
        false,
        &[],
    );
    let (bundle_name, _) = capture_native_run_bundle(
        workspace.path(),
        run["receipt"]["receipt_id"]
            .as_str()
            .expect("native receipt"),
    );
    let effect_path = workspace.path().join("tt-effect.txt");
    assert_eq!(
        fs::read_to_string(&effect_path).expect("original fs effect"),
        "original-tt-effect"
    );
    fs::rename(
        &effect_path,
        workspace.path().join("preserved-tt-effect.txt"),
    )
    .expect("move original effect so any live write is immediately detectable");

    // 1. Flag guards fail closed when `--execute` is omitted.
    let robot_no_exec = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--robot",
            "--json",
        ],
    );
    assert!(!robot_no_exec.status.success());
    let robot_no_exec_json: serde_json::Value =
        serde_json::from_slice(&robot_no_exec.stdout).expect("robot fail-closed JSON");
    assert!(
        robot_no_exec_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("--robot requires --execute")
    );

    let tick_no_exec = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--native-tick",
            "0",
            "--json",
        ],
    );
    assert!(!tick_no_exec.status.success());
    let tick_no_exec_json: serde_json::Value =
        serde_json::from_slice(&tick_no_exec.stdout).expect("native-tick fail-closed JSON");
    assert!(
        tick_no_exec_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("--native-tick requires --execute")
    );

    // 2. `--execute --inspect-steps --json` attaches verified native time-travel state & why chain.
    let inspected = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--execute",
            "--inspect-steps",
            "--timeout-ms",
            "120000",
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ],
    );
    assert!(
        inspected.status.success(),
        "inspect-steps failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inspected.stdout),
        String::from_utf8_lossy(&inspected.stderr)
    );
    let inspected_json: serde_json::Value =
        serde_json::from_slice(&inspected.stdout).expect("inspect-steps JSON");
    assert_eq!(inspected_json["replay_result"]["matched"], true);
    assert_eq!(inspected_json["time_travel"]["schema_version"], "ttr-v1.1");
    let native_tt = &inspected_json["native_time_travel"];
    assert_eq!(
        native_tt["schema_version"],
        "franken-node/native-time-travel-report/v1"
    );
    assert_eq!(native_tt["state_snapshot_verified"], true);
    let total_ticks = native_tt["total_ticks"].as_u64().expect("total_ticks");
    assert!(
        total_ticks >= 2,
        "expected performance.now() ticks: {native_tt}"
    );
    assert_eq!(native_tt["selected_tick"], total_ticks);
    assert!(
        serde_json::to_string(&native_tt["state_snapshot"])
            .expect("serialize snapshot")
            .contains("CLI_TT_STATE_MARKER"),
        "expected captured guest marker in offline state snapshot: {native_tt}"
    );
    assert!(native_tt["why_report"]["verdict"].is_string());
    assert!(
        !effect_path.exists(),
        "inspect-steps must not repeat live writes"
    );

    // 3. `--execute --native-tick 0 --json` seeks to tick 0 (before marker allocation); `--native-tick 999` fails closed.
    let tick0 = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--execute",
            "--native-tick",
            "0",
            "--timeout-ms",
            "120000",
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ],
    );
    assert!(
        tick0.status.success(),
        "native-tick 0 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&tick0.stdout),
        String::from_utf8_lossy(&tick0.stderr)
    );
    let tick0_json: serde_json::Value =
        serde_json::from_slice(&tick0.stdout).expect("native-tick 0 JSON");
    assert_eq!(tick0_json["native_time_travel"]["selected_tick"], 0);
    assert_eq!(
        tick0_json["native_time_travel"]["state_snapshot_verified"],
        true
    );
    assert!(
        !serde_json::to_string(&tick0_json["native_time_travel"]["state_snapshot"])
            .expect("serialize tick 0 snapshot")
            .contains("CLI_TT_STATE_MARKER"),
        "tick 0 pre-execution snapshot must not contain post-execution marker"
    );

    let tick_overflow = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--execute",
            "--native-tick",
            "999",
            "--timeout-ms",
            "120000",
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ],
    );
    assert!(!tick_overflow.status.success());
    let overflow_json: serde_json::Value =
        serde_json::from_slice(&tick_overflow.stdout).expect("overflow JSON");
    assert!(
        overflow_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("out of range"),
        "expected out-of-range error: {overflow_json}"
    );

    // 4. `--execute --robot` runs deterministic JSONL protocol on stdin/stdout.
    let robot_input = format!(
        "{{\"cmd\":\"state\"}}\n\
         {{\"cmd\":\"step\"}}\n\
         {{\"cmd\":\"back\"}}\n\
         {{\"cmd\":\"goto\",\"tick\":{total_ticks}}}\n\
         {{\"cmd\":\"inspect\",\"tick\":{total_ticks}}}\n\
         {{\"cmd\":\"add_breakpoint\",\"breakpoint\":{{\"type\":\"kind_is\",\"kind\":\"PosteriorObserved\"}}}}\n\
         {{\"cmd\":\"goto\",\"tick\":0}}\n\
         {{\"cmd\":\"run_until_break\"}}\n\
         {{\"cmd\":\"why\",\"tick\":{total_ticks}}}\n\
         not-json\n"
    );
    let run_robot = || -> String {
        let mut child = Command::new(resolve_binary_path())
            .current_dir(workspace.path())
            .args([
                "incident",
                "replay",
                "--bundle",
                &bundle_name,
                "--execute",
                "--robot",
                "--timeout-ms",
                "120000",
                "--trusted-public-key",
                ".franken-node/keys/receipt-signing.pub",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn incident replay --robot");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(robot_input.as_bytes())
            .expect("write robot commands");
        let output = child.wait_with_output().expect("wait for --robot");
        assert!(
            output.status.success(),
            "--robot failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("UTF-8 robot stdout")
    };
    let first = run_robot();
    let second = run_robot();
    assert_eq!(first, second, "--robot stdout must be byte-identical");
    let lines: Vec<&str> = first.lines().collect();
    assert_eq!(lines.len(), 10, "one JSONL response per request: {first}");
    let parsed: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).expect("single-line JSON response"))
        .collect();
    assert_eq!(parsed[0]["ok"], true);
    assert_eq!(parsed[0]["payload"]["kind"], "state");
    assert_eq!(parsed[1]["payload"]["state"]["tick"], 1);
    assert_eq!(parsed[2]["payload"]["state"]["tick"], 0);
    assert_eq!(parsed[3]["payload"]["state"]["tick"], total_ticks);
    assert_eq!(parsed[4]["ok"], true);
    assert_eq!(parsed[4]["payload"]["kind"], "inspection");
    assert!(lines[4].contains("CLI_TT_STATE_MARKER"), "{}", lines[4]);
    assert_eq!(parsed[5]["ok"], true);
    assert_eq!(parsed[5]["payload"]["kind"], "breakpoint_added");
    assert_eq!(parsed[6]["payload"]["state"]["tick"], 0);
    assert_eq!(parsed[7]["ok"], true);
    assert_eq!(parsed[7]["payload"]["kind"], "break_hit");
    assert_eq!(parsed[8]["ok"], true);
    assert_eq!(parsed[8]["payload"]["kind"], "why");
    assert_eq!(parsed[9]["ok"], false);
    assert!(
        parsed[9]["error"]
            .as_str()
            .unwrap_or("")
            .contains("bad request")
    );
    assert!(!effect_path.exists(), "--robot must not repeat live writes");
}

#[cfg(feature = "engine")]
#[test]
fn incident_coverage_counts_early_fs_write_denial_once_and_verifies_original_policy_replay_r64() {
    let state_home = tempfile::tempdir().expect("isolated XDG_STATE_HOME");
    let workspace = config_only_workspace();
    configure_replay_bundle_signing_key(workspace.path());
    let invoke = |args: &[&str]| {
        Command::new(resolve_binary_path())
            .current_dir(workspace.path())
            .env("XDG_STATE_HOME", state_home.path())
            .env(
                "FRANKEN_NODE_RECEIPT_SIGNING_KEY",
                workspace
                    .path()
                    .join(".franken-node/keys/receipt-signing.key"),
            )
            .args(args)
            .output()
            .expect("run franken-node CLI")
    };

    fs::write(
        workspace.path().join("deny_write.js"),
        "const fs = require('fs'); fs.writeFileSync('blocked.txt', 'nope');\n",
    )
    .expect("write deny_write.js");

    // 1. Denied fs:write under strict policy with --capture-replay halts with early capability denial.
    let run_out = invoke(&[
        "run",
        "deny_write.js",
        "--policy",
        "strict",
        "--capture-replay",
        "--json",
    ]);
    assert_eq!(
        run_out.status.code(),
        Some(1),
        "strict fs:write must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Find the persisted execution receipt ID.
    let receipt_dir = workspace
        .path()
        .join(".franken-node/state/execution-receipts");
    let mut receipt_id = None;
    for day in fs::read_dir(&receipt_dir).expect("read receipt dir") {
        let day_path = day.expect("day entry").path();
        if day_path.is_dir() {
            for entry in fs::read_dir(&day_path).expect("read day receipts") {
                let p = entry.expect("receipt entry").path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    let v: serde_json::Value =
                        serde_json::from_slice(&fs::read(&p).expect("read receipt")).unwrap();
                    receipt_id = v["receipt_id"].as_str().map(str::to_string);
                }
            }
        }
    }
    let receipt_id = receipt_id.expect("persisted denied fs:write receipt_id");

    // 2. Denominator is independent of capture success: BEFORE manual capture, high_severity_events == 1!
    let pre_cap = invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(
        !pre_cap.status.success(),
        "uncaptured early denial must fail --min-coverage 1"
    );
    let pre_doc: serde_json::Value = serde_json::from_slice(&pre_cap.stdout).expect("pre-cap JSON");
    assert_eq!(pre_doc["high_severity_events"], 1, "{pre_doc}");
    assert_eq!(pre_doc["distinct_eligible_count"], 1, "{pre_doc}");
    assert_eq!(pre_doc["captured"], 0, "{pre_doc}");
    assert_eq!(pre_doc["failed_stages"]["capture"], 1, "{pre_doc}");
    assert!(
        pre_doc["eligible_incidents"][0]["inclusion_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "early_security_or_capability_denial"),
        "{pre_doc}"
    );

    // 3. Explicit manual high-severity capture + verified bundle reconciles onto the SAME incident (counted ONCE!).
    let cap = invoke(&[
        "incident",
        "capture",
        "--from-run",
        &receipt_id,
        "--severity",
        "high",
        "--json",
    ]);
    assert!(
        cap.status.success(),
        "capture failed: {}",
        String::from_utf8_lossy(&cap.stderr)
    );
    let cap_doc: serde_json::Value = serde_json::from_slice(&cap.stdout).expect("capture JSON");
    let inc_id = cap_doc["incident_id"].as_str().expect("incident_id");

    let bun = invoke(&["incident", "bundle", "--id", inc_id, "--verify", "--json"]);
    assert!(
        bun.status.success(),
        "bundle failed: {}",
        String::from_utf8_lossy(&bun.stderr)
    );
    let bun_doc: serde_json::Value = serde_json::from_slice(&bun.stdout).expect("bundle JSON");
    let bun_path = workspace
        .path()
        .join(bun_doc["bundle_path"].as_str().expect("bundle_path"));

    // 4. Live original-policy replay verification via `ops incident-coverage --verify-replay` PASSES!
    let jsonl_path = workspace.path().join("coverage_audit.jsonl");
    let verified = invoke(&[
        "ops",
        "incident-coverage",
        "--verify-replay",
        "--min-coverage",
        "1",
        "--max-age-hours",
        "6",
        "--jsonl-out",
        jsonl_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        verified.status.success(),
        "verified original-policy replay coverage must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    let ver_doc: serde_json::Value =
        serde_json::from_slice(&verified.stdout).expect("verified JSON");
    assert_eq!(ver_doc["high_severity_events"], 1, "{ver_doc}");
    assert_eq!(ver_doc["distinct_eligible_count"], 1, "{ver_doc}");
    assert!(
        ver_doc["duplicate_events_deduplicated"].as_u64().unwrap() >= 1,
        "automatic + durable decision + manual high capture must deduplicate without double counting: {ver_doc}"
    );
    assert_eq!(ver_doc["captured"], 1);
    assert_eq!(ver_doc["bundled"], 1);
    assert_eq!(ver_doc["verified_replays"], 1);
    assert_eq!(ver_doc["replay_verified_coverage"], 1.0);
    assert_eq!(ver_doc["replay_coverage"], 1.0);
    assert_eq!(ver_doc["native_reexecution_performed"], true);
    assert_eq!(
        ver_doc["replay_scope"],
        "authenticated_original_policy_replay_execution"
    );
    assert_eq!(ver_doc["population_fresh"], true);
    assert_eq!(ver_doc["verdict"], "PASS");
    assert_eq!(
        ver_doc["eligible_incidents"][0]["replay_verification_scope"],
        "engine_failure_prefix"
    );
    assert_eq!(ver_doc["eligible_incidents"][0]["replay_matched"], true);
    assert!(ver_doc["eligible_incidents"][0]["failed_stage"].is_null());
    assert!(
        ver_doc["eligible_incidents"][0]["identity_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let jsonl_row: serde_json::Value = serde_json::from_str(
        fs::read_to_string(&jsonl_path)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .expect("JSONL audit row");
    assert_eq!(jsonl_row["verdict"], "PASS");
    assert_eq!(jsonl_row["distinct_eligible_count"], 1);
    assert_eq!(jsonl_row["verified_replays"], 1);

    // 5. Empty time window (--since in future) must fail closed on --verify-replay.
    let empty_window = invoke(&[
        "ops",
        "incident-coverage",
        "--verify-replay",
        "--since",
        "2099-01-01T00:00:00Z",
        "--json",
    ]);
    assert!(
        !empty_window.status.success(),
        "empty time-bounded window cannot pass --verify-replay"
    );
    let empty_doc: serde_json::Value =
        serde_json::from_slice(&empty_window.stdout).expect("empty window JSON");
    assert_eq!(empty_doc["high_severity_events"], 0);
    assert!(
        empty_doc["excluded_events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["exclusion_reason"] == "outside_time_window"),
        "{empty_doc}"
    );

    // 6. Tampered bundle fails closed at bundle_verification stage.
    let orig_bundle = fs::read(&bun_path).expect("read original bundle");
    let mut tampered_bundle: serde_json::Value = serde_json::from_slice(&orig_bundle).unwrap();
    tampered_bundle["integrity_hash"] = json!("0".repeat(64));
    fs::write(&bun_path, serde_json::to_vec(&tampered_bundle).unwrap()).expect("tamper bundle");
    let tampered_out = invoke(&[
        "ops",
        "incident-coverage",
        "--verify-replay",
        "--min-coverage",
        "1",
        "--json",
    ]);
    assert!(
        !tampered_out.status.success(),
        "tampered bundle must fail closed"
    );
    let tampered_doc: serde_json::Value =
        serde_json::from_slice(&tampered_out.stdout).expect("tampered JSON");
    assert_eq!(tampered_doc["verified_replays"], 0);
    assert_eq!(
        tampered_doc["eligible_incidents"][0]["failed_stage"],
        "bundle_verification"
    );
    fs::write(&bun_path, orig_bundle).expect("restore bundle");
}
