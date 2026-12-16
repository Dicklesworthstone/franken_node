use assert_cmd::Command;
use chrono::{TimeZone, Utc};
use frankenengine_node::runtime::nversion_oracle::{RuntimeEntry, RuntimeOracle};
use frankenengine_node::runtime::resource_governor::{
    ObservedValidationProcess, ResourceGovernorDecisionKind, ResourceGovernorObservation,
    ResourceGovernorRequest, ResourceGovernorSnapshotInput, ResourceGovernorThresholds,
    SnapshotProcessInput, evaluate_resource_governor, reason_codes,
};
use insta::assert_snapshot;
use serde_json::{Value, json};
use std::{fs, path::Path};
use tempfile::TempDir;

#[path = "cli_golden_helpers.rs"]
mod cli_golden_helpers;

#[path = "../../../tests/integration/crash_loop_rollback.rs"]
mod crash_loop_rollback;

use cli_golden_helpers::with_scrubbed_snapshot_settings;

fn franken_node() -> Command {
    Command::cargo_bin("franken-node").expect("franken-node test binary")
}

fn oracle_runtime(id: &str) -> RuntimeEntry {
    RuntimeEntry {
        runtime_id: id.to_string(),
        runtime_name: id.to_string(),
        version: "1.0.0".to_string(),
        is_reference: false,
    }
}

fn stdout_text(mut command: Command) -> String {
    let output = command.assert().success().get_output().stdout.clone();
    String::from_utf8(output).expect("stdout should be utf8")
}

fn stdout_json(command: Command) -> Value {
    let stdout = stdout_text(command);
    serde_json::from_str(&stdout).expect("stdout should be json")
}

fn rg_ts(second: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, second)
        .single()
        .expect("valid timestamp")
}

fn rg_process(command: &str) -> ObservedValidationProcess {
    ObservedValidationProcess::new(None, command).expect("validation process should classify")
}

fn rg_request(
    requested_proof_class: Option<&str>,
    source_only_allowed: bool,
) -> ResourceGovernorRequest {
    ResourceGovernorRequest {
        trace_id: "runtime-cli-e2e".to_string(),
        requested_proof_class: requested_proof_class.map(ToOwned::to_owned),
        source_only_allowed,
    }
}

fn relative_cli_path(path: &Path) -> String {
    let cwd = std::env::current_dir().expect("current dir");
    path.strip_prefix(&cwd)
        .unwrap_or(path)
        .to_str()
        .expect("utf8 path")
        .to_string()
}

#[test]
fn resource_governor_allows_empty_process_snapshot() {
    let observation = ResourceGovernorObservation::new(rg_ts(0), "fixture", Vec::new());
    let report = evaluate_resource_governor(
        rg_request(Some("cargo-check"), false),
        observation,
        ResourceGovernorThresholds::default(),
        rg_ts(1),
    );

    assert_eq!(report.decision.kind, ResourceGovernorDecisionKind::Allow);
    assert_eq!(report.decision.reason_code, reason_codes::ALLOW_IDLE);
    assert_eq!(
        report.observation.process_counts.total_validation_processes,
        0
    );
    assert_eq!(report.structured_log.trace_id, "runtime-cli-e2e");
}

#[test]
fn resource_governor_dedupes_matching_active_proof_class() {
    let mut observation = ResourceGovernorObservation::new(
        rg_ts(0),
        "fixture",
        vec![
            rg_process("cargo check"),
            rg_process("rustc --crate-name demo"),
        ],
    );
    observation.merge_hints(None, vec!["cargo-check".to_string()], None, None, None);

    let report = evaluate_resource_governor(
        rg_request(Some("cargo-check"), false),
        observation,
        ResourceGovernorThresholds::default(),
        rg_ts(1),
    );

    assert_eq!(
        report.decision.kind,
        ResourceGovernorDecisionKind::DedupeOnly
    );
    assert_eq!(
        report.decision.reason_code,
        reason_codes::DEDUPE_ACTIVE_PROOF_CLASS
    );
    assert_eq!(report.decision.recommended_backoff_ms, 0);
}

#[test]
fn resource_governor_uses_source_only_when_pressure_is_high_and_allowed() {
    let mut observation = ResourceGovernorObservation::new(
        rg_ts(0),
        "fixture",
        vec![
            rg_process("cargo test -p frankenengine-node"),
            rg_process("rustc crate-a"),
            rg_process("rustc crate-b"),
            rg_process("rch exec -- cargo test"),
            rg_process("validation broker worker"),
            rg_process("proof executor"),
        ],
    );
    observation.merge_hints(Some(9), Vec::new(), None, None, None);

    let report = evaluate_resource_governor(
        rg_request(Some("cargo-test"), true),
        observation,
        ResourceGovernorThresholds::default(),
        rg_ts(1),
    );

    assert_eq!(
        report.decision.kind,
        ResourceGovernorDecisionKind::SourceOnly
    );
    assert_eq!(
        report.decision.reason_code,
        reason_codes::SOURCE_ONLY_CONTENTION
    );
    assert!(report.decision.recommended_backoff_ms > 0);
}

#[test]
fn resource_governor_defers_stale_observation() {
    let observation = ResourceGovernorObservation::new(rg_ts(0), "fixture", Vec::new());
    let report = evaluate_resource_governor(
        rg_request(Some("cargo-check"), false),
        observation,
        ResourceGovernorThresholds::default(),
        rg_ts(0) + chrono::Duration::milliseconds(300_001),
    );

    assert_eq!(report.decision.kind, ResourceGovernorDecisionKind::Defer);
    assert_eq!(
        report.decision.reason_code,
        reason_codes::DEFER_STALE_OBSERVATION
    );
}

#[test]
fn resource_governor_snapshot_input_sorts_and_counts_hints() {
    let observation = ResourceGovernorObservation::from_snapshot(
        ResourceGovernorSnapshotInput {
            observed_at: Some(rg_ts(0)),
            source: Some("unit-fixture".to_string()),
            processes: vec![
                SnapshotProcessInput {
                    pid: Some(10),
                    command: "rustc crate-a".to_string(),
                    kind: None,
                },
                SnapshotProcessInput {
                    pid: Some(11),
                    command: "cargo check".to_string(),
                    kind: None,
                },
            ],
            rch_queue_depth: Some(2),
            active_proof_classes: vec![
                "cargo-test".to_string(),
                "cargo-check".to_string(),
                "cargo-test".to_string(),
            ],
            target_dir_usage_mb: Some(8192),
            memory_used_mb: Some(64000),
            cpu_load_permyriad: Some(7500),
            artifact_inventory: Vec::new(),
            ..ResourceGovernorSnapshotInput::default()
        },
        rg_ts(1),
    )
    .expect("valid snapshot");

    assert_eq!(observation.source, "unit-fixture");
    assert_eq!(observation.process_counts.cargo, 1);
    assert_eq!(observation.process_counts.rustc, 1);
    assert_eq!(
        observation.active_proof_classes,
        vec!["cargo-check".to_string(), "cargo-test".to_string()]
    );
}

#[test]
fn ops_resource_governor_cli_reads_snapshot_json() {
    let dir = TempDir::new_in(".").expect("temp dir");
    let snapshot_path = dir.path().join("resource-governor-snapshot.json");
    let snapshot_arg = relative_cli_path(&snapshot_path);
    fs::write(
        &snapshot_path,
        json!({
            "source": "e2e-fixture",
            "processes": [
                {"pid": 31, "command": "cargo check -p frankenengine-node"},
                {"pid": 32, "command": "rustc --crate-name frankenengine_node"}
            ],
            "rch_queue_depth": 2,
            "active_proof_classes": ["cargo-check"]
        })
        .to_string(),
    )
    .expect("write snapshot");

    let mut command = franken_node();
    command.args([
        "ops",
        "resource-governor",
        "--process-snapshot",
        snapshot_arg.as_str(),
        "--requested-proof-class",
        "cargo-check",
        "--trace-id",
        "runtime-cli-e2e",
        "--json",
    ]);

    let payload = stdout_json(command);
    assert_eq!(
        payload["schema_version"],
        "franken-node/resource-governor/report/v1"
    );
    assert_eq!(payload["command"], "ops resource-governor");
    assert_eq!(payload["trace_id"], "runtime-cli-e2e");
    assert_eq!(payload["observation"]["source"], "e2e-fixture");
    assert_eq!(
        payload["observation"]["process_counts"]["total_validation_processes"],
        2
    );
    assert_eq!(payload["decision"]["kind"], "dedupe_only");
    assert_eq!(
        payload["decision"]["reason_code"],
        reason_codes::DEDUPE_ACTIVE_PROOF_CLASS
    );
}

#[test]
fn ops_resource_governor_cli_human_output_names_decision_and_backoff() {
    let dir = TempDir::new_in(".").expect("temp dir");
    let snapshot_path = dir.path().join("resource-governor-snapshot.json");
    let snapshot_arg = relative_cli_path(&snapshot_path);
    fs::write(
        &snapshot_path,
        json!({
            "source": "human-fixture",
            "processes": [
                {"pid": 41, "command": "cargo test"},
                {"pid": 42, "command": "rustc crate-a"},
                {"pid": 43, "command": "rustc crate-b"},
                {"pid": 44, "command": "rch exec -- cargo test"},
                {"pid": 45, "command": "validation proof"},
                {"pid": 46, "command": "proof runner"}
            ]
        })
        .to_string(),
    )
    .expect("write snapshot");

    let mut command = franken_node();
    command.args([
        "ops",
        "resource-governor",
        "--process-snapshot",
        snapshot_arg.as_str(),
        "--requested-proof-class",
        "cargo-test",
        "--trace-id",
        "runtime-cli-human",
    ]);

    let stdout = stdout_text(command);
    assert!(stdout.contains("ops resource-governor: decision=defer"));
    assert!(stdout.contains("source=human-fixture"));
    assert!(stdout.contains("reason_code=RG_DEFER_CONTENTION"));
    assert!(stdout.contains("recommended_backoff_ms=180000"));
}

#[test]
fn runtime_lane_status_reports_default_policy() {
    let mut command = franken_node();
    command.args(["runtime", "lane", "status", "--json"]);

    let payload = stdout_json(command);

    assert_eq!(payload["schema_version"], "ls-v1.0");
    assert_eq!(payload["command"], "runtime.lane.status");
    assert_eq!(payload["live_node"], false);
    assert!(payload["policy"]["lane_configs"]["control_critical"].is_object());
    assert_eq!(
        payload["policy"]["mapping_rules"]["epoch_transition"],
        "ControlCritical"
    );
    assert!(payload["telemetry"]["counters"].as_array().unwrap().len() >= 4);
}

#[test]
fn runtime_lane_assign_routes_task_class() {
    let mut command = franken_node();
    command.args([
        "runtime",
        "lane",
        "assign",
        "epoch_transition",
        "--timestamp-ms",
        "1700000000000",
        "--trace-id",
        "runtime-cli-e2e",
        "--json",
    ]);

    let payload = stdout_json(command);

    assert_eq!(payload["schema_version"], "ls-v1.0");
    assert_eq!(payload["command"], "runtime.lane.assign");
    assert_eq!(payload["live_node"], false);
    assert_eq!(payload["persisted"], false);
    assert_eq!(payload["assignment"]["task_class"], "epoch_transition");
    assert_eq!(payload["assignment"]["lane"], "ControlCritical");
    assert_eq!(payload["assignment"]["trace_id"], "runtime-cli-e2e");
}

#[test]
fn runtime_lane_assign_json_fails_closed_for_unknown_class() {
    let mut command = franken_node();
    let output = command
        .args([
            "runtime",
            "lane",
            "assign",
            "not-a-real-task-class",
            "--json",
        ])
        .output()
        .expect("run runtime lane assign --json");
    assert!(
        !output.status.success(),
        "unknown task class --json should fail closed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("runtime lane assign --json unknown-class stdout must be JSON ({err}):\n{stdout}")
    });
    assert_eq!(
        payload["schema_version"],
        "franken-node/runtime-error-cli/v1"
    );
    assert_eq!(payload["command"], "runtime.lane.assign");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("unknown")
            || error.contains("task class")
            || error.contains("not-a-real-task-class"),
        "unknown-class --json must name the mapping failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn runtime_lane_assign_json_fails_closed_when_task_class_missing() {
    let mut command = franken_node();
    let output = command
        .args(["runtime", "lane", "assign", "--json"])
        .output()
        .expect("run runtime lane assign --json missing task class");
    assert!(
        !output.status.success(),
        "missing task class --json should fail closed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("runtime lane assign --json missing task class must be JSON ({err}):\n{stdout}")
    });
    assert_eq!(
        payload["schema_version"],
        "franken-node/runtime-error-cli/v1"
    );
    assert_eq!(payload["command"], "runtime.lane.assign");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("task class"),
        "missing task class --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: runtime lane assign requires a task class"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn runtime_epoch_json_fails_closed_when_local_epoch_flag_missing() {
    let dir = TempDir::new().expect("isolated runtime epoch workspace");
    let output = runtime_epoch_command(dir.path())
        .args(["runtime", "epoch", "--json"])
        .output()
        .expect("run runtime epoch missing --local-epoch");
    assert!(
        !output.status.success(),
        "runtime epoch --json should fail when --local-epoch is omitted"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("runtime epoch --json missing --local-epoch must be JSON ({err}):\n{stdout}")
    });
    assert_eq!(
        payload["schema_version"],
        "franken-node/runtime-error-cli/v1"
    );
    assert_eq!(payload["command"], "runtime.epoch");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--local-epoch"),
        "missing --local-epoch --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --local-epoch"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn runtime_epoch_reports_mismatch_delta() {
    let mut command = franken_node();
    command.args([
        "runtime",
        "epoch",
        "--local-epoch",
        "7",
        "--peer-epoch",
        "9",
        "--json",
    ]);

    let stdout = stdout_text(command);
    let payload: Value = serde_json::from_str(&stdout).expect("stdout should be json");

    assert_eq!(payload["schema_version"], "runtime-epoch-v1");
    assert_eq!(payload["command"], "runtime.epoch");
    assert_eq!(payload["live_node"], false);
    assert_eq!(payload["compares_live_control_epoch"], false);
    assert_eq!(payload["verdict"], "mismatch");
    assert_eq!(payload["epoch_delta"], 2);

    with_scrubbed_snapshot_settings("runtime_cli", || {
        assert_snapshot!("runtime_epoch_mismatch_json", stdout.trim_end());
    });
}

#[test]
fn runtime_oracle_quorum_uses_integer_ceiling() {
    let mut strict_oracle = RuntimeOracle::new("runtime-quorum-67", 67);
    strict_oracle
        .register_runtime(oracle_runtime("runtime-a"))
        .expect("register runtime a");
    strict_oracle
        .register_runtime(oracle_runtime("runtime-b"))
        .expect("register runtime b");
    strict_oracle
        .register_runtime(oracle_runtime("runtime-c"))
        .expect("register runtime c");

    strict_oracle
        .vote("check", "runtime-a", b"same".to_vec())
        .expect("vote a");
    strict_oracle
        .vote("check", "runtime-b", b"same".to_vec())
        .expect("vote b");
    let strict_result = strict_oracle.tally_votes("check").expect("tally strict");
    assert_eq!(strict_result.quorum_threshold, 3);
    assert!(!strict_result.quorum_reached);

    let mut majority_oracle = RuntimeOracle::new("runtime-quorum-66", 66);
    majority_oracle
        .register_runtime(oracle_runtime("runtime-a"))
        .expect("register runtime a");
    majority_oracle
        .register_runtime(oracle_runtime("runtime-b"))
        .expect("register runtime b");
    majority_oracle
        .register_runtime(oracle_runtime("runtime-c"))
        .expect("register runtime c");
    majority_oracle
        .vote("check", "runtime-a", b"same".to_vec())
        .expect("vote a");
    majority_oracle
        .vote("check", "runtime-b", b"same".to_vec())
        .expect("vote b");
    let majority_result = majority_oracle
        .tally_votes("check")
        .expect("tally majority");
    assert_eq!(majority_result.quorum_threshold, 2);
    assert!(majority_result.quorum_reached);
}

// ── K-9 (EngineIdentity) oracle self-comparison guard (gauntlet bd-rjc2m.K9 / H-002) ──
// Kept in this wired integration target so the public register_runtime /
// executor_fingerprint guards are exercised in addition to inline coverage.
// These prevent one executor faking byte-identical "agreement" with itself.

fn k9_entry(id: &str, name: &str, version: &str, is_ref: bool) -> RuntimeEntry {
    RuntimeEntry {
        runtime_id: id.to_string(),
        runtime_name: name.to_string(),
        version: version.to_string(),
        is_reference: is_ref,
    }
}

#[test]
fn k9_register_rejects_same_executor_under_two_ids() {
    use frankenengine_node::runtime::nversion_oracle::error_codes;
    let mut oracle = RuntimeOracle::new("k9-collision", 100);
    oracle
        .register_runtime(k9_entry("node", "node", "20.0", true))
        .expect("first registration ok");
    // Same (name, version) under a DIFFERENT runtime_id == same executor -> must be rejected.
    let err = oracle
        .register_runtime(k9_entry("node-copy", "node", "20.0", true))
        .expect_err("same executor under a second id must be rejected (K-9)");
    assert_eq!(err.code, error_codes::ERR_NVO_FINGERPRINT_COLLISION);
    assert_eq!(
        oracle.runtime_count(),
        1,
        "collision must not be registered"
    );
}

#[test]
fn k9_register_allows_genuinely_distinct_runtimes() {
    let mut oracle = RuntimeOracle::new("k9-distinct", 100);
    oracle
        .register_runtime(k9_entry("node", "node", "20.0", true))
        .expect("node");
    oracle
        .register_runtime(k9_entry("bun", "bun", "1.3", true))
        .expect("bun");
    oracle
        .register_runtime(k9_entry("franken", "franken-node", "0.1", false))
        .expect("franken");
    assert_eq!(oracle.runtime_count(), 3);
}

#[test]
fn k9_duplicate_id_precedence_and_fingerprint_helpers() {
    use frankenengine_node::runtime::nversion_oracle::error_codes;
    let mut oracle = RuntimeOracle::new("k9-dup", 100);
    oracle
        .register_runtime(k9_entry("node", "node", "20.0", true))
        .expect("first");
    // Same id, different name -> duplicate-id check fires first (not the fingerprint check).
    let err = oracle
        .register_runtime(k9_entry("node", "other", "99", false))
        .expect_err("duplicate id");
    assert_eq!(err.code, error_codes::ERR_NVO_DUPLICATE_RUNTIME);
    // executor_fingerprint: equal for same (name,version); distinct otherwise; length-prefixed.
    let a = k9_entry("a", "node", "20.0", true);
    let b = k9_entry("b", "node", "20.0", false);
    let c = k9_entry("c", "bun", "1.3", true);
    assert_eq!(a.executor_fingerprint(), b.executor_fingerprint());
    assert_ne!(a.executor_fingerprint(), c.executor_fingerprint());
    assert_ne!(
        k9_entry("x", "ab", "c", true).executor_fingerprint(),
        k9_entry("y", "a", "bc", true).executor_fingerprint()
    );
}

#[test]
fn runtime_lane_assign_persists_across_invocations_in_initialized_workspace() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::create_dir_all(dir.path().join(".franken-node/state")).expect("create state dir");

    let mut assign_cmd = franken_node();
    assign_cmd.current_dir(dir.path()).args([
        "runtime",
        "lane",
        "assign",
        "epoch_transition",
        "--timestamp-ms",
        "1700000000000",
        "--trace-id",
        "runtime-persisted-1",
        "--json",
    ]);
    let assigned = stdout_json(assign_cmd);
    assert_eq!(assigned["live_node"], true);
    assert_eq!(assigned["persisted"], true);
    assert_eq!(assigned["assignment"]["lane"], "ControlCritical");
    assert_eq!(assigned["routed_product_lane"], "Cancel");
    assert_eq!(assigned["authority_audit_passed"], true);

    let mut status_cmd = franken_node();
    status_cmd.current_dir(dir.path()).args([
        "runtime",
        "lane",
        "status",
        "--timestamp-ms",
        "1700000001000",
        "--json",
    ]);
    let status = stdout_json(status_cmd);
    assert_eq!(status["live_node"], true);
    assert_eq!(status["authority_audit_passed"], true);
    assert_eq!(status["router_metrics"]["total_in_flight"], 1);
    let counters = status["telemetry"]["counters"]
        .as_array()
        .expect("counters array");
    let cc = counters
        .iter()
        .find(|c| c["lane"] == "ControlCritical" || c["lane"] == "control_critical")
        .expect("ControlCritical counter");
    assert_eq!(cc["active_count"], 1);
}

fn runtime_epoch_command(project: &Path) -> Command {
    let mut command = franken_node();
    command
        .current_dir(project)
        .env_remove("FRANKEN_NODE_FLEET_STATE_DIR")
        .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH")
        .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL");
    command
}

#[test]
fn runtime_epoch_rejects_unsigned_page_and_preserves_integer_simulation() {
    use frankenengine_node::control_plane::fleet_transport::SeqlockControlPage;

    let dir = tempfile::TempDir::new().expect("tempdir");
    let seqlock_path = dir.path().join(".franken-node/state/fleet/seqlock.page");
    let page = SeqlockControlPage::new();
    page.publish(14, 3, 0, 5, [0xAB; 32]);
    page.write_shared_page(&seqlock_path)
        .expect("write shared seqlock page");

    let output = runtime_epoch_command(dir.path())
        .args(["runtime", "epoch", "--peer-epoch", "14", "--json"])
        .output()
        .expect("inspect an unsigned cache");
    assert!(!output.status.success());
    let refused: Value = serde_json::from_slice(&output.stdout).expect("structured refusal");
    assert_eq!(refused["ok"], false);
    assert!(refused["error"].as_str().unwrap().contains("--local-epoch"));
    assert!(
        !dir.path()
            .join(".franken-node/state/fleet/fleet-state.db")
            .exists()
    );

    let mut simulated = runtime_epoch_command(dir.path());
    simulated
        .env(
            "FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH",
            "missing-token",
        )
        .args([
            "runtime",
            "epoch",
            "--local-epoch",
            "7",
            "--peer-epoch",
            "9",
            "--json",
        ]);
    let report = stdout_json(simulated);
    assert_eq!(report["local_epoch"], 7);
    assert_eq!(report["peer_epoch"], 9);
    assert_eq!(report["epoch_delta"], 2);
    assert_eq!(report["live_node"], false);
    assert_eq!(report["compares_live_control_epoch"], false);
    for absent in [
        "live_seqlock_sequence",
        "live_quarantine_version",
        "epoch_guard_accepted",
        "checkpoint_guard_ok",
        "evidence_replay_verified",
    ] {
        assert!(report.get(absent).is_none(), "invented {absent}: {report}");
    }
}

#[cfg(feature = "http-client")]
fn authenticated_runtime_epoch_store(project: &Path, commit_epoch: bool) -> std::path::PathBuf {
    use ed25519_dalek::Signer;
    use frankenengine_node::control_plane::control_epoch::EpochSigningKey;
    use frankenengine_node::control_plane::fleet_transport::{
        FleetAction, FleetActionRecord, FleetEpochBarrierParams, FleetTransport,
        NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA, NativeSessionDrainAttestation,
        NativeSessionDrainCheckpoint, NodeHealth, NodeStatus, fleet_application_checkpoint,
    };
    use frankenengine_node::control_plane::fleet_transport_durable::{
        DurableFleetTransport, FleetMutationExecution,
    };
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let token = "runtime-epoch-operator-token-0123456789abcdef";
    let token_path = project.join(".franken-node/keys/fleet-control-plane.token");
    fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    fs::write(token_path, token).unwrap();
    let state_dir = project.join(".franken-node/state/fleet");
    let mut transport = DurableFleetTransport::new(&state_dir).unwrap();
    transport.initialize().unwrap();
    if !commit_epoch {
        return state_dir;
    }

    let now = Utc::now();
    let root = ed25519_dalek::SigningKey::from_bytes(&[81; 32]);
    let action = FleetActionRecord {
        action_id: "runtime-epoch-maintenance".into(),
        emitted_at: now,
        action: FleetAction::NativeSessionHold {
            zone_id: "runtime-zone".into(),
            reason: "signed epoch inspection fixture".into(),
        },
    };
    let checkpoint =
        fleet_application_checkpoint(std::slice::from_ref(&action), "runtime-zone").unwrap();
    let mut drain = NativeSessionDrainCheckpoint {
        applied_actions: checkpoint.clone(),
        session_set_sha256: hex::encode(Sha256::digest(b"empty-held-fixture-population")),
        admitted_sessions: 0,
        terminal_sessions: 0,
        pending_sessions: 0,
        indeterminate_sessions: 0,
        fence_held: true,
        supervisor_attestation: None,
    };
    let mut attestation = NativeSessionDrainAttestation {
        schema_version: NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA.into(),
        node_id: "runtime-node".into(),
        zone_id: "runtime-zone".into(),
        drain_id: "01900000-0000-7000-8000-000000000081".into(),
        generation: 1,
        project_root_sha256: hex::encode(Sha256::digest(b"runtime-epoch-project")),
        observed_at: now,
        product_root_key_id: format!("ed25519:{}", hex::encode(root.verifying_key().as_bytes())),
        checkpoint_sha256: drain.observation_sha256().unwrap(),
        signature_hex: String::new(),
    };
    attestation.signature_hex = hex::encode(
        root.sign(&attestation.signing_payload().unwrap())
            .to_bytes(),
    );
    drain.supervisor_attestation = Some(attestation);
    transport.publish_action(&action).unwrap();
    transport
        .upsert_node_status(&NodeStatus {
            node_id: "runtime-node".into(),
            zone_id: "runtime-zone".into(),
            last_seen: now,
            quarantine_version: 0,
            health: NodeHealth::Maintenance,
            applied_actions: Some(checkpoint),
            native_session_drain: Some(drain),
        })
        .unwrap();
    let roots = BTreeMap::from([(
        ("runtime-zone".to_string(), "runtime-node".to_string()),
        root.verifying_key(),
    )]);
    let key = EpochSigningKey::new(
        Sha256::digest(format!("fleet-epoch-signing:{token}").as_bytes()).as_slice(),
    )
    .unwrap();
    let (_, certificate, _, _) = transport
        .certify_epoch_quiescence_projected(
            &key,
            None,
            &roots,
            FleetEpochBarrierParams {
                initiator: "runtime-epoch-test",
                reason: "durable epoch authority regression",
                now,
                stale_after: std::time::Duration::from_secs(30),
                trace_id: "runtime-epoch-test",
                operation_id: None,
                operation_request_sha256: None,
                expected_action_log: None,
            },
            FleetMutationExecution::new(30_000, || now, || Ok(())).unwrap(),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(certificate.committed_epoch, 1);
    state_dir
}

#[cfg(feature = "http-client")]
#[test]
fn runtime_epoch_authenticates_durable_head_and_ignores_stale_or_corrupt_cache() {
    use frankenengine_node::control_plane::fleet_transport::SeqlockControlPage;

    let dir = TempDir::new().unwrap();
    let state_dir = authenticated_runtime_epoch_store(dir.path(), true);
    let cache = state_dir.join("seqlock.page");
    for cached_epoch in [0, 9000] {
        let page = SeqlockControlPage::new();
        page.publish(cached_epoch, 999, 0, 5, [0xAB; 32]);
        page.write_shared_page(&cache).unwrap();
        let mut command = runtime_epoch_command(dir.path());
        command.args(["runtime", "epoch", "--peer-epoch", "1", "--json"]);
        let report = stdout_json(command);
        assert_eq!(report["local_epoch"], 1);
        assert_eq!(report["verdict"], "matched");
        assert_eq!(report["live_node"], true);
        assert_eq!(report["compares_live_control_epoch"], true);
        assert_eq!(report["epoch_guard_accepted"], true);
        for absent in [
            "live_seqlock_sequence",
            "live_quarantine_version",
            "checkpoint_guard_ok",
            "evidence_replay_verified",
        ] {
            assert!(report.get(absent).is_none(), "invented {absent}: {report}");
        }
    }
    fs::write(&cache, b"incomplete cache publication").unwrap();
    let mut mismatch = runtime_epoch_command(dir.path());
    mismatch.args(["runtime", "epoch", "--peer-epoch", "0", "--json"]);
    let report = stdout_json(mismatch);
    assert_eq!(report["local_epoch"], 1);
    assert_eq!(report["epoch_guard_accepted"], false);

    let wrong_token = dir.path().join("different-operator.token");
    fs::write(&wrong_token, "another-operator-token-0123456789abcdef").unwrap();
    let output = runtime_epoch_command(dir.path())
        .env("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH", wrong_token)
        .args(["runtime", "epoch", "--peer-epoch", "1", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refused["ok"], false);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("authenticating durable fleet epoch")
    );
}

#[cfg(feature = "http-client")]
#[test]
fn runtime_epoch_unsigned_genesis_cannot_authenticate_a_live_epoch() {
    let dir = TempDir::new().unwrap();
    authenticated_runtime_epoch_store(dir.path(), false);
    let output = runtime_epoch_command(dir.path())
        .args(["runtime", "epoch", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refused["ok"], false);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("no committed authenticated fleet epoch")
    );
}
