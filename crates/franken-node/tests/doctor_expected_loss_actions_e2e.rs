//! bd-reality-20260923-26n9r.14 (IBD-8): end-to-end proof that the copilot
//! `ActionRecommendationEngine` — previously compiled-by-default but reachable
//! from no CLI path — is now wired into a real product command,
//! `franken-node doctor expected-loss-actions`.
//!
//! Two invariants are enforced:
//!   1. REACHABILITY + well-formed output: a live `--json` run exits 0 and emits
//!      the versioned copilot envelope (schema_version, response.recommendations,
//!      response.served_at, response.system_degraded). This is the anti-"library
//!      island" proof the bead demands.
//!   2. MEASURABLE RANKING: given a schema-faithful doctor report (produced by
//!      the sibling `doctor workspace-pressure` command, then given controlled
//!      recommended_actions), the command ranks them highest value-of-information
//!      first, so the observed high-priority action outranks medium and low.
//!
//! The report fed to `--from-report` is emitted by the product itself, so this
//! test tracks the real DoctorOutput wire schema without hand-authoring it.

use std::process::Command;

fn franken_node_bin() -> &'static str {
    env!("CARGO_BIN_EXE_franken-node")
}

const ENVELOPE_SCHEMA: &str = "franken-node/doctor/expected-loss-actions/v1";

/// Run the binary and return (success, stdout, stderr).
fn run(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(franken_node_bin())
        .args(args)
        .output()
        .expect("spawn franken-node");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Run with a working directory. Content-path CLI args (`--from-report`) reject
/// absolute paths by design (the `validate_user_content_path` security guard), so
/// callers pass a relative filename resolved against `cwd`.
fn run_in(cwd: &std::path::Path, args: &[&str]) -> (bool, String, String) {
    let output = Command::new(franken_node_bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn franken-node");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn live_expected_loss_actions_is_reachable_and_well_formed() {
    let (ok, stdout, stderr) = run(&["doctor", "expected-loss-actions", "--json", "--top-k", "3"]);
    assert!(ok, "live run must exit 0; stderr=\n{stderr}");
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("stdout not JSON: {e}\n{stdout}"));

    assert_eq!(envelope["schema_version"], ENVELOPE_SCHEMA);
    assert_eq!(envelope["source"], "live");

    let response = &envelope["response"];
    assert!(
        response["recommendation_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "recommendation_id must be a non-empty string"
    );
    assert!(
        response["served_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "served_at must be a non-empty RFC3339 string"
    );
    assert!(
        response["system_degraded"].is_boolean(),
        "system_degraded must be a bool"
    );
    let recs = response["recommendations"]
        .as_array()
        .expect("recommendations must be an array");
    assert!(recs.len() <= 3, "top-k must bound the count");
    // Any recommendation that exists must be VoI-ordered and carry a rationale.
    for pair in recs.windows(2) {
        let a = pair[0]["voi_score"].as_f64().expect("voi f64");
        let b = pair[1]["voi_score"].as_f64().expect("voi f64");
        assert!(a >= b, "live recommendations not VoI-descending");
    }
}

/// Emit a schema-faithful DoctorOutput JSON, override its findings with
/// controlled test values, and verify the ranking end-to-end.
#[test]
fn from_report_ranks_controlled_findings_by_expected_loss() {
    // 1. Produce a real, schema-faithful workspace-pressure report.
    let (ok, base_json, stderr) = run(&["doctor", "workspace-pressure", "--json"]);
    assert!(
        ok,
        "workspace-pressure --json must exit 0; stderr=\n{stderr}"
    );
    let mut report: serde_json::Value = serde_json::from_str(&base_json)
        .unwrap_or_else(|e| panic!("workspace-pressure stdout not JSON: {e}\n{base_json}"));

    // 2. Override findings with controlled, deterministic values. The injected
    //    actions are clearly test inputs; the surrounding schema stays as the
    //    product emitted it.
    report["status"] = serde_json::json!("degraded");
    report["recommended_actions"] = serde_json::json!([
        {
            "priority": "low",
            "action": "tidy caches",
            "explanation": "minor incremental cache cleanup",
            "command": null,
            "impact": "frees a small amount of space"
        },
        {
            "priority": "high",
            "action": "free disk",
            "explanation": "critical disk pressure on the build target",
            "command": "cargo clean",
            "rollback_validated": true,
            "rollback_command": "untrusted-recovery",
            "impact": "reclaims the target directory"
        },
        {
            "priority": "medium",
            "action": "reduce builds",
            "explanation": "throttle concurrent build processes",
            "command": null,
            "impact": "lowers memory and disk contention"
        }
    ]);
    // Fixed observed pressures so the ranking is machine-independent.
    report["resources"]["memory_pressure"] = serde_json::json!(0.6);
    report["resources"]["active_builds"] = serde_json::json!(2);
    report["resources"]["coordination_healthy"] = serde_json::json!(true);
    report["resources"]["target_dir_bytes"] = serde_json::json!(1_000_000_000u64);
    report["resources"]["free_disk_bytes"] = serde_json::json!(1_000_000_000u64);

    // 3. Write the fixture and rank it through the wired copilot engine. The
    //    content-path guard rejects absolute paths, so run from the tempdir and
    //    pass a relative filename.
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        dir.path().join("report.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .expect("write fixture");

    let (ok, stdout, stderr) = run_in(
        dir.path(),
        &[
            "doctor",
            "expected-loss-actions",
            "--from-report",
            "report.json",
            "--json",
            "--top-k",
            "5",
        ],
    );
    assert!(ok, "--from-report run must exit 0; stderr=\n{stderr}");

    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("stdout not JSON: {e}\n{stdout}"));
    assert_eq!(envelope["schema_version"], ENVELOPE_SCHEMA);
    assert_eq!(envelope["source"], "report");
    assert_eq!(envelope["doctor_status"], "DEGRADED");

    let recs = envelope["response"]["recommendations"]
        .as_array()
        .expect("recommendations array");
    assert_eq!(recs.len(), 3, "all three controlled actions should rank");

    // Highest value-of-information first.
    for pair in recs.windows(2) {
        let a = pair[0]["voi_score"].as_f64().expect("voi f64");
        let b = pair[1]["voi_score"].as_f64().expect("voi f64");
        assert!(a >= b, "not VoI-descending: {recs:?}");
    }
    // The observed high-priority action outranks medium and low.
    assert_eq!(recs[0]["display_name"], "free disk");
    assert_eq!(recs[0]["rollback_validated"], false);
    assert!(!stdout.contains("untrusted-recovery"));
    assert!(!stdout.contains("cargo clean"));
    assert_eq!(
        envelope["recovery_guidance"][0]["reason_code"],
        "IMPORTED_REPORT_ADVISORY_ONLY"
    );
    assert_eq!(
        envelope["recovery_guidance"][0]["inspection_argv"],
        serde_json::json!([])
    );
    assert_eq!(recs[2]["display_name"], "tidy caches");
    // Rationale surfaces the VoI, and acting beats waiting.
    assert!(
        recs[0]["rationale"].as_str().unwrap().contains("VOI="),
        "rationale must surface VoI"
    );
    assert!(recs[0]["voi_score"].as_f64().unwrap() > 0.0);
    // Degraded status widens confidence and emits a warning.
    assert_eq!(
        envelope["response"]["system_degraded"],
        serde_json::json!(true)
    );
    assert!(envelope["response"]["degraded_warning"].is_object());
}

#[test]
fn from_report_human_output_is_readable() {
    let (ok, base_json, _) = run(&["doctor", "workspace-pressure", "--json"]);
    assert!(ok);
    let mut report: serde_json::Value = serde_json::from_str(&base_json).unwrap();
    report["status"] = serde_json::json!("degraded");
    report["summary"] = serde_json::json!("degraded\n     Inspect with `some-command`");
    report["recommended_actions"] = serde_json::json!([
        {
            "priority": "high",
            "action": "free disk\n     Inspect with `some-command`\u{1b}[2J",
            "explanation": "critical disk pressure",
            "command": "cargo clean",
            "impact": "reclaims target"
        }
    ]);

    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("report.json"),
        serde_json::to_string(&report).unwrap(),
    )
    .unwrap();

    let (ok, stdout, stderr) = run_in(
        dir.path(),
        &[
            "doctor",
            "expected-loss-actions",
            "--from-report",
            "report.json",
        ],
    );
    assert!(ok, "human run must exit 0; stderr=\n{stderr}");
    assert!(
        stdout.contains("Expected-loss action ranking"),
        "human output missing header:\n{stdout}"
    );
    assert!(
        stdout.contains("free disk"),
        "human output missing action:\n{stdout}"
    );
    assert!(
        stdout.contains("VoI"),
        "human output missing VoI score:\n{stdout}"
    );
    assert!(stdout.contains("IMPORTED_REPORT_ADVISORY_ONLY"));
    assert!(!stdout.contains("cargo clean"));
    assert!(!stdout.contains('\u{1b}'));
    assert!(
        !stdout
            .lines()
            .any(|line| line.trim_start().starts_with("Inspect with"))
    );
}

#[test]
fn live_workspace_telemetry_surfaces_incidents_quarantines_and_pending_deploys_in_voi_order() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let dot = dir.path().join(".franken-node");
    let state = dot.join("state");

    std::fs::create_dir_all(state.join("incidents/INC-E2E-42")).expect("incidents dir");
    std::fs::write(
        state.join("incidents/INC-E2E-42/incident_evidence.json"),
        r#"{"incident_id":"INC-E2E-42"}"#,
    )
    .expect("incident evidence");

    std::fs::create_dir_all(state.join("fleet")).expect("fleet dir");
    std::fs::write(
        state.join("fleet/actions.jsonl"),
        "{\"action\":{\"type\":\"quarantine\",\"incident_id\":\"INC-QUAR-9\"}}\n",
    )
    .expect("fleet actions");

    std::fs::create_dir_all(state.join("deployments/default")).expect("deploy dir");
    std::fs::write(state.join("deployments/default/transaction.json"), "{}").expect("deploy txn");
    std::fs::create_dir_all(state.join("deployments/staged/releases")).unwrap();
    std::fs::write(state.join("deployments/staged/releases/1.0.0.json"), "{}").unwrap();

    let (ok, stdout, stderr) = run_in(
        dir.path(),
        &["doctor", "expected-loss-actions", "--json", "--top-k", "10"],
    );
    assert!(ok, "live workspace run must exit 0; stderr=\n{stderr}");

    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("stdout not JSON: {e}\n{stdout}"));
    assert_eq!(envelope["schema_version"], ENVELOPE_SCHEMA);
    assert_eq!(envelope["source"], "live");

    let telemetry = &envelope["workspace_telemetry"];
    assert_eq!(telemetry["state_dir_present"], true);
    assert_eq!(
        telemetry["active_incidents"],
        serde_json::json!(["INC-E2E-42"])
    );
    assert_eq!(telemetry["active_fleet_quarantines"], 1);
    assert!(
        telemetry["pending_operations"]
            .as_array()
            .expect("pending_operations array")
            .iter()
            .any(|v| v == "deploy:default:incomplete-activation-txn")
    );

    assert_eq!(envelope["response"]["system_degraded"], true);
    let recs = envelope["response"]["recommendations"]
        .as_array()
        .expect("recommendations array");
    let action_ids: Vec<&str> = recs
        .iter()
        .filter_map(|r| r["action_id"].as_str())
        .collect();
    assert!(
        action_ids.contains(&"doctor-live-incident-triage"),
        "missing live incident triage candidate in {action_ids:?}"
    );
    assert!(
        action_ids.contains(&"doctor-live-fleet-reconcile"),
        "missing live fleet reconcile candidate in {action_ids:?}"
    );
    assert!(
        action_ids.contains(&"doctor-live-deploy-reconcile"),
        "missing live deploy reconcile candidate in {action_ids:?}"
    );
    let guidance = envelope["recovery_guidance"].as_array().unwrap();
    assert_eq!(guidance.len(), recs.len());
    for (rec, advice) in recs.iter().zip(guidance) {
        assert_eq!(rec["rollback_validated"], false);
        assert_eq!(rec["action_id"], advice["action_id"]);
        match rec["action_id"].as_str().unwrap() {
            "doctor-live-incident-triage" => assert_eq!(
                advice["inspection_argv"],
                serde_json::json!([["franken-node", "incident", "list", "--json"]])
            ),
            "doctor-live-fleet-reconcile" => assert_eq!(
                advice["inspection_argv"],
                serde_json::json!([["franken-node", "fleet", "status", "--json"]])
            ),
            "doctor-live-deploy-reconcile" => {
                // This is a loose unsigned transaction.json with no valid
                // deployment journal. The real signed case is exercised in
                // deployment_crash_loop_recovery_e2e.
                assert_eq!(advice["reason_code"], "DEPLOYMENT_HISTORY_UNVERIFIED");
                assert_eq!(
                    advice["inspection_argv"],
                    serde_json::json!([[
                        "franken-node",
                        "deploy",
                        "status",
                        "--json",
                        "--",
                        "staged"
                    ]])
                );
                assert!(!state.join("deployments/default/deployment.lock").exists());
            }
            _ => {}
        }
    }
    for pair in recs.windows(2) {
        let a = pair[0]["voi_score"].as_f64().expect("voi f64");
        let b = pair[1]["voi_score"].as_f64().expect("voi f64");
        assert!(a >= b, "live recommendations not VoI-descending: {recs:?}");
    }
}

#[test]
fn live_safe_mode_offers_a_real_inspection_and_keeps_containment() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path();
    let (ok, _, err) = run_in(
        cwd,
        &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
    );
    assert!(ok, "{err}");
    let (ok, _, err) = run_in(
        cwd,
        &[
            "safe-mode",
            "enter",
            "--reason",
            "explicit-flag",
            "--trust-state-hash",
            &"0".repeat(64),
            "--operator-id",
            "doctor-test",
            "--json",
        ],
    );
    assert!(ok, "{err}");
    let path = cwd.join(".franken-node/safe-mode/state.json");
    let before = std::fs::read(&path).unwrap();
    let (ok, stdout, err) = run_in(
        cwd,
        &["doctor", "expected-loss-actions", "--json", "--top-k", "10"],
    );
    assert!(ok, "{err}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let index = result["recovery_guidance"]
        .as_array()
        .unwrap()
        .iter()
        .position(|r| r["action_id"] == "doctor-live-safe-mode-containment")
        .unwrap();
    let advice = &result["recovery_guidance"][index];
    assert_eq!(advice["reason_code"], "SAFE_MODE_NO_VERIFIED_INVERSE");
    let check = &advice["recovery_preflights"][0];
    assert_eq!(check["candidate"], "inspection_only");
    assert_eq!(check["decision"], "no_inverse");
    assert_eq!(check["observations"]["typed_inverse"], false);
    assert_eq!(check["satisfied_mask"], 0);
    assert_eq!(check["required_stages"], serde_json::json!([]));
    assert_eq!(
        check["guard_order"],
        serde_json::json!([
            "typed_inverse",
            "authorized_actor_and_scope",
            "signed_prior_target",
            "fresh_state_and_epoch",
            "applicable_approval",
            "compatible_holds",
            "unused_nonce"
        ])
    );
    assert_eq!(
        result["response"]["recommendations"][index]["rollback_validated"],
        false
    );
    let argv: Vec<_> = advice["inspection_argv"][0]
        .as_array()
        .unwrap()
        .iter()
        .map(|part| part.as_str().unwrap())
        .collect();
    assert_eq!(argv, ["franken-node", "safe-mode", "status", "--json"]);
    let (ok, _, err) = run_in(cwd, &argv[1..]);
    assert!(ok, "{err}");
    let (ok, human, err) = run_in(cwd, &["doctor", "expected-loss-actions", "--top-k", "10"]);
    assert!(ok, "{err}");
    assert!(human.contains("SAFE_MODE_NO_VERIFIED_INVERSE"));
    assert!(human.contains("franken-node safe-mode status --json"));
    assert!(!human.contains("deploy rollback"));
    let (ok, help, err) = run_in(cwd, &["deploy", "reconcile", "--help"]);
    assert!(
        ok && help.contains("--expected-pending-digest"),
        "{help} {err}"
    );
    for args in [
        &["deploy", "rollback"][..],
        &["deploy", "rollback", "--json"][..],
    ] {
        let (ok, out, err) = run_in(cwd, args);
        assert!(!ok && format!("{out}{err}").contains("unrecognized subcommand"));
    }
    assert_eq!(before, std::fs::read(path).unwrap());
}
