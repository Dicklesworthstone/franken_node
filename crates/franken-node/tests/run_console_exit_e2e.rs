//! bd-5r99w.15 — mock-free e2e: `franken-node run` surfaces a REAL,
//! verdict-derived exit code (and the program's real captured output), with
//! structured logging — never the pre-reality-check debug dump / synthetic
//! success.
//!
//! This is the companion e2e for bd-5r99w.1 (real stdout) and bd-5r99w.2 (real
//! exit status). It drives the *actual built binary* as a subprocess against
//! real fixture apps (no mocks, no stubs) through the in-process franken-engine,
//! and fails RED if either fix regresses:
//!
//! * `bd-5r99w.1` replaced a Rust `{:?}` debug dump
//!   (`format!("Native execution completed: {:?}", ...)`) with the program's
//!   real, level-split console output. Reintroducing the dump trips the
//!   debug-dump-marker assertions.
//! * `bd-5r99w.2` replaced `synthetic_success_status()` (always exit 0) with an
//!   exit code derived from the runtime's containment verdict. The fixtures
//!   below produce *different* real exit codes from the SAME binary — a clean
//!   in-budget program exits 0 (Allow), a guest with an uncaught exception
//!   exits non-zero — so a reintroduced synthetic constant makes one go RED.
//!
//! Honest scope (bd-w1xhn reconciliation): console output is now a surfaced
//! effect — `franken-node run` relays the guest's real stdout/stderr per the
//! README's run contract, so a bare `console.log` program dispatches Allow→0
//! with its output captured (the June-era premise "default profiles do not
//! grant console" no longer holds). The fail-closed story moved to where the
//! capability metering actually lives: an ungranted host effect (e.g. network
//! egress to a denied endpoint) is refused before execution and recorded in
//! the signed host-effect ledger (`denied_count`, per-entry `Denied`
//! outcomes, tamper-evident chain head), while the process exit code derives
//! from the CONTAINMENT verdict (`exit_code_for_containment_severity`:
//! Allow→0 … Quarantine→95) — a single denied effect deliberately does not
//! escalate containment, so it must be surfaced by the ledger, never masked.

#![cfg(feature = "engine")]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use frankenengine_node::ops::native_replay::{
    NativeReplayCapture, NativeTimeTravelRequest, reexecute, time_travel_inspect,
};
use serde_json::Value;

/// Path to the binary under test (set by Cargo for integration tests).
fn franken_node_bin() -> &'static str {
    env!("CARGO_BIN_EXE_franken-node")
}

struct RunOutcome {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// bd-sfr61: the private worker marker is not an alternate public CLI.  Even a
/// caller that discovers the deliberately undocumented argv string must be
/// refused before request decoding unless the authenticated supervisor also
/// supplies the one-shot launch nonce and Unix control channel.
#[test]
fn private_native_session_worker_refuses_direct_cli_invocation() {
    let missing_nonce = Command::new(franken_node_bin())
        .arg("__franken-native-session-worker-v11")
        .stdin(Stdio::null())
        .output()
        .expect("invoke private worker marker directly");

    assert!(
        !missing_nonce.status.success(),
        "private entry must fail closed"
    );
    let stderr = String::from_utf8_lossy(&missing_nonce.stderr);
    assert!(
        stderr.contains("authenticated parent channel") && stderr.contains("launch nonce"),
        "direct entry should explain the missing authenticated supervisor: {stderr}"
    );

    #[cfg(target_os = "linux")]
    {
        let forged_nonce = Command::new(franken_node_bin())
            .args([
                "__franken-native-session-worker-v11",
                "00000000-0000-4000-8000-000000000001",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("invoke private worker with a forged nonce");
        assert!(
            !forged_nonce.status.success(),
            "a forged argv nonce must not replace the supervisor channel"
        );
        let stderr = String::from_utf8_lossy(&forged_nonce.stderr);
        assert!(
            stderr.contains("authenticated Unix control socket"),
            "forged direct entry should fail the kernel-authenticated channel check: {stderr}"
        );
    }
}

fn run_app(app_src: &str, extra_args: &[&str]) -> (tempfile::TempDir, RunOutcome) {
    run_app_with_policy(app_src, "balanced", extra_args)
}

fn run_app_with_policy(
    app_src: &str,
    policy: &str,
    extra_args: &[&str],
) -> (tempfile::TempDir, RunOutcome) {
    run_app_with_policy_and_env(app_src, policy, extra_args, &[])
}

fn run_app_with_policy_and_env(
    app_src: &str,
    policy: &str,
    extra_args: &[&str],
    environment: &[(&str, &str)],
) -> (tempfile::TempDir, RunOutcome) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(dir.path().join("app.js"), app_src).expect("write fixture app");

    // Bootstrap a fail-closed-valid workspace exactly as a real operator would
    // (`franken-node init` then `franken-node run`): init synthesizes the
    // required security defaults (`trust.registry_signing_key`,
    // `security.authorized_api_keys`) so `run` passes config validation.
    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
        .current_dir(dir.path())
        .output()
        .expect("spawn franken-node init");
    assert!(
        init.status.success(),
        "init must bootstrap the workspace; exit={:?} stderr=\n{}",
        init.status.code(),
        String::from_utf8_lossy(&init.stderr)
    );

    let mut cmd = Command::new(franken_node_bin());
    // The CLI rejects absolute user-content paths (a path-traversal guard), so we
    // pass a RELATIVE app path and run from inside the freshly-bootstrapped dir.
    // `--runtime franken-engine --engine-bin <existing>` forces the in-process
    // NATIVE engine path (the bd-5r99w.1/.2 surface) instead of an auto-mode
    // node/bun fallback, which would otherwise demand a degraded-mode opt-in.
    //
    // With the `engine` feature, native execution runs in-process and uses the
    // engine binary only as a presence gate (it is never spawned), so we point
    // it at the franken-node binary itself — guaranteed to exist at runtime
    // since it is the command under test. This is NOT a mock: the real native
    // engine produces the real verdict and exit code; the gate file is an
    // artifact of the engine-split dispatch contract.
    cmd.arg("run")
        .arg("app.js")
        .arg("--policy")
        .arg(policy)
        .arg("--runtime")
        .arg("franken-engine")
        .arg("--engine-bin")
        .arg(franken_node_bin());
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE");
    cmd.envs(environment.iter().copied());
    cmd.current_dir(dir.path());
    let output = cmd.output().expect("spawn franken-node run");
    let outcome = RunOutcome {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    (dir, outcome)
}

/// Ordinary frozen execution retains its source before entry, without an
/// explicit replay capture. A conflicting retained object or an operator pin
/// mismatch must refuse a later launch before the guest can touch its marker.
#[cfg(unix)]
#[test]
fn frozen_source_retention_refuses_tamper_and_pin_drift_before_guest_entry() {
    use base64::Engine as _;
    use frankenengine_node::ops::native_session_inventory::NativeSessionAdmission;
    use frankenengine_verifier_sdk::native_session::{
        NativeSessionForensicBundle, verify_native_session_forensics,
    };

    for tamper_retained_object in [false, true] {
        let state_home = tempfile::tempdir().expect("private source-retention state");
        let (project, first) = run_app_with_policy_and_env(
            "require('fs').writeFileSync('source-retention-guest.marker', 'entered');\n",
            "legacy-risky",
            &["--frozen-modules", "--json"],
            &[("XDG_STATE_HOME", state_home.path().to_str().unwrap())],
        );
        assert_eq!(first.exit_code, Some(0), "{}", first.stderr);
        let report: Value = serde_json::from_str(&first.stdout).expect("completed frozen run JSON");
        let capture = &report["dispatch"]["runtime_evidence_identity_capture"];
        let nonce = capture["session_nonce"]
            .as_str()
            .expect("original session nonce");
        let root_bytes: [u8; 32] = hex::decode(
            capture["product_root_verification_key_hex"]
                .as_str()
                .expect("root independently retained from original run"),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let trusted_root = ed25519_dalek::VerifyingKey::from_bytes(&root_bytes).unwrap();
        let destination = tempfile::tempdir().expect("independent forensic destination");
        let export = Command::new(franken_node_bin())
            .args([
                "incident",
                "capture",
                "--from-session",
                nonce,
                "--out",
                "source.json",
                "--json",
            ])
            .env("XDG_STATE_HOME", state_home.path())
            .current_dir(destination.path())
            .output()
            .expect("export automatically retained sources");
        assert!(
            export.status.success(),
            "{}",
            String::from_utf8_lossy(&export.stderr)
        );
        let encoded = std::fs::read(destination.path().join("source.json")).unwrap();
        let verified = verify_native_session_forensics(&encoded, &trusted_root)
            .expect("independently verify source-bound admission");
        assert_eq!(
            verified.schema_version,
            "franken-node/native-session-forensics/v3"
        );
        assert!(verified.source_capsule.is_some());
        assert!(!verified.replay_certified && !verified.historical_completeness);
        let bundle: NativeSessionForensicBundle = serde_json::from_slice(&encoded).unwrap();
        let admission: NativeSessionAdmission =
            serde_json::from_str(&bundle.admission_json).unwrap();
        let binding = admission
            .source_capsule
            .as_ref()
            .expect("signed source commitment");
        let captures_directory = admission.identity_capture_path.parent().unwrap();
        let captures_before = std::fs::read_dir(captures_directory).unwrap().count();
        let retained_path = admission
            .identity_capture_path
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("session-source-capsules")
            .join(format!(
                "{}.fnsgcap",
                binding.capsule_digest.strip_prefix("sha256:").unwrap()
            ));
        let original = std::fs::read(&retained_path).expect("pre-entry source object");
        assert_eq!(original.len(), binding.capsule_bytes);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(bundle.source_capsule_base64.as_ref().unwrap())
                .unwrap(),
            original
        );
        let marker = project.path().join("source-retention-guest.marker");
        assert_eq!(std::fs::read(&marker).unwrap(), b"entered");
        std::fs::rename(&marker, project.path().join("previous-guest.marker")).unwrap();
        if tamper_retained_object {
            let mut changed = original;
            *changed.last_mut().unwrap() ^= 1;
            std::fs::write(&retained_path, changed).unwrap();
        }
        let mut retry = Command::new(franken_node_bin());
        retry
            .args([
                "run",
                "app.js",
                "--policy",
                "legacy-risky",
                "--runtime",
                "franken-engine",
                "--engine-bin",
                franken_node_bin(),
                "--frozen-modules",
                "--json",
            ])
            .env("XDG_STATE_HOME", state_home.path())
            .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
            .current_dir(project.path());
        if !tamper_retained_object {
            retry.args([
                "--frozen-module-graph-hash",
                &format!("sha256:{}", "00".repeat(32)),
            ]);
        }
        let refused = retry.output().expect("attempt conflicting frozen launch");
        assert!(
            !refused.status.success(),
            "conflicting source must refuse launch"
        );
        assert!(!marker.exists(), "refused launch must not enter guest code");
        assert_eq!(
            std::fs::read_dir(captures_directory).unwrap().count(),
            captures_before,
            "source refusal must not create an untracked session identity"
        );
        let diagnostics = format!(
            "{}\n{}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        let expected_refusal = if tamper_retained_object {
            "source retention failed"
        } else {
            "operator pin before native-session admission"
        };
        assert!(diagnostics.contains(expected_refusal), "{diagnostics}");
    }
}

#[cfg(unix)]
#[test]
fn runtime_audits_share_one_signed_worker_and_reject_a_torn_provider_tail() {
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;

    let state_home = tempfile::tempdir().unwrap();
    let (project, run) = run_app_with_policy_and_env(
        "require('fs').writeFileSync('worker.marker', 'completed');\n",
        "legacy-risky",
        &["--frozen-modules", "--json"],
        &[("XDG_STATE_HOME", state_home.path().to_str().unwrap())],
    );
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    assert_eq!(
        std::fs::read(project.path().join("worker.marker")).unwrap(),
        b"completed"
    );
    let run: Value = serde_json::from_str(&run.stdout).unwrap();
    let dispatch = &run["dispatch"];
    let nonce = dispatch["runtime_evidence_identity_capture"]["session_nonce"]
        .as_str()
        .unwrap();
    let audit = |name: &str, extra: &[&str]| {
        Command::new(franken_node_bin())
            .args(["runtime", name, "--session", nonce])
            .args(extra)
            .env("XDG_STATE_HOME", state_home.path())
            .current_dir(project.path())
            .output()
            .expect("audit the retained worker in a fresh process")
    };
    let views = ["supervision-audit", "region-quiescence-audit"];
    let mut lifecycle = None;
    for view in views {
        let output = audit(view, &["--json", "--structured-logs-jsonl"]);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let log: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(report["command"], format!("runtime.{view}"));
        assert_eq!(report["source"], "authenticated_native_session");
        assert_eq!(report["session_nonce"], nonce);
        assert_eq!(log["session_nonce"], nonce);
        assert_eq!(log["evidence_class"], "retained_supervisor_observations");
        assert_eq!(report["ok"], true);
        assert_eq!(report["outcome_kind"], "completed");
        assert_eq!(report["external_outcomes"], "not_established");
        assert_eq!(report["restart_policy_verified"], false);
        assert_eq!(report["quiescence_certified"], false);
        assert_eq!(report["historical_completeness"], false);
        let worker = &report["worker_lifecycle"];
        assert!(worker["worker_pid"].as_u64().unwrap() > 0);
        assert!(
            worker["reaped_ms"].as_u64().unwrap()
                <= worker["outcome_observed_ms"].as_u64().unwrap()
        );
        assert!(worker["cancel_sent_ms"].is_null());
        assert!(worker["reconciled_provider_calls"].as_u64().unwrap() >= 1);
        assert_eq!(
            worker["reconciled_provider_calls"],
            report["provider_journal"]["returned_provider_calls"]
        );
        if let Some(first) = lifecycle.replace(worker.clone()) {
            assert_eq!(first, *worker);
        }
        let human = audit(view, &[]);
        assert!(human.status.success());
        let text = String::from_utf8(human.stdout).unwrap();
        assert!(text.contains(nonce) && text.contains("direct worker only"));
    }

    let root = std::path::Path::new(
        dispatch["runtime_evidence_identity_capture_path"]
            .as_str()
            .unwrap(),
    )
    .parent()
    .unwrap()
    .parent()
    .unwrap();
    assert!(root.starts_with(state_home.path()));
    let journal = root.join("session-effect-journals").join(format!(
        "{}.jsonl",
        hex::encode(Sha256::digest(nonce.as_bytes()))
    ));
    std::fs::OpenOptions::new()
        .append(true)
        .open(journal)
        .unwrap()
        .write_all(b"{")
        .unwrap();
    for view in views {
        let output = audit(view, &["--json", "--structured-logs-jsonl"]);
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let log: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(
            report["incomplete_reasons"],
            serde_json::json!(["partial_provider_record"])
        );
        assert_eq!(log["incomplete_reasons"], report["incomplete_reasons"]);
    }
}

#[cfg(unix)]
#[test]
fn runtime_audits_refuse_another_signed_outcome_and_a_synthetic_success() {
    use sha2::{Digest as _, Sha256};

    let state = tempfile::tempdir().unwrap();
    let run = || {
        let (project, output) = run_app_with_policy_and_env(
            "require('fs').writeFileSync('worker.marker', 'completed');\n",
            "legacy-risky",
            &["--json"],
            &[("XDG_STATE_HOME", state.path().to_str().unwrap())],
        );
        assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
        let report: Value = serde_json::from_str(&output.stdout).unwrap();
        let dispatch = &report["dispatch"];
        let nonce = dispatch["runtime_evidence_identity_capture"]["session_nonce"]
            .as_str()
            .unwrap();
        let path = std::path::Path::new(
            dispatch["runtime_evidence_identity_capture_path"]
                .as_str()
                .unwrap(),
        )
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("session-outcomes")
        .join(format!(
            "{}.json",
            hex::encode(Sha256::digest(nonce.as_bytes()))
        ));
        assert!(path.starts_with(state.path()) && path.is_file());
        (project, nonce.to_owned(), path)
    };
    let (project, nonce, receipt) = run();
    let (_other_project, other_nonce, other_receipt) = run();
    assert_ne!(nonce, other_nonce);
    assert_eq!(receipt.parent(), other_receipt.parent());
    let views = ["supervision-audit", "region-quiescence-audit"];
    let audit = |view: &str, args: &[&str]| {
        Command::new(franken_node_bin())
            .args(["runtime", view, "--json"])
            .args(args)
            .env("XDG_STATE_HOME", state.path())
            .current_dir(project.path())
            .output()
            .unwrap()
    };
    for session in [&nonce, &other_nonce] {
        let output = audit(views[0], &["--session", session]);
        assert!(output.status.success(), "{output:?}");
    }
    std::fs::rename(&receipt, receipt.with_extension("original")).unwrap();
    std::fs::copy(other_receipt, &receipt).unwrap();
    for view in views {
        let different = audit(view, &["--session", &nonce]);
        assert!(!different.status.success());
        let refusal: Value = serde_json::from_slice(&different.stdout).unwrap();
        assert_eq!(refusal["ok"], false);
        assert!(refusal["error"].as_str().unwrap().contains("not bound"));
    }
    for view in views {
        let fixture = audit(view, &["--self-test-fixture"]);
        assert!(fixture.status.success(), "{fixture:?}");
        let report: Value = serde_json::from_slice(&fixture.stdout).unwrap();
        assert_eq!(report["source"], "synthetic_self_test_fixture");
        std::fs::write(&receipt, fixture.stdout).unwrap();
        let synthetic = audit(view, &["--session", &nonce]);
        assert!(!synthetic.status.success());
        let refusal: Value = serde_json::from_slice(&synthetic.stdout).unwrap();
        assert_eq!(refusal["ok"], false);
        assert!(
            refusal["error"]
                .as_str()
                .unwrap()
                .contains("decode retained")
        );
    }
}

/// Recover a real signed native run after losing its mutable projection. The
/// offline verifier keeps the root captured before the fault; recovery must
/// preserve every original evidence byte and must not repair local state.
#[cfg(unix)]
#[test]
fn native_session_forensics_recovers_inventory_loss_and_refuses_conflicting_evidence() {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use frankenengine_node::ops::native_session_inventory::NativeSessionAdmission;
    use frankenengine_verifier_sdk::native_session::{
        NativeSessionForensicBundle, verify_native_session_forensics,
    };
    use fsqlite::compat::TransactionExt as _;
    use fsqlite::{Connection, SqliteValue};
    use sha2::{Digest as _, Sha256};

    fn snapshot(root: &Path) -> BTreeMap<PathBuf, (bool, u32, Vec<u8>)> {
        fn visit(
            root: &Path,
            directory: &Path,
            files: &mut BTreeMap<PathBuf, (bool, u32, Vec<u8>)>,
        ) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                assert!(!metadata.file_type().is_symlink());
                let bytes = if metadata.is_dir() {
                    visit(root, &path, files);
                    Vec::new()
                } else {
                    assert!(metadata.is_file());
                    std::fs::read(&path).unwrap()
                };
                files.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    (metadata.is_dir(), metadata.permissions().mode(), bytes),
                );
            }
        }
        let mut files = BTreeMap::new();
        visit(root, root, &mut files);
        files
    }

    for fault in [
        "missing_database",
        "missing_admission",
        "unreadable_database",
        "conflicting_admission",
    ] {
        let state_home = tempfile::tempdir().unwrap();
        let (project, run) = run_app_with_policy_and_env(
            "require('fs').writeFileSync('forensic-effect.marker', 'completed');\n",
            "legacy-risky",
            &["--frozen-modules", "--json"],
            &[("XDG_STATE_HOME", state_home.path().to_str().unwrap())],
        );
        assert_eq!(run.exit_code, Some(0), "{fault}: {}", run.stderr);
        assert_eq!(
            std::fs::read(project.path().join("forensic-effect.marker")).unwrap(),
            b"completed"
        );
        let report: Value = serde_json::from_str(&run.stdout).unwrap();
        let capture = &report["dispatch"]["runtime_evidence_identity_capture"];
        let nonce = capture["session_nonce"].as_str().unwrap();
        let root_bytes: [u8; 32] = hex::decode(
            capture["product_root_verification_key_hex"]
                .as_str()
                .expect("root independently retained from original run"),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let trusted_root = ed25519_dalek::VerifyingKey::from_bytes(&root_bytes).unwrap();
        let destination = tempfile::tempdir().unwrap();
        let export = |filename: &str| {
            Command::new(franken_node_bin())
                .args([
                    "incident",
                    "capture",
                    "--from-session",
                    nonce,
                    "--out",
                    filename,
                    "--json",
                ])
                .env("XDG_STATE_HOME", state_home.path())
                .current_dir(destination.path())
                .output()
                .expect("capture native-session forensic evidence")
        };
        let baseline = export("baseline.json");
        assert!(
            baseline.status.success(),
            "{fault}: {}",
            String::from_utf8_lossy(&baseline.stderr)
        );
        let baseline_report: Value = serde_json::from_slice(&baseline.stdout).unwrap();
        assert_eq!(baseline_report["inventory_projection"], "matched");
        assert!(baseline_report["inventory_diagnostic"].is_null());
        let original = std::fs::read(destination.path().join("baseline.json")).unwrap();
        let verified = verify_native_session_forensics(&original, &trusted_root).unwrap();
        assert!(verified.source_capsule.is_some());
        assert!(verified.durable_journal.is_some());
        assert!(!verified.replay_certified);
        assert!(!verified.quiescence_certified);
        assert!(!verified.historical_completeness);
        let bundle: NativeSessionForensicBundle = serde_json::from_slice(&original).unwrap();
        assert!(bundle.outcome.is_some());
        let admission: NativeSessionAdmission =
            serde_json::from_str(&bundle.admission_json).unwrap();
        let protected_root = admission
            .identity_capture_path
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let record = protected_root
            .join("session-admission-records")
            .join(format!(
                "{}.json",
                hex::encode(Sha256::digest(nonce.as_bytes()))
            ));
        assert_eq!(
            std::fs::read(&record).unwrap(),
            bundle.admission_json.as_bytes()
        );
        std::fs::rename(
            project.path().join("app.js"),
            project.path().join("retained-original-app.js"),
        )
        .unwrap();

        let database = protected_root.join("native-sessions.db");
        let database_backup = tempfile::tempdir().unwrap();
        if fault == "missing_database" || fault == "unreadable_database" {
            for name in [
                "native-sessions.db",
                "native-sessions.db-wal",
                "native-sessions.db-shm",
                "native-sessions.db-journal",
            ] {
                let path = protected_root.join(name);
                if path.exists() {
                    std::fs::rename(&path, database_backup.path().join(name)).unwrap();
                }
            }
            if fault == "unreadable_database" {
                let mut damaged = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&database)
                    .unwrap();
                damaged.write_all(b"invalid SQLite database\n").unwrap();
                damaged.sync_all().unwrap();
            }
        } else {
            let connection = Connection::open(database.to_str().unwrap()).unwrap();
            let mut transaction = connection.transaction().unwrap();
            let nonce_value = SqliteValue::Text(nonce.to_owned().into());
            if fault == "missing_admission" {
                transaction
                    .execute_with_params(
                        "DELETE FROM native_sessions WHERE session_nonce = ?1;",
                        &[nonce_value],
                    )
                    .unwrap();
            } else {
                let mut changed = admission.clone();
                changed
                    .dependency_ids
                    .push("unsigned-dependency".to_owned());
                transaction
                    .execute_with_params(
                        "UPDATE native_sessions SET admission_json = ?1 WHERE session_nonce = ?2;",
                        &[
                            SqliteValue::Text(serde_json::to_string(&changed).unwrap().into()),
                            nonce_value,
                        ],
                    )
                    .unwrap();
            }
            transaction.commit().unwrap();
        }
        // Direct fixture writes can create SQLite sidecars with the process
        // umask. Keep these private before measuring the read-only export so
        // this test exercises projection loss/conflict, not unsafe metadata.
        for name in [
            "native-sessions.db-wal",
            "native-sessions.db-shm",
            "native-sessions.db-journal",
        ] {
            let path = protected_root.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("inspect fixture sidecar {}: {error}", path.display()),
            }
        }
        let before = snapshot(protected_root);
        let recovered = export("recovered.json");
        assert_eq!(
            snapshot(protected_root),
            before,
            "{fault}: read-only export"
        );
        if fault == "conflicting_admission" {
            assert!(!recovered.status.success());
            assert!(!destination.path().join("recovered.json").exists());
            continue;
        }
        assert!(
            recovered.status.success(),
            "{fault}: {}",
            String::from_utf8_lossy(&recovered.stderr)
        );
        let recovered_report: Value = serde_json::from_slice(&recovered.stdout).unwrap();
        assert_eq!(recovered_report["inventory_projection"], fault);
        if fault == "unreadable_database" {
            let diagnostic = recovered_report["inventory_diagnostic"].as_str().unwrap();
            assert!(!diagnostic.is_empty() && diagnostic.len() <= 4096);
        } else {
            assert!(recovered_report["inventory_diagnostic"].is_null());
        }
        let recovered_bytes = std::fs::read(destination.path().join("recovered.json")).unwrap();
        assert_eq!(
            recovered_bytes, original,
            "{fault}: original signed evidence"
        );
        assert_eq!(
            verify_native_session_forensics(&recovered_bytes, &trusted_root).unwrap(),
            verified
        );

        // A missing projection must never make the archive self-authenticating.
        let mut changed = admission.clone();
        changed
            .dependency_ids
            .push("unsigned-dependency".to_owned());
        std::fs::write(&record, serde_json::to_vec(&changed).unwrap()).unwrap();
        let before = snapshot(protected_root);
        let tampered = export("tampered.json");
        assert!(
            !tampered.status.success(),
            "{fault}: unsigned body accepted"
        );
        assert!(!destination.path().join("tampered.json").exists());
        assert_eq!(
            snapshot(protected_root),
            before,
            "{fault}: no evidence repair"
        );
    }
}

/// Keep one real run independently verifiable after compaction retires its
/// original receipts. Export must use retained signed history, even if the
/// operator moves the project source and the external archive copy away.
#[cfg(unix)]
#[test]
fn native_session_forensics_exports_archived_membership_after_compaction() {
    use std::os::unix::fs::PermissionsExt as _;

    use frankenengine_node::ops::native_session_inventory::NativeSessionAdmission;
    use frankenengine_verifier_sdk::native_session::{
        NativeSessionExpectedIdentity, NativeSessionForensicBundle,
        verify_native_session_archive_proof, verify_native_session_forensics,
    };

    let state_home = tempfile::tempdir().unwrap();
    let (project, run) = run_app_with_policy_and_env(
        "require('fs').writeFileSync('archived-effect.marker', 'completed');\n",
        "legacy-risky",
        &["--frozen-modules", "--json"],
        &[("XDG_STATE_HOME", state_home.path().to_str().unwrap())],
    );
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    assert_eq!(
        std::fs::read(project.path().join("archived-effect.marker")).unwrap(),
        b"completed"
    );
    let report: Value = serde_json::from_str(&run.stdout).unwrap();
    let capture = &report["dispatch"]["runtime_evidence_identity_capture"];
    let nonce = capture["session_nonce"].as_str().unwrap();
    let root_bytes: [u8; 32] = hex::decode(
        capture["product_root_verification_key_hex"]
            .as_str()
            .expect("retain trust independently before archiving"),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let trusted_root = ed25519_dalek::VerifyingKey::from_bytes(&root_bytes).unwrap();
    let destination = tempfile::tempdir().unwrap();
    let export = |filename: &str| {
        Command::new(franken_node_bin())
            .args([
                "incident",
                "capture",
                "--from-session",
                nonce,
                "--out",
                filename,
                "--json",
            ])
            .env("XDG_STATE_HOME", state_home.path())
            .current_dir(destination.path())
            .output()
            .expect("export one real native session")
    };
    let baseline = export("original.json");
    assert!(
        baseline.status.success(),
        "{}",
        String::from_utf8_lossy(&baseline.stderr)
    );
    let original = std::fs::read(destination.path().join("original.json")).unwrap();
    let original_facts = verify_native_session_forensics(&original, &trusted_root).unwrap();
    let bundle: NativeSessionForensicBundle = serde_json::from_slice(&original).unwrap();
    let admission: NativeSessionAdmission = serde_json::from_str(&bundle.admission_json).unwrap();
    let expected = NativeSessionExpectedIdentity {
        session_nonce: nonce.to_owned(),
        admission_sha256: original_facts.admission_sha256,
    };

    let archive_directory = tempfile::tempdir().unwrap();
    let compact = Command::new(franken_node_bin())
        .args(["ops", "session-inventory", "compact", "--archive-dir"])
        .arg(archive_directory.path())
        .args([
            "--max-sessions",
            "1",
            "--operator-id",
            "archive-e2e",
            "--reason",
            "retain one real completed session",
            "--json",
        ])
        .env("XDG_STATE_HOME", state_home.path())
        .current_dir(project.path())
        .output()
        .expect("compact real completed native session");
    assert!(
        compact.status.success(),
        "{}",
        String::from_utf8_lossy(&compact.stderr)
    );
    let compact_report: Value = serde_json::from_slice(&compact.stdout).unwrap();
    assert_eq!(compact_report["archived_clean_sessions"], 1);
    let archive_root = compact_report["archive_merkle_root_sha256"]
        .as_str()
        .expect("compaction root pin");
    assert!(
        !admission.identity_capture_path.exists(),
        "original capture was retired"
    );
    let archive_path = std::path::Path::new(compact_report["archive_path"].as_str().unwrap());
    let archive: Value = serde_json::from_slice(&std::fs::read(archive_path).unwrap()).unwrap();
    std::fs::rename(
        archive_path,
        archive_directory.path().join("moved-archive.json"),
    )
    .unwrap();
    std::fs::rename(
        project.path().join("app.js"),
        project.path().join("moved-app.js"),
    )
    .unwrap();

    let archived = export("archived.json");
    assert!(
        archived.status.success(),
        "{}",
        String::from_utf8_lossy(&archived.stderr)
    );
    let archived_report: Value = serde_json::from_slice(&archived.stdout).unwrap();
    assert_eq!(archived_report["format"], "native-session-archive-proof");
    assert_eq!(archived_report["inventory_projection"], "missing_admission");
    let proof_path = destination.path().join("archived.json");
    let proof = std::fs::read(&proof_path).unwrap();
    assert_eq!(
        std::fs::metadata(&proof_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let verified = verify_native_session_archive_proof(
        &proof,
        &trusted_root,
        Some(&expected),
        Some(archive_root),
    )
    .unwrap();
    assert_eq!(verified.matched_session.session_nonce, nonce);
    assert!(verified.identity_capture_verified);
    assert!(verified.source_bound);
    assert!(!verified.original_receipt_signatures_verified);
    assert!(!verified.archive_population_verified);
    assert!(!verified.replay_certified);
    assert!(!verified.quiescence_certified);
    assert!(!verified.historical_completeness);
    let proof_json: Value = serde_json::from_slice(&proof).unwrap();
    assert_eq!(proof_json["signature_hex"], archive["signature_hex"]);
    assert_eq!(
        proof_json["merkle_root_sha256"],
        archive["merkle_root_sha256"]
    );
    assert!(proof_json.get("entries").is_none());
    assert!(
        !export("archived.json").status.success(),
        "existing evidence cannot be replaced"
    );
    assert_eq!(std::fs::read(&proof_path).unwrap(), proof);
}

/// Exercise the product argv -> engine process shape -> native util factory
/// path, not a Node/Bun fallback or a standalone JavaScript reference shim.
#[test]
fn util_parse_args_defaults_to_native_invocation_arguments() {
    for specifier in ["util", "node:util"] {
        let source = format!(
            r#"
const {{ parseArgs }} = require('{specifier}');
const options = {{
  verbose: {{ type: 'boolean', short: 'v' }},
  output: {{ type: 'string', short: 'o' }},
  include: {{ type: 'string', short: 'I', multiple: true }}
}};
const parsed = parseArgs({{ options, allowPositionals: true, tokens: true }});
const nullArgs = parseArgs({{ args: null, options, allowPositionals: true }});
console.log('argv-result:' + JSON.stringify([
  parsed.values.verbose, parsed.values.output, parsed.values.include,
  parsed.positionals, parsed.tokens[0].index,
  nullArgs.values.output, nullArgs.positionals
]));
"#
        );
        let (_workspace, outcome) = run_app_with_policy_and_env(
            &source,
            "balanced",
            &[
                "--",
                "-v",
                "-o",
                "two words",
                "-Ione",
                "-I",
                "two",
                "--",
                "--literal",
                "βeta",
            ],
            &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true")],
        );
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "{specifier}: stdout={} stderr={}",
            outcome.stdout,
            outcome.stderr
        );
        let payload = outcome
            .stdout
            .lines()
            .find_map(|line| line.strip_prefix("argv-result:"))
            .expect("the embedded engine must emit the parsed argument values");
        let actual: Value = serde_json::from_str(payload).expect("guest argument JSON");
        assert_eq!(
            actual,
            serde_json::json!([
                true,
                "two words",
                ["one", "two"],
                ["--literal", "βeta"],
                0,
                "two words",
                ["--literal", "βeta"]
            ]),
            "{specifier} must consume application arguments, not CLI policy flags"
        );
    }
}

#[test]
fn util_parse_args_explicit_arguments_do_not_require_process_authority() {
    let source = r#"
const util = require('node:util');
const options = { output: { type: 'string' } };
const explicit = util.parseArgs({ args: ['--output=explicit'], options });
const empty = util.parseArgs({ args: [], options });
console.log('explicit-argv:' + JSON.stringify([
  explicit.values.output, Object.keys(empty.values).length, empty.positionals.length
]));
"#;
    let (_workspace, outcome) = run_app_with_policy_and_env(
        source,
        "strict",
        &["--", "--unknown-option-must-not-be-read"],
        &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "false")],
    );
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "explicit args must not acquire process authority during lowering or execution: {}",
        outcome.stderr
    );
    assert!(
        outcome
            .stdout
            .lines()
            .any(|line| line == "explicit-argv:[\"explicit\",0,0]"),
        "stdout={} stderr={}",
        outcome.stdout,
        outcome.stderr
    );
}

#[test]
fn util_parse_args_does_not_capture_a_guest_process_binding() {
    let source = r#"
const process = { argv: ['spoof', 'spoof.js', '--output=wrong'] };
const util = require('util');
const result = util.parseArgs({ options: { output: { type: 'string' } } });
console.log('real-argv:' + result.values.output);
console.log('guest-binding:' + process.argv[2]);
"#;
    let (_workspace, outcome) = run_app_with_policy_and_env(
        source,
        "balanced",
        &["--", "--output=real"],
        &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true")],
    );
    assert_eq!(outcome.exit_code, Some(0), "{}", outcome.stderr);
    assert!(outcome.stdout.lines().any(|line| line == "real-argv:real"));
    assert!(
        outcome
            .stdout
            .lines()
            .any(|line| line == "guest-binding:--output=wrong")
    );
}

#[test]
fn util_parse_args_default_arguments_do_not_grant_process_authority() {
    let source = r#"
const util = require('util');
const result = util.parseArgs({ options: { verbose: { type: 'boolean' } } });
console.log('UNAUTHORIZED_ARGV_RESULT:' + JSON.stringify(result));
"#;
    let (_workspace, outcome) = run_app_with_policy_and_env(
        source,
        "strict",
        &["--", "--verbose"],
        &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "false")],
    );
    assert_ne!(
        outcome.exit_code,
        Some(0),
        "process authority must remain denied"
    );
    assert!(!outcome.stdout.contains("UNAUTHORIZED_ARGV_RESULT:"));
    assert!(
        outcome
            .stderr
            .to_ascii_lowercase()
            .contains("ambient authority"),
        "failure must identify the authority boundary, not a generic parser failure: {}",
        outcome.stderr
    );
}

/// bd-reality-20260820-w0fc6.7: default `run` (no degraded-fallback env)
/// executes fixture JS through the embedded engine and surfaces stdout.
#[test]
fn default_run_executes_fixture_js_through_embedded_engine_without_degraded_fallback() {
    let (dir, outcome) = run_app("console.log(\"hello-from-engine\");\n", &[]);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "embedded-engine run must exit 0 without FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK; stderr=\n{}",
        outcome.stderr
    );
    assert!(
        outcome.stdout.contains("hello-from-engine"),
        "guest stdout must include the logged line; stdout=\n{}\nstderr=\n{}",
        outcome.stdout,
        outcome.stderr
    );
    assert!(
        !outcome
            .stderr
            .contains("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK"),
        "must not demand degraded Node/Bun fallback; stderr=\n{}",
        outcome.stderr
    );
    let _workspace = dir;
}

#[test]
fn run_named_package_bin_dispatches_the_declared_command() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"local-cli","main":"app.js","bin":{"format":"format.cjs"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("format.cjs"),
        "console.log('format-bin');",
    )
    .unwrap();
    let output = Command::new(franken_node_bin())
        .args(["run", ".", "--package-bin", "format", "--console-only"])
        .env_remove("FRANKEN_NODE_PROFILE")
        .current_dir(project.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"format-bin\n");
    let (outcome, failure) = run_workspace_json(
        project.path(),
        &["run", ".", "--package-bin", "absent", "--json"],
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert_eq!(failure["schema_version"], "franken-node/run-error-cli/v1");
}

fn profile_selection_workspace(profile: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().expect("profile-selection workspace");
    std::fs::write(
        dir.path().join("app.js"),
        "console.log('profile-selected');\n",
    )
    .expect("write profile-selection app");
    let init = Command::new(franken_node_bin())
        .args([
            "init",
            "--profile",
            profile.unwrap_or("balanced"),
            "--out-dir",
            ".",
        ])
        .env_remove("FRANKEN_NODE_PROFILE")
        .current_dir(dir.path())
        .output()
        .expect("bootstrap profile-selection workspace");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    if profile.is_none() {
        // Keep the real init-provisioned keys while exercising the resolver's
        // default when neither the document nor the environment selects one.
        let config_path = dir.path().join("franken_node.toml");
        let mut config: toml::Value = toml::from_str(
            &std::fs::read_to_string(&config_path).expect("read initialized config"),
        )
        .expect("parse initialized config");
        config
            .as_table_mut()
            .expect("config is a table")
            .remove("profile");
        std::fs::write(
            config_path,
            toml::to_string(&config).expect("serialize config without a profile"),
        )
        .expect("write config without a profile");
    }
    dir
}

fn run_with_profile_sources(
    workspace: &std::path::Path,
    environment_profile: Option<&str>,
    cli_policy: Option<&str>,
) -> RunOutcome {
    let mut command = Command::new(franken_node_bin());
    command
        .args(["run", "app.js", "--json"])
        .env_remove("FRANKEN_NODE_PROFILE")
        .current_dir(workspace);
    if let Some(profile) = environment_profile {
        command.env("FRANKEN_NODE_PROFILE", profile);
    }
    if let Some(policy) = cli_policy {
        command.args(["--policy", policy]);
    }
    let output = command.output().expect("run with selected profile sources");
    RunOutcome {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// A defaulted CLI value used to overwrite both file and environment policy,
/// silently turning configured strict runs into balanced runs. Verify the
/// actual engine budget and signed receipt as well as the preflight label.
#[test]
fn run_profile_selection_preserves_file_environment_and_explicit_cli_precedence() {
    for (file_profile, environment_profile, cli_policy, expected) in [
        (Some("strict"), None, None, "strict"),
        (Some("balanced"), Some("strict"), None, "strict"),
        (Some("strict"), Some("strict"), Some("balanced"), "balanced"),
        (Some("balanced"), None, Some("STRICT"), "strict"),
        (None, None, None, "balanced"),
    ] {
        let dir = profile_selection_workspace(file_profile);
        let outcome = run_with_profile_sources(dir.path(), environment_profile, cli_policy);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "file={file_profile:?}, env={environment_profile:?}, CLI={cli_policy:?}: {}",
            outcome.stderr
        );
        let report = last_json_document(&outcome.stdout);
        assert_eq!(report["preflight"]["policy_mode"], expected);
        assert_eq!(report["receipt"]["profile"], expected);
        assert_eq!(report["receipt"]["policy_mode"], expected);
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            "profile-selected\n"
        );
        let expected_token_budget = if expected == "strict" { 32_768 } else { 65_536 };
        assert_eq!(
            report["dispatch"]["engine_decision"]["parser_budget"]["max_token_count"],
            expected_token_budget,
            "the actual engine configuration must follow the selected profile"
        );
    }
}

#[test]
fn receipt_lookup_reselects_the_file_profile_and_reads_the_current_key() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use frankenengine_node::observability::evidence_ledger::{
        EvidenceEntry, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;

    let dir = profile_selection_workspace(Some("balanced"));
    let root = dir.path();
    let path = root.join("franken_node.toml");
    let base = std::fs::read_to_string(&path)?;
    let launch_key = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
    std::fs::write(root.join("launch.key"), hex::encode(launch_key.to_bytes()))?;
    let launch = format!(
        "{base}\n[profiles.strict.security]\ndecision_receipt_signing_key_path = 'launch.key'\n"
    );
    std::fs::write(root.join("explicit.toml"), &launch)?;
    std::fs::write(
        &path,
        format!(
            "{launch}\n[profiles.balanced.security]\ndecision_receipt_signing_key_path = 'current.key'\n"
        ),
    )?;

    // The operator's receipt lookup uses its own default file and profile,
    // independently of the launch's CLI override and explicit config.
    for (index, seed) in [31_u8, 32].into_iter().enumerate() {
        let current = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        std::fs::write(root.join("current.key"), hex::encode(current.to_bytes()))?;
        let mut command = Command::new(franken_node_bin());
        command
            .current_dir(root)
            .env_remove("FRANKEN_NODE_PROFILE")
            .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
            .args(["run", "app.js", "--json", "--policy", "strict"]);
        if index == 1 {
            command.args(["--config", "explicit.toml"]);
        }
        let output = command.output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["receipt"]["profile"], "strict");
        let entries = DurableEvidenceLedger::open_default(root)?.entries_json()?;
        assert_eq!(entries.len(), index + 1);
        let entry: EvidenceEntry =
            serde_json::from_str(entries.last().context("no run decision")?)?;
        assert_eq!(report["receipt"]["receipt_id"], entry.decision_id);
        assert_eq!(
            report["receipt"]["receipt_hash"],
            entry.payload["receipt_hash"]
        );
        assert!(verify_evidence_entry(&entry, &current.verifying_key()).is_ok());
        assert!(verify_evidence_entry(&entry, &launch_key.verifying_key()).is_err());
    }
    Ok(())
}

/// An omitted --policy must retain strict's real admission rule, not merely
/// print "strict" on a receipt while allowing the high-risk dependency.
#[test]
fn run_profile_selection_enforces_configured_and_environment_strict_admission() {
    for (file_profile, environment_profile) in [("strict", None), ("balanced", Some("strict"))] {
        let dir = profile_selection_workspace(Some(file_profile));
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"profile-admission","version":"1.0.0","dependencies":{"lodahs":"1.0.0"}}"#,
        )
        .expect("write dependency that the real offline scan detects as a typosquat");
        let scan = Command::new(franken_node_bin())
            .args(["trust", "scan", ".", "--json"])
            .env_remove("FRANKEN_NODE_PROFILE")
            .current_dir(dir.path())
            .output()
            .expect("scan high-risk dependency");
        assert!(
            scan.status.success(),
            "trust scan failed: {}",
            String::from_utf8_lossy(&scan.stderr)
        );

        let strict = run_with_profile_sources(dir.path(), environment_profile, None);
        assert_ne!(
            strict.exit_code,
            Some(0),
            "strict must refuse the dependency"
        );
        let blocked = last_json_document(&strict.stdout);
        assert_eq!(blocked["policy_mode"], "strict");
        assert_eq!(blocked["verdict"]["status"], "blocked");
        assert!(
            blocked["verdict"]["violations"]
                .as_array()
                .is_some_and(|violations| violations.iter().any(|violation| {
                    violation["kind"] == "high_risk" && violation["extension_id"] == "npm:lodahs"
                })),
            "strict must enforce the trust card's high-risk finding: {blocked}"
        );
        assert!(blocked.get("dispatch").is_none());
        assert!(!strict.stdout.contains("profile-selected"));

        let balanced = run_with_profile_sources(dir.path(), environment_profile, Some("balanced"));
        assert_eq!(balanced.exit_code, Some(0), "{}", balanced.stderr);
        let admitted = last_json_document(&balanced.stdout);
        assert_eq!(admitted["preflight"]["policy_mode"], "balanced");
        assert_eq!(admitted["preflight"]["verdict"]["status"], "passed");
        assert_eq!(admitted["receipt"]["policy_mode"], "balanced");
        assert_eq!(admitted["receipt"]["profile"], "balanced");
        assert_eq!(
            admitted["dispatch"]["captured_output"]["stdout"],
            "profile-selected\n"
        );
        assert!(
            admitted["preflight"]["verdict"]["warnings"]
                .as_array()
                .is_some_and(|warnings| warnings.iter().any(|warning| warning
                    .as_str()
                    .is_some_and(|text| text.contains("npm:lodahs") && text.contains("risk")))),
            "an explicit balanced override must retain the risk warning: {admitted}"
        );
    }
}

/// HostIo and telemetry behind one killable session boundary. A loopback server
/// confirms that an HTTP effect reached its real socket, then withholds the
/// response; the parent deadline must still kill/reap the worker before returning.
#[cfg(target_os = "linux")]
#[test]
fn native_timeout_reaps_a_worker_stuck_in_admitted_http_io() {
    assert_native_interruption_retains_admitted_http_io(NativeInterruptionFault::Timeout);
}

/// A worker killed by the OS cannot finalize its effects. The supervisor must
/// still persist its authenticated admission and observed WAL, without counting
/// that process death as an engine-reported panic or certifying replay.
#[cfg(target_os = "linux")]
#[test]
fn native_worker_sigkill_preserves_admitted_http_io_and_durable_evidence() {
    assert_native_interruption_retains_admitted_http_io(NativeInterruptionFault::WorkerSigkill);
}

/// The supervisor cannot publish a terminal receipt after SIGKILL. Its
/// pre-entry frozen sources and pre-provider journal must already survive, and
/// losing the authenticated parent channel must stop the worker without a
/// fabricated terminal outcome.
#[cfg(target_os = "linux")]
#[test]
fn native_supervisor_sigkill_preserves_durable_provider_prefix_without_terminal_receipt() {
    assert_native_interruption_retains_admitted_http_io(NativeInterruptionFault::SupervisorSigkill);
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum NativeInterruptionFault {
    Timeout,
    WorkerSigkill,
    SupervisorSigkill,
}

#[cfg(target_os = "linux")]
fn assert_native_interruption_retains_admitted_http_io(fault: NativeInterruptionFault) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::process::CommandExt;
    use std::sync::mpsc;

    const ENGINE_TIMEOUT: Duration = Duration::from_secs(10);
    const ADMISSION_DEADLINE: Duration = Duration::from_secs(15);
    const OUTER_DEADLINE: Duration = Duration::from_secs(25);
    let kill_worker = matches!(fault, NativeInterruptionFault::WorkerSigkill);
    // The supervisor-loss case must stop through channel liveness, well
    // before its configured execution deadline could explain worker exit.
    let engine_timeout = if matches!(fault, NativeInterruptionFault::SupervisorSigkill) {
        Duration::from_secs(60)
    } else {
        ENGINE_TIMEOUT
    };
    let expected_terminal = if kill_worker {
        "worker_exit_indeterminate"
    } else {
        "timeout_indeterminate"
    };
    let expected_error = if kill_worker {
        "worker exited unexpectedly"
    } else {
        "timed out"
    };

    fn fixed_binary(candidates: &[&'static str]) -> &'static str {
        candidates
            .iter()
            .copied()
            .find(|path| std::path::Path::new(path).is_file())
            .expect("required fixed system binary is available")
    }

    fn process_start_time(pid: u32) -> Option<String> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields_after_command = stat.rsplit_once(") ")?.1;
        fields_after_command
            .split_whitespace()
            .nth(19)
            .map(str::to_string)
    }

    fn direct_worker_identity(parent_pid: u32) -> Option<(u32, String)> {
        let children_path = format!("/proc/{parent_pid}/task/{parent_pid}/children");
        let children = std::fs::read_to_string(children_path).ok()?;
        children.split_whitespace().find_map(|pid| {
            let pid = pid.parse::<u32>().ok()?;
            process_start_time(pid).map(|start_time| (pid, start_time))
        })
    }

    fn process_identity_has_exited(pid: u32, expected_start: &str) -> bool {
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        };
        let Some((_, fields)) = stat.rsplit_once(") ") else {
            return false;
        };
        let fields: Vec<_> = fields.split_whitespace().collect();
        let (Some(state), Some(start)) = (fields.first(), fields.get(19)) else {
            return false;
        };
        // An orphan may remain as a zombie until PID 1 reaps it. That process
        // can no longer execute; this is no claim about unrelated descendants.
        *start != expected_start || matches!(*state, "Z" | "X" | "x")
    }

    fn kill_test_process_tree(child: &mut std::process::Child) {
        // The product worker deliberately creates a nested process group, so
        // kill direct descendants first if the OUTER test deadline ever wins.
        // This is test-harness cleanup only; the passing path never calls it.
        let children_path = format!("/proc/{}/task/{}/children", child.id(), child.id());
        if let Ok(children) = std::fs::read_to_string(children_path) {
            let kill = fixed_binary(&["/bin/kill", "/usr/bin/kill"]);
            for pid in children.split_whitespace() {
                let _ = Command::new(kill)
                    .args(["-KILL", "--", pid])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let kill = fixed_binary(&["/bin/kill", "/usr/bin/kill"]);
        let _ = Command::new(kill)
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = child.wait();
    }

    let dir = tempfile::TempDir::new().expect("timeout fixture tempdir");
    let app_path = dir.path().join("app.js");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind timeout sink");
    listener
        .set_nonblocking(true)
        .expect("make timeout sink accept bounded");
    let sink_addr = listener.local_addr().expect("timeout sink address");
    let (admitted_tx, admitted_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    std::fs::write(
        &app_path,
        format!(
            "require('fs').writeFileSync('entered.marker', 'entered');\n\
             require('http').get('http://{sink_addr}/', (res) => {{\n\
               require('fs').writeFileSync('after.marker', res.body);\n\
             }});\n"
        ),
    )
    .expect("write admitted-effect fixture");

    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "legacy-risky", "--out-dir", "."])
        .current_dir(dir.path())
        .output()
        .expect("bootstrap timeout workspace");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let config_path = dir.path().join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&std::fs::read_to_string(&config_path).expect("read initialized config"))
            .expect("parse initialized config");
    config.security.network_policy.allowlist.push(
        frankenengine_node::config::NetworkAllowlistEntry {
            host: "127.0.0.1".to_string(),
            port: Some(sink_addr.port()),
            reason: "bd-wwjxn real admitted-effect timeout regression".to_string(),
        },
    );
    std::fs::write(
        &config_path,
        config.to_toml().expect("serialize timeout config"),
    )
    .expect("write timeout config");

    // Start the server deadline only after fixture initialization; otherwise a
    // slow debug/CI init could consume the accept budget before the product is
    // even spawned.
    let server = std::thread::spawn(move || {
        let accept_started = Instant::now();
        let (mut stream, _peer) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && accept_started.elapsed() < ADMISSION_DEADLINE =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept admitted HTTP effect: {error}"),
            }
        };
        stream
            .set_nonblocking(false)
            .expect("make accepted timeout connection blocking");
        stream
            .set_read_timeout(Some(ADMISSION_DEADLINE))
            .expect("set timeout sink read deadline");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("bound the late response write");
        let mut request = Vec::new();
        stream
            .read_to_end(&mut request)
            .expect("read half-closed guest HTTP request");
        admitted_tx
            .send(request)
            .expect("publish admitted HTTP effect");
        release_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("test releases the deliberately withheld response");
        let write_result = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntoo-late",
        );
        let _ = stream.flush();
        write_result
    });

    let mut command = Command::new(franken_node_bin());
    command
        .args([
            "run",
            "app.js",
            "--policy",
            "legacy-risky",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--json",
        ])
        .current_dir(dir.path())
        .env(
            "FRANKEN_ENGINE_TIMEOUT_SECS",
            engine_timeout.as_secs().to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if matches!(fault, NativeInterruptionFault::SupervisorSigkill) {
        // No --capture-replay is requested: pre-entry source retention belongs
        // to ordinary frozen supervision, including abrupt parent loss.
        command.arg("--frozen-modules");
    }
    let started = Instant::now();
    let mut child = command.spawn().expect("spawn product timeout run");

    let admitted_request = match admitted_rx.recv_timeout(ADMISSION_DEADLINE) {
        Ok(request) => request,
        Err(error) => {
            kill_test_process_tree(&mut child);
            let mut stderr = String::new();
            if let Some(mut diagnostics) = child.stderr.take() {
                let _ = diagnostics.read_to_string(&mut stderr);
            }
            let _ = release_tx.send(());
            let _ = server.join();
            panic!("product run never admitted the HTTP effect: {error}; stderr: {stderr}");
        }
    };
    if !admitted_request.starts_with(b"GET / HTTP/1.1\r\n") {
        kill_test_process_tree(&mut child);
        let _ = release_tx.send(());
        let _ = server.join();
        panic!("the sink must observe the genuine lowered HTTP request");
    }
    let (worker_pid, worker_start_time) = match direct_worker_identity(child.id()) {
        Some(identity) => identity,
        None => {
            kill_test_process_tree(&mut child);
            let _ = release_tx.send(());
            let _ = server.join();
            panic!("the admitted effect must belong to the direct native-session worker");
        }
    };

    if matches!(fault, NativeInterruptionFault::SupervisorSigkill) {
        use frankenengine_node::ops::engine_dispatcher::RuntimeEvidenceIdentityCapture;
        use frankenengine_node::ops::native_session_inventory::{
            NativeSessionForensicStatus, read_local_native_session_forensics,
        };
        use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
        use std::os::unix::process::ExitStatusExt as _;

        // Pin the trust anchor while the admitted run is alive, using its
        // product-authenticated inventory and original identity capture. No
        // key or identity from the later export is allowed to establish trust.
        let captured: anyhow::Result<_> = (|| {
            let project = dir.path().canonicalize()?;
            let entrypoint = app_path.canonicalize()?;
            let report = read_local_native_session_forensics(Some(&project))?;
            let matching: Vec<_> = report
                .records
                .iter()
                .filter(|record| {
                    record.admission.project_root == project
                        && record.admission.entrypoint == entrypoint
                })
                .collect();
            let [record] = matching.as_slice() else {
                anyhow::bail!("the live project must have exactly one authenticated admission");
            };
            anyhow::ensure!(
                record.status == NativeSessionForensicStatus::PendingLivenessUnknown
                    && record.outcome.is_none(),
                "the blocked live call must not have a terminal supervisor observation"
            );
            anyhow::ensure!(
                record.admission.source_capsule.is_some(),
                "the frozen worker reached the HTTP sink without pre-entry retained sources"
            );
            anyhow::ensure!(
                !report
                    .source_errors
                    .iter()
                    .any(|error| error.session_nonce.as_deref()
                        == Some(record.admission.session_nonce.as_str())),
                "the selected live admission has invalid retained evidence"
            );
            let journal = record.durable_journal.as_ref().ok_or_else(|| {
                anyhow::anyhow!("the HTTP provider ran without a retained durable journal")
            })?;
            anyhow::ensure!(
                journal.admitted_provider_calls >= 2
                    && journal.returned_provider_calls >= 1
                    && journal.indeterminate_provider_calls == 1
                    && !journal.trailing_partial_record,
                "the real HTTP sink must already have a complete durable admission prefix"
            );
            let capture: RuntimeEvidenceIdentityCapture =
                serde_json::from_slice(&std::fs::read(&record.admission.identity_capture_path)?)?;
            anyhow::ensure!(
                capture.session_nonce == record.admission.session_nonce
                    && capture.product_root_key_id == record.admission.product_root_key_id
                    && format!("ed25519:{}", capture.product_root_verification_key_hex)
                        == record.admission.product_root_key_id,
                "the original capture must match the independently authenticated admission"
            );
            let root_bytes: [u8; 32] = hex::decode(&capture.product_root_verification_key_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("captured root key length"))?;
            let trusted_root = ed25519_dalek::VerifyingKey::from_bytes(&root_bytes)?;
            capture.verify_with_product_root(&trusted_root)?;
            let pid = Pid::from_raw(i32::try_from(worker_pid)?)
                .ok_or_else(|| anyhow::anyhow!("invalid worker PID"))?;
            let worker_handle = pidfd_open(pid, PidfdFlags::empty())?;
            anyhow::ensure!(
                process_start_time(worker_pid).as_deref() == Some(worker_start_time.as_str()),
                "worker identity changed while pinning the SIGKILL cleanup handle"
            );
            anyhow::ensure!(
                !process_identity_has_exited(worker_pid, &worker_start_time),
                "the exact worker must still be alive before the supervisor-loss fault"
            );
            Ok((
                record.admission.clone(),
                trusted_root,
                journal.head_record_sha256.clone(),
                worker_handle,
            ))
        })();
        let (admission, trusted_root, original_journal_head, worker_handle) = match captured {
            Ok(captured) => captured,
            Err(error) => {
                kill_test_process_tree(&mut child);
                let _ = release_tx.send(());
                let _ = server.join();
                panic!("cannot authenticate the live admission before supervisor loss: {error:#}");
            }
        };

        // Kill only the owned supervisor Child, never its group or the worker.
        // Its unreaped child identity cannot be recycled before this signal.
        if let Err(error) = child.kill() {
            let _ = pidfd_send_signal(&worker_handle, Signal::KILL);
            kill_test_process_tree(&mut child);
            let _ = release_tx.send(());
            let _ = server.join();
            panic!("failed to SIGKILL the owned native supervisor: {error}");
        }
        let parent_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if started.elapsed() < OUTER_DEADLINE => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) | Err(_) => break None,
            }
        };
        let worker_wait_started = Instant::now();
        let worker_stopped_on_parent_loss = loop {
            if process_identity_has_exited(worker_pid, &worker_start_time) {
                break true;
            }
            if worker_wait_started.elapsed() >= Duration::from_secs(5)
                || started.elapsed() >= OUTER_DEADLINE
            {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if !worker_stopped_on_parent_loss {
            // Failure cleanup targets the pinned original process even if its
            // numeric PID is later recycled. It cannot make this test pass.
            let _ = pidfd_send_signal(&worker_handle, Signal::KILL);
        }
        let entered_before_release = dir.path().join("entered.marker").is_file();
        let callback_absent_before_release = !dir.path().join("after.marker").exists();
        let release_result = release_tx.send(());
        let server_result = server.join();
        std::thread::sleep(Duration::from_millis(100));
        let callback_absent_after_release = !dir.path().join("after.marker").exists();
        // Perform assertions only after releasing the bounded HTTP fixture,
        // so an unexpected failure cannot strand its request or a live worker.
        assert_eq!(
            parent_status.and_then(|status| status.signal()),
            Some(9),
            "the supervisor must end from the injected SIGKILL"
        );
        assert!(
            worker_stopped_on_parent_loss,
            "the exact worker must stop on parent-channel loss before the 60-second engine deadline"
        );
        assert!(started.elapsed() < OUTER_DEADLINE);
        assert!(
            entered_before_release
                && callback_absent_before_release
                && callback_absent_after_release,
            "the initial filesystem effect must persist and the withheld HTTP callback must never run"
        );
        release_result.expect("release the response after parent and worker exit");
        let _late_response_result = server_result.expect("join supervisor-loss HTTP sink");

        std::fs::rename(&app_path, dir.path().join("retained-original-app.js"))
            .expect("move the original source before forensic export");
        let export_directory = tempfile::tempdir().expect("independent forensic destination");
        let (exported, report) = run_workspace_json(
            export_directory.path(),
            &[
                "incident",
                "capture",
                "--from-session",
                &admission.session_nonce,
                "--out",
                "parent-loss.fnforensics.json",
                "--json",
            ],
        );
        assert_eq!(exported.exit_code, Some(0), "{}", exported.stderr);
        assert_eq!(
            report["verification"]["schema_version"],
            "franken-node/native-session-forensics/v3"
        );
        assert_eq!(report["verification"]["outcome_kind"], "pending");
        for view in ["supervision-audit", "region-quiescence-audit"] {
            let (output, audit) = run_workspace_json(
                export_directory.path(),
                &[
                    "runtime",
                    view,
                    "--session",
                    &admission.session_nonce,
                    "--json",
                ],
            );
            assert_ne!(output.exit_code, Some(0));
            assert_eq!(audit["outcome_kind"], "pending");
            assert_eq!(audit["ok"], false);
            assert_eq!(audit["external_outcomes"], "not_established");
            assert_eq!(audit["provider_journal"]["indeterminate_provider_calls"], 1);
            let gaps = audit["incomplete_reasons"].as_array().unwrap();
            for gap in [
                "missing_signed_outcome",
                "worker_reap_unproven",
                "outstanding_provider_calls",
            ] {
                assert!(gaps.iter().any(|reason| reason == gap), "{audit}");
            }
        }
        let exported_path = export_directory.path().join("parent-loss.fnforensics.json");
        let bytes = std::fs::read(&exported_path).expect("read parent-loss forensic artifact");
        let verified = frankenengine_verifier_sdk::native_session::verify_native_session_forensics(
            &bytes,
            &trusted_root,
        )
        .expect("independent SDK authenticates the pre-effect evidence against the pre-kill root");
        assert_eq!(verified.session_nonce, admission.session_nonce);
        assert_eq!(verified.outcome_kind, "pending");
        assert!(verified.observed_at.is_none() && verified.process_observation.is_none());
        assert_eq!(verified.completed_provider_calls, None);
        assert_eq!(verified.indeterminate_provider_calls, None);
        let source_binding = admission
            .source_capsule
            .as_ref()
            .expect("source commitment captured before supervisor loss");
        let source_summary = verified
            .source_capsule
            .as_ref()
            .expect("independently authenticated original frozen sources");
        assert_eq!(
            source_summary.graph_input_hash,
            source_binding.graph_input_hash
        );
        assert_eq!(source_summary.capsule_bytes, source_binding.capsule_bytes);
        assert!(!source_summary.graph_hash_recomputed);
        assert!(
            !verified.replay_certified
                && !verified.quiescence_certified
                && !verified.historical_completeness
        );
        let durable = verified
            .durable_journal
            .expect("authenticated durable provider prefix");
        assert!(durable.admitted_provider_calls >= 2 && durable.returned_provider_calls >= 1);
        assert_eq!(durable.indeterminate_provider_calls, 1);
        assert_eq!(durable.head_record_sha256, original_journal_head);
        assert!(!durable.trailing_partial_record);
        assert!(
            !durable.replay_certified
                && !durable.quiescence_certified
                && !durable.historical_completeness
        );
        let bundle: frankenengine_verifier_sdk::native_session::NativeSessionForensicBundle =
            serde_json::from_slice(&bytes).expect("portable parent-loss bundle");
        assert!(
            bundle.outcome.is_none(),
            "SIGKILL cannot manufacture a supervisor terminal receipt"
        );
        assert!(bundle.source_capsule_base64.is_some());
        let exported_admission: frankenengine_node::ops::native_session_inventory::NativeSessionAdmission =
            serde_json::from_str(&bundle.admission_json).expect("original signed admission");
        assert_eq!(exported_admission, admission);
        let events: Vec<Value> = bundle
            .journal_jsonl
            .expect("retained raw journal")
            .lines()
            .map(|line| {
                let envelope: Value =
                    serde_json::from_str(line).expect("verified journal envelope");
                let payload: Value = serde_json::from_str(
                    envelope["payload_json"]
                        .as_str()
                        .expect("signed raw payload"),
                )
                .expect("verified journal payload");
                payload["event"].clone()
            })
            .collect();
        let filesystem_sequence = events
            .iter()
            .find(|event| event["kind"] == "admitted" && event["effect_kind"] == "fs_write")
            .and_then(|event| event["sequence"].as_u64())
            .expect("initial marker write was durably admitted");
        let http_sequence = events
            .iter()
            .find(|event| event["kind"] == "admitted" && event["effect_kind"] == "network_request")
            .and_then(|event| event["sequence"].as_u64())
            .expect("actual HTTP request was durably admitted");
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "provider_returned"
                    && event["sequence"] == filesystem_sequence)
        );
        assert!(
            !events
                .iter()
                .any(|event| event["kind"] == "provider_returned"
                    && event["sequence"] == http_sequence),
            "the withheld HTTP effect must remain indeterminate"
        );
        let after = read_local_native_session_forensics(Some(&admission.project_root))
            .expect("rediscover retained evidence without the original source");
        let retained = after
            .records
            .iter()
            .find(|record| record.admission.session_nonce == admission.session_nonce)
            .expect("the same pending launch remains discoverable");
        assert_eq!(
            retained.status,
            NativeSessionForensicStatus::PendingLivenessUnknown
        );
        assert!(retained.outcome.is_none());
        assert_eq!(
            retained
                .durable_journal
                .as_ref()
                .unwrap()
                .head_record_sha256,
            original_journal_head
        );
        assert!(!after.quiescence_certified && !after.replay_certified);
        assert!(!app_path.exists() && !dir.path().join("after.marker").exists());
        let (coverage, report) = run_workspace_json(
            dir.path(),
            &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
        );
        assert_ne!(coverage.exit_code, Some(0), "{report}");
        assert_eq!(report["retained_population_complete"], false);
        assert_eq!(report["historical_completeness"], false);
        assert!(
            report["native_session_inventory"]["unresolved_sessions"]
                .as_array()
                .expect("coverage retains supervisor-loss admissions")
                .iter()
                .any(|session| {
                    session["session_nonce"] == admission.session_nonce
                        && session["status"] == "pending_liveness_unknown"
                        && session["replay_certified"] == false
                        && session["durable_journal"]["indeterminate_provider_calls"] == 1
                }),
            "a supervisor lost before every run receipt must remain in coverage: {report}"
        );
        assert_eq!(report["high_severity_events"], 0);
        assert!(report["replay_coverage"].is_null());
        return;
    }

    if kill_worker {
        if process_start_time(worker_pid).as_deref() != Some(worker_start_time.as_str()) {
            kill_test_process_tree(&mut child);
            let _ = release_tx.send(());
            let _ = server.join();
            panic!("the admitted worker identity changed before the SIGKILL fault");
        }
        let killed = Command::new(fixed_binary(&["/bin/kill", "/usr/bin/kill"]))
            .args(["-KILL", "--", &worker_pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !killed.is_ok_and(|status| status.success()) {
            kill_test_process_tree(&mut child);
            let _ = release_tx.send(());
            let _ = server.join();
            panic!("failed to deliver SIGKILL to the admitted native worker");
        }
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= OUTER_DEADLINE => {
                kill_test_process_tree(&mut child);
                let _ = release_tx.send(());
                let _ = server.join();
                panic!("product timeout exceeded the {OUTER_DEADLINE:?} outer test deadline");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                kill_test_process_tree(&mut child);
                let _ = release_tx.send(());
                let _ = server.join();
                panic!("failed polling product timeout run: {error}");
            }
        }
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("timeout stderr pipe")
        .read_to_string(&mut stderr)
        .expect("read timeout diagnostic");
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .expect("timeout stdout pipe")
        .read_to_string(&mut stdout)
        .expect("read timeout effect evidence");
    let elapsed = started.elapsed();
    let entered_before_timeout = dir.path().join("entered.marker").is_file();
    let callback_absent_before_release = !dir.path().join("after.marker").exists();
    let worker_identity_gone_before_release =
        process_start_time(worker_pid).as_deref() != Some(worker_start_time.as_str());

    // Only after the CLI has returned do we release a valid response. The
    // write may succeed into the kernel buffer or fail because the peer was
    // killed; either way, no guest callback can still consume it.
    release_tx.send(()).expect("release withheld response");
    let _late_response_result = server.join().expect("join timeout sink");
    std::thread::sleep(Duration::from_millis(100));
    let callback_absent_after_release = !dir.path().join("after.marker").exists();

    assert!(!status.success(), "the interrupted session must fail");
    assert!(
        stderr.to_ascii_lowercase().contains(expected_error),
        "the original interruption must remain typed and actionable: {stderr}"
    );
    let evidence: Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!(
            "timeout must surface structured interrupted-effect evidence: {error}; stdout={stdout}; stderr={stderr}"
        )
    });
    assert_eq!(
        evidence.get("schema_version").and_then(Value::as_str),
        Some("franken-node/native-effect-interruption-evidence/v1")
    );
    assert_eq!(
        evidence.get("terminal_state").and_then(Value::as_str),
        Some(expected_terminal)
    );
    assert_eq!(
        evidence.get("replay_certified").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        evidence.get("journal_complete").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        evidence
            .get("interrupted_effect_count")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        evidence
            .get("completed_effect_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 1,
        "the pre-timeout filesystem marker must have a returned-provider WAL pair: {evidence:#}"
    );
    let interrupted = evidence
        .get("entries")
        .and_then(Value::as_array)
        .and_then(|entries| {
            entries.iter().find(|entry| {
                entry.get("effect_kind").and_then(Value::as_str) == Some("network_request")
                    && entry.get("state").and_then(Value::as_str)
                        == Some("interrupted_indeterminate")
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "the admitted HTTP effect must remain explicitly indeterminate, never allowed/denied: {evidence:#}"
            )
        });
    assert!(
        interrupted
            .get("request_hash")
            .and_then(Value::as_str)
            .is_some_and(|hash| hash.starts_with("sha256:") && hash.len() == 71)
    );
    assert!(
        interrupted.get("policy_outcome").is_none()
            && interrupted.get("allowed").is_none()
            && interrupted.get("denied").is_none(),
        "interrupted WAL evidence must not masquerade as finalized ledger semantics"
    );
    assert!(
        (kill_worker || elapsed >= ENGINE_TIMEOUT) && elapsed < OUTER_DEADLINE,
        "interruption handling must be bounded: {elapsed:?}"
    );
    assert!(
        entered_before_timeout,
        "the pre-request marker proves guest execution reached the effect site"
    );
    assert!(
        callback_absent_before_release,
        "no response callback effect may survive timeout"
    );
    assert!(
        worker_identity_gone_before_release,
        "the timed-out native-session worker identity must be gone before the CLI returns"
    );
    assert!(
        callback_absent_after_release,
        "the released response must not revive a timed-out guest callback"
    );

    // Persistence is checked only after the real server and worker cleanup
    // above, so a failed assertion cannot leave the admitted request hanging.
    // The parent owns this WAL prefix; it never becomes a finalized effect
    // ledger or a claim that the interrupted guest produced no console.
    assert_eq!(evidence["success"], false);
    assert_eq!(evidence["guest_output_available"], false);
    assert!(
        evidence["error"]
            .as_str()
            .is_some_and(|error| error.to_ascii_lowercase().contains(expected_error)),
        "the original interruption remains the run's error: {evidence}"
    );
    assert_eq!(evidence["dispatch"]["runtime"], "franken_engine");
    assert!(evidence["dispatch"]["host_effect_ledger"].is_null());
    assert!(evidence["dispatch"]["engine_decision"].is_null());
    assert!(evidence["dispatch"]["sentinel"].is_null());
    assert!(evidence.get("allowed_count").is_none());
    assert!(evidence.get("denied_count").is_none());

    let typed_wal: frankenengine_node::ops::engine_dispatcher::NativeEffectInterruptionEvidence =
        serde_json::from_value(evidence["receipt"]["interruption_evidence"].clone())
            .expect("the original typed parent WAL");
    let wal = serde_json::to_value(&typed_wal).expect("serialize every typed WAL field");
    for (field, value) in wal.as_object().expect("typed WAL object") {
        assert_eq!(
            evidence.get(field),
            Some(value),
            "the CLI envelope must preserve the exact typed WAL field {field}"
        );
    }
    let project_root = dir
        .path()
        .canonicalize()
        .expect("canonical interrupted project");
    let inventory =
        frankenengine_node::ops::native_session_inventory::read_local_native_session_inventory(
            Some(&project_root),
        )
        .expect("reopen the signed native-session observation");
    let inventory_record = inventory
        .records
        .iter()
        .find(|record| record.admission.session_nonce == typed_wal.session_nonce)
        .expect("the interrupted worker remains in the durable session inventory");
    let outcome = inventory_record
        .outcome
        .as_ref()
        .expect("worker termination has a signed outcome");
    assert_eq!(
        outcome.kind,
        frankenengine_node::ops::native_session_inventory::NativeSessionOutcomeKind::Interrupted
    );
    assert_eq!(
        outcome.process,
        frankenengine_node::ops::native_session_inventory::NativeSessionProcessObservation::WorkerReaped
    );
    assert!(outcome.panic_evidence.is_none());
    let frankenengine_node::ops::native_session_inventory::NativeSessionEffectObservation::Interrupted {
        evidence: retained,
    } = &outcome.effects
    else {
        panic!("the signed outcome must retain the interrupted WAL");
    };
    assert_eq!(retained.as_ref(), &typed_wal);
    assert!(!inventory.quiescence_certified);

    let receipt = &evidence["receipt"];
    assert_eq!(receipt["runtime_used"], "franken_engine");
    assert_eq!(receipt["exit_code"], 1);
    assert_eq!(receipt["execution_failure"], evidence["error"]);
    assert_eq!(receipt["interruption_evidence"], wal);
    assert!(
        receipt["incident_capture"].is_null(),
        "indeterminate provider state cannot auto-produce certified replay evidence"
    );
    let receipt_id = receipt["receipt_id"].as_str().expect("timeout receipt ID");
    let receipt_path = dir.path().join(
        evidence["receipt_path"]
            .as_str()
            .expect("timeout names its durable receipt"),
    );
    let stored_receipt: Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).expect("read timeout receipt"))
            .expect("timeout receipt JSON");
    assert_eq!(stored_receipt, *receipt);
    let ended_at = chrono::DateTime::parse_from_rfc3339(
        receipt["end_time_utc"].as_str().expect("timeout end time"),
    )
    .expect("RFC3339 timeout end time");
    let invented_ledger_path = dir
        .path()
        .join(".franken-node/state/run-ledgers")
        .join(ended_at.format("%Y-%m-%d").to_string())
        .join(format!("{receipt_id}.json"));
    assert!(
        !invented_ledger_path.exists(),
        "the parent WAL must not acquire a fabricated finalized run-ledger record"
    );

    use frankenengine_node::observability::evidence_ledger::{
        DecisionKind, EvidenceEntry, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    let rows = DurableEvidenceLedger::open_default(dir.path())
        .expect("open durable timeout decision inventory")
        .entries_json()
        .expect("read timeout decision inventory");
    assert_eq!(
        rows.len(),
        1,
        "the interrupted attempt is retained exactly once"
    );
    let decision: EvidenceEntry = serde_json::from_str(&rows[0]).expect("timeout decision");
    let verifying_key = receipt_verifying_key(dir.path());
    verify_evidence_entry(&decision, &verifying_key)
        .expect("the product signs the interrupted-attempt decision");
    assert_eq!(decision.decision_id, receipt_id);
    assert_eq!(decision.decision_kind, DecisionKind::Deny);
    assert_eq!(decision.payload["receipt_hash"], receipt["receipt_hash"]);
    assert_eq!(decision.payload["run_receipt_snapshot"], *receipt);
    assert_eq!(decision.payload["interruption_evidence"], wal);
    assert_eq!(decision.payload["guest_output_available"], false);
    assert!(decision.payload["host_effect_chain_head"].is_null());
    assert!(decision.payload["host_effects_allowed"].is_null());
    assert!(decision.payload["host_effects_denied"].is_null());
    // This identity captures session context. The product decision signature
    // above, not the engine identity, authenticates the parent-observed WAL.
    assert!(decision.payload["runtime_evidence_identity_capture"].is_object());
    assert_eq!(
        decision.payload["runtime_evidence_identity_capture"],
        evidence["dispatch"]["runtime_evidence_identity_capture"]
    );
    assert_eq!(
        decision.payload["runtime_evidence_identity_capture_path"],
        evidence["dispatch"]["runtime_evidence_identity_capture_path"]
    );
    assert!(decision.payload["runtime_evidence_identity_capture_path"].is_string());
    let interrupted_index = typed_wal
        .entries
        .iter()
        .position(|entry| {
            entry.state
                == frankenengine_node::ops::engine_dispatcher::NativeEffectWalState::InterruptedIndeterminate
        })
        .expect("the admitted HTTP effect remains unmatched");
    for pointer in [
        format!("/interruption_evidence/entries/{interrupted_index}/state"),
        format!("/run_receipt_snapshot/interruption_evidence/entries/{interrupted_index}/state"),
    ] {
        let mut forged = decision.clone();
        *forged
            .payload
            .pointer_mut(&pointer)
            .expect("signed WAL state") = Value::from("provider_returned");
        assert!(
            verify_evidence_entry(&forged, &verifying_key).is_err(),
            "changing interrupted state must invalidate the signature at {pointer}"
        );
    }

    let capture = Command::new(franken_node_bin())
        .args(["incident", "capture", "--from-run", receipt_id, "--json"])
        .current_dir(dir.path())
        .output()
        .expect("try to capture an indeterminate timeout as finalized evidence");
    assert!(
        !capture.status.success(),
        "an interruption is not replay-certifiable"
    );
    let capture_diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&capture.stdout),
        String::from_utf8_lossy(&capture.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        capture_diagnostic.contains("interrupted") || capture_diagnostic.contains("indeterminate"),
        "capture must explain the incomplete effect boundary: {capture_diagnostic}"
    );
    let (listing, list) = run_workspace_json(dir.path(), &["incident", "list", "--json"]);
    assert_eq!(listing.exit_code, Some(0), "{}", listing.stderr);
    let incidents = list["incidents"].as_array().expect("incident listing");
    assert!(
        incidents
            .iter()
            .all(|row| !matches!(row["source"].as_str(), Some("captured" | "bundle"))),
        "interrupted execution has supervisor evidence, not finalized replay evidence: {list}"
    );
    let native_incident_id = format!("native-session:{}", typed_wal.session_nonce);
    let native = incidents
        .iter()
        .find(|row| row["source"] == "native_session" && row["incident_id"] == native_incident_id)
        .expect("the actual interrupted native session remains discoverable");
    assert_eq!(native["severity"], "unknown");
    assert_eq!(native["event_count"], 0);
    assert_eq!(
        native["status"],
        "terminal_observation; outcome=interrupted; process=worker_reaped; effects=interrupted_external_outcomes_unknown",
        "a signed worker reap must retain the admitted request's unknown external outcome"
    );
    let (coverage, report) = run_workspace_json(
        dir.path(),
        &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
    );
    assert_ne!(coverage.exit_code, Some(0));
    assert_eq!(report["receipts_scanned"], 1);
    assert_eq!(report["inventory_runs"], 1);
    assert_eq!(report["excluded_non_native_receipts"], 0);
    assert_eq!(report["population_authenticated"], false);
    let source_errors = report["source_errors"]
        .as_array()
        .expect("coverage source errors");
    assert!(
        source_errors.iter().any(|error| {
            let detail = error.to_string().to_ascii_lowercase();
            detail.contains(receipt_id)
                && (detail.contains("interrupted") || detail.contains("indeterminate"))
        }),
        "coverage must retain the timed-out attempt's unavailable final evidence: {report}"
    );
    assert_eq!(report["captured"], 0);
    assert_eq!(report["bundled"], 0);

    // A later product run must start a fresh healthy worker; timeout cleanup
    // cannot poison global admission or telemetry state.
    std::fs::write(
        &app_path,
        "require('fs').writeFileSync('healthy.marker', 'healthy');\n",
    )
    .expect("write post-timeout health fixture");
    let healthy = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "legacy-risky",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--console-only",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn post-timeout health run");
    assert!(
        healthy.status.success(),
        "subsequent native run failed: {}",
        String::from_utf8_lossy(&healthy.stderr)
    );
    assert_eq!(
        std::fs::read(dir.path().join("healthy.marker")).expect("healthy marker"),
        b"healthy"
    );
    let (coverage_after_healthy, after_healthy) = run_workspace_json(
        dir.path(),
        &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
    );
    assert_ne!(coverage_after_healthy.exit_code, Some(0));
    assert_eq!(after_healthy["receipts_scanned"], 2);
    assert_eq!(after_healthy["inventory_runs"], 2);
    assert!(
        after_healthy["source_errors"]
            .as_array()
            .expect("post-recovery source errors")
            .iter()
            .any(|error| error.to_string().contains(receipt_id)),
        "a healthy later run must not erase the unresolved timeout: {after_healthy}"
    );

    // The interruption has no replay-certified incident, but its original
    // supervisor observation must remain portable for independent analysis.
    // Export from a separate directory, with the entry source moved away, so
    // this cannot accidentally recapture or execute the original application.
    std::fs::rename(&app_path, dir.path().join("retained-original-app.js"))
        .expect("preserve the source away from its admitted entrypoint");
    let export_directory = tempfile::tempdir().expect("operator forensic destination");
    let invoke_export = || {
        Command::new(franken_node_bin())
            .args([
                "incident",
                "capture",
                "--from-session",
                &typed_wal.session_nonce,
                "--out",
                "session.fnforensics.json",
                "--json",
            ])
            .current_dir(export_directory.path())
            .output()
            .expect("export the retained supervisor observation")
    };
    let exported = invoke_export();
    assert!(
        exported.status.success(),
        "forensic export failed: stdout={} stderr={}",
        String::from_utf8_lossy(&exported.stdout),
        String::from_utf8_lossy(&exported.stderr)
    );
    let export_report: Value = serde_json::from_slice(&exported.stdout).expect("forensic CLI JSON");
    assert_eq!(
        export_report["schema_version"],
        "franken-node/incident-forensics-cli/v1"
    );
    assert_eq!(export_report["verification"]["outcome_kind"], "interrupted");
    assert_eq!(export_report["verification"]["replay_certified"], false);
    assert_eq!(export_report["verification"]["quiescence_certified"], false);
    assert_eq!(
        export_report["verification"]["historical_completeness"],
        false
    );
    let exported_path = export_directory.path().join("session.fnforensics.json");
    let exported_bytes = std::fs::read(&exported_path).expect("read forensic export");
    let captured_root = evidence["dispatch"]["runtime_evidence_identity_capture"]
        ["product_root_verification_key_hex"]
        .as_str()
        .expect("root selected from the original live run, not the export");
    let root_bytes: [u8; 32] = hex::decode(captured_root)
        .expect("root hex")
        .try_into()
        .expect("root length");
    let trusted_root = ed25519_dalek::VerifyingKey::from_bytes(&root_bytes).expect("root key");
    let verified = frankenengine_verifier_sdk::native_session::verify_native_session_forensics(
        &exported_bytes,
        &trusted_root,
    )
    .expect("the independent SDK authenticates the original supervisor signatures");
    assert_eq!(verified.session_nonce, typed_wal.session_nonce);
    assert_eq!(verified.indeterminate_provider_calls, Some(1));
    assert!(!verified.replay_certified && !verified.quiescence_certified);
    let portable: frankenengine_verifier_sdk::native_session::NativeSessionForensicBundle =
        serde_json::from_slice(&exported_bytes).expect("portable forensic envelope");
    let original_outcome: Value = serde_json::from_str(
        &portable
            .outcome
            .expect("signed interrupted outcome")
            .payload_json,
    )
    .expect("original signed payload");
    assert_eq!(original_outcome["outcome"]["effects"]["evidence"], wal);
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&exported_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0,
        "forensic details must be private at publication"
    );
    let duplicate = invoke_export();
    assert!(
        !duplicate.status.success(),
        "existing evidence must never be overwritten"
    );
    assert_eq!(std::fs::read(&exported_path).unwrap(), exported_bytes);
}

#[cfg(target_os = "linux")]
mod live_native_containment {
    use super::*;
    use frankenengine_node::control_plane::fleet_transport::{
        FleetAction, FleetActionRecord, FleetPolicyArtifact, FleetRuntimePolicy,
        activate_fleet_policy_snapshot,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::sync::mpsc;

    #[derive(Clone, Copy)]
    enum ControlChange {
        SafeMode,
        SafeModeUnresponsiveWorker,
        RevokeDependency,
        TightenFleet,
        EquivalentFleetRevision,
        FleetDrain,
    }

    fn process_start_time(pid: u32) -> Option<String> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ")?
            .1
            .split_whitespace()
            .nth(19)
            .map(str::to_string)
    }

    /// Clean up the real product and its independently grouped worker even
    /// when a control assertion fails. The successful path proves the worker
    /// has already gone before this guard is dropped.
    struct ProductChild(std::process::Child, Option<(u32, String)>);

    impl Drop for ProductChild {
        fn drop(&mut self) {
            let kill = ["/bin/kill", "/usr/bin/kill"]
                .into_iter()
                .find(|path| Path::new(path).is_file());
            if let Some(kill) = kill
                && let Some((pid, start)) = &self.1
                && process_start_time(*pid).as_deref() == Some(start.as_str())
            {
                // Retain identity across parent exit, so a regression that
                // orphans its worker cannot escape the test's cleanup.
                let _ = Command::new(kill)
                    .args(["-KILL", "--", &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            if self.0.try_wait().ok().flatten().is_some() {
                return;
            }
            if let Some(kill) = kill {
                if let Ok(children) = std::fs::read_to_string(format!(
                    "/proc/{}/task/{}/children",
                    self.0.id(),
                    self.0.id()
                )) {
                    for pid in children.split_whitespace() {
                        let _ = Command::new(kill)
                            .args(["-KILL", "--", pid])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                }
                let _ = Command::new(kill)
                    .args(["-KILL", "--", &format!("-{}", self.0.id())])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn command(project: &Path, state_home: Option<&Path>) -> Command {
        let mut command = Command::new(franken_node_bin());
        command
            .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
            .current_dir(project);
        if let Some(state_home) = state_home {
            assert!(!state_home.starts_with(project));
            command
                .env("XDG_STATE_HOME", state_home)
                .env("FRANKEN_NODE_FLEET_STATE_DIR", state_home.join("fleet"));
        }
        command
    }

    fn cli(project: &Path, state_home: Option<&Path>, arguments: &[&str]) -> std::process::Output {
        let output = command(project, state_home)
            .args(arguments)
            .output()
            .expect("run operator command");
        assert!(
            output.status.success(),
            "operator command {arguments:?} failed: stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        output
    }

    fn publish_drain_policy(project: &Path, state_home: &Path, revision: u64) {
        std::fs::write(
            project.join("fleet-policy.json"),
            r#"{"max_instructions":1000000}"#,
        )
        .expect("write executable fleet restriction");
        let output = cli(
            project,
            Some(state_home),
            &[
                "fleet",
                "policy",
                "publish",
                "--zone",
                "live-control",
                "--revision",
                &revision.to_string(),
                "--file",
                "fleet-policy.json",
                "--json",
            ],
        );
        let published: Value =
            serde_json::from_slice(&output.stdout).expect("fleet publication JSON");
        assert_eq!(published["published"], true);
        assert_eq!(published["activated"], false);
    }

    fn drain_agent_poll(project: &Path, state_home: &Path) -> Value {
        let output = cli(
            project,
            Some(state_home),
            &[
                "fleet",
                "agent",
                "--node-id",
                "live-control-node",
                "--zone",
                "live-control",
                "--once",
                "--fallback-file-transport",
                "--json",
            ],
        );
        serde_json::from_slice(&output.stdout).expect("single fleet poll JSON")
    }

    fn activate_policy(project: &Path, revision: u64, block_private_network: bool) {
        let action = FleetActionRecord {
            action_id: format!("live-control-policy-{revision}"),
            emitted_at: chrono::Utc::now(),
            action: FleetAction::PolicyUpdate {
                zone_id: "live-control".to_string(),
                policy_version: format!("revision-{revision}"),
                changed_fields: vec![
                    "max_instructions".to_string(),
                    "block_private_network".to_string(),
                ],
                artifact: Some(
                    FleetPolicyArtifact::new(
                        revision,
                        FleetRuntimePolicy {
                            max_instructions: Some(1_000_000),
                            block_private_network,
                            ..FleetRuntimePolicy::default()
                        },
                    )
                    .expect("restrictive fleet artifact"),
                ),
            },
        };
        activate_fleet_policy_snapshot(project, &[action], "live-control")
            .expect("durably activate fleet policy")
            .expect("activated snapshot");
    }

    fn assert_native_session_observes_control(change: ControlChange) {
        const ADMISSION_DEADLINE: Duration = Duration::from_secs(30);
        const CONTROL_DEADLINE: Duration = Duration::from_secs(15);
        let project = tempfile::tempdir().expect("live containment project");
        let isolated_state = matches!(change, ControlChange::FleetDrain)
            .then(|| tempfile::tempdir().expect("external native-session state"));
        let state_home = isolated_state.as_ref().map(tempfile::TempDir::path);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind real HTTP sink");
        listener.set_nonblocking(true).expect("bounded accept");
        let address = listener.local_addr().expect("HTTP sink address");
        std::fs::write(
            project.path().join("app.js"),
            format!(
                "require('fs').writeFileSync('entered.marker', 'entered');\n\
                 require('http').get('http://{address}/', (res) => {{\n\
                   require('fs').writeFileSync('after.marker', res.body);\n\
                 }});\n"
            ),
        )
        .expect("real guest with an admitted HTTP effect");
        cli(
            project.path(),
            state_home,
            &["init", "--profile", "legacy-risky", "--out-dir", "."],
        );
        let config_path = project.path().join("franken_node.toml");
        let mut config: frankenengine_node::config::Config = toml::from_str(
            &std::fs::read_to_string(&config_path).expect("initialized runtime config"),
        )
        .expect("typed runtime config");
        config.security.network_policy.allowlist.push(
            frankenengine_node::config::NetworkAllowlistEntry {
                host: "127.0.0.1".to_string(),
                port: Some(address.port()),
                reason: "real live-containment regression HTTP sink".to_string(),
            },
        );
        std::fs::write(&config_path, config.to_toml().expect("serialize config"))
            .expect("persist explicit loopback grant");
        if matches!(change, ControlChange::RevokeDependency) {
            // This is an admitted manifest dependency, not a claim that the
            // fixture's application-level HTTP effect originated in lodash.
            std::fs::write(
                project.path().join("package.json"),
                r#"{"name":"live-control-app","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}"#,
            )
            .expect("write admitted dependency inventory");
            cli(
                project.path(),
                state_home,
                &["trust", "scan", ".", "--json"],
            );
        }
        if matches!(change, ControlChange::EquivalentFleetRevision) {
            activate_policy(project.path(), 1, false);
        }

        let (admitted_tx, admitted_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            let accepting = Instant::now();
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && accepting.elapsed() < ADMISSION_DEADLINE =>
                    {
                        if matches!(release_rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(error),
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(ADMISSION_DEADLINE))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let mut request = Vec::new();
            stream.read_to_end(&mut request)?;
            if admitted_tx.send(request).is_err() {
                return Ok(());
            }
            if release_rx.recv_timeout(Duration::from_secs(45)).is_err() {
                return Ok(());
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntoo-late",
            )?;
            stream.flush()
        });
        let mut child = ProductChild(
            command(project.path(), state_home)
                .args([
                    "run",
                    "app.js",
                    "--policy",
                    "legacy-risky",
                    "--runtime",
                    "franken-engine",
                    "--engine-bin",
                    franken_node_bin(),
                    "--json",
                ])
                .env("FRANKEN_ENGINE_TIMEOUT_SECS", "60")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn real native run"),
            None,
        );
        let request = admitted_rx
            .recv_timeout(ADMISSION_DEADLINE)
            .expect("the real HTTP provider reaches the loopback sink");
        assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
        assert!(project.path().join("entered.marker").is_file());
        let children = std::fs::read_to_string(format!(
            "/proc/{}/task/{}/children",
            child.0.id(),
            child.0.id()
        ))
        .expect("native-session child inventory");
        let (worker_pid, worker_start) = children
            .split_whitespace()
            .find_map(|pid| {
                let pid = pid.parse::<u32>().ok()?;
                process_start_time(pid).map(|start| (pid, start))
            })
            .expect("admitted request belongs to a live native worker");
        child.1 = Some((worker_pid, worker_start.clone()));

        if matches!(change, ControlChange::SafeModeUnresponsiveWorker) {
            // Freeze the actual admitted worker, including its control reader.
            // A cooperative request cannot complete, so this must exercise the
            // supervisor's bounded hard-stop fallback with an unmatched effect.
            use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
            let pid = Pid::from_raw(i32::try_from(worker_pid).unwrap()).unwrap();
            let worker_handle = pidfd_open(pid, PidfdFlags::empty())
                .expect("pin the actual admitted native worker");
            assert_eq!(
                process_start_time(worker_pid).as_deref(),
                Some(worker_start.as_str())
            );
            pidfd_send_signal(&worker_handle, Signal::STOP)
                .expect("freeze the admitted native worker through its pinned identity");
            let stopped_at = Instant::now();
            loop {
                let status = std::fs::read_to_string(format!("/proc/{worker_pid}/status"))
                    .expect("frozen worker status");
                if status.lines().any(|line| {
                    line.strip_prefix("State:")
                        .is_some_and(|state| state.trim_start().starts_with('T'))
                }) {
                    break;
                }
                assert!(stopped_at.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let mut first_fleet_drain = None;
        let expected_trigger = match change {
            ControlChange::SafeMode | ControlChange::SafeModeUnresponsiveWorker => {
                cli(
                    project.path(),
                    state_home,
                    &[
                        "safe-mode",
                        "enter",
                        "--reason",
                        "explicit-flag",
                        "--operator-id",
                        "live-containment-test",
                        "--trust-state-hash",
                        "operator:live-control",
                        "--json",
                    ],
                );
                "safe_mode"
            }
            ControlChange::RevokeDependency => {
                cli(
                    project.path(),
                    state_home,
                    &["trust", "revoke", "npm:lodash", "--json"],
                );
                "execution_trust"
            }
            ControlChange::TightenFleet => {
                activate_policy(project.path(), 1, true);
                "fleet_policy_changed"
            }
            ControlChange::EquivalentFleetRevision => {
                activate_policy(project.path(), 2, false);
                // Several monitor intervals pass while real I/O remains
                // blocked. A revision change without changed effective
                // restrictions must leave the guest alive to consume its reply.
                std::thread::sleep(Duration::from_secs(1));
                release_tx.send(()).expect("release allowed HTTP response");
                ""
            }
            ControlChange::FleetDrain => {
                let state_home = state_home.expect("isolated fleet drain state");
                publish_drain_policy(project.path(), state_home, 1);
                let poll = drain_agent_poll(project.path(), state_home);
                assert_eq!(poll["node_health"], "degraded");
                let drain = &poll["native_session_drain"];
                assert_eq!(drain["fence_held"], true);
                assert_eq!(drain["admitted_sessions"], 1);
                assert_eq!(drain["terminal_sessions"], 0);
                assert_eq!(
                    drain["pending_sessions"].as_u64().unwrap()
                        + drain["indeterminate_sessions"].as_u64().unwrap(),
                    1,
                    "the live request may still be pending or already have its failed ledger"
                );
                first_fleet_drain = Some(drain.clone());
                "fleet_drain"
            }
        };
        let control_started = Instant::now();
        let status = loop {
            match child.0.try_wait().expect("poll supervised product") {
                Some(status) => break status,
                None => {
                    assert!(
                        control_started.elapsed() < CONTROL_DEADLINE,
                        "live control did not finish before its independent test deadline"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        let mut stdout = String::new();
        child
            .0
            .stdout
            .take()
            .expect("run stdout")
            .read_to_string(&mut stdout)
            .expect("read real run report");
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .expect("run stderr")
            .read_to_string(&mut stderr)
            .expect("read real run diagnostics");
        let worker_gone = process_start_time(worker_pid).as_deref() != Some(worker_start.as_str());
        let callback_before_release = project.path().join("after.marker").exists();
        if !matches!(change, ControlChange::EquivalentFleetRevision) {
            release_tx
                .send(())
                .expect("release response after product stopped");
        }
        let response_result = server.join().expect("join real HTTP sink");

        assert!(
            worker_gone,
            "native worker must be gone before CLI completion"
        );
        if matches!(change, ControlChange::EquivalentFleetRevision) {
            response_result.expect("uninterrupted worker receives response");
            assert!(
                status.success(),
                "equivalent policy stopped guest: {stdout}; {stderr}"
            );
            assert_eq!(
                std::fs::read(project.path().join("after.marker")).unwrap(),
                b"too-late"
            );
        } else {
            // The peer may have accepted bytes into a kernel buffer after
            // termination; neither that nor a broken pipe proves a callback.
            let _ = response_result;
            assert!(!status.success(), "live control must stop the active guest");
            assert!(
                !callback_before_release,
                "callback ran before its withheld response"
            );
            assert!(
                !project.path().join("after.marker").exists(),
                "late response revived guest"
            );
            let evidence: Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
                panic!("invalid interruption JSON: {error}; {stdout}; {stderr}")
            });
            assert_eq!(
                evidence["schema_version"],
                "franken-node/native-effect-interruption-evidence/v1"
            );
            assert_eq!(evidence["terminal_state"], "control_indeterminate");
            assert_eq!(evidence["control_trigger"]["kind"], expected_trigger);
            let detail = evidence["control_trigger"]["detail"]
                .as_str()
                .expect("original live-control cause");
            match change {
                ControlChange::SafeMode | ControlChange::SafeModeUnresponsiveWorker => {
                    assert!(
                        detail.contains("run blocked by active safe mode"),
                        "{detail}"
                    );
                }
                ControlChange::RevokeDependency => {
                    assert!(
                        detail.contains("npm:lodash") && detail.contains("revoked"),
                        "{detail}"
                    );
                }
                ControlChange::TightenFleet => {
                    assert!(detail.contains("effective restrictions"), "{detail}");
                }
                ControlChange::FleetDrain => {
                    assert!(detail.contains("fenced by local fleet drain"), "{detail}");
                }
                ControlChange::EquivalentFleetRevision => unreachable!(),
            }
            assert!(
                evidence["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("interrupted by live control"))
            );
            assert_eq!(evidence["replay_certified"], false);
            assert_eq!(evidence["journal_complete"], true);
            assert!(evidence["completed_effect_count"].as_u64().unwrap_or(0) >= 1);
            let network_entry = evidence["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["effect_kind"] == "network_request")
                .expect("the sink-observed request remains in the parent journal");
            assert!(network_entry.get("policy_outcome").is_none());
            assert!(network_entry.get("allowed").is_none());
            assert!(network_entry.get("denied").is_none());
            let hard_stop = matches!(change, ControlChange::SafeModeUnresponsiveWorker);
            if hard_stop {
                assert_eq!(evidence["interrupted_effect_count"], 1);
                assert_eq!(network_entry["state"], "interrupted_indeterminate");
                assert!(evidence["verified_final_host_effect_ledger"].is_null());
                assert!(evidence["dispatch"]["host_effect_ledger"].is_null());
            } else {
                assert_eq!(evidence["interrupted_effect_count"], 0);
                assert_eq!(network_entry["state"], "provider_returned");
                let ledger: frankenengine_node::ops::engine_dispatcher::HostEffectLedger =
                    serde_json::from_value(evidence["verified_final_host_effect_ledger"].clone())
                        .expect("cooperative stop must return its final signed effect ledger");
                assert_eq!(
                    evidence["verified_final_host_effect_ledger"],
                    evidence["dispatch"]["host_effect_ledger"]
                );
                assert!(
                    ledger.allowed_count >= 1,
                    "the initial write really happened"
                );
                assert!(
                    ledger.failed_count >= 1,
                    "the admitted HTTP call was interrupted"
                );
                assert_eq!(
                    ledger.denied_count, 0,
                    "cancellation after the sink received the request is not pre-execution denial"
                );
                let capture_path = Path::new(
                    evidence["dispatch"]["runtime_evidence_identity_capture_path"]
                        .as_str()
                        .expect("independent product-signed session capture"),
                );
                if let Some(state_home) = state_home {
                    // The direct verifier resolves the test process's ambient
                    // state home. This isolated subprocess instead verifies the
                    // ledger in its real supervisor; below we independently
                    // verify the parent's signature binding that exact ledger.
                    assert!(capture_path.starts_with(state_home));
                    let retained_capture: Value = serde_json::from_slice(
                        &std::fs::read(capture_path).expect("retained session identity capture"),
                    )
                    .expect("retained identity JSON");
                    assert_eq!(
                        retained_capture,
                        evidence["dispatch"]["runtime_evidence_identity_capture"]
                    );
                } else {
                    frankenengine_node::ops::engine_dispatcher::verify_recorded_host_effect_ledger(
                        project.path(),
                        &ledger,
                        capture_path,
                    )
                    .expect("retained ledger verifies independently against the product root");
                }
            }
            assert!(evidence["receipt"]["incident_capture"].is_null());
            assert_eq!(
                evidence["receipt"]["interruption_evidence"]["control_trigger"],
                evidence["control_trigger"]
            );
            let receipt_path = project.path().join(
                evidence["receipt_path"]
                    .as_str()
                    .expect("durable receipt path"),
            );
            let persisted: Value = serde_json::from_slice(
                &std::fs::read(receipt_path).expect("read durable interruption receipt"),
            )
            .expect("persisted receipt JSON");
            assert_eq!(persisted, evidence["receipt"]);

            use frankenengine_node::observability::evidence_ledger::{
                DecisionKind, EvidenceEntry, verify_evidence_entry,
            };
            use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
            let decisions = DurableEvidenceLedger::open_default(project.path())
                .expect("open retained run decisions")
                .entries_json()
                .expect("read retained run decisions");
            let receipt_id = persisted["receipt_id"].as_str().unwrap();
            let decision: EvidenceEntry = decisions
                .iter()
                .map(|row| serde_json::from_str::<EvidenceEntry>(row).unwrap())
                .find(|entry| entry.decision_id == receipt_id)
                .expect("live-control refusal retains a signed run decision");
            let verifying_key = receipt_verifying_key(project.path());
            verify_evidence_entry(&decision, &verifying_key)
                .expect("the parent signs the final ledger and original interruption together");
            assert_eq!(decision.decision_kind, DecisionKind::Deny);
            assert_eq!(decision.payload["run_receipt_snapshot"], persisted);
            assert_eq!(
                decision.payload["verified_final_host_effect_ledger"],
                evidence["verified_final_host_effect_ledger"]
            );
            if !hard_stop {
                let mut altered = decision.clone();
                altered.payload["verified_final_host_effect_ledger"]["failed_count"] =
                    Value::from(0);
                assert!(verify_evidence_entry(&altered, &verifying_key).is_err());
            }

            let inventory_output = command(project.path(), state_home)
                .args(["fleet", "sessions", "--project"])
                .arg(project.path())
                .arg("--json")
                .output()
                .expect("reopen retained native-session inventory in a new process");
            assert!(inventory_output.status.success());
            let inventory: Value = serde_json::from_slice(&inventory_output.stdout)
                .expect("durable session inventory JSON");
            assert_eq!(inventory["quiescence_certified"], false);
            assert_eq!(
                inventory["unknown_effect_sessions"], 1,
                "a signed local failure cannot resolve what the HTTP peer did with an admitted request"
            );
            let retained = inventory["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["admission"]["session_nonce"] == evidence["session_nonce"])
                .expect("the stopped attempt remains in the durable population");
            assert_eq!(retained["outcome"]["process"], "worker_reaped");
            assert_eq!(retained["outcome"]["containment_empty_observed"], false);
            for view in ["supervision-audit", "region-quiescence-audit"] {
                let output = command(project.path(), state_home)
                    .args([
                        "runtime",
                        view,
                        "--session",
                        evidence["session_nonce"].as_str().unwrap(),
                        "--json",
                    ])
                    .output()
                    .expect("audit the stopped native invocation");
                assert!(
                    !output.status.success(),
                    "{view} certified an unresolved call"
                );
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["ok"], false);
                assert_eq!(report["outcome_kind"], retained["outcome"]["kind"]);
                assert_eq!(report["external_outcomes"], "not_established");
                assert_eq!(report["quiescence_certified"], false);
                let worker = &report["worker_lifecycle"];
                assert_eq!(worker["supervisor_pid"], child.0.id());
                assert_eq!(worker["worker_pid"], worker_pid);
                let control = worker["control_observed_ms"].as_u64().unwrap();
                let reaped = worker["reaped_ms"].as_u64().unwrap();
                assert!(
                    control <= reaped && reaped <= worker["outcome_observed_ms"].as_u64().unwrap()
                );
                if hard_stop {
                    let force = worker["forced_cleanup_requested_ms"].as_u64().unwrap();
                    assert!(control <= force && force <= reaped);
                    assert_eq!(
                        report["provider_journal"]["indeterminate_provider_calls"],
                        1
                    );
                } else {
                    let sent = worker["cancel_sent_ms"].as_u64().unwrap();
                    assert!(control <= sent && sent <= reaped);
                    assert_eq!(report["cancel_to_reap_ms"], reaped - sent);
                    assert!(worker["forced_cleanup_requested_ms"].is_null());
                    assert!(report["failed_effect_count"].as_u64().unwrap() >= 1);
                }
            }
            if hard_stop {
                assert_eq!(retained["outcome"]["kind"], "interrupted");
                assert_eq!(retained["outcome"]["effects"]["kind"], "interrupted");
                assert_eq!(
                    retained["outcome"]["effects"]["evidence"]["entries"],
                    evidence["entries"]
                );
            } else {
                assert_eq!(retained["outcome"]["kind"], "control_stopped");
                assert_eq!(
                    retained["outcome"]["effects"]["kind"],
                    "final_ledger_observed"
                );
                assert_eq!(
                    retained["outcome"]["effects"]["chain_head_hash"],
                    evidence["verified_final_host_effect_ledger"]["chain_head_hash"]
                );
            }
            if let Some(first_drain) = first_fleet_drain {
                let state_home = state_home.expect("isolated fleet drain state");
                let restarted = drain_agent_poll(project.path(), state_home);
                assert_eq!(restarted["node_health"], "degraded");
                let drain = &restarted["native_session_drain"];
                assert_eq!(drain["applied_actions"], first_drain["applied_actions"]);
                assert_eq!(
                    drain["session_set_sha256"],
                    first_drain["session_set_sha256"]
                );
                assert_eq!(drain["fence_held"], true);
                assert_eq!(drain["admitted_sessions"], 1);
                assert_eq!(drain["terminal_sessions"], 0);
                assert_eq!(drain["pending_sessions"], 0);
                assert_eq!(drain["indeterminate_sessions"], 1);

                std::fs::write(
                    project.path().join("refused.js"),
                    "require('fs').writeFileSync('refused.marker', 'unexpected');",
                )
                .expect("write admission refusal probe");
                let refused = command(project.path(), Some(state_home))
                    .args([
                        "run",
                        "refused.js",
                        "--policy",
                        "legacy-risky",
                        "--runtime",
                        "franken-engine",
                        "--engine-bin",
                        franken_node_bin(),
                        "--json",
                    ])
                    .output()
                    .expect("attempt admission after agent restart");
                assert!(!refused.status.success());
                assert!(!project.path().join("refused.marker").exists());
                let refusal = format!(
                    "{}{}",
                    String::from_utf8_lossy(&refused.stdout),
                    String::from_utf8_lossy(&refused.stderr)
                );
                assert!(refusal.contains("fenced by local fleet drain"), "{refusal}");
                assert_eq!(
                    drain_agent_poll(project.path(), state_home)["native_session_drain"],
                    *drain,
                    "a refused new run cannot erase or enlarge the retained obligation"
                );
            }
        }
        let safe_mode = frankenengine_node::runtime::safe_mode::read_persisted_safe_mode(
            &project.path().join(".franken-node/safe-mode/state.json"),
        )
        .expect("safe-mode state remains valid");
        if let Some(controller) = safe_mode {
            let state = serde_json::to_value(controller).expect("serialize crash history");
            assert!(
                state["native_crashes"].as_array().is_none_or(Vec::is_empty),
                "live control must not masquerade as a native panic: {state}"
            );
        }
    }

    #[test]
    fn safe_mode_entry_terminates_an_already_running_native_session() {
        assert_native_session_observes_control(ControlChange::SafeMode);
    }

    #[test]
    fn safe_mode_entry_hard_stops_an_unresponsive_native_worker_without_promoting_effects() {
        assert_native_session_observes_control(ControlChange::SafeModeUnresponsiveWorker);
    }

    #[test]
    fn dependency_revocation_terminates_an_already_running_native_session() {
        assert_native_session_observes_control(ControlChange::RevokeDependency);
    }

    #[test]
    fn stricter_fleet_policy_terminates_an_already_running_native_session() {
        assert_native_session_observes_control(ControlChange::TightenFleet);
    }

    #[test]
    fn equivalent_fleet_revision_preserves_an_already_running_native_session() {
        assert_native_session_observes_control(ControlChange::EquivalentFleetRevision);
    }

    #[test]
    fn fleet_drain_stops_native_io_and_retains_failed_effect_fence_across_restart() {
        assert_native_session_observes_control(ControlChange::FleetDrain);
    }

    #[test]
    fn completed_fleet_drain_reopens_native_admission_and_tracks_the_next_action_population() {
        let project = tempfile::tempdir().expect("native drain project");
        let state_home = tempfile::tempdir().expect("external persistent native-session state");
        cli(
            project.path(),
            Some(state_home.path()),
            &["init", "--profile", "legacy-risky", "--out-dir", "."],
        );
        let mut first_drain: Option<Value> = None;
        for (revision, marker) in [(1, "first.marker"), (2, "second.marker")] {
            std::fs::write(
                project.path().join("app.js"),
                format!("require('fs').writeFileSync('{marker}', 'native-effect');"),
            )
            .expect("write real native filesystem guest");
            let output = cli(
                project.path(),
                Some(state_home.path()),
                &[
                    "run",
                    "app.js",
                    "--policy",
                    "legacy-risky",
                    "--runtime",
                    "franken-engine",
                    "--engine-bin",
                    franken_node_bin(),
                    "--json",
                ],
            );
            let report = last_json_document(&String::from_utf8_lossy(&output.stdout));
            assert_eq!(report["success"], true);
            assert_eq!(
                std::fs::read(project.path().join(marker)).unwrap(),
                b"native-effect"
            );
            let ledger = &report["dispatch"]["host_effect_ledger"];
            assert!(ledger["allowed_count"].as_u64().unwrap() >= 1);
            assert_eq!(ledger["failed_count"], 0);
            assert_eq!(ledger["denied_count"], 0);
            if let Some(first_drain) = &first_drain {
                assert_eq!(
                    &drain_agent_poll(project.path(), state_home.path())["native_session_drain"],
                    first_drain,
                    "the completed checkpoint must remain idempotent after a new admission"
                );
            }

            publish_drain_policy(project.path(), state_home.path(), revision);
            let poll = drain_agent_poll(project.path(), state_home.path());
            assert_eq!(poll["node_health"], "healthy");
            let drain = &poll["native_session_drain"];
            assert_eq!(drain["applied_actions"]["action_count"], revision);
            assert_eq!(drain["admitted_sessions"], revision);
            assert_eq!(drain["terminal_sessions"], revision);
            assert_eq!(drain["pending_sessions"], 0);
            assert_eq!(drain["indeterminate_sessions"], 0);
            assert_eq!(drain["fence_held"], false);
            assert_eq!(
                drain_agent_poll(project.path(), state_home.path())["native_session_drain"],
                *drain,
                "restarting the agent must preserve the completed checkpoint"
            );
            if let Some(first_drain) = first_drain.as_ref() {
                assert_ne!(
                    drain["session_set_sha256"],
                    first_drain["session_set_sha256"]
                );
                assert_ne!(drain["applied_actions"], first_drain["applied_actions"]);
            } else {
                first_drain = Some(drain.clone());
            }
        }
        let inventory_output = cli(
            project.path(),
            Some(state_home.path()),
            &["fleet", "sessions", "--project", ".", "--json"],
        );
        let inventory: Value =
            serde_json::from_slice(&inventory_output.stdout).expect("retained native census");
        assert_eq!(inventory["quiescence_certified"], false);
        assert_eq!(inventory["unknown_effect_sessions"], 0);
        let records = inventory["records"].as_array().unwrap();
        assert_eq!(records.len(), 2);
        for record in records {
            assert_eq!(record["outcome"]["process"], "worker_reaped");
            assert_eq!(
                record["admission"]["process_spawn_authority_granted"],
                false
            );
            assert_eq!(
                record["outcome"]["effects"]["kind"],
                "final_ledger_observed"
            );
        }
    }
}

const DEBUG_DUMP_MARKERS: &[&str] = &["Native execution completed", "OrchestratorResult"];

/// A pure in-budget program that performs no host I/O, so the trust-native
/// runtime admits it (containment Allow) and `run` completes with exit 0.
const COMPUTE_APP: &str = "const total = 40 + 2;\nconst doubled = total * 2;\n";

/// A guest program with an uncaught exception: the interpreter surfaces the
/// failure and `run` exits non-zero (real error path, not a verdict constant).
const THROW_APP: &str = "throw new Error(\"boom\");\n";

/// A program attempting network egress to the cloud-metadata endpoint, which
/// the capability/SSRF gates refuse under every default profile. The denial
/// is deterministic and happens BEFORE any socket opens, so this fixture
/// needs no network and cannot flake on connectivity.
// The `error` listener is load-bearing, not decoration: this fixture exists to
// prove a denied effect is RECORDED while the run still completes, and the
// assertions below read `dispatch.host_effect_ledger`, which only exists on a
// completed run. Without the listener the refused egress raises an uncaught
// ERR_NETWORK, the run aborts before any dispatch report, and the test fails
// for a reason it was never written to detect. A guest that handles the refusal
// is exactly the "clean guest" this test's contract describes.
const DENIED_EGRESS_APP: &str = "const http = require(\"http\");\n\
    const req = http.get(\"http://169.254.169.254/latest/meta-data/\", (res) => {\n\
    console.log(\"unexpected\", res.statusCode);\n\
    });\n\
    req.on(\"error\", () => {\n\
    console.log(\"egress refused as expected\");\n\
    });\n";

fn assert_no_debug_dump(stream: &str, label: &str) {
    for marker in DEBUG_DUMP_MARKERS {
        assert!(
            !stream.contains(marker),
            "{label} must not contain the debug-dump marker {marker:?}: {stream:?}"
        );
    }
}

fn receipt_verifying_key(workspace: &std::path::Path) -> ed25519_dalek::VerifyingKey {
    let public_hex =
        std::fs::read_to_string(workspace.join(".franken-node/keys/receipt-signing.pub"))
            .expect("read the operator's init-provisioned receipt authority");
    let public_bytes: [u8; 32] = hex::decode(public_hex.trim())
        .expect("receipt public key is hex")
        .try_into()
        .expect("receipt public key is 32 bytes");
    ed25519_dalek::VerifyingKey::from_bytes(&public_bytes).expect("valid receipt public key")
}

fn run_workspace_json(workspace: &std::path::Path, args: &[&str]) -> (RunOutcome, Value) {
    let output = Command::new(franken_node_bin())
        .args(args)
        .current_dir(workspace)
        .output()
        .expect("run the real product command");
    let outcome = RunOutcome {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{args:?} must emit JSON: {error}; exit={:?}; stdout={}; stderr={}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        )
    });
    (outcome, report)
}

fn persisted_failed_run_receipt(
    workspace: &std::path::Path,
    outcome: &RunOutcome,
    evidence: &Value,
) -> (std::path::PathBuf, Value) {
    assert_eq!(outcome.exit_code, Some(1), "{}", outcome.stderr);
    assert_eq!(
        evidence["schema_version"],
        "franken-node/run-failure-effect-evidence/v2"
    );
    assert_eq!(evidence["dispatch"]["runtime"], "franken_engine");
    assert_eq!(evidence["dispatch"]["exit_code"], 1);
    assert_eq!(evidence["dispatch"]["terminated_by_signal"], false);
    assert_eq!(
        evidence["dispatch"]["captured_output"],
        evidence["captured_output"]
    );
    assert_eq!(
        evidence["dispatch"]["host_effect_ledger"],
        evidence["host_effect_ledger"]
    );
    let receipt = &evidence["receipt"];
    assert_eq!(receipt["runtime_used"], "franken_engine");
    assert_eq!(receipt["exit_code"], 1);
    assert_eq!(receipt["execution_failure"], evidence["error"]);
    assert!(
        receipt["execution_failure"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "the durable receipt must bind the original execution failure: {evidence}"
    );
    let receipt_path = workspace.join(
        evidence["receipt_path"]
            .as_str()
            .expect("failed run names its persisted receipt"),
    );
    assert!(
        receipt_path
            .canonicalize()
            .expect("failed receipt exists")
            .starts_with(workspace.canonicalize().expect("workspace exists")),
        "the receipt must live in the run's own project"
    );
    let persisted: Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).expect("read failed receipt"))
            .expect("failed receipt is JSON");
    assert_eq!(persisted, *receipt, "CLI and durable receipt must agree");
    (receipt_path, persisted)
}

fn authenticated_failed_run_record(
    workspace: &std::path::Path,
    evidence: &Value,
    receipt: &Value,
) -> Option<Value> {
    use frankenengine_node::ops::engine_dispatcher::{
        HostEffectLedger, verify_recorded_host_effect_ledger,
    };
    use frankenengine_node::tools::replay_bundle::parse_verified_run_ledger_record;

    let ended_at = chrono::DateTime::parse_from_rfc3339(
        receipt["end_time_utc"].as_str().expect("receipt end time"),
    )
    .expect("receipt has an RFC3339 end time");
    let record_path = workspace
        .join(".franken-node/state/run-ledgers")
        .join(ended_at.format("%Y-%m-%d").to_string())
        .join(format!(
            "{}.json",
            receipt["receipt_id"].as_str().expect("receipt identity")
        ));
    if evidence["host_effect_ledger"].is_null() {
        assert_eq!(evidence["effect_evidence"]["status"], "unknown");
        assert!(
            evidence["effect_evidence"]
                .get("recorded_entries")
                .is_none()
        );
        assert!(
            !record_path.exists(),
            "an unavailable finalized ledger must not acquire a fabricated run record"
        );
        return None;
    }
    let record_bytes = std::fs::read(&record_path).expect("failed run persists its signed ledger");
    let verifying_key = receipt_verifying_key(workspace);
    let record = parse_verified_run_ledger_record(&record_bytes, receipt, &verifying_key)
        .expect("the complete failed receipt and run record authenticate");
    let verified = &evidence["effect_evidence"];
    assert_eq!(verified["status"], "verified_ledger");
    assert_eq!(verified["receipt_id"], receipt["receipt_id"]);
    assert_eq!(verified["receipt_hash"], receipt["receipt_hash"]);
    assert_eq!(evidence["external_state"], "unobserved");
    let identity = &evidence["dispatch"]["runtime_evidence_identity_capture"];
    assert_eq!(verified["session_nonce"], identity["session_nonce"]);
    assert_eq!(
        verified["product_root_key_id"],
        identity["product_root_key_id"]
    );
    assert_eq!(
        verified["recorded_entries"],
        record["host_effect_ledger"]["entries"]
            .as_array()
            .unwrap()
            .len()
    );
    assert_eq!(
        verified["chain_head_hash"],
        record["host_effect_ledger"]["chain_head_hash"]
    );
    {
        use sha2::Digest;
        assert_eq!(
            verified["record_sha256"],
            hex::encode(sha2::Sha256::digest(&record_bytes))
        );
    }
    assert_eq!(record["receipt_snapshot"], *receipt);
    assert_eq!(record["host_effect_ledger"], evidence["host_effect_ledger"]);
    assert_eq!(
        record["runtime_evidence_identity_capture_path"],
        evidence["dispatch"]["runtime_evidence_identity_capture_path"]
    );
    let ledger: HostEffectLedger = serde_json::from_value(record["host_effect_ledger"].clone())
        .expect("stored finalized engine ledger");
    verify_recorded_host_effect_ledger(
        workspace,
        &ledger,
        std::path::Path::new(
            record["runtime_evidence_identity_capture_path"]
                .as_str()
                .expect("failed record retains the product-root-signed session identity"),
        ),
    )
    .expect("the failed ledger verifies against the independently stored engine authority");

    let mut forged_receipt = receipt.clone();
    forged_receipt["execution_failure"] = Value::Null;
    assert!(
        parse_verified_run_ledger_record(&record_bytes, &forged_receipt, &verifying_key).is_err(),
        "a genuine record cannot authenticate a receipt with its execution failure removed"
    );
    Some(record)
}

fn expected_read_commitment(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    // Independent wire preimage, including the little-endian byte count.
    let mut digest = Sha256::new();
    digest.update(b"storage_cas_content_hash_v1:");
    digest.update(u64::try_from(bytes.len()).unwrap().to_le_bytes());
    digest.update(bytes);
    format!("sha256:{}", hex::encode(digest.finalize()))
}

fn assert_distinct_read_receipts(dispatch: &Value, inputs: &[(&str, Vec<u8>); 2]) {
    use frankenengine_verifier_sdk::VerifierSdk;
    use frankenengine_verifier_sdk::bundle::{EffectKind, EffectReceiptChainEntry};

    let ledger = &dispatch["host_effect_ledger"];
    assert_eq!(ledger["effect_count"], 2);
    assert_eq!(ledger["allowed_count"], 2);
    let mut entries: Vec<EffectReceiptChainEntry> =
        serde_json::from_value(ledger["entries"].clone()).unwrap();
    let sdk = VerifierSdk::new("verifier://native-read-transcript");
    let verified = sdk.verify_effect_chain_entries(&entries).unwrap();
    assert_eq!(verified.effect_count, inputs.len());
    assert_eq!(ledger["chain_head_hash"], verified.head_chain_hash);
    for (index, (entry, (name, bytes))) in entries.iter().zip(inputs).enumerate() {
        let receipt = &entry.receipt;
        let expected = expected_read_commitment(bytes);
        assert_eq!(receipt.seq, u64::try_from(index).unwrap());
        assert_eq!(receipt.effect_kind, EffectKind::FsRead);
        assert_eq!(receipt.args_hash, expected_read_commitment(name.as_bytes()));
        assert_eq!(receipt.pre_state_hash, expected);
        assert_eq!(receipt.result_hash.as_ref(), Some(&expected));
        assert_eq!(receipt.post_state_hash.as_ref(), Some(&expected));
    }
    entries.swap(0, 1);
    assert!(sdk.verify_effect_chain_entries(&entries).is_err());
    entries.swap(0, 1);
    entries[0].receipt.result_hash = entries[1].receipt.result_hash.clone();
    assert!(sdk.verify_effect_chain_entries(&entries).is_err());
}

/// Exercise both consumers of the single-execution recorder. The final,
/// partial chunk alone distinguishes the two results. Replay must still see
/// those original bytes when the live files have become identical.
#[test]
fn native_read_transcript_survives_transfer_and_authenticated_replay() {
    use std::fs;

    let workspace = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let invoke = |args: &[&str], success: bool| {
        let mut command = Command::new(franken_node_bin());
        // The worker has a local queue, even during signed replay capture.
        // A short absolute path to a non-directory makes any attempt to
        // allocate a temporary telemetry socket fail deterministically.
        #[cfg(unix)]
        if args.first() == Some(&"run") {
            command.env("TMPDIR", "/dev/null");
        }
        let output = command
            .args(args)
            .env("XDG_STATE_HOME", state.path())
            .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
            .current_dir(root)
            .output()
            .expect("run product CLI");
        assert_eq!(
            output.status.success(),
            success,
            "{args:?} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout)
            .unwrap_or_else(|error| panic!("{args:?} must emit JSON: {error}"))
    };
    invoke(
        &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
        true,
    );
    fs::write(
        root.join("read-twice.js"),
        r#"const fs = require("fs");
const before = fs.readFileSync("input.dat", "utf8");
const after = fs.readFileSync("other.dat", "utf8");
console.log(before.length, after.length, before === after);
"#,
    )
    .unwrap();
    let inputs = [("input.dat", b'a'), ("other.dat", b'b')].map(|(name, tail)| {
        let mut bytes = vec![b'x'; 65_536];
        bytes.push(tail);
        fs::write(root.join(name), &bytes).unwrap();
        (name, bytes)
    });
    let run = |capture: bool| {
        let mut args = vec!["run", "read-twice.js", "--json"];
        args.extend(["--policy", "balanced", "--runtime", "franken-engine"]);
        if capture {
            args.extend(["--capture-replay", "--frozen-modules"]);
        }
        let report = invoke(&args, true);
        assert_eq!(report["success"], true);
        let dispatch = &report["dispatch"];
        assert_eq!(dispatch["runtime"], "franken_engine");
        assert_eq!(dispatch["used_fallback_runtime"], false);
        assert_eq!(dispatch["exit_code"], 0);
        assert_eq!(dispatch["captured_output"]["stdout"], "65537 65537 false\n");
        assert_eq!(dispatch["native_replay"].is_object(), capture);
        assert_distinct_read_receipts(dispatch, &inputs);
        let metrics = &dispatch["telemetry"];
        assert_eq!(metrics["drain_completed"], true);
        assert_eq!(metrics["accepted_total"], 1);
        assert_eq!(metrics["persisted_total"], 1);
        assert_eq!(metrics["dropped_total"], 0);
        assert_eq!(metrics["shed_total"], 0);
        let events = metrics["telemetry_events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0]["payload"],
            serde_json::json!({"name":"native_worker_shutdown","reason":"engine_exit","exit_code":0})
        );
        report
    };
    run(false);
    let recorded = run(true);
    let receipt_id = recorded["receipt"]["receipt_id"].as_str().unwrap();
    let incident = invoke(
        &["incident", "capture", "--from-run", receipt_id, "--json"],
        true,
    );
    let id = incident["incident_id"].as_str().unwrap();
    let bundle = invoke(
        &["incident", "bundle", "--id", id, "--verify", "--json"],
        true,
    );
    assert_eq!(bundle["source_authenticated"], true);
    assert_eq!(bundle["run_origin_authenticated"], true);
    let bundle_path = bundle["bundle_path"].as_str().unwrap();
    let key = state
        .path()
        .join("franken-node/runtime-evidence/keys/product-root.key");
    let seed: [u8; 32] = fs::read(key)
        .unwrap()
        .try_into()
        .unwrap_or_else(|_| panic!("expected a 32-byte fixture seed"));
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    fs::write(root.join("runtime.pub"), hex::encode(public.as_bytes())).unwrap();
    fs::write(root.join("input.dat"), &inputs[1].1).unwrap();
    let receipt_key = ".franken-node/keys/receipt-signing.pub";
    let replay = |runtime_key, success| {
        let mut args = vec!["incident", "replay", "--bundle", bundle_path, "--execute"];
        args.extend(["--trusted-public-key", receipt_key]);
        args.extend(["--trusted-run-public-key", receipt_key]);
        args.extend(["--trusted-runtime-public-key", runtime_key]);
        args.extend(["--require-policy-equivalence", "--json"]);
        invoke(&args, success)
    };
    let rejected = replay(receipt_key, false);
    let error = rejected["error"].as_str().unwrap();
    assert!(error.contains("runtime product root"), "{error}");
    let accepted = replay("runtime.pub", true);
    assert_eq!(accepted["run_origin_verified"], true);
    assert_eq!(accepted["runtime_origin_verified"], true);
    assert_eq!(accepted["replay_result"]["matched"], true);
    let execution = &accepted["execution_result"];
    for field in [
        "matched",
        "decisions_match",
        "console_match",
        "host_effects_match",
    ] {
        assert_eq!(execution[field], true, "{field}");
    }
    assert_eq!(execution["divergences"], serde_json::json!([]));
}

#[test]
fn clean_compute_run_surfaces_real_exit_zero_and_signed_receipt() {
    let (_dir, outcome) = run_app(COMPUTE_APP, &["--json"]);

    // A no-host-IO program is admitted; in --json mode the report is emitted on
    // stdout. Parse first so a non-zero verdict surfaces the dispatch detail.
    let report: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|e| {
        panic!(
            "run --json must emit a report for an in-budget program: {e}\nexit={:?}\nstdout=\n{}\nstderr=\n{}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        )
    });

    // bd-5r99w.2: real Allow->0 exit, surfaced by the process, the dispatch
    // report, and the signed receipt alike (not a synthetic constant).
    assert_eq!(
        report["dispatch"]["exit_code"].as_i64(),
        Some(0),
        "in-budget compute must dispatch as Allow->0; dispatch=\n{}",
        serde_json::to_string_pretty(&report["dispatch"]).unwrap_or_default()
    );
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "process exit must match the verdict-derived 0; stderr=\n{}",
        outcome.stderr
    );
    assert_eq!(
        report["receipt"]["exit_code"].as_i64(),
        report["dispatch"]["exit_code"].as_i64(),
        "the signed receipt must record the SAME real exit code as the dispatch"
    );
    assert_eq!(report["success"].as_bool(), Some(true));
    assert!(
        report.get("containment_verdict").is_none(),
        "an ordinary exit carries no containment verdict: {report}"
    );

    // bd-5r99w.1: captured output is the real (here empty) console stream, never
    // the old Rust `{:?}` debug dump of the orchestrator result.
    let captured_stdout = report["dispatch"]["captured_output"]["stdout"]
        .as_str()
        .expect("captured_output.stdout present");
    assert_no_debug_dump(captured_stdout, "captured stdout");
    assert_no_debug_dump(&outcome.stdout, "process stdout");
}

#[test]
fn large_guest_streams_survive_json_and_console_only() -> Result<(), Box<dyn std::error::Error>> {
    let expected = format!("{}\n", "payload!".repeat(65_537));
    for (ending, code) in [("", 0), ("throw new Error('after-output');", 1)] {
        let source =
            format!("console.log('payload!'.repeat(65537));\nconsole.error('edge');\n{ending}\n");
        let (dir, outcome) = run_app(&source, &["--json"]);
        assert_eq!(outcome.exit_code, Some(code), "{}", outcome.stderr);
        let report: Value = serde_json::from_str(&outcome.stdout)?;
        assert_eq!(report["success"], code == 0);
        let streams = &report["dispatch"]["captured_output"];
        assert!(streams["stdout"].as_str() == Some(expected.as_str()));
        assert_eq!(streams["stderr"], "edge\n");
        if code == 0 {
            let path = dir.path().join(
                report["receipt_path"]
                    .as_str()
                    .ok_or("missing receipt path")?,
            );
            let persisted: Value = serde_json::from_slice(&std::fs::read(path)?)?;
            assert_eq!(persisted, report["receipt"]);
        } else {
            persisted_failed_run_receipt(dir.path(), &outcome, &report);
            assert!(
                report["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("after-output"))
            );
        }

        let (_dir, console) = run_app(&source, &["--console-only"]);
        assert_eq!(console.exit_code, Some(code));
        assert!(console.stdout == expected);
        if code == 0 {
            assert_eq!(console.stderr, "edge\n");
        } else {
            assert!(console.stderr.starts_with("edge\n"));
            assert!(console.stderr.contains("after-output"));
            assert!(!console.stderr.contains("run-failure-effect-evidence"));
        }
    }
    Ok(())
}

/// bd-w1xhn: a denied host effect must be surfaced fail-VISIBLY in the signed
/// host-effect ledger, never silently dropped. The exit code derives from the
/// containment verdict (a single denied effect does not escalate containment,
/// so a clean guest still exits 0) — the tamper-evident record of the refusal
/// is the ledger's `denied_count` and per-entry `Denied` outcome.
#[test]
fn denied_host_effect_is_surfaced_in_signed_ledger_not_masked() {
    let (_dir, outcome) = run_app(DENIED_EGRESS_APP, &["--json"]);
    let report: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|e| {
        panic!(
            "run --json must emit a report: {e}\nexit={:?}\nstdout=\n{}\nstderr=\n{}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        )
    });

    let ledger = &report["dispatch"]["host_effect_ledger"];
    assert!(
        !ledger.is_null(),
        "a run attempting a host effect must surface a host-effect ledger; dispatch=\n{}",
        serde_json::to_string_pretty(&report["dispatch"]).unwrap_or_default()
    );
    let denied = ledger["denied_count"].as_u64().unwrap_or(0);
    assert!(
        denied >= 1,
        "the refused egress must be recorded as a denied effect, got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );
    assert!(
        ledger["chain_head_hash"]
            .as_str()
            .is_some_and(|h| h.starts_with("sha256:")),
        "the denial must be committed under the tamper-evident chain head, got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );
    // Containment stayed Allow (a single denied effect is refused, not
    // escalated), so the guest ran to completion and the process exits 0.
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "containment Allow must yield exit 0; the denial lives in the ledger; stderr=\n{}",
        outcome.stderr
    );
    assert_no_debug_dump(&outcome.stdout, "process stdout");
}

/// Same refused egress as above, but the guest does NOT handle it, so the
/// uncaught `ERR_NETWORK` aborts the run before any completion report exists.
///
/// bd-muy9u: the abort must not take the evidence with it. Previously the
/// engine dropped the recorder's finalized transcript on the failure path and
/// the dispatcher mapped the error straight to `EngineProcessError`, so the
/// refusal that had already been decided and recorded simply vanished — a
/// denial was indistinguishable from an egress that never happened. The run is
/// still a failure; only its receipts are recovered.
#[test]
fn a_failed_run_still_surfaces_the_denied_effect_receipt_bd_muy9u() {
    const UNHANDLED_DENIED_EGRESS_APP: &str = "const http = require(\"http\");\n\
        http.get(\"http://169.254.169.254/latest/meta-data/\", (res) => {\n\
        console.log(\"unexpected\", res.statusCode);\n\
        });\n";

    let (dir, outcome) = run_app(UNHANDLED_DENIED_EGRESS_APP, &["--json"]);

    assert_ne!(
        outcome.exit_code,
        Some(0),
        "an uncaught denial must still fail the run, never be laundered into a success; stdout=\n{}\nstderr=\n{}",
        outcome.stdout,
        outcome.stderr
    );

    let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|e| {
        panic!(
            "a failed run that already performed host effects must still emit their evidence: {e}\nexit={:?}\nstdout=\n{}\nstderr=\n{}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        )
    });
    assert_eq!(
        evidence["schema_version"].as_str(),
        Some("franken-node/run-failure-effect-evidence/v2"),
        "failure evidence must be self-describing; got=\n{}",
        serde_json::to_string_pretty(&evidence).unwrap_or_default()
    );
    // bd-uqz71: the v2 envelope carries the failure reason and the guest's
    // captured console, not just the ledger, so a --json consumer never has to
    // scrape the human `Error:` line off stderr.
    assert!(
        evidence["error"]
            .as_str()
            .is_some_and(|reason| !reason.trim().is_empty()),
        "failure evidence must carry a non-empty error reason; got=\n{}",
        serde_json::to_string_pretty(&evidence).unwrap_or_default()
    );
    assert!(
        evidence["captured_output"]["stdout"].is_string()
            && evidence["captured_output"]["stderr"].is_string(),
        "failure evidence must carry the guest's captured_output; got=\n{}",
        serde_json::to_string_pretty(&evidence).unwrap_or_default()
    );

    let ledger = &evidence["host_effect_ledger"];
    assert_eq!(
        ledger["denied_count"].as_u64(),
        Some(1),
        "the refusal decided before the abort must survive it; got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );
    assert_eq!(
        ledger["allowed_count"].as_u64(),
        Some(0),
        "nothing was permitted to execute; got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );

    let receipt = &ledger["entries"][0]["receipt"];
    assert_eq!(
        receipt["policy_outcome"]["outcome"].as_str(),
        Some("denied"),
        "the receipt must record the exact refusal, not a bare count; got=\n{}",
        serde_json::to_string_pretty(receipt).unwrap_or_default()
    );
    assert!(
        receipt["result_hash"].is_null() && receipt["post_state_hash"].is_null(),
        "a denied effect is fail-closed: no result and no post-state; got=\n{}",
        serde_json::to_string_pretty(receipt).unwrap_or_default()
    );
    // The engine's own attempt trace, not a label the product invented for
    // evidence it did not produce.
    assert!(
        ledger["trace_id"]
            .as_str()
            .is_some_and(|trace| !trace.trim().is_empty()),
        "failure evidence must carry the engine's real attempt trace; got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );
    assert!(
        ledger["chain_head_hash"]
            .as_str()
            .is_some_and(|head| head.starts_with("sha256:")),
        "recovered evidence is still chain-committed; got ledger=\n{}",
        serde_json::to_string_pretty(ledger).unwrap_or_default()
    );

    // bd-reality-20260923-26n9r.8: a failed attempt must travel through the
    // same durable evidence and incident pipeline as a completed run. The
    // guest above is real and uncaught; none of these artifacts are fixtures.
    let (receipt_path, run_receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    let record = authenticated_failed_run_record(dir.path(), &evidence, &run_receipt)
        .expect("the denied attempt has a finalized ledger");
    assert_eq!(evidence["dispatch"]["sentinel"]["escalated"], false);
    assert!(run_receipt["sentinel_enforcement"].is_null());

    use frankenengine_node::observability::evidence_ledger::{
        DecisionKind, EvidenceEntry, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    let entries = DurableEvidenceLedger::open_default(dir.path())
        .expect("open durable failed-run inventory")
        .entries_json()
        .expect("read durable failed-run inventory")
        .into_iter()
        .map(|raw| serde_json::from_str::<EvidenceEntry>(&raw).expect("durable evidence entry"))
        .collect::<Vec<_>>();
    let decision = entries
        .iter()
        .find(|entry| entry.decision_id == run_receipt["receipt_id"].as_str().unwrap())
        .expect("failed attempt is retained in the durable inventory");
    let verifying_key = receipt_verifying_key(dir.path());
    verify_evidence_entry(decision, &verifying_key).expect("failed decision is signed");
    assert_eq!(decision.decision_kind, DecisionKind::Deny);
    assert_eq!(decision.payload["exit_code"], 1);
    assert_eq!(
        decision.payload["receipt_hash"],
        run_receipt["receipt_hash"]
    );
    assert_eq!(decision.payload["host_effects_denied"], 1);

    let incident_id = run_receipt["incident_capture"]["incident_id"]
        .as_str()
        .expect("the failed denial has an automatic incident identity");
    let source_path = dir.path().join(
        run_receipt["incident_capture"]["evidence_path"]
            .as_str()
            .expect("the failed receipt names its captured evidence"),
    );
    let source = frankenengine_node::tools::replay_bundle::read_verified_incident_evidence_package(
        &source_path,
        Some(incident_id),
        &verifying_key,
    )
    .expect("automatic failed-run capture is source-signed by the product authority");
    assert_eq!(
        source.initial_state_snapshot["run_receipt_id"],
        run_receipt["receipt_id"]
    );
    assert_eq!(
        source.initial_state_snapshot["run_receipt_hash"],
        run_receipt["receipt_hash"]
    );
    assert_eq!(source.events.len(), 1);
    assert_eq!(
        source.events[0].payload["effect_receipt_chain_entry"],
        ledger["entries"][0]
    );

    let (listing, list) = run_workspace_json(dir.path(), &["incident", "list", "--json"]);
    assert_eq!(listing.exit_code, Some(0), "{}", listing.stderr);
    assert!(
        list["incidents"]
            .as_array()
            .expect("incident listing")
            .iter()
            .any(|row| {
                row["incident_id"] == incident_id
                    && row["source"] == "captured"
                    && row["status"] == "valid"
            })
    );
    let (capture, captured) = run_workspace_json(
        dir.path(),
        &[
            "incident",
            "capture",
            "--from-run",
            run_receipt["receipt_id"].as_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(capture.exit_code, Some(0), "{}", capture.stderr);
    assert_eq!(captured["status"], "already_captured");
    assert_eq!(captured["verification"]["receipt_binding"], "authenticated");
    assert_eq!(captured["verification"]["source_signature"], "valid");
    assert_eq!(captured["denied_count"], 1);

    let (before, before_report) = run_workspace_json(
        dir.path(),
        &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
    );
    assert_ne!(
        before.exit_code,
        Some(0),
        "capture alone is not a verified replay bundle"
    );
    assert_eq!(before_report["population_authenticated"], true);
    assert_eq!(before_report["inventory_runs"], 1);
    assert_eq!(before_report["high_severity_events"], 1);
    assert_eq!(before_report["captured"], 1);
    assert_eq!(before_report["bundled"], 0);

    let (bundle, bundled) = run_workspace_json(
        dir.path(),
        &[
            "incident",
            "bundle",
            "--id",
            incident_id,
            "--verify",
            "--json",
        ],
    );
    assert_eq!(bundle.exit_code, Some(0), "{}", bundle.stderr);
    assert_eq!(bundled["source_authenticated"], true);
    let (coverage, covered) = run_workspace_json(
        dir.path(),
        &["ops", "incident-coverage", "--min-coverage", "1", "--json"],
    );
    assert_ne!(
        coverage.exit_code,
        Some(0),
        "a signed recorded trace cannot satisfy native replay coverage: {covered}"
    );
    assert_eq!(
        covered["schema_version"],
        "franken-node/ops-incident-coverage-cli/v3"
    );
    assert_eq!(covered["authenticated_receipts"], 1);
    assert_eq!(covered["inventory_runs"], 1);
    assert_eq!(covered["high_severity_events"], 1);
    assert_eq!(covered["captured"], 1);
    assert_eq!(covered["bundled"], 1);
    assert_eq!(covered["bundle_coverage"], 1.0);
    assert_eq!(covered["replayable"], 0);
    assert_eq!(covered["replay_coverage"], 0.0);
    assert_eq!(
        covered["unreplayable_incidents"],
        serde_json::json!([incident_id])
    );
    assert_eq!(covered["native_reexecution_performed"], false);
    assert_eq!(covered["source_errors"], serde_json::json!([]));
    assert!(record["native_replay"].is_null());

    // The durable CLI path rejects hand editing even when an already-captured
    // source exists. A failed receipt must never be relabelled as success.
    let original_source = std::fs::read(&source_path).expect("original captured source");
    let mut forged_receipt = run_receipt.clone();
    forged_receipt["exit_code"] = Value::from(0);
    std::fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&forged_receipt).unwrap(),
    )
    .expect("simulate a hand-edited failed receipt");
    let capture_after_tamper = Command::new(franken_node_bin())
        .args([
            "incident",
            "capture",
            "--from-run",
            run_receipt["receipt_id"].as_str().unwrap(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("attempt capture of a tampered failed receipt");
    assert!(!capture_after_tamper.status.success());
    assert_eq!(
        std::fs::read(&source_path).expect("capture retained"),
        original_source
    );
    assert_eq!(record["receipt_snapshot"], run_receipt);
}

#[test]
fn incident_coverage_accepts_only_native_inputs_bound_to_the_authenticated_run() {
    let state_home = tempfile::tempdir().expect("independent protected session population");
    let (dir, outcome) = run_app_with_policy_and_env(
        "const http = require('http'); http.get('http://169.254.169.254/latest/meta-data/', (res) => { console.log('unexpected', res.statusCode); });\n",
        "balanced",
        &["--capture-replay", "--json"],
        &[("XDG_STATE_HOME", state_home.path().to_str().unwrap())],
    );
    let invoke = |args: &[&str]| {
        let output = Command::new(franken_node_bin())
            .args(args)
            .env("XDG_STATE_HOME", state_home.path())
            .current_dir(dir.path())
            .output()
            .expect("inspect the original private session population");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "coverage operation must emit JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, report)
    };
    assert_eq!(outcome.exit_code, Some(1), "{}", outcome.stderr);
    let evidence: Value = serde_json::from_str(&outcome.stdout).expect("captured failed-run JSON");
    let capture = &evidence["dispatch"]["native_replay"];
    assert!(
        capture.is_object(),
        "native denial inputs must be retained: {evidence}"
    );
    let (receipt_path, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    assert_eq!(
        receipt["native_replay_payload_sha256"],
        capture["payload_sha256"]
    );
    let incident_id = receipt["incident_capture"]["incident_id"]
        .as_str()
        .expect("captured security incident");
    let nonce = evidence["dispatch"]["runtime_evidence_identity_capture"]["session_nonce"]
        .as_str()
        .expect("authenticated session identity");
    let (export, _) = invoke(&[
        "incident",
        "bundle",
        "--id",
        incident_id,
        "--verify",
        "--json",
    ]);
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );

    let (coverage, report) = invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(
        coverage.status.success(),
        "{}: {report}",
        String::from_utf8_lossy(&coverage.stderr)
    );
    assert_eq!(
        report["schema_version"],
        "franken-node/ops-incident-coverage-cli/v3"
    );
    assert_eq!(report["population_authenticated"], true);
    assert_eq!(report["retained_population_complete"], true);
    assert_eq!(report["historical_completeness"], false);
    assert_eq!(report["unresolved_native_sessions"], 0);
    assert_eq!(
        report["native_session_inventory"]["authenticated_admissions"],
        1
    );
    assert_eq!(
        report["native_session_inventory"]["reconciled_run_sessions"],
        1
    );
    assert_eq!(
        report["native_session_inventory"]["denied_effect_sessions"],
        1
    );
    assert_eq!(report["high_severity_events"], 1);
    assert_eq!(report["captured"], 1);
    assert_eq!(report["bundled"], 1);
    assert_eq!(report["bundle_coverage"], 1.0);
    assert_eq!(report["replayable"], 1);
    assert_eq!(report["replay_coverage"], 1.0);
    assert_eq!(
        report["replay_scope"],
        "authenticated_native_guest_execution_inputs"
    );
    assert_eq!(report["native_reexecution_performed"], false);
    assert_eq!(report["unreplayable_incidents"], serde_json::json!([]));
    assert_eq!(report["source_errors"], serde_json::json!([]));

    // The original run and exported native replay inputs are still valid.
    // An altered independent supervisor outcome must nevertheless prevent a
    // false 100% claim; the old project-file-only census ignored this source.
    let (inspection, sessions) = invoke(&["incident", "sessions", "--session", nonce, "--json"]);
    assert!(inspection.status.success(), "{sessions}");
    let outcome_path = std::path::PathBuf::from(
        sessions["records"][0]["outcome_receipt_path"]
            .as_str()
            .expect("original signed supervisor outcome"),
    );
    let original_outcome = std::fs::read(&outcome_path).expect("retain original outcome bytes");
    let mut altered_outcome: Value = serde_json::from_slice(&original_outcome).unwrap();
    altered_outcome["outcome"]["effects"]["ledger_sha256"] = Value::from("00".repeat(32));
    std::fs::write(&outcome_path, serde_json::to_vec(&altered_outcome).unwrap())
        .expect("simulate altered supervisor evidence");
    let (rejected, incomplete) =
        invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(!rejected.status.success(), "{incomplete}");
    assert_eq!(incomplete["replay_coverage"], 1.0);
    assert_eq!(incomplete["population_authenticated"], false);
    assert_eq!(incomplete["retained_population_complete"], false);
    assert_eq!(
        incomplete["native_session_inventory"]["reconciled_run_sessions"],
        0
    );
    assert!(
        incomplete["source_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| {
                error["session_nonce"] == nonce && error["scope"] == "operator_protected_state"
            }),
        "coverage must authenticate supervisor evidence independently: {incomplete}"
    );
    std::fs::write(&outcome_path, &original_outcome).expect("restore retained genuine outcome");

    // A still-valid exported bundle cannot replace the original run binding.
    // Retain the signed record and bundle while altering the receipt selector.
    let mut altered = receipt.clone();
    altered["native_replay_payload_sha256"] = Value::from("00".repeat(32));
    std::fs::write(&receipt_path, serde_json::to_vec_pretty(&altered).unwrap())
        .expect("alter receipt replay binding");
    let (rejected, report) = invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(!rejected.status.success(), "{report}");
    assert_eq!(report["population_authenticated"], false);
    assert_eq!(report["high_severity_events"], 1);
    assert_eq!(report["bundled"], 1);
    assert_eq!(report["replayable"], 0);
    assert_eq!(report["replay_coverage"], 0.0);
    assert!(
        !report["source_errors"]
            .as_array()
            .expect("source errors")
            .is_empty(),
        "a retained bundle must not conceal a broken original run binding"
    );

    // Losing every project run file must not also lose the denied session
    // from the denominator. Preserve the files elsewhere to model loss from
    // discovery without deleting evidence; the protected population survives.
    std::fs::rename(
        dir.path().join(".franken-node/state"),
        dir.path().join(".franken-node/retained-state"),
    )
    .expect("preserve project evidence away from the discovery location");
    let (rejected, missing) =
        invoke(&["ops", "incident-coverage", "--min-coverage", "1", "--json"]);
    assert!(!rejected.status.success(), "{missing}");
    assert_eq!(missing["receipts_scanned"], 0);
    assert_eq!(missing["inventory_runs"], 0);
    assert_eq!(missing["high_severity_events"], 1);
    assert_eq!(missing["captured"], 0);
    assert_eq!(missing["bundled"], 0);
    assert_eq!(missing["replayable"], 0);
    assert_eq!(missing["replay_coverage"], 0.0);
    assert_eq!(missing["retained_population_complete"], false);
    assert_eq!(missing["unresolved_native_sessions"], 1);
    assert_eq!(
        missing["unreplayable_incidents"],
        serde_json::json!([incident_id])
    );
    assert_eq!(
        missing["native_session_inventory"]["unresolved_sessions"][0]["session_nonce"],
        nonce
    );
    assert_eq!(
        missing["native_session_inventory"]["unresolved_sessions"][0]["replay_certified"],
        false
    );
}

#[test]
fn ordinary_failure_preserves_prior_writes_and_never_treats_the_ledger_as_file_state() {
    let mut sessions = std::collections::BTreeSet::new();
    let mut runs = std::collections::BTreeSet::new();
    const APPEND: &str = "fs.appendFileSync('result.txt','x');";
    for (body, contents, completed, denied) in [
        ("throw new Error('stop');".to_owned(), None, 0, 0),
        (format!("{APPEND}throw new Error('stop');"), Some("x"), 1, 0),
        (
            format!("{APPEND}{APPEND}throw new Error('stop');"),
            Some("xx"),
            2,
            0,
        ),
        (
            "fs.writeFileSync('result.txt','abc');fs.writeFileSync('result.txt','abc');throw new Error('stop');".to_owned(),
            Some("abc"),
            2,
            0,
        ),
        (
            "fs.appendFileSync('result.txt','');throw new Error('stop');".to_owned(),
            Some(""),
            1,
            0,
        ),
        (
            format!("{APPEND}fs.appendFileSync('neighbor.txt','y');"),
            Some("x"),
            1,
            1,
        ),
    ] {
        let source = format!("const fs=require('node:fs');{body}");
        let (dir, result) = run_app_with_policy(
            &source,
            "strict",
            &["--grant-output", "result.txt", "--json"],
        );
        let evidence: Value = serde_json::from_str(&result.stdout).unwrap();
        let (_, receipt) = persisted_failed_run_receipt(dir.path(), &result, &evidence);
        let record = authenticated_failed_run_record(dir.path(), &evidence, &receipt);
        let observed = dir.path().join("result.txt");
        assert_eq!(observed.exists(), contents.is_some());
        assert!(!dir.path().join("neighbor.txt").exists());
        if denied == 1 {
            assert_eq!(receipt["write_refusal"]["stage"], "recorded_denial");
            assert_eq!(receipt["write_refusal"]["sequence"], 1);
        } else {
            assert!(receipt["write_refusal"].is_null());
        }
        assert_eq!(evidence["external_state"], "unobserved");
        let summary = &evidence["effect_evidence"];
        if let Some(expected) = contents {
            assert_eq!(std::fs::read_to_string(observed).unwrap(), expected);
            assert!(record.is_some());
            assert_eq!(summary["completed_fs_write_operations"], completed);
            assert_eq!(summary["recorded_entries"], completed + denied);
            assert_eq!(summary["denied_fs_write_operations"], denied);
            assert_eq!(summary["failed_fs_write_operations"], 0);
            assert!(sessions.insert(summary["session_nonce"].as_str().unwrap().to_owned()));
            assert!(runs.insert(summary["receipt_id"].as_str().unwrap().to_owned()));
        } else if record.is_some() {
            assert_eq!(summary["recorded_entries"], 0);
        }
    }
    let source =
        format!("const fs=require('node:fs');{APPEND}console.log('kept');throw new Error('stop');");
    let (dir, result) = run_app_with_policy(&source, "strict", &["--json"]);
    let blocked: Value = serde_json::from_str(&result.stdout).unwrap();
    let (_, receipt) = persisted_failed_run_receipt(dir.path(), &result, &blocked);
    assert_eq!(receipt["write_refusal"]["stage"], "capability_gate");
    assert!(receipt["write_refusal"].get("sequence").is_none());
    assert!(!dir.path().join("result.txt").exists());
    if let Some(record) = authenticated_failed_run_record(dir.path(), &blocked, &receipt) {
        assert_eq!(record["host_effect_ledger"]["effect_count"], 0);
    }
    for flag in [None, Some("--console-only")] {
        let mut args = vec!["--grant-output", "result.txt"];
        args.extend(flag);
        let (dir, output) = run_app_with_policy(&source, "strict", &args);
        assert_eq!(output.exit_code, Some(1));
        assert_eq!(std::fs::read(dir.path().join("result.txt")).unwrap(), b"x");
        if flag.is_some() {
            assert_eq!(output.stdout, "kept\n");
            assert!(!output.stderr.contains("External state"));
        } else {
            assert!(output.stdout.contains("completed fs_write operations=1"));
            assert!(output.stdout.contains("External state unobserved"));
            assert!(!output.stdout.contains("complete for the attempt"));
        }
    }
}

#[test]
fn a_pure_throw_with_no_console_still_persists_a_failed_run_receipt() {
    let (dir, outcome) = run_app(THROW_APP, &["--json"]);
    let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|error| {
        panic!(
            "pure throw must emit durable failure metadata: {error}; stderr={}",
            outcome.stderr
        )
    });
    let (_receipt_path, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    assert_eq!(evidence["captured_output"]["stdout"], "");
    assert_eq!(evidence["captured_output"]["stderr"], "");
    assert!(evidence["error"].as_str().unwrap().contains("boom"));
    assert!(
        receipt["incident_capture"].is_null(),
        "a pure guest throw is not a security incident"
    );
    if let Some(record) = authenticated_failed_run_record(dir.path(), &evidence, &receipt) {
        assert_eq!(record["host_effect_ledger"]["effect_count"], 0);
        assert_eq!(
            record["host_effect_ledger"]["entries"],
            serde_json::json!([])
        );
    }

    use frankenengine_node::observability::evidence_ledger::{
        DecisionKind, EvidenceEntry, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    let rows = DurableEvidenceLedger::open_default(dir.path())
        .expect("open pure-throw decision inventory")
        .entries_json()
        .expect("read pure-throw decision inventory");
    assert_eq!(
        rows.len(),
        1,
        "the no-output failure remains a recorded attempt"
    );
    let entry: EvidenceEntry = serde_json::from_str(&rows[0]).expect("failed run decision");
    verify_evidence_entry(&entry, &receipt_verifying_key(dir.path()))
        .expect("signed pure-throw decision");
    assert_eq!(entry.decision_id, receipt["receipt_id"].as_str().unwrap());
    assert_eq!(entry.decision_kind, DecisionKind::Deny);
    assert_eq!(entry.payload["exit_code"], 1);
    assert_eq!(entry.payload["receipt_hash"], receipt["receipt_hash"]);
    assert_eq!(
        entry.payload["host_effects_denied"],
        evidence["host_effect_ledger"]["denied_count"]
    );
}

#[test]
fn a_failed_run_still_enforces_its_real_sentinel_quarantine() {
    const REPEATED_DENIAL_THEN_THROW: &str = "const http = require(\"http\");\n\
        for (let i = 0; i < 5; i++) {\n\
            const req = http.get(\"http://169.254.169.254/latest/meta-data/\", () => {});\n\
            req.on(\"error\", () => {});\n\
        }\n\
        throw new Error(\"after repeated denied egress\");\n";
    let (dir, outcome) = run_app(REPEATED_DENIAL_THEN_THROW, &["--json"]);
    let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|error| {
        panic!(
            "failed sentinel run must emit JSON: {error}; stderr={}",
            outcome.stderr
        )
    });
    let (_receipt_path, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    assert!(
        evidence["error"]
            .as_str()
            .unwrap()
            .contains("after repeated denied egress")
    );
    assert_eq!(evidence["host_effect_ledger"]["denied_count"], 5);
    authenticated_failed_run_record(dir.path(), &evidence, &receipt)
        .expect("repeated denials have an authenticated finalized ledger");
    let sentinel = &evidence["dispatch"]["sentinel"];
    assert_eq!(
        sentinel["escalated"], true,
        "five real denials must reach the Sentinel: {sentinel}"
    );
    assert_eq!(sentinel["e_value_ppm"], 243_000_000_u64);
    let enforcement = &receipt["sentinel_enforcement"];
    assert_eq!(enforcement["mode"], "enforced");
    assert_eq!(
        enforcement["decision_id"],
        sentinel["decision"]["decision_id"]
    );
    let quarantine_path = dir.path().join(
        enforcement["quarantine_record_path"]
            .as_str()
            .expect("persisted subject quarantine"),
    );
    let quarantine: Value = serde_json::from_slice(
        &std::fs::read(&quarantine_path).expect("failed run writes the actual quarantine"),
    )
    .expect("quarantine JSON");
    assert_eq!(quarantine["released"], false);
    assert_eq!(quarantine["decision_id"], enforcement["decision_id"]);
    assert_eq!(
        quarantine["escalation_receipt"],
        sentinel["escalation_receipt"]
    );
    let key_bytes: [u8; 32] = hex::decode(
        quarantine["escalation_verifying_key_hex"]
            .as_str()
            .expect("escalation verification identity"),
    )
    .expect("escalation key hex")
    .try_into()
    .expect("32-byte escalation key");
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).expect("escalation public key");
    let escalation: frankenengine_node::observability::evidence_ledger::EvidenceEntry =
        serde_json::from_value(quarantine["escalation_receipt"].clone())
            .expect("signed escalation");
    frankenengine_node::observability::evidence_ledger::verify_evidence_entry(&escalation, &key)
        .expect("the actual persisted escalation signature verifies");

    let rerun = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("attempt to rerun the quarantined failed subject");
    assert!(
        !rerun.status.success(),
        "the persisted quarantine must block the next run"
    );
    let rerun_stdout = String::from_utf8_lossy(&rerun.stdout);
    let rerun_stderr = String::from_utf8_lossy(&rerun.stderr);
    assert!(
        rerun_stdout.contains("quarantin") || rerun_stderr.contains("quarantin"),
        "the next refusal must be the subject quarantine: stdout={rerun_stdout}; stderr={rerun_stderr}"
    );
    assert!(
        !rerun_stdout.contains("run-failure-effect-evidence"),
        "the quarantined subject must be refused before guest execution"
    );
}

/// bd-uqz71: a --json run that fails AFTER the guest printed must surface both
/// the printed console and the failure reason in the evidence envelope, not
/// drop them (v1 emitted only the ledger, forcing consumers to scrape the human
/// `Error:` line off stderr).
#[test]
fn failed_run_json_envelope_carries_guest_console_and_error_bd_uqz71() {
    // Print a marker, THEN attempt a filesystem write that balanced refuses.
    const MARK_THEN_DENIED_WRITE_APP: &str = "console.log(\"UQZ71_MARKER\");\n\
        require(\"fs\").writeFileSync(\"uqz71-out.txt\", \"x\");\n";

    let (_dir, outcome) = run_app(MARK_THEN_DENIED_WRITE_APP, &["--json"]);

    assert_ne!(
        outcome.exit_code,
        Some(0),
        "a refused write must fail the run; stdout=\n{}\nstderr=\n{}",
        outcome.stdout,
        outcome.stderr
    );

    let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|e| {
        panic!(
            "--json failure must emit a self-describing envelope on stdout: {e}\nexit={:?}\nstdout=\n{}\nstderr=\n{}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        )
    });
    assert_eq!(
        evidence["schema_version"].as_str(),
        Some("franken-node/run-failure-effect-evidence/v2"),
    );
    assert!(
        evidence["captured_output"]["stdout"]
            .as_str()
            .is_some_and(|stdout| stdout.contains("UQZ71_MARKER")),
        "the guest's pre-failure console must survive in the envelope, not be dropped; got=\n{}",
        serde_json::to_string_pretty(&evidence).unwrap_or_default()
    );
    assert!(
        evidence["error"]
            .as_str()
            .is_some_and(|reason| reason.to_ascii_lowercase().contains("fs:write")
                || reason.to_ascii_lowercase().contains("capability")),
        "the envelope must name the failure reason (the refused fs:write), not leave it only on stderr; got=\n{}",
        serde_json::to_string_pretty(&evidence).unwrap_or_default()
    );
    // The human `Error:` line must NOT also be appended after the JSON document.
    assert!(
        !outcome.stdout.trim_end().ends_with("fix_command="),
        "the --json path must not append a human error line after the envelope; stdout=\n{}",
        outcome.stdout
    );
}

#[test]
fn receipt_persistence_failure_preserves_the_guest_error_and_console() {
    let dir = tempfile::TempDir::new().expect("fresh persistence-failure workspace");
    std::fs::write(
        dir.path().join("app.js"),
        "console.log(\"PERSISTENCE_STDOUT\");\n\
         console.error(\"PERSISTENCE_STDERR\");\n\
         throw new Error(\"ORIGINAL_GUEST_FAILURE\");\n",
    )
    .expect("write the real marker-and-throw guest");
    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(dir.path())
        .output()
        .expect("initialize the persistence-failure project");
    assert!(
        init.status.success(),
        "init must succeed before the obstruction: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Preserve the directory init actually created, then obstruct its original
    // path with a regular file. This fails for privileged and unprivileged
    // runners alike, without chmod assumptions or deleting a directory.
    let receipts_root = dir.path().join(".franken-node/state/execution-receipts");
    assert!(receipts_root.is_dir(), "init creates the receipt directory");
    let preserved_root = dir
        .path()
        .join(".franken-node/state/execution-receipts-initial");
    std::fs::rename(&receipts_root, &preserved_root)
        .expect("preserve init's receipt directory before obstruction");
    const OBSTRUCTION: &[u8] = b"receipt output is intentionally obstructed\n";
    std::fs::write(&receipts_root, OBSTRUCTION).expect("obstruct receipt output with a file");

    let (outcome, evidence) = run_workspace_json(
        dir.path(),
        &[
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--json",
        ],
    );
    assert_eq!(outcome.exit_code, Some(1), "{}", outcome.stderr);
    assert_eq!(
        evidence["schema_version"],
        "franken-node/run-failure-effect-evidence/v2"
    );
    assert_eq!(
        evidence["captured_output"]["stdout"],
        "PERSISTENCE_STDOUT\n"
    );
    assert_eq!(
        evidence["captured_output"]["stderr"],
        "PERSISTENCE_STDERR\n"
    );
    assert!(
        evidence["error"]
            .as_str()
            .is_some_and(|error| error.contains("ORIGINAL_GUEST_FAILURE")),
        "the storage failure must not replace the original guest failure: {evidence}"
    );
    assert!(
        evidence["persistence_error"]
            .as_str()
            .is_some_and(
                |error| error.contains("failed creating") && error.contains("execution-receipts")
            ),
        "the envelope must separately identify the actual receipt-output obstruction: {evidence}"
    );
    assert!(evidence.get("receipt").is_none());
    assert!(evidence.get("receipt_path").is_none());
    assert_eq!(evidence["effect_evidence"]["status"], "unknown");
    assert_eq!(
        evidence["effect_evidence"]["reason_code"],
        "PERSISTENCE_FAILED"
    );
    assert!(
        evidence["effect_evidence"]
            .get("completed_fs_write_operations")
            .is_none()
    );
    assert_eq!(evidence["success"], false);
    assert_eq!(
        std::fs::read(&receipts_root).expect("obstruction remains a regular file"),
        OBSTRUCTION,
        "failed persistence must not overwrite the obstructing file"
    );
    assert!(
        preserved_root.is_dir(),
        "the original directory is preserved"
    );
}

#[test]
fn run_exit_code_is_derived_not_constant() {
    // The SAME binary yields DIFFERENT real exit codes for the two fixtures: a
    // clean program (0) and a guest whose uncaught exception surfaces as a
    // real non-zero exit. A reintroduced synthetic constant could not satisfy
    // both, so this is the structural anti-regression for bd-5r99w.2
    // (fixture reconciled by bd-w1xhn: console denial no longer fails a run —
    // see denied_host_effect_is_surfaced_in_signed_ledger_not_masked).
    let (_d1, clean) = run_app(COMPUTE_APP, &[]);
    let (_d2, failed) = run_app(THROW_APP, &[]);
    assert_eq!(
        clean.exit_code,
        Some(0),
        "clean run exits 0; stderr=\n{}",
        clean.stderr
    );
    assert_ne!(
        failed.exit_code,
        Some(0),
        "an uncaught guest exception must exit non-zero; stderr=\n{}",
        failed.stderr
    );
    assert_ne!(
        clean.exit_code, failed.exit_code,
        "the exit code must be derived from the per-run outcome, not a constant"
    );
    assert!(
        failed.stderr.contains("uncaught exception")
            || failed.stderr.contains("execution failed")
            || failed.stderr.contains("Engine execution failed"),
        "the failure diagnostic must be the real interpreter error, got:\n{}",
        failed.stderr
    );
}

/// bd-zi9hj: `run --console-only` emits ONLY the guest program's console
/// output and its exit code — no receipt-summary line, no host-effect-ledger
/// lines, no preflight banner. This output purity is the contract the
/// lockstep harness's franken leg depends on: any appended runtime metadata
/// would register as cross-runtime divergence against bun/node.
#[test]
fn console_only_run_emits_guest_streams_verbatim() {
    let (_dir, outcome) = run_app(
        "console.log(\"pure-console-contract\");\n",
        &["--console-only"],
    );
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "clean console run must exit 0; stderr=\n{}",
        outcome.stderr
    );
    assert_eq!(
        outcome.stdout, "pure-console-contract\n",
        "stdout must be exactly the guest console output, nothing appended"
    );
    assert!(
        outcome.stderr.is_empty(),
        "console-only stderr must carry only guest stderr (none here), got:\n{}",
        outcome.stderr
    );
}

/// A run that trips a security control is captured as an incident, but under
/// `--console-only` the capture notice must not reach the guest's streams:
/// the lockstep franken leg compares them byte for byte against node/bun.
#[test]
fn console_only_run_keeps_incident_capture_notice_out_of_guest_streams() {
    let (dir, outcome) = run_app(DENIED_EGRESS_APP, &["--console-only"]);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "a handled egress refusal is a clean run; stderr=\n{}",
        outcome.stderr
    );
    assert_eq!(
        outcome.stdout, "egress refused as expected\n",
        "stdout must be exactly the guest console output"
    );
    assert!(
        outcome.stderr.is_empty(),
        "console-only stderr must carry only guest stderr (none here), got:\n{}",
        outcome.stderr
    );
    let incidents = dir.path().join(".franken-node/state/incidents");
    let captured = std::fs::read_dir(&incidents)
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0);
    assert!(
        captured >= 1,
        "the refused egress must still be captured as an incident under {}",
        incidents.display()
    );
}

/// bd-reality-20260923-26n9r.8 (deliverable 3): `incident list` shows an
/// incident a run captured before anyone bundles it, and a bundle it cannot
/// verify is reported on its own line instead of failing the whole listing.
#[test]
fn incident_list_shows_run_captured_incidents_and_tolerates_bad_bundles() {
    let (dir, outcome) = run_app(DENIED_EGRESS_APP, &["--console-only"]);
    assert_eq!(outcome.exit_code, Some(0), "stderr=\n{}", outcome.stderr);

    let list = |dir: &std::path::Path| {
        let output = Command::new(franken_node_bin())
            .args(["incident", "list", "--json"])
            .current_dir(dir)
            .output()
            .expect("spawn franken-node incident list");
        assert!(
            output.status.success(),
            "incident list must succeed; stderr=\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let payload: Value =
            serde_json::from_slice(&output.stdout).expect("incident list --json is JSON");
        payload["incidents"]
            .as_array()
            .expect("incidents array")
            .clone()
    };

    let incidents = list(dir.path());
    let finalized = incidents
        .iter()
        .filter(|row| matches!(row["source"].as_str(), Some("captured" | "bundle")))
        .collect::<Vec<_>>();
    assert_eq!(finalized.len(), 1, "{incidents:?}");
    let captured = finalized[0];
    assert_eq!(captured["source"], "captured");
    assert_eq!(captured["status"], "valid");
    assert_eq!(captured["severity"], "high");
    assert!(
        captured["incident_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("INC-RUN-")),
        "{incidents:?}"
    );
    let source = frankenengine_node::tools::replay_bundle::read_verified_incident_evidence_package(
        &dir.path()
            .join(captured["path"].as_str().expect("captured source path")),
        captured["incident_id"].as_str(),
        &receipt_verifying_key(dir.path()),
    )
    .expect("the signed capture binds the exact native-session identity");
    let nonce = source.initial_state_snapshot["runtime_evidence_identity_capture"]["session_nonce"]
        .as_str()
        .expect("captured runtime session nonce");
    let native_incident_id = format!("native-session:{nonce}");
    let native = incidents
        .iter()
        .find(|row| row["source"] == "native_session" && row["incident_id"] == native_incident_id)
        .expect("the captured denial also retains its authenticated supervisor observation");
    assert_eq!(native["severity"], "unknown");
    assert_eq!(
        native["status"],
        "terminal_observation; outcome=completed; process=worker_reaped; effects=final_ledger_observed(count=1,denied=1,failed=0)"
    );

    std::fs::write(dir.path().join("bogus.fnbundle"), b"not a replay bundle")
        .expect("write corrupt bundle");
    let incidents = list(dir.path());
    assert_eq!(
        incidents
            .iter()
            .filter(|row| matches!(row["source"].as_str(), Some("captured" | "bundle")))
            .count(),
        2,
        "{incidents:?}"
    );
    assert!(
        incidents.iter().any(|row| {
            row["source"] == "native_session"
                && row["incident_id"] == native_incident_id
                && row["status"] == native["status"]
        }),
        "an invalid bundle must not hide the authenticated supervisor observation"
    );
    let bogus = incidents
        .iter()
        .find(|entry| entry["source"] == "bundle")
        .expect("the corrupt bundle is listed");
    assert!(
        bogus["status"]
            .as_str()
            .is_some_and(|status| status.starts_with("unverified:")),
        "{bogus:?}"
    );
}

/// bd-bwn5a: reading a file that does not exist is an ordinary host failure,
/// not a policy denial. The signed ledger records it as `failed` (the gates
/// authorized the read; the host reported ENOENT), it is not counted as a
/// denial, and it does not trip incident capture.
#[test]
fn host_io_error_is_recorded_as_failed_not_denied_and_captures_no_incident() {
    const ENOENT_APP: &str = "const fs = require('fs');\n\
        try { fs.readFileSync('./missing.txt', 'utf8'); } catch (e) { console.log('caught:' + e.code); }\n";

    let (dir, outcome) = run_app(ENOENT_APP, &["--json"]);
    let report = last_json_document(&outcome.stdout);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "a handled ENOENT is a clean run; stderr=\n{}",
        outcome.stderr
    );
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"].as_str(),
        Some("caught:ENOENT\n")
    );
    let ledger = &report["dispatch"]["host_effect_ledger"];
    assert_eq!(
        ledger["effect_count"].as_u64(),
        Some(1),
        "ledger=\n{ledger}"
    );
    assert_eq!(
        ledger["failed_count"].as_u64(),
        Some(1),
        "ledger=\n{ledger}"
    );
    assert_eq!(
        ledger["denied_count"].as_u64(),
        Some(0),
        "ledger=\n{ledger}"
    );
    let receipt = &ledger["entries"][0]["receipt"];
    assert_eq!(
        receipt["policy_outcome"]["outcome"].as_str(),
        Some("failed")
    );
    assert_eq!(
        receipt["policy_outcome"]["capability_ref"].as_str(),
        Some("host-io:fs_read")
    );
    assert!(receipt["result_hash"].is_null());
    // `init` creates the incidents directory; what matters is that the run
    // captured nothing into it.
    let captured = std::fs::read_dir(dir.path().join(".franken-node/state/incidents"))
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0);
    assert_eq!(
        captured, 0,
        "an ordinary I/O error must not be captured as a security incident"
    );
}

/// A program that prints and then throws keeps what it printed, as under
/// Node: the output reaches the operator's streams ahead of the failure and
/// the run still exits non-zero. A throw used to discard everything printed
/// before it, so a failing program looked like it had printed nothing.
#[test]
fn a_failed_run_still_emits_the_output_printed_before_the_throw() {
    const PRINT_THEN_THROW_APP: &str =
        "console.log(\"before\");\nconsole.error(\"warned\");\nthrow new Error(\"boom\");\n";

    let (_dir, console_only) = run_app(PRINT_THEN_THROW_APP, &["--console-only"]);
    assert_ne!(
        console_only.exit_code,
        Some(0),
        "an uncaught throw still fails the run; stderr=\n{}",
        console_only.stderr
    );
    assert_eq!(
        console_only.stdout, "before\n",
        "stdout is exactly what the guest printed; stderr=\n{}",
        console_only.stderr
    );
    assert!(
        console_only.stderr.starts_with("warned\n"),
        "guest stderr precedes the failure diagnostic, got:\n{}",
        console_only.stderr
    );
    assert!(
        console_only.stderr.contains("uncaught exception"),
        "the failure diagnostic is still reported, got:\n{}",
        console_only.stderr
    );

    let (_dir, human) = run_app(PRINT_THEN_THROW_APP, &[]);
    assert_ne!(human.exit_code, Some(0), "stderr=\n{}", human.stderr);
    assert!(
        human.stdout.starts_with("before\n"),
        "the default mode prints guest output before any run metadata, got:\n{}",
        human.stdout
    );
}

/// bd-my9hk: `process.exit(n)` and `process.exitCode = n` set the run's exit
/// status and the output printed before the exit is kept. A program status in
/// the containment-class range (91..=95) is reported as 1 so those codes keep
/// meaning "the runtime contained this run".
#[test]
fn process_exit_and_exit_code_set_the_run_exit_status_bd_my9hk() {
    let (_dir, exited) = run_app(
        "console.log(\"before\");\nprocess.exit(3);\nconsole.log(\"after\");\n",
        &["--console-only"],
    );
    assert_eq!(exited.exit_code, Some(3), "stderr=\n{}", exited.stderr);
    assert_eq!(exited.stdout, "before\n", "stderr=\n{}", exited.stderr);

    let (_dir, exit_code) = run_app(
        "process.exitCode = 7;\nconsole.log(\"done\");\n",
        &["--console-only"],
    );
    assert_eq!(
        exit_code.exit_code,
        Some(7),
        "stderr=\n{}",
        exit_code.stderr
    );
    assert_eq!(exit_code.stdout, "done\n");

    let (_dir, reserved) = run_app("process.exit(92);\n", &["--console-only"]);
    assert_eq!(
        reserved.exit_code,
        Some(1),
        "a program status in the containment range must not pose as a verdict; stderr=\n{}",
        reserved.stderr
    );
}

/// bd-my9hk: the program's own arguments (`run app.js -- a b`) reach
/// `process.argv` where the profile grants process-shape reads (legacy-risky,
/// bd-y30zw); under balanced the read stays refused.
#[test]
fn app_args_reach_process_argv_where_the_profile_allows_it_bd_my9hk() {
    const ARGV_APP: &str = "console.log(process.argv.slice(2).join(\",\"));\n\
        console.log(process.argv[1].endsWith(\"app.js\"));\n";

    let (_dir, legacy) = run_app_with_policy(
        ARGV_APP,
        "legacy-risky",
        &["--console-only", "--", "alpha", "beta"],
    );
    assert_eq!(legacy.exit_code, Some(0), "stderr=\n{}", legacy.stderr);
    assert_eq!(legacy.stdout, "alpha,beta\ntrue\n");

    let (_dir, balanced) = run_app(ARGV_APP, &["--console-only", "--", "alpha", "beta"]);
    assert_ne!(balanced.exit_code, Some(0), "stdout=\n{}", balanced.stdout);
    assert!(
        balanced.stderr.contains("ambient authority violation"),
        "stderr=\n{}",
        balanced.stderr
    );
}

#[test]
fn process_shape_opt_in_runs_entrypoint_arguments_and_binds_the_grant_to_receipts() {
    const APP: &str = "console.log(process.argv.slice(2).join(\",\"));\n\
        console.log(typeof process.platform);\n";
    for policy in ["strict", "balanced"] {
        let (dir, outcome) = run_app_with_policy_and_env(
            APP,
            policy,
            &["--json", "--", "alpha", "beta"],
            &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true")],
        );
        assert_eq!(outcome.exit_code, Some(0), "{policy}: {}", outcome.stderr);
        let report: Value = serde_json::from_str(&outcome.stdout).expect("run JSON");
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            "alpha,beta\nstring\n"
        );
        assert_eq!(
            report["dispatch"]["engine_decision"]["process_shape_read_allowed"],
            true,
        );
        assert_eq!(report["receipt"]["process_shape_read_allowed"], true);
        let receipt_path = report["receipt_path"].as_str().expect("receipt path");
        let persisted: Value = serde_json::from_slice(
            &std::fs::read(dir.path().join(receipt_path)).expect("read persisted receipt"),
        )
        .expect("persisted receipt JSON");
        assert_eq!(persisted["process_shape_read_allowed"], true);
        assert_eq!(persisted["receipt_hash"], report["receipt"]["receipt_hash"]);
    }

    let (_dir, denied) = run_app_with_policy_and_env(
        APP,
        "legacy-risky",
        &["--console-only", "--", "alpha", "beta"],
        &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "false")],
    );
    assert_ne!(denied.exit_code, Some(0));
    assert!(
        denied.stderr.contains("ambient authority violation"),
        "{}",
        denied.stderr
    );

    let (_dir, ordinary) = run_app("console.log('ordinary');\n", &["--json"]);
    assert_eq!(ordinary.exit_code, Some(0), "{}", ordinary.stderr);
    let report: Value = serde_json::from_str(&ordinary.stdout).expect("ordinary run JSON");
    assert_eq!(report["receipt"]["process_shape_read_allowed"], false);
}

#[test]
fn native_hashbang_terminators_preserve_actual_commonjs_loads() {
    for ending in ["\n", "\r", "\r\n", "\u{2028}", "\u{2029}"] {
        let entry = format!("#! /usr/bin/env node{ending}console.log(require('./dep.cjs'));\n");
        let outcome = run_directory_target(
            &[("app.cjs", &entry), ("dep.cjs", "module.exports = 42;")],
            "app.cjs",
        );
        assert_eq!(outcome.exit_code, Some(0), "{ending:?}: {}", outcome.stderr);
        assert_eq!(outcome.stdout, "42\n");
    }
}

#[test]
fn native_file_dependent_branches_charge_one_read_and_replay_the_observed_rows() {
    let workspace = profile_selection_workspace(Some("balanced"));
    let events = workspace.path().join("events.txt");
    std::fs::write(&events, "up\ndown\nup\ndown\n".repeat(256)).unwrap();
    std::fs::write(
        workspace.path().join("alarms.cjs"),
        r#"const fs = require('node:fs');
const rows = fs.readFileSync('events.txt', 'utf8').split('\n');
let alarms = 0;
for (let i = 0; i < rows.length; i++) {
    if (rows[i] === 'down') alarms++;
}
console.log(alarms);"#,
    )
    .unwrap();
    let run = || {
        run_workspace_json(
            workspace.path(),
            &[
                "run",
                "alarms.cjs",
                "--runtime",
                "franken-engine",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ],
        )
    };
    let (first, report) = run();
    assert_eq!(first.exit_code, Some(0), "{report}");
    let dispatch = &report["dispatch"];
    assert_eq!(dispatch["captured_output"]["stdout"], "512\n");
    assert_eq!(dispatch["host_effect_ledger"]["effect_count"], 1);
    let capture: NativeReplayCapture =
        serde_json::from_value(dispatch["native_replay"].clone()).unwrap();

    std::fs::write(&events, "up\n").unwrap();
    let (second, fresh) = run();
    assert_eq!(second.exit_code, Some(0), "{fresh}");
    assert_eq!(fresh["dispatch"]["captured_output"]["stdout"], "0\n");
    assert_eq!(fresh["dispatch"]["host_effect_ledger"]["effect_count"], 1);
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_file_decoding_commits_the_original_bytes_on_both_reads() {
    const FILE_HASH: &str =
        "sha256:49718a96e00d0472821d03cc91c2944d522aa3214f47eaa522488ab167849117";
    const DATA_HASH: &str =
        "sha256:43fa3dc52b25e858ca8130917857ee5dba21a9606ece482bb4c6a47bd0125c13";
    let workspace = profile_selection_workspace(Some("balanced"));
    let notes = workspace.path().join("notes.txt");
    std::fs::write(&notes, "A𝄞\n").unwrap();
    std::fs::write(
        workspace.path().join("notes.cjs"),
        r#"const fs = require('node:fs');
const raw = fs.readFileSync('notes.txt');
const text = fs.readFileSync('notes.txt', 'utf8');
console.log(raw.length, text.length, raw.toString('utf8') === text,
            raw.toString('latin1').length, raw.toString('ascii').charCodeAt(1));"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        workspace.path(),
        &[
            "run",
            "notes.cjs",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    let dispatch = &report["dispatch"];
    assert_eq!(dispatch["captured_output"]["stdout"], "6 4 true 6 112\n");
    let entries = dispatch["host_effect_ledger"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 2);
    for (index, entry) in entries.iter().enumerate() {
        let receipt = &entry["receipt"];
        assert_eq!(receipt["seq"], index);
        assert_eq!(receipt["args_hash"], FILE_HASH);
        for field in ["pre_state_hash", "result_hash", "post_state_hash"] {
            assert_eq!(receipt[field], DATA_HASH);
        }
    }
    assert_ne!(entries[0]["receipt_hash"], entries[1]["receipt_hash"]);
    assert_eq!(entries[1]["prev_chain_hash"], entries[0]["chain_hash"]);
    let capture: NativeReplayCapture =
        serde_json::from_value(dispatch["native_replay"].clone()).unwrap();
    std::fs::write(&notes, [0xff, 0x00, 0x80]).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_read_transcript_survives_buffer_mutation_and_lossy_text_decoding() {
    let workspace = profile_selection_workspace(Some("balanced"));
    let root = workspace.path();
    let inputs = [
        ("input.dat", vec![0, 0xff, 0x80, 1]),
        ("other.dat", vec![0xc3, b'(', 0xff]),
    ];
    for (name, bytes) in &inputs {
        std::fs::write(root.join(name), bytes).unwrap();
    }
    std::fs::write(
        root.join("read-twice.js"),
        r#"const fs = require("fs");
const bytes = fs.readFileSync("input.dat");
const first = bytes[0];
bytes[0] = 77;
const text = fs.readFileSync("other.dat", "utf8");
console.log(first, bytes[0], bytes.length, text.length, text.charCodeAt(0), text.charCodeAt(1), text.charCodeAt(2));
"#,
    )
    .unwrap();
    for capture in [false, true] {
        let mut args = vec![
            "run",
            "read-twice.js",
            "--runtime",
            "franken-engine",
            "--json",
        ];
        if capture {
            args.extend(["--capture-replay", "--frozen-modules"]);
        }
        let (run, report) = run_workspace_json(root, &args);
        assert_eq!(run.exit_code, Some(0), "{report}");
        let dispatch = &report["dispatch"];
        assert_eq!(dispatch["used_fallback_runtime"], false);
        assert_eq!(
            dispatch["captured_output"]["stdout"],
            "0 77 4 3 65533 40 65533\n"
        );
        assert_distinct_read_receipts(dispatch, &inputs);
        assert_eq!(dispatch["native_replay"].is_object(), capture);
        if capture {
            let recording: NativeReplayCapture =
                serde_json::from_value(dispatch["native_replay"].clone()).unwrap();
            for (name, bytes) in &inputs {
                assert_eq!(&std::fs::read(root.join(name)).unwrap(), bytes);
                std::fs::write(root.join(name), b"changed").unwrap();
            }
            let replay = reexecute(&recording).unwrap();
            assert!(replay.matched && replay.host_effects_match && replay.console_match);
        }
    }
}

#[test]
fn native_bounded_fs_imports_record_and_replay_only_authorized_reads() {
    let workspace = profile_selection_workspace(Some("balanced"));
    let data = workspace.path().join("input.txt");
    for (name, source) in [
        (
            "default.mjs",
            "import fs from 'node:fs'; console.log(fs.readFileSync('input.txt', 'utf8'));",
        ),
        (
            "named.mjs",
            "import { readFileSync as read } from 'fs'; console.log(read('input.txt', 'utf8'));",
        ),
    ] {
        std::fs::write(&data, name).unwrap();
        std::fs::write(workspace.path().join(name), source).unwrap();
        let (run, report) = run_workspace_json(
            workspace.path(),
            &[
                "run",
                name,
                "--runtime",
                "franken-engine",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ],
        );
        assert_eq!(run.exit_code, Some(0), "{name}: {report}");
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            format!("{name}\n")
        );
        let ledger = &report["dispatch"]["host_effect_ledger"];
        assert_eq!(ledger["effect_count"], 1);
        assert_eq!(
            ledger["entries"][0]["receipt"]["policy_outcome"]["outcome"],
            "allowed"
        );
        let capture: NativeReplayCapture =
            serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
        std::fs::write(&data, "different live bytes").unwrap();
        let replay = reexecute(&capture).unwrap();
        assert!(replay.matched && replay.host_effects_match && replay.console_match);
    }

    std::fs::write(
        workspace.path().join("deny.mjs"),
        "import fs from 'node:fs'; fs.writeFileSync('input.txt', 'unexpected');",
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        workspace.path(),
        &[
            "run",
            "deny.mjs",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(1), "{report}");
    assert_eq!(report["success"], false);
    assert!(report["error"].as_str().unwrap().contains("fs:write"));
    assert_eq!(
        std::fs::read_to_string(data).unwrap(),
        "different live bytes"
    );
}

#[test]
fn native_static_builtin_lookups_preserve_live_replacements_and_held_functions() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("lookup.cjs"),
        r#"const from = String.fromCharCode;
const decode = decodeURI;
const parse = Number.parseInt;
console.log(from.name, from.length, decode.name, decode.length, parse.name, parse.length);
console.log(Reflect.ownKeys.name, Reflect.ownKeys.length, Object.is.name, Object.is.length);
let total = 0;
for (let i = 0; i < 128; i++) {
    if (decode('%41') === from(65)) total += parse('2', 10);
}
console.log(total);
String.fromCharCode = function custom(a, b) { return a + b; };
console.log(String.fromCharCode.name, String.fromCharCode.length, String.fromCharCode(10, 32));
console.log(from.name, from.length, from(90));
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "lookup.cjs", "--runtime", "franken-engine", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "fromCharCode 1 decodeURI 1 parseInt 2\nownKeys 1 is 2\n256\ncustom 2 42\nfromCharCode 1 Z\n"
    );
}

#[test]
fn native_error_brand_ignores_prototypes_getters_and_proxy_targets() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("fault.cjs"),
        r#"class OutOfStock extends Error {}
const fault = new OutOfStock("sku-17");
const imitation = Object.create(Error.prototype);
const held = Error.isError;
console.log(held(fault), held(imitation), held(new Proxy(fault, {})));
Object.setPrototypeOf(fault, null);
console.log(fault instanceof Error, held(fault));
let reads = 0;
Object.defineProperty(imitation, "message", {get() { reads++; return "sku-17"; }});
console.log(held(imitation), reads);
console.log(TypeError.isError(new RangeError()), held(Error.prototype));
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "fault.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "true false false\nfalse true\nfalse 0\ntrue false\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_static_builtin_own_properties_follow_the_function_on_replay() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("held.cjs"),
        r#"const held = Array.isArray;
held.note = "function";
Array.note = "constructor";
let reads = 0;
Object.defineProperty(held, "count", { get() { return ++reads; } });

Array.isArray = () => false;
console.log(Array.note, held.note, held.count, held.count);
console.log(held([]), Array.isArray([]));

delete held.note;
Array.isArray = held;
console.log(Array.isArray.note, Array.isArray.count);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "held.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "constructor function 1 2\ntrue false\nundefined 3\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_socket_duplex_inheritance_preserves_loopback_events_and_constructor_identity() {
    let project = profile_selection_workspace(Some("balanced"));
    let cases = [
        (
            "socket.cjs",
            include_str!("fixtures/compat_corpus/net/0032_net_socket_instanceof_duplex.js"),
            "duplex:true readable-prop:true\n",
        ),
        (
            "listener.cjs",
            r#"const net = require('node:net');
const socket = new net.Socket();
const stream = require('node:stream');
console.log(socket instanceof stream.Duplex, socket instanceof stream.Readable, socket instanceof net.Socket);
console.log(Object.getPrototypeOf(net.Socket.prototype) === stream.Duplex.prototype);
let count = 0;
socket.on('x', function (value) { count += value; });
socket.once('x', function (value) { count += value; });
socket.emit('x', 10);
socket.emit('x', 22);
console.log(count);
socket.destroy();
"#,
            "true true true\ntrue\n42\n",
        ),
        (
            "replace.cjs",
            r#"const stream = require('node:stream');
const Original = stream.Duplex;
const net = require('node:net');
const socket = new net.Socket();
stream.Duplex = function Replacement() {};
const original = socket instanceof Original;
const replaced = socket instanceof stream.Duplex;
const parent = Object.getPrototypeOf(net.Socket.prototype) === Original.prototype;
stream.Duplex = Original;
console.log(original, replaced);
console.log(parent);
socket.destroy();
"#,
            "true false\ntrue\n",
        ),
        (
            "reparent.cjs",
            r#"const net = require('net');
const parent = Object.create(Object.getPrototypeOf(net.Socket.prototype));
Object.setPrototypeOf(net.Socket.prototype, parent);
require('stream');
console.log(Object.getPrototypeOf(net.Socket.prototype) === parent);
"#,
            "true\n",
        ),
    ];
    for (name, source, expected) in cases {
        std::fs::write(project.path().join(name), source).unwrap();
        let (run, report) = run_workspace_json(
            project.path(),
            &["run", name, "--runtime", "franken-engine", "--json"],
        );
        assert_eq!(run.exit_code, Some(0), "{name}: {report}");
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], expected);
    }
}

#[test]
fn native_iterator_concat_preserves_open_order_and_generator_cleanup_in_replay() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("batches.js"),
        r#"function* batch(name, start) {
    console.log("open", name);
    try {
        yield start;
        yield start + 1;
    } finally {
        console.log("close", name);
    }
}
const pages = Iterator.concat([], batch("A", 20), batch("B", 30));
console.log(pages.take(1).map(n => n * 2).toArray().join(","));
// open A
// close A
// 40
let trace = '';
function source(id, value) {
    return {
        value,
        get [Symbol.iterator]() {
            trace += 'get' + id;
            return function () {
                trace += 'open' + id;
                let v = this.value;
                return {
                    next() { return {value: v++, done: false}; },
                    return() { trace += 'close' + id; return {}; }
                };
            };
        }
    };
}
const a = source('A', 1);
const b = source('B', 100);
const rows = Iterator.concat([], a, b);
a.value = 20;
Object.defineProperty(a, Symbol.iterator, { value: null });
const before = trace;
const values = rows.take(2).toArray();
console.log(before, values.join(','), trace, rows.next().done);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "batches.js",
            "--script",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "open A\nclose A\n40\ngetAgetB 20,21 getAgetBopenAcloseA true\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_json_replays_shared_text_and_exact_decimal_spelling() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("amounts.cjs"),
        r#"const part = "A🎵".repeat(512);
const caption = part + part;
const amount = "1." + "0".repeat(2048) + "7";
const row = { caption, amount: JSON.rawJSON(amount) };
const wire = JSON.stringify(row);
const copy = JSON.parse(wire);
console.log(caption.length, copy.caption === caption);
console.log(wire.endsWith('"amount":' + amount + "}"), copy.amount === 1);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "amounts.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "3072 true\ntrue true\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_packed_json_replays_aliases_shifted_numbers_and_cycles() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("points.cjs"),
        r#"const rows = JSON.parse(
    '[{"id":1,"codes":[7,8,"XY",""]},' +
    '{"id":2,"note":0,"note":1},' +
    '{"id":3,"codes":[9,"ab\\tcd","123456","1234567"]}]'
);
const codes = rows[0].codes;
codes.shift();
console.log(Object.keys(rows[1]).join(","), rows[1].note);
console.log(JSON.stringify(codes), JSON.stringify(rows[2].codes));
const pair = [99, -0, 1.25, Infinity];
pair.shift();
const row = JSON.parse('{"r":1,"id":2,"\\u0072":4}');
row.values = [undefined, pair, 'a"b', pair];
row.note = undefined;
console.log(JSON.stringify(row));
pair[1] = 9;
console.log(JSON.stringify(row.values));
pair.push(row);
try { JSON.stringify(row); }
catch (error) { console.log(error.name); }
const first = { id: 1, items: [7] };
const second = { id: undefined, items: first };
const third = { label: 'sale', items: [8] };
const batch = [first, second, third, first];
console.log(JSON.stringify(batch));
first.items.push(second);
try { JSON.stringify(batch); }
catch (error) { console.log(error.name); }
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "points.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        r#"id,note 1
[8,"XY",""] [9,"ab\tcd","123456","1234567"]
{"r":4,"id":2,"values":[null,[0,1.25,null],"a\"b",[0,1.25,null]]}
[null,[0,9,null],"a\"b",[0,9,null]]
TypeError
[{"id":1,"items":[7]},{"items":{"id":1,"items":[7]}},{"label":"sale","items":[8]},{"id":1,"items":[7]}]
TypeError
"#
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_uri_decoding_replays_reserved_spelling_and_malformed_escapes() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("escapes.cjs"),
        r#"const value = "u%2Fv%3fw%3D%F0%9F%9A%80%2520";
console.log(decodeURI(value));
console.log(decodeURIComponent(value));
const raw = "\uD800%2f%41\uDC00";
const part = decodeURIComponent(raw);
console.log(part.length, part.charCodeAt(0), part.charCodeAt(3));
let errors = 0;
for (const bad of ["%+1", "%c0%80", "%ED%A0%80", "%F4%90%80%80", "%E2\uD800%82%AC"]) {
    try { decodeURIComponent(bad); }
    catch (e) { if (e instanceof URIError) errors++; }
}
console.log(errors);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "escapes.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "u%2Fv%3fw%3D🚀%20\nu/v?w=🚀%20\n4 55296 56320\n5\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_array_length_replays_iteration_and_partial_deletion_at_the_index_limit() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("trim.cjs"),
        r#"const recent = [3, 5, 7, 11, 13];
Object.defineProperty(recent, "unit", { value: "ms" });
recent.shift();
const seen = [];
for (const key in recent) {
    seen.push(key);
    if (key === "0") recent.length = 2;
}
console.log(seen.join(","), recent.join(","), recent.unit);

const samples = [10, 20, 30, 40, 50, 60];
Object.defineProperty(samples, "unit", { value: "ms" });
Object.defineProperty(samples, "2", { configurable: false });
samples["02"] = "label";
samples[4294967294] = "last";
samples[4294967295] = "name";
console.log(samples.length, samples.unit);
console.log(Reflect.set(samples, "length", 1), samples.length);
console.log(Object.keys(samples).join(","), samples[2], samples[3]);
console.log(samples["02"], samples[4294967295], samples[4294967294]);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "trim.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "0,1 5,7 ms\n4294967295 ms\nfalse 3\n0,1,2,02,4294967295 30 undefined\nlabel name undefined\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_counted_loops_replay_the_same_work_and_numeric_edge_cases() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("score.js"),
        r#"let total = 4;
for (let i = 1; i < 20000; ++i) {
    total = (total + i * i) % 777037;
}
console.log(total);
let descending = 0;
for (let k = 10050; k >= 0; --k) descending += k;
let remainder = 1;
for (let n = 384; n >= -10; --n) remainder = ((n - 1) * 0) % 8;
let x = 40;
for (let j = 0; j <= 100; ++j) x = (x + j) % (20 - j);
console.log(descending, Object.is(remainder, -0), Number.isNaN(x));
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "score.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "487470\n50506275 true true\n"
    );
    let instructions = report["dispatch"]["engine_decision"]["instructions_executed"]
        .as_u64()
        .expect("charged guest instructions");
    // Each trip must charge at least one operation, even when batched.
    assert!(instructions >= 19_999 + 10_051 + 395 + 101, "{report}");
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_repeated_leaf_calls_replay_all_three_charges_per_reading() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("tally.js"),
        r#"function tally(n) {
    function add(x, y) { return x + y; }
    let sum = 4;
    for (let i = 0; i < n; ++i) {
        sum += add(add(i, 3), add(i, 7));
    }
    return sum;
}
console.log(tally(0), tally(20000));"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "tally.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "4 400180004\n"
    );
    let instructions = report["dispatch"]["engine_decision"]["instructions_executed"]
        .as_u64()
        .expect("charged guest instructions");
    // At least the call, addition and return for each invocation.
    assert!(instructions >= 20_000 * 3 * 3, "{report}");
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_counted_loops_replay_rolling_scores_and_unsafe_intermediates() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("rolling.cjs"),
        r#"let saved = 7;
for (let i = 1; i <= 20003; ++i) saved = (saved * 83 + i) % 777037;
let down = 1;
for (let k = 5027; k > 0; --k) down = (6 * down + k * k) % 70;
let near = 4503599627370495;
for (let j = 9; j < 140; ++j) near = (near * 2 + j) % 19;
console.log(saved, down, near);"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "rolling.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "540349 21 0\n"
    );
    let instructions = report["dispatch"]["engine_decision"]["instructions_executed"]
        .as_u64()
        .expect("charged guest instructions");
    // At least the multiplication, addition and remainder on every trip.
    assert!(instructions >= 3 * (20_003 + 5027 + 131), "{report}");
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_commonjs_paths_stay_local_while_missing_names_keep_their_errors() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::create_dir_all(project.path().join("lib")).unwrap();
    std::fs::write(
        project.path().join("lib/helper.cjs"),
        r#"const file = __filename;
const dir = __dirname;
module.exports = function paths(__filename) {
    return [file === dir + "/helper.cjs", dir === __dirname, __filename];
};"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("report.cjs"),
        r#"const paths = require("./lib/helper.cjs");
const file = __filename;
console.log(file === __dirname + "/report.cjs", paths(17).join(" "));
console.log(typeof __dirname2, typeof __filename2);
try { console.log(neverDeclared); } catch (e) { console.log(e.name); }"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "report.cjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "true true true 17\nundefined undefined\nReferenceError\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_realm_global_seed_preserves_symbol_aliases_and_attributes() {
    assert_script_output_and_replay(
        "globals.js",
        r#"const keys = Object.getOwnPropertyNames(globalThis);
const d = Object.getOwnPropertyDescriptor(globalThis, "Symbol");
console.log(keys.indexOf("Symbol") === keys.lastIndexOf("Symbol"),
            d.value === Symbol, d.writable, d.enumerable, d.configurable);
const original = Symbol;
globalThis.Symbol = 37;
console.log(Symbol, globalThis.Symbol, Object.keys(globalThis).includes("Symbol"));
globalThis.Symbol = original;
console.log(typeof Symbol.iterator, Symbol === original);"#,
        "true true true false true\n37 37 false\nsymbol true\n",
    );
}

#[test]
fn native_script_global_arithmetic_replays_a_mid_loop_accessor() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("gain.js"),
        r#"var raw = 0, total = 0, signature = 7, reads = 0;
globalThis.gain = 2;
for (var sample = 0; sample < 256; sample++) {
    if (sample === 160) {
        Object.defineProperty(globalThis, "gain", {
            configurable: true,
            get() { reads++; return 3; }
        });
    }
    raw = Math.abs((sample % 16) - 8);
    total += raw * gain;
    signature = (signature * 31 + total + sample) % 65521;
}
console.log(total, signature, reads);"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "gain.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "2432 46196 96\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_generator_parameter_failure_replays_the_old_destination_and_nested_call() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("inbox.js"),
        r#"const earlier = {}, missing = {};
let selected = earlier, backup;
function* retry() { yield 42; }
function fail() {
    backup = retry();
    throw missing;
}
async function* rows([first = fail()]) { yield first; }
try {
    selected = rows([]);
} catch (error) {
    console.log(error === missing, selected === earlier);
}
const saved = backup.next().value;
const extras = [];
console.log(...[saved], ...extras.length ? extras : [7]);"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "inbox.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "true true\n42 7\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);

    let invalid = "console.log('unreachable'); if (false) { ...x; }";
    let refusal =
        run_project_target_with_setup(&[("invalid.js", invalid)], "invalid.js", |_, cmd| {
            cmd.arg("--script");
        });
    assert_ne!(refusal.exit_code, Some(0), "{}", refusal.stderr);
    assert!(refusal.stdout.is_empty(), "{}", refusal.stdout);
    assert!(
        refusal.stderr.contains("ERR_MODULE_ENGINE_PARSE"),
        "{}",
        refusal.stderr
    );
}

#[test]
fn native_script_goal_preserves_live_prototypes_and_private_names() {
    let project = profile_selection_workspace(Some("balanced"));
    for (name, source, expected) in [
        (
            "properties.js",
            r#"function* rows(x = (rows.prototype = proto, 42)) {
    yield x;
}
const proto = Object.create(rows.prototype);
const first = rows();
rows.prototype = {};
console.log(Object.getPrototypeOf(first) === proto, first.next().value); // true 42

function Total(a, b) { this.n = a + b; }
const Bound = Total.bind(null, 40);
Bound.prototype = Total.prototype;
class Answer extends Bound {}
const answer = new Answer(2);
console.log(answer.n, answer instanceof Answer); // 42 true

console.log(delete "💚"[2], Reflect.deleteProperty(new String("💚"), "1")); // true false
"#,
            "true 42\n42 true\ntrue false\n",
        ),
        (
            "self.js",
            r#""use strict";
const run = function task() {
    return () => { task = 42; };
};
try {
    run()();
} catch (error) {
    console.log(error.name); // TypeError
}
"#,
            "TypeError\n",
        ),
    ] {
        std::fs::write(project.path().join(name), source).unwrap();
        let (run, report) =
            run_workspace_json(project.path(), &["run", name, "--script", "--json"]);
        assert_eq!(run.exit_code, Some(0), "{report}");
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], expected);
    }
}

#[test]
fn native_atomics_pause_and_reflect_tag_use_the_recorded_builtin_target() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("intrinsics.js"),
        r#"const own = Object.getOwnPropertyDescriptor(Atomics, 'pause');
console.log(typeof Atomics.pause, Atomics.pause.name, Atomics.pause.length);
console.log(own.enumerable, own.configurable, own.writable);
const pause = Atomics.pause;
let accepted = 0, rejected = 0, coerced = 0;
for (const n of [undefined, 42, -7, 0, -0, Number.MAX_SAFE_INTEGER, Number.MAX_VALUE]) {
    if (pause(n) === undefined) accepted++;
}
for (const n of [true, false, null, 1.5, -1.5, NaN, Infinity, -Infinity, '2', /x/, 2n,
                 Symbol(), [], {}, {valueOf() {coerced++; return 0;}}]) {
    try { pause(n); } catch (e) { if (e instanceof TypeError) rejected++; }
}
console.log(accepted, rejected, coerced, pause() === undefined);
try { new Atomics.pause(); } catch (e) { console.log(e instanceof TypeError); }
const tag = Object.getOwnPropertyDescriptor(Reflect, Symbol.toStringTag);
console.log(Object.prototype.toString.call(Reflect));
console.log(tag.value, tag.configurable, tag.enumerable, tag.writable);
"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "intrinsics.js",
            "--script",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "function pause 0\nfalse true true\n7 15 0 true\ntrue\n[object Reflect]\nReflect true false false\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let payload: Value = serde_json::from_str(&capture.payload_json).unwrap();
    assert_eq!(payload["runtime"]["execution"]["node_builtins"], "node26");
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_promise_try_replays_synchronous_calls_and_asynchronous_settlement() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("quote.js"),
        r#"const history = [];
function quote(units, rate) {
    history.push(units);
    if (units < 0) throw new RangeError("units");
    return units * rate;
}
const bill = Promise.try(quote, 6, 7);
const invalid = Promise.try(quote, -1, 7);
console.log(history.join(","));
Promise.all([bill, invalid.catch(error => error.name)])
    .then(([amount, reason]) => console.log(amount, reason));"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "quote.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "6,-1\n42 RangeError\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let payload: Value = serde_json::from_str(&capture.payload_json).unwrap();
    assert_eq!(payload["runtime"]["execution"]["node_builtins"], "node26");
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

fn assert_script_output_and_replay(name: &str, source: &str, expected: &str) {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(project.path().join(name), source).unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", name, "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{name}: {report}");
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], expected);
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_embedded_nul_preserves_code_units_and_replay() {
    assert_script_output_and_replay(
        "zero.js",
        "const s = 'λ\0x';\n\
         console.log(s.length, s.charCodeAt(1), /[\0]/.test(s));\n\
         console.log(JSON.stringify(s));",
        "3 0 true\n\"λ\\u0000x\"\n",
    );
}

#[test]
fn native_class_names_replay_self_references_and_outer_initialization() {
    assert_script_output_and_replay(
        "packets.js",
        r#"class Packet {
  static encode(data) { return new Packet(data); }
  constructor(data) { this.data = data; }
  original() { return Packet; }
}
const V1 = Packet;
const read = () => Packet;
Packet = class V2 {};
const saved = V1.encode("record");
console.log(saved.data, saved.original() === V1, read() === Packet);
console.log(saved instanceof V1, saved instanceof Packet);"#,
        "record true true\ntrue false\n",
    );
    assert_script_output_and_replay(
        "class-guards.js",
        r#"let read, write;
class Base {}
class Record extends (read = () => Record, Base) {
  static { write = () => { Record = 0; }; }
  static first = Record;
}
const Old = Record;
Record = null;
console.log(read() === Old, Old.first === Old, Record);
try { write(); } catch (e) { console.log(e.name); }
let probe;
try {
  probe = () => Later;
  class Later { static value = probe(); }
} catch (e) { console.log(e.name); }
try { probe(); } catch (e) { console.log(e.name); }"#,
        "true true null\nTypeError\nReferenceError\nReferenceError\n",
    );
}

#[test]
fn native_iterator_descriptors_replay_writes_through_a_frozen_parent() {
    assert_script_output_and_replay(
        "labels.js",
        r#"const base = Iterator.prototype;
const descriptor = Object.getOwnPropertyDescriptor(base, Symbol.toStringTag);
Object.freeze(base);
const child = Object.create(base);
child[Symbol.toStringTag] = "Stream";
child.constructor = 17;
console.log(child[Symbol.toStringTag], child.constructor);
console.log(base[Symbol.toStringTag], base.constructor === Iterator);
console.log(descriptor.get.length, descriptor.set.length);
try { descriptor.set.call(base, "Forbidden"); }
catch (error) { console.log(error.name); }
console.log(Object.keys(child).join(","));"#,
        "Stream 17\nIterator true\n0 1\nTypeError\nconstructor\n",
    );
}

#[test]
fn native_packed_array_search_replays_offsets_and_equality_rules() {
    assert_script_output_and_replay(
        "readings.js",
        r#"const readings = [17, 0, 5, 0, 8];
readings.shift();
console.log(readings.indexOf(0, 1), readings.lastIndexOf(0, -3));
console.log(readings.includes(0, -1), readings.indexOf(17));
const gaps = [1, NaN, -0, 4];
console.log(gaps.includes(NaN), gaps.indexOf(NaN), gaps.lastIndexOf(+0));"#,
        "2 0\nfalse -1\ntrue -1 2\n",
    );
}

#[test]
fn native_async_disposal_preserves_reaction_order_through_replay() {
    assert_script_output_and_replay(
        "release.js",
        r#"const events = [];
const stack = new AsyncDisposableStack();
stack.defer(() => { events.push("last"); return 19; });
stack.use(null);
stack.defer(() => ({
    get then() {
        events.push("get");
        return resolve => { events.push("call"); resolve(1); };
    }
}));
const pending = stack.disposeAsync();
events.push("caller");
pending.then(
    value => console.log(value, events.join(","), stack.disposed),
    reason => console.log("rejected", reason.name, reason.message)
);"#,
        "undefined get,caller,call,last true\n",
    );
}

#[test]
fn native_for_resource_headers_replay_exit_and_partial_initialization() {
    assert_script_output_and_replay(
        "rows.js",
        r#"const log = [];
function track(name) {
    return { [Symbol.dispose]() { log.push("close " + name); } };
}
let i = 0;
for (using input = track("input"), output = track("output"); i < 3; i++) {
    using row = track("row " + i);
    if (i === 0) continue;
    log.push("write " + i);
    break;
}
console.log(log.join(", "));"#,
        "close row 0, write 1, close row 1, close output, close input\n",
    );
    assert_script_output_and_replay(
        "guard-init.js",
        r#"const log = [];
async function copy() {
    const source = { async [Symbol.asyncDispose]() {
        await 0;
        log.push("close");
    } };
    function fail() { throw 42; }
    for (await using x = source, y = fail();;) {
        log.push("body");
        break;
    }
}
copy().catch(e => console.log(log.join(","), e));"#,
        "close 42\n",
    );
}

#[test]
fn native_array_from_replays_numeric_callbacks_across_samples() {
    assert_script_output_and_replay(
        "offsets.js",
        r#"const offsets = Array.from({length: 2049}, (_, i) => 37 * i + 5);
console.log(offsets[0], offsets[1024], offsets[2048]);
const signed = Array.from(offsets, (x, i) => i % 2 ? -x : x);
console.log(signed[1], signed[2], signed[2047], signed.length);
const ratios = Array.from([1, 2, 0, -0], x => 1 / x);
console.log(ratios.join(","));"#,
        "5 37893 75781\n-42 79 -75744 2049\n1,0.5,Infinity,-Infinity\n",
    );
}

#[test]
fn native_array_from_replays_live_reads_and_nested_mapper_exits() {
    assert_script_output_and_replay(
        "samples.js",
        r#"const source = { length: 4, 0: 12, 2: 18 };
const history = [];
const samples = Array.from(source, (value, i) => {
    history.push(i);
    if (i === 0) source[1] = 15;
    if (i === 1) source.length = 2;
    return { i, value: value ?? null };
});
console.log(history.join(","), samples.length);
console.log(samples.map(s => s.value ?? "missing").join(","));"#,
        "0,1,2,3 4\n12,15,18,missing\n",
    );
    assert_script_output_and_replay(
        "guard-rows.js",
        r#"const seen = [];
const saved = {code: "retain"};
function copy(n) {
  return Array.from({length: n}, (_, i) => {
    seen.push(i);
    if (i === 2) throw saved;
    return Array.from([i, i + 1], x => ({value: x * 2}));
  });
}
try { copy(7); } catch (e) { console.log(e === saved, seen.join(",")); }
const rows = copy(2);
console.log(rows[0][0].value, rows[1][1].value, seen.join(","));"#,
        "true 0,1,2\n0 4 0,1,2,0,1\n",
    );
}

#[test]
fn native_regexp_cache_keeps_independent_cursors_and_prior_matches() {
    assert_script_output_and_replay(
        "cursor.js",
        r#"const first = /([a-z]+)([0-9]+)/g;
const second = new RegExp(first.source, "g");
const saved = first.exec("ab5 cd23");
console.log(saved[1], first.lastIndex, second.lastIndex);
console.log(second.exec("x4")[2], first.lastIndex, second.lastIndex);
console.log(first.exec("ab5 cd23")[2], saved[2]);
console.log(first.exec("ab5 cd23"), first.lastIndex, second.lastIndex);"#,
        "ab 3 0\n4 3 2\n23 5\nnull 0 2\n",
    );
}

#[test]
fn native_disjoint_capture_names_keep_utf16_offsets_through_replay() {
    assert_script_output_and_replay(
        "fields.js",
        r#"const line = "🚲 level=warn [info]";
const field = /level=(?<level>[a-z]+)|\[(?<level>[a-z]+)\]/dg;
for (const hit of line.matchAll(field)) {
    const [start, end] = hit.indices.groups.level;
    console.log(hit.groups.level, start, end, line.slice(start, end));
}
console.log(line.replace(field, "<$<level>>"));"#,
        "warn 9 13 warn\ninfo 15 19 info\n🚲 <warn> <info>\n",
    );
}

#[test]
fn native_readable_chunk_boundaries_match_current_node_and_bun_in_replay() {
    let project = profile_selection_workspace(Some("balanced"));
    let cases = [
        (
            "events.cjs",
            include_str!("fixtures/compat_corpus/stream_ext/0023_stream_readable_read.js"),
            "r1,r2\n",
        ),
        (
            "prefix.cjs",
            r#"const { Readable } = require('node:stream');
const r = new Readable({ read() {} });
const a = Buffer.from('ab'), b = Buffer.from('cd'), c = Buffer.from('ef');
r.push(a);
r.push(b);
r.push(c);
r.push(null);
console.log(r.read(0), r.readableLength);
console.log(String(r.read(3)), r.readableLength);
b[1] = 90;
console.log(String(r.read()), r.readableLength, r.read() === c, r.read());
const text = new Readable({ read() {} });
text.setEncoding('utf8');
text.push('ab');
text.push('cd');
text.push(null);
console.log(text.read());
const objects = new Readable({ objectMode: true, read() {} });
objects.push(a);
objects.push(b);
objects.push(null);
console.log(objects.read() === a, objects.read(10) === b);
"#,
            "null 6\nabc 3\nZ 2 true null\nabcd\ntrue true\n",
        ),
    ];
    for (name, source, expected) in cases {
        std::fs::write(project.path().join(name), source).unwrap();
        let (run, report) = run_workspace_json(
            project.path(),
            &[
                "run",
                name,
                "--runtime",
                "franken-engine",
                "--capture-replay",
                "--json",
            ],
        );
        assert_eq!(run.exit_code, Some(0), "{name}: {report}");
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], expected);
        let capture: NativeReplayCapture =
            serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
        let payload: Value = serde_json::from_str(&capture.payload_json).unwrap();
        assert_eq!(payload["runtime"]["execution"]["node_builtins"], "node26");
        let replay = reexecute(&capture).unwrap();
        assert!(replay.matched && replay.host_effects_match && replay.console_match);
    }
}

#[test]
fn native_script_goal_binds_global_scope_to_the_graph_and_replay() {
    use sha2::{Digest, Sha256};

    let workspace = profile_selection_workspace(Some("balanced"));
    let source = r#""use strict";
var score = 42;
function value() { return score; }
console.log(this === globalThis, globalThis.score, typeof globalThis.value);
"#;
    std::fs::write(workspace.path().join("scope.js"), source).unwrap();
    let (wrapped, node_mode) = run_workspace_json(
        workspace.path(),
        &[
            "run",
            "scope.js",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--json",
        ],
    );
    assert_eq!(wrapped.exit_code, Some(0), "{node_mode}");
    assert_eq!(
        node_mode["dispatch"]["captured_output"]["stdout"],
        "false undefined undefined\n"
    );
    let (script, report) = run_workspace_json(
        workspace.path(),
        &["run", "scope.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(script.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "true 42 function\n"
    );
    let graph = &report["receipt"]["native_module_graph"];
    assert_eq!(graph["script_entry"], true);
    let pin = graph["graph_input_hash"].as_str().unwrap();
    assert_ne!(
        node_mode["receipt"]["native_module_graph"]["graph_input_hash"]
            .as_str()
            .unwrap(),
        pin
    );
    let (verified, manifest) = run_workspace_json(
        workspace.path(),
        &[
            "verify",
            "source-graph",
            ".",
            "scope.js",
            "--script",
            "--json",
        ],
    );
    assert_eq!(verified.exit_code, Some(0), "{manifest}");
    assert_eq!(manifest["input_hash"], pin);
    let wrong_goal = Command::new(franken_node_bin())
        .current_dir(workspace.path())
        .args([
            "run",
            "scope.js",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--frozen-module-graph-hash",
            pin,
            "--console-only",
        ])
        .output()
        .unwrap();
    assert!(!wrong_goal.status.success());
    assert!(wrong_goal.stdout.is_empty());
    let refusal = String::from_utf8_lossy(&wrong_goal.stderr);
    assert!(
        refusal.contains("operator pin before native-session admission"),
        "{refusal}"
    );
    let mut capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    std::fs::write(workspace.path().join("scope.js"), "throw 123;").unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
    let inspect = time_travel_inspect(&capture, &NativeTimeTravelRequest::default()).unwrap();
    assert!(inspect.state_snapshot_verified);
    let edited = capture.payload_json.replacen(
        r#""parse_goal":"Script","commonjs_entry":false"#,
        r#""parse_goal":"Script","commonjs_entry":true"#,
        1,
    );
    assert_ne!(edited, capture.payload_json);
    capture.payload_json = edited;
    capture.payload_sha256 = hex::encode(Sha256::digest(&capture.payload_json));
    let failure = reexecute(&capture)
        .err()
        .expect("reject changed Script goal");
    assert!(
        failure.contains("prepared source or syntax differs"),
        "{failure}"
    );
}

#[test]
fn native_script_goal_matches_literal_and_escaped_unicode_identifiers() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("names.js", source)], "names.js", |_, command| {
            command.arg("--script");
        })
    };
    let start = '\u{088f}';
    let mark = '\u{1acf}';
    let source = format!(
        r"var {start}{mark} = 42;
           class X {{ #{start} = \u088F\u1ACF; value() {{ return this.#\u088F; }} }}
           console.log(new X().value());"
    );
    let success = run(&source);
    assert_eq!(success.exit_code, Some(0), "{}", success.stderr);
    assert_eq!(success.stdout, "42\n");
    for source in [
        format!("class X {{ #{start}; #\\u088F; }}"),
        format!("var {mark}x = 0;"),
        r"class X { #\uD802; }".to_owned(),
    ] {
        let refusal = run(&format!("console.log(123); {source}"));
        assert_ne!(refusal.exit_code, Some(0), "{source}");
        assert!(refusal.stdout.is_empty(), "{}", refusal.stdout);
        assert!(
            refusal.stderr.contains("ERR_MODULE_ENGINE_PARSE"),
            "{}",
            refusal.stderr
        );
    }
}

#[test]
fn native_script_goal_keeps_calls_across_expression_braces_and_async_line_breaks() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("calls.js", source)], "calls.js", |_, command| {
            command.arg("--script");
        })
    };
    let success = run(r#"var answer = function twice(n) { return n * 2 }
(21)
var lookup = { answer }
["answer"]
console.log(lookup)
function async(n) { return n + 1 }
var result = async
(41)
var arrow = (n) => { return n + 1 }
(41)
var saved = function() { return 7 };
(3)
console.log(result, typeof arrow, typeof saved)
var record = function f(o) {o.x=1;return o;}
/* the next line supplies the argument */
(new Object()).x
console.log(record)"#);
    assert_eq!(success.exit_code, Some(0), "{}", success.stderr);
    assert_eq!(success.stdout, "42\n42 function function\n1\n");
    for gap in ["\n", "\r", "\u{2028}", "\u{2029}", "/*\n*/"] {
        let refusal = run(&format!("console.log(123); var f = async{gap}(x) => x;"));
        assert_ne!(refusal.exit_code, Some(0), "{gap:?}");
        assert!(refusal.stdout.is_empty(), "{}", refusal.stdout);
        assert!(
            refusal.stderr.contains("ERR_MODULE_ENGINE_PARSE"),
            "{}",
            refusal.stderr
        );
    }
}

#[test]
fn native_script_goal_uncaught_instances_identify_the_constructor_without_invoking_hooks() {
    let prelude = r#"
        function OutOfStock(text) { this.message = text || ''; }
        OutOfStock.prototype.toString = function() { console.log('stringified'); };
        Object.defineProperty(OutOfStock, 'name', {get(){console.log('read');}});
    "#;
    for (body, expected) in [
        ("throw new OutOfStock();", "[object OutOfStock]"),
        (
            "try { throw new OutOfStock('sku'); } finally { void 0; }",
            "[object OutOfStock]: sku",
        ),
        (
            "throw {constructor:OutOfStock, message:'sku'};",
            "[object]: sku",
        ),
        ("throw new TypeError('sku');", "TypeError: sku"),
    ] {
        let source = format!("{prelude}{body}");
        let run = run_project_target_with_setup(&[("stock.js", &source)], "stock.js", |_, cmd| {
            cmd.arg("--script");
        });
        assert_ne!(run.exit_code, Some(0), "{body}");
        assert!(run.stdout.is_empty(), "{}", run.stdout);
        assert!(
            run.stderr
                .contains(&format!("uncaught exception: {expected};")),
            "{}",
            run.stderr
        );
    }
}

#[test]
fn native_script_goal_checks_top_level_return_and_keeps_frozen_authority() {
    for (name, source, expected) in [
        ("bad.js", "console.log(123); return;", "parse"),
        (
            "jump.js",
            "console.log(123); while(false){break undef;}",
            "FE-STATIC-DIAG-UNDEFINED-LABEL-0022",
        ),
        (
            "block.js",
            "console.log(123); a:{while(false){continue a;}}",
            "FE-STATIC-DIAG-CONTINUE-TARGET-0023",
        ),
        (
            "duplicate.js",
            "console.log(123); a:{a:{break a;}}",
            "FE-STATIC-DIAG-DUP-LABEL-0021",
        ),
        (
            "load.js",
            "console.log(123); require(name);",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
        ("data.json", "{}", "JavaScript source file"),
    ] {
        let run = run_project_target_with_setup(&[(name, source)], name, |_, command| {
            command.arg("--script");
        });
        assert_ne!(run.exit_code, Some(0), "{name}");
        assert!(run.stdout.is_empty(), "{}", run.stdout);
        assert!(run.stderr.contains(expected), "{name}: {}", run.stderr);
        if expected.starts_with("FE-STATIC-DIAG-") {
            assert!(
                run.stderr.contains("parse: InvalidSyntax"),
                "{}",
                run.stderr
            );
        }
    }
    let chain =
        "let n=0; a:b:c:while(n<5){++n;if(n===2)continue a;if(n===4)break b;} console.log(n);";
    let run = run_project_target_with_setup(&[("jump.js", chain)], "jump.js", |_, command| {
        command.arg("--script");
    });
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "4\n");
    let run = run_project_target_with_setup(&[("empty.js", "")], "empty.js", |_, command| {
        command.arg("--script");
    });
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "");
}

#[test]
fn native_frozen_replay_keeps_entry_and_origin_on_success_and_exception() {
    use sha2::{Digest, Sha256};

    fn assert_frozen_entry_replay(
        statement: &str,
        output: &str,
        tail: &str,
        exit: i32,
        state: &str,
    ) {
        let project = profile_selection_workspace(Some("balanced"));
        let root = project.path().canonicalize().unwrap();
        let path = root.join("builtin.cjs");
        let dependency = root.join("value.cjs");
        let source = format!("{statement}{tail}\n");
        std::fs::write(&path, &source).unwrap();
        std::fs::write(&dependency, "module.exports = 6 * 7;\n").unwrap();
        let (run, report) = run_workspace_json(
            project.path(),
            &[
                "run",
                "builtin.cjs",
                "--runtime",
                "franken-engine",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ],
        );
        assert_eq!(run.exit_code, Some(exit), "{source}: {report}");
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], output);
        let mut capture: NativeReplayCapture =
            serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
        assert_eq!(
            report["receipt"]["native_replay_payload_sha256"],
            capture.payload_sha256
        );
        let payload: Value = serde_json::from_str(&capture.payload_json).unwrap();
        assert_eq!(payload["expected"]["terminal_state"], state);
        assert_eq!(payload["package"]["module_root"], root.to_str().unwrap());
        assert_eq!(payload["package"]["source_file"], path.to_str().unwrap());
        assert_eq!(payload["package"]["source"], source);
        let graph_hash = payload["module_sources"]["graph_input_hash"]
            .as_str()
            .unwrap();
        assert!(graph_hash.starts_with("sha256:"));
        if exit == 0 {
            assert_eq!(
                report["receipt"]["native_module_graph"]["graph_input_hash"],
                graph_hash
            );
        } else {
            assert_eq!(payload["expected"]["exception_value"], "after require");
        }

        std::fs::write(&path, "throw 'changed on disk';").unwrap();
        std::fs::write(&dependency, "module.exports = 0;").unwrap();
        let replay = reexecute(&capture).unwrap();
        assert!(replay.matched && replay.host_effects_match && replay.console_match);

        // A rehashed payload still has to identify the original module origin.
        let origin = format!(r#""module_root":{}"#, payload["package"]["module_root"]);
        assert!(capture.payload_json.contains(&origin));
        capture.payload_json = capture
            .payload_json
            .replacen(&origin, r#""module_root":null"#, 1);
        capture.payload_sha256 = hex::encode(Sha256::digest(&capture.payload_json));
        let error = reexecute(&capture).err().expect("reject an unbound origin");
        assert!(error.contains("original absolute module origin"), "{error}");
    }

    for (statement, output) in [
        (
            "const cluster = require('cluster'); console.log(cluster.isPrimary);",
            "true\n",
        ),
        ("console.log(require('./value.cjs'));", "42\n"),
    ] {
        for (tail, exit, state) in [
            ("", 0, "completed"),
            (" throw 'after require';", 1, "uncaught_exception"),
        ] {
            assert_frozen_entry_replay(statement, output, tail, exit, state);
        }
    }
}

#[test]
fn native_empty_file_modules_run_and_replay_the_exact_frozen_source() {
    use sha2::{Digest, Sha256};

    let project = profile_selection_workspace(Some("balanced"));
    for (name, source) in [
        ("empty.js", ""),
        ("empty.cjs", ""),
        ("empty.mjs", ""),
        ("empty.ts", ""),
        ("space.mts", " \t\r\n"),
        ("empty.cts", ""),
        ("space.mjs", " \r\n\t"),
        ("comment.cjs", "// blank"),
    ] {
        std::fs::write(project.path().join(name), source).unwrap();
        let (run, report) = run_workspace_json(
            project.path(),
            &[
                "run",
                name,
                "--runtime",
                "franken-engine",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ],
        );
        assert_eq!(run.exit_code, Some(0), "{name}: {report}");
        let mut capture: NativeReplayCapture =
            serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
        let payload: Value = serde_json::from_str(&capture.payload_json).unwrap();
        assert_eq!(payload["package"]["source"], source);
        assert_eq!(payload["host_effect_transcript"], serde_json::json!([]));
        assert!(payload["module_sources"].is_object());
        let replay = reexecute(&capture).unwrap();
        assert!(replay.matched && replay.host_effects_match && replay.console_match);
        let inspect = time_travel_inspect(&capture, &NativeTimeTravelRequest::default()).unwrap();
        assert!(inspect.state_snapshot_verified, "{name}");
        assert!(inspect.state_snapshot.is_some(), "{name}");
        if name == "empty.mjs" {
            // Preserve canonical field order and recompute the outer digest
            // so the semantic checks see each inconsistent payload.
            let original = capture.payload_json.clone();
            for (needle, replacement, expected) in [
                (
                    format!(r#""module_sources":{},"#, payload["module_sources"]),
                    "",
                    "without a frozen module",
                ),
                (
                    r#""source":"""#.into(),
                    r#""source":" ""#,
                    "prepared source or syntax differs",
                ),
                (
                    format!(r#""extension_id":{}"#, payload["package"]["extension_id"]),
                    r#""extension_id":"""#,
                    "extension identity must not be empty",
                ),
            ] {
                capture.payload_json = original.replacen(&needle, replacement, 1);
                assert_ne!(capture.payload_json, original);
                capture.payload_sha256 = hex::encode(Sha256::digest(&capture.payload_json));
                let failure = reexecute(&capture).err().expect("reject changed capture");
                assert!(failure.contains(expected), "{expected}: {failure}");
            }
        }
    }
}

#[test]
fn native_empty_file_modules_execute_as_entries_and_dependencies() {
    for name in ["empty.cjs", "empty.mjs", "empty.js"] {
        let run = run_project_target_with_setup(&[(name, "")], name, |_, _| {});
        assert_eq!(run.exit_code, Some(0), "{name}: {}", run.stderr);
        assert_eq!(run.stdout, "");
    }
    let run = run_project_target_with_setup(
        &[
            ("empty.mjs", ""),
            ("space.mjs", " \r\n\t"),
            (
                "app.mjs",
                "import './empty.mjs'; import './space.mjs'; console.log(42);",
            ),
        ],
        "app.mjs",
        |_, command| {
            command.arg("--frozen-modules");
        },
    );
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "42\n");
}

#[test]
fn native_empty_file_modules_preserve_typed_imports_and_commonjs_values() {
    let result = run_project_target_with_setup(
        &[
            ("types.mts", "import type { Foo } from './absent.ts';"),
            ("empty.mts", ""),
            (
                "main.mts",
                "import './empty.mts'; import './types.mts'; console.log(42);",
            ),
        ],
        "main.mts",
        |_, command| {
            command.arg("--frozen-modules");
        },
    );
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert_eq!(result.stdout, "42\n");

    let commonjs = run_project_target_with_setup(
        &[(
            "entry.cts",
            "export type Name = string;\nmodule.exports = 'export{};'; console.log(module.exports);",
        )],
        "entry.cts",
        |_, command| {
            command.arg("--frozen-modules");
        },
    );
    assert_eq!(commonjs.exit_code, Some(0), "{}", commonjs.stderr);
    assert_eq!(commonjs.stdout, "export{};\n");
    for source in ["\u{85}", "type Broken = ;", "import './absent.ts';"] {
        let failed =
            run_project_target_with_setup(&[("bad.ts", source)], "bad.ts", |_, command| {
                command.arg("--frozen-modules");
            });
        assert_ne!(failed.exit_code, Some(0), "{source:?}");
        assert!(failed.stdout.is_empty(), "{}", failed.stdout);
    }
}

#[test]
fn failed_run_reports_guest_exception_identity_separately_from_console_and_message() {
    let args = ["--script", "--frozen-modules", "--json"];
    for (source, expected) in [
        (
            "console.error('ReferenceError'); const e = new TypeError('RangeError'); \
             e.name = 'SyntaxError'; throw e;",
            serde_json::json!({"origin": "intrinsic", "name": "TypeError"}),
        ),
        (
            "function InvalidInvoice() {} throw new InvalidInvoice();",
            serde_json::json!({"origin": "public_constructor", "name": "InvalidInvoice"}),
        ),
        (
            "let amount = amount;",
            serde_json::json!({"origin": "intrinsic", "name": "ReferenceError"}),
        ),
        ("throw '[object InvalidInvoice]';", Value::Null),
        ("throw { name: 'TypeError', message: 'bad' };", Value::Null),
        ("let missing = ;", Value::Null),
    ] {
        let (_dir, outcome) = run_app(source, &args);
        assert_eq!(outcome.exit_code, Some(1), "{source}: {}", outcome.stderr);
        let evidence: Value = serde_json::from_str(&outcome.stdout).expect("native failure JSON");
        assert_eq!(evidence["success"], false, "{source}");
        let dispatch = &evidence["dispatch"];
        assert_eq!(dispatch["runtime"], "franken_engine");
        assert_eq!(
            dispatch["invocation_settings"]["guest_exception"], expected,
            "{source}: {}",
            evidence["error"]
        );
        if !expected.is_null() {
            assert!(dispatch["host_effect_ledger"]["signature"].is_object());
            assert!(evidence.get("refusal_stage").is_none());
        }
        if source.starts_with("console.error") {
            assert_eq!(evidence["captured_output"]["stderr"], "ReferenceError\n");
        }
    }
}

#[test]
fn native_passive_eval_metadata_cannot_open_an_execution_or_loading_path() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("app.js", source)], "app.js", |_, command| {
            command.arg("--script");
        })
    };
    let probe = run(
        "console.log(typeof (eval), eval === eval, null !== eval, void eval);
         console.log(eval.name, eval['length'], eval.prototype);",
    );
    assert_eq!(probe.exit_code, Some(0), "{}", probe.stderr);
    assert_eq!(
        probe.stdout,
        "function true true undefined\neval 1 undefined\n"
    );

    for (source, expected) in [
        (
            "if (typeof eval === 'function') eval('42');",
            "DYNAMIC_CODE_OR_LOADER",
        ),
        (
            "eval === null || (0, eval)('42');",
            "DYNAMIC_CODE_OR_LOADER",
        ),
        ("const copy = eval; void copy;", "DYNAMIC_CODE_OR_LOADER"),
        (
            "console.log(eval.name); require(target);",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
    ] {
        let refusal = run(source);
        assert_ne!(refusal.exit_code, Some(0), "{source}");
        assert!(refusal.stdout.is_empty(), "{source}: {}", refusal.stdout);
        assert!(
            refusal.stderr.contains(expected),
            "{source}: {}",
            refusal.stderr
        );
    }
}

#[test]
fn native_passive_function_observations_keep_dynamic_calls_and_loads_guarded() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("app.js", source)], "app.js", |_, command| {
            command.arg("--script");
        })
    };
    let observed = run("const check = { same(a, b) { console.log(a === b); } };
         check.same(Object.getPrototypeOf(Iterator.concat), Function.prototype);
         console.log(Function.name, Function['length'], Function.prototype.isPrototypeOf(Number));
         const ref = Object.getPrototypeOf(function() {});
         ref.isPrototypeOf = () => 23;
         console.log(Function.prototype.isPrototypeOf({}));");
    assert_eq!(observed.exit_code, Some(0), "{}", observed.stderr);
    assert_eq!(observed.stdout, "true\nFunction 1 true\n23\n");

    for (source, expected) in [
        (
            "console.log(Function.name); Function('return 42')();",
            "DYNAMIC_CODE_OR_LOADER",
        ),
        (
            "identity(Function.prototype).constructor('return 42')();",
            "DYNAMIC_CODE_OR_LOADER",
        ),
        (
            "compare(Function.prototype, require(target));",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
    ] {
        let refusal = run(source);
        assert_ne!(refusal.exit_code, Some(0), "{source}");
        assert!(refusal.stdout.is_empty(), "{source}: {}", refusal.stdout);
        assert!(
            refusal.stderr.contains(expected),
            "{source}: {}",
            refusal.stderr
        );
    }

    // A user callback still needs runtime authority to invoke a constructor,
    // even if the constructor is reached indirectly via a prototype argument.
    let indirect = run(
        "function invoke(p) { console.log(p.constructor('return 42')()); }
         invoke(Function.prototype);",
    );
    assert_ne!(indirect.exit_code, Some(0), "{}", indirect.stderr);
    assert!(indirect.stdout.is_empty(), "{}", indirect.stdout);
}

#[test]
fn native_script_replays_tagged_escape_spelling_and_generator_field_boundaries() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("batch.js"),
        r#"function inspect(parts) {
  console.log(parts[0] === undefined, parts.raw[0]);
}
inspect`\xg`;
class Batch {
  get
  *rows() { yield 42; }
}
const batch = new Batch();
console.log(Object.hasOwn(batch, "get"), batch.rows().next().value);"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "batch.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "true \\xg\ntrue 42\n"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);
}

#[test]
fn native_script_yield_names_and_comment_boundaries_replay_without_loader_aliases() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("prices.js"),
        r#"var rate = yield => yield + 1;
var row = {price(yield) { return rate(yield); }};
function* prices() { yield row.price(41); }
var count = 0;
count++ /* two statements
*/ count++;
console.log(prices().next().value, count);"#,
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &["run", "prices.js", "--script", "--capture-replay", "--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "42 2\n");
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);

    for (source, expected) in [
        ("'use strict'; var f=yield=>1;", "ERR_MODULE_ENGINE_PARSE"),
        ("function* f(){ yield = 1; }", "ERR_MODULE_ENGINE_PARSE"),
        (
            "var f=yield=>0; if(false)require(name);",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
        (
            "var f=yield=>0; if(false)eval('0');",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
        (
            "var f=yield=>0; if(false)Function('return 0')();",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
        (
            "var f=yield=>0; if(false)import(name);",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
    ] {
        let result =
            run_project_target_with_setup(&[("target.js", source)], "target.js", |_, command| {
                command.arg("--script");
            });
        assert_ne!(result.exit_code, Some(0), "{source}");
        assert!(result.stdout.is_empty(), "{}", result.stdout);
        assert!(
            result.stderr.contains(expected),
            "{source}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains("JAVASCRIPT_PARSE_ERROR"),
            "{}",
            result.stderr
        );
    }
}

#[test]
fn native_grouped_references_preserve_defaults_rest_and_early_errors() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("target.js", source)], "target.js", |_, command| {
            command.arg("--script");
        })
    };
    let result = run(r#"var x = 0, o = {};
[(x) = 1] = [];
({v: (o.v) = 2} = {});
[...(o.tail)] = [3, 4];
({... (o.rest)} = {v: 5});
console.log(x, o.v, o.tail.join('-'), o.rest.v);"#);
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert_eq!(result.stdout, "1 2 3-4 5\n");
    for source in [
        "((x = true)) = 1;",
        "[(x = 1)] = [];",
        "({a: (x = 1)} = {});",
        "[x] += 1;",
    ] {
        let error = run(&format!("console.log(123); {source}"));
        assert_ne!(error.exit_code, Some(0), "{source}");
        assert!(error.stdout.is_empty(), "{}", error.stdout);
        assert!(
            error.stderr.contains("ERR_MODULE_ENGINE_PARSE"),
            "{}",
            error.stderr
        );
    }
}

#[test]
fn native_for_await_and_local_shadowing_do_not_redeclare_module_imports() {
    let source = r#"import {value, done} from "./data.mjs";
export {};
export {} from "./data.mjs";
const read = () => { const value = 1; return value; };
let sum = 0;
for await (const item of [value, done]) sum += item;
console.log(sum, read(), value);"#;
    let dep = r#"console.log("linked");
export const value = 42;
export const done = 7;"#;
    let execute = |entry| {
        run_project_target_with_setup(
            &[("collect.mjs", entry), ("data.mjs", dep)],
            "collect.mjs",
            |_, cmd| {
                cmd.arg("--frozen-modules");
            },
        )
    };
    let valid = execute(source);
    assert_eq!(valid.exit_code, Some(0), "{}", valid.stderr);
    assert_eq!(valid.stdout, "linked\n49 1 42\n");
    for invalid in [
        "import {value} from './data.mjs'; const value = 1;",
        "var value; import {value} from './data.mjs';",
        "import {value} from './data.mjs'; export {value}; export {}; export {value};",
    ] {
        let rejected = execute(invalid);
        assert_ne!(rejected.exit_code, Some(0), "{invalid}");
        assert!(rejected.stdout.is_empty(), "{invalid}");
        assert!(
            rejected.stderr.contains("parse: InvalidSyntax"),
            "{}",
            rejected.stderr
        );
    }
}

#[test]
fn native_cycle_exposes_names_before_readable_values() {
    let source = r#"import * as view from './cycle.mjs'
console.log('count' in view, Object.getOwnPropertyNames(view).join(','))
try {
  console.log(view.count)
} catch (error) {
  console.log(error.name)
}
export let count
console.log(Object.hasOwn(view, 'count'), view.count)
count = 42
console.log(view.count)"#;
    let result = run_project_target_with_setup(&[("cycle.mjs", source)], "cycle.mjs", |_, cmd| {
        cmd.arg("--frozen-modules");
    });
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert_eq!(
        result.stdout,
        "true count\nReferenceError\ntrue undefined\n42\n"
    );
    let error = run_project_target_with_setup(
        &[("cycle.mjs", "let total = total + 1;")],
        "cycle.mjs",
        |_, cmd| {
            cmd.arg("--frozen-modules");
        },
    );
    assert_ne!(error.exit_code, Some(0));
    assert!(error.stdout.is_empty());
    assert!(
        error.stderr.contains("ReferenceError") && error.stderr.contains("'total'"),
        "{}",
        error.stderr
    );
    assert!(!error.stderr.contains("runtime-lexical"));
}

#[test]
fn native_import_names_replay_public_aliases_and_check_local_bindings() {
    let project = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        project.path().join("names.mjs"),
        "const result = 42\nexport { result as if, result as eval }",
    )
    .unwrap();
    std::fs::write(
        project.path().join("select.mjs"),
        "import { if as answer, eval as count } from \"./names.mjs\"\nconsole.log(answer + count)",
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        project.path(),
        &[
            "run",
            "select.mjs",
            "--frozen-modules",
            "--capture-replay",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report}");
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "84\n");
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);

    let source = r#"var a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8;
export {a as if,b as import,c as export,d as await,e as arguments,f as eval,g as default,h as as};
import {if as a1,import as b1,export as c1,await as d1,arguments as e1,eval as f1,default as g1,as as as} from './self.mjs';
console.log(a1,b1,c1,d1,e1,f1,g1,as);"#;
    let cyclic =
        run_project_target_with_setup(&[("self.mjs", source)], "self.mjs", |_, command| {
            command.arg("--frozen-modules");
        });
    assert_eq!(cyclic.exit_code, Some(0), "{}", cyclic.stderr);
    assert_eq!(cyclic.stdout, "1 2 3 4 5 6 7 8\n");

    std::fs::write(
        project.path().join("relay.mjs"),
        "export { if, eval as amount } from './names.mjs'",
    )
    .unwrap();
    std::fs::write(
        project.path().join("read.mjs"),
        "import { if as choice, amount } from './relay.mjs'\nconsole.log(choice, amount)",
    )
    .unwrap();
    let (forwarded, report) = run_workspace_json(
        project.path(),
        &["run", "read.mjs", "--frozen-modules", "--json"],
    );
    assert_eq!(forwarded.exit_code, Some(0), "{report}");
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "42 42\n");

    for (names, tail) in [
        ("if as a, import as a", ""),
        ("if as eval", ""),
        ("if as arguments", ""),
        ("if as name, default as name", ""),
        ("if as require", "require(missing);"),
        ("if as Function", "Function(code);"),
        ("if as choice", "eval(code);"),
        ("if as choice", "import(missing);"),
        ("if as choice", "let broken=;"),
    ] {
        let body =
            format!("console.log('body entered'); import {{ {names} }} from './names.mjs'; {tail}");
        let rejected = run_project_target_with_setup(
            &[
                (
                    "names.mjs",
                    "const v=42; export {v as if,v as import,v as default,v as eval};",
                ),
                ("consumer.mjs", &body),
            ],
            "consumer.mjs",
            |_, command| {
                command.arg("--frozen-modules");
            },
        );
        assert_ne!(rejected.exit_code, Some(0), "{body}");
        assert!(rejected.stdout.is_empty(), "{body}: {}", rejected.stdout);
    }
}

#[test]
fn native_export_names_are_distinct_from_local_bindings_and_calls() {
    let imported = run_project_target_with_setup(
        &[
            (
                "names.mjs",
                "const result = 42\nexport { result as if, result as eval }",
            ),
            (
                "consume.mjs",
                "import * as names from './names.mjs'\nconsole.log(names.if, names.eval)",
            ),
        ],
        "consume.mjs",
        |_, command| {
            command.arg("--frozen-modules");
        },
    );
    assert_eq!(imported.exit_code, Some(0), "{}", imported.stderr);
    assert_eq!(imported.stdout, "42 42\n");
    let run = |source: &str| {
        run_project_target_with_setup(&[("app.mjs", source)], "app.mjs", |_, command| {
            command.arg("--frozen-modules");
        })
    };
    for source in [
        "const x=42; export {x as if, x as import, x as export, x as eval, x as arguments}; console.log(x);",
        "var count=41; export default function* () {} if(true){count++;} console.log(count);",
        "export default function() {} console.log(42);",
        "export default class {} if(true){console.log(42);}",
    ] {
        let result = run(source);
        assert_eq!(result.exit_code, Some(0), "{source}: {}", result.stderr);
        assert_eq!(result.stdout, "42\n");
    }
    for source in [
        "const x=42; export {x as eval}; eval(code);",
        "export default function* () {yield import(name);} if(true){}",
        "const x = require(name); export {x as if};",
    ] {
        let failure = run(&format!("console.log('body entered'); {source}"));
        assert_ne!(failure.exit_code, Some(0), "{source}");
        assert!(failure.stdout.is_empty(), "{source}: {}", failure.stdout);
        assert!(
            failure.stderr.contains("ERR_MODULE_REGISTRY_INCOMPLETE"),
            "{}",
            failure.stderr
        );
    }
}

#[test]
fn native_passive_import_meta_keeps_the_frozen_module_goal() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("app.mjs", source)], "app.mjs", |_, command| {
            command.arg("--frozen-modules");
        })
    };
    let probe =
        run("import.meta; (import.meta); console.log(typeof (import.meta), void import.meta);");
    assert_eq!(probe.exit_code, Some(0), "{}", probe.stderr);
    assert_eq!(probe.stdout, "object undefined\n");

    let alias = run("function keep(x){return x;} void keep(import.meta);");
    assert_ne!(alias.exit_code, Some(0));
    assert!(alias.stderr.contains("UNPROVED_IMPORT_META_ACCESS"));
}

#[test]
fn native_module_entry_early_error_and_missing_import_never_run_the_body() {
    for (statement, expected) in [
        (
            "import { x, y as x } from './missing.js';",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        (
            "class C { static *m() { import v from './missing.js'; } }",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        (
            "({ get m(){ export { v } from './missing.js'; } });",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        (
            "const f = () => { import v from './missing.js'; };",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        (
            "(function() { import v from './missing.js'; });",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        ("import './missing.js';", "ERR_MODULE_REGISTRY_INCOMPLETE"),
        (
            "import './missing.js'; export {Number};",
            "ERR_MODULE_ENGINE_PARSE",
        ),
        (
            "import './missing.js'; export {Number}; const Number = 1;",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
        (
            "export {Number as cost} from './missing.js';",
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        ),
    ] {
        let source = format!("console.log('body entered'); {statement}");
        let outcome =
            run_project_target_with_setup(&[("app.mjs", &source)], "app.mjs", |_, command| {
                command.arg("--frozen-modules");
            });
        assert_ne!(outcome.exit_code, Some(0));
        assert!(outcome.stdout.is_empty(), "{}", outcome.stdout);
        assert!(outcome.stderr.contains(expected), "{}", outcome.stderr);
    }
}

#[test]
fn native_module_local_exports_require_a_binding_before_the_body_can_run() {
    let run = |source: &str| {
        run_project_target_with_setup(&[("rate.mjs", source)], "rate.mjs", |_, command| {
            command.arg("--frozen-modules");
        })
    };
    for source in [
        "console.log('body'); export {Number};",
        "console.log('body'); {let rate=1;} export {rate as cost};",
    ] {
        let output = run(source);
        assert_ne!(output.exit_code, Some(0), "{source}");
        assert!(output.stdout.is_empty(), "{}", output.stdout);
        assert!(
            output
                .stderr
                .contains("FE-STATIC-DIAG-UNDECLARED-EXPORT-0024"),
            "{}",
            output.stderr
        );
    }
    let output = run(
        "export {rate as cost, tax}; const rate=40; if(true){var tax=2;} console.log(rate+tax);",
    );
    assert_eq!(output.exit_code, Some(0), "{}", output.stderr);
    assert_eq!(output.stdout, "42\n");
}

#[test]
fn native_data_scopes_preserve_lookup_order_and_module_boundaries() {
    let (_, outcome) = run_app(
        "var n = 1; var obj = {n: 40}; with (obj) { n += 2; } console.log(n, obj.n);",
        &["--json"],
    );
    assert_eq!(outcome.exit_code, Some(0), "{}", outcome.stderr);
    let report = last_json_document(&outcome.stdout);
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "1 42\n");
    assert_eq!(report["dispatch"]["host_effect_ledger"]["effect_count"], 0);
    assert_eq!(report["receipt"]["exit_code"], 0);

    let (_, refusal) = run_app(
        "const name = 'fs'; with ({name:'path'}) { require(name); }",
        &["--console-only"],
    );
    assert_ne!(refusal.exit_code, Some(0));
    assert!(refusal.stderr.contains("ERR_MODULE_REGISTRY_INCOMPLETE"));
    assert!(refusal.stderr.contains("UNSUPPORTED_JAVASCRIPT_SURFACE"));
}

#[cfg(target_os = "linux")]
#[test]
fn native_factory_reuse_keeps_guest_data_and_effects_fresh() {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = profile_selection_workspace(Some("balanced"));
    let state = tempfile::tempdir().expect("private state home");
    let cache_dir = "franken-node/runtime-evidence/native-ir3-v3";
    let cache = state.path().join(cache_dir);
    let untrusted = workspace.path().join("guest-cache");
    let data = workspace.path().join("data.txt");
    std::fs::write(
        workspace.path().join("read.cjs"),
        "const fs = require('fs'); console.log(fs.readFileSync('data.txt', 'utf8'));",
    )
    .unwrap();
    let run = |home: &std::path::Path, value: &str, enabled: &str, capture: bool| {
        std::fs::write(&data, value).unwrap();
        let mut command = Command::new(franken_node_bin());
        command
            .current_dir(workspace.path())
            .env("XDG_STATE_HOME", home)
            .env("FRANKEN_NATIVE_CACHE", enabled)
            .env("FRANKEN_NATIVE_CACHE_DIR", &untrusted)
            .args(["run", "read.cjs", "--runtime", "franken-engine", "--json"]);
        if capture {
            command.arg("--capture-replay");
        }
        let output = command.output().expect("run actual native worker");
        assert!(
            output.status.success(),
            "native read failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = last_json_document(&String::from_utf8_lossy(&output.stdout));
        assert_eq!(report["success"], true);
        assert_eq!(report["receipt"]["exit_code"], 0);
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            format!("{value}\n")
        );
        let ledger = &report["dispatch"]["host_effect_ledger"];
        assert_eq!(ledger["effect_count"], 1);
        let read = &ledger["entries"][0]["receipt"];
        assert_eq!(read["args_hash"], expected_read_commitment(b"data.txt"));
        let observed = expected_read_commitment(value.as_bytes());
        for field in ["pre_state_hash", "result_hash", "post_state_hash"] {
            assert_eq!(read[field], observed, "{field} for {value}");
        }
        assert_eq!(
            ledger["entries"][0]["receipt"]["policy_outcome"]["outcome"],
            "allowed"
        );
        assert!(
            !untrusted.exists(),
            "guest directory must never become a code cache"
        );
        if capture {
            let captured: NativeReplayCapture =
                serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
            std::fs::write(&data, "after capture").unwrap();
            let result = reexecute(&captured).expect("replay live filesystem transcript");
            assert!(result.matched && result.host_effects_match && result.console_match);
            assert_eq!(std::fs::read_to_string(&data).unwrap(), "after capture");
        }
        report["receipt"]["receipt_id"].as_str().unwrap().to_owned()
    };
    let entries = || {
        if !cache.try_exists().unwrap() {
            return Vec::new();
        }
        std::fs::read_dir(&cache)
            .expect("inspect private factory directory")
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "frkncir3"))
            .collect::<Vec<_>>()
    };
    run(state.path(), "disabled", "off", false);
    run(state.path(), "replayed", "1", true);
    assert!(
        entries().is_empty(),
        "disabled and replay paths must stay cold"
    );
    let first = run(state.path(), "first", "1", false);
    assert_eq!(
        std::fs::metadata(&cache).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let files = entries();
    assert!(!files.is_empty(), "expected a compiled native fs factory");
    let mut before = Vec::new();
    for path in &files {
        let frame = std::fs::read(path).unwrap();
        assert_eq!(&frame[..12], b"FRKNCIR3\x03\0\0\0");
        assert_eq!(
            path.file_stem().unwrap(),
            hex::encode(&frame[12..44]).as_str()
        );
        assert_eq!(&frame[44..76], &Sha256::digest(&frame[84..])[..]);
        let length = u64::from_le_bytes(frame[76..84].try_into().unwrap());
        assert_eq!(length, (frame.len() - 84) as u64);
        let packed = u32::from_le_bytes(frame[84..88].try_into().unwrap()) as usize;
        let metadata: Value = serde_json::from_slice(&frame[88 + packed..]).unwrap();
        let ir3_hash: [u8; 32] = serde_json::from_value(metadata["ir3_hash"].clone())
            .expect("cached plan has a SHA-256 digest from the IR3 pass");
        assert_ne!(ir3_hash.as_slice(), &frame[44..76]);
        let count = metadata["instruction_count"].as_u64().unwrap();
        assert!(count > 0 && count <= packed as u64);
        assert!(metadata["uncommon"].is_array());
        for table in ["instructions", "constant_pool", "function_table"] {
            assert!(metadata["module"][table].as_array().unwrap().is_empty());
        }
        assert!(metadata["retained_bytes"].as_u64().unwrap() > 0);
        before.push(Sha256::digest(&frame));
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let second = run(state.path(), "second", "1", false);
    assert_ne!(first, second, "each read needs independent evidence");
    assert_eq!(entries().len(), files.len());
    // A cold lowering in a different state home must reproduce the code
    // and its digest, while the actual read and request IDs are fresh.
    let other = tempfile::tempdir().unwrap();
    let third = run(other.path(), "third", "1", false);
    assert!(third != first && third != second);
    for (path, expected) in files.iter().zip(&before) {
        assert_eq!(&Sha256::digest(std::fs::read(path).unwrap()), expected);
        let fresh = other.path().join(cache_dir).join(path.file_name().unwrap());
        assert_eq!(&Sha256::digest(std::fs::read(fresh).unwrap()), expected);
    }
    std::fs::write(
        workspace.path().join("write.cjs"),
        "const fs = require('fs'); fs.writeFileSync('denied.txt', 'unexpected');",
    )
    .unwrap();
    let denied = Command::new(franken_node_bin())
        .current_dir(workspace.path())
        .env("XDG_STATE_HOME", state.path())
        .env("FRANKEN_NATIVE_CACHE", "1")
        .args(["run", "write.cjs", "--runtime", "franken-engine", "--json"])
        .output()
        .expect("exercise cached fs without write authority");
    let report = last_json_document(&String::from_utf8_lossy(&denied.stdout));
    assert!(!denied.status.success());
    assert_eq!(report["success"], false);
    assert!(report["error"].as_str().unwrap().contains("fs:write"));
    assert!(!workspace.path().join("denied.txt").try_exists().unwrap());

    for path in &files {
        let mut frame = std::fs::read(path).unwrap();
        frame[44] ^= 1;
        std::fs::write(path, frame).unwrap();
    }
    run(state.path(), "after-checksum-mismatch", "1", false);
    for path in &files {
        let mut frame = std::fs::read(path).unwrap();
        frame[84..88].copy_from_slice(&u32::MAX.to_le_bytes());
        let digest = Sha256::digest(&frame[84..]);
        frame[44..76].copy_from_slice(&digest);
        std::fs::write(path, frame).unwrap();
    }
    run(state.path(), "after-invalid-packed-length", "1", false);
    for path in files {
        std::fs::write(path, b"truncated native program").unwrap();
    }
    run(state.path(), "after-corruption", "1", false);
}

#[test]
fn native_environment_tests_do_not_give_the_guest_an_environment_object() {
    let (_, run) = run_app(
        "let i=0; while(process.env && i<3) ++i; console.log(i, !process.env ? 1 : 0);",
        &["--json"],
    );
    assert_eq!(run.exit_code, Some(0), "{}", run.stderr);
    let report = last_json_document(&run.stdout);
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "3 0\n");
    assert_eq!(report["dispatch"]["host_effect_ledger"]["effect_count"], 0);

    for (source, message) in [
        (
            "if(process.env && process.env.MODE){}",
            "capability denied: env_read",
        ),
        (
            "if(process.env){} const env=process.env;",
            "ambient authority violation",
        ),
        (
            "const result=process.env ? process.env : null;",
            "ambient authority violation",
        ),
    ] {
        let (_, refusal) = run_app(source, &["--console-only"]);
        assert_ne!(refusal.exit_code, Some(0), "{source}");
        assert!(refusal.stdout.is_empty(), "{}", refusal.stdout);
        assert!(refusal.stderr.contains(message), "{}", refusal.stderr);
    }
}

#[test]
fn named_process_environment_allowlist_is_exact_and_replayable() {
    const ALLOWED_NAME: &str = "FRANKEN_NODE_E2E_ALLOWED_ENV";
    const ALLOWED_VALUE: &str = "captured-compat-value";
    const UNLISTED_NAME: &str = "FRANKEN_NODE_E2E_UNLISTED_ENV";
    const UNLISTED_VALUE: &str = "must-not-enter-guest-snapshot";

    let dir = profile_selection_workspace(Some("balanced"));
    std::fs::write(
        dir.path().join("app.js"),
        "void process.env.FRANKEN_NODE_E2E_ALLOWED_ENV;\n\
         void process.env.FRANKEN_NODE_E2E_UNLISTED_ENV;\n\
         void process.env.FRANKEN_NATIVE_CACHE;\n\
         void process.env.FRANKEN_NATIVE_CACHE_DIR;\n\
         if (typeof process === 'object' && process.env) void process.env.FRANKEN_NODE_E2E_ALLOWED_ENV;\n\
         if (false && process.env && process.env.FRANKEN_NODE_E2E_SKIPPED) throw 1;\n\
         console.log('environment-snapshot-complete');\n",
    )
    .expect("write environment fixture");

    let config_path = dir.path().join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&std::fs::read_to_string(&config_path).expect("read initialized config"))
            .expect("parse initialized config");
    config
        .runtime
        .environment_allowlist
        .insert(ALLOWED_NAME.to_string());
    config.runtime.environment_allowlist.extend([
        "FRANKEN_NATIVE_CACHE".to_owned(),
        "FRANKEN_NATIVE_CACHE_DIR".to_owned(),
    ]);
    std::fs::write(
        &config_path,
        config.to_toml().expect("serialize environment policy"),
    )
    .expect("write environment policy");

    let output = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--capture-replay",
            "--json",
        ])
        .env(ALLOWED_NAME, ALLOWED_VALUE)
        .env(UNLISTED_NAME, UNLISTED_VALUE)
        .env("FRANKEN_NATIVE_CACHE", "operator-control")
        .env("FRANKEN_NATIVE_CACHE_DIR", "operator-supplied-path")
        .env(
            "FRANKEN_NODE_INTERNAL_GUEST_NATIVE_CACHE_DIR",
            "forged-value",
        )
        .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
        .current_dir(dir.path())
        .output()
        .expect("run allowlisted environment fixture");
    let outcome = RunOutcome {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    assert_eq!(outcome.exit_code, Some(0), "{}", outcome.stderr);

    let report = last_json_document(&outcome.stdout);
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "environment-snapshot-complete\n"
    );
    let payload_json = report["dispatch"]["native_replay"]["payload_json"]
        .as_str()
        .expect("native replay payload");
    let payload: Value = serde_json::from_str(payload_json).expect("typed replay payload JSON");
    assert!(
        payload["package"]["capabilities"]
            .as_array()
            .is_some_and(|capabilities| capabilities.iter().any(|value| value == "env_read")),
        "explicit environment policy must add exactly the engine EnvRead authority"
    );
    let transcript = serde_json::to_string(&payload["host_effect_transcript"])
        .expect("serialize captured host transcript");
    assert!(transcript.contains(ALLOWED_NAME), "{transcript}");
    assert!(transcript.contains(ALLOWED_VALUE), "{transcript}");
    assert!(transcript.contains(UNLISTED_NAME), "{transcript}");
    assert!(transcript.contains("operator-control"), "{transcript}");
    assert!(
        transcript.contains("operator-supplied-path"),
        "{transcript}"
    );
    assert!(!transcript.contains("forged-value"), "{transcript}");
    assert!(
        !transcript.contains("FRANKEN_NODE_E2E_SKIPPED"),
        "{transcript}"
    );
    assert_eq!(report["dispatch"]["host_effect_ledger"]["effect_count"], 5);
    assert!(
        !transcript.contains(UNLISTED_VALUE),
        "unlisted host values must never enter guest/replay inputs: {transcript}"
    );
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    let replay = reexecute(&capture).unwrap();
    assert!(replay.matched && replay.host_effects_match && replay.console_match);

    // Both programs use the same allowlisted name twice. Only the second
    // program makes the occurrence of a host call reveal the first result.
    for (name, source, expected_reads) in [
        (
            "independent.cjs",
            "void process.env.FRANKEN_NODE_E2E_ALLOWED_ENV;\n\
             void process.env.FRANKEN_NODE_E2E_ALLOWED_ENV;",
            2,
        ),
        (
            "conditional.cjs",
            "if (process.env.FRANKEN_NODE_E2E_ALLOWED_ENV)\n\
                 void process.env.FRANKEN_NODE_E2E_ALLOWED_ENV;",
            1,
        ),
    ] {
        std::fs::write(dir.path().join(name), source).unwrap();
        let output = Command::new(franken_node_bin())
            .args([
                "run",
                name,
                "--policy",
                "balanced",
                "--runtime",
                "franken-engine",
                "--frozen-modules",
                "--capture-replay",
                "--json",
            ])
            .env(ALLOWED_NAME, ALLOWED_VALUE)
            .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
            .current_dir(dir.path())
            .output()
            .unwrap();
        let report = last_json_document(&String::from_utf8_lossy(&output.stdout));
        assert_eq!(
            report["dispatch"]["host_effect_ledger"]["effect_count"], expected_reads,
            "{report}"
        );
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], "");
        if expected_reads == 1 {
            assert!(!output.status.success());
            assert!(
                report["error"]
                    .as_str()
                    .unwrap()
                    .contains("env:read:confidentiality"),
                "{report}"
            );
        } else {
            assert!(output.status.success(), "{report}");
        }
    }
}

#[test]
fn process_shape_opt_in_keeps_environment_aliases_and_computed_access_denied() {
    for source in [
        "console.log(process.env.PATH);\n",
        "const raw = process; console.log(raw.argv);\n",
        "console.log(process['argv']);\n",
    ] {
        let (_dir, outcome) = run_app_with_policy_and_env(
            source,
            "balanced",
            &["--capture-replay", "--console-only"],
            &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true")],
        );
        assert_ne!(
            outcome.exit_code,
            Some(0),
            "source={source}: {}",
            outcome.stdout
        );
        assert!(
            outcome.stderr.contains("ambient authority violation"),
            "source={source}: {}",
            outcome.stderr,
        );
    }
}

#[test]
fn replay_capture_retains_explicit_process_shape_inputs_under_strict_and_balanced() {
    for policy in ["strict", "balanced"] {
        let (_dir, outcome) = run_app_with_policy_and_env(
            "console.log(process.argv.slice(2).join('|'));\n\
             console.log(process.platform);\nconsole.log(process.pid);\n",
            policy,
            &[
                "--capture-replay",
                "--json",
                "--",
                "argument with spaces",
                "βeta",
            ],
            &[("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true")],
        );
        assert_eq!(outcome.exit_code, Some(0), "{policy}: {}", outcome.stderr);
        let report: Value = serde_json::from_str(&outcome.stdout).expect("captured run JSON");
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            "argument with spaces|βeta\nlinux\n1\n"
        );
        let capture = &report["dispatch"]["native_replay"];
        let payload: Value = serde_json::from_str(
            capture["payload_json"]
                .as_str()
                .expect("captured execution input"),
        )
        .expect("typed replay payload JSON");
        assert_eq!(payload["ambient_authority"], "trusted_process_shape");
        assert_eq!(payload["process_argv"][2], "argument with spaces");
        assert_eq!(payload["process_argv"][3], "βeta");
        assert_eq!(report["receipt"]["process_shape_read_allowed"], true);
        assert_eq!(
            report["receipt"]["native_replay_payload_sha256"],
            capture["payload_sha256"]
        );
    }
}

#[test]
fn failed_process_shape_run_keeps_actual_settings_and_signed_receipt_binding() {
    const APP: &str = "console.log(process.argv[2]);\n\
        const http = require('http');\n\
        http.get('http://169.254.169.254/latest/meta-data/', (res) => {});\n";
    let (dir, outcome) = run_app_with_policy_and_env(
        APP,
        "balanced",
        &["--json", "--", "argument-before-denial"],
        &[
            ("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true"),
            ("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS", "123456"),
            ("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES", "17"),
            ("FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES", "900007"),
            ("FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS", "100003"),
        ],
    );
    let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|error| {
        panic!(
            "failed invocation must emit JSON: {error}; stderr={}",
            outcome.stderr
        )
    });
    let (_path, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    assert_eq!(
        evidence["captured_output"]["stdout"],
        "argument-before-denial\n"
    );
    assert_eq!(evidence["host_effect_ledger"]["denied_count"], 1);
    assert!(evidence["dispatch"]["engine_decision"].is_null());
    let settings = &evidence["dispatch"]["invocation_settings"];
    assert_eq!(settings["process_shape_read_allowed"], true);
    assert_eq!(settings["parser_budget"]["max_source_bytes"], 900_007);
    assert_eq!(settings["parser_budget"]["max_token_count"], 100_003);
    assert!(settings["execution_limits"]["selected_lane"].is_null());
    for lane in ["deterministic", "throughput"] {
        assert_eq!(
            settings["execution_limits"][lane]["max_instructions"],
            123_456
        );
        assert_eq!(
            settings["execution_limits"][lane]["max_console_entries"],
            17
        );
    }
    for field in [
        "parser_budget",
        "execution_limits",
        "process_shape_read_allowed",
    ] {
        assert_eq!(receipt[field], settings[field], "receipt must bind {field}");
    }
    let record = authenticated_failed_run_record(dir.path(), &evidence, &receipt)
        .expect("the refused metadata request has an authenticated failed run record");
    let record_bytes = serde_json::to_vec(&record).expect("serialize signed run record");
    let key = receipt_verifying_key(dir.path());
    for field in [
        "process_shape_read_allowed",
        "parser_budget",
        "execution_limits",
    ] {
        let mut tampered = receipt.clone();
        match field {
            "process_shape_read_allowed" => tampered[field] = serde_json::json!(false),
            "parser_budget" => tampered[field]["max_token_count"] = serde_json::json!(100_004),
            _ => {
                tampered[field]["deterministic"]["max_instructions"] = serde_json::json!(123_457);
            }
        }
        assert!(
            frankenengine_node::tools::replay_bundle::parse_verified_run_ledger_record(
                &record_bytes,
                &tampered,
                &key,
            )
            .is_err(),
            "the signed failed run must reject a substituted {field}"
        );
    }
}

#[test]
fn entry_static_error_keeps_the_signed_empty_ledger_and_never_runs_the_guest() {
    use frankenengine_node::observability::evidence_ledger::{
        EvidenceEntry, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    use frankenengine_node::ops::engine_dispatcher::verify_parser_refusal_receipt;

    let (dir, outcome) = run_app(
        "console.log('unreachable'); continue;\n",
        &["--json", "--capture-replay"],
    );
    let evidence: Value = serde_json::from_str(&outcome.stdout).expect("static error JSON");
    let (_, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
    assert_eq!(evidence["refusal_stage"], "traced_entry_parse");
    assert_eq!(evidence["captured_output"]["stdout"], "");
    assert_eq!(evidence["captured_output"]["stderr"], "");
    assert!(evidence["dispatch"]["native_replay"].is_null());
    assert!(evidence["dispatch"]["engine_decision"].is_null());
    let record = authenticated_failed_run_record(dir.path(), &evidence, &receipt)
        .expect("static checking after trace allocation preserves the real ledger");
    assert_eq!(record["host_effect_ledger"]["effect_count"], 0);
    let rows = DurableEvidenceLedger::open_default(dir.path())
        .unwrap()
        .entries_json()
        .unwrap();
    assert_eq!(rows.len(), 1);
    let mut decision: EvidenceEntry = serde_json::from_str(&rows[0]).unwrap();
    let key = receipt_verifying_key(dir.path());
    verify_evidence_entry(&decision, &key).expect("signed static failure");
    assert_eq!(decision.payload["refusal_stage"], "traced_entry_parse");
    assert_eq!(
        decision.payload["verified_final_host_effect_ledger"],
        record["host_effect_ledger"]
    );
    assert!(verify_parser_refusal_receipt(&decision, &receipt, &key).is_err());
    decision.payload["refusal_stage"] = Value::from("frozen_module_parse");
    assert!(verify_evidence_entry(&decision, &key).is_err());
}

#[test]
fn parser_failure_records_invocation_settings_without_claiming_guest_execution() {
    use frankenengine_node::observability::evidence_ledger::EvidenceEntry;
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;
    use frankenengine_node::ops::engine_dispatcher::verify_parser_refusal_receipt;

    for arguments in [
        &["--json"][..],
        &["--json", "--frozen-modules"][..],
        &["--json", "--capture-replay"][..],
    ] {
        let state_home = tempfile::tempdir().expect("private parser-failure state");
        let (dir, outcome) = run_app_with_policy_and_env(
            "console.log('parser-refusal-must-not-print');\n",
            "balanced",
            arguments,
            &[
                ("XDG_STATE_HOME", state_home.path().to_str().unwrap()),
                ("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "true"),
                ("FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS", "1"),
            ],
        );
        let evidence: Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|error| {
            panic!(
                "parser failure must emit JSON: {error}; stderr={}",
                outcome.stderr
            )
        });
        let (_path, receipt) = persisted_failed_run_receipt(dir.path(), &outcome, &evidence);
        assert_eq!(evidence["captured_output"]["stdout"], "");
        assert!(evidence["dispatch"]["engine_decision"].is_null());
        assert!(evidence["dispatch"]["native_replay"].is_null());
        assert_eq!(
            evidence["dispatch"]["invocation_settings"]["parser_budget"]["max_token_count"],
            1
        );
        assert_eq!(receipt["parser_budget"]["max_token_count"], 1);
        assert_eq!(receipt["process_shape_read_allowed"], true);
        assert!(receipt["execution_limits"]["selected_lane"].is_null());
        assert_eq!(evidence["captured_output"]["stderr"], "");
        assert_eq!(evidence["refusal_stage"], "frozen_module_parse_limit");
        assert!(evidence["host_effect_ledger"].is_null());
        assert!(authenticated_failed_run_record(dir.path(), &evidence, &receipt).is_none());
        let rows = DurableEvidenceLedger::open_default(dir.path())
            .expect("open parser decision inventory")
            .entries_json()
            .expect("read parser decisions");
        assert_eq!(rows.len(), 1);
        let decision: EvidenceEntry = serde_json::from_str(&rows[0]).expect("parser refusal");
        let key = receipt_verifying_key(dir.path());
        let identity = verify_parser_refusal_receipt(&decision, &receipt, &key)
            .expect("the product authenticates the complete pre-execution refusal");
        assert_eq!(
            serde_json::to_value(identity).unwrap(),
            evidence["dispatch"]["runtime_evidence_identity_capture"]
        );
        assert_eq!(
            decision.payload["invocation_settings"],
            evidence["dispatch"]["invocation_settings"]
        );
        assert_eq!(decision.payload["refusal_stage"], evidence["refusal_stage"]);
        assert_eq!(decision.payload["guest_execution_started"], false);
        assert_eq!(decision.payload["replay_certified"], false);
        assert_eq!(decision.payload["run_receipt_snapshot"], receipt);
        assert!(
            frankenengine_node::tools::replay_bundle::parse_verified_run_ledger_record(
                rows[0].as_bytes(),
                &receipt,
                &key,
            )
            .is_err(),
            "a signed parser denial cannot be promoted to a finalized execution record"
        );
        let mut changed_limits = receipt.clone();
        changed_limits["parser_budget"]["max_token_count"] = serde_json::json!(2);
        assert!(
            verify_parser_refusal_receipt(&decision, &changed_limits, &key).is_err(),
            "signed failure evidence must reject substituted parser limits"
        );
        let mut substituted = receipt.clone();
        substituted["receipt_id"] = serde_json::json!(uuid::Uuid::nil());
        assert!(verify_parser_refusal_receipt(&decision, &substituted, &key).is_err());
        let mut edited = decision.clone();
        edited.payload["run_receipt_snapshot"] = changed_limits.clone();
        edited.payload["invocation_settings"]["parser_budget"]["max_token_count"] =
            serde_json::json!(2);
        assert!(verify_parser_refusal_receipt(&edited, &changed_limits, &key).is_err());
        for (field, value) in [
            ("guest_execution_started", serde_json::json!(true)),
            ("refusal_stage", serde_json::json!("entry_parse")),
            ("replay_certified", serde_json::json!(true)),
        ] {
            let mut edited = decision.clone();
            edited.payload[field] = value;
            assert!(verify_parser_refusal_receipt(&edited, &receipt, &key).is_err());
        }
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]).verifying_key();
        assert!(verify_parser_refusal_receipt(&decision, &receipt, &wrong_key).is_err());

        let coverage = Command::new(franken_node_bin())
            .current_dir(dir.path())
            .env("XDG_STATE_HOME", state_home.path())
            .args(["ops", "incident-coverage", "--min-coverage", "1", "--json"])
            .output()
            .expect("inspect protected admission and provider journal");
        assert!(!coverage.status.success());
        let report: Value = serde_json::from_slice(&coverage.stdout).unwrap();
        assert_eq!(report["source_errors"], serde_json::json!([]), "{report}");
        assert_eq!(report["authenticated_parser_refusals"], 1);
        assert_eq!(report["authenticated_receipts"], 0);
        assert_eq!(report["unresolved_native_sessions"], 1);
        assert_eq!(report["retained_population_complete"], false);
        assert_eq!(report["replayable"], 0);
        assert!(report["replay_coverage"].is_null());
    }
}

/// A program's whole console output reaches the operator. 1,500 lines used to
/// arrive as lines 500..1499 with exit 0: the engine kept a silent 1,000-entry
/// ring and dropped the oldest lines (fixed in franken_engine fb07b73f2).
#[test]
fn a_run_prints_every_console_line_not_only_the_last_thousand() {
    const MANY_LINES_APP: &str = "for (let i = 0; i < 1500; i++) { console.log(\"line \" + i); }\n";

    let (_dir, outcome) = run_app(MANY_LINES_APP, &["--console-only"]);
    assert_eq!(outcome.exit_code, Some(0), "stderr=\n{}", outcome.stderr);
    let expected: String = (0..1500).map(|i| format!("line {i}\n")).collect();
    assert!(
        outcome.stdout == expected,
        "stdout must be all 1,500 lines in order; got {} lines starting {:?}",
        outcome.stdout.lines().count(),
        outcome.stdout.lines().next()
    );
}

/// Console output past the engine's budget fails the run and names the limit.
/// It used to be truncated silently, or to take the session worker down as
/// "Engine crashed with panic" once the result frame overflowed.
#[test]
fn console_output_over_the_budget_fails_the_run_and_names_the_limit() {
    const HUGE_OUTPUT_APP: &str = "const line = \"x\".repeat(1048576);\n\
        for (let i = 0; i < 9; i++) { console.log(line); }\n";

    let (_dir, outcome) = run_app(HUGE_OUTPUT_APP, &["--console-only"]);
    assert_ne!(outcome.exit_code, Some(0), "stderr=\n{}", outcome.stderr);
    assert!(
        outcome.stderr.contains("console output budget exceeded"),
        "stderr=\n{}",
        outcome.stderr.chars().take(2000).collect::<String>()
    );
    assert!(
        !outcome.stderr.contains("panic"),
        "stderr=\n{}",
        outcome.stderr
    );
    // The eight lines printed before the budget ran out are delivered.
    assert_eq!(outcome.stdout.len(), 8 * (1_048_576 + 1));
}

/// bd-xzemw: an exception thrown in a timer callback ends the program like
/// Node's uncaught exception. It used to be dropped and the run exited 0.
#[test]
fn an_exception_thrown_in_a_timer_callback_fails_the_run_bd_xzemw() {
    const TIMER_THROW_APP: &str = "console.log(\"before\");\n\
        setTimeout(() => { throw new Error(\"timer boom\"); }, 1);\n\
        setTimeout(() => { console.log(\"after\"); }, 50);\n";

    let (_dir, outcome) = run_app(TIMER_THROW_APP, &["--console-only"]);
    assert_ne!(outcome.exit_code, Some(0), "stderr=\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "before\n", "stderr=\n{}", outcome.stderr);
    assert!(
        outcome.stderr.contains("timer boom"),
        "stderr=\n{}",
        outcome.stderr
    );
}

/// bd-xzemw: an unhandled Promise rejection ends the program like Node's
/// default `--unhandled-rejections=throw`; a handled one does not.
#[test]
fn an_unhandled_promise_rejection_fails_the_run_bd_xzemw() {
    const REJECTION_APP: &str = "console.log(\"before\");\n\
        Promise.reject(new Error(\"nobody caught me\"));\n\
        setTimeout(() => { console.log(\"after\"); }, 10);\n";

    let (_dir, outcome) = run_app(REJECTION_APP, &["--console-only"]);
    assert_ne!(outcome.exit_code, Some(0), "stderr=\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "before\n", "stderr=\n{}", outcome.stderr);
    assert!(
        outcome.stderr.contains("nobody caught me"),
        "stderr=\n{}",
        outcome.stderr
    );

    const HANDLED_APP: &str = "Promise.reject(new Error(\"x\")).catch((e) => { console.log(\"caught \" + e.message); });\n";
    let (_dir, handled) = run_app(HANDLED_APP, &["--console-only"]);
    assert_eq!(handled.exit_code, Some(0), "stderr=\n{}", handled.stderr);
    assert_eq!(handled.stdout, "caught x\n");
}

#[test]
fn verify_lockstep_json_fails_closed_when_project_path_missing() {
    let output = Command::new(franken_node_bin())
        .args(["verify", "lockstep", "--json"])
        .output()
        .expect("spawn verify lockstep --json missing project path");
    assert!(
        !output.status.success(),
        "verify lockstep --json should fail when the project path is omitted"
    );
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("verify lockstep --json missing path must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-lockstep-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.lockstep");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("project path"),
        "missing project path --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `verify lockstep` requires a project path"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

/// bd-zi9hj: the operator-facing `verify lockstep --runtimes bun,franken-node`
/// franken leg historically spawned a `franken-engine` binary that does not
/// exist anywhere (the engine repo ships no such [[bin]]), so the leg had
/// never executed — strace's own noise became the leg output and every check
/// diverged. The leg now runs THIS binary in console-only mode through the
/// in-process native engine. Positive control: identical guest behavior must
/// agree. Negative control: a genuinely divergent program must still block
/// release, proving the comparison is discriminating rather than vacuous.
#[test]
fn verify_lockstep_json_fails_closed_on_single_runtime() {
    let dir = tempfile::tempdir().expect("lockstep json workspace");
    std::fs::write(dir.path().join("app.js"), "console.log('lockstep');\n")
        .expect("write lockstep fixture");
    let over_limit = (0..33)
        .map(|index| format!("worker-{index}"))
        .collect::<Vec<_>>()
        .join(",");
    for (runtimes, expected) in [
        ("bun", "at least two distinct runtimes"),
        (
            "franken_engine,franken-node",
            "at least two distinct runtimes",
        ),
        (over_limit.as_str(), "at most 32 distinct runtimes"),
    ] {
        let output = Command::new(franken_node_bin())
            .args([
                "verify",
                "lockstep",
                "app.js",
                "--json",
                "--runtimes",
                runtimes,
            ])
            .current_dir(dir.path())
            .output()
            .expect("spawn verify lockstep");
        assert!(
            !output.status.success(),
            "unexpected success for {runtimes}"
        );
        let payload: Value = serde_json::from_slice(&output.stdout)
            .expect("verify lockstep --json early failure must be JSON");
        assert_eq!(
            payload["schema_version"],
            "franken-node/verify-lockstep-error-cli/v1"
        );
        assert_eq!(payload["command"], "verify.lockstep");
        assert_eq!(payload["ok"], false);
        assert!(
            payload["error"]
                .as_str()
                .unwrap_or_default()
                .contains(expected),
            "unexpected diagnostic for {runtimes}: {payload}"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Lockstep harness failed"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn verify_lockstep_native_file_and_package_preserve_guest_bytes_and_cwd() {
    use sha2::{Digest as _, Sha256};

    let parent = profile_selection_workspace(Some("balanced"));
    let project = parent.path().join("nested app");
    std::fs::create_dir(&project).unwrap();
    let manifest = r#"{"name":"math-demo","version":"1.0.0","main":"-main.cjs"}"#;
    let source = "console.log(require('./value.cjs')); console.error('observed');\n";
    std::fs::write(project.join("package.json"), manifest).unwrap();
    std::fs::write(project.join("-main.cjs"), source).unwrap();
    std::fs::write(project.join("value.cjs"), "module.exports = 6 * 7;\n").unwrap();
    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let mut expected = b"franken-node/lockstep-observation/v2\0".to_vec();
    expected.extend_from_slice(&3_u64.to_be_bytes());
    expected.extend_from_slice(b"42\n");
    expected.extend_from_slice(&9_u64.to_be_bytes());
    expected.extend_from_slice(b"observed\n");
    expected.extend_from_slice(&0_i32.to_be_bytes());
    let mut versions = serde_json::Map::new();
    for (name, mut command) in [
        ("node", Command::new("node")),
        ("bun", Command::new("bun")),
        ("franken-node", Command::new(franken_node_bin())),
    ] {
        let version = command.arg("--version").output().unwrap();
        assert!(version.status.success(), "{name}: {version:?}");
        versions.insert(
            name.into(),
            String::from_utf8(version.stdout).unwrap().trim().into(),
        );
    }

    for (cwd, operand, input) in [
        (project.as_path(), "./-main.cjs", source),
        (project.as_path(), ".", manifest),
        (parent.path(), "nested app/-main.cjs", source),
        (parent.path(), "nested app", manifest),
    ] {
        for triad in [false, true] {
            let mut args = vec!["verify", "lockstep", operand, "--json"];
            if triad {
                args.extend(["--runtimes", "node,bun,franken-node"]);
            }
            let (run, report) = run_workspace_json(cwd, &args);
            let dependency = std::fs::read(project.join("value.cjs")).unwrap();
            let event = serde_json::json!({
                "phase": "lockstep", "target": operand, "triad": triad, "versions": versions,
                "input_sha256": hex::encode(Sha256::digest(input)),
                "dependency_sha256": hex::encode(Sha256::digest(&dependency)),
                "exit": run.exit_code, "verdict": report["verdict"]
            });
            eprintln!("{event}");
            assert_eq!(run.exit_code, Some(0), "{args:?} {report} {}", run.stderr);
            assert_eq!(report["verdict"], "Pass");
            assert_eq!(
                report["runtimes"].as_object().unwrap().len(),
                if triad { 3 } else { 2 }
            );
            assert_eq!(report["runtimes"]["franken-node"]["is_reference"], false);
            assert_eq!(report["checks"].as_array().unwrap().len(), 1);
            let check = &report["checks"][0];
            assert_eq!(check["input"], serde_json::json!(input.as_bytes()));
            assert_eq!(
                check["outcome"]["Agree"]["canonical_output"],
                serde_json::json!(expected)
            );
            assert_eq!(
                std::fs::read(project.join("-main.cjs")).unwrap(),
                source.as_bytes()
            );
            assert_eq!(dependency, b"module.exports = 6 * 7;\n");
        }
    }

    // The harness must translate the operand, never relax the user-facing parser.
    let absolute = Command::new(franken_node_bin())
        .arg("run")
        .arg(project.join("-main.cjs"))
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(!absolute.status.success());
    assert!(String::from_utf8_lossy(&absolute.stderr).contains("Absolute paths not allowed"));

    // Invalid native configuration is an initialization failure, even though
    // the same program still runs under the reference runtime.
    std::fs::write(project.join("franken_node.toml"), "invalid = [").unwrap();
    let (run, report) = run_workspace_json(
        &project,
        &["verify", "lockstep", ".", "--json", "--emit-fixtures"],
    );
    assert_ne!(run.exit_code, Some(0));
    assert_eq!(
        report["schema_version"],
        "franken-node/verify-lockstep-error-cli/v1"
    );
    assert!(report.get("divergences").is_none());
    assert!(!project.join("fixtures/lockstep").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn verify_lockstep_compares_private_workspace_effects_even_when_streams_match() {
    use sha2::{Digest as _, Sha256};
    use std::fs;

    let dir = profile_selection_workspace(Some("balanced"));
    let root = dir.path();
    let config_path = root.join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    config
        .runtime
        .filesystem_write_files
        .insert("report.txt".into());
    fs::write(config_path, config.to_toml().unwrap()).unwrap();
    fs::write(root.join("report.txt"), "seed").unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"fork","version":"1.0.0","main":"index.cjs","module":"bun.cjs"}"#,
    )
    .unwrap();
    for (entry, value) in [("index.cjs", "main"), ("bun.cjs", "side")] {
        fs::write(
            root.join(entry),
            format!("require('node:fs').writeFileSync('report.txt', '{value}'); console.log(42);"),
        )
        .unwrap();
    }

    let (run, file) = run_workspace_json(
        root,
        &[
            "verify",
            "lockstep",
            "index.cjs",
            "--compare-filesystem",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{file} {}", run.stderr);
    assert_eq!(file["schema_version"], "franken-node/lockstep-workspace/v1");
    assert_eq!(file["verdict"], "Pass");
    assert_eq!(
        file["workspace"]["deltas"]["bun"],
        file["workspace"]["deltas"]["franken-node"]
    );
    assert_eq!(file["workspace"]["deltas"]["bun"]["changed_paths"], 1);
    assert_eq!(fs::read(root.join("report.txt")).unwrap(), b"seed");

    let (run, package) = run_workspace_json(
        root,
        &[
            "verify",
            "lockstep",
            ".",
            "--runtimes",
            "node,bun,franken-node",
            "--compare-filesystem",
            "--json",
            "--emit-fixtures",
        ],
    );
    assert_eq!(run.exit_code, Some(1), "{package} {}", run.stderr);
    assert!(package["verdict"]["BlockRelease"].is_object(), "{package}");
    let workspace = &package["workspace"];
    assert_eq!(workspace["input_sha256"], file["workspace"]["input_sha256"]);
    assert_eq!(workspace["input_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        workspace["exclusions"],
        serde_json::json!(["**/.git", ".franken-node"])
    );
    let outputs = &package["checks"][0]["outcome"]["Diverge"]["outputs"];
    let mut frame = b"franken-node/lockstep-observation/v2\0".to_vec();
    frame.extend_from_slice(&3_u64.to_be_bytes());
    frame.extend_from_slice(b"42\n");
    frame.extend_from_slice(&0_u64.to_be_bytes());
    frame.extend_from_slice(&0_i32.to_be_bytes());
    frame.extend_from_slice(b"franken-node/native-workspace-delta/v1\0");
    for (runtime, content) in [("node", "main"), ("bun", "side"), ("franken-node", "main")] {
        let delta = &workspace["deltas"][runtime];
        assert_eq!(delta["changed_paths"], 1);
        assert_eq!(delta["changes"][0]["path"], "report.txt");
        assert_eq!(delta["changes"][0]["change"], "modified");
        assert_eq!(
            delta["changes"][0]["after"]["sha256"],
            hex::encode(Sha256::digest(content))
        );
        let mut expected = frame.clone();
        expected.extend_from_slice(delta["sha256"].as_str().unwrap().as_bytes());
        assert_eq!(outputs[runtime], serde_json::json!(expected));
    }
    assert_eq!(outputs["node"], outputs["franken-node"]);
    assert_ne!(outputs["node"], outputs["bun"]);
    assert_eq!(fs::read(root.join("report.txt")).unwrap(), b"seed");
    let fixture = fs::read_dir(root.join("fixtures/lockstep"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .unwrap();
    let fixture: Value = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    assert_eq!(fixture["input"]["args"][1], "--compare-filesystem");
    assert_eq!(fixture["expected_output"]["workspace"], *workspace);
    for (target, report) in [(root.join("index.cjs"), file), (root.to_owned(), package)] {
        let path = root.join("diagnostic.json");
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        let error =
            frankenengine_node::migration::rollout::verify_lockstep_evidence(&target, &path)
                .expect_err("staged diagnostics must not drive rollout");
        assert!(error.contains("unsupported schema"), "{error}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn verify_lockstep_applies_command_output_grants_only_to_the_staged_native_leg() {
    use std::fs;

    let dir = profile_selection_workspace(Some("balanced"));
    let root = dir.path();
    let config = fs::read(root.join("franken_node.toml")).unwrap();
    fs::create_dir(root.join("dist")).unwrap();
    fs::write(
        root.join("index.cjs"),
        "const fs=require('fs'); fs.writeFileSync('dist/a','A'); fs.writeFileSync('one=two','B'); console.log(7);",
    )
    .unwrap();
    let (run, report) = run_workspace_json(
        root,
        &[
            "verify",
            "lockstep",
            "index.cjs",
            "--compare-filesystem",
            "--grant-output-root=dist",
            "--grant-output=one=two",
            "--json",
        ],
    );
    assert_eq!(run.exit_code, Some(0), "{report} {}", run.stderr);
    assert_eq!(report["verdict"], "Pass");
    let workspace = &report["workspace"];
    assert_eq!(
        workspace["requested_native_outputs"],
        serde_json::json!({"files":["one=two"],"roots":["dist"]})
    );
    assert_eq!(workspace["deltas"]["franken-node"]["changed_paths"], 2);
    assert_eq!(
        workspace["deltas"]["franken-node"],
        workspace["deltas"]["bun"]
    );
    assert!(!root.join("dist/a").exists());
    assert!(!root.join("one=two").exists());
    assert_eq!(fs::read(root.join("franken_node.toml")).unwrap(), config);
}

#[cfg(target_os = "linux")]
#[test]
fn verify_lockstep_rejects_unusable_output_grants_before_starting_any_guest() {
    let dir = profile_selection_workspace(Some("balanced"));
    let root = dir.path();
    let marker = root.join("ran");
    let source = format!("require('fs').writeFileSync({marker:?}, 'yes');");
    std::fs::write(root.join("entry.cjs"), source).unwrap();
    for extra in [
        vec!["--grant-output", "file.txt"],
        vec!["--compare-filesystem", "--grant-output-root", "../dir"],
        vec![
            "--compare-filesystem",
            "--grant-output",
            "f",
            "--runtimes=node,bun",
        ],
    ] {
        let mut args = vec!["verify", "lockstep", "entry.cjs", "--json"];
        args.extend(extra);
        let (run, report) = run_workspace_json(root, &args);
        assert_eq!(run.exit_code, Some(1), "{report}");
        assert_eq!(
            report["schema_version"],
            "franken-node/verify-lockstep-error-cli/v1"
        );
        assert!(report.get("checks").is_none());
        assert!(!marker.exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn verify_lockstep_refuses_uncapturable_workspace_before_running_references() {
    let dir = profile_selection_workspace(Some("balanced"));
    let root = dir.path();
    let marker = root.join("ran");
    let source = format!("require('fs').writeFileSync({marker:?}, 'yes');");
    std::fs::write(root.join("entry.cjs"), source).unwrap();
    std::os::unix::fs::symlink("../outside", root.join("escape")).unwrap();
    let (run, report) = run_workspace_json(
        root,
        &[
            "verify",
            "lockstep",
            "entry.cjs",
            "--compare-filesystem",
            "--json",
            "--emit-fixtures",
        ],
    );
    assert_eq!(run.exit_code, Some(1), "{report}");
    assert_eq!(
        report["schema_version"],
        "franken-node/verify-lockstep-error-cli/v1"
    );
    assert!(
        report.to_string().contains("capture lockstep project"),
        "{report}"
    );
    assert!(report.get("verdict").is_none());
    assert!(!root.join("ran").exists());
    assert!(!root.join("fixtures/lockstep").exists());
}

#[test]
fn verify_lockstep_franken_leg_executes_against_bun() {
    for (tool, probe_arg) in [("bun", "--version"), ("strace", "-V")] {
        if Command::new(tool).arg(probe_arg).output().is_err() {
            eprintln!(
                "skipping verify_lockstep_franken_leg_executes_against_bun: {tool} unavailable"
            );
            return;
        }
    }

    let (dir, run_outcome) = run_app("console.log(\"lockstep-parity\");\n", &["--console-only"]);
    assert_eq!(
        run_outcome.exit_code,
        Some(0),
        "fixture must run cleanly before lockstep; stderr=\n{}",
        run_outcome.stderr
    );

    let agree = Command::new(franken_node_bin())
        .args([
            "verify",
            "lockstep",
            "app.js",
            "--runtimes",
            "bun,franken-node",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn verify lockstep");
    let agree_stdout = String::from_utf8_lossy(&agree.stdout);
    assert!(
        agree.status.success(),
        "identical guest behavior must pass lockstep; stdout=\n{}\nstderr=\n{}",
        agree_stdout,
        String::from_utf8_lossy(&agree.stderr)
    );
    assert!(
        agree_stdout.contains("\"verdict\": \"Pass\""),
        "lockstep report must record Pass, got:\n{agree_stdout}"
    );

    let agree_json = Command::new(franken_node_bin())
        .args([
            "verify",
            "lockstep",
            "app.js",
            "--runtimes",
            "bun,franken-node",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn verify lockstep --json");
    assert!(
        agree_json.status.success(),
        "identical guest behavior must pass lockstep --json; stdout=\n{}\nstderr=\n{}",
        String::from_utf8_lossy(&agree_json.stdout),
        String::from_utf8_lossy(&agree_json.stderr)
    );
    let json_stderr = String::from_utf8_lossy(&agree_json.stderr);
    assert!(
        !json_stderr.contains("Running lockstep verification"),
        "verify lockstep --json must suppress the human stderr banner: {json_stderr}"
    );

    std::fs::write(
        dir.path().join("divergent.js"),
        "console.log(typeof Bun !== \"undefined\" ? \"engine-bun\" : \"engine-other\");\n",
    )
    .expect("write divergent fixture");
    let diverge = Command::new(franken_node_bin())
        .args([
            "verify",
            "lockstep",
            "divergent.js",
            "--runtimes",
            "bun,franken-node",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn verify lockstep divergent");
    assert!(
        !diverge.status.success(),
        "a genuinely divergent program must fail lockstep"
    );
    let diverge_all = format!(
        "{}{}",
        String::from_utf8_lossy(&diverge.stdout),
        String::from_utf8_lossy(&diverge.stderr)
    );
    assert!(
        diverge_all.contains("block_release"),
        "divergence must block release, got:\n{diverge_all}"
    );

    let diverge_json = Command::new(franken_node_bin())
        .args([
            "verify",
            "lockstep",
            "divergent.js",
            "--runtimes",
            "bun,franken-node",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn verify lockstep divergent --json");
    assert!(
        !diverge_json.status.success(),
        "a genuinely divergent program must fail lockstep --json"
    );
    let diverge_json_stdout = String::from_utf8_lossy(&diverge_json.stdout);
    let diverge_json_stderr = String::from_utf8_lossy(&diverge_json.stderr);
    assert!(
        diverge_json_stdout.contains("block_release"),
        "divergent lockstep --json must still emit the oracle report on stdout, got:\n{diverge_json_stdout}"
    );
    assert!(
        !diverge_json_stderr.contains("Running lockstep verification"),
        "verify lockstep --json must suppress the human stderr banner on failure: {diverge_json_stderr}"
    );
    assert!(
        !diverge_json_stderr.contains("Lockstep harness failed"),
        "verify lockstep --json must keep the human failure line off stderr: {diverge_json_stderr}"
    );
}

#[test]
fn run_emits_correlated_structured_logs() {
    let trace_id = "run-console-exit-e2e-trace-7f3a";
    let (_dir, outcome) = run_app(
        COMPUTE_APP,
        &["--structured-logs-jsonl", "--trace-id", trace_id],
    );
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "in-budget compute must exit 0; stderr=\n{}",
        outcome.stderr
    );

    // Structured logs are emitted on stderr as one JSON object per line.
    let run_lines: Vec<Value> = outcome
        .stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| {
            v.get("event_code")
                .and_then(Value::as_str)
                .is_some_and(|c| c.starts_with("RUN-"))
        })
        .collect();
    assert!(
        !run_lines.is_empty(),
        "expected RUN-* structured log events on stderr:\n{}",
        outcome.stderr
    );

    let codes: Vec<&str> = run_lines
        .iter()
        .filter_map(|v| v["event_code"].as_str())
        .collect();
    assert!(
        codes.contains(&"RUN-001"),
        "expected RUN-001 (preflight) in {codes:?}"
    );
    assert!(
        codes.contains(&"RUN-003"),
        "expected RUN-003 (dispatch) in {codes:?}"
    );

    // Every RUN-* event must carry the SAME supplied trace id (correlation).
    for line in &run_lines {
        assert_eq!(
            line["trace_id"].as_str(),
            Some(trace_id),
            "every RUN-* event must carry the supplied trace id: {line}"
        );
    }
}

/// Run a file or directory target in an initialised console-only workspace.
fn run_directory_target(files: &[(&str, &str)], target: &str) -> RunOutcome {
    run_project_target_with_setup(files, target, |_, _| {})
}

fn run_project_target_with_setup(
    files: &[(&str, &str)],
    target: &str,
    setup: impl FnOnce(&std::path::Path, &mut Command),
) -> RunOutcome {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(dir.path())
        .output()
        .expect("spawn franken-node init");
    assert!(init.status.success(), "init must bootstrap the workspace");
    for (relative, contents) in files {
        let path = dir.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dir");
        std::fs::write(&path, contents).expect("write fixture");
    }
    let mut command = Command::new(franken_node_bin());
    command
        .args([
            "run",
            target,
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--console-only",
        ])
        .current_dir(dir.path());
    setup(dir.path(), &mut command);
    let output = command.output().expect("spawn franken-node run");
    RunOutcome {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// bd-reality-20260923-26n9r.4: `run <dir>` executes package.json `main`,
/// exactly as `node <dir>` does (it previously failed reading the directory
/// as source, which also made `verify lockstep <project>` diverge).
#[test]
fn run_directory_target_executes_package_main() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","main":"lib/start"}"#,
            ),
            ("pkg/lib/start.js", "console.log(\"from-main\");\n"),
            ("pkg/index.js", "console.log(\"from-index\");\n"),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "from-main\n");
}

#[cfg(unix)]
#[test]
fn frozen_directory_run_keeps_the_reviewed_operand_and_reports_stale_pins() {
    let workspace = profile_selection_workspace(Some("balanced"));
    let root = workspace.path();
    let manifest = root.join("package.json");
    std::fs::write(&manifest, r#"{"main":"start.cjs"}"#).unwrap();
    // Both files yield identical output. Only the reviewed selection may run.
    for file in ["start.cjs", "other.cjs"] {
        std::fs::write(root.join(file), "console.log('selected');\n").unwrap();
    }
    let capture_pin = |entry: &str| {
        let (outcome, report) =
            run_workspace_json(root, &["verify", "source-graph", ".", entry, "--json"]);
        assert_eq!(outcome.exit_code, Some(0), "{report}");
        assert_eq!(report["resolved_entrypoint"]["path"], "start.cjs");
        report["input_hash"].as_str().unwrap().to_owned()
    };
    let package_pin = capture_pin(".");
    let file_pin = capture_pin("start.cjs");
    assert_ne!(package_pin, file_pin);
    let run = |entry: &str, pin: &str| {
        run_workspace_json(
            root,
            &[
                "run",
                entry,
                "--frozen-modules",
                "--frozen-module-graph-hash",
                pin,
                "--json",
            ],
        )
    };
    for pin in [&package_pin, &file_pin] {
        let (outcome, report) = run(".", pin);
        assert_eq!(outcome.exit_code, Some(0), "{report}");
        assert_eq!(report["dispatch"]["used_fallback_runtime"], false);
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"],
            "selected\n"
        );
        assert_eq!(
            report["receipt"]["native_module_graph"]["graph_input_hash"],
            pin.as_str()
        );
    }
    let expect_refusal = |entry: &str, pin: &str| {
        let (outcome, report) = run(entry, pin);
        assert_eq!(outcome.exit_code, Some(1), "{report}");
        assert_eq!(report["schema_version"], "franken-node/run-error-cli/v1");
        let error = report["error"].as_str().unwrap();
        assert!(
            error.contains("ERR_MODULE_REGISTRY_PIN_MISMATCH"),
            "{error}"
        );
        assert!(
            error.contains("operator pin before native-session admission"),
            "{error}"
        );
        assert!(report.get("dispatch").is_none());
        assert!(report.get("receipt").is_none());
    };
    expect_refusal("start.cjs", &package_pin);
    std::fs::write(manifest, r#"{"main":"other.cjs"}"#).unwrap();
    expect_refusal(".", &package_pin);
    expect_refusal(".", &file_pin);
}

#[test]
fn run_directory_main_preserves_literal_paths_and_normalizes_terminal_separators() {
    for frozen in ["false", "true"] {
        for (files, expected) in [
            (
                vec![
                    ("pkg/package.json", r#"{"main":" entry.js"}"#),
                    ("pkg/ entry.js", "console.log('literal-main');\n"),
                    ("pkg/entry.js", "console.log('wrong-trimmed-main');\n"),
                    ("pkg/index.js", "console.log('wrong-index');\n"),
                ],
                "literal-main\n",
            ),
            (
                vec![
                    ("pkg/package.json", r#"{"main":"lib/"}"#),
                    ("pkg/lib.js", "console.log('file-main');\n"),
                    ("pkg/lib/index.js", "console.log('wrong-directory-main');\n"),
                ],
                "file-main\n",
            ),
            (
                vec![
                    ("pkg/package.json", r#"{"main":"lib/."}"#),
                    ("pkg/lib.js", "console.log('file-main');\n"),
                    ("pkg/lib/index.js", "console.log('wrong-directory-main');\n"),
                ],
                "file-main\n",
            ),
            (
                vec![
                    ("pkg/package.json", r#"{"main":"lib"}"#),
                    ("pkg/lib/package.json", r#"{"main":"alternate.js"}"#),
                    (
                        "pkg/lib/alternate.js",
                        "console.log('wrong-nested-main');\n",
                    ),
                    ("pkg/lib/index.js", "console.log('directory-index');\n"),
                ],
                "directory-index\n",
            ),
        ] {
            let outcome = run_project_target_with_setup(&files, "pkg/", |_, command| {
                command.env("FRANKEN_NODE_RUNTIME_FROZEN_MODULES", frozen);
            });
            assert_eq!(
                outcome.exit_code,
                Some(0),
                "frozen={frozen}: {}",
                outcome.stderr
            );
            assert_eq!(outcome.stdout, expected, "frozen={frozen}");
        }
    }
}

#[test]
fn native_data_and_addon_entries_never_execute_as_javascript_or_fall_back() {
    for (extension, format) in [("json", "JSON data"), ("node", "native addon")] {
        let source_path = format!("pkg/entry.{extension}");
        for target in ["pkg/", source_path.as_str()] {
            let outcome = run_project_target_with_setup(
                &[
                    ("pkg/package.json", r#"{"main":"entry"}"#),
                    (
                        source_path.as_str(),
                        "console.log('wrong-data-execution');\n",
                    ),
                    ("pkg/index.js", "console.log('wrong-index-fallback');\n"),
                ],
                target,
                |_, command| {
                    command.env("FRANKEN_NODE_RUNTIME_FROZEN_MODULES", "false");
                },
            );
            assert_ne!(outcome.exit_code, Some(0), "{target}");
            assert!(outcome.stdout.is_empty(), "{target}: {}", outcome.stdout);
            assert!(
                outcome
                    .stderr
                    .contains(&format!("does not support {format} entrypoints")),
                "{target}: {}",
                outcome.stderr
            );
        }
    }
}

#[test]
fn run_directory_main_dot_refuses_an_outside_winner_without_executing_fallback() {
    let outcome = run_directory_target(
        &[
            ("pkg/package.json", r#"{"main":"."}"#),
            ("pkg/index.js", "console.log('wrong-inside-fallback');\n"),
            ("pkg.js", "console.log('outside-winner');\n"),
        ],
        "pkg/",
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(outcome.stdout.is_empty(), "{}", outcome.stdout);
    assert!(
        outcome.stderr.contains("escapes selected project root"),
        "{}",
        outcome.stderr
    );
}

#[test]
fn run_inferred_js_prefers_exact_file_then_js_before_directory() {
    for (files, expected) in [
        (
            vec![
                ("app", "console.log('exact-file');\n"),
                ("app.js", "console.log('inferred-file');\n"),
            ],
            "exact-file\n",
        ),
        (
            vec![
                ("app/index.js", "console.log('directory-main');\n"),
                ("app.js", "console.log('inferred-file');\n"),
            ],
            "inferred-file\n",
        ),
    ] {
        let outcome = run_directory_target(&files, "app");
        assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
        assert_eq!(outcome.stdout, expected);
    }
}

#[test]
fn run_inferred_js_preserves_directory_syntax() {
    for target in ["app/", "app/."] {
        let outcome = run_directory_target(
            &[
                ("app/index.js", "console.log('directory-main');\n"),
                ("app.js", "console.log('wrong-sibling');\n"),
                ("app/..js", "console.log('wrong-dot-file');\n"),
            ],
            target,
        );
        assert_eq!(outcome.exit_code, Some(0), "{target}: {}", outcome.stderr);
        assert_eq!(outcome.stdout, "directory-main\n", "{target}");
    }
}

#[test]
fn run_inferred_js_appends_to_existing_extension_and_uses_module_scope() {
    let outcome = run_directory_target(
        &[
            ("package.json", r#"{"type":"module"}"#),
            (
                "src/app.custom.js",
                "import { answer } from '../answer.mjs';\nconsole.log(String(answer));\n",
            ),
            ("answer.mjs", "export const answer = 42;\n"),
        ],
        "src/app.custom",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "42\n");
}

/// A nested package main retains the explicitly selected package as both its
/// module boundary and its filesystem root. Resolving `main` must not move
/// `readFileSync('data.txt')` into the source directory.
#[test]
fn run_project_authority_directory_main_reads_sibling_data() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","main":"lib/start.js"}"#,
            ),
            (
                "pkg/lib/start.js",
                "const fs = require('fs');\nconsole.log(fs.readFileSync('data.txt', 'utf8'));\n",
            ),
            ("pkg/data.txt", "project-data"),
            ("pkg/lib/data.txt", "wrong-source-directory"),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "project-data\n");
}

#[test]
fn run_project_authority_nested_file_reads_root_data_and_modules() {
    for target in ["src/main.js", "src/main"] {
        let outcome = run_directory_target(
            &[
                (
                    "src/main.js",
                    "const fs = require('fs');\n\
                     const value = require('../support/value.js');\n\
                     console.log(value + ':' + fs.readFileSync('data.txt', 'utf8'));\n",
                ),
                ("support/value.js", "module.exports = 'support-module';\n"),
                ("data.txt", "project-data"),
                ("src/data.txt", "wrong-source-directory"),
            ],
            target,
        );
        assert_eq!(outcome.exit_code, Some(0), "{target}: {}", outcome.stderr);
        assert_eq!(outcome.stdout, "support-module:project-data\n", "{target}");
    }
}

#[test]
fn run_project_authority_refuses_module_escape() {
    let outcome = run_directory_target(
        &[
            ("pkg/package.json", r#"{"name":"pkg","main":"app.js"}"#),
            ("pkg/app.js", "require('../outside.js');\n"),
            ("outside.js", "console.log('outside-module-executed');\n"),
        ],
        "pkg",
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(
        !outcome.stdout.contains("outside-module-executed"),
        "a module outside the selected project must not execute: {}",
        outcome.stdout
    );
    assert!(
        outcome.stderr.contains("outside") || outcome.stderr.contains("escape"),
        "the error must identify the refused module: {}",
        outcome.stderr
    );
}

#[cfg(unix)]
#[test]
fn run_project_authority_refuses_directory_main_symlink_escape() {
    for target in ["pkg", "pkg/main"] {
        let outcome = run_project_target_with_setup(
            &[
                ("pkg/package.json", r#"{"name":"pkg","main":"main.js"}"#),
                ("outside.js", "console.log('outside-main-executed');\n"),
            ],
            target,
            |root, _| {
                std::os::unix::fs::symlink("../outside.js", root.join("pkg/main.js"))
                    .expect("link package main outside its root");
            },
        );
        assert_ne!(outcome.exit_code, Some(0), "{target}");
        assert!(
            !outcome.stdout.contains("outside-main-executed"),
            "{target}"
        );
        assert!(
            outcome.stderr.contains("escapes selected project root"),
            "entrypoint containment must refuse before execution for {target}: {}",
            outcome.stderr
        );
    }
}

#[cfg(unix)]
#[test]
fn run_project_authority_refuses_module_symlink_escape() {
    let outcome = run_project_target_with_setup(
        &[
            ("pkg/package.json", r#"{"name":"pkg","main":"main.js"}"#),
            ("pkg/main.js", "require('./linked.js');\n"),
            ("outside.js", "console.log('outside-module-executed');\n"),
        ],
        "pkg",
        |root, _| {
            std::os::unix::fs::symlink("../outside.js", root.join("pkg/linked.js"))
                .expect("link imported module outside its root");
        },
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(!outcome.stdout.contains("outside-module-executed"));
    assert!(
        outcome.stderr.contains("outside") || outcome.stderr.contains("escape"),
        "the refused import must identify its boundary: {}",
        outcome.stderr
    );
}

#[cfg(unix)]
#[test]
fn run_project_authority_explicit_directory_symlink_keeps_canonical_root() {
    let outcome = run_project_target_with_setup(
        &[
            ("pkg/package.json", r#"{"name":"pkg","main":"lib/main.js"}"#),
            (
                "pkg/lib/main.js",
                "console.log(require('fs').readFileSync('data.txt', 'utf8'));\n",
            ),
            ("pkg/data.txt", "canonical-project-data"),
        ],
        "selected-project",
        |root, _| {
            std::os::unix::fs::symlink("pkg", root.join("selected-project"))
                .expect("link explicitly selected project");
        },
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "canonical-project-data\n");
}

#[test]
fn run_project_authority_refuses_evidence_home_anywhere_inside_project() {
    let outcome = run_project_target_with_setup(
        &[("src/main.js", "console.log('guest-must-not-start');\n")],
        "src/main.js",
        |root, command| {
            // This is outside the entrypoint's parent but inside the selected
            // project. Checking only `src/` would expose the signing authority.
            command.env("XDG_STATE_HOME", root.join("private-state"));
        },
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(!outcome.stdout.contains("guest-must-not-start"));
    assert!(
        outcome
            .stderr
            .contains("must remain outside guest filesystem root"),
        "the evidence authority must reject the shared guest root before launch: {}",
        outcome.stderr
    );
}

#[test]
fn run_project_authority_refuses_overlap_with_protected_evidence_subtree() {
    for target in [
        "state/franken-node",
        "state/franken-node/runtime-evidence/keys",
    ] {
        let package_manifest = format!("{target}/package.json");
        let app_path = format!("{target}/app.js");
        let outcome = run_project_target_with_setup(
            &[
                (package_manifest.as_str(), r#"{"main":"app.js"}"#),
                (app_path.as_str(), "console.log('guest-must-not-start');\n"),
            ],
            target,
            |root, command| {
                // The state home is an ancestor, so a state-home-only check
                // misses both the guest containing keys and the guest rooted
                // inside the protected keys directory.
                command.env("XDG_STATE_HOME", root.join("state"));
            },
        );
        assert_ne!(outcome.exit_code, Some(0), "{target}");
        assert!(!outcome.stdout.contains("guest-must-not-start"));
        assert!(
            outcome
                .stderr
                .contains("protected subtree and guest project must not overlap"),
            "{target}: protected authority overlap must refuse before keys or guest execution: {}",
            outcome.stderr
        );
    }
}

#[test]
fn run_project_authority_allows_disjoint_project_beneath_state_home() {
    let outcome = run_project_target_with_setup(
        &[
            ("state/projects/app/package.json", r#"{"main":"app.js"}"#),
            (
                "state/projects/app/app.js",
                "console.log('disjoint-project');\n",
            ),
        ],
        "state/projects/app",
        |root, command| {
            command.env("XDG_STATE_HOME", root.join("state"));
        },
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "disjoint-project\n");
}

/// bd-reality-20260923-26n9r.4 / engine bd-rff5g: a CommonJS entry requires a
/// sibling module by relative path, uses `__dirname`, and still reaches the
/// `path` builtin, as `node app.js` does.
#[test]
fn run_commonjs_entry_requires_a_sibling_module() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","main":"app.js"}"#,
            ),
            (
                "pkg/app.js",
                "const math = require('./lib/math');\n\
                 const path = require('path');\n\
                 console.log(String(math.add(2, 3)));\n\
                 console.log(path.join('a', 'b'));\n\
                 console.log(typeof __dirname);\n",
            ),
            (
                "pkg/lib/math.js",
                "module.exports = { add: (a, b) => a + b };\n",
            ),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "5\na/b\nstring\n");
}

/// bd-reality-20260923-26n9r.4 deliverable 2: a `.js` entry in a
/// `"type": "module"` package is ESM, as in Node; an explicit CommonJS
/// scope must still refuse the same source rather than silently changing goal.
#[test]
fn run_type_module_package_executes_js_entry_as_esm() {
    const ESM_SOURCE: &str =
        "const greeting = \"from-esm\";\nexport default greeting;\nconsole.log(greeting);\n";
    let esm = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","type":"module","main":"main.js"}"#,
            ),
            ("pkg/main.js", ESM_SOURCE),
        ],
        "pkg",
    );
    assert_eq!(esm.exit_code, Some(0), "stderr:\n{}", esm.stderr);
    assert_eq!(esm.stdout, "from-esm\n");

    let script = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","type":"commonjs","main":"main.js"}"#,
            ),
            ("pkg/main.js", ESM_SOURCE),
        ],
        "pkg",
    );
    assert_ne!(
        script.exit_code,
        Some(0),
        "an explicit CommonJS entry must parse as a script; stdout:\n{}",
        script.stdout
    );
}

/// Node's ambiguous-entry detection also applies to packages with no type.
/// Exercise the native worker, including original TypeScript/hashbang bytes,
/// rather than asking the graph resolver to choose a format for the test.
#[test]
fn run_ambiguous_entry_detects_module_syntax() {
    for (entry, source) in [
        (
            "main.js",
            "export const value = 42;\nconsole.log(String(value));\n",
        ),
        (
            "entry",
            "#!/usr/bin/env node\nexport const value = 42;\nconsole.log(String(value));\n",
        ),
        (
            "main.ts",
            "export const value: number = 42;\nconsole.log(String(value));\n",
        ),
    ] {
        for metadata in [None, Some("{}"), Some(r#"{"type":"unrecognized"}"#)] {
            let mut files = vec![(entry, source)];
            if let Some(metadata) = metadata {
                files.push(("package.json", metadata));
            }
            let outcome = run_directory_target(&files, entry);
            assert_eq!(
                outcome.exit_code,
                Some(0),
                "{entry}, {metadata:?}: stderr:\n{}",
                outcome.stderr
            );
            assert_eq!(outcome.stdout, "42\n", "{entry}, {metadata:?}");
        }
    }
}

#[test]
fn run_ambiguous_directory_entry_imports_a_relative_module() {
    let outcome = run_directory_target(
        &[
            ("pkg/package.json", r#"{"main":"main.js"}"#),
            (
                "pkg/main.js",
                "import { answer } from './answer.mjs';\nconsole.log(String(answer));\n",
            ),
            ("pkg/answer.mjs", "export const answer = 42;\n"),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "42\n");
}

#[test]
fn run_ambiguous_commonjs_does_not_infer_modules_from_comments_or_strings() {
    let outcome = run_directory_target(
        &[
            ("package.json", "{}"),
            (
                "main.js",
                "// import value from './absent.mjs'; export default value;\n\
                 const text = 'import.meta and export are text';\n\
                 module.exports = text;\nconsole.log(module.exports);\n",
            ),
        ],
        "main.js",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "import.meta and export are text\n");
}

#[test]
fn run_ambiguous_entry_preserves_token_budget_failure_and_no_guest_effects() {
    let outcome = run_project_target_with_setup(
        &[(
            "main.js",
            "console.log('must-not-execute');\nexport const value = 42;\n",
        )],
        "main.js",
        |_, command| {
            command.env("FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS", "1");
        },
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(!outcome.stdout.contains("must-not-execute"));
    assert!(
        outcome.stderr.contains("runtime.max_parse_tokens=1"),
        "{}",
        outcome.stderr
    );
}

#[test]
fn run_package_scope_executes_extensionless_module_entry() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","main":"entry","type":"module"}"#,
            ),
            (
                "pkg/entry",
                "export const value = 42;\nconsole.log(String(value));\n",
            ),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "42\n");
}

#[test]
fn run_package_scope_does_not_inherit_an_outer_projects_module_type() {
    let outcome = run_directory_target(
        &[
            ("package.json", r#"{"type":"module"}"#),
            (
                "selected/index.js",
                "module.exports = 7;\nconsole.log('bounded-commonjs');\n",
            ),
        ],
        "selected",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "bounded-commonjs\n");
}

#[test]
fn run_package_scope_nested_package_and_node_modules_remain_commonjs() {
    for entry in ["nested/index.js", "node_modules/untyped/index.js"] {
        let manifest = format!(r#"{{"main":"{entry}","type":"module"}}"#);
        let outcome = run_directory_target(
            &[
                ("package.json", &manifest),
                ("nested/package.json", "{}"),
                (entry, "module.exports = 7;\nconsole.log('own-scope');\n"),
            ],
            ".",
        );
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "{entry}: stderr:\n{}",
            outcome.stderr
        );
        assert_eq!(outcome.stdout, "own-scope\n", "{entry}");
    }
}

#[test]
fn run_package_scope_rejects_invalid_metadata_before_any_guest_output() {
    for metadata in ["{broken", "[]", "null", r#"{"type":42}"#] {
        for target in ["pkg", "pkg/index.js"] {
            let outcome = run_directory_target(
                &[
                    ("pkg/package.json", metadata),
                    ("pkg/index.js", "console.log('guest-must-not-start');\n"),
                ],
                target,
            );
            assert_ne!(outcome.exit_code, Some(0), "{metadata}: {target}");
            assert!(!outcome.stdout.contains("guest-must-not-start"));
            assert!(
                outcome.stderr.contains("Invalid package manifest")
                    && outcome.stderr.contains("package.json"),
                "{metadata}: {target}: {}",
                outcome.stderr
            );
        }
    }
}

#[test]
fn run_package_scope_accepts_bom_prefixed_package_metadata() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                "\u{feff}{\"name\":\"pkg\",\"main\":\"entry.js\",\"type\":\"module\"}",
            ),
            (
                "pkg/entry.js",
                "export const value = 42;\nconsole.log(String(value));\n",
            ),
        ],
        "pkg",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "42\n");
}

#[cfg(unix)]
#[test]
fn run_package_scope_refuses_manifest_symlinks_before_guest_execution() {
    for target in ["pkg", "pkg/index.js", "pkg/index"] {
        let outcome = run_project_target_with_setup(
            &[
                ("outside.json", r#"{"main":"index.js","type":"module"}"#),
                ("pkg/index.js", "console.log('guest-must-not-start');\n"),
            ],
            target,
            |root, _| {
                std::os::unix::fs::symlink("../outside.json", root.join("pkg/package.json"))
                    .expect("link package manifest outside selected root");
            },
        );
        assert_ne!(outcome.exit_code, Some(0), "{target}");
        assert!(!outcome.stdout.contains("guest-must-not-start"));
        assert!(
            outcome.stderr.contains("package.json") && outcome.stderr.contains("symlinks"),
            "{target}: {}",
            outcome.stderr
        );
    }
}

#[test]
fn run_directory_target_falls_back_to_index_js() {
    let outcome = run_directory_target(
        &[
            ("package.json", r#"{"name":"app","version":"1.0.0"}"#),
            ("index.js", "console.log(\"from-index\");\n"),
        ],
        ".",
    );
    assert_eq!(outcome.exit_code, Some(0), "stderr:\n{}", outcome.stderr);
    assert_eq!(outcome.stdout, "from-index\n");
}

#[test]
fn run_directory_target_refuses_main_outside_the_package() {
    let outcome = run_directory_target(
        &[
            (
                "pkg/package.json",
                r#"{"name":"pkg","version":"1.0.0","main":"../outside.js"}"#,
            ),
            ("outside.js", "console.log(\"escaped\");\n"),
        ],
        "pkg",
    );
    assert_ne!(outcome.exit_code, Some(0));
    assert!(
        !outcome.stdout.contains("escaped"),
        "a main outside the package must never execute: {}",
        outcome.stdout
    );
    assert!(
        outcome.stderr.contains("must be a relative path inside"),
        "the refusal must name the rule, got:\n{}",
        outcome.stderr
    );
}

/// bd-reality-20260923-26n9r.5 deliverable 1: the instruction budget is an
/// operator control. A loop that completes under the profile default stops
/// with the engine's budget error once `runtime.max_instructions` (here via
/// FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS) is set below what it needs.
#[test]
fn runtime_max_instructions_bounds_a_run() {
    const LOOP_APP: &str =
        "let s = 0;\nfor (let i = 0; i < 100000; i++) { s += i; }\nconsole.log(String(s));\n";
    let (dir, default_run) = run_app(LOOP_APP, &[]);
    assert_eq!(
        default_run.exit_code,
        Some(0),
        "stderr=\n{}",
        default_run.stderr
    );
    assert!(
        default_run.stdout.starts_with("4999950000\n"),
        "{}",
        default_run.stdout
    );

    let limited = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
        ])
        .env("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS", "10000")
        .current_dir(dir.path())
        .output()
        .expect("spawn limited run");
    let stderr = String::from_utf8_lossy(&limited.stderr);
    assert_ne!(limited.status.code(), Some(0), "stderr=\n{stderr}");
    assert!(
        stderr.contains("instruction budget exhausted"),
        "the refusal must name the budget:\n{stderr}"
    );
}

/// A sparse data literal retains enough simultaneously live values to need
/// more than the balanced lane's 256 registers. An explicit resource override
/// must admit that program while retaining balanced trust and capability rules.
#[test]
fn runtime_max_registers_admits_a_large_frame_without_changing_policy() {
    let dir = profile_selection_workspace(Some("balanced"));
    let elements = (0..320)
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(",");
    std::fs::write(
        dir.path().join("app.js"),
        format!(
            "const items = [,{elements}];\nconsole.log(items.length);\nconsole.log(items[320]);\n"
        ),
    )
    .expect("write wide-register program");

    let run = |max_registers: Option<&str>| {
        let mut command = Command::new(franken_node_bin());
        command
            .args(["run", "app.js", "--policy", "balanced", "--json"])
            .env_remove("FRANKEN_NODE_RUNTIME_MAX_REGISTERS")
            .current_dir(dir.path());
        if let Some(limit) = max_registers {
            command.env("FRANKEN_NODE_RUNTIME_MAX_REGISTERS", limit);
        }
        command.output().expect("run wide-register program")
    };

    let limited = run(None);
    assert!(
        !limited.status.success(),
        "the default frame must be bounded"
    );
    let refusal = format!(
        "{}\n{}",
        String::from_utf8_lossy(&limited.stdout),
        String::from_utf8_lossy(&limited.stderr)
    );
    assert!(
        refusal.contains("register") && refusal.contains("max 256"),
        "expected the register ceiling, not another execution failure: {refusal}"
    );

    let admitted = run(Some("1024"));
    assert!(
        admitted.status.success(),
        "explicit register budget must admit the same program: {}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    let report = last_json_document(&String::from_utf8_lossy(&admitted.stdout));
    assert_eq!(report["preflight"]["policy_mode"], "balanced");
    assert_eq!(report["receipt"]["profile"], "balanced");
    assert_eq!(report["receipt"]["policy_mode"], "balanced");
    assert_eq!(
        report["dispatch"]["captured_output"]["stdout"],
        "321\n319\n"
    );
    assert_eq!(
        report["receipt"]["execution_limits"],
        report["dispatch"]["engine_decision"]["execution_limits"]
    );
    for lane in ["deterministic", "throughput"] {
        assert_eq!(
            report["receipt"]["execution_limits"][lane]["max_registers"],
            1_024
        );
    }
}

/// Strict's finite call-depth ceiling is independently configurable. Growing
/// it must let ordinary recursion finish without selecting a weaker profile.
#[test]
fn runtime_max_call_depth_admits_recursion_without_changing_strict_policy() {
    let dir = profile_selection_workspace(Some("strict"));
    std::fs::write(
        dir.path().join("app.js"),
        "function count(n) {\n\
         if (n <= 0) { return 0; }\n\
         return 1 + count(n - 1);\n\
         }\n\
         console.log(count(48));\n",
    )
    .expect("write recursive program");

    let run = |max_call_depth: Option<&str>| {
        let mut command = Command::new(franken_node_bin());
        command
            .args(["run", "app.js", "--policy", "strict", "--json"])
            .env_remove("FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH")
            .current_dir(dir.path());
        if let Some(limit) = max_call_depth {
            command.env("FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH", limit);
        }
        command.output().expect("run recursive program")
    };

    let limited = run(None);
    assert!(
        !limited.status.success(),
        "strict's default depth is bounded"
    );
    let refusal = format!(
        "{}\n{}",
        String::from_utf8_lossy(&limited.stdout),
        String::from_utf8_lossy(&limited.stderr)
    );
    assert!(
        refusal.contains("call stack overflow") && refusal.contains("max 32"),
        "expected the call-depth ceiling, not another execution failure: {refusal}"
    );

    let admitted = run(Some("64"));
    assert!(
        admitted.status.success(),
        "explicit call-depth budget must admit the same program: {}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    let report = last_json_document(&String::from_utf8_lossy(&admitted.stdout));
    assert_eq!(report["preflight"]["policy_mode"], "strict");
    assert_eq!(report["receipt"]["profile"], "strict");
    assert_eq!(report["receipt"]["policy_mode"], "strict");
    assert_eq!(report["dispatch"]["captured_output"]["stdout"], "48\n");
    assert_eq!(
        report["receipt"]["execution_limits"],
        report["dispatch"]["engine_decision"]["execution_limits"]
    );
    for lane in ["deterministic", "throughput"] {
        let limits = &report["receipt"]["execution_limits"][lane];
        assert_eq!(limits["max_call_depth"], 64);
        assert_eq!(
            limits["max_registers"],
            if lane == "deterministic" { 128 } else { 256 }
        );
    }
}

/// Operator memory ceilings apply to the real native worker, including
/// allocations made by ordinary array/object programs.
#[test]
fn runtime_heap_and_memory_budgets_fail_closed() {
    let (dir, default_run) = run_app(
        "const rows = []; for (let i = 0; i < 100; i++) rows.push({ id: i }); console.log('finished');",
        &["--console-only"],
    );
    assert_eq!(default_run.exit_code, Some(0), "{}", default_run.stderr);
    assert_eq!(default_run.stdout, "finished\n");

    for (key, value, expected_limit) in [
        (
            "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS",
            "2",
            "limits 2 heap objects",
        ),
        (
            "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES",
            "1",
            "/ 1 bytes",
        ),
    ] {
        let output = Command::new(franken_node_bin())
            .args(["run", "app.js", "--policy", "balanced", "--console-only"])
            .env(key, value)
            .current_dir(dir.path())
            .output()
            .expect("run with explicit resource ceiling");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{key}: {stderr}");
        assert!(stderr.contains("memory budget exceeded"), "{key}: {stderr}");
        assert!(stderr.contains(expected_limit), "{key}: {stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("finished"));
    }
}

/// Transcript capacity is an explicit fail-closed bound, never a ring buffer
/// that silently replaces earlier output or a JS-catchable resource failure.
#[test]
fn runtime_console_entry_budget_preserves_the_head_and_refuses_overflow() {
    let (dir, default_run) = run_app(
        "console.log('first'); console.error('second'); try { console.log('overflow'); } catch (e) { console.log('caught'); } console.log('after');",
        &["--console-only"],
    );
    assert_eq!(default_run.exit_code, Some(0), "{}", default_run.stderr);
    assert_eq!(default_run.stdout, "first\noverflow\nafter\n");
    assert_eq!(default_run.stderr, "second\n");

    let overflow = Command::new(franken_node_bin())
        .args(["run", "app.js", "--policy", "balanced", "--console-only"])
        .env("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES", "2")
        .current_dir(dir.path())
        .output()
        .expect("run with a two-entry console budget");
    let stderr = String::from_utf8_lossy(&overflow.stderr);
    assert!(!overflow.status.success(), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&overflow.stdout), "first\n");
    assert!(stderr.starts_with("second\n"), "{stderr}");
    assert!(
        stderr.contains("console output budget exceeded"),
        "{stderr}"
    );
    assert!(
        stderr.contains("3 entries") && stderr.contains("limits 2 entries"),
        "{stderr}"
    );

    // At the exact entry count execution succeeds and retains every entry.
    let exact = Command::new(franken_node_bin())
        .args(["run", "app.js", "--policy", "balanced", "--console-only"])
        .env("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES", "4")
        .current_dir(dir.path())
        .output()
        .expect("run at the exact console-entry budget");
    assert!(
        exact.status.success(),
        "{}",
        String::from_utf8_lossy(&exact.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&exact.stdout), default_run.stdout);
    assert_eq!(String::from_utf8_lossy(&exact.stderr), default_run.stderr);
}

#[test]
fn runtime_execution_limits_report_records_actual_lane_defaults_and_overrides() {
    let (dir, default_run) = run_app("console.log('limits');", &["--json"]);
    assert_eq!(default_run.exit_code, Some(0), "{}", default_run.stderr);
    let report = last_json_document(&default_run.stdout);
    let limits = &report["dispatch"]["engine_decision"]["execution_limits"];
    assert_eq!(
        report["receipt"]["execution_limits"],
        report["dispatch"]["engine_decision"]["execution_limits"],
        "the signed receipt must bind the native execution limits"
    );
    assert_eq!(
        limits["deterministic"]["max_total_memory_bytes"],
        67_108_864
    );
    assert_eq!(limits["throughput"]["max_total_memory_bytes"], 536_870_912);
    assert_eq!(limits["deterministic"]["max_heap_objects"], 100_000);
    assert_eq!(limits["throughput"]["max_heap_objects"], 1_000_000);
    assert_eq!(limits["selected_lane"], "deterministic");

    let output = Command::new(franken_node_bin())
        .args(["run", "app.js", "--policy", "balanced", "--json"])
        .env("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS", "123456")
        .env("FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS", "200001")
        .env("FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES", "100663296")
        .env("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES", "17")
        .current_dir(dir.path())
        .output()
        .expect("run with explicit execution limits");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = last_json_document(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(
        report["dispatch"]["engine_decision"]["execution_limits"]["selected_lane"],
        "deterministic"
    );
    assert_eq!(
        report["receipt"]["execution_limits"],
        report["dispatch"]["engine_decision"]["execution_limits"],
        "the signed receipt must bind every explicit native execution limit"
    );
    for lane in ["deterministic", "throughput"] {
        let limits = &report["dispatch"]["engine_decision"]["execution_limits"][lane];
        assert_eq!(limits["max_instructions"], 123_456, "{lane}");
        assert_eq!(limits["max_heap_objects"], 200_001, "{lane}");
        assert_eq!(limits["max_total_memory_bytes"], 100_663_296, "{lane}");
        assert_eq!(limits["max_console_entries"], 17, "{lane}");
        assert_eq!(limits["max_console_bytes"], 8_388_608, "{lane}");
    }
}

/// The last JSON document on a `run --json` stdout (the run report; a
/// preflight report may precede it).
fn last_json_document(stdout: &str) -> Value {
    serde_json::Deserializer::from_str(stdout)
        .into_iter::<Value>()
        .filter_map(Result::ok)
        .last()
        .unwrap_or_else(|| panic!("no JSON document on stdout:\n{stdout}"))
}

/// bd-pgzo7 (engine 92c65f951): this benign JSON-heavy program used to exit
/// 92 (Sandbox) under balanced, and every strict run did, because a
/// saturated resource signal and the Conservative matrix's prior tax read as
/// containment. It now completes in both profiles, and the engine's own
/// account of the decision (bd-reality-20260923-26n9r.5) travels in the
/// report: the selector's choice, the final Allow, and the posterior behind
/// it. No guest program reaches a 91-95 verdict after that fix; the
/// containment note's wording is exercised only when one does.
#[test]
fn benign_json_heavy_run_completes_and_the_engine_explains_the_allow() {
    // Twenty round trips now execute only 946,717 instructions. Keep the
    // million-instruction stress floor and the same exact output in both lanes.
    const JSON_HEAVY_APP: &str = "const rows = [];\n\
        for (let i = 0; i < 2000; i++) rows.push({ id: i, name: 'row-' + i, tags: ['a', 'b'], ok: i % 2 === 0 });\n\
        let t = '';\n\
        for (let r = 0; r < 24; r++) t = JSON.stringify(JSON.parse(JSON.stringify(rows)));\n\
        console.log(t.length);\n";

    let (dir, balanced) = run_app(JSON_HEAVY_APP, &["--json"]);
    let strict = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "strict",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn strict run");
    let strict = RunOutcome {
        exit_code: strict.status.code(),
        stdout: String::from_utf8_lossy(&strict.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&strict.stderr).into_owned(),
    };

    for (policy, outcome) in [("balanced", &balanced), ("strict", &strict)] {
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "{policy}: benign run must complete; stdout=\n{}\nstderr=\n{}",
            outcome.stdout,
            outcome.stderr
        );
        let report = last_json_document(&outcome.stdout);
        assert!(
            report.get("containment_verdict").is_none(),
            "{policy}: {report}"
        );
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], "112781\n");

        let decision = &report["dispatch"]["engine_decision"];
        assert_eq!(
            decision["containment_action"], "allow",
            "{policy}: {decision}"
        );
        assert_eq!(decision["risk_state"], "benign", "{policy}: {decision}");
        assert!(
            decision["selector_action"]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "{policy}: selector action missing: {decision}"
        );
        assert!(
            decision["decision_rationale"]
                .as_str()
                .is_some_and(|value| value.contains("benign_completion_downgrade=")),
            "{policy}: signed rationale missing: {decision}"
        );
        let posterior_total: i64 = [
            "posterior_benign_millionths",
            "posterior_anomalous_millionths",
            "posterior_malicious_millionths",
            "posterior_unknown_millionths",
        ]
        .iter()
        .map(|field| decision[*field].as_i64().expect("posterior component"))
        .sum();
        assert!(
            (999_000..=1_001_000).contains(&posterior_total),
            "{policy}: posterior must be a distribution: {decision}"
        );
        assert!(decision["instructions_executed"].as_u64().unwrap_or(0) > 1_000_000);
    }
}

#[test]
fn receipt_rotation_returns_a_path_accepted_by_authenticated_incident_capture() -> anyhow::Result<()>
{
    use anyhow::Context as _;

    let (dir, first) = run_app(COMPUTE_APP, &["--json"]);
    assert_eq!(first.exit_code, Some(0), "{}", first.stderr);
    let first_report: Value = serde_json::from_str(&first.stdout)?;
    let first_path = first_report["receipt_path"]
        .as_str()
        .context("first path")?;
    let original = dir.path().join(first_path);
    let root = dir.path().join(".franken-node/state/execution-receipts");
    // Simulate a clock rollback without depending on random receipt ID order.
    // Keep an actual receipt in the later day so the next run rotates itself.
    let future = root.join("9999-12-31");
    std::fs::rename(original.parent().context("first day")?, &future)?;
    let second = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--json",
            "--capture-replay",
            "--frozen-modules",
        ])
        .env_remove("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE")
        .env("FRANKEN_NODE_OBSERVABILITY_MAX_RECEIPTS", "1")
        .current_dir(dir.path())
        .output()?;
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let report: Value = serde_json::from_slice(&second.stdout)?;
    let returned = report["receipt_path"].as_str().context("rotated path")?;
    let actual = dir.path().join(returned);
    assert!(actual.starts_with(root.join("archive")), "{returned}");
    let filename = original.file_name().context("first filename")?;
    assert!(future.join(filename).is_file());
    let persisted: Value = serde_json::from_slice(&std::fs::read(actual)?)?;
    assert_eq!(persisted, report["receipt"]);
    let (capture, captured) = run_workspace_json(
        dir.path(),
        &["incident", "capture", "--from-run", returned, "--json"],
    );
    assert_eq!(capture.exit_code, Some(0), "{}", capture.stderr);
    assert_eq!(captured["receipt_id"], persisted["receipt_id"]);
    assert_eq!(captured["verification"]["receipt_binding"], "authenticated");
    Ok(())
}

/// bd-reality-20260923-26n9r.15 deliverable 6: every `run` in an initialized
/// workspace appends a signed, hash-chained entry to the durable evidence
/// ledger, signed with the receipt key `init` provisioned.
#[test]
fn runs_append_signed_chained_entries_to_the_durable_evidence_ledger() {
    use frankenengine_node::observability::evidence_ledger::{
        EvidenceEntry, evidence_entry_hash_hex, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;

    let (dir, first) = run_app(COMPUTE_APP, &["--json"]);
    assert_eq!(first.exit_code, Some(0), "stderr=\n{}", first.stderr);
    let first_report: Value = serde_json::from_str(&first.stdout).expect("first run --json");
    let second = Command::new(franken_node_bin())
        .args([
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            franken_node_bin(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("spawn second run");
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_report: Value = serde_json::from_slice(&second.stdout).expect("second run --json");

    let store = DurableEvidenceLedger::open_default(dir.path()).expect("open evidence ledger");
    let entries = store
        .entries_json()
        .expect("read evidence ledger")
        .iter()
        .map(|json| serde_json::from_str::<EvidenceEntry>(json).expect("stored evidence entry"))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 2, "one entry per run");

    let seed_hex =
        std::fs::read_to_string(dir.path().join(".franken-node/keys/receipt-signing.key"))
            .expect("init-provisioned receipt key");
    let seed: [u8; 32] = hex::decode(seed_hex.trim())
        .expect("hex seed")
        .try_into()
        .expect("32-byte seed");
    let verifying_key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    for (entry, report) in entries.iter().zip([&first_report, &second_report]) {
        assert!(
            entry.signature.starts_with("chain-v1:"),
            "durable run signatures must bind their actual predecessor"
        );
        verify_evidence_entry(entry, &verifying_key).expect("entry signature verifies");
        assert_eq!(
            entry.decision_id,
            report["receipt"]["receipt_id"]
                .as_str()
                .expect("receipt id")
        );
        assert_eq!(entry.payload["exit_code"], 0);
        assert_eq!(
            entry.payload["receipt_hash"],
            report["receipt"]["receipt_hash"]
        );
    }
    assert_eq!(
        entries[0].prev_entry_hash, "",
        "first entry starts the chain"
    );
    assert_eq!(
        entries[1].prev_entry_hash,
        evidence_entry_hash_hex(&entries[0]),
        "second entry links to the first"
    );

    // A tampered payload no longer verifies.
    let mut tampered = entries[1].clone();
    tampered.payload["exit_code"] = serde_json::json!(1);
    assert!(verify_evidence_entry(&tampered, &verifying_key).is_err());
    let mut relinked = entries[1].clone();
    relinked.prev_entry_hash.clear();
    assert!(
        verify_evidence_entry(&relinked, &verifying_key).is_err(),
        "a later real run cannot be relinked into a new genesis"
    );

    // init also wrote the matching public key.
    let public_key =
        std::fs::read_to_string(dir.path().join(".franken-node/keys/receipt-signing.pub"))
            .expect("init-provisioned receipt public key");
    assert_eq!(public_key.trim(), hex::encode(verifying_key.to_bytes()));

    // The CLI verifies the same durable ledger: the chain alone is
    // "unproven" (exit 1); with the public key it is "valid" (exit 0).
    let verify = |extra: &[&str]| {
        let mut args = vec![
            "verify",
            "transparency-log",
            ".franken-node/state/evidence-ledger.db",
            "--json",
        ];
        args.extend_from_slice(extra);
        let output = Command::new(franken_node_bin())
            .args(&args)
            .current_dir(dir.path())
            .output()
            .expect("spawn verify transparency-log");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "verify transparency-log --json: {err}; stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output.status.code(), report)
    };
    let (code, report) = verify(&[]);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "unproven");
    assert_eq!(report["total_entries"], 2);
    assert_eq!(report["hash_chain_errors"], serde_json::json!([]));
    let (code, report) = verify(&["--public-key", ".franken-node/keys/receipt-signing.pub"]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["status"], "valid");
    assert_eq!(report["signatures_verified"], true);
    assert_eq!(report["chain_links_authenticated"], true);
    assert_eq!(report["unbound_signature_entries"], serde_json::json!([]));
    assert_eq!(report["head_hash"], evidence_entry_hash_hex(&entries[1]));
}

#[test]
fn transparency_log_authenticates_predecessors_and_checks_a_retained_head() {
    use frankenengine_node::observability::evidence_ledger::{
        EvidenceEntry, evidence_entry_hash_hex, sign_chained_evidence_entry, sign_evidence_entry,
        test_entry, verify_evidence_entry,
    };

    let dir = tempfile::TempDir::new().expect("transparency fixture workspace");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[38_u8; 32]);
    let verifying_key = signing_key.verifying_key();
    std::fs::write(
        dir.path().join("receipt.pub"),
        hex::encode(verifying_key.to_bytes()),
    )
    .expect("write independently supplied public key");
    let make_chain = |chained: bool| {
        let mut entries = Vec::new();
        let mut previous_hash = String::new();
        for (decision_id, epoch) in [("A", 1), ("B", 2), ("C", 3)] {
            let mut entry = test_entry(decision_id, epoch);
            entry.prev_entry_hash = previous_hash;
            if chained {
                sign_chained_evidence_entry(&mut entry, &signing_key);
            } else {
                sign_evidence_entry(&mut entry, &signing_key);
            }
            verify_evidence_entry(&entry, &verifying_key).expect("actual fixture signature");
            previous_hash = evidence_entry_hash_hex(&entry);
            entries.push(entry);
        }
        entries
    };
    let write_log = |name: &str, entries: &[EvidenceEntry]| {
        let jsonl = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("serialize signed entry"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        std::fs::write(dir.path().join(name), &jsonl).expect("write independent candidate log");
        jsonl
    };
    let verify = |name: &str, expected_head: Option<&str>| {
        let mut args = vec![
            "verify",
            "transparency-log",
            name,
            "--public-key",
            "receipt.pub",
            "--json",
        ];
        if let Some(expected_head) = expected_head {
            args.extend(["--expected-head-hash", expected_head]);
        }
        let (outcome, report) = run_workspace_json(dir.path(), &args);
        assert_eq!(
            report["schema_version"],
            "franken-node/verify-transparency-log-cli/v1"
        );
        (outcome.exit_code, report)
    };

    let entries = make_chain(true);
    let original = write_log("original-abc.jsonl", &entries);
    let original_head = evidence_entry_hash_hex(&entries[2]);
    let (code, report) = verify("original-abc.jsonl", None);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["status"], "valid");
    assert_eq!(report["total_entries"], 3);
    assert_eq!(report["signatures_verified"], true);
    assert_eq!(report["chain_links_authenticated"], true);
    assert_eq!(report["unbound_signature_entries"], serde_json::json!([]));
    assert_eq!(report["head_hash"], original_head);
    assert_eq!(report["total_errors"], 0);
    let (code, report) = verify("original-abc.jsonl", Some(&original_head));
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["checkpoint_verified"], true);
    assert_eq!(report["checkpoint_errors"], serde_json::json!([]));

    // An attacker can recompute the visible link after omitting B. The
    // retained C signature must still expose the changed predecessor.
    let mut relinked = vec![entries[0].clone(), entries[2].clone()];
    relinked[1].prev_entry_hash = evidence_entry_hash_hex(&relinked[0]);
    write_log("forged-ac.jsonl", &relinked);
    let (code, report) = verify("forged-ac.jsonl", None);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "invalid");
    assert_eq!(report["total_entries"], 2);
    assert_eq!(report["hash_chain_errors"], serde_json::json!([]));
    assert_eq!(report["signature_errors"].as_array().unwrap().len(), 1);
    assert_eq!(report["total_errors"], 1);
    assert_eq!(report["chain_links_authenticated"], false);
    assert_eq!(report["unbound_signature_entries"], serde_json::json!([]));

    // Legacy signatures remain valid for entry contents, but cannot prove
    // which predecessor was present when those contents were signed.
    let legacy = make_chain(false);
    write_log("legacy-abc.jsonl", &legacy);
    let (code, report) = verify("legacy-abc.jsonl", None);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "unproven");
    assert_eq!(report["total_entries"], 3);
    assert_eq!(report["signatures_verified"], true);
    assert_eq!(report["hash_chain_errors"], serde_json::json!([]));
    assert_eq!(report["signature_errors"], serde_json::json!([]));
    assert_eq!(report["total_errors"], 0);
    assert_eq!(report["chain_links_authenticated"], false);
    assert_eq!(
        report["unbound_signature_entries"],
        serde_json::json!([0, 1, 2])
    );

    // A retained suffix has genuine signatures and an internally consistent
    // B-to-C link, but B's signed predecessor is not the required genesis.
    write_log("missing-genesis-bc.jsonl", &entries[1..]);
    let (code, report) = verify("missing-genesis-bc.jsonl", None);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "invalid");
    assert_eq!(report["signature_errors"], serde_json::json!([]));
    assert_eq!(report["hash_chain_errors"].as_array().unwrap().len(), 1);
    assert_eq!(report["chain_links_authenticated"], false);

    // A genuine older prefix is a valid retained chain. Only a separately
    // retained head can distinguish it from the later complete ABC history.
    write_log("older-prefix-ab.jsonl", &entries[..2]);
    let older_head = evidence_entry_hash_hex(&entries[1]);
    let (code, report) = verify("older-prefix-ab.jsonl", None);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["status"], "valid");
    assert_eq!(report["chain_links_authenticated"], true);
    assert_eq!(report["head_hash"], older_head);
    let (code, report) = verify("older-prefix-ab.jsonl", Some(&original_head));
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "invalid");
    assert_eq!(report["hash_chain_errors"], serde_json::json!([]));
    assert_eq!(report["signature_errors"], serde_json::json!([]));
    assert_eq!(report["head_hash"], older_head);
    assert_eq!(report["checkpoint_verified"], false);
    assert_eq!(report["checkpoint_errors"].as_array().unwrap().len(), 1);
    assert_eq!(report["total_errors"], 1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("original-abc.jsonl"))
            .expect("read preserved original log"),
        original,
        "all tampered candidates are separate files; the original remains intact"
    );
}

/// bd-reality-20260923-26n9r.15 deliverable 6: operator trust decisions and
/// preflight refusals land in the same signed, hash-chained ledger as runs.
#[test]
fn revoke_and_preflight_denial_append_to_the_evidence_ledger() {
    use frankenengine_node::observability::evidence_ledger::{
        DecisionKind, EvidenceEntry, evidence_entry_hash_hex,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;

    let dir = tempfile::TempDir::new().expect("tempdir");
    let cli = |args: &[&str]| {
        Command::new(franken_node_bin())
            .args(args)
            .current_dir(dir.path())
            .output()
            .expect("spawn franken-node")
    };
    assert!(
        cli(&["init", "--profile", "balanced", "--out-dir", "."])
            .status
            .success()
    );
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"ledger-app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}"#,
    )
    .expect("write package.json");
    std::fs::write(dir.path().join("app.js"), COMPUTE_APP).expect("write app");
    let scan = cli(&["trust", "scan", "."]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let revoke = cli(&["trust", "revoke", "npm:left-pad"]);
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    let run = cli(&[
        "run",
        "app.js",
        "--policy",
        "balanced",
        "--runtime",
        "franken-engine",
        "--engine-bin",
        franken_node_bin(),
    ]);
    assert!(
        !run.status.success(),
        "a revoked dependency must block the run: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let entries = DurableEvidenceLedger::open_default(dir.path())
        .expect("open evidence ledger")
        .entries_json()
        .expect("read evidence ledger")
        .iter()
        .map(|json| serde_json::from_str::<EvidenceEntry>(json).expect("evidence entry"))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 2, "revoke + preflight denial: {entries:?}");
    assert_eq!(
        entries[0].schema_version,
        "franken-node/trust-decision-evidence/v1"
    );
    assert_eq!(entries[0].decision_kind, DecisionKind::Deny);
    assert_eq!(entries[0].payload["action"], "revoke");
    assert_eq!(entries[0].payload["extension_id"], "npm:left-pad");
    assert_eq!(
        entries[1].schema_version,
        "franken-node/run-preflight-denial-evidence/v1"
    );
    assert_eq!(entries[1].decision_kind, DecisionKind::Deny);
    assert_eq!(
        entries[1].prev_entry_hash,
        evidence_entry_hash_hex(&entries[0])
    );

    let verify = cli(&[
        "verify",
        "transparency-log",
        ".franken-node/state/evidence-ledger.db",
        "--public-key",
        ".franken-node/keys/receipt-signing.pub",
        "--json",
    ]);
    let report: Value = serde_json::from_slice(&verify.stdout).expect("verify --json");
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(verify.status.code(), Some(0));
}

#[test]
fn wall_clock_mode_real_and_clock_epoch_override_record_and_replay_deterministically() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let init = Command::new(franken_node_bin())
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(dir.path())
        .output()
        .expect("init");
    assert!(init.status.success());

    std::fs::write(
        dir.path().join("clock.js"),
        "const s = Date.now();\nsetTimeout(() => console.log(s, Date.now() - s >= 20), 20);\n",
    )
    .expect("write clock.js");

    // 1. Default virtual mode starts at 1767225600000 and advances across timers.
    let virt = Command::new(franken_node_bin())
        .args(["run", "clock.js", "--policy", "balanced", "--console-only"])
        .current_dir(dir.path())
        .output()
        .expect("virtual run");
    assert_eq!(virt.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&virt.stdout),
        "1767225600000 true\n"
    );

    // 2. Real wall-clock mode seeds Date.now() from host time, records clock_epoch_ms
    //    in engine_decision, and replays deterministically offline.
    let before_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix time")
            .as_millis(),
    )
    .expect("i64 ms");
    let real_run = Command::new(franken_node_bin())
        .args([
            "run",
            "clock.js",
            "--policy",
            "balanced",
            "--capture-replay",
            "--json",
        ])
        .env("FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE", "real")
        .current_dir(dir.path())
        .output()
        .expect("real-mode run");
    let after_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix time")
            .as_millis(),
    )
    .expect("i64 ms");
    assert_eq!(
        real_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&real_run.stderr)
    );
    let real_json: Value = serde_json::from_slice(&real_run.stdout).expect("real run json");
    let recorded_epoch = real_json["dispatch"]["engine_decision"]["clock_epoch_ms"]
        .as_i64()
        .expect("clock_epoch_ms recorded");
    assert!(
        recorded_epoch >= before_ms - 1_000 && recorded_epoch <= after_ms + 1_000,
        "recorded_epoch={recorded_epoch} not in [{before_ms}, {after_ms}]"
    );
    assert_eq!(
        real_json["dispatch"]["captured_output"]["stdout"].as_str(),
        Some(format!("{recorded_epoch} true\n").as_str())
    );

    // Export incident bundle and verify offline native replay (--execute) reproduces
    // the exact real-mode Date.now() timestamp.
    let receipt_id = real_json["receipt"]["receipt_id"]
        .as_str()
        .expect("receipt_id");
    let capture_out = Command::new(franken_node_bin())
        .args(["incident", "capture", "--from-run", receipt_id, "--json"])
        .current_dir(dir.path())
        .output()
        .expect("incident capture");
    assert!(
        capture_out.status.success(),
        "capture failed: stdout={} stderr={}",
        String::from_utf8_lossy(&capture_out.stdout),
        String::from_utf8_lossy(&capture_out.stderr)
    );
    let capture_json: Value = serde_json::from_slice(&capture_out.stdout).expect("capture json");
    assert_eq!(capture_json["native_replay_available"], Value::Bool(true));
    let incident_id = capture_json["incident_id"].as_str().expect("incident_id");
    let bundle_out = Command::new(franken_node_bin())
        .args([
            "incident",
            "bundle",
            "--id",
            incident_id,
            "--verify",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("incident bundle");
    assert!(
        bundle_out.status.success(),
        "bundle failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bundle_out.stdout),
        String::from_utf8_lossy(&bundle_out.stderr)
    );
    let bundle_name = format!("{incident_id}.fnbundle");
    let replay_out = Command::new(franken_node_bin())
        .args([
            "incident",
            "replay",
            "--bundle",
            &bundle_name,
            "--execute",
            "--trusted-public-key",
            ".franken-node/keys/receipt-signing.pub",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("incident replay");
    assert!(
        replay_out.status.success(),
        "replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout).expect("replay json");
    assert_eq!(
        replay_json["replay_result"]["matched"],
        Value::Bool(true),
        "{replay_json}"
    );
    assert_eq!(
        replay_json["execution_result"]["matched"],
        Value::Bool(true),
        "{replay_json}"
    );
    assert_eq!(
        replay_json["execution_result"]["console_match"],
        Value::Bool(true),
        "{replay_json}"
    );

    // 3. Combining wall_clock_mode = "real" with clock_epoch_ms fails closed.
    let invalid = Command::new(franken_node_bin())
        .args(["run", "clock.js", "--policy", "balanced", "--console-only"])
        .env("FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE", "real")
        .env("FRANKEN_NODE_RUNTIME_CLOCK_EPOCH_MS", "1700000000000")
        .current_dir(dir.path())
        .output()
        .expect("invalid clock config");
    assert!(!invalid.status.success());
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("runtime.clock_epoch_ms"),
        "stderr={}",
        String::from_utf8_lossy(&invalid.stderr)
    );
}
