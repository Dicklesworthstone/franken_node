//! End-to-end integration tests for the remotecap CLI command.
//!
//! These tests exercise the remotecap CLI through real subprocess invocation
//! to verify capability token issuance, validation, and error handling.

use assert_cmd::Command;
use insta::{Settings, assert_json_snapshot};
use serde_json::Value;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const BINARY_UNDER_TEST: &str = env!("CARGO_BIN_EXE_franken-node");

/// Test helper to create a temporary workspace for capability operations.
///
/// `remotecap issue` is a Dangerous-tier action gated on a recorded
/// revocation frontier, so the workspace is bootstrapped the way an operator
/// would: `init` (empty trust registry), then `trust sync --force`, which
/// records the frontier after a clean refresh (no cards means no fetches).
fn setup_test_workspace() -> TempDir {
    let workspace = TempDir::new().expect("Failed to create temp directory");
    for args in [
        &["init", "--profile", "balanced", "--out-dir", "."][..],
        &["trust", "sync", "--force"][..],
    ] {
        let output = std::process::Command::new(BINARY_UNDER_TEST)
            .args(args)
            .current_dir(workspace.path())
            .output()
            .expect("spawn franken-node workspace bootstrap");
        assert!(
            output.status.success(),
            "workspace bootstrap `{}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    workspace
}

/// Test helper to run remotecap commands with standard arguments
fn remotecap_cmd() -> Command {
    let mut cmd = Command::new(BINARY_UNDER_TEST);
    cmd.arg("remotecap");
    // bd-rjc2m: issuance requires an explicit operator signing key
    // (FRANKEN_NODE_REMOTECAP_KEY, fail-closed); supply the suite's fixture
    // key for every invocation, matching the inline env used by the tests
    // that already pass.
    cmd.env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");
    cmd
}

fn write_json(path: &std::path::Path, value: &Value) {
    fs::write(
        path,
        serde_json::to_vec_pretty(value).expect("serialize json"),
    )
    .expect("write json");
}

fn with_json_snapshot_settings<R>(assertion: impl FnOnce() -> R) -> R {
    let mut settings = Settings::clone_current();
    settings.set_snapshot_path(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/goldens/remotecap_cli"),
    );
    settings.set_prepend_module_to_snapshot(false);
    settings.set_omit_expression(true);
    settings.bind(assertion)
}

fn canonicalize_remotecap_json(mut value: Value) -> Value {
    fn scrub(value: &mut Value) {
        match value {
            Value::Array(items) => {
                for item in items {
                    scrub(item);
                }
            }
            Value::Object(map) => {
                for (key, nested) in map {
                    match key.as_str() {
                        "token_id" => *nested = Value::String("[token-id]".to_string()),
                        "signature" => *nested = Value::String("[signature]".to_string()),
                        "issued_at_epoch_secs"
                        | "expires_at_epoch_secs"
                        | "timestamp_epoch_secs" => *nested = Value::from(0),
                        _ => scrub(nested),
                    }
                }
            }
            _ => {}
        }
    }

    scrub(&mut value);
    value
}

fn issue_token(workspace: &TempDir) -> Value {
    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--ttl")
        .arg("1h")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().success().get_output().stdout.clone();
    serde_json::from_slice(&output).expect("issue output should be json")
}

fn issue_json_error(workspace: &Path) -> String {
    let mut cmd = remotecap_cmd();
    cmd.args([
        "issue",
        "--scope",
        "network_egress",
        "--endpoint",
        "https://api.example.com",
        "--ttl",
        "1h",
        "--operator-approved",
        "--json",
    ])
    .current_dir(workspace);
    let output = cmd.assert().failure().get_output().clone();
    let payload: Value =
        serde_json::from_slice(&output.stdout).expect("denied issue --json must be JSON");
    assert_eq!(payload["command"].as_str(), Some("remotecap.issue"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    payload["error"].as_str().unwrap_or_default().to_string()
}

#[test]
fn remotecap_issue_denied_without_recorded_revocation_frontier() {
    let workspace = TempDir::new().expect("tempdir");
    let init = std::process::Command::new(BINARY_UNDER_TEST)
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(workspace.path())
        .output()
        .expect("spawn init");
    assert!(init.status.success(), "init failed");

    let error = issue_json_error(workspace.path());
    assert!(
        error.contains("no revocation frontier has been recorded")
            && error.contains("trust sync --force"),
        "issue without a frontier must fail closed and name the fix, got: {error}"
    );
}

#[test]
fn remotecap_issue_denied_when_revocation_frontier_is_stale() {
    let workspace = setup_test_workspace();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    // Re-record the frontier, signed with this workspace's registry key, as it
    // would stand one hour after the last clean `trust sync --force`: past
    // the 300s Dangerous-tier bound.
    let config =
        frankenengine_node::config::Config::load(&workspace.path().join("franken_node.toml"))
            .expect("load workspace config");
    frankenengine_node::supply_chain::trust_card_registry_store::record_revocation_frontier(
        &frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path(
            workspace.path(),
        ),
        &config.trust,
        now - 3_600,
        "test: trust sync --force an hour ago",
    )
    .expect("record aged frontier");

    let error = issue_json_error(workspace.path());
    assert!(
        error.contains("RF_STALE_FRONTIER") && error.contains("max 300s"),
        "issue behind a stale frontier must fail closed, got: {error}"
    );
}

#[test]
fn remotecap_issue_is_not_blocked_by_an_aged_local_revocation_list() {
    // The local revoked-token list is authoritative, not a replica: a revoke
    // an hour ago must not make every later issuance look stale.
    let workspace = setup_test_workspace();
    let issue = issue_token(&workspace);
    let token_path = workspace.path().join("capability.json");
    write_json(&token_path, &issue["token"]);
    remotecap_cmd()
        .args(["revoke", "--token-file"])
        .arg(&token_path)
        .arg("--json")
        .current_dir(workspace.path())
        .assert()
        .success();

    let state_path = workspace.path().join(".franken-node/remotecap/state.db");
    let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3_600);
    fs::File::options()
        .write(true)
        .open(&state_path)
        .expect("revocation state written by revoke")
        .set_modified(hour_ago)
        .expect("backdate revocation state");

    let reissued = issue_token(&workspace);
    assert_eq!(
        reissued["command"].as_str(),
        Some("remotecap.issue"),
        "issuance after an aged revoke must succeed, got {reissued}"
    );
}

#[test]
fn remotecap_lifecycle_issue_use_revoke_uses_real_subprocesses() {
    let workspace = setup_test_workspace();
    let issue = issue_token(&workspace);
    let token_path = workspace.path().join("capability.json");
    write_json(&token_path, &issue["token"]);

    let mut use_cmd = remotecap_cmd();
    use_cmd
        .arg("use")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let use_output = use_cmd.assert().success().get_output().stdout.clone();
    let use_json: Value = serde_json::from_slice(&use_output).expect("use output should be json");
    assert_eq!(use_json["allowed"].as_bool(), Some(true));
    assert_eq!(use_json["dry_run"].as_bool(), Some(true));
    assert_eq!(use_json["request_executed"].as_bool(), Some(false));
    assert_eq!(
        use_json["schema_version"].as_str(),
        Some("franken-node/remotecap-use-cli/v1")
    );
    assert_eq!(
        use_json["audit_event"]["event_code"].as_str(),
        Some("REMOTECAP_CONSUMED")
    );

    let mut revoke_cmd = remotecap_cmd();
    revoke_cmd
        .arg("revoke")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let revoke_output = revoke_cmd.assert().success().get_output().stdout.clone();
    let revoke_json: Value =
        serde_json::from_slice(&revoke_output).expect("revoke output should be json");
    assert_eq!(revoke_json["revoked"].as_bool(), Some(true));
    assert_eq!(
        revoke_json["audit_event"]["event_code"].as_str(),
        Some("REMOTECAP_REVOKED")
    );

    let mut denied_cmd = remotecap_cmd();
    denied_cmd
        .arg("use")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let denied = denied_cmd.assert().failure().get_output().clone();
    let denied_json: Value =
        serde_json::from_slice(&denied.stdout).expect("revoked use --json stdout must be JSON");
    assert_eq!(
        denied_json["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(denied_json["command"].as_str(), Some("remotecap.use"));
    assert_eq!(denied_json["ok"].as_bool(), Some(false));
    let error = denied_json["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("REMOTECAP_REVOKED"),
        "expected revoked denial in JSON, got {denied_json}"
    );
    let stderr = std::str::from_utf8(&denied.stderr).expect("stderr should be utf8");
    assert!(
        !stderr.contains("Error: REMOTECAP_REVOKED"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn rejected_revocations_leave_an_authentic_token_usable() {
    let workspace = setup_test_workspace();
    let issued = issue_token(&workspace);
    let path = workspace.path().join("issued.json");
    write_json(&path, &issued);
    let changed = workspace.path().join("changed.json");
    let mut invalid = issued["token"].clone();
    invalid["issuer_identity"] = Value::String("different operator".into());
    write_json(&changed, &invalid);
    for (candidate, key) in [
        (&path, "other-operator-remotecap-key"),
        (&changed, "remotecap-cli-e2e-key"),
    ] {
        let output = remotecap_cmd()
            .current_dir(workspace.path())
            .env("FRANKEN_NODE_REMOTECAP_KEY", key)
            .args(["revoke", "--json", "--token-file"])
            .arg(candidate)
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let denied: Value = serde_json::from_slice(&output).expect("revocation error");
        assert_eq!(denied["command"], "remotecap.revoke");
        assert_eq!(denied["ok"], false);
        assert!(
            denied["error"]
                .as_str()
                .unwrap()
                .contains("REMOTECAP_INVALID")
        );
    }
    let result = remotecap_cmd()
        .current_dir(workspace.path())
        .args([
            "verify",
            "--json",
            "--operation",
            "network_egress",
            "--endpoint",
            "https://api.example.com/v1/status",
            "--token-file",
        ])
        .arg(&path)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let verified: Value = serde_json::from_slice(&result).expect("verified token");
    assert_eq!(verified["token_id"], issued["token"]["token_id"]);
    assert_eq!(verified["valid"], true);
}

#[test]
fn concurrent_revoke_processes_preserve_every_denial() {
    let workspace = setup_test_workspace();
    let mut token_paths = Vec::new();
    let mut token_ids = std::collections::BTreeSet::new();
    for index in 0..8 {
        // Issued IDs bind trace identity and timestamps. Give each request a
        // different trace so this test cannot accidentally revoke one token
        // eight times when all issuances happen within the same clock second.
        let output = remotecap_cmd()
            .args([
                "issue",
                "--scope",
                "network_egress",
                "--endpoint",
                "https://api.example.com",
                "--ttl",
                "1h",
                "--operator-approved",
                "--trace-id",
                &format!("parallel-revocation-{index}"),
                "--json",
            ])
            .current_dir(workspace.path())
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let issue: Value = serde_json::from_slice(&output).unwrap();
        assert!(token_ids.insert(issue["token"]["token_id"].as_str().unwrap().to_owned()));
        let token_path = workspace.path().join(format!("capability-{index}.json"));
        write_json(&token_path, &issue["token"]);
        token_paths.push(token_path);
    }

    let state_directory = workspace.path().join(".franken-node/remotecap");
    fs::create_dir_all(&state_directory).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_directory.join("state.db.lock"))
        .unwrap();
    lock.lock().unwrap();
    let mut children = Vec::new();
    for token_path in &token_paths {
        children.push(
            std::process::Command::new(BINARY_UNDER_TEST)
                .args(["remotecap", "revoke", "--token-file"])
                .arg(token_path)
                .arg("--json")
                .current_dir(workspace.path())
                .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn independent revocation process"),
        );
    }
    // Hold every writer at the same cross-process authority boundary, then
    // let them race the first import and subsequent append transactions.
    std::thread::sleep(std::time::Duration::from_millis(100));
    for child in &mut children {
        assert!(
            child.try_wait().unwrap().is_none(),
            "revocation must not acknowledge while another process owns the authority lock"
        );
    }
    lock.unlock().unwrap();
    for child in children {
        let output = child.wait_with_output().expect("wait for revocation");
        assert!(
            output.status.success(),
            "concurrent revoke failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["revoked"], true);
    }
    assert!(state_directory.join("state.db").is_file());
    assert!(state_directory.join("state.db.authority").is_file());
    for token_path in token_paths {
        for command in ["verify", "use"] {
            let output = remotecap_cmd()
                .args([command, "--token-file"])
                .arg(&token_path)
                .args([
                    "--operation",
                    "network_egress",
                    "--endpoint",
                    "https://api.example.com/v1/status",
                    "--json",
                ])
                .current_dir(workspace.path())
                .assert()
                .failure()
                .get_output()
                .stdout
                .clone();
            let denial: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(denial["ok"], false);
            assert!(
                denial["error"]
                    .as_str()
                    .unwrap()
                    .contains("REMOTECAP_REVOKED"),
                "a successful concurrent revoke must remain denied by later independent {command} processes: {denial}"
            );
        }
    }
}

#[test]
fn missing_or_corrupt_revocation_database_denies_cli_authorization() {
    let workspace = setup_test_workspace();
    let issue = issue_token(&workspace);
    let token_path = workspace.path().join("capability.json");
    write_json(&token_path, &issue["token"]);
    let state_path = workspace.path().join(".franken-node/remotecap/state.json");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    // Retain a valid, stale empty JSON source to detect accidental fallback.
    fs::write(&state_path, br#"{"revoked_token_ids":[]}"#).unwrap();
    remotecap_cmd()
        .args(["revoke", "--token-file"])
        .arg(&token_path)
        .arg("--json")
        .current_dir(workspace.path())
        .assert()
        .success();
    fs::rename(
        state_path.with_extension("db"),
        state_path.with_extension("db.saved"),
    )
    .unwrap();

    for corrupt in [false, true] {
        if corrupt {
            fs::write(state_path.with_extension("db"), b"corrupt database").unwrap();
        }
        for command in ["verify", "use", "revoke"] {
            let mut invocation = remotecap_cmd();
            invocation
                .args([command, "--token-file"])
                .arg(&token_path)
                .arg("--json")
                .current_dir(workspace.path());
            if command != "revoke" {
                invocation.args([
                    "--operation",
                    "network_egress",
                    "--endpoint",
                    "https://api.example.com/v1/status",
                ]);
            }
            let output = invocation.assert().failure().get_output().stdout.clone();
            let report: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(report["command"], format!("remotecap.{command}"));
            assert_eq!(report["ok"], false);
            assert!(report.get("authorized").is_none());
            assert!(report.get("revoked").is_none());
        }
    }
    assert_eq!(
        fs::read(&state_path).unwrap(),
        br#"{"revoked_token_ids":[]}"#
    );
}

#[test]
fn remotecap_issue_success() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("network_egress,telemetry_export")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--endpoint")
        .arg("https://metrics.example.com")
        .arg("--ttl")
        .arg("1h")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    // Parse the JSON output
    let json: Value = serde_json::from_str(stdout).expect("Invalid JSON output");

    // Verify the response structure
    assert!(json["token"].is_object(), "Expected token object");
    assert_eq!(json["audit_event"]["event_code"], "REMOTECAP_ISSUED");
    assert_eq!(json["ttl_secs"], 3600);

    let scope = json["token"]["scope"]["operations"].as_array().unwrap();
    assert!(scope.contains(&Value::String("network_egress".to_string())));
    assert!(scope.contains(&Value::String("telemetry_export".to_string())));

    let endpoints = json["token"]["scope"]["endpoint_prefixes"]
        .as_array()
        .unwrap();
    assert!(endpoints.contains(&Value::String("https://api.example.com".to_string())));
    assert!(endpoints.contains(&Value::String("https://metrics.example.com".to_string())));

    with_json_snapshot_settings(|| {
        assert_json_snapshot!("remotecap_issue_json", canonicalize_remotecap_json(json));
    });
}

#[test]
fn remotecap_issue_single_use_token() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("federation_sync")
        .arg("--endpoint")
        .arg("federation://trusted-node")
        .arg("--single-use")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path);

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    let json: Value = serde_json::from_str(stdout).expect("Invalid JSON output");
    assert_eq!(
        json["token"]["single_use"].as_bool(),
        Some(true),
        "Expected single_use flag"
    );
}

#[test]
fn remotecap_verify_authorizes_without_consuming_single_use_token() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut issue_cmd = remotecap_cmd();
    issue_cmd
        .arg("issue")
        .arg("--scope")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--single-use")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let issue_output = issue_cmd.assert().success().get_output().stdout.clone();
    let issue_json: Value = serde_json::from_slice(&issue_output).expect("issue output json");
    let token_path = workspace.path().join("single_use_capability.json");
    write_json(&token_path, &issue_json["token"]);

    for trace_id in ["verify-trace-1", "verify-trace-2"] {
        let mut verify_cmd = remotecap_cmd();
        verify_cmd
            .arg("verify")
            .arg("--token-file")
            .arg(&token_path)
            .arg("--operation")
            .arg("network_egress")
            .arg("--endpoint")
            .arg("https://api.example.com/v1/status")
            .arg("--trace-id")
            .arg(trace_id)
            .arg("--json")
            .current_dir(workspace_path)
            .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

        let verify_output = verify_cmd.assert().success().get_output().stdout.clone();
        let verify_json: Value =
            serde_json::from_slice(&verify_output).expect("verify output json");
        assert_eq!(verify_json["valid"].as_bool(), Some(true));
        assert_eq!(verify_json["authorized"].as_bool(), Some(true));
        assert_eq!(
            verify_json["audit_event"]["event_code"].as_str(),
            Some("REMOTECAP_RECHECK_PASSED")
        );
        assert_eq!(
            verify_json["audit_event"]["trace_id"].as_str(),
            Some(trace_id)
        );
    }

    let mut use_cmd = remotecap_cmd();
    use_cmd
        .arg("use")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let use_output = use_cmd.assert().success().get_output().stdout.clone();
    let use_json: Value = serde_json::from_slice(&use_output).expect("use output json");
    assert_eq!(
        use_json["audit_event"]["event_code"].as_str(),
        Some("REMOTECAP_CONSUMED")
    );

    let mut replay_cmd = remotecap_cmd();
    replay_cmd
        .arg("use")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let replay = replay_cmd.assert().failure().get_output().clone();
    let replay_json: Value =
        serde_json::from_slice(&replay.stdout).expect("replay use --json stdout must be JSON");
    assert_eq!(
        replay_json["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(replay_json["ok"].as_bool(), Some(false));
    let replay_error = replay_json["error"].as_str().unwrap_or_default();
    assert!(
        replay_error.contains("REMOTECAP_REPLAY"),
        "expected replay denial in JSON, got {replay_json}"
    );
    let replay_stderr = std::str::from_utf8(&replay.stderr).expect("replay stderr should be utf8");
    assert!(
        !replay_stderr.contains("Error: REMOTECAP_REPLAY"),
        "--json must not append a second human Error line after the JSON report: {replay_stderr}"
    );
}

#[test]
fn remotecap_issue_missing_scope_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--json")
        .current_dir(workspace_path);

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("issue --json missing --scope must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.issue"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--scope must include at least one operation"),
        "expected missing-scope denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --scope"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_issue_missing_endpoint_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("network_egress")
        .arg("--json")
        .current_dir(workspace_path);

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("issue --json missing --endpoint must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.issue"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--endpoint must include at least one endpoint prefix"),
        "expected missing-endpoint denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --endpoint"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_issue_invalid_scope_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("invalid_operation,unknown_scope")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--json")
        .current_dir(workspace_path);

    let result = cmd.assert().failure();
    let output = result.get_output();
    let payload: Value =
        serde_json::from_slice(&output.stdout).expect("issue --json invalid scope must be JSON");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.issue"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid") || error.contains("unknown"),
        "expected invalid-scope denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_use_mismatched_endpoint_fails() {
    let workspace = setup_test_workspace();
    let issue = issue_token(&workspace);
    let token_path = workspace.path().join("capability.json");
    write_json(&token_path, &issue["token"]);

    let mut cmd = remotecap_cmd();
    cmd.arg("use")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("not-a-valid-url")
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let result = cmd.assert().failure();
    let output = result.get_output();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("use --json mismatched endpoint must be JSON");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("url") || error.contains("endpoint") || error.contains("invalid"),
        "expected endpoint denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_issue_empty_scope_json_emits_error_report() {
    let workspace = setup_test_workspace();
    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg(",")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--json")
        .current_dir(workspace.path());

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value =
        serde_json::from_slice(&output.stdout).expect("issue --json empty scope must be JSON");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.issue"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--scope must include at least one operation"),
        "expected empty-scope denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_use_missing_token_json_emits_error_report() {
    let workspace = setup_test_workspace();
    let missing = workspace.path().join("missing-capability.json");
    let mut cmd = remotecap_cmd();
    cmd.arg("use")
        .arg("--token-file")
        .arg(&missing)
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace.path())
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value =
        serde_json::from_slice(&output.stdout).expect("use --json missing token must be JSON");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.use"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("missing-capability.json") || error.contains("No such file"),
        "expected missing-token denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_use_missing_token_file_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("use")
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("use --json missing --token-file must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.use"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--token-file"),
        "expected missing --token-file denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --token-file"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_verify_missing_token_file_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("verify")
        .arg("--operation")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("verify --json missing --token-file must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.verify"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--token-file"),
        "expected missing --token-file denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --token-file"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_revoke_missing_token_file_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("revoke")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("revoke --json missing --token-file must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.revoke"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--token-file"),
        "expected missing --token-file denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --token-file"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_use_missing_operation_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("use")
        .arg("--token-file")
        .arg("token.json")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("use --json missing --operation must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.use"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--operation"),
        "expected missing --operation denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --operation"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_use_missing_endpoint_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("use")
        .arg("--token-file")
        .arg("token.json")
        .arg("--operation")
        .arg("network_egress")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("use --json missing --endpoint must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.use"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--endpoint"),
        "expected missing --endpoint denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --endpoint"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_verify_missing_operation_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("verify")
        .arg("--token-file")
        .arg("token.json")
        .arg("--endpoint")
        .arg("https://api.example.com/v1/status")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("verify --json missing --operation must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.verify"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--operation"),
        "expected missing --operation denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --operation"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_verify_missing_endpoint_flag_fails() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("verify")
        .arg("--token-file")
        .arg("token.json")
        .arg("--operation")
        .arg("network_egress")
        .arg("--json")
        .current_dir(workspace_path)
        .env("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-e2e-key");

    let output = cmd.assert().failure().get_output().clone();
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("verify --json missing --endpoint must be JSON, not a clap usage dump");
    assert_eq!(
        payload["schema_version"].as_str(),
        Some("franken-node/remotecap-error-cli/v1")
    );
    assert_eq!(payload["command"].as_str(), Some("remotecap.verify"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--endpoint"),
        "expected missing --endpoint denial in JSON, got {payload}"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: --endpoint"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn remotecap_issue_human_output() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("telemetry_export")
        .arg("--endpoint")
        .arg("https://metrics.internal")
        .arg("--ttl")
        .arg("30m")
        .arg("--operator-approved")
        .current_dir(workspace_path);

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    // Human-readable output should contain key information
    assert!(
        stdout.contains("token") || stdout.contains("capability"),
        "Expected token/capability in human output"
    );
    assert!(
        stdout.contains("telemetry_export"),
        "Expected scope in human output"
    );
    assert!(
        stdout.contains("https://metrics.internal"),
        "Expected endpoint in human output"
    );
}

#[test]
fn remotecap_issue_trace_id_propagation() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://external-api.com")
        .arg("--trace-id")
        .arg("test-trace-12345")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path);

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    let json: Value = serde_json::from_str(stdout).expect("Invalid JSON output");

    // Should include trace ID in response
    assert_eq!(json["audit_event"]["trace_id"], "test-trace-12345");
}

#[test]
fn remotecap_help_shows_usage() {
    let mut cmd = remotecap_cmd();
    cmd.arg("--help");

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");
    // bd-rjc2m: about text was rewritten by the honesty relabel
    // (d30ba8122) to describe actual local behavior.
    assert!(
        stdout.contains("Ed25519 capability tokens"),
        "Expected help description"
    );
    assert!(
        stdout.contains("issue"),
        "Expected issue subcommand in help"
    );
    assert!(
        stdout.contains("verify"),
        "Expected verify subcommand in help"
    );
}

#[test]
fn remotecap_issue_help_shows_options() {
    let mut cmd = remotecap_cmd();
    cmd.arg("issue").arg("--help");

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    assert!(stdout.contains("--scope"), "Expected --scope option");
    assert!(stdout.contains("--endpoint"), "Expected --endpoint option");
    assert!(stdout.contains("--ttl"), "Expected --ttl option");
    assert!(
        stdout.contains("--operator-approved"),
        "Expected --operator-approved option"
    );
    assert!(
        stdout.contains("--single-use"),
        "Expected --single-use option"
    );
    assert!(stdout.contains("--json"), "Expected --json option");
}

#[test]
fn remotecap_verify_help_shows_options() {
    let mut cmd = remotecap_cmd();
    cmd.arg("verify").arg("--help");

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    assert!(
        stdout.contains("--token-file"),
        "Expected --token-file option"
    );
    assert!(
        stdout.contains("--operation"),
        "Expected --operation option"
    );
    assert!(stdout.contains("--endpoint"), "Expected --endpoint option");
    assert!(stdout.contains("--trace-id"), "Expected --trace-id option");
    assert!(stdout.contains("--json"), "Expected --json option");
}

#[test]
fn remotecap_issue_with_long_expiry() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("network_egress")
        .arg("--endpoint")
        .arg("https://api.example.com")
        .arg("--ttl")
        .arg("1d")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path);

    let result = cmd.assert().success();
    let output = result.get_output();
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");

    let json: Value = serde_json::from_str(stdout).expect("Invalid JSON output");
    assert!(json["token"].is_object(), "Expected token object");
    assert!(json["token"]["expires_at_epoch_secs"].is_u64());
    assert_eq!(json["ttl_secs"], 86_400);
}

#[test]
fn remotecap_issue_structured_logging() {
    let workspace = setup_test_workspace();
    let workspace_path = workspace.path().to_str().unwrap();

    let mut cmd = remotecap_cmd();
    cmd.arg("issue")
        .arg("--scope")
        .arg("telemetry_export")
        .arg("--endpoint")
        .arg("https://logs.internal")
        .arg("--trace-id")
        .arg("structured-log-test")
        .arg("--operator-approved")
        .arg("--json")
        .current_dir(workspace_path)
        .env("RUST_LOG", "debug"); // Enable debug logging

    let result = cmd.assert().success();
    let output = result.get_output();
    let _stderr = std::str::from_utf8(&output.stderr).expect("Invalid UTF-8");
    let stdout = std::str::from_utf8(&output.stdout).expect("Invalid UTF-8");
    let json: Value = serde_json::from_str(stdout).expect("Invalid JSON output");
    assert_eq!(json["audit_event"]["trace_id"], "structured-log-test");

    // The audit event is the stable structured surface for capability issuance.
}

#[cfg(all(feature = "engine", feature = "http-client"))]
mod invocation {
    use super::*;
    use frankenengine_node::observability::evidence_ledger::{
        EvidenceEntry, evidence_entry_hash_hex, verify_evidence_entry,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    fn issue(workspace: &TempDir, endpoint: &str, operation: &str) -> std::path::PathBuf {
        let output = remotecap_cmd()
            .args([
                "issue",
                "--scope",
                operation,
                "--endpoint",
                endpoint,
                "--single-use",
                "--operator-approved",
                "--json",
            ])
            .current_dir(workspace.path())
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let issued: Value = serde_json::from_slice(&output).unwrap();
        let path = workspace.path().join(format!(
            "invocation-{}.json",
            issued["token"]["token_id"].as_str().unwrap()
        ));
        write_json(&path, &issued);
        path
    }

    fn allow_loopback(workspace: &TempDir, port: u16) {
        let path = workspace.path().join("franken_node.toml");
        let mut config: toml::Value = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let mut entry = toml::map::Map::new();
        entry.insert("host".into(), toml::Value::String("127.0.0.1".into()));
        entry.insert("port".into(), toml::Value::Integer(i64::from(port)));
        entry.insert(
            "reason".into(),
            toml::Value::String("invocation fixture".into()),
        );
        config["security"]["network_policy"]["allowlist"] =
            toml::Value::Array(vec![toml::Value::Table(entry)]);
        fs::write(path, toml::to_string_pretty(&config).unwrap()).unwrap();
    }

    fn invoke(workspace: &TempDir, token: &Path, endpoint: &str) -> Command {
        let mut command = remotecap_cmd();
        command
            .args(["invoke", "--json", "--endpoint", endpoint, "--token-file"])
            .arg(token)
            .current_dir(workspace.path());
        command
    }

    fn peer(
        listener: TcpListener,
        response: &'static [u8],
    ) -> std::thread::JoinHandle<(Vec<u8>, TcpListener)> {
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "invocation did not reach its peer"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            loop {
                if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let head = std::str::from_utf8(&request[..end]).unwrap();
                    let length = head
                        .split("\r\n")
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    if request.len() == end + 4 + length {
                        break;
                    }
                }
                let mut bytes = [0; 4096];
                let count = stream.read(&mut bytes).unwrap();
                assert_ne!(count, 0, "truncated request");
                request.extend_from_slice(&bytes[..count]);
                assert!(request.len() <= 1_060_000);
            }
            stream.write_all(response).unwrap();
            drop(stream);
            (request, listener)
        })
    }

    fn assert_no_connection(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn assert_spent(workspace: &TempDir, token: &Path, endpoint: &str) {
        let output = remotecap_cmd()
            .args([
                "verify",
                "--operation",
                "network_egress",
                "--endpoint",
                endpoint,
                "--token-file",
            ])
            .arg(token)
            .arg("--json")
            .current_dir(workspace.path())
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let report: Value = serde_json::from_slice(&output).unwrap();
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("replay")
        );
    }

    #[test]
    fn invoke_posts_once_and_retains_independently_verifiable_terminal_evidence() {
        let workspace = setup_test_workspace();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        allow_loopback(&workspace, address.port());
        let endpoint = format!("http://{address}/hook");
        let token = issue(&workspace, &endpoint, "network_egress");
        let body_path = workspace.path().join("request.bin");
        fs::write(&body_path, b"event\0\xff").unwrap();
        let server = peer(
            listener,
            b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nok!",
        );
        let output = invoke(&workspace, &token, &endpoint)
            .args(["--method", "POST", "--body-file"])
            .arg(body_path)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let (request, listener) = server.join().unwrap();
        assert!(
            request.starts_with(format!("POST /hook HTTP/1.1\r\nHost: {address}\r\n").as_bytes())
        );
        assert!(request.ends_with(b"event\0\xff"));
        assert!(!request.windows(14).any(|part| part == b"Authorization:"));
        let report: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            report["schema_version"],
            "franken-node/remotecap-invoke-cli/v1"
        );
        assert_eq!(report["ok"], true);
        assert_eq!(report["dispatch_attempted"], true);
        assert_eq!(report["outcome"]["outcome"], "response_observed");
        assert_eq!(report["outcome"]["status"], 201);
        assert_eq!(report["outcome"]["body_base64"], "b2sh");
        assert_eq!(report["evidence_complete"], true);

        let key = fs::read_to_string(
            workspace
                .path()
                .join(".franken-node/keys/receipt-signing.key"),
        )
        .unwrap();
        let seed: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
        let public_key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let prepared: EvidenceEntry =
            serde_json::from_value(report["prepared_entry"].clone()).unwrap();
        let terminal: EvidenceEntry =
            serde_json::from_value(report["terminal_entry"].clone()).unwrap();
        verify_evidence_entry(&prepared, &public_key).unwrap();
        verify_evidence_entry(&terminal, &public_key).unwrap();
        assert_eq!(
            terminal.payload["prepared_entry_hash"],
            evidence_entry_hash_hex(&prepared)
        );
        assert_eq!(
            terminal.payload["request_sha256"],
            report["request"]["request_sha256"]
        );
        assert!(terminal.payload["outcome"].get("body_base64").is_none());
        let mut forged = terminal.clone();
        forged.payload["outcome"]["status"] = Value::from(200);
        assert!(verify_evidence_entry(&forged, &public_key).is_err());
        let store = frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger::open_default(workspace.path()).unwrap();
        let entries = store.entries_json().unwrap();
        for expected in [&prepared, &terminal] {
            assert!(entries.iter().any(|line| {
                serde_json::from_str::<EvidenceEntry>(line).is_ok_and(|entry| entry == *expected)
            }));
        }
        invoke(&workspace, &token, &endpoint).assert().failure();
        assert_no_connection(&listener);
        assert_spent(&workspace, &token, &endpoint);
    }

    #[test]
    fn invoke_rejects_revoked_and_non_egress_capabilities_without_contacting_peer() {
        let workspace = setup_test_workspace();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/hook", listener.local_addr().unwrap());
        allow_loopback(&workspace, listener.local_addr().unwrap().port());
        let wrong_operation = issue(&workspace, &endpoint, "telemetry_export");
        invoke(&workspace, &wrong_operation, &endpoint)
            .assert()
            .failure();
        assert_no_connection(&listener);

        let token = issue(&workspace, &endpoint, "network_egress");
        remotecap_cmd()
            .args(["revoke", "--token-file"])
            .arg(&token)
            .current_dir(workspace.path())
            .assert()
            .success();
        let report: Value = serde_json::from_slice(
            &invoke(&workspace, &token, &endpoint)
                .assert()
                .failure()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("revok")
        );
        assert_no_connection(&listener);
    }

    #[test]
    fn invoke_validates_body_and_receipt_key_before_spending_authority() {
        let workspace = setup_test_workspace();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/hook", listener.local_addr().unwrap());
        allow_loopback(&workspace, listener.local_addr().unwrap().port());
        let token = issue(&workspace, &endpoint, "network_egress");
        let body = workspace.path().join("body.bin");
        fs::write(&body, b"body").unwrap();
        invoke(&workspace, &token, &endpoint)
            .arg("--body-file")
            .arg(body)
            .assert()
            .failure();
        invoke(&workspace, &token, &endpoint)
            .arg("--receipt-signing-key")
            .arg(workspace.path().join("missing-signing.key"))
            .assert()
            .failure();
        assert_no_connection(&listener);
        remotecap_cmd()
            .args([
                "verify",
                "--operation",
                "network_egress",
                "--endpoint",
                &endpoint,
                "--token-file",
            ])
            .arg(token)
            .current_dir(workspace.path())
            .assert()
            .success();
    }

    #[test]
    fn invoke_retains_unknown_outcome_and_spent_token_after_truncated_response() {
        let workspace = setup_test_workspace();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/hook", listener.local_addr().unwrap());
        allow_loopback(&workspace, listener.local_addr().unwrap().port());
        let token = issue(&workspace, &endpoint, "network_egress");
        let server = peer(
            listener,
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npartial",
        );
        let output = invoke(&workspace, &token, &endpoint)
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let (_, listener) = server.join().unwrap();
        let report: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(report["dispatch_attempted"], true);
        assert_eq!(report["outcome"]["outcome"], "indeterminate");
        assert_eq!(report["evidence_complete"], true);
        assert_eq!(
            report["terminal_entry"]["payload"]["outcome"]["outcome"],
            "indeterminate"
        );
        assert_spent(&workspace, &token, &endpoint);
        assert_no_connection(&listener);
    }

    #[test]
    fn invoke_keeps_redirect_as_observed_http_failure_and_never_follows_it() {
        let workspace = setup_test_workspace();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/hook", listener.local_addr().unwrap());
        allow_loopback(&workspace, listener.local_addr().unwrap().port());
        let token = issue(&workspace, &endpoint, "network_egress");
        let server = peer(
            listener,
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n",
        );
        let output = invoke(&workspace, &token, &endpoint)
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let (_, listener) = server.join().unwrap();
        let report: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(report["outcome"]["outcome"], "response_observed");
        assert_eq!(report["outcome"]["status"], 302);
        assert_eq!(report["outcome"]["redirect_not_followed"], true);
        assert_eq!(report["ok"], false);
        assert_eq!(report["evidence_complete"], true);
        assert_spent(&workspace, &token, &endpoint);
        assert_no_connection(&listener);
    }
}
