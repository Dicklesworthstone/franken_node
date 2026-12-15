//! Check the pinned five-repository build against a real native run.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn cli(project: &Path, state: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .current_dir(project)
        .env("XDG_STATE_HOME", state)
        .env("XDG_CONFIG_HOME", state.join("config"))
        .env_remove("FRANKEN_NODE_PROFILE")
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .args(args)
        .output()
        .expect("start franken-node");
    assert!(output.status.success(), "{args:?} failed: {output:?}");
    output
}

fn health(project: &Path, state: &Path) -> Value {
    let output = cli(
        project,
        state,
        &["ops", "health-check", "--json", "--structured-logs-jsonl"],
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("health stdout");
    assert_eq!(
        report["schema_version"],
        "franken-node/ops-health-check-cli/v1"
    );
    assert_eq!(report["command"], "ops.health-check");
    let logs = std::str::from_utf8(&output.stderr).expect("health JSONL");
    assert_eq!(logs.lines().count(), 1, "{logs}");
    let event: Value = serde_json::from_str(logs).expect("health event");
    assert_eq!(event["event_code"], "OPS_HEALTH_CHECK");
    assert_eq!(event["report"], report);
    report
}

fn expected_node_commit() -> String {
    if let Some(declared) = option_env!("FRANKEN_NODE_SOURCE_GIT_SHA") {
        return declared.to_owned();
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(
        workspace.join(".git").exists(),
        "declare FRANKEN_NODE_SOURCE_GIT_SHA for staged builds"
    );
    let output = Command::new("git")
        .current_dir(workspace)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()
        .expect("resolve workspace HEAD");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn assert_pinned_revisions(report: &Value) {
    // Read the release inputs independently of build.rs and its emitted env.
    let node = expected_node_commit();
    let engine = include_str!("../../../.github/workflows/dist.yml")
        .lines()
        .find_map(|line| line.trim().strip_prefix("FRANKEN_ENGINE_REVISION: "))
        .expect("engine release pin");
    let mut pins = std::collections::BTreeMap::from([("franken_engine", engine)]);
    for line in include_str!("../../../packaging/source-siblings.tsv").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (repo, sha) = line.split_once('\t').expect("repo and lock SHA");
        assert!(pins.insert(repo, sha).is_none(), "duplicate pin {repo}");
    }
    assert_eq!(pins.len(), 4);
    for sha in pins.values().copied().chain([node.as_str()]) {
        assert_eq!(sha.len(), 40);
        assert!(
            sha.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }
    assert_eq!(report["git_sha"], node);
    assert_eq!(report["source_revision"]["franken_node_commit"], node);
    assert_eq!(report["source_revision"]["franken_engine_commit"], engine);
    assert_eq!(report["sibling_git_shas"], serde_json::json!(pins));
}

#[test]
fn ops_health_check_binds_real_evidence_to_the_pinned_build() {
    let project = tempfile::tempdir().expect("project");
    let state = tempfile::tempdir().expect("isolated runtime state");
    let (root, home) = (project.path(), state.path());
    let empty = health(root, home);
    assert_eq!(empty["pass"], false);
    assert!(empty["last_successful_evidence_ledger_flush_timestamp"].is_null());

    std::fs::write(root.join("app.js"), "console.log('health evidence');\n").unwrap();
    cli(
        root,
        home,
        &["init", "--profile", "balanced", "--out-dir", "."],
    );
    let run = cli(
        root,
        home,
        &[
            "run",
            "app.js",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--console-only",
        ],
    );
    assert_eq!(run.stdout, b"health evidence\n");
    let persisted = health(root, home);
    assert_eq!(persisted["pass"], true);
    let timestamp = persisted["last_successful_evidence_ledger_flush_timestamp"]
        .as_str()
        .expect("run created durable evidence");
    chrono::DateTime::parse_from_rfc3339(timestamp).expect("flush timestamp");
    assert_pinned_revisions(&persisted);
    assert_eq!(empty["git_sha"], persisted["git_sha"]);
    assert_eq!(empty["sibling_git_shas"], persisted["sibling_git_shas"]);

    let plain = cli(root, home, &["ops", "health-check"]);
    assert!(plain.stderr.is_empty(), "structured events require opt-in");
    let text = std::str::from_utf8(&plain.stdout).expect("human health report");
    assert!(text.contains("ops health-check: pass=true"));
    assert!(text.contains(&format!("git_sha={}", expected_node_commit())));
}
