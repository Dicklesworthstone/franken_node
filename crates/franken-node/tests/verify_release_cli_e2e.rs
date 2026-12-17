use insta::assert_json_snapshot;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use frankenengine_node::supply_chain::artifact_signing::{
    KeyId, build_and_sign_manifest, sign_artifact,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn fixture_artifact_signing_key(label: &[u8]) -> ed25519_dalek::SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"verify_release_cli_e2e_artifact_key_v1:");
    hasher.update(u64::try_from(label.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(label);
    let seed: [u8; 32] = hasher.finalize().into();
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_binary_path() -> PathBuf {
    if let Some(exe) = std::env::var_os("CARGO_BIN_EXE_franken-node") {
        return PathBuf::from(exe);
    }
    repo_root().join("target/debug/franken-node")
}

fn run_cli(args: &[&str]) -> Output {
    run_cli_in_dir(repo_root().as_path(), args)
}

fn run_cli_in_dir(current_dir: &Path, args: &[&str]) -> Output {
    run_cli_in_dir_with_env(current_dir, args, &[])
}

fn run_cli_in_dir_with_env(current_dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let binary_path = resolve_binary_path();
    assert!(
        binary_path.is_file(),
        "franken-node binary not found at {}",
        binary_path.display()
    );
    let mut command = Command::new(&binary_path);
    command.current_dir(current_dir).args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .output()
        .unwrap_or_else(|err| panic!("failed running `{}`: {err}", args.join(" ")))
}

fn ensure_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|err| panic!("failed creating {}: {err}", parent.display()));
    }
}

fn write_text_fixture(path: &Path, contents: &str) {
    ensure_parent_dir(path);
    std::fs::write(path, contents)
        .unwrap_or_else(|err| panic!("failed writing {}: {err}", path.display()));
}

fn read_json_fixture(path: &Path) -> serde_json::Value {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed reading {}: {err}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("invalid JSON in {}: {err}", path.display()))
}

fn write_json_fixture(path: &Path, value: &serde_json::Value) {
    write_text_fixture(
        path,
        &serde_json::to_string_pretty(value).expect("serialize JSON fixture"),
    );
}

fn write_valid_corpus_manifest(path: &Path) {
    let timestamp = chrono::Utc::now().to_rfc3339();
    let manifest = serde_json::json!({
        "schema_version": "corpus-v1.0",
        "bead_id": "bd-p9cuk-test-corpus",
        "timestamp": timestamp,
        "fixtures": [
            {
                "fixture_id": "fixture-core-001",
                "api_surface": "fs.readFile",
                "band": "core",
                "expected_behavior": "utf8 read matches Node semantics",
                "node_version": "22.0.0",
                "deterministic": true,
                "spec_section": "fs"
            },
            {
                "fixture_id": "fixture-high-value-001",
                "api_surface": "process.env",
                "band": "high_value",
                "expected_behavior": "environment lookup preserves missing values",
                "node_version": "22.0.0",
                "deterministic": true,
                "spec_section": "process"
            },
            {
                "fixture_id": "fixture-edge-001",
                "api_surface": "path.join",
                "band": "edge",
                "expected_behavior": "path normalization handles empty components",
                "node_version": "22.0.0",
                "deterministic": true,
                "spec_section": "path"
            },
            {
                "fixture_id": "fixture-unsafe-001",
                "api_surface": "child_process.spawn",
                "band": "unsafe",
                "expected_behavior": "unsafe process launch is policy-gated",
                "node_version": "22.0.0",
                "deterministic": true,
                "spec_section": "child_process"
            }
        ],
        "summary": {
            "total_fixtures": 4,
            "by_band": {
                "core": 1,
                "high_value": 1,
                "edge": 1,
                "unsafe": 1
            }
        }
    });
    write_text_fixture(
        path,
        &serde_json::to_string_pretty(&manifest).expect("serialize corpus manifest"),
    );
}

const COMPAT_REPORT_API_FAMILIES: &[&str] = &[
    "buffer",
    "child_process",
    "cluster",
    "crypto",
    "events",
    "fs",
    "http",
    "net",
    "os",
    "path",
    "querystring",
    "stream",
    "timers",
    "tls",
    "url",
    "zlib",
];
const COMPAT_REPORT_BANDS: &[&str] = &["core", "high-value", "edge"];
const COMPAT_REPORT_RISK_BANDS: &[&str] = &["critical", "high", "medium", "low"];

fn successful_runtime_observation(elapsed_ms: u64) -> serde_json::Value {
    let empty_digest = format!("sha256:{}", hex::encode(Sha256::digest([])));
    serde_json::json!({
        "stdout_digest": empty_digest,
        "stderr_digest": empty_digest,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "stdout_truncated": false,
        "stderr_truncated": false,
        "exit_code": 0,
        "termination_kind": "exited",
        "timed_out": false,
        "elapsed_ms": elapsed_ms,
    })
}

fn valid_compatibility_report() -> serde_json::Value {
    let timestamp = chrono::Utc::now().to_rfc3339();
    let mut per_test_results = Vec::new();
    for index in 0..512usize {
        per_test_results.push(serde_json::json!({
            "test_id": format!("compat-case-{index:04}"),
            "api_family": COMPAT_REPORT_API_FAMILIES[index % COMPAT_REPORT_API_FAMILIES.len()],
            "band": COMPAT_REPORT_BANDS[index % COMPAT_REPORT_BANDS.len()],
            "risk_band": COMPAT_REPORT_RISK_BANDS[index % COMPAT_REPORT_RISK_BANDS.len()],
            "status": "pass",
            "runtime_observations": {
                "bun": successful_runtime_observation(index as u64 + 1),
                "franken-engine-native": successful_runtime_observation(index as u64 + 2),
            },
        }));
    }

    let mut report = serde_json::json!({
        "corpus": {
            "corpus_version": "compat-corpus-e2e-v1",
            "franken_node_version": "0.1.0-test",
            "lockstep_oracle_version": "lockstep-e2e-v1",
            "result_digest": "",
            "runtime_observations_schema_version": frankenengine_node::ops::close_condition::COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
            "runtime_observations_digest": "",
            "lockstep_topology": "dyad",
            "reference_runtimes": [{
                "runtime_id": "bun",
                "runtime_name": "bun",
                "version": "1.3.14-test",
                "is_reference": true,
            }],
            "product_runtime": {
                "runtime_id": "franken-engine-native",
                "runtime_name": "franken-engine-native",
                "version": "0.1.0-test",
                "is_reference": false,
            },
            "generated_at_utc": timestamp,
        },
        "totals": {
            "total_test_cases": per_test_results.len(),
            "passed_test_cases": per_test_results.len(),
            "failed_test_cases": 0,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
            "overall_pass_rate_pct": 100.0,
        },
        "thresholds": {
            "overall_pass_rate_min_pct": 95.0,
            "per_family_pass_rate_min_pct": 80.0,
            "band_pass_rate_min_pct": {
                "core": 95.0,
                "high-value": 95.0,
                "edge": 95.0,
            },
        },
        "previous_release": {
            "overall_pass_rate_pct": 99.0,
        },
        "ci_gate": {
            "threshold_met": true,
            "release_blocked": false,
            "regression_detected": false,
        },
        "failing_tests_tracking": [],
        "reproducibility": {
            "deterministic_seed": "verify-corpus-e2e-seed",
            "same_inputs_same_digest": true,
            "external_repro_command": "franken-node verify corpus compatibility-report.json --kind compatibility-report --json",
        },
        "per_test_results": per_test_results,
    });
    refresh_compatibility_report_digest(&mut report);
    report
}

fn refresh_compatibility_report_digest(report: &mut serde_json::Value) {
    let digest =
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(
            report["per_test_results"]
                .as_array()
                .expect("compatibility report per_test_results array"),
        );
    report["corpus"]["result_digest"] = serde_json::json!(digest);
    refresh_runtime_observations_digest(report);
}

fn refresh_runtime_observations_digest(report: &mut serde_json::Value) {
    let corpus = report["corpus"].clone();
    let mut runtime_versions = BTreeMap::new();
    for runtime in corpus["reference_runtimes"]
        .as_array()
        .expect("compatibility report reference runtimes")
    {
        runtime_versions.insert(
            runtime["runtime_id"]
                .as_str()
                .expect("reference runtime id")
                .to_string(),
            runtime["version"]
                .as_str()
                .expect("reference runtime version")
                .to_string(),
        );
    }
    runtime_versions.insert(
        corpus["product_runtime"]["runtime_id"]
            .as_str()
            .expect("product runtime id")
            .to_string(),
        corpus["product_runtime"]["version"]
            .as_str()
            .expect("product runtime version")
            .to_string(),
    );
    let digest = frankenengine_node::ops::close_condition::compute_compatibility_corpus_runtime_observations_digest(
        report["per_test_results"]
            .as_array()
            .expect("compatibility report per_test_results array"),
        corpus["runtime_observations_schema_version"]
            .as_str()
            .expect("runtime observations schema version"),
        corpus["result_digest"]
            .as_str()
            .expect("compatibility report result digest"),
        corpus["lockstep_topology"]
            .as_str()
            .expect("lockstep topology"),
        &runtime_versions,
    )
    .expect("compatibility report runtime observations digest");
    report["corpus"]["runtime_observations_digest"] = serde_json::json!(digest);
}

fn write_valid_compatibility_report(path: &Path) {
    write_json_fixture(path, &valid_compatibility_report());
}

fn write_authoritative_migration_record(
    project_root: &Path,
    migration_id: &str,
    record: serde_json::Value,
) {
    let state_dir = project_root.join(".franken-node/state/migrations");
    std::fs::create_dir_all(&state_dir).expect("create migration state dir");
    std::fs::write(
        state_dir.join(format!("{migration_id}.json")),
        record.to_string(),
    )
    .expect("write migration record");
}

fn write_signed_release_fixture(release_dir: &Path, artifacts: &[(&str, &[u8])]) {
    let signing_key = fixture_artifact_signing_key(b"current");
    let manifest = build_and_sign_manifest(artifacts, &signing_key);

    for (name, bytes) in artifacts {
        let artifact_path = release_dir.join(name);
        ensure_parent_dir(&artifact_path);
        std::fs::write(&artifact_path, bytes)
            .unwrap_or_else(|err| panic!("failed writing {}: {err}", artifact_path.display()));

        let signature = sign_artifact(&signing_key, bytes);
        let signature_path = release_dir.join(format!("{name}.sig"));
        ensure_parent_dir(&signature_path);
        std::fs::write(&signature_path, hex::encode(signature))
            .unwrap_or_else(|err| panic!("failed writing {}: {err}", signature_path.display()));
    }

    let manifest_path = release_dir.join("SHA256SUMS");
    std::fs::write(&manifest_path, manifest.canonical_bytes())
        .unwrap_or_else(|err| panic!("failed writing {}: {err}", manifest_path.display()));

    let manifest_signature_path = release_dir.join("SHA256SUMS.sig");
    std::fs::write(&manifest_signature_path, hex::encode(manifest.signature)).unwrap_or_else(
        |err| {
            panic!(
                "failed writing {}: {err}",
                manifest_signature_path.display()
            )
        },
    );
}

fn write_release_key_dir(key_dir: &Path) {
    std::fs::create_dir_all(key_dir).expect("key dir");

    let wrong_key = fixture_artifact_signing_key(b"rotated");
    std::fs::write(
        key_dir.join("00-rotated.pub"),
        hex::encode(wrong_key.verifying_key().as_bytes()),
    )
    .expect("write rotated key");
    let correct_key = fixture_artifact_signing_key(b"current");
    std::fs::write(
        key_dir.join("10-current.pub"),
        hex::encode(correct_key.verifying_key().as_bytes()),
    )
    .expect("write current key");
    std::fs::write(key_dir.join("README.txt"), "non-key metadata").expect("write non-key file");
}

fn parse_json_stdout(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.trim().is_empty(),
        "expected JSON on stdout, got empty output; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("invalid JSON output: {err}\nstdout:\n{stdout}"))
}

fn run_cli_with_string_args(args: &[String]) -> Output {
    let borrowed_args = args.iter().map(String::as_str).collect::<Vec<_>>();
    run_cli(&borrowed_args)
}

fn run_verify_corpus(corpus_path: &Path, kind: Option<&str>) -> Output {
    let mut args = vec![
        "verify".to_string(),
        "corpus".to_string(),
        corpus_path.to_string_lossy().to_string(),
    ];
    if let Some(kind) = kind {
        args.push("--kind".to_string());
        args.push(kind.to_string());
    }
    args.push("--json".to_string());
    run_cli_with_string_args(&args)
}

fn assert_verify_corpus_failed_invariant(
    corpus_path: &Path,
    kind: Option<&str>,
    invariant_id: &str,
) -> serde_json::Value {
    let output = run_verify_corpus(corpus_path, kind);
    assert!(
        !output.status.success(),
        "verify corpus should fail for invariant {invariant_id}; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["exit_code"], 1);
    assert!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .iter()
            .any(|invariant| invariant["invariant_id"] == invariant_id),
        "missing failed invariant {invariant_id}: {payload:#?}"
    );
    assert!(
        payload["details"]["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|event| event["event"] == "corpus_invariant_failed"
                && event["invariant_id"] == invariant_id),
        "missing structured failure event for {invariant_id}: {payload:#?}"
    );
    payload
}

fn path_scrubbers(paths: &[(&Path, &str)]) -> Vec<(String, String)> {
    let mut scrubbers = paths
        .iter()
        .map(|(path, replacement)| (path.display().to_string(), (*replacement).to_string()))
        .collect::<Vec<_>>();
    scrubbers.sort_by_key(|right| std::cmp::Reverse(right.0.len()));
    scrubbers
}

fn scrub_paths_in_text(text: &str, scrubbers: &[(String, String)]) -> String {
    let mut scrubbed = text.to_string();
    for (path, replacement) in scrubbers {
        scrubbed = scrubbed.replace(path, replacement);
    }
    scrubbed
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn scrub_paths_in_json(value: &mut serde_json::Value, scrubbers: &[(String, String)]) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_paths_in_json(item, scrubbers);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                if key == "trace_id" && nested.as_str().is_some() {
                    *nested = serde_json::Value::String("[trace-id]".to_string());
                    continue;
                }
                if key == "timestamp" && nested.as_str().is_some() {
                    *nested = serde_json::Value::String("[timestamp]".to_string());
                    continue;
                }
                if key == "sha256"
                    && let Some(hash) = nested.as_str()
                    && is_sha256_hex(hash)
                {
                    *nested = serde_json::Value::String("[sha256]".to_string());
                    continue;
                }
                scrub_paths_in_json(nested, scrubbers);
            }
        }
        serde_json::Value::String(text) => {
            *text = scrub_paths_in_text(text, scrubbers);
        }
        _ => {}
    }
}

fn compact_verify_corpus_snapshot(value: &mut serde_json::Value) {
    if value.get("command").and_then(serde_json::Value::as_str) != Some("verify corpus") {
        return;
    }
    let Some(details) = value
        .get_mut("details")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    if details.contains_key("matched_artifacts") {
        details.insert(
            "matched_artifacts".to_string(),
            serde_json::Value::String("[validation-reports]".to_string()),
        );
    }
    if details.contains_key("events") {
        details.insert(
            "events".to_string(),
            serde_json::Value::String("[event-stream]".to_string()),
        );
    }
}

fn verify_json_matrix_case(
    name: &str,
    args: Vec<String>,
    scrubbed_paths: &[(&Path, &str)],
) -> serde_json::Value {
    let output = run_cli_with_string_args(&args);
    let mut stdout_json = parse_json_stdout(&output);
    compact_verify_corpus_snapshot(&mut stdout_json);
    let repo_root = repo_root();
    let mut scrubbers = path_scrubbers(&[(&repo_root, "[repo]")]);
    scrubbers.extend(path_scrubbers(scrubbed_paths));
    scrubbers.sort_by_key(|right| std::cmp::Reverse(right.0.len()));
    scrub_paths_in_json(&mut stdout_json, &scrubbers);

    let args = args
        .iter()
        .map(|arg| scrub_paths_in_text(arg, &scrubbers))
        .collect::<Vec<_>>();
    let stderr = String::from_utf8_lossy(&output.stderr);

    serde_json::json!({
        "name": name,
        "args": args,
        "exit_code": output.status.code().unwrap_or(-1),
        "success": output.status.success(),
        "stdout_json": stdout_json,
        "stderr": scrub_paths_in_text(stderr.trim(), &scrubbers),
    })
}

fn canonicalize_verify_release_snapshot(
    mut payload: serde_json::Value,
    release_dir: &Path,
    key_dir: &Path,
) -> serde_json::Value {
    let release_exact = release_dir.display().to_string();
    let release_prefix = format!("{}/", release_dir.display());
    let key_exact = key_dir.display().to_string();
    let key_prefix = format!("{}/", key_dir.display());

    fn scrub(
        value: &mut serde_json::Value,
        release_exact: &str,
        release_prefix: &str,
        key_exact: &str,
        key_prefix: &str,
    ) {
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    scrub(item, release_exact, release_prefix, key_exact, key_prefix);
                }
            }
            serde_json::Value::Object(map) => {
                for nested in map.values_mut() {
                    scrub(nested, release_exact, release_prefix, key_exact, key_prefix);
                }
            }
            serde_json::Value::String(text) => {
                if text == release_exact {
                    *value = serde_json::Value::String("[release]".to_string());
                } else if let Some(path) = text.strip_prefix(release_prefix) {
                    *value = serde_json::Value::String(format!("[release]/{path}"));
                } else if text == key_exact {
                    *value = serde_json::Value::String("[keys]".to_string());
                } else if let Some(path) = text.strip_prefix(key_prefix) {
                    *value = serde_json::Value::String(format!("[keys]/{path}"));
                }
            }
            _ => {}
        }
    }

    scrub(
        &mut payload,
        &release_exact,
        &release_prefix,
        &key_exact,
        &key_prefix,
    );
    payload
}

#[test]
fn verify_module_passes_for_known_surface_module() {
    let output = run_cli(&["verify", "module", "runtime", "--json"]);
    assert!(
        output.status.success(),
        "verify module should pass for known module; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify module");
    assert_eq!(payload["verdict"], "PASS");
    assert_eq!(payload["status"], "pass");
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(payload["contract_version"], "3.0.0");
    assert_eq!(payload["details"]["module_id"], "runtime");
    assert_eq!(payload["details"]["exists"], true);
    assert_eq!(payload["details"]["deps_satisfied"], true);
    assert_eq!(payload["details"]["target_kind"], "franken_node_crate_src");
    assert_eq!(payload["details"]["guest_js"], false);
}

#[test]
fn verify_module_json_fails_closed_when_module_id_missing() {
    let output = run_cli(&["verify", "module", "--json"]);
    assert!(
        !output.status.success(),
        "verify module --json should fail when the module id is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["schema_version"], "verifier-cli-contract-v1");
    assert_eq!(payload["command"], "verify module");
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    assert_eq!(payload["details"]["target_kind"], "franken_node_crate_src");
    assert_eq!(payload["details"]["guest_js"], false);
    let reason = payload["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("module id"),
        "missing module id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("franken-node verify module:"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_module_fails_for_unknown_module() {
    let output = run_cli(&["verify", "module", "definitely-not-a-real-module", "--json"]);
    assert!(
        !output.status.success(),
        "verify module should fail for unknown module"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify module");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["status"], "fail");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["details"]["target_kind"], "franken_node_crate_src");
    assert_eq!(payload["details"]["guest_js"], false);
}

#[test]
fn verify_module_rejects_unsupported_compat_version() {
    let output = run_cli(&[
        "verify",
        "module",
        "runtime",
        "--compat-version",
        "1",
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "verify module should reject unsupported compat version"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify module");
    assert_eq!(payload["compat_version"], 1);
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    assert_eq!(payload["details"]["target_kind"], "franken_node_crate_src");
    assert_eq!(payload["details"]["guest_js"], false);
    assert!(
        payload["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("unsupported --compat-version=1")
    );
}

#[test]
fn verify_migration_json_fails_closed_when_migration_id_missing() {
    let output = run_cli(&["verify", "migration", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration --json should fail when the migration id is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["schema_version"], "verifier-cli-contract-v1");
    assert_eq!(payload["command"], "verify migration");
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    assert_eq!(payload["details"]["live_rewrite"], false);
    assert_eq!(payload["details"]["source"], "local_evidence_record");
    let reason = payload["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("migration id"),
        "missing migration id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("franken-node verify migration:"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_migration_source_present_without_state_is_unproven() {
    let output = run_cli(&["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration source-only lane should not be authoritative; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify migration");
    assert_eq!(payload["verdict"], "UNPROVEN");
    assert_eq!(payload["status"], "unproven");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["details"]["status"], "source_present");
    assert_eq!(payload["details"]["authority"], "diagnostic_only");
    assert_eq!(payload["details"]["live_rewrite"], false);
    assert_eq!(payload["details"]["source"], "local_evidence_record");
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_RECORD_MISSING"
    );
}

#[test]
fn verify_migration_fails_for_unknown_target() {
    let output = run_cli(&["verify", "migration", "definitely-not-a-lane", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail for unknown lane"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify migration");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["status"], "fail");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["details"]["live_rewrite"], false);
    assert_eq!(payload["details"]["source"], "local_evidence_record");
    assert!(
        payload["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown migration target")
    );
}

#[test]
fn verify_compatibility_json_fails_closed_when_target_missing() {
    let output = run_cli(&["verify", "compatibility", "--json"]);
    assert!(
        !output.status.success(),
        "verify compatibility --json should fail when the target is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["schema_version"], "verifier-cli-contract-v1");
    assert_eq!(payload["command"], "verify compatibility");
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    let reason = payload["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("requires a target"),
        "missing target --json must name the handler requirement: {payload}"
    );
    assert_ne!(payload["verdict"], "PASS");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("franken-node verify compatibility:"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_compatibility_rejects_profile_names_as_auto_pass() {
    let output = run_cli(&["verify", "compatibility", "strict", "--json"]);
    assert!(
        !output.status.success(),
        "verify compatibility strict must not auto-PASS a runtime profile"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify compatibility");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["details"]["target_kind"], "profile");
    assert_eq!(payload["details"]["compatible"], false);
}

#[test]
fn verify_compatibility_accepts_previous_major_compat_version() {
    let output = run_cli(&[
        "verify",
        "compatibility",
        "strict",
        "--compat-version",
        "2",
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "compat-version must not restore profile auto-PASS"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify compatibility");
    assert_eq!(payload["compat_version"], 2);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["status"], "fail");
    assert_eq!(payload["exit_code"], 1);
}

#[test]
fn verify_migration_never_substitutes_a_local_lane_for_a_signed_rewrite() {
    let temp = TempDir::new().expect("project");
    write_text_fixture(&temp.path().join("dist/billing.js"), "module.exports = 17;");
    write_text_fixture(&temp.path().join("audit.json"), r#"{"files_checked":1}"#);
    write_authoritative_migration_record(
        temp.path(),
        "txn_billing",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "txn_billing",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "validation_record_path": "audit.json",
            "post_conditions": ["dist/billing.js"],
        }),
    );
    let base = ["verify", "migration", "txn-Billing", "--json"];
    let local = run_cli_in_dir(temp.path(), &base);
    assert_eq!(parse_json_stdout(&local)["verdict"], "PASS");
    let pin = "19".repeat(32);
    for (flags, code) in [
        (vec!["--attestation", "absent.json"], 2),
        (vec!["--journal-sha256", pin.as_str()], 2),
        (
            vec![
                "--attestation",
                "absent.json",
                "--journal-sha256",
                pin.as_str(),
            ],
            1,
        ),
    ] {
        let args = [&base[..], &flags].concat();
        let output = run_cli_in_dir(temp.path(), &args);
        assert_eq!(output.status.code(), Some(code));
        let payload = parse_json_stdout(&output);
        assert_eq!(payload["schema_version"], "verifier-cli-contract-v1");
        assert_eq!(payload["verdict"], if code == 2 { "ERROR" } else { "FAIL" });
        assert_eq!(payload["exit_code"], code);
        assert_eq!(
            payload["details"]["record_kind"],
            "signed_rewrite_validation"
        );
        assert_eq!(payload["details"]["migration_id"], "txn-Billing");
        assert_eq!(payload["details"]["post_conditions_met"], false);
        assert_eq!(payload["details"]["live_rewrite"], false);
        assert_eq!(payload["details"]["rollout_authorized"], false);
    }
    let human = run_cli_in_dir(
        temp.path(),
        &[
            "verify",
            "migration",
            "txn-Billing",
            "--attestation",
            "absent.json",
        ],
    );
    assert_eq!(human.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("requires both --attestation and --journal-sha256"));
    assert!(stderr.contains("live_rewrite=false source=local_evidence_record"));
    assert!(!temp.path().join(".migrate-backup").exists());
}

#[test]
fn verify_migration_reads_state_record_and_checks_post_conditions() {
    let temp = TempDir::new().expect("temp dir");
    let artifact_path = temp.path().join("dist/server.js");
    let validation_path = temp.path().join("evidence/rewrite-validation.json");
    write_text_fixture(&artifact_path, "console.log('ok');");
    write_text_fixture(&validation_path, "{\"validated\":true}\n");
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "rewrite",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json",
            "post_conditions": [
                "dist/server.js",
                {
                    "path": "dist/server.js",
                    "exists": true,
                    "contains": "console.log"
                }
            ]
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        output.status.success(),
        "verify migration should pass for applied migration record; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "PASS");
    assert_eq!(payload["details"]["status"], "applied");
    assert_eq!(payload["details"]["authority"], "authoritative");
    assert_eq!(payload["details"]["post_conditions_met"], true);
    assert_eq!(payload["details"]["live_rewrite"], false);
    assert_eq!(payload["details"]["source"], "local_evidence_record");
    assert_eq!(
        payload["details"]["invariant_failures"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(
        payload["details"]["record_path"]
            .as_str()
            .unwrap_or_default()
            .contains(".franken-node/state/migrations/rewrite.json")
    );
}

#[test]
fn verify_migration_fails_when_post_conditions_are_only_self_declared() {
    let temp = TempDir::new().expect("temp dir");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":true}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "rewrite",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json"
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail when post_conditions_met is self-declared without concrete post-conditions"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["details"]["authority"], "invalid");
    assert_eq!(payload["details"]["post_conditions_met"], true);
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_POST_CONDITIONS_MISSING"
    );
    assert!(
        payload["details"]["missing_fields"]
            .as_array()
            .expect("missing_fields")
            .iter()
            .any(|field| field == "post_conditions")
    );
}

#[test]
fn verify_migration_fails_when_post_condition_is_missing() {
    let temp = TempDir::new().expect("temp dir");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":false}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "rewrite",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json",
            "post_conditions": [
                "dist/missing.js"
            ]
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail when a post-condition is missing"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["details"]["status"], "applied");
    assert_eq!(payload["details"]["post_conditions_met"], false);
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_POST_CONDITIONS_FAILED"
    );
    assert!(
        payload["details"]["diff_summary"]
            .as_str()
            .unwrap_or_default()
            .contains("dist/missing.js")
    );
}

#[test]
fn verify_migration_fails_when_string_post_condition_is_blank() {
    let temp = TempDir::new().expect("temp dir");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":true}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "rewrite",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json",
            "post_conditions": [
                ""
            ]
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail blank string post-conditions"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["details"]["post_conditions_met"], false);
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_POST_CONDITIONS_FAILED"
    );
    assert_eq!(
        payload["details"]["post_conditions"][0]["error"],
        "post-condition string path must not be empty"
    );
}

#[test]
fn verify_migration_fails_when_record_schema_is_missing() {
    let temp = TempDir::new().expect("temp dir");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":true}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "migration_id": "rewrite",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json"
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail when schema_version is missing"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_SCHEMA_MISSING"
    );
    assert!(
        payload["details"]["missing_fields"]
            .as_array()
            .unwrap()
            .contains(&serde_json::Value::String("schema_version".to_string()))
    );
}

#[test]
fn verify_migration_fails_when_record_scope_mismatches_project_root() {
    let temp = TempDir::new().expect("temp dir");
    let other_root = TempDir::new().expect("other root");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":true}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "rewrite",
            "project_root": other_root.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json"
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail when project_root is from another workspace"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_PROJECT_ROOT_MISMATCH"
    );
}

#[test]
fn verify_migration_fails_when_record_id_mismatches_request() {
    let temp = TempDir::new().expect("temp dir");
    write_text_fixture(
        &temp.path().join("evidence/rewrite-validation.json"),
        "{\"validated\":true}\n",
    );
    write_authoritative_migration_record(
        temp.path(),
        "rewrite",
        serde_json::json!({
            "schema_version": "franken-node/migration-evidence/v1",
            "migration_id": "audit",
            "project_root": temp.path().display().to_string(),
            "status": "applied",
            "post_conditions_met": true,
            "validation_record_path": "evidence/rewrite-validation.json"
        }),
    );

    let output = run_cli_in_dir(temp.path(), &["verify", "migration", "rewrite", "--json"]);
    assert!(
        !output.status.success(),
        "verify migration should fail when record id does not match requested id"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(
        payload["details"]["invariant_failures"][0]["invariant_id"],
        "MIGRATION_EVIDENCE_ID_MISMATCH"
    );
}

#[test]
fn verify_compatibility_accepts_current_binary_runtime() {
    let output = run_cli(&["verify", "compatibility", "franken-node", "--json"]);
    assert!(
        output.status.success(),
        "verify compatibility should pass for the current franken-node binary; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "PASS");
    assert_eq!(payload["details"]["target_kind"], "runtime");
    assert_eq!(payload["details"]["runtime"], "franken-node");
    assert_eq!(payload["details"]["installed"], true);
    assert_eq!(
        payload["details"]["engine_requirement"],
        serde_json::Value::Null
    );
    assert_eq!(payload["details"]["compatible"], true);
    assert_eq!(payload["details"]["known_issues"], serde_json::json!([]));
    let smoke = payload["details"]["smoke_output"]
        .as_str()
        .unwrap_or_default();
    assert!(
        smoke.contains("compat-smoke-ok"),
        "franken-node compatibility smoke must execute guest JS, got smoke_output={smoke:?}"
    );
}

#[test]
fn verify_compatibility_fails_when_runtime_is_missing_from_path() {
    let output = run_cli_in_dir_with_env(
        repo_root().as_path(),
        &["verify", "compatibility", "node", "--json"],
        &[("PATH", "")],
    );
    assert!(
        !output.status.success(),
        "verify compatibility should fail when node is missing from PATH"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["details"]["runtime"], "node");
    assert_eq!(payload["details"]["installed"], false);
}

#[test]
fn verify_corpus_json_fails_closed_when_corpus_path_missing() {
    let output = run_cli(&["verify", "corpus", "--json"]);
    assert!(
        !output.status.success(),
        "verify corpus --json should fail when the corpus path is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["schema_version"], "verifier-cli-contract-v1");
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    let reason = payload["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("corpus path"),
        "missing corpus path --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("franken-node verify corpus:"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_corpus_accepts_existing_artifact_path() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("sample-corpus.json");
    write_valid_corpus_manifest(&corpus_file);

    let output = run_cli(&[
        "verify",
        "corpus",
        corpus_file
            .to_str()
            .expect("corpus fixture path must be valid UTF-8"),
        "--json",
    ]);
    assert!(
        output.status.success(),
        "verify corpus should pass for existing artifact path; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "PASS");
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(payload["details"]["requested_kind"], "auto");
    assert_eq!(payload["details"]["matched_count"], 1);
    assert_eq!(
        payload["details"]["matched_artifacts"][0]["validation_kind"],
        "corpus-manifest"
    );
    assert_eq!(
        payload["details"]["failed_invariants"],
        serde_json::json!([])
    );
    assert!(
        payload["details"]["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|event| event["event"] == "corpus_validation_completed"
                && event["passed"] == serde_json::Value::Bool(true)),
        "verify corpus should emit completion event with pass=true: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_existing_but_unsupported_json() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("sample-corpus.json");
    std::fs::write(&corpus_file, b"{\"events\":[]}\n").expect("write corpus fixture");

    let output = run_cli(&[
        "verify",
        "corpus",
        corpus_file
            .to_str()
            .expect("corpus fixture path must be valid UTF-8"),
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "verify corpus should fail existing unsupported JSON instead of passing on path existence"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(payload["exit_code"], 1);
    assert!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .iter()
            .any(|invariant| invariant["invariant_id"] == "VCORPUS-KIND-SUPPORTED"),
        "unsupported corpus JSON should report the failed semantic invariant: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_checked_in_red_compatibility_report() {
    let report_path = repo_root().join("artifacts/13/compatibility_corpus_results.json");
    let payload = assert_verify_corpus_failed_invariant(
        &report_path,
        Some("compatibility-report"),
        "VCORPUS-REPORT-BAND-THRESHOLDS",
    );
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "FAIL");
    assert_eq!(
        payload["details"]["selected_validation_kind"],
        "compatibility-report"
    );
    assert_eq!(payload["details"]["case_count"], serde_json::json!(560));
    assert!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .iter()
            .any(|invariant| invariant["invariant_id"] == "VCORPUS-REPORT-CI-GATE"),
        "the checked-in report must remain visibly release-blocked: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_duplicate_manifest_fixture_ids_from_generated_fixture() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("duplicate-corpus.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    let duplicate_id = manifest["fixtures"][0]["fixture_id"].clone();
    manifest["fixtures"][1]["fixture_id"] = duplicate_id;
    write_json_fixture(&corpus_file, &manifest);

    assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-UNIQUE-IDS",
    );
}

#[test]
fn verify_corpus_rejects_undersized_generated_manifest() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("undersized-corpus.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    manifest["fixtures"]
        .as_array_mut()
        .expect("fixtures array")
        .truncate(3);
    manifest["summary"]["total_fixtures"] = serde_json::json!(3);
    manifest["summary"]["by_band"]
        .as_object_mut()
        .expect("by_band object")
        .remove("unsafe");
    write_json_fixture(&corpus_file, &manifest);

    assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-MIN-CASES",
    );
}

#[test]
fn verify_corpus_rejects_stale_manifest() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("stale-corpus.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    manifest["timestamp"] =
        serde_json::json!((chrono::Utc::now() - chrono::Duration::days(181)).to_rfc3339());
    write_json_fixture(&corpus_file, &manifest);

    let payload = assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-FRESHNESS",
    );
    assert!(
        payload["details"]["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|event| event["event"] == "stale_evidence_detected"
                && event["invariant_id"] == "VCORPUS-MANIFEST-FRESHNESS"),
        "stale manifests should emit stale evidence event: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_report_missing_required_api_family() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compat-report-missing-family.json");
    let mut report =
        read_json_fixture(&repo_root().join("artifacts/13/compatibility_corpus_results.json"));
    for row in report["per_test_results"]
        .as_array_mut()
        .expect("per_test_results array")
    {
        if row["api_family"] == "zlib" {
            row["api_family"] = serde_json::json!("fs");
        }
    }
    refresh_compatibility_report_digest(&mut report);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-FAMILY-COVERAGE",
    );
}

#[test]
fn verify_corpus_rejects_artifact_report_invalid_risk_band() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compat-report-invalid-risk.json");
    let mut report =
        read_json_fixture(&repo_root().join("artifacts/13/compatibility_corpus_results.json"));
    report["per_test_results"][0]["risk_band"] = serde_json::json!("catastrophic");
    refresh_compatibility_report_digest(&mut report);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-ROW-SHAPE",
    );
}

#[test]
fn verify_corpus_rejects_report_threshold_regression() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compat-report-regression.json");
    let mut report =
        read_json_fixture(&repo_root().join("artifacts/13/compatibility_corpus_results.json"));
    report["previous_release"]["overall_pass_rate_pct"] = serde_json::json!(99.99);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-NO-REGRESSION",
    );
}

#[test]
fn verify_corpus_rejects_unsupported_compat_version_before_path_checks() {
    let output = run_cli(&[
        "verify",
        "corpus",
        "missing-corpus.json",
        "--compat-version",
        "1",
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "verify corpus should reject unsupported compat version before searching for artifacts"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["compat_version"], 1);
    assert_eq!(payload["verdict"], "ERROR");
    assert_eq!(payload["status"], "error");
    assert_eq!(payload["exit_code"], 2);
    assert!(
        payload["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("unsupported --compat-version=1")
    );
}

#[test]
fn verify_corpus_accepts_compatibility_report_kind() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compatibility-report.json");
    write_valid_compatibility_report(&report_file);

    let output = run_verify_corpus(&report_file, Some("compatibility-report"));
    assert!(
        output.status.success(),
        "verify corpus should pass for a complete compatibility report; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(payload["command"], "verify corpus");
    assert_eq!(payload["verdict"], "PASS");
    assert_eq!(payload["details"]["requested_kind"], "compatibility-report");
    assert_eq!(
        payload["details"]["selected_validation_kind"],
        "compatibility-report"
    );
    assert_eq!(payload["details"]["case_count"], 512);
    assert!(
        payload["details"]["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|event| event["event"] == "coverage_summary_emitted"
                && event["validation_kind"] == "compatibility-report"),
        "compatibility-report validation should emit coverage summary: {payload:#?}"
    );

    // Fail-closed parity: a single `status == "error"` row must fail
    // `VCORPUS-REPORT-ZERO-ERRORED` even when overall/band/family floors,
    // tracking, and ci_gate appear green. Update only `result_digest` here
    // because `compute_compatibility_corpus_runtime_observations_digest`
    // intentionally rejects non-pass/fail rows.
    let errored_file = temp.path().join("compatibility-report-errored.json");
    let mut errored_report = valid_compatibility_report();
    errored_report["per_test_results"][0]["status"] = serde_json::json!("error");
    errored_report["totals"]["passed_test_cases"] = serde_json::json!(511);
    errored_report["totals"]["errored_test_cases"] = serde_json::json!(1);
    errored_report["totals"]["overall_pass_rate_pct"] = serde_json::json!(99.8);
    errored_report["failing_tests_tracking"] = serde_json::json!([
        {
            "test_id": "compat-case-0000",
            "investigation_bead_id": "bd-errored-check",
            "investigation_status": "open"
        }
    ]);
    let errored_digest =
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(
            errored_report["per_test_results"]
                .as_array()
                .expect("errored per_test_results array"),
        );
    errored_report["corpus"]["result_digest"] = serde_json::json!(errored_digest);
    write_json_fixture(&errored_file, &errored_report);
    assert_verify_corpus_failed_invariant(
        &errored_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-ZERO-ERRORED",
    );

    // Tampering totals to disguise an errored row as a failed row must trip
    // both `VCORPUS-REPORT-TOTAL-PARTITION` and `VCORPUS-REPORT-ZERO-ERRORED`.
    let disguised_file = temp
        .path()
        .join("compatibility-report-disguised-error.json");
    errored_report["totals"]["failed_test_cases"] = serde_json::json!(1);
    errored_report["totals"]["errored_test_cases"] = serde_json::json!(0);
    write_json_fixture(&disguised_file, &errored_report);
    let disguised_payload = assert_verify_corpus_failed_invariant(
        &disguised_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-TOTAL-PARTITION",
    );
    assert!(
        disguised_payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .iter()
            .any(|invariant| invariant["invariant_id"] == "VCORPUS-REPORT-ZERO-ERRORED"),
        "disguised errored row must still fail VCORPUS-REPORT-ZERO-ERRORED: {disguised_payload:#?}"
    );

    // Even with valid result + runtime-observation digests (only pass/fail rows),
    // disguising a failed row as skipped in `totals` must trip
    // `VCORPUS-REPORT-TOTAL-PARTITION` alone.
    let misclassified_file = temp
        .path()
        .join("compatibility-report-misclassified-totals.json");
    let mut misclassified_report = valid_compatibility_report();
    misclassified_report["per_test_results"][0]["status"] = serde_json::json!("fail");
    misclassified_report["totals"]["passed_test_cases"] = serde_json::json!(511);
    misclassified_report["totals"]["failed_test_cases"] = serde_json::json!(0);
    misclassified_report["totals"]["skipped_test_cases"] = serde_json::json!(1);
    misclassified_report["totals"]["overall_pass_rate_pct"] = serde_json::json!(99.8);
    misclassified_report["failing_tests_tracking"] = serde_json::json!([
        {
            "test_id": "compat-case-0000",
            "investigation_bead_id": "bd-fail-check",
            "investigation_status": "open"
        }
    ]);
    refresh_compatibility_report_digest(&mut misclassified_report);
    write_json_fixture(&misclassified_file, &misclassified_report);
    assert_verify_corpus_failed_invariant(
        &misclassified_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-TOTAL-PARTITION",
    );
}

#[test]
fn verify_corpus_rejects_compatibility_report_result_digest_mismatch() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compatibility-report-tampered.json");
    let mut report = valid_compatibility_report();
    report["per_test_results"][0]["test_id"] =
        serde_json::json!("compat-case-tampered-after-digest");
    refresh_runtime_observations_digest(&mut report);
    write_json_fixture(&report_file, &report);

    let payload = assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-RESULT-DIGEST",
    );
    assert_eq!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .len(),
        1,
        "the digest tamper should not violate an unrelated report invariant: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_whitespace_padded_compatibility_result_digest() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("compatibility-report-padded-digest.json");
    let mut report = valid_compatibility_report();
    let canonical_digest = report["corpus"]["result_digest"]
        .as_str()
        .expect("canonical compatibility result digest");
    report["corpus"]["result_digest"] = serde_json::json!(format!(" {canonical_digest} "));
    refresh_runtime_observations_digest(&mut report);
    write_json_fixture(&report_file, &report);

    let payload = assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-RESULT-DIGEST",
    );
    assert_eq!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .len(),
        1,
        "digest bytes must match exactly without normalization: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_runtime_observation_tamper() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp
        .path()
        .join("compatibility-report-observation-tamper.json");
    let mut report = valid_compatibility_report();
    report["per_test_results"][0]["runtime_observations"]["bun"]["elapsed_ms"] =
        serde_json::json!(99);
    write_json_fixture(&report_file, &report);

    let payload = assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-RUNTIME-OBSERVATIONS",
    );
    assert_eq!(
        payload["details"]["failed_invariants"]
            .as_array()
            .expect("failed invariants array")
            .len(),
        1,
        "observation tamper should fail only its binding invariant: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_duplicate_manifest_fixture_ids() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("duplicate-fixtures.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    manifest["fixtures"][1]["fixture_id"] = manifest["fixtures"][0]["fixture_id"].clone();
    write_json_fixture(&corpus_file, &manifest);

    assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-UNIQUE-IDS",
    );
}

#[test]
fn verify_corpus_rejects_undersized_manifest() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("undersized-corpus.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    manifest["fixtures"]
        .as_array_mut()
        .expect("fixtures array")
        .pop();
    manifest["summary"]["total_fixtures"] = serde_json::json!(3);
    manifest["summary"]["by_band"]["unsafe"] = serde_json::json!(0);
    write_json_fixture(&corpus_file, &manifest);

    assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-MIN-CASES",
    );
}

#[test]
fn verify_corpus_rejects_stale_manifest_evidence() {
    let temp = TempDir::new().expect("temp dir");
    let corpus_file = temp.path().join("stale-corpus.json");
    write_valid_corpus_manifest(&corpus_file);
    let mut manifest = read_json_fixture(&corpus_file);
    manifest["timestamp"] = serde_json::json!("2020-01-01T00:00:00Z");
    write_json_fixture(&corpus_file, &manifest);

    let payload = assert_verify_corpus_failed_invariant(
        &corpus_file,
        Some("corpus-manifest"),
        "VCORPUS-MANIFEST-FRESHNESS",
    );
    assert!(
        payload["details"]["events"]
            .as_array()
            .expect("events array")
            .iter()
            .any(|event| event["event"] == "stale_evidence_detected"
                && event["invariant_id"] == "VCORPUS-MANIFEST-FRESHNESS"),
        "stale corpus evidence should emit stale_evidence_detected: {payload:#?}"
    );
}

#[test]
fn verify_corpus_rejects_missing_required_report_family() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("missing-family-report.json");
    let mut report = valid_compatibility_report();
    for row in report["per_test_results"]
        .as_array_mut()
        .expect("per-test results")
    {
        if row["api_family"] == "zlib" {
            row["api_family"] = serde_json::json!("fs");
        }
    }
    refresh_compatibility_report_digest(&mut report);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-FAMILY-COVERAGE",
    );
}

#[test]
fn verify_corpus_rejects_invalid_report_risk_band() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("invalid-risk-report.json");
    let mut report = valid_compatibility_report();
    report["per_test_results"][0]["risk_band"] = serde_json::json!("severe");
    refresh_compatibility_report_digest(&mut report);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-ROW-SHAPE",
    );
}

#[test]
fn verify_corpus_rejects_threshold_regression() {
    let temp = TempDir::new().expect("temp dir");
    let report_file = temp.path().join("regressed-report.json");
    let mut report = valid_compatibility_report();
    report["per_test_results"][0]["status"] = serde_json::json!("fail");
    report["totals"]["passed_test_cases"] = serde_json::json!(511);
    report["totals"]["failed_test_cases"] = serde_json::json!(1);
    report["totals"]["overall_pass_rate_pct"] = serde_json::json!(99.8);
    report["previous_release"]["overall_pass_rate_pct"] = serde_json::json!(100.0);
    report["failing_tests_tracking"] = serde_json::json!([
        {
            "test_id": "compat-case-0000",
            "investigation_bead_id": "bd-p9cuk-regression",
            "investigation_status": "open"
        }
    ]);
    refresh_compatibility_report_digest(&mut report);
    write_json_fixture(&report_file, &report);

    assert_verify_corpus_failed_invariant(
        &report_file,
        Some("compatibility-report"),
        "VCORPUS-REPORT-NO-REGRESSION",
    );
}

#[test]
fn verify_json_outputs_match_golden_matrix() {
    let corpus_temp = TempDir::new().expect("corpus temp dir");
    let corpus_file = corpus_temp.path().join("sample-corpus.json");
    write_valid_corpus_manifest(&corpus_file);

    let release_temp = TempDir::new().expect("release temp dir");
    let release_dir = release_temp.path().join("release");
    let key_dir = release_temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");
    let release_artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &release_artifacts);
    write_release_key_dir(&key_dir);
    std::fs::write(release_dir.join("rogue-extra.bin"), b"rogue payload")
        .expect("write rogue artifact");

    let corpus_arg = corpus_file.to_string_lossy().to_string();
    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();

    let matrix = vec![
        verify_json_matrix_case(
            "module_pass",
            vec!["verify", "module", "config", "--json"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "module_unknown",
            vec!["verify", "module", "definitely-not-a-real-module", "--json"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "module_compat_error",
            vec![
                "verify",
                "module",
                "runtime",
                "--compat-version",
                "1",
                "--json",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "migration_source_unproven",
            vec!["verify", "migration", "rewrite", "--json"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "migration_unknown",
            vec!["verify", "migration", "definitely-not-a-lane", "--json"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "compat_profile_pass",
            vec!["verify", "compatibility", "strict", "--json"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            &[],
        ),
        verify_json_matrix_case(
            "corpus_pass",
            vec![
                "verify".to_string(),
                "corpus".to_string(),
                corpus_arg,
                "--json".to_string(),
            ],
            &[(&corpus_file, "[corpus]")],
        ),
        verify_json_matrix_case(
            "release_extra_artifact_fail",
            vec![
                "verify".to_string(),
                "release".to_string(),
                release_arg,
                "--key-dir".to_string(),
                key_dir_arg,
                "--json".to_string(),
            ],
            &[(&release_dir, "[release]"), (&key_dir, "[keys]")],
        ),
    ];

    assert_json_snapshot!("verify_json_output_matrix", matrix);
}

#[test]
fn verify_release_succeeds_with_hex_encoded_signatures_and_key_dir() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [
        (
            "franken-node-linux-x64.tar.xz",
            b"artifact-linux-x64" as &[u8],
        ),
        (
            "franken-node-darwin-arm64.tar.xz",
            b"artifact-darwin-arm64" as &[u8],
        ),
    ];
    write_signed_release_fixture(&release_dir, &artifacts);
    write_release_key_dir(&key_dir);

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);
    assert!(
        output.status.success(),
        "verify release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["manifest_signature_ok"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(payload["overall_pass"], serde_json::Value::Bool(true));
    let results = payload["results"].as_array().expect("results array");
    assert_eq!(results.len(), artifacts.len());
    let expected_key_id =
        KeyId::from_verifying_key(&fixture_artifact_signing_key(b"current").verifying_key());
    assert_eq!(expected_key_id.0, "d71b59ff094a2868");
    assert!(
        results
            .iter()
            .all(|row| row["passed"] == serde_json::Value::Bool(true))
    );
    assert!(
        results
            .iter()
            .all(|row| row["key_id"].as_str() == Some(expected_key_id.0.as_str()))
    );
}

#[test]
fn verify_release_checks_large_signed_payload_and_small_neighbor_independently() {
    let temp = TempDir::new().expect("temp dir");
    let release = temp.path().join("release");
    let keys = temp.path().join("keys");
    std::fs::create_dir(&release).expect("release dir");
    let large = vec![0x5a; (5 << 20) + 1];
    write_signed_release_fixture(&release, &[("z.txt", b"small"), ("a.tar.xz", &large)]);
    write_release_key_dir(&keys);
    let verify = |success: bool| {
        let output = run_cli(&[
            "verify",
            "release",
            release.to_str().unwrap(),
            "--key-dir",
            keys.to_str().unwrap(),
            "--json",
        ]);
        let payload = parse_json_stdout(&output);
        assert_eq!(output.status.success(), success, "{payload}");
        assert_eq!(payload["overall_pass"], success);
        assert_eq!(payload["manifest_signature_ok"], true);
        assert_eq!(payload["unlisted_artifact_count"], 0);
        let rows = payload["results"].as_array().expect("two artifact reports");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["artifact_name"], "a.tar.xz");
        assert_eq!(rows[0]["passed"], success);
        assert_eq!(rows[0]["failure_reason"].is_null(), success);
        assert_eq!(rows[1]["artifact_name"], "z.txt");
        assert_eq!(rows[1]["passed"], true);
        assert!(rows.iter().all(|row| row["key_id"] == "d71b59ff094a2868"));
        if !success {
            assert_eq!(rows[0]["failure_reason"], "verification failed");
        }
    };
    verify(true);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(release.join("a.tar.xz"))
        .expect("signed payload");
    file.set_len((5 << 20) + 2).expect("extend by one byte");
    verify(false);
}

#[test]
fn verify_release_bounds_signed_sparse_payload_and_unsigned_manifest_separately() {
    let temp = TempDir::new().expect("temp dir");
    let release = temp.path().join("release");
    let keys = temp.path().join("keys");
    std::fs::create_dir(&release).expect("release dir");
    write_release_key_dir(&keys);
    let oversized = (512_u64 << 20) + 1;
    let signer = fixture_artifact_signing_key(b"current");
    let mut manifest = build_and_sign_manifest(&[("payload", b"")], &signer);
    manifest.entries.get_mut("payload").unwrap().size_bytes = oversized;
    let signature = sign_artifact(&signer, &manifest.canonical_signature_payload());
    let sums = release.join("SHA256SUMS");
    std::fs::write(&sums, manifest.canonical_bytes()).expect("signed sums");
    std::fs::write(release.join("SHA256SUMS.sig"), hex::encode(signature)).unwrap();
    std::fs::File::create(release.join("payload"))
        .unwrap()
        .set_len(oversized)
        .expect("sparse oversized payload");
    let rejected = || {
        let output = run_cli(&[
            "verify",
            "release",
            release.to_str().unwrap(),
            "--key-dir",
            keys.to_str().unwrap(),
            "--json",
        ]);
        assert!(!output.status.success());
        parse_json_stdout(&output)
    };
    let report = rejected();
    assert_eq!(report["manifest_signature_ok"], true);
    assert_eq!(report["overall_pass"], false);
    assert_eq!(report["results"][0]["passed"], false);
    assert_eq!(
        report["results"][0]["failure_reason"],
        "release artifact exceeds the 512 MiB limit"
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(&sums)
        .unwrap()
        .set_len((5 << 20) + 1)
        .expect("oversized manifest");
    let error = rejected();
    assert_eq!(
        error["schema_version"],
        "franken-node/verify-release-error-cli/v1"
    );
    assert_eq!(error["ok"], false);
    let message = error["error"].as_str().expect("manifest error");
    assert!(
        message.contains("SHA256SUMS") && message.contains("5242880"),
        "{message}"
    );
}

#[test]
fn verify_release_success_json_matches_snapshot() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [
        (
            "franken-node-linux-x64.tar.xz",
            b"artifact-linux-x64" as &[u8],
        ),
        (
            "franken-node-darwin-arm64.tar.xz",
            b"artifact-darwin-arm64" as &[u8],
        ),
    ];
    write_signed_release_fixture(&release_dir, &artifacts);
    write_release_key_dir(&key_dir);

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);
    assert!(
        output.status.success(),
        "verify release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output);
    assert_json_snapshot!(
        "verify_release_success_json",
        canonicalize_verify_release_snapshot(payload, &release_dir, &key_dir)
    );
}

#[test]
fn verify_release_fails_when_unlisted_artifact_exists() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &artifacts);
    write_release_key_dir(&key_dir);
    std::fs::write(release_dir.join("rogue-extra.bin"), b"rogue payload")
        .expect("write rogue artifact");

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "expected verify release failure for unlisted artifact"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["manifest_signature_ok"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(payload["overall_pass"], serde_json::Value::Bool(false));

    let results = payload["results"].as_array().expect("results array");
    let rogue_entry = results
        .iter()
        .find(|row| {
            row["artifact_name"] == serde_json::Value::String("rogue-extra.bin".to_string())
        })
        .expect("rogue artifact result entry");
    assert_eq!(rogue_entry["passed"], serde_json::Value::Bool(false));
    assert!(
        rogue_entry["failure_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("not listed")
    );
    assert_json_snapshot!(
        "verify_release_unlisted_artifact_json",
        canonicalize_verify_release_snapshot(payload, &release_dir, &key_dir)
    );
}

#[test]
fn release_manifest_inserted_invalid_line_fails_closed() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &artifacts);
    write_release_key_dir(&key_dir);

    let manifest_path = release_dir.join("SHA256SUMS");
    let mut manifest = std::fs::read_to_string(&manifest_path).expect("manifest");
    manifest.push_str("not covered by the manifest signature\n");
    std::fs::write(&manifest_path, manifest).expect("tamper manifest");

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);

    assert!(
        !output.status.success(),
        "expected inserted manifest line to fail closed"
    );
    // bd-ymbjw: `--json` failures emit the schema-versioned envelope on
    // stdout with stderr left clean; the manifest diagnostics live there.
    let error_payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("verify release --json error envelope");
    assert_eq!(
        error_payload["schema_version"],
        "franken-node/verify-release-error-cli/v1"
    );
    let error_text = error_payload["error"].as_str().unwrap_or_default();
    assert!(error_text.contains("manifest"));
    assert!(error_text.contains("not canonical"));
}

#[test]
fn release_manifest_modified_field_invalidates_signature() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &artifacts);
    write_release_key_dir(&key_dir);

    let manifest_path = release_dir.join("SHA256SUMS");
    let manifest = std::fs::read_to_string(&manifest_path).expect("manifest");
    let mut fields = manifest.trim_end().split("  ").collect::<Vec<_>>();
    assert_eq!(fields.len(), 3);
    fields[2] = "999";
    std::fs::write(&manifest_path, format!("{}\n", fields.join("  "))).expect("tamper manifest");

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);

    assert!(
        !output.status.success(),
        "expected modified manifest field to invalidate signature"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["manifest_signature_ok"],
        serde_json::Value::Bool(false)
    );
    assert_eq!(payload["overall_pass"], serde_json::Value::Bool(false));
}

#[test]
fn verify_release_fails_without_key_dir() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    std::fs::create_dir_all(&release_dir).expect("release dir");

    let artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &artifacts);

    let release_arg = release_dir.to_string_lossy().to_string();
    let output = run_cli(&["verify", "release", &release_arg, "--json"]);
    assert!(
        !output.status.success(),
        "expected verify release failure without an explicit key directory"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-release-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--key-dir"),
        "missing --key-dir --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `verify release` requires --key-dir"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_release_json_fails_closed_when_release_path_missing() {
    let output = run_cli(&["verify", "release", "--json"]);
    assert!(
        !output.status.success(),
        "verify release --json should fail when the release path is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-release-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("release path"),
        "missing release path --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `verify release` requires a release path"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_release_fails_with_invalid_key_directory() {
    let temp = TempDir::new().expect("temp dir");
    let release_dir = temp.path().join("release");
    let key_dir = temp.path().join("keys");
    std::fs::create_dir_all(&release_dir).expect("release dir");
    std::fs::create_dir_all(&key_dir).expect("key dir");

    let artifacts = [(
        "franken-node-linux-x64.tar.xz",
        b"artifact-linux-x64" as &[u8],
    )];
    write_signed_release_fixture(&release_dir, &artifacts);
    std::fs::write(key_dir.join("README.txt"), "this is not an Ed25519 key")
        .expect("write invalid key file");

    let release_arg = release_dir.to_string_lossy().to_string();
    let key_dir_arg = key_dir.to_string_lossy().to_string();
    let output = run_cli(&[
        "verify",
        "release",
        &release_arg,
        "--key-dir",
        &key_dir_arg,
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "expected verify release failure with invalid key directory"
    );

    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-release-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("no usable Ed25519 public keys found"),
        "invalid key-dir --json must name the key failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: no usable Ed25519 public keys found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_transparency_log_json_fails_closed_when_log_path_missing() {
    let output = run_cli(&["verify", "transparency-log", "--json"]);
    assert!(
        !output.status.success(),
        "verify transparency-log --json should fail when the log path is omitted"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-transparency-log-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.transparency-log");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("log path"),
        "missing log path --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `verify transparency-log` requires a log path"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_transparency_log_missing_file_json_fails_closed() {
    let output = run_cli(&[
        "verify",
        "transparency-log",
        "missing-transparency-log.jsonl",
        "--json",
    ]);
    assert!(
        !output.status.success(),
        "missing transparency log --json should fail closed"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-transparency-log-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.transparency-log");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("Failed to open transparency log"),
        "missing-file --json must name the open failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: Failed to open transparency log"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn verify_recovery_runbook_missing_input_json_fails_closed() {
    let output = run_cli(&["verify", "recovery-runbook", "--json"]);
    assert!(
        !output.status.success(),
        "recovery-runbook --json without input should fail closed"
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(
        payload["schema_version"],
        "franken-node/verify-recovery-runbook-error-cli/v1"
    );
    assert_eq!(payload["command"], "verify.recovery-runbook");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("Must provide either --readiness-input") || error.contains("--scenario"),
        "missing-input --json must name the required flags: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: Must provide either --readiness-input"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}
