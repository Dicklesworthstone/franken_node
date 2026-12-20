#[path = "trust_support/strict_dependency_admission.rs"]
mod strict_dependency_admission;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex, Once};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use frankenengine_node::config::{CliOverrides, Config, Profile};
use frankenengine_node::control_plane::fleet_transport::{
    FleetAction, FleetTargetKind, FleetTransport, NodeHealth, NodeStatus,
};
use frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport;
use frankenengine_node::ops::engine_dispatcher::{
    RunTrustRequirements, enforce_execution_fleet_policy, validate_execution_trust,
};
use frankenengine_node::security::remote_cap::{CapabilityProvider, RemoteOperation, RemoteScope};
use frankenengine_node::supply_chain::trust_card::{
    QuarantineSource, SnapshotSourceContext, TrustCard, TrustCardListFilter, TrustCardMutation,
    TrustCardRegistry, fixture_registry,
};
use frankenengine_node::supply_chain::trust_card_registry_store::TrustCardRegistryStore;
use serde_json::Value;

// DE-MOCKED: Removed FRANKEN_ENGINE_BIN="" and FRANKEN_NODE_ENGINE_BINARY_PATH="" environment
// variable overrides from 5 test functions to use real engine binary detection instead of stubs

// Deserializing into this struct is itself the schema assertion: every field
// must be present with the right type for the JSONL line to parse, even
// though only event_code/message are read back by name.
#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
struct StructuredLogEvent {
    timestamp: String,
    level: String,
    event_code: String,
    message: String,
    trace_id: String,
    span_id: String,
    surface: String,
}

const FIXTURE_RECEIPT_KEY_ID: &str = "72416df9f1dcd9b3";
const FIXTURE_REGISTRY_KEY: &[u8] = b"franken-node-trust-card-registry-key-v1";
const FIXTURE_REMOTECAP_KEY: &str = "trust-cli-e2e-remotecap-key";

static TEST_TRACING_INIT: Once = Once::new();

fn explicit_fixture_registry_config(profile: &str) -> String {
    // API-DRIFT REMEDIATION (bd-rjc2m.7): production config validation gained a second
    // fail-closed boundary — `security.authorized_api_keys` must be explicitly configured
    // (config.rs) — alongside the existing `trust.registry_signing_key`. Supply a fixed
    // fixture API key so the conformance harness exercises the real (non-synthesized) config
    // path. Any non-empty key satisfies the validator.
    format!(
        "profile = \"{profile}\"\n\n[trust]\nregistry_signing_key = \"{}\"\n\n\
         [security]\nauthorized_api_keys = [\"fnode-fixture-trust-cli-e2e\"]\n",
        BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY)
    )
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_franken-node"))
}

fn run_cli_in_workspace(workspace: &Path, args: &[&str]) -> Output {
    run_cli_in_workspace_with_env(workspace, args, &[])
}

fn run_cli_in_workspace_with_structured_logs(workspace: &Path, args: &[&str]) -> Output {
    let mut args_with_logs = args.to_vec();
    args_with_logs.push("--structured-logs-jsonl");
    run_cli_in_workspace_with_env(workspace, &args_with_logs, &[])
}

fn run_cli_in_workspace_with_env(workspace: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let binary_path = resolve_binary_path();
    assert!(
        binary_path.is_file(),
        "franken-node binary not found at {}",
        binary_path.display()
    );
    let mut command = Command::new(&binary_path);
    command.current_dir(workspace).args(args);
    command
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .env_remove("FRANKEN_NODE_OSV_QUERY_URL")
        .env_remove("FRANKEN_NODE_REMOTECAP_KEY")
        .env_remove("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN")
        .env_remove("FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS");
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .output()
        .unwrap_or_else(|err| panic!("failed running `{}`: {err}", args.join(" ")))
}

fn read_http_request(stream: &mut impl Read) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];

    loop {
        let bytes_read = stream.read(&mut chunk).expect("read request chunk");
        if bytes_read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..bytes_read]);

        let Some(headers_end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&buffer[..headers_end + 4]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("Content-Length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let total_length = headers_end + 4 + content_length;
        if buffer.len() >= total_length {
            break;
        }
    }

    String::from_utf8_lossy(&buffer).to_string()
}

fn accept_osv_fixture_connection(listener: &TcpListener, label: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "{label} timed out waiting for OSV fixture request"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("{label} accept failed: {err}"),
        }
    }
}

fn write_osv_response(
    stream: &mut TcpStream,
    status_code: u16,
    status_text: &str,
    response_body: &str,
) {
    let response = format!(
        "HTTP/1.1 {status_code} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    stream
        .write_all(response.as_bytes())
        .expect("write OSV fixture response");
}

fn spawn_osv_static_response_server(
    expected_requests: usize,
    status_code: u16,
    status_text: &'static str,
    response_body: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    spawn_osv_response_sequence_server(
        (0..expected_requests)
            .map(|_| (status_code, status_text, response_body.to_owned()))
            .collect(),
    )
}

fn spawn_osv_response_sequence_server(
    responses: Vec<(u16, &'static str, String)>,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind static OSV fixture server");
    listener
        .set_nonblocking(true)
        .expect("set static fixture listener nonblocking");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured_requests = Arc::clone(&requests);

    let handle = thread::spawn(move || {
        for (status_code, status_text, response_body) in responses {
            let mut stream = accept_osv_fixture_connection(&listener, "static OSV fixture");
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("set static fixture read timeout");
            let request = read_http_request(&mut stream);
            captured_requests
                .lock()
                .expect("lock static fixture requests")
                .push(
                    request
                        .split("\r\n\r\n")
                        .nth(1)
                        .unwrap_or_default()
                        .to_string(),
                );
            write_osv_response(&mut stream, status_code, status_text, &response_body);
        }
    });

    (format!("{address}/query"), requests, handle)
}

fn spawn_osv_stalling_server(
    expected_requests: usize,
    stall_for: Duration,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalling OSV fixture server");
    listener
        .set_nonblocking(true)
        .expect("set stalling fixture listener nonblocking");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured_requests = Arc::clone(&requests);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let mut stream = accept_osv_fixture_connection(&listener, "stalling OSV fixture");
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("set stalling fixture read timeout");
            let request = read_http_request(&mut stream);
            captured_requests
                .lock()
                .expect("lock stalling fixture requests")
                .push(
                    request
                        .split("\r\n\r\n")
                        .nth(1)
                        .unwrap_or_default()
                        .to_string(),
                );
            thread::sleep(stall_for);
        }
    });

    (format!("{address}/query"), requests, handle)
}

fn spawn_osv_fixture_server() -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind OSV fixture server");
    listener
        .set_nonblocking(true)
        .expect("set OSV fixture listener nonblocking");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured_requests = Arc::clone(&requests);

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept_osv_fixture_connection(&listener, "OSV fixture");
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("set OSV fixture read timeout");
            let request = read_http_request(&mut stream);
            let body = request
                .split("\r\n\r\n")
                .nth(1)
                .unwrap_or_default()
                .to_string();
            captured_requests
                .lock()
                .expect("lock requests")
                .push(body.clone());

            let (status_code, status_text, response_body) = if body.contains("\"@acme/auth-guard\"")
            {
                (
                    200,
                    "OK",
                    r#"{"vulns":[{"id":"OSV-2026-0001"}]}"#.to_string(),
                )
            } else if body.contains("\"@beta/telemetry-bridge\"") {
                (
                    503,
                    "Service Unavailable",
                    r#"{"error":"upstream unavailable"}"#.to_string(),
                )
            } else {
                (
                    404,
                    "Not Found",
                    r#"{"error":"unexpected package"}"#.to_string(),
                )
            };

            write_osv_response(&mut stream, status_code, status_text, &response_body);
        }
    });

    (format!("{address}/query"), requests, handle)
}

fn spawn_osv_observer_server() -> (String, Arc<Mutex<usize>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind observer server");
    listener
        .set_nonblocking(true)
        .expect("set observer listener nonblocking");
    let address = format!("http://{}", listener.local_addr().expect("local addr"));
    let request_count = Arc::new(Mutex::new(0_usize));
    let captured_count = Arc::clone(&request_count);

    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = read_http_request(&mut stream);
                    *captured_count.lock().expect("lock observer count") += 1;
                    write_osv_response(&mut stream, 200, "OK", r#"{"vulns":[]}"#);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("observer accept failed: {err}"),
            }
        }
    });

    (format!("{address}/query"), request_count, handle)
}

fn issue_osv_fixture_remotecap(workspace: &Path, osv_url: &str) -> PathBuf {
    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let key =
        frankenengine_node::security::remote_cap::derive_ed25519_signing_key(FIXTURE_REMOTECAP_KEY)
            .expect("fixture signing key");
    let provider = CapabilityProvider::with_ed25519_signing_key(key);
    let (cap, _) = provider
        .issue(
            "trust-cli-e2e",
            RemoteScope::new(
                vec![RemoteOperation::NetworkEgress],
                vec![osv_url.to_string()],
            ),
            issued_at,
            3_600,
            true,
            false,
            "trace-trust-cli-e2e-osv",
        )
        .expect("issue OSV fixture RemoteCap");
    let token_path = workspace.join(".franken-node/remotecap/osv-fixture-token.json");
    fs::create_dir_all(token_path.parent().expect("token parent")).expect("create token parent");
    fs::write(
        &token_path,
        serde_json::to_vec_pretty(&serde_json::json!({ "token": cap })).expect("token JSON"),
    )
    .expect("write OSV fixture RemoteCap token");
    token_path
}

fn seeded_fixture_trust_workspace_with_timestamp(now_secs: u64) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .expect("write config");

    let registry = fixture_registry(now_secs).expect("fixture registry");
    let path = dir
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    registry
        .persist_authoritative_state(&path)
        .expect("persist trust registry");
    fs::write(
        dir.path()
            .join(".franken-node/state/trust-card-registry.fixture-source.json"),
        concat!(
            "{\n",
            "  \"source_helper\": \"fixture_registry\",\n",
            "  \"purpose\": \"trust-cli-e2e deterministic fixture seed\",\n",
            "  \"authoritative_state_path\": \".franken-node/state/trust-card-registry.v1.json\"\n",
            "}\n"
        ),
    )
    .expect("write fixture metadata");
    dir
}

fn seeded_fixture_trust_workspace() -> tempfile::TempDir {
    seeded_fixture_trust_workspace_with_timestamp(1_000)
}

fn rewrite_fixture_last_verified_timestamps(workspace: &Path, now_secs: u64) {
    let registry_path = workspace.join(".franken-node/state/trust-card-registry.v1.json");
    let timestamp = chrono::DateTime::from_timestamp(now_secs as i64, 0)
        .expect("valid test timestamp")
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut config = Config::for_profile(Profile::Balanced);
    config.trust.registry_signing_key = Some(BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY));
    let mut registry = TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &config.trust,
        now_secs,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load trust registry for timestamp rewrite");
    let cards = registry
        .list(
            &TrustCardListFilter::empty(),
            "trace-trust-cli-e2e-refresh-timestamps",
            now_secs,
        )
        .expect("list trust cards for timestamp rewrite");
    for card in cards {
        registry
            .update(
                &card.extension.extension_id,
                TrustCardMutation {
                    certification_level: None,
                    revocation_status: None,
                    active_quarantine: None,
                    reputation_score_basis_points: None,
                    reputation_trend: None,
                    user_facing_risk_assessment: None,
                    last_verified_timestamp: Some(timestamp.clone()),
                    evidence_refs: None,
                },
                now_secs,
                "trace-trust-cli-e2e-refresh-timestamps",
            )
            .expect("rewrite trust-card timestamp");
    }
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist refreshed trust registry");
}

fn config_only_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .expect("write config");
    dir
}

fn scannable_trust_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .expect("write config");
    fs::write(
        dir.path().join("package.json"),
        r#"{
  "name": "scan-fixture",
  "version": "1.0.0",
  "dependencies": {
    "react": "^19.2.0"
  },
  "devDependencies": {
    "typescript": "^5.8.3"
  },
  "optionalDependencies": {
    "@types/node": "^24.9.2"
  }
}
"#,
    )
    .expect("write package manifest");
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{
  "name": "scan-fixture",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "scan-fixture",
      "version": "1.0.0"
    },
    "node_modules/react": {
      "version": "19.2.4",
      "integrity": "sha512-AQIDBA=="
    },
    "node_modules/typescript": {
      "version": "5.8.3",
      "integrity": "sha512-BQYHCA=="
    },
    "node_modules/@types/node": {
      "version": "24.9.2",
      "integrity": "sha512-CQoLDA=="
    }
  }
}
"#,
    )
    .expect("write package lockfile");
    dir
}

fn write_run_package_manifest(workspace: &Path, dependencies: &[(&str, &str)]) {
    let dependency_map = dependencies
        .iter()
        .map(|(name, version)| ((*name).to_string(), Value::String((*version).to_string())))
        .collect::<serde_json::Map<String, Value>>();
    let manifest = serde_json::json!({
        "name": "trust-gate-e2e",
        "version": "1.0.0",
        "main": "index.js",
        "dependencies": dependency_map,
    });
    fs::write(
        workspace.join("package.json"),
        serde_json::to_string_pretty(&manifest).expect("manifest"),
    )
    .expect("write package.json");
    fs::write(workspace.join("index.js"), "console.log('hello');\n").expect("write index.js");
}

fn run_native_trust_check(workspace: &Path) -> Output {
    let binary = resolve_binary_path();
    run_cli_in_workspace(
        workspace,
        &[
            "run",
            ".",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            binary.to_str().expect("binary path"),
            "--json",
        ],
    )
}

fn assert_revoked_dependency_blocks_run(output: &Output, extension_id: &str) -> Value {
    assert!(
        !output.status.success(),
        "revoked dependency must block the guest: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report = parse_json_stdout(output, "revoked dependency preflight");
    assert_eq!(report["verdict"]["status"], "blocked", "{report:#}");
    assert_eq!(report["receipt"]["decision"], "denied", "{report:#}");
    assert!(
        report["verdict"]["violations"]
            .as_array()
            .expect("violations")
            .iter()
            .any(|violation| violation["kind"] == "revoked"
                && violation["extension_id"] == extension_id),
        "revocation must name the actual package: {report:#}"
    );
    assert!(
        report.get("dispatch").is_none(),
        "guest must not dispatch: {report:#}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("guest-must-not-start"),
        "guest console must not run before refusal"
    );
    report
}

fn parse_json_stdout(output: &Output, context: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("{context} should emit valid JSON: {err}\nstdout:\n{stdout}"))
}

/// Parse only the FIRST JSON document from stderr, ignoring whatever follows.
/// With `--structured-logs-jsonl`, governed engine runs append RUN-* log
/// lines after the preflight document (bd-etgyw), so the strict whole-buffer
/// variant cannot read these payloads.
fn parse_first_json_stderr(output: &Output, context: &str) -> Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    match serde_json::Deserializer::from_str(&stderr)
        .into_iter::<Value>()
        .next()
    {
        Some(Ok(value)) => value,
        Some(Err(err)) => panic!("{context} should emit valid JSON: {err}\nstderr:\n{stderr}"),
        None => panic!("{context} should emit a JSON document\nstderr:\n{stderr}"),
    }
}

fn init_test_tracing() {
    TEST_TRACING_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    });
}

fn log_pipeline_step(step_number: usize, step_name: &str, expected_outcome: &str) {
    init_test_tracing();
    tracing::info!(step_number, step_name, expected_outcome);
}

fn parse_structured_logs(stderr_bytes: &[u8]) -> Vec<StructuredLogEvent> {
    let stderr = String::from_utf8_lossy(stderr_bytes);
    let mut events = Vec::new();

    for line in stderr.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<StructuredLogEvent>(line) {
            Ok(event) => events.push(event),
            Err(_) => {
                // Skip lines that aren't structured log events (e.g., regular stderr output)
                continue;
            }
        }
    }

    events
}

fn assert_structured_log_event_exists(
    events: &[StructuredLogEvent],
    event_code: &str,
    message_contains: &str,
) {
    let matching_event = events
        .iter()
        .find(|event| event.event_code == event_code && event.message.contains(message_contains));

    assert!(
        matching_event.is_some(),
        "Expected structured log event with code '{}' and message containing '{}' not found. Available events: {:#?}",
        event_code,
        message_contains,
        events
            .iter()
            .map(|e| format!("{}:{}", e.event_code, e.message))
            .collect::<Vec<_>>()
    );
}

fn manifest_dependency_map(entries: &[(&str, &str)]) -> serde_json::Map<String, Value> {
    entries
        .iter()
        .map(|(name, version)| ((*name).to_string(), Value::String((*version).to_string())))
        .collect()
}

fn write_pipeline_package_manifest(
    workspace: &Path,
    dependencies: &[(&str, &str)],
    dev_dependencies: &[(&str, &str)],
    optional_dependencies: &[(&str, &str)],
) {
    let manifest = serde_json::json!({
        "name": "full-pipeline-e2e",
        "version": "1.0.0",
        "main": "index.js",
        "dependencies": manifest_dependency_map(dependencies),
        "devDependencies": manifest_dependency_map(dev_dependencies),
        "optionalDependencies": manifest_dependency_map(optional_dependencies),
    });
    fs::write(
        workspace.join("package.json"),
        serde_json::to_string_pretty(&manifest).expect("manifest"),
    )
    .expect("write package.json");
    fs::write(workspace.join("index.js"), "console.log('pipeline ok');\n").expect("write index.js");
}

fn write_pipeline_lockfile(workspace: &Path) {
    // These pipeline cases assert an exact integrity binding. Use full-size
    // hermetic SHA-512 digests; shortened parser samples are inventory-only.
    let integrity = |byte| format!("sha512-{}", BASE64_STANDARD.encode([byte; 64]));
    fs::write(
        workspace.join("package-lock.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "name": "full-pipeline-e2e",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "full-pipeline-e2e", "version": "1.0.0"},
                "node_modules/react": {"version": "19.2.4", "integrity": integrity(1_u8)},
                "node_modules/typescript": {"version": "5.8.3", "integrity": integrity(2_u8)},
                "node_modules/@types/node": {"version": "24.9.2", "integrity": integrity(3_u8)}
            }
        }))
        .expect("full-length integrity fixture"),
    )
    .expect("write package lockfile");
}

#[cfg(unix)]
fn runtime_bin_path(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH must be set for runtime discovery");
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("required runtime `{name}` missing from PATH"))
}

#[cfg(unix)]
fn runtime_path_env(required: &[&str]) -> String {
    let mut directories = Vec::new();
    for name in required {
        let parent = runtime_bin_path(name)
            .parent()
            .expect("runtime parent dir")
            .to_path_buf();
        if !directories
            .iter()
            .any(|existing: &PathBuf| existing == &parent)
        {
            directories.push(parent);
        }
    }
    std::env::join_paths(directories)
        .expect("join runtime PATH")
        .to_string_lossy()
        .into_owned()
}

fn write_runtime_probe_script(workspace: &Path, entrypoint: &str, marker: &str) {
    fs::write(
        workspace.join(entrypoint),
        format!(
            r#"const path = require("path");
console.log(JSON.stringify({{
  marker: "{marker}",
  runtime: path.basename(process.argv0),
  release: process.release?.name ?? null,
  policy: process.env.FRANKEN_NODE_REQUESTED_POLICY_MODE ?? null
}}));
"#
        ),
    )
    .expect("write runtime probe script");
}

/// Probe for embedded franken-engine dispatch: pure literals only. Governed
/// runs grant no ambient authority (`require`, `process.env`,
/// `process.release` all fail lowering under balanced/strict), so the guest
/// proves execution by echoing the fixture marker and the expected runtime
/// identity (bd-etgyw).
fn write_engine_probe_script(workspace: &Path, entrypoint: &str, marker: &str) {
    fs::write(
        workspace.join(entrypoint),
        format!(
            r#"console.log(JSON.stringify({{
  marker: "{marker}",
  runtime: "franken-engine"
}}));
"#
        ),
    )
    .expect("write engine probe script");
}

fn parse_captured_runtime_probe(run_payload: &Value, context: &str) -> Value {
    let stdout = run_payload["dispatch"]["captured_output"]["stdout"]
        .as_str()
        .unwrap_or_else(|| panic!("{context} should capture runtime stdout"));
    let trimmed = stdout.trim();
    serde_json::from_str(trimmed).unwrap_or_else(|err| {
        panic!("{context} should capture a runtime probe json line: {err}\nstdout:\n{trimmed}")
    })
}

fn collect_workspace_entries(root: &Path, current: &Path, entries: &mut Vec<String>) {
    let mut children = fs::read_dir(current)
        .unwrap_or_else(|err| panic!("read_dir {}: {err}", current.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect::<Vec<_>>();
    children.sort();

    for child in children {
        let relative = child
            .strip_prefix(root)
            .expect("child under root")
            .display()
            .to_string();
        if child.is_dir() {
            entries.push(format!("{relative}/"));
            collect_workspace_entries(root, &child, entries);
        } else {
            entries.push(relative);
        }
    }
}

fn collect_state_file_dumps(root: &Path, current: &Path, dumps: &mut Vec<String>) {
    let mut children = fs::read_dir(current)
        .unwrap_or_else(|err| panic!("read_dir {}: {err}", current.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect::<Vec<_>>();
    children.sort();

    for child in children {
        if child.is_dir() {
            collect_state_file_dumps(root, &child, dumps);
            continue;
        }

        let relative = child
            .strip_prefix(root)
            .expect("state file under root")
            .display()
            .to_string();
        let raw = fs::read(&child).unwrap_or_else(|err| panic!("read {}: {err}", child.display()));
        dumps.push(format!(
            "-- {relative} --\n{}",
            if raw.len() > 4_096 {
                format!("{}...\n<truncated>", String::from_utf8_lossy(&raw[..4_096]))
            } else {
                String::from_utf8_lossy(&raw).into_owned()
            }
        ));
    }
}

fn workspace_diagnostics(workspace: &Path) -> String {
    let mut entries = Vec::new();
    collect_workspace_entries(workspace, workspace, &mut entries);
    let listing = if entries.is_empty() {
        "<empty>".to_string()
    } else {
        entries.join("\n")
    };

    let state_root = workspace.join(".franken-node/state");
    let state_dump = if state_root.is_dir() {
        let mut dumps = Vec::new();
        collect_state_file_dumps(workspace, &state_root, &mut dumps);
        if dumps.is_empty() {
            "<state dir empty>".to_string()
        } else {
            dumps.join("\n")
        }
    } else {
        "<state dir missing>".to_string()
    };

    format!("workspace files:\n{listing}\n\nstate files:\n{state_dump}")
}

fn panic_with_command_diagnostics(
    context: &str,
    workspace: &Path,
    args: &[&str],
    output: &Output,
) -> ! {
    panic!(
        "{context} failed\ncommand: franken-node {}\nstatus: {}\nstdout:\n{}\nstderr:\n{}\n{}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        workspace_diagnostics(workspace),
    );
}

fn ensure_command_success(context: &str, workspace: &Path, args: &[&str], output: &Output) {
    if !output.status.success() {
        panic_with_command_diagnostics(context, workspace, args, output);
    }
}

fn read_json_file(path: &Path, context: &str) -> Value {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed reading {context} {}: {err}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed parsing {context} {} as json: {err}", path.display()))
}

fn trust_card_cli_golden_path(file_name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/goldens/trust_card_cli")
        .join(file_name)
}

fn assert_trust_card_cli_golden(file_name: &str, actual: &str) {
    let golden_path = trust_card_cli_golden_path(file_name);
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        fs::create_dir_all(golden_path.parent().expect("golden path has parent"))
            .expect("create trust-card CLI golden directory");
        fs::write(&golden_path, actual).expect("write trust-card CLI golden");
        return;
    }

    let expected = fs::read_to_string(&golden_path)
        .unwrap_or_else(|err| panic!("read golden {}: {err}", golden_path.display()));
    if actual != expected {
        let actual_path = golden_path.with_extension("actual");
        fs::write(&actual_path, actual).expect("write actual trust-card CLI output");
        panic!(
            "trust-card CLI golden mismatch for {}\nexpected: {}\nactual: {}",
            file_name,
            golden_path.display(),
            actual_path.display()
        );
    }
}

fn assert_trust_card_cli_json_golden(file_name: &str, value: &Value) {
    let actual = serde_json::to_string_pretty(value).expect("pretty-print trust-card CLI JSON");
    assert_trust_card_cli_golden(file_name, &actual);
}

// bd-rjc2m: the CLI fleet path is the durable frankensqlite store since the
// durable-transport switch; the shared-state helper must read the same store
// or quarantine actions never appear to reach it.
fn shared_fleet_transport(shared_state_dir: &Path) -> DurableFleetTransport {
    let mut transport = DurableFleetTransport::new(shared_state_dir.to_path_buf())
        .expect("open durable fleet transport");
    transport.initialize().expect("initialize fleet transport");
    transport
}

fn write_receipt_signing_key(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create key dir");
    }
    fs::write(path, hex::encode([42_u8; 32])).expect("write receipt signing key");
}

/// Reconstruct both commitments from independent CLI observations. Do not
/// create a second Receipt with the implementation being checked.
fn assert_trust_export(signed: &Value, request: Value, result: Value, evidence: &[String]) {
    use ed25519_dalek::SigningKey;
    use frankenengine_node::security::decision_receipt::{
        Decision, SignedReceipt, verify_receipt_with_audience,
    };
    use sha2::{Digest, Sha256};

    fn digest(mut value: Value) -> String {
        value.sort_all_objects();
        let json = serde_json::to_vec(&value).expect("canonical decision");
        let mut hash = Sha256::new();
        hash.update(b"decision_receipt_hash_v1:");
        hash.update((json.len() as u64).to_le_bytes());
        hash.update(json);
        hex::encode(hash.finalize())
    }

    let mut exported: SignedReceipt =
        serde_json::from_value(signed.clone()).expect("signed receipt");
    let key = SigningKey::from_bytes(&[42; 32]).verifying_key();
    assert!(
        verify_receipt_with_audience(&exported, &key, None, Some("franken-node")).expect("verify")
    );
    assert_eq!(exported.receipt.decision, Decision::Approved);
    assert_eq!(exported.receipt.input_hash, digest(request));
    assert_eq!(exported.receipt.output_hash, digest(result));
    assert_eq!(exported.receipt.evidence_refs, evidence);
    assert!(exported.receipt.rollback_command.is_empty());
    exported.receipt.output_hash = "00".repeat(32);
    assert!(
        !verify_receipt_with_audience(&exported, &key, None, Some("franken-node")).expect("tamper")
    );
}

#[test]
fn trust_card_json_fails_closed_when_extension_id_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "card", "--json"]);
    assert!(
        !output.status.success(),
        "trust card --json should fail when the extension id is omitted"
    );
    let payload = parse_json_stdout(&output, "trust card --json missing extension id");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.card");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("extension id"),
        "missing extension id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `trust card` requires an extension id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_displays_known_extension_details() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "card", "npm:@acme/auth-guard"]);
    assert!(
        output.status.success(),
        "trust card failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("extension: npm:@acme/auth-guard@1.4.2"));
    assert!(stdout.contains("publisher: Acme Security"));
    assert!(stdout.contains("risk: Low"));
}

/// Declared dependencies with no trust registry cannot be checked for
/// revocation: strict refuses to run (`registry_missing`) and names the
/// bootstrap command; legacy-risky runs with the same advice as a skip.
#[test]
fn run_missing_registry_suggests_init_scan() {
    let workspace = config_only_workspace();
    write_run_package_manifest(workspace.path(), &[("@acme/auth-guard", "^1.4.2")]);

    let strict = run_cli_in_workspace(workspace.path(), &["run", "--policy", "strict", "."]);
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert!(
        !strict.status.success(),
        "strict must refuse dependencies whose trust state cannot be consulted: {stderr}"
    );
    assert!(
        stderr.contains("authoritative trust registry missing"),
        "{stderr}"
    );
    assert!(
        stderr.contains("franken-node init --profile strict --scan"),
        "the refusal must name the bootstrap command: {stderr}"
    );

    let legacy = run_cli_in_workspace(
        workspace.path(),
        &["run", "--policy", "legacy-risky", "--json", "."],
    );
    let payload = parse_json_stdout(&legacy, "legacy-risky run with missing registry");
    assert_eq!(payload["preflight"]["verdict"]["status"], "skipped");
    assert!(
        payload["preflight"]["verdict"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("init --profile legacy-risky --scan")),
        "legacy-risky must still name the bootstrap command: {payload}"
    );
}

#[test]
fn lost_or_corrupt_trust_authority_blocks_preflight_in_every_profile() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        durable_store_authority_path, durable_store_path, registry_snapshot_path,
    };

    for loss in ["missing", "empty", "corrupt"] {
        let workspace = seeded_fixture_trust_workspace();
        write_run_package_manifest(workspace.path(), &[("@acme/auth-guard", "^1.4.2")]);
        let revoked = run_cli_in_workspace(
            workspace.path(),
            &["trust", "revoke", "npm:@acme/auth-guard", "--json"],
        );
        assert!(
            revoked.status.success(),
            "{}",
            String::from_utf8_lossy(&revoked.stderr)
        );

        let snapshot = registry_snapshot_path(workspace.path());
        let database = durable_store_path(&snapshot);
        let authority = durable_store_authority_path(&snapshot);
        assert!(
            authority.is_file(),
            "durable trust must retain its takeover marker"
        );
        fs::rename(&database, database.with_extension("db.retained"))
            .expect("retain the revoked authority while simulating database loss");
        // A retained WAL may legitimately recover committed rows. Move the
        // complete old database aside so empty/corrupt fixtures test actual
        // authority loss rather than a valid recovery.
        for suffix in ["wal", "shm", "journal"] {
            let sidecar = PathBuf::from(format!("{}-{suffix}", database.display()));
            if sidecar.exists() {
                fs::rename(
                    &sidecar,
                    PathBuf::from(format!("{}.retained", sidecar.display())),
                )
                .expect("retain database sidecar");
            }
        }
        match loss {
            "missing" => {}
            "empty" => fs::write(&database, b"").expect("simulate incomplete database"),
            "corrupt" => fs::write(&database, b"unreadable trust authority")
                .expect("simulate corrupt database"),
            _ => unreachable!(),
        }

        for profile in ["strict", "balanced", "legacy-risky"] {
            let output = run_cli_in_workspace(
                workspace.path(),
                &["run", "--policy", profile, "--json", "."],
            );
            assert!(
                !output.status.success(),
                "{profile} must refuse {loss} established authority: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            let report = parse_json_stdout(&output, "unavailable trust authority");
            assert_eq!(report["verdict"]["status"], "blocked", "{report:#}");
            assert_eq!(report["receipt"]["decision"], "denied", "{report:#}");
            assert!(
                report["verdict"]["violations"]
                    .as_array()
                    .expect("violations")
                    .iter()
                    .any(|violation| violation["kind"] == "registry_corrupt"),
                "{profile} must not reclassify {loss} authority as a new project: {report:#}"
            );
            assert!(
                report.get("dispatch").is_none(),
                "guest must not dispatch: {report:#}"
            );
        }
        if loss == "missing" {
            assert!(
                !database.exists(),
                "failed reads must not recreate the database"
            );
        }
    }
}

#[test]
fn init_and_scan_cannot_rebootstrap_lost_trust_authority() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        durable_store_authority_path, durable_store_path, registry_snapshot_path,
    };

    let workspace = seeded_fixture_trust_workspace();
    write_run_package_manifest(workspace.path(), &[("@acme/auth-guard", "^1.4.2")]);
    let revoked = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );

    let snapshot = registry_snapshot_path(workspace.path());
    let database = durable_store_path(&snapshot);
    let retained = database.with_extension("db.retained");
    let authority = durable_store_authority_path(&snapshot);
    let marker = fs::read(&authority).expect("read durable takeover marker");
    fs::rename(&database, &retained).expect("retain database during simulated loss");

    for args in [
        vec!["init", "--out-dir", ".", "--backup-existing", "--json"],
        vec!["trust", "scan", ".", "--json"],
        vec!["trust", "list", "--json"],
    ] {
        let output = run_cli_in_workspace(workspace.path(), &args);
        assert!(
            !output.status.success(),
            "{} must refuse unavailable established authority: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout)
        );
        let report = parse_json_stdout(&output, "lost trust authority cannot be bootstrapped");
        assert!(
            report["error"]
                .as_str()
                .is_some_and(|error| error.contains("authority")),
            "the error must identify the unavailable authority: {report:#}"
        );
        assert!(
            !database.exists(),
            "a refusal must not create replacement trust state"
        );
        assert_eq!(fs::read(&authority).expect("retained marker"), marker);
    }

    fs::rename(&retained, &database).expect("restore the original durable authority");
    let restored = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let card = parse_json_stdout(&restored, "restored trust authority");
    assert_eq!(card["revocation_status"]["status"], "revoked");
}

#[test]
fn run_json_emits_blocked_preflight_verdict_for_revoked_dependency() {
    let workspace = seeded_fixture_trust_workspace();
    write_run_package_manifest(workspace.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);

    let output = run_cli_in_workspace(
        workspace.path(),
        &["run", "--policy", "strict", "--json", "."],
    );
    assert!(
        !output.status.success(),
        "run should block on revoked dependency"
    );

    let payload = parse_json_stdout(&output, "run --json blocked preflight");
    assert_eq!(payload["verdict"]["status"], "blocked");
    let violations = payload["verdict"]["violations"]
        .as_array()
        .expect("violations array");
    assert!(
        violations
            .iter()
            .any(|violation| violation["kind"] == "revoked")
    );
    assert_eq!(
        payload["receipt"]["action_name"],
        "run_preflight_trust_gate"
    );
    assert_eq!(payload["receipt"]["decision"], "denied");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: run blocked by trust preflight"),
        "--json must not append a second human Error line after the blocked preflight JSON: {stderr}"
    );
}

/// bd-reality-20260923-26n9r.15: a dependency whose trust card is High risk
/// (here a typosquat of `lodash`, raised by `trust scan`) is refused under
/// strict, admitted with a warning under balanced, and ignored under
/// legacy-risky. Built entirely through operator commands, offline.
#[test]
fn run_preflight_refuses_high_risk_dependency_under_strict_only() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let path = workspace.path();
    for (args, context) in [
        (
            &["init", "--profile", "balanced", "--out-dir", "."][..],
            "init",
        ),
        // Empty registry: records the revocation frontier without network.
        (&["trust", "sync", "--force"][..], "trust sync --force"),
    ] {
        let output = run_cli_in_workspace(path, args);
        assert!(
            output.status.success(),
            "{context} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    write_run_package_manifest(path, &[("lodahs", "1.0.0")]);
    let scan = run_cli_in_workspace(path, &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "trust scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let strict = run_cli_in_workspace(path, &["run", "--policy", "strict", "--json", "."]);
    assert!(
        !strict.status.success(),
        "strict must refuse a high-risk dependency"
    );
    let payload = parse_json_stdout(&strict, "strict run with high-risk dependency");
    assert_eq!(payload["verdict"]["status"], "blocked");
    let violation = payload["verdict"]["violations"]
        .as_array()
        .and_then(|violations| {
            violations
                .iter()
                .find(|violation| violation["kind"] == "high_risk")
        })
        .unwrap_or_else(|| panic!("expected a high_risk violation, got {payload}"));
    assert_eq!(violation["extension_id"], "npm:lodahs");
    assert!(
        violation["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("possible typosquat of popular package")),
        "the refusal must carry the card's reason: {violation}"
    );
    assert_eq!(payload["verdict"]["results"][0]["status"], "high_risk");

    let balanced = run_cli_in_workspace(path, &["run", "--policy", "balanced", "--json", "."]);
    let payload = parse_json_stdout(&balanced, "balanced run with high-risk dependency");
    assert_eq!(payload["preflight"]["verdict"]["status"], "passed");
    assert!(
        payload["preflight"]["verdict"]["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("npm:lodahs") && text.contains("risk")))),
        "balanced must admit with a risk warning: {payload}"
    );

    let legacy = run_cli_in_workspace(path, &["run", "--policy", "legacy-risky", "--json", "."]);
    let payload = parse_json_stdout(&legacy, "legacy-risky run with high-risk dependency");
    assert_eq!(payload["preflight"]["verdict"]["status"], "passed");
}

/// These exercise the same production admission function the native worker
/// invokes, against the real signed durable registry. They do not depend on
/// whether the current build links the JavaScript engine.
#[test]
fn execution_trust_admission_rechecks_previously_untracked_revocations() {
    let workspace = config_only_workspace();
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let registry_path =
        frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path(
            workspace.path(),
        );
    let mut registry = TrustCardRegistry::from_config(&config.trust).expect("empty registry");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist initially untracked registry");
    let requirements =
        RunTrustRequirements::new(&["npm:@beta/telemetry-bridge".to_string()], &[], true)
            .expect("retain untracked identity");
    let warnings = validate_execution_trust(workspace.path(), &config, &requirements, now)
        .expect("untracked dependencies retain the existing admission policy");
    assert!(warnings.iter().any(|warning| warning.contains("untracked")));

    // The registry acquires a signed revocation after preflight. The identity
    // was not in the old trusted-card set and must nevertheless be refused.
    let mut fixture = fixture_registry(now).expect("new signed registry observations");
    let revoked = fixture
        .read(
            "npm:@beta/telemetry-bridge",
            now + 3,
            "test-late-revocation-input",
        )
        .expect("read fixture card")
        .expect("revoked fixture card");
    let evidence_refs = revoked
        .derivation_evidence
        .as_ref()
        .expect("fixture retains signed evidence references")
        .evidence_refs
        .clone();
    let input = frankenengine_node::supply_chain::trust_card::TrustCardInput {
        extension: revoked.extension,
        publisher: revoked.publisher,
        certification_level: revoked.certification_level,
        capability_declarations: revoked.capability_declarations,
        behavioral_profile: revoked.behavioral_profile,
        revocation_status: revoked.revocation_status,
        provenance_summary: revoked.provenance_summary,
        reputation_score_basis_points: revoked.reputation_score_basis_points,
        reputation_trend: revoked.reputation_trend,
        active_quarantine: revoked.active_quarantine,
        dependency_trust_summary: revoked.dependency_trust_summary,
        last_verified_timestamp: revoked.last_verified_timestamp,
        user_facing_risk_assessment: revoked.user_facing_risk_assessment,
        evidence_refs,
    };
    registry
        .create(input, now + 3, "test-new-revocation")
        .expect("record new revoked identity");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist late revocation");
    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        config.profile = profile;
        let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 3)
            .expect_err("a new revocation always blocks")
            .to_string();
        assert!(error.contains("npm:@beta/telemetry-bridge"), "{error}");
        assert!(error.contains("revoked since preflight"), "{error}");
        assert!(error.contains("publisher key compromised"), "{error}");
    }
}

#[test]
fn execution_trust_admission_rechecks_a_legacy_skipped_registry_when_it_appears() {
    use frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path;

    let workspace = config_only_workspace();
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    config.profile = Profile::LegacyRisky;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let requirements =
        RunTrustRequirements::new(&["npm:@beta/telemetry-bridge".to_string()], &[], false)
            .expect("capture identities despite skipped preflight");
    let warnings = validate_execution_trust(workspace.path(), &config, &requirements, now)
        .expect("legacy-risky retains its explicit unavailable-registry behavior");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unavailable"))
    );
    let registry_path = registry_snapshot_path(workspace.path());
    fs::create_dir_all(registry_path.parent().expect("registry parent")).expect("state directory");
    fs::write(&registry_path, b"corrupt registry").expect("existing unreadable preflight input");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 1)
        .expect_err("existing unreadable authority cannot erase possible revocations")
        .to_string();
    assert!(
        error.contains("Trust registry validation failed"),
        "{error}"
    );
    fixture_registry(now)
        .expect("replacement signed registry")
        .persist_authoritative_state(&registry_path)
        .expect("operator creates valid authoritative state before execution");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 3)
        .expect_err("a skipped preflight cannot hide a newly available revocation")
        .to_string();
    assert!(error.contains("publisher key compromised"), "{error}");
}

#[test]
fn execution_trust_database_loss_cannot_restore_skipped_legacy_admission() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        durable_store_authority_path, durable_store_path, registry_snapshot_path,
    };

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now);
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    let snapshot = registry_snapshot_path(workspace.path());
    let database = durable_store_path(&snapshot);
    let authority = durable_store_authority_path(&snapshot);
    assert!(database.is_file(), "fixture committed durable authority");
    assert!(authority.is_file(), "commit retained the authority marker");
    assert!(!snapshot.exists(), "fixture has no legacy fallback");
    fs::rename(&database, database.with_extension("displaced-db"))
        .expect("preserve committed authority while simulating its loss");

    // Admission predates registry initialization. Its optional-registry flag
    // cannot override evidence that the project subsequently committed one.
    let requirements =
        RunTrustRequirements::new(&["npm:@beta/telemetry-bridge".to_string()], &[], false)
            .expect("retained skipped-preflight requirements");
    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        config.profile = profile;
        let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 3)
            .expect_err("lost established authority must block every execution profile");
        assert!(
            error
                .to_string()
                .contains("Trust registry validation failed at execution time"),
            "{profile}: {error:#}"
        );
        assert!(
            !database.exists(),
            "execution admission must not recreate lost authority"
        );
    }
}

#[test]
fn execution_trust_unreadable_authority_never_retains_legacy_skip() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        durable_store_path, registry_snapshot_path,
    };

    for state in [
        "malformed_snapshot",
        "orphan_high_water",
        "database_directory",
    ] {
        let workspace = config_only_workspace();
        let snapshot = registry_snapshot_path(workspace.path());
        fs::create_dir_all(snapshot.parent().expect("registry parent"))
            .expect("create authority directory");
        match state {
            "malformed_snapshot" => {
                fs::write(&snapshot, b"not an authenticated registry")
                    .expect("write malformed authority");
            }
            "orphan_high_water" => {
                fs::write(
                    snapshot.with_file_name("trust-card-registry.v1.json.high-water.json"),
                    b"retained high-water without its snapshot",
                )
                .expect("write orphaned authority");
            }
            "database_directory" => {
                fs::create_dir(durable_store_path(&snapshot))
                    .expect("replace database surface with a directory");
            }
            _ => unreachable!("known damage fixture"),
        }
        let mut config = Config::resolve_with_env(
            Some(&workspace.path().join("franken_node.toml")),
            CliOverrides::default(),
            &|_| None,
        )
        .expect("resolve signed-registry configuration")
        .config;
        let requirements =
            RunTrustRequirements::new(&["npm:@beta/telemetry-bridge".to_string()], &[], false)
                .expect("retained skipped-preflight requirements");
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            config.profile = profile;
            let error = validate_execution_trust(workspace.path(), &config, &requirements, 1)
                .expect_err("unreadable authority is never a legacy allowance");
            assert!(
                error
                    .to_string()
                    .contains("Trust registry validation failed at execution time"),
                "{state}/{profile}: {error:#}"
            );
        }
    }
}

#[test]
fn execution_trust_admission_rechecks_risk_escalation_with_current_profile() {
    use frankenengine_node::supply_chain::trust_card::{RiskAssessment, RiskLevel};
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        record_revocation_frontier, registry_snapshot_path,
    };

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now);
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    config.profile = Profile::Strict;
    let registry_path = registry_snapshot_path(workspace.path());
    record_revocation_frontier(
        &registry_path,
        &config.trust,
        now,
        "test: execution admission",
    )
    .expect("fresh recorded revocation frontier");
    let requirements = RunTrustRequirements::new(&[], &["npm:@acme/auth-guard".to_string()], true)
        .expect("retain previously trusted card");
    assert!(
        validate_execution_trust(workspace.path(), &config, &requirements, now + 3)
            .expect("low-risk card is admitted under strict")
            .is_empty()
    );
    let mut registry = TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &config.trust,
        now + 3,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load registry for new risk observation");
    registry
        .update(
            "npm:@acme/auth-guard",
            TrustCardMutation {
                user_facing_risk_assessment: Some(RiskAssessment {
                    level: RiskLevel::High,
                    summary: "new confirmed supply-chain finding".to_string(),
                }),
                certification_level: None,
                revocation_status: None,
                active_quarantine: None,
                reputation_score_basis_points: None,
                reputation_trend: None,
                last_verified_timestamp: None,
                evidence_refs: None,
            },
            now + 4,
            "test-risk-escalation",
        )
        .expect("record risk escalation");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist risk");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
        .expect_err("strict cannot reuse its earlier low-risk decision")
        .to_string();
    assert!(
        error.contains("high risk at execution admission"),
        "{error}"
    );
    assert!(
        error.contains("new confirmed supply-chain finding"),
        "{error}"
    );
    config.profile = Profile::Balanced;
    let warnings = validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
        .expect("balanced admits with a current risk warning");
    assert!(warnings.iter().any(|warning| warning.contains("high risk")));
    config.profile = Profile::LegacyRisky;
    assert!(
        validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
            .expect("legacy-risky retains its risk policy")
            .is_empty()
    );
}

#[test]
fn execution_trust_admission_honors_quarantine_profile_without_ignoring_revocation() {
    use frankenengine_node::supply_chain::trust_card::RevocationStatus;
    use frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path;

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now);
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    let registry_path = registry_snapshot_path(workspace.path());
    let requirements = RunTrustRequirements::new(&[], &["npm:@acme/auth-guard".to_string()], true)
        .expect("retain previously trusted card");
    let mut registry = TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &config.trust,
        now + 3,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load registry for quarantine");
    registry
        .update(
            "npm:@acme/auth-guard",
            TrustCardMutation {
                active_quarantine: Some(true),
                certification_level: None,
                revocation_status: None,
                reputation_score_basis_points: None,
                reputation_trend: None,
                user_facing_risk_assessment: None,
                last_verified_timestamp: None,
                evidence_refs: None,
            },
            now + 4,
            "test-quarantine",
        )
        .expect("quarantine extension");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist quarantine");
    for profile in [Profile::Strict, Profile::Balanced] {
        config.profile = profile;
        let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
            .expect_err("strict and balanced refuse quarantines")
            .to_string();
        assert!(error.contains("quarantined since preflight"), "{error}");
    }
    config.profile = Profile::LegacyRisky;
    let warnings = validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
        .expect("legacy-risky quarantine behavior matches preflight");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("quarantined"))
    );
    registry
        .update(
            "npm:@acme/auth-guard",
            TrustCardMutation {
                revocation_status: Some(RevocationStatus::Revoked {
                    reason: "late mandatory revocation".to_string(),
                    revoked_at: "2026-10-08T00:00:00Z".to_string(),
                }),
                certification_level: None,
                active_quarantine: None,
                reputation_score_basis_points: None,
                reputation_trend: None,
                user_facing_risk_assessment: None,
                last_verified_timestamp: None,
                evidence_refs: None,
            },
            now + 6,
            "test-revocation-after-quarantine",
        )
        .expect("revoke quarantined extension");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist revocation");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 7)
        .expect_err("legacy-risky cannot bypass revocation via a quarantine warning")
        .to_string();
    assert!(error.contains("late mandatory revocation"), "{error}");
}

#[test]
fn execution_trust_admission_refuses_registry_and_required_card_loss() {
    use frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path;

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now);
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    let requirements = RunTrustRequirements::new(&[], &["npm:@acme/auth-guard".to_string()], true)
        .expect("retain previously trusted card");
    validate_execution_trust(workspace.path(), &config, &requirements, now + 3)
        .expect("initially admitted card");
    fs::rename(
        workspace.path().join(".franken-node/state"),
        workspace.path().join("retained-original-state"),
    )
    .expect("move authoritative state away after preflight");
    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        config.profile = profile;
        let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 4)
            .expect_err("registry disappearance is never dependency-free execution")
            .to_string();
        assert!(
            error.contains("authoritative trust registry is missing"),
            "{error}"
        );
    }
    TrustCardRegistry::from_config(&config.trust)
        .expect("replacement registry")
        .persist_authoritative_state(&registry_snapshot_path(workspace.path()))
        .expect("persist empty replacement registry");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 5)
        .expect_err("a new empty registry cannot erase previously required cards")
        .to_string();
    assert!(error.contains("no longer tracked"), "{error}");
}

#[test]
fn execution_trust_admission_uses_execution_clock_for_frontier_expiry() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        record_revocation_frontier, registry_snapshot_path,
    };

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now);
    let mut config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;
    config.profile = Profile::Strict;
    record_revocation_frontier(
        &registry_snapshot_path(workspace.path()),
        &config.trust,
        now,
        "test: worker clock",
    )
    .expect("record fresh frontier");
    let requirements = RunTrustRequirements::new(&[], &["npm:@acme/auth-guard".to_string()], true)
        .expect("retain previously trusted card");
    validate_execution_trust(workspace.path(), &config, &requirements, now + 299)
        .expect("strict admits before its freshness boundary");
    let error = validate_execution_trust(workspace.path(), &config, &requirements, now + 300)
        .expect_err("worker cannot reuse the earlier preflight clock")
        .to_string();
    assert!(error.contains("RF_STALE_FRONTIER"), "{error}");
    config.profile = Profile::Balanced;
    let warnings = validate_execution_trust(workspace.path(), &config, &requirements, now + 3_601)
        .expect("balanced retains warning-only freshness behavior");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("RF_STALE_FRONTIER"))
    );
}

#[test]
fn execution_trust_requirements_refuse_omitted_or_oversized_authority() {
    let requirements = RunTrustRequirements::new(
        &["npm:untracked".to_string(), "npm:untracked".to_string()],
        &["npm:trusted".to_string()],
        true,
    )
    .expect("canonical bounded requirements");
    let mut encoded = serde_json::to_value(&requirements).expect("encode requirements");
    assert_eq!(
        encoded["dependency_ids"],
        serde_json::json!(["npm:trusted", "npm:untracked"])
    );
    assert_eq!(
        encoded["required_card_ids"],
        serde_json::json!(["npm:trusted"])
    );
    encoded
        .as_object_mut()
        .expect("object")
        .remove("required_card_ids");
    assert!(serde_json::from_value::<RunTrustRequirements>(encoded).is_err());
    let truncated: RunTrustRequirements = serde_json::from_value(serde_json::json!({
        "dependency_ids": [],
        "required_card_ids": ["npm:trusted"],
        "registry_required": true
    }))
    .expect("structural JSON is checked at execution admission");
    let workspace = tempfile::tempdir().expect("admission test workspace");
    let error = validate_execution_trust(workspace.path(), &Config::default(), &truncated, 1)
        .expect_err("truncated identities cannot bypass a required card")
        .to_string();
    assert!(
        error.contains("omitted a previously trusted identity"),
        "{error}"
    );
    let optional_required_card: RunTrustRequirements = serde_json::from_value(serde_json::json!({
        "dependency_ids": ["npm:trusted"],
        "required_card_ids": ["npm:trusted"],
        "registry_required": false
    }))
    .expect("structural JSON is checked at execution admission");
    assert!(
        validate_execution_trust(
            workspace.path(),
            &Config::default(),
            &optional_required_card,
            1
        )
        .expect_err("required cards cannot make their registry optional")
        .to_string()
        .contains("previously required registry optional")
    );
    assert!(RunTrustRequirements::new(&["x".repeat(257)], &[], true).is_err());
    let oversized = vec!["x".repeat(256); 8_193];
    assert!(
        RunTrustRequirements::new(&oversized, &[], true)
            .expect_err("bound before deduplication")
            .to_string()
            .contains("identity byte limit")
    );
}

#[cfg(unix)]
#[test]
fn execution_fleet_admission_keeps_authenticated_policy_after_enrollment_loss() {
    use frankenengine_node::control_plane::fleet_transport::{
        FleetActionRecord, FleetPolicyArtifact, FleetRuntimePolicy, activate_fleet_policy_snapshot,
    };

    let workspace = tempfile::tempdir().expect("project");
    let action = FleetActionRecord {
        action_id: "worker-admission-policy-1".to_string(),
        emitted_at: chrono::Utc::now(),
        action: FleetAction::PolicyUpdate {
            zone_id: "zone-admission".to_string(),
            policy_version: "worker-admission-v1".to_string(),
            changed_fields: vec!["runtime.max_instructions".to_string()],
            artifact: Some(
                FleetPolicyArtifact::new(
                    1,
                    FleetRuntimePolicy {
                        max_instructions: Some(10_000),
                        ..FleetRuntimePolicy::default()
                    },
                )
                .expect("valid restrictive policy"),
            ),
        },
    };
    let expected = activate_fleet_policy_snapshot(workspace.path(), &[action], "zone-admission")
        .expect("durably activate")
        .expect("activated policy");
    let mut config = Config::default();
    let admitted = enforce_execution_fleet_policy(workspace.path(), &mut config, Some(&expected))
        .expect("parent admission");
    assert_eq!(admitted, Some(expected.clone()));
    assert_eq!(config.runtime.max_instructions, Some(10_000));
    fs::rename(
        workspace.path().join(".franken-node/state"),
        workspace.path().join("retained-enrollment"),
    )
    .expect("move both active and required documents after authenticated parent admission");
    let error = enforce_execution_fleet_policy(workspace.path(), &mut config, Some(&expected))
        .expect_err("worker must not forget the enrolled policy even if every marker disappears")
        .to_string();
    assert!(error.contains("fleet policy disappeared"), "{error}");
}

#[cfg(unix)]
#[test]
fn execution_fleet_admission_accepts_only_stricter_current_revisions() {
    use frankenengine_node::control_plane::fleet_transport::{
        FleetActionRecord, FleetPolicyArtifact, FleetRuntimePolicy, activate_fleet_policy_snapshot,
    };

    let workspace = tempfile::tempdir().expect("project");
    let action = |revision, limit| FleetActionRecord {
        action_id: format!("worker-policy-{revision}"),
        emitted_at: chrono::Utc::now(),
        action: FleetAction::PolicyUpdate {
            zone_id: "all".to_string(),
            policy_version: format!("worker-v{revision}"),
            changed_fields: vec!["runtime.max_instructions".to_string()],
            artifact: Some(
                FleetPolicyArtifact::new(
                    revision,
                    FleetRuntimePolicy {
                        max_instructions: Some(limit),
                        ..FleetRuntimePolicy::default()
                    },
                )
                .expect("valid policy"),
            ),
        },
    };
    let expected =
        activate_fleet_policy_snapshot(workspace.path(), &[action(1, 10_000)], "zone-admission")
            .expect("activate original policy")
            .expect("original policy");
    let tighter =
        activate_fleet_policy_snapshot(workspace.path(), &[action(2, 5_000)], "zone-admission")
            .expect("activate stricter policy during worker startup")
            .expect("stricter policy");
    let mut config = Config::default();
    config.runtime.max_instructions = Some(7_000);
    assert_eq!(
        enforce_execution_fleet_policy(workspace.path(), &mut config, Some(&expected))
            .expect("worker applies current stricter revision"),
        Some(tighter.clone())
    );
    assert_eq!(config.runtime.max_instructions, Some(5_000));

    // Replacing the complete durable enrollment would hide its high-water mark
    // from a fresh process, but cannot hide it from this authenticated session.
    fs::rename(
        workspace.path().join(".franken-node/state"),
        workspace.path().join("retained-stricter-state"),
    )
    .expect("retain newer state while replacing enrollment");
    activate_fleet_policy_snapshot(workspace.path(), &[action(1, 10_000)], "zone-admission")
        .expect("create older durable state in the replacement store");
    let error = enforce_execution_fleet_policy(workspace.path(), &mut config, Some(&tighter))
        .expect_err("authenticated worker expectation rejects full-store rollback")
        .to_string();
    assert!(error.contains("rollback"), "{error}");
    assert_eq!(config.runtime.max_instructions, Some(5_000));
}

fn doctor_check_status(workspace: &Path, profile: &str, code: &str) -> String {
    let doctor = run_cli_in_workspace(workspace, &["doctor", "--profile", profile, "--json"]);
    let report = parse_json_stdout(&doctor, "doctor --json");
    let check = report["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["code"] == code))
        .unwrap_or_else(|| panic!("doctor --profile {profile} must report {code}: {report}"));
    tracing::info!(profile, code, check = %check, "doctor check");
    check["status"].as_str().unwrap_or_default().to_string()
}

/// bd-reality-20260923-26n9r.1: admitting a trusted dependency under strict
/// requires a fresh revocation frontier, and the frontier is the SIGNED record
/// `trust sync --force` writes into the registry store, never a file mtime.
/// A: the frontier the CLI records admits a strict run. B: the same frontier
/// 400 days old (re-recorded with this workspace's key through the store API;
/// the CLI has no clock override) is refused under strict and warned under
/// balanced. C: a frontier signed with another key is refused as
/// unauthenticated although it claims to be current. Doctor reports each state
/// as DR-TRUST-021.
#[cfg(unix)]
#[test]
fn run_revocation_frontier_is_signed_data_that_gates_strict_runs() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        read_revocation_frontier, record_revocation_frontier, registry_snapshot_path,
    };

    let workspace = tempfile::tempdir().expect("tempdir");
    let path = workspace.path();
    log_pipeline_step(
        1,
        "bootstrap",
        "init + trust sync --force on the empty registry record a signed frontier offline",
    );
    for (args, context) in [
        (
            &["init", "--profile", "balanced", "--out-dir", "."][..],
            "init",
        ),
        (&["trust", "sync", "--force"][..], "trust sync --force"),
    ] {
        let output = run_cli_in_workspace(path, args);
        assert!(
            output.status.success(),
            "{context} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    write_pipeline_package_manifest(path, &[("react", "^19.2.0")], &[], &[]);
    write_pipeline_lockfile(path);
    write_engine_probe_script(path, "index.js", "revocation-frontier");
    let scan = run_cli_in_workspace(path, &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "trust scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let registry = registry_snapshot_path(path);
    let config = Config::load(&path.join("franken_node.toml")).expect("load workspace config");
    let recorded = read_revocation_frontier(&registry, &config.trust)
        .expect("read the recorded frontier")
        .expect("trust sync --force records a frontier");
    assert!(
        recorded.source.starts_with("trust sync --force"),
        "{recorded:?}"
    );

    log_pipeline_step(2, "fresh_frontier", "strict admits the trusted dependency");
    let strict = run_cli_in_workspace(path, &["run", "--policy", "strict", "--json", "."]);
    let payload = parse_json_stdout(&strict, "A: strict run behind a fresh frontier");
    assert_eq!(
        payload["preflight"]["verdict"]["status"], "passed",
        "{payload}"
    );
    assert!(
        payload["preflight"]["verdict"]["results"]
            .as_array()
            .is_some_and(|results| results.iter().any(|result| result["extension_id"]
                == "npm:react"
                && result["status"] == "trusted")),
        "the fresh frontier must admit react as trusted: {payload}"
    );
    assert_eq!(doctor_check_status(path, "strict", "DR-TRUST-021"), "pass");

    log_pipeline_step(3, "aged_frontier", "strict refuses, balanced warns");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    record_revocation_frontier(
        &registry,
        &config.trust,
        now - 400 * 86_400,
        "test: trust sync --force 400 days ago",
    )
    .expect("record aged frontier");
    let strict = run_cli_in_workspace(path, &["run", "--policy", "strict", "--json", "."]);
    assert!(
        !strict.status.success(),
        "strict must refuse behind a stale frontier"
    );
    let payload = parse_json_stdout(&strict, "B: strict run behind an aged frontier");
    assert_eq!(payload["verdict"]["status"], "blocked", "{payload}");
    let violation = payload["verdict"]["violations"]
        .as_array()
        .and_then(|violations| {
            violations
                .iter()
                .find(|violation| violation["kind"] == "revocation_stale")
        })
        .unwrap_or_else(|| panic!("expected a revocation_stale violation, got {payload}"));
    assert!(
        violation["detail"].as_str().is_some_and(|detail| {
            detail.contains("RF_STALE_FRONTIER") && detail.contains("trust sync --force")
        }),
        "{violation}"
    );
    let balanced = run_cli_in_workspace(path, &["run", "--policy", "balanced", "--json", "."]);
    let payload = parse_json_stdout(&balanced, "B: balanced run behind an aged frontier");
    assert_eq!(
        payload["preflight"]["verdict"]["status"], "passed",
        "{payload}"
    );
    assert!(
        payload["preflight"]["verdict"]["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("RF_STALE_FRONTIER")))),
        "balanced must admit with a stale-frontier warning: {payload}"
    );
    assert_eq!(doctor_check_status(path, "strict", "DR-TRUST-021"), "fail");
    assert_eq!(
        doctor_check_status(path, "balanced", "DR-TRUST-021"),
        "warn"
    );

    log_pipeline_step(
        4,
        "forged_frontier",
        "a frontier signed with another key is refused",
    );
    let mut foreign = config.trust.clone();
    foreign.registry_signing_key = Some(BASE64_STANDARD.encode([0x5a_u8; 32]));
    record_revocation_frontier(&registry, &foreign, now, "forged: trust sync --force")
        .expect("record a frontier under a foreign key");
    let strict = run_cli_in_workspace(path, &["run", "--policy", "strict", "--json", "."]);
    assert!(
        !strict.status.success(),
        "strict must refuse behind a forged frontier"
    );
    let payload = parse_json_stdout(&strict, "C: strict run behind a forged frontier");
    assert!(
        payload["verdict"]["violations"]
            .as_array()
            .is_some_and(|violations| violations.iter().any(|violation| {
                violation["kind"] == "revocation_stale"
                    && violation["detail"]
                        .as_str()
                        .is_some_and(|detail| detail.contains("failed authentication"))
            })),
        "a frontier the registry key did not sign must not count: {payload}"
    );
    assert_eq!(doctor_check_status(path, "strict", "DR-TRUST-021"), "fail");
}

/// Denial reasons committed to a run's signed host-effect ledger.
fn ledger_denial_reasons(payload: &Value) -> Vec<String> {
    payload["dispatch"]["host_effect_ledger"]["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter(|entry| entry["receipt"]["policy_outcome"]["outcome"] == "denied")
                .filter_map(|entry| entry["receipt"]["policy_outcome"]["reason"].as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The engine run path records an SSRF-policy refusal only in the signed
/// host-effect ledger (it emits no telemetry events), and the auto-quarantine
/// trigger used to read telemetry alone: a balanced run whose guest hit the
/// cloud-metadata endpoint left `ssrf_violations` empty and quarantined
/// nothing despite `quarantine_on_high_risk = true`. The workspace keeps its
/// registry in the durable store only, the layout bd-reality-20260923-26n9r.1
/// found auto-quarantine silently skipping.
#[test]
fn run_ssrf_policy_denial_auto_quarantines_trusted_dependencies_from_durable_store() {
    use frankenengine_node::supply_chain::trust_card_registry_store::{
        durable_store_path, registry_snapshot_path,
    };

    let workspace = tempfile::tempdir().expect("tempdir");
    let path = workspace.path();
    log_pipeline_step(
        1,
        "bootstrap",
        "balanced workspace with react trusted in the durable registry",
    );
    for (args, context) in [
        (
            &["init", "--profile", "balanced", "--out-dir", "."][..],
            "init",
        ),
        (&["trust", "sync", "--force"][..], "trust sync --force"),
    ] {
        let output = run_cli_in_workspace(path, args);
        assert!(
            output.status.success(),
            "{context} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    write_pipeline_package_manifest(path, &[("react", "^19.2.0")], &[], &[]);
    write_pipeline_lockfile(path);
    let scan = run_cli_in_workspace(path, &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "trust scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let registry = registry_snapshot_path(path);
    assert!(
        durable_store_path(&registry).is_file() && !registry.is_file(),
        "precondition: the registry lives in the durable store only ({})",
        registry.display()
    );
    let react_status = |payload: &Value| -> Option<String> {
        payload["preflight"]["verdict"]["results"]
            .as_array()?
            .iter()
            .find(|result| result["extension_id"] == "npm:react")
            .and_then(|result| result["status"].as_str())
            .map(str::to_string)
    };

    log_pipeline_step(
        2,
        "operational_refusal",
        "a DNS failure is a gate refusal, not an SSRF violation, and quarantines nothing",
    );
    fs::write(
        path.join("index.js"),
        "const http = require(\"http\");\n\
         const req = http.get(\"http://franken-node-e2e.invalid/\", (res) => {\n\
         console.log(\"unexpected\", res.statusCode);\n\
         });\n\
         req.on(\"error\", () => { console.log(\"egress failed as expected\"); });\n",
    )
    .expect("write dns-failure guest");
    let run = run_cli_in_workspace(path, &["run", "--policy", "balanced", "--json", "."]);
    let payload = parse_json_stdout(&run, "balanced run with an unresolvable host");
    assert_eq!(
        react_status(&payload).as_deref(),
        Some("trusted"),
        "{payload}"
    );
    let reasons = ledger_denial_reasons(&payload);
    assert!(
        !reasons.is_empty()
            && reasons
                .iter()
                .all(|reason| !reason.contains("ssrf: egress to")),
        "expected an operational (non-policy) refusal in the ledger, got {reasons:?}"
    );
    assert_eq!(payload["receipt"]["ssrf_violations"], serde_json::json!([]));
    assert_eq!(
        payload["receipt"]["auto_quarantined_extensions"],
        serde_json::json!([])
    );

    log_pipeline_step(
        3,
        "policy_refusal",
        "a metadata-endpoint egress is an SSRF violation and quarantines react",
    );
    fs::write(
        path.join("index.js"),
        "const http = require(\"http\");\n\
         const req = http.get(\"http://169.254.169.254/latest/meta-data/\", (res) => {\n\
         console.log(\"unexpected\", res.statusCode);\n\
         });\n\
         req.on(\"error\", () => { console.log(\"egress refused as expected\"); });\n",
    )
    .expect("write metadata-egress guest");
    let run = run_cli_in_workspace(path, &["run", "--policy", "balanced", "--json", "."]);
    assert!(
        run.status.success(),
        "a guest that handles the refused egress still completes: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let payload = parse_json_stdout(&run, "balanced run with a metadata-endpoint egress");
    assert_eq!(
        react_status(&payload).as_deref(),
        Some("trusted"),
        "the DNS-failure run must not have quarantined react: {payload}"
    );
    let violations = payload["receipt"]["ssrf_violations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        violations.iter().any(|violation| violation
            .as_str()
            .is_some_and(|text| text.contains("ssrf: egress to 169.254.169.254:80"))),
        "the ledger's SSRF refusal must reach the receipt: {}",
        payload["receipt"]
    );
    assert_eq!(payload["receipt"]["violation_count"], violations.len());
    assert_eq!(
        payload["receipt"]["auto_quarantined_extensions"],
        serde_json::json!(["npm:react"]),
        "{}",
        payload["receipt"]
    );

    log_pipeline_step(
        4,
        "enforced",
        "the next balanced run is refused before execution",
    );
    write_engine_probe_script(path, "index.js", "after-quarantine");
    let run = run_cli_in_workspace(path, &["run", "--policy", "balanced", "--json", "."]);
    assert!(
        !run.status.success(),
        "balanced must refuse a run whose dependency is quarantined"
    );
    let payload = parse_json_stdout(&run, "balanced run after auto-quarantine");
    assert_eq!(payload["verdict"]["status"], "blocked", "{payload}");
    assert!(
        payload["verdict"]["violations"]
            .as_array()
            .is_some_and(|violations| violations.iter().any(|violation| {
                violation["kind"] == "quarantined" && violation["extension_id"] == "npm:react"
            })),
        "{payload}"
    );
}

#[test]
fn run_json_fails_closed_when_app_path_missing() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = run_cli_in_workspace(workspace.path(), &["run", "--json"]);
    assert!(
        !output.status.success(),
        "run --json should fail when the application path is omitted"
    );
    let payload = parse_json_stdout(&output, "run --json missing app path");
    assert_eq!(payload["schema_version"], "franken-node/run-error-cli/v1");
    assert_eq!(payload["command"], "run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("application path"),
        "missing app path --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `run` requires an application path"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn run_json_fails_closed_when_security_defaults_are_missing() {
    let workspace = tempfile::tempdir().expect("run json missing-config workspace");
    std::fs::write(workspace.path().join("index.js"), "console.log('hi');\n")
        .expect("write guest fixture");
    let output = run_cli_in_workspace(workspace.path(), &["run", "--json", "index.js"]);
    assert!(
        !output.status.success(),
        "run --json should fail closed without fail-closed security defaults"
    );
    let payload = parse_json_stdout(&output, "run --json missing security defaults");
    assert_eq!(payload["schema_version"], "franken-node/run-error-cli/v1");
    assert_eq!(payload["command"], "run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("trust.registry_signing_key")
            || error.contains("authorized_api_keys")
            || error.contains("failed resolving configuration for run"),
        "missing-config --json must name the fail-closed config boundary: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: failed resolving configuration for run"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn run_json_fails_closed_on_invalid_runtime_override() {
    let workspace = seeded_fixture_trust_workspace();
    std::fs::write(workspace.path().join("index.js"), "console.log('hi');\n")
        .expect("write guest fixture");
    let output = run_cli_in_workspace(
        workspace.path(),
        &["run", "--json", "--runtime", "not-a-runtime", "index.js"],
    );
    assert!(
        !output.status.success(),
        "run --json should fail closed on an unknown --runtime"
    );
    let payload = parse_json_stdout(&output, "run --json invalid runtime");
    assert_eq!(payload["schema_version"], "franken-node/run-error-cli/v1");
    assert_eq!(payload["command"], "run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid preferred runtime") && error.contains("not-a-runtime"),
        "invalid --runtime --json must name the rejected runtime: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: invalid preferred runtime"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn strict_stale_frontier_suggests_receipted_refresh() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let path = workspace.path();
    write_run_package_manifest(path, &[("lodash", "4.17.21")]);
    let init = run_cli_in_workspace(
        path,
        &["init", "--profile", "strict", "--out-dir", ".", "--scan"],
    );
    assert!(init.status.success(), "{init:?}");

    let blocked = run_cli_in_workspace(path, &["run", "--policy", "strict", "--json", "index.js"]);
    assert!(!blocked.status.success(), "{blocked:?}");
    let report = parse_json_stdout(&blocked, "strict after offline trust scan");
    assert_eq!(report["verdict"]["status"], "blocked");
    let violations = report["verdict"]["violations"]
        .as_array()
        .ok_or("missing trust violations")?;
    assert_eq!(violations.len(), 1, "{report}");
    assert_eq!(violations[0]["kind"], "revocation_stale");
    assert!(report.get("dispatch").is_none());
    assert_eq!(report["receipt"]["decision"], "denied");
    let recovery = report["receipt"]["rollback_command"]
        .as_str()
        .ok_or("missing recovery command")?;
    assert_eq!(recovery, "franken-node trust sync --force");

    let console = run_cli_in_workspace(
        path,
        &["run", "--policy", "strict", "--console-only", "index.js"],
    );
    assert!(!console.status.success(), "{console:?}");
    assert!(console.stdout.is_empty(), "{console:?}");
    let error = String::from_utf8_lossy(&console.stderr);
    let fixes: Vec<_> = error
        .lines()
        .filter_map(|line| line.strip_prefix("fix_command="))
        .collect();
    assert_eq!(fixes, [recovery], "{error}");
    Ok(())
}

#[test]
fn run_blocked_preflight_error_suggests_trust_list() {
    let workspace = seeded_fixture_trust_workspace();
    write_run_package_manifest(workspace.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);

    let output = run_cli_in_workspace(workspace.path(), &["run", "--policy", "strict", "."]);
    assert!(
        !output.status.success(),
        "run should block on revoked dependency"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("run blocked by trust preflight"));
    assert!(stderr.contains("fix_command=franken-node trust list --revoked true"));
}

#[cfg(unix)]
#[test]
fn run_explicit_runtime_missing_returns_127() {
    let workspace = seeded_fixture_trust_workspace();
    write_run_package_manifest(workspace.path(), &[]);
    let empty_path = workspace.path().join("empty-bin");
    fs::create_dir_all(&empty_path).expect("create empty PATH dir");

    // DE-MOCKED: Use real engine binary detection with empty PATH to test missing runtime
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["run", "--policy", "balanced", "--runtime", "node", "."],
        &[("PATH", empty_path.to_str().expect("utf8 path"))],
    );

    assert_eq!(output.status.code(), Some(127));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("requested runtime `node` was not found"));
    assert!(stderr.contains("fix_command=franken-node run --runtime auto ."));
    assert!(stderr.contains("help_url=https://nodejs.org/en/download"));
    assert!(stderr.contains("help_url=https://bun.sh/docs/installation"));
}

#[cfg(unix)]
#[test]
fn run_json_missing_runtime_emits_error_report_and_exits_127() {
    let workspace = seeded_fixture_trust_workspace();
    write_run_package_manifest(workspace.path(), &[]);
    let empty_path = workspace.path().join("empty-bin");
    fs::create_dir_all(&empty_path).expect("create empty PATH dir");

    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &[
            "run",
            "--policy",
            "balanced",
            "--runtime",
            "node",
            "--json",
            ".",
        ],
        &[("PATH", empty_path.to_str().expect("utf8 path"))],
    );

    assert_eq!(output.status.code(), Some(127));
    let payload = parse_json_stdout(&output, "run --json missing runtime");
    assert_eq!(payload["schema_version"], "franken-node/run-error-cli/v1");
    assert_eq!(payload["command"], "run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("requested runtime `node` was not found"),
        "missing-runtime --json must name the missing runtime: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: requested runtime `node` was not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn run_respects_configured_preferred_runtime_over_bun_heuristics() {
    let workspace = seeded_fixture_trust_workspace();
    fs::write(
        workspace.path().join("package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "trust-gate-e2e",
            "version": "1.0.0",
            "main": "index.js",
            "packageManager": "bun@1.2.0",
            "dependencies": {}
        }))
        .expect("manifest"),
    )
    .expect("write package.json");
    write_runtime_probe_script(workspace.path(), "index.js", "preferred-runtime");
    fs::write(
        workspace.path().join("bun.lock"),
        serde_json::to_string_pretty(&serde_json::json!({
            "lockfileVersion": 2,
            "configVersion": 1,
            "workspaces": {
                "": {
                    "name": "trust-gate-e2e",
                    "version": "1.0.0",
                    "dependencies": {}
                }
            },
            "packages": {}
        }))
        .expect("bun.lock"),
    )
    .expect("write bun.lock");
    fs::write(
        workspace.path().join("franken_node.toml"),
        format!(
            "{}\n[runtime]\npreferred = \"node\"\n",
            explicit_fixture_registry_config("balanced")
        ),
    )
    .expect("write config");

    let runtime_path = runtime_path_env(&["node", "bun"]);
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["run", "--policy", "balanced", "."],
        &[("PATH", runtime_path.as_str())],
    );

    // The configured preference wins over the bun lockfile/packageManager
    // heuristics, and a profile-governed run then refuses to launch that
    // external runtime (it cannot enforce the capability contract) instead
    // of silently falling back to bun or to the native engine.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "an external runtime under a governed profile must fail closed: {stderr}"
    );
    assert!(
        stderr.contains("cannot launch external runtime `node`"),
        "the refusal must name the configured runtime, not the bun heuristic: {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("preferred-runtime"),
        "no guest code may run under the refused external runtime"
    );
}

#[test]
fn trust_list_filters_critical_revoked_cards() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "list", "--risk", "critical", "--revoked", "true"],
    );
    assert!(
        output.status.success(),
        "trust list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("npm:@beta/telemetry-bridge"));
    assert!(stdout.contains("revoked:publisher key compromised"));
    assert!(!stdout.contains("npm:@acme/auth-guard"));
}

#[test]
fn trust_list_filters_low_active_cards() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "list", "--risk", "low", "--revoked", "false"],
    );
    assert!(
        output.status.success(),
        "trust list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("npm:@acme/auth-guard"));
    assert!(stdout.contains("active"));
    assert!(!stdout.contains("npm:@beta/telemetry-bridge"));
}

#[test]
fn trust_list_rejects_unknown_risk_value() {
    let output = run_cli_in_workspace(
        repo_root().as_path(),
        &["trust", "list", "--risk", "severe"],
    );
    assert!(
        !output.status.success(),
        "expected failure for unknown risk, got status {}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid --risk `severe`"));

    let json_output = run_cli_in_workspace(
        repo_root().as_path(),
        &["trust", "list", "--risk", "severe", "--json"],
    );
    assert!(
        !json_output.status.success(),
        "trust list --json should fail for unknown risk"
    );
    let payload = parse_json_stdout(&json_output, "trust list --json unknown risk");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.list");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid --risk `severe`"),
        "unknown-risk --json must name the invalid risk: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: invalid --risk"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}

#[test]
fn trust_revoke_marks_target_as_revoked() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/auth-guard"],
    );
    assert!(
        output.status.success(),
        "trust revoke failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("extension: npm:@acme/auth-guard@1.4.2"));
    assert!(stdout.contains("revocation: revoked (manual revoke via franken-node trust revoke)"));
    assert!(stdout.contains("quarantine: true"));

    let persisted =
        run_cli_in_workspace(workspace.path(), &["trust", "card", "npm:@acme/auth-guard"]);
    assert!(
        persisted.status.success(),
        "persisted trust card read failed: {}",
        String::from_utf8_lossy(&persisted.stderr)
    );
    let persisted_stdout = String::from_utf8_lossy(&persisted.stdout);
    assert!(
        persisted_stdout
            .contains("revocation: revoked (manual revoke via franken-node trust revoke)")
    );
    assert!(persisted_stdout.contains("quarantine: true"));
}

#[test]
fn trust_revoke_honors_json() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        output.status.success(),
        "trust revoke --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = parse_json_stdout(&output, "trust revoke --json");
    assert_eq!(payload["extension"]["extension_id"], "npm:@acme/auth-guard");
    assert_eq!(payload["revocation_status"]["status"], "revoked");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("revocation: revoked"),
        "json mode must not emit the human card dump:\n{stdout}"
    );
}

#[test]
fn trust_artifact_release_preserves_fleet_owner_and_signs_operator_rationale() {
    let workspace = seeded_fixture_trust_workspace();
    let registry_path = workspace
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load registry");
    let source = QuarantineSource::Fleet {
        zone_id: "production".to_string(),
        incident_id: "still-investigating".to_string(),
    };
    for owner in [QuarantineSource::Local, source.clone()] {
        registry
            .set_quarantine_source("npm:@acme/auth-guard", owner, true, 2_001, "contain")
            .unwrap();
    }
    registry
        .persist_authoritative_state(&registry_path)
        .unwrap();
    let args = [
        "trust",
        "release",
        "--artifact",
        "npm:@acme/auth-guard",
        "--operator-id",
        "operator-security",
        "--reason",
        "local investigation completed",
        "--json",
    ];
    let output = run_cli_in_workspace(workspace.path(), &args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json_stdout(&output, "artifact release");
    assert_eq!(
        report["schema_version"],
        "franken-node/trust-artifact-release-cli/v1"
    );
    assert_eq!(report["released_local_quarantines"], 1);
    assert_eq!(report["remaining_quarantines"], 1);
    assert_eq!(report["revoked_cards"], 0);
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_010,
        SnapshotSourceContext::TrustedFile,
    )
    .unwrap();
    let card = registry
        .read("npm:@acme/auth-guard", 2_011, "verify")
        .unwrap()
        .unwrap();
    assert!(card.active_quarantine);
    assert_eq!(
        card.quarantine_sources,
        std::collections::BTreeSet::from([source])
    );
    let audit = card.audit_history.last().expect("signed audit record");
    assert!(audit.detail.contains("operator-security"));
    assert!(audit.detail.contains("local investigation completed"));
    frankenengine_node::supply_chain::trust_card::verify_card_signature(
        &card,
        FIXTURE_REGISTRY_KEY,
    )
    .unwrap();
    let retry = run_cli_in_workspace(workspace.path(), &args);
    assert!(retry.status.success());
    let retried = parse_json_stdout(&retry, "idempotent artifact release");
    assert_eq!(retried["released_local_quarantines"], 0);
    assert_eq!(retried["cards"][0]["card_hash"], card.card_hash);
}

#[test]
fn trust_artifact_release_clears_local_hold_without_restoring_revoked_trust() {
    let workspace = seeded_fixture_trust_workspace();
    let quarantined = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "npm:@acme/auth-guard",
            "--json",
        ],
    );
    assert!(
        quarantined.status.success(),
        "{}",
        String::from_utf8_lossy(&quarantined.stderr)
    );
    for (extension, revoked) in [
        ("npm:@acme/auth-guard", false),
        ("npm:@beta/telemetry-bridge", true),
    ] {
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "trust",
                "release",
                "--artifact",
                extension,
                "--operator-id",
                "operator-security",
                "--reason",
                "local remediation completed",
                "--json",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = parse_json_stdout(&output, "local artifact release");
        assert_eq!(report["released_local_quarantines"], 1);
        assert_eq!(report["remaining_quarantines"], 0);
        assert_eq!(report["revoked_cards"], usize::from(revoked));
        assert_eq!(report["cards"][0]["active_quarantine"], false);
        assert_eq!(
            report["cards"][0]["revocation_status"]["status"],
            if revoked { "revoked" } else { "active" }
        );
    }
}

#[test]
fn trust_artifact_release_refuses_ambiguous_targets_and_invalid_audit_inputs() {
    let workspace = seeded_fixture_trust_workspace();
    let cases: Vec<Vec<&str>> = vec![
        vec![
            "--app",
            "app.js",
            "--artifact",
            "npm:@acme/auth-guard",
            "--operator-id",
            "operator",
            "--reason",
            "remediated",
        ],
        vec![
            "--artifact",
            "",
            "--operator-id",
            "operator",
            "--reason",
            "remediated",
        ],
        vec![
            "--artifact",
            "sha256:abcd",
            "--operator-id",
            "operator",
            "--reason",
            "remediated",
        ],
        vec![
            "--artifact",
            "npm:@acme/auth-guard",
            "--operator-id",
            "operator\nforged",
            "--reason",
            "remediated",
        ],
        vec![
            "--artifact",
            "npm:@acme/auth-guard",
            "--operator-id",
            "operator",
            "--reason",
            " padded rationale",
        ],
        vec![
            "--artifact",
            "npm:missing",
            "--operator-id",
            "operator",
            "--reason",
            "remediated",
        ],
    ];
    for tail in cases {
        let mut args = vec!["trust", "release", "--json"];
        args.extend(tail);
        let output = run_cli_in_workspace(workspace.path(), &args);
        assert!(
            !output.status.success(),
            "invalid release was accepted: {args:?}"
        );
        let report = parse_json_stdout(&output, "invalid artifact release");
        assert_eq!(
            report["schema_version"],
            "franken-node/trust-release-error/v1"
        );
        assert_eq!(report["ok"], false);
        assert!(!report["error"].as_str().unwrap().is_empty());
    }
}

#[test]
fn trust_release_empty_fields_json_emits_error_report() {
    let workspace = seeded_fixture_trust_workspace();
    fs::write(workspace.path().join("app.js"), "console.log(1);\n").expect("write app.js");
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "release",
            "--app",
            "app.js",
            "--operator-id",
            "",
            "--reason",
            "",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "empty trust release fields must fail closed"
    );
    let payload = parse_json_stdout(&output, "trust release --json empty fields");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    assert_eq!(
        payload["error"],
        "trust release requires non-empty --operator-id and --reason"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: trust release requires non-empty"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_release_missing_record_json_emits_error_report() {
    let workspace = seeded_fixture_trust_workspace();
    fs::write(workspace.path().join("app.js"), "console.log(1);\n").expect("write app.js");
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "release",
            "--app",
            "app.js",
            "--operator-id",
            "ops",
            "--reason",
            "lift",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "missing sentinel quarantine record must fail closed"
    );
    let payload = parse_json_stdout(&output, "trust release --json missing record");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("no sentinel quarantine record exists"),
        "missing-record --json must name the missing record: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: no sentinel quarantine record"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_release_missing_app_json_emits_error_report() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "release",
            "--app",
            "missing-app.js",
            "--operator-id",
            "ops",
            "--reason",
            "lift",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "missing app --json must fail closed"
    );
    let payload = parse_json_stdout(&output, "trust release --json missing app");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("resolve run target") && error.contains("missing-app.js"),
        "missing-app --json must name the unreadable target: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: resolve run target"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_revoke_fails_for_unknown_extension() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@does-not/exist"],
    );
    assert!(
        !output.status.success(),
        "trust revoke should fail for unknown extension"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("trust card not found"));
    assert!(stderr.contains("fix_command=franken-node trust scan ."));

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@does-not/exist", "--json"],
    );
    assert!(
        !json_output.status.success(),
        "trust revoke --json should fail for unknown extension"
    );
    let payload = parse_json_stdout(&json_output, "trust revoke --json unknown extension");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.revoke");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("trust card not found"),
        "unknown-extension --json must name the missing card: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: trust card not found"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}

#[test]
fn trust_revoke_json_fails_closed_when_extension_id_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "revoke", "--json"]);
    assert!(
        !output.status.success(),
        "trust revoke --json should fail when the extension id is omitted"
    );
    let payload = parse_json_stdout(&output, "trust revoke --json missing extension id");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.revoke");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("extension id"),
        "missing extension id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `trust revoke` requires an extension id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_release_json_fails_closed_when_app_flag_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "release",
            "--operator-id",
            "ops",
            "--reason",
            "lift",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "trust release --json should fail when --app is omitted"
    );
    let payload = parse_json_stdout(&output, "trust release --json missing --app");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--app"),
        "missing --app --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: trust release requires --app"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_release_json_fails_closed_when_operator_id_flag_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust", "release", "--app", "dummy.js", "--reason", "lift", "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "trust release --json should fail when --operator-id is omitted"
    );
    let payload = parse_json_stdout(&output, "trust release --json missing --operator-id");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--operator-id"),
        "missing --operator-id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: trust release requires non-empty --operator-id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_release_json_fails_closed_when_reason_flag_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "release",
            "--app",
            "dummy.js",
            "--operator-id",
            "ops",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "trust release --json should fail when --reason is omitted"
    );
    let payload = parse_json_stdout(&output, "trust release --json missing --reason");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-release-error/v1"
    );
    assert_eq!(payload["command"], "trust.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--reason"),
        "missing --reason --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: trust release requires non-empty --reason"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_quarantine_json_fails_closed_when_artifact_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "quarantine", "--json"]);
    assert!(
        !output.status.success(),
        "trust quarantine --json should fail when --artifact is omitted"
    );
    let payload = parse_json_stdout(&output, "trust quarantine --json missing --artifact");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.quarantine");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--artifact"),
        "missing --artifact --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `trust quarantine` requires --artifact"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_quarantine_supports_sha256_artifact_scope() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust", "quarantine", "--artifact", "sha256:deadbeef"],
    );
    assert!(
        output.status.success(),
        "trust quarantine failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("quarantine applied: artifact=sha256:deadbeef"));
    assert!(stdout.contains("affected_cards=2"));
    assert!(stdout.contains("file-transport incident=inc-fleet-op-quarantine-"));
    assert!(stdout.contains("transport=file live_control_plane=false"));
    assert!(stdout.contains("npm:@acme/auth-guard"));
    assert!(stdout.contains("npm:@beta/telemetry-bridge"));

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--json",
        ],
    );
    assert!(
        json_output.status.success(),
        "trust quarantine --json failed: {}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let payload = parse_json_stdout(&json_output, "trust quarantine --json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-quarantine-cli/v1"
    );
    assert_eq!(payload["command"], "trust.quarantine");
    assert_eq!(payload["artifact"], "sha256:deadbeef");
    assert_eq!(payload["affected_cards"], 2);
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    assert_eq!(payload["activated_source"], "file_transport_not_live");
    assert!(payload.get("control_plane_url").is_none());
    let json_stdout = String::from_utf8_lossy(&json_output.stdout);
    assert!(
        !json_stdout.contains("quarantine applied:"),
        "json mode must not emit the human summary:\n{json_stdout}"
    );
}

#[test]
fn trust_quarantine_propagates_through_fleet_transport_pipeline() {
    let workspace = seeded_fixture_trust_workspace();
    let shared_fleet_dir = workspace.path().join("fleet-shared");
    let fleet_state_env = shared_fleet_dir
        .to_str()
        .expect("shared fleet state dir should be utf8");
    let env = [("FRANKEN_NODE_FLEET_STATE_DIR", fleet_state_env)];
    let mut transport = shared_fleet_transport(&shared_fleet_dir);
    let quarantine_target = "npm:@acme/auth-guard";
    // bd-rjc2m: keep the fixture registry signing key — Config::resolve is
    // fail-closed on trust.registry_signing_key, and this overwrite replaced
    // the seeded workspace config without it.
    fs::write(
        workspace.path().join("franken_node.toml"),
        format!(
            "profile = \"balanced\"\n\n[trust]\nregistry_signing_key = \"{}\"\n\n[security]\nauthorized_api_keys = [\"test-api-key\"]\ndecision_receipt_signing_key_path = \"keys/receipt-signing.key\"\n",
            BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY)
        ),
    )
    .expect("configure fleet + registry signing keys");
    write_receipt_signing_key(&workspace.path().join("keys/receipt-signing.key"));

    for node_id in ["node-a", "node-b", "node-c"] {
        let node_workspace = workspace.path().join("nodes").join(node_id);
        fs::create_dir_all(node_workspace.join(".franken-node/state"))
            .expect("create simulated node state dir");
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: "zone-shared".to_string(),
                node_id: node_id.to_string(),
                last_seen: chrono::Utc::now(),
                quarantine_version: 0,
                health: NodeHealth::Healthy,
                applied_actions: None,
                native_session_drain: None,
            })
            .expect("seed node status");
    }

    let quarantine_output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "quarantine", "--artifact", quarantine_target],
        &env,
    );
    assert!(
        quarantine_output.status.success(),
        "trust quarantine failed: {}",
        String::from_utf8_lossy(&quarantine_output.stderr)
    );
    let quarantine_stdout = String::from_utf8_lossy(&quarantine_output.stdout);
    let incident_id = quarantine_stdout
        .lines()
        .find_map(|line| line.strip_prefix("file-transport incident="))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "trust quarantine did not emit a file-transport incident id\nstdout:\n{}",
                quarantine_stdout
            )
        })
        .to_string();

    let actions = transport.list_actions().expect("list fleet actions");
    let action_record = actions
        .iter()
        .find(|record| {
            matches!(
                &record.action,
                FleetAction::Quarantine {
                    incident_id: action_incident_id,
                    ..
                } if action_incident_id == &incident_id
            )
        })
        .unwrap_or_else(|| {
            panic!(
                "quarantine action did not reach shared fleet state after CLI returned\nstdout:\n{}\nactions:\n{actions:#?}",
                quarantine_stdout
            )
        });
    let quarantine_version = match &action_record.action {
        FleetAction::Quarantine {
            zone_id,
            incident_id: action_incident_id,
            target_id,
            target_kind,
            reason,
            quarantine_version,
        } => {
            assert_eq!(zone_id, "all");
            assert_eq!(action_incident_id, &incident_id);
            assert_eq!(target_id, quarantine_target);
            assert_eq!(*target_kind, FleetTargetKind::Artifact);
            assert_eq!(reason, "manual trust quarantine via CLI; affected_cards=1");
            *quarantine_version
        }
        // API-DRIFT REMEDIATION (bd-rjc2m.7): FleetAction gained a Revoke variant; this match
        // expects only Quarantine, so Revoke joins the other non-quarantine actions in the
        // catch-all panic arm.
        FleetAction::Release { .. }
        | FleetAction::PolicyUpdate { .. }
        | FleetAction::Revoke { .. }
        | FleetAction::NativeSessionHold { .. }
        | FleetAction::NativeSessionResume { .. } => {
            panic!("expected quarantine action: {action_record:#?}")
        }
    };

    let status_payload = parse_json_stdout(
        &run_cli_in_workspace_with_env(workspace.path(), &["fleet", "status", "--json"], &env),
        "fleet status after trust quarantine",
    );
    assert_eq!(
        status_payload["state"]["nodes"]
            .as_array()
            .expect("fleet state nodes array")
            .len(),
        3,
        "fleet status should report all simulated nodes: {status_payload:#}"
    );
    assert_eq!(
        status_payload["status"]["total_nodes"], 3,
        "fleet status should show three simulated nodes: {status_payload:#}"
    );
    assert_eq!(
        status_payload["status"]["active_quarantines"], 1,
        "fleet status should show one active quarantine after trust quarantine: {status_payload:#}"
    );
    assert_eq!(
        status_payload["active_incidents"][0]["incident_id"], incident_id,
        "fleet status should expose the exact active incident: {status_payload:#}"
    );
    assert_eq!(
        status_payload["active_incidents"][0]["convergence"]["progress_pct"], 0,
        "fleet status should report unconverged nodes before node receipts advance: {status_payload:#}"
    );

    let converged_last_seen = chrono::Utc::now() + chrono::Duration::seconds(60);
    for node_id in ["node-a", "node-b", "node-c"] {
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: "zone-shared".to_string(),
                node_id: node_id.to_string(),
                last_seen: converged_last_seen,
                quarantine_version,
                health: NodeHealth::Healthy,
                applied_actions: None,
                native_session_drain: None,
            })
            .expect("advance node convergence");
    }

    let heartbeat_only = parse_json_stdout(
        &run_cli_in_workspace_with_env(workspace.path(), &["fleet", "status", "--json"], &env),
        "fleet status after fresh heartbeat without application receipt",
    );
    assert_eq!(
        heartbeat_only["status"]["pending_convergences"][0]["progress_pct"], 0,
        "a fresh heartbeat and quarantine version must not invent application evidence: {heartbeat_only:#}"
    );
    let checkpoint =
        frankenengine_node::control_plane::fleet_transport::fleet_application_checkpoint(
            &transport.list_actions().expect("retained actions"),
            "zone-shared",
        )
        .expect("checkpoint for exact applied action set");
    for mut node in transport
        .list_node_statuses()
        .expect("retained node statuses")
    {
        node.applied_actions = Some(checkpoint.clone());
        transport
            .upsert_node_status(&node)
            .expect("publish application receipt");
    }

    let converged_payload = parse_json_stdout(
        &run_cli_in_workspace_with_env(workspace.path(), &["fleet", "status", "--json"], &env),
        "fleet status after deterministic convergence receipts",
    );
    assert_eq!(
        converged_payload["status"]["pending_convergences"][0]["progress_pct"], 100,
        "fleet convergence should reach 100% after exact node receipts advance: {converged_payload:#}"
    );
    assert_eq!(
        converged_payload["status"]["pending_convergences"][0]["phase"], "Converged",
        "fleet convergence should be marked converged: {converged_payload:#}"
    );

    let observer_fleet_dir = shared_fleet_dir.clone();
    let expected_release_incident = incident_id.clone();
    let release_convergence_agent = std::thread::spawn(move || {
        let mut observer = shared_fleet_transport(&observer_fleet_dir);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let actions = loop {
            if let Ok(actions) = observer.list_actions()
                && actions.iter().any(|record| {
                    matches!(
                        &record.action,
                        FleetAction::Release { incident_id, .. }
                            if incident_id == &expected_release_incident
                    )
                })
            {
                break actions;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "fleet release never published expected Release action"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        let release_checkpoint =
            frankenengine_node::control_plane::fleet_transport::fleet_application_checkpoint(
                &actions,
                "zone-shared",
            )
            .expect("release checkpoint for simulated zone");
        let fresh_seen = chrono::Utc::now() + chrono::Duration::seconds(120);
        for mut node in observer
            .list_node_statuses()
            .expect("retained node statuses for release")
        {
            node.last_seen = fresh_seen;
            node.applied_actions = Some(release_checkpoint.clone());
            observer
                .upsert_node_status(&node)
                .expect("publish release application receipt");
        }
    });

    let release_output = run_cli_in_workspace_with_env(
        workspace.path(),
        &[
            "fleet",
            "release",
            "--incident",
            incident_id.as_str(),
            "--json",
        ],
        &env,
    );
    release_convergence_agent
        .join()
        .expect("simulated release convergence agent");
    assert!(
        release_output.status.success(),
        "fleet release failed: {}\n{}",
        String::from_utf8_lossy(&release_output.stdout),
        String::from_utf8_lossy(&release_output.stderr)
    );
    let release_payload = parse_json_stdout(&release_output, "fleet release json");
    assert_eq!(release_payload["action"]["action_type"], "release");

    let released_status = parse_json_stdout(
        &run_cli_in_workspace_with_env(workspace.path(), &["fleet", "status", "--json"], &env),
        "fleet status after release",
    );
    assert_eq!(
        released_status["status"]["active_quarantines"], 0,
        "fleet release should clear active quarantines: {released_status:#}"
    );
    assert!(
        released_status["active_incidents"]
            .as_array()
            .expect("active incidents array")
            .is_empty(),
        "fleet release should clear active incidents: {released_status:#}"
    );
    let release_convergences = released_status["status"]["pending_convergences"]
        .as_array()
        .expect("pending convergences array");
    assert_eq!(release_convergences.len(), 1, "{released_status:#}");
    assert_eq!(
        release_convergences[0]["phase"], "Converged",
        "{released_status:#}"
    );
    assert_eq!(
        release_convergences[0]["progress_pct"], 100,
        "{released_status:#}"
    );
    assert_eq!(
        release_convergences[0]["converged_nodes"], 3,
        "{released_status:#}"
    );
}

#[test]
fn trust_revoke_receipt_export_fails_before_mutation_when_key_missing() {
    let workspace = seeded_fixture_trust_workspace();
    // bd-rjc2m: receipt exports reject absolute paths (validate_safe_path);
    // the helper runs the CLI with cwd = workspace, so pass relative paths.
    let receipt_out_rel = "artifacts/revoke-receipts.json";
    let receipt_out = workspace.path().join(receipt_out_rel);
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "revoke",
            "npm:@acme/auth-guard",
            "--receipt-out",
            receipt_out_rel,
        ],
    );
    assert!(
        !output.status.success(),
        "expected receipt export without a key to fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("receipt export requested but no signing key was configured"));
    assert!(stderr.contains("fix_command=mkdir -p .franken-node/keys && openssl rand -hex 32 > .franken-node/keys/receipt-signing.key"));
    assert!(
        !receipt_out.exists(),
        "receipt export should not be written on failure"
    );

    let persisted =
        run_cli_in_workspace(workspace.path(), &["trust", "card", "npm:@acme/auth-guard"]);
    assert!(
        persisted.status.success(),
        "persisted read should still succeed"
    );
    let persisted_stdout = String::from_utf8_lossy(&persisted.stdout);
    assert!(!persisted_stdout.contains("manual revoke via franken-node trust revoke"));
}

#[test]
fn trust_revoke_receipt_export_succeeds_with_cli_signing_key() {
    let workspace = seeded_fixture_trust_workspace();
    let key_path = workspace.path().join("keys/receipt-signing.key");
    write_receipt_signing_key(&key_path);
    // bd-rjc2m: validate_safe_path rejects absolute export paths; the helper
    // runs the CLI with cwd = workspace, so pass relative paths.
    let receipt_out_rel = "artifacts/revoke-receipts.json";
    let receipt_summary_out_rel = "artifacts/revoke-receipts.md";
    let receipt_out = workspace.path().join(receipt_out_rel);
    let receipt_summary_out = workspace.path().join(receipt_summary_out_rel);

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "revoke",
            "npm:@acme/auth-guard",
            "--receipt-signing-key",
            key_path.to_str().expect("utf8 key path"),
            "--receipt-out",
            receipt_out_rel,
            "--receipt-summary-out",
            receipt_summary_out_rel,
        ],
    );
    assert!(
        output.status.success(),
        "trust revoke with explicit signing key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("signing_source=cli"));
    assert!(stderr.contains(FIXTURE_RECEIPT_KEY_ID));

    let exported = fs::read_to_string(&receipt_out).expect("read receipt export");
    let payload: Value = serde_json::from_str(&exported).expect("receipt export json");
    let receipts = payload.as_array().expect("receipt export array");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["action_name"], "revocation");
    assert_eq!(receipts[0]["signer_key_id"], FIXTURE_RECEIPT_KEY_ID);

    // Human mode must sign the actual persisted card. With only a CLI
    // export key there is no project ledger signer or ledger reference.
    let reread = run_cli_in_workspace(
        workspace.path(),
        &["trust", "card", "npm:@acme/auth-guard", "--json"],
    );
    assert!(reread.status.success());
    let card = parse_json_stdout(&reread, "revoked card");
    assert_eq!(card["revocation_status"]["status"], "revoked");
    let hash = card["card_hash"].as_str().expect("card hash");
    let reference = format!("trust-card:sha256:{hash}");
    assert_trust_export(
        &receipts[0],
        serde_json::json!({"command": "trust.revoke", "extension_id": "npm:@acme/auth-guard"}),
        card,
        &[reference],
    );
    let summary = fs::read_to_string(&receipt_summary_out).expect("read summary export");
    assert!(summary.contains("Signed Decision Receipts"));
    assert!(summary.contains("Key ID"));
    assert!(summary.contains(receipts[0]["receipt_id"].as_str().expect("receipt id")));
}

#[test]
fn invalid_receipt_destinations_leave_the_signer_and_registry_unchanged() {
    let workspace = seeded_fixture_trust_workspace();
    let key = "keys/receipt-signing.key";
    let path = workspace.path().join(key);
    write_receipt_signing_key(&path);
    let original = fs::read(&path).expect("signer");
    let card = || {
        let output = run_cli_in_workspace(
            workspace.path(),
            &["trust", "card", "npm:@acme/auth-guard", "--json"],
        );
        assert!(output.status.success());
        parse_json_stdout(&output, "read trust card")
    };
    let before = card();
    assert_eq!(before["revocation_status"]["status"], "active");
    let absolute = workspace.path().join("outside.json");
    for (out, summary) in [
        (absolute.to_str().expect("absolute path"), "audit.md"),
        ("reports/audit.json", "./reports/audit.json"),
        ("keys", "audit.md"),
        ("audit.json", "./keys/receipt-signing.key"),
        (".franken-node/state/trust-card-registry.v1.db", "audit.md"),
    ] {
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "trust",
                "revoke",
                "npm:@acme/auth-guard",
                "--json",
                "--receipt-signing-key",
                key,
                "--receipt-out",
                out,
                "--receipt-summary-out",
                summary,
            ],
        );
        assert!(!output.status.success(), "accepted {out} and {summary}");
        let refusal = parse_json_stdout(&output, "invalid receipt path");
        assert_eq!(refusal["ok"], false);
        assert_eq!(refusal["command"], "trust.revoke");
        assert!(
            refusal["error"]
                .as_str()
                .is_some_and(|text| text.contains("path") || text.contains("destination"))
        );
        assert_eq!(fs::read(&path).expect("signer intact"), original);
        assert_eq!(card(), before);
    }
    for unused in ["audit.json", "audit.md", "reports", "outside.json"] {
        assert!(!workspace.path().join(unused).exists());
    }
}

#[test]
fn execution_revocation_exports_bind_the_normalized_target_and_result() {
    use serde_json::json;
    use sha2::{Digest, Sha256};

    let workspace = seeded_fixture_trust_workspace();
    write_receipt_signing_key(&workspace.path().join("export.key"));
    // RFC 8032, test vector 1. The target is the publisher's key ID,
    // independent of the file name used to provide that public key.
    fs::write(
        workspace.path().join("publisher.pub"),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .expect("publisher public key");
    let uppercase = "BA".repeat(32);
    // Ledger target digests use the wire order of the tagged enum, which
    // differs from sorted JSON for the publisher key.
    for (flag, arg, target_json) in [
        (
            "--artifact-sha256",
            uppercase.as_str(),
            format!(
                r#"{{"kind":"artifact","sha256":"sha256:{}"}}"#,
                "ba".repeat(32)
            ),
        ),
        (
            "--publisher-public-key",
            "publisher.pub",
            r#"{"kind":"publisher_key","key_id":"339eefa3a988f613"}"#.to_string(),
        ),
    ] {
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "trust",
                "revoke",
                flag,
                arg,
                "--receipt-signing-key",
                "export.key",
                "--receipt-out",
                "decision.json",
                "--json",
            ],
        );
        assert!(output.status.success(), "{flag}: {output:?}");
        let report = parse_json_stdout(&output, "execution authority revocation");
        let target: Value = serde_json::from_str(&target_json).expect("execution target");
        assert_eq!(report["revoked"], true);
        assert_eq!(report["revocation"]["target"], target);
        let [signed]: [Value; 1] = serde_json::from_slice(
            &fs::read(workspace.path().join("decision.json")).expect("decision"),
        )
        .expect("exactly one receipt");
        assert_eq!(signed["action_name"], "revocation");
        let hash = hex::encode(Sha256::digest(target_json.as_bytes()));
        assert_trust_export(
            &signed,
            json!({"command":"trust.revoke","target":target}),
            report,
            &[format!("execution-target:sha256:{hash}")],
        );
    }
}

#[test]
fn trust_quarantine_receipt_export_fails_before_mutation_when_key_missing() {
    let workspace = seeded_fixture_trust_workspace();
    // bd-rjc2m: validate_safe_path rejects absolute export paths; pass a
    // workspace-relative path (the helper runs the CLI with cwd = workspace).
    let receipt_out_rel = "artifacts/quarantine-receipts.json";
    let receipt_out = workspace.path().join(receipt_out_rel);
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--receipt-out",
            receipt_out_rel,
        ],
    );
    assert!(
        !output.status.success(),
        "expected receipt export without a key to fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("receipt export requested but no signing key was configured"));
    assert!(stderr.contains("fix_command=mkdir -p .franken-node/keys && openssl rand -hex 32 > .franken-node/keys/receipt-signing.key"));
    assert!(
        !receipt_out.exists(),
        "receipt export should not be written on failure"
    );

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--receipt-out",
            receipt_out.to_str().expect("utf8 receipt path"),
            "--json",
        ],
    );
    assert!(
        !json_output.status.success(),
        "trust quarantine --json should fail when receipt export has no signing key"
    );
    let payload = parse_json_stdout(&json_output, "trust quarantine --json missing signing key");
    assert_eq!(payload["schema_version"], "franken-node/trust-error-cli/v1");
    assert_eq!(payload["command"], "trust.quarantine");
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
fn trust_quarantine_receipt_export_uses_env_signing_key() {
    use frankenengine_node::observability::evidence_ledger::{
        DecisionKind, EvidenceEntry, evidence_entry_hash_hex, verify_evidence_entry,
    };
    use frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger;

    let workspace = seeded_fixture_trust_workspace();
    let key_path = workspace.path().join("keys/receipt-signing.key");
    write_receipt_signing_key(&key_path);
    // bd-rjc2m: validate_safe_path rejects absolute export paths; pass a
    // workspace-relative path (the helper runs the CLI with cwd = workspace).
    let receipt_out_rel = "artifacts/quarantine-receipts.json";
    let receipt_out = workspace.path().join(receipt_out_rel);

    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--receipt-out",
            receipt_out_rel,
            "--json",
        ],
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            key_path.to_str().expect("utf8 key path"),
        )],
    );
    assert!(
        output.status.success(),
        "trust quarantine with env signing key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("signing_source=env"));

    let exported = fs::read_to_string(&receipt_out).expect("read receipt export");
    let payload: Value = serde_json::from_str(&exported).expect("receipt export json");
    let receipts = payload.as_array().expect("receipt export array");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["action_name"], "quarantine");
    assert_eq!(receipts[0]["signer_key_id"], FIXTURE_RECEIPT_KEY_ID);
    let report = parse_json_stdout(&output, "quarantine");
    assert_eq!(report["artifact"], "sha256:deadbeef");
    let incident = report["fleet_incident_id"].as_str().expect("incident id");
    let ledger = DurableEvidenceLedger::open_default(workspace.path()).expect("ledger");
    let entries = ledger.entries_json().expect("durable entries");
    assert_eq!(entries.len(), 1);
    let entry: EvidenceEntry = serde_json::from_str(&entries[0]).expect("entry");
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key();
    verify_evidence_entry(&entry, &key).expect("independent ledger signature");
    assert_eq!(entry.decision_kind, DecisionKind::Quarantine);
    assert_eq!(entry.decision_id, format!("trust-quarantine:{incident}"));
    assert_eq!(entry.payload["artifact"], report["artifact"]);
    assert_eq!(entry.payload["transport"], "file");
    assert_eq!(entry.payload["live_control_plane"], false);
    assert_eq!(entry.payload["activated_source"], "file_transport_not_live");
    assert_eq!(entry.payload.get("control_plane_url"), Some(&Value::Null));
    let evidence = [
        format!("fleet-incident:{incident}"),
        format!("ledger:sha256:{}", evidence_entry_hash_hex(&entry)),
    ];
    assert_trust_export(
        &receipts[0],
        serde_json::json!({"command":"trust.quarantine","artifact":"sha256:deadbeef"}),
        report,
        &evidence,
    );
}

#[test]
fn trust_quarantine_receipt_export_uses_config_signing_key() {
    let workspace = seeded_fixture_trust_workspace();
    fs::write(
        workspace.path().join("franken_node.toml"),
        // bd-rjc2m: keep the fixture registry signing key (fail-closed
        // trust.registry_signing_key) alongside the receipt-signing config.
        format!(
            "profile = \"balanced\"\n\n[trust]\nregistry_signing_key = \"{}\"\n\n[security]\nauthorized_api_keys = [\"test-api-key\"]\ndecision_receipt_signing_key_path = \"keys/receipt-signing.key\"\n",
            BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY)
        ),
    )
    .expect("rewrite config");
    let key_path = workspace.path().join("keys/receipt-signing.key");
    write_receipt_signing_key(&key_path);
    // bd-rjc2m: validate_safe_path rejects absolute export paths; pass a
    // workspace-relative path (the helper runs the CLI with cwd = workspace).
    let receipt_out_rel = "artifacts/quarantine-receipts.json";
    let receipt_out = workspace.path().join(receipt_out_rel);

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--receipt-out",
            receipt_out_rel,
        ],
    );
    assert!(
        output.status.success(),
        "trust quarantine with config signing key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("signing_source=config"));

    let exported = fs::read_to_string(&receipt_out).expect("read receipt export");
    let payload: Value = serde_json::from_str(&exported).expect("receipt export json");
    let receipts = payload.as_array().expect("receipt export array");
    assert_eq!(receipts[0]["signer_key_id"], FIXTURE_RECEIPT_KEY_ID);
}

#[test]
fn trust_sync_reports_summary_counts() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, requests, server) = spawn_osv_fixture_server();
    let token_path = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let token_path = token_path.to_str().expect("fixture token path is utf8");
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", token_path),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("trust sync completed: force=true"));
    assert!(stdout.contains("cards=2"));
    assert!(stdout.contains("refreshed=1"));
    assert!(stdout.contains("vulnerabilities=1"));
    assert!(stdout.contains("network_errors=1"));
    assert!(stdout.contains("revoked=1"));
    assert!(stdout.contains("quarantined=1"));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("warning: @beta/telemetry-bridge"));

    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        exported.status.success(),
        "trust-card export after trust sync failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let payload = parse_json_stdout(&exported, "trust-card export after trust sync");
    assert_eq!(payload["user_facing_risk_assessment"]["level"], "high");
    assert!(
        payload["user_facing_risk_assessment"]["summary"]
            .as_str()
            .expect("risk summary")
            .contains("OSV-2026-0001")
    );

    server.join().expect("join OSV fixture server");
    assert_eq!(requests.lock().expect("lock requests").len(), 2);
}

#[test]
fn trust_sync_honors_json() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, requests, server) = spawn_osv_fixture_server();
    let token_path = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let token_path = token_path.to_str().expect("fixture token path is utf8");
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", token_path),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output, "trust sync --json");
    assert_eq!(payload["schema_version"], "franken-node/trust-sync-cli/v1");
    assert_eq!(payload["command"], "trust.sync");
    assert_eq!(payload["force"], true);
    assert_eq!(payload["cards"], 2);
    assert_eq!(payload["refreshed"], 1);
    assert_eq!(payload["vulnerabilities"], 1);
    assert_eq!(payload["network_errors"], 1);
    assert_eq!(payload["revoked"], 1);
    assert_eq!(payload["quarantined"], 1);
    assert!(payload["warnings"].is_array());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("trust sync completed:"),
        "json mode must not emit the human one-liner:\n{stdout}"
    );

    server.join().expect("join OSV fixture server");
    assert_eq!(requests.lock().expect("lock requests").len(), 2);
}

#[test]
fn trust_sync_offline_clean_refresh_reports_zero_vulnerabilities() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, requests, server) = spawn_osv_response_sequence_server(vec![
        (200, "OK", "{}".to_owned()),
        (200, "OK", r#"{"vulns":[],"next_page_token":""}"#.to_owned()),
    ]);
    let token_path = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let token_path = token_path.to_str().expect("fixture token path is utf8");
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", token_path),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync clean fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("trust sync completed: force=true"));
    assert!(stdout.contains("refreshed=2"));
    assert!(stdout.contains("vulnerabilities=0"));
    assert!(stdout.contains("network_errors=0"));

    server.join().expect("join clean OSV fixture server");
    assert_eq!(requests.lock().expect("lock requests").len(), 2);
}

#[test]
fn trust_sync_collects_all_osv_pages_before_updating_signed_risk() {
    let workspace = seeded_fixture_trust_workspace();
    let responses = (0..2)
        .flat_map(|_| {
            [
                r#"{"next_page_token":"page-2"}"#,
                r#"{"vulns":[{"id":"OSV-2"},{"id":"OSV-1"}],"next_page_token":"page-3"}"#,
                r#"{"vulns":[{"id":"OSV-2"},{"id":"OSV-3"}]}"#,
            ]
            .map(|body| (200, "OK", body.to_owned()))
        })
        .collect();
    let (osv_url, requests, server) = spawn_osv_response_sequence_server(responses);
    let token = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                token.to_str().expect("fixture token path"),
            ),
        ],
    );
    server.join().expect("join paginated OSV fixture");
    assert!(output.status.success(), "{output:?}");
    let report = parse_json_stdout(&output, "complete OSV pagination");
    assert_eq!(report["refreshed"], 2);
    assert_eq!(report["network_errors"], 0);
    assert_eq!(report["vulnerabilities"], 6);

    let captured = requests.lock().expect("captured paginated queries");
    assert_eq!(captured.len(), 6);
    for pages in captured.as_chunks::<3>().0 {
        let initial: Value = serde_json::from_str(&pages[0]).unwrap();
        assert!(initial.get("page_token").is_none());
        for (body, token) in pages[1..].iter().zip(["page-2", "page-3"]) {
            let mut expected = initial.clone();
            expected["page_token"] = serde_json::json!(token);
            assert_eq!(serde_json::from_str::<Value>(body).unwrap(), expected);
        }
    }
    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(exported.status.success(), "{exported:?}");
    let card = parse_json_stdout(&exported, "paginated vulnerability card");
    assert_eq!(card["user_facing_risk_assessment"]["level"], "critical");
    assert!(
        card["user_facing_risk_assessment"]["summary"]
            .as_str()
            .unwrap()
            .contains("OSV-1, OSV-2, OSV-3")
    );
    let card = serde_json::from_value(card).expect("decode signed trust card");
    frankenengine_node::supply_chain::trust_card::verify_card_signature(
        &card,
        FIXTURE_REGISTRY_KEY,
    )
    .expect("all-page vulnerability assessment remains signed");
}

#[test]
fn trust_sync_rejects_malformed_osv_success_envelopes_without_refreshing_cards() {
    for response in [
        "[]",
        "null",
        r#"{"error":{"code":503,"message":"unavailable"}}"#,
        r#"{"vulns":{}}"#,
        r#"{"vulns":null}"#,
        r#"{"vulns":[{}]}"#,
        r#"{"vulns":[["OSV-1"]]}"#,
        r#"{"vulns":[{"id":""}]}"#,
        r#"{"vulns":[{"id":42}]}"#,
        r#"{"vulns":[{"id":"OSV 1"}]}"#,
        r#"{"vulns":[{"id":"OSV-1","id":"OSV-2"}]}"#,
        r#"{"vulns":[{"id":"OSV-1"}],"vulns":[]}"#,
        r#"{"next_page_token":null}"#,
        r#"{"next_page_token":42}"#,
        r#"{"next_page_token":"token with spaces"}"#,
        r#"{"next_page_token":"next","next_page_token":""}"#,
    ] {
        let workspace = seeded_fixture_trust_workspace();
        let before = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
        );
        assert!(before.status.success(), "{before:?}");
        let before = parse_json_stdout(&before, "card before malformed response");
        let (osv_url, requests, server) = spawn_osv_static_response_server(2, 200, "OK", response);
        let token = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
        let output = run_cli_in_workspace_with_env(
            workspace.path(),
            &["trust", "sync", "--force", "--json"],
            &[
                ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
                ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
                (
                    "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                    token.to_str().expect("fixture token path"),
                ),
            ],
        );
        server.join().expect("join malformed OSV success fixture");
        assert!(output.status.success(), "{response}: {output:?}");
        let report = parse_json_stdout(&output, "malformed OSV success response");
        assert_eq!(report["refreshed"], 0, "{response}");
        assert_eq!(report["network_errors"], 2, "{response}");
        assert_eq!(report["vulnerabilities"], 0, "{response}");
        assert_eq!(requests.lock().unwrap().len(), 2, "{response}");
        let after = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
        );
        assert!(after.status.success(), "{after:?}");
        let after = parse_json_stdout(&after, "card after malformed response");
        assert_eq!(after["card_hash"], before["card_hash"], "{response}");
        assert_eq!(
            after["last_verified_timestamp"], before["last_verified_timestamp"],
            "{response}"
        );
    }
}

#[test]
fn trust_sync_rejects_incomplete_or_cyclic_osv_pagination_without_partial_updates() {
    let page_limit = (0..16)
        .map(|index| {
            (
                200,
                "OK",
                serde_json::json!({"next_page_token": format!("continuation-{index}")}).to_string(),
            )
        })
        .collect::<Vec<_>>();
    let scenarios = [
        vec![
            (
                200,
                "OK",
                r#"{"vulns":[{"id":"OSV-1"}],"next_page_token":"next"}"#.into(),
            ),
            (200, "OK", r#"{"vulns":false}"#.into()),
        ],
        vec![
            (200, "OK", r#"{"next_page_token":"same"}"#.into()),
            (200, "OK", r#"{"next_page_token":"same"}"#.into()),
        ],
        page_limit,
    ];
    for pages in scenarios {
        let workspace = seeded_fixture_trust_workspace();
        let before = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
        );
        assert!(before.status.success(), "{before:?}");
        let before = parse_json_stdout(&before, "card before incomplete query");
        let expected_requests = pages.len() * 2;
        let responses = pages.iter().chain(&pages).cloned().collect();
        let (osv_url, requests, server) = spawn_osv_response_sequence_server(responses);
        let token = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
        let output = run_cli_in_workspace_with_env(
            workspace.path(),
            &["trust", "sync", "--force", "--json"],
            &[
                ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
                ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
                (
                    "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                    token.to_str().expect("fixture token path"),
                ),
            ],
        );
        server.join().expect("join incomplete OSV query fixture");
        assert!(output.status.success(), "{output:?}");
        let report = parse_json_stdout(&output, "incomplete OSV query");
        assert_eq!(report["refreshed"], 0);
        assert_eq!(report["network_errors"], 2);
        assert_eq!(report["vulnerabilities"], 0);
        assert_eq!(requests.lock().unwrap().len(), expected_requests);
        let after = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
        );
        assert!(after.status.success(), "{after:?}");
        let after = parse_json_stdout(&after, "card after incomplete query");
        assert_eq!(after["card_hash"], before["card_hash"]);
    }
}

#[test]
fn trust_sync_malformed_osv_response_is_reported_without_live_network() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, requests, server) = spawn_osv_static_response_server(2, 200, "OK", "not-json");
    let token_path = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let token_path = token_path.to_str().expect("fixture token path is utf8");
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", token_path),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync malformed fixture should preserve stale data and report warnings: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("refreshed=0"));
    assert!(stdout.contains("vulnerabilities=0"));
    assert!(stdout.contains("network_errors=2"));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid OSV JSON"));
    assert!(stderr.contains("warning: @acme/auth-guard"));

    server.join().expect("join malformed OSV fixture server");
    assert_eq!(requests.lock().expect("lock requests").len(), 2);
}

#[test]
fn trust_sync_stalled_osv_response_obeys_fixed_timeout() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, requests, server) = spawn_osv_stalling_server(2, Duration::from_millis(250));
    let token_path = issue_osv_fixture_remotecap(workspace.path(), &osv_url);
    let token_path = token_path.to_str().expect("fixture token path is utf8");
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", token_path),
            ("FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS", "50"),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync stalled fixture should preserve stale data and report warnings: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("refreshed=0"));
    assert!(stdout.contains("network_errors=2"));

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr_lower = stderr.to_ascii_lowercase();
    assert!(stderr.contains("OSV query failed"));
    assert!(
        stderr_lower.contains("timeout")
            || stderr_lower.contains("timed out")
            || stderr_lower.contains("deadline"),
        "stalled fixture should surface a timeout-like error, got:\n{stderr}"
    );

    server.join().expect("join stalling OSV fixture server");
    assert_eq!(requests.lock().expect("lock requests").len(), 2);
}

#[test]
fn trust_sync_remotecap_denial_does_not_reach_osv_fixture() {
    let workspace = seeded_fixture_trust_workspace();
    let (osv_url, request_count, server) = spawn_osv_observer_server();
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str()),
            (
                "FRANKEN_NODE_REMOTECAP_KEY",
                "trust-sync-denied-fixture-key",
            ),
        ],
    );
    assert!(
        output.status.success(),
        "trust sync RemoteCap denial should be reported as stale-data warnings: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("refreshed=0"));
    assert!(stdout.contains("network_errors=2"));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("REMOTECAP_MISSING"));

    server.join().expect("join RemoteCap observer server");
    assert_eq!(*request_count.lock().expect("lock observer count"), 0);
}

#[test]
fn trust_sync_rejects_unauthenticated_clean_refresh_that_lowers_risk() {
    let workspace = seeded_fixture_trust_workspace();
    let (vulnerable_osv_url, _, vulnerable_server) = spawn_osv_fixture_server();
    let vulnerable_token_path = issue_osv_fixture_remotecap(workspace.path(), &vulnerable_osv_url);
    let vulnerable_token_path = vulnerable_token_path
        .to_str()
        .expect("fixture token path is utf8");
    let vulnerable = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", vulnerable_osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                vulnerable_token_path,
            ),
        ],
    );
    assert!(
        vulnerable.status.success(),
        "trust sync vulnerable seed failed: {}",
        String::from_utf8_lossy(&vulnerable.stderr)
    );
    vulnerable_server
        .join()
        .expect("join vulnerable OSV fixture server");

    let (clean_osv_url, request_count, clean_server) = spawn_osv_observer_server();
    let clean_token_path = issue_osv_fixture_remotecap(workspace.path(), &clean_osv_url);
    let clean_token_path = clean_token_path
        .to_str()
        .expect("fixture token path is utf8");
    let clean = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", clean_osv_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            ("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN", clean_token_path),
        ],
    );
    assert!(
        clean.status.success(),
        "trust sync unauthenticated clean refresh failed: {}",
        String::from_utf8_lossy(&clean.stderr)
    );

    let stdout = String::from_utf8_lossy(&clean.stdout);
    assert!(stdout.contains("risk_lowering_rejections=1"));
    let stderr = String::from_utf8_lossy(&clean.stderr);
    assert!(stderr.contains("OSV refresh cannot clear active vulnerability evidence"));
    assert!(stderr.contains("@acme/auth-guard"));

    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        exported.status.success(),
        "trust-card export after rejected clean refresh failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let payload = parse_json_stdout(&exported, "trust-card export after rejected clean refresh");
    assert_eq!(payload["user_facing_risk_assessment"]["level"], "high");
    assert!(
        payload["user_facing_risk_assessment"]["summary"]
            .as_str()
            .expect("risk summary")
            .contains("OSV-2026-0001")
    );

    clean_server.join().expect("join clean OSV fixture server");
    assert!(*request_count.lock().expect("lock observer count") >= 1);
}

#[test]
fn trust_sync_keeps_signed_camouflage_risk_after_vulnerable_then_clean_refresh() {
    use std::collections::BTreeMap;

    use frankenengine_node::security::trajectory_gaming::{CamouflageHint, CamouflageKind};
    use frankenengine_node::supply_chain::certification::{EvidenceType, VerifiedEvidenceRef};
    use frankenengine_node::supply_chain::trust_card::{RiskLevel, verify_card_signature};

    const EXTENSION: &str = "npm:@acme/auth-guard";
    let now_secs = chrono::Utc::now().timestamp() as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now_secs);
    let registry_path = workspace
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut config = Config::for_profile(Profile::Balanced);
    config.trust.registry_signing_key = Some(BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY));
    let load_registry = || {
        TrustCardRegistry::load_authoritative_state_from_config(
            &registry_path,
            &config.trust,
            now_secs,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("reload authenticated durable trust registry")
    };
    let mut registry = load_registry();
    // This explicit detector fixture exercises cross-command retention. The
    // collector ingestion tests separately exercise measured trajectories.
    let marked = registry
        .mark_camouflage_suspected(
            EXTENSION,
            &[CamouflageHint {
                kind: CamouflageKind::GradualCreep,
                severity: 0.95,
                evidence: BTreeMap::from([("fixture_slope".to_string(), 0.95)]),
                sample_indices: vec![0, 1, 2, 3],
            }],
            vec![VerifiedEvidenceRef {
                evidence_id: "fixture:trust-sync-camouflage-retention".to_string(),
                evidence_type: EvidenceType::ReputationSignal,
                verified_at_epoch: now_secs,
                verification_receipt_hash: "c".repeat(64),
            }],
            now_secs,
            "trace-trust-cli-camouflage-retention",
        )
        .expect("persist detector fixture through the real trust mutation");
    assert_eq!(
        marked.user_facing_risk_assessment.level,
        RiskLevel::Critical
    );
    registry
        .persist_authoritative_state(&registry_path)
        .expect("commit signed camouflage card");

    let (vulnerable_url, vulnerable_requests, vulnerable_server) = spawn_osv_fixture_server();
    let vulnerable_token = issue_osv_fixture_remotecap(workspace.path(), &vulnerable_url);
    let vulnerable = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", vulnerable_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                vulnerable_token.to_str().expect("fixture token path"),
            ),
        ],
    );
    vulnerable_server
        .join()
        .expect("join vulnerable OSV server");
    assert!(
        vulnerable.status.success(),
        "CVE refresh failed: {}",
        String::from_utf8_lossy(&vulnerable.stderr)
    );
    assert_eq!(vulnerable_requests.lock().expect("CVE requests").len(), 2);
    let vulnerable_report = parse_json_stdout(&vulnerable, "CVE refresh report");
    assert_eq!(vulnerable_report["vulnerabilities"], 1);
    let after_vulnerable = load_registry()
        .read(EXTENSION, now_secs, "trace-read-after-cve")
        .expect("read signed card after CVE refresh")
        .expect("camouflage card remains present");
    verify_card_signature(&after_vulnerable, FIXTURE_REGISTRY_KEY)
        .expect("CVE refresh card signature");
    assert_eq!(after_vulnerable.camouflage_hints, marked.camouflage_hints);
    assert_eq!(
        after_vulnerable.user_facing_risk_assessment.level,
        RiskLevel::Critical
    );
    assert!(
        after_vulnerable
            .user_facing_risk_assessment
            .summary
            .contains("OSV-2026-0001")
    );

    let (clean_url, clean_requests, clean_server) =
        spawn_osv_static_response_server(2, 200, "OK", r#"{"vulns":[]}"#);
    let clean_token = issue_osv_fixture_remotecap(workspace.path(), &clean_url);
    let clean = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync", "--force", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", clean_url.as_str()),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                clean_token.to_str().expect("fixture token path"),
            ),
        ],
    );
    clean_server.join().expect("join clean OSV server");
    assert!(
        clean.status.success(),
        "clean refresh failed: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert_eq!(clean_requests.lock().expect("clean requests").len(), 2);
    let clean_report = parse_json_stdout(&clean, "clean refresh report");
    assert_eq!(clean_report["refreshed"], 1);
    assert_eq!(clean_report["vulnerabilities"], 0);
    // Independent Critical risk masks the OSV overlay's level, but does not
    // authorize removing that signed source or its penalty. The companion
    // has no OSV overlay and may still record the complete clean query.
    assert_eq!(clean_report["risk_lowering_rejections"], 1);
    let mut reloaded = load_registry();
    let after_clean = reloaded
        .read(EXTENSION, now_secs, "trace-read-after-clean-cve")
        .expect("read signed card after clean refresh")
        .expect("camouflage card remains present");
    verify_card_signature(&after_clean, FIXTURE_REGISTRY_KEY)
        .expect("clean refresh card signature");
    assert_eq!(
        after_clean.trust_card_version,
        after_vulnerable.trust_card_version
    );
    assert_eq!(after_clean.card_hash, after_vulnerable.card_hash);
    assert_eq!(
        after_clean.osv_risk_baseline,
        after_vulnerable.osv_risk_baseline
    );
    assert!(after_clean.osv_risk_baseline.is_some());
    assert_eq!(after_clean.camouflage_hints, marked.camouflage_hints);
    assert_eq!(
        after_clean.user_facing_risk_assessment.level,
        RiskLevel::Critical
    );
    assert!(
        !after_clean.active_quarantine,
        "risk evidence alone does not quarantine"
    );
    let companion = reloaded
        .read(
            "npm:@beta/telemetry-bridge",
            now_secs,
            "trace-read-retained-containment",
        )
        .expect("read signed companion card")
        .expect("companion card remains present");
    verify_card_signature(&companion, FIXTURE_REGISTRY_KEY).expect("companion card signature");
    assert!(companion.active_quarantine);
    assert!(matches!(
        companion.revocation_status,
        frankenengine_node::supply_chain::trust_card::RevocationStatus::Revoked { .. }
    ));
}

#[test]
fn trust_sync_without_force_skips_fresh_network_refresh() {
    let now_secs = chrono::Utc::now().timestamp() as u64;
    let workspace = seeded_fixture_trust_workspace_with_timestamp(now_secs);
    rewrite_fixture_last_verified_timestamps(workspace.path(), now_secs);
    let (osv_url, request_count, server) = spawn_osv_observer_server();
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "sync"],
        &[("FRANKEN_NODE_OSV_QUERY_URL", osv_url.as_str())],
    );
    assert!(
        output.status.success(),
        "trust sync without force failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("force=false"));
    assert!(stdout.contains("refreshed=0"));
    assert!(stdout.contains("vulnerabilities=0"));
    assert!(stdout.contains("cache_hits=2"));

    server.join().expect("join observer server");
    assert_eq!(*request_count.lock().expect("lock observer count"), 0);
}

#[test]
fn trust_scan_seeds_registry_from_manifest_and_lockfile() {
    let workspace = scannable_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    assert!(
        output.status.success(),
        "trust scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("created=3"));
    assert!(stdout.contains("npm:react@19.2.4"));
    assert!(stdout.contains("npm:typescript@5.8.3"));
    assert!(stdout.contains("npm:@types/node@24.9.2"));

    let listed = run_cli_in_workspace(workspace.path(), &["trust", "list"]);
    assert!(
        listed.status.success(),
        "trust list failed after scan: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(listed_stdout.contains("npm:react"));
    assert!(listed_stdout.contains("npm:typescript"));
    assert!(listed_stdout.contains("npm:@types/node"));

    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:react", "--json"],
    );
    assert!(
        exported.status.success(),
        "trust-card export after scan failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let payload = parse_json_stdout(&exported, "trust-card export after scan");
    assert_eq!(payload["extension"]["version"], "19.2.4");
    assert_eq!(
        payload["provenance_summary"]["artifact_hashes"][0],
        "sha512:01020304"
    );
}

#[test]
fn run_preflight_refuses_different_selected_artifacts_in_every_profile() {
    let workspace = tempfile::tempdir().expect("artifact trust workspace");
    fs::write(
        workspace.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .expect("explicit trust config");
    write_pipeline_package_manifest(
        workspace.path(),
        &[("runtime-alias", "npm:acme-runtime@*")],
        &[],
        &[],
    );
    fs::write(
        workspace.path().join("index.js"),
        "console.log('artifact-guest-must-not-start');\n",
    )
    .expect("guest marker");
    let write_lock = |version: &str, byte: u8| {
        fs::write(
            workspace.path().join("package-lock.json"),
            serde_json::to_vec(&serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/runtime-alias": {
                        "name": "acme-runtime", "version": version,
                        "integrity": format!("sha256-{}", BASE64_STANDARD.encode([byte; 32]))
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
    };
    write_lock("1.0.0", 0xaa);
    let scan = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    for (version, byte) in [("2.0.0", 0xaa), ("1.0.0", 0xbb)] {
        write_lock(version, byte);
        for profile in ["strict", "balanced", "legacy-risky"] {
            let run = run_cli_in_workspace(
                workspace.path(),
                &["run", "--policy", profile, "--json", "."],
            );
            assert!(
                !run.status.success(),
                "contradictory artifact must be refused under {profile}"
            );
            let report = parse_json_stdout(&run, "contradictory captured artifact");
            assert_eq!(report["verdict"]["status"], "blocked", "{report}");
            let results = report["verdict"]["results"]
                .as_array()
                .expect("preflight results");
            assert!(
                results.iter().any(|result| {
                    result["extension_id"] == "npm:acme-runtime"
                        && result["status"] == "artifact_mismatch"
                }),
                "{report}"
            );
            assert!(
                report["verdict"]["violations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|violation| violation["kind"] == "artifact_mismatch"),
                "{report}"
            );
            assert!(
                !String::from_utf8_lossy(&run.stdout).contains("artifact-guest-must-not-start")
            );
        }
    }
}

#[test]
fn trust_scan_explicit_refresh_repairs_changed_artifacts_without_resetting_history() {
    use frankenengine_node::supply_chain::trust_card::{
        CapturedDependencyTrust, DependencyArtifactMatch, TrustCard, match_trust_card_artifact,
        verify_card_signature,
    };

    let workspace = tempfile::tempdir().expect("artifact refresh workspace");
    fs::write(
        workspace.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .expect("explicit trust config");
    write_pipeline_package_manifest(
        workspace.path(),
        &[("runtime-alias", "npm:acme-runtime@*")],
        &[],
        &[],
    );
    let write_lock = |version: &str, byte: u8| {
        fs::write(
            workspace.path().join("package-lock.json"),
            serde_json::to_vec(&serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/runtime-alias": {
                        "name": "acme-runtime", "version": version,
                        "integrity": format!("sha256-{}", BASE64_STANDARD.encode([byte; 32]))
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
    };
    let exported_card = || {
        let output = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:acme-runtime", "--json"],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let card: TrustCard = serde_json::from_value(parse_json_stdout(&output, "refreshed card"))
            .expect("signed trust card schema");
        verify_card_signature(&card, FIXTURE_REGISTRY_KEY).expect("card signature");
        card
    };

    write_lock("1.0.0", 0xaa);
    let initial_scan = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        initial_scan.status.success(),
        "{}",
        String::from_utf8_lossy(&initial_scan.stderr)
    );
    let mut previous = exported_card();
    let config = Config::resolve_with_env(
        Some(&workspace.path().join("franken_node.toml")),
        CliOverrides::default(),
        &|_| None,
    )
    .expect("resolve signed-registry configuration")
    .config;

    // Cover a normal version upgrade and a replacement tarball at that same
    // version. Both require explicit refresh of the captured artifact.
    for (version, byte) in [("2.0.0", 0xbb), ("2.0.0", 0xcc)] {
        write_lock(version, byte);
        let capture = CapturedDependencyTrust::capture(workspace.path()).unwrap();
        assert!(matches!(
            match_trust_card_artifact(&previous, &capture.packages["npm:acme-runtime"]),
            DependencyArtifactMatch::Mismatch(_)
        ));
        let skipped = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
        assert!(skipped.status.success());
        assert_eq!(
            parse_json_stdout(&skipped, "ordinary rescan")["skipped_existing"],
            1
        );
        assert_eq!(exported_card().card_hash, previous.card_hash);

        let refreshed = run_cli_in_workspace(
            workspace.path(),
            &["trust", "scan", ".", "--refresh", "--json"],
        );
        assert!(
            refreshed.status.success(),
            "{}",
            String::from_utf8_lossy(&refreshed.stderr)
        );
        let report = parse_json_stdout(&refreshed, "explicit artifact refresh");
        assert_eq!(report["refresh"], true);
        assert_eq!(report["refreshed_cards"], 1);
        assert_eq!(report["created_cards"], 0);
        assert_eq!(report["items"][0]["status"], "refreshed");
        let card = exported_card();
        assert_eq!(card.extension.version, version);
        assert_eq!(card.trust_card_version, previous.trust_card_version + 1);
        assert_eq!(
            card.previous_version_hash.as_deref(),
            Some(previous.card_hash.as_str())
        );
        assert_eq!(card.audit_history.len(), previous.audit_history.len() + 1);
        for evidence in &previous.derivation_evidence.as_ref().unwrap().evidence_refs {
            assert!(
                card.derivation_evidence
                    .as_ref()
                    .unwrap()
                    .evidence_refs
                    .contains(evidence)
            );
        }
        assert_eq!(
            match_trust_card_artifact(&card, &capture.packages["npm:acme-runtime"]),
            DependencyArtifactMatch::Matched
        );
        let requirements = RunTrustRequirements::new(
            &["npm:acme-runtime".to_owned()],
            &["npm:acme-runtime".to_owned()],
            true,
        )
        .unwrap()
        .with_dependency_capture(capture)
        .unwrap();
        requirements
            .verify_dependency_capture(workspace.path())
            .unwrap();
        validate_execution_trust(
            workspace.path(),
            &config,
            &requirements,
            chrono::Utc::now().timestamp().max(0) as u64,
        )
        .expect("refreshed metadata binding satisfies the existing execution trust policy");
        previous = card;
    }
}

#[test]
fn trust_transitive_revocation_blocks_native_run_before_guest_execution() {
    let workspace = tempfile::tempdir().expect("tempdir");
    write_run_package_manifest(workspace.path(), &[("entry-package", "^1.0.0")]);
    fs::write(
        workspace.path().join("index.js"),
        "console.log('guest-must-not-start');\n",
    )
    .expect("guest marker");
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/entry-package": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/nested-runtime": "^2.0.0"}
                },
                "node_modules/entry-package/node_modules/@acme/nested-runtime": {
                    "version": "2.3.4",
                    "integrity": "sha512-AQIDBA=="
                }
            }
        })
        .to_string(),
    )
    .expect("nested installed dependency tree");
    let init = run_cli_in_workspace(
        workspace.path(),
        &["init", "--out-dir", ".", "--scan", "--json"],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert_eq!(
        parse_json_stdout(&init, "init with transitive scan")["trust_scan"]["created_cards"],
        2
    );
    let revoked = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/nested-runtime"],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );

    let report = assert_revoked_dependency_blocks_run(
        &run_native_trust_check(workspace.path()),
        "npm:@acme/nested-runtime",
    );
    let nested = report["verdict"]["results"]
        .as_array()
        .expect("trust results")
        .iter()
        .find(|result| result["extension_id"] == "npm:@acme/nested-runtime")
        .expect("transitive trust result");
    assert_eq!(nested["status"], "revoked");
    assert!(
        nested["section"]
            .as_str()
            .expect("importer context")
            .contains("node_modules/entry-package")
    );
}

#[test]
fn trust_npm_alias_uses_actual_identity_and_cannot_hide_revocation() {
    let workspace = tempfile::tempdir().expect("tempdir");
    write_run_package_manifest(
        workspace.path(),
        &[("friendly-name", "npm:@acme/actual-runtime@^2.0.0")],
    );
    fs::write(
        workspace.path().join("index.js"),
        "console.log('guest-must-not-start');\n",
    )
    .expect("guest marker");
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/friendly-name": {
                    "name": "@acme/actual-runtime",
                    "version": "2.3.4",
                    "integrity": "sha512-AQIDBA=="
                }
            }
        })
        .to_string(),
    )
    .expect("aliased package pin");
    let init = run_cli_in_workspace(
        workspace.path(),
        &["init", "--out-dir", ".", "--scan", "--json"],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let initialized = parse_json_stdout(&init, "alias inventory");
    let items = initialized["trust_scan"]["items"]
        .as_array()
        .expect("scan items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["dependency_name"], "@acme/actual-runtime");
    assert_eq!(items[0]["extension_id"], "npm:@acme/actual-runtime");
    assert_eq!(items[0]["extension_version"], "2.3.4");
    let revoked = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/actual-runtime"],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );

    let report = assert_revoked_dependency_blocks_run(
        &run_native_trust_check(workspace.path()),
        "npm:@acme/actual-runtime",
    );
    let results = report["verdict"]["results"]
        .as_array()
        .expect("trust results");
    assert_eq!(results.len(), 1);
    assert!(
        results[0]["section"]
            .as_str()
            .expect("alias context")
            .contains("installed as friendly-name")
    );
}

#[test]
fn trust_scan_transitive_pin_uses_nearest_location_version_and_integrity() {
    let workspace = config_only_workspace();
    write_run_package_manifest(workspace.path(), &[("entry-package", "^1.0.0")]);
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/entry-package": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/runtime": "^2.0.0"}
                },
                "node_modules/@acme/runtime": {
                    "version": "9.9.9", "integrity": "sha512-CQoLDA=="
                },
                "node_modules/entry-package/node_modules/@acme/runtime": {
                    "version": "2.7.3", "integrity": "sha512-AQIDBA=="
                }
            }
        })
        .to_string(),
    )
    .expect("nested and hoisted same-name pins");
    let scan = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report = parse_json_stdout(&scan, "transitive pin inventory");
    assert_eq!(report["scanned_dependencies"], 2);
    let item = report["items"]
        .as_array()
        .expect("scan items")
        .iter()
        .find(|item| item["extension_id"] == "npm:@acme/runtime")
        .expect("nested dependency card");
    assert_eq!(item["extension_version"], "2.7.3");
    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/runtime", "--json"],
    );
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let card = parse_json_stdout(&exported, "nested pinned card");
    assert_eq!(card["extension"]["version"], "2.7.3");
    assert_eq!(
        card["provenance_summary"]["artifact_hashes"],
        serde_json::json!(["sha512:01020304"])
    );
}

#[test]
fn trust_scan_multiple_installed_versions_do_not_claim_one_verified_version() {
    let workspace = config_only_workspace();
    write_run_package_manifest(
        workspace.path(),
        &[("parent-one", "^1.0.0"), ("parent-two", "^1.0.0")],
    );
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/parent-one": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/shared-runtime": "^1.0.0"}
                },
                "node_modules/parent-two": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/shared-runtime": "^2.0.0"}
                },
                "node_modules/parent-one/node_modules/@acme/shared-runtime": {
                    "version": "1.2.3", "integrity": "sha512-AQIDBA=="
                },
                "node_modules/parent-two/node_modules/@acme/shared-runtime": {
                    "version": "2.4.6", "integrity": "sha512-CQoLDA=="
                }
            }
        })
        .to_string(),
    )
    .expect("one package family at two installed versions");
    let scan = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report = parse_json_stdout(&scan, "multiple-version inventory");
    assert_eq!(report["scanned_dependencies"], 3);
    let item = report["items"]
        .as_array()
        .expect("scan items")
        .iter()
        .find(|item| item["extension_id"] == "npm:@acme/shared-runtime")
        .expect("shared package family");
    assert_eq!(item["extension_version"], "multiple-or-unresolved");
    assert!(
        matches!(
            item["risk_level"].as_str(),
            Some("medium" | "high" | "critical")
        ),
        "mixed versions cannot receive a Low risk clearance: {item:#}"
    );
    assert_eq!(item["integrity_hash_count"], 2);
    assert!(
        report["warnings"]
            .as_array()
            .expect("scan warnings")
            .iter()
            .filter_map(Value::as_str)
            .any(|warning| warning.contains("npm:@acme/shared-runtime")
                && warning.contains("multiple or unresolved captured versions")),
        "version ambiguity must be visible to the operator: {report:#}"
    );
}

#[test]
fn trust_scan_covers_dev_subtree_but_revoked_dev_dependency_does_not_block_run() {
    let workspace = tempfile::tempdir().expect("tempdir");
    write_pipeline_package_manifest(workspace.path(), &[], &[("build-tool", "^1.0.0")], &[]);
    write_engine_probe_script(
        workspace.path(),
        "index.js",
        "production-without-build-dependencies",
    );
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/build-tool": {
                    "version": "1.0.0", "dev": true,
                    "dependencies": {"@acme/build-helper": "^2.0.0"}
                },
                "node_modules/build-tool/node_modules/@acme/build-helper": {
                    "version": "2.3.4", "dev": true
                }
            }
        })
        .to_string(),
    )
    .expect("development-only dependency subtree");
    let init = run_cli_in_workspace(
        workspace.path(),
        &["init", "--out-dir", ".", "--scan", "--json"],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert_eq!(
        parse_json_stdout(&init, "development inventory")["trust_scan"]["created_cards"],
        2
    );
    let revoked = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/build-helper"],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );

    let run = run_native_trust_check(workspace.path());
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let report = parse_json_stdout(&run, "production run without dev dependencies");
    assert_eq!(report["preflight"]["verdict"]["status"], "passed");
    assert_eq!(report["preflight"]["verdict"]["checked"], 0);
    assert_eq!(
        report["preflight"]["verdict"]["results"],
        serde_json::json!([])
    );
    assert_eq!(
        parse_captured_runtime_probe(&report, "executed production entry")["marker"],
        "production-without-build-dependencies"
    );
}

#[test]
fn trust_shrinkwrap_precedence_controls_scan_and_revocation_admission() {
    let workspace = tempfile::tempdir().expect("tempdir");
    write_run_package_manifest(workspace.path(), &[("entry-package", "^1.0.0")]);
    fs::write(
        workspace.path().join("index.js"),
        "console.log('guest-must-not-start');\n",
    )
    .expect("guest marker");
    for (name, nested, version, integrity) in [
        (
            "package-lock.json",
            "@acme/obsolete-runtime",
            "1.0.0",
            "sha512-CQoLDA==",
        ),
        (
            "npm-shrinkwrap.json",
            "@acme/effective-runtime",
            "2.4.6",
            "sha512-AQIDBA==",
        ),
    ] {
        let dependencies =
            serde_json::Map::from_iter([(nested.to_string(), Value::String("*".into()))]);
        let nested_path = format!("node_modules/entry-package/node_modules/{nested}");
        let mut packages = serde_json::Map::from_iter([
            (String::new(), serde_json::json!({})),
            (
                "node_modules/entry-package".to_string(),
                serde_json::json!({
                    "version": "1.0.0", "dependencies": dependencies
                }),
            ),
        ]);
        packages.insert(
            nested_path,
            serde_json::json!({"version": version, "integrity": integrity}),
        );
        fs::write(
            workspace.path().join(name),
            serde_json::json!({
                "lockfileVersion": 3, "packages": packages
            })
            .to_string(),
        )
        .expect("competing lockfile");
    }
    let init = run_cli_in_workspace(
        workspace.path(),
        &["init", "--out-dir", ".", "--scan", "--json"],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let initialized = parse_json_stdout(&init, "shrinkwrap inventory");
    let items = initialized["trust_scan"]["items"]
        .as_array()
        .expect("scan items");
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|item| item["extension_id"] != "npm:@acme/obsolete-runtime")
    );
    let effective = items
        .iter()
        .find(|item| item["extension_id"] == "npm:@acme/effective-runtime")
        .expect("shrinkwrap-only transitive package");
    assert_eq!(effective["extension_version"], "2.4.6");
    let revoked = run_cli_in_workspace(
        workspace.path(),
        &["trust", "revoke", "npm:@acme/effective-runtime"],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    assert_revoked_dependency_blocks_run(
        &run_native_trust_check(workspace.path()),
        "npm:@acme/effective-runtime",
    );
}

#[test]
fn trust_scan_includes_unreferenced_workspace_dependencies_and_development_tools() {
    let workspace = config_only_workspace();
    fs::write(
        workspace.path().join("package.json"),
        serde_json::json!({
            "name": "workspace-root", "workspaces": ["packages/*"]
        })
        .to_string(),
    )
    .expect("workspace root");
    fs::create_dir_all(workspace.path().join("packages/app")).expect("workspace package directory");
    fs::write(
        workspace.path().join("packages/app/package.json"),
        serde_json::json!({
            "name": "@acme/workspace-app",
            "dependencies": {"@acme/runtime": "^2.0.0"},
            "devDependencies": {"@acme/checker": "^1.0.0"}
        })
        .to_string(),
    )
    .expect("unreferenced workspace package");
    let scan = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report = parse_json_stdout(&scan, "workspace dependency inventory");
    assert_eq!(report["scanned_dependencies"], 2);
    let items = report["items"].as_array().expect("scan items");
    for identity in ["npm:@acme/runtime", "npm:@acme/checker"] {
        let item = items
            .iter()
            .find(|item| item["extension_id"] == identity)
            .expect("workspace package dependency");
        assert!(
            item["section"]
                .as_str()
                .expect("workspace importer context")
                .contains("packages/app")
        );
    }
}

#[test]
fn trust_scan_is_idempotent() {
    let workspace = scannable_trust_workspace();
    let first = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    assert!(
        first.status.success(),
        "initial trust scan failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let second = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    assert!(
        second.status.success(),
        "second trust scan failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("created=0"));
    assert!(stdout.contains("skipped_existing=3"));
}

#[test]
fn trust_scan_deep_enriches_scoped_packages_and_aliases_from_captured_versions() {
    use frankenengine_node::supply_chain::trust_card::verify_card_signature;

    let workspace = config_only_workspace();
    write_run_package_manifest(
        workspace.path(),
        &[
            ("runtime-copy", "npm:@acme/shared-runtime@^1.0.0"),
            ("@tools/direct-lib", "^2.0.0"),
        ],
    );
    fs::write(
        workspace.path().join("package-lock.json"),
        serde_json::to_vec(&serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/runtime-copy": {
                    "name": "@acme/shared-runtime",
                    "version": "1.2.3",
                    "integrity": format!("sha256-{}", BASE64_STANDARD.encode([0x11_u8; 32]))
                },
                "node_modules/@tools/direct-lib": {
                    "version": "2.3.4",
                    "integrity": format!("sha256-{}", BASE64_STANDARD.encode([0x22_u8; 32]))
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let offline_dir = workspace.path().join("offline-registry");
    fs::create_dir_all(&offline_dir).unwrap();
    let captured = [
        (
            "@acme/shared-runtime",
            "1.2.3",
            0x11_u8,
            "runtime-publisher",
            2750_u64,
        ),
        (
            "@tools/direct-lib",
            "2.3.4",
            0x22_u8,
            "direct-publisher",
            1250_u64,
        ),
    ];
    for (package, version, pin, publisher, dependents) in captured {
        let mut versions = serde_json::Map::new();
        versions.insert(
            version.to_owned(),
            serde_json::json!({
                "name": package,
                "version": version,
                "maintainers": [{"name": publisher}],
                "dist": {"integrity": format!("sha256-{}", BASE64_STANDARD.encode([pin; 32]))}
            }),
        );
        versions.insert(
            "9.9.9".to_owned(),
            serde_json::json!({
                "name": package,
                "version": "9.9.9",
                "maintainers": [{"name": "latest-publisher"}],
                "dist": {"integrity": format!("sha256-{}", BASE64_STANDARD.encode([0xff_u8; 32]))}
            }),
        );
        fs::write(
            offline_dir.join(format!("{}.json", package.replacen('/', "__", 1))),
            serde_json::to_vec(&serde_json::json!({
                "name": package,
                "dist-tags": {"latest": "9.9.9"},
                "maintainers": [{"name": "current-package-maintainer"}],
                "_hermetic_dependent_count": dependents,
                "time": {
                    "created": "2020-01-01T00:00:00Z",
                    "1.2.3": "2024-03-01T00:00:00Z",
                    "2.3.4": "2024-03-01T00:00:00Z",
                    "9.9.9": "2025-01-01T00:00:00Z"
                },
                "versions": versions
            }))
            .unwrap(),
        )
        .unwrap();
    }

    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "scan",
            ".",
            "--deep",
            "--offline-registry-dir",
            "offline-registry",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json_stdout(&output, "scoped deep scan");
    assert_eq!(report["metadata_source"], "hermetic_fixture");
    assert_eq!(report["scanned_dependencies"], 2);
    assert_eq!(report["created_cards"], 2);
    for (package, version, pin, publisher, dependents) in captured {
        let extension = format!("npm:{package}");
        let item = report["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["extension_id"] == extension)
            .expect("actual scoped package identity");
        assert_eq!(item["dependent_count"], dependents);
        assert_eq!(item["extension_version"], version);
        let card = export_osv_scan_card(workspace.path(), &extension);
        verify_card_signature(&card, FIXTURE_REGISTRY_KEY).unwrap();
        assert_eq!(card.extension.version, version);
        assert_eq!(
            card.publisher.publisher_id,
            format!("npm-maintainer:{publisher}")
        );
        assert_eq!(
            card.provenance_summary.source_uri,
            format!("pkg:npm/{package}")
        );
        assert_eq!(
            card.provenance_summary.artifact_hashes,
            vec![format!("sha256:{}", hex::encode([pin; 32]))]
        );
        assert!(
            card.user_facing_risk_assessment
                .summary
                .contains("published_at=2024-03-01T00:00:00Z")
        );
        assert!(
            card.user_facing_risk_assessment
                .summary
                .contains(&format!("dependents={dependents}"))
        );
    }
    assert!(
        report["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["extension_id"] != "npm:runtime-copy")
    );
}

#[test]
fn trust_scan_deep_refuses_colliding_scopes_and_contradictory_release_identity() {
    use frankenengine_node::supply_chain::trust_card::verify_card_signature;

    let package = "@a/b__c";
    let colliding_package = "@a__b/c";
    let extension = "npm:@a/b__c";
    let workspace = attributed_osv_scan_workspace(package, Some(0x33));
    let initial = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let original = export_osv_scan_card(workspace.path(), extension);
    let offline_dir = workspace.path().join("offline-registry");
    fs::create_dir_all(&offline_dir).unwrap();
    assert_eq!(
        package.replacen('/', "__", 1),
        colliding_package.replacen('/', "__", 1)
    );
    let fixture_path = offline_dir.join("@a__b__c.json");
    let matching = serde_json::json!({
        "name": package,
        "dist-tags": {"latest": "1.0.0"},
        "maintainers": [{"name": "matching-publisher"}],
        "_hermetic_dependent_count": 1000,
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "dist": {"integrity": format!("sha256-{}", BASE64_STANDARD.encode([0x33_u8; 32]))}
            }
        }
    });
    let mut wrong_package = matching.clone();
    wrong_package["name"] = serde_json::json!(colliding_package);
    let mut wrong_release_name = matching.clone();
    wrong_release_name["versions"]["1.0.0"]["name"] = serde_json::json!(colliding_package);
    let mut wrong_release_version = matching.clone();
    wrong_release_version["versions"]["1.0.0"]["version"] = serde_json::json!("2.0.0");
    let mut missing_pin = matching.clone();
    missing_pin["dist-tags"]["latest"] = serde_json::json!("2.0.0");
    missing_pin["versions"] = serde_json::json!({
        "2.0.0": {"name": package, "version": "2.0.0"}
    });
    for (payload, diagnostic) in [
        (wrong_package, "package name does not match"),
        (wrong_release_name, "contradictory name"),
        (wrong_release_version, "contradictory version"),
        (missing_pin, "does not contain selected version 1.0.0"),
    ] {
        fs::write(&fixture_path, serde_json::to_vec(&payload).unwrap()).unwrap();
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "trust",
                "scan",
                ".",
                "--deep",
                "--offline-registry-dir",
                "offline-registry",
                "--json",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = parse_json_stdout(&output, "rejected scoped metadata");
        assert_eq!(report["refreshed_cards"], 0);
        assert_eq!(report["skipped_existing"], 1);
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|warning| {
                    let warning = warning.as_str().unwrap_or_default();
                    warning.contains("offline deep metadata unavailable")
                        && warning.contains(diagnostic)
                }),
            "{report}"
        );
        assert_eq!(
            export_osv_scan_card(workspace.path(), extension),
            original,
            "rejected metadata must not mutate the existing signed artifact"
        );
    }

    fs::write(&fixture_path, serde_json::to_vec(&matching).unwrap()).unwrap();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "scan",
            ".",
            "--deep",
            "--offline-registry-dir",
            "offline-registry",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        parse_json_stdout(&output, "matching scoped metadata")["refreshed_cards"],
        1
    );
    let accepted = export_osv_scan_card(workspace.path(), extension);
    verify_card_signature(&accepted, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(accepted.extension, original.extension);
    assert_eq!(
        accepted.provenance_summary.artifact_hashes,
        original.provenance_summary.artifact_hashes
    );
    assert_eq!(
        accepted.publisher.publisher_id,
        "npm-maintainer:matching-publisher"
    );
}

fn trust_scan_audit(workspace: &Path, osv_url: &str) -> Output {
    trust_scan_audit_with_options(workspace, osv_url, &[])
}

fn trust_scan_audit_with_options(workspace: &Path, osv_url: &str, options: &[&str]) -> Output {
    let token_path = issue_osv_fixture_remotecap(workspace, osv_url);
    let mut args = vec!["trust", "scan", ".", "--audit", "--json"];
    args.extend_from_slice(options);
    run_cli_in_workspace_with_env(
        workspace,
        &args,
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", osv_url),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                token_path.to_str().expect("fixture token path is utf8"),
            ),
        ],
    )
}

#[test]
fn trust_scan_audit_obeys_project_revocation_from_another_working_directory() {
    let project = attributed_osv_scan_workspace("@acme/shared-runtime", Some(0x31));
    let caller = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/query", listener.local_addr().unwrap());
    let token = issue_osv_fixture_remotecap(project.path(), &url);
    let revoked = run_cli_in_workspace_with_env(
        project.path(),
        &[
            "remotecap",
            "revoke",
            "--token-file",
            token.to_str().unwrap(),
            "--json",
        ],
        &[("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY)],
    );
    assert!(revoked.status.success(), "{revoked:?}");
    let output = run_cli_in_workspace_with_env(
        caller.path(),
        &[
            "trust",
            "scan",
            project.path().to_str().unwrap(),
            "--audit",
            "--json",
        ],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", &url),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                token.to_str().unwrap(),
            ),
            ("FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS", "100"),
        ],
    );
    assert!(!output.status.success(), "{output:?}");
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(diagnostic.contains("REMOTECAP_REVOKED"), "{diagnostic}");
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "the caller's empty revocation directory must not authorize another project's revoked token"
    );
}

#[test]
fn trust_scan_audit_rechecks_revocation_before_the_next_osv_page() {
    let project = attributed_osv_scan_workspace("@acme/shared-runtime", Some(0x32));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/query", listener.local_addr().unwrap());
    let token = issue_osv_fixture_remotecap(project.path(), &url);
    let server_project = project.path().to_path_buf();
    let server_token = token.clone();
    let (stop, stopped) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut stream = accept_osv_fixture_connection(&listener, "live revocation first page");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let first_request = read_http_request(&mut stream);
        assert!(!first_request.contains("page_token"), "{first_request}");

        // The real scan has already authorized and sent its first request.
        // Commit a revocation through a separate CLI process before returning
        // the continuation, so its existing context must refresh authority.
        let revoked = run_cli_in_workspace_with_env(
            &server_project,
            &[
                "remotecap",
                "revoke",
                "--token-file",
                server_token.to_str().unwrap(),
                "--json",
            ],
            &[("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY)],
        );
        assert!(revoked.status.success(), "{revoked:?}");
        write_osv_response(
            &mut stream,
            200,
            "OK",
            r#"{"next_page_token":"after-revocation"}"#,
        );

        let mut request_count = 1;
        let deadline = Instant::now() + Duration::from_secs(20);
        while stopped.try_recv().is_err() && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let _ = read_http_request(&mut stream);
                    request_count += 1;
                    // Service an erroneous continuation so a regression fails
                    // by observed extra egress rather than hanging the test.
                    write_osv_response(&mut stream, 200, "OK", r#"{"vulns":[]}"#);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("live revocation observer failed: {error}"),
            }
        }
        request_count
    });
    let output = run_cli_in_workspace_with_env(
        project.path(),
        &["trust", "scan", ".", "--audit", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", &url),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                token.to_str().unwrap(),
            ),
        ],
    );
    let _ = stop.send(());
    let request_count = server.join().expect("join live revocation server");
    assert!(!output.status.success(), "{output:?}");
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(diagnostic.contains("REMOTECAP_REVOKED"), "{diagnostic}");
    assert_eq!(
        request_count, 1,
        "a revoked capability must not send a continuation request",
    );
}

#[test]
fn trust_scan_audit_refuses_redirects_without_contacting_the_destination() {
    for status in [301, 302, 303, 307, 308] {
        let project = attributed_osv_scan_workspace("@acme/shared-runtime", Some(0x33));
        let source = TcpListener::bind("127.0.0.1:0").unwrap();
        source.set_nonblocking(true).unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let url = format!("http://{}/query", source.local_addr().unwrap());
        let location = format!(
            "http://{}/outside-authority",
            destination.local_addr().unwrap()
        );
        let token = issue_osv_fixture_remotecap(project.path(), &url);
        let server = thread::spawn(move || {
            let mut stream = accept_osv_fixture_connection(&source, "OSV redirect fixture");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let request = read_http_request(&mut stream);
            assert!(request.starts_with("POST /query "), "{request}");
            // A valid-looking payload must not turn a refused redirect into
            // evidence that this package has no reported vulnerabilities.
            let body = r#"{"vulns":[]}"#;
            write!(
                stream,
                "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let output = run_cli_in_workspace_with_env(
            project.path(),
            &["trust", "scan", ".", "--audit", "--json"],
            &[
                ("FRANKEN_NODE_OSV_QUERY_URL", &url),
                ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
                (
                    "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                    token.to_str().unwrap(),
                ),
                ("FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS", "1000"),
            ],
        );
        server.join().expect("join OSV redirect fixture");
        assert!(!output.status.success(), "status {status}: {output:?}");
        let diagnostic = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            diagnostic.contains("REMOTECAP_REDIRECT_NOT_AUTHORIZED"),
            "status {status}: {diagnostic}"
        );
        assert!(
            matches!(destination.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "HTTP {status} must not contact a destination outside the authorized request"
        );
    }
}

fn write_osv_scan_artifact(workspace: &Path, package: &str, version: &str, byte: Option<u8>) {
    let mut artifact = serde_json::json!({ "name": package, "version": version });
    if let Some(byte) = byte {
        artifact["integrity"] =
            Value::String(format!("sha256-{}", BASE64_STANDARD.encode([byte; 32])));
    }
    let mut packages = serde_json::Map::new();
    packages.insert(String::new(), serde_json::json!({}));
    packages.insert(format!("node_modules/{package}"), artifact);
    fs::write(
        workspace.join("package-lock.json"),
        serde_json::to_vec(&serde_json::json!({ "lockfileVersion": 3, "packages": packages }))
            .unwrap(),
    )
    .unwrap();
}

fn attributed_osv_scan_workspace(package: &str, byte: Option<u8>) -> tempfile::TempDir {
    let workspace = tempfile::tempdir().expect("attributed OSV scan workspace");
    fs::write(
        workspace.path().join("franken_node.toml"),
        explicit_fixture_registry_config("balanced"),
    )
    .unwrap();
    write_pipeline_package_manifest(workspace.path(), &[(package, "*")], &[], &[]);
    write_osv_scan_artifact(workspace.path(), package, "1.0.0", byte);
    workspace
}

fn export_osv_scan_card(workspace: &Path, extension: &str) -> TrustCard {
    let output = run_cli_in_workspace(workspace, &["trust-card", "export", extension, "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_value(parse_json_stdout(&output, "export attributed OSV card")).unwrap()
}

fn multi_version_osv_workspace(second_version: Option<&str>) -> tempfile::TempDir {
    let workspace = config_only_workspace();
    write_multi_version_osv_capture(workspace.path(), second_version);
    workspace
}

fn write_multi_version_osv_capture(workspace: &Path, second_version: Option<&str>) {
    write_run_package_manifest(
        workspace,
        &[
            ("parent-one", "^1.0.0"),
            ("parent-two", "^1.0.0"),
            ("runtime-copy", "npm:@acme/shared-runtime@^1.0.0"),
        ],
    );
    let first_integrity = format!("sha256-{}", BASE64_STANDARD.encode([0x11_u8; 32]));
    let second_integrity = format!("sha256-{}", BASE64_STANDARD.encode([0x22_u8; 32]));
    let mut second_install = serde_json::json!({"integrity": second_integrity});
    if let Some(version) = second_version {
        second_install["version"] = serde_json::json!(version);
    }
    fs::write(
        workspace.join("package-lock.json"),
        serde_json::to_vec(&serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/parent-one": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/shared-runtime": "^1.0.0"}
                },
                "node_modules/parent-two": {
                    "version": "1.0.0",
                    "dependencies": {"@acme/shared-runtime": "^2.0.0"}
                },
                "node_modules/parent-one/node_modules/@acme/shared-runtime": {
                    "version": "1.2.3", "integrity": first_integrity
                },
                "node_modules/parent-two/node_modules/@acme/shared-runtime": second_install,
                "node_modules/runtime-copy": {
                    "name": "@acme/shared-runtime", "version": "1.2.3",
                    "integrity": first_integrity
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

fn shared_runtime_audit_item(report: &Value) -> &Value {
    report["items"]
        .as_array()
        .expect("scan items")
        .iter()
        .find(|item| item["extension_id"] == "npm:@acme/shared-runtime")
        .expect("actual shared package identity")
}

fn osv_request_identities(requests: &Arc<Mutex<Vec<String>>>) -> Vec<(String, String)> {
    requests
        .lock()
        .unwrap()
        .iter()
        .map(|body| {
            let query: Value = serde_json::from_str(body).expect("OSV request JSON");
            assert_eq!(query["package"]["ecosystem"], "npm");
            (
                query["package"]["name"]
                    .as_str()
                    .expect("actual package name")
                    .to_owned(),
                query["version"]
                    .as_str()
                    .expect("every OSV query must name an exact captured version")
                    .to_owned(),
            )
        })
        .collect()
}

#[test]
fn trust_scan_audit_queries_every_installed_version_and_updates_signed_package_risk() {
    use frankenengine_node::supply_chain::trust_card::{RiskLevel, verify_card_signature};

    let workspace = multi_version_osv_workspace(Some("2.4.6"));
    let initial = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let initial_report = parse_json_stdout(&initial, "mixed-version baseline");
    assert!(
        shared_runtime_audit_item(&initial_report)
            .get("audit_coverage")
            .is_none()
    );
    let baseline = export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime");

    let (url, requests, server) = spawn_osv_response_sequence_server(vec![
        (
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-multi-shared"},{"id":"OSV-multi-v1"}]}"#.into(),
        ),
        (
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-multi-shared"},{"id":"OSV-multi-v2"}]}"#.into(),
        ),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        osv_request_identities(&requests),
        vec![
            ("@acme/shared-runtime".into(), "1.2.3".into()),
            ("@acme/shared-runtime".into(), "2.4.6".into()),
            ("parent-one".into(), "1.0.0".into()),
            ("parent-two".into(), "1.0.0".into()),
        ],
        "duplicate placements and aliases must not duplicate or rename OSV queries"
    );
    let report = parse_json_stdout(&output, "complete per-version audit");
    let item = shared_runtime_audit_item(&report);
    assert_eq!(item["status"], "refreshed");
    assert_eq!(item["extension_version"], "multiple-or-unresolved");
    assert_eq!(
        item["vulnerability_count"], 3,
        "shared finding is counted once"
    );
    let coverage = &item["audit_coverage"];
    assert_eq!(coverage["package_name"], "@acme/shared-runtime");
    assert_eq!(coverage["coverage_complete"], true);
    assert_eq!(coverage["has_unresolved_version"], false);
    assert_eq!(coverage["complete_clean_authenticated"], false);
    assert_eq!(
        coverage["vulnerability_ids"],
        serde_json::json!(["OSV-multi-shared", "OSV-multi-v1", "OSV-multi-v2"])
    );
    assert_eq!(coverage["versions"].as_array().unwrap().len(), 2);
    for (index, version) in ["1.2.3", "2.4.6"].into_iter().enumerate() {
        assert_eq!(coverage["versions"][index]["version"], version);
        assert_eq!(coverage["versions"][index]["status"], "vulnerable");
        assert_eq!(
            coverage["versions"][index]["risk_lowering_authenticated"],
            false
        );
        assert!(coverage["versions"][index].get("error").is_none());
    }
    assert_eq!(
        coverage["versions"][0]["vulnerability_ids"],
        serde_json::json!(["OSV-multi-shared", "OSV-multi-v1"])
    );
    assert_eq!(
        coverage["versions"][1]["vulnerability_ids"],
        serde_json::json!(["OSV-multi-shared", "OSV-multi-v2"])
    );
    let card = export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime");
    verify_card_signature(&card, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(card.user_facing_risk_assessment.level, RiskLevel::Critical);
    assert!(card.reputation_score_basis_points < baseline.reputation_score_basis_points);
    assert!(card.trust_card_version > baseline.trust_card_version);
    assert_eq!(card.extension.version, "multiple-or-unresolved");
    for id in ["OSV-multi-shared", "OSV-multi-v1", "OSV-multi-v2"] {
        assert!(
            card.user_facing_risk_assessment.summary.contains(id),
            "{card:?}"
        );
    }
    assert!(
        card.osv_risk_baseline.is_some(),
        "findings retain their signed source attribution"
    );

    let (clean_url, clean_requests, clean_server) =
        spawn_osv_static_response_server(4, 200, "OK", r#"{"vulns":[]}"#);
    let clean = trust_scan_audit(workspace.path(), &clean_url);
    clean_server.join().unwrap();
    assert!(clean.status.success());
    assert_eq!(osv_request_identities(&clean_requests).len(), 4);
    let clean_report = parse_json_stdout(&clean, "clean fixture has no clearance authority");
    let clean_item = shared_runtime_audit_item(&clean_report);
    assert_eq!(clean_item["audit_coverage"]["coverage_complete"], true);
    assert_eq!(
        clean_item["audit_coverage"]["complete_clean_authenticated"],
        false
    );
    assert_eq!(clean_item["status"], "skipped_existing");
    assert_eq!(
        export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime").card_hash,
        card.card_hash
    );
}

#[test]
fn trust_scan_audit_keeps_successful_version_findings_when_another_version_fails() {
    use frankenengine_node::supply_chain::trust_card::{RiskLevel, verify_card_signature};

    let workspace = multi_version_osv_workspace(Some("2.4.6"));
    let (url, requests, server) = spawn_osv_response_sequence_server(vec![
        (503, "Service Unavailable", "temporarily unavailable".into()),
        (200, "OK", r#"{"vulns":[{"id":"OSV-partial-v2"}]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(osv_request_identities(&requests).len(), 4);
    let report = parse_json_stdout(&output, "partially available version audit");
    let item = shared_runtime_audit_item(&report);
    let coverage = &item["audit_coverage"];
    assert_eq!(coverage["coverage_complete"], false);
    assert_eq!(coverage["complete_clean_authenticated"], false);
    assert_eq!(coverage["versions"][0]["version"], "1.2.3");
    assert_eq!(coverage["versions"][0]["status"], "failed");
    assert!(
        !coverage["versions"][0]["error"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert_eq!(coverage["versions"][1]["version"], "2.4.6");
    assert_eq!(coverage["versions"][1]["status"], "vulnerable");
    assert_eq!(
        coverage["vulnerability_ids"],
        serde_json::json!(["OSV-partial-v2"])
    );
    assert_eq!(item["vulnerability_count"], 1);
    let card = export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime");
    verify_card_signature(&card, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(card.user_facing_risk_assessment.level, RiskLevel::High);
    assert!(
        card.user_facing_risk_assessment
            .summary
            .contains("OSV-partial-v2")
    );
    assert!(card.osv_risk_baseline.is_some());

    let (url, _, server) = spawn_osv_response_sequence_server(vec![
        (503, "Service Unavailable", "still unavailable".into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let partial_clean = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(partial_clean.status.success());
    let report = parse_json_stdout(&partial_clean, "incomplete clean response retains old risk");
    let item = shared_runtime_audit_item(&report);
    assert_eq!(item["audit_coverage"]["coverage_complete"], false);
    assert_eq!(
        item["audit_coverage"]["complete_clean_authenticated"],
        false
    );
    assert_eq!(item["status"], "skipped_existing");
    assert_eq!(
        export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime").card_hash,
        card.card_hash
    );
}

#[test]
fn trust_scan_audit_attaches_new_version_findings_without_retagging_an_existing_card() {
    use frankenengine_node::supply_chain::trust_card::{RiskLevel, verify_card_signature};

    let extension = "npm:@acme/shared-runtime";
    let workspace = attributed_osv_scan_workspace("@acme/shared-runtime", Some(0x11));
    write_osv_scan_artifact(
        workspace.path(),
        "@acme/shared-runtime",
        "1.2.3",
        Some(0x11),
    );
    let output = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let original = export_osv_scan_card(workspace.path(), extension);
    assert_eq!(original.extension.version, "1.2.3");
    assert!(original.osv_risk_baseline.is_none());

    // The project gains another installed version without changing the
    // registry card. A positive query is package risk evidence, not authority
    // to relabel the older card or bind its provenance to the new installation.
    write_multi_version_osv_capture(workspace.path(), Some("2.4.6"));
    let (url, requests, server) = spawn_osv_response_sequence_server(vec![
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-existing-card-v2"}]}"#.into(),
        ),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(osv_request_identities(&requests).len(), 4);
    let report = parse_json_stdout(&output, "new installation risk on retained card");
    let item = shared_runtime_audit_item(&report);
    assert_eq!(item["status"], "refreshed");
    assert_eq!(item["extension_version"], "1.2.3");
    assert_eq!(item["vulnerability_count"], 1);
    let first = export_osv_scan_card(workspace.path(), extension);
    verify_card_signature(&first, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(first.extension, original.extension);
    assert_eq!(first.publisher, original.publisher);
    assert_eq!(first.provenance_summary, original.provenance_summary);
    assert_eq!(first.behavioral_profile, original.behavioral_profile);
    assert_eq!(first.user_facing_risk_assessment.level, RiskLevel::High);
    assert!(first.reputation_score_basis_points < original.reputation_score_basis_points);
    let first_json = serde_json::to_value(&first).unwrap();
    let scope = &first_json["osv_risk_baseline"]["evidence_scope"];
    assert_eq!(scope["versions"], serde_json::json!(["1.2.3", "2.4.6"]));
    assert_eq!(scope["unresolved"], false);
    assert_eq!(
        scope["vulnerability_ids"],
        serde_json::json!(["OSV-existing-card-v2"])
    );

    // A later partial query adds one finding while the other version is
    // unavailable. Its signed scope must retain both positive observations.
    let (url, _, server) = spawn_osv_response_sequence_server(vec![
        (
            503,
            "Service Unavailable",
            "first version unavailable".into(),
        ),
        (
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-partial-new-v2"}]}"#.into(),
        ),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json_stdout(
        &output,
        "partial query adds risk without deleting older findings",
    );
    let item = shared_runtime_audit_item(&report);
    assert_eq!(item["status"], "refreshed");
    assert_eq!(item["audit_coverage"]["coverage_complete"], false);
    assert_eq!(
        item["audit_coverage"]["vulnerability_ids"],
        serde_json::json!(["OSV-partial-new-v2"])
    );
    let retained = export_osv_scan_card(workspace.path(), extension);
    verify_card_signature(&retained, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(retained.extension, original.extension);
    assert_eq!(retained.provenance_summary, original.provenance_summary);
    assert!(retained.reputation_score_basis_points <= first.reputation_score_basis_points);
    let retained_json = serde_json::to_value(&retained).unwrap();
    let scope = &retained_json["osv_risk_baseline"]["evidence_scope"];
    assert_eq!(scope["versions"], serde_json::json!(["1.2.3", "2.4.6"]));
    assert_eq!(
        scope["vulnerability_ids"],
        serde_json::json!(["OSV-existing-card-v2", "OSV-partial-new-v2"])
    );
    assert_eq!(
        retained.previous_version_hash.as_deref(),
        Some(first.card_hash.as_str())
    );
}

#[test]
fn trust_scan_audit_queries_resolved_members_of_an_incomplete_package_set() {
    let workspace = multi_version_osv_workspace(None);
    let (url, requests, server) = spawn_osv_response_sequence_server(vec![
        (
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-known-placement"}]}"#.into(),
        ),
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        osv_request_identities(&requests),
        vec![
            ("@acme/shared-runtime".into(), "1.2.3".into()),
            ("parent-one".into(), "1.0.0".into()),
            ("parent-two".into(), "1.0.0".into()),
        ]
    );
    let report = parse_json_stdout(&output, "known member of partially unresolved set");
    let item = shared_runtime_audit_item(&report);
    let coverage = &item["audit_coverage"];
    assert_eq!(item["extension_version"], "multiple-or-unresolved");
    assert_eq!(item["risk_level"], "high");
    assert_eq!(coverage["has_unresolved_version"], true);
    assert_eq!(coverage["coverage_complete"], false);
    assert_eq!(coverage["complete_clean_authenticated"], false);
    assert_eq!(coverage["versions"].as_array().unwrap().len(), 1);
    assert_eq!(coverage["versions"][0]["version"], "1.2.3");
    assert_eq!(coverage["versions"][0]["status"], "vulnerable");
    assert_eq!(
        coverage["vulnerability_ids"],
        serde_json::json!(["OSV-known-placement"])
    );
    assert!(
        export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime")
            .user_facing_risk_assessment
            .summary
            .contains("OSV-known-placement")
    );
}

#[test]
fn trust_scan_audit_uses_bun_alias_targets_and_deduplicates_exact_versions() {
    let workspace = config_only_workspace();
    let dependencies = serde_json::json!({
        "first": "npm:@acme/shared-runtime@^1.0.0",
        "second": "npm:@acme/shared-runtime@^2.0.0",
        "copy": "npm:@acme/shared-runtime@^1.0.0"
    });
    fs::write(
        workspace.path().join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "name": "bun-audit-fixture", "version": "1.0.0", "dependencies": dependencies
        }))
        .unwrap(),
    )
    .unwrap();
    let first_integrity = format!("sha256-{}", BASE64_STANDARD.encode([0x11_u8; 32]));
    let second_integrity = format!("sha256-{}", BASE64_STANDARD.encode([0x22_u8; 32]));
    fs::write(
        workspace.path().join("bun.lock"),
        serde_json::to_vec(&serde_json::json!({
            "lockfileVersion": 1,
            "workspaces": {"": {"dependencies": dependencies}},
            "packages": {
                "first": ["@acme/shared-runtime@1.2.3", "", {}, first_integrity],
                "second": ["@acme/shared-runtime@2.4.6", "", {}, second_integrity],
                "copy": ["@acme/shared-runtime@1.2.3", "", {}, first_integrity]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let (url, requests, server) = spawn_osv_response_sequence_server(vec![
        (200, "OK", r#"{"vulns":[]}"#.into()),
        (200, "OK", r#"{"vulns":[{"id":"OSV-bun-alias-v2"}]}"#.into()),
    ]);
    let output = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        osv_request_identities(&requests),
        vec![
            ("@acme/shared-runtime".into(), "1.2.3".into()),
            ("@acme/shared-runtime".into(), "2.4.6".into()),
        ]
    );
    let report = parse_json_stdout(&output, "Bun alias version audit");
    assert_eq!(report["scanned_dependencies"], 1);
    let item = shared_runtime_audit_item(&report);
    assert_eq!(item["risk_level"], "high");
    assert_eq!(item["audit_coverage"]["coverage_complete"], true);
    assert_eq!(item["audit_coverage"]["versions"][0]["status"], "clean");
    assert_eq!(
        item["audit_coverage"]["versions"][1]["status"],
        "vulnerable"
    );
    let card = export_osv_scan_card(workspace.path(), "npm:@acme/shared-runtime");
    assert_eq!(card.extension.version, "multiple-or-unresolved");
    assert!(
        card.user_facing_risk_assessment
            .summary
            .contains("OSV-bun-alias-v2")
    );
}

#[test]
fn trust_scan_audit_does_not_query_an_unresolved_manifest_range_without_a_version() {
    let workspace = config_only_workspace();
    write_run_package_manifest(workspace.path(), &[("@acme/shared-runtime", "^1.0.0")]);
    // Keep the listener alive until the CLI exits. A short-lived observer
    // could miss an erroneous query after a slow registry initialization.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/query", listener.local_addr().unwrap());
    let token = issue_osv_fixture_remotecap(workspace.path(), &url);
    let output = run_cli_in_workspace_with_env(
        workspace.path(),
        &["trust", "scan", ".", "--audit", "--json"],
        &[
            ("FRANKEN_NODE_OSV_QUERY_URL", &url),
            ("FRANKEN_NODE_REMOTECAP_KEY", FIXTURE_REMOTECAP_KEY),
            (
                "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN",
                token.to_str().unwrap(),
            ),
            ("FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS", "50"),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "an inventory range cannot authorize a versionless OSV query"
    );
    let report = parse_json_stdout(&output, "manifest-only audit coverage");
    let item = shared_runtime_audit_item(&report);
    let coverage = &item["audit_coverage"];
    assert_eq!(coverage["coverage_complete"], false);
    assert_eq!(coverage["complete_clean_authenticated"], false);
    assert_eq!(coverage["has_unresolved_version"], true);
    assert!(coverage["versions"].as_array().unwrap().is_empty());
    assert_ne!(item["risk_level"], "low");
}

#[test]
fn trust_scan_deep_audit_does_not_attribute_new_release_history_to_a_retained_old_card() {
    use frankenengine_node::supply_chain::trust_card::{RiskLevel, verify_card_signature};

    let package = "telemetry-drift";
    let extension = "npm:telemetry-drift";
    let workspace = attributed_osv_scan_workspace(package, Some(0x11));
    write_osv_scan_artifact(workspace.path(), package, "0.0.0", Some(0x11));
    let initial = run_cli_in_workspace(workspace.path(), &["trust", "scan", ".", "--json"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let original = export_osv_scan_card(workspace.path(), extension);
    assert_eq!(original.extension.version, "0.0.0");
    assert!(original.camouflage_hints.is_empty());

    write_osv_scan_artifact(workspace.path(), package, "0.0.5", Some(0x22));
    let offline_dir = workspace.path().join("offline-registry");
    fs::create_dir_all(&offline_dir).unwrap();
    let integrity = format!("sha256-{}", BASE64_STANDARD.encode([0x22_u8; 32]));
    fs::write(
        offline_dir.join("telemetry-drift.json"),
        serde_json::to_vec(&serde_json::json!({
            "_fixture": "Six releases introduce install-hook and executable drift.",
            "_hermetic_dependent_count": 42,
            "name": package,
            "maintainers": [{"name": "driftmaint", "email": "drift@example.test"}],
            "time": {
                "created": (chrono::Utc::now() - chrono::Duration::days(730)).to_rfc3339(),
                "0.0.0": "2024-01-01T00:00:00.000Z",
                "0.0.1": "2024-02-01T00:00:00.000Z",
                "0.0.2": "2024-03-01T00:00:00.000Z",
                "0.0.3": "2024-04-01T00:00:00.000Z",
                "0.0.4": "2024-05-01T00:00:00.000Z",
                "0.0.5": "2024-06-01T00:00:00.000Z"
            },
            "versions": {
                "0.0.0": {},
                "0.0.1": {"dependencies": {"helper-a": "1.0.0"}},
                "0.0.2": {"dependencies": {"helper-a": "1.0.1"}},
                "0.0.3": {"scripts": {"postinstall": "node install.js"}},
                "0.0.4": {
                    "scripts": {"postinstall": "node install.js"},
                    "bin": {"td": "bin/td.js"}
                },
                "0.0.5": {
                    "scripts": {"postinstall": "node install.js"},
                    "bin": {"td": "bin/td.js"},
                    "dist": {"integrity": integrity}
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let (url, requests, server) =
        spawn_osv_static_response_server(1, 200, "OK", r#"{"vulns":[{"id":"OSV-new-release"}]}"#);
    let audited = trust_scan_audit_with_options(
        workspace.path(),
        &url,
        &["--deep", "--offline-registry-dir", "offline-registry"],
    );
    server.join().unwrap();
    assert!(
        audited.status.success(),
        "{}",
        String::from_utf8_lossy(&audited.stderr)
    );
    assert_eq!(
        osv_request_identities(&requests),
        vec![(package.into(), "0.0.5".into())]
    );
    let retained = export_osv_scan_card(workspace.path(), extension);
    verify_card_signature(&retained, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(retained.extension, original.extension);
    assert_eq!(retained.publisher, original.publisher);
    assert_eq!(retained.provenance_summary, original.provenance_summary);
    assert_eq!(retained.behavioral_profile, original.behavioral_profile);
    assert_eq!(
        retained.camouflage_hints, original.camouflage_hints,
        "the new artifact's release window must not be attached to the retained old artifact"
    );
    assert_eq!(retained.user_facing_risk_assessment.level, RiskLevel::High);
    let retained_json = serde_json::to_value(&retained).unwrap();
    assert_eq!(
        retained_json["osv_risk_baseline"]["evidence_scope"],
        serde_json::json!({
            "versions": ["0.0.5"],
            "unresolved": false,
            "vulnerability_ids": ["OSV-new-release"]
        })
    );

    // Refreshing the artifact explicitly must still consume the real release
    // window. This proves the fixture exercises camouflage detection.
    let refreshed = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "scan",
            ".",
            "--refresh",
            "--deep",
            "--offline-registry-dir",
            "offline-registry",
            "--json",
        ],
    );
    assert!(
        refreshed.status.success(),
        "{}",
        String::from_utf8_lossy(&refreshed.stderr)
    );
    let current = export_osv_scan_card(workspace.path(), extension);
    verify_card_signature(&current, FIXTURE_REGISTRY_KEY).unwrap();
    assert_eq!(current.extension.version, "0.0.5");
    assert_ne!(current.provenance_summary, original.provenance_summary);
    assert!(
        !current.camouflage_hints.is_empty(),
        "an explicit artifact refresh must retain matching release-history evidence"
    );
}

#[test]
fn audited_scan_retains_attribution_across_repeats_and_authenticated_clearance() {
    use frankenengine_node::supply_chain::trust_card::{
        OsvRiskRefreshOutcome, RiskLevel, verify_card_signature,
    };
    use frankenengine_node::supply_chain::trust_card_registry_store::registry_snapshot_path;

    for package in ["react", "lodahs"] {
        let workspace = attributed_osv_scan_workspace(package, Some(0xaa));
        let extension = format!("npm:{package}");
        let (url, requests, server) = spawn_osv_static_response_server(
            1,
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-source-attribution-1"}]}"#,
        );
        let created = trust_scan_audit(workspace.path(), &url);
        server.join().unwrap();
        assert!(
            created.status.success(),
            "{}",
            String::from_utf8_lossy(&created.stderr)
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
        let report = parse_json_stdout(&created, "initial audited scan");
        assert_eq!(report["created_cards"], 1);
        assert_eq!(report["refreshed_cards"], 0);
        assert_eq!(report["items"][0]["vulnerability_count"], 1);
        let first = export_osv_scan_card(workspace.path(), &extension);
        verify_card_signature(&first, FIXTURE_REGISTRY_KEY).unwrap();
        // One package creates a signed independent baseline and then its
        // signed OSV overlay before the command persists the registry.
        assert_eq!(first.trust_card_version, 2);
        let baseline = first
            .osv_risk_baseline
            .clone()
            .expect("signed OSV attribution");
        assert_eq!(
            baseline.risk_assessment.level,
            if package == "lodahs" {
                RiskLevel::High
            } else {
                RiskLevel::Low
            }
        );
        if package == "lodahs" {
            assert!(baseline.risk_assessment.summary.contains("typosquat"));
            assert!(baseline.risk_assessment.summary.contains("lodash"));
        }
        assert_eq!(
            first.reputation_score_basis_points,
            baseline.reputation_score_basis_points.saturating_sub(90)
        );

        let (url, _, server) = spawn_osv_static_response_server(
            1,
            200,
            "OK",
            r#"{"vulns":[{"id":"OSV-source-attribution-1"}]}"#,
        );
        let repeated = trust_scan_audit(workspace.path(), &url);
        server.join().unwrap();
        assert!(
            repeated.status.success(),
            "{}",
            String::from_utf8_lossy(&repeated.stderr)
        );
        assert_eq!(
            parse_json_stdout(&repeated, "repeat audited scan")["refreshed_cards"],
            1
        );
        let retained = export_osv_scan_card(workspace.path(), &extension);
        assert_eq!(retained.osv_risk_baseline, first.osv_risk_baseline);
        assert_eq!(
            retained.reputation_score_basis_points,
            first.reputation_score_basis_points
        );
        assert_eq!(
            retained.previous_version_hash.as_deref(),
            Some(first.card_hash.as_str())
        );
        assert_eq!(retained.publisher, first.publisher);
        assert_eq!(retained.behavioral_profile, first.behavioral_profile);

        let (url, _, server) = spawn_osv_static_response_server(1, 200, "OK", r#"{"vulns":[]}"#);
        let untrusted_clean = trust_scan_audit(workspace.path(), &url);
        server.join().unwrap();
        assert!(untrusted_clean.status.success());
        let report = parse_json_stdout(&untrusted_clean, "unauthenticated masked cleanup");
        assert_eq!(report["refreshed_cards"], 0);
        assert_eq!(report["skipped_existing"], 1);
        assert_eq!(
            export_osv_scan_card(workspace.path(), &extension).card_hash,
            retained.card_hash
        );

        let now_secs = chrono::Utc::now().timestamp() as u64;
        let path = registry_snapshot_path(workspace.path());
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key = Some(BASE64_STANDARD.encode(FIXTURE_REGISTRY_KEY));
        let mut registry = TrustCardRegistry::load_authoritative_state_from_config(
            &path,
            &config.trust,
            now_secs,
            SnapshotSourceContext::TrustedFile,
        )
        .unwrap();
        // Inject completed authenticated evidence at the shared production
        // boundary; the loopback endpoint itself never gains clearance authority.
        let clean = match registry
            .refresh_osv_risk(&extension, &[], true, now_secs, "authenticated-test-query")
            .unwrap()
        {
            OsvRiskRefreshOutcome::Updated(card) => card,
            OsvRiskRefreshOutcome::ClearanceRefused => panic!("exact-version clearance"),
        };
        registry.persist_authoritative_state(&path).unwrap();
        let exported = export_osv_scan_card(workspace.path(), &extension);
        assert_eq!(exported.card_hash, clean.card_hash);
        assert_eq!(
            exported.user_facing_risk_assessment,
            baseline.risk_assessment
        );
        assert_eq!(
            exported.reputation_score_basis_points,
            baseline.reputation_score_basis_points
        );
        assert_eq!(exported.reputation_trend, baseline.reputation_trend);
        assert!(exported.osv_risk_baseline.is_none());
        verify_card_signature(&exported, FIXTURE_REGISTRY_KEY).unwrap();
    }
}

#[test]
fn incomplete_artifact_scan_cannot_clear_masked_osv_and_explicit_repair_retains_penalty() {
    use frankenengine_node::supply_chain::trust_card::{
        ReputationTrend, RiskLevel, verify_card_signature,
    };

    let workspace = attributed_osv_scan_workspace("lodahs", None);
    let extension = "npm:lodahs";
    let (url, _, server) = spawn_osv_static_response_server(
        1,
        200,
        "OK",
        r#"{"vulns":[{"id":"OSV-masked-overlay-1"}]}"#,
    );
    let created = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let vulnerable = export_osv_scan_card(workspace.path(), extension);
    assert_eq!(
        vulnerable.user_facing_risk_assessment.level,
        RiskLevel::High
    );
    let baseline = vulnerable.osv_risk_baseline.as_ref().unwrap();
    assert_eq!(baseline.risk_assessment.level, RiskLevel::High);
    assert!(vulnerable.reputation_score_basis_points < baseline.reputation_score_basis_points);

    let (url, _, server) = spawn_osv_static_response_server(1, 200, "OK", r#"{"vulns":[]}"#);
    let clean = trust_scan_audit(workspace.path(), &url);
    server.join().unwrap();
    assert!(clean.status.success());
    let report = parse_json_stdout(&clean, "incomplete artifact cannot discard source");
    assert_eq!(report["refreshed_cards"], 0);
    assert_eq!(report["skipped_existing"], 1);
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| { warning.as_str().unwrap().contains("active OSV evidence") })
    );
    assert_eq!(
        export_osv_scan_card(workspace.path(), extension).card_hash,
        vulnerable.card_hash
    );

    write_osv_scan_artifact(workspace.path(), "lodahs", "2.0.0", Some(0xbb));
    let (url, requests, server) = spawn_osv_static_response_server(1, 200, "OK", r#"{"vulns":[]}"#);
    let repaired = trust_scan_audit_with_options(workspace.path(), &url, &["--refresh"]);
    server.join().unwrap();
    assert!(
        repaired.status.success(),
        "{}",
        String::from_utf8_lossy(&repaired.stderr)
    );
    assert_eq!(
        parse_json_stdout(&repaired, "explicit artifact repair")["refreshed_cards"],
        1
    );
    let request: Value = serde_json::from_str(&requests.lock().unwrap()[0]).unwrap();
    assert_eq!(request["version"], "2.0.0");
    let card = export_osv_scan_card(workspace.path(), extension);
    assert_eq!(card.extension.version, "2.0.0");
    assert_eq!(card.user_facing_risk_assessment.level, RiskLevel::High);
    assert_eq!(
        card.reputation_score_basis_points,
        vulnerable.reputation_score_basis_points
    );
    assert_eq!(card.reputation_trend, ReputationTrend::Declining);
    assert!(
        card.osv_risk_baseline.is_none(),
        "old artifact cannot grant clearance authority"
    );
    assert_eq!(
        card.previous_version_hash.as_deref(),
        Some(vulnerable.card_hash.as_str())
    );
    assert_eq!(
        card.provenance_summary.artifact_hashes,
        vec![format!("sha256:{}", "b".repeat(64))]
    );
    verify_card_signature(&card, FIXTURE_REGISTRY_KEY).unwrap();
}

/// bd-reality-20260923-26n9r.15: `init` seeds baseline cards, so a later
/// `trust scan --audit` must apply its evidence to existing cards instead of
/// skipping them; a clean answer from a non-default OSV endpoint must not
/// lower the risk it raised.
#[test]
fn trust_scan_audit_refreshes_existing_cards_without_unauthenticated_lowering() {
    let workspace = scannable_trust_workspace();
    let baseline = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    assert!(
        baseline.status.success(),
        "baseline trust scan failed: {}",
        String::from_utf8_lossy(&baseline.stderr)
    );

    let (osv_url, requests, server) = spawn_osv_static_response_server(
        3,
        200,
        "OK",
        r#"{"vulns":[{"id":"GHSA-scan-refresh-0001"}]}"#,
    );
    let refreshed = trust_scan_audit(workspace.path(), &osv_url);
    server.join().expect("join OSV fixture server");
    assert!(
        refreshed.status.success(),
        "trust scan --audit failed: {}",
        String::from_utf8_lossy(&refreshed.stderr)
    );
    assert_eq!(requests.lock().expect("lock OSV requests").len(), 3);
    let report = parse_json_stdout(&refreshed, "trust scan --audit");
    assert_eq!(report["created_cards"], 0);
    assert_eq!(report["refreshed_cards"], 3);
    assert_eq!(report["skipped_existing"], 0);
    let items = report["items"].as_array().expect("scan items");
    assert_eq!(items.len(), 3);
    for item in items {
        assert_eq!(item["status"], "refreshed", "{item}");
        assert_eq!(item["risk_level"], "high", "{item}");
        assert_eq!(item["vulnerability_count"], 1, "{item}");
    }

    let export = |context: &str| {
        let exported = run_cli_in_workspace(
            workspace.path(),
            &["trust-card", "export", "npm:react", "--json"],
        );
        assert!(
            exported.status.success(),
            "trust-card export failed: {}",
            String::from_utf8_lossy(&exported.stderr)
        );
        parse_json_stdout(&exported, context)
    };
    let card = export("trust-card export after refresh");
    assert_eq!(card["trust_card_version"], 2);
    assert_eq!(card["extension"]["version"], "19.2.4");
    assert_eq!(card["user_facing_risk_assessment"]["level"], "high");
    assert!(
        card["user_facing_risk_assessment"]["summary"]
            .as_str()
            .expect("risk summary")
            .contains("GHSA-scan-refresh-0001"),
        "{card}"
    );
    assert_eq!(card["osv_risk_baseline"]["risk_assessment"]["level"], "low");
    assert_eq!(
        card["osv_risk_baseline"]["evidence_scope"],
        serde_json::json!({
            "versions": ["19.2.4"],
            "unresolved": false,
            "vulnerability_ids": ["GHSA-scan-refresh-0001"]
        })
    );
    assert_eq!(
        card["provenance_summary"]["artifact_hashes"][0],
        "sha512:01020304"
    );
    let history = card["audit_history"].as_array().expect("audit history");
    assert_eq!(history.len(), 2, "creation record is kept: {card}");
    assert_eq!(
        history[1]["detail"],
        "OSV vulnerability overlay applied with retained version scope and source baseline"
    );
    let card_before_clean = card;

    let (clean_url, clean_requests, clean_server) =
        spawn_osv_static_response_server(3, 200, "OK", "{}");
    let held = trust_scan_audit(workspace.path(), &clean_url);
    clean_server.join().expect("join clean OSV fixture server");
    assert!(
        held.status.success(),
        "clean trust scan --audit failed: {}",
        String::from_utf8_lossy(&held.stderr)
    );
    assert_eq!(clean_requests.lock().expect("lock OSV requests").len(), 3);
    let report = parse_json_stdout(&held, "clean trust scan --audit");
    assert_eq!(report["refreshed_cards"], 0);
    assert_eq!(report["skipped_existing"], 3);
    let warnings = report["warnings"].as_array().expect("scan warnings");
    assert!(
        warnings
            .iter()
            .filter_map(Value::as_str)
            .any(
                |warning| warning.starts_with("npm:react: existing card not refreshed:")
                    && warning.contains("active OSV evidence")
                    && warning.contains("authenticated")
            ),
        "{report}"
    );
    let card = export("trust-card export after refused lowering");
    assert_eq!(card["trust_card_version"], 2);
    assert_eq!(card["user_facing_risk_assessment"]["level"], "high");
    assert_eq!(
        card, card_before_clean,
        "refused clearance cannot change signed state"
    );
}

#[test]
fn trust_scan_uses_project_configured_registry_signing_key() {
    let workspace = scannable_trust_workspace();
    let mut custom_config = Config::for_profile(Profile::Balanced);
    custom_config.trust.registry_signing_key = Some(BASE64_STANDARD.encode([0xA5_u8; 32]));
    // bd-rjc2m: Config::resolve is fail-closed on security.authorized_api_keys
    // too; the generated TOML must carry both boundaries.
    custom_config.security.authorized_api_keys = ["test-api-key".to_string()].into_iter().collect();
    fs::write(
        workspace.path().join("franken_node.toml"),
        custom_config.to_toml().expect("serialize config"),
    )
    .expect("write config");

    let first = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    ensure_command_success(
        "trust scan with custom registry signing key",
        workspace.path(),
        &["trust", "scan", "."],
        &first,
    );
    let first_stdout = String::from_utf8_lossy(&first.stdout);
    assert!(first_stdout.contains("created=3"));

    let registry_path = workspace
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &custom_config.trust,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("custom-key trust registry should load");

    let default_config = Config::for_profile(Profile::Balanced);
    let default_key_load = TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &default_config.trust,
        2_000,
        SnapshotSourceContext::TrustedFile,
    );
    assert!(
        default_key_load.is_err(),
        "custom-key registry should reject default-key validation"
    );

    let second = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    ensure_command_success(
        "second trust scan with custom registry signing key",
        workspace.path(),
        &["trust", "scan", "."],
        &second,
    );
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(second_stdout.contains("created=0"));
    assert!(second_stdout.contains("skipped_existing=3"));
}

#[test]
fn trust_scan_fails_when_package_manifest_is_missing() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "scan", "."]);
    assert!(
        !output.status.success(),
        "trust scan should fail when package.json is absent"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("package.json not found at project path"));
}

#[test]
fn init_scan_populates_trust_registry() {
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(
        workspace.path().join("package.json"),
        r#"{
  "name": "init-scan-fixture",
  "version": "1.0.0",
  "dependencies": {
    "react": "^19.2.0"
  }
}
"#,
    )
    .expect("write package manifest");
    fs::write(
        workspace.path().join("package-lock.json"),
        r#"{
  "name": "init-scan-fixture",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "init-scan-fixture",
      "version": "1.0.0"
    },
    "node_modules/react": {
      "version": "19.2.4",
      "integrity": "sha512-AQIDBA=="
    }
  }
}
"#,
    )
    .expect("write package lockfile");

    let output = run_cli_in_workspace(workspace.path(), &["init", "--out-dir", ".", "--scan"]);
    assert!(
        output.status.success(),
        "init --scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let store = TrustCardRegistryStore::open(
        &workspace
            .path()
            .join(".franken-node/state/trust-card-registry.v1.json"),
    )
    .expect("open durable trust registry store");
    let (snapshot_raw, _high_water_raw) = store
        .load_state()
        .expect("load durable trust registry rows")
        .expect("init --scan must seed the registry snapshot row");
    assert!(snapshot_raw.contains("npm:react"));
    assert!(snapshot_raw.contains("19.2.4"));
}

#[cfg(unix)]
#[test]
fn full_init_to_run_pipeline_empty_registry_warns_on_untracked_dependency_json() {
    let started = Instant::now();
    let workspace = tempfile::tempdir().expect("tempdir");
    write_run_package_manifest(workspace.path(), &[("left-pad", "^1.3.0")]);
    write_engine_probe_script(workspace.path(), "index.js", "empty-registry");

    log_pipeline_step(
        1,
        "init_without_scan",
        "init bootstraps config and an empty trust registry",
    );
    let init_args = ["init", "--json", "--out-dir", "."];
    let init_output = run_cli_in_workspace_with_structured_logs(workspace.path(), &init_args);
    ensure_command_success(
        "init without scan",
        workspace.path(),
        &init_args,
        &init_output,
    );

    // Assert on structured log events from init
    let init_structured_logs = parse_structured_logs(&init_output.stderr);
    assert_structured_log_event_exists(&init_structured_logs, "INIT-001", "init command started");
    assert_structured_log_event_exists(&init_structured_logs, "INIT-003", "init completed");

    let init_payload = parse_json_stdout(&init_output, "init --json full pipeline empty registry");
    assert2::assert!(init_payload["command"] == "init");
    assert2::assert!(init_payload["trust_scan"].is_null());
    assert2::assert!(
        workspace
            .path()
            .join(".franken-node/state/trust-card-registry.v1.db")
            .is_file()
    );

    log_pipeline_step(
        2,
        "run_with_empty_registry",
        "run succeeds and surfaces an untracked dependency warning in JSON",
    );
    let engine_bin = resolve_binary_path();
    let engine_bin_arg = engine_bin.display().to_string();
    let run_args = [
        "run",
        "--policy",
        "balanced",
        "--runtime",
        "franken-engine",
        "--engine-bin",
        engine_bin_arg.as_str(),
        "--json",
        "index.js",
    ];
    // bd-etgyw: profile-governed runs must not launch ambient node (charter:
    // compatibility is a wedge, never a wrapped runtime), so the pipeline
    // exercises the embedded franken-engine dispatch instead.
    let run_output = run_cli_in_workspace_with_structured_logs(workspace.path(), &run_args);
    ensure_command_success(
        "run with empty registry",
        workspace.path(),
        &run_args,
        &run_output,
    );

    // Assert on structured log events from run
    let run_structured_logs = parse_structured_logs(&run_output.stderr);
    assert_structured_log_event_exists(&run_structured_logs, "RUN-001", "run preflight passed");
    assert_structured_log_event_exists(&run_structured_logs, "RUN-003", "run dispatch completed");
    assert_structured_log_event_exists(&run_structured_logs, "RUN-004", "run receipt written");

    let preflight_payload =
        parse_first_json_stderr(&run_output, "run --json preflight empty registry pipeline");
    let run_payload = parse_json_stdout(&run_output, "run --json completion empty registry");
    let results = run_payload["preflight"]["verdict"]["results"]
        .as_array()
        .expect("results array");
    let warnings = run_payload["preflight"]["verdict"]["warnings"]
        .as_array()
        .expect("warnings array");
    assert2::assert!(preflight_payload["verdict"]["status"] == "passed");
    let mut receipt_path = PathBuf::from(
        run_payload["receipt_path"]
            .as_str()
            .expect("receipt path string"),
    );
    // Governed runs report the receipt relative to the guest working
    // directory; the test process asserts from outside that sandbox.
    if !receipt_path.is_absolute() {
        receipt_path = workspace.path().join(receipt_path);
    }
    let runtime_probe =
        parse_captured_runtime_probe(&run_payload, "empty registry captured output");
    assert2::assert!(runtime_probe["marker"] == "empty-registry");
    assert2::assert!(runtime_probe["runtime"] == "franken-engine");
    assert2::assert!(warnings.len() == 1);
    assert2::assert!(results.len() == 1);
    assert2::assert!(results[0]["status"] == "untracked");
    assert2::assert!(results[0]["extension_id"] == "npm:left-pad");
    assert2::assert!(receipt_path.is_file());

    let receipt_payload = read_json_file(&receipt_path, "run receipt");
    assert2::assert!(receipt_payload["receipt_id"] == run_payload["receipt"]["receipt_id"]);
    assert2::assert!(receipt_payload["preflight_verdict"]["status"] == "passed");
    assert2::assert!(started.elapsed() < Duration::from_secs(30));
}

#[cfg(unix)]
#[test]
fn full_init_to_run_pipeline_with_trust_data_reports_trusted_extensions_json() {
    let started = Instant::now();
    let workspace = tempfile::tempdir().expect("tempdir");
    write_pipeline_package_manifest(
        workspace.path(),
        &[("react", "^19.2.0")],
        &[("typescript", "^5.8.3")],
        &[("@types/node", "^24.9.2")],
    );
    write_pipeline_lockfile(workspace.path());
    write_engine_probe_script(workspace.path(), "index.js", "trusted-registry");

    log_pipeline_step(
        1,
        "init_with_scan",
        "init bootstraps state and populates trust cards",
    );
    let init_args = ["init", "--json", "--out-dir", ".", "--scan"];
    let init_output = run_cli_in_workspace(workspace.path(), &init_args);
    ensure_command_success("init with scan", workspace.path(), &init_args, &init_output);

    let init_payload = parse_json_stdout(&init_output, "init --json full pipeline trust data");
    let trust_scan = init_payload["trust_scan"]
        .as_object()
        .expect("trust_scan object");
    let scan_items = trust_scan["items"].as_array().expect("trust scan items");
    assert2::assert!(init_payload["command"] == "init");
    assert2::assert!(trust_scan["created_cards"] == 3);
    assert2::assert!(scan_items.len() == 3);

    log_pipeline_step(
        2,
        "run_with_scanned_registry",
        "run succeeds and reports trusted per-extension JSON results",
    );
    let engine_bin = resolve_binary_path();
    let engine_bin_arg = engine_bin.display().to_string();
    let run_args = [
        "run",
        "--policy",
        "balanced",
        "--runtime",
        "franken-engine",
        "--engine-bin",
        engine_bin_arg.as_str(),
        "--json",
        "index.js",
    ];
    // bd-etgyw: embedded franken-engine dispatch — see the empty-registry
    // pipeline test for the ambient-node rationale.
    let run_output = run_cli_in_workspace_with_structured_logs(workspace.path(), &run_args);
    ensure_command_success(
        "run with populated trust registry",
        workspace.path(),
        &run_args,
        &run_output,
    );

    let preflight_payload = parse_first_json_stderr(
        &run_output,
        "run --json preflight populated registry pipeline",
    );
    let run_payload = parse_json_stdout(&run_output, "run --json completion populated registry");
    let results = run_payload["preflight"]["verdict"]["results"]
        .as_array()
        .expect("results array");
    let mut receipt_path = PathBuf::from(
        run_payload["receipt_path"]
            .as_str()
            .expect("receipt path string"),
    );
    // Governed runs report the receipt relative to the guest working
    // directory; the test process asserts from outside that sandbox.
    if !receipt_path.is_absolute() {
        receipt_path = workspace.path().join(receipt_path);
    }

    assert2::assert!(preflight_payload["verdict"]["status"] == "passed");
    assert2::assert!(run_payload["success"].as_bool() == Some(true));
    // `init --scan` never records a revocation frontier, so balanced admits
    // the trusted dependencies with exactly one warning naming the fix
    // (strict would refuse); nothing else may warn.
    let warnings = run_payload["preflight"]["verdict"]["warnings"]
        .as_array()
        .expect("warnings array");
    assert2::assert!(warnings.len() == 1);
    assert2::assert!(warnings[0].as_str().is_some_and(|warning| {
        warning.contains("no revocation frontier has been recorded")
            && warning.contains("trust sync --force")
    }));
    let runtime_probe =
        parse_captured_runtime_probe(&run_payload, "trusted registry captured output");
    assert2::assert!(runtime_probe["marker"] == "trusted-registry");
    assert2::assert!(runtime_probe["runtime"] == "franken-engine");
    // Run trust preflight gates dependencies + optionalDependencies +
    // peerDependencies only; devDependencies are scan-only (they never reach
    // the production runtime), so typescript appears in the registry but not
    // in these results.
    assert2::assert!(results.len() == 2);
    assert2::assert!(results.iter().all(|result| result["status"] == "trusted"));
    assert2::assert!(
        results
            .iter()
            .any(|result| result["extension_id"] == "npm:react")
    );
    assert2::assert!(
        results
            .iter()
            .any(|result| result["extension_id"] == "npm:@types/node")
    );
    // The signed run receipt the report points at must exist and describe
    // this run (same checks as the empty-registry pipeline test).
    assert2::assert!(receipt_path.is_file());
    let receipt_payload = read_json_file(&receipt_path, "run receipt");
    assert2::assert!(receipt_payload["receipt_id"] == run_payload["receipt"]["receipt_id"]);
    assert2::assert!(receipt_payload["preflight_verdict"]["status"] == "passed");
    assert2::assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn full_init_to_run_pipeline_revoked_extension_blocks_in_strict_json() {
    let started = Instant::now();
    let workspace = tempfile::tempdir().expect("tempdir");
    write_run_package_manifest(workspace.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);

    log_pipeline_step(
        1,
        "init_with_scan",
        "init bootstraps state and seeds the dependency trust card",
    );
    let init_args = ["init", "--json", "--out-dir", ".", "--scan"];
    let init_output = run_cli_in_workspace(workspace.path(), &init_args);
    ensure_command_success(
        "init with scan before revoke",
        workspace.path(),
        &init_args,
        &init_output,
    );
    let init_payload = parse_json_stdout(&init_output, "init --json revoke pipeline");
    assert2::assert!(init_payload["trust_scan"]["created_cards"] == 1);

    log_pipeline_step(
        2,
        "revoke_dependency",
        "trust revoke marks the scanned dependency as revoked",
    );
    let revoke_args = ["trust", "revoke", "npm:@beta/telemetry-bridge"];
    let revoke_output = run_cli_in_workspace(workspace.path(), &revoke_args);
    ensure_command_success(
        "trust revoke after init scan",
        workspace.path(),
        &revoke_args,
        &revoke_output,
    );
    let revoke_stdout = String::from_utf8_lossy(&revoke_output.stdout);
    assert2::assert!(revoke_stdout.contains("revocation: revoked"));

    log_pipeline_step(
        3,
        "strict_run_blocked",
        "run --policy strict blocks and emits a revoked violation JSON payload",
    );
    let run_args = ["run", "--policy", "strict", "--json", "."];
    let run_output = run_cli_in_workspace(workspace.path(), &run_args);
    if run_output.status.success() {
        panic_with_command_diagnostics(
            "strict run should have been blocked",
            workspace.path(),
            &run_args,
            &run_output,
        );
    }

    let run_payload = parse_json_stdout(&run_output, "run --json strict blocked pipeline");
    let violations = run_payload["verdict"]["violations"]
        .as_array()
        .expect("violations array");
    let results = run_payload["verdict"]["results"]
        .as_array()
        .expect("results array");

    assert2::assert!(run_payload["verdict"]["status"] == "blocked");
    assert2::assert!(run_payload["receipt"]["decision"] == "denied");
    assert2::assert!(
        violations
            .iter()
            .any(|violation| violation["kind"] == "revoked")
    );
    assert2::assert!(results.iter().any(|result| result["status"] == "revoked"));
    assert2::assert!(
        results
            .iter()
            .any(|result| result["extension_id"] == "npm:@beta/telemetry-bridge")
    );
    assert2::assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn trust_card_export_requires_json_flag() {
    let output = run_cli_in_workspace(
        repo_root().as_path(),
        &["trust-card", "export", "npm:@acme/auth-guard"],
    );
    assert!(
        !output.status.success(),
        "trust-card export without --json should fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("`trust-card export` requires `--json`"));
}

#[test]
fn trust_card_cli_outputs_match_goldens() {
    let missing_json_flag = run_cli_in_workspace(
        repo_root().as_path(),
        &["trust-card", "export", "npm:@acme/auth-guard"],
    );
    assert!(
        !missing_json_flag.status.success(),
        "trust-card export without --json should fail"
    );
    assert_trust_card_cli_golden(
        "error_requires_json.txt.snap",
        &String::from_utf8_lossy(&missing_json_flag.stderr),
    );

    let workspace = seeded_fixture_trust_workspace();

    let export = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        export.status.success(),
        "trust-card export failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    let export_payload = parse_json_stdout(&export, "trust-card export golden");
    assert_trust_card_cli_json_golden("export_acme.json.snap", &export_payload);

    let list = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "list", "--publisher", "pub-acme"],
    );
    assert!(
        list.status.success(),
        "trust-card list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert_trust_card_cli_golden(
        "list_pub_acme.txt.snap",
        &String::from_utf8_lossy(&list.stdout),
    );

    let compare = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust-card",
            "compare",
            "npm:@acme/auth-guard",
            "npm:@beta/telemetry-bridge",
        ],
    );
    assert!(
        compare.status.success(),
        "trust-card compare failed: {}",
        String::from_utf8_lossy(&compare.stderr)
    );
    assert_trust_card_cli_golden(
        "compare_acme_beta.txt.snap",
        &String::from_utf8_lossy(&compare.stdout),
    );

    let diff = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "diff", "npm:@beta/telemetry-bridge", "1", "2"],
    );
    assert!(
        diff.status.success(),
        "trust-card diff failed: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    assert_trust_card_cli_golden(
        "diff_beta_v1_v2.txt.snap",
        &String::from_utf8_lossy(&diff.stdout),
    );
}

#[test]
fn trust_card_export_emits_known_card_json() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        output.status.success(),
        "trust-card export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload = parse_json_stdout(&output, "trust-card export");
    assert_eq!(payload["extension"]["extension_id"], "npm:@acme/auth-guard");
    assert_eq!(payload["extension"]["version"], "1.4.2");
    assert_eq!(payload["publisher"]["display_name"], "Acme Security");
    assert_eq!(payload["user_facing_risk_assessment"]["level"], "low");
}

#[test]
fn trust_and_trust_card_json_envelopes_are_explicitly_versioned_and_preserve_signed_cards() {
    let workspace = seeded_fixture_trust_workspace();

    let trust_list = run_cli_in_workspace(workspace.path(), &["trust", "list", "--json"]);
    assert!(
        trust_list.status.success(),
        "trust list --json failed: {}",
        String::from_utf8_lossy(&trust_list.stderr)
    );
    let trust_list_json = parse_json_stdout(&trust_list, "trust list --json");
    assert_eq!(
        trust_list_json["schema_version"],
        "franken-node/trust-list-cli/v1"
    );
    assert_eq!(trust_list_json["command"], "trust.list");
    let cards = trust_list_json["cards"]
        .as_array()
        .expect("trust list cards array");
    assert_eq!(trust_list_json["count"], cards.len());
    assert!(!cards.is_empty());

    let empty_filtered = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust",
            "list",
            "--risk",
            "low",
            "--revoked",
            "true",
            "--json",
        ],
    );
    assert!(empty_filtered.status.success());
    let empty_filtered_json =
        parse_json_stdout(&empty_filtered, "trust list empty filtered --json");
    assert_eq!(
        empty_filtered_json["schema_version"],
        "franken-node/trust-list-cli/v1"
    );
    assert_eq!(empty_filtered_json["count"], 0);
    assert_eq!(empty_filtered_json["cards"], serde_json::json!([]));

    let tc_list = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "list", "--publisher", "pub-acme", "--json"],
    );
    assert!(tc_list.status.success());
    let tc_list_json = parse_json_stdout(&tc_list, "trust-card list --json");
    assert_eq!(
        tc_list_json["schema_version"],
        "franken-node/trust-card-list-cli/v1"
    );
    assert_eq!(tc_list_json["command"], "trust-card.list");
    assert_eq!(tc_list_json["ok"], true);
    let listed_acme = &tc_list_json["data"][0];

    let exported = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
    );
    assert!(exported.status.success());
    let exported_json = parse_json_stdout(&exported, "trust-card export --json");
    assert_eq!(exported_json["schema_version"], "1.0.0");
    assert_eq!(
        listed_acme, &exported_json,
        "trust-card list envelope must preserve the exact signed TrustCard object without mutation"
    );

    let tc_compare = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust-card",
            "compare",
            "npm:@acme/auth-guard",
            "npm:@beta/telemetry-bridge",
            "--json",
        ],
    );
    assert!(tc_compare.status.success());
    let tc_compare_json = parse_json_stdout(&tc_compare, "trust-card compare --json");
    assert_eq!(
        tc_compare_json["schema_version"],
        "franken-node/trust-card-compare-cli/v1"
    );
    assert_eq!(tc_compare_json["command"], "trust-card.compare");
    assert_eq!(tc_compare_json["ok"], true);

    let tc_diff = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust-card",
            "diff",
            "npm:@beta/telemetry-bridge",
            "1",
            "2",
            "--json",
        ],
    );
    assert!(tc_diff.status.success());
    let tc_diff_json = parse_json_stdout(&tc_diff, "trust-card diff --json");
    assert_eq!(
        tc_diff_json["schema_version"],
        "franken-node/trust-card-diff-cli/v1"
    );
    assert_eq!(tc_diff_json["command"], "trust-card.diff");
    assert_eq!(tc_diff_json["ok"], true);
}

#[test]
fn executable_cli_json_schema_transitions_e2e_passes_against_fresh_binary() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("../../scripts/verify_cli_json_schema_transitions_e2e.py");
    assert!(
        script.is_file(),
        "expected executable E2E script at {}",
        script.display()
    );
    let out_dir = tempfile::tempdir().expect("tempdir for E2E JSONL audit");
    let jsonl_path = out_dir.path().join("cli_json_schema_transitions_e2e.jsonl");

    let run = std::process::Command::new("python3")
        .arg(&script)
        .args([
            "--bin",
            env!("CARGO_BIN_EXE_franken-node"),
            "--feature-set",
            "test-support",
            "--jsonl-out",
        ])
        .arg(&jsonl_path)
        .arg("--json")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("invoke verify_cli_json_schema_transitions_e2e.py");

    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "verify_cli_json_schema_transitions_e2e.py failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        run.status
    );
    let summary: serde_json::Value =
        serde_json::from_str(&stdout).expect("E2E verifier must emit valid JSON summary");
    assert_eq!(summary["verdict"], "PASS", "{summary:#}");
    assert_eq!(summary["passed"], summary["total"], "{summary:#}");
    assert!(
        summary["jsonl_record_count"].as_u64().unwrap_or(0) >= 20,
        "expected >=20 redacted JSONL audit records: {summary:#}"
    );

    let jsonl = fs::read_to_string(&jsonl_path).expect("read emitted JSONL audit");
    let rows: Vec<serde_json::Value> = jsonl
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSONL row"))
        .collect();
    assert_eq!(
        rows.len() as u64,
        summary["jsonl_record_count"].as_u64().unwrap_or(0)
    );
    for row in &rows {
        for key in [
            "command",
            "feature_set",
            "schema",
            "exit",
            "digest",
            "reader",
            "result",
        ] {
            assert!(row.get(key).is_some(), "missing JSONL key `{key}`: {row:#}");
        }
        assert_eq!(row["result"], "pass", "non-pass JSONL row: {row:#}");
    }
}

#[test]
fn trust_card_list_filters_by_publisher() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "list", "--publisher", "pub-acme"],
    );
    assert!(
        output.status.success(),
        "trust-card list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("extension | publisher | cert | reputation | status"));
    assert!(stdout.contains("npm:@acme/auth-guard | pub-acme | Gold | 920bp (Improving) | active"));
    assert!(!stdout.contains("npm:@beta/telemetry-bridge"));
}

#[test]
fn trust_card_list_rejects_zero_page() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust-card", "list", "--page", "0"]);
    assert!(
        !output.status.success(),
        "trust-card list with page 0 should fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid pagination: page=0, per_page=20"));

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "list", "--page", "0", "--json"],
    );
    assert!(
        !json_output.status.success(),
        "trust-card list --json should fail for page 0"
    );
    let payload = parse_json_stdout(&json_output, "trust-card list --json page 0");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.list");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid pagination: page=0, per_page=20"),
        "page-0 --json must name the pagination failure: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: invalid pagination"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}

#[test]
fn trust_card_show_json_fails_closed_when_extension_id_missing() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = run_cli_in_workspace(workspace.path(), &["trust-card", "show", "--json"]);
    assert!(
        !output.status.success(),
        "trust-card show --json should fail when the extension id is omitted"
    );
    let payload = parse_json_stdout(&output, "trust-card show --json missing extension id");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.show");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("extension id"),
        "missing extension id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `trust-card show` requires an extension id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_show_json_fails_closed_when_card_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "show", "npm:@missing/package", "--json"],
    );
    assert!(
        !output.status.success(),
        "trust-card show --json should fail for a missing card"
    );
    let payload = parse_json_stdout(&output, "trust-card show --json missing card");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.show");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("trust card not found: npm:@missing/package"),
        "missing-card --json must name the extension: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: trust card not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_export_json_fails_closed_when_extension_id_missing() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = run_cli_in_workspace(workspace.path(), &["trust-card", "export", "--json"]);
    assert!(
        !output.status.success(),
        "trust-card export --json should fail when the extension id is omitted"
    );
    let payload = parse_json_stdout(&output, "trust-card export --json missing extension id");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.export");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("extension id"),
        "missing extension id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `trust-card export` requires an extension id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_export_json_fails_closed_when_card_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "export", "npm:@missing/package", "--json"],
    );
    assert!(
        !output.status.success(),
        "trust-card export --json should fail for a missing card"
    );
    let payload = parse_json_stdout(&output, "trust-card export --json missing card");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.export");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("trust card not found: npm:@missing/package"),
        "missing-card --json must name the extension: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: trust card not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_compare_json_fails_closed_when_extension_ids_missing() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = run_cli_in_workspace(workspace.path(), &["trust-card", "compare", "--json"]);
    assert!(
        !output.status.success(),
        "trust-card compare --json should fail when extension ids are omitted"
    );
    let payload = parse_json_stdout(&output, "trust-card compare --json missing extension ids");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.compare");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("left and right extension ids"),
        "missing ids --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr
                .contains("Error: `trust-card compare` requires left and right extension ids"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_compare_json_fails_closed_when_card_missing() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust-card",
            "compare",
            "npm:@acme/auth-guard",
            "npm:@missing/package",
            "--json",
        ],
    );
    assert!(
        !output.status.success(),
        "trust-card compare --json should fail when the right card is missing"
    );
    let payload = parse_json_stdout(&output, "trust-card compare --json missing card");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.compare");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("trust card not found for extension `npm:@missing/package`"),
        "missing-card --json must name the extension: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: trust card not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_compare_reports_expected_differences() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "trust-card",
            "compare",
            "npm:@acme/auth-guard",
            "npm:@beta/telemetry-bridge",
        ],
    );
    assert!(
        output.status.success(),
        "trust-card compare failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("compare npm:@acme/auth-guard vs npm:@beta/telemetry-bridge:"));
    assert!(stdout.contains("- certification_level: gold -> bronze"));
    assert!(stdout.contains("- extension_version: 1.4.2 -> 0.9.1"));
    assert!(stdout.contains("- active_quarantine: false -> true"));
}

#[test]
fn trust_card_diff_json_fails_closed_when_args_missing() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = run_cli_in_workspace(workspace.path(), &["trust-card", "diff", "--json"]);
    assert!(
        !output.status.success(),
        "trust-card diff --json should fail when args are omitted"
    );
    let payload = parse_json_stdout(&output, "trust-card diff --json missing args");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.diff");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("extension id") && error.contains("left/right versions"),
        "missing args --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains(
                "Error: `trust-card diff` requires an extension id and left/right versions"
            ),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn trust_card_diff_reports_version_history_changes() {
    let workspace = seeded_fixture_trust_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "diff", "npm:@beta/telemetry-bridge", "1", "2"],
    );
    assert!(
        output.status.success(),
        "trust-card diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("compare npm:@beta/telemetry-bridge@1 vs npm:@beta/telemetry-bridge@2:")
    );
    assert!(stdout.contains("- certification_level: silver -> bronze"));
    assert!(stdout.contains("- reputation_score_basis_points: 680 -> 410"));
    assert!(stdout.contains("- revocation_status: active -> revoked"));
}

#[test]
fn trust_commands_fail_closed_without_authoritative_registry_state() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(workspace.path(), &["trust", "card", "npm:@acme/auth-guard"]);
    assert!(
        !output.status.success(),
        "trust card should fail when authoritative registry state is missing"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("authoritative trust-card registry not initialized"));

    let json_output = run_cli_in_workspace(
        workspace.path(),
        &["trust-card", "show", "npm:@acme/auth-guard", "--json"],
    );
    assert!(
        !json_output.status.success(),
        "trust-card show --json should fail when authoritative registry state is missing"
    );
    let payload = parse_json_stdout(&json_output, "trust-card show --json missing registry");
    assert_eq!(
        payload["schema_version"],
        "franken-node/trust-card-error-cli/v1"
    );
    assert_eq!(payload["command"], "trust-card.show");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("authoritative trust-card registry not initialized"),
        "missing-registry --json must name the registry failure: {payload}"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        !json_stderr.contains("Error: authoritative trust-card registry not initialized"),
        "--json must not append a second human Error line after the JSON report: {json_stderr}"
    );
}
