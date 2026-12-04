//! Exercise the product worker, signed receipt, incident bundle and native
//! re-execution together. No Node substitute or caller-built execution capture.

use super::write_authenticated_native_candidate;
use super::{capture_native_run_bundle_with, execute_native_replay_with, resolve_binary_path};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const INSTRUCTION_BUDGET: u64 = 10_000;
const MEMORY_INSTRUCTION_BUDGET: u64 = 20_000_000;
const CONSOLE_BYTE_LIMIT: usize = 8 * 1024 * 1024;
const EFFECT_PREFIX: &str = "const fs = require('fs'); console.log(fs.readFileSync('input.txt', 'utf8')); console.warn('captured-warning'); ";
// `balanced` grants `fs_read` and denies `fs_write` at runtime without raising
// the module-wide lowering IFC ceiling to Secret before `EFFECT_PREFIX` runs.
const DENIAL: &str = "fs.writeFileSync('denied-output.txt', 'blocked');";
const EXHAUSTION: &str = "while (true) {}";

struct Project {
    workspace: tempfile::TempDir,
    // Keep the product's independently authenticated evidence authority outside
    // guest filesystem authority, without changing process-wide environment.
    state: tempfile::TempDir,
}

impl Project {
    fn new(source: &str) -> Self {
        let project = Self {
            workspace: tempfile::tempdir().expect("guest project"),
            state: tempfile::tempdir().expect("private product evidence state"),
        };
        let initialized =
            project.invoke(&["init", "--profile", "balanced", "--out-dir", ".", "--json"]);
        assert!(
            initialized.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        fs::write(project.root().join("app.js"), source).unwrap();
        fs::write(project.root().join("input.txt"), "captured-input").unwrap();
        project
    }

    fn root(&self) -> &Path {
        self.workspace.path()
    }

    fn set_console_entries(&self, entries: usize) {
        let path = self.root().join("franken_node.toml");
        let mut config: frankenengine_node::config::Config =
            toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        config.runtime.max_console_entries = Some(entries);
        fs::write(path, config.to_toml().unwrap()).unwrap();
    }

    fn set_memory_limits(&self, heap_objects: u32, bytes: u64) {
        let path = self.root().join("franken_node.toml");
        let mut config: frankenengine_node::config::Config =
            toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        config.runtime.max_heap_objects = Some(heap_objects);
        config.runtime.max_total_memory_bytes = Some(bytes);
        fs::write(path, config.to_toml().unwrap()).unwrap();
    }

    fn invoke(&self, arguments: &[&str]) -> Output {
        self.invoke_with_budget(arguments, INSTRUCTION_BUDGET)
    }

    fn invoke_with_budget(&self, arguments: &[&str], budget: u64) -> Output {
        let binary = resolve_binary_path()
            .canonicalize()
            .expect("built product executable");
        let mut command = Command::new(binary);
        // Exclude ambient runtime/profile overrides, loader hooks and authority
        // rendezvous hints. Preserve Cargo's dynamic-library search path only.
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.state.path())
            .env("XDG_STATE_HOME", self.state.path())
            .env("TMPDIR", std::env::temp_dir())
            .env("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS", budget.to_string())
            .env("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", "false")
            .env("FRANKEN_ENGINE_TIMEOUT_SECS", "30")
            .current_dir(self.root())
            .args(arguments);
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            command.env("LD_LIBRARY_PATH", path);
        }
        command.output().expect("invoke the real native product")
    }

    fn failed_run(&self, capture: bool) -> Value {
        self.failed_run_with_budget(capture, INSTRUCTION_BUDGET)
    }

    fn failed_run_with_budget(&self, capture: bool, budget: u64) -> Value {
        let mut arguments = vec!["run", "app.js", "--runtime", "franken-engine", "--json"];
        if capture {
            arguments.push("--capture-replay");
        }
        let output = self.invoke_with_budget(&arguments, budget);
        assert_eq!(
            output.status.code(),
            Some(1),
            "the original run must remain failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let run: Value = serde_json::from_slice(&output.stdout).expect("failed-run JSON");
        assert_eq!(run["success"], false, "{run}");
        assert_eq!(run["dispatch"]["exit_code"], 1);
        assert_eq!(run["receipt"]["exit_code"], 1);
        assert_eq!(run["dispatch"]["used_fallback_runtime"], false);
        assert!(run["dispatch"]["engine_decision"].is_null());
        assert!(run["receipt"]["execution_failure"].is_string());
        run
    }

    fn bundle(&self, run: &Value) -> (String, Value) {
        let receipt_id = run["receipt"]["receipt_id"]
            .as_str()
            .expect("failed receipt id");
        let (name, bundle) =
            capture_native_run_bundle_with(self.root(), receipt_id, |args| self.invoke(args));
        assert_eq!(
            bundle["initial_state_snapshot"]["native_replay"], run["dispatch"]["native_replay"],
            "the bundle must retain the exact worker capture"
        );
        assert_eq!(
            bundle["initial_state_snapshot"]["execution_failure"],
            run["receipt"]["execution_failure"]
        );
        (name, bundle)
    }

    fn authenticate_engine_failure_bundle(&self, name: &str) {
        // Anchor both authorities in the key created by init, outside the bundle.
        // The independent SDK authenticates actual product output before replay.
        let mut public_key = [0_u8; 32];
        hex::decode_to_slice(
            fs::read_to_string(self.root().join(".franken-node/keys/receipt-signing.pub"))
                .unwrap()
                .trim(),
            &mut public_key,
        )
        .unwrap();
        let trusted = ed25519_dalek::VerifyingKey::from_bytes(&public_key).unwrap();
        let verified =
            frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle_with_run_key(
                &fs::read(self.root().join(name)).unwrap(),
                &trusted,
                &trusted,
            )
            .expect("authenticate the exported bundle and original failed run independently");
        assert_eq!(
            verified
                .bundle
                .native_capture
                .unwrap()
                .captured_terminal_state,
            frankenengine_verifier_sdk::incident_bundle::CapturedNativeTerminalState::EngineFailure
        );
    }

    fn move_originals(&self) {
        for name in ["app.js", "input.txt"] {
            fs::rename(
                self.root().join(name),
                self.root().join(format!("saved-{name}")),
            )
            .expect("preserve original inputs away from their execution paths");
        }
    }

    fn replay(&self, bundle: &str) -> Output {
        execute_native_replay_with(bundle, |args| self.invoke(args))
    }

    fn prepare_offline_counterfactual(&self) {
        self.retire_runtime_authority_for_counterfactual();
        self.move_originals();
    }

    fn retire_runtime_authority_for_counterfactual(&self) {
        // Obtain the authority from the independently retained operator key,
        // never from the bundle's asserted identity. Keep only its public key
        // at the path the subsequent verifier is explicitly given.
        let seed: [u8; 32] = fs::read(
            self.state
                .path()
                .join("franken-node/runtime-evidence/keys/product-root.key"),
        )
        .expect("original product authority")
        .try_into()
        .expect("Ed25519 seed length");
        let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        fs::write(
            self.root().join("counterfactual-runtime.pub"),
            hex::encode(public.as_bytes()),
        )
        .unwrap();
        fs::rename(
            self.state.path().join("franken-node"),
            self.state.path().join("saved-franken-node"),
        )
        .expect("preserve original supervisor state outside its lookup path");
    }

    fn counterfactual(&self, bundle: &str, denied: &str) -> Output {
        self.invoke(&[
            "incident",
            "counterfactual",
            "--bundle",
            bundle,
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
            "--json",
        ])
    }
}

fn captured_payload(run: &Value) -> Value {
    let capture = &run["dispatch"]["native_replay"];
    assert!(
        capture.is_object(),
        "finalized stop lost its capture: {run}"
    );
    assert_eq!(
        run["receipt"]["native_replay_payload_sha256"],
        capture["payload_sha256"]
    );
    let payload: Value = serde_json::from_str(capture["payload_json"].as_str().unwrap()).unwrap();
    assert!(payload["module_sources"].is_object(), "{payload}");
    payload
}

fn assert_engine_prefix(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "native failure replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let replay: Value = serde_json::from_slice(&output.stdout).expect("native replay JSON");
    assert_eq!(replay["replay_kind"], "native_reexecution");
    assert_eq!(replay["replay_result"]["matched"], true, "{replay}");
    let execution = &replay["execution_result"];
    assert_eq!(execution["verification_scope"], "engine_failure_prefix");
    assert_eq!(execution["captured_terminal_state"], "engine_failure");
    assert_eq!(execution["replay_terminal_state"], "engine_failure");
    for field in [
        "matched",
        "terminal_state_match",
        "console_match",
        "host_effects_match",
        "ir3_hash_match",
        "instruction_count_match",
        "nondeterminism_trace_match",
    ] {
        assert_eq!(execution[field], true, "{field}: {replay}");
    }
    assert_eq!(execution["module_load_disabled"], false);
    assert_eq!(execution["captured_trace_id"], execution["replay_trace_id"]);
    for unavailable in [
        "ir4_witness_match",
        "execution_value_match",
        "lane_match",
        "exit_code_match",
        "exception_value_match",
        "decisions_match",
    ] {
        assert!(
            execution.get(unavailable).is_some_and(Value::is_null),
            "{unavailable}: {replay}"
        );
    }
    replay
}

fn exercise_stop(stop: &str, expected_reason: Value) {
    exercise_stop_with_console_limit(stop, expected_reason, None);
}

fn exercise_stop_with_console_limit(
    stop: &str,
    expected_reason: Value,
    console_entries: Option<usize>,
) {
    let project = Project::new(&format!("{EFFECT_PREFIX}{stop}"));
    if let Some(entries) = console_entries {
        project.set_console_entries(entries);
    }
    let run = project.failed_run(true);
    assert_eq!(
        run["dispatch"]["captured_output"]["stdout"],
        "captured-input\n"
    );
    assert_eq!(
        run["dispatch"]["captured_output"]["stderr"],
        "captured-warning\n"
    );
    let ledger = &run["dispatch"]["host_effect_ledger"];
    assert_eq!(ledger["effect_count"], 1);
    assert_eq!(ledger["allowed_count"], 1);
    assert_eq!(
        ledger["denied_count"], 0,
        "an interpreter stop is not an invented host effect"
    );
    let payload = captured_payload(&run);
    assert_eq!(payload["expected"]["terminal_state"], "engine_failure");
    assert_eq!(payload["expected"]["reason"], expected_reason);
    assert_eq!(payload["expected"]["trace_id"], ledger["trace_id"]);
    assert_eq!(
        payload["host_effect_transcript"].as_array().unwrap().len(),
        1
    );
    assert!(payload["expected"].get("ir4_witness").is_none());
    let (name, _) = project.bundle(&run);
    project.authenticate_engine_failure_bundle(&name);
    project.move_originals();
    assert_engine_prefix(&project.replay(&name));
    assert!(!project.root().join("app.js").exists());
    assert!(!project.root().join("input.txt").exists());

    // A subsequent replay must still use the same capture, not replacement
    // source or new host bytes that happen to occupy the original paths.
    fs::write(
        project.root().join("app.js"),
        "throw 'LIVE_SOURCE_MUST_NOT_RUN';",
    )
    .unwrap();
    fs::write(
        project.root().join("input.txt"),
        "LIVE_INPUT_MUST_NOT_BE_READ",
    )
    .unwrap();
    if console_entries.is_some() {
        project.set_console_entries(1);
    }
    assert_engine_prefix(&project.replay(&name));
    assert_eq!(
        fs::read_to_string(project.root().join("input.txt")).unwrap(),
        "LIVE_INPUT_MUST_NOT_BE_READ"
    );
    assert_eq!(
        fs::read_to_string(project.root().join("saved-input.txt")).unwrap(),
        "captured-input"
    );
}

#[test]
fn native_engine_stop_cli_captures_and_replays_capability_denial_after_real_read() {
    exercise_stop(
        DENIAL,
        serde_json::json!({"kind":"capability_denied","capability":"fs:write"}),
    );
}

#[test]
fn native_engine_stop_cli_replays_exact_unknown_hostcall_without_claiming_an_ifc_cause() {
    // The engine's supported legacy hostcall annotation requests this exact
    // unknown tag. The spelling must stay a generic typed denial even though
    // it resembles a confidentiality-policy stop.
    exercise_stop(
        "'hostcall<\"fs:write:confidentiality\"> public';",
        serde_json::json!({"kind":"capability_denied","capability":"fs:write:confidentiality"}),
    );
}

#[test]
fn native_engine_stop_cli_captures_and_replays_instruction_exhaustion_after_real_read() {
    exercise_stop(
        EXHAUSTION,
        serde_json::json!({"kind":"instruction_budget_exhausted","budget":INSTRUCTION_BUDGET}),
    );
}

fn exercise_memory_stop(heap_objects: u32, bytes: u64, byte_stop: bool) {
    // Retain every allocation. The byte fixture uses bounded strings so it
    // reaches its memory ceiling well before instruction or string limits.
    let allocation = if byte_stop {
        "{ id: i, text: 'x'.repeat(16384) }"
    } else {
        "{ id: i }"
    };
    let project = Project::new(&format!(
        "{EFFECT_PREFIX}const rows = []; try {{ \
         for (let i = 0; i < 10000; i++) {{ rows.push({allocation}); }} \
         }} catch (error) {{ console.log('MEMORY_MUST_NOT_BE_CAUGHT'); }} \
         console.log('MEMORY_MUST_NOT_COMPLETE');"
    ));
    project.set_memory_limits(heap_objects, bytes);
    let run = project.failed_run_with_budget(true, MEMORY_INSTRUCTION_BUDGET);
    assert_eq!(
        run["dispatch"]["captured_output"]["stdout"],
        "captured-input\n"
    );
    assert_eq!(
        run["dispatch"]["captured_output"]["stderr"],
        "captured-warning\n"
    );
    let ledger = &run["dispatch"]["host_effect_ledger"];
    assert_eq!(ledger["effect_count"], 1);
    assert_eq!(ledger["allowed_count"], 1);
    assert_eq!(ledger["denied_count"], 0);

    let payload = captured_payload(&run);
    let expected = &payload["expected"];
    assert_eq!(expected["terminal_state"], "engine_failure");
    assert_eq!(expected["trace_id"], ledger["trace_id"]);
    let reason = &expected["reason"];
    assert_eq!(reason["kind"], "memory_budget_exceeded", "{payload}");
    assert_eq!(reason["max_heap_objects"], heap_objects);
    assert_eq!(reason["max_bytes"], bytes);
    let requested_objects = reason["requested_heap_objects"]
        .as_u64()
        .expect("actual engine object request");
    let requested_bytes = reason["requested_bytes"]
        .as_u64()
        .expect("actual engine byte request");
    assert!(u32::try_from(requested_objects).is_ok());
    if byte_stop {
        assert!(requested_bytes > bytes, "{reason}");
        assert!(requested_objects <= u64::from(heap_objects), "{reason}");
    } else {
        assert!(requested_objects > u64::from(heap_objects), "{reason}");
        assert!(requested_bytes <= bytes, "{reason}");
    }
    assert_eq!(
        expected["diagnostic"],
        format!(
            "memory budget exceeded: requested {requested_objects} heap objects / {requested_bytes} bytes, limits {heap_objects} heap objects / {bytes} bytes"
        )
    );
    let context = &expected["failure_context"];
    assert!(context.is_object(), "memory replay needs the sealed prefix");
    assert!(context["instructions_executed"].as_u64().unwrap() > 0);
    assert_eq!(context["dropped_console_entries"], 0);
    assert_eq!(expected["console_output"].as_array().unwrap().len(), 2);
    assert_eq!(
        payload["host_effect_transcript"].as_array().unwrap().len(),
        1
    );
    assert!(expected.get("ir4_witness").is_none());
    let execution_config = &payload["runtime"]["execution"];
    assert_eq!(execution_config["max_heap_objects"], heap_objects);
    assert_eq!(execution_config["max_total_memory_bytes"], bytes);
    for profile in ["deterministic_budget", "throughput_budget"] {
        assert_eq!(execution_config[profile], MEMORY_INSTRUCTION_BUDGET);
    }

    let (bundle, _) = project.bundle(&run);
    project.authenticate_engine_failure_bundle(&bundle);
    project.move_originals();
    assert_engine_prefix(&project.replay(&bundle));
    assert!(!project.root().join("app.js").exists());
    assert!(!project.root().join("input.txt").exists());

    // Raising today's limits and replacing today's files cannot change the
    // captured engine refusal, its source, or its already observed input.
    project.set_memory_limits(1_000_000, 128 * 1024 * 1024);
    fs::write(
        project.root().join("app.js"),
        "throw 'LIVE_SOURCE_MUST_NOT_RUN';",
    )
    .unwrap();
    fs::write(
        project.root().join("input.txt"),
        "LIVE_INPUT_MUST_NOT_BE_READ",
    )
    .unwrap();
    assert_engine_prefix(&project.replay(&bundle));

    #[cfg(target_os = "linux")]
    {
        project.retire_runtime_authority_for_counterfactual();
        for (denied, consumed) in [("network_egress", 1), ("fs_read", 0)] {
            let output = project.counterfactual(&bundle, denied);
            assert!(
                output.status.success(),
                "memory / {denied}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report["schema_version"],
                "franken-node/incident-native-counterfactual/v3"
            );
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["runtime_origin_verified"], true);
            assert_eq!(report["promotion_available"], false);
            let execution = &report["execution"];
            assert_eq!(
                execution["verification_scope"],
                "certified_engine_failure_prefix_capability_attenuation"
            );
            let baseline = &execution["baseline"];
            assert_eq!(baseline["verification_scope"], "engine_failure_prefix");
            for field in [
                "matched",
                "terminal_state_match",
                "console_match",
                "host_effects_match",
                "ir3_hash_match",
                "instruction_count_match",
                "nondeterminism_trace_match",
            ] {
                assert_eq!(baseline[field], true, "{denied}: {field}: {report}");
            }
            assert!(baseline["ir4_witness_match"].is_null());
            assert!(baseline["decisions_match"].is_null());
            assert_eq!(execution["terminal_state"], "engine_failure");
            assert_eq!(execution["captured_host_effects"], 1);
            assert_eq!(execution["consumed_host_effects"], consumed);
            assert_eq!(execution["unused_original_host_effects"], 1 - consumed);
            assert_eq!(
                execution["denied_capabilities"],
                serde_json::json!([denied])
            );
            assert_eq!(execution["console_matches_original"], consumed == 1);
            assert_eq!(execution["replay_certified"], false);
            assert_eq!(execution["policy_equivalence_certified"], false);
            if consumed == 1 {
                assert_eq!(execution["engine_failure"], expected["diagnostic"]);
            } else {
                assert_eq!(execution["engine_failure"], "capability denied: fs:read");
                assert_eq!(execution["console_output"], serde_json::json!([]));
            }
            assert!(!project.state.path().join("franken-node").exists());
        }
    }
    assert_eq!(
        fs::read_to_string(project.root().join("app.js")).unwrap(),
        "throw 'LIVE_SOURCE_MUST_NOT_RUN';"
    );
    assert_eq!(
        fs::read_to_string(project.root().join("input.txt")).unwrap(),
        "LIVE_INPUT_MUST_NOT_BE_READ"
    );
    assert_eq!(
        fs::read_to_string(project.root().join("saved-input.txt")).unwrap(),
        "captured-input"
    );
}

#[test]
fn native_engine_stop_cli_captures_heap_object_limit_with_replay_and_attenuation() {
    exercise_memory_stop(1024, 64 * 1024 * 1024, false);
}

#[test]
fn native_engine_stop_cli_captures_memory_byte_limit_with_replay_and_attenuation() {
    exercise_memory_stop(100_000, 1024 * 1024, true);
}

#[test]
fn native_engine_stop_cli_captures_and_replays_console_entry_limit_after_real_read() {
    exercise_stop_with_console_limit(
        "console.log('refused-output');",
        serde_json::json!({
            "kind":"console_budget_exceeded",
            "entries":3,
            "max_entries":2,
            "bytes":"captured-input".len() + "captured-warning".len() + "refused-output".len(),
            "max_bytes":CONSOLE_BYTE_LIMIT
        }),
        Some(2),
    );
}

#[test]
fn native_engine_stop_cli_captures_and_replays_console_byte_limit_after_real_read() {
    exercise_stop_with_console_limit(
        // Build 8 MiB + 1 without depending on a separate string-library quota.
        "let message = 'x'; for (let i = 0; i < 23; i++) { message = message + message; } console.log(message + 'x');",
        serde_json::json!({
            "kind":"console_budget_exceeded",
            "entries":3,
            "max_entries":3,
            "bytes":"captured-input".len() + "captured-warning".len() + CONSOLE_BYTE_LIMIT + 1,
            "max_bytes":CONSOLE_BYTE_LIMIT
        }),
        Some(3),
    );
}

#[test]
fn native_engine_stop_cli_rejects_signed_false_console_counters_and_diagnostic() {
    let project = Project::new(&format!("{EFFECT_PREFIX}console.log('refused-output');"));
    project.set_console_entries(2);
    let run = project.failed_run(true);
    let (_, bundle) = project.bundle(&run);
    let original = captured_payload(&run);
    let raw = run["dispatch"]["native_replay"]["payload_json"]
        .as_str()
        .unwrap();
    for field in ["entries", "bytes", "diagnostic"] {
        // Preserve the producer's canonical struct-field ordering. Reserializing
        // a Value would test a framing refusal before native reproduction.
        let (needle, replacement) = if field == "diagnostic" {
            let diagnostic = serde_json::to_string(&original["expected"]["diagnostic"]).unwrap();
            (
                format!("\"diagnostic\":{diagnostic}"),
                "\"diagnostic\":\"invented console diagnostic\"".to_string(),
            )
        } else {
            let count = original["expected"]["reason"][field].as_u64().unwrap();
            (
                format!("\"{field}\":{count},"),
                format!("\"{field}\":{},", count + 1),
            )
        };
        assert_eq!(raw.matches(&needle).count(), 1, "unique {field} field");
        write_authenticated_native_candidate(
            project.root(),
            &bundle,
            &format!("false-console-{field}.fnbundle"),
            raw.replacen(&needle, &replacement, 1),
        );
    }
    project.move_originals();
    for field in ["entries", "bytes", "diagnostic"] {
        let replay = project.replay(&format!("false-console-{field}.fnbundle"));
        assert!(!replay.status.success(), "false {field} must not verify");
        let replay: Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(
            replay["execution_result"]["terminal_state_match"], true,
            "{replay}"
        );
        assert_eq!(
            replay["execution_result"]["console_match"], true,
            "{replay}"
        );
        assert_eq!(
            replay["execution_result"]["host_effects_match"], true,
            "{replay}"
        );
        assert_eq!(replay["execution_result"]["matched"], false, "{replay}");
        assert_eq!(replay["replay_result"]["matched"], false, "{replay}");
    }
}

#[test]
fn native_engine_stop_cli_empty_effect_journal_is_not_a_completed_execution() {
    let project = Project::new(EXHAUSTION);
    let run = project.failed_run(true);
    assert_eq!(run["dispatch"]["host_effect_ledger"]["effect_count"], 0);
    assert_eq!(
        captured_payload(&run)["expected"]["terminal_state"],
        "engine_failure"
    );
    let (name, bundle) = project.bundle(&run);
    let events = bundle["timeline"]
        .as_array()
        .expect("real incident timeline");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "state_change");
    let terminal = &events[0]["payload"];
    assert!(terminal.get("effect_receipt_chain_entry").is_none());
    assert!(terminal.get("native_execution_completed").is_none());
    assert_eq!(
        terminal["native_execution_failed"]["run_receipt_id"],
        run["receipt"]["receipt_id"]
    );
    project.move_originals();
    assert_engine_prefix(&project.replay(&name));
}

#[test]
fn native_engine_stop_cli_rejects_signed_wrong_expectations_and_unused_effects() {
    use frankenengine_extension_host::host_io::{HostIoOutcome, HostIoRequest};

    let project = Project::new(&format!("{EFFECT_PREFIX}{EXHAUSTION}"));
    let run = project.failed_run(true);
    let (_, bundle) = project.bundle(&run);
    let original = run["dispatch"]["native_replay"]["payload_json"]
        .as_str()
        .unwrap();
    let message = "\"message\":\"captured-warning\"";
    assert_eq!(original.matches(message).count(), 1);
    write_authenticated_native_candidate(
        project.root(),
        &bundle,
        "wrong-stop-output.fnbundle",
        original.replacen(message, "\"message\":\"forged-warning\"", 1),
    );
    let payload = captured_payload(&run);
    let exchange: (HostIoRequest, HostIoOutcome) =
        serde_json::from_value(payload["host_effect_transcript"][0].clone()).unwrap();
    let exchange = serde_json::to_string(&exchange).unwrap();
    let field = "\"host_effect_transcript\":[";
    assert_eq!(original.matches(field).count(), 1);
    write_authenticated_native_candidate(
        project.root(),
        &bundle,
        "unused-stop-input.fnbundle",
        original.replacen(field, &format!("{field}{exchange},"), 1),
    );
    project.move_originals();
    let wrong = project.replay("wrong-stop-output.fnbundle");
    assert!(!wrong.status.success());
    let wrong: Value = serde_json::from_slice(&wrong.stdout).unwrap();
    assert_eq!(wrong["execution_result"]["terminal_state_match"], true);
    assert_eq!(wrong["execution_result"]["console_match"], false);
    assert_eq!(wrong["replay_result"]["matched"], false);
    let unused = project.replay("unused-stop-input.fnbundle");
    assert!(!unused.status.success());
    let unused: Value = serde_json::from_slice(&unused.stdout).unwrap();
    assert!(
        unused["error"].as_str().unwrap().contains("unused"),
        "{unused}"
    );
}

#[test]
fn native_engine_stop_cli_does_not_classify_guest_exception_text_as_engine_failure() {
    let project = Project::new(&format!(
        "{EFFECT_PREFIX}throw 'capability denied: env_read; instruction budget exhausted';"
    ));
    let run = project.failed_run(true);
    assert_eq!(
        captured_payload(&run)["expected"]["terminal_state"],
        "uncaught_exception"
    );
    let (name, _) = project.bundle(&run);
    project.move_originals();
    let replay = project.replay(&name);
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(
        replay["execution_result"]["verification_scope"],
        "guest_failure_prefix"
    );
    assert_eq!(replay["execution_result"]["exception_value_match"], true);
}

#[test]
fn native_engine_stop_cli_keeps_opt_in_and_unsupported_failures_distinct() {
    let project = Project::new(&format!("{EFFECT_PREFIX}{EXHAUSTION}"));
    let run = project.failed_run(false);
    assert!(run["dispatch"].get("native_replay").is_none());
    assert!(run["receipt"]["native_replay_payload_sha256"].is_null());
    assert_eq!(run["dispatch"]["host_effect_ledger"]["effect_count"], 1);
    assert_eq!(
        run["dispatch"]["captured_output"]["stdout"],
        "captured-input\n"
    );

    // Keep coverage of the legacy engine parse-failure path without placing
    // operator state inside the guest project root (which intentionally
    // requires frozen module resolution).
    let invalid_root = tempfile::tempdir().expect("clean guest project");
    let invalid_config_dir = tempfile::tempdir().expect("outside operator config");
    let invalid_state = tempfile::tempdir().expect("private product evidence state");
    let init_output = Command::new(
        resolve_binary_path()
            .canonicalize()
            .expect("built product executable"),
    )
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .env("HOME", invalid_state.path())
    .env("XDG_STATE_HOME", invalid_state.path())
    .env("TMPDIR", std::env::temp_dir())
    .current_dir(invalid_config_dir.path())
    .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
    .output()
    .expect("initialize outside operator config");
    assert!(
        init_output.status.success(),
        "outside init failed: {}",
        String::from_utf8_lossy(&init_output.stderr)
    );
    let config_path = invalid_config_dir.path().join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    config.runtime.frozen_modules = Some(false);
    config.security.decision_receipt_signing_key_path = Some(
        invalid_config_dir
            .path()
            .join(".franken-node/keys/receipt-signing.key"),
    );
    fs::write(&config_path, config.to_toml().unwrap()).unwrap();
    fs::write(invalid_root.path().join("app.js"), "const = ;").unwrap();
    let invalid_project = Project {
        workspace: invalid_root,
        state: invalid_state,
    };
    let config_arg = config_path.to_str().expect("UTF-8 config path");
    let output = invalid_project.invoke(&[
        "run",
        "app.js",
        "--config",
        config_arg,
        "--runtime",
        "franken-engine",
        "--capture-replay",
        "--json",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "legacy parse failure must exit 1: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let run: Value = serde_json::from_slice(&output.stdout).expect("failed-run JSON");
    assert_eq!(run["success"], false, "{run}");
    assert_eq!(run["dispatch"]["exit_code"], 1);
    assert_eq!(run["receipt"]["exit_code"], 1);
    assert_eq!(run["dispatch"]["used_fallback_runtime"], false);
    assert!(run["dispatch"]["engine_decision"].is_null());
    assert!(run["receipt"]["execution_failure"].is_string());
    assert!(run["dispatch"].get("native_replay").is_none());
    assert!(run["receipt"]["native_replay_payload_sha256"].is_null());
    assert!(run["dispatch"]["host_effect_ledger"].is_null());
}

#[test]
fn native_engine_stop_cli_restores_captured_budget_not_current_operator_setting() {
    let project = Project::new(&format!("{EFFECT_PREFIX}{EXHAUSTION}"));
    let run = project.failed_run(true);
    let (name, _) = project.bundle(&run);
    project.move_originals();
    for current_budget in [1, INSTRUCTION_BUDGET * 2] {
        let replay = execute_native_replay_with(&name, |args| {
            project.invoke_with_budget(args, current_budget)
        });
        // Matching includes the typed budget and exact engine diagnostic. It
        // cannot pass merely by exhausting whichever limit is configured now.
        assert_engine_prefix(&replay);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_counterfactual_engine_stops_restrict_authenticated_prefixes_offline() {
    use sha2::{Digest as _, Sha256};

    for (stop, console_entries) in [
        (DENIAL, None),
        (EXHAUSTION, None),
        ("console.log('refused-output');", Some(2)),
    ] {
        let project = Project::new(&format!("{EFFECT_PREFIX}{stop}"));
        if let Some(entries) = console_entries {
            project.set_console_entries(entries);
        }
        let run = project.failed_run(true);
        assert!(captured_payload(&run)["expected"]["failure_context"].is_object());
        let (bundle, _) = project.bundle(&run);
        project.prepare_offline_counterfactual();

        // An unused restriction preserves the original stop. Denying fs_read
        // stops before its recorded read. Both are real executions; neither
        // obtains source, host input or runtime authority from the old paths.
        for (denied, consumed, console_matches) in
            [("network_egress", 1, true), ("fs_read", 0, false)]
        {
            let output = project.counterfactual(&bundle, denied);
            assert!(
                output.status.success(),
                "{stop} / {denied}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report["schema_version"],
                "franken-node/incident-native-counterfactual/v3"
            );
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["runtime_origin_verified"], true);
            assert_eq!(report["promotion_available"], false);
            let execution = &report["execution"];
            assert_eq!(
                execution["verification_scope"],
                "certified_engine_failure_prefix_capability_attenuation"
            );
            let baseline = &execution["baseline"];
            assert_eq!(baseline["verification_scope"], "engine_failure_prefix");
            for field in [
                "matched",
                "terminal_state_match",
                "console_match",
                "host_effects_match",
                "ir3_hash_match",
                "instruction_count_match",
                "nondeterminism_trace_match",
            ] {
                assert_eq!(baseline[field], true, "{denied}: {field}");
            }
            assert_eq!(baseline["divergences"], serde_json::json!([]));
            assert!(baseline["decisions_match"].is_null());
            assert!(baseline["ir4_witness_match"].is_null());
            assert_eq!(execution["terminal_state"], "engine_failure");
            assert_eq!(execution["terminal_state_matches_original"], true);
            assert_eq!(execution["console_matches_original"], console_matches);
            assert!(execution["engine_failure"].is_string());
            assert!(execution["exception_value"].is_null());
            assert!(execution["execution_value_matches_original"].is_null());
            assert_eq!(execution["captured_host_effects"], 1);
            assert_eq!(execution["consumed_host_effects"], consumed);
            assert_eq!(execution["unused_original_host_effects"], 1 - consumed);
            assert_eq!(
                execution["denied_capabilities"],
                serde_json::json!([denied])
            );
            assert_eq!(execution["replay_certified"], false);
            assert_eq!(execution["policy_equivalence_certified"], false);
            if consumed == 0 {
                assert_eq!(execution["console_output"], serde_json::json!([]));
            }

            let mut unsigned = report.clone();
            let digest = unsigned
                .as_object_mut()
                .unwrap()
                .remove("counterfactual_digest")
                .unwrap();
            let canonical =
                frankenengine_node::tools::counterfactual_replay::to_canonical_json(&unsigned)
                    .unwrap();
            assert_eq!(
                digest,
                format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(
                        format!("incident-native-counterfactual/v3\n{canonical}").as_bytes()
                    ))
                )
            );
            assert!(!project.root().join("app.js").exists());
            assert!(!project.root().join("input.txt").exists());
            assert!(!project.root().join("denied-output.txt").exists());
            assert!(!project.state.path().join("franken-node").exists());
            assert_eq!(
                fs::read_to_string(project.root().join("saved-input.txt")).unwrap(),
                "captured-input"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_counterfactual_engine_stop_rejects_a_foreign_runtime_authority() {
    let project = Project::new(&format!("{EFFECT_PREFIX}{DENIAL}"));
    let run = project.failed_run(true);
    let (bundle, _) = project.bundle(&run);
    project.prepare_offline_counterfactual();
    fs::write(
        project.root().join("counterfactual-runtime.pub"),
        hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[0x91; 32])
                .verifying_key()
                .as_bytes(),
        ),
    )
    .unwrap();
    let output = project.counterfactual(&bundle, "fs_read");
    assert!(!output.status.success(), "{output:?}");
    let refusal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refusal["ok"], false);
    assert!(refusal.get("execution").is_none());
    assert!(!project.root().join("input.txt").exists());
    assert!(!project.root().join("denied-output.txt").exists());
    assert!(!project.state.path().join("franken-node").exists());
}
