//! Authenticate an actual native incident's exporter, original run, and
//! product-root-certified engine ledger before any offline guest replay.

use super::{config_only_workspace, run_cli_in_workspace};
use serde_json::Value;

#[test]
fn policy_equivalence_requires_execution_and_both_origin_anchors_before_reading_inputs() {
    let workspace = config_only_workspace();
    for extra in [
        &[][..],
        &["--execute"][..],
        &["--execute", "--trusted-run-public-key", "absent-run.pub"][..],
        &[
            "--execute",
            "--trusted-runtime-public-key",
            "absent-root.pub",
        ][..],
        &[
            "--trusted-run-public-key",
            "absent-run.pub",
            "--trusted-runtime-public-key",
            "absent-root.pub",
        ][..],
    ] {
        let mut args = vec![
            "incident",
            "replay",
            "--bundle",
            "absent.fnbundle",
            "--require-policy-equivalence",
            "--json",
        ];
        args.extend_from_slice(extra);
        let output = run_cli_in_workspace(workspace.path(), &args);
        assert!(!output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout)
            .expect("one structured policy-scope dependency error");
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], "incident.replay");
        assert!(
            report["error"].as_str().unwrap().contains(
                "--require-policy-equivalence requires --execute, --trusted-run-public-key and --trusted-runtime-public-key"
            ),
            "{report}"
        );
        assert!(report.get("execution_result").is_none());
    }
}

#[test]
fn runtime_origin_replay_requires_an_explicit_run_anchor_before_reading_inputs() {
    let workspace = config_only_workspace();
    let output = run_cli_in_workspace(
        workspace.path(),
        &[
            "incident",
            "replay",
            "--bundle",
            "absent.fnbundle",
            "--trusted-runtime-public-key",
            "absent-root.pub",
            "--execute",
            "--json",
        ],
    );
    assert!(!output.status.success());
    let report: Value =
        serde_json::from_slice(&output.stdout).expect("structured dependency error");
    assert_eq!(report["ok"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("--trusted-runtime-public-key requires --trusted-run-public-key"),
        "{report}"
    );
    assert!(report.get("execution_result").is_none());
}

#[test]
fn native_counterfactual_requires_explicit_restrictions_and_origins_before_reading_inputs() {
    let workspace = config_only_workspace();
    for extra in [
        &[][..],
        &["--deny-capability", "fs_write"][..],
        &[
            "--deny-capability",
            "fs_write",
            "--trusted-run-public-key",
            "absent-run.pub",
        ][..],
        &["--deny-capability", "fs_write", "--policy", "strict"][..],
        &["--deny-capability", "fs_write", "--promote"][..],
        &["--deny-capability", "fs_write", "--timeout-ms", "0"][..],
        &["--deny-module", "replay-dependency.cjs"][..],
        &["--deny-module", "../outside.cjs"][..],
        &["--deny-module", "replay-dependency.cjs", "--promote"][..],
    ] {
        let mut args = vec![
            "incident",
            "counterfactual",
            "--bundle",
            "absent.fnbundle",
            "--model",
            "native",
            "--json",
        ];
        args.extend_from_slice(extra);
        let output = run_cli_in_workspace(workspace.path(), &args);
        assert!(!output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout)
            .expect("one structured native counterfactual dependency refusal");
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], "incident.counterfactual");
        assert!(report.get("execution").is_none());
        assert!(
            !report["error"]
                .as_str()
                .unwrap()
                .contains("failed reading replay bundle"),
            "invalid execution requests must be rejected before opening captured input: {report}",
        );
    }
}

#[test]
fn module_counterfactual_requires_the_native_model_before_reading_inputs() {
    let workspace = config_only_workspace();
    for model in ["synthetic", "production"] {
        let output = run_cli_in_workspace(
            workspace.path(),
            &[
                "incident",
                "counterfactual",
                "--bundle",
                "absent.fnbundle",
                "--model",
                model,
                "--policy",
                "strict",
                "--deny-module",
                "dependency.cjs",
                "--json",
            ],
        );
        assert!(!output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("require --model native")
        );
        assert!(report.get("execution").is_none());
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
mod native {
    use super::super::{capture_native_run_bundle_with, run_cli_in_workspace_with_state_home};
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use frankenengine_node::tools::replay_bundle::{
        IncidentEvidencePackage, ReplayBundleSigningMaterial, generate_replay_bundle_from_evidence,
        read_verified_incident_evidence_package, sign_incident_evidence_package,
        sign_replay_bundle, sign_run_ledger_record, to_canonical_json,
    };
    use frankenengine_verifier_sdk::incident_bundle::{
        IncidentBundleError, verify_incident_bundle_with_run_key,
        verify_incident_bundle_with_runtime_keys,
    };
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Output;

    const PROGRAM: &str = "const fs = require('fs'); const input = fs.readFileSync('input.txt', 'utf8'); fs.writeFileSync('output.txt', input); console.log(input);";
    const ROOT_KEY_PATH: &str = "franken-node/runtime-evidence/keys/product-root.key";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SourceMode {
        EntryOnly,
        ExplicitFrozen,
        AutomaticCommonJs,
        AutomaticEsm,
        AutomaticIfcRefusal(std::net::SocketAddr),
    }

    struct Fixture {
        producer: tempfile::TempDir,
        producer_state: tempfile::TempDir,
        operator: tempfile::TempDir,
        operator_state: tempfile::TempDir,
        archive: tempfile::TempDir,
        source: IncidentEvidencePackage,
        receipt_id: String,
        bundle_name: String,
        run_signer: SigningKey,
        exporter: SigningKey,
        runtime_root: VerifyingKey,
    }

    impl Fixture {
        fn new(guest_exception: bool) -> Self {
            Self::new_with_sources(guest_exception, SourceMode::EntryOnly)
        }

        fn new_with_sources(guest_exception: bool, source_mode: SourceMode) -> Self {
            let producer_state = tempfile::tempdir().expect("independent producer authority");
            let producer = tempfile::tempdir().expect("native replay producer");
            let stop = if guest_exception {
                "throw 'captured-stop';"
            } else {
                ""
            };
            let source_text = match source_mode {
                SourceMode::EntryOnly => format!("{PROGRAM} {stop}"),
                SourceMode::ExplicitFrozen | SourceMode::AutomaticCommonJs => {
                    format!("console.log(require('./replay-dependency.cjs')); {PROGRAM} {stop}")
                }
                SourceMode::AutomaticIfcRefusal(endpoint) => format!(
                    "console.log(require('./replay-dependency.cjs')); const fs = require('fs'); const input = fs.readFileSync('input.txt', 'utf8'); const http = require('http'); const request = http.request('http://{endpoint}/upload', {{ method: 'POST' }}); request.on('error', () => {{}}); request.end(input); fs.writeFileSync('output.txt', input); console.log(input); {stop}"
                ),
                SourceMode::AutomaticEsm => {
                    fs::write(producer.path().join("package.json"), r#"{"type":"module"}"#)
                        .unwrap();
                    format!(
                        "import value from './replay-dependency.mjs'; console.log(value); {stop}"
                    )
                }
            };
            if source_mode != SourceMode::EntryOnly {
                fs::create_dir_all(producer.path().join("replay-modules/nested")).unwrap();
                fs::write(
                    producer.path().join("replay-modules/nested/value.cjs"),
                    "module.exports = 'captured-';",
                )
                .unwrap();
                fs::write(
                    producer.path().join("replay-modules/settings.json"),
                    r#"{"suffix":"dependency"}"#,
                )
                .unwrap();
                if source_mode == SourceMode::AutomaticEsm {
                    fs::write(
                        producer.path().join("replay-dependency.mjs"),
                        "import value from './replay-modules/effects.cjs'; export default value;",
                    )
                    .unwrap();
                    fs::write(
                        producer.path().join("replay-modules/effects.cjs"),
                        format!(
                            "const value = require('./nested/value.cjs'); const settings = require('./settings.json'); {PROGRAM} module.exports = value + settings.suffix;"
                        ),
                    )
                    .unwrap();
                } else {
                    fs::write(
                        producer.path().join("replay-dependency.cjs"),
                        "const value = require('./replay-modules/nested/value.cjs'); const settings = require('./replay-modules/settings.json'); module.exports = value + settings.suffix;",
                    )
                    .unwrap();
                }
            }
            fs::write(producer.path().join("app.js"), source_text).unwrap();
            fs::write(producer.path().join("input.txt"), "ORIGINAL").unwrap();
            // EntryOnly runs with `frozen_modules = false`, which requires an
            // operator-state-free guest project root so the live loader cannot
            // reach `.franken-node` or `franken_node.toml`. Initialize operator
            // config/keys in a sibling directory during `run`, then place them
            // into `producer` afterward for `incident capture` / `bundle`.
            let external_config_dir = (source_mode == SourceMode::EntryOnly)
                .then(|| tempfile::tempdir().expect("outside operator config"));
            let init_root = external_config_dir
                .as_ref()
                .map_or(producer.path(), tempfile::TempDir::path);
            let initialized = run_cli_in_workspace_with_state_home(
                init_root,
                &[
                    "init",
                    "--profile",
                    "legacy-risky",
                    "--out-dir",
                    ".",
                    "--json",
                ],
                Some(producer_state.path()),
            );
            assert!(initialized.status.success(), "{initialized:?}");
            let config_path = init_root.join("franken_node.toml");
            let mut config: frankenengine_node::config::Config =
                toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
            assert_eq!(config.runtime.frozen_modules, None);
            config.runtime.allow_process_shape = Some(false);
            if matches!(
                source_mode,
                SourceMode::EntryOnly | SourceMode::ExplicitFrozen
            ) {
                // Preserve explicit entry-only coverage and prove the CLI
                // frozen flag still overrides a configured false value.
                config.runtime.frozen_modules = Some(false);
            }
            if source_mode == SourceMode::EntryOnly {
                config.security.decision_receipt_signing_key_path =
                    Some(init_root.join(".franken-node/keys/receipt-signing.key"));
            }
            fs::write(&config_path, config.to_toml().unwrap()).unwrap();
            let config_arg = config_path.to_str().expect("UTF-8 config path").to_string();
            let mut args = vec!["run", "app.js", "--capture-replay", "--json"];
            if source_mode == SourceMode::EntryOnly {
                args.extend(["--config", &config_arg]);
            }
            if source_mode == SourceMode::ExplicitFrozen {
                args.push("--frozen-modules");
            }
            let recorded = run_cli_in_workspace_with_state_home(
                producer.path(),
                &args,
                Some(producer_state.path()),
            );
            if matches!(source_mode, SourceMode::AutomaticIfcRefusal(_)) {
                // A real security incident may return the product's distinct
                // containment exit code despite completed guest execution.
                // Ordinary execution errors and supervisor failures remain
                // refusals; the complete native witness is checked below.
                assert!(
                    matches!(recorded.status.code(), Some(0 | 91..=95)),
                    "{recorded:?}"
                );
            } else {
                assert_eq!(recorded.status.success(), !guest_exception, "{recorded:?}");
            }
            if let Some(cfg_dir) = external_config_dir.as_ref() {
                fs::create_dir_all(producer.path().join(".franken-node/keys")).unwrap();
                for name in ["receipt-signing.key", "receipt-signing.pub"] {
                    fs::copy(
                        cfg_dir.path().join(".franken-node/keys").join(name),
                        producer.path().join(".franken-node/keys").join(name),
                    )
                    .unwrap();
                }
                config.security.decision_receipt_signing_key_path =
                    Some(PathBuf::from(".franken-node/keys/receipt-signing.key"));
                fs::write(
                    producer.path().join("franken_node.toml"),
                    config.to_toml().unwrap(),
                )
                .unwrap();
            }
            let run: Value = serde_json::from_slice(&recorded.stdout).unwrap();
            if matches!(source_mode, SourceMode::AutomaticIfcRefusal(_)) {
                assert_eq!(run["success"], recorded.status.success());
            } else {
                assert_eq!(run["success"], !guest_exception);
            }
            let capture = &run["dispatch"]["native_replay"];
            assert!(capture.is_object(), "{run}");
            assert_eq!(
                run["receipt"]["native_replay_payload_sha256"],
                capture["payload_sha256"]
            );
            let payload: Value = serde_json::from_str(capture["payload_json"].as_str().unwrap())
                .expect("exact retained execution inputs");
            if matches!(source_mode, SourceMode::AutomaticIfcRefusal(_)) {
                assert_eq!(payload["expected"]["terminal_state"], "completed", "{run}");
            }
            if source_mode == SourceMode::EntryOnly {
                assert!(payload["module_sources"].is_null());
            } else {
                assert!(payload["module_sources"].is_object(), "{run}");
                if !guest_exception {
                    assert_eq!(
                        run["receipt"]["native_module_graph"]["graph_input_hash"],
                        payload["module_sources"]["graph_input_hash"],
                        "the execution receipt must describe the captured source mode"
                    );
                }
            }
            assert_eq!(
                run["dispatch"]["captured_output"]["stdout"],
                match source_mode {
                    SourceMode::EntryOnly => "ORIGINAL\n",
                    SourceMode::AutomaticEsm => "ORIGINAL\ncaptured-dependency\n",
                    SourceMode::ExplicitFrozen
                    | SourceMode::AutomaticCommonJs
                    | SourceMode::AutomaticIfcRefusal(_) => {
                        "captured-dependency\nORIGINAL\n"
                    }
                },
                "the original multi-file program must actually execute"
            );
            let receipt_id = run["receipt"]["receipt_id"].as_str().unwrap().to_string();
            let (bundle_name, captured) =
                capture_native_run_bundle_with(producer.path(), &receipt_id, |args| {
                    run_cli_in_workspace_with_state_home(
                        producer.path(),
                        args,
                        Some(producer_state.path()),
                    )
                });

            // Retain the root independently from the producer's protected
            // provisioning directory, never from the bundle under review.
            let root_seed: [u8; 32] = fs::read(producer_state.path().join(ROOT_KEY_PATH))
                .expect("producer-owned runtime root")
                .try_into()
                .expect("runtime root seed width");
            let runtime_root = SigningKey::from_bytes(&root_seed).verifying_key();
            let mut run_seed = [0_u8; 32];
            hex::decode_to_slice(
                fs::read_to_string(
                    producer
                        .path()
                        .join(".franken-node/keys/receipt-signing.key"),
                )
                .unwrap()
                .trim(),
                &mut run_seed,
            )
            .unwrap();
            let run_signer = SigningKey::from_bytes(&run_seed);
            let exporter = SigningKey::from_bytes(&[0x74; 32]);
            assert_ne!(runtime_root, run_signer.verifying_key());
            assert_ne!(runtime_root, exporter.verifying_key());
            assert_ne!(run_signer.verifying_key(), exporter.verifying_key());

            fs::write(
                producer.path().join("exporter.key"),
                hex::encode(exporter.to_bytes()),
            )
            .unwrap();
            let exported = run_cli_in_workspace_with_state_home(
                producer.path(),
                &[
                    "incident",
                    "bundle",
                    "--id",
                    captured["incident_id"].as_str().unwrap(),
                    "--receipt-signing-key",
                    "exporter.key",
                    "--verify",
                    "--json",
                ],
                Some(producer_state.path()),
            );
            assert!(exported.status.success(), "{exported:?}");
            let bytes = fs::read(producer.path().join(&bundle_name)).unwrap();
            let verified = verify_incident_bundle_with_runtime_keys(
                &bytes,
                &exporter.verifying_key(),
                &run_signer.verifying_key(),
                &runtime_root,
            )
            .expect("standalone SDK authenticates the actual product export");
            assert_eq!(verified.run_origin.receipt_id, receipt_id);
            assert_eq!(
                verified.runtime_origin.product_root_key_id,
                format!("ed25519:{}", hex::encode(runtime_root.as_bytes()))
            );

            let source_path = producer.path().join(format!(
                ".franken-node/state/incidents/{}/evidence.v1.json",
                captured["incident_id"].as_str().unwrap(),
            ));
            let source = read_verified_incident_evidence_package(
                &source_path,
                None,
                &run_signer.verifying_key(),
            )
            .expect("authenticated product evidence source");
            assert_eq!(
                source.initial_state_snapshot["runtime_evidence_identity_capture"],
                run["dispatch"]["runtime_evidence_identity_capture"],
                "export must carry the same public capture authenticated with the original ledger",
            );

            let operator = config_only_workspace();
            let operator_state = tempfile::tempdir().expect("independent verifier state");
            let archive = tempfile::tempdir().expect("unavailable original inputs");
            fs::write(operator.path().join(&bundle_name), bytes).unwrap();
            for (name, key) in [
                ("exporter.pub", exporter.verifying_key()),
                ("run.pub", run_signer.verifying_key()),
                ("runtime.pub", runtime_root),
                (
                    "foreign.pub",
                    SigningKey::from_bytes(&[0x75; 32]).verifying_key(),
                ),
            ] {
                fs::write(operator.path().join(name), hex::encode(key.as_bytes())).unwrap();
            }
            Self {
                producer,
                producer_state,
                operator,
                operator_state,
                archive,
                source,
                receipt_id,
                bundle_name,
                run_signer,
                exporter,
                runtime_root,
            }
        }

        fn source_path(&self) -> PathBuf {
            self.producer.path().join(format!(
                ".franken-node/state/incidents/{}/evidence.v1.json",
                self.source.incident_id,
            ))
        }

        fn capture_again(&self) -> Output {
            run_cli_in_workspace_with_state_home(
                self.producer.path(),
                &[
                    "incident",
                    "capture",
                    "--from-run",
                    &self.receipt_id,
                    "--json",
                ],
                Some(self.producer_state.path()),
            )
        }

        fn install_signed_source(&self, source: &IncidentEvidencePackage) -> Vec<u8> {
            let signed = sign_incident_evidence_package(source.clone(), &self.run_signer).unwrap();
            let bytes = serde_json::to_vec_pretty(&signed).unwrap();
            fs::write(self.source_path(), &bytes).unwrap();
            bytes
        }

        fn candidate(&self, name: &str, source: &IncidentEvidencePackage) -> Vec<u8> {
            let mut bundle = generate_replay_bundle_from_evidence(source).unwrap();
            sign_replay_bundle(
                &mut bundle,
                &ReplayBundleSigningMaterial {
                    signing_key: &self.exporter,
                    key_source: "configured",
                    signing_identity: "runtime-origin-adversarial-exporter",
                },
            )
            .unwrap();
            let bytes = to_canonical_json(&bundle).unwrap().into_bytes();
            verify_incident_bundle_with_run_key(
                &bytes,
                &self.exporter.verifying_key(),
                &self.run_signer.verifying_key(),
            )
            .expect("candidate retains valid exporter and original run signatures");
            fs::write(self.operator.path().join(name), &bytes).unwrap();
            bytes
        }

        fn archive_original_authority_and_inputs(&self) {
            fs::rename(
                self.producer.path(),
                self.archive.path().join("producer-project"),
            )
            .unwrap();
            fs::rename(
                self.producer_state.path().join("franken-node"),
                self.archive.path().join("producer-state"),
            )
            .unwrap();
            assert!(!self.producer.path().exists());
            assert!(!self.producer_state.path().join(ROOT_KEY_PATH).exists());
        }

        fn replay(&self, name: &str, root_key: Option<&str>, execute: bool) -> Output {
            let mut args = vec![
                "incident",
                "replay",
                "--bundle",
                name,
                "--trusted-public-key",
                "exporter.pub",
                "--trusted-run-public-key",
                "run.pub",
                "--json",
                "--structured-logs-jsonl",
            ];
            if let Some(key) = root_key {
                args.extend(["--trusted-runtime-public-key", key]);
            }
            if execute {
                args.push("--execute");
            }
            run_cli_in_workspace_with_state_home(
                self.operator.path(),
                &args,
                Some(self.operator_state.path()),
            )
        }

        fn assert_no_repeated_effects(&self) {
            assert!(!self.producer.path().join("output.txt").exists());
            assert!(!self.operator.path().join("output.txt").exists());
            assert!(!self.operator.path().join("input.txt").exists());
            assert!(!self.operator_state.path().join(ROOT_KEY_PATH).exists());
            assert_eq!(
                fs::read_to_string(self.archive.path().join("producer-project/output.txt"))
                    .unwrap(),
                "ORIGINAL",
            );
        }

        fn counterfactual(&self, denied: &str, timeout_ms: &str) -> Output {
            run_cli_in_workspace_with_state_home(
                self.operator.path(),
                &[
                    "incident",
                    "counterfactual",
                    "--bundle",
                    &self.bundle_name,
                    "--model",
                    "native",
                    "--deny-capability",
                    denied,
                    "--trusted-public-key",
                    "exporter.pub",
                    "--trusted-run-public-key",
                    "run.pub",
                    "--trusted-runtime-public-key",
                    "runtime.pub",
                    "--timeout-ms",
                    timeout_ms,
                    "--json",
                ],
                Some(self.operator_state.path()),
            )
        }

        fn module_counterfactual(&self, sources: &[&str], capability: Option<&str>) -> Output {
            let mut args = vec![
                "incident",
                "counterfactual",
                "--bundle",
                &self.bundle_name,
                "--model",
                "native",
                "--trusted-public-key",
                "exporter.pub",
                "--trusted-run-public-key",
                "run.pub",
                "--trusted-runtime-public-key",
                "runtime.pub",
                "--json",
            ];
            for source in sources {
                args.extend(["--deny-module", *source]);
            }
            if let Some(capability) = capability {
                args.extend(["--deny-capability", capability]);
            }
            run_cli_in_workspace_with_state_home(
                self.operator.path(),
                &args,
                Some(self.operator_state.path()),
            )
        }
    }

    fn assert_native_counterfactual_digest(report: &Value, domain: &str) {
        let mut unsigned = report.clone();
        let digest = unsigned
            .as_object_mut()
            .unwrap()
            .remove("counterfactual_digest")
            .unwrap();
        let canonical =
            frankenengine_node::tools::counterfactual_replay::to_canonical_json(&unsigned).unwrap();
        use sha2::{Digest as _, Sha256};
        assert_eq!(
            digest,
            format!(
                "sha256:{}",
                hex::encode(Sha256::digest(format!("{domain}\n{canonical}").as_bytes()))
            )
        );
    }

    #[test]
    fn native_module_counterfactual_denies_captured_commonjs_and_esm_sources_offline() {
        use sha2::{Digest as _, Sha256};

        for (guest_exception, mode) in [
            (false, SourceMode::AutomaticCommonJs),
            (false, SourceMode::AutomaticEsm),
            (true, SourceMode::AutomaticCommonJs),
        ] {
            let fixture = Fixture::new_with_sources(guest_exception, mode);
            let payload: Value = serde_json::from_str(
                fixture.source.initial_state_snapshot["native_replay"]["payload_json"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            fixture.archive_original_authority_and_inputs();
            let path = "replay-modules/nested/value.cjs";
            // A module restriction is sufficient by itself. It may also be
            // combined with removal of an unused original capability.
            for capability in [None, Some("env_read")] {
                let output = fixture.module_counterfactual(&[path], capability);
                assert!(
                    output.status.success(),
                    "{mode:?}/{capability:?}: {output:?}"
                );
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(
                    report["schema_version"],
                    "franken-node/incident-native-counterfactual/v5"
                );
                assert_eq!(report["executor"], "native");
                assert_eq!(report["run_origin_verified"], true);
                assert_eq!(report["runtime_origin_verified"], true);
                assert_eq!(report["run_origin"]["receipt_id"], fixture.receipt_id);
                assert_eq!(report["promotion_available"], false);
                assert_eq!(
                    report["policy_change"]["kind"],
                    if capability.is_some() {
                        "capability_and_module_restriction"
                    } else {
                        "captured_module_restriction"
                    }
                );
                assert_eq!(
                    report["policy_change"]["module_restrictions"]["schema_version"],
                    "franken-node/native-counterfactual-module-restrictions/v1"
                );
                assert_eq!(
                    report["policy_change"]["module_restrictions"]["denied_source_paths"],
                    json!([path])
                );
                let execution = &report["execution"];
                assert_eq!(
                    execution["schema_version"],
                    "franken-node/native-counterfactual-outcome/v5"
                );
                assert_eq!(
                    execution["verification_scope"],
                    if guest_exception {
                        "certified_failure_prefix_source_file_attenuation"
                    } else {
                        "captured_inputs_source_file_attenuation"
                    }
                );
                assert_eq!(execution["baseline"]["matched"], true);
                assert_eq!(execution["baseline"]["module_load_disabled"], false);
                assert_eq!(
                    execution["baseline"]["decisions_match"],
                    if guest_exception {
                        Value::Null
                    } else {
                        json!(true)
                    }
                );
                assert_eq!(
                    execution["denied_capabilities"],
                    json!(capability.into_iter().collect::<Vec<_>>())
                );
                assert!(
                    execution["retained_declared_capabilities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|tag| tag == "module_load")
                );
                assert_eq!(execution["terminal_state"], "engine_failure");
                assert_eq!(execution["terminal_state_matches_original"], false);
                assert_eq!(execution["captured_host_effects"], 2);
                assert_eq!(execution["consumed_host_effects"], 0);
                assert_eq!(execution["unused_original_host_effects"], 2);
                assert_eq!(execution["console_output"], json!([]));
                assert_eq!(execution["replay_certified"], false);
                assert_eq!(execution["policy_equivalence_certified"], false);
                assert!(execution["engine_failure"].is_string());
                assert!(execution["exception_value"].is_null());
                assert!(execution.get("ordered_effects").is_none());
                let modules = &execution["modules"];
                assert_eq!(
                    modules["graph_input_hash"],
                    payload["module_sources"]["graph_input_hash"]
                );
                let policy_hash = modules["policy_sha256"].as_str().unwrap();
                assert_eq!(policy_hash.len(), 64);
                assert!(policy_hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
                let bindings = modules["denied_sources"].as_array().unwrap();
                assert_eq!(bindings.len(), 1);
                assert_eq!(bindings[0]["source_path"], path);
                assert_eq!(
                    bindings[0]["source_sha256"],
                    hex::encode(Sha256::digest(b"module.exports = 'captured-';"))
                );
                let identities = bindings[0]["denied_module_ids"].as_array().unwrap();
                assert!(!identities.is_empty());
                let denial = &modules["observed_denial"];
                assert!(identities.contains(&denial["module_id"]));
                assert_eq!(denial["resolution_kind"], "load");
                assert!(denial["request_specifier"].is_string());
                assert!(denial["referrer"].is_string());
                assert_native_counterfactual_digest(&report, "incident-native-counterfactual/v5");
                fixture.assert_no_repeated_effects();
            }
        }
    }

    #[test]
    fn native_module_counterfactual_refuses_entry_unknown_and_request_spelling_selectors() {
        let fixture = Fixture::new_with_sources(false, SourceMode::AutomaticCommonJs);
        fixture.archive_original_authority_and_inputs();
        for path in [
            "app.js",
            "missing.cjs",
            "./replay-dependency.cjs",
            "fs",
            "replay-modules",
        ] {
            let output = fixture.module_counterfactual(&[path], None);
            assert!(!output.status.success(), "{path}: {output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["ok"], false);
            assert!(report["error"].is_string());
            assert!(report.get("execution").is_none());
            assert!(report.get("counterfactual_digest").is_none());
            fixture.assert_no_repeated_effects();
        }
    }

    #[test]
    fn production_swap_verifies_origins_and_removes_only_the_unscoped_legacy_write() {
        use frankenengine_verifier_sdk::counterfactual::{
            CounterfactualIncidentTrust, verify_counterfactual_promotion,
        };
        let fixture = Fixture::new_with_sources(false, SourceMode::AutomaticCommonJs);
        fixture.archive_original_authority_and_inputs();
        let baseline = fs::read(fixture.operator.path().join(&fixture.bundle_name)).unwrap();
        let pin: Value = serde_json::from_slice(&baseline).unwrap();
        let operator = SigningKey::from_bytes(&[0x67; 32]);
        fs::write(
            fixture.operator.path().join("operator.key"),
            hex::encode(operator.to_bytes()),
        )
        .unwrap();
        for (profile, run, runtime, changes) in [
            ("legacy-risky", "run.pub", "runtime.pub", Some(0)),
            ("LEGACY_RISKY", "run.pub", "runtime.pub", Some(0)),
            ("strict", "run.pub", "runtime.pub", Some(1)),
            ("strict", "foreign.pub", "runtime.pub", None),
            ("strict", "run.pub", "foreign.pub", None),
        ] {
            let output = run_cli_in_workspace_with_state_home(
                fixture.operator.path(),
                &[
                    "incident",
                    "counterfactual",
                    "--bundle",
                    &fixture.bundle_name,
                    "--model",
                    "production",
                    "--policy",
                    profile,
                    "--trusted-public-key",
                    "exporter.pub",
                    "--trusted-run-public-key",
                    run,
                    "--trusted-runtime-public-key",
                    runtime,
                    "--json",
                ],
                Some(fixture.operator_state.path()),
            );
            assert_eq!(output.status.success(), changes.is_some(), "{output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            if let Some(count) = changes {
                let expected_profile = if count == 0 { "legacy-risky" } else { "strict" };
                assert_eq!(report["policy"], expected_profile);
                assert_eq!(report["counterfactual_policy"], expected_profile);
                assert_eq!(
                    report["counterfactual"]["metadata"]["invocation_event_codes"][1],
                    "HOST_POLICY_VERIFIED"
                );
                assert_eq!(report["changed_decisions"], count);
                if count == 1 {
                    let delta = &report["decision_deltas"][0];
                    assert_eq!(delta["original_decision"], "allow");
                    assert_eq!(delta["counterfactual_decision"], "deny");
                    assert_eq!(delta["effect_diffs"][0]["capability_ref"], "fs_write");
                    assert!(
                        delta["counterfactual_rationale"]
                            .as_str()
                            .unwrap()
                            .contains("determination=exact")
                    );
                }
            } else {
                assert_eq!(report["ok"], false);
                assert!(report.get("counterfactual_digest").is_none());
            }
            fixture.assert_no_repeated_effects();
        }
        let mut args = vec![
            "incident",
            "counterfactual",
            "--bundle",
            &fixture.bundle_name,
            "--trusted-public-key",
            "exporter.pub",
            "--model",
            "production",
            "--policy",
            "strict",
            "--promote",
            "--promotion-signing-key",
            "operator.key",
            "--json",
        ];
        let promote = |args: &[&str]| {
            run_cli_in_workspace_with_state_home(
                fixture.operator.path(),
                args,
                Some(fixture.operator_state.path()),
            )
        };
        let unverified = promote(&args);
        assert!(!unverified.status.success());
        let refusal: Value = serde_json::from_slice(&unverified.stdout).unwrap();
        assert!(refusal["error"].as_str().unwrap().contains("host policy"));
        assert!(refusal.get("promotion_signature").is_none());
        args.extend([
            "--trusted-run-public-key",
            "run.pub",
            "--trusted-runtime-public-key",
            "runtime.pub",
        ]);
        let signed = promote(&args);
        assert!(signed.status.success(), "{signed:?}");
        let run_key = fixture.run_signer.verifying_key();
        let trust = CounterfactualIncidentTrust {
            expected_baseline_integrity_hash: pin["integrity_hash"].as_str().unwrap(),
            trusted_counterfactual_signer: &operator.verifying_key(),
            trusted_bundle_signer: &fixture.exporter.verifying_key(),
            trusted_run_signer: Some(&run_key),
            trusted_product_root: Some(&fixture.runtime_root),
        };
        let verified = verify_counterfactual_promotion(&baseline, &signed.stdout, &trust).unwrap();
        assert_eq!(verified.executor, "production");
        fixture.assert_no_repeated_effects();
    }

    #[test]
    fn native_counterfactual_executes_a_restricted_frozen_program_without_repeating_effects() {
        let fixture = Fixture::new_with_sources(false, SourceMode::AutomaticCommonJs);
        fixture.archive_original_authority_and_inputs();
        let output = fixture.counterfactual("fs_write", "30000");
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("native branch report");
        assert_eq!(
            report["schema_version"],
            "franken-node/incident-native-counterfactual/v1"
        );
        assert_eq!(report["executor"], "native");
        assert_eq!(report["run_origin_verified"], true);
        assert_eq!(report["runtime_origin_verified"], true);
        assert_eq!(report["run_origin"]["receipt_id"], fixture.receipt_id);
        assert_eq!(report["promotion_available"], false);
        let execution = &report["execution"];
        assert_eq!(execution["baseline"]["matched"], true);
        assert_eq!(execution["baseline"]["decisions_match"], true);
        assert_eq!(execution["baseline"]["module_load_disabled"], false);
        assert_eq!(execution["denied_capabilities"], json!(["fs_write"]));
        assert!(
            execution["retained_declared_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .all(|tag| tag != "fs_write")
        );
        assert_eq!(execution["terminal_state"], "engine_failure");
        assert_eq!(execution["terminal_state_matches_original"], false);
        let failure = execution["engine_failure"].as_str().unwrap();
        assert!(
            failure.contains("fs_write")
                || failure.contains("fs.write")
                || failure.contains("fs:write"),
            "{failure}"
        );
        assert_eq!(execution["captured_host_effects"], 2);
        assert_eq!(execution["consumed_host_effects"], 1);
        assert_eq!(execution["unused_original_host_effects"], 1);
        assert_eq!(execution["replay_certified"], false);
        assert_eq!(execution["policy_equivalence_certified"], false);
        assert!(
            execution["console_output"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["message"] == "captured-dependency" })
        );
        assert!(
            !execution["console_output"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["message"] == "ORIGINAL" })
        );

        // The digest commits to source authority, restriction and actual branch
        // observations; it is not the synthetic model's expected-loss score.
        assert_native_counterfactual_digest(&report, "incident-native-counterfactual/v1");
        fixture.assert_no_repeated_effects();
    }

    #[test]
    fn native_counterfactual_restricts_a_certified_uncaught_exception_offline() {
        let fixture = Fixture::new_with_sources(true, SourceMode::AutomaticCommonJs);
        fixture.archive_original_authority_and_inputs();

        // Both branches start with the same real, authenticated failing run.
        // Removing an unused grant preserves its exception and recorded inputs;
        // removing write authority stops before its captured write instead.
        for (denied, terminal, consumed, unused, same_terminal, same_console) in [
            ("env_read", "uncaught_exception", 2, 0, true, true),
            ("fs_write", "engine_failure", 1, 1, false, false),
        ] {
            let output = fixture.counterfactual(denied, "30000");
            assert!(output.status.success(), "{denied}: {output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report["schema_version"],
                "franken-node/incident-native-counterfactual/v2"
            );
            assert_eq!(report["executor"], "native");
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["runtime_origin_verified"], true);
            assert_eq!(report["run_origin"]["receipt_id"], fixture.receipt_id);
            assert_eq!(report["promotion_available"], false);
            let execution = &report["execution"];
            assert_eq!(
                execution["schema_version"],
                "franken-node/native-counterfactual-outcome/v2"
            );
            assert_eq!(
                execution["verification_scope"],
                "certified_failure_prefix_capability_attenuation"
            );
            let baseline = &execution["baseline"];
            assert_eq!(baseline["verification_scope"], "guest_failure_prefix");
            assert_eq!(baseline["captured_terminal_state"], "uncaught_exception");
            assert_eq!(baseline["replay_terminal_state"], "uncaught_exception");
            assert_eq!(baseline["matched"], true);
            assert_eq!(baseline["divergences"], json!([]));
            assert_eq!(baseline["module_load_disabled"], false);
            for field in [
                "terminal_state_match",
                "console_match",
                "host_effects_match",
                "ir3_hash_match",
                "instruction_count_match",
                "nondeterminism_trace_match",
                "exception_value_match",
            ] {
                assert_eq!(baseline[field], true, "{denied}: {field}");
            }
            for field in [
                "ir4_witness_match",
                "execution_value_match",
                "lane_match",
                "exit_code_match",
                "decisions_match",
            ] {
                assert!(baseline[field].is_null(), "{denied}: {field}");
            }
            assert_eq!(execution["denied_capabilities"], json!([denied]));
            assert!(
                execution["retained_declared_capabilities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|tag| tag != denied)
            );
            assert_eq!(execution["terminal_state"], terminal);
            assert_eq!(execution["terminal_state_matches_original"], same_terminal);
            assert_eq!(execution["console_matches_original"], same_console);
            assert!(execution["execution_value_matches_original"].is_null());
            assert_eq!(execution["captured_host_effects"], 2);
            assert_eq!(execution["consumed_host_effects"], consumed);
            assert_eq!(execution["unused_original_host_effects"], unused);
            assert_eq!(execution["replay_certified"], false);
            assert_eq!(execution["policy_equivalence_certified"], false);
            if same_terminal {
                assert!(
                    execution["exception_value"]
                        .as_str()
                        .unwrap()
                        .contains("captured-stop")
                );
            } else {
                assert!(execution["exception_value"].is_null());
                assert!(execution["engine_failure"].is_string());
            }
            assert_native_counterfactual_digest(&report, "incident-native-counterfactual/v2");
            fixture.assert_no_repeated_effects();
        }
    }

    #[test]
    fn native_counterfactual_regenerates_ifc_refusal_and_continues_offline_from_signed_bundle() {
        use frankenengine_extension_host::host_io::{HostIoError, HostIoOutcome, HostIoRequest};

        let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let fixture = Fixture::new_with_sources(
            false,
            SourceMode::AutomaticIfcRefusal(sink.local_addr().unwrap()),
        );
        let payload: Value = serde_json::from_str(
            fixture.source.initial_state_snapshot["native_replay"]["payload_json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let effects: Vec<(HostIoRequest, HostIoOutcome)> =
            serde_json::from_value(payload["host_effect_transcript"].clone()).unwrap();
        assert_eq!(effects.len(), 3);
        assert!(matches!(&effects[0].0, HostIoRequest::FsRead { .. }));
        assert!(matches!(&effects[1],
            (HostIoRequest::NetworkRequest { .. }, Err(HostIoError::Denied { reason }))
                if reason == "FLOW_POLICY_BLOCKED"
        ));
        assert!(matches!(&effects[2].0, HostIoRequest::FsWrite { .. }));
        assert_eq!(
            sink.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        fixture.archive_original_authority_and_inputs();

        for (denied, terminal, consumed, unused) in [
            ("env_read", "completed", 3, 0),
            ("fs_write", "engine_failure", 2, 1),
        ] {
            let output = fixture.counterfactual(denied, "30000");
            assert!(output.status.success(), "{output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["runtime_origin_verified"], true);
            let execution = &report["execution"];
            assert_eq!(execution["baseline"]["matched"], true);
            assert_eq!(execution["baseline"]["decisions_match"], true);
            assert_eq!(execution["baseline"]["module_load_disabled"], false);
            assert_eq!(execution["terminal_state"], terminal);
            assert_eq!(execution["captured_host_effects"], 3);
            assert_eq!(execution["consumed_host_effects"], consumed);
            assert_eq!(execution["unused_original_host_effects"], unused);
            assert_eq!(execution["denied_capabilities"], json!([denied]));
            assert_eq!(execution["replay_certified"], false);
            assert_eq!(execution["policy_equivalence_certified"], false);
            assert_eq!(report["promotion_available"], false);
            let observed_after_refusal = execution["console_output"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["message"] == "ORIGINAL");
            assert_eq!(observed_after_refusal, terminal == "completed");
            assert_eq!(
                sink.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            fixture.assert_no_repeated_effects();
        }
    }

    #[test]
    fn native_counterfactual_refuses_foreign_origins_unreplayable_baselines_and_deadlines() {
        let fixture = Fixture::new_with_sources(false, SourceMode::AutomaticCommonJs);
        fixture.archive_original_authority_and_inputs();
        for (name, trusted_key) in [
            ("exporter.pub", fixture.exporter.verifying_key()),
            ("run.pub", fixture.run_signer.verifying_key()),
            ("runtime.pub", fixture.runtime_root),
        ] {
            let path = fixture.operator.path().join(name);
            fs::write(
                &path,
                hex::encode(
                    SigningKey::from_bytes(&[0x75; 32])
                        .verifying_key()
                        .as_bytes(),
                ),
            )
            .unwrap();
            let output = fixture.counterfactual("fs_write", "30000");
            assert!(!output.status.success(), "foreign {name}: {output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["ok"], false);
            assert!(report.get("execution").is_none());
            fixture.assert_no_repeated_effects();
            fs::write(path, hex::encode(trusted_key.as_bytes())).unwrap();
        }
        let timed_out = fixture.counterfactual("fs_write", "1");
        assert!(!timed_out.status.success(), "{timed_out:?}");
        let refusal: Value = serde_json::from_slice(&timed_out.stdout).unwrap();
        assert_eq!(refusal["ok"], false);
        assert!(
            refusal["error"].as_str().unwrap().contains("timed out"),
            "{refusal}"
        );
        assert!(refusal.get("execution").is_none());
        fixture.assert_no_repeated_effects();

        for (guest_exception, mode) in [
            (true, SourceMode::EntryOnly),
            (false, SourceMode::EntryOnly),
        ] {
            let fixture = Fixture::new_with_sources(guest_exception, mode);
            fixture.archive_original_authority_and_inputs();
            let refused = fixture.counterfactual("fs_write", "30000");
            assert!(!refused.status.success(), "{refused:?}");
            let report: Value = serde_json::from_slice(&refused.stdout).unwrap();
            assert_eq!(report["ok"], false);
            assert!(report.get("execution").is_none());
            fixture.assert_no_repeated_effects();
        }
    }

    fn assert_runtime_refusal(output: Output) {
        assert!(!output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("structured refusal");
        assert_eq!(report["ok"], false);
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("original runtime proof verification failed before replay"),
            "{report}"
        );
        assert!(report.get("execution_result").is_none());
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("\"event_code\":\"FN-TTR-001\""),
            "verification must refuse before replay begins",
        );
    }

    #[test]
    fn policy_equivalence_replays_frozen_modules_offline_and_refuses_failure_prefixes() {
        for guest_exception in [false, true] {
            let fixture = Fixture::new_with_sources(guest_exception, SourceMode::ExplicitFrozen);
            fixture.archive_original_authority_and_inputs();
            assert!(
                !fixture
                    .producer
                    .path()
                    .join("replay-dependency.cjs")
                    .exists()
            );
            let output = run_cli_in_workspace_with_state_home(
                fixture.operator.path(),
                &[
                    "incident",
                    "replay",
                    "--bundle",
                    &fixture.bundle_name,
                    "--trusted-public-key",
                    "exporter.pub",
                    "--trusted-run-public-key",
                    "run.pub",
                    "--trusted-runtime-public-key",
                    "runtime.pub",
                    "--execute",
                    "--require-policy-equivalence",
                    "--json",
                ],
                Some(fixture.operator_state.path()),
            );
            assert_eq!(output.status.success(), !guest_exception, "{output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["run_origin_verified"], true);
            assert_eq!(report["runtime_origin_verified"], true);
            assert_eq!(report["replay_result"]["matched"], !guest_exception);
            let execution = &report["execution_result"];
            assert_eq!(
                execution["verification_scope"],
                "guest_execution_and_policy"
            );
            assert_eq!(execution["module_load_disabled"], false);
            assert_eq!(execution["matched"], !guest_exception);
            assert_eq!(execution["console_match"], true);
            assert_eq!(execution["host_effects_match"], true);
            if guest_exception {
                assert!(execution["decisions_match"].is_null());
                assert!(!execution["divergences"].as_array().unwrap().is_empty());
            } else {
                for comparison in [
                    "terminal_state_match",
                    "ir3_hash_match",
                    "ir4_witness_match",
                    "execution_value_match",
                    "instruction_count_match",
                    "nondeterminism_trace_match",
                    "lane_match",
                    "exit_code_match",
                    "decisions_match",
                ] {
                    assert_eq!(execution[comparison], true, "{comparison}: {report}");
                }
                assert!(execution["divergences"].as_array().unwrap().is_empty());
            }
            fixture.assert_no_repeated_effects();
        }
    }

    #[test]
    fn ordinary_capture_replays_nested_cjs_and_esm_after_sources_change_and_disappear() {
        for source_mode in [SourceMode::AutomaticCommonJs, SourceMode::AutomaticEsm] {
            for guest_exception in [false, true] {
                let fixture = Fixture::new_with_sources(guest_exception, source_mode);
                let dependency = match source_mode {
                    SourceMode::AutomaticCommonJs => "replay-dependency.cjs",
                    SourceMode::AutomaticEsm => "replay-dependency.mjs",
                    _ => unreachable!(),
                };
                fs::write(
                    fixture.producer.path().join(dependency),
                    "throw 'LIVE-MODULE-MUTATION-MUST-NOT-EXECUTE';",
                )
                .unwrap();
                fs::write(
                    fixture
                        .producer
                        .path()
                        .join("replay-modules/nested/value.cjs"),
                    "module.exports = 'changed-';",
                )
                .unwrap();
                fs::write(
                    fixture.producer.path().join("replay-modules/settings.json"),
                    r#"{"suffix":"live-source"}"#,
                )
                .unwrap();
                if source_mode == SourceMode::AutomaticEsm {
                    fs::write(
                        fixture.producer.path().join("package.json"),
                        r#"{"type":"commonjs"}"#,
                    )
                    .unwrap();
                }

                // First refuse all live source and package changes, then prove
                // the exact same capture works with the entire project and
                // original runtime authority unavailable to the fresh process.
                for archived in [false, true] {
                    if archived {
                        fixture.archive_original_authority_and_inputs();
                    }
                    let output = fixture.replay(&fixture.bundle_name, Some("runtime.pub"), true);
                    assert!(output.status.success(), "{source_mode:?}: {output:?}");
                    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(report["run_origin_verified"], true);
                    assert_eq!(report["runtime_origin_verified"], true);
                    assert_eq!(report["replay_result"]["matched"], true);
                    let execution = &report["execution_result"];
                    assert_eq!(execution["matched"], true, "{report}");
                    assert_eq!(execution["module_load_disabled"], false);
                    assert_eq!(execution["console_match"], true);
                    assert_eq!(execution["host_effects_match"], true);
                    assert_eq!(
                        execution["replay_terminal_state"],
                        if guest_exception {
                            "uncaught_exception"
                        } else {
                            "completed"
                        }
                    );
                    assert_eq!(
                        execution["verification_scope"],
                        if guest_exception {
                            "guest_failure_prefix"
                        } else {
                            "guest_execution"
                        }
                    );
                    if guest_exception {
                        assert_eq!(execution["exception_value_match"], true);
                    }
                    assert!(!fixture.operator.path().join("output.txt").exists());
                    assert!(!fixture.operator.path().join("replay-modules").exists());
                    if archived {
                        assert!(!fixture.producer.path().exists());
                        fixture.assert_no_repeated_effects();
                    } else {
                        assert_eq!(
                            fs::read_to_string(fixture.producer.path().join("output.txt")).unwrap(),
                            "ORIGINAL"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ordinary_capture_refuses_an_unbounded_module_route_before_guest_effects() {
        let producer = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let initialized = run_cli_in_workspace_with_state_home(
            producer.path(),
            &[
                "init",
                "--profile",
                "legacy-risky",
                "--out-dir",
                ".",
                "--json",
            ],
            Some(state.path()),
        );
        assert!(initialized.status.success(), "{initialized:?}");
        fs::write(
            producer.path().join("app.js"),
            "const fs = require('fs'); fs.writeFileSync('capture-side-effect.txt', 'must-not-run'); let requested = './dependency.cjs'; require(requested);",
        )
        .unwrap();
        fs::write(
            producer.path().join("dependency.cjs"),
            "module.exports = 42;",
        )
        .unwrap();
        let output = run_cli_in_workspace_with_state_home(
            producer.path(),
            &["run", "app.js", "--capture-replay", "--json"],
            Some(state.path()),
        );
        assert!(!output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("Frozen module source admission failed"),
            "source completeness must fail during admission: {report}"
        );
        assert!(report["dispatch"]["native_replay"].is_null());
        assert!(!producer.path().join("capture-side-effect.txt").exists());
    }

    #[test]
    fn runtime_origin_replay_authenticates_real_completed_and_failed_runs_offline() {
        for guest_exception in [false, true] {
            let fixture = Fixture::new(guest_exception);
            fixture.archive_original_authority_and_inputs();
            verify_incident_bundle_with_runtime_keys(
                &fs::read(fixture.operator.path().join(&fixture.bundle_name)).unwrap(),
                &fixture.exporter.verifying_key(),
                &fixture.run_signer.verifying_key(),
                &fixture.runtime_root,
            )
            .expect("offline SDK needs neither original source nor producer authority files");
            for execute in [false, true] {
                let output = fixture.replay(&fixture.bundle_name, Some("runtime.pub"), execute);
                assert!(output.status.success(), "{output:?}");
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(
                    report["authentication_scope"],
                    "authenticated_runtime_incident"
                );
                assert_eq!(report["run_origin_verified"], true);
                assert_eq!(report["runtime_origin_verified"], true);
                assert_eq!(report["run_origin"]["receipt_id"], fixture.receipt_id);
                assert_eq!(
                    report["runtime_origin"]["product_root_key_id"],
                    format!("ed25519:{}", hex::encode(fixture.runtime_root.as_bytes()))
                );
                assert!(report["runtime_origin"]["signed_epoch"].is_string());
                assert_eq!(report["replay_result"]["matched"], true);
                if execute {
                    assert_eq!(report["execution_result"]["matched"], true);
                    assert_eq!(
                        report["execution_result"]["verification_scope"],
                        if guest_exception {
                            "guest_failure_prefix"
                        } else {
                            "guest_execution"
                        }
                    );
                } else {
                    assert!(report["execution_result"].is_null());
                }
                fixture.assert_no_repeated_effects();
            }
        }
    }

    #[test]
    fn policy_equivalence_does_not_upgrade_an_authenticated_unfrozen_guest_match() {
        for guest_exception in [false, true] {
            let fixture = Fixture::new(guest_exception);
            fixture.archive_original_authority_and_inputs();
            let ordinary = fixture.replay(&fixture.bundle_name, Some("runtime.pub"), true);
            assert!(ordinary.status.success(), "{ordinary:?}");
            let output = run_cli_in_workspace_with_state_home(
                fixture.operator.path(),
                &[
                    "incident",
                    "replay",
                    "--bundle",
                    &fixture.bundle_name,
                    "--trusted-public-key",
                    "exporter.pub",
                    "--trusted-run-public-key",
                    "run.pub",
                    "--trusted-runtime-public-key",
                    "runtime.pub",
                    "--execute",
                    "--require-policy-equivalence",
                    "--json",
                ],
                Some(fixture.operator_state.path()),
            );
            assert!(!output.status.success(), "{output:?}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["runtime_origin_verified"], true);
            assert_eq!(report["replay_result"]["matched"], false);
            assert_eq!(report["execution_result"]["matched"], false);
            assert_eq!(report["execution_result"]["module_load_disabled"], true);
            assert_eq!(
                report["execution_result"]["verification_scope"],
                "guest_execution_and_policy"
            );
            assert!(
                !report["execution_result"]["divergences"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            fixture.assert_no_repeated_effects();
        }
    }

    #[test]
    fn runtime_origin_replay_rejects_foreign_and_resigned_missing_or_forged_origin() {
        let fixture = Fixture::new(false);
        let mut missing = fixture.source.clone();
        missing
            .initial_state_snapshot
            .as_object_mut()
            .unwrap()
            .remove("runtime_evidence_identity_capture");
        let missing_bytes = fixture.candidate("missing-runtime.fnbundle", &missing);
        assert!(matches!(
            verify_incident_bundle_with_runtime_keys(
                &missing_bytes,
                &fixture.exporter.verifying_key(),
                &fixture.run_signer.verifying_key(),
                &fixture.runtime_root,
            ),
            Err(IncidentBundleError::RuntimeOriginMissing)
        ));

        let mut tampered = fixture.source.clone();
        tampered.initial_state_snapshot["runtime_evidence_identity_capture"]["signature_hex"] =
            json!("00".repeat(64));
        let tampered_bytes = fixture.candidate("tampered-runtime.fnbundle", &tampered);
        assert!(matches!(
            verify_incident_bundle_with_runtime_keys(
                &tampered_bytes,
                &fixture.exporter.verifying_key(),
                &fixture.run_signer.verifying_key(),
                &fixture.runtime_root,
            ),
            Err(IncidentBundleError::RuntimeOriginCaptureSignatureInvalid)
        ));

        // A valid receipt-authority signature cannot repair a forged engine
        // signature. Keep the root-certified session and every ledger entry.
        let mut forged = fixture.source.clone();
        let mut record: Value = serde_json::from_str(
            forged.initial_state_snapshot["run_origin"]["record_json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let byte = &mut record["host_effect_ledger"]["signature"]["signature"]["lower"][0];
        *byte = json!(byte.as_u64().unwrap() ^ 1);
        let record_signature = sign_run_ledger_record(&record, &fixture.run_signer).unwrap();
        record["record_signature"] = json!(record_signature);
        forged.initial_state_snapshot["run_origin"]["record_json"] =
            json!(serde_json::to_string(&record).unwrap());
        let forged_bytes = fixture.candidate("forged-ledger.fnbundle", &forged);
        assert!(matches!(
            verify_incident_bundle_with_runtime_keys(
                &forged_bytes,
                &fixture.exporter.verifying_key(),
                &fixture.run_signer.verifying_key(),
                &fixture.runtime_root,
            ),
            Err(IncidentBundleError::RuntimeOriginLedgerSignatureInvalid)
        ));

        fixture.archive_original_authority_and_inputs();
        for root in ["foreign.pub", "exporter.pub", "run.pub"] {
            assert_runtime_refusal(fixture.replay(&fixture.bundle_name, Some(root), true));
        }
        for name in [
            "missing-runtime.fnbundle",
            "tampered-runtime.fnbundle",
            "forged-ledger.fnbundle",
        ] {
            assert_runtime_refusal(fixture.replay(name, Some("runtime.pub"), true));
        }
        let weaker = fixture.replay("missing-runtime.fnbundle", None, false);
        assert!(weaker.status.success(), "{weaker:?}");
        let weaker: Value = serde_json::from_slice(&weaker.stdout).unwrap();
        assert_eq!(weaker["authentication_scope"], "authenticated_run_incident");
        assert_eq!(weaker["run_origin_verified"], true);
        assert_eq!(weaker["runtime_origin_verified"], false);
        assert!(weaker["runtime_origin"].is_null());
        fixture.assert_no_repeated_effects();
    }

    #[test]
    fn runtime_origin_capture_upgrades_only_absence_and_preserves_authenticated_source() {
        let fixture = Fixture::new(false);
        let mut legacy = fixture.source.clone();
        legacy
            .initial_state_snapshot
            .as_object_mut()
            .unwrap()
            .remove("runtime_evidence_identity_capture");
        legacy.metadata.title = "Retained operator title".to_string();
        legacy
            .metadata
            .tags
            .push("retained-operator-tag".to_string());
        fixture.install_signed_source(&legacy);
        let historical = fixture.candidate("historical.fnbundle", &legacy);

        let upgraded = fixture.capture_again();
        assert!(upgraded.status.success(), "{upgraded:?}");
        let upgraded: Value = serde_json::from_slice(&upgraded.stdout).unwrap();
        assert_eq!(upgraded["status"], "upgraded");
        let source = read_verified_incident_evidence_package(
            &fixture.source_path(),
            None,
            &fixture.run_signer.verifying_key(),
        )
        .unwrap();
        let mut expected = legacy;
        expected.initial_state_snapshot["runtime_evidence_identity_capture"] =
            fixture.source.initial_state_snapshot["runtime_evidence_identity_capture"].clone();
        assert_eq!(
            source, expected,
            "upgrade changes only the public identity field"
        );
        assert_eq!(
            fs::read(fixture.operator.path().join("historical.fnbundle")).unwrap(),
            historical,
            "existing exports retain their exact bytes and original scope"
        );
        let before = fs::read(fixture.source_path()).unwrap();
        let again = fixture.capture_again();
        assert!(again.status.success(), "{again:?}");
        let again: Value = serde_json::from_slice(&again.stdout).unwrap();
        assert_eq!(again["status"], "already_captured");
        assert_eq!(fs::read(fixture.source_path()).unwrap(), before);

        let mut different =
            expected.initial_state_snapshot["runtime_evidence_identity_capture"].clone();
        different["session_nonce"] = json!("11111111-1111-4111-8111-111111111111");
        for replacement in [
            Value::Null,
            json!({}),
            json!("untrusted-public-capture"),
            different,
        ] {
            let mut contradiction = expected.clone();
            contradiction.initial_state_snapshot["runtime_evidence_identity_capture"] = replacement;
            let before = fixture.install_signed_source(&contradiction);
            let refused = fixture.capture_again();
            assert!(!refused.status.success(), "{refused:?}");
            assert_eq!(fs::read(fixture.source_path()).unwrap(), before);
        }
        let mut wrong_record = expected.clone();
        wrong_record.initial_state_snapshot["run_origin"]["record_json"] = json!("{}");
        let before = fixture.install_signed_source(&wrong_record);
        let refused = fixture.capture_again();
        assert!(!refused.status.success(), "{refused:?}");
        assert_eq!(fs::read(fixture.source_path()).unwrap(), before);
    }
}
