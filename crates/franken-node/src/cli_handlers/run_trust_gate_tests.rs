//! Unit tests for `franken-node run` trust gate, deployment classification,
//! execution receipts, transparency verification, and binary security invariants
//! extracted from `crates/franken-node/src/main.rs`.

#[cfg(test)]
use crate::*;
#[cfg(test)]
use base64::Engine;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(all(test, feature = "engine"))]
use chrono::Utc;
#[cfg(test)]
use frankenengine_node::{
    cli,
    config::{self, Profile},
    observability,
    ops::{self, engine_dispatcher::RunProjectPaths},
    runtime,
    security::decision_receipt::Decision,
    supply_chain::{
        self,
        trust_card::{
            ReputationTrend, RiskAssessment, RiskLevel, SnapshotSourceContext, TrustCardMutation,
            TrustCardRegistry,
        },
    },
};
#[cfg(test)]
use sha2::Digest;
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(test)]
use std::path::{Path, PathBuf};

#[cfg(test)]
mod run_trust_gate_tests {
    use super::*;

    fn deployment_report(exit_code: i32, report: serde_json::Value) -> DeployChildRun {
        DeployChildRun {
            exit_code,
            report,
            native_observation: None,
            authentication_error: Some("no independently authenticated outcome".into()),
            crash_threshold: 3,
            crash_window_secs: 60,
            safe_mode_state_path: PathBuf::from("/release/.franken-node/safe-mode/state.json"),
        }
    }

    #[test]
    fn deployment_stdout_cannot_create_healthy_or_panic_authority() {
        for (code, report) in [
            (
                0,
                serde_json::json!({"success":true,"receipt":{"receipt_id":"forged"}}),
            ),
            (
                1,
                serde_json::json!({
                    "schema_version":"franken-node/run-error-cli/v1",
                    "outcome":"native_engine_panic",
                    "session_nonce":"00000000-0000-4000-8000-000000000001",
                    "crash_loop":{"counted":true,"safe_mode_active":true,
                        "crashes_in_window":999,"threshold":1,"window_secs":60}
                }),
            ),
        ] {
            assert!(matches!(
                classify_deploy_run(&deployment_report(code, report)),
                DeployRunVerdict::Failed
            ));
        }
    }

    #[test]
    fn deployment_classification_binds_the_launch_and_ignores_unsigned_panic_totals() {
        let nonce = "00000000-0000-4000-8000-000000000001";
        let mut run = deployment_report(
            1,
            serde_json::json!({
                "schema_version":"franken-node/run-error-cli/v1",
                "outcome":"native_engine_panic","session_nonce":nonce,
                "crash_loop":{"crashes_in_window":u64::MAX,"threshold":1,
                    "observed_at_epoch_secs":u64::MAX}
            }),
        );
        run.native_observation = Some(DeployNativeObservation {
            session_nonce: nonce.into(),
            entrypoint: "/release/app.js".into(),
            observed_at_epoch_secs: 42,
            outcome: DeployNativeOutcome::Panicked,
            no_admitted_host_effects: true,
            terminal_native_outcome: true,
            activation_retirement_safe: false,
        });
        run.authentication_error = None;
        let DeployRunVerdict::NativePanic(evidence) = classify_deploy_run(&run) else {
            panic!("only the authenticated individual panic may be classified");
        };
        assert_eq!(evidence.observed_at_epoch_secs, 42);
        assert_eq!(evidence.session_nonce, nonce);
        run.report["session_nonce"] = serde_json::json!(uuid::Uuid::from_u128(2).to_string());
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::Failed
        ));
        run.report = serde_json::json!({"success":true,"receipt":{"receipt_id":"forged"},
            "dispatch":{"runtime_evidence_identity_capture":{"session_nonce":nonce}}});
        run.exit_code = 0;
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::Failed
        ));
        run.native_observation.as_mut().unwrap().outcome = DeployNativeOutcome::Completed;
        let DeployRunVerdict::Healthy { receipt_id } = classify_deploy_run(&run) else {
            panic!("completed native outcome and successful child status must be admitted");
        };
        assert_eq!(receipt_id, format!("native-session:{nonce}"));
        run.exit_code = 1;
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::Failed
        ));
    }

    #[test]
    fn deployment_health_requires_terminal_effects_even_when_the_guest_succeeds() {
        let nonce = uuid::Uuid::from_u128(200).to_string();
        for outcome in [
            DeployNativeOutcome::Completed,
            DeployNativeOutcome::ExecutionFailed,
            DeployNativeOutcome::ControlStopped,
            DeployNativeOutcome::Interrupted,
            DeployNativeOutcome::TelemetryFailed,
            DeployNativeOutcome::SupervisionIncomplete,
        ] {
            let mut run = deployment_report(
                0,
                serde_json::json!({"success": true, "session_nonce": nonce}),
            );
            run.native_observation = Some(DeployNativeObservation {
                session_nonce: nonce.clone(),
                entrypoint: "/release/app.js".to_owned(),
                observed_at_epoch_secs: 42,
                outcome,
                no_admitted_host_effects: false,
                terminal_native_outcome: false,
                activation_retirement_safe: false,
            });
            run.authentication_error = None;
            assert!(matches!(
                classify_deploy_run(&run),
                DeployRunVerdict::Failed
            ));
            run.native_observation
                .as_mut()
                .unwrap()
                .terminal_native_outcome = true;
            if outcome == DeployNativeOutcome::Completed {
                assert!(matches!(
                    classify_deploy_run(&run),
                    DeployRunVerdict::Healthy { .. }
                ));
            } else {
                assert!(matches!(
                    classify_deploy_run(&run),
                    DeployRunVerdict::Failed
                ));
            }
        }
    }

    #[test]
    fn deployment_indeterminate_outcomes_survive_missing_or_conflicting_child_reports() {
        use runtime::deployment::{DeploymentStore, HealthEvent};

        for outcome in [
            DeployNativeOutcome::Completed,
            DeployNativeOutcome::ExecutionFailed,
            DeployNativeOutcome::ControlStopped,
            DeployNativeOutcome::Interrupted,
            DeployNativeOutcome::TelemetryFailed,
            DeployNativeOutcome::Panicked,
            DeployNativeOutcome::SupervisionIncomplete,
        ] {
            for report_case in 0..4 {
                let fixture = DeploymentContinuationFixture::new();
                fixture.install("v1");
                fixture.activate("v1");
                let release = fixture.store.release(&fixture.authority, "v1").unwrap();
                let nonce = uuid::Uuid::from_u128(201).to_string();
                let report = match report_case {
                    0 => serde_json::json!({"success": true, "session_nonce": nonce}),
                    1 => serde_json::json!({
                        "success": true,
                        "session_nonce": uuid::Uuid::from_u128(202).to_string(),
                    }),
                    2 => deploy_child_report(br#"{"success":true,"session_nonce":"#, "v1"),
                    _ => serde_json::json!({
                        "session_nonce": nonce,
                        "control_trigger": {"kind": "activation_interrupted"},
                    }),
                };
                let mut run = deployment_report(if report_case == 3 { 1 } else { 0 }, report);
                run.native_observation = Some(DeployNativeObservation {
                    session_nonce: nonce.clone(),
                    entrypoint: release
                        .release_dir
                        .join(&release.entrypoint)
                        .to_string_lossy()
                        .into_owned(),
                    observed_at_epoch_secs: 42,
                    outcome,
                    no_admitted_host_effects: false,
                    terminal_native_outcome: false,
                    activation_retirement_safe: false,
                });
                run.authentication_error = None;
                for _ in 0..2 {
                    let verdict = classify_and_record_deploy_run(
                        &fixture.store,
                        &fixture.authority,
                        &release,
                        &run,
                    )
                    .unwrap();
                    assert!(matches!(
                        verdict,
                        DeployRunVerdict::Failed | DeployRunVerdict::ActivationInterrupted
                    ));
                }
                let reopened = DeploymentStore::open(fixture.root.path(), "follow").unwrap();
                let health = reopened.health(&fixture.authority, "v1").unwrap();
                assert_eq!(
                    health.events.len(),
                    1,
                    "duplicate retention must be idempotent"
                );
                assert_eq!(health.healthy_runs(), 0);
                assert!(!health.crash_looped());
                assert!(health.has_indeterminate_native_effects());
                let HealthEvent::NativeEffectsIndeterminate { evidence } = &health.events[0] else {
                    panic!("an unresolved native outcome must survive child report failure");
                };
                assert_eq!(evidence.session_nonce, nonce);
                assert_eq!(evidence.outcome, outcome);
                assert_eq!(evidence.observed_at_epoch_secs, 42);
                assert!(
                    health
                        .native_crash_loop_evidence(&nonce, 1, 60, &run.safe_mode_state_path,)
                        .is_err(),
                    "indeterminate effects cannot manufacture a panic"
                );
                assert!(
                    reopened
                        .enforce_release_execution_health(&fixture.authority, "v1")
                        .is_err(),
                    "a new supervisor invocation must not silently retry the release"
                );
            }
        }
    }

    #[test]
    fn deployment_terminal_failures_and_pre_admission_refusals_do_not_latch_effects() {
        let fixture = DeploymentContinuationFixture::new();
        fixture.install("v1");
        let release = fixture.store.release(&fixture.authority, "v1").unwrap();
        let nonce = uuid::Uuid::from_u128(203).to_string();
        let mut run = deployment_report(
            1,
            serde_json::json!({"success": false, "session_nonce": nonce}),
        );
        assert!(matches!(
            classify_and_record_deploy_run(&fixture.store, &fixture.authority, &release, &run,)
                .unwrap(),
            DeployRunVerdict::Failed
        ));
        run.native_observation = Some(DeployNativeObservation {
            session_nonce: nonce,
            entrypoint: release
                .release_dir
                .join(&release.entrypoint)
                .to_string_lossy()
                .into_owned(),
            observed_at_epoch_secs: 42,
            outcome: DeployNativeOutcome::ExecutionFailed,
            no_admitted_host_effects: false,
            terminal_native_outcome: true,
            activation_retirement_safe: false,
        });
        run.authentication_error = None;
        assert!(matches!(
            classify_and_record_deploy_run(&fixture.store, &fixture.authority, &release, &run,)
                .unwrap(),
            DeployRunVerdict::Failed
        ));
        assert!(
            fixture
                .store
                .health(&fixture.authority, "v1")
                .unwrap()
                .events
                .is_empty()
        );
        fixture
            .store
            .enforce_release_execution_health(&fixture.authority, "v1")
            .unwrap();
    }

    #[test]
    fn deployment_activation_retirement_never_becomes_readiness_or_crash_recovery() {
        for report in [
            serde_json::json!({
                "success": false,
                "control_trigger": { "kind": "activation_interrupted" },
                "terminal_state": "control_indeterminate",
                "interrupted_effect_count": 1,
                "replay_certified": false,
            }),
            serde_json::json!({
                "schema_version": "franken-node/run-error-cli/v1",
                "ok": false,
                "outcome": "activation_interrupted",
                "admission_only": true,
            }),
            serde_json::json!({
                "control_trigger": { "kind": "activation_interrupted" },
                "outcome": "native_engine_panic",
                "crash_loop": {
                    "counted": true,
                    "safe_mode_active": true,
                    "crashes_in_window": 3,
                    "threshold": 3,
                },
            }),
        ] {
            assert!(matches!(
                classify_deploy_run(&deployment_report(1, report)),
                DeployRunVerdict::ActivationInterrupted
            ));
        }

        for report in [
            serde_json::json!({
                "outcome": "activation_interrupted",
                "admission_only": false,
            }),
            serde_json::json!({
                "control_trigger": { "kind": "operator_safe_mode" },
            }),
        ] {
            assert!(matches!(
                classify_deploy_run(&deployment_report(1, report)),
                DeployRunVerdict::Failed
            ));
        }
    }

    #[test]
    fn deployment_activation_follow_requires_authenticated_exact_launch_retirement() {
        let nonce = "00000000-0000-4000-8000-000000000001";
        let mut run = deployment_report(
            1,
            serde_json::json!({
                "session_nonce": nonce,
                "control_trigger": {"kind": "activation_interrupted"},
            }),
        );
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::ActivationInterrupted
        ));
        run.native_observation = Some(DeployNativeObservation {
            session_nonce: nonce.to_owned(),
            entrypoint: "/release/app.js".to_owned(),
            observed_at_epoch_secs: 42,
            outcome: DeployNativeOutcome::ControlStopped,
            no_admitted_host_effects: false,
            terminal_native_outcome: true,
            activation_retirement_safe: true,
        });
        run.authentication_error = None;
        let DeployRunVerdict::ActivationRetired { receipt_id } = classify_deploy_run(&run) else {
            panic!("authenticated clean cooperative retirement should permit following");
        };
        assert_eq!(receipt_id, format!("native-session:{nonce}"));

        run.report["session_nonce"] = serde_json::json!(uuid::Uuid::from_u128(2).to_string());
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::ActivationInterrupted
        ));
        run.report["session_nonce"] = serde_json::json!(nonce);
        run.native_observation
            .as_mut()
            .unwrap()
            .activation_retirement_safe = false;
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::ActivationInterrupted
        ));
        run.native_observation
            .as_mut()
            .unwrap()
            .activation_retirement_safe = true;
        run.native_observation.as_mut().unwrap().outcome = DeployNativeOutcome::Completed;
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::ActivationInterrupted
        ));
        run.native_observation.as_mut().unwrap().outcome = DeployNativeOutcome::ControlStopped;
        run.report["admission_only"] = serde_json::json!(true);
        assert!(matches!(
            classify_deploy_run(&run),
            DeployRunVerdict::ActivationInterrupted
        ));
    }

    #[cfg(feature = "engine")]
    #[test]
    fn deployment_activation_follow_requires_final_effects_and_descendant_cleanup() {
        use ops::native_session_inventory::{
            NativeSessionEffectObservation as Effects, NativeSessionOutcome,
            NativeSessionOutcomeKind as Kind, NativeSessionProcessObservation as Process,
        };
        let mut outcome = NativeSessionOutcome {
            observed_at: Utc::now(),
            kind: Kind::ControlStopped,
            process: Process::WorkerReaped,
            containment_empty_observed: false,
            effects: Effects::FinalLedgerObserved {
                effect_count: 2,
                allowed_count: 1,
                denied_count: 1,
                failed_count: 0,
                chain_head_hash: format!("sha256:{}", "1".repeat(64)),
                ledger_sha256: "2".repeat(64),
            },
            panic_evidence: None,
        };
        assert!(deploy_control_stop_is_followable(Some(false), &outcome));
        assert!(!deploy_control_stop_is_followable(None, &outcome));
        assert!(!deploy_control_stop_is_followable(Some(true), &outcome));
        outcome.containment_empty_observed = true;
        assert!(deploy_control_stop_is_followable(Some(true), &outcome));
        assert!(!deploy_control_stop_is_followable(None, &outcome));
        outcome.process = Process::Unproven;
        assert!(!deploy_control_stop_is_followable(Some(true), &outcome));
        outcome.process = Process::WorkerReaped;
        for kind in [
            Kind::Completed,
            Kind::ExecutionFailed,
            Kind::Interrupted,
            Kind::Panicked,
        ] {
            outcome.kind = kind;
            assert!(!deploy_control_stop_is_followable(Some(false), &outcome));
        }
        outcome.kind = Kind::ControlStopped;
        if let Effects::FinalLedgerObserved {
            denied_count,
            failed_count,
            ..
        } = &mut outcome.effects
        {
            *denied_count = 0;
            *failed_count = 1;
        }
        assert!(!deploy_control_stop_is_followable(Some(false), &outcome));
        for effects in [
            Effects::Unknown,
            Effects::NotStarted,
            Effects::NoAdmittedHostEffects,
        ] {
            outcome.effects = effects;
            assert!(!deploy_control_stop_is_followable(Some(false), &outcome));
        }
    }

    struct DeploymentContinuationFixture {
        root: tempfile::TempDir,
        store: runtime::deployment::DeploymentStore,
        authority: runtime::deployment::DeploymentAuthority,
    }

    impl DeploymentContinuationFixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let store = runtime::deployment::DeploymentStore::open(root.path(), "follow").unwrap();
            let authority = runtime::deployment::DeploymentAuthority::new(
                ed25519_dalek::SigningKey::from_bytes(&[19; 32]),
            );
            Self {
                root,
                store,
                authority,
            }
        }

        fn install(&self, id: &str) {
            let directory = self.root.path().join(id);
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(directory.join("app.js"), b"console.log('ready');\n").unwrap();
            let release = serde_json::from_value(serde_json::json!({
                "schema_version": runtime::deployment::RELEASE_SCHEMA,
                "deployment": "follow",
                "release_id": id,
                "release_dir": directory.canonicalize().unwrap(),
                "entrypoint": "app.js",
                "config_sha256": format!("sha256:{}", "1".repeat(64)),
                "registry_manifest": "/registry/artifact.manifest.json",
                "publisher_public_key_path": "/keys/publisher.pub",
                "approval": {
                    "manifest_path": "/registry/artifact.manifest.json",
                    "manifest_sha256": format!("sha256:{}", "2".repeat(64)),
                    "publisher_public_key_hex": "3".repeat(64),
                    "identity": {
                        "publisher_key_id": "key",
                        "publisher_id": "publisher",
                        "name": "app",
                        "version": id,
                        "artifact_sha256": format!("sha256:{}", "4".repeat(64)),
                    },
                    "capsule_digest": format!("sha256:{}", "5".repeat(64)),
                    "graph_input_hash": format!("sha256:{}", "6".repeat(64)),
                    "entrypoint": "app.js",
                    "additional_conditions": [],
                    "contained_symlinks": false,
                },
                "engine_compatibility": "franken-node/test",
                "installed_at_epoch_secs": 10,
            }))
            .unwrap();
            let lock = self.store.lock().unwrap();
            self.store
                .install_release(&lock, &self.authority, release)
                .unwrap();
        }

        fn activate(&self, id: &str) {
            let lock = self.store.lock().unwrap();
            self.store
                .activate(
                    &lock,
                    &self.authority,
                    id,
                    runtime::deployment::ActivationReason::Operator,
                    Some("operator"),
                    None,
                    current_unix_secs(),
                )
                .unwrap();
        }

        fn args(&self, follow: bool, max_runs: u32) -> cli::DeploySuperviseArgs {
            cli::DeploySuperviseArgs {
                name: "follow".to_owned(),
                probe_rollback: None,
                max_runs,
                post_rollback_probes: 1,
                e_process_alpha: 0.05,
                cooldown_ms: 0,
                retire_on_activation: false,
                follow_activation: follow,
                json: true,
                app_args: Vec::new(),
            }
        }
    }

    #[test]
    fn deploy_supervise_follows_committed_activation_with_fresh_admission() {
        let fixture = DeploymentContinuationFixture::new();
        fixture.install("old");
        fixture.install("new");
        fixture.activate("old");
        let verified = std::cell::RefCell::new(Vec::new());
        let mut started = Vec::new();
        let (report, code) = supervise_deploy_runs_with(
            &fixture.store,
            &fixture.authority,
            &fixture.args(true, 2),
            &|release| {
                verified.borrow_mut().push(release.release_id.clone());
                Ok(())
            },
            &mut |_, release| {
                started.push(release.release_id.clone());
                if release.release_id == "old" {
                    fixture.activate("new");
                    Ok((
                        DeployRunVerdict::ActivationRetired {
                            receipt_id: "native-session:retired".to_owned(),
                        },
                        1,
                        serde_json::json!({}),
                    ))
                } else {
                    Ok((
                        DeployRunVerdict::Healthy {
                            receipt_id: "native-session:replacement".to_owned(),
                        },
                        0,
                        serde_json::json!({}),
                    ))
                }
            },
        )
        .unwrap();
        assert_eq!(code, 0, "{report}");
        assert_eq!(started, ["old", "new"]);
        assert_eq!(*verified.borrow(), ["old", "new"]);
        assert_eq!(report["phase"], "healthy");
        assert_eq!(report["follow_activation"], true);
        assert_eq!(report["retire_on_activation"], true);
        assert_eq!(report["attempts_executed"], 2);
        assert_eq!(report["attempts"][0]["verdict"], "activation_retired");
        assert_eq!(
            report["attempts"][0]["successor_attempt"]["release_id"],
            "new"
        );
        assert_eq!(
            report["attempts"][0]["successor_attempt"]["activation_sequence"],
            2
        );
        assert!(report["recovery"].is_null());
        assert!(report["e_process_monitor"].is_null());
    }

    #[test]
    fn deploy_supervise_follow_refuses_new_release_when_current_admission_fails() {
        let fixture = DeploymentContinuationFixture::new();
        fixture.install("old");
        fixture.install("revoked");
        fixture.activate("old");
        let mut starts = 0;
        let (report, code) = supervise_deploy_runs_with(
            &fixture.store,
            &fixture.authority,
            &fixture.args(true, 2),
            &|release| {
                anyhow::ensure!(
                    release.release_id != "revoked",
                    "current publisher trust revoked"
                );
                Ok(())
            },
            &mut |_, release| {
                starts += 1;
                assert_eq!(release.release_id, "old");
                fixture.activate("revoked");
                Ok((
                    DeployRunVerdict::ActivationRetired {
                        receipt_id: "native-session:retired".to_owned(),
                    },
                    1,
                    serde_json::json!({}),
                ))
            },
        )
        .unwrap();
        assert_eq!(starts, 1);
        assert_eq!(code, 1);
        assert_eq!(report["phase"], "activation_follow_refused");
        assert_eq!(report["attempts_executed"], 1);
        assert!(
            report["continuation_error"]
                .as_str()
                .unwrap()
                .contains("current publisher trust revoked")
        );
        assert!(report["attempts"][0].get("successor_attempt").is_none());
    }

    #[test]
    fn deploy_supervise_follow_retains_retirement_when_successor_spawn_is_refused() {
        let fixture = DeploymentContinuationFixture::new();
        fixture.install("old");
        fixture.install("new");
        fixture.activate("old");
        let mut starts = 0;
        let (report, code) = supervise_deploy_runs_with(
            &fixture.store,
            &fixture.authority,
            &fixture.args(true, 2),
            &|_| Ok(()),
            &mut |_, release| {
                starts += 1;
                if release.release_id == "old" {
                    fixture.activate("new");
                    return Ok((
                        DeployRunVerdict::ActivationRetired {
                            receipt_id: "native-session:retired".to_owned(),
                        },
                        1,
                        serde_json::json!({}),
                    ));
                }
                anyhow::bail!("activation changed at final child spawn")
            },
        )
        .unwrap();
        assert_eq!(starts, 2);
        assert_eq!(code, 1);
        assert_eq!(report["phase"], "activation_follow_refused");
        assert_eq!(report["attempts_executed"], 1);
        assert_eq!(
            report["attempts"][0]["retirement_receipt_id"],
            "native-session:retired"
        );
        let successor = &report["attempts"][0]["successor_attempt"];
        assert_eq!(successor["release_id"], "new");
        assert_eq!(successor["activation_sequence"], 2);
        assert!(
            successor["supervision_error"]
                .as_str()
                .unwrap()
                .contains("activation changed at final child spawn")
        );
        assert!(
            report["continuation_error"]
                .as_str()
                .unwrap()
                .contains("activation changed at final child spawn")
        );
    }

    #[test]
    fn deploy_supervise_rollback_refusal_distinguishes_changed_signed_activation() {
        let fixture = DeploymentContinuationFixture::new();
        fixture.install("old");
        fixture.install("new");
        fixture.activate("old");
        let pin = fixture.store.active(&fixture.authority).unwrap().unwrap();
        assert_eq!(
            deploy_rollback_refusal_phase(&fixture.store, &fixture.authority, &pin),
            "post_rollback_restart_refused"
        );
        fixture.activate("new");
        assert_eq!(
            deploy_rollback_refusal_phase(&fixture.store, &fixture.authority, &pin),
            "post_rollback_activation_changed"
        );
    }

    #[test]
    fn deploy_supervise_follow_preserves_opt_in_budget_and_retirement_boundaries() {
        for (follow, max_runs, retired, change_activation, expected_phase) in [
            (false, 2, true, true, "activation_interrupted"),
            (true, 1, true, true, "activation_follow_budget_exhausted"),
            (true, 2, false, true, "activation_follow_refused"),
            (true, 2, true, false, "activation_follow_refused"),
        ] {
            let fixture = DeploymentContinuationFixture::new();
            fixture.install("old");
            fixture.install("new");
            fixture.activate("old");
            let mut starts = 0;
            let (report, code) = supervise_deploy_runs_with(
                &fixture.store,
                &fixture.authority,
                &fixture.args(follow, max_runs),
                &|_| Ok(()),
                &mut |_, release| {
                    starts += 1;
                    assert_eq!(release.release_id, "old");
                    if change_activation {
                        fixture.activate("new");
                    }
                    let verdict = if retired {
                        DeployRunVerdict::ActivationRetired {
                            receipt_id: "native-session:retired".to_owned(),
                        }
                    } else {
                        DeployRunVerdict::ActivationInterrupted
                    };
                    Ok((verdict, 1, serde_json::json!({})))
                },
            )
            .unwrap();
            assert_eq!(starts, 1, "{report}");
            assert_eq!(code, 1, "{report}");
            assert_eq!(report["phase"], expected_phase, "{report}");
            assert_eq!(report["attempts_executed"], 1);
            assert!(report["attempts"][0].get("successor_attempt").is_none());
        }
    }

    #[test]
    fn deploy_supervise_rollback_probes_cannot_certify_changed_or_reactivated_release() {
        use runtime::deployment::{
            CrashLoopAction, CrashLoopEvidence, DeploymentPolicy, HealthEvent, POLICY_SCHEMA,
            RestartPolicy,
        };
        for case in ["replaced", "reactivated", "crash", "replay"] {
            let same_release = case == "reactivated";
            let fixture = DeploymentContinuationFixture::new();
            for id in ["good", "bad", "operator-release"] {
                fixture.install(id);
            }
            fixture.activate("good");
            {
                let lock = fixture.store.lock().unwrap();
                fixture
                    .store
                    .record_health(
                        &lock,
                        &fixture.authority,
                        "good",
                        HealthEvent::HealthyRun {
                            receipt_id: "previous-healthy".to_owned(),
                            observed_at_epoch_secs: current_unix_secs(),
                        },
                    )
                    .unwrap();
                fixture
                    .store
                    .set_policy(
                        &lock,
                        &fixture.authority,
                        DeploymentPolicy {
                            schema_version: POLICY_SCHEMA.to_owned(),
                            deployment: "follow".to_owned(),
                            on_crash_loop: CrashLoopAction::Rollback,
                            restart: RestartPolicy::Automatic,
                            operator_id: "operator".to_owned(),
                            set_at_epoch_secs: current_unix_secs(),
                        },
                    )
                    .unwrap();
            }
            fixture.activate("bad");
            let mut args = fixture.args(true, 4);
            args.post_rollback_probes = 2;
            let mut healthy_probes = 0;
            let (report, code) = supervise_deploy_runs_with(
                &fixture.store,
                &fixture.authority,
                &args,
                &|_| Ok(()),
                &mut |_, release| {
                    if release.release_id == "bad" || case == "crash" {
                        return Ok((
                            DeployRunVerdict::CrashLoop(CrashLoopEvidence {
                                session_nonce: uuid::Uuid::now_v7().to_string(),
                                entrypoint: release
                                    .release_dir
                                    .join(&release.entrypoint)
                                    .to_string_lossy()
                                    .into_owned(),
                                observed_at_epoch_secs: current_unix_secs(),
                                crashes_in_window: 3,
                                threshold: 3,
                                window_secs: 300,
                                safe_mode_state_path: release
                                    .release_dir
                                    .join(".franken-node/safe-mode/state.json")
                                    .to_string_lossy()
                                    .into_owned(),
                            }),
                            1,
                            serde_json::json!({}),
                        ));
                    }
                    assert_eq!(release.release_id, "good");
                    healthy_probes += 1;
                    if healthy_probes == 2 && case != "replay" {
                        fixture.activate(if same_release {
                            "good"
                        } else {
                            "operator-release"
                        });
                    }
                    Ok((
                        DeployRunVerdict::Healthy {
                            receipt_id: if case == "replay" {
                                "previous-healthy".to_owned()
                            } else {
                                format!("native-session:probe-{healthy_probes}")
                            },
                        },
                        0,
                        serde_json::json!({}),
                    ))
                },
            )
            .unwrap();
            assert_eq!(code, 1, "{report}");
            assert!(report["restored_activation"].is_null());
            assert!(report["recovery_stage"].is_null());
            if case == "replay" {
                assert_eq!(report["phase"], "post_rollback_verification_refused");
                assert_eq!(report["attempts_executed"], 2);
                assert_eq!(report["e_process_monitor"]["healthy_runs"], 0);
                assert!(
                    report["continuation_error"]
                        .as_str()
                        .unwrap()
                        .contains("reused an earlier health receipt")
                );
                continue;
            }
            if case == "crash" {
                assert_eq!(report["phase"], "post_rollback_degraded_rejected");
                assert_eq!(report["attempts_executed"], 2);
                let good = fixture.store.health(&fixture.authority, "good").unwrap();
                assert!(matches!(
                    good.events.last(),
                    Some(HealthEvent::CrashLoop { .. })
                ));
                assert_eq!(
                    fixture.store.recoveries(&fixture.authority).unwrap().len(),
                    1
                );
                continue;
            }
            assert_eq!(
                report["phase"], "post_rollback_activation_changed",
                "{report}"
            );
            assert_eq!(report["attempts_executed"], 3);
            assert_eq!(report["e_process_monitor"]["release_id"], "good");
            assert_eq!(report["e_process_monitor"]["healthy_runs"], 1);
            assert_eq!(report["e_process_monitor"]["state"], "observing");
            let active = fixture.store.active(&fixture.authority).unwrap().unwrap();
            assert_eq!(active.sequence, 4);
            assert_eq!(
                active.release_id,
                if same_release {
                    "good"
                } else {
                    "operator-release"
                }
            );
            assert_eq!(active.recovery_sequence, None);
        }
    }

    use crate::ops::telemetry_bridge::{
        BridgeLifecycleState, RuntimeTelemetryEvent, TelemetryRuntimeReport,
    };
    use frankenengine_node::supply_chain::trust_card::fixture_registry;
    use serde_json::{Map, Value};
    use tempfile::TempDir;

    fn write_demo_project(root: &Path, dependencies: &[(&str, &str)]) {
        let deps = dependencies
            .iter()
            .map(|(name, version)| (name.to_string(), Value::String((*version).to_string())))
            .collect::<Map<String, Value>>();
        let manifest = serde_json::json!({
            "name": "trust-gate-demo",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": deps,
        });
        std::fs::write(
            root.join("package.json"),
            serde_json::to_string_pretty(&manifest).expect("manifest"),
        )
        .expect("write package.json");
        std::fs::write(root.join("index.js"), "console.log('hello');\n").expect("write entrypoint");
    }

    fn write_fixture_registry_to(root: &Path) {
        let registry = fixture_registry(1_000).expect("fixture registry");
        let path = supply_chain::trust_card_registry_store::registry_snapshot_path(root);
        registry
            .persist_authoritative_state(&path)
            .expect("persist trust registry");
    }

    fn fixture_trust_config(policy_mode: Profile) -> config::Config {
        let mut cfg = config::Config::for_profile(policy_mode);
        cfg.trust.registry_signing_key =
            Some(BASE64_STANDARD.encode(b"franken-node-trust-card-registry-key-v1"));
        cfg.security
            .authorized_api_keys
            .insert("test-api-key".to_string());
        cfg
    }

    fn evaluate_preflight(root: &Path, policy_mode: Profile) -> RunPreFlightReport {
        evaluate_run_trust_preflight(
            root,
            &RunProjectPaths::resolve(root, root).expect("run project authority"),
            policy_mode,
            &fixture_trust_config(policy_mode),
            None,
            2_000,
        )
        .expect("preflight report")
    }

    fn temp_name_leftovers<F>(dir: &Path, mut predicate: F) -> Vec<String>
    where
        F: FnMut(&str) -> bool,
    {
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if predicate(&name) {
                leftovers.push(name.to_string());
            }
        }
        leftovers.sort();
        leftovers
    }

    fn sample_ssrf_telemetry_report() -> TelemetryRuntimeReport {
        TelemetryRuntimeReport {
            final_state: BridgeLifecycleState::Stopped,
            bridge_id: "bridge-1".to_string(),
            accepted_total: 1,
            persisted_total: 1,
            shed_total: 0,
            dropped_total: 0,
            retry_total: 0,
            drain_completed: true,
            drain_duration_ms: 10,
            telemetry_events: vec![RuntimeTelemetryEvent {
                timestamp: "2026-04-09T15:00:02Z".to_string(),
                event_type: "policy_check".to_string(),
                payload: serde_json::json!({
                    "blocked": true,
                    "detail": "blocked outbound request because ssrf metadata probe matched policy",
                    "rule": "ssrf",
                }),
            }],
            recent_events: Vec::new(),
        }
    }

    fn sample_dispatch_report(
        app_path: &Path,
        started_at_utc: &str,
        finished_at_utc: &str,
        telemetry: Option<TelemetryRuntimeReport>,
    ) -> ops::engine_dispatcher::RunDispatchReport {
        ops::engine_dispatcher::RunDispatchReport {
            runtime: "franken_engine".to_string(),
            runtime_path: "/usr/local/bin/franken-engine".to_string(),
            target: app_path.display().to_string(),
            working_dir: RunProjectPaths::resolve(
                app_path,
                &std::env::current_dir().expect("current directory"),
            )
            .expect("run project root")
            .project_root()
            .display()
            .to_string(),
            used_fallback_runtime: false,
            started_at_utc: started_at_utc.to_string(),
            finished_at_utc: finished_at_utc.to_string(),
            duration_ms: 5_000,
            exit_code: Some(0),
            terminated_by_signal: false,
            telemetry,
            captured_output: ops::engine_dispatcher::CapturedProcessOutput {
                stdout: String::new(),
                stderr: String::new(),
            },
            host_effect_ledger: None,
            native_replay: None,
            #[cfg(feature = "engine")]
            runtime_evidence_identity_capture: None,
            #[cfg(feature = "engine")]
            runtime_evidence_identity_capture_path: None,
            sentinel: None,
            engine_decision: None,
            invocation_settings: None,
        }
    }

    #[test]
    fn trust_gate_skips_when_package_manifest_missing() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::write(tmp.path().join("index.js"), "console.log('standalone');\n")
            .expect("write executable target without a package manifest");
        let report = evaluate_preflight(tmp.path(), Profile::Balanced);

        match &report.verdict {
            PreFlightVerdict::Skipped { reason } => {
                assert!(reason.contains("package.json not found"));
            }
            other => panic!("expected skipped verdict, got {other:?}"),
        }
        assert_eq!(report.receipt.decision, Decision::Escalated);
    }

    #[test]
    fn trust_gate_skips_missing_registry_first_run() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);

        let legacy_report = evaluate_preflight(tmp.path(), Profile::LegacyRisky);
        match &legacy_report.verdict {
            PreFlightVerdict::Skipped { reason } => {
                assert!(reason.contains("authoritative trust registry missing"));
                assert!(reason.contains("franken-node init --profile legacy-risky"));
            }
            other => panic!("expected skipped verdict in legacy-risky mode, got {other:?}"),
        }

        let strict_report = evaluate_preflight(tmp.path(), Profile::Strict);
        match &strict_report.verdict {
            PreFlightVerdict::Blocked {
                reason, violations, ..
            } => {
                assert!(reason.contains("authoritative trust registry missing"));
                assert!(reason.contains("franken-node init --profile strict"));
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.kind == TrustViolationKind::RegistryMissing)
                );
            }
            other => panic!("expected blocked verdict in strict mode, got {other:?}"),
        }
        assert!(tmp.path().join(".franken-node/state").is_dir());
    }

    #[test]
    fn trust_gate_blocks_revoked_dependency_in_strict() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);
        write_fixture_registry_to(tmp.path());

        let report = evaluate_preflight(tmp.path(), Profile::Strict);

        match &report.verdict {
            PreFlightVerdict::Blocked {
                reason,
                violations,
                results,
                ..
            } => {
                assert!(reason.contains("blocking trust findings detected"));
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.kind == TrustViolationKind::Revoked)
                );
                assert!(
                    results
                        .iter()
                        .any(|result| result.status == RunDependencyTrustStatus::Revoked)
                );
            }
            other => panic!("expected blocked verdict, got {other:?}"),
        }
        assert_eq!(report.receipt.decision, Decision::Denied);
    }

    #[test]
    fn trust_gate_blocks_quarantined_dependency_in_balanced() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());

        let registry_path =
            supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path());
        let mut registry = TrustCardRegistry::load_authoritative_state(
            &registry_path,
            60,
            2_000,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("load");
        registry
            .update(
                "npm:@acme/auth-guard",
                TrustCardMutation {
                    certification_level: None,
                    revocation_status: None,
                    active_quarantine: Some(true),
                    reputation_score_basis_points: None,
                    reputation_trend: Some(ReputationTrend::Declining),
                    user_facing_risk_assessment: Some(RiskAssessment {
                        level: RiskLevel::High,
                        summary: "temporarily quarantined for operator review".to_string(),
                    }),
                    last_verified_timestamp: Some("2026-02-20T12:02:00Z".to_string()),
                    evidence_refs: None,
                },
                2_001,
                "trace-test-quarantine",
            )
            .expect("update");
        registry
            .persist_authoritative_state(&registry_path)
            .expect("persist updated registry");

        let report = evaluate_preflight(tmp.path(), Profile::Balanced);

        match &report.verdict {
            PreFlightVerdict::Blocked { violations, .. } => {
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.kind == TrustViolationKind::Quarantined)
                );
            }
            other => panic!("expected blocked verdict, got {other:?}"),
        }
    }

    #[test]
    fn trust_gate_warns_on_untracked_dependency_in_balanced() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("left-pad", "^1.3.0")]);
        write_fixture_registry_to(tmp.path());

        let report = evaluate_preflight(tmp.path(), Profile::Balanced);

        match &report.verdict {
            PreFlightVerdict::Passed {
                checked,
                warnings,
                results,
            } => {
                assert_eq!(*checked, 1);
                assert_eq!(warnings.len(), 1);
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].status, RunDependencyTrustStatus::Untracked);
            }
            other => panic!("expected passed verdict, got {other:?}"),
        }
    }

    #[test]
    fn trust_scan_uses_project_configured_registry_signing_key() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("left-pad", "^1.3.0")]);

        let mut custom_config = config::Config::for_profile(Profile::Balanced);
        custom_config.trust.registry_signing_key = Some(BASE64_STANDARD.encode([0xA5_u8; 32]));
        custom_config
            .security
            .authorized_api_keys
            .insert("test-api-key".to_string());
        std::fs::write(
            tmp.path().join("franken_node.toml"),
            custom_config.to_toml().expect("serialize config"),
        )
        .expect("write config");

        let first = run_trust_scan(tmp.path(), false, false, false).expect("first trust scan");
        assert_eq!(first.created_cards, 1);
        assert_eq!(first.skipped_existing, 0);

        let second = run_trust_scan(tmp.path(), false, false, false).expect("second trust scan");
        assert_eq!(second.created_cards, 0);
        assert_eq!(second.skipped_existing, 1);

        let registry_path =
            supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path());
        let default_config = fixture_trust_config(Profile::Balanced);
        let default_key_load = TrustCardRegistry::load_authoritative_state_from_config(
            &registry_path,
            &default_config.trust,
            2_000,
            SnapshotSourceContext::TrustedFile,
        );
        assert!(
            default_key_load.is_err(),
            "registry signed with project config key must reject default-key validation"
        );
    }

    #[test]
    fn trust_gate_legacy_risky_blocks_revoked_dependency_fail_closed() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);
        write_fixture_registry_to(tmp.path());

        let report = evaluate_preflight(tmp.path(), Profile::LegacyRisky);

        match &report.verdict {
            PreFlightVerdict::Blocked {
                reason,
                violations,
                results,
                ..
            } => {
                assert!(reason.contains("blocking trust findings detected"));
                assert_eq!(violations.len(), 1);
                assert_eq!(violations[0].kind, TrustViolationKind::Revoked);
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].status, RunDependencyTrustStatus::Revoked);
            }
            other => panic!(
                "expected blocked verdict for revoked dependency in legacy-risky mode, got {other:?}"
            ),
        }
        assert_eq!(report.receipt.decision, Decision::Denied);
    }

    #[test]
    fn trust_gate_legacy_risky_revocation_regression_test() {
        // Regression test for bd-2ak3z: ensure revoked dependencies are blocked
        // even in legacy-risky mode (fail-closed against revocation)
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@beta/telemetry-bridge", "^0.9.1")]);
        write_fixture_registry_to(tmp.path());

        let report = evaluate_preflight(tmp.path(), Profile::LegacyRisky);

        // Revoked dependency must be rejected even in legacy-risky mode
        assert!(matches!(report.verdict, PreFlightVerdict::Blocked { .. }));
        assert_eq!(report.receipt.decision, Decision::Denied);

        if let PreFlightVerdict::Blocked { violations, .. } = &report.verdict {
            assert!(
                violations
                    .iter()
                    .any(|v| v.kind == TrustViolationKind::Revoked)
            );
        }
    }

    #[test]
    fn trust_gate_blocks_corrupt_registry_in_balanced() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        ensure_state_dir(tmp.path()).expect("state dir");
        let registry_path =
            supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path());
        std::fs::write(&registry_path, "{ definitely not json\n").expect("write corrupt registry");

        let report = evaluate_preflight(tmp.path(), Profile::Balanced);

        match &report.verdict {
            PreFlightVerdict::Blocked { violations, .. } => {
                assert_eq!(violations.len(), 1);
                assert_eq!(violations[0].kind, TrustViolationKind::RegistryCorrupt);
            }
            other => panic!("expected blocked verdict, got {other:?}"),
        }

        let rendered = serde_json::to_value(&report).expect("json");
        assert_eq!(rendered["verdict"]["status"], "blocked");
        assert_eq!(rendered["receipt"]["decision"], "denied");
    }

    #[test]
    fn run_receipt_id_and_hash_are_deterministic_for_same_inputs() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());

        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let dispatch = sample_dispatch_report(
            tmp.path(),
            "2026-04-09T15:00:00Z",
            "2026-04-09T15:00:05Z",
            Some(sample_ssrf_telemetry_report()),
        );
        let ssrf_violations = extract_ssrf_violations(&dispatch);

        let first = build_run_execution_receipt(
            tmp.path(),
            "balanced",
            Profile::Balanced,
            &preflight,
            &dispatch,
            ssrf_violations.clone(),
            Vec::new(),
            None,
            None,
            None,
            None,
        )
        .expect("first receipt");
        let second = build_run_execution_receipt(
            tmp.path(),
            "balanced",
            Profile::Balanced,
            &preflight,
            &dispatch,
            ssrf_violations,
            Vec::new(),
            None,
            None,
            None,
            None,
        )
        .expect("second receipt");

        assert_eq!(first.core.receipt_id, second.core.receipt_id);
        assert_eq!(first.receipt_hash, second.receipt_hash);
        assert_v1_run_receipt(&first);
    }

    fn full_v1_receipt_hash(core: &RunExecutionReceiptCore) -> String {
        let body = serde_json::to_string(core).unwrap();
        let digest = sha2::Sha256::digest(format!("run_execution_receipt_v1:{body}"));
        format!("sha256:{}", hex::encode(digest))
    }

    // Reconstruct both v1 preimages by fully serializing the typed core.
    // Decode the issued UUID and compare its bits independently of the issuer.
    fn assert_v1_run_receipt(receipt: &RunExecutionReceipt) {
        let mut blank = receipt.core.clone();
        blank.receipt_id.clear();
        let body = serde_json::to_string(&blank).unwrap();
        let seed = sha2::Sha256::digest(format!("run_execution_receipt_identity_v1:{body}"));
        let id = sha2::Sha256::digest(format!("sha256:{}", hex::encode(seed)));
        let first = u128::from_be_bytes(id[..16].try_into().unwrap());
        let expected = (first & !((15u128 << 76) | (3u128 << 62))) | (8u128 << 76) | (2u128 << 62);
        let uuid = uuid::Uuid::parse_str(&receipt.core.receipt_id).unwrap();
        assert_eq!(uuid.as_u128(), expected);
        assert_eq!(receipt.core.receipt_id, uuid.hyphenated().to_string());
        assert_eq!(receipt.receipt_hash, full_v1_receipt_hash(&receipt.core));
    }

    fn issued_run_id(core: &RunExecutionReceiptCore) -> String {
        let receipt = issue_run_execution_receipt(core.clone()).unwrap();
        assert_v1_run_receipt(&receipt);
        receipt.core.receipt_id
    }

    #[test]
    fn run_receipt_id_and_hash_match_v1_for_escaped_nested_and_resized_payloads() {
        for size in [0, 1, 4095, 4096, 4097, 65_537] {
            let mut core = sample_failed_run_receipt_core();
            core.app_path = "guest/🦀\n\"receipt_id\":\"\"".to_string();
            core.execution_failure = Some(format!("{}\0\\\nλ", "x".repeat(size)));
            core.compat_preflight = Some(serde_json::json!({
                "receipt_id": "",
                "nested": [{"receipt_id": "still here", "other": null}, false, u64::MAX]
            }));
            let mut expected = core.clone();
            let mut issued = issue_run_execution_receipt(core).unwrap();
            assert_v1_run_receipt(&issued);
            expected.receipt_id.clone_from(&issued.core.receipt_id);
            assert_eq!(issued.core, expected);

            // An incident is attached after issuance, without changing the ID.
            issued.core.incident_capture = Some(RunIncidentCaptureRef {
                incident_id: "incident-1".to_string(),
                evidence_path: "incidents/incident-1/λ.json".to_string(),
            });
            let updated = compute_run_execution_receipt_hash(&issued.core).unwrap();
            assert_ne!(issued.receipt_hash, updated);
            assert_eq!(updated, full_v1_receipt_hash(&issued.core));
        }
    }

    fn sample_failed_run_receipt_core() -> RunExecutionReceiptCore {
        RunExecutionReceiptCore {
            receipt_id: "01950fa2-7738-8000-8000-000000000001".to_string(),
            schema_version: RUN_EXECUTION_RECEIPT_SCHEMA_VERSION.to_string(),
            app_path: "/project/index.js".to_string(),
            policy_mode: "balanced".to_string(),
            profile: "balanced".to_string(),
            start_time_utc: "2026-10-07T12:00:00Z".to_string(),
            end_time_utc: "2026-10-07T12:00:01Z".to_string(),
            duration_ms: 1_000,
            exit_code: Some(1),
            execution_failure: Some("guest threw after a denied host effect".to_string()),
            #[cfg(feature = "engine")]
            interruption_evidence: None,
            runtime_used: "franken_engine".to_string(),
            runtime_version: None,
            parser_budget: None,
            process_shape_read_allowed: None,
            filesystem_write_policy: None,
            host_policy: None,
            write_refusal: None,
            execution_limits: None,
            native_replay_payload_sha256: None,
            native_module_graph: None,
            package_attribution: None,
            declassification_receipts: Vec::new(),
            preflight_verdict: PreFlightVerdict::Passed {
                checked: 0,
                warnings: Vec::new(),
                results: Vec::new(),
            },
            telemetry_summary: None,
            ssrf_violations: Vec::new(),
            lockstep_verdict: None,
            compat_preflight: None,
            violation_count: 0,
            auto_quarantined_extensions: Vec::new(),
            sentinel_enforcement: None,
            incident_capture: None,
        }
    }

    #[cfg(feature = "engine")]
    #[test]
    fn failed_run_receipt_preserves_reported_invocation_settings_without_a_decision() {
        use ops::engine_dispatcher::{
            EngineDispatcher, EngineExecutionLimitsReport, NativeInvocationSettings,
        };

        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());
        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let mut config = config::Config::for_profile(Profile::Balanced);
        config.runtime.max_instructions = Some(123_456);
        let runtime = EngineDispatcher::map_config_to_runtime_config_for_tests(&config);
        let expected = NativeInvocationSettings {
            parser_budget: config::RuntimeParseBudget {
                max_source_bytes: 900_007,
                max_token_count: 100_003,
                ..config.runtime.effective_parse_budget(config.profile)
            },
            execution_limits: EngineExecutionLimitsReport::from_execution_config(
                &runtime.execution,
            ),
            process_shape_read_allowed: true,
            filesystem_write_policy: Some(ops::engine_dispatcher::FilesystemWritePolicyReport {
                granted: false,
                roots: BTreeSet::new(),
                files: BTreeSet::from(["report.txt".to_owned()]),
            }),
            host_policy: Some(ops::engine_dispatcher::HostPolicyReport {
                capabilities: BTreeSet::from(["env_read".to_owned()]),
                environment_names_sha256: Some("12".repeat(32)),
                publisher_ceiling_sha256: Some("34".repeat(32)),
            }),
            write_refusal: Some(ops::engine_dispatcher::NativeWriteRefusal::CapabilityGate),
            parser_refusal: None,
            #[cfg(feature = "engine")]
            guest_exception: None,
        };
        let failure = anyhow::anyhow!("guest failed after invocation");

        for settings in [None, Some(expected)] {
            let mut dispatch = sample_dispatch_report(
                tmp.path(),
                "2026-04-09T15:00:00Z",
                "2026-04-09T15:00:05Z",
                None,
            );
            dispatch.exit_code = Some(1);
            dispatch.invocation_settings = settings.clone();
            assert!(dispatch.engine_decision.is_none());
            let receipt = build_run_execution_receipt(
                tmp.path(),
                "balanced",
                Profile::Balanced,
                &preflight,
                &dispatch,
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                Some(&failure),
            )
            .expect("failed receipt");
            assert_eq!(receipt.core.exit_code, Some(1));
            assert_eq!(
                receipt.core.execution_failure.as_deref(),
                Some("guest failed after invocation")
            );
            assert_eq!(
                receipt.core.parser_budget,
                settings.as_ref().map(|value| value.parser_budget)
            );
            assert_eq!(
                receipt.core.execution_limits,
                settings.as_ref().map(|value| value.execution_limits)
            );
            assert_eq!(
                receipt.core.process_shape_read_allowed,
                settings
                    .as_ref()
                    .map(|value| value.process_shape_read_allowed)
            );
            assert_eq!(
                receipt.core.write_refusal,
                settings.as_ref().and_then(|value| value.write_refusal)
            );
            assert_eq!(
                receipt.core.host_policy.as_ref(),
                settings
                    .as_ref()
                    .and_then(|value| value.host_policy.as_ref())
            );
            assert_eq!(
                receipt.core.filesystem_write_policy,
                settings.and_then(|value| value.filesystem_write_policy)
            );
            assert!(
                receipt
                    .core
                    .execution_limits
                    .is_none_or(|limits| limits.selected_lane.is_none())
            );
        }
    }

    #[test]
    fn process_shape_grant_is_bound_to_run_receipt_hash_and_identity() {
        let mut core = sample_failed_run_receipt_core();
        let mut hashes = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for grant in [None, Some(false), Some(true)] {
            core.process_shape_read_allowed = grant;
            hashes.insert(compute_run_execution_receipt_hash(&core).expect("receipt hash"));
            ids.insert(issued_run_id(&core));
        }
        assert_eq!(hashes.len(), 3, "unknown, denied, and allowed are distinct");
        assert_eq!(ids.len(), 3, "grant changes cannot reuse a run identity");
    }

    #[test]
    fn effective_host_policy_is_bound_to_run_identity_even_for_a_failed_guest() {
        let mut core = sample_failed_run_receipt_core();
        let mut ids = BTreeSet::from([issued_run_id(&core)]);
        let mut hashes = BTreeSet::from([compute_run_execution_receipt_hash(&core).unwrap()]);
        for (environment, ceiling, granted) in [
            (None, None, false),
            (Some("11"), None, false),
            (Some("11"), None, true),
            (Some("11"), Some("33"), true),
            (Some("22"), Some("33"), true),
        ] {
            core.host_policy = Some(ops::engine_dispatcher::HostPolicyReport {
                capabilities: if granted {
                    BTreeSet::from(["env_read".to_owned()])
                } else {
                    BTreeSet::new()
                },
                environment_names_sha256: environment.map(|tag| tag.repeat(32)),
                publisher_ceiling_sha256: ceiling.map(|tag| tag.repeat(32)),
            });
            assert!(ids.insert(issued_run_id(&core)));
            assert!(hashes.insert(compute_run_execution_receipt_hash(&core).unwrap()));
        }
    }

    #[test]
    fn filesystem_write_scope_is_bound_to_run_receipt_hash_and_identity() {
        use ops::engine_dispatcher::FilesystemWritePolicyReport;
        let mut core = sample_failed_run_receipt_core();
        assert!(
            serde_json::to_value(&core)
                .unwrap()
                .get("filesystem_write_policy")
                .is_none()
        );
        let mut hashes = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for policy in [
            None,
            Some(FilesystemWritePolicyReport {
                granted: false,
                roots: BTreeSet::new(),
                files: BTreeSet::new(),
            }),
            Some(FilesystemWritePolicyReport {
                granted: true,
                roots: BTreeSet::new(),
                files: BTreeSet::new(),
            }),
            Some(FilesystemWritePolicyReport {
                granted: true,
                roots: BTreeSet::from(["out".to_owned()]),
                files: BTreeSet::new(),
            }),
            Some(FilesystemWritePolicyReport {
                granted: true,
                roots: BTreeSet::from(["cache".to_owned()]),
                files: BTreeSet::new(),
            }),
            Some(FilesystemWritePolicyReport {
                granted: false,
                roots: BTreeSet::from(["out".to_owned()]),
                files: BTreeSet::new(),
            }),
            Some(FilesystemWritePolicyReport {
                granted: true,
                roots: BTreeSet::new(),
                files: BTreeSet::from(["out".to_owned()]),
            }),
            Some(FilesystemWritePolicyReport {
                granted: true,
                roots: BTreeSet::new(),
                files: BTreeSet::from(["cache".to_owned()]),
            }),
        ] {
            core.filesystem_write_policy = policy;
            hashes.insert(compute_run_execution_receipt_hash(&core).unwrap());
            ids.insert(issued_run_id(&core));
        }
        assert_eq!(
            hashes.len(),
            8,
            "scope removal, replacement and grant changes must alter the signed content"
        );
        assert_eq!(
            ids.len(),
            8,
            "different effective filesystem authority must not reuse a run identity"
        );
    }

    #[test]
    fn run_failure_reason_is_bound_to_receipt_hash_and_identity() {
        let core = sample_failed_run_receipt_core();
        let original_hash = compute_run_execution_receipt_hash(&core).expect("receipt hash");
        let original_id = issued_run_id(&core);
        for replacement in [None, Some("different failure".to_string())] {
            let mut tampered = core.clone();
            tampered.execution_failure = replacement;
            assert_ne!(
                compute_run_execution_receipt_hash(&tampered).expect("tampered receipt hash"),
                original_hash,
                "removing or changing the failure must change the authenticated receipt"
            );
            assert_ne!(
                issued_run_id(&tampered),
                original_id,
                "the execution failure must participate in receipt identity"
            );
        }
        let mut ordinary_exit = core;
        ordinary_exit.execution_failure = None;
        assert!(
            serde_json::to_value(&ordinary_exit)
                .expect("ordinary exit receipt")
                .get("execution_failure")
                .is_none(),
            "ordinary exits must retain their existing receipt representation"
        );
    }

    #[test]
    fn native_replay_payload_is_bound_to_run_receipt_identity() {
        let mut core = sample_failed_run_receipt_core();
        core.execution_failure = None;
        core.exit_code = Some(0);
        core.native_replay_payload_sha256 = Some("ab".repeat(32));
        let hash = compute_run_execution_receipt_hash(&core).expect("captured receipt hash");
        let id = issued_run_id(&core);
        for replacement in [None, Some("cd".repeat(32))] {
            let mut changed = core.clone();
            changed.native_replay_payload_sha256 = replacement;
            assert_ne!(compute_run_execution_receipt_hash(&changed).unwrap(), hash);
            assert_ne!(
                issued_run_id(&changed),
                id,
                "a different or missing captured execution must have a different receipt identity"
            );
        }
        core.native_replay_payload_sha256 = None;
        assert!(
            serde_json::to_value(core)
                .unwrap()
                .get("native_replay_payload_sha256")
                .is_none(),
            "ordinary runs retain their existing receipt representation"
        );
    }

    #[test]
    fn native_module_graph_and_publisher_are_bound_to_receipt_hash_and_identity() {
        use ops::engine_dispatcher::NativeModuleGraphSummary;
        use supply_chain::registry_artifact::PublisherArtifactIdentity;

        let mut core = sample_failed_run_receipt_core();
        let graph = NativeModuleGraphSummary {
            graph_input_hash: format!("sha256:{}", "ab".repeat(32)),
            entrypoint: "app.cjs".to_string(),
            modules: 2,
            routes: 1,
            contained_symlinks: false,
            script_entry: false,
            publisher_artifact: Some(PublisherArtifactIdentity {
                publisher_key_id: "publisher-key-id".to_string(),
                publisher_id: "publisher".to_string(),
                name: "application".to_string(),
                version: "1.2.3".to_string(),
                artifact_sha256: format!("sha256:{}", "cd".repeat(32)),
                runtime_authority: None,
                publisher_provenance_sha256: Some(format!("sha256:{}", "12".repeat(32))),
            }),
        };
        core.native_module_graph = Some(graph.clone());
        let original_hash = compute_run_execution_receipt_hash(&core).unwrap();
        let original_id = issued_run_id(&core);
        let mut replacements = vec![None];
        for mutate in [
            (|graph: &mut NativeModuleGraphSummary| {
                graph.graph_input_hash = format!("sha256:{}", "ef".repeat(32))
            }) as fn(&mut NativeModuleGraphSummary),
            |graph| graph.entrypoint = "other.cjs".into(),
            |graph| graph.contained_symlinks = true,
            |graph| graph.publisher_artifact = None,
            |graph| {
                graph.publisher_artifact.as_mut().unwrap().publisher_key_id = "other-key".into()
            },
            |graph| {
                graph.publisher_artifact.as_mut().unwrap().publisher_id = "other-publisher".into()
            },
            |graph| graph.publisher_artifact.as_mut().unwrap().name = "other-package".into(),
            |graph| graph.publisher_artifact.as_mut().unwrap().version = "9.9.9".into(),
            |graph| {
                graph.publisher_artifact.as_mut().unwrap().artifact_sha256 =
                    format!("sha256:{}", "01".repeat(32))
            },
            |graph| {
                graph
                    .publisher_artifact
                    .as_mut()
                    .unwrap()
                    .publisher_provenance_sha256 = None
            },
            |graph| {
                graph
                    .publisher_artifact
                    .as_mut()
                    .unwrap()
                    .publisher_provenance_sha256 = Some(format!("sha256:{}", "34".repeat(32)))
            },
        ] {
            let mut replacement = graph.clone();
            mutate(&mut replacement);
            replacements.push(Some(replacement));
        }
        for replacement in replacements {
            let mut changed = core.clone();
            changed.native_module_graph = replacement;
            assert_ne!(
                compute_run_execution_receipt_hash(&changed).unwrap(),
                original_hash,
                "source or publisher substitution must change the authenticated receipt"
            );
            assert_ne!(
                issued_run_id(&changed),
                original_id,
                "source or publisher substitution must change receipt identity"
            );
        }
        core.native_module_graph = None;
        assert!(
            serde_json::to_value(core)
                .unwrap()
                .get("native_module_graph")
                .is_none(),
            "runs without a frozen graph retain their existing receipt representation"
        );
    }

    #[test]
    fn incident_identity_keeps_zero_effect_runs_distinct_and_nonempty_chains_stable() {
        let genesis = runtime::effect_receipt::EffectReceiptChain::new().head_hash();
        let completed = run_execution_incident_id(&genesis, "zero-effect-completed");
        let failed = run_execution_incident_id(&genesis, "zero-effect-failed");
        assert_eq!(completed, "INC-RUN-9b784df9d916ac565d008f461ad138a6");
        assert_eq!(failed, "INC-RUN-fd7ec7dcb80fde64b48e34a1884babe2");
        assert_ne!(
            completed, failed,
            "the shared genesis does not identify a run"
        );
        assert_ne!(completed, run_incident_id(&genesis));
        assert_eq!(
            run_execution_incident_id(
                "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                "zero-effect-completed",
            ),
            "INC-RUN-1234567890abcdef",
            "nonempty effect-chain incident identities retain their existing format"
        );
    }

    #[test]
    fn signed_run_record_requires_its_exact_native_replay_payload() {
        use ops::native_replay::{NATIVE_REPLAY_CAPTURE_SCHEMA, NativeReplayCapture};

        let payload_json = "{\"expected\":{\"terminal_state\":\"completed\"}}";
        let capture = NativeReplayCapture {
            schema_version: NATIVE_REPLAY_CAPTURE_SCHEMA.to_string(),
            payload_json: payload_json.to_string(),
            payload_sha256: hex::encode(sha2::Sha256::digest(payload_json.as_bytes())),
        };
        let receipt = serde_json::json!({"native_replay_payload_sha256": capture.payload_sha256});
        verify_native_replay_receipt_binding(Some(&capture), &receipt)
            .expect("captured bytes and their receipt binding agree");
        verify_native_replay_receipt_binding(None, &serde_json::json!({}))
            .expect("ordinary receipt has no replay binding");
        assert!(verify_native_replay_receipt_binding(None, &receipt).is_err());
        assert!(
            verify_native_replay_receipt_binding(Some(&capture), &serde_json::json!({})).is_err()
        );

        let mut altered = capture.clone();
        altered.payload_json = "{\"substituted\":true}".to_string();
        assert!(verify_native_replay_receipt_binding(Some(&altered), &receipt).is_err());
        altered.payload_sha256 = hex::encode(sha2::Sha256::digest(altered.payload_json.as_bytes()));
        altered
            .validate()
            .expect("replacement has a valid standalone hash");
        assert!(
            verify_native_replay_receipt_binding(Some(&altered), &receipt).is_err(),
            "rehashing replacement source does not authenticate it as the recorded run"
        );
    }

    #[test]
    fn native_replay_terminal_state_must_match_signed_run_failure() {
        use ops::native_replay::{NATIVE_REPLAY_CAPTURE_SCHEMA, NativeReplayCapture};

        for (terminal_state, should_fail) in [("completed", false), ("uncaught_exception", true)] {
            let payload_json =
                format!("{{\"expected\":{{\"terminal_state\":\"{terminal_state}\"}}}}");
            let capture = NativeReplayCapture {
                schema_version: NATIVE_REPLAY_CAPTURE_SCHEMA.to_string(),
                payload_sha256: hex::encode(sha2::Sha256::digest(payload_json.as_bytes())),
                payload_json,
            };
            let completed_receipt = serde_json::json!({
                "native_replay_payload_sha256": capture.payload_sha256,
            });
            let mut failed_receipt = completed_receipt.clone();
            failed_receipt["execution_failure"] = serde_json::json!("uncaught guest exception");
            assert_eq!(
                verify_native_replay_receipt_binding(Some(&capture), &completed_receipt).is_err(),
                should_fail,
                "{terminal_state} must match a successful receipt only for completed execution"
            );
            assert_eq!(
                verify_native_replay_receipt_binding(Some(&capture), &failed_receipt).is_ok(),
                should_fail,
                "{terminal_state} must match a failed receipt only for a captured exception"
            );
            for invalid in [
                serde_json::Value::Null,
                serde_json::json!(""),
                serde_json::json!(false),
            ] {
                failed_receipt["execution_failure"] = invalid;
                assert!(
                    verify_native_replay_receipt_binding(Some(&capture), &failed_receipt).is_err()
                );
            }
        }
    }

    #[cfg(feature = "engine")]
    #[test]
    fn run_interruption_journal_is_bound_to_receipt_hash_and_identity() {
        use ops::engine_dispatcher::{
            NativeEffectInterruptionEvidence, NativeEffectWalEntry, NativeEffectWalState,
        };

        let journal = NativeEffectInterruptionEvidence {
            schema_version: "franken-node/native-effect-interruption-evidence/v1".to_string(),
            session_nonce: "parent-session-1".to_string(),
            terminal_state: "timeout_indeterminate".to_string(),
            replay_certified: false,
            journal_complete: true,
            journal_event_cap: 2_048,
            completed_effect_count: 1,
            interrupted_effect_count: 1,
            entries: vec![
                NativeEffectWalEntry {
                    sequence: 0,
                    effect_kind: "filesystem_write".to_string(),
                    request_hash: "sha256:returned-write".to_string(),
                    state: NativeEffectWalState::ProviderReturned,
                },
                NativeEffectWalEntry {
                    sequence: 1,
                    effect_kind: "network_request".to_string(),
                    request_hash: "sha256:unfinished-request".to_string(),
                    state: NativeEffectWalState::InterruptedIndeterminate,
                },
            ],
            protocol_error: None,
            control_trigger: None,
        };
        let mut core = sample_failed_run_receipt_core();
        core.execution_failure = Some("native execution timed out".to_string());
        core.interruption_evidence = Some(journal.clone());
        let original_hash = compute_run_execution_receipt_hash(&core).expect("receipt hash");
        let original_id = issued_run_id(&core);

        let mut forged_completion = journal.clone();
        forged_completion.entries[1].state = NativeEffectWalState::ProviderReturned;
        forged_completion.completed_effect_count = 2;
        forged_completion.interrupted_effect_count = 0;
        let mut forged_certification = journal.clone();
        forged_certification.replay_certified = true;
        let mut foreign_session = journal.clone();
        foreign_session.session_nonce = "different-parent-session".to_string();
        let mut erased_admission = journal;
        erased_admission.entries.pop();
        erased_admission.interrupted_effect_count = 0;

        for replacement in [
            None,
            Some(forged_completion),
            Some(forged_certification),
            Some(foreign_session),
            Some(erased_admission),
        ] {
            let mut tampered = core.clone();
            tampered.interruption_evidence = replacement;
            assert_ne!(
                compute_run_execution_receipt_hash(&tampered).expect("tampered receipt hash"),
                original_hash,
                "journal removal, completion, certification, session substitution and admission erasure must change the receipt hash"
            );
            assert_ne!(
                issued_run_id(&tampered),
                original_id,
                "the parent-observed interrupted boundary must participate in receipt identity"
            );
        }
    }

    #[test]
    fn transparency_verification_rejects_splices_and_pinned_prefix_truncation() {
        use observability::evidence_ledger::{
            evidence_entry_hash_hex, sign_chained_evidence_entry, sign_evidence_entry, test_entry,
        };

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x59; 32]);
        let verifying_key = signing_key.verifying_key();
        let mut previous_hash = String::new();
        let mut entries = Vec::new();
        for (index, decision) in ["A", "B", "C"].into_iter().enumerate() {
            let mut entry = test_entry(decision, index as u64 + 1);
            entry.prev_entry_hash = previous_hash;
            sign_chained_evidence_entry(&mut entry, &signing_key);
            previous_hash = evidence_entry_hash_hex(&entry);
            entries.push(entry);
        }
        let trusted_head = previous_hash;
        let complete =
            verify_transparency_entries(&entries, Some(&verifying_key), Some(&trusted_head));
        assert_eq!(complete.status, "valid");
        assert!(complete.signatures_verified);
        assert!(complete.chain_links_authenticated);
        assert!(complete.checkpoint_verified);
        assert_eq!(complete.head_hash.as_deref(), Some(trusted_head.as_str()));

        let mut relinked = vec![entries[0].clone(), entries[2].clone()];
        relinked[1].prev_entry_hash = evidence_entry_hash_hex(&relinked[0]);
        let splice = verify_transparency_entries(&relinked, Some(&verifying_key), None);
        assert_eq!(splice.status, "invalid");
        assert!(splice.hash_chain_errors.is_empty());
        assert_eq!(splice.signature_errors.len(), 1);
        assert!(!splice.chain_links_authenticated);

        let missing_genesis =
            verify_transparency_entries(&entries[1..], Some(&verifying_key), None);
        assert_eq!(missing_genesis.status, "invalid");
        assert_eq!(missing_genesis.hash_chain_errors.len(), 1);
        assert!(missing_genesis.signature_errors.is_empty());

        let prefix = verify_transparency_entries(&entries[..2], Some(&verifying_key), None);
        assert_eq!(prefix.status, "valid");
        assert!(prefix.chain_links_authenticated);
        assert!(!prefix.checkpoint_verified);
        let truncated =
            verify_transparency_entries(&entries[..2], Some(&verifying_key), Some(&trusted_head));
        assert_eq!(truncated.status, "invalid");
        assert_eq!(truncated.checkpoint_errors.len(), 1);
        assert!(truncated.signature_errors.is_empty());
        assert!(!truncated.checkpoint_verified);

        let mut legacy = entries;
        previous_hash = String::new();
        for entry in &mut legacy {
            entry.prev_entry_hash = previous_hash;
            sign_evidence_entry(entry, &signing_key);
            previous_hash = evidence_entry_hash_hex(entry);
        }
        let unbound = verify_transparency_entries(&legacy, Some(&verifying_key), None);
        assert_eq!(unbound.status, "unproven");
        assert!(unbound.signatures_verified);
        assert_eq!(unbound.total_errors, 0);
        assert_eq!(unbound.unbound_signature_entries, vec![0, 1, 2]);
        assert!(!unbound.chain_links_authenticated);
    }

    #[test]
    fn transparency_verification_needs_entries_and_a_trusted_key() {
        use observability::evidence_ledger::{
            evidence_entry_hash_hex, sign_chained_evidence_entry, test_entry,
        };

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x5A; 32]);
        let mut entry = test_entry("genesis", 1);
        sign_chained_evidence_entry(&mut entry, &signing_key);
        let head = evidence_entry_hash_hex(&entry);
        let unchecked = verify_transparency_entries(&[entry], None, Some(&head));
        assert_eq!(unchecked.status, "unproven");
        assert!(!unchecked.signatures_verified);
        assert!(!unchecked.chain_links_authenticated);
        assert!(!unchecked.checkpoint_verified);

        let empty = verify_transparency_entries(&[], Some(&signing_key.verifying_key()), None);
        assert_eq!(empty.status, "empty");
        assert!(!empty.signatures_verified);
        assert!(!empty.chain_links_authenticated);
        assert!(empty.head_hash.is_none());
    }

    #[test]
    fn temp_file_guard_orphans_abandoned_temp_files() {
        let tmp = TempDir::new().expect("tempdir");
        let temp_path = tmp.path().join("receipt.json.tmp");
        std::fs::write(&temp_path, "pending").expect("write temp file");

        {
            let _guard = TempFileGuard::new(temp_path.clone());
        }

        assert!(!temp_path.exists(), "temp file should be moved aside");
        let orphaned = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("receipt.json.tmp.orphaned-"))
            })
            .collect::<Vec<_>>();
        assert_eq!(orphaned.len(), 1, "expected one orphaned temp artifact");
    }

    #[test]
    fn temp_dir_guard_orphans_abandoned_temp_dirs() {
        let tmp = TempDir::new().expect("tempdir");
        let temp_dir = tmp.path().join("registry-artifact.tmp");
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        {
            let _guard = TempDirGuard::new(temp_dir.clone());
        }

        assert!(!temp_dir.exists(), "temp dir should be moved aside");
        let orphaned = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("registry-artifact.tmp.orphaned-"))
            })
            .collect::<Vec<_>>();
        assert_eq!(orphaned.len(), 1, "expected one orphaned temp dir");
    }

    #[test]
    fn persist_run_execution_receipt_cleans_temp_files() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());

        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let receipt = build_run_execution_receipt(
            tmp.path(),
            "balanced",
            Profile::Balanced,
            &preflight,
            &sample_dispatch_report(
                tmp.path(),
                "2026-04-01T00:00:00Z",
                "2026-04-01T00:00:05Z",
                None,
            ),
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
            None,
        )
        .expect("receipt");

        let receipt_path = persist_run_execution_receipt(tmp.path(), &receipt, 2).expect("persist");
        let day_dir = receipt_path.parent().expect("day dir");
        let leftovers = temp_name_leftovers(day_dir, |name| name.contains(".tmp-"));
        assert!(
            leftovers.is_empty(),
            "temp receipt files should be cleaned: {leftovers:?}"
        );
    }

    fn receipt_for_rotation(
        root: &Path,
        preflight: &RunPreFlightReport,
        day: u8,
        minute: u8,
    ) -> RunExecutionReceipt {
        build_run_execution_receipt(
            root,
            "balanced",
            Profile::Balanced,
            preflight,
            &sample_dispatch_report(
                root,
                &format!("2026-04-{day:02}T00:{minute:02}:00Z"),
                &format!("2026-04-{day:02}T00:{minute:02}:05Z"),
                None,
            ),
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
            None,
        )
        .expect("build rotation receipt")
    }

    #[test]
    fn sealing_moves_the_complete_receipt_and_preserves_canonical_signatures() {
        use ed25519_dalek::Signer as _;

        let tmp = TempDir::new().unwrap();
        write_demo_project(tmp.path(), &[]);
        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let receipt = receipt_for_rotation(tmp.path(), &preflight, 3, 7);
        let mut snapshot = serde_json::to_value(&receipt).unwrap();
        snapshot["future"] = serde_json::json!({
            "record_signature": "retain this nested field",
            "z": -0.0,
            "a": "λ\n\\\"".repeat(4096),
        });
        let allocation = snapshot["future"]["a"].as_str().unwrap().as_ptr();
        let record: RunHostEffectLedgerRecord<serde_json::Value, serde_json::Value> =
            RunHostEffectLedgerRecord {
                schema_version: RUN_LEDGER_RECORD_SCHEMA.to_string(),
                receipt_id: receipt.core.receipt_id.clone(),
                receipt_hash: receipt.receipt_hash.clone(),
                receipt_path: format!("day/{}.json", receipt.core.receipt_id),
                app_path: receipt.core.app_path.clone(),
                policy_mode: receipt.core.policy_mode.clone(),
                trace_id: "trace-seal".into(),
                ssrf_violations: receipt.core.ssrf_violations.clone(),
                sentinel_enforced: receipt.core.sentinel_enforcement.is_some(),
                runtime_evidence_identity_capture_path: None,
                host_effect_ledger: serde_json::json!({"entries": [], "record_signature": "inner"}),
                native_replay: None,
                receipt_snapshot: Some(snapshot),
                record_signature: None,
            };
        let key = ed25519_dalek::SigningKey::from_bytes(&[29; 32]);
        let mut canonical = serde_json::to_value(&record).unwrap();
        canonical.sort_all_objects();
        let mut preimage = b"franken-node/run-host-effect-ledger-record-signature/v1\0".to_vec();
        preimage.extend(serde_json::to_vec(&canonical).unwrap());
        let mut expected = record.clone();
        expected.record_signature = Some(hex::encode(key.sign(&preimage).to_bytes()));

        let mut signed = record.seal(&key).unwrap();
        let persisted = serde_json::to_vec_pretty(&signed).unwrap();
        assert_eq!(persisted, serde_json::to_vec_pretty(&expected).unwrap());
        let snapshot = signed.receipt_snapshot.as_mut().unwrap();
        assert_eq!(
            snapshot["future"]["a"].as_str().unwrap().as_ptr(),
            allocation
        );
        tools::replay_bundle::parse_verified_run_ledger_record(
            &persisted,
            &canonical["receipt_snapshot"],
            &key.verifying_key(),
        )
        .unwrap();
        snapshot["future"]["record_signature"] = "stripped".into();
        let tampered = serde_json::to_value(&signed).unwrap();
        assert!(matches!(
            tools::replay_bundle::verify_run_ledger_record_receipt(
                &tampered,
                &tampered["receipt_snapshot"],
                &key.verifying_key(),
            ),
            Err(tools::replay_bundle::ReplayBundleError::RunLedgerRecordSignatureInvalid)
        ));
        signed.record_signature = None;
        signed.receipt_id.push('x');
        assert!(signed.clone().seal(&key).is_err());
        signed.receipt_snapshot = None;
        assert!(signed.seal(&key).is_err());
    }

    #[test]
    fn persist_run_execution_receipt_archives_old_receipts_when_limit_is_exceeded() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());

        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let receipt_one = receipt_for_rotation(tmp.path(), &preflight, 1, 0);
        let receipt_two = receipt_for_rotation(tmp.path(), &preflight, 2, 0);
        let receipt_three = receipt_for_rotation(tmp.path(), &preflight, 3, 0);

        let path_one =
            persist_run_execution_receipt(tmp.path(), &receipt_one, 2).expect("persist one");
        let path_two =
            persist_run_execution_receipt(tmp.path(), &receipt_two, 2).expect("persist two");
        let path_three =
            persist_run_execution_receipt(tmp.path(), &receipt_three, 2).expect("persist three");

        assert!(
            !path_one.exists(),
            "oldest receipt should move into archive"
        );
        assert!(path_two.is_file(), "second receipt should remain active");
        assert!(path_three.is_file(), "third receipt should remain active");

        let archived_path = tmp.path().join(format!(
            ".franken-node/state/execution-receipts/archive/2026-04-01/{}.json",
            receipt_one.core.receipt_id
        ));
        assert!(
            archived_path.is_file(),
            "archived receipt should exist at {}",
            archived_path.display()
        );
    }

    #[test]
    fn receipt_rotation_returns_the_archive_for_a_lower_id_on_the_same_day() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let project = tmp.path();
        write_demo_project(project, &[]);
        write_fixture_registry_to(project);
        let preflight = evaluate_preflight(project, Profile::Balanced);
        let mut pair = [
            receipt_for_rotation(project, &preflight, 1, 0),
            receipt_for_rotation(project, &preflight, 1, 1),
        ];
        pair.sort_unstable_by(|a, b| a.core.receipt_id.cmp(&b.core.receipt_id));
        let [lower, higher] = &pair;
        assert_ne!(lower.core.receipt_id, higher.core.receipt_id);
        let active = persist_run_execution_receipt(project, higher, 1)?;
        let rotated = persist_run_execution_receipt(project, lower, 1)?;
        let root = project.join(".franken-node/state/execution-receipts");
        let relative = format!("2026-04-01/{}.json", lower.core.receipt_id);
        assert_eq!(rotated, root.join("archive").join(&relative));
        assert!(!root.join(relative).exists());
        assert_eq!(std::fs::read(rotated)?, serde_json::to_vec_pretty(lower)?);
        assert_eq!(std::fs::read(active)?, serde_json::to_vec_pretty(higher)?);
        Ok(())
    }

    #[test]
    fn concurrent_receipt_rotation_preserves_each_payload_and_the_sorted_active_set() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path();
        write_demo_project(project, &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(project);
        let preflight = evaluate_preflight(project, Profile::Balanced);
        let receipts: Vec<_> = (0..24)
            .map(|i| receipt_for_rotation(project, &preflight, 1 + i % 3, i))
            .collect();
        let batches = receipts.chunks(3);
        let start = std::sync::Barrier::new(batches.len());
        let root = project.join(".franken-node/state/execution-receipts");
        assert!(list_active_run_receipts(&root).unwrap().is_empty());
        std::thread::scope(|scope| {
            for batch in batches {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for receipt in batch {
                        persist_run_execution_receipt(project, receipt, 5).unwrap();
                    }
                });
            }
        });

        let mut expected = receipts
            .iter()
            .map(|r| {
                let day = &r.core.end_time_utc[..10];
                (
                    Path::new(day).join(format!("{}.json", r.core.receipt_id)),
                    serde_json::to_vec_pretty(r).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        let (archived, active) = expected.split_at(19);
        for (dir, group) in [(root.join("archive"), archived), (root.clone(), active)] {
            let actual = list_active_run_receipts(&dir).unwrap();
            assert_eq!(actual.len(), group.len());
            for (file, (name, bytes)) in actual.iter().zip(group) {
                assert_eq!(file, &dir.join(name));
                assert_eq!(&std::fs::read(file).unwrap(), bytes);
            }
        }
    }

    #[test]
    fn receipt_rotation_refuses_archive_collision_without_losing_either_file() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path();
        write_demo_project(project, &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(project);
        let preflight = evaluate_preflight(project, Profile::Balanced);
        let old = receipt_for_rotation(project, &preflight, 1, 0);
        let new = receipt_for_rotation(project, &preflight, 2, 0);
        let old_path = persist_run_execution_receipt(project, &old, 1).unwrap();
        let archive = project.join(".franken-node/state/execution-receipts/archive/2026-04-01");
        std::fs::create_dir_all(&archive).unwrap();
        let destination = archive.join(old_path.file_name().unwrap());
        std::fs::write(&destination, b"prior evidence").unwrap();
        let error = persist_run_execution_receipt(project, &new, 1).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed archiving old run receipt")
        );
        assert_eq!(std::fs::read(destination).unwrap(), b"prior evidence");
        assert_eq!(
            std::fs::read(old_path).unwrap(),
            serde_json::to_vec_pretty(&old).unwrap()
        );
    }

    #[test]
    fn receipt_rotation_drains_a_backlog_and_ignores_non_receipts() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path();
        write_demo_project(project, &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(project);
        let preflight = evaluate_preflight(project, Profile::Balanced);
        let root = project.join(".franken-node/state/execution-receipts");
        let day = root.join("2026-04-01");
        std::fs::create_dir_all(day.join("nested.json")).unwrap();
        let staging = day.join("preparing.json.tmp-01");
        std::fs::write(&staging, b"still being written").unwrap();
        for minute in 0..4 {
            let receipt = receipt_for_rotation(project, &preflight, 1, minute);
            persist_run_execution_receipt(project, &receipt, 4).unwrap();
        }
        assert_eq!(list_active_run_receipts(&root).unwrap().len(), 4);
        assert!(!root.join("archive").exists());
        let last = receipt_for_rotation(project, &preflight, 2, 0);
        let published = persist_run_execution_receipt(project, &last, 0).unwrap();
        assert_eq!(
            published,
            root.join(format!("archive/2026-04-02/{}.json", last.core.receipt_id))
        );
        assert_eq!(
            std::fs::read(published).unwrap(),
            serde_json::to_vec_pretty(&last).unwrap()
        );
        assert!(list_active_run_receipts(&root).unwrap().is_empty());
        assert_eq!(
            list_active_run_receipts(&root.join("archive"))
                .unwrap()
                .len(),
            5
        );
        assert_eq!(std::fs::read(staging).unwrap(), b"still being written");
        assert!(day.join("nested.json").is_dir());
    }

    #[test]
    fn auto_quarantine_marks_trusted_dependencies_after_runtime_violations() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());

        let config = fixture_trust_config(Profile::Balanced);
        let preflight = evaluate_preflight(tmp.path(), Profile::Balanced);
        let quarantined = maybe_auto_quarantine_run_dependencies(
            tmp.path(),
            &config,
            &preflight,
            RUN_EXECUTION_RECEIPT_AUTO_QUARANTINE_THRESHOLD,
            3_000,
        )
        .expect("auto quarantine");

        assert_eq!(quarantined, vec!["npm:@acme/auth-guard".to_string()]);

        let registry_path =
            supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path());
        let mut registry = TrustCardRegistry::load_authoritative_state(
            &registry_path,
            60,
            3_000,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("load");
        let card = registry
            .read("npm:@acme/auth-guard", 3_000, "trace-test-auto-quarantine")
            .expect("read")
            .expect("trust card");
        assert!(card.active_quarantine, "card should be quarantined");
        assert_eq!(card.reputation_trend, ReputationTrend::Declining);
        assert!(
            card.user_facing_risk_assessment
                .summary
                .contains("Automatically quarantined")
        );
    }

    #[test]
    fn run_preflight_blocks_when_revocation_snapshot_is_stale_for_strict() {
        let tmp = TempDir::new().expect("tempdir");
        write_demo_project(tmp.path(), &[("@acme/auth-guard", "^1.4.2")]);
        write_fixture_registry_to(tmp.path());
        let registry_path =
            supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path());
        let store_path =
            supply_chain::trust_card_registry_store::durable_store_path(&registry_path);
        let mtime =
            frankenengine_node::security::revocation_freshness::unix_mtime_epoch_secs(&store_path)
                .expect("registry store mtime");
        let stale_now = mtime.saturating_add(301);
        let report = evaluate_run_trust_preflight(
            tmp.path(),
            &RunProjectPaths::resolve(tmp.path(), tmp.path()).expect("run project authority"),
            Profile::Strict,
            &fixture_trust_config(Profile::Strict),
            None,
            stale_now,
        )
        .expect("preflight");
        match &report.verdict {
            PreFlightVerdict::Blocked { violations, .. } => {
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.kind == TrustViolationKind::RevocationStale),
                    "expected RevocationStale violation, got {violations:?}"
                );
            }
            other => {
                panic!("strict run must fail-closed on a stale revocation snapshot: {other:?}")
            }
        }
    }

    #[cfg(test)]
    mod main_binary_comprehensive_security_and_attack_vector_tests {
        use super::*;

        #[test]
        fn test_signing_key_parsing_injection_and_format_attacks() {
            // Attack 1: Binary injection attempts in signing key data
            let binary_injection_attacks = vec![
                vec![0x00; 32],                         // All null bytes
                vec![0xFF; 32],                         // All ones
                vec![0xDE, 0xAD, 0xBE, 0xEF].repeat(8), // Repeated patterns
                (0..32).collect::<Vec<u8>>(),           // Sequential bytes
                vec![0x80; 32],                         // High bit set
                vec![0x7F; 32],                         // ASCII DEL
                b"\x1b[31mINJECTION\x1b[0m"
                    .to_vec()
                    .into_iter()
                    .cycle()
                    .take(32)
                    .collect(), // ANSI escape codes
                b"#!/bin/sh\necho pwned"
                    .to_vec()
                    .into_iter()
                    .cycle()
                    .take(32)
                    .collect(), // Shell injection
            ];

            for (i, attack_bytes) in binary_injection_attacks.iter().enumerate() {
                let parse_result = parse_signing_key_from_blob(attack_bytes);

                match parse_result {
                    Some(signing_key) => {
                        // If parsing succeeded, verify key is valid
                        let verifying_key = signing_key.verifying_key();
                        assert_eq!(
                            verifying_key.as_bytes().len(),
                            32,
                            "Parsed key {} should have 32-byte verifying key",
                            i
                        );

                        // Verify no injection occurred by checking key derivation
                        let key_arr: [u8; 32] = attack_bytes
                            .as_slice()
                            .try_into()
                            .expect("32-byte attack vector");
                        let expected_key = ed25519_dalek::SigningKey::from_bytes(&key_arr);
                        assert_eq!(
                            signing_key.to_bytes(),
                            expected_key.to_bytes(),
                            "Attack {} should produce expected key if valid",
                            i
                        );
                    }
                    None => {
                        // Rejection is acceptable for malformed keys
                    }
                }
            }

            // Attack 2: Hex encoding manipulation and injection
            let hex_injection_attacks: Vec<String> = vec![
                "0x".to_string(),                           // Empty hex
                "0x4".to_string(),                          // Single hex digit
                format!("0x{}", "g".repeat(64)),            // Invalid hex characters
                format!("0x{}INJECTION", "41".repeat(32)),  // Valid hex + injection
                format!("0X{}", "42".repeat(32)),           // Uppercase prefix
                format!("0x{}46", "43_44_45".repeat(10)),   // Underscores
                format!("0x{}4a", "47:48:49".repeat(10)),   // Colons
                format!("0x{}4e", "4b-4c-4d".repeat(10)),   // Hyphens
                "4f".repeat(32),                            // No prefix
                format!("0x{}53", "50\n51\t52".repeat(10)), // Control chars
            ];

            for hex_attack in hex_injection_attacks {
                let parse_result = parse_signing_key_from_blob(hex_attack.as_bytes());

                // System should either parse validly or reject safely
                if let Some(signing_key) = parse_result {
                    assert_eq!(
                        signing_key.to_bytes().len(),
                        32,
                        "Hex attack '{}' should produce valid 32-byte key",
                        hex_attack
                    );
                }
            }

            // Attack 3: Base64 encoding attacks and manipulation
            let valid_key_bytes = [0x55; 32];
            let valid_b64 = base64::engine::general_purpose::STANDARD.encode(valid_key_bytes);

            let base64_attacks = vec![
                valid_b64.clone(),                                     // Valid base64
                valid_b64.clone() + "INJECTION",                       // Valid + injection
                valid_b64.replace('+', "-"),                           // Character substitution
                valid_b64.replace('/', "_"),                           // URL-safe variant
                valid_b64.trim_end_matches('=').to_string(),           // No padding
                valid_b64.clone() + "===",                             // Extra padding
                "Z".repeat(44),                                        // All same character
                "AAAA".repeat(11),                                     // Repeated pattern
                valid_b64.to_lowercase(),                              // Case change
                valid_b64.to_uppercase(),                              // Case change
                format!("{}\n{}", &valid_b64[..22], &valid_b64[22..]), // Newline split
            ];

            for (i, b64_attack) in base64_attacks.iter().enumerate() {
                let parse_result = parse_signing_key_from_blob(b64_attack.as_bytes());

                if let Some(signing_key) = parse_result {
                    assert_eq!(
                        signing_key.to_bytes().len(),
                        32,
                        "Base64 attack {} should produce valid key",
                        i
                    );
                }
            }

            // Attack 4: Keypair format manipulation (64-byte inputs)
            let valid_seed = [0x66; 32];
            let valid_signing_key = ed25519_dalek::SigningKey::from_bytes(&valid_seed);
            let valid_verifying_key = valid_signing_key.verifying_key().to_bytes();
            let mut valid_keypair = [0u8; 64];
            valid_keypair[..32].copy_from_slice(&valid_seed);
            valid_keypair[32..].copy_from_slice(&valid_verifying_key);

            let keypair_attacks = vec![
                valid_keypair, // Valid keypair
                {
                    let mut attack = valid_keypair;
                    attack[32] ^= 1;
                    attack
                }, // Corrupted verifying key
                {
                    let mut attack = [0u8; 64];
                    attack[..32].copy_from_slice(&valid_seed);
                    attack
                }, // Zero verifying key
                [0xFF; 64],    // All ones
                [0x00; 64],    // All zeros
                {
                    let mut attack = [0u8; 64];
                    attack[..32].copy_from_slice(&[0x77; 32]);
                    attack[32..].copy_from_slice(&[0x88; 32]);
                    attack
                }, // Mismatched
            ];

            for (i, keypair_bytes) in keypair_attacks.iter().enumerate() {
                let parse_result = parse_signing_key_from_blob(keypair_bytes);

                match parse_result {
                    Some(signing_key) => {
                        // If parsing succeeded, verify consistency
                        assert_eq!(
                            signing_key.to_bytes().len(),
                            32,
                            "Keypair attack {} should produce valid signing key",
                            i
                        );

                        // For valid format, verify the keypair matches
                        if i == 0 {
                            assert_eq!(
                                signing_key.to_bytes(),
                                valid_seed,
                                "Valid keypair should produce expected signing key"
                            );
                        }
                    }
                    None => {
                        // Rejection is expected for invalid keypairs
                        if i == 0 {
                            panic!("Valid keypair should not be rejected");
                        }
                    }
                }
            }

            // Attack 5: Format confusion and mixed encoding attacks
            let format_confusion_attacks = vec![
                (
                    b"0x424344454647484950515253545556575859606162636465666768697071".to_vec(),
                    "Hex format",
                ),
                (
                    BASE64_STANDARD.encode([0x11; 32]).into_bytes(),
                    "Base64 format",
                ),
                ([0x22; 32].to_vec(), "Raw bytes"),
                (
                    b"data:application/octet-stream;base64,"
                        .to_vec()
                        .into_iter()
                        .chain(BASE64_STANDARD.encode([0x33; 32]).into_bytes())
                        .collect(),
                    "Data URL",
                ),
                (
                    b"-----BEGIN PRIVATE KEY-----\n"
                        .to_vec()
                        .into_iter()
                        .chain(BASE64_STANDARD.encode([0x44; 32]).into_bytes())
                        .chain(b"\n-----END PRIVATE KEY-----".to_vec())
                        .collect(),
                    "PEM-like format",
                ),
            ];

            for (attack_data, description) in format_confusion_attacks {
                let parse_result = parse_signing_key_from_blob(&attack_data);

                // System should handle format confusion safely
                if let Some(signing_key) = parse_result {
                    assert_eq!(
                        signing_key.to_bytes().len(),
                        32,
                        "{} should produce valid key if parsed",
                        description
                    );
                } else {
                    // Rejection of complex formats is acceptable
                }
            }
        }

        #[test]
        fn test_utf8_prefix_boundary_and_unicode_attacks() {
            // Attack 1: Basic boundary testing
            let test_string = "Hello, World!";

            // Boundary values
            assert_eq!(api::utf8_prefix(test_string, 0), "");
            assert_eq!(api::utf8_prefix(test_string, 1), "H");
            assert_eq!(
                api::utf8_prefix(test_string, test_string.chars().count()),
                test_string
            );
            assert_eq!(
                api::utf8_prefix(test_string, test_string.chars().count() + 100),
                test_string
            );
            assert_eq!(api::utf8_prefix(test_string, usize::MAX), test_string);

            // Attack 2: Unicode boundary attacks
            let unicode_attacks = vec![
                ("café", 4, "café"),                                    // Basic UTF-8
                ("café", 3, "caf"),                                     // Cut before accent
                ("🦀🔒⚡", 2, "🦀🔒"),                                  // Emoji boundary
                ("🦀🔒⚡", 1, "🦀"),                                    // Single emoji
                ("\u{0041}\u{0300}", 1, "À"), // Combining character (should handle gracefully)
                ("Ελληνικά", 3, "Ελλ"),       // Greek text
                ("中文测试", 2, "中文"),      // Chinese characters
                ("مرحبا", 2, "مر"),           // Arabic text
                ("𝕌𝕟𝕚𝕔𝕠𝕕𝕖", 2, "𝕌𝕟"),         // Mathematical symbols
                ("test\u{200B}invisible", 5, "test\u{200B}"), // Zero-width space
                ("direction\u{202E}override", 10, "direction\u{202E}"), // Text direction override
            ];

            for (input, max_chars, _expected) in unicode_attacks {
                let result = api::utf8_prefix(input, max_chars);

                // Should not panic and should handle UTF-8 correctly
                assert!(
                    result.len() <= input.len(),
                    "Result should not be longer than input for '{}' with max {}",
                    input,
                    max_chars
                );

                // Should be valid UTF-8
                assert!(
                    result.is_ascii() || std::str::from_utf8(result.as_bytes()).is_ok(),
                    "Result should be valid UTF-8 for '{}' with max {}",
                    input,
                    max_chars
                );

                // Character count should not exceed max_chars
                assert!(
                    result.chars().count() <= max_chars,
                    "Character count should not exceed {} for '{}', got {} chars in '{}'",
                    max_chars,
                    input,
                    result.chars().count(),
                    result
                );
            }

            // Attack 3: Edge case string content
            let del_ten = "\x7F".repeat(10);
            let crab_k = "🦀".repeat(1000);
            let ascii_100k = "a".repeat(100000);
            let edge_case_strings: Vec<&str> = vec![
                "",                         // Empty string
                "\0",                       // Null byte
                "\u{FEFF}",                 // BOM
                "\n\r\t",                   // Control characters
                " \t\n\r ",                 // Whitespace
                &del_ten,                   // DEL characters
                "\u{202A}\u{202B}\u{202C}", // Text direction controls
                "normal\u{0000}null",       // Embedded null
                "test\x1b[31mcolor\x1b[0m", // ANSI escape sequences
                &crab_k,                    // Large unicode
                &ascii_100k,                // Large ASCII
            ];

            for edge_string in edge_case_strings {
                for &max_chars in &[0, 1, 5, 100, 1000, usize::MAX] {
                    let result = api::utf8_prefix(edge_string, max_chars);

                    // Should not panic
                    assert!(
                        result.chars().count() <= max_chars,
                        "Edge case '{}' with max {} should respect character limit",
                        edge_string.escape_debug(),
                        max_chars
                    );

                    // Should be valid prefix
                    assert!(
                        edge_string.starts_with(result),
                        "Result should be prefix of input for edge case '{}'",
                        edge_string.escape_debug()
                    );
                }
            }

            // Attack 4: Performance stress testing
            let large_string = "x".repeat(1_000_000);
            for &max_chars in &[0, 1, 100, 10000, 500000, usize::MAX] {
                let start = std::time::Instant::now();
                let result = api::utf8_prefix(&large_string, max_chars);
                let duration = start.elapsed();

                // Should complete quickly (within reasonable time)
                assert!(
                    duration.as_millis() < 1000,
                    "Large string processing should be fast, took {:?} for {} chars",
                    duration,
                    max_chars
                );

                assert!(
                    result.chars().count() <= max_chars,
                    "Large string should respect character limit"
                );
            }

            // Attack 5: Integer overflow attempts
            let overflow_test_cases = vec![
                (usize::MAX, "Should handle maximum usize"),
                (usize::MAX - 1, "Should handle near maximum"),
                (usize::MAX / 2, "Should handle half maximum"),
            ];

            for (max_chars, description) in overflow_test_cases {
                let test_input = "test_overflow_handling";
                let result = api::utf8_prefix(test_input, max_chars);

                // Should not panic with large values
                assert_eq!(result, test_input, "{}", description);
            }
        }

        #[test]
        fn test_struct_serialization_injection_and_tampering_attacks() {
            // Attack 1: VerifyContractOutput JSON injection
            let contract_output = VerifyContractOutput {
                command: r#"verify","injection":"malicious"#.to_string(),
                contract_version: "1.0.0".to_string(),
                schema_version: "v1".to_string(),
                compat_version: Some(42),
                verdict: "PASS".to_string(),
                status: "SUCCESS".to_string(),
                exit_code: 0,
                reason: r#"Valid","evil_field":"injected_value"#.to_string(),
                details: Some(serde_json::json!({
                    "test": "value",
                    "injection": {"attempt": "malicious"}
                })),
            };

            let serialization_result = serde_json::to_string(&contract_output);
            assert!(serialization_result.is_ok(), "Serialization should succeed");

            let json_str =
                serialization_result.expect("test struct should serialize to JSON without error");

            // Verify JSON injection is properly escaped
            assert!(
                !json_str.contains(r#""injection":"malicious""#),
                "JSON injection should be escaped in command field"
            );
            assert!(
                !json_str.contains(r#""evil_field":"injected_value""#),
                "JSON injection should be escaped in reason field"
            );

            // Attack 2: RunDependencyTrustResult with malicious content
            let malicious_dependency = RunDependencyTrustResult {
                dependency_name: "../../../etc/passwd".to_string(),
                version_requirement: "${jndi:ldap://evil.com}".to_string(),
                section: "dependencies".to_string(),
                extension_id: "<script>alert('xss')</script>".to_string(),
                status: RunDependencyTrustStatus::Quarantined,
                trust_card_version: Some(u64::MAX),
                risk_level: Some("CRITICAL".to_string()),
                detail: "Malicious\ndetail\r\nwith\tcontrol\x00chars".to_string(),
            };

            let dep_serialization = serde_json::to_string(&malicious_dependency);
            assert!(
                dep_serialization.is_ok(),
                "Malicious dependency should serialize safely"
            );

            let dep_json = dep_serialization
                .expect("dependency struct should serialize to JSON without error");

            // Verify malicious content is preserved but escaped
            assert!(
                dep_json.contains("../../../etc/passwd"),
                "Path traversal should be preserved as string"
            );
            assert!(
                dep_json.contains("${jndi:ldap://evil.com}"),
                "JNDI injection should be preserved as string"
            );
            assert!(
                dep_json.contains("<script>alert('xss')</script>"),
                "XSS attempt should be preserved as string"
            );

            // Attack 3: TrustScanReport with extreme values
            let extreme_scan_report = TrustScanReport {
                schema_version: frankenengine_node::schema_versions::TRUST_SCAN_CLI.to_string(),
                command: "scan".to_string(),
                project_root: "/".repeat(10000),
                registry_path: "C:\\Windows\\System32".to_string(),
                scanned_dependencies: usize::MAX,
                created_cards: usize::MAX,
                refreshed_cards: usize::MAX,
                skipped_existing: usize::MAX,
                lockfile_entries: usize::MAX,
                deep: true,
                audit: true,
                refresh: true,
                metadata_source: None,
                warnings: vec![
                    "Warning 1".to_string(),
                    "🦀".repeat(1000),
                    String::from_utf8_lossy(&[0x00, 0x01, 0xFF]).repeat(100),
                ],
                items: (0..10000)
                    .map(|i| TrustScanItem {
                        dependency_name: format!("package_{}", i),
                        section: "deps".to_string(),
                        extension_id: format!("ext_{}", i),
                        extension_version: format!("v{}.{}.{}", i / 100, i / 10 % 10, i % 10),
                        status: if i % 2 == 0 {
                            TrustScanItemStatus::Created
                        } else {
                            TrustScanItemStatus::SkippedExisting
                        },
                        publisher_id: format!("publisher_{}", i % 100),
                        risk_level: if i % 3 == 0 { "HIGH" } else { "LOW" }.to_string(),
                        integrity_hash_count: i % 20,
                        vulnerability_count: i % 5,
                        dependent_count: Some(i as u64),
                        audit_coverage: None,
                    })
                    .collect(),
            };

            let extreme_serialization = serde_json::to_string(&extreme_scan_report);
            assert!(
                extreme_serialization.is_ok(),
                "Extreme values should serialize"
            );

            let extreme_json = extreme_serialization
                .expect("extreme boundary test struct should serialize to JSON without error");
            assert!(
                !extreme_json.is_empty(),
                "Extreme serialization should produce output"
            );

            // Attack 4: Ed25519SigningMaterial path manipulation
            let malicious_paths = vec![
                PathBuf::from(""),
                PathBuf::from("/"),
                PathBuf::from("../../../etc/passwd"),
                PathBuf::from("C:\\Windows\\System32\\cmd.exe"),
                PathBuf::from("/dev/null"),
                PathBuf::from("/proc/self/mem"),
                PathBuf::from("\\\\?\\C:\\"),
                PathBuf::from("file:///etc/passwd"),
                PathBuf::from("🦀".repeat(100)),
                PathBuf::from(String::from_utf8_lossy(&[0x00, 0x01, 0xFF]).repeat(10)),
            ];

            for (i, malicious_path) in malicious_paths.iter().enumerate() {
                let signing_material = Ed25519SigningMaterial {
                    path: malicious_path.clone(),
                    source: "test",
                    signing_key: ed25519_dalek::SigningKey::from_bytes(&[i as u8; 32]),
                };

                // Should handle malicious paths safely
                assert_eq!(
                    signing_material.path, *malicious_path,
                    "Path should be preserved for attack {}",
                    i
                );
                assert_eq!(
                    signing_material.source, "test",
                    "Source should be preserved for attack {}",
                    i
                );
            }

            // Attack 5: RunPackageDependency field injection
            let dependency_injections = vec![
                RunPackageDependency {
                    dependency_name: "normal-package".to_string(),
                    version_requirement: "^1.0.0".to_string(),
                    section: "dependencies".to_string(),
                    extension_id: "normal-ext".to_string(),
                    lockfile_metadata: TrustScanLockfileMetadata::default(),
                },
                RunPackageDependency {
                    dependency_name: "".to_string(), // Empty name
                    version_requirement: "".to_string(),
                    section: "".to_string(),
                    extension_id: "".to_string(),
                    lockfile_metadata: TrustScanLockfileMetadata::default(),
                },
                RunPackageDependency {
                    dependency_name: "\n\r\t".to_string(), // Control characters
                    version_requirement: ">=0.0.0, <999.999.999".to_string(),
                    section: "dev-dependencies".to_string(),
                    extension_id: "control-chars-ext".to_string(),
                    lockfile_metadata: TrustScanLockfileMetadata::default(),
                },
                RunPackageDependency {
                    dependency_name: "very-long-".to_string() + &"x".repeat(10000),
                    version_requirement: "*".to_string(),
                    section: "dependencies".to_string(),
                    extension_id: "long-name-ext".to_string(),
                    lockfile_metadata: TrustScanLockfileMetadata::default(),
                },
            ];

            for (i, dependency) in dependency_injections.iter().enumerate() {
                let dep_serialization = serde_json::to_string(dependency);
                assert!(
                    dep_serialization.is_ok(),
                    "Dependency injection {} should serialize",
                    i
                );

                // Verify structure is preserved
                assert_eq!(
                    dependency.dependency_name,
                    dependency_injections[i].dependency_name
                );
                assert_eq!(
                    dependency.version_requirement,
                    dependency_injections[i].version_requirement
                );
            }
        }

        #[test]
        fn test_enum_serialization_and_variant_attacks() {
            // Attack 1: RunDependencyTrustStatus serialization consistency
            let trust_statuses = vec![
                RunDependencyTrustStatus::Trusted,
                RunDependencyTrustStatus::Untracked,
                RunDependencyTrustStatus::Revoked,
                RunDependencyTrustStatus::Quarantined,
            ];

            for status in trust_statuses {
                let serialization_result = serde_json::to_string(&status);
                assert!(
                    serialization_result.is_ok(),
                    "Trust status {:?} should serialize",
                    status
                );

                let json_str = serialization_result
                    .expect("trust status enum should serialize to JSON without error");
                let deserialization_result: Result<RunDependencyTrustStatus, _> =
                    serde_json::from_str(&json_str);
                assert!(
                    deserialization_result.is_ok(),
                    "Trust status should round-trip serialize/deserialize"
                );

                let deserialized = deserialization_result
                    .expect("trust status JSON should deserialize back to enum without error");
                assert_eq!(
                    status, deserialized,
                    "Round-trip should preserve trust status"
                );
            }

            // Attack 2: TrustScanItemStatus variant manipulation
            let scan_statuses = vec![
                TrustScanItemStatus::Created,
                TrustScanItemStatus::Refreshed,
                TrustScanItemStatus::SkippedExisting,
            ];

            for status in scan_statuses {
                let serialization_result = serde_json::to_string(&status);
                assert!(
                    serialization_result.is_ok(),
                    "Scan status {:?} should serialize",
                    status
                );

                // Verify snake_case serialization
                let json_str = serialization_result
                    .expect("scan status enum should serialize to JSON without error");
                match status {
                    TrustScanItemStatus::Created => {
                        assert!(
                            json_str.contains("created"),
                            "Created status should serialize as 'created'"
                        );
                    }
                    TrustScanItemStatus::Refreshed => {
                        assert!(
                            json_str.contains("refreshed"),
                            "Refreshed status should serialize as 'refreshed'"
                        );
                    }
                    TrustScanItemStatus::SkippedExisting => {
                        assert!(
                            json_str.contains("skipped_existing"),
                            "SkippedExisting should serialize as 'skipped_existing'"
                        );
                    }
                }
            }

            // Attack 3: Invalid enum variant injection through JSON
            let invalid_trust_status_jsons = vec![
                r#""unknown""#,
                r#""TRUSTED""#, // Wrong case
                r#""trusted_but_suspicious""#,
                r#"null"#,
                r#""""#, // Empty string
                r#""malicious_variant""#,
                r#"42"#,                     // Number instead of string
                r#"{"variant": "trusted"}"#, // Object instead of string
            ];

            for invalid_json in invalid_trust_status_jsons {
                let parse_result: Result<RunDependencyTrustStatus, _> =
                    serde_json::from_str(invalid_json);
                assert!(
                    parse_result.is_err(),
                    "Invalid trust status JSON '{}' should fail to parse",
                    invalid_json
                );
            }

            let invalid_scan_status_jsons = vec![
                r#""pending""#,
                r#""Created""#, // Wrong case
                r#""created_with_errors""#,
                r#"[]"#, // Array instead of string
            ];

            for invalid_json in invalid_scan_status_jsons {
                let parse_result: Result<TrustScanItemStatus, _> =
                    serde_json::from_str(invalid_json);
                assert!(
                    parse_result.is_err(),
                    "Invalid scan status JSON '{}' should fail to parse",
                    invalid_json
                );
            }

            // Attack 4: Enum variant boundary testing in complex structures
            let boundary_test_items = vec![
                TrustScanItem {
                    dependency_name: "test".to_string(),
                    section: "deps".to_string(),
                    extension_id: "ext".to_string(),
                    extension_version: "1.0.0".to_string(),
                    status: TrustScanItemStatus::Created,
                    publisher_id: "pub".to_string(),
                    risk_level: "LOW".to_string(),
                    integrity_hash_count: 0,
                    vulnerability_count: 0,
                    dependent_count: None,
                    audit_coverage: None,
                },
                TrustScanItem {
                    dependency_name: "test2".to_string(),
                    section: "deps".to_string(),
                    extension_id: "ext2".to_string(),
                    extension_version: "2.0.0".to_string(),
                    status: TrustScanItemStatus::SkippedExisting,
                    publisher_id: "pub2".to_string(),
                    risk_level: "HIGH".to_string(),
                    integrity_hash_count: usize::MAX,
                    vulnerability_count: usize::MAX,
                    dependent_count: Some(u64::MAX),
                    audit_coverage: None,
                },
            ];

            for (i, item) in boundary_test_items.iter().enumerate() {
                let serialization_result = serde_json::to_string(item);
                assert!(
                    serialization_result.is_ok(),
                    "Boundary test item {} should serialize",
                    i
                );

                let json_str = serialization_result
                    .expect("boundary test item should serialize to JSON without error");
                let deserialization_result: Result<TrustScanItem, _> =
                    serde_json::from_str(&json_str);
                assert!(
                    deserialization_result.is_ok(),
                    "Boundary test item {} should deserialize",
                    i
                );

                let deserialized = deserialization_result
                    .expect("boundary test item JSON should deserialize without error");
                assert_eq!(
                    item.status, deserialized.status,
                    "Enum status should be preserved in boundary test {}",
                    i
                );
            }

            // Attack 5: Concurrent enum access simulation
            let concurrent_operations: Vec<_> = (0..1000)
                .map(|i| {
                    let status = match i % 4 {
                        0 => RunDependencyTrustStatus::Trusted,
                        1 => RunDependencyTrustStatus::Untracked,
                        2 => RunDependencyTrustStatus::Revoked,
                        _ => RunDependencyTrustStatus::Quarantined,
                    };

                    let scan_status = if i % 2 == 0 {
                        TrustScanItemStatus::Created
                    } else {
                        TrustScanItemStatus::SkippedExisting
                    };

                    (status, scan_status)
                })
                .collect();

            // Simulate rapid serialization/deserialization
            for (i, (trust_status, scan_status)) in concurrent_operations.iter().enumerate() {
                let trust_json = serde_json::to_string(trust_status)
                    .expect("trust status enum should serialize to JSON in concurrent test");
                let scan_json = serde_json::to_string(scan_status)
                    .expect("scan status enum should serialize to JSON in concurrent test");

                let trust_parsed: RunDependencyTrustStatus = serde_json::from_str(&trust_json)
                    .expect("trust status JSON should deserialize in concurrent test");
                let scan_parsed: TrustScanItemStatus = serde_json::from_str(&scan_json)
                    .expect("scan status JSON should deserialize in concurrent test");

                assert_eq!(
                    *trust_status, trust_parsed,
                    "Concurrent operation {} should preserve trust status",
                    i
                );
                assert_eq!(
                    *scan_status, scan_parsed,
                    "Concurrent operation {} should preserve scan status",
                    i
                );
            }
        }

        #[test]
        fn test_base64_and_hex_encoding_security_attacks() {
            // Attack 1: Base64 engine security comparison
            let test_data = b"Security test data with special chars: \x00\xFF\x7F!@#$%^&*()";

            let engines = vec![
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::STANDARD_NO_PAD,
                base64::engine::general_purpose::URL_SAFE,
                base64::engine::general_purpose::URL_SAFE_NO_PAD,
            ];

            let mut encoded_variants = Vec::new();
            for engine in &engines {
                let encoded = engine.encode(test_data);
                encoded_variants.push(encoded);
            }

            // Each engine should produce different encodings for special characters
            for (i, encoded1) in encoded_variants.iter().enumerate() {
                for (j, encoded2) in encoded_variants.iter().enumerate() {
                    if i != j {
                        // Different engines may produce different encodings
                        // But all should decode back to the same data
                        if let Ok(decoded1) = engines[i].decode(encoded1) {
                            if let Ok(decoded2) = engines[j].decode(encoded2) {
                                if crate::security::constant_time::ct_eq_bytes(&decoded1, test_data)
                                    && crate::security::constant_time::ct_eq_bytes(
                                        &decoded2, test_data,
                                    )
                                {
                                    // Both decoded correctly to original data
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // Attack 2: Hex decoding with malicious patterns
            let hex_attack_patterns: Vec<(String, &str)> = vec![
                ("".to_string(), "Empty hex string"),
                ("0".to_string(), "Odd length hex"),
                ("gg".to_string(), "Invalid hex characters"),
                ("0x41".to_string(), "Hex with prefix"),
                ("41424344454647".to_string(), "Odd length valid hex"),
                ("41_42_43_44".to_string(), "Hex with separators"),
                ("41:42:43:44".to_string(), "Hex with colons"),
                ("41-42-43-44".to_string(), "Hex with dashes"),
                ("41 42 43 44".to_string(), "Hex with spaces"),
                ("\n41\t42\r43\n44\n".to_string(), "Hex with control chars"),
                ("4141414141414141".repeat(1000), "Very long hex"),
                ("DEADBEEF".repeat(1000), "Repeating pattern"),
                ("00".repeat(10000), "All zeros"),
                ("FF".repeat(10000), "All ones"),
            ];

            for (hex_input, description) in hex_attack_patterns {
                let decode_result = hex::decode(&hex_input);

                match decode_result {
                    Ok(decoded) => {
                        // If decoding succeeded, verify it's reasonable
                        assert!(
                            decoded.len() <= hex_input.len(),
                            "{} should not decode to longer data",
                            description
                        );

                        // Re-encode should be consistent (modulo case/formatting)
                        let re_encoded = hex::encode(&decoded);
                        let normalized_original = hex_input
                            .chars()
                            .filter(|c| c.is_ascii_hexdigit())
                            .collect::<String>()
                            .to_lowercase();

                        if hex_input.len() % 2 == 0
                            && hex_input.chars().all(|c| c.is_ascii_hexdigit())
                        {
                            assert_eq!(
                                re_encoded, normalized_original,
                                "{} should round-trip consistently",
                                description
                            );
                        }
                    }
                    Err(_) => {
                        // Decoding failure is expected for malformed input
                    }
                }
            }

            // Attack 3: Base64 padding manipulation attacks
            let padding_attacks = vec![
                ("QQ", "No padding needed"),
                ("QQ=", "Single padding"),
                ("QQ==", "Double padding"),
                ("QQ===", "Triple padding (invalid)"),
                ("QQ====", "Quadruple padding (invalid)"),
                ("QUE", "Missing padding"),
                ("QUE=", "Correct padding"),
                ("QUE==", "Extra padding"),
                ("", "Empty base64"),
                ("=", "Only padding"),
                ("==", "Only double padding"),
                ("A", "Single character"),
                ("AB", "Two characters"),
                ("ABC", "Three characters"),
            ];

            for (b64_input, description) in padding_attacks {
                for (engine_idx, engine) in engines.iter().enumerate() {
                    let decode_result = engine.decode(b64_input);

                    match decode_result {
                        Ok(decoded) => {
                            // If successful, should be valid
                            let re_encoded = engine.encode(&decoded);

                            // For padding engines (STANDARD = 0, URL_SAFE = 2), verify padding behavior
                            if matches!(engine_idx, 0 | 2) {
                                // Should include proper padding
                                let expected_padding = (3 - (decoded.len() % 3)) % 3;
                                assert_eq!(
                                    re_encoded.chars().rev().take_while(|&c| c == '=').count(),
                                    expected_padding,
                                    "{} should have correct padding",
                                    description
                                );
                            }
                        }
                        Err(_) => {
                            // Failure expected for malformed padding
                        }
                    }
                }
            }

            // Attack 4: Encoding consistency across multiple operations
            let consistency_test_data = vec![
                b"".to_vec(),
                b"A".to_vec(),
                b"AB".to_vec(),
                b"ABC".to_vec(),
                b"ABCD".to_vec(),
                b"\x00".to_vec(),
                b"\xFF".to_vec(),
                (0..256).map(|i| i as u8).collect(),
                vec![0x00; 10000],
                vec![0xFF; 10000],
                b"The quick brown fox jumps over the lazy dog".to_vec(),
            ];

            for test_data in consistency_test_data {
                // Hex consistency
                let hex_encoded = hex::encode(&test_data);
                let hex_decoded = hex::decode(&hex_encoded)
                    .unwrap_or_else(|e| panic!("Hex round-trip failed: {}", e));
                assert_eq!(test_data, hex_decoded, "Hex encoding should be consistent");

                // Base64 consistency across engines
                for engine in &engines {
                    let b64_encoded = engine.encode(&test_data);
                    let b64_decoded = engine
                        .decode(&b64_encoded)
                        .expect("Base64 should round-trip");
                    assert_eq!(
                        test_data, b64_decoded,
                        "Base64 encoding should be consistent for {:?}",
                        engine
                    );
                }
            }

            // Attack 5: Memory exhaustion through large encoding operations
            let large_sizes = vec![1024, 10240, 102400, 1024000];

            for size in large_sizes {
                let large_data = vec![0x42; size];

                // Hex encoding/decoding performance
                let start = std::time::Instant::now();
                let hex_encoded = hex::encode(&large_data);
                let hex_duration = start.elapsed();

                assert!(
                    hex_duration.as_millis() < 1000,
                    "Hex encoding {} bytes should be fast",
                    size
                );

                let hex_decoded = hex::decode(&hex_encoded)
                    .unwrap_or_else(|e| panic!("Large hex decode failed: {}", e));
                assert_eq!(large_data, hex_decoded, "Large hex should round-trip");

                // Base64 encoding/decoding performance
                let start = std::time::Instant::now();
                let b64_encoded = BASE64_STANDARD.encode(&large_data);
                let b64_duration = start.elapsed();

                assert!(
                    b64_duration.as_millis() < 1000,
                    "Base64 encoding {} bytes should be fast",
                    size
                );

                let b64_decoded = BASE64_STANDARD
                    .decode(&b64_encoded)
                    .expect("Large base64 should decode");
                assert_eq!(large_data, b64_decoded, "Large base64 should round-trip");
            }
        }

        #[test]
        fn test_cli_structure_validation_and_injection_resistance() {
            // Attack 1: String field injection resistance testing
            let malicious_strings = vec![
                "".to_string(),                                           // Empty
                String::from_utf8_lossy(&[0x00, 0x01, 0xFF]).to_string(), // Binary data
                "../../etc/passwd".to_string(),                           // Path traversal
                "${jndi:ldap://evil.com}".to_string(),                    // JNDI injection
                "<script>alert('xss')</script>".to_string(),              // XSS
                "'; DROP TABLE users; --".to_string(),                    // SQL injection
                "\n\r\t\x1b[31mCOLOR\x1b[0m".to_string(),                 // Control chars + ANSI
                "🦀".repeat(1000),                                        // Large Unicode
                "test with\nnewlines\rand\ttabs".to_string(),             // Multiline
                "|echo pwned".to_string(),                                // Command injection
                "$(whoami)".to_string(),                                  // Command substitution
                "`id`".to_string(),                                       // Command substitution
                "normal_value".to_string(),                               // Normal case
            ];

            // Test PathBuf handling with malicious paths
            for (i, malicious_str) in malicious_strings.iter().enumerate() {
                let path = PathBuf::from(malicious_str);

                // PathBuf should handle malicious strings safely
                assert_eq!(
                    path.to_string_lossy(),
                    *malicious_str,
                    "PathBuf {} should preserve string content",
                    i
                );

                // Test path operations don't cause issues
                let _parent = path.parent();
                let _filename = path.file_name();
                let _extension = path.extension();

                // Should not panic on malicious paths
            }

            // Attack 2: Option<T> field manipulation
            let option_test_values = vec![Some(0u16), Some(u16::MAX), Some(42), None];

            for option_val in option_test_values {
                // Test serialization of Option fields
                let test_output = VerifyContractOutput {
                    command: "test".to_string(),
                    contract_version: "1.0.0".to_string(),
                    schema_version: "v1".to_string(),
                    compat_version: option_val,
                    verdict: "PASS".to_string(),
                    status: "OK".to_string(),
                    exit_code: 0,
                    reason: "test".to_string(),
                    details: None,
                };

                let serialization = serde_json::to_string(&test_output);
                assert!(
                    serialization.is_ok(),
                    "Option value {:?} should serialize",
                    option_val
                );
            }

            // Attack 3: Numeric field boundary testing
            let numeric_boundaries = vec![
                (i32::MIN, "Minimum i32"),
                (i32::MAX, "Maximum i32"),
                (0, "Zero"),
                (-1, "Negative one"),
                (1, "Positive one"),
            ];

            for (value, description) in numeric_boundaries {
                let output_with_exit_code = VerifyContractOutput {
                    command: "boundary_test".to_string(),
                    contract_version: "1.0.0".to_string(),
                    schema_version: "v1".to_string(),
                    compat_version: None,
                    verdict: "UNKNOWN".to_string(),
                    status: "TESTING".to_string(),
                    exit_code: value,
                    reason: description.to_string(),
                    details: None,
                };

                // Should handle extreme exit codes
                assert_eq!(
                    output_with_exit_code.exit_code, value,
                    "{} should be preserved",
                    description
                );

                let serialization = serde_json::to_string(&output_with_exit_code);
                assert!(serialization.is_ok(), "{} should serialize", description);
            }

            // Attack 4: JSON Value field injection through details
            let json_injection_details = vec![
                None,
                Some(serde_json::json!(null)),
                Some(serde_json::json!("")),
                Some(serde_json::json!("string_value")),
                Some(serde_json::json!(42)),
                Some(serde_json::json!(true)),
                Some(serde_json::json!([])),
                Some(serde_json::json!({})),
                Some(serde_json::json!({
                    "normal": "value",
                    "injection": "attempt",
                    "nested": {
                        "deep": ["array", "values"]
                    }
                })),
                Some(serde_json::json!({
                    "malicious": "../../../etc/passwd",
                    "evil": "${jndi:ldap://evil.com}",
                    "xss": "<script>alert('xss')</script>"
                })),
                Some(serde_json::json!(vec!["a"; 10000])), // Large array
            ];

            for (i, details) in json_injection_details.iter().enumerate() {
                let output_with_details = VerifyContractOutput {
                    command: "injection_test".to_string(),
                    contract_version: "1.0.0".to_string(),
                    schema_version: "v1".to_string(),
                    compat_version: None,
                    verdict: "TESTING".to_string(),
                    status: "IN_PROGRESS".to_string(),
                    exit_code: 0,
                    reason: format!("Test case {}", i),
                    details: details.clone(),
                };

                let serialization = serde_json::to_string(&output_with_details);
                assert!(
                    serialization.is_ok(),
                    "Details injection test {} should serialize",
                    i
                );

                if let Some(detail_value) = details {
                    let json_str = serialization.unwrap();

                    // Verify details are properly nested and escaped
                    assert!(
                        json_str.contains("\"details\":"),
                        "Details field should be present in JSON"
                    );

                    // Should not contain unescaped injection attempts
                    if detail_value.is_object() {
                        // Complex objects should be properly serialized
                        assert!(
                            !json_str.contains("\"malicious\":\"../../../etc/passwd\"details\":"),
                            "JSON structure should not be corrupted by injection"
                        );
                    }
                }
            }

            // Attack 5: Nested structure consistency verification
            let nested_structures = vec![
                RunDependencyTrustResult {
                    dependency_name: "test-package".to_string(),
                    version_requirement: "*".to_string(),
                    section: "dependencies".to_string(),
                    extension_id: "ext-123".to_string(),
                    status: RunDependencyTrustStatus::Trusted,
                    trust_card_version: Some(1),
                    risk_level: Some("LOW".to_string()),
                    detail: "All checks passed".to_string(),
                },
                RunDependencyTrustResult {
                    dependency_name: "malicious-package".to_string(),
                    version_requirement: ">=0.0.0".to_string(),
                    section: "dev-dependencies".to_string(),
                    extension_id: "ext-456".to_string(),
                    status: RunDependencyTrustStatus::Quarantined,
                    trust_card_version: None,
                    risk_level: Some("CRITICAL".to_string()),
                    detail: "Multiple security vulnerabilities detected".to_string(),
                },
            ];

            for (i, nested_struct) in nested_structures.iter().enumerate() {
                let serialization = serde_json::to_string(nested_struct);
                assert!(
                    serialization.is_ok(),
                    "Nested structure {} should serialize",
                    i
                );

                let json_str = serialization.unwrap();
                let deserialization: Result<RunDependencyTrustResult, _> =
                    serde_json::from_str(&json_str);
                assert!(
                    deserialization.is_ok(),
                    "Nested structure {} should deserialize",
                    i
                );

                let deserialized = deserialization.unwrap();
                assert_eq!(
                    nested_struct.dependency_name, deserialized.dependency_name,
                    "Dependency name should be preserved"
                );
                assert_eq!(
                    nested_struct.status, deserialized.status,
                    "Status should be preserved"
                );
            }
        }

        /// bd-2vzvm: neither a missing key nor an empty explicit override
        /// authorizes issuance, even when a provisioned file is available.
        #[test]
        fn test_remotecap_fails_closed_without_signing_key_in_production() {
            let tmp = tempfile::tempdir().expect("tempdir");

            let missing = resolve_remotecap_signing_key_with_env(tmp.path(), None)
                .expect_err("no signing authority");
            assert!(
                missing
                    .to_string()
                    .contains("FRANKEN_NODE_REMOTECAP_KEY is not set")
            );
            let path = tmp.path().join(REMOTECAP_SIGNING_KEY_RELATIVE_PATH);
            std::fs::create_dir_all(path.parent().expect("key parent")).expect("mkdir");
            std::fs::write(&path, "franken-node-remotecap-fixture-key-2026\n").expect("key");
            let file = resolve_remotecap_signing_key_with_env(tmp.path(), None).expect("key file");
            let empty = resolve_remotecap_signing_key_with_env(tmp.path(), Some(""))
                .expect_err("empty override must not use file");
            assert!(empty.to_string().contains("environment variable is empty"));
            let explicit = resolve_remotecap_signing_key_with_env(
                tmp.path(),
                Some("valid-production-key-12345"),
            )
            .expect("explicit override");
            // Independent HKDF and Ed25519 vectors from Python cryptography.
            assert_eq!(
                hex::encode(file.verifying_key().as_bytes()),
                "388acbd867c9922c2e0ce3df181826f017a699233c686ce643324e5d8456ae74"
            );
            assert_eq!(
                hex::encode(explicit.verifying_key().as_bytes()),
                "7360a3caa596125346304f9ab5524f805d57074ead715a0ad76e3a8b0e72e64e"
            );
        }

        /// Test that verifies remotecap CLI operations require valid signing key material
        #[test]
        fn test_remotecap_cli_operations_require_valid_signing_key() {
            let tmp = tempfile::tempdir().expect("tempdir");

            for material in ["   ", "x", "prod-key-abc123", "passwordpasswordpassword"] {
                assert!(
                    resolve_remotecap_signing_key_with_env(tmp.path(), Some(material)).is_err()
                );
            }
            let key_path = tmp.path().join(REMOTECAP_SIGNING_KEY_RELATIVE_PATH);
            std::fs::create_dir_all(key_path.parent().expect("key parent")).expect("mkdir");
            std::fs::write(&key_path, "   \n").expect("write empty key");
            let empty_file_result = resolve_remotecap_signing_key_with_env(tmp.path(), None);
            assert!(
                empty_file_result.is_err(),
                "Empty provisioned key file must fail closed"
            );
        }

        /// A resolved key issues a token verifiable with its public key alone.
        #[test]
        fn test_remotecap_provider_gate_construction_security_invariants() {
            use crate::security::remote_cap::{
                CapabilityGate, CapabilityProvider, RemoteCapError, RemoteOperation, RemoteScope,
            };
            let tmp = tempfile::tempdir().expect("project");
            let material = "valid-production-key-12345";
            let key = resolve_remotecap_signing_key_with_env(tmp.path(), Some(material))
                .expect("resolved key");
            let mut gate = CapabilityGate::with_ed25519_verifying_key(key.verifying_key());
            let provider = CapabilityProvider::with_ed25519_signing_key(key);
            let op = RemoteOperation::NetworkEgress;
            let endpoint = "https://api.example.com/data";
            let (cap, _) = provider
                .issue(
                    "operator",
                    RemoteScope::new(vec![op], vec![endpoint.into()]),
                    100,
                    60,
                    true,
                    false,
                    "issue",
                )
                .expect("issue");
            gate.authorize_network(Some(&cap), op, endpoint, 101, "authorize")
                .expect("public key verifies");
            let mut shared = CapabilityGate::new(material).expect("shared-secret mode");
            assert_eq!(
                shared.authorize_network(Some(&cap), op, endpoint, 101, "wrong-scheme"),
                Err(RemoteCapError::InvalidSignature)
            );

            // Test that empty/whitespace keys are rejected by the constructors themselves
            let empty_provider = CapabilityProvider::new("");
            assert!(
                empty_provider.is_err(),
                "CapabilityProvider should reject empty key"
            );

            let whitespace_provider = CapabilityProvider::new("   ");
            assert!(
                whitespace_provider.is_err(),
                "CapabilityProvider should reject whitespace key"
            );

            let empty_gate = CapabilityGate::new("");
            assert!(
                empty_gate.is_err(),
                "CapabilityGate should reject empty key"
            );

            let whitespace_gate = CapabilityGate::new("  \t\n  ");
            assert!(
                whitespace_gate.is_err(),
                "CapabilityGate should reject whitespace key"
            );
        }

        #[test]
        fn test_execution_receipt_id_no_placeholder_regression() {
            // Regression test for bd-zxa8x: Ensure receipt IDs are never placeholder strings
            let tmp = tempfile::tempdir().expect("tempdir");
            let app_path = tmp.path().join("index.js");
            std::fs::write(&app_path, "console.log('receipt');\n").expect("write app");

            let preflight = evaluate_preflight(tmp.path(), Profile::Strict);
            let make_dispatch =
                |started_at: &str, finished_at: &str| ops::engine_dispatcher::RunDispatchReport {
                    runtime: "node".to_string(),
                    runtime_path: "/usr/bin/node".to_string(),
                    target: app_path.display().to_string(),
                    working_dir: tmp.path().display().to_string(),
                    used_fallback_runtime: false,
                    started_at_utc: started_at.to_string(),
                    finished_at_utc: finished_at.to_string(),
                    duration_ms: 60_000,
                    exit_code: Some(0),
                    terminated_by_signal: false,
                    telemetry: None,
                    captured_output: ops::engine_dispatcher::CapturedProcessOutput {
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                    host_effect_ledger: None,
                    native_replay: None,
                    #[cfg(feature = "engine")]
                    runtime_evidence_identity_capture: None,
                    #[cfg(feature = "engine")]
                    runtime_evidence_identity_capture_path: None,
                    sentinel: None,
                    engine_decision: None,
                    invocation_settings: None,
                };
            let dispatch1 = make_dispatch("2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z");
            let dispatch2 = make_dispatch("2026-01-01T00:02:00Z", "2026-01-01T00:03:00Z");

            // Generate receipt
            let receipt = build_run_execution_receipt(
                &app_path,
                "strict",
                Profile::Strict,
                &preflight,
                &dispatch1,
                vec![], // ssrf_violations
                vec![], // auto_quarantined_extensions
                None,   // sentinel_enforcement
                None,   // lockstep_verdict
                None,   // compat_preflight
                None,   // execution_failure
            )
            .expect("receipt generation should succeed");

            // Critical assertion: receipt ID must never be the old placeholder
            assert_ne!(
                receipt.core.receipt_id, "pending",
                "Receipt ID must not be placeholder string - should be proper UUID"
            );

            // Additional validation: receipt ID should parse as a valid 36-char UUID
            assert!(
                receipt.core.receipt_id.len() == 36
                    && uuid::Uuid::parse_str(&receipt.core.receipt_id).is_ok(),
                "Receipt ID should be UUID format, got: {}",
                receipt.core.receipt_id
            );

            // Deterministic receipt ID: identical recorded inputs yield identical UUIDs
            let receipt_same = build_run_execution_receipt(
                &app_path,
                "strict",
                Profile::Strict,
                &preflight,
                &dispatch1,
                vec![],
                vec![],
                None,
                None,
                None,
                None,
            )
            .expect("deterministic repeat receipt generation should succeed");
            assert_eq!(receipt.core.receipt_id, receipt_same.core.receipt_id);

            // Distinct execution runs produce distinct deterministic UUIDs
            let receipt2 = build_run_execution_receipt(
                &app_path,
                "strict",
                Profile::Strict,
                &preflight,
                &dispatch2,
                vec![],
                vec![],
                None,
                None,
                None,
                None,
            )
            .expect("second receipt generation should succeed");

            assert_ne!(
                receipt.core.receipt_id, receipt2.core.receipt_id,
                "Receipt IDs should differ across distinct dispatch runs"
            );
        }
    }

    /// Test SSRF protection validation functions.
    #[cfg(feature = "http-client")]
    mod ssrf_protection_tests {
        use super::*;

        #[test]
        fn validate_package_name_rejects_invalid_names() {
            // Invalid: too long
            let long_name = "a".repeat(215);
            assert!(validate_package_name(&long_name).is_err());

            // Invalid: starts with dot
            assert!(validate_package_name(".dotpackage").is_err());

            // Invalid: starts with underscore
            assert!(validate_package_name("_underscore").is_err());

            // Invalid: uppercase
            assert!(validate_package_name("UpperCase").is_err());

            // Invalid: contains path traversal
            assert!(validate_package_name("package/../evil").is_err());
            assert!(validate_package_name("package//evil").is_err());

            // Invalid: special characters
            assert!(validate_package_name("package@evil").is_err());
            assert!(validate_package_name("package$evil").is_err());
            for name in [
                "@scope",
                "@/package",
                "@scope/",
                "@scope/package/extra",
                "@scope//package",
                "@@scope/package",
                "@.scope/package",
                "@scope/_package",
                "@Scope/package",
                "@scope/Package",
                "@scope/package..name",
                "@scope/package%2Fextra",
                "@scope/package?redirect=evil",
                "@scope/package#fragment",
                "@scope\\package",
            ] {
                assert!(validate_package_name(name).is_err(), "{name}");
            }
        }

        #[test]
        fn validate_package_name_accepts_valid_names() {
            // Valid npm package names
            assert!(validate_package_name("express").is_ok());
            assert!(validate_package_name("lodash").is_ok());
            assert!(validate_package_name("some-package").is_ok());
            assert!(validate_package_name("package.name").is_ok());
            assert!(validate_package_name("package_name").is_ok());
            assert!(validate_package_name("package123").is_ok());
            assert!(validate_package_name("@scope/package").is_ok());
            assert!(validate_package_name("@acme-tools/shared_runtime").is_ok());
            assert!(validate_package_name("@scope.name/package.v2").is_ok());
        }

        #[test]
        fn scoped_package_names_are_encoded_as_one_registry_url_component() {
            let encoded = percent_encode_path_component("@acme-tools/shared_runtime");
            assert_eq!(encoded, "%40acme-tools%2Fshared_runtime");
            for url in [
                format!("{TRUST_SCAN_NPM_REGISTRY_BASE_URL}/{encoded}"),
                format!(
                    "{TRUST_SCAN_DEPS_DEV_BASE_URL}/systems/npm/packages/{encoded}/versions/1.2.3:dependents"
                ),
            ] {
                assert!(validate_trust_scan_url(&url).is_ok(), "{url}");
            }
        }

        #[test]
        fn validate_version_string_rejects_invalid_versions() {
            // Invalid: too long
            let long_version = "1.".repeat(50);
            assert!(validate_version_string(&long_version).is_err());

            // Invalid: contains path traversal
            assert!(validate_version_string("1.0.0/../evil").is_err());
            assert!(validate_version_string("1.0.0//evil").is_err());

            // Invalid: special characters
            assert!(validate_version_string("1.0.0@evil").is_err());
            assert!(validate_version_string("1.0.0$evil").is_err());
        }

        #[test]
        fn validate_version_string_accepts_valid_versions() {
            // Valid semantic versions
            assert!(validate_version_string("1.0.0").is_ok());
            assert!(validate_version_string("1.0.0-alpha").is_ok());
            assert!(validate_version_string("1.0.0+build").is_ok());
            assert!(validate_version_string("1.0.0-alpha.1").is_ok());
        }

        #[test]
        fn validate_trust_scan_url_rejects_untrusted_domains() {
            // Invalid: untrusted domain
            assert!(validate_trust_scan_url("https://evil.com/api").is_err());
            assert!(validate_trust_scan_url("https://api.evil.com/v1").is_err());

            // Invalid: HTTP (not HTTPS)
            assert!(validate_trust_scan_url("http://api.deps.dev/v3alpha").is_err());

            // Invalid: contains credentials
            assert!(validate_trust_scan_url("https://user:pass@api.deps.dev/v3alpha").is_err());

            // Invalid: too long
            let long_url = format!("https://api.deps.dev/{}", "a".repeat(2040));
            assert!(validate_trust_scan_url(&long_url).is_err());
        }

        #[test]
        fn validate_trust_scan_url_accepts_trusted_domains() {
            // Valid: trusted domains
            assert!(
                validate_trust_scan_url("https://api.deps.dev/v3alpha/systems/npm/packages/test")
                    .is_ok()
            );
            assert!(validate_trust_scan_url("https://registry.npmjs.org/test").is_ok());
        }
    }
}
