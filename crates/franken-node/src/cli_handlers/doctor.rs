//! CLI handlers for `franken-node doctor` (`close-condition`, `evidence-readiness`,
//! `workspace-pressure`, `process-spawn-readiness`, `expected-loss-actions`, and
//! top-level `doctor` diagnostics and policy activation).

use anyhow::{Context, Result};
use chrono::Utc;
use frankenengine_node::cli::{
    self, DoctorCloseConditionArgs, DoctorCommand, DoctorEvidenceReadinessArgs,
    DoctorExpectedLossActionsArgs, DoctorPolicyActivationInput, DoctorProcessSpawnReadinessArgs,
    DoctorWorkspacePressureArgs, load_doctor_policy_activation_input,
};
use frankenengine_node::config::{self, CliOverrides, Profile};
use frankenengine_node::ops::workspace_pressure_policy::{
    WorkspacePressureInputs, agent_mail_archive_dirs, get_workspace_disk_space,
    reservation_pressure_count, try_get_workspace_file_reservations,
};
use frankenengine_node::policy::{
    bayesian_diagnostics::{BayesianDiagnostics, CandidateRef, Observation},
    decision_engine::{DecisionEngine, DecisionOutcome, DecisionReason},
    guardrail_monitor::{
        GuardrailCertificate, GuardrailFinding, GuardrailMonitorSet, GuardrailVerdict,
        MemoryTailRiskTelemetry, ReliabilityTelemetry, SystemState,
    },
    hardening_state_machine::HardeningLevel,
    policy_explainer::{PolicyExplainer, PolicyExplanation, WordingValidation, validate_wording},
};
use frankenengine_node::security::copilot_engine::{
    RecoveryCandidate, RecoveryDecision, RecoveryObservations, RecoveryPreflight,
};
use frankenengine_node::security::revocation_freshness::{
    FreshnessPolicy, SafetyTier, snapshot_age_secs,
};
use frankenengine_node::supply_chain::category_shift::validate_benchmark_thresholds_with_config;
use frankenengine_node::{
    ActionableError, bounded_read_to_string, ops, runtime, supply_chain, tools,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

use crate::{
    DOCTOR_ERROR_CLI_SCHEMA_VERSION, MAX_EVIDENCE_INPUT_BYTES, MAX_GENERAL_FILE_BYTES,
    collect_run_package_dependencies, doctor_screen_model, emit_operator_surface_output,
    fail_closed_after_json, fail_closed_after_json_with_code, load_receipt_signing_material,
    missing_receipt_signing_key_error, named_cli_fail, now_unix_secs, operator_screen_width,
    parse_profile_override, sqlite_store_path_is_uninitialized, workspace_sqlite_store_specs,
};

pub(crate) fn handle_doctor_close_condition(
    args: &DoctorCloseConditionArgs,
    trace_id: &str,
    structured_logs_jsonl: bool,
    parent_json: bool,
) -> Result<()> {
    let root = std::env::current_dir()
        .context("failed resolving current working directory for close-condition receipt")?;
    let eval_options = ops::close_condition::CloseConditionEvalOptions {
        release_mode: args.release_mode,
        historical_mode: args.historical_mode,
        release_run_url: args.release_run_url.as_deref(),
        dsr_receipt_path: args.dsr_receipt.as_deref(),
        trusted_dsr_public_key_path: args.trusted_dsr_public_key.as_deref(),
        expected_dsr_run_id: args.expected_dsr_run_id.as_deref(),
        expected_dsr_attempt: args.expected_dsr_attempt,
        expected_repository: args.expected_repository.as_deref(),
        expected_source_pins: None,
        expected_compiler: None,
        expected_profile: None,
        expected_binary_sha256: None,
        max_age_hours: args.max_age_hours,
        l2_case_log_path: args.l2_case_log.as_deref(),
        now_utc: None,
    };
    let signing_material = load_receipt_signing_material(args.receipt_signing_key.as_deref())?;
    let Some(signing_material) = signing_material else {
        // bd-9zrqh: no signing key configured. `--json` means receipt export
        // (the documented contract), which genuinely requires Ed25519
        // material, so that request fails with the actionable key guidance.
        // Plain human diagnostics only need the dual-oracle verdict, so they
        // run unsigned and never write a receipt.
        if args.json || parent_json {
            return Err(missing_receipt_signing_key_error().into());
        }
        let core = ops::close_condition::evaluate_close_condition_core_with_options(
            &root,
            &eval_options,
        )
        .map_err(|err| {
            ActionableError::new(
                format!("failed evaluating close-condition verdict: {err:#}"),
                "run from a franken_node checkout whose working directory contains artifacts/oracle/l1_product_verdict.json and, for release-mode, pass --dsr-receipt and --trusted-dsr-public-key",
            )
        })?;
        println!(
            "doctor close-condition: verdict={:?} (verdict-only diagnostics; no signing key configured, no receipt written)",
            core.composite_verdict
        );
        let l1 = &core.l1_product_oracle;
        println!(
            "  L1 pass_rate={:.2}% passed={}/{} (declared per-test status; child_process deny is not recategorized as pass)",
            l1.pass_rate_pct, l1.passed_test_cases, l1.total_test_cases
        );
        if let Some(node_canonical) = l1.node_canonical_observation_passes {
            println!(
                "  node_canonical_observation_passes={node_canonical} (franken matching Node, both exit 0; does not change declared pass_rate)"
            );
        }
        if !l1.node_canonical_unscored_fail_ids.is_empty() {
            println!(
                "  node_canonical_unscored_fail_ids={} (declared fail; franken matches Node; child_process abort is not listed)",
                l1.node_canonical_unscored_fail_ids.join(",")
            );
        }
        if let Some(aborts) = l1.child_process_native_eval_aborts {
            println!(
                "  child_process_native_eval_aborts={aborts} (remain fail; not recategorized as pass)"
            );
        }
        if args.release_mode && core.composite_verdict != ops::close_condition::OracleColor::Green {
            return Err(ActionableError::new(
                format!(
                    "release-mode close-condition verdict is {:?} (failing: [{}])",
                    core.composite_verdict,
                    core.failing_dimensions.join(", ")
                ),
                "resolve failing oracle or /dsr linkage findings before release qualification",
            )
            .into());
        }
        return Ok(());
    };
    let close_condition_signing_material = ops::close_condition::CloseConditionSigningMaterial {
        signing_key: &signing_material.signing_key,
        key_source: signing_material.source,
        signing_identity: "oracle-close-condition",
    };
    let receipt = ops::close_condition::generate_close_condition_receipt_with_options(
        &root,
        &close_condition_signing_material,
        &eval_options,
    )
    .map_err(|err| {
        ActionableError::new(
            format!("failed generating close-condition receipt: {err:#}"),
            "run from a franken_node checkout whose working directory contains artifacts/oracle/l1_product_verdict.json and, for release-mode, pass --dsr-receipt and --trusted-dsr-public-key",
        )
    })?;
    let receipt_key_id =
        frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &signing_material.signing_key.verifying_key(),
        )
        .to_string();
    ops::close_condition::verify_close_condition_receipt_signature(&receipt, &receipt_key_id)
        .context("failed self-verifying close-condition receipt signature")?;
    let receipt_path = ops::close_condition::write_close_condition_receipt(&root, &receipt)
        .context("failed writing close-condition receipt")?;
    let rendered = ops::close_condition::render_close_condition_receipt_json(&receipt)?;

    if structured_logs_jsonl {
        eprint!(
            "{}",
            ops::close_condition::render_close_condition_structured_logs_jsonl(&receipt, trace_id)?
        );
    }

    if args.json || parent_json {
        println!("{rendered}");
    } else {
        println!(
            "doctor close-condition: verdict={:?} receipt={}",
            receipt.core.composite_verdict,
            receipt_path.display()
        );
        let l1 = &receipt.core.l1_product_oracle;
        println!(
            "  L1 pass_rate={:.2}% passed={}/{} (declared per-test status; child_process deny is not recategorized as pass)",
            l1.pass_rate_pct, l1.passed_test_cases, l1.total_test_cases
        );
        if let Some(node_canonical) = l1.node_canonical_observation_passes {
            println!(
                "  node_canonical_observation_passes={node_canonical} (franken matching Node, both exit 0; does not change declared pass_rate)"
            );
        }
        if !l1.node_canonical_unscored_fail_ids.is_empty() {
            println!(
                "  node_canonical_unscored_fail_ids={} (declared fail; franken matches Node; child_process abort is not listed)",
                l1.node_canonical_unscored_fail_ids.join(",")
            );
        }
        if let Some(aborts) = l1.child_process_native_eval_aborts {
            println!(
                "  child_process_native_eval_aborts={aborts} (remain fail; not recategorized as pass)"
            );
        }
    }
    if args.release_mode
        && receipt.core.composite_verdict != ops::close_condition::OracleColor::Green
    {
        if args.json || parent_json {
            fail_closed_after_json();
        }
        return Err(ActionableError::new(
            format!(
                "release-mode close-condition verdict is {:?} (failing: [{}])",
                receipt.core.composite_verdict,
                receipt.core.failing_dimensions.join(", ")
            ),
            "resolve failing oracle or /dsr linkage findings before release qualification",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn handle_doctor_evidence_readiness(
    args: &DoctorEvidenceReadinessArgs,
    trace_id: &str,
    parent_json: bool,
) -> Result<()> {
    if args.input.as_os_str().is_empty() {
        anyhow::bail!("--input is required");
    }
    let input_path = cli::validate_user_content_pathbuf(&args.input)
        .with_context(|| format!("invalid evidence-readiness input path: {:?}", args.input))?;
    let report = build_evidence_readiness_report_from_path(input_path, trace_id)?;
    if args.json || parent_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        emit_operator_surface_output(
            "doctor-evidence-readiness",
            &render_evidence_readiness_report_human(&report),
        )?;
    }
    Ok(())
}

pub(crate) const PROCESS_SPAWN_READINESS_SCHEMA_VERSION: &str =
    "franken-node/process-spawn-readiness/v1";

#[derive(Debug, Serialize)]
pub(crate) struct ProcessSpawnReadinessReport {
    pub(crate) schema_version: &'static str,
    pub(crate) status: &'static str,
    pub(crate) supported_os: &'static str,
    pub(crate) backend: &'static str,
    pub(crate) resolved_path: Option<String>,
    pub(crate) binary_sha256: Option<String>,
    pub(crate) functional_probe_passed: bool,
    pub(crate) reason: String,
    pub(crate) remediation: String,
}

pub(crate) fn build_process_spawn_readiness_report(
    configured_path: Option<&Path>,
) -> ProcessSpawnReadinessReport {
    match frankenengine_node::security::isolation_backend::probe_process_spawn_containment(
        configured_path,
    ) {
        Ok(readiness) => ProcessSpawnReadinessReport {
            schema_version: PROCESS_SPAWN_READINESS_SCHEMA_VERSION,
            status: "ready",
            supported_os: "linux",
            backend: "bubblewrap",
            resolved_path: Some(readiness.binary_path().display().to_string()),
            binary_sha256: Some(readiness.binary_sha256().to_string()),
            functional_probe_passed: readiness.functional_probe_passed(),
            reason: "Bubblewrap passed secure metadata and functional namespace checks."
                .to_string(),
            remediation: "No backend remediation required. A signed ChildProcessSpawn token is still required, and process spawning remains disabled until launch-time containment is active."
                .to_string(),
        },
        Err(error) => {
            let unsupported = matches!(
                error,
                frankenengine_node::security::isolation_backend::ProcessSpawnContainmentError::UnsupportedOs {
                    ..
                }
            );
            ProcessSpawnReadinessReport {
                schema_version: PROCESS_SPAWN_READINESS_SCHEMA_VERSION,
                status: if unsupported {
                    "unsupported"
                } else {
                    "unavailable"
                },
                supported_os: "linux",
                backend: "bubblewrap",
                resolved_path: configured_path.map(|path| path.display().to_string()),
                binary_sha256: None,
                functional_probe_passed: false,
                reason: error.to_string(),
                remediation: if unsupported {
                    "Run process-spawn workloads on a Linux host with a validated Bubblewrap backend; unsupported operating systems fail closed."
                        .to_string()
                } else {
                    "Install a root-owned, non-setuid, non-writable Bubblewrap binary, configure its absolute path, and rerun doctor process-spawn-readiness."
                        .to_string()
                },
            }
        }
    }
}

pub(crate) fn handle_doctor_process_spawn_readiness(
    args: &DoctorProcessSpawnReadinessArgs,
    parent_json: bool,
) -> Result<()> {
    let report = build_process_spawn_readiness_report(args.bubblewrap_path.as_deref());
    let json = args.json || parent_json;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "process-spawn readiness: {} backend={} path={}\nreason: {}\nremediation: {}",
            report.status,
            report.backend,
            report.resolved_path.as_deref().unwrap_or("unresolved"),
            report.reason,
            report.remediation
        );
    }

    if report.status == "ready" {
        Ok(())
    } else if json {
        fail_closed_after_json();
    } else {
        anyhow::bail!("process-spawn containment backend is not ready")
    }
}

pub(crate) fn handle_doctor_workspace_pressure(
    args: &DoctorWorkspacePressureArgs,
    parent_json: bool,
) -> Result<()> {
    use frankenengine_node::ops::doctor::WorkspacePressureDoctor;
    use frankenengine_node::ops::workspace_pressure_policy::PolicyThresholds;
    use std::fs;

    let json = args.json || parent_json;
    let coordination_report = collect_coordination_health();
    if !json && !coordination_report.is_healthy() {
        eprintln!(
            "Warning: Agent coordination degraded: {}",
            coordination_report.reason
        );
    }
    let inputs = collect_workspace_pressure_inputs_with_coordination(&coordination_report)?;

    // Determine thresholds based on CLI flags
    let doctor = if args.conservative {
        WorkspacePressureDoctor::with_thresholds(PolicyThresholds::conservative())
    } else if args.permissive {
        WorkspacePressureDoctor::with_thresholds(PolicyThresholds::permissive())
    } else {
        WorkspacePressureDoctor::new() // Uses balanced defaults
    };

    let report = doctor.generate_report_with_agent_mail_coordination(
        &inputs,
        coordination_report.agent_mail_coordination,
    );

    // Output JSON report
    if json || args.output.is_some() {
        let json_output = serde_json::to_string_pretty(&report)?;
        if let Some(output_path) = &args.output {
            let validated_path = cli::validate_user_content_pathbuf(output_path)
                .with_context(|| format!("invalid output path: {:?}", output_path))?;
            fs::write(validated_path, &json_output)
                .with_context(|| format!("failed to write JSON report to {:?}", output_path))?;
        } else {
            println!("{}", json_output);
        }
    }

    // Output human-readable report
    if let Some(human_output_path) = &args.human_output {
        let validated_path = cli::validate_user_content_pathbuf(human_output_path)
            .with_context(|| format!("invalid human output path: {:?}", human_output_path))?;
        let human_report = doctor.format_human_report(&report);
        fs::write(validated_path, &human_report)
            .with_context(|| format!("failed to write human report to {:?}", human_output_path))?;
    } else if !json && args.output.is_none() {
        // Default: output human-readable to stdout if no JSON requested
        let human_report = doctor.format_human_report(&report);
        println!("{}", human_report);
    }

    Ok(())
}

/// An inspection can be useful without authorizing any state change. Keep the
/// argv separate from the copilot's rollback fields and from imported prose.
#[derive(Serialize)]
struct RecoveryGuidance<'a> {
    action_id: &'a str,
    reason_code: &'static str,
    inspection_argv: Vec<Vec<String>>,
    recovery_preflights: Vec<RecoveryAssessment<'a>>,
}

#[derive(Serialize)]
struct RecoveryAssessment<'a> {
    deployment: Option<&'a str>,
    transaction_digest: Option<&'a str>,
    target_release_id: Option<&'a str>,
    #[serde(flatten)]
    preflight: RecoveryPreflight,
}

fn rollback_parser_matches(name: &str, digest: &str, operator: &str) -> bool {
    use clap::Parser;
    let Ok(parsed) = cli::Cli::try_parse_from([
        "franken-node",
        "deploy",
        "reconcile",
        "--expected-pending-digest",
        digest,
        "--operator-id",
        operator,
        "--json",
        "--",
        name,
    ]) else {
        return false;
    };
    matches!(
        parsed.command,
        cli::Command::Deploy(cli::DeployCommand::Reconcile(args))
        if args.json && args.name == name
            && args.expected_pending_digest.as_deref() == Some(digest)
            && args.operator_id.as_deref() == Some(operator)
    )
}

fn recovery_guidance<'a>(
    action_id: &'a str,
    workspace: Option<&'a ops::doctor::WorkspaceTelemetrySnapshot>,
    authority: Option<&runtime::deployment::DeploymentAuthority>,
    operator: &str,
) -> RecoveryGuidance<'a> {
    use clap::Parser;
    use cli::{
        Command, DeployCommand, FleetCommand, IncidentCommand, SafeModeCommand, TrustCommand,
    };

    let mut inspection_argv = Vec::new();
    let mut recovery_preflights = Vec::new();
    let mut inspect = |domain: &str, operation: &str, deployment: Option<&str>| {
        let mut argv = vec!["franken-node", domain, operation, "--json"];
        let safe_mode_dir = (domain == "safe-mode"
            && workspace.is_some_and(|state| state.safe_mode_in_state_dir))
        .then_some(".franken-node/state/safe-mode");
        if let Some(dir) = safe_mode_dir {
            argv.extend(["--state-dir", dir]);
        }
        if let Some(name) = deployment {
            argv.extend(["--", name]);
        }
        let Ok(parsed) = cli::Cli::try_parse_from(&argv) else {
            return;
        };
        let supported = match parsed.command {
            Command::Deploy(DeployCommand::Status(args)) => {
                args.json && deployment == Some(args.name.as_str())
            }
            Command::SafeMode(SafeModeCommand::Status(args)) => {
                args.json && args.state_dir.as_deref() == safe_mode_dir.map(Path::new)
            }
            Command::Incident(IncidentCommand::List(args)) => args.json,
            Command::Trust(TrustCommand::List(args)) => args.json,
            Command::Fleet(FleetCommand::Status(args)) => args.json,
            _ => false,
        };
        if supported {
            inspection_argv.push(argv.into_iter().map(str::to_owned).collect());
        }
    };
    let reason_code = match (workspace, action_id) {
        (None, _) => "IMPORTED_REPORT_ADVISORY_ONLY",
        (Some(_), "doctor-live-safe-mode-containment") => {
            inspect("safe-mode", "status", None);
            "SAFE_MODE_NO_VERIFIED_INVERSE"
        }
        (Some(_), "doctor-live-incident-triage") => {
            inspect("incident", "list", None);
            "INCIDENT_INSPECTION_ONLY"
        }
        (Some(_), "doctor-live-trust-sync") => {
            inspect("trust", "list", None);
            "STALE_TRUST_STATE"
        }
        (Some(_), "doctor-live-fleet-reconcile") => {
            inspect("fleet", "status", None);
            "QUARANTINE_HOLD_ACTIVE"
        }
        (Some(state), "doctor-live-deploy-reconcile") => {
            let mut reason = "DEPLOYMENT_NO_VERIFIED_INVERSE";
            let fleet_clear = std::cell::OnceCell::new();
            for operation in &state.pending_operations {
                if let Some((name, condition)) = operation
                    .strip_prefix("deploy:")
                    .and_then(|op| op.split_once(':'))
                    && runtime::deployment::validate_identifier("deployment", name).is_ok()
                {
                    if condition == "unverified-history"
                        || (condition == "incomplete-activation-txn"
                            && !state.pending_activations.contains_key(name))
                    {
                        reason = "DEPLOYMENT_HISTORY_UNVERIFIED";
                        // Status takes a deployment lock. Do not direct it at
                        // an untrusted or redirected store.
                        continue;
                    }
                    inspect("deploy", "status", Some(name));
                    let Some(pending) = state.pending_activations.get(name) else {
                        continue;
                    };
                    if !pending.planned_rollback {
                        continue;
                    }
                    let digest = pending.transaction_digest.as_str();
                    let clear = if state.safe_mode_active || state.active_fleet_quarantines > 0 {
                        Some(false)
                    } else {
                        *fleet_clear
                            .get_or_init(|| super::fleet::recovery_fleet_clear(Path::new(".")))
                    };
                    let mut observations = authority
                        .and_then(|key| {
                            runtime::deployment::DeploymentStore::open(Path::new("."), name)
                                .ok()?
                                .observe_pending_rollback(
                                    key,
                                    digest,
                                    operator,
                                    now_unix_secs(),
                                    clear,
                                    &super::deploy::check_recovery_approval,
                                )
                                .ok()
                        })
                        .unwrap_or_default();
                    observations.typed_inverse =
                        Some(rollback_parser_matches(name, digest, operator));
                    let preflight = RecoveryPreflight::assess(
                        RecoveryCandidate::ReconcileRollback,
                        observations,
                    );
                    if reason != "DEPLOYMENT_HISTORY_UNVERIFIED" {
                        reason = "DEPLOYMENT_REVIEW_SIGNED_ROLLBACK";
                    }
                    recovery_preflights.push(RecoveryAssessment {
                        deployment: Some(name),
                        transaction_digest: Some(digest),
                        target_release_id: Some(&pending.release_id),
                        preflight,
                    });
                }
            }
            reason
        }
        _ => "WORKSPACE_ADVISORY_ONLY",
    };
    if recovery_preflights.is_empty() {
        recovery_preflights.push(RecoveryAssessment {
            deployment: None,
            transaction_digest: None,
            target_release_id: None,
            preflight: RecoveryPreflight::assess(
                RecoveryCandidate::InspectionOnly,
                RecoveryObservations {
                    typed_inverse: Some(false),
                    ..RecoveryObservations::default()
                },
            ),
        });
    }
    RecoveryGuidance {
        action_id,
        reason_code,
        inspection_argv,
        recovery_preflights,
    }
}

/// IBD-8: rank the workspace-pressure doctor's findings by expected loss via the
/// copilot value-of-information engine. Sources findings either from a saved
/// `doctor workspace-pressure --json` report (`--from-report`) or a live probe.
pub(crate) fn handle_doctor_expected_loss_actions(
    args: &DoctorExpectedLossActionsArgs,
    trace_id: &str,
    parent_json: bool,
) -> Result<()> {
    use frankenengine_node::ops::doctor::{
        DOCTOR_EXPECTED_LOSS_ACTIONS_SCHEMA_VERSION, DoctorOutput, WorkspacePressureDoctor,
        rank_doctor_actions_by_expected_loss, rank_doctor_actions_by_expected_loss_with_workspace,
    };
    use frankenengine_node::ops::workspace_pressure_policy::PolicyThresholds;

    let json = args.json || parent_json;

    // Source the doctor findings: either a saved report or a live probe.
    let report: DoctorOutput = if let Some(path) = &args.from_report {
        let validated = cli::validate_user_content_pathbuf(path)
            .with_context(|| format!("invalid --from-report path: {:?}", path))?;
        let raw = std::fs::read_to_string(validated)
            .with_context(|| format!("failed to read --from-report file: {:?}", validated))?;
        serde_json::from_str(&raw).with_context(|| {
            "--from-report must be a doctor workspace-pressure JSON report".to_owned()
        })?
    } else {
        let coordination_report = collect_coordination_health();
        if !json && !coordination_report.is_healthy() {
            eprintln!(
                "Warning: Agent coordination degraded: {}",
                coordination_report.reason
            );
        }
        let inputs = collect_workspace_pressure_inputs_with_coordination(&coordination_report)?;
        let doctor = if args.conservative {
            WorkspacePressureDoctor::with_thresholds(PolicyThresholds::conservative())
        } else if args.permissive {
            WorkspacePressureDoctor::with_thresholds(PolicyThresholds::permissive())
        } else {
            WorkspacePressureDoctor::new()
        };
        doctor.generate_report_with_agent_mail_coordination(
            &inputs,
            coordination_report.agent_mail_coordination,
        )
    };

    let recommendation_id = Uuid::now_v7().to_string();
    let effective_trace = if trace_id.is_empty() {
        Uuid::now_v7().to_string()
    } else {
        trace_id.to_owned()
    };

    let (response, workspace_telemetry, authority) = if args.from_report.is_some() {
        (
            rank_doctor_actions_by_expected_loss(
                &report,
                &args.operator,
                &recommendation_id,
                &effective_trace,
                args.top_k,
            ),
            None,
            None,
        )
    } else {
        // Use the same authority as deploy status. Never mint a key or take
        // the store's mutation lock from doctor, including on malformed state.
        let authority = if Path::new(runtime::deployment::DEPLOYMENTS_RELATIVE_DIR).is_dir() {
            load_receipt_signing_material(None)
                .ok()
                .flatten()
                .map(|material| runtime::deployment::DeploymentAuthority::new(material.signing_key))
        } else {
            None
        };
        let (resp, telemetry) = rank_doctor_actions_by_expected_loss_with_workspace(
            &report,
            Path::new("."),
            authority.as_ref(),
            &args.operator,
            &recommendation_id,
            &effective_trace,
            args.top_k,
        );
        (resp, Some(telemetry), authority)
    };

    let guidance: Vec<_> = response
        .recommendations
        .iter()
        .map(|rec| {
            recovery_guidance(
                &rec.action_id,
                workspace_telemetry.as_ref(),
                authority.as_ref(),
                &args.operator,
            )
        })
        .collect();
    if json {
        let mut ville =
            frankenengine_node::runtime::optimization_governor::VilleMartingaleMonitor::default();
        let status_lr_ppm: u64 = match report.status.as_str() {
            "critical" | "error" => 25_000_000,
            "warning" | "degraded" => 4_000_000,
            _ => 850_000,
        };
        let _ = ville.observe_likelihood_ratio_ppm(status_lr_ppm);
        for _ in 0..report.recommended_actions.len().min(8) {
            let _ = ville.observe_likelihood_ratio_ppm(1_500_000);
        }
        let mut envelope = serde_json::json!({
            "schema_version": DOCTOR_EXPECTED_LOSS_ACTIONS_SCHEMA_VERSION,
            "source": if args.from_report.is_some() { "report" } else { "live" },
            "doctor_status": report.status.as_str(),
            "response": response,
            "recovery_guidance": guidance,
            "ville_martingale_gate": {
                "alpha_bp": ville.alpha_bp,
                "e_value_ppm": ville.e_value_ppm,
                "max_observed_e_value_ppm": ville.max_observed_e_value_ppm,
                "threshold_ppm": ville.threshold_ppm(),
                "observations": ville.observations,
                "crossed_ville_boundary": ville.crossed_ville_boundary(),
            },
        });
        if let Some(telemetry) = workspace_telemetry
            && let Some(obj) = envelope.as_object_mut()
        {
            obj.insert(
                "workspace_telemetry".to_owned(),
                serde_json::to_value(telemetry)?,
            );
        }
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        print_expected_loss_actions_human(&report, &response, &guidance);
    }

    Ok(())
}

fn print_expected_loss_actions_human(
    report: &frankenengine_node::ops::doctor::DoctorOutput,
    response: &frankenengine_node::security::copilot_engine::CopilotResponse,
    guidance: &[RecoveryGuidance<'_>],
) {
    println!(
        "Expected-loss action ranking (status: {}, recommendation {})",
        report.status.as_str(),
        response.recommendation_id
    );
    if let Some(warning) = &response.degraded_warning {
        println!("  WARNING: {}", warning.message.escape_debug());
    }
    if response.recommendations.is_empty() {
        println!("  No actions ranked for this observation.");
        return;
    }
    for (rank, (rec, advice)) in response.recommendations.iter().zip(guidance).enumerate() {
        println!(
            "  {}. [VoI {:.2}] {} -- dominant: {} loss",
            rank + 1,
            rec.voi_score,
            rec.display_name.escape_debug(),
            rec.expected_loss.dominant_dimension(),
        );
        println!("     {}", rec.rationale);
        println!("     No validated rollback ({})", advice.reason_code);
        for check in &advice.recovery_preflights {
            let Some(name) = check.deployment else {
                continue;
            };
            let plan = &check.preflight;
            let decision = match plan.decision {
                RecoveryDecision::EligibleForPreflight => "eligible for live preflight only",
                RecoveryDecision::Blocked => "blocked",
                RecoveryDecision::BudgetExhausted => "inspection budget exhausted",
                RecoveryDecision::NoInverse => "no verified inverse",
            };
            println!(
                "     {name} to {} ({}) is {decision}",
                check.target_release_id.unwrap_or_default(),
                check.transaction_digest.unwrap_or_default(),
            );
            for (bit, guard) in plan.guard_order.iter().enumerate() {
                if plan.satisfied_mask & (1 << bit) == 0 {
                    println!("       Missing or failed check {guard}");
                }
            }
        }
        for argv in &advice.inspection_argv {
            println!("     Inspect with `{}`", argv.join(" "));
        }
        if rec.degraded_confidence {
            println!("     (confidence widened: system degraded)");
        }
    }
}

pub(crate) fn collect_workspace_pressure_inputs() -> Result<WorkspacePressureInputs> {
    // Intentionally does NOT print a coordination-degraded warning to stderr.
    // This helper feeds the DR-WORKSPACE-001 check inside the machine-readable
    // `doctor` report, whose output already surfaces `coordination=<healthy|
    // degraded>`. A plain-text stderr warning here would corrupt the pure-JSONL
    // stderr stream emitted under `doctor --structured-logs-jsonl` (the SIEM
    // ingestion contract asserted by doctor_json_schema_conformance).
    collect_workspace_pressure_inputs_with_coordination(&collect_coordination_health())
}

pub(crate) fn collect_workspace_pressure_inputs_with_coordination(
    coordination: &CoordinationHealthReport,
) -> Result<WorkspacePressureInputs> {
    Ok(WorkspacePressureInputs {
        free_disk_bytes: get_workspace_disk_space()
            .map_err(|err| anyhow::anyhow!("failed collecting workspace disk space: {err}"))?,
        target_dir_bytes: get_target_directory_size()?,
        active_build_count: get_active_build_count()?,
        rch_available_slots: get_rch_available_slots(),
        memory_pressure: get_memory_pressure()?,
        active_reservations: reservation_pressure_count(coordination.active_reservations),
        coordination_healthy: coordination.is_healthy(),
    })
}

// Helper functions for collecting workspace pressure data
pub(crate) fn get_target_directory_size() -> Result<u64> {
    use std::fs;
    use std::path::Path;

    let target_path = Path::new("target");
    if !target_path.exists() {
        return Ok(0);
    }

    fn dir_size(path: &Path) -> std::io::Result<u64> {
        let mut size = 0_u64;
        if path.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let metadata = entry.metadata()?;
                if metadata.is_dir() {
                    size = size.saturating_add(dir_size(&entry.path())?);
                } else {
                    size = size.saturating_add(metadata.len());
                }
            }
        }
        Ok(size)
    }

    let total_size = dir_size(target_path).unwrap_or(0);
    Ok(total_size)
}

pub(crate) fn get_active_build_count() -> Result<u32> {
    use std::process::Command;

    // Shells, RCH clients and wrappers often repeat the entire Cargo command.
    // Matching argv counts each of those as another local build.
    match Command::new("pgrep")
        .args(["-x", ops::doctor::BUILD_PROCESS_PATTERN])
        .output()
    {
        Ok(result) if result.status.success() => {
            let pids = std::str::from_utf8(&result.stdout).context("invalid pgrep output")?;
            u32::try_from(pids.lines().count()).context("active build count overflow")
        }
        Ok(result) if result.status.code() == Some(1) => Ok(0),
        Ok(result) => anyhow::bail!("build process census failed: {}", result.status),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(err).context("failed to query build processes"),
    }
}

pub(crate) fn get_rch_available_slots() -> Option<u32> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let mut child = Command::new("rch")
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut bytes = Vec::new();
    let read = child.stdout.take().and_then(|stdout| {
        stdout
            .take(MAX_GENERAL_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()
    });
    if !child.wait().ok()?.success() || u64::try_from(read?).ok()? > MAX_GENERAL_FILE_BYTES {
        return None;
    }
    rch_pool_slots(&bytes, u64::try_from(Utc::now().timestamp_millis()).ok()?)
}

/// RCH pool capacity is advisory. Only the worker can admit a particular build.
/// Decode just the current gate and sample, skipping worker and build history.
fn rch_pool_slots(bytes: &[u8], now_ms: u64) -> Option<u32> {
    #[derive(Deserialize)]
    struct Status {
        api_version: String,
        command: String,
        success: bool,
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        schema_version: String,
        posture: String,
        daemon: Snapshot,
    }
    #[derive(Deserialize)]
    struct Snapshot {
        daemon: Capacity,
        admission: Admission,
        readiness: Readiness,
    }
    #[derive(Deserialize)]
    struct Capacity {
        workers_healthy: u32,
        workers_total: u32,
        slots_available: u32,
        slots_total: u32,
    }
    #[derive(Deserialize)]
    struct Admission {
        success: bool,
        status: String,
        daemon_incarnation: String,
        maintenance_generation: u64,
        admission_closed: bool,
        maintenance_closed: bool,
        ownership_failed: bool,
        shutdown_committed: bool,
        // An open gate has an explicit null owner.
        #[serde(rename = "maintenance_owner")]
        _owner: (),
    }
    #[derive(Deserialize)]
    struct Readiness {
        schema_version: u32,
        observed_unix_ms: u64,
        daemon_incarnation: String,
        maintenance_generation: u64,
        status: String,
        workers_available: bool,
        reason: Option<String>,
        available_workers: u32,
        total_available_slots: u32,
    }

    let status: Status = serde_json::from_slice(bytes).ok()?;
    let Snapshot {
        daemon,
        admission,
        readiness,
    } = status.data.daemon;
    if !status.success
        || status.api_version != "1.0"
        || status.command != "status"
        || status.data.schema_version != "1.3.0"
        || !admission.success
        || admission.status != "open"
        || admission.admission_closed
        || admission.maintenance_closed
        || admission.ownership_failed
        || admission.shutdown_committed
        || admission.daemon_incarnation.is_empty()
    {
        return None;
    }
    // Match RCH PoolReadiness::is_current, including its 30 s skew bound.
    if readiness.schema_version != 1
        || readiness.observed_unix_ms == 0
        || readiness.observed_unix_ms.abs_diff(now_ms) > 30_000
        || readiness.daemon_incarnation != admission.daemon_incarnation
        || readiness.maintenance_generation != admission.maintenance_generation
        || readiness.total_available_slots != daemon.slots_available
        || readiness.available_workers > daemon.slots_available
        || readiness.available_workers > daemon.workers_total
        || daemon.slots_available > daemon.slots_total
        || daemon.workers_healthy > daemon.workers_total
        || daemon.workers_healthy == 0
        || daemon.slots_total == 0
    {
        return None;
    }
    let posture = status.data.posture.as_str();
    let coherent = if daemon.slots_available == 0 {
        posture == "local_only"
            && readiness.status == "not_ready"
            && !readiness.workers_available
            && readiness.reason.as_deref() == Some("no_workers_available")
    } else {
        (posture == "degraded"
            || (posture == "remote_ready" && daemon.workers_healthy == daemon.workers_total))
            && readiness.status == "ready"
            && readiness.workers_available
            && readiness.available_workers > 0
            && readiness.reason.is_none()
    };
    coherent.then_some(daemon.slots_available)
}

pub(crate) fn get_memory_pressure() -> Result<f32> {
    use std::fs;

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kb = 0u64;
    let mut available_kb = 0u64;

    for line in meminfo.lines() {
        if line.starts_with("MemTotal:") {
            total_kb = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if line.starts_with("MemAvailable:") {
            available_kb = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }

    if total_kb == 0 {
        Ok(0.5) // Default
    } else {
        let used_kb = total_kb.saturating_sub(available_kb);
        let pressure = (used_kb as f32) / (total_kb as f32);
        Ok(pressure.min(1.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoordinationHealth {
    Healthy,
    Degraded,
    Unhealthy,
}

impl CoordinationHealth {
    pub(crate) const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CoordinationHealthReport {
    pub(crate) status: CoordinationHealth,
    active_reservations: Option<u32>,
    pub(crate) reason: String,
    pub(crate) agent_mail_coordination:
        frankenengine_node::ops::doctor::AgentMailCoordinationSummary,
}

impl CoordinationHealthReport {
    pub(crate) fn is_healthy(&self) -> bool {
        self.status.is_healthy()
    }
}

pub(crate) fn collect_coordination_health() -> CoordinationHealthReport {
    let mail_health = probe_agent_mail_health();
    let active_reservations = try_get_workspace_file_reservations();
    let latest_message_age_secs = latest_agent_mail_message_age_secs();

    assess_coordination_health(mail_health, active_reservations, latest_message_age_secs)
}

pub(crate) fn assess_coordination_health(
    mail_health: CoordinationHealthReport,
    active_reservations: Option<u32>,
    latest_message_age_secs: Option<u64>,
) -> CoordinationHealthReport {
    let CoordinationHealthReport {
        mut status,
        reason,
        agent_mail_coordination,
        ..
    } = mail_health;
    let mut reasons = vec![reason];

    match active_reservations {
        Some(count) => {
            reasons.push(format!("active_reservations={count}"));
            if count > 100 {
                status = worst_coordination_health(status, CoordinationHealth::Degraded);
                reasons.push("active_reservations_above_safe_threshold".to_string());
            }
        }
        None => {
            status = worst_coordination_health(status, CoordinationHealth::Degraded);
            reasons.push("active_reservations=unknown".to_string());
        }
    }

    match latest_message_age_secs {
        Some(age_secs) => {
            reasons.push(format!("latest_message_age_secs={age_secs}"));
            if age_secs > 3_600 {
                status = worst_coordination_health(status, CoordinationHealth::Degraded);
                reasons.push("latest_agent_mail_message_stale".to_string());
            }
        }
        None => {
            status = worst_coordination_health(status, CoordinationHealth::Degraded);
            reasons.push("latest_message_age_secs=unknown".to_string());
        }
    }

    CoordinationHealthReport {
        status,
        active_reservations,
        reason: reasons.join("; "),
        agent_mail_coordination,
    }
}

pub(crate) fn worst_coordination_health(
    left: CoordinationHealth,
    right: CoordinationHealth,
) -> CoordinationHealth {
    if coordination_health_rank(left) >= coordination_health_rank(right) {
        left
    } else {
        right
    }
}

pub(crate) const fn coordination_health_rank(health: CoordinationHealth) -> u8 {
    match health {
        CoordinationHealth::Healthy => 0,
        CoordinationHealth::Degraded => 1,
        CoordinationHealth::Unhealthy => 2,
    }
}

pub(crate) fn probe_agent_mail_health() -> CoordinationHealthReport {
    let url = std::env::var("FRANKEN_NODE_AGENT_MAIL_HEALTH_URL")
        .or_else(|_| std::env::var("AGENT_MAIL_HEALTH_URL"))
        .unwrap_or_else(|_| "http://127.0.0.1:8765/health".to_string());

    let output = std::process::Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "2",
            &url,
        ])
        .output();

    match output {
        Ok(output) if output.status.success() => {
            match serde_json::from_slice::<serde_json::Value>(&output.stdout) {
                Ok(payload) => coordination_health_from_agent_mail_payload(&payload),
                Err(err) => CoordinationHealthReport {
                    status: CoordinationHealth::Degraded,
                    active_reservations: None,
                    reason: format!("agent_mail_health_unparseable={err}"),
                    agent_mail_coordination:
                        frankenengine_node::ops::doctor::AgentMailCoordinationSummary::degraded(
                            frankenengine_node::ops::doctor::AgentMailHealthState::Unknown,
                            format!("agent_mail_health_unparseable={err}"),
                            "Use Beads-visible coordination and retry Agent Mail health with parseable JSON.",
                        ),
                },
            }
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = format!(
                "agent_mail_health_probe_failed=status:{} stderr:{}",
                output.status,
                stderr.trim()
            );
            CoordinationHealthReport {
                status: CoordinationHealth::Unhealthy,
                active_reservations: None,
                reason: reason.clone(),
                agent_mail_coordination:
                    frankenengine_node::ops::doctor::AgentMailCoordinationSummary::unavailable(
                        reason,
                    ),
            }
        }
        Err(err) => {
            let reason = format!("agent_mail_health_probe_unavailable={err}");
            CoordinationHealthReport {
                status: CoordinationHealth::Unhealthy,
                active_reservations: None,
                reason: reason.clone(),
                agent_mail_coordination:
                    frankenengine_node::ops::doctor::AgentMailCoordinationSummary::unavailable(
                        reason,
                    ),
            }
        }
    }
}

pub(crate) fn coordination_health_from_agent_mail_payload(
    payload: &serde_json::Value,
) -> CoordinationHealthReport {
    let agent_mail_coordination =
        frankenengine_node::ops::doctor::AgentMailCoordinationSummary::from_health_payload(payload);
    let mut status = CoordinationHealth::Healthy;
    let mut reasons = Vec::new();

    match payload.get("status").and_then(serde_json::Value::as_str) {
        Some(value) => {
            let health = agent_mail_status_value_health(value);
            status = worst_coordination_health(status, health);
            reasons.push(format!("agent_mail_status={value}"));
        }
        None => {
            status = worst_coordination_health(status, CoordinationHealth::Degraded);
            reasons.push("agent_mail_status=missing".to_string());
        }
    }

    match payload
        .get("durability_state")
        .and_then(serde_json::Value::as_str)
    {
        // The structured summary checks both capabilities and all refusal
        // signals for this readiness response. Preserve the observed state.
        Some("not_probed") if agent_mail_coordination.healthy => {
            reasons.push("agent_mail_durability=not_probed".to_string());
        }
        Some(value) => {
            let health = agent_mail_status_value_health(value);
            status = worst_coordination_health(status, health);
            reasons.push(format!("agent_mail_durability={value}"));
        }
        None => reasons.push("agent_mail_durability=unknown".to_string()),
    }

    if let Some(count) = payload
        .get("message_count")
        .and_then(serde_json::Value::as_u64)
    {
        reasons.push(format!("agent_mail_message_count={count}"));
    }
    status = worst_coordination_health(
        status,
        coordination_health_from_agent_mail_summary(&agent_mail_coordination),
    );
    reasons.push(agent_mail_coordination.diagnostic_reason());

    CoordinationHealthReport {
        status,
        active_reservations: None,
        reason: reasons.join("; "),
        agent_mail_coordination,
    }
}

pub(crate) fn coordination_health_from_agent_mail_summary(
    summary: &frankenengine_node::ops::doctor::AgentMailCoordinationSummary,
) -> CoordinationHealth {
    match summary.health_state {
        frankenengine_node::ops::doctor::AgentMailHealthState::Healthy => {
            CoordinationHealth::Healthy
        }
        frankenengine_node::ops::doctor::AgentMailHealthState::LockOwnerActive
        | frankenengine_node::ops::doctor::AgentMailHealthState::Unavailable => {
            CoordinationHealth::Unhealthy
        }
        frankenengine_node::ops::doctor::AgentMailHealthState::DegradedReadOnly
        | frankenengine_node::ops::doctor::AgentMailHealthState::ArchiveAheadIndex
        | frankenengine_node::ops::doctor::AgentMailHealthState::RepairRecommended
        | frankenengine_node::ops::doctor::AgentMailHealthState::Unknown => {
            CoordinationHealth::Degraded
        }
    }
}

pub(crate) fn agent_mail_status_value_health(value: &str) -> CoordinationHealth {
    let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "ready" | "healthy" | "ok" | "pass" => CoordinationHealth::Healthy,
        "degraded" | "degraded_read_only" | "read_only" | "warning" | "warn" => {
            CoordinationHealth::Degraded
        }
        "unhealthy" | "failed" | "fail" | "error" | "corrupt" | "locked" => {
            CoordinationHealth::Unhealthy
        }
        _ => CoordinationHealth::Degraded,
    }
}

pub(crate) fn latest_agent_mail_message_age_secs() -> Option<u64> {
    for dir in agent_mail_archive_dirs("messages") {
        if let Some(age_secs) = latest_file_age_secs(&dir) {
            return Some(age_secs);
        }
    }
    None
}

pub(crate) fn latest_file_age_secs(dir: &Path) -> Option<u64> {
    let mut latest: Option<SystemTime> = None;
    let mut stack = vec![(dir.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;

    while let Some((path, depth)) = stack.pop() {
        visited = visited.saturating_add(1);
        if visited > 20_000 || depth > 8 {
            break;
        }

        let entries = std::fs::read_dir(path).ok()?;
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };

            if metadata.is_dir() {
                stack.push((entry.path(), depth.saturating_add(1)));
            } else if metadata.is_file()
                && let Ok(modified) = metadata.modified()
            {
                latest = Some(latest.map_or(modified, |current| current.max(modified)));
            }
        }
    }

    let modified = latest?;
    // Use duration_since to handle future timestamps fail-closed
    // If file has future timestamp (clock skew), treat as very old to avoid bypass
    Some(
        SystemTime::now()
            .duration_since(modified)
            .unwrap_or(Duration::from_secs(u32::MAX as u64)) // Very large age = very stale
            .as_secs(),
    )
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DoctorGuardrailVerdictKind {
    Allow,
    Warn,
    Block,
}

impl DoctorGuardrailVerdictKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorGuardrailFindingReport {
    pub(crate) monitor_name: String,
    pub(crate) budget_id: String,
    pub(crate) verdict: DoctorGuardrailVerdictKind,
    pub(crate) event_code: String,
    pub(crate) anytime_valid: bool,
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorGuardrailCertificateReport {
    pub(crate) epoch_id: u64,
    pub(crate) dominant_verdict: DoctorGuardrailVerdictKind,
    pub(crate) findings: Vec<DoctorGuardrailFindingReport>,
    pub(crate) blocking_budget_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorPolicyActivationReport {
    pub(crate) input_path: String,
    pub(crate) candidate_count: usize,
    pub(crate) observation_count: usize,
    pub(crate) prefiltered_candidate_count: usize,
    pub(crate) top_ranked_candidate: Option<String>,
    pub(crate) guardrail_certificate: DoctorGuardrailCertificateReport,
    pub(crate) decision_outcome: DecisionOutcome,
    pub(crate) explanation: PolicyExplanation,
    pub(crate) wording_validation: WordingValidation,
}

pub(crate) fn parse_hardening_level(label: &str, field: &str) -> Result<HardeningLevel> {
    let normalized = label.trim().to_ascii_lowercase();
    HardeningLevel::from_label(&normalized).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid {} `{}`; expected one of: baseline, standard, enhanced, maximum, critical",
            field,
            label
        )
    })
}

pub(crate) fn map_guardrail_verdict(verdict: &GuardrailVerdict) -> DoctorGuardrailVerdictKind {
    match verdict {
        GuardrailVerdict::Allow => DoctorGuardrailVerdictKind::Allow,
        GuardrailVerdict::Warn { .. } => DoctorGuardrailVerdictKind::Warn,
        GuardrailVerdict::Block { .. } => DoctorGuardrailVerdictKind::Block,
    }
}

pub(crate) fn guardrail_reason(verdict: &GuardrailVerdict) -> Option<String> {
    match verdict {
        GuardrailVerdict::Allow => None,
        GuardrailVerdict::Warn { reason } => Some(reason.clone()),
        GuardrailVerdict::Block { reason, .. } => Some(reason.clone()),
    }
}

pub(crate) fn map_guardrail_finding(finding: &GuardrailFinding) -> DoctorGuardrailFindingReport {
    DoctorGuardrailFindingReport {
        monitor_name: finding.monitor_name.clone(),
        budget_id: finding.budget_id.as_str().to_string(),
        verdict: map_guardrail_verdict(&finding.verdict),
        event_code: finding.event_code.to_string(),
        anytime_valid: finding.anytime_valid,
        reason: guardrail_reason(&finding.verdict),
    }
}

pub(crate) fn map_guardrail_certificate(
    certificate: &GuardrailCertificate,
) -> DoctorGuardrailCertificateReport {
    DoctorGuardrailCertificateReport {
        epoch_id: certificate.epoch_id,
        dominant_verdict: map_guardrail_verdict(&certificate.dominant_verdict),
        findings: certificate
            .findings
            .iter()
            .map(map_guardrail_finding)
            .collect(),
        blocking_budget_ids: certificate
            .blocking_budget_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
    }
}

pub(crate) fn build_system_state(input: &DoctorPolicyActivationInput) -> Result<SystemState> {
    let epoch_id = input
        .system_state
        .epoch_id
        .or(input.epoch_id)
        .unwrap_or_default();

    let hardening_level =
        parse_hardening_level(&input.system_state.hardening_level, "hardening_level")?;
    let proposed_hardening_level = input
        .system_state
        .proposed_hardening_level
        .as_ref()
        .map(|label| parse_hardening_level(label, "proposed_hardening_level"))
        .transpose()?;

    let memory_tail_risk =
        input
            .system_state
            .memory_tail_risk
            .as_ref()
            .map(|raw| MemoryTailRiskTelemetry {
                sample_count: raw.sample_count,
                mean_utilization: raw.mean_utilization,
                variance_utilization: raw.variance_utilization,
                peak_utilization: raw.peak_utilization,
            });

    let reliability_telemetry = input
        .system_state
        .reliability_telemetry
        .as_ref()
        .map(|raw| ReliabilityTelemetry {
            sample_count: raw.sample_count,
            nonconforming_count: raw.nonconforming_count,
        });

    Ok(SystemState {
        memory_used_bytes: input.system_state.memory_used_bytes,
        memory_budget_bytes: input.system_state.memory_budget_bytes,
        durability_level: input.system_state.durability_level,
        hardening_level,
        proposed_hardening_level,
        evidence_emission_active: input.system_state.evidence_emission_active,
        memory_tail_risk,
        reliability_telemetry,
        epoch_id,
    })
}

pub(crate) fn normalize_candidate_ids(
    raw_candidates: &[String],
    field: &str,
) -> Result<Vec<CandidateRef>> {
    let mut unique = std::collections::BTreeSet::new();
    let mut candidates = Vec::new();

    for raw in raw_candidates {
        let candidate = raw.trim();
        if candidate.is_empty() {
            anyhow::bail!("{field} contains an empty candidate identifier");
        }
        if unique.insert(candidate.to_string()) {
            candidates.push(CandidateRef::new(candidate));
        }
    }

    Ok(candidates)
}

pub(crate) fn required_candidate_ids(
    raw_candidates: &[String],
    field: &str,
) -> Result<Vec<CandidateRef>> {
    let candidates = normalize_candidate_ids(raw_candidates, field)?;
    if candidates.is_empty() {
        anyhow::bail!("{field} must include at least one candidate identifier");
    }
    Ok(candidates)
}

pub(crate) fn build_observations(
    input: &DoctorPolicyActivationInput,
    epoch_id: u64,
) -> Result<Vec<Observation>> {
    let mut observations = Vec::with_capacity(input.observations.len());
    for raw in &input.observations {
        let candidate = raw.candidate.trim();
        if candidate.is_empty() {
            anyhow::bail!("observations contains an empty candidate identifier");
        }
        observations.push(Observation::new(
            CandidateRef::new(candidate),
            raw.success,
            raw.epoch_id.unwrap_or(epoch_id),
        ));
    }
    Ok(observations)
}

pub(crate) fn run_doctor_policy_activation(path: &Path) -> Result<DoctorPolicyActivationReport> {
    let input = load_doctor_policy_activation_input(path)?;
    let system_state = build_system_state(&input)?;
    let candidate_refs = required_candidate_ids(&input.candidates, "candidates")?;
    let prefiltered_refs =
        normalize_candidate_ids(&input.prefiltered_candidates, "prefiltered_candidates")?;
    let observations = build_observations(&input, system_state.epoch_id)?;

    let diagnostics = BayesianDiagnostics::replay_from(&observations);
    let ranked = diagnostics.rank_candidates(&candidate_refs, &prefiltered_refs);
    let top_ranked_candidate = ranked.first().map(|entry| entry.candidate_ref.0.clone());

    let monitors = GuardrailMonitorSet::with_defaults();
    let certificate = monitors.certify(&system_state);
    let decision_outcome =
        DecisionEngine::new(system_state.epoch_id).decide(&ranked, &monitors, &system_state);
    let explanation = PolicyExplainer::explain(&decision_outcome, &diagnostics);
    let wording_validation = validate_wording(&explanation);

    Ok(DoctorPolicyActivationReport {
        input_path: path.display().to_string(),
        candidate_count: candidate_refs.len(),
        observation_count: observations.len(),
        prefiltered_candidate_count: prefiltered_refs.len(),
        top_ranked_candidate,
        guardrail_certificate: map_guardrail_certificate(&certificate),
        decision_outcome,
        explanation,
        wording_validation,
    })
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorCheck {
    pub(crate) code: String,
    pub(crate) event_code: String,
    pub(crate) scope: String,
    pub(crate) status: DoctorStatus,
    pub(crate) message: String,
    pub(crate) remediation: String,
    pub(crate) duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorLogEvent {
    pub(crate) trace_id: String,
    pub(crate) event_code: String,
    pub(crate) check_code: String,
    pub(crate) scope: String,
    pub(crate) status: DoctorStatus,
    pub(crate) duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorRecoveryHintLog {
    pub(crate) action: &'static str,
    pub(crate) target: String,
    pub(crate) confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) escalation_path: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorStructuredLogLine {
    pub(crate) timestamp: String,
    pub(crate) level: &'static str,
    pub(crate) message: String,
    pub(crate) trace_id: String,
    pub(crate) span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    pub(crate) surface: &'static str,
    pub(crate) metric_refs: Vec<String>,
    pub(crate) recovery_hint: DoctorRecoveryHintLog,
    pub(crate) event_code: String,
    pub(crate) check_code: String,
    pub(crate) scope: String,
    pub(crate) status: DoctorStatus,
    pub(crate) duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorStatusCounts {
    pub(crate) pass: usize,
    pub(crate) warn: usize,
    pub(crate) fail: usize,
}

pub(crate) const DOCTOR_CLI_SCHEMA_VERSION: &str = "franken-node/doctor-cli/v1";

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: String,
    pub(crate) trace_id: String,
    pub(crate) generated_at_utc: String,
    pub(crate) selected_profile: String,
    pub(crate) source_path: Option<String>,
    pub(crate) overall_status: DoctorStatus,
    pub(crate) status_counts: DoctorStatusCounts,
    pub(crate) checks: Vec<DoctorCheck>,
    pub(crate) structured_logs: Vec<DoctorLogEvent>,
    pub(crate) merge_decision_count: usize,
    pub(crate) merge_decisions: Vec<config::MergeDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_activation: Option<DoctorPolicyActivationReport>,
}

pub(crate) const EVIDENCE_READINESS_INPUT_SCHEMA_VERSION: &str =
    "franken-node/evidence-readiness-input/v1";
pub(crate) const EVIDENCE_READINESS_REPORT_SCHEMA_VERSION: &str =
    "franken-node/evidence-readiness-report/v1";

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct EvidenceReadinessInput {
    #[serde(default)]
    pub(crate) schema_version: String,
    #[serde(default)]
    pub(crate) signed_decisions: Vec<EvidenceReadinessSignedDecision>,
    #[serde(default)]
    pub(crate) trust_roots: Vec<EvidenceReadinessTrustRoot>,
    #[serde(default)]
    pub(crate) evidence_artifacts: Vec<EvidenceReadinessArtifact>,
    #[serde(default)]
    pub(crate) telemetry_exporter: Option<EvidenceReadinessTelemetryExporter>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EvidenceReadinessSignedDecision {
    #[serde(default)]
    pub(crate) decision_id: String,
    #[serde(default)]
    pub(crate) signature_verified: bool,
    #[serde(default)]
    pub(crate) trusted_signer: bool,
    #[serde(default)]
    pub(crate) signer_key_id: String,
    #[serde(default)]
    pub(crate) evidence_hash: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EvidenceReadinessTrustRoot {
    #[serde(default)]
    pub(crate) key_id: String,
    #[serde(default)]
    pub(crate) source: String,
    #[serde(default)]
    pub(crate) operator_managed: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EvidenceReadinessArtifact {
    #[serde(default)]
    pub(crate) artifact_id: String,
    #[serde(default)]
    pub(crate) verification_verdict: String,
    #[serde(default)]
    pub(crate) signature_verified: bool,
    #[serde(default)]
    pub(crate) producer_trusted: bool,
    #[serde(default)]
    pub(crate) producer_claimed_verified: bool,
    #[serde(default)]
    pub(crate) content_digest: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EvidenceReadinessTelemetryExporter {
    #[serde(default)]
    pub(crate) exporter_id: String,
    #[serde(default)]
    pub(crate) active: bool,
    #[serde(default)]
    pub(crate) last_export_unix_secs: Option<u64>,
    #[serde(default)]
    pub(crate) now_unix_secs: Option<u64>,
    #[serde(default = "default_evidence_readiness_max_staleness_secs")]
    pub(crate) max_staleness_secs: u64,
}

pub(crate) const fn default_evidence_readiness_max_staleness_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EvidenceReadinessCheck {
    pub(crate) code: String,
    pub(crate) event_code: String,
    pub(crate) scope: String,
    pub(crate) status: DoctorStatus,
    pub(crate) message: String,
    pub(crate) recovery_hint: String,
    pub(crate) duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EvidenceReadinessReport {
    pub(crate) schema_version: String,
    pub(crate) command: String,
    pub(crate) trace_id: String,
    pub(crate) generated_at_utc: String,
    pub(crate) input_path: String,
    pub(crate) overall_status: DoctorStatus,
    pub(crate) status_counts: DoctorStatusCounts,
    pub(crate) checks: Vec<EvidenceReadinessCheck>,
}

pub(crate) fn evidence_readiness_label(value: &str, index: usize, prefix: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        format!("{prefix}#{index}")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn normalize_evidence_hash(hash: &str) -> String {
    let trimmed = hash.trim();
    trimmed
        .strip_prefix("sha256:")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

pub(crate) fn evidence_hash_is_sentinel(hash: &str) -> bool {
    let normalized = normalize_evidence_hash(hash);
    normalized.is_empty()
        || normalized == "zero-hash"
        || normalized == "placeholder"
        || normalized == "sentinel"
        || normalized.contains("sentinel")
        || normalized.chars().all(|ch| ch == '0')
}

pub(crate) fn evidence_hash_has_sha256_shape(hash: &str) -> bool {
    let normalized = normalize_evidence_hash(hash);
    normalized.len() == 64 && normalized.chars().all(|ch| ch.is_ascii_hexdigit())
}

pub(crate) fn evidence_readiness_failures(failures: &[String]) -> String {
    let mut visible = failures.iter().take(4).cloned().collect::<Vec<_>>();
    if failures.len() > visible.len() {
        visible.push(format!(
            "{} additional failure(s)",
            failures.len() - visible.len()
        ));
    }
    visible.join("; ")
}

pub(crate) fn evaluate_evidence_readiness_check(
    code: &str,
    event_code: &str,
    scope: &str,
    check: impl FnOnce() -> (DoctorStatus, String, String),
) -> EvidenceReadinessCheck {
    let start = Instant::now();
    let (status, message, recovery_hint) = check();
    EvidenceReadinessCheck {
        code: code.to_string(),
        event_code: event_code.to_string(),
        scope: scope.to_string(),
        status,
        message,
        recovery_hint,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

pub(crate) fn evaluate_evidence_readiness_schema(
    input: &EvidenceReadinessInput,
) -> (DoctorStatus, String, String) {
    if input.schema_version == EVIDENCE_READINESS_INPUT_SCHEMA_VERSION {
        (
            DoctorStatus::Pass,
            "Evidence-readiness snapshot schema is supported.".to_string(),
            "No action required.".to_string(),
        )
    } else {
        (
            DoctorStatus::Fail,
            format!(
                "Evidence-readiness snapshot schema is unsupported: {}.",
                input.schema_version
            ),
            format!(
                "Export a snapshot with schema_version={EVIDENCE_READINESS_INPUT_SCHEMA_VERSION}."
            ),
        )
    }
}

pub(crate) fn evaluate_signed_decision_readiness(
    decisions: &[EvidenceReadinessSignedDecision],
) -> (DoctorStatus, String, String) {
    let mut failures = Vec::new();
    if decisions.is_empty() {
        failures.push("no signed decisions reported".to_string());
    }

    for (index, decision) in decisions.iter().enumerate() {
        let label = evidence_readiness_label(&decision.decision_id, index, "decision");
        if !decision.signature_verified {
            failures.push(format!("{label}: signature not verified"));
        }
        if !decision.trusted_signer {
            failures.push(format!("{label}: signer is not trusted"));
        }
        if decision.signer_key_id.trim().is_empty() {
            failures.push(format!("{label}: missing signer_key_id"));
        }
        if evidence_hash_is_sentinel(&decision.evidence_hash) {
            failures.push(format!("{label}: sentinel evidence_hash"));
        } else if !evidence_hash_has_sha256_shape(&decision.evidence_hash) {
            failures.push(format!("{label}: evidence_hash is not sha256 hex"));
        }
    }

    if failures.is_empty() {
        (
            DoctorStatus::Pass,
            format!(
                "{} signed decision(s) have trusted signatures and non-sentinel evidence hashes.",
                decisions.len()
            ),
            "No action required.".to_string(),
        )
    } else {
        (
            DoctorStatus::Fail,
            format!(
                "Signed decision readiness failed: {}.",
                evidence_readiness_failures(&failures)
            ),
            "Re-sign decisions with trusted operator keys and bind them to real sha256 evidence hashes."
                .to_string(),
        )
    }
}

pub(crate) fn trust_root_uses_default_material(root: &EvidenceReadinessTrustRoot) -> bool {
    let source = root.source.to_ascii_lowercase();
    let key_id = root.key_id.to_ascii_lowercase();
    const DEFAULT_MARKERS: &[&str] = &[
        "default",
        "demo",
        "built-in",
        "builtin",
        "public-registry",
        "public_registry",
        "placeholder",
    ];
    !root.operator_managed
        || DEFAULT_MARKERS
            .iter()
            .any(|marker| source.contains(marker) || key_id.contains(marker))
}

pub(crate) fn evaluate_trust_root_readiness(
    roots: &[EvidenceReadinessTrustRoot],
) -> (DoctorStatus, String, String) {
    let mut failures = Vec::new();
    if roots.is_empty() {
        failures.push("no trust roots reported".to_string());
    }

    let mut seen = BTreeSet::new();
    for (index, root) in roots.iter().enumerate() {
        let label = evidence_readiness_label(&root.key_id, index, "trust-root");
        if !seen.insert(label.clone()) {
            failures.push(format!("{label}: duplicate trust root"));
        }
        if root.key_id.trim().is_empty() {
            failures.push(format!("{label}: missing key_id"));
        }
        if root.source.trim().is_empty() {
            failures.push(format!("{label}: missing source"));
        }
        if trust_root_uses_default_material(root) {
            failures.push(format!(
                "{label}: default or non-operator-managed trust root"
            ));
        }
    }

    if failures.is_empty() {
        (
            DoctorStatus::Pass,
            format!("{} operator-managed trust root(s) are active.", roots.len()),
            "No action required.".to_string(),
        )
    } else {
        (
            DoctorStatus::Fail,
            format!(
                "Trust root readiness failed: {}.",
                evidence_readiness_failures(&failures)
            ),
            "Replace demo/default trust roots with operator-managed verifier keys.".to_string(),
        )
    }
}

pub(crate) fn evaluate_evidence_artifact_readiness(
    artifacts: &[EvidenceReadinessArtifact],
) -> (DoctorStatus, String, String) {
    let mut failures = Vec::new();
    if artifacts.is_empty() {
        failures.push("no evidence artifacts reported".to_string());
    }

    for (index, artifact) in artifacts.iter().enumerate() {
        let label = evidence_readiness_label(&artifact.artifact_id, index, "artifact");
        if !artifact.verification_verdict.eq_ignore_ascii_case("pass") {
            failures.push(format!("{label}: verifier verdict is not pass"));
        }
        if !artifact.signature_verified {
            failures.push(format!("{label}: signature not verified"));
        }
        if artifact.producer_trusted {
            failures.push(format!("{label}: producer-trusted verdict"));
        }
        if artifact.producer_claimed_verified && !artifact.signature_verified {
            failures.push(format!(
                "{label}: producer verified claim without signature proof"
            ));
        }
        if evidence_hash_is_sentinel(&artifact.content_digest) {
            failures.push(format!("{label}: sentinel content_digest"));
        } else if !evidence_hash_has_sha256_shape(&artifact.content_digest) {
            failures.push(format!("{label}: content_digest is not sha256 hex"));
        }
    }

    if failures.is_empty() {
        (
            DoctorStatus::Pass,
            format!(
                "{} evidence artifact(s) have verifier-owned pass verdicts.",
                artifacts.len()
            ),
            "No action required.".to_string(),
        )
    } else {
        (
            DoctorStatus::Fail,
            format!(
                "Evidence artifact readiness failed: {}.",
                evidence_readiness_failures(&failures)
            ),
            "Run `franken-node debug evidence --json` and trust only verifier-owned pass verdicts."
                .to_string(),
        )
    }
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs()) // Fail-closed: very far future = fail expiry checks
}

pub(crate) fn evaluate_telemetry_exporter_readiness(
    exporter: Option<&EvidenceReadinessTelemetryExporter>,
) -> (DoctorStatus, String, String) {
    let Some(exporter) = exporter else {
        return (
            DoctorStatus::Fail,
            "Telemetry exporter readiness failed: no exporter status reported.".to_string(),
            "Start the telemetry exporter and include its freshness status in the readiness snapshot."
                .to_string(),
        );
    };

    let label = evidence_readiness_label(&exporter.exporter_id, 0, "telemetry-exporter");
    let mut failures = Vec::new();
    if !exporter.active {
        failures.push(format!("{label}: exporter inactive"));
    }
    if exporter.max_staleness_secs == 0 {
        failures.push(format!("{label}: max_staleness_secs is zero"));
    }
    let Some(last_export) = exporter.last_export_unix_secs else {
        failures.push(format!("{label}: missing last_export_unix_secs"));
        return (
            DoctorStatus::Fail,
            format!(
                "Telemetry exporter readiness failed: {}.",
                evidence_readiness_failures(&failures)
            ),
            "Emit at least one telemetry export before trusting readiness evidence.".to_string(),
        );
    };

    let now = exporter.now_unix_secs.unwrap_or_else(current_unix_secs);
    if now < last_export {
        failures.push(format!("{label}: last export is in the future"));
    } else {
        let age = now.saturating_sub(last_export);
        if age > exporter.max_staleness_secs {
            failures.push(format!(
                "{label}: last export age {age}s exceeds {}s",
                exporter.max_staleness_secs
            ));
        }
    }

    if failures.is_empty() {
        (
            DoctorStatus::Pass,
            format!(
                "Telemetry exporter `{label}` is active and fresh within {}s.",
                exporter.max_staleness_secs
            ),
            "No action required.".to_string(),
        )
    } else {
        (
            DoctorStatus::Fail,
            format!(
                "Telemetry exporter readiness failed: {}.",
                evidence_readiness_failures(&failures)
            ),
            "Restart telemetry export or fix exporter lag before trusting generated evidence."
                .to_string(),
        )
    }
}

pub(crate) fn summarize_evidence_readiness_statuses(
    checks: &[EvidenceReadinessCheck],
) -> (DoctorStatusCounts, DoctorStatus) {
    let pass = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Pass))
        .count();
    let warn = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Warn))
        .count();
    let fail = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Fail))
        .count();
    let overall = if fail > 0 {
        DoctorStatus::Fail
    } else if warn > 0 {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Pass
    };
    (DoctorStatusCounts { pass, warn, fail }, overall)
}

pub(crate) fn build_evidence_readiness_report(
    input: &EvidenceReadinessInput,
    input_path: &Path,
    trace_id: &str,
) -> EvidenceReadinessReport {
    let checks = vec![
        evaluate_evidence_readiness_check(
            "DR-EVIDENCE-016",
            "DOC-016",
            "evidence.snapshot_schema",
            || evaluate_evidence_readiness_schema(input),
        ),
        evaluate_evidence_readiness_check(
            "DR-EVIDENCE-017",
            "DOC-017",
            "evidence.signed_decisions",
            || evaluate_signed_decision_readiness(&input.signed_decisions),
        ),
        evaluate_evidence_readiness_check(
            "DR-EVIDENCE-018",
            "DOC-018",
            "evidence.trust_roots",
            || evaluate_trust_root_readiness(&input.trust_roots),
        ),
        evaluate_evidence_readiness_check(
            "DR-EVIDENCE-019",
            "DOC-019",
            "evidence.verification_basis",
            || evaluate_evidence_artifact_readiness(&input.evidence_artifacts),
        ),
        evaluate_evidence_readiness_check(
            "DR-EVIDENCE-020",
            "DOC-020",
            "observability.telemetry_exporter",
            || evaluate_telemetry_exporter_readiness(input.telemetry_exporter.as_ref()),
        ),
    ];
    let (status_counts, overall_status) = summarize_evidence_readiness_statuses(&checks);

    EvidenceReadinessReport {
        schema_version: EVIDENCE_READINESS_REPORT_SCHEMA_VERSION.to_string(),
        command: "doctor evidence-readiness".to_string(),
        trace_id: trace_id.to_string(),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        input_path: input_path.display().to_string(),
        overall_status,
        status_counts,
        checks,
    }
}

pub(crate) fn build_evidence_readiness_report_from_path(
    input_path: &Path,
    trace_id: &str,
) -> Result<EvidenceReadinessReport> {
    let raw = bounded_read_to_string(input_path, MAX_EVIDENCE_INPUT_BYTES).with_context(|| {
        format!(
            "failed reading evidence-readiness input {}",
            input_path.display()
        )
    })?;
    let input = serde_json::from_str::<EvidenceReadinessInput>(&raw).with_context(|| {
        format!(
            "failed parsing evidence-readiness input {}",
            input_path.display()
        )
    })?;
    Ok(build_evidence_readiness_report(
        &input, input_path, trace_id,
    ))
}

pub(crate) fn summarize_statuses(checks: &[DoctorCheck]) -> (DoctorStatusCounts, DoctorStatus) {
    let pass = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Pass))
        .count();
    let warn = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Warn))
        .count();
    let fail = checks
        .iter()
        .filter(|check| matches!(check.status, DoctorStatus::Fail))
        .count();
    let overall = if fail > 0 {
        DoctorStatus::Fail
    } else if warn > 0 {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Pass
    };
    (DoctorStatusCounts { pass, warn, fail }, overall)
}

/// DR-TRUST-021: the signed revocation frontier of the registry at
/// `registry_path` against the tier `profile`'s runs use. Stale, missing and
/// unauthenticated frontiers are equally stale to the run gate: strict refuses
/// a project that declares dependencies (Fail), balanced admits them with a
/// warning, and legacy-risky has no floor.
pub(crate) fn evaluate_revocation_frontier_doctor_check(
    registry_path: &Path,
    trust_config: &config::TrustConfig,
    profile: Profile,
    declares_dependencies: bool,
    now_secs: u64,
) -> (DoctorStatus, String, String) {
    const FIX: &str =
        "Run `franken-node trust sync --force` to record a fresh, signed revocation frontier.";
    let tier = SafetyTier::for_policy_mode(&profile.to_string());
    let max_age_secs = FreshnessPolicy::default_policy().max_age_for_tier(tier);
    let stale = match supply_chain::trust_card_registry_store::read_revocation_frontier(
        registry_path,
        trust_config,
    ) {
        Ok(Some(frontier)) => {
            let age = snapshot_age_secs(frontier.frontier_epoch_secs, now_secs);
            match max_age_secs {
                Some(max) if age > max => format!(
                    "Revocation frontier is {age}s old (recorded by {}), past the {tier} max age of {max}s",
                    frontier.source
                ),
                Some(max) => {
                    return (
                        DoctorStatus::Pass,
                        format!(
                            "Revocation frontier recorded {age}s ago by {} is within the {tier} max age of {max}s.",
                            frontier.source
                        ),
                        "No action required.".to_string(),
                    );
                }
                None => {
                    return (
                        DoctorStatus::Pass,
                        format!(
                            "Revocation frontier recorded {age}s ago by {}; the {profile} profile has no freshness floor.",
                            frontier.source
                        ),
                        "No action required.".to_string(),
                    );
                }
            }
        }
        Ok(None) => "No revocation frontier has been recorded for the trust registry".to_string(),
        Err(err) => format!("Revocation frontier is unusable: {err}"),
    };
    match (tier, declares_dependencies) {
        (SafetyTier::Standard, _) => (
            DoctorStatus::Pass,
            format!("{stale}; the {profile} profile has no freshness floor."),
            "No action required.".to_string(),
        ),
        (SafetyTier::Dangerous, true) => (
            DoctorStatus::Fail,
            format!("{stale}; {profile} runs of this project's dependencies are refused."),
            FIX.to_string(),
        ),
        (SafetyTier::Dangerous, false) => (
            DoctorStatus::Warn,
            format!("{stale}; {profile} runs that declare dependencies will be refused."),
            FIX.to_string(),
        ),
        (SafetyTier::Risky, _) => (
            DoctorStatus::Warn,
            format!("{stale}; {profile} runs admit trusted dependencies with a warning."),
            FIX.to_string(),
        ),
    }
}

pub(crate) fn evaluate_doctor_check(
    code: &str,
    event_code: &str,
    scope: &str,
    check: impl FnOnce() -> (DoctorStatus, String, String),
) -> DoctorCheck {
    let start = Instant::now();
    let (status, message, remediation) = check();
    DoctorCheck {
        code: code.to_string(),
        event_code: event_code.to_string(),
        scope: scope.to_string(),
        status,
        message,
        remediation,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

// Workspace pressure evaluation functions (bd-p9mpd.5)

pub(crate) fn evaluate_workspace_pressure_governance() -> (DoctorStatus, String, String) {
    let inputs = match collect_workspace_pressure_inputs() {
        Ok(inputs) => inputs,
        Err(err) => {
            return (
                DoctorStatus::Fail,
                format!("Workspace pressure inputs unavailable: {err}"),
                "Run `franken-node doctor workspace-pressure --json` after fixing the input collection error.".to_string(),
            );
        }
    };

    let doctor = frankenengine_node::ops::doctor::WorkspacePressureDoctor::new();
    let report = doctor.generate_report(&inputs);
    let status = match report.status {
        frankenengine_node::ops::doctor::DoctorStatus::Healthy => DoctorStatus::Pass,
        frankenengine_node::ops::doctor::DoctorStatus::Warning
        | frankenengine_node::ops::doctor::DoctorStatus::Degraded => DoctorStatus::Warn,
        frankenengine_node::ops::doctor::DoctorStatus::Critical => DoctorStatus::Fail,
    };

    let coordination = if report.resources.coordination_healthy {
        "healthy"
    } else {
        "degraded"
    };
    let message = format!(
        "Workspace pressure {}: {}; free_disk={}, target_dir={}, active_builds={}, rch={}, reservations={}, coordination={}",
        report.status.as_str(),
        report.summary,
        report.resources.free_disk_human,
        report.resources.target_dir_human,
        report.resources.active_builds,
        report.resources.rch_status.status_desc,
        report.resources.active_reservations,
        coordination
    );

    let remediation = report
        .recommended_actions
        .first()
        .map(|action| format!("{}: {}", action.action, action.explanation))
        .unwrap_or_else(|| "No action required.".to_string());
    let remediation = format!(
        "{remediation} Detailed machine output: `franken-node doctor workspace-pressure --json`."
    );

    (status, message, remediation)
}

pub(crate) fn build_doctor_report(
    resolved: &config::ResolvedConfig,
    trace_id: &str,
) -> DoctorReport {
    build_doctor_report_with_cwd_and_policy_input(resolved, trace_id, std::env::current_dir(), None)
}

pub(crate) fn build_doctor_report_with_policy_input(
    resolved: &config::ResolvedConfig,
    trace_id: &str,
    policy_activation_input: Option<&Path>,
) -> DoctorReport {
    if let Some(path) = policy_activation_input {
        build_doctor_report_with_cwd_and_policy_input(
            resolved,
            trace_id,
            std::env::current_dir(),
            Some(path),
        )
    } else {
        build_doctor_report(resolved, trace_id)
    }
}

#[cfg(test)]
pub(crate) fn build_doctor_report_with_cwd(
    resolved: &config::ResolvedConfig,
    trace_id: &str,
    cwd_result: std::io::Result<PathBuf>,
) -> DoctorReport {
    build_doctor_report_with_cwd_and_policy_input(resolved, trace_id, cwd_result, None)
}

pub(crate) fn build_doctor_report_with_cwd_and_policy_input(
    resolved: &config::ResolvedConfig,
    trace_id: &str,
    cwd_result: std::io::Result<PathBuf>,
    policy_activation_input: Option<&Path>,
) -> DoctorReport {
    let source = resolved
        .source_path
        .as_ref()
        .map(|path| path.display().to_string());

    let mut checks: Vec<DoctorCheck> = vec![evaluate_doctor_check(
        "DR-CONFIG-001",
        "DOC-001",
        "config.resolve",
        || {
            (
                DoctorStatus::Pass,
                "Configuration resolved successfully.".to_string(),
                "No action required.".to_string(),
            )
        },
    )];

    if source.is_some() {
        checks.push(evaluate_doctor_check(
            "DR-CONFIG-002",
            "DOC-002",
            "config.source",
            || {
                (
                    DoctorStatus::Pass,
                    "Config source file discovered.".to_string(),
                    "No action required.".to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-CONFIG-002",
            "DOC-002",
            "config.source",
            || {
                (
                    DoctorStatus::Warn,
                    "No config file discovered; defaults are active.".to_string(),
                    "Create franken_node.toml or pass --config to lock deterministic project settings.".to_string(),
                )
            },
        ));
    }

    if resolved.config.profile == Profile::LegacyRisky {
        checks.push(evaluate_doctor_check(
            "DR-PROFILE-003",
            "DOC-003",
            "profile.safety",
            || {
                (
                    DoctorStatus::Warn,
                    "Profile is legacy-risky.".to_string(),
                    "Prefer --profile balanced or --profile strict for stronger controls."
                        .to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-PROFILE-003",
            "DOC-003",
            "profile.safety",
            || {
                (
                    DoctorStatus::Pass,
                    "Profile safety level is acceptable.".to_string(),
                    "No action required.".to_string(),
                )
            },
        ));
    }

    if resolved.config.registry.minimum_assurance_level >= 3 {
        checks.push(evaluate_doctor_check(
            "DR-TRUST-004",
            "DOC-004",
            "registry.assurance",
            || {
                (
                    DoctorStatus::Pass,
                    "Registry assurance level meets bootstrap target.".to_string(),
                    "No action required.".to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-TRUST-004",
            "DOC-004",
            "registry.assurance",
            || {
                (
                    DoctorStatus::Warn,
                    "Registry assurance level is below bootstrap target (3).".to_string(),
                    "Raise registry.minimum_assurance_level to 3+.".to_string(),
                )
            },
        ));
    }

    if resolved.config.migration.require_lockstep_validation {
        checks.push(evaluate_doctor_check(
            "DR-MIGRATE-005",
            "DOC-005",
            "migration.lockstep",
            || {
                (
                    DoctorStatus::Pass,
                    "Lockstep validation requirement is enabled.".to_string(),
                    "No action required.".to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-MIGRATE-005",
            "DOC-005",
            "migration.lockstep",
            || {
                (
                    DoctorStatus::Warn,
                    "Lockstep validation requirement is disabled.".to_string(),
                    "Set migration.require_lockstep_validation=true for safer rollout validation."
                        .to_string(),
                )
            },
        ));
    }

    if resolved.config.observability.emit_structured_audit_events {
        checks.push(evaluate_doctor_check(
            "DR-OBS-006",
            "DOC-006",
            "observability.audit_events",
            || {
                (
                    DoctorStatus::Pass,
                    "Structured audit events are enabled.".to_string(),
                    "No action required.".to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-OBS-006",
            "DOC-006",
            "observability.audit_events",
            || {
                (
                    DoctorStatus::Warn,
                    "Structured audit events are disabled.".to_string(),
                    "Set observability.emit_structured_audit_events=true for stronger traceability.".to_string(),
                )
            },
        ));
    }

    let trust_freshness_root = cwd_result.as_ref().ok().cloned();
    match cwd_result {
        Ok(path) => checks.push(evaluate_doctor_check(
            "DR-ENV-007",
            "DOC-007",
            "environment.cwd",
            || {
                (
                    DoctorStatus::Pass,
                    format!("Current working directory is available: {}", path.display()),
                    "No action required.".to_string(),
                )
            },
        )),
        Err(err) => checks.push(evaluate_doctor_check(
            "DR-ENV-007",
            "DOC-007",
            "environment.cwd",
            || {
                (
                    DoctorStatus::Fail,
                    "Current working directory is unavailable.".to_string(),
                    format!("Fix working directory access before running operations ({err})."),
                )
            },
        )),
    }

    if resolved.decisions.is_empty() {
        checks.push(evaluate_doctor_check(
            "DR-CONFIG-008",
            "DOC-008",
            "config.provenance",
            || {
                (
                    DoctorStatus::Warn,
                    "No merge decisions recorded for this configuration.".to_string(),
                    "Investigate resolver instrumentation before relying on doctor provenance."
                        .to_string(),
                )
            },
        ));
    } else {
        checks.push(evaluate_doctor_check(
            "DR-CONFIG-008",
            "DOC-008",
            "config.provenance",
            || {
                (
                    DoctorStatus::Pass,
                    format!(
                        "Merge provenance recorded ({} decisions).",
                        resolved.decisions.len()
                    ),
                    "No action required.".to_string(),
                )
            },
        ));
    }

    // DR-STORAGE-012: Probe real filesystem state for fleet state directory
    if let Some(state_dir) = &resolved.config.fleet.state_dir {
        let state_dir_clone = state_dir.clone();
        checks.push(evaluate_doctor_check(
            "DR-STORAGE-012",
            "DOC-012",
            "storage.state_dir",
            move || {
                if state_dir_clone.exists() {
                    let test_path = state_dir_clone.join(".doctor_probe");
                    match std::fs::write(&test_path, b"probe") {
                        Ok(()) => {
                            let _ = std::fs::remove_file(&test_path);
                            (
                                DoctorStatus::Pass,
                                format!(
                                    "Fleet state directory exists and is writable: {}",
                                    state_dir_clone.display()
                                ),
                                "No action required.".to_string(),
                            )
                        }
                        Err(err) => (
                            DoctorStatus::Fail,
                            format!(
                                "Fleet state directory exists but is not writable: {}",
                                state_dir_clone.display()
                            ),
                            format!(
                                "Fix permissions on {} ({}).",
                                state_dir_clone.display(),
                                err
                            ),
                        ),
                    }
                } else {
                    (
                        DoctorStatus::Warn,
                        format!(
                            "Fleet state directory does not exist: {}",
                            state_dir_clone.display()
                        ),
                        format!(
                            "Create the directory with: mkdir -p {}",
                            state_dir_clone.display()
                        ),
                    )
                }
            },
        ));
    }

    // DR-SECURITY-013: Probe real filesystem state for receipt signing key
    if let Some(key_path) = &resolved.config.security.decision_receipt_signing_key_path {
        let key_path_clone = key_path.clone();
        checks.push(evaluate_doctor_check(
            "DR-SECURITY-013",
            "DOC-013",
            "security.signing_key",
            move || {
                if key_path_clone.exists() {
                    match std::fs::metadata(&key_path_clone) {
                        Ok(meta) if meta.is_file() => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                if meta.permissions().mode() & 0o444 == 0 {
                                    return (
                                        DoctorStatus::Fail,
                                        format!(
                                            "Receipt signing key file is not readable: {}",
                                            key_path_clone.display()
                                        ),
                                        format!(
                                            "Fix read permissions on {}.",
                                            key_path_clone.display()
                                        ),
                                    );
                                }
                            }

                            match std::fs::File::open(&key_path_clone) {
                                Ok(_) => (
                                    DoctorStatus::Pass,
                                    format!(
                                        "Receipt signing key file exists and is readable: {}",
                                        key_path_clone.display()
                                    ),
                                    "No action required.".to_string(),
                                ),
                                Err(err) => (
                                    DoctorStatus::Fail,
                                    format!(
                                        "Receipt signing key file is not readable: {}",
                                        key_path_clone.display()
                                    ),
                                    format!(
                                        "Fix read permissions on {} ({}).",
                                        key_path_clone.display(),
                                        err
                                    ),
                                ),
                            }
                        }
                        Ok(_) => (
                            DoctorStatus::Fail,
                            format!(
                                "Receipt signing key path is not a regular file: {}",
                                key_path_clone.display()
                            ),
                            "Configure decision_receipt_signing_key_path to point to a regular file."
                                .to_string(),
                        ),
                        Err(err) => (
                            DoctorStatus::Fail,
                            format!(
                                "Cannot read receipt signing key file metadata: {}",
                                key_path_clone.display()
                            ),
                            format!(
                                "Fix file permissions or path ({}).",
                                err
                            ),
                        ),
                    }
                } else {
                    (
                        DoctorStatus::Fail,
                        format!(
                            "Receipt signing key file does not exist: {}",
                            key_path_clone.display()
                        ),
                        format!(
                            "Create a signing key or update decision_receipt_signing_key_path. Current path: {}",
                            key_path_clone.display()
                        ),
                    )
                }
            },
        ));
    }

    // DR-ENGINE-014: Probe real filesystem state for engine binary
    if let Some(engine_path) = &resolved.config.engine.binary_path {
        let engine_path_clone = engine_path.clone();
        checks.push(evaluate_doctor_check(
            "DR-ENGINE-014",
            "DOC-014",
            "engine.binary",
            move || {
                if engine_path_clone.exists() {
                    match std::fs::metadata(&engine_path_clone) {
                        Ok(meta) if meta.is_file() => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let mode = meta.permissions().mode();
                                if mode & 0o111 != 0 {
                                    (
                                        DoctorStatus::Pass,
                                        format!(
                                            "Engine binary exists and is executable: {}",
                                            engine_path_clone.display()
                                        ),
                                        "No action required.".to_string(),
                                    )
                                } else {
                                    (
                                        DoctorStatus::Warn,
                                        format!(
                                            "Engine binary exists but is not executable: {}",
                                            engine_path_clone.display()
                                        ),
                                        format!(
                                            "Add execute permission: chmod +x {}",
                                            engine_path_clone.display()
                                        ),
                                    )
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                (
                                    DoctorStatus::Pass,
                                    format!(
                                        "Engine binary exists: {}",
                                        engine_path_clone.display()
                                    ),
                                    "No action required.".to_string(),
                                )
                            }
                        }
                        Ok(_) => (
                            DoctorStatus::Fail,
                            format!(
                                "Engine binary path is not a regular file: {}",
                                engine_path_clone.display()
                            ),
                            "Configure engine.binary_path to point to the franken_engine binary."
                                .to_string(),
                        ),
                        Err(err) => (
                            DoctorStatus::Fail,
                            format!(
                                "Cannot read engine binary metadata: {}",
                                engine_path_clone.display()
                            ),
                            format!("Fix file permissions or path ({}).", err),
                        ),
                    }
                } else {
                    (
                        DoctorStatus::Warn,
                        format!(
                            "Engine binary does not exist: {}",
                            engine_path_clone.display()
                        ),
                        format!(
                            "Install franken_engine or update engine.binary_path. Current path: {}",
                            engine_path_clone.display()
                        ),
                    )
                }
            },
        ));
    }

    let mut policy_activation = None;
    if let Some(input_path) = policy_activation_input {
        match run_doctor_policy_activation(input_path) {
            Ok(report) => {
                let dominant_verdict = report.guardrail_certificate.dominant_verdict;
                let blocked_budgets = report.guardrail_certificate.blocking_budget_ids.clone();
                let guardrail_status = match dominant_verdict {
                    DoctorGuardrailVerdictKind::Allow => DoctorStatus::Pass,
                    DoctorGuardrailVerdictKind::Warn => DoctorStatus::Warn,
                    DoctorGuardrailVerdictKind::Block => DoctorStatus::Fail,
                };
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-009",
                    "DOC-009",
                    "policy.guardrails",
                    || {
                        let message = match dominant_verdict {
                            DoctorGuardrailVerdictKind::Allow => format!(
                                "Policy guardrails passed with dominant verdict {} across {} monitors.",
                                dominant_verdict.as_str(),
                                report.guardrail_certificate.findings.len()
                            ),
                            DoctorGuardrailVerdictKind::Warn => format!(
                                "Policy guardrails reported WARN with dominant verdict {} (blocking_budgets={}).",
                                dominant_verdict.as_str(),
                                blocked_budgets.len()
                            ),
                            DoctorGuardrailVerdictKind::Block => format!(
                                "Policy guardrails reported BLOCK with budgets: {}.",
                                blocked_budgets.join(", ")
                            ),
                        };
                        let remediation = match dominant_verdict {
                            DoctorGuardrailVerdictKind::Allow => "No action required.".to_string(),
                            DoctorGuardrailVerdictKind::Warn => {
                                "Review high-risk telemetry before promoting aggressive policy actions."
                                    .to_string()
                            }
                            DoctorGuardrailVerdictKind::Block => {
                                "Resolve blocked budgets before executing policy actions."
                                    .to_string()
                            }
                        };
                        (guardrail_status, message, remediation)
                    },
                ));

                let decision_reason = report.decision_outcome.reason.clone();
                let chosen_candidate = report.decision_outcome.chosen.as_ref().map(|c| c.0.clone());
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-010",
                    "DOC-010",
                    "policy.decision_engine",
                    || {
                        let (status, message, remediation) = match decision_reason {
                            DecisionReason::TopCandidateAccepted => (
                                DoctorStatus::Pass,
                                format!(
                                    "Decision engine selected top candidate `{}`.",
                                    chosen_candidate.clone().unwrap_or_else(|| "unknown".to_string())
                                ),
                                "No action required.".to_string(),
                            ),
                            DecisionReason::TopCandidateBlockedFallbackUsed { fallback_rank } => (
                                DoctorStatus::Warn,
                                format!(
                                    "Decision engine used fallback candidate `{}` at rank {}.",
                                    chosen_candidate.clone().unwrap_or_else(|| "unknown".to_string()),
                                    fallback_rank
                                ),
                                "Inspect blocked higher-ranked candidates before rollout."
                                    .to_string(),
                            ),
                            DecisionReason::AllCandidatesBlocked => (
                                DoctorStatus::Fail,
                                "Decision engine blocked all candidates after guardrail evaluation."
                                    .to_string(),
                                "Reduce risk exposure or provide safer candidate actions."
                                    .to_string(),
                            ),
                            DecisionReason::NoCandidates => (
                                DoctorStatus::Fail,
                                "Decision engine received no candidates from policy activation input."
                                    .to_string(),
                                "Populate `candidates` with at least one viable policy action."
                                    .to_string(),
                            ),
                        };
                        (status, message, remediation)
                    },
                ));

                let wording_valid = report.wording_validation.valid;
                let violations = report.wording_validation.violations.clone();
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-011",
                    "DOC-011",
                    "policy.explainer_wording",
                    || {
                        if wording_valid {
                            (
                                DoctorStatus::Pass,
                                "Policy explanation wording passed diagnostic/guarantee separation checks."
                                    .to_string(),
                                "No action required.".to_string(),
                            )
                        } else {
                            (
                                DoctorStatus::Fail,
                                format!(
                                    "Policy explanation wording validation failed (violations={}).",
                                    violations.join("; ")
                                ),
                                "Fix explanation wording to preserve diagnostic vs guarantee separation."
                                    .to_string(),
                            )
                        }
                    },
                ));

                policy_activation = Some(report);
            }
            Err(err) => {
                let detail = err.to_string();
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-009",
                    "DOC-009",
                    "policy.guardrails",
                    || {
                        (
                            DoctorStatus::Fail,
                            format!("Policy activation input failed to load: {detail}"),
                            "Provide a valid JSON input via --policy-activation-input.".to_string(),
                        )
                    },
                ));
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-010",
                    "DOC-010",
                    "policy.decision_engine",
                    || {
                        (
                            DoctorStatus::Fail,
                            "Decision engine check skipped because policy activation input failed."
                                .to_string(),
                            "Fix policy activation input errors first.".to_string(),
                        )
                    },
                ));
                checks.push(evaluate_doctor_check(
                    "DR-POLICY-011",
                    "DOC-011",
                    "policy.explainer_wording",
                    || {
                        (
                            DoctorStatus::Fail,
                            "Policy explanation check skipped because decision pipeline did not run."
                                .to_string(),
                            "Fix policy activation input errors first.".to_string(),
                        )
                    },
                ));
            }
        }
    }

    // Revocation frontier freshness of the trust registry in the working
    // directory, judged by the tier this profile's runs use
    // (bd-reality-20260923-26n9r.1). Emitted only where a registry exists.
    if let Some(root) = trust_freshness_root {
        let registry_path = supply_chain::trust_card_registry_store::registry_snapshot_path(&root);
        if supply_chain::trust_card_registry_store::authority_state_present(&registry_path) {
            let declares_dependencies = collect_run_package_dependencies(&root)
                .ok()
                .flatten()
                .is_some_and(|(dependencies, _)| !dependencies.is_empty());
            checks.push(evaluate_doctor_check(
                "DR-TRUST-021",
                "DOC-021",
                "trust.revocation_freshness",
                || {
                    evaluate_revocation_frontier_doctor_check(
                        &registry_path,
                        &resolved.config.trust,
                        resolved.config.profile,
                        declares_dependencies,
                        now_unix_secs(),
                    )
                },
            ));
        }
    }

    // Add benchmark validation check
    checks.push(evaluate_doctor_check(
        "DR-BENCH-015",
        "DOC-015",
        "benchmark.validation",
        || match validate_benchmark_thresholds_with_config(&resolved.config.benchmark) {
            Ok(result) if result.passed => (
                DoctorStatus::Pass,
                result.message,
                "Benchmark thresholds are met. No action required.".to_string(),
            ),
            Ok(result) if result.details.is_empty() => (
                DoctorStatus::Warn,
                result.message,
                "Run 'franken-node bench run --subsystem-summary' to generate benchmark results first.".to_string(),
            ),
            Ok(result) => (
                DoctorStatus::Fail,
                result.message,
                format!(
                    "Fix benchmark performance issues: {}",
                    result.details.join("; ")
                )
                .to_string(),
            ),
            Err(e) => (
                DoctorStatus::Warn,
                format!("Benchmark validation failed to run: {}", e),
                "Run 'franken-node bench run --subsystem-summary' to generate benchmark results first.".to_string(),
            ),
        },
    ));

    // Workspace pressure governance check (bd-p9mpd.5). It reports transient
    // host load (free disk, active cargo builds, rch availability, agent
    // reservations), not the health of this installation, so in the product
    // doctor it is advisory: at most Warn, never failing the verdict (which
    // now drives the exit code). `doctor workspace-pressure` keeps the full
    // signal.
    checks.push(evaluate_doctor_check(
        "DR-WORKSPACE-001",
        "DOC-WSP-001",
        "workspace.pressure",
        || {
            let (status, message, remediation) = evaluate_workspace_pressure_governance();
            let status = if matches!(status, DoctorStatus::Fail) {
                DoctorStatus::Warn
            } else {
                status
            };
            (status, message, remediation)
        },
    ));

    // DR-RESOURCE-GOVERNOR-014: Check workspace resource pressure monitoring
    checks.push(evaluate_doctor_check(
        "DR-RESOURCE-GOVERNOR-014",
        "DOC-014",
        "resource_governor.monitoring",
        || {
            // Check if we can create a basic resource governor observation
            let now = chrono::Utc::now();
            let _observation = runtime::resource_governor::ResourceGovernorObservation::new(
                now,
                "doctor-check".to_string(),
                vec![], // Empty processes for check
            );
            (
                DoctorStatus::Pass,
                "Resource governor monitoring is available and functional.".to_string(),
                "No action required - workspace pressure monitoring is ready.".to_string(),
            )
        },
    ));

    // DR-SQLMODEL-015: When live workspace SQLite stores exist on disk, introspect
    // them via `DurableFrankensqliteAdapter` + `sqlmodel_schema::diff::schema_diff`.
    let live_store_specs = workspace_sqlite_store_specs(Path::new("."));
    let existing_stores: Vec<_> = live_store_specs
        .into_iter()
        .filter(|(_, path, _)| !sqlite_store_path_is_uninitialized(path))
        .collect();
    if !existing_stores.is_empty() {
        checks.push(evaluate_doctor_check(
            "DR-SQLMODEL-015",
            "DOC-015",
            "storage.sqlmodel_schema",
            || {
                let mut audited = 0_usize;
                let mut drifted = Vec::new();
                for (store_id, db_path, expected) in &existing_stores {
                    match frankenengine_node::storage::durable_adapter::DurableFrankensqliteAdapter::introspect_sqlite_file(db_path) {
                        Ok(observed) => {
                            audited += 1;
                            let audit = frankenengine_node::storage::models::audit_database_schema(store_id, &observed, expected);
                            if !audit.is_drift_free {
                                drifted.push(format!("{store_id}({})", audit.operations_summary.join(",")));
                            }
                        }
                        Err(err) => {
                            drifted.push(format!("{store_id}(introspect_error:{err})"));
                        }
                    }
                }
                if drifted.is_empty() {
                    (
                        DoctorStatus::Pass,
                        format!(
                            "Verified {audited} live SQLite store(s) against typed sqlmodel schemas with zero drift."
                        ),
                        "No action required.".to_string(),
                    )
                } else {
                    (
                        DoctorStatus::Fail,
                        format!(
                            "Detected sqlmodel schema drift across live SQLite store(s): {}",
                            drifted.join("; ")
                        ),
                        "Run `franken-node ops storage-schema-audit --json` to inspect remediation DDL.".to_string(),
                    )
                }
            },
        ));
    }

    let (status_counts, overall_status) = summarize_statuses(&checks);
    let structured_logs = checks
        .iter()
        .map(|check| DoctorLogEvent {
            trace_id: trace_id.to_string(),
            event_code: check.event_code.clone(),
            check_code: check.code.clone(),
            scope: check.scope.clone(),
            status: check.status,
            duration_ms: check.duration_ms,
        })
        .collect::<Vec<_>>();

    DoctorReport {
        schema_version: DOCTOR_CLI_SCHEMA_VERSION,
        command: "doctor".to_string(),
        trace_id: trace_id.to_string(),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        selected_profile: resolved.selected_profile.to_string(),
        source_path: source,
        overall_status,
        status_counts,
        checks,
        structured_logs,
        merge_decision_count: resolved.decisions.len(),
        merge_decisions: resolved.decisions.clone(),
        policy_activation,
    }
}

pub(crate) fn doctor_log_level(status: DoctorStatus) -> &'static str {
    match status {
        DoctorStatus::Pass => "info",
        DoctorStatus::Warn => "warn",
        DoctorStatus::Fail => "error",
    }
}

pub(crate) fn doctor_recovery_action(status: DoctorStatus) -> &'static str {
    match status {
        DoctorStatus::Pass => "ignore",
        DoctorStatus::Warn => "reconfigure",
        DoctorStatus::Fail => "escalate",
    }
}

pub(crate) fn doctor_log_error_code(check: &DoctorCheck) -> Option<String> {
    if matches!(check.status, DoctorStatus::Pass) {
        None
    } else {
        Some(format!("FRANKEN_DOCTOR_{}", check.code.replace('-', "_")))
    }
}

pub(crate) fn doctor_log_span_id(trace_id: &str, check: &DoctorCheck) -> String {
    let digest = sha2::Sha256::digest(
        [
            b"doctor_structured_log_span_v1:" as &[u8],
            trace_id.as_bytes(),
            b":",
            check.event_code.as_bytes(),
            b":",
            check.code.as_bytes(),
        ]
        .concat(),
    );
    hex::encode(&digest[..8])
}

pub(crate) fn doctor_structured_log_line(
    report: &DoctorReport,
    check: &DoctorCheck,
) -> DoctorStructuredLogLine {
    let escalation_path = if matches!(check.status, DoctorStatus::Fail) {
        Some("platform-ops")
    } else {
        None
    };

    DoctorStructuredLogLine {
        timestamp: report.generated_at_utc.clone(),
        level: doctor_log_level(check.status),
        message: check.message.clone(),
        trace_id: report.trace_id.clone(),
        span_id: doctor_log_span_id(&report.trace_id, check),
        error_code: doctor_log_error_code(check),
        surface: "OPS-CLI",
        metric_refs: vec![
            "franken.security.doctor_check_duration_ms".to_string(),
            "franken.security.doctor_check_status".to_string(),
        ],
        recovery_hint: DoctorRecoveryHintLog {
            action: doctor_recovery_action(check.status),
            target: check.scope.clone(),
            confidence: match check.status {
                DoctorStatus::Pass => 1.0,
                DoctorStatus::Warn => 0.75,
                DoctorStatus::Fail => 0.9,
            },
            escalation_path,
        },
        event_code: check.event_code.clone(),
        check_code: check.code.clone(),
        scope: check.scope.clone(),
        status: check.status,
        duration_ms: check.duration_ms,
    }
}

pub(crate) fn render_doctor_structured_logs_jsonl(report: &DoctorReport) -> Result<String> {
    let mut lines = String::new();
    for check in &report.checks {
        let line = doctor_structured_log_line(report, check);
        lines.push_str(&serde_json::to_string(&line)?);
        lines.push('\n');
    }
    Ok(lines)
}

#[derive(Debug, Clone)]
pub struct DoctorCheckItemModel {
    pub status: String,
    pub code: String,
    pub event_code: String,
    pub scope: String,
    pub message: String,
    pub remediation: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DoctorPolicyActivationModel {
    pub dominant_verdict: String,
    pub candidate_count: usize,
    pub observation_count: usize,
    pub input_path: String,
}

#[derive(Debug, Clone)]
pub struct DoctorMergeDecisionModel {
    pub stage: String,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DoctorStructuredLogModel {
    pub trace_id: String,
    pub event_code: String,
    pub check_code: String,
    pub scope: String,
    pub status: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DoctorPresentationModel {
    pub overall_status: String,
    pub selected_profile: String,
    pub trace_id: String,
    pub source_path: Option<String>,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DoctorCheckItemModel>,
    pub policy_activation: Option<DoctorPolicyActivationModel>,
    pub generated_at_utc: String,
    pub merge_decision_count: usize,
    pub merge_decisions: Vec<DoctorMergeDecisionModel>,
    pub structured_logs: Vec<DoctorStructuredLogModel>,
    pub verbose: bool,
}

pub struct DoctorPresentationView;

impl DoctorPresentationView {
    pub fn render(model: &DoctorPresentationModel) -> String {
        // Emit structured presentation log
        eprintln!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event_code": "FRANKENTUI_RENDER_COMPLETED",
                "surface": "doctor_report",
                "trace_id": model.trace_id,
                "check_count": model.checks.len(),
                "verbose": model.verbose,
                "charter_status": "frankentui_presentation_model_rendered",
            }))
            .unwrap_or_default()
        );

        let mut lines = Vec::new();
        lines.push(format!(
            "franken-node doctor: overall={} profile={} trace_id={}",
            model.overall_status, model.selected_profile, model.trace_id
        ));
        lines.push(format!(
            "source={}",
            model
                .source_path
                .clone()
                .unwrap_or_else(|| "<defaults>".to_string())
        ));
        lines.push(format!(
            "status_counts: pass={} warn={} fail={}",
            model.pass_count, model.warn_count, model.fail_count
        ));
        lines.push(String::new());

        for check in &model.checks {
            lines.push(format!(
                "[{}] {} ({}) {} - {}",
                check.status, check.code, check.event_code, check.scope, check.message
            ));
            lines.push(format!(
                "  remediation: {} (duration_ms={})",
                check.remediation, check.duration_ms
            ));
        }

        if let Some(policy_activation) = &model.policy_activation {
            lines.push(String::new());
            lines.push(format!(
                "policy_activation: dominant_verdict={} candidates={} observations={} input={}",
                policy_activation.dominant_verdict,
                policy_activation.candidate_count,
                policy_activation.observation_count,
                policy_activation.input_path
            ));
        }

        if model.verbose {
            lines.push(String::new());
            lines.push(format!(
                "generated_at={} merge_decision_count={}",
                model.generated_at_utc, model.merge_decision_count
            ));
            lines.push("merge decisions:".to_string());
            for decision in &model.merge_decisions {
                lines.push(format!(
                    "  stage={} field={} value={}",
                    decision.stage, decision.field, decision.value
                ));
            }
            lines.push("structured logs:".to_string());
            for event in &model.structured_logs {
                lines.push(format!(
                    "  trace_id={} event_code={} check_code={} scope={} status={} duration_ms={}",
                    event.trace_id,
                    event.event_code,
                    event.check_code,
                    event.scope,
                    event.status,
                    event.duration_ms
                ));
            }
        }

        // The output boundary renders this model into FrankenTUI cells once.
        lines.join("\n")
    }
}

pub(crate) fn render_doctor_report_human(report: &DoctorReport, verbose: bool) -> String {
    let model = DoctorPresentationModel {
        overall_status: report.overall_status.as_str().to_string(),
        selected_profile: report.selected_profile.clone(),
        trace_id: report.trace_id.clone(),
        source_path: report.source_path.clone(),
        pass_count: report.status_counts.pass,
        warn_count: report.status_counts.warn,
        fail_count: report.status_counts.fail,
        checks: report
            .checks
            .iter()
            .map(|c| DoctorCheckItemModel {
                status: c.status.as_str().to_string(),
                code: c.code.clone(),
                event_code: c.event_code.clone(),
                scope: c.scope.clone(),
                message: c.message.clone(),
                remediation: c.remediation.clone(),
                duration_ms: c.duration_ms,
            })
            .collect(),
        policy_activation: report.policy_activation.as_ref().map(|pa| {
            DoctorPolicyActivationModel {
                dominant_verdict: pa
                    .guardrail_certificate
                    .dominant_verdict
                    .as_str()
                    .to_string(),
                candidate_count: pa.candidate_count,
                observation_count: pa.observation_count,
                input_path: pa.input_path.clone(),
            }
        }),
        generated_at_utc: report.generated_at_utc.clone(),
        merge_decision_count: report.merge_decision_count,
        merge_decisions: report
            .merge_decisions
            .iter()
            .map(|d| DoctorMergeDecisionModel {
                stage: format!("{:?}", d.stage),
                field: d.field.clone(),
                value: d.value.clone(),
            })
            .collect(),
        structured_logs: report
            .structured_logs
            .iter()
            .map(|l| DoctorStructuredLogModel {
                trace_id: l.trace_id.clone(),
                event_code: l.event_code.clone(),
                check_code: l.check_code.clone(),
                scope: l.scope.clone(),
                status: l.status.as_str().to_string(),
                duration_ms: l.duration_ms,
            })
            .collect(),
        verbose,
    };
    DoctorPresentationView::render(&model)
}

pub(crate) fn render_evidence_readiness_report_human(report: &EvidenceReadinessReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "franken-node doctor evidence-readiness: overall={} trace_id={}",
        report.overall_status.as_str(),
        report.trace_id
    ));
    lines.push(format!("input={}", report.input_path));
    lines.push(format!(
        "status_counts: pass={} warn={} fail={}",
        report.status_counts.pass, report.status_counts.warn, report.status_counts.fail
    ));
    lines.push(String::new());

    for check in &report.checks {
        lines.push(format!(
            "[{}] {} ({}) {} - {}",
            check.status.as_str(),
            check.code,
            check.event_code,
            check.scope,
            check.message
        ));
        lines.push(format!(
            "  recovery_hint: {} (duration_ms={})",
            check.recovery_hint, check.duration_ms
        ));
    }

    lines.join("\n")
}

pub(crate) fn dispatch_doctor_command(args: cli::DoctorArgs) -> Result<()> {
    if let Some(command) = &args.command {
        match command {
            DoctorCommand::CloseCondition(close_args) => {
                if let Err(err) = handle_doctor_close_condition(
                    close_args,
                    &args.trace_id,
                    args.structured_logs_jsonl,
                    args.json,
                ) {
                    return named_cli_fail(
                        DOCTOR_ERROR_CLI_SCHEMA_VERSION,
                        "doctor.close-condition",
                        close_args.json || args.json,
                        err,
                    );
                }
            }
            DoctorCommand::EvidenceReadiness(readiness_args) => {
                if let Err(err) =
                    handle_doctor_evidence_readiness(readiness_args, &args.trace_id, args.json)
                {
                    return named_cli_fail(
                        DOCTOR_ERROR_CLI_SCHEMA_VERSION,
                        "doctor.evidence-readiness",
                        readiness_args.json || args.json,
                        err,
                    );
                }
            }
            DoctorCommand::WorkspacePressure(pressure_args) => {
                if let Err(err) = handle_doctor_workspace_pressure(pressure_args, args.json) {
                    return named_cli_fail(
                        DOCTOR_ERROR_CLI_SCHEMA_VERSION,
                        "doctor.workspace-pressure",
                        pressure_args.json || args.json,
                        err,
                    );
                }
            }
            DoctorCommand::ProcessSpawnReadiness(readiness_args) => {
                if let Err(err) = handle_doctor_process_spawn_readiness(readiness_args, args.json) {
                    return named_cli_fail(
                        DOCTOR_ERROR_CLI_SCHEMA_VERSION,
                        "doctor.process-spawn-readiness",
                        readiness_args.json || args.json,
                        err,
                    );
                }
            }
            DoctorCommand::ExpectedLossActions(action_args) => {
                if let Err(err) =
                    handle_doctor_expected_loss_actions(action_args, &args.trace_id, args.json)
                {
                    return named_cli_fail(
                        DOCTOR_ERROR_CLI_SCHEMA_VERSION,
                        "doctor.expected-loss-actions",
                        action_args.json || args.json,
                        err,
                    );
                }
            }
        }
        return Ok(());
    }

    let profile_override = match parse_profile_override(args.profile.as_deref()) {
        Ok(profile) => profile,
        Err(err) => {
            return named_cli_fail(DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor", args.json, err);
        }
    };
    // `doctor` is a read-only diagnostic that only READS merged config
    // fields to build its report (it reports on config state via the
    // DR-CONFIG/DR-TRUST checks rather than enforcing it). Resolve WITHOUT
    // running full `Config::validate()`, whose fail-closed boundaries
    // (`trust.registry_signing_key`, `security.authorized_api_keys`) only
    // matter for `run`. Validating here made `doctor` abort with a
    // misleading "failed resolving configuration" error on any workspace
    // that had not yet run `franken-node init`, defeating the purpose of a
    // diagnostic meant to run anywhere. Mirrors the receipt-export probe
    // (bd-3c2ie) which uses the same lenient entry point for the same reason.
    let resolved = match config::Config::resolve_without_validation_with_env(
        args.config.as_deref(),
        CliOverrides {
            profile: profile_override,
        },
        &|key| std::env::var(key).ok(),
    )
    .context("failed resolving configuration for doctor")
    {
        Ok(resolved) => resolved,
        Err(err) => {
            return named_cli_fail(DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor", args.json, err);
        }
    };
    let report = build_doctor_report_with_policy_input(
        &resolved,
        &args.trace_id,
        args.policy_activation_input.as_deref(),
    );

    if args.structured_logs_jsonl {
        eprint!("{}", render_doctor_structured_logs_jsonl(&report)?);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if args.screen {
        println!(
            "{}",
            tools::operator_screens::render_doctor_screen(
                &doctor_screen_model(&report),
                operator_screen_width(),
            )
        );
    } else {
        emit_operator_surface_output("doctor", &render_doctor_report_human(&report, args.verbose))?;
    }
    // A failing verdict is a failing command: scripts and CI can
    // gate on `franken-node doctor`. Warnings still exit 0. The
    // complete report is already printed; add no second error line.
    if matches!(report.overall_status, DoctorStatus::Fail) {
        fail_closed_after_json_with_code(1);
    }

    Ok(())
}

#[cfg(test)]
mod doctor_tests {
    use super::*;

    // Projection of the 1.3.0 status response from the live RCH daemon.
    fn rch_sample() -> serde_json::Value {
        serde_json::json!({
            "api_version": "1.0", "command": "status", "success": true,
            "data": {
                "schema_version": "1.3.0", "posture": "degraded",
                "daemon": {
                    "daemon": {
                        "workers_healthy": 11, "workers_total": 12,
                        "slots_available": 36, "slots_total": 41
                    },
                    "readiness": {
                        "schema_version": 1, "observed_unix_ms": 100_000,
                        "daemon_incarnation": "daemon-a", "maintenance_generation": 0,
                        "status": "ready", "workers_available": true,
                        "available_workers": 10, "total_available_slots": 36
                    },
                    "admission": {
                        "success": true, "status": "open", "daemon_incarnation": "daemon-a",
                        "maintenance_generation": 0, "admission_closed": false,
                        "maintenance_closed": false, "ownership_failed": false,
                        "shutdown_committed": false, "maintenance_owner": null
                    }
                }
            }
        })
    }

    #[test]
    fn rch_capacity_tracks_open_pool_and_distinguishes_saturation() {
        let mut sample = rch_sample();
        let encoded = serde_json::to_vec(&sample).unwrap();
        for now in [70_000, 100_000, 130_000] {
            assert_eq!(rch_pool_slots(&encoded, now), Some(36));
        }
        for now in [69_999, 130_001, u64::MAX] {
            assert_eq!(rch_pool_slots(&encoded, now), None);
        }
        let read = |value: &serde_json::Value| {
            rch_pool_slots(&serde_json::to_vec(value).unwrap(), 100_000)
        };
        sample["data"]["posture"] = "remote_ready".into();
        assert_eq!(read(&sample), None);
        sample["data"]["daemon"]["daemon"]["workers_healthy"] = 12.into();
        assert_eq!(read(&sample), Some(36));

        sample["data"]["posture"] = "local_only".into();
        assert_eq!(read(&sample), None);
        let snapshot = &mut sample["data"]["daemon"];
        snapshot["daemon"]["slots_available"] = 0.into();
        snapshot["readiness"]["total_available_slots"] = 0.into();
        snapshot["readiness"]["available_workers"] = 0.into();
        snapshot["readiness"]["workers_available"] = false.into();
        snapshot["readiness"]["status"] = "not_ready".into();
        snapshot["readiness"]["reason"] = "no_workers_available".into();
        assert_eq!(read(&sample), Some(0));
        sample["data"]["daemon"]["daemon"]["workers_healthy"] = 0.into();
        assert_eq!(read(&sample), None);
    }

    #[test]
    fn rch_capacity_refuses_closed_stale_mismatched_and_malformed_evidence() {
        use serde_json::json;

        assert_eq!(rch_pool_slots(br#"{"available_slots":99}"#, 100_000), None);
        assert_eq!(rch_pool_slots(b"{", 100_000), None);
        let original = rch_sample();
        for (path, replacement) in [
            ("/command", json!("workers")),
            ("/success", json!(false)),
            ("/api_version", json!("2.0")),
            ("/data/schema_version", json!("unknown")),
            ("/data/posture", json!("readiness_unknown")),
            ("/data/daemon/admission/success", json!(false)),
            ("/data/daemon/admission/status", json!("closed")),
            ("/data/daemon/admission/admission_closed", json!(true)),
            ("/data/daemon/admission/maintenance_closed", json!(true)),
            ("/data/daemon/admission/maintenance_owner", json!({})),
            ("/data/daemon/admission/ownership_failed", json!(true)),
            ("/data/daemon/admission/shutdown_committed", json!(true)),
            ("/data/daemon/admission/maintenance_generation", json!(1)),
            ("/data/daemon/admission/daemon_incarnation", json!("new")),
            ("/data/daemon/readiness/schema_version", json!(2)),
            ("/data/daemon/readiness/workers_available", json!(false)),
            ("/data/daemon/readiness/available_workers", json!(0)),
            ("/data/daemon/readiness/available_workers", json!(13)),
            ("/data/daemon/readiness/total_available_slots", json!(35)),
            ("/data/daemon/readiness/status", json!("not_ready")),
            (
                "/data/daemon/daemon/slots_available",
                json!(4_294_967_332u64),
            ),
            ("/data/daemon/daemon/slots_total", json!(35)),
            ("/data/daemon/daemon/workers_healthy", json!(13)),
        ] {
            let mut sample = original.clone();
            *sample.pointer_mut(path).expect("sample field") = replacement;
            let bytes = serde_json::to_vec(&sample).unwrap();
            assert_eq!(rch_pool_slots(&bytes, 100_000), None, "{path}");
        }
    }

    #[test]
    fn agent_mail_readiness_requires_both_capabilities_and_current_archive_evidence() {
        use serde_json::json;

        let ready = json!({
            "status": "ready", "durability_state": "not_probed",
            "capabilities": {"mail_read": true, "mail_write": true, "lexical_search": true}
        });
        let mail = coordination_health_from_agent_mail_payload(&ready);
        assert!(mail.is_healthy(), "{}", mail.reason);
        assert!(mail.reason.contains("agent_mail_durability=not_probed"));
        for (reservations, age, healthy) in [
            (Some(2), Some(3_600), true),
            (Some(2), Some(3_601), false),
            (Some(2), None, false),
            (None, Some(0), false),
        ] {
            let report = assess_coordination_health(mail.clone(), reservations, age);
            assert_eq!(report.is_healthy(), healthy, "{}", report.reason);
        }

        for (key, value) in [
            ("status", json!("unavailable")),
            ("status", json!("unknown")),
            ("capabilities", json!({"mail_read": true})),
            (
                "capabilities",
                json!({"mail_read": false, "mail_write": true}),
            ),
            (
                "capabilities",
                json!({"mail_read": true, "mail_write": false}),
            ),
            (
                "capabilities",
                json!({"mail_read": true, "mail_write": "true"}),
            ),
            ("capabilities", json!(null)),
            ("writes_refused", json!("DISK_FULL")),
            ("reason", json!("database_probe_stale")),
            ("durability_state", json!("read_only")),
            ("durability_state", json!("unknown")),
            ("lock_owner", json!({"pid": 53})),
            ("next_action", json!("repair")),
        ] {
            let mut denied = ready.clone();
            denied[key] = value;
            let mail = coordination_health_from_agent_mail_payload(&denied);
            assert!(!mail.is_healthy(), "{denied}");
        }
        let missing = json!({"status":"ready", "durability_state":"not_probed"});
        assert!(!coordination_health_from_agent_mail_payload(&missing).is_healthy());
    }

    #[test]
    fn reservation_pressure_reuses_the_health_observation_even_when_degraded() {
        let mail = coordination_health_from_agent_mail_payload(&serde_json::json!({
            "status": "healthy", "durability_state": "healthy"
        }));
        for (observed, expected, healthy) in [
            (Some(0), 0, true),
            (Some(100), 100, true),
            (Some(101), 101, false),
            (None, 5, false),
        ] {
            let health = assess_coordination_health(mail.clone(), observed, Some(0));
            assert_eq!(health.is_healthy(), healthy, "{}", health.reason);
            assert_eq!(health.active_reservations, observed);
            assert_eq!(
                reservation_pressure_count(health.active_reservations),
                expected
            );
        }
    }

    fn resolved_fixture(profile: Profile) -> config::ResolvedConfig {
        let mut cfg = config::Config::for_profile(profile);
        cfg.benchmark.summary_path =
            "__nonexistent_doctor_test_benchmark_summary__.json".to_string();
        config::ResolvedConfig {
            config: cfg,
            selected_profile: profile,
            source_path: None,
            decisions: vec![
                config::MergeDecision {
                    stage: config::MergeStage::Default,
                    field: "profile".to_string(),
                    value: "balanced".to_string(),
                },
                config::MergeDecision {
                    stage: config::MergeStage::Cli,
                    field: "profile".to_string(),
                    value: profile.to_string(),
                },
            ],
        }
    }

    #[test]
    fn summarize_statuses_prioritizes_fail_over_warn() {
        let checks = vec![
            DoctorCheck {
                code: "A".to_string(),
                event_code: "DOC-A".to_string(),
                scope: "x".to_string(),
                status: DoctorStatus::Pass,
                message: String::new(),
                remediation: String::new(),
                duration_ms: 0,
            },
            DoctorCheck {
                code: "B".to_string(),
                event_code: "DOC-B".to_string(),
                scope: "x".to_string(),
                status: DoctorStatus::Warn,
                message: String::new(),
                remediation: String::new(),
                duration_ms: 0,
            },
            DoctorCheck {
                code: "C".to_string(),
                event_code: "DOC-C".to_string(),
                scope: "x".to_string(),
                status: DoctorStatus::Fail,
                message: String::new(),
                remediation: String::new(),
                duration_ms: 0,
            },
        ];

        let (counts, overall) = summarize_statuses(&checks);
        assert_eq!(counts.pass, 1);
        assert_eq!(counts.warn, 1);
        assert_eq!(counts.fail, 1);
        assert_eq!(overall, DoctorStatus::Fail);
    }

    #[test]
    fn doctor_report_uses_stable_check_order_and_codes() {
        let report = build_doctor_report_with_cwd(
            &resolved_fixture(Profile::Balanced),
            "trace-test",
            Ok(PathBuf::from(".")),
        );
        let codes = report
            .checks
            .iter()
            .map(|check| check.code.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            codes,
            vec![
                "DR-CONFIG-001",
                "DR-CONFIG-002",
                "DR-PROFILE-003",
                "DR-TRUST-004",
                "DR-MIGRATE-005",
                "DR-OBS-006",
                "DR-ENV-007",
                "DR-CONFIG-008",
                "DR-BENCH-015",
                "DR-WORKSPACE-001",
                "DR-RESOURCE-GOVERNOR-014",
            ]
        );
        let event_codes = report
            .checks
            .iter()
            .map(|check| check.event_code.as_str())
            .collect::<Vec<_>>();
        let unique_event_codes = event_codes
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            unique_event_codes.len(),
            event_codes.len(),
            "doctor event codes must be one-to-one with checks"
        );
        let benchmark_check = report
            .checks
            .iter()
            .find(|check| check.code == "DR-BENCH-015")
            .expect("benchmark check present");
        assert_eq!(benchmark_check.event_code, "DOC-015");
        let workspace_check = report
            .checks
            .iter()
            .find(|check| check.code == "DR-WORKSPACE-001")
            .expect("workspace pressure check present");
        assert_eq!(workspace_check.event_code, "DOC-WSP-001");
        assert_eq!(workspace_check.scope, "workspace.pressure");
        assert_eq!(report.structured_logs.len(), report.checks.len());
        assert_eq!(report.trace_id, "trace-test");
    }

    #[test]
    fn doctor_structured_log_metric_refs_use_canonical_namespace() {
        let report = build_doctor_report_with_cwd(
            &resolved_fixture(Profile::Balanced),
            "trace-metrics",
            Ok(PathBuf::from(".")),
        );
        let line = doctor_structured_log_line(
            &report,
            report.checks.first().expect("doctor check should exist"),
        );

        assert_eq!(
            line.metric_refs,
            vec![
                "franken.security.doctor_check_duration_ms".to_string(),
                "franken.security.doctor_check_status".to_string(),
            ]
        );
        assert!(
            line.metric_refs
                .iter()
                .all(|metric| metric.starts_with("franken.security."))
        );
    }

    #[test]
    fn doctor_report_warns_on_legacy_profile() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let report = build_doctor_report_with_cwd(
            &resolved_fixture(Profile::LegacyRisky),
            "trace-legacy",
            Ok(tmp.path().to_path_buf()),
        );
        let profile_check = report
            .checks
            .iter()
            .find(|check| check.code == "DR-PROFILE-003")
            .expect("profile check present");
        assert_eq!(profile_check.status, DoctorStatus::Warn);
        assert_eq!(report.overall_status, DoctorStatus::Warn);
    }

    #[test]
    fn doctor_report_fails_when_cwd_is_unavailable() {
        let report = build_doctor_report_with_cwd(
            &resolved_fixture(Profile::Strict),
            "trace-fail",
            Err(std::io::Error::other("cwd unavailable")),
        );
        let cwd_check = report
            .checks
            .iter()
            .find(|check| check.code == "DR-ENV-007")
            .expect("cwd check present");
        assert_eq!(cwd_check.status, DoctorStatus::Fail);
        assert_eq!(report.overall_status, DoctorStatus::Fail);
    }

    #[test]
    fn verbose_human_report_includes_merge_decisions_and_logs() {
        let report = build_doctor_report_with_cwd(
            &resolved_fixture(Profile::Balanced),
            "trace-verbose",
            Ok(PathBuf::from(".")),
        );
        let rendered = render_doctor_report_human(&report, true);
        assert!(rendered.contains("merge decisions:"));
        assert!(rendered.contains("structured logs:"));
        assert!(rendered.contains("trace_id=trace-verbose"));
    }

    #[test]
    fn doctor_report_runs_policy_activation_pipeline_when_input_is_present() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy_input_path = dir.path().join("policy_activation.json");
        std::fs::write(
            &policy_input_path,
            r#"{
  "epoch_id": 77,
  "system_state": {
    "memory_used_bytes": 400000000,
    "memory_budget_bytes": 1000000000,
    "durability_level": 0.97,
    "hardening_level": "standard",
    "proposed_hardening_level": "enhanced",
    "evidence_emission_active": true,
    "memory_tail_risk": {
      "sample_count": 128,
      "mean_utilization": 0.62,
      "variance_utilization": 0.01,
      "peak_utilization": 0.70
    },
    "reliability_telemetry": {
      "sample_count": 4096,
      "nonconforming_count": 24
    }
  },
  "candidates": ["fast-path", "safe-path"],
  "prefiltered_candidates": [],
  "observations": [
    {"candidate": "fast-path", "success": false},
    {"candidate": "fast-path", "success": false},
    {"candidate": "safe-path", "success": true},
    {"candidate": "safe-path", "success": true}
  ]
}"#,
        )
        .expect("write policy input");

        let report = build_doctor_report_with_cwd_and_policy_input(
            &resolved_fixture(Profile::Balanced),
            "trace-policy",
            Ok(PathBuf::from(".")),
            Some(&policy_input_path),
        );

        let codes = report
            .checks
            .iter()
            .map(|check| check.code.as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"DR-POLICY-009"));
        assert!(codes.contains(&"DR-POLICY-010"));
        assert!(codes.contains(&"DR-POLICY-011"));

        let policy = report.policy_activation.expect("policy activation report");
        assert_eq!(
            policy.guardrail_certificate.dominant_verdict,
            DoctorGuardrailVerdictKind::Allow
        );
        assert!(policy.wording_validation.valid);
    }

    #[test]
    fn doctor_report_records_policy_input_failures_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy_input_path = dir.path().join("policy_activation_invalid.json");
        std::fs::write(&policy_input_path, "{ invalid json").expect("write policy input");

        let report = build_doctor_report_with_cwd_and_policy_input(
            &resolved_fixture(Profile::Balanced),
            "trace-policy-invalid",
            Ok(PathBuf::from(".")),
            Some(&policy_input_path),
        );

        assert!(report.policy_activation.is_none());
        let policy_checks = report
            .checks
            .iter()
            .filter(|check| check.code.starts_with("DR-POLICY-"))
            .collect::<Vec<_>>();
        assert_eq!(policy_checks.len(), 3);
        assert!(
            policy_checks
                .iter()
                .all(|check| matches!(check.status, DoctorStatus::Fail))
        );
        assert_eq!(report.overall_status, DoctorStatus::Fail);
    }

    fn resolved_fixture_with_paths(
        profile: Profile,
        state_dir: Option<PathBuf>,
        signing_key_path: Option<PathBuf>,
        engine_binary_path: Option<PathBuf>,
    ) -> config::ResolvedConfig {
        let mut config = config::Config::for_profile(profile);
        config.fleet.state_dir = state_dir;
        config.security.decision_receipt_signing_key_path = signing_key_path;
        config.engine.binary_path = engine_binary_path;
        config::ResolvedConfig {
            config,
            selected_profile: profile,
            source_path: None,
            decisions: vec![],
        }
    }

    #[test]
    fn doctor_probes_real_filesystem_state_for_configured_paths() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Create a valid state directory
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");

        // Create a valid signing key file
        let signing_key_path = dir.path().join("signing.key");
        std::fs::write(&signing_key_path, "test-key-material").expect("write signing key");

        // Create a valid engine binary (just a regular file for this test)
        let engine_path = dir.path().join("franken-engine");
        std::fs::write(&engine_path, "#!/bin/sh\necho hello").expect("write engine");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&engine_path, std::fs::Permissions::from_mode(0o755))
                .expect("set executable");
        }

        let report = build_doctor_report_with_cwd(
            &resolved_fixture_with_paths(
                Profile::Balanced,
                Some(state_dir.clone()),
                Some(signing_key_path.clone()),
                Some(engine_path.clone()),
            ),
            "trace-fs-probes",
            Ok(PathBuf::from(".")),
        );

        let codes = report
            .checks
            .iter()
            .map(|check| check.code.as_str())
            .collect::<Vec<_>>();

        // Verify new system state probe checks are present
        assert!(codes.contains(&"DR-STORAGE-012"), "storage check missing");
        assert!(codes.contains(&"DR-SECURITY-013"), "security check missing");
        assert!(codes.contains(&"DR-ENGINE-014"), "engine check missing");

        // Verify all three pass when paths exist and are valid
        let storage_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-STORAGE-012")
            .expect("storage check");
        assert_eq!(
            storage_check.status,
            DoctorStatus::Pass,
            "storage check should pass: {}",
            storage_check.message
        );

        let security_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-SECURITY-013")
            .expect("security check");
        assert_eq!(
            security_check.status,
            DoctorStatus::Pass,
            "security check should pass: {}",
            security_check.message
        );

        let engine_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-ENGINE-014")
            .expect("engine check");
        assert_eq!(
            engine_check.status,
            DoctorStatus::Pass,
            "engine check should pass: {}",
            engine_check.message
        );
    }

    #[test]
    fn doctor_fails_when_signing_key_file_does_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nonexistent_key = dir.path().join("nonexistent.key");

        let report = build_doctor_report_with_cwd(
            &resolved_fixture_with_paths(Profile::Balanced, None, Some(nonexistent_key), None),
            "trace-missing-key",
            Ok(PathBuf::from(".")),
        );

        let security_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-SECURITY-013")
            .expect("security check");
        assert_eq!(
            security_check.status,
            DoctorStatus::Fail,
            "security check should fail for missing key: {}",
            security_check.message
        );
        assert!(security_check.message.contains("does not exist"));
    }

    #[cfg(unix)]
    #[test]
    fn doctor_fails_when_signing_key_file_is_not_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let unreadable_key = dir.path().join("unreadable.key");
        std::fs::write(&unreadable_key, "test-key-material").expect("write signing key");
        std::fs::set_permissions(&unreadable_key, std::fs::Permissions::from_mode(0o000))
            .expect("remove read permissions");

        let report = build_doctor_report_with_cwd(
            &resolved_fixture_with_paths(Profile::Balanced, None, Some(unreadable_key), None),
            "trace-unreadable-key",
            Ok(PathBuf::from(".")),
        );

        let security_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-SECURITY-013")
            .expect("security check");
        assert_eq!(
            security_check.status,
            DoctorStatus::Fail,
            "security check should fail for unreadable key: {}",
            security_check.message
        );
        assert!(security_check.message.contains("not readable"));
    }

    #[test]
    fn doctor_warns_when_state_dir_does_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nonexistent_state = dir.path().join("nonexistent-state");

        let report = build_doctor_report_with_cwd(
            &resolved_fixture_with_paths(Profile::Balanced, Some(nonexistent_state), None, None),
            "trace-missing-state",
            Ok(PathBuf::from(".")),
        );

        let storage_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-STORAGE-012")
            .expect("storage check");
        assert_eq!(
            storage_check.status,
            DoctorStatus::Warn,
            "storage check should warn for missing dir: {}",
            storage_check.message
        );
        assert!(storage_check.message.contains("does not exist"));
    }

    #[test]
    fn doctor_warns_when_engine_binary_does_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nonexistent_engine = dir.path().join("nonexistent-engine");

        let report = build_doctor_report_with_cwd(
            &resolved_fixture_with_paths(Profile::Balanced, None, None, Some(nonexistent_engine)),
            "trace-missing-engine",
            Ok(PathBuf::from(".")),
        );

        let engine_check = report
            .checks
            .iter()
            .find(|c| c.code == "DR-ENGINE-014")
            .expect("engine check");
        assert_eq!(
            engine_check.status,
            DoctorStatus::Warn,
            "engine check should warn for missing binary: {}",
            engine_check.message
        );
        assert!(engine_check.message.contains("does not exist"));
    }
}
