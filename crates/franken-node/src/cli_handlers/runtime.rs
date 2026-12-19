//! CLI handlers for `franken-node runtime` (`lane`, `epoch`, `supervision-audit`,
//! `region-quiescence-audit`).

use anyhow::{Context, Result};
#[cfg(feature = "http-client")]
use frankenengine_node::config::CliOverrides;
#[cfg(feature = "http-client")]
use frankenengine_node::control_plane::fleet_transport_durable;
use frankenengine_node::{config, connector, control_plane, runtime};
use serde::{Deserialize, Serialize};
#[cfg(feature = "http-client")]
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::cli::{
    RuntimeCommand, RuntimeLaneCommand, RuntimeRegionQuiescenceAuditArgs,
    RuntimeSupervisionAuditArgs,
};
#[cfg(feature = "http-client")]
use crate::{
    FLEET_CONTROL_PLANE_TOKEN_DEFAULT, read_fleet_control_plane_token, resolve_fleet_config_path,
};
use crate::{emit_json_or_human, fail_closed_after_json, now_unix_secs};

#[derive(Debug, Serialize)]
pub(crate) struct RuntimeLaneStatusReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    /// Fresh default policy in this process; not a running node's scheduler.
    pub(crate) live_node: bool,
    pub(crate) policy: runtime::lane_scheduler::LaneMappingPolicy,
    pub(crate) telemetry: runtime::lane_scheduler::LaneTelemetrySnapshot,
    pub(crate) router_metrics: runtime::lane_router::RouterMetricsSnapshot,
    pub(crate) control_lane_policy: control_plane::control_lane_mapping::ControlLanePolicy,
    pub(crate) authority_audit_passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct RuntimeLaneAssignmentReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    /// Fresh default scheduler in this process; not a running node's scheduler.
    pub(crate) live_node: bool,
    /// Assignment is not written to live control-plane state.
    pub(crate) persisted: bool,
    pub(crate) assignment: runtime::lane_scheduler::TaskAssignment,
    pub(crate) telemetry: runtime::lane_scheduler::LaneTelemetrySnapshot,
    pub(crate) routed_product_lane: runtime::lane_router::ProductLane,
    pub(crate) router_metrics: runtime::lane_router::RouterMetricsSnapshot,
    pub(crate) authority_audit_passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct RuntimeEpochReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    /// True only for an authenticated committed coordinator epoch.
    pub(crate) live_node: bool,
    pub(crate) compares_live_control_epoch: bool,
    pub(crate) local_epoch: u64,
    pub(crate) peer_epoch: Option<u64>,
    pub(crate) verdict: &'static str,
    pub(crate) epoch_delta: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) live_seqlock_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) live_quarantine_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) epoch_guard_accepted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint_guard_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) evidence_replay_verified: Option<bool>,
}

/// Authenticate an existing committed coordinator epoch without creating or
/// initializing a fleet store. A cache page and unsigned genesis cannot supply
/// the coordinator authority that a live epoch comparison requires.
#[cfg(feature = "http-client")]
pub(crate) fn authenticated_runtime_control_epoch(project_root: &Path) -> Result<u64> {
    let resolved = config::Config::resolve_for_fleet(None, CliOverrides::default())
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let state_dir = resolved
        .config
        .fleet
        .state_dir
        .as_deref()
        .map(|path| resolve_fleet_config_path(project_root, &resolved, path))
        .unwrap_or_else(|| project_root.join(".franken-node/state/fleet"));
    anyhow::ensure!(
        state_dir.join("fleet-state.db").is_file(),
        "--local-epoch is required for simulation when no durable fleet epoch database exists"
    );
    let token_path = resolved
        .config
        .fleet
        .control_plane_token_path
        .as_deref()
        .map(|path| resolve_fleet_config_path(project_root, &resolved, path))
        .unwrap_or_else(|| project_root.join(FLEET_CONTROL_PLANE_TOKEN_DEFAULT));
    let token = read_fleet_control_plane_token(&token_path).context(
        "runtime epoch requires the coordinator operator token to authenticate its durable head; \
         use --local-epoch for integer simulation",
    )?;
    let key_material = sha2::Sha256::digest(format!("fleet-epoch-signing:{token}").as_bytes());
    let signing_key = control_plane::control_epoch::EpochSigningKey::new(key_material.as_slice())
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let transport = fleet_transport_durable::DurableFleetTransport::new(state_dir)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let epoch = transport
        .current_fleet_epoch(&signing_key)
        .map_err(|error| anyhow::anyhow!("failed authenticating durable fleet epoch: {error}"))?;
    anyhow::ensure!(
        epoch > 0,
        "no committed authenticated fleet epoch exists yet; use --local-epoch for integer simulation"
    );
    Ok(epoch)
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn authenticated_runtime_control_epoch(_project_root: &Path) -> Result<u64> {
    anyhow::bail!(
        "authenticated runtime epoch inspection requires the http-client feature; \
         use --local-epoch for integer simulation"
    )
}

pub(crate) const RUNTIME_LANE_STATE_SCHEMA_VERSION: &str = "franken-node/runtime-lane-state/v1";
pub(crate) const MAX_PERSISTED_LANE_EVENTS: usize = 1_024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedLaneEvent {
    pub(crate) task_class: String,
    pub(crate) timestamp_ms: u64,
    pub(crate) trace_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedLaneSchedulerState {
    pub(crate) schema_version: String,
    pub(crate) entries: Vec<PersistedLaneEvent>,
}

impl Default for PersistedLaneSchedulerState {
    fn default() -> Self {
        Self {
            schema_version: RUNTIME_LANE_STATE_SCHEMA_VERSION.to_owned(),
            entries: Vec::new(),
        }
    }
}

pub(crate) fn load_and_replay_runtime_lane_state(
    project_root: &Path,
    scheduler: &mut runtime::lane_scheduler::LaneScheduler,
) -> Result<(bool, PersistedLaneSchedulerState)> {
    let state_root = project_root.join(".franken-node/state");
    if !state_root.is_dir() {
        return Ok((false, PersistedLaneSchedulerState::default()));
    }
    let state_path = state_root.join("runtime/lane_assignments.json");
    if !state_path.is_file() {
        return Ok((true, PersistedLaneSchedulerState::default()));
    }
    let raw = std::fs::read_to_string(&state_path)
        .with_context(|| format!("failed reading {}", state_path.display()))?;
    let persisted: PersistedLaneSchedulerState = serde_json::from_str(&raw)
        .with_context(|| format!("invalid runtime lane state {}", state_path.display()))?;
    anyhow::ensure!(
        persisted.schema_version == RUNTIME_LANE_STATE_SCHEMA_VERSION,
        "unsupported runtime lane state schema `{}` in {}",
        persisted.schema_version,
        state_path.display()
    );
    for event in &persisted.entries {
        let tc = runtime::lane_scheduler::TaskClass::new(&event.task_class);
        match scheduler.assign_task(&tc, event.timestamp_ms, &event.trace_id) {
            Ok(_) | Err(runtime::lane_scheduler::LaneSchedulerError::CapExceeded { .. }) => {}
            Err(err) => return Err(anyhow::anyhow!(err.to_string())),
        }
    }
    Ok((true, persisted))
}

pub(crate) fn persist_runtime_lane_state(
    project_root: &Path,
    state: &PersistedLaneSchedulerState,
) -> Result<()> {
    let runtime_dir = project_root.join(".franken-node/state/runtime");
    std::fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("failed creating {}", runtime_dir.display()))?;
    let final_path = runtime_dir.join("lane_assignments.json");
    let tmp_path = runtime_dir.join(format!("lane_assignments.{}.tmp", Uuid::now_v7()));
    let encoded = serde_json::to_vec_pretty(state)?;
    std::fs::write(&tmp_path, encoded)
        .with_context(|| format!("failed writing {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, &final_path)
        .with_context(|| format!("failed committing {}", final_path.display()))?;
    Ok(())
}

pub(crate) fn runtime_cli_timestamp_ms(timestamp_ms: Option<u64>) -> u64 {
    timestamp_ms.unwrap_or_else(|| now_unix_secs().saturating_mul(1_000))
}

pub(crate) const RUNTIME_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/runtime-error-cli/v1";

pub(crate) fn emit_runtime_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": RUNTIME_ERROR_CLI_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn runtime_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_runtime_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn map_scheduler_lane_to_product_lane(
    lane: runtime::lane_scheduler::SchedulerLane,
) -> runtime::lane_router::ProductLane {
    match lane {
        runtime::lane_scheduler::SchedulerLane::ControlCritical => {
            runtime::lane_router::ProductLane::Cancel
        }
        runtime::lane_scheduler::SchedulerLane::RemoteEffect => {
            runtime::lane_router::ProductLane::Timed
        }
        runtime::lane_scheduler::SchedulerLane::Maintenance => {
            runtime::lane_router::ProductLane::Realtime
        }
        runtime::lane_scheduler::SchedulerLane::Background => {
            runtime::lane_router::ProductLane::Background
        }
    }
}

pub(crate) fn replay_lane_router_from_persisted(
    persisted_state: &PersistedLaneSchedulerState,
    policy: &runtime::lane_scheduler::LaneMappingPolicy,
) -> Result<runtime::lane_router::LaneRouter> {
    let mut router = runtime::lane_router::LaneRouter::from_runtime_config(
        &config::RuntimeConfig::balanced_defaults(),
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    for (idx, event) in persisted_state.entries.iter().enumerate() {
        let Some(&sched_lane) = policy.mapping_rules.get(&event.task_class) else {
            continue;
        };
        let product_lane = map_scheduler_lane_to_product_lane(sched_lane);
        let cx = runtime::bounded_mask::CapabilityContext::with_scopes(
            format!("cx-persisted-{idx}"),
            "operator:local",
            [format!("lane.{}", product_lane.as_str())],
        );
        let op_id = format!("persisted-op-{idx}");
        let _ =
            router.assign_operation(&cx, &op_id, Some(product_lane.as_str()), event.timestamp_ms);
    }
    Ok(router)
}

pub(crate) fn runtime_authority_audit_passed(trace_id: &str) -> bool {
    let mut guard = runtime::authority_audit::AuthorityAuditGuard::with_default_inventory(true);
    let ctx = runtime::authority_audit::CapabilityContext::new(
        runtime::authority_audit::Capability::all(),
        trace_id,
        "operator:local",
    );
    guard
        .check_context("crate::security::epoch_guard", &ctx)
        .is_ok()
}

pub(crate) fn handle_runtime_command(command: RuntimeCommand) -> Result<()> {
    let project_root = Path::new(".");
    match command {
        RuntimeCommand::Lane(lane_command) => match lane_command {
            RuntimeLaneCommand::Status(args) => {
                let policy = runtime::lane_scheduler::default_policy();
                let mut scheduler = runtime::lane_scheduler::LaneScheduler::new(policy.clone())
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                let (live_node, persisted_state) =
                    load_and_replay_runtime_lane_state(project_root, &mut scheduler)?;
                let router = replay_lane_router_from_persisted(&persisted_state, &policy)?;
                let router_metrics = router.metrics_snapshot();
                let control_lane_policy =
                    control_plane::control_lane_mapping::default_control_lane_policy();
                control_lane_policy
                    .validate()
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                let _ = control_plane::control_lane_policy::ControlTaskClass::all();
                let authority_audit_passed =
                    runtime_authority_audit_passed("trace-runtime-lane-status");
                let telemetry =
                    scheduler.telemetry_snapshot(runtime_cli_timestamp_ms(args.timestamp_ms));
                let report = RuntimeLaneStatusReport {
                    schema_version: runtime::lane_scheduler::SCHEMA_VERSION,
                    command: "runtime.lane.status",
                    live_node,
                    policy,
                    telemetry,
                    router_metrics,
                    control_lane_policy,
                    authority_audit_passed,
                };
                emit_json_or_human(&report, args.json, || {
                    let lane_count = report.policy.lane_configs.len();
                    let rule_count = report.policy.mapping_rules.len();
                    let scope = if report.live_node {
                        "persisted workspace state"
                    } else {
                        "local default policy (not a running node)"
                    };
                    format!(
                        "runtime lane status: {scope}: lanes={lane_count} mapping_rules={rule_count} router_in_flight={} schema={}",
                        report.router_metrics.total_in_flight, report.schema_version
                    )
                })?;
            }
            RuntimeLaneCommand::Assign(args) => {
                if args.task_class.trim().is_empty() {
                    anyhow::bail!("runtime lane assign requires a task class");
                }
                let policy = runtime::lane_scheduler::default_policy();
                let mut scheduler = runtime::lane_scheduler::LaneScheduler::new(policy.clone())
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                let (live_node, mut persisted_state) =
                    load_and_replay_runtime_lane_state(project_root, &mut scheduler)?;
                let mut router = replay_lane_router_from_persisted(&persisted_state, &policy)?;
                let timestamp_ms = runtime_cli_timestamp_ms(args.timestamp_ms);
                let task_class = runtime::lane_scheduler::TaskClass::new(&args.task_class);
                let assignment = scheduler
                    .assign_task(&task_class, timestamp_ms, &args.trace_id)
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                let routed_product_lane = map_scheduler_lane_to_product_lane(assignment.lane);
                let cx = runtime::bounded_mask::CapabilityContext::with_scopes(
                    format!("cx-{}", args.trace_id),
                    "operator:local",
                    [format!("lane.{}", routed_product_lane.as_str())],
                );
                let router_outcome = router
                    .assign_operation(
                        &cx,
                        &assignment.task_id,
                        Some(routed_product_lane.as_str()),
                        timestamp_ms,
                    )
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                let router_metrics = router.metrics_snapshot();
                let authority_audit_passed = runtime_authority_audit_passed(&args.trace_id);
                if live_node {
                    crate::push_bounded(
                        &mut persisted_state.entries,
                        PersistedLaneEvent {
                            task_class: args.task_class.clone(),
                            timestamp_ms,
                            trace_id: args.trace_id.clone(),
                        },
                        MAX_PERSISTED_LANE_EVENTS,
                    );
                    persist_runtime_lane_state(project_root, &persisted_state)?;
                }
                let telemetry = scheduler.telemetry_snapshot(timestamp_ms);
                let report = RuntimeLaneAssignmentReport {
                    schema_version: runtime::lane_scheduler::SCHEMA_VERSION,
                    command: "runtime.lane.assign",
                    live_node,
                    persisted: live_node,
                    assignment,
                    telemetry,
                    routed_product_lane: router_outcome.lane,
                    router_metrics,
                    authority_audit_passed,
                };
                emit_json_or_human(&report, args.json, || {
                    let scope = if report.persisted {
                        "persisted workspace scheduler"
                    } else {
                        "local default scheduler (not persisted)"
                    };
                    format!(
                        "runtime lane assignment: {scope}: task_id={} task_class={} lane={} product_lane={}",
                        report.assignment.task_id,
                        report.assignment.task_class,
                        report.assignment.lane,
                        report.routed_product_lane
                    )
                })?;
            }
        },
        RuntimeCommand::Epoch(args) => {
            // Supplying a local integer explicitly selects simulation, even
            // when a coordinator database or an unsigned cache is present.
            let (local_epoch, live_node) = match args.local_epoch {
                Some(epoch) => (epoch, false),
                None => (authenticated_runtime_control_epoch(project_root)?, true),
            };
            let peer_epoch = args.peer_epoch;
            let (verdict, epoch_delta) = match peer_epoch {
                Some(peer) if peer == local_epoch => ("matched", Some(0)),
                Some(peer) => ("mismatch", Some(local_epoch.abs_diff(peer))),
                None => ("local_only", None),
            };
            let epoch_guard_accepted = live_node.then(|| {
                let source = runtime::epoch_guard::StaticEpochSource::available(
                    control_plane::control_epoch::ControlEpoch::new(local_epoch),
                );
                let presented = control_plane::control_epoch::ControlEpoch::new(
                    peer_epoch.unwrap_or(local_epoch),
                );
                runtime::epoch_guard::EpochGuard::default()
                    .validate_operation_epoch(presented, &source, "trace-runtime-epoch")
                    .is_ok()
            });
            let report = RuntimeEpochReport {
                schema_version: "runtime-epoch-v1",
                command: "runtime.epoch",
                live_node,
                compares_live_control_epoch: live_node,
                local_epoch,
                peer_epoch,
                verdict,
                epoch_delta,
                // The unsigned page is a derived cache, not an authenticated
                // observation of either the committed epoch or quarantine.
                live_seqlock_sequence: None,
                live_quarantine_version: None,
                epoch_guard_accepted,
                // This command reads an epoch; it neither observes a running
                // checkpoint loop nor independently replays captured evidence.
                checkpoint_guard_ok: None,
                evidence_replay_verified: None,
            };
            emit_json_or_human(&report, args.json, || {
                let scope = if report.compares_live_control_epoch {
                    "authenticated durable ControlEpoch"
                } else {
                    "caller-supplied integers (not a live ControlEpoch)"
                };
                format!(
                    "runtime epoch: {scope}: local={} peer={} verdict={}",
                    report.local_epoch,
                    report
                        .peer_epoch
                        .map(|epoch| epoch.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                    report.verdict
                )
            })?;
        }
        RuntimeCommand::SupervisionAudit(args) => {
            if let Err(err) = handle_runtime_supervision_audit(&args) {
                return runtime_fail("runtime.supervision-audit", args.json, err);
            }
        }
        RuntimeCommand::RegionQuiescenceAudit(args) => {
            if let Err(err) = handle_runtime_region_quiescence_audit(&args) {
                return runtime_fail("runtime.region-quiescence-audit", args.json, err);
            }
        }
    }
    Ok(())
}

/// Both views use the same authenticated session. Never replay a fixture or
/// accept a caller's JSON report as local evidence when a session is selected.
#[cfg(feature = "engine")]
fn observed_worker_report(session: &str) -> Result<serde_json::Value> {
    use frankenengine_node::ops::native_session_inventory::export_local_native_session_forensics;

    let export = export_local_native_session_forensics(session)?;
    let verified = export.verification;
    anyhow::ensure!(
        frankenengine_node::security::constant_time::ct_eq(&verified.session_nonce, session),
        "authenticated session differs from the requested worker"
    );
    let gaps = verified.worker_audit_gaps();
    let worker = verified.worker_lifecycle;
    let drain_ms = worker.and_then(|worker| {
        let sent = worker.cancel_sent_ms?;
        let reaped = worker.reaped_ms?;
        (reaped != u32::MAX).then(|| reaped.saturating_sub(sent))
    });
    Ok(serde_json::json!({
        "schema_version": "franken-node/runtime-worker-audit-cli/v1",
        "source": "authenticated_native_session",
        "input_source": "authenticated_native_session",
        "evidence_class": "retained_supervisor_observations",
        "live_state_backed": true,
        "scope": "direct_native_worker_and_local_provider_calls",
        "ok": gaps.is_empty(),
        "incomplete_reasons": gaps,
        "session_nonce": verified.session_nonce,
        "admission_sha256": verified.admission_sha256,
        "product_root_key_id": verified.product_root_key_id,
        "inventory_projection": export.inventory_projection,
        "admitted_at": verified.admitted_at,
        "observed_at": verified.observed_at,
        "outcome_kind": verified.outcome_kind,
        "process_observation": verified.process_observation,
        "worker_lifecycle": worker,
        "cancel_to_reap_ms": drain_ms,
        "containment_empty_observed": verified.containment_empty_observed,
        "process_spawn_authority_granted": verified.process_spawn_authority_granted,
        "effect_observation": verified.effect_observation,
        "failed_effect_count": verified.failed_effect_count,
        "provider_journal": verified.durable_journal,
        "external_outcomes": "not_established",
        "restart_window": null,
        "restart_policy_verified": false,
        "historical_completeness": verified.historical_completeness,
        "quiescence_certified": verified.quiescence_certified,
    }))
}

#[cfg(not(feature = "engine"))]
fn observed_worker_report(_session: &str) -> Result<serde_json::Value> {
    anyhow::bail!("retained native worker observations require the engine feature")
}

fn audit_observed_worker(
    command: &str,
    session: &str,
    trace_id: &str,
    evidence: &crate::cli::AuditEvidenceArgs,
    json: bool,
) -> Result<()> {
    let mut report = match observed_worker_report(session) {
        Ok(report) => report,
        Err(error) => {
            crate::emit_audit_diagnostic(
                evidence,
                &serde_json::json!({
                    "command": command,
                    "ok": false,
                    "source": "none",
                    "input_source": "native_session",
                    "evidence_class": "refusal",
                    "live_state_backed": false,
                }),
            )?;
            return Err(error.context("cannot authenticate the requested native session"));
        }
    };
    report["command"] = command.into();
    report["trace_id"] = trace_id.into();
    crate::emit_audit_diagnostic(evidence, &report)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{command} session={session} direct worker only, ok={} outcome={} pid={} reap_ms={} cancel_to_reap_ms={}",
            report["ok"],
            report["outcome_kind"].as_str().unwrap_or("unknown"),
            report["worker_lifecycle"]["worker_pid"],
            report["worker_lifecycle"]["reaped_ms"],
            report["cancel_to_reap_ms"],
        );
        println!(
            "Provider calls admitted={} returned={} unresolved={} gaps={}",
            report["provider_journal"]["admitted_provider_calls"],
            report["provider_journal"]["returned_provider_calls"],
            report["provider_journal"]["indeterminate_provider_calls"],
            report["incomplete_reasons"],
        );
        println!("External outcomes, restart policy and whole-tree quiescence remain unverified.");
    }
    if report["ok"] != true {
        if json {
            fail_closed_after_json();
        }
        anyhow::bail!("native worker observation is incomplete");
    }
    Ok(())
}

pub(crate) fn handle_runtime_supervision_audit(args: &RuntimeSupervisionAuditArgs) -> Result<()> {
    use connector::capability_guard::{
        CapabilityGuard, CapabilityProfile, RiskLevel as CapRiskLevel,
    };
    use connector::policy_checkpoint::{PolicyCheckpointChain, ReleaseChannel};
    use connector::supervision::{
        ChildSpec, RestartType, SupervisionAction, SupervisionStrategy, Supervisor,
    };
    use connector::vef_policy_constraints::{
        ActionClass, LANGUAGE_VERSION, PolicyRule, RuleEffect, RuntimePolicy, compile_policy,
    };
    use runtime::cancellable_task::{
        CancellationRuntime, DrainConfig, DrainResult, ObligationClosureProof, ObligationTerminal,
    };
    use runtime::obligation_channel::{ObligationChannel, ObligationLedger, ObligationStatus};

    if let Some(session) = &args.session {
        return audit_observed_worker(
            "runtime.supervision-audit",
            session,
            &args.trace_id,
            &args.evidence,
            args.json,
        );
    }
    let source = crate::audit_input_source(&args.evidence, "runtime.supervision-audit", None)?;
    let strategy = match args.strategy.trim() {
        "one-for-one" | "one_for_one" => SupervisionStrategy::OneForOne,
        "one-for-all" | "one_for_all" => SupervisionStrategy::OneForAll,
        "rest-for-one" | "rest_for_one" => SupervisionStrategy::RestForOne,
        other => anyhow::bail!(
            "unsupported --strategy `{other}` (expected one-for-one, one-for-all, or rest-for-one)"
        ),
    };

    let mut supervisor =
        Supervisor::with_deterministic_clock(strategy, args.max_restarts, args.window_ms, 2, 1_000);
    supervisor
        .add_child(ChildSpec {
            name: "worker-primary".to_string(),
            restart_type: RestartType::Permanent,
            shutdown_timeout_ms: 2_000,
        })
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    supervisor
        .add_child(ChildSpec {
            name: "worker-replica".to_string(),
            restart_type: RestartType::Permanent,
            shutdown_timeout_ms: 2_000,
        })
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut supervision_actions = Vec::new();
    let mut budget_exhausted = false;
    for step_idx in 0..args.failures {
        let _ = supervisor.advance_clock_ms(100);
        let action = supervisor
            .handle_failure("worker-primary")
            .map_err(|err| anyhow::anyhow!("supervision step {step_idx} failed: {err}"))?;
        if matches!(
            action,
            SupervisionAction::Escalate { .. } | SupervisionAction::Shutdown { .. }
        ) {
            budget_exhausted = true;
        }
        supervision_actions.push(action);
    }
    let health_before_shutdown = supervisor.health_status();
    let shutdown_report = supervisor.shutdown();

    let mut cancel_rt = CancellationRuntime::new(DrainConfig::new(args.drain_timeout_ms, false));
    cancel_rt
        .register_task("sup-parent", 1_000, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    cancel_rt
        .register_task("sup-child", 1_010, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    cancel_rt
        .register_child("sup-parent", "sup-child")
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    cancel_rt
        .cancel_task(
            "sup-parent",
            "supervision_audit_shutdown",
            1_100,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut channel: ObligationChannel<String> =
        ObligationChannel::with_deadline("supervision-drain", args.drain_timeout_ms);
    let obligation_id = channel
        .send("flush-session-journal".to_string(), 1_050, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("obligation channel send failed: {err}"))?;
    let mut obligation_ledger = ObligationLedger::new();
    if let Some(created) = channel.get_obligation(&obligation_id).cloned() {
        obligation_ledger.record(created);
    }
    channel
        .fulfill(&obligation_id, 1_150, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("obligation fulfill failed: {err}"))?;
    obligation_ledger
        .update_status(
            &obligation_id,
            ObligationStatus::Fulfilled,
            1_150,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("obligation ledger update failed: {err}"))?;

    cancel_rt
        .start_drain("sup-parent", 1_120, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    cancel_rt
        .complete_drain("sup-parent", DrainResult::Completed, 1_180, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let finalize_record = cancel_rt
        .finalize_task(
            "sup-parent",
            "supervision_audit_shutdown",
            ObligationClosureProof::new(vec![ObligationTerminal {
                obligation_id: obligation_id.clone(),
                terminal_state: "fulfilled".to_string(),
            }]),
            1_200,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let rules: Vec<PolicyRule> = ActionClass::all()
        .iter()
        .enumerate()
        .map(|(idx, &action_class)| PolicyRule {
            rule_id: format!("rule-{}", idx + 1),
            action_class,
            effect: RuleEffect::Require,
            required_capabilities: vec!["cap:trust:read".to_string()],
            constraints: BTreeMap::from([("audit".to_string(), "mandatory".to_string())]),
        })
        .collect();
    let compiled_policy = compile_policy(
        &RuntimePolicy {
            schema_version: LANGUAGE_VERSION.to_string(),
            policy_id: args.policy_id.clone(),
            require_full_action_coverage: true,
            rules,
        },
        &args.trace_id,
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut checkpoint_chain = PolicyCheckpointChain::new();
    let genesis = checkpoint_chain
        .create_checkpoint(
            1,
            ReleaseChannel::Stable,
            &compiled_policy.policy_snapshot_hash,
            "operator:local",
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?
        .clone();
    let verified_chain_len = checkpoint_chain
        .verify_chain()
        .map_err(|(idx, err)| anyhow::anyhow!("checkpoint chain broken at {idx}: {err}"))?;

    let mut cap_profile =
        CapabilityProfile::new(args.subsystem.clone(), "1.0.0", CapRiskLevel::Medium);
    cap_profile.add_capability("cap:trust:read", "verify supervision policy state");
    cap_profile.add_capability("cap:fs:read", "inspect persisted runtime state");
    let mut cap_guard = CapabilityGuard::new();
    cap_guard
        .register_profile(cap_profile)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    cap_guard
        .check_capability(&args.subsystem, "cap:trust:read", "2026-11-17T00:00:00Z")
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let undeclared_spawn_denied = cap_guard
        .check_capability(&args.subsystem, "cap:process:spawn", "2026-11-17T00:00:01Z")
        .is_err();

    let spec_executor =
        frankenengine_node::runtime::speculation::proof_executor::ProofExecutor::new(
            frankenengine_node::runtime::speculation::proof_executor::GuardConfig::new(1_200)
                .with_interface("franken_engine::supervision_hotpath")
                .with_signer("operator:local"),
        );
    let valid_spec_receipt = frankenengine_node::runtime::speculation::proof_executor::make_receipt(
        "spec-rcpt-001",
        frankenengine_node::runtime::speculation::proof_executor::SpeculationTransform::CacheWarmup,
        "franken_engine::supervision_hotpath",
        "operator:local",
        5_000,
        &args.trace_id,
    );
    let active_spec = spec_executor.execute_with_fallback(
        frankenengine_node::runtime::speculation::proof_executor::SpeculationTransform::CacheWarmup,
        "franken_engine::supervision_hotpath",
        Some(&valid_spec_receipt),
        true,
        compiled_policy.policy_snapshot_hash.as_bytes(),
    );
    let degraded_spec = spec_executor.execute_with_fallback(
        frankenengine_node::runtime::speculation::proof_executor::SpeculationTransform::CacheWarmup,
        "franken_engine::unapproved_hotpath",
        Some(&valid_spec_receipt),
        true,
        compiled_policy.policy_snapshot_hash.as_bytes(),
    );
    let speculation_activated = matches!(
        active_spec.decision,
        frankenengine_node::runtime::speculation::proof_executor::ActivationDecision::Activated { .. }
    );
    let speculation_negative_control_degraded = matches!(
        degraded_spec.decision,
        frankenengine_node::runtime::speculation::proof_executor::ActivationDecision::Degraded { .. }
    );

    let mut opt_gov =
        frankenengine_node::runtime::optimization_governor::OptimizationGovernor::with_defaults();
    let gov_submit = opt_gov.submit(
        frankenengine_node::runtime::optimization_governor::OptimizationProposal {
            proposal_id: format!("gov-{}", args.trace_id),
            knob: frankenengine_node::runtime::optimization_governor::RuntimeKnob::ConcurrencyLimit,
            old_value: 64,
            new_value: 96,
            predicted: frankenengine_node::runtime::optimization_governor::PredictedMetrics {
                latency_ms: 200,
                throughput_rps: 500,
                error_rate_pct: 0.1,
                memory_mb: 2048,
            },
            rationale: "supervision concurrency probe".to_string(),
            trace_id: args.trace_id.clone(),
        },
    );
    let gov_approved = matches!(
        gov_submit,
        frankenengine_node::runtime::optimization_governor::GovernorDecision::Approved
    );
    let drift_metrics = frankenengine_node::runtime::optimization_governor::PredictedMetrics {
        latency_ms: 460,
        throughput_rps: 200,
        error_rate_pct: 0.2,
        memory_mb: 2048,
    };
    let mut ville_reverted = Vec::new();
    for _ in 0..8 {
        let reverted = opt_gov.live_check_with_ville_martingale(&drift_metrics);
        if !reverted.is_empty() {
            ville_reverted = reverted;
            break;
        }
    }
    let ville_auto_reverted = gov_approved
        && !ville_reverted.is_empty()
        && opt_gov.ville_monitor().crossed_ville_boundary();

    let hash_provider = frankenengine_node::security::blake3_adapter::Sha2HmacProvider;
    let keyed_digest = frankenengine_node::security::blake3_adapter::HashProvider::keyed_hash(
        &hash_provider,
        b"supervision-audit-domain-key",
        compiled_policy.policy_snapshot_hash.as_bytes(),
    );
    let keyed_digest_hex = hex::encode(keyed_digest);

    let mut bocpd = connector::bocpd::BocpdDetector::new(
        "supervision_restart_latency",
        connector::bocpd::BocpdConfig {
            hazard_lambda: 30.0,
            changepoint_threshold: 0.5,
            min_run_length: 5,
            max_run_length: 64,
            max_regime_history: 32,
            correlation_window_secs: 60,
        },
        connector::bocpd::HazardFunction::Constant { lambda: 30.0 },
        connector::bocpd::ObservationModel::Gaussian(connector::bocpd::GaussianModel::default()),
    )
    .map_err(|err| anyhow::anyhow!("BOCPD detector init failed: {err}"))?;
    let mut bocpd_shifts = 0usize;
    for step in 0..16_u64 {
        let obs = if step < 8 { 10.0 } else { 85.0 };
        if bocpd.observe(obs, 1_700_000_000 + step).is_some() {
            bocpd_shifts = bocpd_shifts.saturating_add(1);
        }
    }
    let bocpd_posterior_sum = bocpd.posterior_sum();
    let bocpd_posterior_valid =
        bocpd_posterior_sum.is_finite() && (bocpd_posterior_sum - 1.0).abs() < 1e-4;

    let cwd_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let tokio_drift_result =
        frankenengine_node::ops::tokio_drift_checker::check_tokio_drift(&cwd_root);
    let api_boundary_result =
        frankenengine_node::ops::tokio_drift_checker::check_api_transport_boundary_trigger(
            &cwd_root,
        );
    let tokio_drift_clean = tokio_drift_result.is_clean();

    let mut vef_dm = frankenengine_node::security::vef_degraded_mode::VefDegradedModeEngine::new(
        frankenengine_node::security::vef_degraded_mode::VefDegradedModeConfig::default(),
    );
    vef_dm.observe_metrics(
        &frankenengine_node::security::vef_degraded_mode::ProofLagMetrics::healthy(),
        1_700_000_000,
        &args.trace_id,
    );
    let vef_normal_permits_high_risk = vef_dm
        .evaluate_action(
            frankenengine_node::security::vef_degraded_mode::ActionRisk::HighRisk,
            "supervision.promote",
        )
        .permitted;
    vef_dm.observe_metrics(
        &frankenengine_node::security::vef_degraded_mode::ProofLagMetrics {
            proof_lag_secs: 1_000,
            backlog_depth: 600,
            error_rate: 0.35,
            heartbeat_age_secs: 5,
        },
        1_700_000_010,
        &args.trace_id,
    );
    let vef_quarantine_blocks_high_risk = !vef_dm
        .evaluate_action(
            frankenengine_node::security::vef_degraded_mode::ActionRisk::HighRisk,
            "supervision.promote",
        )
        .permitted;

    let ok = !budget_exhausted
        && finalize_record.obligation_closure_proof.all_closed
        && obligation_ledger.query_outstanding().is_empty()
        && verified_chain_len == 1
        && undeclared_spawn_denied
        && speculation_activated
        && speculation_negative_control_degraded
        && ville_auto_reverted
        && bocpd_posterior_valid
        && tokio_drift_clean
        && vef_normal_permits_high_risk
        && vef_quarantine_blocks_high_risk;

    let payload = serde_json::json!({
        "schema_version": "franken-node/runtime-supervision-audit-cli/v1",
        "command": "runtime.supervision-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "supervision": {
            "strategy": strategy.to_string(),
            "actions": supervision_actions,
            "budget_exhausted": budget_exhausted,
            "health_before_shutdown": health_before_shutdown,
            "shutdown_report": shutdown_report,
        },
        "cancellation": {
            "finalize_record": finalize_record,
        },
        "obligation_channel": {
            "obligation_id": obligation_id,
            "outstanding_count": obligation_ledger.query_outstanding().len(),
            "total_recorded": obligation_ledger.total(),
            "channel_audit_entries": channel.audit_log().len(),
        },
        "vef_policy_constraints": {
            "policy_id": compiled_policy.policy_id,
            "policy_snapshot_hash": compiled_policy.policy_snapshot_hash,
            "predicate_count": compiled_policy.predicates.len(),
        },
        "policy_checkpoint": {
            "verified_chain_len": verified_chain_len,
            "head_hash": genesis.checkpoint_hash,
            "frontier_channels": checkpoint_chain.policy_frontier().len(),
        },
        "capability_guard": {
            "subsystem": args.subsystem,
            "undeclared_spawn_denied": undeclared_spawn_denied,
            "audit_entries": cap_guard.audit_trail.len(),
        },
        "speculation_guard": {
            "activated_on_valid_proof": speculation_activated,
            "degraded_on_unapproved_interface": speculation_negative_control_degraded,
            "baseline_digest": degraded_spec.output_digest,
        },
        "optimization_governor_ville": {
            "shadow_approved": gov_approved,
            "ville_auto_reverted": ville_auto_reverted,
            "e_value_ppm": opt_gov.ville_monitor().e_value_ppm,
            "threshold_ppm": opt_gov.ville_monitor().threshold_ppm(),
            "reverted_proposals": ville_reverted,
        },
        "hash_provider": {
            "provider": frankenengine_node::security::blake3_adapter::HashProvider::name(&hash_provider),
            "policy_keyed_digest_hex": keyed_digest_hex,
        },
        "bocpd": {
            "stream": bocpd.stream_name(),
            "observations": bocpd.observation_count(),
            "shifts_detected": bocpd_shifts,
            "map_run_length": bocpd.map_run_length(),
            "posterior_valid": bocpd_posterior_valid,
        },
        "tokio_drift": {
            "files_scanned": tokio_drift_result.files_scanned,
            "violations": tokio_drift_result.violations.len(),
            "clean": tokio_drift_clean,
            "api_transport_boundary_clean": api_boundary_result.is_clean(),
        },
        "vef_degraded_mode": {
            "normal_permits_high_risk": vef_normal_permits_high_risk,
            "quarantine_blocks_high_risk": vef_quarantine_blocks_high_risk,
            "escalated_mode": vef_dm.mode().label(),
            "audit_entries": vef_dm.audit_log().len(),
        },
    });
    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "runtime supervision-audit self-test: ok={} restarts={} predicates={} checkpoint_len={} undeclared_denied={}",
            ok,
            health_before_shutdown.restart_count,
            compiled_policy.predicates.len(),
            verified_chain_len,
            undeclared_spawn_denied
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "runtime supervision-audit failed closed (budget_exhausted={budget_exhausted})"
        );
    }
    Ok(())
}

pub(crate) fn handle_runtime_region_quiescence_audit(
    args: &RuntimeRegionQuiescenceAuditArgs,
) -> Result<()> {
    use connector::admission_budget::{AdmissionBudget, AdmissionBudgetTracker, AdmissionRequest};
    use connector::cancel_injection_gate::CancelInjectionGate;
    use connector::control_evidence_replay::ControlReplayGate;
    use connector::diagnostic_registry::{VoiConfig, VoiScheduler, default_diagnostics};
    use connector::perf_budget_guard::{BudgetPolicy, HotPath, MeasurementResult, OverheadGate};
    use connector::saga::{SagaExecutor, SagaState, SagaStepDef, StepOutcome};
    use control_plane::evidence_replay_gate::EvidenceReplayGate;
    use frankenengine_node::observability::durability_violation::{
        CausalEvent, CausalEventType, DurabilityViolationDetector, FailedArtifact, ProofContext,
        ViolationContext,
    };
    use runtime::region_tree::{RegionId, RegionState, RegionTree, TaskId};

    if let Some(session) = &args.session {
        return audit_observed_worker(
            "runtime.region-quiescence-audit",
            session,
            &args.trace_id,
            &args.evidence,
            args.json,
        );
    }
    let source =
        crate::audit_input_source(&args.evidence, "runtime.region-quiescence-audit", None)?;
    anyhow::ensure!(args.drain_budget_ms > 0, "--drain-budget-ms must be > 0");

    let mut tree = RegionTree::new(args.drain_budget_ms);
    let root = RegionId::new("root");
    let lifecycle = RegionId::new("lifecycle");
    let rollout = RegionId::new("rollout");
    let fencing = RegionId::new("fencing");
    tree.open_region(&root, 100)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    tree.open_child_region(&lifecycle, &root, 110)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    tree.open_child_region(&rollout, &lifecycle, 120)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    tree.open_child_region(&fencing, &lifecycle, 130)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let rollout_task = TaskId::new("task-rollout-drain");
    tree.register_task(&rollout, rollout_task.clone(), 140)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    if args.elapsed_drain_ms <= args.drain_budget_ms {
        tree.deregister_task(&rollout, &rollout_task, 140 + args.elapsed_drain_ms)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
    }
    let close_events = tree
        .close(&root, 150 + args.elapsed_drain_ms)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let root_closed = tree.region_state(&root) == Some(RegionState::Closed);
    let forced_terminations = close_events
        .iter()
        .filter(|ev| ev.event_code == runtime::region_tree::event_codes::REG_005)
        .count();

    let mut cancel_gate = CancelInjectionGate::new();
    cancel_gate.register_default_control_workflows(&args.trace_id);
    let cancel_report = cancel_gate.run_full_gate(&args.trace_id);
    let cancel_gate_passed = cancel_report.total_failed == 0 && cancel_report.verdict == "PASS";

    let mut saga_exec = SagaExecutor::new();
    let saga_id = saga_exec
        .create_saga(
            vec![
                SagaStepDef {
                    name: "fence_acquire".to_string(),
                    computation_name: None,
                    is_remote: false,
                    idempotency_key: Some("idem-fence-1".to_string()),
                },
                SagaStepDef {
                    name: "rollout_commit".to_string(),
                    computation_name: None,
                    is_remote: false,
                    idempotency_key: Some("idem-commit-1".to_string()),
                },
            ],
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    saga_exec
        .execute_step(
            &saga_id,
            StepOutcome::Success {
                result_data: b"fenced".to_vec(),
            },
            5,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    saga_exec
        .execute_step(
            &saga_id,
            StepOutcome::Success {
                result_data: b"committed".to_vec(),
            },
            7,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    saga_exec
        .commit(&saga_id, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let saga_committed = saga_exec
        .get_saga(&saga_id)
        .is_some_and(|inst| inst.state == SagaState::Committed);

    let voi_cfg = VoiConfig {
        budget_units: args.voi_budget_units,
        ..VoiConfig::default()
    };
    let mut voi_scheduler = VoiScheduler::new(voi_cfg).map_err(|err| anyhow::anyhow!("{err}"))?;
    for diag in default_diagnostics() {
        voi_scheduler
            .register_diagnostic(diag)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
    }
    let voi_cycle = voi_scheduler
        .schedule(1_000)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut budget_tracker = AdmissionBudgetTracker::new(AdmissionBudget::default_budget())
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let (admission_verdict, _) = budget_tracker.admit(
        &AdmissionRequest {
            peer_id: "peer:control-01".to_string(),
            bytes_requested: 4_096,
            symbols_requested: 16,
            decode_cpu_estimate_ms: 5,
        },
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    );

    let default_perf_policy = BudgetPolicy::default_policy();
    let lifecycle_budget = default_perf_policy
        .budget_for(HotPath::LifecycleTransition)
        .ok_or_else(|| anyhow::anyhow!("missing default LifecycleTransition perf budget"))?
        .clone();
    let mut perf_gate = OverheadGate::new(default_perf_policy);
    let perf_decision = perf_gate.evaluate(MeasurementResult::from_measurements(
        HotPath::LifecycleTransition,
        10.0,
        12.0,
        15.0,
        10.5,
        12.5,
        15.5,
        2.0,
        &lifecycle_budget,
        None,
    ));

    let control_replay_gate = ControlReplayGate::new();
    let mut cp_evidence_gate = EvidenceReplayGate::new();
    let cp_gate_res = cp_evidence_gate.evaluate_gate("2026-11-17T00:00:00Z");

    let mut violation_detector = DurabilityViolationDetector::with_defaults();
    if args.inject_durability_violation {
        let mut ctx = ViolationContext {
            events: Vec::new(),
            artifacts: Vec::new(),
            proofs: ProofContext::new(),
            hardening_level: "critical".to_string(),
            epoch_id: 1,
            timestamp_ms: 2_000,
        };
        ctx.add_causal_event(CausalEvent {
            event_type: CausalEventType::IntegrityCheckFailed,
            timestamp_ms: 1_990,
            description: "injected durability violation probe".to_string(),
            evidence_ref: Some(args.trace_id.clone()),
        });
        ctx.add_failed_artifact(FailedArtifact {
            artifact_path: "state/injected.wal".to_string(),
            expected_hash: "aa".repeat(32),
            actual_hash: "bb".repeat(32),
            failure_reason: "digest mismatch".to_string(),
        });
        let _ = violation_detector.generate_bundle(&ctx);
    }
    let durability_halted = violation_detector.is_halted();
    let halt_blocks_durable_op = violation_detector.check_durable_op("rollout").is_err();

    let ok = root_closed
        && forced_terminations == 0
        && cancel_gate_passed
        && saga_committed
        && admission_verdict.admitted
        && perf_decision.is_pass()
        && !durability_halted;

    let payload = serde_json::json!({
        "schema_version": "franken-node/runtime-region-quiescence-audit-cli/v1",
        "command": "runtime.region-quiescence-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "region_tree": {
            "region_count": tree.region_count(),
            "root_closed": root_closed,
            "forced_terminations": forced_terminations,
            "event_count": tree.event_log().len(),
        },
        "cancel_injection_gate": {
            "gate_passed": cancel_gate_passed,
            "workflows_tested": cancel_gate.control_workflow_count(),
            "total_points": cancel_report.total_injection_points,
            "points_failed": cancel_report.total_failed,
        },
        "saga": {
            "saga_id": saga_id,
            "committed": saga_committed,
            "content_hash": saga_exec.content_hash(),
        },
        "voi_diagnostics": {
            "registered": voi_scheduler.diagnostic_count(),
            "selected": voi_cycle.selected.len(),
            "deferred": voi_cycle.deferred.len(),
        },
        "admission_budget": {
            "admitted": admission_verdict.admitted,
        },
        "perf_budget_guard": {
            "lifecycle_transition_pass": perf_decision.is_pass(),
        },
        "evidence_replay": {
            "control_replay_events": control_replay_gate.events().len(),
            "cp_evidence_replays": cp_gate_res.replay_results.len(),
        },
        "durability_violation": {
            "halted": durability_halted,
            "halt_blocks_durable_op": halt_blocks_durable_op,
            "bundle_count": violation_detector.bundle_count(),
        },
    });

    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "runtime region-quiescence-audit self-test: ok={} root_closed={} forced_terminations={} cancel_points={} durability_halted={}",
            ok,
            root_closed,
            forced_terminations,
            cancel_report.total_injection_points,
            durability_halted
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "runtime region-quiescence-audit failed closed (forced_terminations={forced_terminations}, durability_halted={durability_halted})"
        );
    }
    Ok(())
}

pub(crate) fn dispatch_runtime_command(sub: RuntimeCommand) -> Result<()> {
    let json = match &sub {
        RuntimeCommand::Lane(RuntimeLaneCommand::Status(args)) => args.json,
        RuntimeCommand::Lane(RuntimeLaneCommand::Assign(args)) => args.json,
        RuntimeCommand::Epoch(args) => args.json,
        RuntimeCommand::SupervisionAudit(args) => args.json,
        RuntimeCommand::RegionQuiescenceAudit(args) => args.json,
    };
    let command_name = match &sub {
        RuntimeCommand::Lane(RuntimeLaneCommand::Status(_)) => "runtime.lane.status",
        RuntimeCommand::Lane(RuntimeLaneCommand::Assign(_)) => "runtime.lane.assign",
        RuntimeCommand::Epoch(_) => "runtime.epoch",
        RuntimeCommand::SupervisionAudit(_) => "runtime.supervision-audit",
        RuntimeCommand::RegionQuiescenceAudit(_) => "runtime.region-quiescence-audit",
    };
    if let Err(err) = handle_runtime_command(sub) {
        return runtime_fail(command_name, json, err);
    }
    Ok(())
}
