//! CLI handlers for `franken-node fleet` agent, coordinator server, and policy management
//! (`policy publish`, `policy rollout`, `policy status`, `agent`, `serve`).

use anyhow::{Context, Result};
use chrono::Utc;
#[cfg(feature = "control-plane")]
use frankenengine_node::api::fleet_quarantine::{
    RevocationScope as PersistedRevocationScope, RevocationSeverity as PersistedRevocationSeverity,
};
use frankenengine_node::control_plane::fleet_transport::{
    FleetAction as PersistedFleetAction, FleetActionRecord as PersistedFleetActionRecord,
    FleetTransport as PersistedFleetTransport, FleetTransportError,
    sign_fleet_convergence_receipt_payload,
};
#[cfg(feature = "engine")]
use frankenengine_node::ops;
use frankenengine_node::supply_chain::trust_card::{
    QuarantineSource, TrustCardListFilter, TrustCardRegistry,
};
#[cfg(feature = "control-plane")]
use frankenengine_node::supply_chain::trust_card::{
    ReputationTrend, RevocationStatus, RiskAssessment, RiskLevel, TrustCardMutation,
};
use frankenengine_node::{config, control_plane, supply_chain};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(feature = "fleet-control-plane-server")]
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cli::{self, FleetAgentArgs};
#[cfg(feature = "control-plane")]
use crate::rfc3339_timestamp_from_secs;
use crate::{
    FLEET_CLI_AGENT_SCHEMA_VERSION, FleetTransportKind, TrustCardCliRegistryState,
    fail_closed_after_json, fleet_action_applies_to_zone, load_fleet_signing_material,
    node_matches_filter, normalize_sha256_prefix, open_fleet_transport,
    open_fleet_transport_with_deadline, persist_trust_card_cli_registry,
    persisted_fleet_action_zone, trust_registry_config_for_project, trust_scan_registry_state,
};
#[cfg(feature = "fleet-control-plane-server")]
use crate::{
    create_private_random_key_file, load_ed25519_signing_material_from_path,
    read_fleet_control_plane_token, resolve_fleet_state_dir,
};

// ── Fleet Agent Mode ─────────────────────────────────────────────────────────

pub(crate) fn run_fleet_policy_publish(args: &cli::FleetPolicyPublishArgs) -> Result<()> {
    use control_plane::fleet_transport::{
        FleetPolicyArtifact, FleetPolicyMaintenanceGuard, FleetRuntimePolicy,
        GuardedFleetPolicyPublication, MAX_GUARDED_POLICY_STALE_AFTER, fleet_action_log_checkpoint,
    };
    control_plane::fleet_transport::validate_zone_id(&args.zone)?;
    let revision = args
        .revision
        .ok_or_else(|| anyhow::anyhow!("`fleet policy publish` requires --revision"))?;
    let path = args
        .file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`fleet policy publish` requires --file"))?;
    let selected = std::fs::canonicalize(path)
        .with_context(|| format!("failed selecting fleet policy input {}", path.display()))?;
    let parent = selected
        .parent()
        .ok_or_else(|| anyhow::anyhow!("fleet policy input has no parent"))?;
    let name = selected
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("fleet policy input has no file name"))?;
    let raw = supply_chain::module_resolution_graph::read_project_metadata(
        parent,
        Path::new(name),
        16 * 1024,
    )?;
    let policy: FleetRuntimePolicy = serde_json::from_str(&raw)
        .with_context(|| format!("invalid executable fleet policy {}", path.display()))?;
    let artifact = FleetPolicyArtifact::new(revision, policy)?;
    let (timeout_seconds, _, mut transport) = open_fleet_transport(Path::new("."))?;
    let kind = transport.kind();
    // Retain the initial participants and the complete ordered action log.
    // Only the durable publication transaction may decide that this snapshot
    // is still eligible; a separate readiness read cannot authorize a write.
    let initial = if args.hold.is_some() {
        Some(transport.read_shared_state()?)
    } else {
        None
    };
    let actions = match &initial {
        Some(state) => state.actions.clone(),
        None => transport.list_actions()?,
    };
    let retained = actions.iter().find(|record| {
        matches!(&record.action,
            PersistedFleetAction::PolicyUpdate { zone_id, artifact: Some(existing), .. }
                if zone_id == &args.zone && existing == &artifact
        )
    });
    let already_published = retained.is_some();
    let action = if let Some(retained) = retained {
        retained.clone()
    } else {
        let fields = serde_json::to_value(&artifact.policy)?
            .as_object()
            .map(|value| {
                value
                    .iter()
                    .filter(|(_, value)| value.as_bool() != Some(false))
                    .map(|(name, _)| name.clone())
                    .collect()
            })
            .unwrap_or_default();
        PersistedFleetActionRecord {
            action_id: format!("fleet-policy-{}", uuid::Uuid::now_v7()),
            emitted_at: Utc::now(),
            action: PersistedFleetAction::PolicyUpdate {
                zone_id: args.zone.clone(),
                policy_version: format!("revision-{revision}"),
                changed_fields: fields,
                artifact: Some(artifact),
            },
        }
    };
    let guarded_publication = if let (Some(hold), Some(initial)) = (&args.hold, initial) {
        let request = GuardedFleetPolicyPublication {
            action: action.clone(),
            guard: FleetPolicyMaintenanceGuard {
                certified_epoch: None,
                hold_action_id: hold.clone(),
                expected_action_log: fleet_action_log_checkpoint(&initial.actions)?,
                required_nodes: initial
                    .nodes
                    .iter()
                    .filter(|node| node_matches_filter(node, &args.zone))
                    .map(|node| (node.zone_id.clone(), node.node_id.clone()))
                    .collect(),
                stale_after: Duration::from_secs(timeout_seconds)
                    .min(MAX_GUARDED_POLICY_STALE_AFTER),
            },
        };
        Some(
            transport
                .publish_policy_with_maintenance_guard(&request)
                .with_context(|| {
                    format!(
                        "guarded policy publication for hold `{hold}` was not acknowledged; retry the same policy, revision, zone and hold to recover a committed receipt"
                    )
                })?,
        )
    } else {
        // Revision/conflict validation also runs inside ordinary publication.
        transport.publish_action(&action)?;
        None
    };
    let already_published = guarded_publication
        .as_ref()
        .map_or(already_published, |receipt| receipt.already_published);
    let mut report = serde_json::json!({
        "schema_version": if guarded_publication.is_some() {
            "franken-node/fleet-policy-publish-cli/v2"
        } else {
            "franken-node/fleet-policy-publish-cli/v1"
        },
        "transport": kind.label(),
        "live_control_plane": kind.live(),
        "published": true,
        "already_published": already_published,
        "activated": false,
        "enforcement_scope": "new_run_admission",
        "action": action,
    });
    if let Some(receipt) = guarded_publication {
        // A retry carries the original publication evidence, not a new claim
        // about present readiness or about policy application on each node.
        report["guarded_publication"] = serde_json::to_value(receipt)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "fleet policy published: zone={} revision={} action_id={} transport={}; agents must durably activate it before convergence",
            args.zone,
            revision,
            action.action_id,
            kind.label()
        );
        if let Some(hold) = &args.hold {
            println!(
                "  publication committed under maintenance owner {hold}; observe policy application with `fleet hold --wait` before explicitly resuming"
            );
        }
    }
    Ok(())
}

pub(crate) fn run_fleet_policy_rollout(args: &cli::FleetPolicyRolloutArgs) -> Result<()> {
    use control_plane::fleet_policy_rollout::FleetPolicyRollout;
    use control_plane::fleet_transport::{FleetPolicyArtifact, FleetRuntimePolicy};

    let revision = args
        .revision
        .ok_or_else(|| anyhow::anyhow!("`fleet policy rollout` requires --revision"))?;
    let path = args
        .file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`fleet policy rollout` requires --file"))?;
    let selected = std::fs::canonicalize(path)
        .with_context(|| format!("failed selecting fleet policy input {}", path.display()))?;
    let parent = selected
        .parent()
        .ok_or_else(|| anyhow::anyhow!("fleet policy input has no parent"))?;
    let name = selected
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("fleet policy input has no file name"))?;
    let raw = supply_chain::module_resolution_graph::read_project_metadata(
        parent,
        Path::new(name),
        16 * 1024,
    )?;
    let policy: FleetRuntimePolicy = serde_json::from_str(&raw)
        .with_context(|| format!("invalid executable fleet policy {}", path.display()))?;
    let artifact = FleetPolicyArtifact::new(revision, policy)?;
    // Resolve signing credentials before publishing any action. The operation
    // budget is created before connecting and shared by all subsequent calls.
    let signing_material = load_fleet_signing_material()?;
    let shutdown_requested = install_fleet_agent_shutdown_flag()?;
    #[cfg(any(
        feature = "asupersync-transport",
        feature = "fleet-control-plane-server"
    ))]
    let control_runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .map_err(|error| {
            anyhow::anyhow!("failed building fleet rollout control runtime: {error}")
        })?;
    let rollout = FleetPolicyRollout::new(
        &args.id,
        &args.zone,
        artifact,
        Duration::from_secs(args.timeout_seconds),
        Duration::from_millis(args.poll_interval_ms),
    )?
    .require_certified_quiescence(args.require_certified_quiescence)?
    .with_cancellation_flag(shutdown_requested);
    #[cfg(any(
        feature = "asupersync-transport",
        feature = "fleet-control-plane-server"
    ))]
    let rollout =
        rollout.with_cx(control_runtime.request_cx_with_budget(asupersync::Budget::INFINITE));
    let (_, state_dir, mut transport) =
        open_fleet_transport_with_deadline(Path::new("."), Some(rollout.deadline()))?;
    let kind = transport.kind();
    let outcome = rollout.run(&mut transport);
    let payload = serde_json::json!({
        "rollout": &outcome,
        "transport": kind.label(),
        "live_control_plane": kind.live(),
        "control_plane_url": transport.control_plane_url(),
        "state_dir": (kind == FleetTransportKind::File).then_some(state_dir),
        "enforcement_scope": "new_run_admission",
    });
    let signature = sign_fleet_convergence_receipt_payload(
        &payload,
        &signing_material.signing_key,
        signing_material.source,
        "fleet-control-plane",
    )
    .with_context(|| {
        format!(
            "rollout {} reached {:?} but its receipt could not be signed; retry the same rollout ID and policy",
            args.id, outcome.phase,
        )
    })?;
    let report = serde_json::json!({
        "schema_version": "franken-node/fleet-policy-rollout-cli/v1",
        "command": "fleet.policy.rollout",
        "ok": outcome.completed,
        "receipt": { "payload": payload, "signature": signature },
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !outcome.completed {
            fail_closed_after_json();
        }
    } else {
        println!(
            "fleet policy rollout: id={} zone={} revision={} phase={:?} completed={} cancelled={} transport={}",
            args.id,
            args.zone,
            revision,
            outcome.phase,
            outcome.completed,
            outcome.cancelled,
            kind.label(),
        );
        println!(
            "  hold={} policy={} resume={} resume_commit_confirmed={} certified_boundaries_complete={} fleet_quiescence_certified=false",
            outcome.hold_action_id,
            outcome.policy_action_id,
            outcome.resume_action_id,
            outcome.guarded_resume.is_some(),
            outcome.certified_boundaries_complete,
        );
        if let Some(pending) = outcome.pending_mutation {
            println!(
                "  unconfirmed_mutation={pending:?}; retry the same rollout ID to recover the committed outcome before starting another operation"
            );
        }
        if let Some(evidence) = &outcome.evidence {
            println!(
                "  observed_nodes={} checkpoint_complete={} admission_resumed={}",
                evidence.nodes.len(),
                evidence.complete,
                evidence.admission_resumed,
            );
        }
        if !outcome.completed {
            anyhow::bail!(
                "rollout is incomplete: {}; retry the same --id, --zone, --revision and --file to recover its durable stage and any committed response",
                outcome
                    .error
                    .as_deref()
                    .unwrap_or("acknowledgement deadline elapsed"),
            );
        }
    }
    Ok(())
}

pub(crate) fn run_fleet_policy_status(args: &cli::FleetPolicyStatusArgs) -> Result<()> {
    let active = control_plane::fleet_transport::load_active_fleet_policy(Path::new("."))?;
    let report = serde_json::json!({
        "schema_version": "franken-node/fleet-policy-status-cli/v1",
        "activated": active.is_some(),
        "enforcement_scope": "new_run_admission",
        "policy": active,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if let Some(active) = active {
        println!(
            "fleet policy active for project zone={} (new run admission)",
            active.zone_id
        );
        for (zone, artifact) in active.policies {
            println!(
                "  scope={} revision={} sha256={}",
                zone, artifact.revision, artifact.content_sha256
            );
        }
    } else {
        println!("no fleet runtime policy is activated for this project");
    }
    Ok(())
}

/// Result of a single fleet agent poll cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetAgentPollResult {
    pub schema_version: String,
    pub transport: String,
    pub live_control_plane: bool,
    pub cycle: u64,
    pub node_id: String,
    pub zone_id: String,
    pub configured_poll_interval_secs: u64,
    pub actions_processed: u64,
    pub last_action_id: Option<String>,
    pub node_health: String,
    pub quarantine_version: u64,
    pub poll_timestamp: String,
    /// Local admitted-session drain, separate from policy application and
    /// distributed epoch/quiescence certification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_session_drain: Option<control_plane::fleet_transport::NativeSessionDrainCheckpoint>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedFleetAgentArgs {
    pub(crate) node_id: String,
    pub(crate) zone_id: String,
    pub(crate) poll_interval_secs: u64,
    pub(crate) reconnect_timeout_secs: u64,
    pub(crate) max_cycles: Option<u64>,
    pub(crate) json: bool,
}

pub(crate) fn resolve_fleet_agent_args(args: &FleetAgentArgs) -> Result<ResolvedFleetAgentArgs> {
    use control_plane::fleet_transport::{validate_node_id, validate_zone_id};

    // bd-ph79w: same scoped `[fleet]`-only resolution as open_fleet_transport;
    // node/zone validity is enforced locally below.
    let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let node_id = args
        .node_id
        .clone()
        .or_else(|| resolved.config.fleet.node_id.clone())
        .ok_or_else(|| anyhow::anyhow!("fleet agent requires --node-id or fleet.node_id"))?;
    validate_node_id(&node_id).map_err(|err| anyhow::anyhow!("invalid node_id: {err}"))?;
    if args.zone.trim().is_empty() {
        anyhow::bail!("`fleet agent` requires --zone");
    }
    validate_zone_id(&args.zone).map_err(|err| anyhow::anyhow!("invalid zone: {err}"))?;

    let poll_interval_secs = args
        .poll_interval_secs
        .or(resolved.config.fleet.poll_interval_seconds)
        .unwrap_or(30);
    if poll_interval_secs == 0 {
        anyhow::bail!("fleet agent poll interval must be greater than zero");
    }

    let max_cycles = if args.once {
        Some(1)
    } else {
        args.max_cycles.filter(|value| *value > 0)
    };

    Ok(ResolvedFleetAgentArgs {
        node_id,
        zone_id: args.zone.clone(),
        poll_interval_secs,
        reconnect_timeout_secs: resolved.config.fleet.convergence_timeout_seconds,
        max_cycles,
        json: args.json,
    })
}

#[cfg(feature = "external-commands")]
pub(crate) fn install_fleet_agent_shutdown_flag()
-> Result<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&shutdown_requested);
    ctrlc::set_handler(move || {
        handler_flag.store(true, Ordering::SeqCst);
    })
    .map_err(|err| anyhow::anyhow!("failed installing fleet control signal handler: {err}"))?;
    Ok(shutdown_requested)
}

#[cfg(not(feature = "external-commands"))]
pub(crate) fn install_fleet_agent_shutdown_flag()
-> Result<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    use std::sync::{Arc, atomic::AtomicBool};

    Ok(Arc::new(AtomicBool::new(false)))
}

pub(crate) fn persist_fleet_degraded_fallback_receipt(
    node_id: &str,
    zone_id: &str,
    mode: &str,
) -> Option<String> {
    use frankenengine_node::storage::durable_adapter::{
        AdapterWriteBackend, CallerContext, DurableFrankensqliteAdapter, PersistenceClass,
    };
    let mut adapter = DurableFrankensqliteAdapter::open_default().ok()?;
    let caller = CallerContext::system("fleet_agent::fallback", "trace-fleet-fallback");
    let receipt_key = format!(
        "fleet_degraded_fallback:{}:{}:{}",
        zone_id,
        node_id,
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    let payload = serde_json::json!({
        "schema_version": "franken-node/fleet-degraded-fallback-receipt/v1",
        "node_id": node_id,
        "zone_id": zone_id,
        "mode": mode,
        "recorded_at": Utc::now().to_rfc3339(),
    });
    let bytes = serde_json::to_vec(&payload).ok()?;
    adapter
        .write(&caller, PersistenceClass::AuditLog, &receipt_key, &bytes)
        .ok()?;
    Some(receipt_key)
}

pub(crate) fn sleep_until_next_fleet_poll(
    poll_interval: std::time::Duration,
    shutdown_requested: &std::sync::atomic::AtomicBool,
    #[cfg(feature = "asupersync-transport")] asupersync_cx: Option<&asupersync::Cx>,
) -> bool {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    let started = Instant::now();
    while started.elapsed() < poll_interval {
        if shutdown_requested.load(Ordering::SeqCst) {
            return true;
        }
        #[cfg(feature = "asupersync-transport")]
        if let Some(cx) = asupersync_cx
            && cx.checkpoint().is_err()
        {
            return true;
        }
        let remaining = poll_interval.saturating_sub(started.elapsed());
        std::thread::sleep(remaining.min(config::timeouts::FLEET_AGENT_POLL_SLEEP_SLICE));
    }
    false
}

pub(crate) fn resolve_fleet_agent_action_targets(
    registry: &mut TrustCardRegistry,
    target_id: &str,
    now_secs: u64,
    trace_id: &str,
) -> Result<Vec<String>> {
    let target_id = target_id.trim();
    if target_id.is_empty() {
        anyhow::bail!("fleet action target_id must not be empty");
    }
    let sha256_prefix = normalize_sha256_prefix(target_id, "target_id")?;

    let direct_match = registry
        .read(target_id, now_secs, trace_id)
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    if let Some(card) = direct_match {
        return Ok(vec![card.extension.extension_id]);
    }

    let Some(prefix) = sha256_prefix else {
        return Ok(Vec::new());
    };

    let mut targets = registry
        .list(&TrustCardListFilter::empty(), trace_id, now_secs)
        .map_err(|err| anyhow::anyhow!(err.to_string()))?
        .into_iter()
        .filter(|card| {
            card.provenance_summary.artifact_hashes.iter().any(|hash| {
                crate::security::constant_time::ct_eq(hash, &prefix) || hash.starts_with(&prefix)
            })
        })
        .map(|card| card.extension.extension_id)
        .collect::<Vec<_>>();
    targets.sort();
    targets.dedup();
    Ok(targets)
}

pub(crate) fn fleet_agent_registry_state(
    project_root: &Path,
    now_secs: u64,
) -> Result<TrustCardCliRegistryState> {
    let config = trust_registry_config_for_project(project_root)?;
    trust_scan_registry_state(project_root, &config.trust, now_secs)
}

pub(crate) fn apply_fleet_quarantine_action(
    project_root: &Path,
    zone_id: &str,
    incident_id: &str,
    target_id: &str,
    now_secs: u64,
) -> Result<Vec<String>> {
    let mut state = fleet_agent_registry_state(project_root, now_secs)?;
    let target_extension_ids = resolve_fleet_agent_action_targets(
        &mut state.registry,
        target_id,
        now_secs,
        "trace-cli-fleet-agent-quarantine-lookup",
    )?;
    if target_extension_ids.is_empty() {
        anyhow::bail!(
            "fleet quarantine target `{target_id}` is not present in the local trust registry; application remains pending and will be retried"
        );
    }

    let mut updated_extensions = Vec::with_capacity(target_extension_ids.len());
    let mut changed = false;
    let source = QuarantineSource::Fleet {
        zone_id: zone_id.to_string(),
        incident_id: incident_id.to_string(),
    };
    for extension_id in target_extension_ids {
        let card = state
            .registry
            .read(
                &extension_id,
                now_secs,
                "trace-cli-fleet-agent-quarantine-current",
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
            .ok_or_else(|| {
                anyhow::anyhow!("fleet quarantine target `{extension_id}` disappeared")
            })?;
        if card.effective_quarantine_sources().contains(&source) {
            updated_extensions.push(extension_id);
            continue;
        }
        state
            .registry
            .set_quarantine_source(
                &extension_id,
                source.clone(),
                true,
                now_secs,
                "trace-cli-fleet-agent-quarantine",
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        changed = true;
        updated_extensions.push(extension_id);
    }

    if changed {
        persist_trust_card_cli_registry(&state)?;
    }
    Ok(updated_extensions)
}

#[cfg(feature = "control-plane")]
pub(crate) fn apply_fleet_revoke_action(
    project_root: &Path,
    extension_id: &str,
    scope: &PersistedRevocationScope,
    now_secs: u64,
) -> Result<bool> {
    if scope.severity == PersistedRevocationSeverity::Advisory {
        return Ok(false);
    }

    let mut state = fleet_agent_registry_state(project_root, now_secs)?;
    let existing = state
        .registry
        .read(
            extension_id,
            now_secs,
            "trace-cli-fleet-agent-revoke-lookup",
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let existing = existing.ok_or_else(|| anyhow::anyhow!(
        "fleet revocation target `{extension_id}` is not present in the local trust registry; application remains pending and will be retried"
    ))?;
    if existing.active_quarantine
        && matches!(existing.revocation_status, RevocationStatus::Revoked { .. })
    {
        return Ok(true);
    }

    let severity = match scope.severity {
        PersistedRevocationSeverity::Advisory => "advisory",
        PersistedRevocationSeverity::Mandatory => "mandatory",
        PersistedRevocationSeverity::Emergency => "emergency",
    };
    let now_rfc3339 = rfc3339_timestamp_from_secs(now_secs);
    state
        .registry
        .update(
            extension_id,
            TrustCardMutation {
                certification_level: None,
                revocation_status: Some(RevocationStatus::Revoked {
                    reason: format!("fleet {severity} revoke: {}", scope.reason),
                    revoked_at: now_rfc3339.clone(),
                }),
                active_quarantine: Some(true),
                reputation_score_basis_points: None,
                reputation_trend: Some(ReputationTrend::Declining),
                user_facing_risk_assessment: Some(RiskAssessment {
                    level: RiskLevel::Critical,
                    summary: format!("Revoked by fleet {severity} action."),
                }),
                last_verified_timestamp: Some(now_rfc3339),
                evidence_refs: None,
            },
            now_secs,
            "trace-cli-fleet-agent-revoke",
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    persist_trust_card_cli_registry(&state)?;
    Ok(true)
}

/// Resolve the desired quarantine set from the complete authoritative snapshot.
/// A release only retires its own (zone, incident), including the explicit `all`
/// scope. Independent and later quarantines remain live on agent restart.
pub(crate) fn active_fleet_quarantines<'a>(
    actions: &'a [PersistedFleetActionRecord],
    agent_zone: &str,
) -> BTreeMap<(&'a str, &'a str), Vec<&'a PersistedFleetActionRecord>> {
    let mut active = BTreeMap::<(&str, &str), Vec<&PersistedFleetActionRecord>>::new();
    for record in actions {
        match &record.action {
            PersistedFleetAction::Quarantine {
                zone_id,
                incident_id,
                ..
            } if fleet_action_applies_to_zone(zone_id, agent_zone) => {
                active
                    .entry((zone_id, incident_id))
                    .or_default()
                    .push(record);
            }
            PersistedFleetAction::Release {
                zone_id,
                incident_id,
                ..
            } if fleet_action_applies_to_zone(zone_id, agent_zone) => {
                active.remove(&(zone_id.as_str(), incident_id.as_str()));
            }
            _ => {}
        }
    }
    active
}

pub(crate) fn apply_fleet_release_action(
    project_root: &Path,
    agent_zone: &str,
    release_zone: &str,
    incident_id: &str,
    current_actions: &[PersistedFleetActionRecord],
    now_secs: u64,
) -> Result<Vec<String>> {
    // A later action may have reactivated the same scoped incident. It remains
    // part of the desired snapshot even while replaying an older release.
    if active_fleet_quarantines(current_actions, agent_zone)
        .contains_key(&(release_zone, incident_id))
    {
        return Ok(Vec::new());
    }

    let mut state = fleet_agent_registry_state(project_root, now_secs)?;
    let source = QuarantineSource::Fleet {
        zone_id: release_zone.to_string(),
        incident_id: incident_id.to_string(),
    };
    // Ownership is persisted on the signed cards. It remains releasable after
    // restart, target metadata changes, or compaction of the original action.
    let cards = state
        .registry
        .list(
            &TrustCardListFilter::empty(),
            "trace-cli-fleet-agent-release-lookup",
            now_secs,
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let mut released = Vec::new();
    for card in cards {
        if !card.effective_quarantine_sources().contains(&source) {
            continue;
        }
        let extension_id = card.extension.extension_id;
        state
            .registry
            .set_quarantine_source(
                &extension_id,
                source.clone(),
                false,
                now_secs,
                "trace-cli-fleet-agent-release",
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        released.push(extension_id);
    }
    if !released.is_empty() {
        persist_trust_card_cli_registry(&state)?;
    }
    Ok(released)
}

/// Default coordinator token location, relative to the project root.
#[cfg(feature = "http-client")]
pub(crate) const FLEET_CONTROL_PLANE_TOKEN_DEFAULT: &str =
    ".franken-node/keys/fleet-control-plane.token";

/// Serve this node's durable fleet store as the live HTTP control plane.
#[cfg(feature = "fleet-control-plane-server")]
pub(crate) fn run_fleet_serve(args: &cli::FleetServeArgs) -> Result<()> {
    use control_plane::fleet_http_server::{
        FLEET_HTTP_LISTENING, FLEET_HTTP_SHUTDOWN, FleetControlPlaneService, FleetHttpEvent,
        FleetHttpEventSink, FleetHttpServerConfig, FleetHttpServerControl, FleetNodeCredentials,
        serve_fleet_control_plane,
    };
    use control_plane::fleet_transport::FleetEpochCommitSigner;
    use std::io::Write as _;
    use std::sync::Arc;

    let bind: std::net::SocketAddr = args.bind.trim().parse().with_context(|| {
        format!(
            "`fleet serve --bind {}` must be an ip:port socket address (e.g. 127.0.0.1:9440)",
            args.bind
        )
    })?;
    if !bind.ip().is_loopback() && !args.allow_non_loopback {
        anyhow::bail!(
            "refusing to bind {bind}: the fleet control plane speaks plaintext HTTP, so a \
             non-loopback listener would expose the bearer token; put it behind a TLS-terminating \
             proxy or an encrypted overlay and pass --allow-non-loopback"
        );
    }

    // Resolve separately provisioned signing authority before opening the
    // durable store or generating a transport token. Never derive it from the
    // bearer credential, and never mint an authority from candidate state.
    let (coordinator_signer, coordinator_identity) = match (
        args.coordinator_id.as_ref(),
        args.coordinator_signing_key.as_deref(),
    ) {
        (Some(identity), Some(path)) => {
            let material = load_ed25519_signing_material_from_path(
                path,
                "fleet coordinator signing key",
                "cli",
            )?;
            let key_id = format!(
                "ed25519:{}",
                hex::encode(material.signing_key.verifying_key().as_bytes(),)
            );
            let signer = FleetEpochCommitSigner::new(identity.clone(), material.signing_key)
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            (Some(signer), Some((identity.clone(), key_id)))
        }
        (None, None) => (None, None),
        _ => anyhow::bail!(
            "public epoch proofs require both --coordinator-id and --coordinator-signing-key"
        ),
    };

    let token_path = args
        .token_file
        .clone()
        .unwrap_or_else(|| PathBuf::from(FLEET_CONTROL_PLANE_TOKEN_DEFAULT));
    let mut generated_token = false;
    if !token_path.exists() {
        if !args.generate_token {
            anyhow::bail!(
                "fleet control-plane token {} does not exist; rerun with --generate-token to \
                 create it (0600); use --node-credentials-file to enroll separate node credentials",
                token_path.display()
            );
        }
        create_private_random_key_file(&token_path)?;
        generated_token = true;
    }
    let token = read_fleet_control_plane_token(&token_path)?;

    let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let state_dir = resolve_fleet_state_dir(Path::new("."), &resolved)?;
    let mut service = FleetControlPlaneService::open(state_dir.clone(), &token)
        .and_then(|service| {
            service.with_epoch_barrier_timeout_ms(
                resolved
                    .config
                    .fleet
                    .barrier_timeout_ms
                    .unwrap_or(config::timeouts::FLEET_BARRIER_TIMEOUT_MS),
            )
        })
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    if let Some(signer) = coordinator_signer {
        service = service
            .with_epoch_commit_signer(signer)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    }
    if let Some(path) = &args.node_credentials_file {
        let credentials =
            FleetNodeCredentials::load(path).map_err(|err| anyhow::anyhow!(err.to_string()))?;
        service = service
            .with_node_credentials(credentials)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    }
    let enrolled_node_count = service.enrolled_node_count();
    let credential_mode = if args.node_credentials_file.is_some() {
        "enrolled_nodes"
    } else {
        "shared_bearer"
    };
    let service = Arc::new(service);
    let control = FleetHttpServerControl::with_shutdown_flag(install_fleet_agent_shutdown_flag()?);

    let json = args.json;
    let store_display = state_dir.display().to_string();
    let token_display = token_path.display().to_string();
    let sink: FleetHttpEventSink = Arc::new(move |event: &FleetHttpEvent| {
        if json {
            let mut line = serde_json::to_value(event).unwrap_or_default();
            if event.event_code == FLEET_HTTP_LISTENING
                && let Some(object) = line.as_object_mut()
            {
                object.insert("state_dir".to_string(), store_display.clone().into());
                object.insert("token_file".to_string(), token_display.clone().into());
                object.insert("token_generated".to_string(), generated_token.into());
                object.insert("credential_mode".to_string(), credential_mode.into());
                object.insert(
                    "enrolled_node_count".to_string(),
                    enrolled_node_count.into(),
                );
                object.insert(
                    "public_epoch_commit_proofs".into(),
                    coordinator_identity.is_some().into(),
                );
                if let Some((identity, key_id)) = &coordinator_identity {
                    object.insert("coordinator_id".into(), identity.clone().into());
                    object.insert("coordinator_key_id".into(), key_id.clone().into());
                }
            }
            println!("{line}");
        } else if event.event_code == FLEET_HTTP_LISTENING {
            println!(
                "fleet control plane listening on http://{} (store={store_display}, token={token_display}{}, credentials={credential_mode}, enrolled_nodes={enrolled_node_count})",
                event.bound_addr.as_deref().unwrap_or("?"),
                if generated_token { ", generated" } else { "" }
            );
            if let Some((identity, key_id)) = &coordinator_identity {
                println!("  coordinator={identity} epoch_commit_signer={key_id}");
            }
        } else if event.event_code == FLEET_HTTP_SHUTDOWN {
            eprintln!(
                "fleet control plane stopped after {} request(s)",
                event.requests_served.unwrap_or_default()
            );
        } else {
            eprintln!(
                "fleet control plane: {} {} -> {} {}",
                event.method.as_deref().unwrap_or("?"),
                event.path.as_deref().unwrap_or("?"),
                event.status.unwrap_or_default(),
                event.outcome.unwrap_or("?")
            );
        }
        let _ = std::io::stdout().flush();
    });

    serve_fleet_control_plane(
        service,
        &FleetHttpServerConfig {
            bind: bind.to_string(),
            max_requests: args.max_requests,
        },
        control,
        sink,
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    Ok(())
}

#[cfg(not(feature = "fleet-control-plane-server"))]
pub(crate) fn run_fleet_serve(_args: &cli::FleetServeArgs) -> Result<()> {
    anyhow::bail!(
        "`fleet serve` requires the `fleet-control-plane-server` feature, which this build omits"
    )
}

/// One reconnect budget covers the complete unacknowledged poll, including
/// requests, reconciliation and backoff. Reading actions successfully cannot
/// renew a repeatedly failing heartbeat's budget. No mutation is retried here:
/// the agent starts reconciliation again from a fresh coordinator snapshot.
pub(crate) struct FleetAgentReconnect {
    pub(crate) timeout: Duration,
    pub(crate) deadline: Option<Instant>,
    pub(crate) failures: u32,
}

impl FleetAgentReconnect {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            deadline: None,
            failures: 0,
        }
    }

    pub(crate) fn operation_deadline(&mut self) -> Result<Instant> {
        if let Some(deadline) = self.deadline {
            return Ok(deadline);
        }
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .context("fleet agent reconnect timeout exceeds the monotonic clock range")?;
        self.deadline = Some(deadline);
        Ok(deadline)
    }

    pub(crate) fn recovered(
        &mut self,
        args: &ResolvedFleetAgentArgs,
        operation: &str,
    ) -> Result<()> {
        if self.failures > 0 {
            eprintln!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "event_code": "FLEET_AGENT_RECONNECTED",
                    "node_id": args.node_id,
                    "zone_id": args.zone_id,
                    "operation": operation,
                    "failed_attempts": self.failures,
                }))?
            );
        }
        self.deadline = None;
        self.failures = 0;
        Ok(())
    }

    pub(crate) fn wait_after_failure(
        &mut self,
        error: anyhow::Error,
        operation: &str,
        args: &ResolvedFleetAgentArgs,
        shutdown_requested: &std::sync::atomic::AtomicBool,
        #[cfg(feature = "asupersync-transport")] asupersync_cx: Option<&asupersync::Cx>,
    ) -> Result<bool> {
        if !error
            .downcast_ref::<FleetTransportError>()
            .is_some_and(FleetTransportError::permits_reconnect)
        {
            return Err(error.context(format!("fleet agent failed {operation}")));
        }
        if shutdown_requested.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(false);
        }
        let deadline = self.operation_deadline()?;
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
        else {
            return Err(error.context(format!(
                "fleet agent reconnect budget of {}s exhausted during {operation}; retained fences and obligations remain in force",
                args.reconnect_timeout_secs,
            )));
        };
        self.failures = self.failures.saturating_add(1);
        let backoff = Duration::from_millis(250)
            .saturating_mul(1 << self.failures.saturating_sub(1).min(3))
            .min(remaining);
        eprintln!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event_code": "FLEET_AGENT_RECONNECT_WAIT",
                "node_id": args.node_id,
                "zone_id": args.zone_id,
                "operation": operation,
                "failed_attempts": self.failures,
                "retry_after_ms": backoff.as_millis(),
                "budget_remaining_ms": remaining.as_millis(),
                "error": error.to_string(),
            }))?
        );
        if sleep_until_next_fleet_poll(
            backoff,
            shutdown_requested,
            #[cfg(feature = "asupersync-transport")]
            asupersync_cx,
        ) {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            return Err(error.context(format!(
                "fleet agent reconnect budget of {}s exhausted during {operation}; retained fences and obligations remain in force",
                args.reconnect_timeout_secs,
            )));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod fleet_agent_reconnect_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn args() -> ResolvedFleetAgentArgs {
        ResolvedFleetAgentArgs {
            node_id: "reconnect-node".to_owned(),
            zone_id: "east".to_owned(),
            poll_interval_secs: 1,
            reconnect_timeout_secs: 1,
            max_cycles: Some(1),
            json: true,
        }
    }

    #[test]
    fn fleet_reconnect_preserves_the_original_deadline_until_acknowledged() {
        let mut reconnect = FleetAgentReconnect::new(Duration::from_secs(1));
        let deadline = reconnect.operation_deadline().unwrap();
        reconnect.failures = 3;
        assert_eq!(reconnect.operation_deadline().unwrap(), deadline);
        reconnect.recovered(&args(), "poll reconciliation").unwrap();
        assert!(reconnect.deadline.is_none());
        assert_eq!(reconnect.failures, 0);
    }

    #[test]
    fn fleet_reconnect_refuses_authentication_invalid_evidence_and_conflicting_history() {
        for error in [
            FleetTransportError::not_initialized("wrong bearer token"),
            FleetTransportError::serialization("malformed signed checkpoint"),
            FleetTransportError::action_conflict("inconsistent action history"),
            FleetTransportError::stale_state("invalid heartbeat acknowledgement"),
            FleetTransportError::io("TLS identity validation failed"),
        ] {
            let mut reconnect = FleetAgentReconnect::new(Duration::from_secs(1));
            let refused = reconnect
                .wait_after_failure(
                    error.clone().into(),
                    "initialization",
                    &args(),
                    &AtomicBool::new(false),
                    #[cfg(feature = "asupersync-transport")]
                    None,
                )
                .unwrap_err();
            assert_eq!(refused.downcast_ref::<FleetTransportError>(), Some(&error));
            assert_eq!(reconnect.failures, 0);
            assert!(reconnect.deadline.is_none());
        }
    }

    #[test]
    fn fleet_reconnect_deadline_and_shutdown_end_retries_without_releasing_state() {
        let mut reconnect = FleetAgentReconnect::new(Duration::from_secs(1));
        let deadline = Instant::now();
        reconnect.deadline = Some(deadline);
        let error = reconnect
            .wait_after_failure(
                FleetTransportError::unavailable("coordinator disconnected").into(),
                "publishing node heartbeat",
                &args(),
                &AtomicBool::new(false),
                #[cfg(feature = "asupersync-transport")]
                None,
            )
            .unwrap_err();
        assert!(error.to_string().contains("reconnect budget"), "{error}");
        assert_eq!(reconnect.deadline, Some(deadline));
        assert_eq!(reconnect.failures, 0);
        reconnect.deadline = None;
        assert!(
            !reconnect
                .wait_after_failure(
                    FleetTransportError::unavailable("coordinator disconnected").into(),
                    "listing fleet actions",
                    &args(),
                    &AtomicBool::new(true),
                    #[cfg(feature = "asupersync-transport")]
                    None,
                )
                .unwrap()
        );
        assert!(reconnect.deadline.is_none());
        assert_eq!(reconnect.failures, 0);
    }
}

/// Run the fleet agent polling loop.
pub(crate) fn run_fleet_agent(args: &FleetAgentArgs) -> Result<()> {
    use control_plane::fleet_transport::{
        FleetAction as PersistedFleetAction, NodeHealth, NodeStatus, fleet_application_checkpoint,
    };
    use std::sync::atomic::Ordering;

    let shutdown_requested = install_fleet_agent_shutdown_flag()?;
    let resolved = resolve_fleet_agent_args(args)?;
    let poll_interval = std::time::Duration::from_secs(resolved.poll_interval_secs);
    #[cfg(feature = "engine")]
    let _native_agent_guard =
        ops::native_session_inventory::acquire_local_native_session_agent(Path::new("."))
            .context("another fleet agent owns this project's native reconciliation")?;
    let mut reconnect =
        FleetAgentReconnect::new(Duration::from_secs(resolved.reconnect_timeout_secs));
    let (_, _state_dir, mut transport) = loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            return Ok(());
        }
        let deadline = reconnect.operation_deadline()?;
        match open_fleet_transport_with_deadline(Path::new("."), Some(deadline)) {
            Ok(opened) => {
                reconnect.recovered(&resolved, "initialization")?;
                break opened;
            }
            Err(error) => {
                if !reconnect.wait_after_failure(
                    error,
                    "initialization",
                    &resolved,
                    shutdown_requested.as_ref(),
                    #[cfg(feature = "asupersync-transport")]
                    None,
                )? {
                    return Ok(());
                }
            }
        }
    };
    let transport_kind = transport.kind();

    // A configured coordinator makes this a live multi-node agent: actions are
    // pulled from, and heartbeats pushed to, `fleet serve` over HTTP.
    if transport_kind == FleetTransportKind::Http {
        eprintln!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event_code": "FLEET_TRANSPORT_HTTP_LIVE",
                "node_id": resolved.node_id,
                "zone_id": resolved.zone_id,
                "control_plane_url": transport.control_plane_url(),
                "substrate": "fastapi_rust_coordinator",
            }))
            .unwrap_or_default()
        );
    }

    let fleet_cfg = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
        .map(|r| r.config.fleet)
        .unwrap_or_else(|_| config::FleetConfig {
            state_dir: None,
            node_id: None,
            poll_interval_seconds: None,
            convergence_timeout_seconds: 30,
            barrier_timeout_ms: None,
            allow_degraded_file_transport: false,
            control_plane_url: None,
            control_plane_token_path: None,
        });
    let explicit_degraded_fallback =
        args.fallback_file_transport || fleet_cfg.allow_degraded_file_transport;

    #[cfg(feature = "asupersync-transport")]
    let mut asupersync_control_lane = if transport_kind == FleetTransportKind::File {
        if explicit_degraded_fallback {
            let receipt_key = persist_fleet_degraded_fallback_receipt(
                &resolved.node_id,
                &resolved.zone_id,
                "explicit_degraded_file_transport",
            );
            eprintln!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "event_code": "FLEET_TRANSPORT_DEGRADED_FALLBACK",
                    "node_id": resolved.node_id,
                    "zone_id": resolved.zone_id,
                    "mode": "degraded_file_transport",
                    "substrate": "frankensqlite_durable_fallback",
                    "charter_status": "degraded_mode_receipt_emitted",
                    "receipt_persisted": receipt_key.is_some(),
                    "receipt_key": receipt_key,
                }))
                .unwrap_or_default()
            );
            None
        } else {
            let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
                .build()
                .map_err(|err| {
                    anyhow::anyhow!("failed building asupersync control runtime: {err}")
                })?;
            let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
            let network = control_plane::fleet_transport::AsupersyncFleetNetwork::new();
            let mut lane = control_plane::fleet_transport::AsupersyncFleetTransport::with_cx(
                cx.clone(),
                resolved.node_id.clone(),
                network,
            );
            use control_plane::fleet_transport::FleetTransport as _;
            lane.initialize().map_err(|err| {
                anyhow::anyhow!("failed initializing asupersync control lane: {err}")
            })?;
            eprintln!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "event_code": "ASUPERSYNC_CONTROL_LANE_ACTIVATED",
                    "node_id": resolved.node_id,
                    "zone_id": resolved.zone_id,
                    "substrate": "asupersync+frankensqlite_durable",
                    "charter_status": "charter_compliant_control_lane",
                }))
                .unwrap_or_default()
            );
            Some((runtime, cx, lane))
        }
    } else {
        None
    };

    #[cfg(not(feature = "asupersync-transport"))]
    if transport_kind == FleetTransportKind::File {
        if !explicit_degraded_fallback {
            eprintln!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "event_code": "FLEET_TRANSPORT_FAIL_CLOSED",
                    "reason": "asupersync control-lane transport required by charter",
                    "remediation": "Build with `--features asupersync-transport` or pass `--fallback-file-transport` / set `[fleet] allow_degraded_file_transport = true` to explicitly operate in degraded mode with an audit receipt.",
                }))
                .unwrap_or_default()
            );
            anyhow::bail!(
                "asupersync control-lane transport required by charter; pass --fallback-file-transport or set [fleet] allow_degraded_file_transport = true"
            );
        }
        let receipt_key = persist_fleet_degraded_fallback_receipt(
            &resolved.node_id,
            &resolved.zone_id,
            "compiled_without_asupersync_transport",
        );
        eprintln!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event_code": "FLEET_TRANSPORT_DEGRADED_FALLBACK",
                "node_id": resolved.node_id,
                "zone_id": resolved.zone_id,
                "mode": "degraded_file_transport",
                "substrate": "frankensqlite_durable_fallback",
                "charter_status": "degraded_mode_receipt_emitted",
                "receipt_persisted": receipt_key.is_some(),
                "receipt_key": receipt_key,
            }))
            .unwrap_or_default()
        );
    }

    let mut last_seen_action_id: Option<String> = None;
    // Producer timestamps are not delivery cursors. A newly published action
    // from a machine with a slow clock must still be applied on the next poll.
    let mut seen_action_ids = BTreeSet::<String>::new();
    let mut quarantine_version: u64 = 0;
    let mut cycle: u64 = 0;

    if !resolved.json {
        eprintln!(
            "fleet agent: starting node_id={} zone={} poll_interval={}s",
            resolved.node_id, resolved.zone_id, resolved.poll_interval_secs
        );
    }

    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            if !resolved.json {
                eprintln!("fleet agent: shutdown requested, exiting");
            }
            break;
        }

        transport.set_operation_deadline(Some(reconnect.operation_deadline()?))?;
        let poll_timestamp = Utc::now();
        let now_secs = u64::try_from(poll_timestamp.timestamp()).unwrap_or_default();
        let mut node_health = NodeHealth::Healthy;

        // Apply the coordinator's committed sequence. Issuer timestamps and
        // action IDs cannot retire a newly delivered quarantine under an older
        // release or prevent a backdated release from clearing its own incident.
        let actions = match transport.list_actions() {
            Ok(actions) => actions,
            Err(error) => {
                if !reconnect.wait_after_failure(
                    error.into(),
                    "listing fleet actions",
                    &resolved,
                    shutdown_requested.as_ref(),
                    #[cfg(feature = "asupersync-transport")]
                    asupersync_control_lane.as_ref().map(|(_, cx, _)| cx),
                )? {
                    break;
                }
                continue;
            }
        };
        let latest_actions = actions.clone();

        let expected_checkpoint = fleet_application_checkpoint(&actions, &resolved.zone_id)
            .map_err(|err| anyhow::anyhow!("invalid fleet action snapshot: {err}"))?;
        // The fence and its admitted population share the worker admission
        // transaction. A restarted agent first finishes the retained snapshot;
        // a newer release cannot erase an older unresolved drain.
        #[cfg(feature = "engine")]
        let mut native_drain = ops::native_session_inventory::begin_local_native_session_drain(
            Path::new("."),
            &resolved.node_id,
            &resolved.zone_id,
            &expected_checkpoint,
            &actions,
        )
        .context("failed establishing native-session admission fence")?;
        #[cfg(feature = "engine")]
        let actions = control_plane::fleet_transport::fleet_action_snapshot_prefix(
            &actions,
            &resolved.zone_id,
            &native_drain.checkpoint.applied_actions,
        )
        .context(
            "the retained native-session drain requires its exact coordinator action prefix",
        )?;
        #[cfg(feature = "engine")]
        let expected_checkpoint = native_drain.checkpoint.applied_actions.clone();
        let retained_ids: BTreeSet<&str> = actions
            .iter()
            .map(|action| action.action_id.as_str())
            .collect();
        seen_action_ids.retain(|id| retained_ids.contains(id.as_str()));
        let active_quarantine_ids: BTreeSet<&str> =
            active_fleet_quarantines(&actions, &resolved.zone_id)
                .into_values()
                .flatten()
                .map(|record| record.action_id.as_str())
                .collect();

        // Reconcile current desired containment on every poll, including
        // targets installed after an earlier poll. A missing target or an
        // unsupported effect cannot be acknowledged merely because its action
        // was observed; other independent containment actions still proceed.
        let relevant_actions: Vec<_> = actions
            .iter()
            .filter(|action| {
                fleet_action_applies_to_zone(
                    persisted_fleet_action_zone(&action.action),
                    &resolved.zone_id,
                )
            })
            .collect();

        let mut actions_processed = 0_u64;

        // Select and persist the complete desired policy once, by revision.
        // Replaying old actions in producer-clock order must never temporarily
        // install a weaker policy or erase an already required scope.
        let policy_activation = control_plane::fleet_transport::activate_fleet_policy_snapshot(
            Path::new("."),
            &actions,
            &resolved.zone_id,
        );
        if let Err(error) = &policy_activation {
            node_health = NodeHealth::Degraded;
            tracing::error!(node_id = resolved.node_id.as_str(), error = %error,
                "fleet agent failed activating executable policy");
            if !resolved.json {
                eprintln!("fleet agent: failed activating policy: {error}");
            }
        }

        // Apply each action and track quarantine version
        for action in relevant_actions {
            let newly_observed = !seen_action_ids.contains(&action.action_id);
            if newly_observed {
                actions_processed = actions_processed.saturating_add(1);
            }
            let apply_result = match &action.action {
                PersistedFleetAction::Quarantine {
                    quarantine_version: qv,
                    ..
                } if !active_quarantine_ids.contains(action.action_id.as_str()) => {
                    // A later release already retired this incident. Applying
                    // its historical quarantine would create a transient
                    // restriction that is not part of the desired snapshot.
                    // Retain the observed counter for status continuity; it
                    // is never used as evidence that an action was applied.
                    quarantine_version = quarantine_version.max(*qv);
                    Ok(())
                }
                PersistedFleetAction::Quarantine {
                    zone_id,
                    incident_id,
                    target_id,
                    quarantine_version: qv,
                    reason,
                    ..
                } => match apply_fleet_quarantine_action(
                    Path::new("."),
                    zone_id,
                    incident_id,
                    target_id,
                    now_secs,
                ) {
                    Ok(updated_extensions) => {
                        quarantine_version = quarantine_version.max(*qv);
                        tracing::info!(
                            node_id = resolved.node_id.as_str(),
                            zone_id = resolved.zone_id.as_str(),
                            incident_id = incident_id.as_str(),
                            target_id = target_id.as_str(),
                            quarantine_version = *qv,
                            updated_extensions = updated_extensions.len(),
                            "fleet agent applied quarantine action"
                        );
                        if !resolved.json {
                            eprintln!(
                                "fleet agent: applying quarantine incident={} target={} reason={} updated_extensions={}",
                                incident_id,
                                target_id,
                                reason,
                                updated_extensions.len()
                            );
                        }
                        Ok::<(), anyhow::Error>(())
                    }
                    Err(err) => Err(err),
                },
                PersistedFleetAction::Release { .. } if !newly_observed => Ok(()),
                PersistedFleetAction::Release {
                    zone_id,
                    incident_id,
                    reason,
                } => match apply_fleet_release_action(
                    Path::new("."),
                    &resolved.zone_id,
                    zone_id,
                    incident_id,
                    &latest_actions,
                    now_secs,
                ) {
                    Ok(released_extensions) => {
                        tracing::info!(
                            node_id = resolved.node_id.as_str(),
                            zone_id = resolved.zone_id.as_str(),
                            incident_id = incident_id.as_str(),
                            released_extensions = released_extensions.len(),
                            "fleet agent applied release action"
                        );
                        if !resolved.json {
                            eprintln!(
                                "fleet agent: applying release incident={} reason={:?} released_extensions={}",
                                incident_id,
                                reason,
                                released_extensions.len()
                            );
                        }
                        Ok::<(), anyhow::Error>(())
                    }
                    Err(err) => Err(err),
                },
                PersistedFleetAction::PolicyUpdate {
                    policy_version,
                    artifact,
                    ..
                } => {
                    if artifact.is_none() {
                        Err(anyhow::anyhow!(
                            "policy update `{policy_version}` carries field names without executable policy contents; application is not acknowledged"
                        ))
                    } else {
                        policy_activation
                            .as_ref()
                            .map_err(|error| anyhow::anyhow!(error.to_string()))
                            .and_then(|active| {
                                if active.is_none() {
                                    anyhow::bail!("executable fleet policy was not activated");
                                }
                                Ok(())
                            })
                    }
                }
                PersistedFleetAction::NativeSessionHold { .. }
                | PersistedFleetAction::NativeSessionResume { .. } => {
                    #[cfg(feature = "engine")]
                    {
                        // begin/finish reconcile the durable owners and the
                        // exact retained population under the admission lock.
                        Ok(())
                    }
                    #[cfg(not(feature = "engine"))]
                    {
                        Err(anyhow::anyhow!(
                            "native-session maintenance requires an engine build; admission was not fenced"
                        ))
                    }
                }
                #[cfg(feature = "control-plane")]
                PersistedFleetAction::Revoke {
                    extension_id,
                    scope,
                } => match apply_fleet_revoke_action(Path::new("."), extension_id, scope, now_secs)
                {
                    Ok(revoked) => {
                        tracing::info!(
                            node_id = resolved.node_id.as_str(),
                            zone_id = resolved.zone_id.as_str(),
                            extension_id = extension_id.as_str(),
                            severity = ?scope.severity,
                            revoked,
                            "fleet agent processed revoke action"
                        );
                        if !resolved.json {
                            eprintln!(
                                "fleet agent: applying revoke extension={} severity={:?} revoked={}",
                                extension_id, scope.severity, revoked
                            );
                        }
                        Ok::<(), anyhow::Error>(())
                    }
                    Err(err) => Err(err),
                },
            };
            if let Err(err) = apply_result {
                node_health = NodeHealth::Degraded;
                tracing::error!(
                    node_id = resolved.node_id.as_str(),
                    zone_id = resolved.zone_id.as_str(),
                    action_id = action.action_id.as_str(),
                    error = %err,
                    "fleet agent failed applying action"
                );
                if !resolved.json {
                    eprintln!(
                        "fleet agent: failed applying action {}: {err}",
                        action.action_id
                    );
                }
                continue;
            }
            if newly_observed {
                last_seen_action_id = Some(action.action_id.clone());
            }
            seen_action_ids.insert(action.action_id.clone());
        }

        #[cfg(feature = "engine")]
        for action in latest_actions
            .iter()
            .filter(|record| {
                fleet_action_applies_to_zone(
                    persisted_fleet_action_zone(&record.action),
                    &resolved.zone_id,
                )
            })
            .skip(usize::try_from(expected_checkpoint.action_count)?)
        {
            // A pending older drain must not defer newly received containment.
            // Apply only additive restrictions here. Releases and policy
            // transitions still wait for their own retained snapshot/fence.
            let result = match &action.action {
                PersistedFleetAction::Quarantine {
                    zone_id,
                    incident_id,
                    target_id,
                    quarantine_version: version,
                    ..
                } => apply_fleet_quarantine_action(
                    Path::new("."),
                    zone_id,
                    incident_id,
                    target_id,
                    now_secs,
                )
                .map(|_| quarantine_version = quarantine_version.max(*version)),
                #[cfg(feature = "control-plane")]
                PersistedFleetAction::Revoke {
                    extension_id,
                    scope,
                } => apply_fleet_revoke_action(Path::new("."), extension_id, scope, now_secs)
                    .map(|_| ()),
                _ => continue,
            };
            if let Err(error) = result {
                node_health = NodeHealth::Degraded;
                tracing::error!(node_id = resolved.node_id.as_str(),
                    action_id = action.action_id.as_str(), %error,
                    "fleet agent failed applying containment beyond retained native drain");
                if !resolved.json {
                    eprintln!(
                        "fleet agent: pending-drain containment {} failed: {error}",
                        action.action_id
                    );
                }
            }
        }

        #[cfg(feature = "engine")]
        let native_session_drain = {
            let mut reconciled_this_poll = false;
            // Do not open admission until every action in this exact snapshot
            // applied successfully and all retained local obligations drained.
            if node_health == NodeHealth::Healthy {
                match ops::native_session_inventory::finish_local_native_session_drain(
                    Path::new("."),
                    &resolved.node_id,
                    &resolved.zone_id,
                    &expected_checkpoint,
                ) {
                    Ok(report) => {
                        native_drain = report;
                        reconciled_this_poll = true;
                        if !native_drain.maintenance_hold_ids.is_empty()
                            && native_drain.checkpoint.fence_held
                            && native_drain.checkpoint.population_is_terminal()
                        {
                            node_health = NodeHealth::Maintenance;
                        }
                    }
                    Err(error) => {
                        node_health = NodeHealth::Degraded;
                        tracing::error!(node_id = resolved.node_id.as_str(), %error,
                            "fleet agent could not finalize native-session drain");
                        if !resolved.json {
                            eprintln!(
                                "fleet agent: native-session admission remains fenced: {error}"
                            );
                        }
                    }
                }
            }
            if node_health != NodeHealth::Maintenance && !native_drain.checkpoint.is_complete() {
                node_health = NodeHealth::Degraded;
            }
            // A retained completed drain must not be republished as a fresh
            // application acknowledgement when reconciliation now failed.
            if reconciled_this_poll
                && (matches!(node_health, NodeHealth::Healthy | NodeHealth::Maintenance)
                    || native_drain.checkpoint.fence_held)
            {
                match ops::native_session_inventory::attest_local_native_session_drain(
                    Path::new("."),
                    &resolved.node_id,
                    &resolved.zone_id,
                    &expected_checkpoint,
                    // Enrolled HTTP guards require fresh observations, including
                    // recovery after withdrawn evidence. Local polls retain an
                    // unchanged signed checkpoint across process restarts.
                    if transport_kind == FleetTransportKind::Http {
                        ops::native_session_inventory::NativeSessionDrainAttestationMode::Refresh
                    } else {
                        ops::native_session_inventory::NativeSessionDrainAttestationMode::Retain
                    },
                ) {
                    Ok(report) => {
                        // The signed read may discover newly unavailable
                        // receipts after finalization. Its current accounting
                        // also determines whether this heartbeat can acknowledge
                        // maintenance or completed application.
                        if (node_health == NodeHealth::Healthy && !report.checkpoint.is_complete())
                            || (node_health == NodeHealth::Maintenance
                                && (!report.checkpoint.fence_held
                                    || !report.checkpoint.population_is_terminal()))
                        {
                            node_health = NodeHealth::Degraded;
                        }
                        (matches!(node_health, NodeHealth::Healthy | NodeHealth::Maintenance)
                            || report.checkpoint.fence_held)
                            .then_some(report.checkpoint)
                    }
                    Err(error) => {
                        // Never downgrade failed authenticated accounting into
                        // a fresh unsigned terminal/application assertion.
                        node_health = NodeHealth::Degraded;
                        tracing::error!(node_id = resolved.node_id.as_str(), %error,
                            "fleet agent could not authenticate native-session drain");
                        if !resolved.json {
                            eprintln!(
                                "fleet agent: native-session drain attestation unavailable: {error}"
                            );
                        }
                        None
                    }
                }
            } else {
                None
            }
        };
        #[cfg(not(feature = "engine"))]
        let native_session_drain = None;

        // Update node status (heartbeat)
        let node_status = NodeStatus {
            zone_id: resolved.zone_id.clone(),
            node_id: resolved.node_id.clone(),
            last_seen: poll_timestamp,
            quarantine_version,
            health: node_health,
            // Each effect persisted before this atomic heartbeat write. A
            // crash before publication causes idempotent reconciliation on
            // restart. Failure or an unresolved local drain replaces any
            // earlier application checkpoint with None. The separate drain
            // field does not certify a distributed epoch barrier.
            applied_actions: matches!(node_health, NodeHealth::Healthy | NodeHealth::Maintenance)
                .then_some(expected_checkpoint),
            native_session_drain,
        };
        #[cfg(feature = "asupersync-transport")]
        if let Some((_rt, cx, lane)) = asupersync_control_lane.as_mut() {
            use control_plane::fleet_transport::FleetTransport as _;
            cx.checkpoint().map_err(|err| {
                anyhow::anyhow!("asupersync control-lane cancelled before heartbeat: {err}")
            })?;
            let existing_lane_ids: BTreeSet<String> = lane
                .list_actions()
                .unwrap_or_default()
                .into_iter()
                .map(|rec| rec.action_id)
                .collect();
            for rec in &latest_actions {
                if !existing_lane_ids.contains(&rec.action_id) {
                    let _ = lane.publish_action(rec);
                }
            }
            lane.upsert_node_status(&node_status).map_err(|err| {
                anyhow::anyhow!("failed upserting status on asupersync control lane: {err}")
            })?;
        }
        if let Err(error) = transport.upsert_node_status(&node_status) {
            // The coordinator may already have accepted this heartbeat. Never
            // replay it with a new timestamp or call it acknowledged: fetch
            // current actions and recheck the retained local drain instead.
            if !reconnect.wait_after_failure(
                error.into(),
                "publishing node heartbeat",
                &resolved,
                shutdown_requested.as_ref(),
                #[cfg(feature = "asupersync-transport")]
                asupersync_control_lane.as_ref().map(|(_, cx, _)| cx),
            )? {
                break;
            }
            continue;
        }
        reconnect.recovered(&resolved, "poll reconciliation")?;
        cycle = cycle.saturating_add(1);

        // Emit poll result
        let result = FleetAgentPollResult {
            schema_version: FLEET_CLI_AGENT_SCHEMA_VERSION.to_string(),
            transport: transport_kind.label().to_string(),
            live_control_plane: transport_kind.live(),
            cycle,
            node_id: resolved.node_id.clone(),
            zone_id: resolved.zone_id.clone(),
            configured_poll_interval_secs: resolved.poll_interval_secs,
            actions_processed,
            last_action_id: last_seen_action_id.clone(),
            node_health: match node_status.health {
                NodeHealth::Healthy => "healthy",
                NodeHealth::Maintenance => "maintenance",
                NodeHealth::Degraded => "degraded",
                NodeHealth::Quarantined => "quarantined",
                NodeHealth::Stale => "stale",
            }
            .to_string(),
            quarantine_version,
            poll_timestamp: poll_timestamp.to_rfc3339(),
            native_session_drain: node_status.native_session_drain.clone(),
        };

        if resolved.json {
            println!("{}", serde_json::to_string(&result)?);
        } else {
            eprintln!(
                "fleet agent: poll cycle={} actions={} quarantine_version={} transport={} live_control_plane={}",
                result.cycle,
                result.actions_processed,
                result.quarantine_version,
                result.transport,
                result.live_control_plane
            );
            if let Some(drain) = &result.native_session_drain {
                eprintln!(
                    "fleet agent: local native drain={:?} admitted={} terminal={} pending={} indeterminate={} admission_fenced={}",
                    drain.state(),
                    drain.admitted_sessions,
                    drain.terminal_sessions,
                    drain.pending_sessions,
                    drain.indeterminate_sessions,
                    drain.fence_held,
                );
            }
        }

        // Check max_cycles limit
        if resolved
            .max_cycles
            .is_some_and(|max_cycles| cycle >= max_cycles)
        {
            if !resolved.json {
                eprintln!(
                    "fleet agent: reached max_cycles={}, exiting",
                    resolved.max_cycles.unwrap_or_default()
                );
            }
            break;
        }

        // Sleep until next poll
        #[cfg(feature = "asupersync-transport")]
        let cancelled = sleep_until_next_fleet_poll(
            poll_interval,
            shutdown_requested.as_ref(),
            asupersync_control_lane.as_ref().map(|(_, cx, _)| cx),
        );
        #[cfg(not(feature = "asupersync-transport"))]
        let cancelled = sleep_until_next_fleet_poll(poll_interval, shutdown_requested.as_ref());
        if cancelled {
            if !resolved.json {
                eprintln!("fleet agent: shutdown requested, exiting");
            }
            break;
        }
    }

    Ok(())
}
