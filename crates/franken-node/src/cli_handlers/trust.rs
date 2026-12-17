//! CLI handlers for `franken-node trust` (`card`, `list`, `scan`, `observe`, `revoke`,
//! `quarantine`, `release`, `graph`, `sync`, and delegated trust subcommands).

use anyhow::{Context, Result};
#[cfg(test)]
use base64::Engine;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(test)]
use frankenengine_node::config::{self, Profile};
#[cfg(test)]
use frankenengine_node::security::remote_cap::{
    CapabilityProvider, RemoteCap, RemoteCapError, RemoteOperation, RemoteScope,
};
use frankenengine_node::{
    ActionableError, bounded_read, bounded_read_to_string,
    cli::{self, TrustCommand},
    observability,
    ops::{self, engine_dispatcher::RunProjectPaths},
    security::{bpet as lib_bpet, dgis as lib_dgis},
    supply_chain::{
        self,
        trust_card::{
            ReputationTrend, RevocationStatus, RiskAssessment, RiskLevel, TrustCard,
            TrustCardError, TrustCardListFilter, TrustCardMutation, TrustCardRegistry,
            TrustCardSyncReport, render_trust_card_human, to_canonical_json as trust_card_to_json,
        },
    },
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(all(test, feature = "http-client"))]
use std::time::{Duration, Instant};

use crate::api::trust_card_routes::get_trust_card;
use crate::{
    MAX_SIGNING_KEY_BYTES, TRUST_QUARANTINE_CLI_SCHEMA_VERSION, TRUST_SYNC_CLI_SCHEMA_VERSION,
    TrustCardCliRegistryState, TrustQuarantineCliReport, TrustScanAuditMetadata,
    TrustSyncAuditRefreshReport, TrustSyncCliReport, append_trust_quarantine_action,
    current_binary_sha256, emit_json_or_human, export_signed_receipts, fail_closed_after_json,
    fetch_trust_scan_audit_metadata, handle_trust_calibrate_conformal,
    handle_trust_ecosystem_telemetry, handle_trust_fabric_convergence_audit,
    handle_trust_governance_audit, handle_trust_provenance_and_cohort_audit,
    handle_trust_resolution_receipt, handle_trust_sign_declassification, handle_trust_vef_prove,
    handle_trust_zk_attest, load_run_registry_artifact, load_sentinel_quarantine_record,
    now_unix_secs, parse_verifying_key_from_blob, persist_sentinel_quarantine_record,
    persist_trust_card_cli_registry, prepare_receipt_export_context, project_ledger_dir,
    record_trust_decision_evidence, render_trust_scan_human, resolve_fleet_agent_action_targets,
    rfc3339_timestamp_from_secs, run_trust_scan_with_offline_registry,
    sentinel_quarantine_record_path, sentinel_subject_content_hash, trust_card_cli_identity,
    trust_card_cli_registry, trust_card_cli_trace, trust_card_not_found_error, trust_observe_cli,
    validate_publisher_key_placement,
};
#[cfg(test)]
use crate::{
    TrustScanItemStatus, TrustScanRemoteCapContext, fetch_trust_scan_npm_metadata,
    is_remote_cap_denial, remotecap_cli_replay_store_path, remotecap_cli_state_path,
    revoke_remotecap_cli_token_at, run_trust_scan,
};
#[cfg(all(test, feature = "http-client"))]
use crate::{trust_scan_http_get_body, trust_scan_http_post_json_body};

pub(crate) fn emit_trust_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/trust-error-cli/v1",
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

/// `trust graph`: the ecosystem reputation graph (charter capability 9) built
/// from the verified trust-card registry and the project's npm lockfile.
pub(crate) const TRUST_GRAPH_CLI_SCHEMA_VERSION: &str = "franken-node/trust-graph-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct TrustGraphFocus {
    pub(crate) node: supply_chain::trust_graph::TrustGraphNode,
    pub(crate) blast_radius: Vec<supply_chain::trust_graph::BlastRadiusEntry>,
    pub(crate) transitions: Vec<supply_chain::trust_graph::TrustTransition>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrustGraphImmunizationReport {
    pub(crate) schema_version: &'static str,
    pub(crate) verification_scope: &'static str,
    pub(crate) topology_status: &'static str,
    pub(crate) topology_unavailable_reason: Option<String>,
    pub(crate) topology_metrics:
        Option<BTreeMap<String, supply_chain::trust_graph::DependencyTopologyMetrics>>,
    pub(crate) planner_catalog: Option<lib_dgis::immunization_planner::BarrierPlanCatalog>,
    pub(crate) planner_status: &'static str,
    pub(crate) planner_unavailable_reason: Option<String>,
    pub(crate) planner_candidate_limit: usize,
    pub(crate) planner_selected_nodes: Vec<String>,
    pub(crate) planner_omitted_nodes: usize,
    pub(crate) risk_surfaces: Vec<lib_dgis::risk_surface_integration::RiskSurfaceSnapshot>,
    pub(crate) behavioral_streams:
        Vec<supply_chain::behavioral_observation::BehavioralStreamAssessment>,
    pub(crate) behavioral_coverage: Vec<TrustGraphBehavioralCoverage>,
    pub(crate) bpet_dgis_priorities: Vec<TrustGraphBehavioralPriority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) conformal_calibration:
        Option<frankenengine_node::security::conformal::BehavioralCalibrationSummary>,
    pub(crate) economic_trajectory_status: &'static str,
    pub(crate) barrier_enforcement_performed: bool,
    pub(crate) risk_estimates_calibrated: bool,
    pub(crate) model_assumptions: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrustGraphBehavioralCoverage {
    pub(crate) extension_id: String,
    pub(crate) status: &'static str,
    pub(crate) current_artifact_streams: usize,
    pub(crate) assessed_streams: usize,
    pub(crate) other_artifact_streams: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrustGraphBehavioralPriority {
    pub(crate) stream_id: String,
    pub(crate) observation_id: String,
    pub(crate) confidence_status: &'static str,
    pub(crate) priority: lib_bpet::dgis_fusion::BpetDgisPriorityEscalation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) conformal_advisory:
        Option<frankenengine_node::security::conformal::BehavioralConformalAdvisory>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrustGraphCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    /// Selected dependency authority; absent for manifest-only observations.
    pub(crate) lockfile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dependency_capture: Option<supply_chain::trust_graph::DependencyGraphCapture>,
    pub(crate) graph: supply_chain::trust_graph::TrustGraph,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) focus: Option<TrustGraphFocus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) immunization: Option<TrustGraphImmunizationReport>,
}

pub(crate) fn build_trust_graph_immunization(
    graph: &supply_chain::trust_graph::TrustGraph,
    lockfile_available: bool,
    mut behavioral_streams: Vec<supply_chain::behavioral_observation::BehavioralStreamAssessment>,
    calibration: Option<
        &frankenengine_node::security::conformal::VerifiedBehavioralCalibration<'_>,
    >,
    trace_id: &str,
) -> Result<TrustGraphImmunizationReport> {
    use lib_bpet::dgis_fusion::{BpetDgisFusionInput, BpetDgisFusionPolicy, prioritize_with_dgis};
    use lib_dgis::immunization_planner::{
        CriticalNodeInput, ImmunizationPlanner, ImmunizationPlannerConfig,
        ImmunizationPlannerError, PlanningInput,
    };
    use lib_dgis::risk_surface_integration::build_current_risk_surface_snapshot;
    use lib_dgis::update_copilot::TopologyRiskMetrics;

    const MAX_PLANNER_NODES: usize = 18;
    const SCENARIO_LOSS_PER_AFFECTED_PACKAGE_USD: f64 = 50_000.0;

    // History admission binds the latest observation to the registry card.
    // A project may have selected a different artifact since that admission;
    // keep its history visible without treating it as current project evidence.
    let mismatched_packages: BTreeSet<&str> = graph
        .nodes
        .iter()
        .filter(|node| {
            node.artifact_coverage
                .as_ref()
                .is_some_and(supply_chain::trust_graph::TrustArtifactCoverage::is_mismatch)
        })
        .map(|node| node.node_id.as_str())
        .collect();
    for stream in &mut behavioral_streams {
        if mismatched_packages.contains(stream.extension_id.as_str()) {
            stream.current_artifact = false;
        }
    }

    let mut critical_nodes = Vec::new();
    let mut risk_surfaces = Vec::new();
    let mut behavioral_coverage = Vec::new();
    let mut bpet_dgis_priorities = Vec::new();
    let (topology, topology_unavailable_reason) = if lockfile_available {
        match supply_chain::trust_graph::dependency_topology_metrics(graph) {
            Ok(metrics) => (Some(metrics), None),
            Err(error) => (None, Some(error.to_string())),
        }
    } else {
        (
            None,
            Some("No project lockfile supplies dependency topology evidence".to_string()),
        )
    };

    for node in &graph.nodes {
        if node.kind != supply_chain::trust_graph::TrustNodeKind::Extension {
            continue;
        }
        let streams = behavioral_streams
            .iter()
            .filter(|stream| stream.extension_id == node.node_id)
            .collect::<Vec<_>>();
        let current_streams = streams
            .iter()
            .filter(|stream| stream.current_artifact)
            .copied()
            .collect::<Vec<_>>();
        let assessed_streams = current_streams
            .iter()
            .filter(|stream| stream.detector_ready && stream.max_severity.is_some())
            .count();
        let observed_severity = current_streams
            .iter()
            .filter(|stream| stream.detector_ready)
            .filter_map(|stream| stream.max_severity)
            .max_by(f64::total_cmp);
        behavioral_coverage.push(TrustGraphBehavioralCoverage {
            extension_id: node.node_id.clone(),
            status: if mismatched_packages.contains(node.node_id.as_str()) {
                "project_artifact_mismatch"
            } else if current_streams.is_empty() {
                "no_current_artifact_observations"
            } else if assessed_streams == 0 {
                "insufficient_comparable_observations"
            } else if assessed_streams < current_streams.len() {
                "partially_assessed"
            } else {
                "assessed"
            },
            current_artifact_streams: current_streams.len(),
            assessed_streams,
            other_artifact_streams: streams.len().saturating_sub(current_streams.len()),
        });

        // Resource-bound topology failure must not become a set of measured
        // zeros, nor hide the independently authenticated observation coverage.
        let Some(structural) = topology.as_ref().and_then(|all| all.get(&node.node_id)) else {
            continue;
        };
        let Some(effective_score) = node.effective_score else {
            anyhow::ensure!(
                mismatched_packages.contains(node.node_id.as_str()),
                "trust graph extension lacks an observed trust score"
            );
            continue;
        };
        let effective_score_1000 =
            effective_score.min(supply_chain::trust_graph::TRUST_SCORE_SCALE);
        let trust_deficit = (1.0
            - (f64::from(effective_score_1000)
                / f64::from(supply_chain::trust_graph::TRUST_SCORE_SCALE)))
        .clamp(0.0, 1.0);
        let package_count = topology.as_ref().map_or(0, BTreeMap::len);
        let dependent_fraction = ((structural.transitive_dependents as f64)
            / (package_count.max(1) as f64))
            .clamp(0.0, 1.0);
        let metrics = TopologyRiskMetrics {
            fan_out: structural.direct_dependencies as f64,
            betweenness_centrality: structural.betweenness_centrality,
            articulation_point: structural.is_articulation_point,
            trust_bottleneck_score: (0.6 * trust_deficit + 0.4 * dependent_fraction)
                .clamp(0.0, 1.0),
            // The canonical risk-surface model uses this field for downstream
            // dependents. It is deliberately reverse reachability, not the
            // dependencies the selected package itself imports.
            transitive_dependency_count: u32::try_from(structural.transitive_dependents)
                .context("trust graph dependent count exceeds the risk model bound")?,
            max_depth_in_graph: u32::try_from(structural.max_dependent_depth)
                .context("trust graph dependent depth exceeds the risk model bound")?,
        };
        // These are disclosed prioritization assumptions, not a measured
        // compromise probability. Each stream was evaluated independently;
        // its strongest finding can only increase the planner's risk floor.
        let risk_signal = observed_severity.map_or(trust_deficit, |score| score.max(trust_deficit));
        let expected_cascade_loss =
            (0.28 + (risk_signal * 0.45) + (dependent_fraction * 0.25)).clamp(0.05, 0.99);
        critical_nodes.push(CriticalNodeInput::new(
            node.node_id.clone(),
            metrics.clone(),
            expected_cascade_loss,
        ));

        let surface = build_current_risk_surface_snapshot(
            &node.node_id,
            trace_id,
            trust_deficit,
            metrics.clone(),
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        risk_surfaces.push(surface);

        for stream in current_streams {
            let Some(severity) = stream.max_severity.filter(|_| stream.detector_ready) else {
                continue;
            };
            let priority = prioritize_with_dgis(
                &BpetDgisFusionInput {
                    package_id: node.node_id.clone(),
                    bpet_risk_score: severity,
                    // Benign conformal coverage does not establish a
                    // compromise probability or measured model confidence.
                    bpet_confidence: 0.0,
                    expected_loss_if_compromised_usd: SCENARIO_LOSS_PER_AFFECTED_PACKAGE_USD
                        * (1.0 + f64::from(metrics.transitive_dependency_count)),
                    topology_metrics: metrics.clone(),
                    trace_id: trace_id.to_string(),
                },
                &BpetDgisFusionPolicy::default(),
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
            let conformal_advisory = calibration
                .map(|model| {
                    model.assess(
                        &frankenengine_node::security::conformal::BehavioralCalibrationCandidate {
                            collector_key_id: &stream.collector_key_id,
                            workload_id: &stream.workload_id,
                            measurement_scope: &stream.measurement_scope,
                            scoring_observation_ids: &stream.scoring_observation_ids,
                            first_observed_at_epoch_secs: stream.first_observed_at_epoch_secs,
                            observed_at_epoch_secs: stream.observed_at_epoch_secs,
                            observed_score_bp: (priority.combined_priority_score.clamp(0.0, 1.0)
                                * 10_000.0)
                                .round() as u16,
                        },
                    )
                })
                .transpose()?;
            bpet_dgis_priorities.push(TrustGraphBehavioralPriority {
                stream_id: stream.stream_id.clone(),
                observation_id: stream.last_observation_id.clone(),
                confidence_status: "uncalibrated",
                priority,
                conformal_advisory,
            });
        }
    }

    // The search budget is finite. Rank by modeled consequence before taking
    // the budget, so lexical names cannot hide the highest-impact dependency.
    critical_nodes.sort_by(|left, right| {
        let consequence = |node: &CriticalNodeInput| {
            node.expected_cascade_loss * (1.0 + f64::from(node.metrics.transitive_dependency_count))
        };
        consequence(right)
            .total_cmp(&consequence(left))
            .then_with(|| left.node_id.cmp(&right.node_id))
    });
    let planner_omitted_nodes = critical_nodes.len().saturating_sub(MAX_PLANNER_NODES);
    critical_nodes.truncate(MAX_PLANNER_NODES);
    let planner_selected_nodes = critical_nodes
        .iter()
        .map(|node| node.node_id.clone())
        .collect();
    let (planner_catalog, planner_status, planner_unavailable_reason) = if topology.is_none() {
        (None, "topology_unavailable", None)
    } else if critical_nodes.is_empty() {
        (None, "no_eligible_extensions", None)
    } else {
        let planner_cfg = ImmunizationPlannerConfig {
            max_total_overhead_ms: 240,
            ..ImmunizationPlannerConfig::default()
        };
        let planner = ImmunizationPlanner::new(planner_cfg)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        let planning_input = PlanningInput::new(critical_nodes);
        match planner.plan_catalog(&planning_input) {
            Ok(catalog) => (Some(catalog), "planned", None),
            Err(error @ ImmunizationPlannerError::NoFeasiblePlan { .. }) => {
                (None, "no_feasible_plan", Some(error.to_string()))
            }
            Err(err) => return Err(anyhow::anyhow!(err.to_string())),
        }
    };

    Ok(TrustGraphImmunizationReport {
        schema_version: "franken-node/trust-graph-immunization/v2",
        verification_scope: "observed_topology_and_registry_authenticated_behavioral_history",
        topology_status: if topology.is_some() {
            "computed"
        } else {
            "unavailable"
        },
        topology_unavailable_reason,
        topology_metrics: topology,
        planner_catalog,
        planner_status,
        planner_unavailable_reason,
        planner_candidate_limit: MAX_PLANNER_NODES,
        planner_selected_nodes,
        planner_omitted_nodes,
        risk_surfaces,
        behavioral_streams,
        behavioral_coverage,
        bpet_dgis_priorities,
        conformal_calibration: calibration.map(|model| model.summary()),
        economic_trajectory_status: "unavailable_no_measured_maintainer_trajectory",
        barrier_enforcement_performed: false,
        risk_estimates_calibrated: false,
        model_assumptions: vec![
            "Trust deficit is 1 minus the registry score divided by 1000; it is not an observed compromise probability.",
            "The trust bottleneck combines 0.6 trust deficit and 0.4 dependent fraction; structural graph metrics are computed separately.",
            "Risk-model transitive_dependency_count and max_depth_in_graph describe reverse dependency reach and maximum shortest-path dependent depth, excluding publisher nodes.",
            "A behavioral severity describes one authenticated collector/workload trajectory, potentially spanning historical package versions; current_artifact means its latest measured version and digest match the registry card and no captured project placement contradicts that card. Missing integrity remains unverified inventory, not installed-byte authentication.",
            "Planner loss is clamp(0.28 + 0.45 * max(trust deficit, independently assessed stream severity) + 0.25 * dependent fraction, 0.05, 0.99). Missing behavioral evidence is not a zero observation.",
            "Candidate ranking multiplies modeled loss by one plus transitive dependents; the bounded catalog covers only the selected nodes.",
            "BPET-DGIS uses a hypothetical USD 50000 loss per affected package. Numeric confidence zero records absent probability calibration; it is not a measured confidence level.",
            "Optional conformal advisories compare rounded BPET-DGIS priority basis points with operator-attested benign scores for the exact scorer binary, collector, workload and isolated-package scope. The entire scored trajectory must follow the calibration cutoff and reuse no calibration IDs. Coverage remains conditional on correct labels and exchangeability, not empirical coverage, compromise probability, or permission to apply a barrier.",
            "Planner costs and risk reductions are model assumptions. No proposed source update or barrier enforcement is measured by this report.",
        ],
    })
}

pub(crate) fn load_project_lockfile_graph(
    project_root: &Path,
) -> Result<(
    Option<String>,
    supply_chain::trust_graph::LockfileDependencyGraph,
)> {
    use supply_chain::module_resolution_graph::{
        ModuleResolutionGraphError, dependency_topology, read_project_metadata,
    };
    use supply_chain::trust_graph::LockfileDependencyGraph;

    let topology = match dependency_topology::build(project_root) {
        Ok(topology) => topology,
        Err(ModuleResolutionGraphError::MissingRootManifest { .. }) => {
            // Registry-only inspection remains useful outside an npm project.
            // A present lockfile cannot silently lose its graph merely because
            // its root manifest is missing. Zero-byte probes retain the shared
            // reader's no-follow and nonregular-file refusal.
            for candidate in [
                "npm-shrinkwrap.json",
                "package-lock.json",
                "bun.lock",
                "bun.lockb",
            ] {
                match read_project_metadata(project_root, Path::new(candidate), 0) {
                    Err(ModuleResolutionGraphError::Io { source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound => {}
                    _ => anyhow::bail!(
                        "trust graph requires package.json to interpret dependency authority {candidate}"
                    ),
                }
            }
            return Ok((None, LockfileDependencyGraph::default()));
        }
        Err(error) => return Err(error.into()),
    };
    let projection = topology.trust_graph_projection()?;
    let lockfile = projection
        .lockfile_source
        .as_ref()
        .map(|source| source.path.clone());
    Ok((
        lockfile,
        LockfileDependencyGraph::from_captured_topology(projection)?,
    ))
}

pub(crate) fn trust_graph_report(args: &cli::TrustGraphArgs) -> Result<TrustGraphCliReport> {
    use frankenengine_node::security::conformal::{
        MAX_BEHAVIORAL_CALIBRATION_BYTES, ScopedBehavioralCalibration,
    };
    use supply_chain::trust_graph::{blast_radius, build_trust_graph};

    let now_secs = now_unix_secs();
    // Reject invalid external calibration before opening or provisioning any
    // registry state. The file's embedded signer is never its trust anchor.
    let loaded_calibration = match (
        args.calibration.as_deref(),
        args.calibration_trust_key.as_deref(),
    ) {
        (None, None) => None,
        (Some(path), Some(key_path)) => {
            anyhow::ensure!(args.immunize, "--calibration requires --immunize");
            let raw = bounded_read_to_string(path, MAX_BEHAVIORAL_CALIBRATION_BYTES as u64)
                .with_context(|| format!("failed reading calibration {}", path.display()))?;
            let model: ScopedBehavioralCalibration =
                serde_json::from_str(&raw).with_context(|| {
                    format!("invalid scoped calibration JSON in {}", path.display())
                })?;
            let key_bytes = bounded_read(key_path, MAX_SIGNING_KEY_BYTES).with_context(|| {
                format!(
                    "failed reading calibration trust key {}",
                    key_path.display()
                )
            })?;
            let trusted_key = parse_verifying_key_from_blob(&key_bytes)
                .context("invalid Ed25519 calibration trust key")?;
            let binary_sha256 = current_binary_sha256()
                .context("could not hash running scorer binary for calibration verification")?;
            Some((model, trusted_key, binary_sha256))
        }
        _ => anyhow::bail!("--calibration and --calibration-trust-key must be supplied together"),
    };
    let calibration = loaded_calibration
        .as_ref()
        .map(|(model, key, binary_sha256)| model.verify(key, binary_sha256, now_secs))
        .transpose()?;
    let mut state = trust_card_cli_registry(now_secs)?;
    let cards = state
        .registry
        .list(
            &TrustCardListFilter::empty(),
            "trace-cli-trust-graph",
            now_secs,
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let snapshot = state
        .registry
        .snapshot()
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let (lockfile, dependencies) = load_project_lockfile_graph(Path::new("."))?;
    let graph = build_trust_graph(&cards, &snapshot.cards_by_extension, &dependencies);
    let focus = match args
        .extension
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        None => None,
        Some(extension_id) => {
            let node = graph
                .nodes
                .iter()
                .find(|node| node.node_id == extension_id)
                .cloned()
                .ok_or_else(|| trust_card_not_found_error(extension_id))?;
            Some(TrustGraphFocus {
                blast_radius: blast_radius(&graph, extension_id),
                transitions: graph
                    .transitions
                    .iter()
                    .filter(|transition| transition.extension_id == extension_id)
                    .cloned()
                    .collect(),
                node,
            })
        }
    };
    let immunization = if args.immunize {
        let behavioral_streams = supply_chain::behavioral_observation::assess_observation_history(
            &state.path,
            &state.trust_config,
            &snapshot,
            now_secs,
        )?;
        Some(build_trust_graph_immunization(
            &graph,
            lockfile.is_some(),
            behavioral_streams,
            calibration.as_ref(),
            "trace-cli-trust-graph-immunize",
        )?)
    } else {
        None
    };
    Ok(TrustGraphCliReport {
        schema_version: TRUST_GRAPH_CLI_SCHEMA_VERSION,
        command: "trust.graph",
        lockfile,
        dependency_capture: dependencies.capture,
        graph,
        focus,
        immunization,
    })
}

pub(crate) fn render_trust_graph_human(report: &TrustGraphCliReport) -> String {
    let summary = &report.graph.summary;
    let mut lines = vec![
        format!(
            "trust graph: extensions={} publishers={} untracked_dependencies={} edges={} transitions={}",
            summary.extensions,
            summary.publishers,
            summary.untracked_dependencies,
            summary.edges,
            summary.transitions
        ),
        format!(
            "  quarantined={} revoked={} degraded_by_propagation={} artifact_mismatches={} lockfile={}",
            summary.quarantined,
            summary.revoked,
            summary.degraded_by_propagation,
            summary.artifact_mismatches,
            report.lockfile.as_deref().unwrap_or("none")
        ),
    ];
    if let Some(capture) = &report.dependency_capture {
        lines.push(format!(
            "  dependency capture: topology={} metadata_complete={} unresolved_required={} absent_optional={} workspace_intent={} placements={}",
            capture.topology_hash,
            capture.metadata_complete(),
            capture.coverage.unresolved_required_edges,
            capture.coverage.unresolved_optional_edges,
            capture.coverage.intent_only_edges,
            capture.placements.len(),
        ));
        lines.push(
            "  Edges aggregate captured package identities across installations; installed source bytes are not authenticated."
                .to_string(),
        );
    }
    let render_score =
        |score: Option<u16>| score.map_or_else(|| "-".to_string(), |score| score.to_string());
    for node in &report.graph.nodes {
        if node.effective_score == node.base_score && node.explanation.is_empty() {
            continue;
        }
        lines.push(format!(
            "  {} [{}] trust {} -> {}",
            node.node_id,
            serde_json::to_value(node.kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default(),
            render_score(node.base_score),
            render_score(node.effective_score)
        ));
        for reason in &node.explanation {
            lines.push(format!("    {}: {}", reason.rule, reason.detail));
        }
    }
    if let Some(focus) = &report.focus {
        lines.push(format!(
            "focus {}: trust {} -> {}",
            focus.node.node_id,
            render_score(focus.node.base_score),
            render_score(focus.node.effective_score)
        ));
        if focus.blast_radius.is_empty() {
            lines.push("  blast radius: none (no extension depends on it)".to_string());
        } else {
            lines.push(format!(
                "  blast radius: {}",
                focus
                    .blast_radius
                    .iter()
                    .map(|entry| format!("{} (depth {})", entry.extension_id, entry.depth))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for transition in &focus.transitions {
            let changes = transition
                .changes
                .iter()
                .map(|change| format!("{} {} -> {}", change.field, change.from, change.to))
                .collect::<Vec<_>>()
                .join("; ");
            let causes = transition
                .causes
                .iter()
                .map(|cause| format!("{} ({})", cause.event_code, cause.detail))
                .collect::<Vec<_>>()
                .join("; ");
            lines.push(format!(
                "  v{} -> v{} at {}: {}{}",
                transition.from_version,
                transition.to_version,
                transition.recorded_at,
                if changes.is_empty() {
                    "no field change"
                } else {
                    changes.as_str()
                },
                if causes.is_empty() {
                    String::new()
                } else {
                    format!(" [because: {causes}]")
                }
            ));
        }
    }
    if let Some(immunization) = &report.immunization {
        let plan_count = immunization
            .planner_catalog
            .as_ref()
            .map_or(0, |catalog| catalog.plans.len());
        lines.push(format!(
            "immunization: topology={} planner={} plans={plan_count} risk_surfaces={} observed_bpet_priorities={} omitted_candidates={}",
            immunization.topology_status,
            immunization.planner_status,
            immunization.risk_surfaces.len(),
            immunization.bpet_dgis_priorities.len(),
            immunization.planner_omitted_nodes,
        ));
        lines.push(
            "  Risk and loss estimates are uncalibrated planning assumptions; no barriers have been applied."
                .to_string(),
        );
        if let Some(calibration) = &immunization.conformal_calibration {
            lines.push(format!(
                "  signed benign calibration: samples={} workload={} conditional_coverage_floor_bp={}",
                calibration.sample_count,
                calibration.scope.workload_id,
                calibration.conditional_benign_coverage_floor_bp
                    .map_or_else(|| "unavailable (strict review)".to_string(), |floor| floor.to_string()),
            ));
            lines.push(
                "  This bound assumes correct operator labels and exchangeable benign scores; it is not a compromise probability."
                    .to_string(),
            );
            for priority in &immunization.bpet_dgis_priorities {
                if let Some(advisory) = &priority.conformal_advisory {
                    lines.push(format!(
                        "  conformal {}: status={} decision={} score_bp={} benign_ceiling_bp={}",
                        priority.priority.package_id,
                        serde_json::to_value(advisory.status)
                            .ok()
                            .and_then(|value| value.as_str().map(str::to_string))
                            .unwrap_or_default(),
                        advisory
                            .decision
                            .and_then(|decision| serde_json::to_value(decision).ok())
                            .and_then(|value| value.as_str().map(str::to_string))
                            .unwrap_or_else(|| "unavailable".to_string()),
                        advisory.observed_score_bp,
                        advisory.benign_score_ceiling_bp.map_or_else(
                            || "unavailable".to_string(),
                            |ceiling| ceiling.to_string()
                        ),
                    ));
                }
            }
        }
        for coverage in &immunization.behavioral_coverage {
            lines.push(format!(
                "  behavior {}: {} current_streams={} assessed={} historical_only={}",
                coverage.extension_id,
                coverage.status,
                coverage.current_artifact_streams,
                coverage.assessed_streams,
                coverage.other_artifact_streams,
            ));
        }
        if let Some(reason) = &immunization.topology_unavailable_reason {
            lines.push(format!("  topology unavailable: {reason}"));
        }
        if let Some(reason) = &immunization.planner_unavailable_reason {
            lines.push(format!("  planner unavailable: {reason}"));
        }
    }
    lines.join("\n")
}

pub(crate) fn trust_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_trust_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn emit_trust_card_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/trust-card-error-cli/v1",
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn trust_card_fail(
    command: &str,
    json: bool,
    error: impl std::fmt::Display,
) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_trust_card_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn emit_trust_release_error_json(message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/trust-release-error/v1",
            "command": "trust.release",
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn handle_trust_release_command(args: &cli::TrustReleaseArgs) -> Result<()> {
    args.validate_source_approval()?;
    if args.app.as_os_str().is_empty() && args.artifact.is_none() {
        let message = "trust release requires --app or --artifact";
        if args.json {
            emit_trust_release_error_json(message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }
    if !args.app.as_os_str().is_empty() && args.artifact.is_some() {
        anyhow::bail!("trust release accepts exactly one of --app or --artifact");
    }
    if args.operator_id.trim().is_empty() || args.reason.trim().is_empty() {
        let message = "trust release requires non-empty --operator-id and --reason";
        if args.json {
            emit_trust_release_error_json(message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }
    if let Some(artifact) = &args.artifact {
        return handle_trust_artifact_release(artifact, args);
    }
    let publisher_approval = match (&args.registry_artifact, &args.publisher_public_key) {
        (Some(manifest), Some(key)) => Some(load_run_registry_artifact(manifest, key)?),
        _ => None,
    };
    let project_paths = RunProjectPaths::resolve_with_registry_artifact(
        &args.app,
        &std::env::current_dir()?,
        None,
        publisher_approval.as_ref(),
    )?;
    if let Some(key) = &args.publisher_public_key {
        validate_publisher_key_placement(key, &project_paths)?;
    }
    let project_root = project_paths.project_root();
    let app_content_hash = sentinel_subject_content_hash(&project_paths)?;
    let record_path = sentinel_quarantine_record_path(project_root, &app_content_hash)?;
    let Some(mut record) = load_sentinel_quarantine_record(&record_path)? else {
        let message = format!(
            "no sentinel quarantine record exists for {} ({})",
            args.app.display(),
            app_content_hash
        );
        if args.json {
            emit_trust_release_error_json(&message)?;
            fail_closed_after_json();
        }
        return Err(ActionableError::new(
            message,
            "franken-node run <app> --json   # inspect receipt.sentinel_enforcement",
        )
        .into());
    };
    if record.released {
        let message = format!(
            "sentinel quarantine for {} was already released at {} by {}",
            args.app.display(),
            record.released_at.as_deref().unwrap_or("<unknown>"),
            record.release_operator.as_deref().unwrap_or("<unknown>")
        );
        if args.json {
            emit_trust_release_error_json(&message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }

    let released_at = chrono::Utc::now().to_rfc3339();
    record.released = true;
    record.released_at = Some(released_at.clone());
    record.release_operator = Some(args.operator_id.clone());
    record.release_reason = Some(args.reason.clone());
    persist_sentinel_quarantine_record(&record_path, &record)?;
    let _ = record_trust_decision_evidence(
        &project_ledger_dir(project_root),
        &format!("trust-release:{app_content_hash}:{released_at}"),
        observability::evidence_ledger::DecisionKind::Release,
        serde_json::json!({
            "action": "release",
            "app_path": args.app.display().to_string(),
            "app_content_hash": app_content_hash,
            "operator_id": args.operator_id,
            "reason": args.reason,
        }),
    );

    if !args.json {
        eprintln!(
            "trust release: sentinel quarantine lifted for {} (decision {}, operator {})",
            args.app.display(),
            record.decision_id,
            args.operator_id
        );
    }
    if args.json {
        let payload = serde_json::json!({
            "command": "trust.release",
            "schema_version": "franken-node/trust-release-cli/v1",
            "app_path": args.app.display().to_string(),
            "app_content_hash": app_content_hash,
            "decision_id": record.decision_id,
            "released_at": released_at,
            "release_operator": args.operator_id,
            "release_reason": args.reason,
            "record_path": record_path.display().to_string(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust release: {} released (was decision {})",
            args.app.display(),
            record.decision_id
        );
    }
    Ok(())
}

pub(crate) fn handle_trust_artifact_release(
    artifact: &str,
    args: &cli::TrustReleaseArgs,
) -> Result<()> {
    if artifact.trim().is_empty() {
        anyhow::bail!("trust release --artifact must not be empty");
    }
    let now_secs = now_unix_secs();
    let mut state = trust_card_cli_registry(now_secs)?;
    let targets = resolve_fleet_agent_action_targets(
        &mut state.registry,
        artifact,
        now_secs,
        "trace-cli-trust-release-lookup",
    )?;
    if targets.is_empty() {
        anyhow::bail!("no trust cards match release artifact `{artifact}`");
    }
    let operation_id = format!("trust-artifact-release-{}", uuid::Uuid::now_v7());
    let mut released_local_quarantines = 0_usize;
    let mut cards = Vec::with_capacity(targets.len());
    for extension_id in targets {
        let before = state
            .registry
            .read(&extension_id, now_secs, &operation_id)?
            .ok_or_else(|| anyhow::anyhow!("trust release target `{extension_id}` disappeared"))?;
        let card = state.registry.release_local_quarantine(
            &extension_id,
            &args.operator_id,
            &args.reason,
            now_secs,
            &operation_id,
        )?;
        released_local_quarantines += usize::from(card.card_hash != before.card_hash);
        cards.push(card);
    }
    if released_local_quarantines > 0 {
        persist_trust_card_cli_registry(&state)?;
    }
    let remaining_quarantines = cards.iter().filter(|card| card.active_quarantine).count();
    let revoked_cards = cards
        .iter()
        .filter(|card| matches!(card.revocation_status, RevocationStatus::Revoked { .. }))
        .count();
    let _ = record_trust_decision_evidence(
        &project_ledger_dir(Path::new(".")),
        &operation_id,
        observability::evidence_ledger::DecisionKind::Release,
        serde_json::json!({
            "action": "release_local_quarantine",
            "artifact": artifact,
            "operator_id": args.operator_id,
            "reason": args.reason,
            "released_local_quarantines": released_local_quarantines,
            "remaining_quarantines": remaining_quarantines,
            "revoked_cards": revoked_cards,
            "card_hashes": cards.iter().map(|card| &card.card_hash).collect::<Vec<_>>(),
        }),
    );
    let report = serde_json::json!({
        "schema_version": "franken-node/trust-artifact-release-cli/v1",
        "command": "trust.release",
        "artifact": artifact,
        "operation_id": operation_id,
        "operator_id": args.operator_id,
        "reason": args.reason,
        "released_local_quarantines": released_local_quarantines,
        "remaining_quarantines": remaining_quarantines,
        "revoked_cards": revoked_cards,
        "cards": cards,
    });
    emit_json_or_human(&report, args.json, || {
        format!(
            "local quarantine release: artifact={artifact} released={released_local_quarantines} still_quarantined={remaining_quarantines} revoked={revoked_cards}"
        )
    })
}

/// Name the engine containment verdict behind a native exit code in 91..=95
/// (engine_dispatcher's `exit_code_for_containment_severity`), so an operator
/// does not read it as the program's own exit status.
/// The engine's containment verdict encoded in a native exit code (91-95),
/// or `None` for an ordinary program exit status.
pub(crate) fn native_containment_action(
    runtime: &str,
    exit_code: Option<i32>,
) -> Option<&'static str> {
    if runtime != "franken_engine" {
        return None;
    }
    match exit_code? {
        91 => Some("Challenge"),
        92 => Some("Sandbox"),
        93 => Some("Suspend"),
        94 => Some("Terminate"),
        95 => Some("Quarantine"),
        _ => None,
    }
}

pub(crate) fn native_containment_note(
    runtime: &str,
    exit_code: Option<i32>,
    decision: Option<&ops::engine_dispatcher::EngineContainmentDecision>,
) -> Option<String> {
    let action = native_containment_action(runtime, exit_code)?;
    let code = exit_code?;
    let mut note = format!(
        "runtime containment: exit {code} is the engine's containment verdict {action}, not a program exit status"
    );
    if let Some(decision) = decision {
        note.push_str(&format!(
            "\n  why: risk_state={} posterior(benign={} malicious={} anomalous={} unknown={} ppm) selector={} stopping={} guardplane={} instructions={}",
            decision.risk_state,
            decision.posterior_benign_millionths,
            decision.posterior_malicious_millionths,
            decision.posterior_anomalous_millionths,
            decision.posterior_unknown_millionths,
            decision.selector_action,
            decision.stopping_trigger.as_deref().unwrap_or("none"),
            decision.guardplane_last_action.as_deref().unwrap_or("none"),
            decision.instructions_executed,
        ));
    }
    Some(note)
}

pub(crate) fn parse_risk_level_filter(raw: Option<&str>) -> Result<Option<RiskLevel>> {
    let Some(raw_value) = raw else {
        return Ok(None);
    };

    let normalized = raw_value.trim().to_ascii_lowercase().replace('-', "_");
    let level = match normalized.as_str() {
        "low" => RiskLevel::Low,
        "medium" => RiskLevel::Medium,
        "high" => RiskLevel::High,
        "critical" => RiskLevel::Critical,
        _ => {
            anyhow::bail!(
                "invalid --risk `{raw_value}`; expected one of: low, medium, high, critical"
            )
        }
    };
    Ok(Some(level))
}

pub(crate) fn filter_trust_cards_for_trust_command(
    cards: Vec<TrustCard>,
    risk_filter: Option<RiskLevel>,
    revoked_filter: Option<bool>,
) -> Vec<TrustCard> {
    let mut filtered = cards
        .into_iter()
        .filter(|card| {
            let risk_matches = risk_filter
                .map(|risk| card.user_facing_risk_assessment.level == risk)
                .unwrap_or(true);
            let revoked_matches = revoked_filter
                .map(|revoked| {
                    let is_revoked =
                        matches!(&card.revocation_status, RevocationStatus::Revoked { .. });
                    is_revoked == revoked
                })
                .unwrap_or(true);
            risk_matches && revoked_matches
        })
        .collect::<Vec<_>>();

    filtered.sort_by(|left, right| {
        left.extension
            .extension_id
            .cmp(&right.extension.extension_id)
    });
    filtered
}

pub(crate) fn render_trust_card_list(cards: &[TrustCard]) -> String {
    if cards.is_empty() {
        return "no trust cards matched the current filters".to_string();
    }

    let mut lines = Vec::with_capacity(cards.len() + 1);
    lines.push("extension | publisher | cert | reputation | status".to_string());
    for card in cards {
        let status = match &card.revocation_status {
            supply_chain::trust_card::RevocationStatus::Active => "active".to_string(),
            supply_chain::trust_card::RevocationStatus::Revoked { reason, .. } => {
                format!("revoked:{reason}")
            }
        };
        lines.push(format!(
            "{} | {} | {:?} | {}bp ({:?}) | {}",
            card.extension.extension_id,
            card.publisher.publisher_id,
            card.certification_level,
            card.reputation_score_basis_points,
            card.reputation_trend,
            status
        ));
    }
    lines.join("\n")
}

pub(crate) fn render_trust_card_for_trust_command(card: &TrustCard, json: bool) -> Result<String> {
    if json {
        Ok(trust_card_to_json(card)?)
    } else {
        Ok(render_trust_card_human(card))
    }
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustListCliEnvelope<'a> {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) count: usize,
    pub(crate) cards: &'a [TrustCard],
}

pub(crate) fn render_trust_card_list_for_trust_command(
    cards: &[TrustCard],
    json: bool,
) -> Result<String> {
    if json {
        let envelope = TrustListCliEnvelope {
            schema_version: frankenengine_node::schema_versions::TRUST_LIST_CLI,
            command: "trust.list",
            count: cards.len(),
            cards,
        };
        Ok(trust_card_to_json(&envelope)?)
    } else {
        Ok(render_trust_card_list(cards))
    }
}

pub(crate) fn resolve_trust_execution_revocation_target(
    args: &cli::TrustRevokeArgs,
) -> Result<Option<supply_chain::trust_card::ExecutionRevocationTarget>> {
    use supply_chain::trust_card::ExecutionRevocationTarget;

    let targets = usize::from(!args.extension_id.trim().is_empty())
        + usize::from(args.publisher_public_key.is_some())
        + usize::from(args.artifact_sha256.is_some());
    anyhow::ensure!(
        targets != 0,
        "`trust revoke` requires an extension id, --publisher-public-key, or --artifact-sha256"
    );
    anyhow::ensure!(
        targets == 1,
        "`trust revoke` accepts exactly one of an extension id, --publisher-public-key, or --artifact-sha256"
    );
    if let Some(path) = &args.publisher_public_key {
        let bytes = supply_chain::registry_artifact::read_artifact_file(path, 64 * 1024)
            .context("failed reading publisher public key for revocation")?;
        let key = parse_verifying_key_from_blob(&bytes)
            .context("revocation target is not a supported Ed25519 public key")?;
        let key_id = supply_chain::artifact_signing::KeyId::from_verifying_key(&key);
        return Ok(Some(ExecutionRevocationTarget::publisher_key(
            &key_id.to_string(),
        )?));
    }
    if let Some(raw) = &args.artifact_sha256 {
        let digest = raw.strip_prefix("sha256:").unwrap_or(raw);
        anyhow::ensure!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "--artifact-sha256 requires the complete 64-character SHA-256 digest; prefixes are not accepted"
        );
        return Ok(Some(ExecutionRevocationTarget::artifact_sha256(&format!(
            "sha256:{}",
            digest.to_ascii_lowercase()
        ))?));
    }
    Ok(None)
}

/// The project ledger can have a different signer from an explicit export
/// key, or no signer at all. Only refer to an entry the writer committed.
fn trust_receipt_evidence(
    primary: String,
    entry: Option<observability::evidence_ledger::EvidenceEntry>,
) -> Vec<String> {
    let mut refs = vec![primary];
    if let Some(entry) = entry {
        let hash = observability::evidence_ledger::evidence_entry_hash_hex(&entry);
        refs.push(format!("ledger:sha256:{hash}"));
    }
    refs
}

pub(crate) fn revoke_execution_authority_for_trust_command(
    state: &mut TrustCardCliRegistryState,
    target: supply_chain::trust_card::ExecutionRevocationTarget,
    now_secs: u64,
    json: bool,
    export: Option<&crate::ReceiptExportContext>,
) -> Result<()> {
    let revocation = state.registry.revoke_execution_authority(
        target,
        "manual revoke via franken-node trust revoke",
        now_secs,
    )?;
    persist_trust_card_cli_registry(state)?;
    let target_hash =
        supply_chain::registry_artifact::artifact_sha256(&serde_json::to_vec(&revocation.target)?);
    let entry = record_trust_decision_evidence(
        &project_ledger_dir(Path::new(".")),
        &format!(
            "trust-revoke-authority:{target_hash}:{}",
            revocation.revoked_at_secs
        ),
        observability::evidence_ledger::DecisionKind::Deny,
        serde_json::json!({
            "action": "revoke_execution_authority",
            "scope": "project_registry",
            "revocation": &revocation,
        }),
    );
    let report = serde_json::json!({
        "schema_version": "franken-node/trust-execution-revocation-cli/v1",
        "command": "trust.revoke",
        "scope": "project_registry",
        "revoked": true,
        "revocation": &revocation,
    });
    if let Some(ctx) = export {
        export_signed_receipts(
            "revocation",
            "trust-control-plane",
            "Revoked execution authority in the project registry",
            &serde_json::json!({"command": "trust.revoke", "target": &revocation.target}),
            &report,
            trust_receipt_evidence(format!("execution-target:{target_hash}"), entry),
            ctx,
        )
        .context("execution authority revoked but receipt export failed")?;
    }
    emit_json_or_human(&report, json, || {
        format!(
            "execution authority revoked in this project's trust registry: {:?}\n{}",
            revocation.target, revocation.reason,
        )
    })?;
    Ok(())
}

pub(crate) fn revoke_trust_card(
    registry: &mut TrustCardRegistry,
    extension_id: &str,
    now_secs: u64,
) -> Result<TrustCard> {
    let now_rfc3339 = rfc3339_timestamp_from_secs(now_secs);
    registry
        .update(
            extension_id,
            TrustCardMutation {
                certification_level: None,
                revocation_status: Some(RevocationStatus::Revoked {
                    reason: "manual revoke via franken-node trust revoke".to_string(),
                    revoked_at: now_rfc3339.clone(),
                }),
                active_quarantine: Some(true),
                reputation_score_basis_points: None,
                reputation_trend: Some(ReputationTrend::Declining),
                user_facing_risk_assessment: Some(RiskAssessment {
                    level: RiskLevel::Critical,
                    summary: "Revoked by operator action via trust revoke.".to_string(),
                }),
                last_verified_timestamp: Some(now_rfc3339),
                evidence_refs: None, // Demotion/revocation: no new evidence required.
            },
            now_secs,
            "trace-cli-trust-revoke",
        )
        .map_err(|err| match err {
            TrustCardError::NotFound(missing_extension_id) => {
                trust_card_not_found_error(&missing_extension_id).into()
            }
            other => anyhow::anyhow!(other.to_string()),
        })
}

pub(crate) const MIN_SHA256_PREFIX_LEN: usize = 8;
pub(crate) const SHA256_HEX_LEN: usize = 64;

pub(crate) fn normalize_sha256_prefix(input: &str, field: &str) -> Result<Option<String>> {
    let trimmed = input.trim();
    if !trimmed.starts_with("sha256:") {
        return Ok(None);
    }

    let suffix = &trimmed["sha256:".len()..];
    if suffix.len() < MIN_SHA256_PREFIX_LEN {
        anyhow::bail!(
            "{field} sha256 prefix must include at least {MIN_SHA256_PREFIX_LEN} hex characters"
        );
    }
    if suffix.len() > SHA256_HEX_LEN {
        anyhow::bail!("{field} sha256 digest must be at most {SHA256_HEX_LEN} hex characters");
    }
    if !suffix.chars().all(|ch| ch.is_ascii_hexdigit()) {
        anyhow::bail!("{field} sha256 digest must be hex");
    }

    Ok(Some(format!("sha256:{}", suffix.to_ascii_lowercase())))
}

pub(crate) fn quarantine_trust_cards(
    registry: &mut TrustCardRegistry,
    artifact: &str,
    now_secs: u64,
) -> Result<Vec<TrustCard>> {
    let now_rfc3339 = rfc3339_timestamp_from_secs(now_secs);
    let mut targets = Vec::new();
    let artifact = artifact.trim();
    if artifact.is_empty() {
        anyhow::bail!("artifact must not be empty");
    }
    let sha256_prefix = normalize_sha256_prefix(artifact, "artifact")?;

    let direct_match = registry
        .read(artifact, now_secs, "trace-cli-trust-quarantine-lookup")
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    if let Some(card) = direct_match {
        targets.push(card.extension.extension_id);
    } else if let Some(prefix) = sha256_prefix {
        targets = registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-cli-trust-quarantine-list",
                now_secs,
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
            .into_iter()
            .filter(|card| {
                card.provenance_summary.artifact_hashes.iter().any(|hash| {
                    crate::security::constant_time::ct_eq(hash, &prefix)
                        || hash.starts_with(&prefix)
                })
            })
            .map(|card| card.extension.extension_id)
            .collect();
    } else {
        anyhow::bail!(
            "artifact `{artifact}` did not match a trust card extension id; use extension id or sha256:<hex> prefix (>= {MIN_SHA256_PREFIX_LEN} chars)"
        );
    }

    if targets.is_empty() {
        anyhow::bail!("no trust cards available for quarantine");
    }

    let mut updates = Vec::new();
    for extension_id in targets {
        let updated = registry
            .update(
                &extension_id,
                TrustCardMutation {
                    certification_level: None,
                    revocation_status: None,
                    active_quarantine: Some(true),
                    reputation_score_basis_points: None,
                    reputation_trend: None,
                    user_facing_risk_assessment: None,
                    last_verified_timestamp: Some(now_rfc3339.clone()),
                    evidence_refs: None, // Quarantine: no new evidence required.
                },
                now_secs,
                "trace-cli-trust-quarantine",
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        updates.push(updated);
    }

    updates.sort_by(|left, right| {
        left.extension
            .extension_id
            .cmp(&right.extension.extension_id)
    });
    Ok(updates)
}

pub(crate) fn trust_sync_cli_report(
    cards: &[TrustCard],
    sync_report: &TrustCardSyncReport,
    audit_report: &TrustSyncAuditRefreshReport,
    force: bool,
) -> TrustSyncCliReport {
    let revoked = cards
        .iter()
        .filter(|card| matches!(card.revocation_status, RevocationStatus::Revoked { .. }))
        .count();
    let quarantined = cards.iter().filter(|card| card.active_quarantine).count();
    let critical = cards
        .iter()
        .filter(|card| card.user_facing_risk_assessment.level == RiskLevel::Critical)
        .count();
    TrustSyncCliReport {
        schema_version: TRUST_SYNC_CLI_SCHEMA_VERSION,
        command: "trust.sync",
        force,
        cards: cards.len(),
        refreshed: audit_report.refreshed_count,
        vulnerabilities: audit_report.vulnerabilities_found,
        network_errors: audit_report.network_errors,
        risk_lowering_rejections: audit_report.risk_lowering_rejections,
        incomplete_version_scopes: audit_report.incomplete_version_scopes,
        revocation_frontier_block_reason: trust_sync_frontier_block_reason(force, audit_report),
        cache_hits: sync_report.cache_hits,
        cache_misses: sync_report.cache_misses,
        stale_refreshes: sync_report.stale_refreshes,
        forced_refreshes: sync_report.forced_refreshes,
        revoked,
        quarantined,
        critical_risk: critical,
        warnings: audit_report.warnings.clone(),
    }
}

pub(crate) fn render_trust_sync_summary_from_report(report: &TrustSyncCliReport) -> String {
    format!(
        "trust sync completed: force={} cards={} refreshed={} vulnerabilities={} network_errors={} risk_lowering_rejections={} incomplete_version_scopes={} cache_hits={} cache_misses={} stale_refreshes={} forced_refreshes={} revoked={} quarantined={} critical_risk={}",
        report.force,
        report.cards,
        report.refreshed,
        report.vulnerabilities,
        report.network_errors,
        report.risk_lowering_rejections,
        report.incomplete_version_scopes,
        report.cache_hits,
        report.cache_misses,
        report.stale_refreshes,
        report.forced_refreshes,
        report.revoked,
        report.quarantined,
        report.critical_risk
    )
}

/// A successful individual query proves freshness only for its complete scope.
/// A refusal or an uncovered retained version prevents the aggregate frontier
/// from advancing even when every HTTP request succeeded.
pub(crate) fn trust_sync_frontier_block_reason(
    force: bool,
    report: &TrustSyncAuditRefreshReport,
) -> Option<String> {
    let mut reasons = Vec::new();
    if !force {
        reasons.push("a forced network refresh is required".to_owned());
    }
    if report.network_errors > 0 {
        reasons.push(format!(
            "{} network or refresh error(s)",
            report.network_errors
        ));
    }
    if report.risk_lowering_rejections > 0 {
        reasons.push(format!(
            "{} OSV clearance rejection(s)",
            report.risk_lowering_rejections
        ));
    }
    if report.incomplete_version_scopes > 0 {
        reasons.push(format!(
            "{} trust card(s) have incomplete version scope",
            report.incomplete_version_scopes
        ));
    }
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

pub(crate) fn trust_sync_card_needs_network_refresh(
    card: &TrustCard,
    now_secs: u64,
    cache_ttl_secs: u64,
    force: bool,
) -> bool {
    if force {
        return true;
    }

    chrono::DateTime::parse_from_rfc3339(&card.last_verified_timestamp)
        .ok()
        .and_then(|timestamp| u64::try_from(timestamp.timestamp()).ok())
        .map(|verified_secs| now_secs.saturating_sub(verified_secs) >= cache_ttl_secs)
        .unwrap_or(true)
}

pub(crate) fn refresh_trust_sync_audit_with<F>(
    state: &mut TrustCardCliRegistryState,
    now_secs: u64,
    force: bool,
    mut fetcher: F,
) -> TrustSyncAuditRefreshReport
where
    F: FnMut(&str, Option<&str>) -> Result<TrustScanAuditMetadata>,
{
    use supply_chain::trust_card::OsvRiskRefreshOutcome;

    let cards = match state.registry.list(
        &TrustCardListFilter::empty(),
        "trace-cli-trust-sync-refresh",
        now_secs,
    ) {
        Ok(cards) => cards,
        Err(err) => {
            return TrustSyncAuditRefreshReport {
                network_errors: 1,
                warnings: vec![format!(
                    "failed listing trust cards for sync refresh: {err}"
                )],
                ..TrustSyncAuditRefreshReport::default()
            };
        }
    };

    let mut report = TrustSyncAuditRefreshReport::default();

    for card in cards {
        let Some(package_name) = card.extension.extension_id.strip_prefix("npm:") else {
            continue;
        };
        if !trust_sync_card_needs_network_refresh(&card, now_secs, state.cache_ttl_secs, force) {
            continue;
        }
        if !card.osv_scope_covered_by_card_version() {
            report.incomplete_version_scopes = report.incomplete_version_scopes.saturating_add(1);
            report.warnings.push(format!(
                "{}@{}: a single-version OSV refresh does not cover the retained version scope or unresolved placements; findings are retained, but this sync cannot advance the revocation frontier",
                package_name, card.extension.version
            ));
        }

        match fetcher(package_name, Some(card.extension.version.as_str())) {
            Ok(audit_metadata) => {
                match state.registry.refresh_osv_risk(
                    &card.extension.extension_id,
                    &audit_metadata.vulnerability_ids,
                    audit_metadata.risk_lowering_authenticated,
                    now_secs,
                    "trace-cli-trust-sync-refresh",
                ) {
                    Ok(OsvRiskRefreshOutcome::Updated(_)) => {
                        report.refreshed_count = report.refreshed_count.saturating_add(1);
                        report.vulnerabilities_found = report
                            .vulnerabilities_found
                            .saturating_add(audit_metadata.vulnerability_ids.len());
                    }
                    Ok(OsvRiskRefreshOutcome::ClearanceRefused) => {
                        report.risk_lowering_rejections =
                            report.risk_lowering_rejections.saturating_add(1);
                        report.warnings.push(format!(
                            "{}@{}: OSV refresh cannot clear active vulnerability evidence without complete authenticated exact-version evidence, including when independent risk masks its level",
                            package_name, card.extension.version
                        ));
                    }
                    Err(err) => {
                        report.network_errors = report.network_errors.saturating_add(1);
                        report.warnings.push(format!(
                            "{}: failed applying OSV refresh result: {}",
                            card.extension.extension_id, err
                        ));
                    }
                }
            }
            Err(err) => {
                report.network_errors = report.network_errors.saturating_add(1);
                report.warnings.push(format!(
                    "{}@{}: {}",
                    package_name, card.extension.version, err
                ));
            }
        }
    }

    report
}

pub(crate) fn dispatch_trust_command(sub: TrustCommand) -> Result<()> {
    match sub {
        TrustCommand::Card(args) => {
            if args.extension_id.trim().is_empty() {
                return trust_fail(
                    "trust.card",
                    args.json,
                    "`trust card` requires an extension id",
                );
            }
            let now_secs = now_unix_secs();
            let trace_id = "trace-cli-trust-card";
            let identity = trust_card_cli_identity();
            let trace = trust_card_cli_trace(trace_id);
            let mut state = match trust_card_cli_registry(now_secs) {
                Ok(state) => state,
                Err(err) => return trust_fail("trust.card", args.json, err),
            };
            let response = match get_trust_card(
                &identity,
                &trace,
                &mut state.registry,
                &args.extension_id,
                now_secs,
            ) {
                Ok(response) => response,
                Err(err) => return trust_fail("trust.card", args.json, err),
            };
            let card = match response.data {
                Some(card) => card,
                None => {
                    return trust_fail(
                        "trust.card",
                        args.json,
                        trust_card_not_found_error(&args.extension_id),
                    );
                }
            };
            println!("{}", render_trust_card_for_trust_command(&card, args.json)?);
        }
        TrustCommand::List(args) => {
            let risk_filter = match parse_risk_level_filter(args.risk.as_deref()) {
                Ok(filter) => filter,
                Err(err) => return trust_fail("trust.list", args.json, err),
            };
            let mut state = match trust_card_cli_registry(now_unix_secs()) {
                Ok(state) => state,
                Err(err) => return trust_fail("trust.list", args.json, err),
            };
            let cards = match state.registry.list(
                &TrustCardListFilter::empty(),
                "trace-cli-trust-list",
                now_unix_secs(),
            ) {
                Ok(cards) => cards,
                Err(err) => {
                    return trust_fail("trust.list", args.json, anyhow::anyhow!(err.to_string()));
                }
            };
            let filtered = filter_trust_cards_for_trust_command(cards, risk_filter, args.revoked);
            println!(
                "{}",
                render_trust_card_list_for_trust_command(&filtered, args.json)?
            );
        }
        TrustCommand::Scan(args) => {
            let project_root = args
                .project_path
                .as_deref()
                .unwrap_or_else(|| Path::new("."));
            let report = match run_trust_scan_with_offline_registry(
                project_root,
                args.deep,
                args.audit,
                args.refresh,
                args.offline_registry_dir.as_deref(),
            ) {
                Ok(report) => report,
                Err(err) => return trust_fail("trust.scan", args.json, err),
            };
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render_trust_scan_human(&report));
            }
        }
        TrustCommand::Observe(args) => {
            if let Err(err) = trust_observe_cli::handle(&args) {
                return trust_fail("trust.observe", args.json, err);
            }
        }
        TrustCommand::Revoke(args) => {
            let execution_target = match resolve_trust_execution_revocation_target(&args) {
                Ok(target) => target,
                Err(err) => return trust_fail("trust.revoke", args.json, err),
            };
            // Prepare receipt export context upfront - fails immediately if receipt export
            // is requested but signing material is unavailable (sign-or-fail).
            let receipt_export_ctx = match prepare_receipt_export_context(
                args.receipt_out.as_deref(),
                args.receipt_summary_out.as_deref(),
                args.receipt_signing_key.as_deref(),
            ) {
                Ok(ctx) => ctx,
                Err(err) => return trust_fail("trust.revoke", args.json, err),
            };
            if let (Some(ctx), Some(key)) = (&receipt_export_ctx, &args.publisher_public_key)
                && let Err(err) = ctx.protect(key)
            {
                return trust_fail("trust.revoke", args.json, err);
            }
            let now_secs = now_unix_secs();
            let mut state = match trust_card_cli_registry(now_secs) {
                Ok(state) => state,
                Err(err) => return trust_fail("trust.revoke", args.json, err),
            };
            if let Some(target) = execution_target {
                if let Err(err) = revoke_execution_authority_for_trust_command(
                    &mut state,
                    target,
                    now_secs,
                    args.json,
                    receipt_export_ctx.as_ref(),
                ) {
                    return trust_fail("trust.revoke", args.json, err);
                }
            } else {
                let card =
                    match revoke_trust_card(&mut state.registry, &args.extension_id, now_secs) {
                        Ok(card) => card,
                        Err(err) => return trust_fail("trust.revoke", args.json, err),
                    };
                if let Err(err) = persist_trust_card_cli_registry(&state) {
                    return trust_fail("trust.revoke", args.json, err);
                }
                let entry = record_trust_decision_evidence(
                    &project_ledger_dir(Path::new(".")),
                    &format!(
                        "trust-revoke:{}:v{}",
                        card.extension.extension_id, card.trust_card_version
                    ),
                    observability::evidence_ledger::DecisionKind::Deny,
                    serde_json::json!({
                        "action": "revoke",
                        "extension_id": card.extension.extension_id,
                        "version": card.extension.version,
                        "trust_card_version": card.trust_card_version,
                        "card_hash": card.card_hash,
                    }),
                );
                if let Some(ref ctx) = receipt_export_ctx
                    && let Err(err) = export_signed_receipts(
                        "revocation",
                        "trust-control-plane",
                        "Revoked the extension in the project registry",
                        &serde_json::json!({
                            "command": "trust.revoke",
                            "extension_id": args.extension_id,
                        }),
                        &card,
                        trust_receipt_evidence(
                            format!("trust-card:sha256:{}", card.card_hash),
                            entry,
                        ),
                        ctx,
                    )
                {
                    return trust_fail(
                        "trust.revoke",
                        args.json,
                        err.context("extension revoked but receipt export failed"),
                    );
                }
                println!("{}", render_trust_card_for_trust_command(&card, args.json)?);
            }
        }
        TrustCommand::Quarantine(args) => {
            if args.artifact.trim().is_empty() {
                return trust_fail(
                    "trust.quarantine",
                    args.json,
                    "`trust quarantine` requires --artifact",
                );
            }
            // Prepare receipt export context upfront - fails immediately if receipt export
            // is requested but signing material is unavailable (sign-or-fail).
            let receipt_export_ctx = match prepare_receipt_export_context(
                args.receipt_out.as_deref(),
                args.receipt_summary_out.as_deref(),
                args.receipt_signing_key.as_deref(),
            ) {
                Ok(ctx) => ctx,
                Err(err) => return trust_fail("trust.quarantine", args.json, err),
            };
            let now_secs = now_unix_secs();
            let mut state = match trust_card_cli_registry(now_secs) {
                Ok(state) => state,
                Err(err) => return trust_fail("trust.quarantine", args.json, err),
            };
            let updates =
                match quarantine_trust_cards(&mut state.registry, &args.artifact, now_secs) {
                    Ok(updates) => updates,
                    Err(err) => return trust_fail("trust.quarantine", args.json, err),
                };
            let (fleet_incident_id, transport, control_plane_url) =
                match append_trust_quarantine_action(Path::new("."), &args.artifact, updates.len())
                {
                    Ok(publication) => publication,
                    Err(err) => return trust_fail("trust.quarantine", args.json, err),
                };
            if let Err(err) = persist_trust_card_cli_registry(&state) {
                return trust_fail("trust.quarantine", args.json, err);
            }
            let entry = record_trust_decision_evidence(
                &project_ledger_dir(Path::new(".")),
                &format!("trust-quarantine:{fleet_incident_id}"),
                observability::evidence_ledger::DecisionKind::Quarantine,
                serde_json::json!({
                    "action": "quarantine",
                    "artifact": args.artifact,
                    "fleet_incident_id": fleet_incident_id,
                    "transport": transport.label(),
                    "live_control_plane": transport.live(),
                    "activated_source": transport.activated_source(),
                    "control_plane_url": control_plane_url,
                    "affected_extensions": updates
                        .iter()
                        .map(|card| card.extension.extension_id.clone())
                        .collect::<Vec<_>>(),
                }),
            );
            let report = TrustQuarantineCliReport {
                schema_version: TRUST_QUARANTINE_CLI_SCHEMA_VERSION,
                command: "trust.quarantine",
                artifact: args.artifact.as_str(),
                affected_cards: updates.len(),
                fleet_incident_id: fleet_incident_id.as_str(),
                transport: transport.label(),
                live_control_plane: transport.live(),
                activated_source: transport.activated_source(),
                control_plane_url: control_plane_url.as_deref(),
                cards: &updates,
            };
            if let Some(ref ctx) = receipt_export_ctx
                && let Err(err) = export_signed_receipts(
                    "quarantine",
                    "trust-control-plane",
                    "Quarantined the artifact and published the fleet action",
                    &serde_json::json!({"command": "trust.quarantine", "artifact": args.artifact}),
                    &report,
                    trust_receipt_evidence(format!("fleet-incident:{fleet_incident_id}"), entry),
                    ctx,
                )
            {
                return trust_fail(
                    "trust.quarantine",
                    args.json,
                    err.context("quarantine applied but receipt export failed"),
                );
            }
            emit_json_or_human(&report, args.json, || {
                format!(
                    "quarantine applied: artifact={} affected_cards={}\n{}-transport incident={}\ntransport={} live_control_plane={}{}\n{}",
                    report.artifact,
                    report.affected_cards,
                    report.transport,
                    report.fleet_incident_id,
                    report.transport,
                    report.live_control_plane,
                    report
                        .control_plane_url
                        .map_or_else(String::new, |url| format!(" control_plane_url={url}")),
                    render_trust_card_list(&updates)
                )
            })?;
        }
        TrustCommand::Release(args) => {
            if let Err(err) = handle_trust_release_command(&args) {
                if args.json {
                    emit_trust_release_error_json(&err.to_string())?;
                    fail_closed_after_json();
                }
                return Err(err);
            }
        }
        TrustCommand::Graph(args) => {
            let report = match trust_graph_report(&args) {
                Ok(report) => report,
                Err(err) => return trust_fail("trust.graph", args.json, err),
            };
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render_trust_graph_human(&report));
            }
        }
        TrustCommand::Sync(args) => {
            let now_secs = now_unix_secs();
            let mut state = match trust_card_cli_registry(now_secs) {
                Ok(state) => state,
                Err(err) => return trust_fail("trust.sync", args.json, err),
            };
            let sync_report =
                match state
                    .registry
                    .sync_cache(now_secs, "trace-cli-trust-sync", args.force)
                {
                    Ok(report) => report,
                    Err(err) => {
                        return trust_fail(
                            "trust.sync",
                            args.json,
                            anyhow::anyhow!(err.to_string()),
                        );
                    }
                };
            let audit_report = refresh_trust_sync_audit_with(
                &mut state,
                now_secs,
                args.force,
                fetch_trust_scan_audit_metadata,
            );
            if audit_report.refreshed_count > 0
                && let Err(err) = persist_trust_card_cli_registry(&state)
            {
                return trust_fail("trust.sync", args.json, err);
            }
            // The revocation frontier advances only on a forced refresh in
            // which every trust signal was fetched from the network without
            // error and without a clearance refusal or uncovered retained
            // version scope. Narrow answers cannot certify wider freshness
            // (bd-reality-20260923-26n9r.1).
            let frontier_block_reason = trust_sync_frontier_block_reason(args.force, &audit_report);
            if frontier_block_reason.is_none() {
                if let Err(err) =
                    supply_chain::trust_card_registry_store::record_revocation_frontier(
                        &state.path,
                        &state.trust_config,
                        now_secs,
                        &format!(
                            "trust sync --force ({} trust card(s) refreshed from the network, 0 network errors, 0 clearance rejections, complete version scopes)",
                            audit_report.refreshed_count
                        ),
                    )
                {
                    return trust_fail("trust.sync", args.json, anyhow::anyhow!(err.to_string()));
                }
            } else if !args.json
                && let Some(reason) = frontier_block_reason
            {
                eprintln!("note: revocation frontier not advanced: {reason}");
            }
            for warning in &audit_report.warnings {
                eprintln!("warning: {warning}");
            }
            let cards = match state.registry.list(
                &TrustCardListFilter::empty(),
                "trace-cli-trust-sync",
                now_secs,
            ) {
                Ok(cards) => cards,
                Err(err) => {
                    return trust_fail("trust.sync", args.json, anyhow::anyhow!(err.to_string()));
                }
            };
            let report = trust_sync_cli_report(&cards, &sync_report, &audit_report, args.force);
            emit_json_or_human(&report, args.json, || {
                render_trust_sync_summary_from_report(&report)
            })?;
        }
        TrustCommand::ZkAttest(args) => {
            if let Err(err) = handle_trust_zk_attest(&args) {
                return trust_fail("trust.zk-attest", args.json, err);
            }
        }
        TrustCommand::VefProve(args) => {
            if let Err(err) = handle_trust_vef_prove(&args) {
                return trust_fail("trust.vef-prove", args.json, err);
            }
        }
        TrustCommand::ResolutionReceipt(args) => {
            if let Err(err) = handle_trust_resolution_receipt(&args) {
                return trust_fail("trust.resolution-receipt", args.json, err);
            }
        }
        TrustCommand::EcosystemTelemetry(args) => {
            if let Err(err) = handle_trust_ecosystem_telemetry(&args) {
                return trust_fail("trust.ecosystem-telemetry", args.json, err);
            }
        }
        TrustCommand::GovernanceAudit(args) => {
            if let Err(err) = handle_trust_governance_audit(&args) {
                return trust_fail("trust.governance-audit", args.json, err);
            }
        }
        TrustCommand::FabricConvergenceAudit(args) => {
            if let Err(err) = handle_trust_fabric_convergence_audit(&args) {
                return trust_fail("trust.fabric-convergence-audit", args.json, err);
            }
        }
        TrustCommand::ProvenanceAndCohortAudit(args) => {
            if let Err(err) = handle_trust_provenance_and_cohort_audit(&args) {
                return trust_fail("trust.provenance-and-cohort-audit", args.json, err);
            }
        }
        TrustCommand::SignDeclassification(args) => {
            if let Err(err) = handle_trust_sign_declassification(&args) {
                return trust_fail("trust.sign-declassification", args.json, err);
            }
        }
        TrustCommand::CalibrateConformal(args) => {
            if let Err(err) = handle_trust_calibrate_conformal(&args) {
                return trust_fail("trust.calibrate-conformal", args.json, err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod trust_command_tests {
    use super::*;

    #[test]
    fn parse_risk_level_filter_accepts_supported_values() {
        assert_eq!(
            parse_risk_level_filter(Some("low")).expect("parse low"),
            Some(RiskLevel::Low)
        );
        assert_eq!(
            parse_risk_level_filter(Some("MEDIUM")).expect("parse medium"),
            Some(RiskLevel::Medium)
        );
        assert_eq!(
            parse_risk_level_filter(Some("high")).expect("parse high"),
            Some(RiskLevel::High)
        );
        assert_eq!(
            parse_risk_level_filter(Some("critical")).expect("parse critical"),
            Some(RiskLevel::Critical)
        );
        let err = parse_risk_level_filter(Some("critical-risk")).expect_err("invalid");
        assert!(
            err.to_string()
                .contains("expected one of: low, medium, high, critical")
        );
    }

    #[test]
    fn parse_risk_level_filter_rejects_unknown_value() {
        let err = parse_risk_level_filter(Some("severe")).expect_err("invalid risk");
        assert!(
            err.to_string()
                .contains("expected one of: low, medium, high, critical")
        );
    }

    #[test]
    fn parse_risk_level_filter_handles_absent_value() {
        assert!(parse_risk_level_filter(None).expect("none").is_none());
    }

    #[test]
    fn trust_card_positive_flow_renders_selected_card() {
        let now_secs = 1_700_000_010;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let card = registry
            .read("npm:@acme/auth-guard", now_secs, "trace-test-trust-card")
            .expect("read should succeed")
            .expect("trust card should exist");

        let rendered = render_trust_card_human(&card);

        assert!(rendered.contains("extension: npm:@acme/auth-guard@"));
        assert!(rendered.contains("revocation: active"));
        assert!(rendered.contains("quarantine: false"));
    }

    #[test]
    fn trust_card_missing_input_reports_scan_recovery_command() {
        let err = trust_card_not_found_error("npm:@missing/package").to_string();

        assert!(err.contains("trust card not found: npm:@missing/package"));
        assert!(err.contains("franken-node trust scan ."));
    }

    #[test]
    fn trust_list_filters_by_risk_and_revocation_status() {
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_unix_secs()).expect("fixture registry");
        let cards = registry
            .list(&TrustCardListFilter::empty(), "trace-test", now_unix_secs())
            .expect("list");

        let critical_revoked = filter_trust_cards_for_trust_command(
            cards.clone(),
            Some(RiskLevel::Critical),
            Some(true),
        );
        assert_eq!(critical_revoked.len(), 1);
        assert_eq!(
            critical_revoked[0].extension.extension_id,
            "npm:@beta/telemetry-bridge"
        );
        assert!(matches!(
            &critical_revoked[0].revocation_status,
            RevocationStatus::Revoked { .. }
        ));

        let low_active =
            filter_trust_cards_for_trust_command(cards, Some(RiskLevel::Low), Some(false));
        assert_eq!(low_active.len(), 1);
        assert_eq!(low_active[0].extension.extension_id, "npm:@acme/auth-guard");
        assert!(matches!(
            &low_active[0].revocation_status,
            RevocationStatus::Active
        ));
    }

    #[test]
    fn trust_list_positive_flow_renders_sorted_table_with_statuses() {
        let now_secs = 1_700_000_011;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let cards = registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-test-trust-list",
                now_secs,
            )
            .expect("list should succeed");

        let rendered =
            render_trust_card_list(&filter_trust_cards_for_trust_command(cards, None, None));

        assert!(rendered.starts_with("extension | publisher | cert | reputation | status"));
        assert!(rendered.contains("npm:@acme/auth-guard"));
        assert!(rendered.contains("npm:@beta/telemetry-bridge"));
        assert!(rendered.contains("revoked:"));
    }

    #[test]
    fn trust_card_json_flow_renders_canonical_card_json() -> Result<()> {
        let now_secs = 1_700_000_012;
        let mut registry = supply_chain::trust_card::fixture_registry(now_secs)?;
        let card = registry
            .read(
                "npm:@acme/auth-guard",
                now_secs,
                "trace-test-trust-card-json",
            )?
            .ok_or_else(|| anyhow::anyhow!("trust card should exist"))?;

        let rendered = render_trust_card_for_trust_command(&card, true)?;
        let parsed: serde_json::Value = serde_json::from_str(&rendered)?;

        assert_eq!(parsed["schema_version"], "1.0.0");
        assert_eq!(parsed["extension"]["extension_id"], "npm:@acme/auth-guard");
        assert!(!rendered.contains("extension | publisher | cert"));
        Ok(())
    }

    fn write_trust_scan_test_config(project_root: &Path) {
        let mut cfg = config::Config::for_profile(Profile::Balanced);
        cfg.trust.registry_signing_key =
            Some(BASE64_STANDARD.encode(b"franken-node-trust-card-registry-key-v1"));
        cfg.security
            .authorized_api_keys
            .insert("test-api-key".to_string());
        std::fs::write(
            project_root.join("franken_node.toml"),
            cfg.to_toml().expect("serialize trust scan test config"),
        )
        .expect("write trust scan test config");
    }

    #[test]
    fn trust_list_json_flow_renders_filtered_card_array_json() -> Result<()> {
        let now_secs = 1_700_000_013;
        let mut registry = supply_chain::trust_card::fixture_registry(now_secs)?;
        let cards = registry.list(
            &TrustCardListFilter::empty(),
            "trace-test-trust-list-json",
            now_secs,
        )?;
        let filtered =
            filter_trust_cards_for_trust_command(cards, Some(RiskLevel::Critical), Some(true));

        let rendered = render_trust_card_list_for_trust_command(&filtered, true)?;
        let parsed: serde_json::Value = serde_json::from_str(&rendered)?;

        assert_eq!(
            parsed["schema_version"],
            frankenengine_node::schema_versions::TRUST_LIST_CLI
        );
        assert_eq!(parsed["command"], "trust.list");
        assert_eq!(parsed["count"], 1);
        let items = parsed["cards"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("trust list json should wrap cards array"))?;
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0]["extension"]["extension_id"],
            "npm:@beta/telemetry-bridge"
        );
        assert_eq!(
            items[0]["schema_version"],
            frankenengine_node::schema_versions::TRUST_CARD_SCHEMA
        );
        assert!(
            frankenengine_node::operator_json_contracts::validate_operator_json_value(
                frankenengine_node::operator_json_contracts::OperatorJsonSurface::TrustListReport,
                &parsed,
            )
            .is_ok()
        );
        assert!(!rendered.contains("extension | publisher | cert"));

        let empty_rendered = render_trust_card_list_for_trust_command(&[], true)?;
        let empty_parsed: serde_json::Value = serde_json::from_str(&empty_rendered)?;
        assert_eq!(
            empty_parsed["schema_version"],
            frankenengine_node::schema_versions::TRUST_LIST_CLI
        );
        assert_eq!(empty_parsed["command"], "trust.list");
        assert_eq!(empty_parsed["count"], 0);
        assert_eq!(empty_parsed["cards"], serde_json::json!([]));
        assert!(
            frankenengine_node::operator_json_contracts::validate_operator_json_value(
                frankenengine_node::operator_json_contracts::OperatorJsonSurface::TrustListReport,
                &empty_parsed,
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn trust_scan_positive_flow_creates_cards_from_manifest_without_network() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_trust_scan_test_config(tmp.path());
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"dependencies":{"left-pad":"1.3.0"},"devDependencies":{"@acme/tool":"^2.0.0"}}"#,
        )
        .expect("write package manifest");

        let report =
            run_trust_scan(tmp.path(), false, false, false).expect("trust scan should succeed");

        assert_eq!(report.command, "trust_scan");
        assert_eq!(report.scanned_dependencies, 2);
        assert_eq!(report.created_cards, 2);
        assert_eq!(report.skipped_existing, 0);
        assert!(report.warnings.is_empty());
        assert!(
            report
                .items
                .iter()
                .any(|item| item.extension_id == "npm:left-pad")
        );
        assert!(
            supply_chain::trust_card_registry_store::durable_store_path(
                &supply_chain::trust_card_registry_store::registry_snapshot_path(tmp.path())
            )
            .is_file()
        );
    }

    #[test]
    fn trust_scan_deep_fetch_denies_token_without_network_egress_scope() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x35; 32]);
        let verifying_key = signing_key.verifying_key();
        let issued_at = now_unix_secs();
        let provider = CapabilityProvider::with_ed25519_signing_key(signing_key);
        let (cap, _) = provider
            .issue(
                "trust-scan-test",
                RemoteScope::new(
                    vec![RemoteOperation::TelemetryExport],
                    vec!["https://telemetry.example.com".to_string()],
                ),
                issued_at,
                3_600,
                true,
                false,
                "trace-trust-scan-issue",
            )
            .expect("issue non-egress token");
        let project = tempfile::tempdir().expect("authority project");
        let mut remote_cap =
            TrustScanRemoteCapContext::for_project(project.path(), verifying_key, Some(cap))
                .expect("project capability context");

        let err = fetch_trust_scan_npm_metadata("left-pad", None, &mut remote_cap)
            .expect_err("trust scan metadata fetch must fail before network egress");
        let remote_cap_err = err
            .downcast_ref::<RemoteCapError>()
            .expect("error should preserve RemoteCap denial");
        assert_eq!(remote_cap_err.code(), "REMOTECAP_SCOPE_DENIED");
    }

    fn trust_scan_egress_test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x28; 32])
    }

    fn trust_scan_egress_test_cap(single_use: bool) -> RemoteCap {
        CapabilityProvider::with_ed25519_signing_key(trust_scan_egress_test_key())
            .issue(
                "trust-scan-live-authority",
                RemoteScope::new(
                    vec![RemoteOperation::NetworkEgress],
                    vec!["https://registry.npmjs.org".to_string()],
                ),
                1_000,
                10,
                true,
                single_use,
                "trace-live-authority",
            )
            .expect("issue signed capability")
            .0
    }

    #[test]
    fn trust_scan_rechecks_selected_project_revocation_before_each_request() {
        let project = tempfile::tempdir().unwrap();
        let unrelated_project = tempfile::tempdir().unwrap();
        let cap = trust_scan_egress_test_cap(false);
        let mut context = TrustScanRemoteCapContext::for_project(
            project.path(),
            trust_scan_egress_test_key().verifying_key(),
            Some(cap.clone()),
        )
        .unwrap();
        let endpoint = "https://registry.npmjs.org/example";
        context.authorize_egress_at(endpoint, 1_001).unwrap();

        revoke_remotecap_cli_token_at(
            &unrelated_project.path().join(remotecap_cli_state_path()),
            cap.token_id(),
        )
        .unwrap();
        context.authorize_egress_at(endpoint, 1_002).unwrap();

        revoke_remotecap_cli_token_at(&context.state_path, cap.token_id()).unwrap();
        let error = context.authorize_egress_at(endpoint, 1_003).unwrap_err();
        assert!(is_remote_cap_denial(&error));
        assert!(matches!(
            error.downcast_ref::<RemoteCapError>(),
            Some(RemoteCapError::Revoked { .. })
        ));
        assert!(
            TrustScanRemoteCapContext::for_project(
                project.path(),
                trust_scan_egress_test_key().verifying_key(),
                Some(cap),
            )
            .is_err()
        );
    }

    #[test]
    fn trust_scan_checks_expiry_at_each_request_time() {
        let project = tempfile::tempdir().unwrap();
        let mut context = TrustScanRemoteCapContext::for_project(
            project.path(),
            trust_scan_egress_test_key().verifying_key(),
            Some(trust_scan_egress_test_cap(false)),
        )
        .unwrap();
        let endpoint = "https://registry.npmjs.org/example";
        context.authorize_egress_at(endpoint, 1_009).unwrap();
        let error = context.authorize_egress_at(endpoint, 1_010).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<RemoteCapError>(),
            Some(RemoteCapError::Expired {
                now_epoch_secs: 1_010,
                expires_at_epoch_secs: 1_010,
            })
        ));
        // The production entry point obtains the current clock, rather than
        // retaining the timestamp at which the context was created.
        let error = context.authorize_egress(endpoint).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<RemoteCapError>(),
            Some(RemoteCapError::Expired { .. })
        ));
    }

    #[test]
    fn trust_scan_single_use_replay_is_bound_to_the_selected_project() {
        let project = tempfile::tempdir().unwrap();
        let cap = trust_scan_egress_test_cap(true);
        let endpoint = "https://registry.npmjs.org/example";
        {
            let mut context = TrustScanRemoteCapContext::for_project(
                project.path(),
                trust_scan_egress_test_key().verifying_key(),
                Some(cap.clone()),
            )
            .unwrap();
            context.authorize_egress_at(endpoint, 1_001).unwrap();
        }
        assert!(
            project
                .path()
                .join(remotecap_cli_replay_store_path())
                .is_dir()
        );
        let mut restarted = TrustScanRemoteCapContext::for_project(
            project.path(),
            trust_scan_egress_test_key().verifying_key(),
            Some(cap),
        )
        .unwrap();
        let error = restarted.authorize_egress_at(endpoint, 1_002).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<RemoteCapError>(),
            Some(RemoteCapError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn trust_scan_authority_read_failure_remains_an_authorization_denial() {
        let project = tempfile::tempdir().unwrap();
        let mut context = TrustScanRemoteCapContext::for_project(
            project.path(),
            trust_scan_egress_test_key().verifying_key(),
            Some(trust_scan_egress_test_cap(false)),
        )
        .unwrap();
        context
            .authorize_egress_at("https://registry.npmjs.org/example", 1_001)
            .unwrap();
        // A directory cannot serve as the configured authority database.
        // Preserve any initialized file while making the authority unreadable.
        let database = context.state_path.with_extension("db");
        std::fs::create_dir_all(database.parent().unwrap()).unwrap();
        if database.exists() {
            std::fs::rename(&database, database.with_extension("db.saved")).unwrap();
        }
        std::fs::create_dir(&database).unwrap();
        let mut sampled_clock = false;
        let error = context
            .authorize_egress_with_clock("https://registry.npmjs.org/example", || {
                sampled_clock = true;
                1_002
            })
            .unwrap_err();
        assert!(
            !sampled_clock,
            "sample the request clock only after authority resolves"
        );
        assert!(is_remote_cap_denial(&error));
        assert_eq!(
            error.downcast_ref::<RemoteCapError>(),
            Some(&RemoteCapError::AuthorityStateUnavailable)
        );
        assert!(
            !error
                .to_string()
                .contains(&project.path().display().to_string())
        );
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn trust_scan_http_helpers_refuse_redirects_before_reading_payloads() {
        use std::io::{Read as _, Write as _};

        for post in [false, true] {
            let source = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            source.set_nonblocking(true).unwrap();
            let destination = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            destination.set_nonblocking(true).unwrap();
            let url = format!("http://{}/query", source.local_addr().unwrap());
            let location = format!(
                "http://{}/outside-authority",
                destination.local_addr().unwrap()
            );
            let server = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut stream = loop {
                    match source.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "redirect fixture timed out");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("redirect fixture failed: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut received = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !received.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0, "request ended before its headers");
                    received.extend_from_slice(&buffer[..count]);
                    assert!(received.len() <= 8192, "fixture request is too large");
                }
                let body = r#"{"vulns":[]}"#;
                write!(
                    stream,
                    "HTTP/1.1 303 See Other\r\nLocation: {location}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
            let result = if post {
                trust_scan_http_post_json_body(
                    &url,
                    String::new(),
                    Instant::now() + Duration::from_secs(3),
                    "fixture POST failed",
                    "fixture POST read failed",
                )
            } else {
                trust_scan_http_get_body(&url, "fixture GET failed", "fixture GET read failed")
            };
            server.join().unwrap();
            let error = result.unwrap_err();
            assert!(is_remote_cap_denial(&error));
            assert_eq!(
                error.downcast_ref::<RemoteCapError>(),
                Some(&RemoteCapError::RedirectNotAuthorized)
            );
            assert!(
                matches!(destination.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "redirected {post:?} request must not leave the authorized destination"
            );
        }
    }

    #[test]
    fn trust_scan_rejects_malformed_package_manifest_json() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("package.json"), "{not-json")
            .expect("write malformed package manifest");

        let err =
            run_trust_scan(tmp.path(), false, false, false).expect_err("scan should reject JSON");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("capturing dependencies for trust scan")
                && rendered.contains("package.json"),
            "unexpected error: {rendered}"
        );
    }

    #[test]
    fn trust_scan_second_run_skips_existing_cards() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_trust_scan_test_config(tmp.path());
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}}"#,
        )
        .expect("write package manifest");

        let first =
            run_trust_scan(tmp.path(), false, false, false).expect("first scan should succeed");
        let second =
            run_trust_scan(tmp.path(), false, false, false).expect("second scan should succeed");

        assert_eq!(first.created_cards, 2);
        assert_eq!(first.skipped_existing, 0);
        assert_eq!(second.created_cards, 0);
        assert_eq!(second.skipped_existing, 2);
        assert!(
            second
                .items
                .iter()
                .all(|item| item.status == TrustScanItemStatus::SkippedExisting)
        );
    }

    #[test]
    fn trust_sync_revocation_freshness_gate_triggers_at_ttl_boundary() {
        let now_secs = 1_700_000_120;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let mut revoked_card = registry
            .read(
                "npm:@beta/telemetry-bridge",
                now_secs,
                "trace-test-trust-sync",
            )
            .expect("read should succeed")
            .expect("revoked fixture card should exist");

        assert!(matches!(
            revoked_card.revocation_status,
            RevocationStatus::Revoked { .. }
        ));
        revoked_card.last_verified_timestamp = rfc3339_timestamp_from_secs(now_secs);
        assert!(!trust_sync_card_needs_network_refresh(
            &revoked_card,
            now_secs + 59,
            60,
            false
        ));
        assert!(trust_sync_card_needs_network_refresh(
            &revoked_card,
            now_secs + 60,
            60,
            false
        ));
    }

    #[test]
    fn trust_sync_force_refresh_overrides_fresh_cache() {
        let now_secs = 1_700_000_122;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let mut card = registry
            .read("npm:@acme/auth-guard", now_secs, "trace-test-trust-sync")
            .expect("read should succeed")
            .expect("fixture card should exist");
        card.last_verified_timestamp = rfc3339_timestamp_from_secs(now_secs);

        assert!(!trust_sync_card_needs_network_refresh(
            &card,
            now_secs + 1,
            60,
            false
        ));
        assert!(trust_sync_card_needs_network_refresh(
            &card,
            now_secs + 1,
            60,
            true
        ));
    }

    #[test]
    fn trust_sync_malformed_timestamp_fails_closed_to_refresh() {
        let now_secs = 1_700_000_123;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let mut card = registry
            .read("npm:@acme/auth-guard", now_secs, "trace-test-trust-sync")
            .expect("read should succeed")
            .expect("fixture card should exist");
        card.last_verified_timestamp = "not-a-timestamp".to_string();

        assert!(trust_sync_card_needs_network_refresh(
            &card, now_secs, 60, false
        ));
    }

    #[test]
    fn trust_sync_summary_counts_revoked_quarantined_and_forced_refreshes() {
        let now_secs = 1_700_000_121;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");
        let cards = registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-test-trust-sync",
                now_secs,
            )
            .expect("list should succeed");
        let sync_report = TrustCardSyncReport {
            total_cards: cards.len(),
            cache_hits: 1,
            cache_misses: 2,
            stale_refreshes: 3,
            forced_refreshes: 4,
        };
        let audit_report = TrustSyncAuditRefreshReport {
            refreshed_count: 5,
            vulnerabilities_found: 6,
            network_errors: 7,
            risk_lowering_rejections: 0,
            incomplete_version_scopes: 8,
            warnings: Vec::new(),
        };

        let report = trust_sync_cli_report(&cards, &sync_report, &audit_report, true);
        let rendered = render_trust_sync_summary_from_report(&report);
        let json = serde_json::to_value(&report).unwrap();

        assert!(rendered.contains("force=true"));
        assert!(rendered.contains("refreshed=5"));
        assert!(rendered.contains("vulnerabilities=6"));
        assert!(rendered.contains("network_errors=7"));
        assert!(rendered.contains("incomplete_version_scopes=8"));
        assert!(rendered.contains("forced_refreshes=4"));
        assert!(rendered.contains("revoked=1"));
        assert!(rendered.contains("quarantined=1"));
        assert_eq!(json["incomplete_version_scopes"], 8);
        let reason = json["revocation_frontier_block_reason"].as_str().unwrap();
        assert!(reason.contains("7 network or refresh error(s)"));
        assert!(reason.contains("8 trust card(s) have incomplete version scope"));
    }

    #[test]
    fn trust_revoke_uses_logical_now_secs_for_timestamps() {
        let now_secs = 1_700_000_123;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let card = revoke_trust_card(&mut registry, "npm:@acme/auth-guard", now_secs)
            .expect("revoke should succeed");
        let expected_timestamp = rfc3339_timestamp_from_secs(now_secs);

        assert_eq!(card.last_verified_timestamp, expected_timestamp);
        assert!(matches!(
            &card.revocation_status,
            RevocationStatus::Revoked { revoked_at, .. } if revoked_at == &expected_timestamp
        ));
        assert!(card.active_quarantine);
        assert_eq!(card.reputation_trend, ReputationTrend::Declining);
        assert_eq!(card.user_facing_risk_assessment.level, RiskLevel::Critical);
    }

    #[test]
    fn trust_revoke_rejects_unknown_extension_with_actionable_scan_hint() {
        let now_secs = 1_700_000_124;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let err = revoke_trust_card(&mut registry, "npm:@missing/package", now_secs)
            .expect_err("revoke should reject unknown extension");
        let rendered = err.to_string();

        assert!(rendered.contains("trust card not found: npm:@missing/package"));
        assert!(rendered.contains("franken-node trust scan ."));
    }

    #[test]
    fn trust_quarantine_positive_flow_accepts_extension_id_direct_match() {
        let now_secs = 1_700_000_455;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let updates = quarantine_trust_cards(&mut registry, "npm:@acme/auth-guard", now_secs)
            .expect("quarantine should succeed");

        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].extension.extension_id, "npm:@acme/auth-guard");
        assert!(updates[0].active_quarantine);
    }

    #[test]
    fn trust_quarantine_accepts_uppercase_sha256_prefix() {
        let now_secs = 1_700_000_456;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let updates = quarantine_trust_cards(&mut registry, " sha256:DEADBEEF ", now_secs)
            .expect("quarantine should normalize uppercase prefix");

        assert_eq!(updates.len(), 2);
        assert!(updates.iter().all(|card| {
            card.provenance_summary
                .artifact_hashes
                .iter()
                .any(|hash| hash.starts_with("sha256:deadbeef"))
        }));
    }

    #[test]
    fn trust_quarantine_matches_sha256_prefix_and_uses_logical_now_secs() {
        let now_secs = 1_700_000_456;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let updates = quarantine_trust_cards(&mut registry, "sha256:deadbeef", now_secs)
            .expect("quarantine should succeed");
        let expected_timestamp = rfc3339_timestamp_from_secs(now_secs);

        assert_eq!(updates.len(), 2);
        assert!(updates.iter().all(|card| card.active_quarantine));
        assert!(
            updates
                .iter()
                .all(|card| card.last_verified_timestamp == expected_timestamp)
        );
    }

    #[test]
    fn trust_quarantine_rejects_too_short_sha256_prefix() {
        let now_secs = 1_700_000_500;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let err = quarantine_trust_cards(&mut registry, "sha256:dead", now_secs)
            .expect_err("should reject short prefix");
        assert!(
            err.to_string()
                .contains("sha256 prefix must include at least")
        );
    }

    #[test]
    fn trust_quarantine_rejects_empty_artifact() {
        let now_secs = 1_700_000_502;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let err = quarantine_trust_cards(&mut registry, " \t ", now_secs)
            .expect_err("should reject empty artifact");

        assert!(err.to_string().contains("artifact must not be empty"));
    }

    #[test]
    fn trust_quarantine_rejects_non_hex_sha256_prefix() {
        let now_secs = 1_700_000_501;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture registry");

        let err = quarantine_trust_cards(&mut registry, "sha256:zzzzzzzz", now_secs)
            .expect_err("should reject non-hex prefix");
        assert!(err.to_string().contains("sha256 digest must be hex"));
    }
}
