//! CLI handlers for `franken-node trust-card` (`show`, `export`, `list`, `compare`, `diff`, `reputation`).

use anyhow::Result;
use chrono::Utc;
use frankenengine_node::tools::reputation_graph_apis;
use std::collections::BTreeSet;
use std::path::Path;

use crate::api::{
    self,
    trust_card_routes::{
        Pagination, compare_trust_card_versions, compare_trust_cards, get_trust_card,
        get_trust_cards_by_publisher, list_trust_cards, search_trust_cards,
    },
};
use crate::cli::{TrustCardCommand, TrustCardReputationArgs};
use crate::supply_chain::{
    self,
    trust_card::{
        RevocationStatus, RiskLevel, TrustCard, TrustCardListFilter, render_comparison_human,
        render_trust_card_human, to_canonical_json as trust_card_to_json,
    },
};
use crate::{
    load_project_lockfile_graph, now_unix_secs, render_trust_card_list, trust_card_cli_identity,
    trust_card_cli_registry, trust_card_cli_trace, trust_card_fail, trust_card_not_found_error,
};

pub(crate) fn handle_trust_card_command(command: TrustCardCommand) -> Result<()> {
    let now_secs = now_unix_secs();
    let trace_id = "trace-cli-trust-card";
    let identity = trust_card_cli_identity();
    let trace = trust_card_cli_trace(trace_id);

    match command {
        TrustCardCommand::Show(args) => {
            if args.extension_id.trim().is_empty() {
                anyhow::bail!("`trust-card show` requires an extension id");
            }
            let mut state = trust_card_cli_registry(now_secs)?;
            let response = get_trust_card(
                &identity,
                &trace,
                &mut state.registry,
                &args.extension_id,
                now_secs,
            )?;
            let card = response
                .data
                .ok_or_else(|| trust_card_not_found_error(&args.extension_id))?;
            if args.json {
                println!("{}", trust_card_to_json(&card)?);
            } else {
                println!("{}", render_trust_card_human(&card));
            }
        }
        TrustCardCommand::Export(args) => {
            if args.extension_id.trim().is_empty() {
                anyhow::bail!("`trust-card export` requires an extension id");
            }
            if !args.json {
                anyhow::bail!("`trust-card export` requires `--json`");
            }
            let mut state = trust_card_cli_registry(now_secs)?;
            let response = get_trust_card(
                &identity,
                &trace,
                &mut state.registry,
                &args.extension_id,
                now_secs,
            )?;
            let card = response
                .data
                .ok_or_else(|| trust_card_not_found_error(&args.extension_id))?;
            println!("{}", trust_card_to_json(&card)?);
        }
        TrustCardCommand::List(args) => {
            let mut state = trust_card_cli_registry(now_secs)?;
            let pagination = Pagination {
                page: args.page,
                per_page: args.per_page,
            };
            let response = if let Some(query) = args.query.as_deref() {
                search_trust_cards(&mut state.registry, query, now_secs, trace_id, pagination)?
            } else if let Some(publisher_id) = args.publisher.as_deref() {
                get_trust_cards_by_publisher(
                    &mut state.registry,
                    publisher_id,
                    now_secs,
                    trace_id,
                    pagination,
                )?
            } else {
                list_trust_cards(
                    &identity,
                    &trace,
                    &mut state.registry,
                    &TrustCardListFilter::empty(),
                    now_secs,
                    pagination,
                )?
            };

            if args.json {
                let envelope = TrustCardApiCliEnvelope {
                    schema_version: frankenengine_node::schema_versions::TRUST_CARD_LIST_CLI,
                    command: "trust-card.list",
                    ok: response.ok,
                    data: &response.data,
                    page: response.page.as_ref(),
                };
                println!("{}", trust_card_to_json(&envelope)?);
            } else {
                println!("{}", render_trust_card_list(&response.data));
            }
        }
        TrustCardCommand::Compare(args) => {
            if args.left_extension_id.trim().is_empty() || args.right_extension_id.trim().is_empty()
            {
                anyhow::bail!("`trust-card compare` requires left and right extension ids");
            }
            let mut state = trust_card_cli_registry(now_secs)?;
            let response = compare_trust_cards(
                &mut state.registry,
                &args.left_extension_id,
                &args.right_extension_id,
                now_secs,
                trace_id,
            )?;
            if args.json {
                let envelope = TrustCardApiCliEnvelope {
                    schema_version: frankenengine_node::schema_versions::TRUST_CARD_COMPARE_CLI,
                    command: "trust-card.compare",
                    ok: response.ok,
                    data: &response.data,
                    page: response.page.as_ref(),
                };
                println!("{}", trust_card_to_json(&envelope)?);
            } else {
                println!("{}", render_comparison_human(&response.data));
            }
        }
        TrustCardCommand::Diff(args) => {
            let (Some(left_version), Some(right_version)) = (args.left_version, args.right_version)
            else {
                anyhow::bail!("`trust-card diff` requires an extension id and left/right versions");
            };
            if args.extension_id.trim().is_empty() {
                anyhow::bail!("`trust-card diff` requires an extension id and left/right versions");
            }
            let mut state = trust_card_cli_registry(now_secs)?;
            let response = compare_trust_card_versions(
                &mut state.registry,
                &args.extension_id,
                left_version,
                right_version,
                now_secs,
                trace_id,
            )?;
            if args.json {
                let envelope = TrustCardApiCliEnvelope {
                    schema_version: frankenengine_node::schema_versions::TRUST_CARD_DIFF_CLI,
                    command: "trust-card.diff",
                    ok: response.ok,
                    data: &response.data,
                    page: response.page.as_ref(),
                };
                println!("{}", trust_card_to_json(&envelope)?);
            } else {
                println!("{}", render_comparison_human(&response.data));
            }
        }
        TrustCardCommand::Reputation(args) => {
            handle_trust_card_reputation(&args, now_secs, trace_id)?;
        }
    }

    Ok(())
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustCardApiCliEnvelope<'a, T: serde::Serialize> {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) ok: bool,
    pub(crate) data: &'a T,
    pub(crate) page: Option<&'a api::trust_card_routes::PageMeta>,
}

pub(crate) const TRUST_CARD_REPUTATION_CLI_SCHEMA_VERSION: &str =
    "franken-node/trust-card-reputation-cli/v1";
pub(crate) const MAX_REPUTATION_DECAY_STEPS: u32 = 1_000;

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustCardReputationNodeEntry {
    pub(crate) node_id: String,
    pub(crate) node_type: reputation_graph_apis::NodeType,
    pub(crate) display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) artifact_coverage: Option<supply_chain::trust_graph::TrustArtifactCoverage>,
    pub(crate) base_score: f64,
    pub(crate) composite_score: f64,
    pub(crate) meets_threshold: bool,
    pub(crate) edge_count: usize,
    pub(crate) neighbors: Vec<String>,
    pub(crate) content_hash: String,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustCardReputationSubgraph {
    pub(crate) nodes: Vec<reputation_graph_apis::ReputationNode>,
    pub(crate) edges: Vec<reputation_graph_apis::ReputationEdge>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustCardReputationCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) rga_schema_version: &'static str,
    pub(crate) min_trust_score: f64,
    pub(crate) decay_steps: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) lockfile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dependency_capture: Option<supply_chain::trust_graph::DependencyGraphCapture>,
    pub(crate) snapshot: reputation_graph_apis::GraphSnapshot,
    pub(crate) scores: Vec<TrustCardReputationNodeEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) focused_subgraph: Option<TrustCardReputationSubgraph>,
    pub(crate) audit_record_count: usize,
}

pub(crate) fn handle_trust_card_reputation(
    args: &TrustCardReputationArgs,
    now_secs: u64,
    trace_id: &str,
) -> Result<()> {
    anyhow::ensure!(
        args.decay_steps <= MAX_REPUTATION_DECAY_STEPS,
        "`trust-card reputation` --decay-steps must be <= {MAX_REPUTATION_DECAY_STEPS}"
    );
    let mut state = trust_card_cli_registry(now_secs)?;
    let cards = state
        .registry
        .list(&TrustCardListFilter::empty(), trace_id, now_secs)
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let (lockfile_path, lockfile_graph) = load_project_lockfile_graph(Path::new("."))?;
    let artifact_coverages =
        supply_chain::trust_graph::trust_artifact_coverages(&cards, &lockfile_graph);
    let mismatched_packages: BTreeSet<&str> = artifact_coverages
        .iter()
        .filter(|(_, coverage)| coverage.is_mismatch())
        .map(|(id, _)| id.as_str())
        .collect();
    let incident_packages: BTreeSet<&str> = cards
        .iter()
        .filter(|card| {
            card.active_quarantine
                || matches!(card.revocation_status, RevocationStatus::Revoked { .. })
        })
        .map(|card| card.extension.extension_id.as_str())
        .collect();

    let mut engine = reputation_graph_apis::ReputationGraphApis::default();
    let created_now = Utc::now().to_rfc3339();
    if !cards.is_empty() {
        engine
            .add_node(
                reputation_graph_apis::ReputationNode {
                    node_id: "verifier:local-trust-registry".to_string(),
                    node_type: reputation_graph_apis::NodeType::Verifier,
                    display_name: "Local Trust-Card Registry".to_string(),
                    base_score: 1.0,
                    created_at: created_now.clone(),
                },
                trace_id,
            )
            .map_err(|err| anyhow::anyhow!(err))?;
    }

    let mut by_publisher: std::collections::BTreeMap<String, Vec<&TrustCard>> =
        std::collections::BTreeMap::new();
    for card in &cards {
        by_publisher
            .entry(card.publisher.publisher_id.clone())
            .or_default()
            .push(card);
    }

    for (publisher_id, pub_cards) in &by_publisher {
        let sum_bps: u64 = pub_cards
            .iter()
            .map(|c| u64::from(c.reputation_score_basis_points.min(1_000)))
            .sum();
        let count_f64 = u32::try_from(pub_cards.len()).map_or(1.0, f64::from);
        let raw_mean = (sum_bps as f64 / count_f64 / 1_000.0).clamp(0.0, 1.0);
        let has_incident = pub_cards.iter().any(|c| {
            c.active_quarantine || matches!(c.revocation_status, RevocationStatus::Revoked { .. })
        });
        let publisher_base = if has_incident {
            raw_mean.min(0.4)
        } else {
            raw_mean
        };
        let display_name = pub_cards
            .first()
            .map(|c| c.publisher.display_name.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(publisher_id.as_str())
            .to_string();
        engine
            .add_node(
                reputation_graph_apis::ReputationNode {
                    node_id: format!("publisher:{publisher_id}"),
                    node_type: reputation_graph_apis::NodeType::Operator,
                    display_name,
                    base_score: publisher_base,
                    created_at: created_now.clone(),
                },
                trace_id,
            )
            .map_err(|err| anyhow::anyhow!(err))?;
    }

    for card in &cards {
        let ext_id = &card.extension.extension_id;
        let artifact_mismatch = mismatched_packages.contains(ext_id.as_str());
        let is_revoked = matches!(card.revocation_status, RevocationStatus::Revoked { .. });
        let normalized_bps =
            (f64::from(card.reputation_score_basis_points.min(1_000)) / 1_000.0).clamp(0.0, 1.0);
        // This reputation API uses numeric scores. Zero plus explicit
        // mismatch coverage represents absent current-artifact trust; it is
        // not a new registry observation or a mutation of the signed card.
        let ext_base = if is_revoked || (artifact_mismatch && !card.active_quarantine) {
            0.0
        } else if card.active_quarantine {
            normalized_bps.min(0.1)
        } else {
            normalized_bps
        };
        let created_at = if card.last_verified_timestamp.trim().is_empty() {
            created_now.clone()
        } else {
            card.last_verified_timestamp.clone()
        };
        engine
            .add_node(
                reputation_graph_apis::ReputationNode {
                    node_id: ext_id.clone(),
                    node_type: reputation_graph_apis::NodeType::Extension,
                    display_name: format!("{ext_id}@{}", card.extension.version),
                    base_score: ext_base,
                    created_at: created_at.clone(),
                },
                trace_id,
            )
            .map_err(|err| anyhow::anyhow!(err))?;

        // A publisher or verifier's statement about another artifact cannot
        // lend positive evidence to this one. Known containment still applies.
        if artifact_mismatch && !incident_packages.contains(ext_id.as_str()) {
            continue;
        }

        let pub_edge_weight = if is_revoked {
            -1.0
        } else if card.active_quarantine {
            -0.8
        } else if !card.camouflage_hints.is_empty() {
            let max_sev = card
                .camouflage_hints
                .iter()
                .map(|h| h.severity)
                .fold(0.0_f64, f64::max)
                .clamp(0.1, 1.0);
            -max_sev
        } else {
            (2.0 * ext_base - 1.0).clamp(-1.0, 1.0)
        };
        engine
            .add_edge(
                reputation_graph_apis::ReputationEdge {
                    edge_id: format!("edge:pub:{}->{ext_id}", card.publisher.publisher_id),
                    source: format!("publisher:{}", card.publisher.publisher_id),
                    target: ext_id.clone(),
                    weight: pub_edge_weight,
                    evidence: format!(
                        "trust card v{} publisher={} card_hash={}",
                        card.trust_card_version, card.publisher.publisher_id, card.card_hash
                    ),
                    created_at: created_at.clone(),
                },
                trace_id,
            )
            .map_err(|err| anyhow::anyhow!(err))?;

        let verifier_weight = if is_revoked {
            -1.0
        } else if card.active_quarantine {
            -0.85
        } else {
            match card.user_facing_risk_assessment.level {
                RiskLevel::Critical => -0.7,
                RiskLevel::High => -0.3,
                RiskLevel::Medium => 0.4,
                RiskLevel::Low => 0.9,
            }
        };
        engine
            .add_edge(
                reputation_graph_apis::ReputationEdge {
                    edge_id: format!("edge:verifier->{ext_id}"),
                    source: "verifier:local-trust-registry".to_string(),
                    target: ext_id.clone(),
                    weight: verifier_weight,
                    evidence: format!(
                        "verified posture risk={:?} cert={:?} audit_entries={}",
                        card.user_facing_risk_assessment.level,
                        card.certification_level,
                        card.audit_history.len()
                    ),
                    created_at,
                },
                trace_id,
            )
            .map_err(|err| anyhow::anyhow!(err))?;
    }

    for (pkg, deps) in &lockfile_graph.dependencies {
        let parent_id = supply_chain::trust_graph::npm_extension_id(pkg);
        if !engine.nodes().contains_key(&parent_id)
            || mismatched_packages.contains(parent_id.as_str())
        {
            continue;
        }
        for dep in deps {
            let dep_id = supply_chain::trust_graph::npm_extension_id(dep);
            if dep_id == parent_id
                || (mismatched_packages.contains(dep_id.as_str())
                    && !incident_packages.contains(dep_id.as_str()))
            {
                continue;
            }
            let Some(dep_node) = engine.nodes().get(&dep_id) else {
                continue;
            };
            let dep_weight = (2.0 * dep_node.base_score - 1.0).clamp(-1.0, 1.0);
            let _ = engine.add_edge(
                reputation_graph_apis::ReputationEdge {
                    edge_id: format!("edge:dep:{dep_id}->{parent_id}"),
                    source: dep_id,
                    target: parent_id.clone(),
                    weight: dep_weight,
                    evidence: "lockfile dependency posture".to_string(),
                    created_at: created_now.clone(),
                },
                trace_id,
            );
        }
    }

    for _ in 0..args.decay_steps {
        engine.apply_decay(trace_id);
    }

    let focus_target = args
        .extension
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_ids: Vec<String> = if let Some(target) = focus_target {
        if !engine.nodes().contains_key(target) {
            return Err(trust_card_not_found_error(target).into());
        }
        vec![target.to_string()]
    } else {
        engine.nodes().keys().cloned().collect()
    };

    let mut scores = Vec::with_capacity(target_ids.len());
    let mut focused_subgraph = None;

    for node_id in &target_ids {
        let node_meta = engine
            .nodes()
            .get(node_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing reputation node `{node_id}`"))?;
        let computed = engine
            .compute_score(node_id, trace_id)
            .map_err(|err| anyhow::anyhow!(err))?;
        let neighbors = engine.neighbors(node_id, trace_id);
        if focus_target.is_some() {
            let mut sub_refs: Vec<&str> = Vec::with_capacity(neighbors.len().saturating_add(1));
            sub_refs.push(node_id.as_str());
            for nb in &neighbors {
                sub_refs.push(nb.as_str());
            }
            let (sub_nodes, sub_edges) = engine.subgraph(&sub_refs, trace_id);
            focused_subgraph = Some(TrustCardReputationSubgraph {
                nodes: sub_nodes,
                edges: sub_edges,
            });
        }
        scores.push(TrustCardReputationNodeEntry {
            artifact_coverage: artifact_coverages.get(node_id).cloned(),
            node_id: node_meta.node_id,
            node_type: node_meta.node_type,
            display_name: node_meta.display_name,
            base_score: node_meta.base_score,
            composite_score: computed.composite_score,
            meets_threshold: computed.meets_threshold,
            edge_count: computed.edge_count,
            neighbors,
            content_hash: computed.content_hash,
        });
    }

    let snapshot = engine.export_snapshot(trace_id);
    let audit_record_count = engine.audit_log().len();
    let report = TrustCardReputationCliReport {
        schema_version: TRUST_CARD_REPUTATION_CLI_SCHEMA_VERSION,
        command: "trust-card.reputation",
        rga_schema_version: reputation_graph_apis::SCHEMA_VERSION,
        min_trust_score: reputation_graph_apis::MIN_TRUST_SCORE,
        decay_steps: args.decay_steps,
        lockfile: lockfile_path,
        dependency_capture: lockfile_graph.capture,
        snapshot,
        scores,
        focused_subgraph,
        audit_record_count,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mut lines = vec![format!(
            "trust-card reputation ({}): nodes={} edges={} decay_steps={} min_threshold={:.2} snapshot_hash={}",
            report.rga_schema_version,
            report.snapshot.node_count,
            report.snapshot.edge_count,
            report.decay_steps,
            report.min_trust_score,
            report.snapshot.content_hash
        )];
        for entry in &report.scores {
            let status = if entry.meets_threshold {
                "PASS"
            } else {
                "BELOW_THRESHOLD"
            };
            lines.push(format!(
                "  [{status}] {} ({}) base={:.3} composite={:.3} incoming_edges={} neighbors={}",
                entry.node_id,
                entry.node_type.label(),
                entry.base_score,
                entry.composite_score,
                entry.edge_count,
                entry.neighbors.len()
            ));
            if let Some(coverage) = &entry.artifact_coverage
                && let Some(detail) = &coverage.detail
            {
                lines.push(format!(
                    "    artifact coverage {:?} ({} placements): {detail}",
                    coverage.status, coverage.placement_count
                ));
            }
        }
        println!("{}", lines.join("\n"));
    }

    Ok(())
}

pub(crate) fn dispatch_trust_card_command(sub: TrustCardCommand) -> Result<()> {
    let json = match &sub {
        TrustCardCommand::Show(args) => args.json,
        TrustCardCommand::Export(args) => args.json,
        TrustCardCommand::List(args) => args.json,
        TrustCardCommand::Compare(args) => args.json,
        TrustCardCommand::Diff(args) => args.json,
        TrustCardCommand::Reputation(args) => args.json,
    };
    let command_name = match &sub {
        TrustCardCommand::Show(_) => "trust-card.show",
        TrustCardCommand::Export(_) => "trust-card.export",
        TrustCardCommand::List(_) => "trust-card.list",
        TrustCardCommand::Compare(_) => "trust-card.compare",
        TrustCardCommand::Diff(_) => "trust-card.diff",
        TrustCardCommand::Reputation(_) => "trust-card.reputation",
    };
    if let Err(err) = handle_trust_card_command(sub) {
        return trust_card_fail(command_name, json, err);
    }
    Ok(())
}
