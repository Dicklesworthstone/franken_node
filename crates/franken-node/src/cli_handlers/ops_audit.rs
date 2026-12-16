//! CLI handlers for `franken-node ops` audit and console surfaces
//! (`evidence-index`, `swarm-handoff`, `swarm-scenario`, `fault-schedule-audit`,
//! `storage-schema-audit`, `dgis-fixture-suite`, `operator-console`,
//! `contract-and-transport-audit`).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use frankenengine_node::bounded_read_to_string;
use frankenengine_node::cli::{
    self, OpsDgisFixtureSuiteArgs, OpsEvidenceIndexArgs, OpsFaultScheduleAuditArgs,
    OpsStorageSchemaAuditArgs, OpsSwarmHandoffArgs, OpsSwarmScenarioArgs,
};
use frankenengine_node::config::{self, CliOverrides};
use frankenengine_node::{connector, control_plane, ops, tools};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::{
    MAX_EVIDENCE_INPUT_BYTES, MAX_GENERAL_FILE_BYTES, RuntimeEpochReport,
    build_doctor_report_with_policy_input, doctor_screen_model, fail_closed_after_json,
    fleet_screen_model, fleet_status_report,
};

pub(crate) fn handle_ops_evidence_index(args: &OpsEvidenceIndexArgs) -> Result<()> {
    use ops::evidence_index::{
        EvidenceIndex, EvidenceIndexPolicy, EvidenceQuery, EvidenceRecord, EvidenceSafetyClass,
        EvidenceSourceKind,
    };

    let root = &args.root;
    anyhow::ensure!(
        root.is_dir(),
        "ops evidence-index --root does not exist or is not a directory: {}",
        root.display()
    );

    let mut records = Vec::new();
    let beads_jsonl = root.join(".beads/issues.jsonl");
    if beads_jsonl.is_file() {
        let raw = bounded_read_to_string(&beads_jsonl, MAX_GENERAL_FILE_BYTES)
            .with_context(|| format!("failed reading {}", beads_jsonl.display()))?;
        for (line_idx, line) in raw.lines().take(500).enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            let Some(bead_id) = val.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let title = val
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(bead_id);
            let status = val
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let mut rec = EvidenceRecord::new(
                format!("bead-{bead_id}-{line_idx}"),
                EvidenceSourceKind::BeadsIssue,
                EvidenceSafetyClass::PublicMetadata,
                ".beads/issues.jsonl",
                title,
            )
            .with_bead_id(bead_id)
            .with_tags([format!("status:{status}"), "beads".to_string()]);
            if let Some(desc) = val.get("description").and_then(serde_json::Value::as_str) {
                let bounded: String = desc.chars().take(240).collect();
                if !bounded.is_empty() {
                    rec = rec.with_summary(bounded);
                }
            }
            records.push(rec);
        }
    }

    for (rel_dir, kind, safety, tag) in [
        (
            "docs/specs",
            EvidenceSourceKind::DocsSpec,
            EvidenceSafetyClass::RepoContract,
            "spec",
        ),
        (
            "artifacts",
            EvidenceSourceKind::ArtifactManifest,
            EvidenceSafetyClass::ProofReceipt,
            "artifact",
        ),
        (
            "scripts",
            EvidenceSourceKind::SourceFile,
            EvidenceSafetyClass::SourceReference,
            "script",
        ),
    ] {
        let dir_path = root.join(rel_dir);
        let Ok(entries) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut names = entries
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_file()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>();
        names.sort();
        for name in names.into_iter().take(64) {
            let rel_path = format!("{rel_dir}/{name}");
            records.push(
                EvidenceRecord::new(
                    format!("file-{tag}-{name}"),
                    kind,
                    safety,
                    rel_path,
                    format!("{rel_dir}/{name}"),
                )
                .with_tags([tag.to_string()]),
            );
        }
    }

    for (probe_idx, probe_path) in args.probe_sources.iter().enumerate() {
        records.push(
            EvidenceRecord::new(
                format!("probe-{probe_idx}"),
                EvidenceSourceKind::SourceFile,
                EvidenceSafetyClass::SourceReference,
                probe_path.clone(),
                format!("Probe {probe_path}"),
            )
            .with_tags(["probe".to_string()]),
        );
    }

    let index = EvidenceIndex::from_records(EvidenceIndexPolicy::default(), records)
        .map_err(|err| anyhow::anyhow!("evidence index build failed: {err}"))?;
    let snapshot = index.snapshot();

    let mut query = EvidenceQuery::new();
    if let Some(q) = &args.query {
        for term in q.split_whitespace().filter(|t| !t.is_empty()) {
            query = query.with_term(term);
        }
    }
    if let Some(bead_id) = &args.bead_id {
        query = query.with_bead_id(bead_id);
    }
    if let Some(tag) = &args.tag {
        query.tag = Some(tag.clone());
    }
    query.limit = Some(args.limit.clamp(1, 128));
    let matches = index.query(&query);

    let report = serde_json::json!({
        "schema_version": "franken-node/ops-evidence-index-cli/v1",
        "command": "ops.evidence-index",
        "root": root.display().to_string(),
        "build_report": snapshot.report,
        "match_count": matches.len(),
        "matches": matches,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "ops evidence-index: accepted={} rejected={} matches={}",
            snapshot.report.accepted_records,
            snapshot.report.rejected_sources.len(),
            matches.len()
        );
    }
    Ok(())
}

pub(crate) fn parse_handoff_issue_status(raw: &str) -> ops::swarm_handoff::SwarmHandoffIssueStatus {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => ops::swarm_handoff::SwarmHandoffIssueStatus::Open,
        "in_progress" | "in-progress" => ops::swarm_handoff::SwarmHandoffIssueStatus::InProgress,
        "blocked" | "deferred" => ops::swarm_handoff::SwarmHandoffIssueStatus::Blocked,
        "closed" => ops::swarm_handoff::SwarmHandoffIssueStatus::Closed,
        _ => ops::swarm_handoff::SwarmHandoffIssueStatus::Unknown,
    }
}

pub(crate) fn handle_ops_swarm_handoff(args: &OpsSwarmHandoffArgs) -> Result<()> {
    use ops::closed_bead_compliance::{
        ClosedBeadComplianceInput, ClosedBeadEvidenceCoverage, ClosedBeadEvidenceKind,
        ClosedBeadEvidenceRef, ClosedBeadEvidenceStatus, ClosedBeadMetadata,
        audit_closed_bead_compliance,
    };
    use ops::operator_transcripts::{
        OPERATOR_TRANSCRIPT_GOLDEN_SCHEMA_VERSION, OperatorTranscript, OperatorTranscriptGoldenSet,
        OperatorTranscriptScenarioKind, OperatorTranscriptSurface,
        audit_operator_transcript_golden_set,
    };
    use ops::swarm_bead_templates::{
        ExistingBeadRef, SWARM_BEAD_TEMPLATE_INPUT_SCHEMA_VERSION, SwarmBeadTemplateInput,
        SwarmBlockerKind, SwarmProofObservation, generate_swarm_bead_templates,
    };
    use ops::swarm_handoff::{
        SWARM_HANDOFF_EVIDENCE_SCHEMA_VERSION, SwarmHandoffEvidenceInput,
        SwarmHandoffIssueEvidence, SwarmHandoffPolicyConfig, SwarmOverlapCandidateWork,
        build_swarm_handoff_readiness_report, score_cross_agent_overlap_risk,
    };

    let now = Utc::now();
    let mut closed_audits = Vec::new();
    let mut template_observations = Vec::new();
    let mut existing_bead_refs = Vec::new();

    let evidence_input = if let Some(input_path) = &args.input {
        let raw =
            bounded_read_to_string(input_path, MAX_EVIDENCE_INPUT_BYTES).with_context(|| {
                format!(
                    "failed reading swarm handoff input {}",
                    input_path.display()
                )
            })?;
        serde_json::from_str::<SwarmHandoffEvidenceInput>(&raw).with_context(|| {
            format!(
                "invalid SwarmHandoffEvidenceInput JSON in {}",
                input_path.display()
            )
        })?
    } else {
        let beads_jsonl = args.root.join(".beads/issues.jsonl");
        let mut issues = Vec::new();
        if beads_jsonl.is_file() {
            let raw = bounded_read_to_string(&beads_jsonl, MAX_GENERAL_FILE_BYTES)
                .with_context(|| format!("failed reading {}", beads_jsonl.display()))?;
            for line in raw.lines().take(256) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                    continue;
                };
                let Some(bead_id) = val.get("id").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let title = val
                    .get("title")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(bead_id)
                    .to_string();
                let status_str = val
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let status = parse_handoff_issue_status(status_str);
                let desc = val
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                existing_bead_refs.push(ExistingBeadRef {
                    bead_id: bead_id.to_string(),
                    title: title.clone(),
                    description: desc.chars().take(512).collect(),
                });

                if status == ops::swarm_handoff::SwarmHandoffIssueStatus::Closed
                    && closed_audits.len() < 8
                {
                    let close_reason = val
                        .get("close_reason")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let mut meta = ClosedBeadMetadata::new(
                        bead_id,
                        title.clone(),
                        "closed",
                        desc.chars().take(512).collect::<String>(),
                    );
                    if !close_reason.is_empty() {
                        meta = meta
                            .with_close_reason(close_reason.chars().take(512).collect::<String>());
                    }
                    let mut ev_refs = Vec::new();
                    if !close_reason.trim().is_empty() {
                        ev_refs.push(ClosedBeadEvidenceRef::new(
                            format!("ev-close-{bead_id}"),
                            bead_id,
                            ClosedBeadEvidenceKind::BrComment,
                            ClosedBeadEvidenceCoverage::Direct,
                            ClosedBeadEvidenceStatus::Fresh,
                            "Close reason recorded in .beads/issues.jsonl",
                        ));
                    }
                    closed_audits.push(audit_closed_bead_compliance(
                        ClosedBeadComplianceInput::new(meta, ev_refs),
                    ));
                } else if status != ops::swarm_handoff::SwarmHandoffIssueStatus::Closed {
                    let updated_at = val
                        .get("updated_at")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc));
                    let assignee = val
                        .get("assignee")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                        .filter(|s| !s.trim().is_empty());
                    if status == ops::swarm_handoff::SwarmHandoffIssueStatus::InProgress
                        && assignee.is_some()
                        && template_observations.len() < 8
                    {
                        template_observations.push(SwarmProofObservation {
                            observation_id: format!("obs-{bead_id}"),
                            source_bead_id: bead_id.to_string(),
                            blocker_kind: SwarmBlockerKind::StaleAssignee,
                            command: "franken-node ops swarm-handoff".to_string(),
                            error_code: Some("HANDOFF_CHECK".to_string()),
                            file_path: Some(".beads/issues.jsonl".to_string()),
                            evidence_excerpt: format!("in_progress bead {bead_id} assigned"),
                            resolution_pattern: "verify active reservation before handoff"
                                .to_string(),
                        });
                    }
                    issues.push(SwarmHandoffIssueEvidence {
                        bead_id: bead_id.to_string(),
                        title,
                        status,
                        assignee,
                        updated_at,
                        last_comment_at: None,
                        dependency_ids: Vec::new(),
                        dependent_ids: Vec::new(),
                        blocker_summary: None,
                    });
                }
            }
        }
        SwarmHandoffEvidenceInput {
            schema_version: SWARM_HANDOFF_EVIDENCE_SCHEMA_VERSION.to_string(),
            observed_at: now,
            issues,
            agents: Vec::new(),
            reservations: Vec::new(),
            rch_builds: Vec::new(),
            proof_leases: Vec::new(),
            git_activity: Vec::new(),
            cross_repo_blockers: Vec::new(),
        }
    };

    let policy =
        SwarmHandoffPolicyConfig::default().with_local_project_key(args.root.display().to_string());
    let readiness =
        build_swarm_handoff_readiness_report(&evidence_input, &policy, &args.trace_id, now);

    let overlap_risk = args.candidate_bead.as_ref().map(|bead_id| {
        let candidate =
            SwarmOverlapCandidateWork::new(bead_id, args.candidate_paths.iter().cloned());
        score_cross_agent_overlap_risk(&evidence_input, &candidate, &[], &policy)
    });

    let bead_templates = if template_observations.is_empty() {
        None
    } else {
        Some(generate_swarm_bead_templates(&SwarmBeadTemplateInput {
            schema_version: SWARM_BEAD_TEMPLATE_INPUT_SCHEMA_VERSION.to_string(),
            observations: template_observations,
            existing_beads: existing_bead_refs,
        }))
    };

    let mut sanitized_env = BTreeMap::new();
    sanitized_env.insert("FRANKEN_NODE_PROFILE".to_string(), "balanced".to_string());
    let transcript_specs = [
        (
            "swarm-doctor-clean",
            OperatorTranscriptSurface::Doctor,
            OperatorTranscriptScenarioKind::Clean,
            "franken-node doctor --json",
            "DOCTOR_READY",
            "inspect readiness telemetry before claiming beads",
            "franken-node ops swarm-handoff --json",
        ),
        (
            "swarm-readiness-blocked",
            OperatorTranscriptSurface::Readiness,
            OperatorTranscriptScenarioKind::Blocked,
            "franken-node ops swarm-handoff --json",
            "HANDOFF_BLOCKED_DEPENDENCY",
            "resolve open dependency blockers before claiming bead",
            "br show <bead-id>",
        ),
        (
            "swarm-closeout-proxy-only",
            OperatorTranscriptSurface::ValidationCloseout,
            OperatorTranscriptScenarioKind::ProxyOnly,
            "franken-node ops evidence-index --json",
            "CLOSEOUT_PROXY_EVIDENCE_ONLY",
            "attach direct RCH verification receipt before closing bead",
            "rch exec -- cargo test -p frankenengine-node",
        ),
        (
            "swarm-budget-stale-sibling",
            OperatorTranscriptSurface::CommandBudget,
            OperatorTranscriptScenarioKind::StaleSibling,
            "python3 scripts/check_sibling_lock_coherence.py",
            "SIBLING_LOCK_DRIFT",
            "reconcile sibling Cargo.lock generation before running suite",
            "python3 scripts/check_sibling_lock_coherence.py --json",
        ),
        (
            "swarm-impact-rch-unavailable",
            OperatorTranscriptSurface::ImpactMapper,
            OperatorTranscriptScenarioKind::RchUnavailable,
            "rch status",
            "RCH_WORKER_UNAVAILABLE",
            "check remote compilation worker pool before cargo invocation",
            "rch workers list",
        ),
        (
            "swarm-traceability-resource-saturated",
            OperatorTranscriptSurface::TraceabilityAudit,
            OperatorTranscriptScenarioKind::ResourceSaturated,
            "python3 scripts/check_reachability.py",
            "RESOURCE_PRESSURE_THROTTLED",
            "serialize heavy verification targets under bounded concurrency",
            "python3 scripts/check_close_reason_quality.py --strict",
        ),
    ];
    let transcripts = transcript_specs
        .into_iter()
        .map(
            |(name, surface, scenario_kind, command, reason_code, hint, next_step)| {
                OperatorTranscript {
                    name: name.to_string(),
                    surface,
                    scenario_kind,
                    command: command.to_string(),
                    sanitized_env: sanitized_env.clone(),
                    normalized_human: format!(
                        "{name}: reason_code={reason_code} hint={hint} next={next_step}"
                    ),
                    normalized_json: serde_json::json!({
                        "surface": surface.as_str(),
                        "scenario_kind": scenario_kind.as_str(),
                        "reason_code": reason_code,
                        "remediation_hint": hint,
                        "recommended_action": next_step,
                    }),
                    expected_reason_codes: vec![reason_code.to_string()],
                    expected_remediation_hints: vec![hint.to_string()],
                    expected_next_step: next_step.to_string(),
                    dynamic_fields: vec!["generated_at_utc".to_string(), "observed_at".to_string()],
                }
            },
        )
        .collect();
    let transcript_audit = audit_operator_transcript_golden_set(&OperatorTranscriptGoldenSet {
        schema_version: OPERATOR_TRANSCRIPT_GOLDEN_SCHEMA_VERSION.to_string(),
        transcripts,
    });

    let report = serde_json::json!({
        "schema_version": "franken-node/ops-swarm-handoff-cli/v1",
        "command": "ops.swarm-handoff",
        "readiness": readiness,
        "overlap_risk": overlap_risk,
        "closed_bead_audits": closed_audits,
        "bead_templates": bead_templates,
        "operator_transcript_audit": transcript_audit,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "ops swarm-handoff: decisions={} closed_audits={} transcript_audit={}",
            readiness.decisions.len(),
            closed_audits.len(),
            transcript_audit.status_label
        );
    }
    Ok(())
}

pub(crate) fn handle_ops_swarm_scenario(args: &OpsSwarmScenarioArgs) -> Result<()> {
    use tools::swarm_scenario::{
        SwarmScenarioSpec, SwarmScenarioVerdict, registered_swarm_scenarios,
        run_deterministic_swarm_scenario,
    };

    let registered = registered_swarm_scenarios();
    if args.list {
        let scenario_ids: Vec<&str> = registered.iter().map(|s| s.scenario_id.as_str()).collect();
        if args.json {
            let payload = serde_json::json!({
                "schema_version": "franken-node/ops-swarm-scenario-cli/v1",
                "command": "ops.swarm-scenario",
                "mode": "list",
                "scenario_count": registered.len(),
                "scenarios": registered,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "ops swarm-scenario: {} registered scenarios: {}",
                registered.len(),
                scenario_ids.join(", ")
            );
        }
        return Ok(());
    }

    let spec = if let Some(spec_path) = &args.spec {
        let raw =
            bounded_read_to_string(spec_path, MAX_EVIDENCE_INPUT_BYTES).with_context(|| {
                format!("failed reading swarm scenario spec {}", spec_path.display())
            })?;
        serde_json::from_str::<SwarmScenarioSpec>(&raw)
            .with_context(|| format!("invalid SwarmScenarioSpec JSON in {}", spec_path.display()))?
    } else {
        registered
            .into_iter()
            .find(|candidate| candidate.scenario_id == args.scenario)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown registered swarm scenario `{}` (pass --list to inspect available scenarios)",
                    args.scenario
                )
            })?
    };

    let ephemeral_workspace;
    let workspace_root = if let Some(explicit) = &args.workspace {
        explicit.as_path()
    } else {
        ephemeral_workspace =
            tempfile::tempdir().context("failed creating ephemeral swarm scenario workspace")?;
        ephemeral_workspace.path()
    };
    std::fs::create_dir_all(workspace_root).with_context(|| {
        format!(
            "failed creating swarm scenario workspace {}",
            workspace_root.display()
        )
    })?;

    let scenario_report = run_deterministic_swarm_scenario(&spec, workspace_root)
        .with_context(|| format!("swarm scenario `{}` execution failed", spec.scenario_id))?;

    let payload = serde_json::json!({
        "schema_version": "franken-node/ops-swarm-scenario-cli/v1",
        "command": "ops.swarm-scenario",
        "mode": "execute",
        "workspace_persisted": args.workspace.is_some(),
        "report": scenario_report,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "ops swarm-scenario: scenario={} verdict={} artifacts={} assertions={}",
            scenario_report.scenario_id,
            scenario_report.verdict.as_str(),
            scenario_report.artifacts.len(),
            scenario_report.assertions.len()
        );
    }
    if scenario_report.verdict == SwarmScenarioVerdict::Fail {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "swarm scenario `{}` failed one or more deterministic assertions",
            scenario_report.scenario_id
        );
    }
    Ok(())
}

pub(crate) fn handle_ops_fault_schedule_audit(args: &OpsFaultScheduleAuditArgs) -> Result<()> {
    use connector::dpor_schedule_gate::{ALL_SCENARIOS, DporScheduleGate, DporScheduleGateConfig};
    use connector::transport_fault_gate::{
        ControlProtocol, FaultMode, TransportFaultGate, TransportFaultGateConfig,
    };

    let source = crate::audit_input_source(&args.evidence, "ops.fault-schedule-audit", None)?;
    let seeds: Vec<u64> = args
        .seeds
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            raw.parse::<u64>()
                .with_context(|| format!("invalid u64 seed `{raw}` in --seeds"))
        })
        .collect::<Result<Vec<_>>>()?;
    anyhow::ensure!(
        !seeds.is_empty(),
        "ops fault-schedule-audit requires at least one seed in --seeds"
    );
    anyhow::ensure!(
        args.messages_per_run > 0,
        "ops fault-schedule-audit requires --messages-per-run > 0"
    );

    let baseline_no_fault = frankenengine_node::remote::virtual_transport_faults::no_faults();
    baseline_no_fault
        .validate()
        .map_err(|err| anyhow::anyhow!("baseline virtual transport fault config invalid: {err}"))?;
    let _budget = control_plane::dpor_exploration::ExplorationBudget {
        time_seconds: args.dpor_time_budget_secs,
        memory_bytes: 256 * 1024 * 1024,
    };

    let tfg_config = TransportFaultGateConfig {
        seeds,
        messages_per_run: args.messages_per_run,
        protocols: ControlProtocol::all().to_vec(),
        fault_modes: FaultMode::all_modes().to_vec(),
    };
    let mut tfg =
        TransportFaultGate::with_config(tfg_config).map_err(|err| anyhow::anyhow!("{err}"))?;
    let fault_verdict = tfg
        .run_full_gate()
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let dsg_config = DporScheduleGateConfig {
        time_budget_per_scenario_secs: args.dpor_time_budget_secs,
        memory_budget_bytes: 256 * 1024 * 1024,
    };
    let mut dsg = DporScheduleGate::new(dsg_config).map_err(|err| anyhow::anyhow!("{err}"))?;
    dsg.register_all_scenarios()
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let schedule_result = dsg
        .run_full_gate()
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let adversarial_cases =
        frankenengine_node::tools::replay_bundle_adversarial_fuzz::replay_bundle_adversarial_fuzz_corpus();
    let mut adversarial_passed = 0usize;
    for case in &adversarial_cases {
        if let Err(err) = case.run()
            && case.expected_error.matches_error(&err)
        {
            adversarial_passed = adversarial_passed.saturating_add(1);
        }
    }
    let adversarial_all_matched =
        !adversarial_cases.is_empty() && adversarial_passed == adversarial_cases.len();

    let strategy_smoke_passed = {
        use proptest::strategy::{Strategy, ValueTree};
        use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};
        let mut runner = TestRunner::new_with_rng(
            ProptestConfig::with_cases(4),
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );
        let replay_strat = frankenengine_node::test_strategies::replay_bundle_entries();
        let card_strat = frankenengine_node::test_strategies::trust_cards();
        let ledger_strat = frankenengine_node::test_strategies::evidence_ledger_entries();
        let mut generated = 0usize;
        for _ in 0..4 {
            let ev = replay_strat
                .new_tree(&mut runner)
                .map_err(|e| anyhow::anyhow!("replay_bundle_entries strategy failed: {e}"))?
                .current();
            let card = card_strat
                .new_tree(&mut runner)
                .map_err(|e| anyhow::anyhow!("trust_cards strategy failed: {e}"))?
                .current();
            let entry = ledger_strat
                .new_tree(&mut runner)
                .map_err(|e| anyhow::anyhow!("evidence_ledger_entries strategy failed: {e}"))?
                .current();
            if !ev.timestamp.is_empty()
                && !card.schema_version.is_empty()
                && !entry.decision_id.is_empty()
            {
                generated = generated.saturating_add(1);
            }
        }
        generated == 4
    };

    let overall_passed = fault_verdict.passed
        && schedule_result.is_pass()
        && adversarial_all_matched
        && strategy_smoke_passed;
    let payload = serde_json::json!({
        "schema_version": "franken-node/ops-fault-schedule-audit-cli/v1",
        "command": "ops.fault-schedule-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": overall_passed,
        "transport_fault_gate": {
            "schema_version": fault_verdict.schema_version,
            "passed": fault_verdict.passed,
            "total_tests": fault_verdict.total_tests,
            "passed_tests": fault_verdict.passed_tests,
            "failed_tests": fault_verdict.failed_tests,
            "protocols_tested": fault_verdict.protocols_tested,
            "fault_modes_tested": fault_verdict.fault_modes_tested,
            "seeds_used": fault_verdict.seeds_used,
            "content_hash": fault_verdict.content_hash,
            "audit_event_count": tfg.audit_log().len(),
        },
        "dpor_schedule_gate": {
            "schema_version": schedule_result.schema_version,
            "passed": schedule_result.is_pass(),
            "verdict": schedule_result.verdict,
            "scenarios_explored": schedule_result.scenarios_explored,
            "scenarios_total": schedule_result.scenarios_total,
            "total_schedules_explored": schedule_result.total_schedules_explored,
            "total_violations": schedule_result.total_violations,
            "registered_scenarios": ALL_SCENARIOS,
            "event_count": dsg.events().len(),
        },
        "replay_bundle_adversarial_audit": {
            "passed": adversarial_all_matched,
            "total_cases": adversarial_cases.len(),
            "matched_cases": adversarial_passed,
        },
        "canonical_strategy_smoke": {
            "passed": strategy_smoke_passed,
            "samples_per_family": 4,
            "families": [
                "replay_bundle_entries",
                "trust_cards",
                "evidence_ledger_entries",
            ],
        },
    });
    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "ops fault-schedule-audit self-test: ok={} fault_tests={}/{} dpor_schedules={} violations={}",
            overall_passed,
            fault_verdict.passed_tests,
            fault_verdict.total_tests,
            schedule_result.total_schedules_explored,
            schedule_result.total_violations
        );
    }
    if !overall_passed {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!("ops fault-schedule-audit detected protocol or schedule violations");
    }
    Ok(())
}

pub(crate) fn workspace_sqlite_store_specs(
    workspace: &Path,
) -> Vec<(&'static str, PathBuf, sqlmodel_schema::DatabaseSchema)> {
    use frankenengine_node::storage::models;
    let state_dir = workspace.join(".franken-node/state");
    vec![
        (
            "telemetry",
            state_dir.join("frankensqlite/telemetry.db"),
            models::expected_telemetry_store_schema(),
        ),
        (
            "fleet_state",
            state_dir.join("fleet/fleet-state.db"),
            models::expected_fleet_store_schema(),
        ),
        (
            "fleet_state",
            state_dir.join("fleet-state.db"),
            models::expected_fleet_store_schema(),
        ),
        (
            "trust_card_registry",
            state_dir.join("trust-card-registry.v1.db"),
            models::expected_trust_card_registry_schema(),
        ),
        (
            "native_sessions",
            state_dir.join("native-sessions.db"),
            models::expected_native_sessions_schema(),
        ),
    ]
}

/// Only an absent path is uninitialized. A dangling symlink, directory, or
/// metadata permission error must reach introspection and fail as unreadable.
pub(crate) fn sqlite_store_path_is_uninitialized(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

#[derive(Debug, Serialize)]
pub(crate) struct WorkspaceSqliteStoreObservation {
    pub(crate) store_id: &'static str,
    pub(crate) path: String,
    pub(crate) status: &'static str,
    pub(crate) event_code: String,
    pub(crate) audit: Option<frankenengine_node::storage::models::StoreSchemaAuditReport>,
    pub(crate) error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct WorkspaceSqliteStorePaths {
    pub(crate) store_id: &'static str,
    pub(crate) status: &'static str,
    pub(crate) candidate_paths: Vec<String>,
}

pub(crate) fn handle_ops_storage_schema_audit(args: &OpsStorageSchemaAuditArgs) -> Result<()> {
    use frankenengine_node::storage::durable_adapter::DurableFrankensqliteAdapter;
    use frankenengine_node::storage::models;

    // This is the only opt-in mutation. Inventory and live qualification never
    // open a store through its initializer or apply remediation DDL.
    let bootstrap_error = if args.bootstrap_telemetry {
        let telemetry_path = args
            .workspace
            .join(".franken-node/state/frankensqlite/telemetry.db");
        DurableFrankensqliteAdapter::new(&telemetry_path)
            .err()
            .map(|err| format!("failed bootstrapping telemetry.db: {err}"))
    } else {
        None
    };

    let model_meta = models::all_model_metadata();
    let canonical_schema = models::canonical_domain_database_schema();
    let canonical_ddl = models::canonical_domain_sqlite_ddl();
    let (canonical_audit, model_error) =
        match DurableFrankensqliteAdapter::audit_materialized_schema(
            "canonical_21_domain_models",
            &canonical_ddl,
            &canonical_schema,
        ) {
            Ok(audit) => (Some(audit), None),
            Err(err) => (None, Some(err.to_string())),
        };
    let model_ok = canonical_audit
        .as_ref()
        .is_some_and(|audit| audit.is_drift_free);

    // Inventory both supported fleet locations. One healthy location must not
    // hide corruption or drift in the other; coverage counts identities, not files.
    let specs = workspace_sqlite_store_specs(&args.workspace);
    let mut expected_paths = BTreeMap::<&'static str, Vec<String>>::new();
    for (store_id, path, _) in &specs {
        expected_paths
            .entry(*store_id)
            .or_default()
            .push(path.display().to_string());
    }
    let expected_store_ids: BTreeSet<_> = expected_paths.keys().copied().collect();
    let expected_stores: Vec<_> = expected_paths
        .into_iter()
        .map(|(store_id, candidate_paths)| WorkspaceSqliteStorePaths {
            store_id,
            status: "expected",
            candidate_paths,
        })
        .collect();

    let mut observations = Vec::new();
    let mut present_store_ids = BTreeSet::new();
    let mut observed_store_ids = BTreeSet::new();
    let mut drifted_store_ids = BTreeSet::new();
    let mut unreadable_store_ids = BTreeSet::new();

    for (store_id, db_path, expected) in specs {
        if sqlite_store_path_is_uninitialized(&db_path) {
            continue;
        }
        present_store_ids.insert(store_id);
        let (status, event_code, audit, error) =
            match DurableFrankensqliteAdapter::introspect_sqlite_file(&db_path) {
                Ok(observed) => {
                    observed_store_ids.insert(store_id);
                    let audit = models::audit_database_schema(store_id, &observed, &expected);
                    let status = if audit.is_drift_free {
                        "observed"
                    } else {
                        drifted_store_ids.insert(store_id);
                        "drifted"
                    };
                    (status, audit.event_code.clone(), Some(audit), None)
                }
                Err(err) => {
                    unreadable_store_ids.insert(store_id);
                    (
                        "unreadable",
                        "SQLMODEL_STORE_UNREADABLE".to_string(),
                        None,
                        Some(err.to_string()),
                    )
                }
            };
        observations.push(WorkspaceSqliteStoreObservation {
            store_id,
            path: db_path.display().to_string(),
            status,
            event_code,
            audit,
            error,
        });
    }

    let uninitialized_store_ids: BTreeSet<_> = expected_store_ids
        .difference(&present_store_ids)
        .copied()
        .collect();
    let qualified_store_ids: BTreeSet<_> = observed_store_ids
        .iter()
        .copied()
        .filter(|id| !drifted_store_ids.contains(id) && !unreadable_store_ids.contains(id))
        .collect();
    let required_store_ids: BTreeSet<_> =
        if args.require_live.contains(&cli::OpsStorageLiveStore::All) {
            expected_store_ids.clone()
        } else {
            args.require_live
                .iter()
                .map(|store| store.as_str())
                .collect()
        };
    let live_required = !args.require_live.is_empty();
    let scope = if live_required {
        "required_profile"
    } else {
        "inventory"
    };
    let all_stores_qualified = expected_store_ids.is_subset(&qualified_store_ids);
    let live_qualified = if live_required {
        required_store_ids.is_subset(&qualified_store_ids)
    } else {
        all_stores_qualified
    };
    let live_status = if !drifted_store_ids.is_empty() || !unreadable_store_ids.is_empty() {
        "failed"
    } else if live_qualified {
        "qualified"
    } else {
        "unqualified"
    };
    let inventory_ok = model_ok
        && drifted_store_ids.is_empty()
        && unreadable_store_ids.is_empty()
        && bootstrap_error.is_none();
    // The ok field is always a qualification claim. A successful informational
    // inventory can return exit 0 with ok=false, but cannot certify an empty workspace.
    let ok = inventory_ok && live_qualified;
    let exit_ok = inventory_ok && (!live_required || live_qualified);
    let missing_required_store_ids: Vec<_> = required_store_ids
        .intersection(&uninitialized_store_ids)
        .copied()
        .collect();
    let unreadable_required_store_ids: Vec<_> = required_store_ids
        .intersection(&unreadable_store_ids)
        .copied()
        .collect();
    let drifted_required_store_ids: Vec<_> = required_store_ids
        .intersection(&drifted_store_ids)
        .copied()
        .collect();
    let unqualified_required_store_ids: Vec<_> = required_store_ids
        .difference(&qualified_store_ids)
        .copied()
        .collect();
    let live_stores: Vec<_> = observations
        .iter()
        .filter(|store| store.audit.is_some())
        .collect();
    let unreadable_stores: Vec<_> = observations
        .iter()
        .filter(|store| store.status == "unreadable")
        .collect();
    let drifted_stores: Vec<_> = observations
        .iter()
        .filter(|store| store.status == "drifted")
        .collect();
    let uninitialized_stores: Vec<_> = expected_stores
        .iter()
        .filter(|store| uninitialized_store_ids.contains(store.store_id))
        .map(|store| WorkspaceSqliteStorePaths {
            store_id: store.store_id,
            status: "uninitialized",
            candidate_paths: store.candidate_paths.clone(),
        })
        .collect();

    let model_validation = serde_json::json!({
        "validation": "materialized_sqlite",
        "status": if model_ok { "passed" } else { "failed" },
        "ok": model_ok,
        "model_count": model_meta.len(),
        "table_count": canonical_schema.tables.len(),
        "generated_sqlite_ddl_count": canonical_ddl.len(),
        "audit": canonical_audit,
        "error": model_error,
    });
    let live_qualification = serde_json::json!({
        "status": live_status,
        "scope": scope,
        "required_store_ids": required_store_ids,
        "qualified_store_ids": qualified_store_ids,
        "missing_required_store_ids": missing_required_store_ids,
        "unreadable_required_store_ids": unreadable_required_store_ids,
        "drifted_required_store_ids": drifted_required_store_ids,
        "unqualified_required_store_ids": unqualified_required_store_ids,
        "all_stores_qualified": all_stores_qualified,
    });

    if args.structured_logs_jsonl {
        eprintln!(
            "{}",
            serde_json::json!({
                "event_code": canonical_audit.as_ref().map_or(
                    "SQLMODEL_MODEL_VALIDATION_FAILED",
                    |audit| audit.event_code.as_str()
                ),
                "phase": "model_validation",
                "result": model_validation,
            })
        );
        for store in &observations {
            eprintln!("{}", serde_json::to_string(store)?);
        }
        for store in &uninitialized_stores {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event_code": "SQLMODEL_STORE_UNINITIALIZED",
                    "store_id": store.store_id,
                    "candidate_paths": store.candidate_paths,
                    "status": "uninitialized",
                })
            );
        }
        eprintln!(
            "{}",
            serde_json::json!({
                "event_code": match live_status {
                    "qualified" => "SQLMODEL_LIVE_QUALIFIED",
                    "failed" => "SQLMODEL_LIVE_FAILED",
                    _ => "SQLMODEL_LIVE_UNQUALIFIED",
                },
                "phase": "live_qualification",
                "result": live_qualification,
            })
        );
    }

    let payload = serde_json::json!({
        "schema_version": "franken-node/ops-storage-schema-audit-cli/v2",
        "command": "ops.storage-schema-audit",
        "ok": ok,
        "inventory_ok": inventory_ok,
        "substrate": "sqlmodel_rust+frankensqlite",
        "canonical_domain_models": model_validation,
        "live_qualification": live_qualification,
        "expected_store_count": expected_store_ids.len(),
        "expected_store_ids": expected_store_ids,
        "expected_stores": expected_stores,
        "observed_store_ids": observed_store_ids,
        "live_store_count": observed_store_ids.len(),
        "live_database_count": live_stores.len(),
        "live_stores": live_stores,
        "uninitialized_store_count": uninitialized_store_ids.len(),
        "uninitialized_store_ids": uninitialized_store_ids,
        "uninitialized_stores": uninitialized_stores,
        "unreadable_store_count": unreadable_store_ids.len(),
        "unreadable_store_ids": unreadable_store_ids,
        "unreadable_stores": unreadable_stores,
        "drifted_store_count": drifted_store_ids.len(),
        "drifted_store_ids": drifted_store_ids,
        "drifted_stores": drifted_stores,
        "bootstrap_error": bootstrap_error,
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "ops storage-schema-audit: ok={ok} inventory_ok={inventory_ok} model_validation={} live_qualification={live_status} scope={scope}",
            if model_ok { "passed" } else { "failed" },
        );
        println!(
            "  stores: expected={} observed={} uninitialized={} unreadable={} drifted={} databases={}",
            expected_store_ids.len(),
            observed_store_ids.len(),
            uninitialized_store_ids.len(),
            unreadable_store_ids.len(),
            drifted_store_ids.len(),
            live_stores.len(),
        );
        if live_required {
            println!(
                "  required_stores={}; all_stores_qualified={all_stores_qualified}",
                required_store_ids
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if let Some(audit) = &canonical_audit {
            println!(
                "  model canonical_21_domain_models: expected_tables={} observed_tables={} drift_operations={}",
                audit.expected_table_count, audit.observed_table_count, audit.operation_count,
            );
            for operation in &audit.operations_summary {
                println!("    model drift: {operation}");
            }
        }
        if let Some(error) = &model_error {
            println!("  model validation error: {error}");
        }
        if let Some(error) = &bootstrap_error {
            println!("  telemetry bootstrap error: {error}");
        }
        for store in &observations {
            println!(
                "  {}: status={} path={}",
                store.store_id, store.status, store.path,
            );
            if let Some(audit) = &store.audit {
                for operation in &audit.operations_summary {
                    println!("    drift: {operation}");
                }
            }
            if let Some(error) = &store.error {
                println!("    error: {error}");
            }
        }
        for store in &uninitialized_stores {
            println!(
                "  {}: status=uninitialized candidate_paths={}",
                store.store_id,
                store.candidate_paths.join(","),
            );
        }
        if !unqualified_required_store_ids.is_empty() {
            println!(
                "  unqualified_required_stores={}",
                unqualified_required_store_ids.join(","),
            );
        }
    }
    if !exit_ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "storage schema audit failed: model_valid={model_ok}, live_qualification={live_status}, unqualified_required_stores={}",
            unqualified_required_store_ids.join(","),
        );
    }
    Ok(())
}

pub(crate) fn handle_ops_dgis_fixture_suite(args: &OpsDgisFixtureSuiteArgs) -> Result<()> {
    use frankenengine_node::dgis::fragility_fixtures::{
        evaluate_fixture, load_fixture_from_json, synthesize_active_maintainers_recent_commits,
        synthesize_dependency_chain_fragile, synthesize_diverse_org_ownership,
        synthesize_independent_packages_no_chains, synthesize_key_person_high_share,
        synthesize_multi_quorum_publishers, synthesize_org_concentrated, synthesize_orphaned_pkg,
        synthesize_single_maintainer_dominant, synthesize_well_distributed_maintainers,
    };
    use frankenengine_node::dgis::graph_seeds::{
        build_windowed_graph_from_seed, load_seed_from_json, realistic_npm_topology,
        seed_expected_invariants,
    };
    use frankenengine_node::observability::validation_proof_economics::{
        EconomicsReportingPeriod, ValidationProofEconomicsGenerator,
    };

    let custom_inputs_provided = args.fixture_file.is_some() || args.seed_file.is_some();
    let source = crate::audit_input_source(
        &args.evidence,
        "ops.dgis-fixture-suite",
        custom_inputs_provided.then_some("custom_fixture_or_seed_file"),
    )?;
    let mut fixtures = vec![
        synthesize_single_maintainer_dominant(),
        synthesize_key_person_high_share(),
        synthesize_dependency_chain_fragile(),
        synthesize_org_concentrated(),
        synthesize_orphaned_pkg(),
        synthesize_well_distributed_maintainers(),
        synthesize_diverse_org_ownership(),
        synthesize_active_maintainers_recent_commits(),
        synthesize_independent_packages_no_chains(),
        synthesize_multi_quorum_publishers(),
    ];
    if let Some(fixture_path) = &args.fixture_file {
        let raw = std::fs::read_to_string(fixture_path)
            .with_context(|| format!("failed reading fixture {}", fixture_path.display()))?;
        let custom = load_fixture_from_json(&raw)
            .map_err(|err| anyhow::anyhow!("invalid fragility fixture JSON: {err}"))?;
        fixtures.push(custom);
    }

    let mut verdicts = Vec::with_capacity(fixtures.len());
    let mut passed_fixtures = 0_usize;
    for fixture in &fixtures {
        fixture
            .validate()
            .map_err(|err| anyhow::anyhow!("fixture `{}` invalid: {err}", fixture.name))?;
        let verdict = evaluate_fixture(fixture).map_err(|err| {
            anyhow::anyhow!("fixture `{}` evaluation failed: {err}", fixture.name)
        })?;
        if verdict.passed {
            passed_fixtures = passed_fixtures.saturating_add(1);
        }
        verdicts.push(verdict);
    }

    let seed = if let Some(seed_path) = &args.seed_file {
        let raw = std::fs::read_to_string(seed_path)
            .with_context(|| format!("failed reading seed {}", seed_path.display()))?;
        load_seed_from_json(&raw)
            .map_err(|err| anyhow::anyhow!("invalid graph seed JSON: {err}"))?
    } else {
        realistic_npm_topology()
    };
    seed.validate()
        .map_err(|err| anyhow::anyhow!("graph seed validation failed: {err}"))?;
    let windowed_graph = build_windowed_graph_from_seed(&seed)
        .map_err(|err| anyhow::anyhow!("failed building windowed graph from seed: {err}"))?;
    let expected_invariants = seed_expected_invariants(&seed);

    let now = Utc::now();
    let economics_gen = ValidationProofEconomicsGenerator::new();
    let debt_ledger = ops::validation_proof_debt_ledger::ValidationProofDebtLedger {
        schema_version: "1.0".to_string(),
        generated_at: now,
        summary: ops::validation_proof_debt_ledger::ValidationProofDebtLedgerSummary {
            total_entries: 0,
            retryable_entries: 0,
            blocked_entries: 0,
            stale_entries: 0,
            product_failures: 0,
            source_only_fallbacks: 0,
            proof_cache_reuses: 0,
            entries_blocking_other_beads: 0,
            by_class: BTreeMap::new(),
        },
        entries: Vec::new(),
    };
    let economics_report = economics_gen.generate_report(
        &[],
        &debt_ledger,
        EconomicsReportingPeriod {
            start_time: now,
            end_time: now,
            duration_seconds: 60,
        },
    );

    let ok = passed_fixtures == verdicts.len() && !windowed_graph.nodes.is_empty();
    let payload = serde_json::json!({
        "schema_version": "franken-node/ops-dgis-fixture-suite-cli/v1",
        "command": "ops.dgis-fixture-suite",
        "source": source,
        "evidence_class": if custom_inputs_provided {
            "custom_fixture_plus_synthetic_self_test"
        } else {
            "synthetic_self_test"
        },
        "input_source": if custom_inputs_provided {
            "custom_fixture_or_seed_file"
        } else {
            "builtin_self_test_fixture"
        },
        "live_state_backed": false,
        "ok": ok,
        "fragility_suite": {
            "total_fixtures": verdicts.len(),
            "passed_fixtures": passed_fixtures,
            "verdicts": verdicts,
        },
        "graph_seed": {
            "name": seed.name,
            "observation_count": seed.observations.len(),
            "node_count": windowed_graph.nodes.len(),
            "edge_count": windowed_graph.edges.len(),
            "expected_invariants": {
                "expected_unique_package_versions": expected_invariants.expected_unique_package_versions,
                "expected_unique_maintainers": expected_invariants.expected_unique_maintainers,
                "expected_unique_dependency_targets": expected_invariants.expected_unique_dependency_targets,
                "min_total_nodes": expected_invariants.min_total_nodes,
                "min_total_edges": expected_invariants.min_total_edges,
                "total_observations": expected_invariants.total_observations,
                "expected_unique_observations": expected_invariants.expected_unique_observations,
            },
        },
        "proof_economics_slo": {
            "schema_version": economics_report.schema_version,
            "overall_slo_status": format!("{:?}", economics_report.slo_compliance.overall_status),
        },
    });

    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "ops dgis-fixture-suite: source={source} ok={} passed={}/{} seed_nodes={} seed_edges={}",
            ok,
            passed_fixtures,
            verdicts.len(),
            windowed_graph.nodes.len(),
            windowed_graph.edges.len()
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "dgis fixture suite failed closed ({passed_fixtures}/{} passed)",
            verdicts.len()
        );
    }
    Ok(())
}

pub(crate) fn build_operator_console_models(
    workspace: &Path,
    zone: &str,
) -> Result<(
    frankenengine_node::tools::operator_screens::DoctorScreenModel,
    frankenengine_node::tools::operator_screens::FleetScreenModel,
)> {
    let config_candidate = workspace.join("franken_node.toml");
    let config_override = config_candidate
        .is_file()
        .then_some(config_candidate.as_path());
    let resolved = config::Config::resolve_without_validation_with_env(
        config_override,
        CliOverrides { profile: None },
        &|key| std::env::var(key).ok(),
    )
    .context("failed resolving configuration for ops operator-console")?;
    let doctor_report =
        build_doctor_report_with_policy_input(&resolved, "trace-ops-operator-console", None);
    let mut doc_model = doctor_screen_model(&doctor_report);
    if !doc_model.checks.iter().any(|c| c.code == "DR-SQLMODEL-015") {
        let existing_stores: Vec<_> = workspace_sqlite_store_specs(workspace)
            .into_iter()
            .filter(|(_, path, _)| !sqlite_store_path_is_uninitialized(path))
            .collect();
        if !existing_stores.is_empty() {
            let mut audited = 0_usize;
            let mut drifted = Vec::new();
            for (store_id, db_path, expected) in &existing_stores {
                match frankenengine_node::storage::durable_adapter::DurableFrankensqliteAdapter::introspect_sqlite_file(
                    db_path,
                ) {
                    Ok(live_schema) => {
                        audited = audited.saturating_add(1);
                        let audit = frankenengine_node::storage::models::audit_database_schema(
                            store_id,
                            &live_schema,
                            expected,
                        );
                        if !audit.is_drift_free {
                            drifted.push(format!("{store_id}({})", audit.event_code));
                        }
                    }
                    Err(err) => drifted.push(format!("{store_id}(ERR:{err})")),
                }
            }
            let (status, message) = if drifted.is_empty() {
                (
                    "pass".to_string(),
                    format!(
                        "Audited {audited} live SQLite store(s) via sqlmodel_schema::diff with zero drift."
                    ),
                )
            } else {
                (
                    "fail".to_string(),
                    format!("sqlmodel schema drift in {}", drifted.join(", ")),
                )
            };
            doc_model.checks.push(
                frankenengine_node::tools::operator_screens::DoctorScreenCheck {
                    status,
                    code: "DR-SQLMODEL-015".to_string(),
                    scope: "storage.sqlmodel_schema".to_string(),
                    message,
                },
            );
        }
    }

    let fleet_report = fleet_status_report(workspace, zone)?;
    let fleet_model = fleet_screen_model(&fleet_report);
    Ok((doc_model, fleet_model))
}

pub(crate) fn handle_ops_operator_console(args: &cli::OpsOperatorConsoleArgs) -> Result<()> {
    use frankenengine_node::tools::operator_screens::{
        MIN_CONSOLE_HEIGHT, MIN_SCREEN_WIDTH, OperatorConsoleModel,
        OperatorConsoleSimulationReport, OperatorConsoleStepFrame, buffer_to_string,
        parse_console_key_token,
    };
    use frankentui::render::diff::BufferDiff;
    use frankentui::runtime::simulator::ProgramSimulator;
    use std::io::BufRead as _;

    let (doc_model, fleet_model) = build_operator_console_models(&args.workspace, &args.zone)?;
    let width = args.width.max(MIN_SCREEN_WIDTH);
    let height = args.height.max(MIN_CONSOLE_HEIGHT);
    let mut sim = ProgramSimulator::new(
        OperatorConsoleModel::new(doc_model, fleet_model).with_dimensions(width, height),
    );
    sim.init();
    let mut prev_buffer = sim.capture_frame(width, height).clone();
    let mut steps = Vec::new();
    let mut total_changed_cells = 0_usize;
    let mut live_reprobes = 0_u64;

    let apply_token = |raw_token: &str,
                       sim: &mut ProgramSimulator<OperatorConsoleModel>,
                       prev_buffer: &mut frankentui::Buffer,
                       steps: &mut Vec<OperatorConsoleStepFrame>,
                       total_changed_cells: &mut usize,
                       live_reprobes: &mut u64|
     -> Result<bool> {
        if !sim.is_running() {
            return Ok(false);
        }
        let event = parse_console_key_token(raw_token).map_err(|e| anyhow::anyhow!(e))?;
        let is_refresh = raw_token.trim().eq_ignore_ascii_case("r")
            || raw_token.trim().eq_ignore_ascii_case("refresh");
        if is_refresh {
            let (fresh_doc, fresh_fleet) =
                build_operator_console_models(&args.workspace, &args.zone)?;
            sim.model_mut().replace_snapshots(fresh_doc, fresh_fleet);
            *live_reprobes = live_reprobes.saturating_add(1);
        }
        sim.inject_event(event.clone());
        let cur_w = sim.model().width;
        let cur_h = sim.model().height;
        let next_buffer = sim.capture_frame(cur_w, cur_h).clone();
        let (changed_cells, diff_runs) = if prev_buffer.width() == next_buffer.width()
            && prev_buffer.height() == next_buffer.height()
        {
            let diff = BufferDiff::compute(prev_buffer, &next_buffer);
            (diff.len(), diff.runs().len())
        } else {
            (
                usize::from(next_buffer.width()) * usize::from(next_buffer.height()),
                usize::from(next_buffer.height()),
            )
        };
        *total_changed_cells = total_changed_cells.saturating_add(changed_cells);
        *prev_buffer = next_buffer;
        let step = OperatorConsoleStepFrame {
            step_index: steps.len(),
            event_label: format!("{}:{}", event.event_type_label(), raw_token.trim()),
            active_tab: sim.model().active_tab,
            filter: sim.model().filter,
            scroll_offset: sim.model().scroll_offset,
            visible_rows: sim.model().visible_row_total(),
            changed_cells,
            diff_runs,
            running: sim.is_running(),
        };
        if args.structured_logs_jsonl {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event_code": if sim.is_running() {
                        "FTUI_OPERATOR_CONSOLE_FRAME"
                    } else {
                        "FTUI_OPERATOR_CONSOLE_QUIT"
                    },
                    "step_index": step.step_index,
                    "token": raw_token.trim(),
                    "active_tab": step.active_tab.as_str(),
                    "filter": step.filter.as_str(),
                    "scroll_offset": step.scroll_offset,
                    "visible_rows": step.visible_rows,
                    "changed_cells": step.changed_cells,
                    "diff_runs": step.diff_runs,
                    "running": step.running,
                })
            );
        }
        steps.push(step);
        Ok(sim.is_running())
    };

    if let Some(script) = &args.keys {
        for raw in script.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !apply_token(
                raw,
                &mut sim,
                &mut prev_buffer,
                &mut steps,
                &mut total_changed_cells,
                &mut live_reprobes,
            )? {
                break;
            }
        }
    }

    if args.interactive_stdin && sim.is_running() {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = line.context("failed reading interactive stdin line")?;
            let mut keep_running = true;
            for raw in line
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !apply_token(
                    raw,
                    &mut sim,
                    &mut prev_buffer,
                    &mut steps,
                    &mut total_changed_cells,
                    &mut live_reprobes,
                )? {
                    keep_running = false;
                    break;
                }
            }
            if !keep_running {
                break;
            }
        }
    }

    let final_screen = buffer_to_string(&prev_buffer);
    let m = sim.model();
    let summary = OperatorConsoleSimulationReport {
        initialized: m.initialized,
        running_at_end: sim.is_running(),
        quit_requested: m.quit_requested,
        active_tab: m.active_tab,
        filter: m.filter,
        scroll_offset: m.scroll_offset,
        events_processed: m.events_processed,
        refreshes_requested: m.refreshes_requested,
        ticks_observed: m.ticks_observed,
        frame_count: sim.frame_count(),
        total_changed_cells,
        steps,
        final_screen,
    };

    if args.json {
        let payload = serde_json::json!({
            "schema_version": "franken-node/ops-operator-console-cli/v1",
            "command": "ops.operator-console",
            "ok": summary.initialized,
            "workspace": args.workspace.display().to_string(),
            "zone": args.zone,
            "live_reprobes": live_reprobes,
            "doctor_check_count": m.doctor.checks.len(),
            "fleet_node_count": m.fleet.nodes.len(),
            "simulation": summary,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("{}", summary.final_screen);
    }
    Ok(())
}

pub(crate) fn handle_ops_contract_and_transport_audit(
    args: &cli::OpsContractAndTransportAuditArgs,
) -> Result<()> {
    use frankenengine_node::connector::anti_amplification::{
        AmplificationPolicy, BoundCheckRequest, ResponseBound, check_response_bound,
    };
    use frankenengine_node::connector::frame_parser::{FrameInput, ParserConfig, check_frame};
    use frankenengine_node::connector::prestage_engine::{
        ArtifactCandidate, PrestageConfig, evaluate_candidates,
    };
    use frankenengine_node::connector::trace_context::{TraceContext, TraceStore};
    use frankenengine_node::operator_json_contracts::{
        OperatorJsonSurface, all_operator_json_contracts, operator_json_registry_report,
        validate_operator_json_value,
    };
    use frankenengine_node::runtime::checkpoint_guard::{
        CheckpointGuard, CheckpointGuardConfig, GuardMode,
    };

    let source =
        crate::audit_input_source(&args.evidence, "ops.contract-and-transport-audit", None)?;
    let config_candidate = args.workspace.join("franken_node.toml");
    let config_override = config_candidate
        .is_file()
        .then_some(config_candidate.as_path());
    let resolved = config::Config::resolve_without_validation_with_env(
        config_override,
        CliOverrides { profile: None },
        &|key| std::env::var(key).ok(),
    )
    .context("failed resolving configuration for contract audit")?;
    let doctor_report = build_doctor_report_with_policy_input(&resolved, &args.trace_id, None);
    let doctor_json = serde_json::to_value(&doctor_report)?;
    let doctor_contract_ok =
        validate_operator_json_value(OperatorJsonSurface::DoctorReport, &doctor_json).is_ok();

    let epoch_report = RuntimeEpochReport {
        schema_version: "runtime-epoch-v1",
        command: "runtime.epoch",
        live_node: false,
        compares_live_control_epoch: false,
        local_epoch: 7,
        peer_epoch: Some(7),
        verdict: "matched",
        epoch_delta: Some(0),
        live_seqlock_sequence: None,
        live_quarantine_version: None,
        epoch_guard_accepted: None,
        checkpoint_guard_ok: None,
        evidence_replay_verified: None,
    };
    let epoch_json = serde_json::to_value(&epoch_report)?;
    let epoch_contract_ok =
        validate_operator_json_value(OperatorJsonSurface::RuntimeEpochReport, &epoch_json).is_ok();
    let broken_json = serde_json::json!({"command": "doctor"});
    let broken_contract_rejected =
        validate_operator_json_value(OperatorJsonSurface::DoctorReport, &broken_json).is_err();
    let registry_report = operator_json_registry_report();
    let contract_total = all_operator_json_contracts().len();

    // 2. W3C trace correlation lineage + orphan rejection
    let mut trace_store = TraceStore::new();
    let root_span = TraceContext {
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
        span_id: "00f067aa0ba902b7".to_string(),
        parent_span_id: None,
        timestamp: "2026-11-17T00:00:00Z".to_string(),
    };
    let child_span = root_span.child("b7ad6b7169203331", "2026-11-17T00:00:01Z");
    trace_store
        .record(&root_span)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    trace_store
        .record(&child_span)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let orphan_span = TraceContext {
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
        span_id: "c9912a3310bc4411".to_string(),
        parent_span_id: Some("deadbeefdeadbeef".to_string()),
        timestamp: "2026-11-17T00:00:02Z".to_string(),
    };
    let orphan_rejected = trace_store.record(&orphan_span).is_err();

    // 3. Anti-amplification response bounds
    let amp_policy = AmplificationPolicy::default_policy();
    let (auth_verdict, _) = check_response_bound(
        &BoundCheckRequest {
            request_id: "req-auth-1".to_string(),
            peer_id: "peer:enrolled".to_string(),
            authenticated: true,
            request_bytes: 512,
            declared_bound: ResponseBound {
                max_bytes: 4_096,
                max_items: 16,
            },
            actual_response_bytes: 2_048,
            actual_items: 4,
        },
        &amp_policy,
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (unauth_verdict, _) = check_response_bound(
        &BoundCheckRequest {
            request_id: "req-unauth-flood".to_string(),
            peer_id: "peer:anonymous".to_string(),
            authenticated: false,
            request_bytes: 64,
            declared_bound: ResponseBound {
                max_bytes: 64_000,
                max_items: 16,
            },
            actual_response_bytes: 8_192,
            actual_items: 4,
        },
        &amp_policy,
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 4. Control-frame decode guardrails
    let parser_cfg = ParserConfig::default_config();
    let (valid_frame, _) = check_frame(
        &FrameInput {
            frame_id: "frame-ok-1".to_string(),
            raw_bytes_len: 4_096,
            nesting_depth: 4,
            decode_cpu_ms: 3,
        },
        &parser_cfg,
        "2026-11-17T00:00:00Z",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (dos_frame, _) = check_frame(
        &FrameInput {
            frame_id: "frame-dos-1".to_string(),
            raw_bytes_len: 4_000_000,
            nesting_depth: 64,
            decode_cpu_ms: 250,
        },
        &parser_cfg,
        "2026-11-17T00:00:00Z",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 5. Predictive artifact pre-staging budget
    let (_, prestage_report) = evaluate_candidates(
        &[
            ArtifactCandidate {
                artifact_id: "art:core-stdlib".to_string(),
                size_bytes: 400_000,
                predicted_probability: 0.91,
            },
            ArtifactCandidate {
                artifact_id: "art:rare-addon".to_string(),
                size_bytes: 900_000,
                predicted_probability: 0.22,
            },
        ],
        &PrestageConfig {
            max_bytes: 1_000_000,
            probability_threshold: 0.50,
            max_artifacts_per_cycle: 8,
        },
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 6. Strict loop checkpoint placement guard
    let mut ck_guard = CheckpointGuard::new(
        "orch:control-loop",
        args.trace_id.clone(),
        CheckpointGuardConfig {
            max_iterations_between_checkpoints: 4,
            max_duration_between_checkpoints_ms: 5_000,
            mode: GuardMode::Strict,
            strict_abort_multiplier: 2,
        },
    );
    ck_guard
        .on_iteration(2)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    ck_guard.checkpoint(2);
    let strict_violation_caught = ck_guard.on_iteration(12).is_err();

    let ok = doctor_contract_ok
        && epoch_contract_ok
        && broken_contract_rejected
        && orphan_rejected
        && auth_verdict.allowed
        && !unauth_verdict.allowed
        && valid_frame.allowed
        && !dos_frame.allowed
        && prestage_report.staged_count == 1
        && strict_violation_caught;

    let payload = serde_json::json!({
        "schema_version": "franken-node/ops-contract-and-transport-audit-cli/v1",
        "command": "ops.contract-and-transport-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "operator_json_contracts": {
            "registry_schema_id": registry_report.schema_id,
            "contract_count": contract_total,
            "doctor_live_valid": doctor_contract_ok,
            "runtime_epoch_valid": epoch_contract_ok,
            "missing_required_rejected": broken_contract_rejected,
        },
        "trace_correlation": {
            "root_and_child_recorded": true,
            "orphan_span_rejected": orphan_rejected,
        },
        "anti_amplification": {
            "authenticated_allowed": auth_verdict.allowed,
            "unauthenticated_flood_blocked": !unauth_verdict.allowed,
        },
        "frame_guardrails": {
            "bounded_frame_allowed": valid_frame.allowed,
            "oversized_frame_blocked": !dos_frame.allowed,
        },
        "prestage_engine": {
            "staged_count": prestage_report.staged_count,
            "skipped_count": prestage_report.skipped_count,
            "budget_used": prestage_report.budget_used,
        },
        "checkpoint_guard": {
            "events_emitted": ck_guard.events().len(),
            "strict_uncheckpointed_violation_caught": strict_violation_caught,
        },
    });

    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "ops contract-and-transport-audit self-test: ok={} contracts={} prestaged={} checkpoint_events={}",
            ok,
            contract_total,
            prestage_report.staged_count,
            ck_guard.events().len()
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!("ops contract-and-transport-audit failed closed");
    }
    Ok(())
}
