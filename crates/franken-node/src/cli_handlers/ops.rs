//! CLI handlers for `franken-node ops` (`health-check`, `resource-governor`,
//! `validation-readiness`, `validation-closeout`, `config-audit`, `metrics`,
//! `proof-carrying-evidence`, `compat-corpus-run`, `incident-coverage`, and top-level
//! `ops` command dispatch).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use frankenengine_node::bounded_read_to_string;
use frankenengine_node::cli::{
    self, OpsCommand, OpsCompatCorpusRunArgs, OpsConfigAuditArgs, OpsMetricsFormat,
    OpsProofCarryingEvidenceArgs, OpsResourceGovernorArgs, OpsValidationCloseoutArgs,
    OpsValidationReadinessArgs,
};
use frankenengine_node::config::{self, CliOverrides, Profile};
#[cfg(test)]
use frankenengine_node::control_plane::fleet_transport::FleetTargetKind as PersistedFleetTargetKind;
use frankenengine_node::control_plane::fleet_transport::{
    FLEET_ACTION_LOG_FILE, FLEET_NODE_DIR, FleetAction as PersistedFleetAction,
    FleetActionRecord as PersistedFleetActionRecord,
};
use frankenengine_node::control_plane::fleet_transport_durable;
use frankenengine_node::tools::{
    self,
    replay_bundle::{generate_replay_bundle_from_evidence, read_bundle_from_path_with_trusted_key},
};
use frankenengine_node::{observability, ops, runtime, security};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::ops_audit::{
    handle_ops_contract_and_transport_audit, handle_ops_dgis_fixture_suite,
    handle_ops_evidence_index, handle_ops_fault_schedule_audit, handle_ops_operator_console,
    handle_ops_storage_schema_audit, handle_ops_swarm_handoff, handle_ops_swarm_scenario,
};
#[cfg(feature = "engine")]
use crate::{
    AuthenticatedRunLedgerRecord, OPS_COMPAT_CORPUS_RUN_CLI_SCHEMA_VERSION,
    OPS_PROOF_CARRYING_EVIDENCE_CLI_SCHEMA_VERSION, find_dated_record,
    native_session_forensic_status, run_incident_id,
};
use crate::{
    INCIDENT_EVIDENCE_FILE_NAME, INCIDENT_EVIDENCE_RELATIVE_DIR, MAX_GENERAL_FILE_BYTES,
    OPS_CONFIG_AUDIT_CLI_SCHEMA_VERSION, OPS_HEALTH_CHECK_CLI_SCHEMA_VERSION,
    OPS_HEALTH_CHECK_PROCESS_START, OPS_HEALTH_LEDGER_FILE_CANDIDATES, OPS_HEALTH_PASS_SOURCE,
    OPS_HEALTH_SESSION_COUNT_SOURCE, OPS_HEALTH_UPTIME_SOURCE, OPS_METRICS_CLI_SCHEMA_VERSION,
    OpsConfigAuditReport, OpsConfigAuditState, OpsConfigDependencyImpactReport,
    OpsConfigFieldImpact, OpsConfigFleetState, OpsConfigObservabilityState, OpsConfigProfileImpact,
    OpsConfigReplayState, OpsConfigTrustState, OpsConfigValueChange, OpsHealthCheckReport,
    OpsPrometheusMetricsReport, RUN_DECISION_EVIDENCE_SCHEMA, RUN_LEDGER_RELATIVE_DIR,
    collect_captured_incident_evidence_paths, collect_incident_bundle_paths,
    emit_operator_surface_output, fail_closed_after_json, handle_ops_session_inventory,
    incident_replay_cli_summary, list_active_run_receipts, list_all_run_receipts,
    load_authenticated_run_ledger_record, load_receipt_signing_material,
    missing_replay_bundle_signing_key_error, parse_profile_override, project_ledger_dir,
    project_relative_display, proof_pipeline_readiness_input, read_captured_incident_evidence,
    run_execution_incident_id, run_incident_evidence_relative_path, signing_material_key_id,
};

/// bd-qr5i2.2: produce proof-carrying host-effect evidence (v2) from a
/// real native-engine run, optionally writing it to a file and/or merging it
/// into the compatibility-corpus results artifact the close-condition gate
/// reads.
#[cfg(feature = "engine")]
pub(crate) fn handle_ops_proof_carrying_evidence(
    args: &OpsProofCarryingEvidenceArgs,
) -> Result<()> {
    use ops::proof_carrying_evidence::{
        merge_into_corpus_results, merge_into_l1_verdict_with_verdict,
        produce_lockstep_verdict_evidence, produce_proof_carrying_effects_evidence,
    };

    let evidence = produce_proof_carrying_effects_evidence()?;
    // bd-ry7d1: the L1 verdict artifact additionally requires a REAL
    // dual-runtime lockstep-oracle pass; run it before any file is written so
    // a diverged run leaves every artifact untouched (fail-closed).
    let lockstep_evidence = if args.merge_l1_verdict.is_some() {
        Some(produce_lockstep_verdict_evidence()?)
    } else {
        None
    };
    let l1_verdict = match args.merge_l1_verdict.as_deref() {
        Some(verdict_path) => Some(ops::close_condition::resolve_l1_merge_verdict(
            args.merge_corpus.as_deref(),
            verdict_path,
        )?),
        None => None,
    };
    if let Some(out) = args.out.as_deref() {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("create evidence output directory {}", parent.display())
            })?;
        }
        std::fs::write(
            out,
            format!("{}\n", serde_json::to_string_pretty(&evidence)?),
        )
        .with_context(|| format!("write evidence to {}", out.display()))?;
    }
    if let Some(corpus) = args.merge_corpus.as_deref() {
        merge_into_corpus_results(corpus, &evidence)?;
    }
    if let (Some(verdict_path), Some(lockstep), Some(verdict)) = (
        args.merge_l1_verdict.as_deref(),
        lockstep_evidence.as_ref(),
        l1_verdict,
    ) {
        merge_into_l1_verdict_with_verdict(verdict_path, &evidence, lockstep, verdict)?;
    }
    if args.json {
        if let Some(lockstep) = lockstep_evidence.as_ref() {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": OPS_PROOF_CARRYING_EVIDENCE_CLI_SCHEMA_VERSION,
                    "command": "ops.proof-carrying-evidence",
                    "proof_carrying_effects": evidence,
                    "lockstep_verdict": lockstep,
                }))?
            );
            return Ok(());
        }
        println!("{}", serde_json::to_string_pretty(&evidence)?);
    } else {
        let mut rendered = format!(
            "proof-carrying host-effect evidence (v2; additional L1 conjunct, not the compatibility corpus)\n\
             trace_id: {}\n\
             verified subjects: {}\n\
             effect receipts verified: {}\n\
             invalid receipts: {}\n\
             receipt chain verified: {}\n\
             chain entries: {}",
            evidence.trace_id,
            evidence.verified_subjects.join(", "),
            evidence.effect_receipts_verified,
            evidence.invalid_receipts,
            evidence.receipt_chain_verified,
            evidence.receipt_chain_entries.len(),
        );
        if let Some(lockstep) = lockstep_evidence.as_ref() {
            rendered.push_str(&format!(
                "\nlockstep oracle verdict: {} (runtimes: {}; checks: {}; divergences: {})",
                lockstep.oracle_verdict,
                lockstep.runtimes.join(", "),
                lockstep.checks_total,
                lockstep.divergence_count,
            ));
        }
        if let Some(out) = args.out.as_deref() {
            rendered.push_str(&format!("\nwritten to: {}", out.display()));
        }
        if let Some(corpus) = args.merge_corpus.as_deref() {
            rendered.push_str(&format!("\nmerged into: {}", corpus.display()));
        }
        if let Some(verdict_path) = args.merge_l1_verdict.as_deref() {
            rendered.push_str(&format!(
                "\nL1 verdict artifact updated: {}",
                verdict_path.display()
            ));
        }
        emit_operator_surface_output("ops-proof-carrying-evidence", &rendered)?;
    }
    Ok(())
}

/// Without the `engine` feature there is no native effect-producing run, so
/// the producer fails closed instead of fabricating evidence.
#[cfg(not(feature = "engine"))]
pub(crate) fn handle_ops_proof_carrying_evidence(
    _args: &OpsProofCarryingEvidenceArgs,
) -> Result<()> {
    anyhow::bail!(
        "ops proof-carrying-evidence requires the `engine` feature: the evidence is \
         produced by a real native franken_engine run and cannot be fabricated"
    )
}

/// The 1-minute load average from `/proc/loadavg`, where available.
#[cfg(feature = "engine")]
pub(crate) fn host_load_average_1m() -> Option<f64> {
    std::fs::read_to_string("/proc/loadavg")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// SHA-256 of the executable, computed without retaining its bytes in memory.
/// Linux opens the running image even when its original path was replaced.
/// Other platforms resolve the same executable path used to spawn a deployment
/// child; they do not provide Linux's mapped-image identity guarantee here.
pub(crate) fn current_binary_sha256() -> Option<String> {
    use std::io::Read as _;

    #[cfg(target_os = "linux")]
    let executable = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let executable = std::env::current_exe().ok()?;
    let mut file = std::fs::File::open(executable).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// bd-kfseq: run the committed compatibility corpus across bun (reference
/// leg) and the native franken_engine (this binary's own `run
/// --console-only` path), adjudicate every case through the lockstep oracle,
/// and write the genuine, digest-bound corpus results artifact.
#[cfg(feature = "engine")]
pub(crate) fn handle_ops_compat_corpus_run(args: &OpsCompatCorpusRunArgs) -> Result<()> {
    use ops::compat_corpus_run::{
        build_corpus_results_document_with_references, capture_corpus,
        content_addressed_corpus_version, corpus_generated_at_utc, run_corpus,
    };

    if args.corpus_root.as_os_str().is_empty() {
        anyhow::bail!("--corpus-root is required");
    }
    if args.out.as_os_str().is_empty() {
        anyhow::bail!("--out is required");
    }

    let policy = parse_profile_override(Some(&args.policy))?.unwrap_or(Profile::LegacyRisky);
    let snapshot = capture_corpus(&args.corpus_root)?;
    let corpus_version = content_addressed_corpus_version(&snapshot)?;
    let load_at_start = host_load_average_1m();
    let case_timeout_secs = args.case_timeout_secs.clamp(1, 600);
    let run = run_corpus(
        &snapshot,
        std::time::Duration::from_secs(case_timeout_secs),
        args.require_node_reference,
        policy,
    )?;
    let load_at_end = host_load_average_1m();

    let existing = match std::fs::read_to_string(&args.out) {
        Ok(raw) => Some(
            serde_json::from_str::<serde_json::Value>(&raw).with_context(|| {
                format!(
                    "existing corpus results artifact {} is not valid JSON; refusing to overwrite",
                    args.out.display()
                )
            })?,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("read existing artifact {}", args.out.display()));
        }
    };

    let mut document = build_corpus_results_document_with_references(
        existing.as_ref(),
        &run.outcomes,
        &corpus_version,
        &run.runtimes.bun,
        run.runtimes.node.as_deref(),
        &corpus_generated_at_utc(),
        &args.corpus_root.display().to_string(),
    )?;
    // Record the profile the product leg actually ran under (the result
    // digest covers per-test rows only, so this does not disturb it).
    document["corpus"]["policy_mode"] = serde_json::json!(policy.to_string());
    if policy != Profile::LegacyRisky
        && let Some(command) = document["reproducibility"]["external_repro_command"].as_str()
    {
        let command = command.replacen(
            "ops compat-corpus-run",
            &format!("ops compat-corpus-run --policy {policy}"),
            1,
        );
        document["reproducibility"]["external_repro_command"] = serde_json::json!(command);
    }
    // bd-reality-20260923-26n9r.12 d3: what produced these numbers. The binary
    // digest identifies the build exactly; the git revisions are only what the
    // build embedded (a dev build embeds no engine revision and no dirty flag).
    let source_revision = ops::embedded_source_revision()?;
    document["run_provenance"] = serde_json::json!({
        "binary_sha256": current_binary_sha256(),
        "franken_node_build_git_sha": option_env!("FRANKEN_NODE_GIT_SHA"),
        "source_revision": source_revision,
        "source_revision_note": if source_revision.is_some() {
            "embedded by the release build"
        } else {
            "not embedded: development build; engine revision unknown"
        },
        "policy_mode": policy.to_string(),
        "case_timeout_secs": case_timeout_secs,
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "available_parallelism": std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .ok(),
            "load_average_1m_at_start": load_at_start,
            "load_average_1m_at_end": load_at_end,
        },
    });

    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create artifact directory {}", parent.display()))?;
    }
    std::fs::write(
        &args.out,
        format!("{}\n", serde_json::to_string_pretty(&document)?),
    )
    .with_context(|| format!("write corpus results artifact {}", args.out.display()))?;

    let totals = document.get("totals").cloned().unwrap_or_default();
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": OPS_COMPAT_CORPUS_RUN_CLI_SCHEMA_VERSION,
                "command": "ops.compat-corpus-run",
                "corpus_version": corpus_version,
                "reference_runtimes": document.pointer("/corpus/reference_runtimes"),
                "lockstep_topology": document.pointer("/corpus/lockstep_topology"),
                "totals": totals,
                "ci_gate": document.get("ci_gate"),
                "out": args.out.display().to_string(),
            }))?
        );
    } else {
        let rendered = format!(
            "compatibility corpus lockstep run (genuine)\n\
             corpus version: {corpus_version}\n\
             topology: {}\n\
             reference runtimes: {}\n\
             totals: {totals}\n\
             written to: {}",
            document["corpus"]["lockstep_topology"],
            document["corpus"]["reference_runtimes"],
            args.out.display()
        );
        emit_operator_surface_output("ops-compat-corpus-run", &rendered)?;
    }
    Ok(())
}

/// Without the `engine` feature the franken leg cannot execute natively, so
/// the corpus runner fails closed instead of measuring a fallback runtime.
#[cfg(not(feature = "engine"))]
pub(crate) fn handle_ops_compat_corpus_run(args: &OpsCompatCorpusRunArgs) -> Result<()> {
    if args.corpus_root.as_os_str().is_empty() {
        anyhow::bail!("--corpus-root is required");
    }
    if args.out.as_os_str().is_empty() {
        anyhow::bail!("--out is required");
    }
    anyhow::bail!(
        "ops compat-corpus-run requires the `engine` feature: the franken leg must be \
         the real native engine, not a fallback runtime"
    )
}

pub(crate) fn ops_health_check_report(project_root: &Path) -> Result<OpsHealthCheckReport> {
    Ok(health_from_evidence(&OpsLocalEvidence::read(project_root)?))
}

fn health_from_evidence(evidence: &OpsLocalEvidence) -> OpsHealthCheckReport {
    let git_sha = option_env!("FRANKEN_NODE_GIT_SHA")
        .unwrap_or("unknown")
        .to_string();
    let mut sibling_git_shas = std::collections::BTreeMap::new();
    for (repo, sha) in [
        ("franken_engine", option_env!("FRANKEN_ENGINE_GIT_SHA")),
        ("frankentui", option_env!("FRANKENTUI_GIT_SHA")),
        ("fastapi_rust", option_env!("FASTAPI_RUST_GIT_SHA")),
        ("sqlmodel_rust", option_env!("SQLMODEL_RUST_GIT_SHA")),
    ] {
        if let Some(sha) = sha.filter(|value| !value.is_empty()) {
            sibling_git_shas.insert(repo, sha);
        }
    }

    OpsHealthCheckReport {
        schema_version: OPS_HEALTH_CHECK_CLI_SCHEMA_VERSION,
        command: "ops.health-check",
        uptime_seconds: OPS_HEALTH_CHECK_PROCESS_START.elapsed().as_secs(),
        uptime_source: OPS_HEALTH_UPTIME_SOURCE,
        active_session_count: evidence.sessions,
        session_count_source: OPS_HEALTH_SESSION_COUNT_SOURCE,
        pass: evidence.latest.is_some() && git_sha != "unknown",
        pass_source: OPS_HEALTH_PASS_SOURCE,
        last_successful_evidence_ledger_flush_timestamp: evidence.latest.map(|t| t.to_rfc3339()),
        build_version: env!("CARGO_PKG_VERSION").to_string(),
        // Health remains available for development and single-SHA builds.
        // Only a complete, validated compile-time pair qualifies a campaign.
        source_revision: ops::embedded_source_revision().ok().flatten(),
        sibling_git_shas,
        git_sha,
    }
}

/// One traversal supplies both health and metrics. Archived receipts are still
/// flush evidence, but only a JSON file immediately below a non-archive day
/// counts as an active receipt (the same rule as list_active_run_receipts).
#[derive(Default)]
struct OpsLocalEvidence {
    latest: Option<DateTime<Utc>>,
    sessions: usize,
    incidents: u64,
    receipts: u64,
}

#[derive(Clone, Copy)]
enum EvidenceTree {
    Sessions,
    Incidents,
    Receipts,
    ActiveDay,
    ReceiptHistory,
}

impl EvidenceTree {
    fn child(self, name: &Path) -> Option<Self> {
        match self {
            Self::Sessions => None,
            Self::Incidents => Some(Self::Incidents),
            Self::Receipts if name != Path::new("archive") => Some(Self::ActiveDay),
            Self::Receipts | Self::ActiveDay | Self::ReceiptHistory => Some(Self::ReceiptHistory),
        }
    }
}

impl OpsLocalEvidence {
    fn record(&mut self, tree: EvidenceTree, name: &Path, modified: DateTime<Utc>) {
        match tree {
            EvidenceTree::Sessions => {
                self.sessions = self.sessions.saturating_add(1);
                return;
            }
            EvidenceTree::Incidents => {
                if name != Path::new(INCIDENT_EVIDENCE_FILE_NAME) {
                    return;
                }
                self.incidents = self.incidents.saturating_add(1);
            }
            EvidenceTree::Receipts | EvidenceTree::ActiveDay | EvidenceTree::ReceiptHistory => {
                if name.extension().is_none_or(|extension| extension != "json") {
                    return;
                }
                if matches!(tree, EvidenceTree::ActiveDay) {
                    self.receipts = self.receipts.saturating_add(1);
                }
            }
        }
        self.latest = self.latest.max(Some(modified));
    }

    fn read(project: &Path) -> Result<Self> {
        let mut snapshot = Self::default();
        let db_path = observability::evidence_ledger_durable::durable_store_path(Path::new(""));
        let files = OPS_HEALTH_LEDGER_FILE_CANDIDATES
            .iter()
            .map(Path::new)
            .chain(std::iter::once(db_path.as_path()));
        let trees = [
            ("sessions", EvidenceTree::Sessions),
            ("incidents", EvidenceTree::Incidents),
            ("execution-receipts", EvidenceTree::Receipts),
        ];

        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, openat, statat};
            use rustix::io::Errno;
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;

            // Open each component relative to its pinned parent. A swapped
            // directory must never redirect a pending traversal into a peer.
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let mut state = openat(CWD, project, flags, Mode::empty())
                .context("open project directory for local evidence")?;
            for component in [".franken-node", "state"] {
                state = match openat(&state, component, flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => return Ok(snapshot),
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("open local evidence directory {component}"));
                    }
                };
            }
            let modified = |stat: &rustix::fs::Stat| -> Result<DateTime<Utc>> {
                let seconds = i64::try_from(i128::from(stat.st_mtime))?;
                let nanos = u32::try_from(stat.st_mtime_nsec)?;
                DateTime::from_timestamp(seconds, nanos).context("invalid evidence timestamp")
            };
            for name in files {
                let stat = match statat(&state, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) => stat,
                    Err(Errno::NOENT) => continue,
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("inspect local evidence {}", name.display()));
                    }
                };
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    || stat.st_nlink != 1
                {
                    anyhow::bail!(
                        "expected an unaliased local evidence file: {}",
                        name.display()
                    );
                }
                snapshot.latest = snapshot.latest.max(Some(modified(&stat)?));
            }
            for (root, tree) in trees {
                let directory = match openat(&state, root, flags, Mode::empty()) {
                    Ok(fd) => Dir::new(fd)?,
                    Err(Errno::NOENT) => continue,
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("open local evidence directory {root}"));
                    }
                };
                // Hold one descriptor per level, independent of the number
                // of days, receipts or incidents alongside one another.
                let mut pending = vec![(directory, tree)];
                while let Some((dir, kind)) = pending.last_mut() {
                    let Some(entry) = dir.next() else {
                        pending.pop();
                        continue;
                    };
                    let entry = entry?;
                    let bytes = entry.file_name().to_bytes();
                    if matches!(bytes, b"." | b"..") {
                        continue;
                    }
                    let name = Path::new(OsStr::from_bytes(bytes));
                    let parent = dir.fd()?;
                    let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
                    match FileType::from_raw_mode(stat.st_mode) {
                        FileType::Directory => {
                            if let Some(subtree) = kind.child(name) {
                                let child = openat(parent, name, flags, Mode::empty())?;
                                pending.push((Dir::new(child)?, subtree));
                            }
                        }
                        FileType::RegularFile => snapshot.record(*kind, name, modified(&stat)?),
                        _ => {}
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            fn local_metadata(path: &Path) -> Result<Option<std::fs::Metadata>> {
                let metadata = match std::fs::symlink_metadata(path) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    result => result
                        .with_context(|| format!("inspect local evidence {}", path.display()))?,
                };
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt as _;
                    if metadata.file_attributes() & 0x400 != 0 {
                        anyhow::bail!("reparse point in local evidence path: {}", path.display());
                    }
                }
                if metadata.is_symlink() {
                    anyhow::bail!("symlink in local evidence path: {}", path.display());
                }
                Ok(Some(metadata))
            }

            let mut state = project.to_owned();
            for component in [".franken-node", "state"] {
                state.push(component);
                if local_metadata(&state)?.is_none() {
                    return Ok(snapshot);
                }
            }
            for name in files {
                if let Some(metadata) = local_metadata(&state.join(name))? {
                    if !metadata.is_file() {
                        anyhow::bail!("expected a local evidence file: {}", name.display());
                    }
                    snapshot.latest = snapshot.latest.max(Some(metadata.modified()?.into()));
                }
            }
            for (root, tree) in trees {
                let mut pending = vec![(state.join(root), tree)];
                while let Some((dir, kind)) = pending.pop() {
                    if local_metadata(&dir)?.is_none() {
                        continue;
                    }
                    for entry in std::fs::read_dir(dir)? {
                        let entry = entry?;
                        let name = entry.file_name();
                        let name = Path::new(&name);
                        let file_type = entry.file_type()?;
                        if file_type.is_dir() {
                            if let Some(subtree) = kind.child(name) {
                                pending.push((entry.path(), subtree));
                            }
                        } else if file_type.is_file() {
                            snapshot.record(kind, name, entry.metadata()?.modified()?.into());
                        }
                    }
                }
            }
        }
        Ok(snapshot)
    }
}

pub(crate) const OPS_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/ops-error-cli/v1";

pub(crate) fn emit_ops_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": OPS_ERROR_CLI_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn ops_fail(command: &str, json: bool, error: anyhow::Error) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_ops_error_json(command, &message)?;
        fail_closed_after_json();
    }
    // bd-kx70h: preserve the full cause chain for human diagnostics — the
    // flattened message hid the root cause of multi-step provisioning
    // failures (corpus child-process authority triage). The JSON surface
    // keeps its stable message-only shape.
    Err(error)
}

pub(crate) fn emit_ops_health_check_report(
    report: &OpsHealthCheckReport,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        let flush_timestamp = report
            .last_successful_evidence_ledger_flush_timestamp
            .as_deref()
            .unwrap_or("none");
        println!(
            "ops health-check: pass={} (compiled git SHA plus a local ledger/receipt file; not per-surface daemon liveness)",
            report.pass
        );
        println!(
            "  uptime_seconds={} (this CLI process; not a long-running node daemon)",
            report.uptime_seconds
        );
        println!(
            "  active_session_count={} (persisted .franken-node/state/sessions files; not a live SessionManager)",
            report.active_session_count
        );
        println!("  last_successful_evidence_ledger_flush_timestamp={flush_timestamp}");
        println!("  build_version={}", report.build_version);
        println!("  git_sha={}", report.git_sha);
    }
    Ok(())
}

pub(crate) fn ops_resource_governor_report(
    args: &OpsResourceGovernorArgs,
) -> Result<runtime::resource_governor::ResourceGovernorReport> {
    let now = Utc::now();
    let mut observation = if let Some(path) = &args.process_snapshot {
        runtime::resource_governor::read_snapshot_file(path, now)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
    } else {
        runtime::resource_governor::observe_live_validation_processes(now)
    };
    observation.merge_hints(
        args.rch_queue_depth,
        args.active_proof_classes.clone(),
        args.target_dir_usage_mb,
        args.memory_used_mb,
        args.cpu_load_permyriad,
    );

    Ok(runtime::resource_governor::evaluate_resource_governor(
        runtime::resource_governor::ResourceGovernorRequest {
            trace_id: args.trace_id.clone(),
            requested_proof_class: args.requested_proof_class.clone(),
            source_only_allowed: args.source_only_allowed,
        },
        observation,
        runtime::resource_governor::ResourceGovernorThresholds::default(),
        now,
    ))
}

pub(crate) fn emit_ops_resource_governor_report(
    report: &runtime::resource_governor::ResourceGovernorReport,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        let rch_queue_depth = report
            .observation
            .rch_queue_depth
            .map(|depth| depth.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let active_proof_classes = if report.observation.active_proof_classes.is_empty() {
            "none".to_string()
        } else {
            report.observation.active_proof_classes.join(",")
        };
        println!(
            "ops resource-governor: decision={}",
            report.decision.kind.as_str()
        );
        println!(
            "  source={} (procfs live sample unless --process-snapshot was supplied)",
            report.observation.source
        );
        println!("  trace_id={}", report.trace_id);
        println!("  reason_code={}", report.decision.reason_code);
        println!("  reason={}", report.decision.reason);
        println!(
            "  recommended_backoff_ms={}",
            report.decision.recommended_backoff_ms
        );
        println!(
            "  validation_processes={}",
            report.observation.process_counts.total_validation_processes
        );
        println!("  rch_queue_depth={rch_queue_depth}");
        println!("  active_proof_classes={active_proof_classes}");
        println!("  next_action={}", report.decision.next_action);
    }
    Ok(())
}

pub(crate) fn ops_validation_readiness_report(
    args: &OpsValidationReadinessArgs,
) -> Result<ops::validation_readiness::ValidationReadinessReport> {
    // `resolved_input` collapses both `--input` and the positional path so
    // either invocation style works.
    let input = proof_pipeline_readiness_input(args.resolved_input(), &args.receipts)?;

    Ok(
        ops::validation_readiness::build_validation_readiness_report(
            &input,
            args.trace_id.clone(),
            Utc::now(),
        )
        .with_cli_input_source(validation_readiness_input_source(args)),
    )
}

pub(crate) fn emit_ops_validation_readiness_report(
    report: &ops::validation_readiness::ValidationReadinessReport,
    json: bool,
) -> Result<()> {
    if json {
        println!(
            "{}",
            ops::validation_readiness::render_validation_readiness_json(report)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
        );
    } else {
        println!(
            "{}",
            ops::validation_readiness::render_validation_readiness_human(report)
        );
    }
    Ok(())
}

pub(crate) fn validation_readiness_input_source(args: &OpsValidationReadinessArgs) -> &'static str {
    if args.resolved_input().is_some() {
        ops::validation_readiness::VALIDATION_READINESS_INPUT_SOURCE_SNAPSHOT_FILE
    } else if !args.receipts.is_empty() {
        ops::validation_readiness::VALIDATION_READINESS_INPUT_SOURCE_RECEIPTS_ONLY
    } else {
        ops::validation_readiness::VALIDATION_READINESS_INPUT_SOURCE_EMPTY_DEFAULT
    }
}

pub(crate) fn ops_validation_closeout_report(
    args: &OpsValidationCloseoutArgs,
) -> Result<ops::validation_closeout::ValidationCloseoutReport> {
    if args.bead_id.is_empty() {
        anyhow::bail!("--bead-id is required");
    }
    if args.receipt.as_os_str().is_empty() {
        anyhow::bail!("--receipt is required");
    }
    let receipt = ops::validation_readiness::read_validation_receipt(&args.receipt)
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let mut options =
        ops::validation_closeout::ValidationCloseoutOptions::new(&args.bead_id, &args.trace_id);
    options.max_output_excerpt_bytes = args.max_output_bytes;
    if let Some(path) = &args.stdout_excerpt {
        options.stdout_text = Some(
            ops::validation_closeout::read_closeout_output_text(path)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?,
        );
    }
    if let Some(path) = &args.stderr_excerpt {
        options.stderr_text = Some(
            ops::validation_closeout::read_closeout_output_text(path)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?,
        );
    }
    ops::validation_closeout::build_validation_closeout_report(&receipt, &options, Utc::now())
        .map_err(|err| anyhow::anyhow!(err.to_string()))
}

pub(crate) fn emit_ops_validation_closeout_report(
    report: &ops::validation_closeout::ValidationCloseoutReport,
    json: bool,
) -> Result<()> {
    if json {
        println!(
            "{}",
            ops::validation_closeout::render_validation_closeout_json(report)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
        );
    } else {
        println!(
            "{}",
            ops::validation_closeout::render_validation_closeout_human(report)
        );
    }
    Ok(())
}

pub(crate) fn ops_config_audit_report(args: &OpsConfigAuditArgs) -> Result<OpsConfigAuditReport> {
    let profile_override = parse_profile_override(args.profile.as_deref())?;
    let resolved = config::Config::resolve(
        args.config.as_deref(),
        CliOverrides {
            profile: profile_override,
        },
    )
    .map_err(|err| {
        anyhow::anyhow!("failed resolving configuration for ops config-audit: {err:#}")
    })?;
    let active_state = build_ops_config_audit_state(&resolved.config);
    let dependency_impact =
        build_ops_config_dependency_impact(args.config.as_deref(), &resolved, &active_state)?;

    Ok(OpsConfigAuditReport {
        schema_version: OPS_CONFIG_AUDIT_CLI_SCHEMA_VERSION,
        command: "ops config-audit".to_string(),
        trace_id: args.trace_id.clone(),
        selected_profile: resolved.selected_profile.to_string(),
        source_path: resolved
            .source_path
            .as_ref()
            .map(|path| path.display().to_string()),
        merge_decisions: resolved.decisions.clone(),
        active_state,
        dependency_impact,
    })
}

pub(crate) fn build_ops_config_audit_state(config: &config::Config) -> OpsConfigAuditState {
    OpsConfigAuditState {
        compatibility_mode: config.compatibility.mode.to_string(),
        trust: OpsConfigTrustState {
            risky_requires_fresh_revocation: config.trust.risky_requires_fresh_revocation,
            dangerous_requires_fresh_revocation: config.trust.dangerous_requires_fresh_revocation,
            quarantine_on_high_risk: config.trust.quarantine_on_high_risk,
            card_cache_ttl_secs: config.trust.card_cache_ttl_secs,
            freshness_window_secs: config.trust.freshness_window_secs,
            min_trust_score: config.trust.min_trust_score,
            decay_factor: config.trust.decay_factor,
            require_signatures: config.registry.require_signatures,
            require_provenance: config.registry.require_provenance,
            minimum_assurance_level: config.registry.minimum_assurance_level,
        },
        fleet: OpsConfigFleetState {
            state_dir: config
                .fleet
                .state_dir
                .as_ref()
                .map(|path| path.display().to_string()),
            node_id: config.fleet.node_id.clone(),
            poll_interval_seconds: config.fleet.poll_interval_seconds,
            convergence_timeout_seconds: config.fleet.convergence_timeout_seconds,
            barrier_timeout_ms: config.fleet.barrier_timeout_ms,
        },
        replay: OpsConfigReplayState {
            persist_high_severity: config.replay.persist_high_severity,
            bundle_version: config.replay.bundle_version.clone(),
            max_replay_capsule_freshness_secs: config.replay.max_replay_capsule_freshness_secs,
            capsule_freshness_secs: config.replay.capsule_freshness_secs,
        },
        observability: OpsConfigObservabilityState {
            namespace: config.observability.namespace.clone(),
            emit_structured_audit_events: config.observability.emit_structured_audit_events,
            max_receipts: config.observability.max_receipts,
        },
    }
}

pub(crate) fn build_ops_config_dependency_impact(
    explicit_path: Option<&Path>,
    resolved: &config::ResolvedConfig,
    active_state: &OpsConfigAuditState,
) -> Result<OpsConfigDependencyImpactReport> {
    let triggered_by = resolved
        .decisions
        .iter()
        .filter_map(ops_config_field_impact)
        .collect();
    let mut profile_diffs = Vec::new();

    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        if profile == resolved.selected_profile {
            continue;
        }

        let candidate = config::Config::resolve(
            explicit_path,
            CliOverrides {
                profile: Some(profile),
            },
        )
        .with_context(|| format!("failed resolving config impact for profile {profile}"))?;
        let candidate_state = build_ops_config_audit_state(&candidate.config);
        let changes = diff_ops_config_states(active_state, &candidate_state);
        let mut changed_domains = Vec::new();
        for change in &changes {
            if !changed_domains
                .iter()
                .any(|domain| domain == &change.domain)
            {
                changed_domains.push(change.domain.clone());
            }
        }

        profile_diffs.push(OpsConfigProfileImpact {
            profile: profile.to_string(),
            changed_domains,
            changes,
        });
    }

    Ok(OpsConfigDependencyImpactReport {
        triggered_by,
        profile_diffs,
    })
}

pub(crate) fn ops_config_field_impact(
    decision: &config::MergeDecision,
) -> Option<OpsConfigFieldImpact> {
    const PROFILE_DOMAINS: &[&str] =
        &["compatibility", "trust", "fleet", "replay", "observability"];
    const COMPATIBILITY_DOMAINS: &[&str] = &["compatibility"];
    const TRUST_DOMAINS: &[&str] = &["trust"];
    const FLEET_DOMAINS: &[&str] = &["fleet"];
    const REPLAY_DOMAINS: &[&str] = &["replay"];
    const OBSERVABILITY_DOMAINS: &[&str] = &["observability"];

    let field = decision.field.as_str();
    let (domains, effect): (&[&str], &str) = match field {
        "profile" => (
            PROFILE_DOMAINS,
            "Profile-derived defaults and profile blocks shift compatibility, trust, fleet, replay, and observability behavior together.",
        ),
        "compatibility.mode" => (
            COMPATIBILITY_DOMAINS,
            "Changes migration/runtime API tolerance and the compatibility enforcement posture.",
        ),
        "trust.risky_requires_fresh_revocation" => (
            TRUST_DOMAINS,
            "Changes whether risky trust actions require fresh revocation evidence.",
        ),
        "trust.dangerous_requires_fresh_revocation" => (
            TRUST_DOMAINS,
            "Changes whether dangerous trust actions hard-require fresh revocation evidence.",
        ),
        "trust.quarantine_on_high_risk" => (
            TRUST_DOMAINS,
            "Changes whether high-risk extensions are automatically quarantined.",
        ),
        "trust.card_cache_ttl_secs" => (
            TRUST_DOMAINS,
            "Changes how long cached trust cards remain reusable before refresh.",
        ),
        "trust.freshness_window_secs" => (
            TRUST_DOMAINS,
            "Changes the acceptable freshness window for trust metadata.",
        ),
        "trust.min_trust_score" => (
            TRUST_DOMAINS,
            "Changes the minimum trust score required for admission decisions.",
        ),
        "trust.decay_factor" => (
            TRUST_DOMAINS,
            "Changes how aggressively trust scores decay over time.",
        ),
        "registry.require_signatures" => (
            TRUST_DOMAINS,
            "Changes whether unsigned artifacts are rejected during registry admission.",
        ),
        "registry.require_provenance" => (
            TRUST_DOMAINS,
            "Changes whether provenance metadata is required during registry admission.",
        ),
        "registry.minimum_assurance_level" => (
            TRUST_DOMAINS,
            "Changes the minimum assurance level required for trusted registry artifacts.",
        ),
        "fleet.state_dir" => (
            FLEET_DOMAINS,
            "Changes where fleet state is read and written on disk.",
        ),
        "fleet.node_id" => (
            FLEET_DOMAINS,
            "Changes the stable node identity used by fleet agent mode.",
        ),
        "fleet.poll_interval_seconds" => (
            FLEET_DOMAINS,
            "Changes how frequently the fleet agent polls for convergence work.",
        ),
        "fleet.convergence_timeout_seconds" => (
            FLEET_DOMAINS,
            "Changes how long quarantine/release automation waits for fleet convergence.",
        ),
        "fleet.barrier_timeout_ms" => (
            FLEET_DOMAINS,
            "Changes the timeout budget for fleet barrier coordination.",
        ),
        "replay.persist_high_severity" => (
            REPLAY_DOMAINS,
            "Changes whether high-severity replay artifacts are persisted automatically.",
        ),
        "replay.bundle_version" => (
            REPLAY_DOMAINS,
            "Changes the replay bundle wire contract emitted for incident response.",
        ),
        "replay.max_replay_capsule_freshness_secs" => (
            REPLAY_DOMAINS,
            "Changes the maximum permitted replay capsule freshness window.",
        ),
        "replay.capsule_freshness_secs" => (
            REPLAY_DOMAINS,
            "Changes the live replay capsule freshness override used by verification tooling.",
        ),
        "observability.namespace" => (
            OBSERVABILITY_DOMAINS,
            "Changes the metric/event namespace consumed by automation and dashboards.",
        ),
        "observability.emit_structured_audit_events" => (
            OBSERVABILITY_DOMAINS,
            "Changes whether structured audit events are emitted for operators and automation.",
        ),
        "observability.max_receipts" => (
            OBSERVABILITY_DOMAINS,
            "Changes on-disk receipt retention and archival pressure.",
        ),
        _ => return None,
    };

    Some(OpsConfigFieldImpact {
        field: decision.field.clone(),
        stage: decision.stage.clone(),
        domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
        effect: effect.to_string(),
    })
}

pub(crate) fn diff_ops_config_states(
    current: &OpsConfigAuditState,
    candidate: &OpsConfigAuditState,
) -> Vec<OpsConfigValueChange> {
    let mut changes = Vec::new();

    push_ops_config_change(
        &mut changes,
        "compatibility",
        "mode",
        current.compatibility_mode.clone(),
        candidate.compatibility_mode.clone(),
        "Changes migration/runtime API tolerance.",
    );

    push_ops_config_change(
        &mut changes,
        "trust",
        "risky_requires_fresh_revocation",
        current.trust.risky_requires_fresh_revocation.to_string(),
        candidate.trust.risky_requires_fresh_revocation.to_string(),
        "Changes whether risky trust actions require fresh revocation evidence.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "dangerous_requires_fresh_revocation",
        current
            .trust
            .dangerous_requires_fresh_revocation
            .to_string(),
        candidate
            .trust
            .dangerous_requires_fresh_revocation
            .to_string(),
        "Changes whether dangerous trust actions hard-require fresh revocation evidence.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "quarantine_on_high_risk",
        current.trust.quarantine_on_high_risk.to_string(),
        candidate.trust.quarantine_on_high_risk.to_string(),
        "Changes whether high-risk extensions auto-quarantine.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "card_cache_ttl_secs",
        format_optional(current.trust.card_cache_ttl_secs),
        format_optional(candidate.trust.card_cache_ttl_secs),
        "Changes trust-card cache freshness budget.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "freshness_window_secs",
        format_optional(current.trust.freshness_window_secs),
        format_optional(candidate.trust.freshness_window_secs),
        "Changes the acceptable freshness window for trust metadata.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "min_trust_score",
        format_optional(current.trust.min_trust_score),
        format_optional(candidate.trust.min_trust_score),
        "Changes the minimum trust score required for admission decisions.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "decay_factor",
        format_optional(current.trust.decay_factor),
        format_optional(candidate.trust.decay_factor),
        "Changes how aggressively trust scores decay over time.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "require_signatures",
        current.trust.require_signatures.to_string(),
        candidate.trust.require_signatures.to_string(),
        "Changes whether unsigned registry artifacts are rejected.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "require_provenance",
        current.trust.require_provenance.to_string(),
        candidate.trust.require_provenance.to_string(),
        "Changes whether provenance metadata is mandatory for registry admission.",
    );
    push_ops_config_change(
        &mut changes,
        "trust",
        "minimum_assurance_level",
        current.trust.minimum_assurance_level.to_string(),
        candidate.trust.minimum_assurance_level.to_string(),
        "Changes the minimum assurance level required for trusted registry artifacts.",
    );

    push_ops_config_change(
        &mut changes,
        "fleet",
        "state_dir",
        format_optional(current.fleet.state_dir.clone()),
        format_optional(candidate.fleet.state_dir.clone()),
        "Changes where fleet state is persisted.",
    );
    push_ops_config_change(
        &mut changes,
        "fleet",
        "node_id",
        format_optional(current.fleet.node_id.clone()),
        format_optional(candidate.fleet.node_id.clone()),
        "Changes the stable node identifier used by fleet agent mode.",
    );
    push_ops_config_change(
        &mut changes,
        "fleet",
        "poll_interval_seconds",
        format_optional(current.fleet.poll_interval_seconds),
        format_optional(candidate.fleet.poll_interval_seconds),
        "Changes how frequently the fleet agent polls for work.",
    );
    push_ops_config_change(
        &mut changes,
        "fleet",
        "convergence_timeout_seconds",
        current.fleet.convergence_timeout_seconds.to_string(),
        candidate.fleet.convergence_timeout_seconds.to_string(),
        "Changes how long fleet automation waits for convergence.",
    );
    push_ops_config_change(
        &mut changes,
        "fleet",
        "barrier_timeout_ms",
        format_optional(current.fleet.barrier_timeout_ms),
        format_optional(candidate.fleet.barrier_timeout_ms),
        "Changes the timeout budget for fleet barrier coordination.",
    );

    push_ops_config_change(
        &mut changes,
        "replay",
        "persist_high_severity",
        current.replay.persist_high_severity.to_string(),
        candidate.replay.persist_high_severity.to_string(),
        "Changes whether high-severity replay artifacts are persisted automatically.",
    );
    push_ops_config_change(
        &mut changes,
        "replay",
        "bundle_version",
        current.replay.bundle_version.clone(),
        candidate.replay.bundle_version.clone(),
        "Changes the replay bundle wire contract emitted for incident response.",
    );
    push_ops_config_change(
        &mut changes,
        "replay",
        "max_replay_capsule_freshness_secs",
        current.replay.max_replay_capsule_freshness_secs.to_string(),
        candidate
            .replay
            .max_replay_capsule_freshness_secs
            .to_string(),
        "Changes the maximum permitted replay capsule freshness window.",
    );
    push_ops_config_change(
        &mut changes,
        "replay",
        "capsule_freshness_secs",
        format_optional(current.replay.capsule_freshness_secs),
        format_optional(candidate.replay.capsule_freshness_secs),
        "Changes the live replay capsule freshness override used by verification tooling.",
    );

    push_ops_config_change(
        &mut changes,
        "observability",
        "namespace",
        current.observability.namespace.clone(),
        candidate.observability.namespace.clone(),
        "Changes the metric/event namespace consumed by dashboards and automation.",
    );
    push_ops_config_change(
        &mut changes,
        "observability",
        "emit_structured_audit_events",
        current
            .observability
            .emit_structured_audit_events
            .to_string(),
        candidate
            .observability
            .emit_structured_audit_events
            .to_string(),
        "Changes whether structured audit events are emitted for operators and automation.",
    );
    push_ops_config_change(
        &mut changes,
        "observability",
        "max_receipts",
        format_optional(current.observability.max_receipts),
        format_optional(candidate.observability.max_receipts),
        "Changes on-disk receipt retention and archival pressure.",
    );

    changes
}

pub(crate) fn push_ops_config_change(
    changes: &mut Vec<OpsConfigValueChange>,
    domain: &str,
    field: &str,
    current: String,
    candidate: String,
    effect: &str,
) {
    if current == candidate {
        return;
    }

    changes.push(OpsConfigValueChange {
        domain: domain.to_string(),
        field: field.to_string(),
        current,
        candidate,
        effect: effect.to_string(),
    });
}

pub(crate) fn format_optional<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "<default>".to_string())
}

pub(crate) fn merge_stage_label(stage: &config::MergeStage) -> &'static str {
    match stage {
        config::MergeStage::Default => "default",
        config::MergeStage::Profile => "profile",
        config::MergeStage::File => "file",
        config::MergeStage::Env => "env",
        config::MergeStage::Cli => "cli",
    }
}

pub(crate) fn render_ops_config_audit_report_human(report: &OpsConfigAuditReport) -> String {
    let mut lines = vec![
        format!(
            "ops config-audit: profile={} trace_id={}",
            report.selected_profile, report.trace_id
        ),
        format!(
            "source={}",
            report
                .source_path
                .clone()
                .unwrap_or_else(|| "<defaults>".to_string())
        ),
        format!(
            "compatibility_mode={}",
            report.active_state.compatibility_mode
        ),
        format!(
            "trust: risky_requires_fresh_revocation={} dangerous_requires_fresh_revocation={} quarantine_on_high_risk={} min_trust_score={} minimum_assurance_level={}",
            report.active_state.trust.risky_requires_fresh_revocation,
            report
                .active_state
                .trust
                .dangerous_requires_fresh_revocation,
            report.active_state.trust.quarantine_on_high_risk,
            format_optional(report.active_state.trust.min_trust_score),
            report.active_state.trust.minimum_assurance_level,
        ),
        format!(
            "fleet: node_id={} poll_interval_seconds={} convergence_timeout_seconds={} barrier_timeout_ms={}",
            format_optional(report.active_state.fleet.node_id.clone()),
            format_optional(report.active_state.fleet.poll_interval_seconds),
            report.active_state.fleet.convergence_timeout_seconds,
            format_optional(report.active_state.fleet.barrier_timeout_ms),
        ),
        format!(
            "replay: persist_high_severity={} bundle_version={} capsule_freshness_secs={}",
            report.active_state.replay.persist_high_severity,
            report.active_state.replay.bundle_version,
            format_optional(report.active_state.replay.capsule_freshness_secs),
        ),
        format!(
            "observability: namespace={} emit_structured_audit_events={} max_receipts={}",
            report.active_state.observability.namespace,
            report
                .active_state
                .observability
                .emit_structured_audit_events,
            format_optional(report.active_state.observability.max_receipts),
        ),
    ];

    if !report.dependency_impact.triggered_by.is_empty() {
        lines.push(String::new());
        lines.push("merge impacts:".to_string());
        for impact in &report.dependency_impact.triggered_by {
            lines.push(format!(
                "  [{}] {} => domains={} effect={}",
                merge_stage_label(&impact.stage),
                impact.field,
                impact.domains.join(","),
                impact.effect
            ));
        }
    }

    lines.push(String::new());
    lines.push("profile diffs:".to_string());
    for diff in &report.dependency_impact.profile_diffs {
        lines.push(format!(
            "  {}: changed_domains={} change_count={}",
            diff.profile,
            if diff.changed_domains.is_empty() {
                "none".to_string()
            } else {
                diff.changed_domains.join(",")
            },
            diff.changes.len()
        ));
        for change in diff.changes.iter().take(6) {
            lines.push(format!(
                "    {}.{}: {} -> {} ({})",
                change.domain, change.field, change.current, change.candidate, change.effect
            ));
        }
    }

    lines.join("\n")
}

pub(crate) fn ops_metrics_report(project_root: &Path) -> Result<OpsPrometheusMetricsReport> {
    let evidence = OpsLocalEvidence::read(project_root)?;
    let health = health_from_evidence(&evidence);
    let state_dir = project_root.join(".franken-node/state");
    let fleet_state_dir = resolve_ops_metrics_fleet_state_dir(project_root)?;

    Ok(OpsPrometheusMetricsReport {
        schema_version: OPS_METRICS_CLI_SCHEMA_VERSION,
        command: "ops.metrics",
        last_successful_evidence_ledger_flush_timestamp_seconds: evidence
            .latest
            .map(|t| u64::try_from(t.timestamp()))
            .transpose()
            .context("evidence flush timestamp predates the Unix epoch")?
            .unwrap_or(0),
        evidence_ledger_spill_entries: count_evidence_ledger_spill_entries(&state_dir)?,
        incident_evidence_files: evidence.incidents,
        execution_receipts: evidence.receipts,
        fleet_active_quarantines: count_active_fleet_quarantines(&fleet_state_dir)?,
        fleet_node_records: if fleet_state_dir.join("fleet-state.db").is_file() {
            fleet_transport_durable::count_node_statuses(&fleet_state_dir)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
        } else {
            count_matching_files(&fleet_state_dir.join(FLEET_NODE_DIR), |_| true)?
        },
        health,
    })
}

pub(crate) fn resolve_ops_metrics_fleet_state_dir(project_root: &Path) -> Result<PathBuf> {
    let config_path = project_root.join("franken_node.toml");
    if !config_path.is_file() {
        return Ok(project_root.join(".franken-node/state/fleet"));
    }

    let resolved = config::Config::resolve(Some(&config_path), CliOverrides::default())
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    if let Some(path) = &resolved.config.fleet.state_dir {
        if path.is_absolute() {
            return Ok(path.clone());
        }
        if let Some(source_root) = resolved.source_path.as_deref().and_then(Path::parent) {
            return Ok(source_root.join(path));
        }
        return Ok(project_root.join(path));
    }

    Ok(project_root.join(".franken-node/state/fleet"))
}

pub(crate) fn count_evidence_ledger_spill_entries(state_dir: &Path) -> Result<u64> {
    // The durable frankensqlite store is the authoritative sink; when it
    // exists its row count replaces the legacy spill-file tally (mirroring
    // the fleet transport's durable-first metrics readers).
    if let Some(count) = observability::evidence_ledger_durable::count_durable_entries(state_dir)
        .map_err(|err| anyhow::anyhow!("counting durable evidence entries: {err}"))?
    {
        return Ok(count);
    }
    let mut total = 0_u64;
    for candidate in OPS_HEALTH_LEDGER_FILE_CANDIDATES {
        total = total.saturating_add(count_newline_delimited_records(&state_dir.join(candidate))?);
    }
    Ok(total)
}

pub(crate) fn count_newline_delimited_records(path: &Path) -> Result<u64> {
    if !path.is_file() {
        return Ok(0);
    }

    let file =
        std::fs::File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
    let reader = std::io::BufReader::new(file);
    let mut total = 0_u64;
    for line in std::io::BufRead::lines(reader) {
        let line = line.with_context(|| format!("failed reading {}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        total = total.saturating_add(1);
    }
    Ok(total)
}

pub(crate) fn count_active_fleet_quarantines(fleet_state_dir: &Path) -> Result<u64> {
    // bd-reality-20260820-w0fc6.3: actions are authoritative in the durable
    // fleet database now; fall back to the legacy JSONL reader only when the
    // database has not been created yet.
    if fleet_state_dir.join("fleet-state.db").is_file() {
        return fleet_transport_durable::count_active_quarantine_actions(fleet_state_dir)
            .map_err(|err| anyhow::anyhow!(err.to_string()));
    }

    let actions_path = fleet_state_dir.join(FLEET_ACTION_LOG_FILE);
    if !actions_path.is_file() {
        return Ok(0);
    }

    let file = std::fs::File::open(&actions_path)
        .with_context(|| format!("failed opening {}", actions_path.display()))?;
    let reader = std::io::BufReader::new(file);
    let mut active_incidents = BTreeSet::new();
    for (line_index, line) in std::io::BufRead::lines(reader).enumerate() {
        let line = line.with_context(|| format!("failed reading {}", actions_path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        let record: PersistedFleetActionRecord =
            serde_json::from_str(&line).with_context(|| {
                format!(
                    "failed parsing fleet action log {} line {}",
                    actions_path.display(),
                    line_index.saturating_add(1)
                )
            })?;
        match record.action {
            PersistedFleetAction::Quarantine { incident_id, .. } => {
                active_incidents.insert(incident_id);
            }
            PersistedFleetAction::Release { incident_id, .. } => {
                active_incidents.remove(&incident_id);
            }
            #[cfg(feature = "control-plane")]
            PersistedFleetAction::Revoke { .. } => {}
            PersistedFleetAction::PolicyUpdate { .. }
            | PersistedFleetAction::NativeSessionHold { .. }
            | PersistedFleetAction::NativeSessionResume { .. } => {}
        }
    }
    Ok(u64::try_from(active_incidents.len()).unwrap_or(u64::MAX))
}

pub(crate) fn count_matching_files<F>(root: &Path, predicate: F) -> Result<u64>
where
    F: Fn(&Path) -> bool + Copy,
{
    if !root.exists() {
        return Ok(0);
    }
    if root.is_file() {
        return Ok(if predicate(root) { 1 } else { 0 });
    }

    let mut total = 0_u64;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in
            std::fs::read_dir(&dir).with_context(|| format!("failed listing {}", dir.display()))?
        {
            let entry = entry.with_context(|| format!("failed reading {}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed reading file type for {}", path.display()))?;
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            if file_type.is_file() && predicate(&path) {
                total = total.saturating_add(1);
            }
        }
    }

    Ok(total)
}

pub(crate) fn emit_ops_metrics_report(
    report: &OpsPrometheusMetricsReport,
    format: OpsMetricsFormat,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    match format {
        OpsMetricsFormat::Prometheus => {
            println!("{}", render_ops_metrics_prometheus(report));
            Ok(())
        }
    }
}

pub(crate) fn render_ops_metrics_prometheus(report: &OpsPrometheusMetricsReport) -> String {
    use std::fmt::Write as _;

    let mut rendered = String::new();
    let health_pass = u8::from(report.health.pass);
    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_process_uptime_seconds",
        "Uptime in seconds of this franken-node CLI process (ops health-check / ops metrics; not a long-running node daemon).",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_process_uptime_seconds {}",
        report.health.uptime_seconds
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_active_session_count",
        "Count of files under <project>/.franken-node/state/sessions (ops health-check; not a live SessionManager).",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_active_session_count {}",
        report.health.active_session_count
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_last_successful_evidence_ledger_flush_timestamp_seconds",
        "Unix timestamp of the last successful evidence-ledger flush; 0 means no successful flush was observed.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_last_successful_evidence_ledger_flush_timestamp_seconds {}",
        report.last_successful_evidence_ledger_flush_timestamp_seconds
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_build_info",
        "Build version and git SHA labels for the running franken-node binary.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_build_info{{version=\"{}\",git_sha=\"{}\"}} 1",
        escape_prometheus_label_value(&report.health.build_version),
        escape_prometheus_label_value(&report.health.git_sha)
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_health_pass",
        "ops health-check pass (1) or fail (0): compiled FRANKEN_NODE_GIT_SHA plus a local ledger/receipt file; not per-surface daemon liveness.",
        "gauge",
    );
    writeln!(rendered, "franken_node_health_pass {health_pass}").expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_evidence_ledger_spill_entries",
        "Count of newline-delimited evidence ledger spill entries present in local state files.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_evidence_ledger_spill_entries {}",
        report.evidence_ledger_spill_entries
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_incident_evidence_files",
        "Count of incident evidence files present under .franken-node/state/incidents.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_incident_evidence_files {}",
        report.incident_evidence_files
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_execution_receipts",
        "Count of active execution receipt JSON files present under .franken-node/state/execution-receipts.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_execution_receipts {}",
        report.execution_receipts
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_fleet_active_quarantines",
        "Count of active fleet quarantines derived from the fleet action log.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_fleet_active_quarantines {}",
        report.fleet_active_quarantines
    )
    .expect("write metric");

    write_prometheus_metric_prelude(
        &mut rendered,
        "franken_node_fleet_node_records",
        "Count of persisted fleet node-status records.",
        "gauge",
    );
    writeln!(
        rendered,
        "franken_node_fleet_node_records {}",
        report.fleet_node_records
    )
    .expect("write metric");

    rendered
}

pub(crate) fn write_prometheus_metric_prelude(
    rendered: &mut String,
    metric_name: &str,
    help: &str,
    metric_type: &str,
) {
    use std::fmt::Write as _;

    writeln!(rendered, "# HELP {metric_name} {help}").expect("write metric help");
    writeln!(rendered, "# TYPE {metric_name} {metric_type}").expect("write metric type");
}

pub(crate) fn escape_prometheus_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub(crate) const OPS_INCIDENT_COVERAGE_CLI_SCHEMA_VERSION: &str =
    "franken-node/ops-incident-coverage-cli/v3";

/// Empty, unauthenticated or unreconciled populations cannot establish a target.
pub(crate) fn incident_coverage_meets_minimum(
    replay_coverage: Option<f64>,
    minimum: f64,
    source_error_count: usize,
    unresolved_session_count: usize,
) -> bool {
    source_error_count == 0
        && unresolved_session_count == 0
        && replay_coverage.is_some_and(|coverage| coverage >= minimum)
}

/// A run's identity is admitted only after both the product-signed record and
/// the original session's effect signature verify. Receipt JSON alone must not
/// claim an admission, and a matching chain head alone is not a session join.
#[cfg(feature = "engine")]
pub(crate) struct IncidentCoverageRunSession {
    pub(crate) receipt_id: String,
    pub(crate) product_root_key_id: String,
    pub(crate) security_epoch: u64,
    pub(crate) ledger_sha256: String,
    pub(crate) execution_failed: bool,
}

#[cfg(feature = "engine")]
pub(crate) fn incident_coverage_run_session(
    authenticated: &AuthenticatedRunLedgerRecord,
) -> Result<(String, IncidentCoverageRunSession)> {
    let capture: ops::engine_dispatcher::RuntimeEvidenceIdentityCapture =
        serde_json::from_value(authenticated.runtime_evidence_identity_capture.clone())?;
    let record = &authenticated.record;
    Ok((
        capture.session_nonce,
        IncidentCoverageRunSession {
            receipt_id: record.receipt_id.clone(),
            product_root_key_id: capture.product_root_key_id,
            security_epoch: capture
                .evidence_verification_identity
                .key_provenance
                .activation_epoch
                .as_u64(),
            ledger_sha256: hex::encode(sha2::Sha256::digest(serde_json::to_vec(
                &record.host_effect_ledger,
            )?)),
            execution_failed: record.receipt_snapshot.as_ref().is_some_and(|receipt| {
                receipt["execution_failure"]
                    .as_str()
                    .is_some_and(|failure| !failure.is_empty())
            }),
        },
    ))
}

/// Reconcile the protected admission population with completed run evidence.
/// A crash can precede every project receipt/decision write, so those files
/// cannot be the only population source. This remains a bounded inspection of
/// retained records, not an atomic census or deletion-resistant history.
#[cfg(feature = "engine")]
pub(crate) fn reconcile_incident_coverage_sessions(
    project_root: &Path,
    runs: &BTreeMap<String, IncidentCoverageRunSession>,
    refusals: &BTreeMap<String, ops::engine_dispatcher::RuntimeEvidenceIdentityCapture>,
    reconciler: &mut tools::replay_bundle::HighSeverityPopulationReconciler,
    source_errors: &mut Vec<serde_json::Value>,
) -> (serde_json::Value, usize) {
    use ops::native_session_inventory::{
        NativeSessionEffectObservation as Effects, NativeSessionOutcomeKind as Kind,
        NativeSessionProcessObservation as Process, read_local_native_session_forensics,
    };

    let report = match read_local_native_session_forensics(Some(project_root)) {
        Ok(report) => report,
        Err(error) => {
            source_errors.push(serde_json::json!({
                "scope": "operator_protected_state",
                "error": format!("native-session coverage inspection failed: {error:#}"),
            }));
            return (
                serde_json::json!({
                    "status": "unavailable",
                    "replay_certified": false,
                    "quiescence_certified": false,
                    "historical_completeness": false,
                }),
                0,
            );
        }
    };
    for error in &report.source_errors {
        source_errors.push(serde_json::json!({
            "scope": "operator_protected_state",
            "session_nonce": error.session_nonce,
            "path": error.path,
            "kind": error.kind,
            "error": error.detail,
        }));
    }
    let mut reconciled = BTreeSet::new();
    let mut verified_refusals = 0_usize;
    let mut admitted_sessions = BTreeSet::new();
    let mut unresolved = Vec::new();
    let mut denied_sessions = 0_usize;
    for record in &report.records {
        let admission = &record.admission;
        let nonce = &admission.session_nonce;
        admitted_sessions.insert(nonce.as_str());
        // Historical absence of control scopes is conservatively included by
        // the forensic reader. It does not authenticate attribution to this
        // project, or justify importing another project's incident numerator.
        let project_attributed = report.project_root.as_ref().is_some_and(|project| {
            admission.project_root == *project
                || admission
                    .control_scopes
                    .as_ref()
                    .is_some_and(|scopes| scopes.iter().any(|scope| scope.project_root == *project))
        });
        let run = runs.get(nonce);
        // A signed preparation failure can explain an empty journal. It does
        // not turn the supervisor's Unknown effect status into a final ledger
        // or remove that admission from the unresolved coverage population.
        if let Some(capture) = refusals.get(nonce) {
            let matches_refusal = project_attributed
                && run.is_none()
                && capture.product_root_key_id == admission.product_root_key_id
                && capture
                    .evidence_verification_identity
                    .key_provenance
                    .activation_epoch
                    .as_u64()
                    == admission.security_epoch
                && record.outcome.as_ref().is_some_and(|outcome| {
                    outcome.process == Process::WorkerReaped
                        && outcome.kind == Kind::ExecutionFailed
                        && matches!(&outcome.effects, Effects::Unknown)
                })
                && record.durable_journal.as_ref().is_some_and(|journal| {
                    journal.record_count == 1
                        && journal.event_count == 0
                        && journal.admitted_provider_calls == 0
                        && journal.returned_provider_calls == 0
                        && journal.indeterminate_provider_calls == 0
                        && !journal.trailing_partial_record
                });
            let identity = ops::engine_dispatcher::load_verified_recorded_session_identity(
                project_root,
                &admission.identity_capture_path,
            );
            if matches_refusal && identity.as_ref().is_ok_and(|identity| identity == capture) {
                verified_refusals = verified_refusals.saturating_add(1);
            } else {
                source_errors.push(serde_json::json!({
                    "session_nonce": nonce,
                    "error": "parser refusal lacks a matching protected identity, failed worker outcome and empty provider journal",
                }));
            }
        }
        let matches_run = project_attributed
            && run.is_some_and(|run| {
                run.product_root_key_id == admission.product_root_key_id
                    && run.security_epoch == admission.security_epoch
                    && record.outcome.as_ref().is_some_and(|outcome| {
                        outcome.process == Process::WorkerReaped
                            && outcome.kind
                                == if run.execution_failed {
                                    Kind::ExecutionFailed
                                } else {
                                    Kind::Completed
                                }
                            && matches!(
                                &outcome.effects,
                                Effects::FinalLedgerObserved { ledger_sha256, .. }
                                    if ledger_sha256 == &run.ledger_sha256
                            )
                    })
            });
        if project_attributed
            && let Some(Effects::FinalLedgerObserved {
                denied_count,
                chain_head_hash,
                ..
            }) = record.outcome.as_ref().map(|outcome| &outcome.effects)
            && *denied_count > 0
        {
            denied_sessions = denied_sessions.saturating_add(1);
            // Preserve the product's canonical incident identity, including
            // when only a signed supervisor summary survived, while reconciling
            // cleanly onto any already-admitted run with the same non-genesis
            // chain head so the same execution is never double-counted.
            reconciler.admit_event(
                &run_incident_id(chain_head_hash),
                None,
                None,
                Some(chain_head_hash),
                None,
                &["supervisor_denied_effect_session"],
            );
        }
        if matches_run {
            reconciled.insert(nonce.clone());
        } else {
            unresolved.push(serde_json::json!({
                "session_nonce": nonce,
                "status": record.status,
                "project_attribution": if project_attributed { "authenticated" } else { "unknown_legacy_control_scope" },
                "run_receipt_id": run.map(|run| &run.receipt_id),
                "reason": if !project_attributed {
                    "legacy admission does not authenticate this project's control scope"
                } else if run.is_some() {
                    "authenticated run and supervisor outcome do not establish the same completed session"
                } else if refusals.contains_key(nonce) {
                    "parser refusal has no finalized guest ledger"
                } else {
                    "admitted session has no authenticated completed run record"
                },
                "observation": native_session_forensic_status(record),
                "durable_journal": &record.durable_journal,
                "replay_certified": false,
            }));
        }
    }
    for (nonce, run) in runs {
        if !admitted_sessions.contains(nonce.as_str()) {
            source_errors.push(serde_json::json!({
                "scope": "operator_protected_state",
                "session_nonce": nonce,
                "receipt_id": &run.receipt_id,
                "error": "authenticated run has no discoverable authenticated native-session admission",
            }));
        }
    }
    for nonce in refusals.keys() {
        if !admitted_sessions.contains(nonce.as_str()) {
            source_errors.push(serde_json::json!({
                "scope": "operator_protected_state",
                "session_nonce": nonce,
                "error": "parser refusal has no authenticated native-session admission",
            }));
        }
    }
    // Identity-only captures have no authenticated project attribution. Keep
    // them separate, but do not allow a project filter to silently erase the
    // unresolved population from a coverage gate.
    let unresolved_count = unresolved
        .len()
        .saturating_add(report.untracked_identity_captures.len());
    (
        serde_json::json!({
            "status": "inspected",
            "scope": &report.scope,
            "coverage": &report.coverage,
            "store_present": report.store_present,
            "authenticated_admissions": report.records.len(),
            "reconciled_run_sessions": reconciled.len(),
            "verified_parser_refusals": verified_refusals,
            "denied_effect_sessions": denied_sessions,
            "unresolved_sessions": unresolved,
            "untracked_identity_captures_scope": "unknown_project",
            "untracked_identity_captures": &report.untracked_identity_captures,
            "replay_certified": false,
            "quiescence_certified": false,
            "historical_completeness": false,
        }),
        unresolved_count,
    )
}

/// Authenticate every retained durable decision before using it as an
/// independent inventory of runs whose receipt or run-record files may be
/// missing. This verifies the retained rows, not deletion-resistant historical
/// completeness: an external signed checkpoint is needed for that guarantee.
pub(crate) fn authenticated_run_decision_inventory(
    project_root: &Path,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<Vec<observability::evidence_ledger::EvidenceEntry>> {
    use observability::evidence_ledger::{
        EvidenceEntry, evidence_entry_has_chained_signature, evidence_entry_hash_hex,
        verify_evidence_entry,
    };
    use observability::evidence_ledger_durable::{DurableEvidenceLedger, durable_store_path};

    let state_dir = project_ledger_dir(project_root);
    let path = durable_store_path(&state_dir);
    if !path.is_file() {
        anyhow::bail!("no durable run-decision inventory at {}", path.display());
    }
    let store = DurableEvidenceLedger::open(&state_dir)
        .context("failed opening the durable run-decision inventory")?;
    let expected_rows = store.count().context("failed counting durable decisions")?;
    let rows = store
        .entries_json()
        .context("failed reading durable decisions")?;
    if u64::try_from(rows.len()).unwrap_or(u64::MAX) != expected_rows {
        anyhow::bail!("durable decision inventory changed or contains unreadable rows; retry");
    }
    let mut previous_hash = String::new();
    let mut runs = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let entry: EvidenceEntry = serde_json::from_str(row)
            .with_context(|| format!("durable decision row {} is invalid", index + 1))?;
        verify_evidence_entry(&entry, verifying_key)
            .with_context(|| format!("durable decision row {} failed authentication", index + 1))?;
        if !evidence_entry_has_chained_signature(&entry) {
            anyhow::bail!(
                "durable decision row {} has a legacy signature that authenticates contents \
                 but not its predecessor; authenticated chain inventory is unavailable",
                index + 1
            );
        }
        if !security::constant_time::ct_eq(&entry.prev_entry_hash, &previous_hash) {
            anyhow::bail!(
                "durable decision inventory chain is inconsistent at row {}",
                index + 1
            );
        }
        previous_hash = evidence_entry_hash_hex(&entry);
        if entry.schema_version == RUN_DECISION_EVIDENCE_SCHEMA {
            runs.push(entry);
        }
    }
    Ok(runs)
}

/// Measure replay availability from authenticated retained run decisions,
/// discoverable run records, protected native sessions, and explicit operator-promoted
/// high-severity incidents without double counting (bd-reality-20260923-26n9r.64).
///
/// The high-severity denominator is independent of capture success: early security/capability
/// denials (e.g., `capability denied: fs:write`) are admitted automatically alongside denied
/// host effects, SSRF violations, and Sentinel/containment escalations. When `--verify-replay`
/// is enabled, every bundled eligible high-severity incident is re-executed natively under its
/// original policy and must match (`completed` or certified `engine_failure_prefix`).
pub(crate) fn handle_ops_incident_coverage(args: &cli::OpsIncidentCoverageArgs) -> Result<()> {
    use observability::evidence_ledger::DecisionKind;
    use tools::replay_bundle::{
        HighSeverityPopulationReconciler, check_incident_time_window, evaluate_incident_freshness,
        is_manual_high_severity_incident, is_security_denial_execution_failure,
        parse_incident_rfc3339_utc,
    };

    let project_root = std::env::current_dir().context("failed resolving the project directory")?;
    if let Some(min) = args.min_coverage
        && !(0.0..=1.0).contains(&min)
    {
        anyhow::bail!("--min-coverage must be within 0.0..=1.0 (got {min})");
    }
    if let Some(max_age) = args.max_age_hours
        && (!max_age.is_finite() || max_age <= 0.0)
    {
        anyhow::bail!("--max-age-hours must be finite and greater than zero (got {max_age})");
    }
    let since_utc = args
        .since
        .as_deref()
        .map(parse_incident_rfc3339_utc)
        .transpose()
        .map_err(|err| anyhow::anyhow!("invalid --since: {err}"))?;
    let until_utc = args
        .until
        .as_deref()
        .map(parse_incident_rfc3339_utc)
        .transpose()
        .map_err(|err| anyhow::anyhow!("invalid --until: {err}"))?;
    if let (Some(lower), Some(upper)) = (since_utc, until_utc)
        && upper < lower
    {
        anyhow::bail!("--until precedes --since");
    }
    let now_utc = chrono::Utc::now();
    let generated_at_utc = now_utc.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let receipts = list_all_run_receipts(&project_root)?;
    let mut reconciler = HighSeverityPopulationReconciler::new();
    #[cfg(feature = "engine")]
    let mut session_runs = BTreeMap::new();
    #[cfg(feature = "engine")]
    let mut parser_sessions = BTreeMap::new();
    // Only a replay payload authenticated against its original run receipt
    // can make a retained bundle eligible for native re-execution.
    let mut native_replay_payloads = BTreeMap::new();
    // Authenticated run lookup by receipt_id so explicit manual promotions reconcile
    // cleanly against the verified run record (never accepting forged/unauthenticated origins).
    let mut authenticated_run_bindings: BTreeMap<String, (String, String, String, Option<String>)> =
        BTreeMap::new();
    let mut receipt_ids = BTreeSet::new();
    let mut unreadable_receipts = 0_usize;
    let mut authenticated_receipts = 0_usize;
    let mut source_errors = Vec::new();
    let signing = load_receipt_signing_material(None);
    let mut inventory_runs = 0_usize;
    let inventory = signing
        .as_ref()
        .map_err(|err| anyhow::anyhow!("{err:#}"))
        .and_then(|material| {
            let material = material
                .as_ref()
                .ok_or_else(|| missing_replay_bundle_signing_key_error("coverage verification"))?;
            authenticated_run_decision_inventory(
                &project_root,
                &material.signing_key.verifying_key(),
            )
        });
    #[cfg(feature = "engine")]
    let mut parser_decisions = BTreeMap::new();
    #[cfg(feature = "engine")]
    if let Ok(runs) = &inventory {
        let mut ids = BTreeSet::new();
        for run in runs {
            if !ids.insert(&run.decision_id) {
                source_errors.push(serde_json::json!({
                    "receipt_id": run.decision_id,
                    "error": "ambiguous durable decisions for the same run receipt",
                }));
            }
            if run.payload["evidence_origin"] == "native_parser_refusal" {
                parser_decisions.insert(run.decision_id.as_str(), run);
            }
        }
    }
    // Only independently signed successful non-native decisions can exclude a
    // receipt from native-ledger verification. An editable runtime label alone
    // never grants that exemption, and these receipts are not counted as fully
    // authenticated native receipts.
    let clean_non_native_runs: BTreeMap<String, String> = inventory
        .as_ref()
        .map(|runs| {
            runs.iter()
                .filter_map(|run| {
                    let payload = &run.payload;
                    let no_denied_effects = payload
                        .get("host_effects_denied")
                        .is_some_and(|value| value.is_null() || value.as_u64() == Some(0));
                    let clean = matches!(payload["runtime"].as_str(), Some("node" | "bun"))
                        && payload["exit_code"].as_i64() == Some(0)
                        && payload["violation_count"].as_u64() == Some(0)
                        && no_denied_effects
                        && matches!(
                            payload.get("containment_verdict"),
                            Some(serde_json::Value::Null)
                        );
                    if !clean {
                        return None;
                    }
                    payload["receipt_hash"]
                        .as_str()
                        .filter(|hash| !hash.is_empty())
                        .map(|hash| (run.decision_id.clone(), hash.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut excluded_non_native_receipts = 0_usize;
    for path in &receipts {
        let parsed = bounded_read_to_string(path, MAX_GENERAL_FILE_BYTES)
            .with_context(|| format!("failed reading run receipt {}", path.display()))
            .and_then(|raw| {
                serde_json::from_str::<serde_json::Value>(&raw).context("not a run receipt")
            });
        let receipt = match parsed {
            Ok(receipt) => receipt,
            Err(err) => {
                unreadable_receipts = unreadable_receipts.saturating_add(1);
                source_errors.push(serde_json::json!({
                    "path": project_relative_display(&project_root, path),
                    "error": format!("{err:#}"),
                }));
                continue;
            }
        };
        if let Some(receipt_id) = receipt["receipt_id"].as_str() {
            receipt_ids.insert(receipt_id.to_string());
            #[cfg(feature = "engine")]
            if let Some(decision) = parser_decisions.get(receipt_id)
                && let Ok(Some(material)) = &signing
            {
                let verified = ops::engine_dispatcher::verify_parser_refusal_receipt(
                    decision,
                    &receipt,
                    &material.signing_key.verifying_key(),
                );
                match verified {
                    Ok(capture) => {
                        let nonce = capture.session_nonce.clone();
                        if find_dated_record(
                            &project_root.join(RUN_LEDGER_RELATIVE_DIR),
                            receipt_id,
                            true,
                        )?
                        .is_some()
                            || parser_sessions.insert(nonce, capture).is_some()
                        {
                            source_errors.push(serde_json::json!({
                                "receipt_id": receipt_id,
                                "error": "parser refusal conflicts with a run record or duplicate session",
                            }));
                        }
                    }
                    Err(error) => source_errors.push(serde_json::json!({
                        "receipt_id": receipt_id,
                        "error": format!("parser refusal verification failed: {error:#}"),
                    })),
                }
                continue;
            }
            if clean_non_native_runs
                .get(receipt_id)
                .is_some_and(|expected_hash| {
                    receipt["receipt_hash"].as_str() == Some(expected_hash.as_str())
                })
            {
                excluded_non_native_receipts = excluded_non_native_receipts.saturating_add(1);
                reconciler.record_excluded(
                    receipt_id,
                    "clean_non_native_run",
                    receipt["end_time_utc"].as_str(),
                );
                continue;
            }
        }
        match load_authenticated_run_ledger_record(&project_root, &receipt) {
            Ok(authenticated) => {
                #[cfg(feature = "engine")]
                match incident_coverage_run_session(&authenticated) {
                    Ok((nonce, binding)) => match session_runs.entry(nonce.clone()) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(binding);
                        }
                        std::collections::btree_map::Entry::Occupied(_) => {
                            source_errors.push(serde_json::json!({
                                "session_nonce": nonce,
                                "receipt_id": binding.receipt_id,
                                "error": "multiple run receipts claim the same authenticated native session",
                            }));
                        }
                    },
                    Err(error) => source_errors.push(serde_json::json!({
                        "path": project_relative_display(&project_root, path),
                        "error": format!("native run session binding failed: {error:#}"),
                    })),
                }
                let record = authenticated.record;
                authenticated_receipts = authenticated_receipts.saturating_add(1);
                let ledger = &record.host_effect_ledger;
                let incident_id =
                    run_execution_incident_id(&ledger.chain_head_hash, &record.receipt_id);
                let event_ts = receipt["end_time_utc"]
                    .as_str()
                    .or_else(|| {
                        record
                            .receipt_snapshot
                            .as_ref()
                            .and_then(|snap| snap["end_time_utc"].as_str())
                    })
                    .map(str::to_string);
                if let Some(capture) = &record.native_replay {
                    native_replay_payloads
                        .insert(incident_id.clone(), capture.payload_sha256.clone());
                }
                authenticated_run_bindings.insert(
                    record.receipt_id.clone(),
                    (
                        incident_id.clone(),
                        record.receipt_hash.clone(),
                        ledger.chain_head_hash.clone(),
                        event_ts.clone(),
                    ),
                );
                let execution_failure = receipt
                    .get("execution_failure")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| {
                        record
                            .receipt_snapshot
                            .as_ref()
                            .and_then(|snap| snap["execution_failure"].as_str())
                    });
                let mut reasons: Vec<&str> = Vec::new();
                if ledger.denied_count > 0 {
                    reasons.push("denied_host_effect");
                }
                if !record.ssrf_violations.is_empty() {
                    reasons.push("ssrf_violation");
                }
                if record.sentinel_enforced {
                    reasons.push("sentinel_or_containment_escalation");
                }
                if execution_failure.is_some_and(is_security_denial_execution_failure) {
                    reasons.push("early_security_or_capability_denial");
                }
                if !reasons.is_empty() {
                    match check_incident_time_window(event_ts.as_deref(), since_utc, until_utc) {
                        Ok(true) => {
                            reconciler.admit_event(
                                &incident_id,
                                Some(&record.receipt_id),
                                Some(&record.receipt_hash),
                                Some(&ledger.chain_head_hash),
                                event_ts.as_deref(),
                                &reasons,
                            );
                        }
                        Ok(false) => {
                            reconciler.record_excluded(
                                &record.receipt_id,
                                "outside_time_window",
                                event_ts.as_deref(),
                            );
                        }
                        Err(err) => {
                            source_errors.push(serde_json::json!({
                                "receipt_id": record.receipt_id,
                                "stage": "time_window",
                                "error": err,
                            }));
                        }
                    }
                } else {
                    let exclusion = if execution_failure.is_some_and(|f| !f.is_empty()) {
                        "non_security_runtime_failure"
                    } else {
                        "clean_native_run_no_high_severity_signal"
                    };
                    reconciler.record_excluded(&record.receipt_id, exclusion, event_ts.as_deref());
                }
            }
            Err(err) => {
                source_errors.push(serde_json::json!({
                    "path": project_relative_display(&project_root, path),
                    "error": format!("{err:#}"),
                }));
            }
        }
    }
    for path in list_active_run_receipts(&project_root.join(RUN_LEDGER_RELATIVE_DIR))? {
        let record_id = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();
        if !receipt_ids.contains(record_id) {
            source_errors.push(serde_json::json!({
                "path": project_relative_display(&project_root, &path),
                "error": "run ledger record has no discoverable readable receipt",
            }));
        }
    }

    match inventory {
        Ok(runs) => {
            inventory_runs = runs.len();
            for run in runs {
                if !receipt_ids.contains(&run.decision_id) {
                    source_errors.push(serde_json::json!({
                        "receipt_id": run.decision_id,
                        "error": "authenticated durable run decision has no discoverable readable receipt",
                    }));
                }
                let mut reasons: Vec<&str> = Vec::new();
                if run.payload["violation_count"].as_u64().unwrap_or(0) > 0 {
                    reasons.push("ssrf_violation");
                }
                if run.payload["host_effects_denied"].as_u64().unwrap_or(0) > 0 {
                    reasons.push("denied_host_effect");
                }
                if !run.payload["containment_verdict"].is_null() {
                    reasons.push("sentinel_or_containment_escalation");
                }
                let decision_failure = run.payload["execution_failure"].as_str();
                if decision_failure.is_some_and(is_security_denial_execution_failure) {
                    reasons.push("early_security_or_capability_denial");
                }
                if matches!(
                    run.decision_kind,
                    DecisionKind::Escalate | DecisionKind::Quarantine
                ) {
                    reasons.push("sentinel_or_containment_escalation");
                }
                let decision_ts = if run.decision_time.trim().is_empty() {
                    None
                } else {
                    Some(run.decision_time.as_str())
                };
                if !reasons.is_empty() {
                    match (
                        run.payload["host_effect_chain_head"].as_str(),
                        run.payload["receipt_hash"].as_str(),
                    ) {
                        (Some(chain_head), Some(receipt_hash)) => {
                            match check_incident_time_window(decision_ts, since_utc, until_utc) {
                                Ok(true) => {
                                    reconciler.admit_event(
                                        &run_execution_incident_id(chain_head, &run.decision_id),
                                        Some(&run.decision_id),
                                        Some(receipt_hash),
                                        Some(chain_head),
                                        decision_ts,
                                        &reasons,
                                    );
                                }
                                Ok(false) => {
                                    reconciler.record_excluded(
                                        &run.decision_id,
                                        "outside_time_window",
                                        decision_ts,
                                    );
                                }
                                Err(err) => {
                                    source_errors.push(serde_json::json!({
                                        "receipt_id": run.decision_id,
                                        "stage": "time_window",
                                        "error": err,
                                    }));
                                }
                            }
                        }
                        _ => {
                            source_errors.push(serde_json::json!({
                                "receipt_id": run.decision_id,
                                "error": "authenticated high-severity run has no complete effect-chain/receipt binding",
                            }));
                        }
                    }
                }
            }
        }
        Err(err) => {
            source_errors.push(serde_json::json!({
                "path": project_relative_display(&project_root, &project_ledger_dir(&project_root)),
                "error": format!("{err:#}"),
            }));
        }
    }

    // Reconcile explicit operator-promoted high/critical incident captures without double counting.
    for ev_path in collect_captured_incident_evidence_paths(
        &project_root.join(INCIDENT_EVIDENCE_RELATIVE_DIR),
    )? {
        let package = match read_captured_incident_evidence(&ev_path) {
            Ok(pkg) => pkg,
            Err(err) => {
                source_errors.push(serde_json::json!({
                    "path": project_relative_display(&project_root, &ev_path),
                    "stage": "capture",
                    "error": format!("unreadable captured incident evidence: {err:#}"),
                }));
                continue;
            }
        };
        if !is_manual_high_severity_incident(&package) {
            if matches!(
                package.severity,
                tools::replay_bundle::IncidentSeverity::Low
                    | tools::replay_bundle::IncidentSeverity::Medium
            ) {
                reconciler.record_excluded(
                    &package.incident_id,
                    "low_or_medium_manual_incident",
                    Some(&package.collected_at),
                );
            }
            continue;
        }
        let Some(run_rid) = package.initial_state_snapshot["run_receipt_id"].as_str() else {
            source_errors.push(serde_json::json!({
                "incident_id": package.incident_id,
                "path": project_relative_display(&project_root, &ev_path),
                "stage": "origin_authentication",
                "error": "explicit high-severity manual capture lacks run_receipt_id origin binding",
            }));
            continue;
        };
        let Some((canon_id, auth_hash, auth_head, auth_ts)) =
            authenticated_run_bindings.get(run_rid)
        else {
            source_errors.push(serde_json::json!({
                "incident_id": package.incident_id,
                "receipt_id": run_rid,
                "path": project_relative_display(&project_root, &ev_path),
                "stage": "origin_authentication",
                "error": "explicit high-severity manual capture references an unauthenticated or missing run receipt",
            }));
            continue;
        };
        if package.initial_state_snapshot["run_receipt_hash"].as_str() != Some(auth_hash.as_str())
            || package.initial_state_snapshot["host_effect_chain_head"].as_str()
                != Some(auth_head.as_str())
        {
            source_errors.push(serde_json::json!({
                "incident_id": package.incident_id,
                "receipt_id": run_rid,
                "path": project_relative_display(&project_root, &ev_path),
                "stage": "origin_authentication",
                "error": "explicit high-severity manual capture origin hashes disagree with authenticated run record",
            }));
            continue;
        }
        let ts = auth_ts.as_deref().or(Some(package.collected_at.as_str()));
        match check_incident_time_window(ts, since_utc, until_utc) {
            Ok(true) => {
                reconciler.admit_event(
                    canon_id,
                    Some(run_rid),
                    Some(auth_hash),
                    Some(auth_head),
                    ts,
                    &["manual_high_severity_promotion"],
                );
            }
            Ok(false) => {
                reconciler.record_excluded(&package.incident_id, "outside_time_window", ts);
            }
            Err(err) => {
                source_errors.push(serde_json::json!({
                    "incident_id": package.incident_id,
                    "stage": "time_window",
                    "error": err,
                }));
            }
        }
    }

    #[cfg(feature = "engine")]
    let (native_session_inventory, unresolved_native_sessions) =
        reconcile_incident_coverage_sessions(
            &project_root,
            &session_runs,
            &parser_sessions,
            &mut reconciler,
            &mut source_errors,
        );
    #[cfg(not(feature = "engine"))]
    let (native_session_inventory, unresolved_native_sessions) = (
        serde_json::json!({
            "status": "unavailable_without_engine_feature",
            "replay_certified": false,
            "quiescence_certified": false,
            "historical_completeness": false,
        }),
        0_usize,
    );
    let authenticated_parser_refusals = native_session_inventory["verified_parser_refusals"]
        .as_u64()
        .unwrap_or_default();
    let signing_material_opt = signing.ok().flatten();
    let trusted_key_id = signing_material_opt.as_ref().map(signing_material_key_id);
    let trusted_verifying_key = signing_material_opt
        .as_ref()
        .map(|material| material.signing_key.verifying_key());

    let mut verified_bundles: Vec<(PathBuf, tools::replay_bundle::ReplayBundle)> = Vec::new();
    let mut invalid_bundle_errors: BTreeMap<String, String> = BTreeMap::new();
    if let Some(key_id) = trusted_key_id.as_deref() {
        for path in collect_incident_bundle_paths(&project_root)? {
            match read_bundle_from_path_with_trusted_key(&path, Some(key_id)) {
                Ok(bundle) => verified_bundles.push((path, bundle)),
                Err(err) => {
                    if let Ok(raw) = bounded_read_to_string(&path, MAX_GENERAL_FILE_BYTES)
                        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                        && let Some(inc_id) = val["incident_id"].as_str()
                    {
                        invalid_bundle_errors.insert(inc_id.to_string(), format!("{err:#}"));
                    }
                }
            }
        }
    }

    let mut captured = Vec::new();
    let mut uncaptured = Vec::new();
    let mut bundled = Vec::new();
    let mut unbundled = Vec::new();
    let mut replayable = Vec::new();
    let mut unreplayable = Vec::new();
    let mut verified_replays = Vec::new();
    let mut unverified_replays = Vec::new();
    let mut eligible_incident_reports = Vec::new();
    let mut failed_stages_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut freshness_errors: Vec<serde_json::Value> = Vec::new();
    let replay_timeout = std::time::Duration::from_millis(args.timeout_ms);

    let observed = reconciler.eligible();
    for (incident_id, entry) in observed {
        let evidence_path = project_root.join(run_incident_evidence_relative_path(incident_id));
        let expected_bundle = match (
            entry.run_receipt_id.as_deref(),
            entry.receipt_hash.as_deref(),
            entry.chain_head_hash.as_deref(),
        ) {
            (Some(receipt_id), Some(receipt_hash), Some(chain_head)) => {
                read_captured_incident_evidence(&evidence_path)
                    .ok()
                    .filter(|package| {
                        package.incident_id == *incident_id
                            && package.initial_state_snapshot["run_receipt_id"] == receipt_id
                            && package.initial_state_snapshot["run_receipt_hash"] == receipt_hash
                            && package.initial_state_snapshot["host_effect_chain_head"]
                                == chain_head
                    })
                    .and_then(|package| generate_replay_bundle_from_evidence(&package).ok())
            }
            _ => None,
        };
        let is_captured = expected_bundle.is_some();
        let matching_bundle = expected_bundle.as_ref().and_then(|expected| {
            verified_bundles.iter().find(|(_, bundle)| {
                bundle.incident_id == *incident_id
                    && bundle.integrity_hash == expected.integrity_hash
            })
        });
        let is_bundled = matching_bundle.is_some();
        // A signed recorded trace alone is not executable replay evidence.
        // Bind the exact native inputs in the exported bundle back to the
        // already authenticated run record, rather than trusting presence of
        // an editable field or the exporter's signature by itself.
        let has_native_inputs = expected_bundle
            .as_ref()
            .zip(native_replay_payloads.get(incident_id))
            .is_some_and(|(bundle, expected_payload)| {
                serde_json::from_value::<ops::native_replay::NativeReplayCapture>(
                    bundle.initial_state_snapshot["native_replay"].clone(),
                )
                .is_ok_and(|capture| {
                    &capture.payload_sha256 == expected_payload && capture.validate().is_ok()
                })
            });

        let mut replay_executed = false;
        let mut replay_matched = false;
        let mut replay_verification_scope: Option<String> = None;
        let mut replay_error: Option<String> = None;

        if args.verify_replay
            && is_bundled
            && has_native_inputs
            && let Some((bundle_path, _)) = matching_bundle
            && let Some(key_id) = trusted_key_id.as_deref()
        {
            replay_executed = true;
            let key_ids = [key_id.to_string()];
            match incident_replay_cli_summary(
                bundle_path,
                &key_ids,
                true,
                false,
                trusted_verifying_key.as_ref(),
                None,
                replay_timeout,
            ) {
                Ok(summary) => {
                    if let Some(exec) = summary.execution_result.as_ref() {
                        replay_verification_scope = Some(exec.verification_scope.clone());
                        let scope_ok = exec.verification_scope == "completed"
                            || exec.satisfies_certified_engine_failure_prefix();
                        replay_matched = summary.matched && exec.matched && scope_ok;
                        if !replay_matched {
                            replay_error = Some(format!(
                                "replay mismatch or uncertified scope (matched={}, scope={})",
                                summary.matched && exec.matched,
                                exec.verification_scope
                            ));
                        }
                    } else {
                        replay_error =
                            Some("native replay produced no execution_result".to_string());
                    }
                }
                Err(err) => {
                    replay_error = Some(format!("{err:#}"));
                }
            }
        }

        let freshness_age_seconds = if let Some(max_age) = args.max_age_hours {
            match evaluate_incident_freshness(
                entry.event_timestamp_utc.as_deref(),
                now_utc,
                max_age,
            ) {
                Ok(age) => Some(age),
                Err(err) => {
                    freshness_errors.push(serde_json::json!({
                        "incident_id": incident_id,
                        "error": err,
                    }));
                    None
                }
            }
        } else {
            entry
                .event_timestamp_utc
                .as_deref()
                .and_then(|raw| parse_incident_rfc3339_utc(raw).ok())
                .map(|dt| {
                    let secs = now_utc.signed_duration_since(dt).num_seconds();
                    let clamped =
                        i32::try_from(secs.clamp(0, i64::from(i32::MAX))).unwrap_or(i32::MAX);
                    f64::from(clamped)
                })
        };

        let failed_stage: Option<&str> = if !is_captured {
            Some("capture")
        } else if !is_bundled {
            if invalid_bundle_errors.contains_key(incident_id) {
                Some("bundle_verification")
            } else {
                Some("bundle")
            }
        } else if !has_native_inputs {
            Some("native_inputs")
        } else if args.verify_replay && !replay_executed {
            Some("replay_execution")
        } else if args.verify_replay && !replay_matched {
            if replay_verification_scope.is_some() {
                Some("replay_divergence")
            } else {
                Some("replay_execution")
            }
        } else {
            None
        };

        if let Some(stage) = failed_stage {
            *failed_stages_counts.entry(stage.to_string()).or_insert(0) += 1;
        }

        if is_bundled && has_native_inputs {
            replayable.push(incident_id.clone());
        } else {
            unreplayable.push(incident_id.clone());
        }
        if args.verify_replay && replay_matched {
            verified_replays.push(incident_id.clone());
        } else if args.verify_replay {
            unverified_replays.push(incident_id.clone());
        }
        if is_captured {
            captured.push(incident_id.clone());
        } else {
            uncaptured.push(incident_id.clone());
        }
        if is_bundled {
            bundled.push(incident_id.clone());
        } else {
            unbundled.push(incident_id.clone());
        }

        eligible_incident_reports.push(serde_json::json!({
            "incident_id": incident_id,
            "run_receipt_id": entry.run_receipt_id,
            "receipt_hash": entry.receipt_hash,
            "chain_head_hash": entry.chain_head_hash,
            "identity_digest": entry.identity_digest(),
            "inclusion_reasons": entry.inclusion_reasons.iter().cloned().collect::<Vec<_>>(),
            "merged_source_count": entry.merged_source_count,
            "event_timestamp_utc": entry.event_timestamp_utc,
            "freshness_age_seconds": freshness_age_seconds,
            "captured": is_captured,
            "bundled": is_bundled,
            "native_inputs_bound": has_native_inputs,
            "replay_executed": replay_executed,
            "replay_matched": replay_matched,
            "replay_verification_scope": replay_verification_scope,
            "replay_error": replay_error,
            "bundle_error": invalid_bundle_errors.get(incident_id),
            "failed_stage": failed_stage,
        }));
    }

    let population_fresh = freshness_errors.is_empty();
    let retained_population_complete =
        cfg!(feature = "engine") && source_errors.is_empty() && unresolved_native_sessions == 0;
    let ratio = |count: usize| {
        if observed.is_empty() {
            None
        } else {
            let num = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
            let den = f64::from(u32::try_from(observed.len()).unwrap_or(u32::MAX));
            Some(num / den)
        }
    };
    let capture_coverage = ratio(captured.len());
    let bundle_coverage = ratio(bundled.len());
    let replay_input_coverage = ratio(replayable.len());
    let replay_verified_coverage = if args.verify_replay {
        ratio(verified_replays.len())
    } else {
        None
    };
    let replay_coverage = if args.verify_replay {
        replay_verified_coverage
    } else {
        replay_input_coverage
    };
    let replay_scope = if args.verify_replay {
        "authenticated_original_policy_replay_execution"
    } else {
        "authenticated_native_guest_execution_inputs"
    };
    let excluded_events_json: Vec<serde_json::Value> = reconciler
        .excluded_events()
        .into_iter()
        .map(|ev| {
            serde_json::json!({
                "source_id": ev.source_id,
                "exclusion_reason": ev.exclusion_reason,
                "event_timestamp_utc": ev.event_timestamp_utc,
            })
        })
        .collect();

    let min_coverage_failed = args.min_coverage.is_some_and(|min| {
        !retained_population_complete
            || !population_fresh
            || !incident_coverage_meets_minimum(
                replay_coverage,
                min,
                source_errors.len(),
                unresolved_native_sessions,
            )
    });
    let verify_replay_failed = args.verify_replay
        && (!retained_population_complete
            || !population_fresh
            || observed.is_empty()
            || verified_replays.len() != observed.len()
            || !source_errors.is_empty()
            || unresolved_native_sessions > 0);
    let gate_passed = !min_coverage_failed && !verify_replay_failed;

    let verdict_str = if gate_passed
        && !observed.is_empty()
        && (!args.verify_replay || verified_replays.len() == observed.len())
        && source_errors.is_empty()
        && population_fresh
        && retained_population_complete
    {
        "PASS"
    } else {
        "FAIL"
    };
    let mut report_map = serde_json::Map::new();
    report_map.insert(
        "schema_version".into(),
        serde_json::json!(OPS_INCIDENT_COVERAGE_CLI_SCHEMA_VERSION),
    );
    report_map.insert("command".into(), serde_json::json!("ops.incident-coverage"));
    report_map.insert(
        "generated_at_utc".into(),
        serde_json::json!(generated_at_utc),
    );
    report_map.insert("receipts_scanned".into(), serde_json::json!(receipts.len()));
    report_map.insert(
        "unreadable_receipts".into(),
        serde_json::json!(unreadable_receipts),
    );
    report_map.insert(
        "authenticated_receipts".into(),
        serde_json::json!(authenticated_receipts),
    );
    report_map.insert(
        "authenticated_parser_refusals".into(),
        serde_json::json!(authenticated_parser_refusals),
    );
    report_map.insert(
        "excluded_non_native_receipts".into(),
        serde_json::json!(excluded_non_native_receipts),
    );
    report_map.insert("inventory_runs".into(), serde_json::json!(inventory_runs));
    report_map.insert(
        "population_scope".into(),
        serde_json::json!("retained_run_decisions_records_and_protected_native_sessions"),
    );
    report_map.insert(
        "population_authenticated".into(),
        serde_json::json!(source_errors.is_empty()),
    );
    report_map.insert(
        "population_fresh".into(),
        serde_json::json!(population_fresh),
    );
    report_map.insert(
        "max_age_hours".into(),
        serde_json::json!(args.max_age_hours),
    );
    report_map.insert("since_utc".into(), serde_json::json!(args.since));
    report_map.insert("until_utc".into(), serde_json::json!(args.until));
    report_map.insert(
        "freshness_errors".into(),
        serde_json::json!(freshness_errors),
    );
    report_map.insert(
        "retained_population_complete".into(),
        serde_json::json!(retained_population_complete),
    );
    report_map.insert("historical_completeness".into(), serde_json::json!(false));
    report_map.insert(
        "unresolved_native_sessions".into(),
        serde_json::json!(unresolved_native_sessions),
    );
    report_map.insert(
        "native_session_inventory".into(),
        serde_json::json!(native_session_inventory),
    );
    report_map.insert("source_errors".into(), serde_json::json!(source_errors));
    report_map.insert(
        "high_severity_events".into(),
        serde_json::json!(observed.len()),
    );
    report_map.insert(
        "distinct_eligible_count".into(),
        serde_json::json!(observed.len()),
    );
    report_map.insert(
        "duplicate_events_deduplicated".into(),
        serde_json::json!(reconciler.duplicate_events_deduplicated()),
    );
    report_map.insert("captured".into(), serde_json::json!(captured.len()));
    report_map.insert("bundled".into(), serde_json::json!(bundled.len()));
    report_map.insert("replayable".into(), serde_json::json!(replayable.len()));
    report_map.insert(
        "verified_replays".into(),
        serde_json::json!(verified_replays.len()),
    );
    report_map.insert(
        "capture_coverage".into(),
        serde_json::json!(capture_coverage),
    );
    report_map.insert("bundle_coverage".into(), serde_json::json!(bundle_coverage));
    report_map.insert(
        "replay_input_coverage".into(),
        serde_json::json!(replay_input_coverage),
    );
    report_map.insert(
        "replay_verified_coverage".into(),
        serde_json::json!(replay_verified_coverage),
    );
    report_map.insert("replay_coverage".into(), serde_json::json!(replay_coverage));
    report_map.insert("replay_scope".into(), serde_json::json!(replay_scope));
    report_map.insert(
        "native_reexecution_performed".into(),
        serde_json::json!(args.verify_replay),
    );
    report_map.insert(
        "eligible_incidents".into(),
        serde_json::json!(eligible_incident_reports),
    );
    report_map.insert(
        "excluded_events".into(),
        serde_json::json!(excluded_events_json),
    );
    report_map.insert(
        "failed_stages".into(),
        serde_json::json!(failed_stages_counts),
    );
    report_map.insert("uncaptured_incidents".into(), serde_json::json!(uncaptured));
    report_map.insert("unbundled_incidents".into(), serde_json::json!(unbundled));
    report_map.insert(
        "unreplayable_incidents".into(),
        if args.verify_replay {
            serde_json::json!(&unverified_replays)
        } else {
            serde_json::json!(&unreplayable)
        },
    );
    report_map.insert(
        "unverified_replay_incidents".into(),
        serde_json::json!(unverified_replays),
    );
    report_map.insert("min_coverage".into(), serde_json::json!(args.min_coverage));
    report_map.insert("verdict".into(), serde_json::json!(verdict_str));
    let report = serde_json::Value::Object(report_map);

    if let Some(jsonl_path) = args.jsonl_out.as_deref() {
        if let Some(parent) = jsonl_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed creating JSONL directory {}", parent.display()))?;
        }
        let audit_line = serde_json::json!({
            "timestamp_utc": generated_at_utc,
            "schema_version": OPS_INCIDENT_COVERAGE_CLI_SCHEMA_VERSION,
            "command": "ops.incident-coverage",
            "verify_replay": args.verify_replay,
            "distinct_eligible_count": observed.len(),
            "duplicate_events_deduplicated": reconciler.duplicate_events_deduplicated(),
            "captured": captured.len(),
            "bundled": bundled.len(),
            "replayable": replayable.len(),
            "verified_replays": verified_replays.len(),
            "replay_coverage": replay_coverage,
            "population_authenticated": source_errors.is_empty(),
            "population_fresh": population_fresh,
            "retained_population_complete": retained_population_complete,
            "max_age_hours": args.max_age_hours,
            "failed_stages": failed_stages_counts,
            "identity_digests": observed.values().map(tools::replay_bundle::EligibleIncidentEntry::identity_digest).collect::<Vec<_>>(),
            "eligible_incidents": report["eligible_incidents"],
            "excluded_events": report["excluded_events"],
            "verdict": report["verdict"],
        });
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(jsonl_path)
            .with_context(|| format!("failed opening JSONL output {}", jsonl_path.display()))?;
        use std::io::Write as _;
        writeln!(file, "{}", serde_json::to_string(&audit_line)?)?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let percent = |value: Option<f64>| {
            value.map_or_else(
                || "n/a".to_string(),
                |value| format!("{:.1}%", value * 100.0),
            )
        };
        println!(
            "incident coverage: high_severity_events={} captured={} ({}) bundled={} ({}) native_replay_inputs={} ({}) verified_replays={} ({}) receipts_scanned={} source_errors={} unresolved_native_sessions={} retained_population_complete={} fresh={}",
            observed.len(),
            captured.len(),
            percent(capture_coverage),
            bundled.len(),
            percent(bundle_coverage),
            replayable.len(),
            percent(replay_input_coverage),
            verified_replays.len(),
            percent(replay_verified_coverage),
            receipts.len(),
            source_errors.len(),
            unresolved_native_sessions,
            retained_population_complete,
            population_fresh,
        );
        if authenticated_parser_refusals > 0 {
            println!(
                "  authenticated_parser_refusals={authenticated_parser_refusals} (empty provider journals, no guest replay)"
            );
        }
        if unresolved_native_sessions > 0 {
            println!(
                "  unresolved native admissions remain outside completed-run replay evidence; inspect with `franken-node incident sessions`"
            );
        }
        for incident_id in &unbundled {
            println!(
                "  bundle missing: {incident_id} (franken-node incident bundle --id {incident_id} --verify)"
            );
        }
        for incident_id in &unreplayable {
            if !unbundled.contains(incident_id) {
                println!(
                    "  native replay inputs unavailable: {incident_id} (a recorded trace cannot reconstruct missing inputs; future runs need --capture-replay)"
                );
            }
        }
        for incident_id in &unverified_replays {
            println!("  replay verification failed: {incident_id}");
        }
    }
    if !gate_passed {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "incident coverage gate failed: replay_coverage={} verified_replays={}/{} source_errors={} unresolved_native_sessions={} retained_population_complete={} fresh={}",
            replay_coverage.map_or_else(|| "n/a".to_string(), |value| format!("{value:.3}")),
            verified_replays.len(),
            observed.len(),
            source_errors.len(),
            unresolved_native_sessions,
            retained_population_complete,
            population_fresh,
        );
    }
    Ok(())
}

pub(crate) fn dispatch_ops_command(sub: OpsCommand) -> Result<()> {
    match sub {
        OpsCommand::HealthCheck(args) => {
            let result = (|| -> Result<()> {
                let project_root = std::env::current_dir()
                    .context("failed resolving current directory for ops health-check")?;
                let report = ops_health_check_report(&project_root)?;
                if args.structured_logs_jsonl {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "event_code": "OPS_HEALTH_CHECK",
                            "report": &report,
                        })
                    );
                }
                emit_ops_health_check_report(&report, args.json)
            })();
            if let Err(err) = result {
                return ops_fail("ops.health-check", args.json, err);
            }
        }
        OpsCommand::SessionInventory(command) => {
            let json = match &command {
                cli::OpsSessionInventoryCommand::Status(args)
                | cli::OpsSessionInventoryCommand::Recover(args)
                | cli::OpsSessionInventoryCommand::DrainStatus(args) => args.json,
                cli::OpsSessionInventoryCommand::Compact(args) => args.json,
                cli::OpsSessionInventoryCommand::CompactDrains(args) => args.json,
            };
            if let Err(err) = handle_ops_session_inventory(&command) {
                return ops_fail("ops.session-inventory", json, err);
            }
        }
        OpsCommand::ResourceGovernor(args) => {
            let result = (|| -> Result<()> {
                let report = ops_resource_governor_report(&args)?;
                emit_ops_resource_governor_report(&report, args.json)
            })();
            if let Err(err) = result {
                return ops_fail("ops.resource-governor", args.json, err);
            }
        }
        OpsCommand::ValidationReadiness(args) => {
            let result = (|| -> Result<()> {
                let report = ops_validation_readiness_report(&args)?;
                emit_ops_validation_readiness_report(&report, args.json)
            })();
            if let Err(err) = result {
                return ops_fail("ops.validation-readiness", args.json, err);
            }
        }
        OpsCommand::ValidationCloseout(args) => {
            let result = (|| -> Result<()> {
                let report = ops_validation_closeout_report(&args)?;
                emit_ops_validation_closeout_report(&report, args.json)
            })();
            if let Err(err) = result {
                return ops_fail("ops.validation-closeout", args.json, err);
            }
        }
        OpsCommand::ConfigAudit(args) => {
            let result = (|| -> Result<()> {
                let report = ops_config_audit_report(&args)?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    emit_operator_surface_output(
                        "ops-config-audit",
                        &render_ops_config_audit_report_human(&report),
                    )?;
                }
                Ok(())
            })();
            if let Err(err) = result {
                return ops_fail("ops.config-audit", args.json, err);
            }
        }
        OpsCommand::Metrics(args) => {
            let result = (|| -> Result<()> {
                let report = ops_metrics_report(Path::new("."))?;
                emit_ops_metrics_report(&report, args.format, args.json)
            })();
            if let Err(err) = result {
                return ops_fail("ops.metrics", args.json, err);
            }
        }
        OpsCommand::ProofCarryingEvidence(args) => {
            if let Err(err) = handle_ops_proof_carrying_evidence(&args) {
                return ops_fail("ops.proof-carrying-evidence", args.json, err);
            }
        }
        OpsCommand::CompatCorpusRun(args) => {
            if let Err(err) = handle_ops_compat_corpus_run(&args) {
                return ops_fail("ops.compat-corpus-run", args.json, err);
            }
        }
        OpsCommand::IncidentCoverage(args) => {
            if let Err(err) = handle_ops_incident_coverage(&args) {
                return ops_fail("ops.incident-coverage", args.json, err);
            }
        }
        OpsCommand::EvidenceIndex(args) => {
            if let Err(err) = handle_ops_evidence_index(&args) {
                return ops_fail("ops.evidence-index", args.json, err);
            }
        }
        OpsCommand::SwarmHandoff(args) => {
            if let Err(err) = handle_ops_swarm_handoff(&args) {
                return ops_fail("ops.swarm-handoff", args.json, err);
            }
        }
        OpsCommand::SwarmScenario(args) => {
            if let Err(err) = handle_ops_swarm_scenario(&args) {
                return ops_fail("ops.swarm-scenario", args.json, err);
            }
        }
        OpsCommand::FaultScheduleAudit(args) => {
            if let Err(err) = handle_ops_fault_schedule_audit(&args) {
                return ops_fail("ops.fault-schedule-audit", args.json, err);
            }
        }
        OpsCommand::StorageSchemaAudit(args) => {
            if let Err(err) = handle_ops_storage_schema_audit(&args) {
                return ops_fail("ops.storage-schema-audit", args.json, err);
            }
        }
        OpsCommand::DgisFixtureSuite(args) => {
            if let Err(err) = handle_ops_dgis_fixture_suite(&args) {
                return ops_fail("ops.dgis-fixture-suite", args.json, err);
            }
        }
        OpsCommand::OperatorConsole(args) => {
            if let Err(err) = handle_ops_operator_console(&args) {
                return ops_fail("ops.operator-console", args.json, err);
            }
        }
        OpsCommand::ContractAndTransportAudit(args) => {
            if let Err(err) = handle_ops_contract_and_transport_audit(&args) {
                return ops_fail("ops.contract-and-transport-audit", args.json, err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod ops_metrics_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ops_metrics_report_collects_prometheus_snapshot_from_local_state() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let state_dir = root.join(".franken-node/state");
        let incidents_dir = state_dir.join("incidents");
        let receipts_dir = state_dir.join("execution-receipts");
        let fleet_dir = state_dir.join("fleet");
        let active_receipt_dir = receipts_dir.join("active-receipt");
        let archived_receipt_dir = receipts_dir.join("archive/2026-04-26");
        let incident_one_dir = incidents_dir.join("INC-1");
        let incident_two_dir = incidents_dir.join("INC-2");
        let fleet_nodes_dir = fleet_dir.join(FLEET_NODE_DIR);

        std::fs::create_dir_all(&incident_one_dir).expect("create first incident dir");
        std::fs::create_dir_all(&incident_two_dir).expect("create second incident dir");
        std::fs::create_dir_all(&active_receipt_dir).expect("create active receipt dir");
        std::fs::create_dir_all(&archived_receipt_dir).expect("create archived receipt dir");
        std::fs::create_dir_all(&fleet_nodes_dir).expect("create fleet node dir");

        std::fs::write(
            state_dir.join("spill.jsonl"),
            "{\"entry\":1}\n{\"entry\":2}\n",
        )
        .expect("write spill file");
        std::fs::write(
            state_dir.join("durable_evidence_spill.jsonl"),
            "{\"entry\":3}\n",
        )
        .expect("write durable spill file");
        std::fs::write(
            incident_one_dir.join(INCIDENT_EVIDENCE_FILE_NAME),
            "{\"schema_version\":\"fixture-1\"}\n",
        )
        .expect("write first incident evidence");
        std::fs::write(
            incident_two_dir.join(INCIDENT_EVIDENCE_FILE_NAME),
            "{\"schema_version\":\"fixture-2\"}\n",
        )
        .expect("write second incident evidence");
        std::fs::write(
            active_receipt_dir.join("receipt.json"),
            "{\"schema_version\":\"receipt\"}\n",
        )
        .expect("write active execution receipt");
        std::fs::write(
            archived_receipt_dir.join("archived.json"),
            "{\"schema_version\":\"receipt-archived\"}\n",
        )
        .expect("write archived execution receipt");
        std::fs::write(
            fleet_nodes_dir.join("node-a.json"),
            "{\"node_id\":\"node-a\"}\n",
        )
        .expect("write first fleet node");
        std::fs::write(
            fleet_nodes_dir.join("node-b.json"),
            "{\"node_id\":\"node-b\"}\n",
        )
        .expect("write second fleet node");

        let actions = [
            PersistedFleetActionRecord {
                action_id: "fleet-op-1".to_string(),
                emitted_at: Utc::now(),
                action: PersistedFleetAction::Quarantine {
                    zone_id: "all".to_string(),
                    incident_id: "INC-1".to_string(),
                    target_id: "sha256:artifact-one".to_string(),
                    target_kind: PersistedFleetTargetKind::Artifact,
                    reason: "fixture quarantine one".to_string(),
                    quarantine_version: 1,
                },
            },
            PersistedFleetActionRecord {
                action_id: "fleet-op-2".to_string(),
                emitted_at: Utc::now(),
                action: PersistedFleetAction::Quarantine {
                    zone_id: "all".to_string(),
                    incident_id: "INC-2".to_string(),
                    target_id: "sha256:artifact-two".to_string(),
                    target_kind: PersistedFleetTargetKind::Artifact,
                    reason: "fixture quarantine two".to_string(),
                    quarantine_version: 2,
                },
            },
            PersistedFleetActionRecord {
                action_id: "fleet-op-3".to_string(),
                emitted_at: Utc::now(),
                action: PersistedFleetAction::Release {
                    zone_id: "all".to_string(),
                    incident_id: "INC-1".to_string(),
                    reason: Some("fixture release".to_string()),
                },
            },
        ];
        let serialized_actions = actions
            .iter()
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()
            .expect("serialize fleet actions")
            .join("\n");
        std::fs::write(
            fleet_dir.join(FLEET_ACTION_LOG_FILE),
            format!("{serialized_actions}\n"),
        )
        .expect("write fleet actions log");

        let report = ops_metrics_report(root).expect("collect ops metrics report");
        assert_eq!(report.schema_version, OPS_METRICS_CLI_SCHEMA_VERSION);
        assert_eq!(report.command, "ops.metrics");
        assert_eq!(
            report.health.schema_version,
            OPS_HEALTH_CHECK_CLI_SCHEMA_VERSION
        );
        assert_eq!(report.health.active_session_count, 0);
        assert_eq!(
            report.health.session_count_source,
            OPS_HEALTH_SESSION_COUNT_SOURCE
        );
        assert!(report.health.pass, "expected health-check to pass");
        assert!(
            report.last_successful_evidence_ledger_flush_timestamp_seconds > 0,
            "expected flush timestamp seconds to be present"
        );
        assert_eq!(report.evidence_ledger_spill_entries, 3);
        assert_eq!(report.incident_evidence_files, 2);
        assert_eq!(report.execution_receipts, 1);
        assert_eq!(report.fleet_active_quarantines, 1);
        assert_eq!(report.fleet_node_records, 2);

        let rendered = render_ops_metrics_prometheus(&report);
        assert!(rendered.contains("# HELP franken_node_process_uptime_seconds "));
        assert!(
            rendered.contains("not a long-running node daemon"),
            "uptime HELP must not look like a daemon heartbeat: {rendered}"
        );
        assert!(rendered.contains("franken_node_evidence_ledger_spill_entries 3"));
        assert!(rendered.contains("franken_node_incident_evidence_files 2"));
        assert!(rendered.contains("franken_node_execution_receipts 1"));
        assert!(rendered.contains("franken_node_fleet_active_quarantines 1"));
        assert!(rendered.contains("franken_node_fleet_node_records 2"));
        assert!(rendered.contains("franken_node_health_pass 1"));
        assert!(
            rendered.contains("not per-surface daemon liveness"),
            "health_pass HELP must not look like per-surface liveness: {rendered}"
        );
        assert!(
            !rendered.contains("franken_node_health_pass{surface="),
            "ops metrics CLI health_pass is unlabeled: {rendered}"
        );
        assert!(rendered.contains("franken_node_build_info{version=\""));
    }

    #[test]
    fn archived_receipts_set_flush_time_without_inflating_current_counts() -> Result<()> {
        let project = TempDir::new()?;
        let root = project.path();
        let state = root.join(".franken-node/state");
        let receipts = state.join("execution-receipts");
        let write = |path: PathBuf, seconds| -> Result<()> {
            std::fs::create_dir_all(path.parent().context("missing evidence parent")?)?;
            let file = std::fs::File::create_new(path)?;
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            file.set_modified(time)?;
            Ok(())
        };
        write(receipts.join("2026-03-01/one.json"), 100)?;
        write(receipts.join("2026-03-02/two.json"), 200)?;
        write(receipts.join("2026-03-02/older/nested.json"), 300)?;
        write(receipts.join("archive/three.json"), 400)?;
        write(receipts.join("archive/2026-03-01/four.json"), 500)?;
        write(receipts.join("2026-03-01/unfinished.json.tmp"), 600)?;
        write(state.join("sessions/active"), 700)?;
        write(state.join("sessions/old/expired"), 800)?;
        write(state.join("incidents/history/record/evidence.v1.json"), 250)?;
        write(state.join("incidents/ignored.json"), 900)?;
        let report = ops_metrics_report(root)?;
        assert_eq!(report.execution_receipts, 2);
        assert_eq!(report.incident_evidence_files, 1);
        assert_eq!(report.health.active_session_count, 1);
        assert_eq!(
            report.last_successful_evidence_ledger_flush_timestamp_seconds,
            500
        );
        assert_eq!(
            report
                .health
                .last_successful_evidence_ledger_flush_timestamp
                .as_deref(),
            Some("1970-01-01T00:08:20+00:00")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn foreign_state_cannot_supply_a_local_health_pass_or_metrics() -> Result<()> {
        use std::os::unix::fs::symlink;

        let owner = TempDir::new()?;
        let foreign = owner.path().join(".franken-node/state");
        for name in [
            "durable_evidence_spill.jsonl",
            "spill.jsonl",
            "evidence_spill.jsonl",
            "incidents/quarantine/evidence.v1.json",
            "execution-receipts/2026-03-01/one.json",
            "sessions/member",
        ] {
            let path = foreign.join(name);
            std::fs::create_dir_all(path.parent().context("missing owner directory")?)?;
            std::fs::write(path, b"{}\n")?;
        }
        let source = ops_metrics_report(owner.path())?;
        assert_eq!(source.evidence_ledger_spill_entries, 3);
        assert_eq!(source.health.active_session_count, 1);
        assert_eq!(source.execution_receipts, 1);
        assert_eq!(source.incident_evidence_files, 1);
        for path in [
            ".franken-node",
            ".franken-node/state",
            ".franken-node/state/incidents",
            ".franken-node/state/sessions",
            ".franken-node/state/execution-receipts",
            ".franken-node/state/durable_evidence_spill.jsonl",
            ".franken-node/state/spill.jsonl",
            ".franken-node/state/evidence_spill.jsonl",
        ] {
            let project = TempDir::new()?;
            let target = project.path().join(path);
            std::fs::create_dir_all(target.parent().context("missing link directory")?)?;
            symlink(owner.path().join(path), target)?;
            assert!(ops_health_check_report(project.path()).is_err(), "{path}");
            assert!(ops_metrics_report(project.path()).is_err(), "{path}");
        }

        let project = TempDir::new()?;
        let receipts = project
            .path()
            .join(".franken-node/state/execution-receipts");
        std::fs::create_dir_all(&receipts)?;
        symlink(
            foreign.join("execution-receipts/2026-03-01"),
            receipts.join("linked"),
        )?;
        let report = ops_metrics_report(project.path())?;
        assert!(!report.health.pass);
        assert_eq!(report.execution_receipts, 0);
        Ok(())
    }

    #[test]
    fn ops_health_check_counts_persisted_sessions_under_project_root() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let sessions = root.join(".franken-node/state/sessions");
        std::fs::create_dir_all(&sessions).expect("create sessions dir");
        std::fs::write(sessions.join("sess-1"), "ok").expect("write session file");
        std::fs::write(sessions.join("sess-2"), "ok").expect("write session file");
        let report = ops_health_check_report(root).expect("health-check report");
        assert_eq!(report.schema_version, OPS_HEALTH_CHECK_CLI_SCHEMA_VERSION);
        assert_eq!(report.command, "ops.health-check");
        assert_eq!(report.active_session_count, 2);
        assert_eq!(report.session_count_source, OPS_HEALTH_SESSION_COUNT_SOURCE);
        assert_eq!(report.uptime_source, OPS_HEALTH_UPTIME_SOURCE);
        assert_eq!(report.pass_source, OPS_HEALTH_PASS_SOURCE);
    }
}
