//! CLI handlers for `franken-node run` (preflight, execution receipt, durable evidence,
//! host-effect ledger persistence, sentinel enforcement, structured logging, and top-level
//! `run` command dispatch).

use anyhow::{Context, Result};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use frankenengine_node::{
    bounded_read, cli,
    config::{self, CliOverrides, Profile},
    control_plane, observability,
    ops::{
        self,
        engine_dispatcher::{EngineDispatcher, RunProjectPaths},
    },
    runtime,
    security::{
        self,
        decision_receipt::{Decision, Receipt},
        revocation_freshness::{SafetyTier, registry_revocation_freshness_denial},
    },
    supply_chain::{
        self,
        certification::{EvidenceType, VerifiedEvidenceRef},
        registry_artifact::PublisherSourceGraphApproval,
        trust_card::{
            ReputationTrend, RevocationStatus, RiskAssessment, RiskLevel, SnapshotSourceContext,
            TrustCardMutation, TrustCardRegistry,
        },
    },
    tools,
};

use crate::{
    DetectedProjectArchetype, Ed25519SigningMaterial, FmpPathwayTelemetryLine,
    INCIDENT_EVIDENCE_FILE_NAME, INCIDENT_EVIDENCE_RELATIVE_DIR, MAX_CAPTURED_INCIDENT_BYTES,
    MAX_SENTINEL_QUARANTINE_RECORD_BYTES, MAX_SENTINEL_QUARANTINE_SUBJECT_BYTES, PreFlightVerdict,
    RUN_EXECUTION_RECEIPT_AUTO_QUARANTINE_THRESHOLD, RUN_EXECUTION_RECEIPT_SCHEMA_VERSION,
    RunCommandOutput, RunDependencyTrustResult, RunDependencyTrustStatus, RunExecutionReceipt,
    RunExecutionReceiptCore, RunIncidentCaptureRef, RunPackageDependency, RunPreFlightReport,
    SENTINEL_QUARANTINE_RECORD_SCHEMA_VERSION, SENTINEL_QUARANTINE_STATE_RELATIVE_DIR,
    SentinelEnforcementSummary, SentinelQuarantineRecord, TempFileGuard, TrustScanLockfileMetadata,
    TrustViolation, TrustViolationKind, collect_run_package_dependencies,
    configured_run_receipt_limit, detect_project_archetype, emit_named_cli_error_json,
    ensure_state_dir, extract_ssrf_violations, fail_closed_after_json,
    fail_closed_after_json_with_code, incident_id_slug, load_receipt_signing_material,
    load_run_registry_artifact, missing_replay_bundle_signing_key_error,
    missing_trust_registry_message, named_cli_fail, native_containment_action,
    native_containment_note, now_unix_secs, parse_profile_override, parse_runtime_override,
    rfc3339_timestamp_from_secs, run_compat_preflight_report, run_operator_protected_paths,
    run_preflight_block_error, summarize_run_telemetry, sync_directory,
    validate_run_registry_artifact, verify_run_ledger_record, write_bytes_atomically,
    write_captured_incident_evidence,
};

fn run_receipt_hash(parts: &[&[u8]]) -> String {
    let mut digest = sha2::Sha256::new().chain_update(b"run_execution_receipt_v1:");
    for part in parts {
        digest.update(part);
    }
    format!("sha256:{}", hex::encode(digest.finalize()))
}

pub(crate) fn compute_run_execution_receipt_hash(core: &RunExecutionReceiptCore) -> Result<String> {
    let payload =
        serde_json::to_vec(core).context("failed serializing run execution receipt for hashing")?;
    Ok(run_receipt_hash(&[&payload]))
}

pub(crate) fn issue_run_execution_receipt(
    mut core: RunExecutionReceiptCore,
) -> Result<RunExecutionReceipt> {
    core.receipt_id.clear();
    let mut seed = Vec::with_capacity(4096);
    serde_json::to_writer(&mut seed, &core)
        .context("failed serializing run execution receipt identity seed for hashing")?;
    let identity = sha2::Sha256::new()
        .chain_update(b"run_execution_receipt_identity_v1:")
        .chain_update(&seed)
        .finalize();
    let seed_hash = format!("sha256:{}", hex::encode(identity));
    let digest = sha2::Sha256::digest(seed_hash.as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    core.receipt_id = Uuid::from_bytes(bytes).to_string();

    // The compact v1 core starts with an empty receipt_id. Only that value
    // changes during issuance, and a hyphenated UUID never needs escaping.
    // If the wire layout changes, serialize the completed core normally.
    const ID_PREFIX: &[u8] = b"{\"receipt_id\":\"";
    let receipt_hash = match seed.strip_prefix(ID_PREFIX) {
        Some(rest) if rest.starts_with(b"\",") => {
            run_receipt_hash(&[ID_PREFIX, core.receipt_id.as_bytes(), rest])
        }
        _ => compute_run_execution_receipt_hash(&core)?,
    };
    Ok(RunExecutionReceipt { core, receipt_hash })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_run_execution_receipt(
    app_path: &Path,
    policy_mode: &str,
    profile: Profile,
    preflight: &RunPreFlightReport,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    ssrf_violations: Vec<String>,
    auto_quarantined_extensions: Vec<String>,
    sentinel_enforcement: Option<SentinelEnforcementSummary>,
    lockstep_verdict: Option<serde_json::Value>,
    compat_preflight: Option<serde_json::Value>,
    execution_error: Option<&anyhow::Error>,
) -> Result<RunExecutionReceipt> {
    let violation_count = ssrf_violations.len();
    if let Some(capture) = &dispatch.native_replay {
        capture
            .validate()
            .map_err(|error| anyhow::anyhow!("native replay capture is invalid: {error}"))?;
    }
    issue_run_execution_receipt(RunExecutionReceiptCore {
        // Seed identity from the recorded inputs, without a fresh random UUID
        // changing otherwise identical receipts before the content hash.
        receipt_id: String::new(),
        schema_version: RUN_EXECUTION_RECEIPT_SCHEMA_VERSION.to_string(),
        app_path: app_path.display().to_string(),
        policy_mode: policy_mode.to_string(),
        profile: profile.to_string(),
        start_time_utc: dispatch.started_at_utc.clone(),
        end_time_utc: dispatch.finished_at_utc.clone(),
        duration_ms: dispatch.duration_ms,
        exit_code: dispatch.exit_code,
        execution_failure: execution_error.map(ToString::to_string),
        #[cfg(feature = "engine")]
        interruption_evidence: execution_error
            .and_then(|error| error.downcast_ref::<ops::engine_dispatcher::NativeRunInterruption>())
            .map(|interruption| interruption.effect_evidence().clone()),
        runtime_used: dispatch.runtime.clone(),
        runtime_version: None,
        parser_budget: dispatch
            .engine_decision
            .as_ref()
            .map(|decision| decision.parser_budget)
            .or_else(|| {
                dispatch
                    .invocation_settings
                    .as_ref()
                    .map(|settings| settings.parser_budget)
            }),
        process_shape_read_allowed: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.process_shape_read_allowed)
            .or_else(|| {
                dispatch
                    .invocation_settings
                    .as_ref()
                    .map(|settings| settings.process_shape_read_allowed)
            }),
        execution_limits: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.execution_limits)
            .or_else(|| {
                dispatch
                    .invocation_settings
                    .as_ref()
                    .map(|settings| settings.execution_limits)
            }),
        filesystem_write_policy: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.filesystem_write_policy.clone())
            .or_else(|| {
                dispatch
                    .invocation_settings
                    .as_ref()
                    .and_then(|settings| settings.filesystem_write_policy.clone())
            }),
        host_policy: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.host_policy.clone())
            .or_else(|| {
                dispatch
                    .invocation_settings
                    .as_ref()
                    .and_then(|settings| settings.host_policy.clone())
            }),
        write_refusal: dispatch
            .invocation_settings
            .as_ref()
            .and_then(|settings| settings.write_refusal),
        native_replay_payload_sha256: dispatch
            .native_replay
            .as_ref()
            .map(|capture| capture.payload_sha256.clone()),
        native_module_graph: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.frozen_modules.clone()),
        package_attribution: dispatch
            .engine_decision
            .as_ref()
            .and_then(|decision| decision.package_attribution.clone()),
        declassification_receipts: dispatch
            .engine_decision
            .as_ref()
            .map_or_else(Vec::new, |decision| {
                decision.declassification_receipts.clone()
            }),
        preflight_verdict: preflight.verdict.clone(),
        telemetry_summary: summarize_run_telemetry(dispatch.telemetry.as_ref()),
        ssrf_violations,
        lockstep_verdict,
        compat_preflight,
        violation_count,
        auto_quarantined_extensions,
        sentinel_enforcement,
        incident_capture: None,
    })
}

pub(crate) fn run_execution_receipts_root(project_root: &Path) -> Result<PathBuf> {
    Ok(ensure_state_dir(project_root)?.join("execution-receipts"))
}

// Keep only the day and filename during rotation. The common absolute prefix
// does not affect the ordering and can be much longer than the receipt name.
fn active_run_receipt_names(receipts_root: &Path) -> Result<Vec<PathBuf>> {
    let mut receipts = Vec::new();
    for entry in std::fs::read_dir(receipts_root)
        .with_context(|| format!("failed listing {}", receipts_root.display()))?
    {
        let entry = entry.with_context(|| format!("failed reading {}", receipts_root.display()))?;
        let day = entry.file_name();
        if day == "archive"
            || !entry
                .file_type()
                .with_context(|| {
                    format!("failed reading file type for {}", entry.path().display())
                })?
                .is_dir()
        {
            continue;
        }

        let path = entry.path();
        for file in std::fs::read_dir(&path)
            .with_context(|| format!("failed listing {}", path.display()))?
        {
            let file = file.with_context(|| format!("failed reading {}", path.display()))?;
            let name = file.file_name();
            if Path::new(&name)
                .extension()
                .is_some_and(|ext| ext == "json")
                && file
                    .file_type()
                    .with_context(|| {
                        format!("failed reading file type for {}", file.path().display())
                    })?
                    .is_file()
            {
                receipts.push(Path::new(&day).join(name));
            }
        }
    }
    Ok(receipts)
}

pub(crate) fn list_active_run_receipts(receipts_root: &Path) -> Result<Vec<PathBuf>> {
    if !receipts_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = active_run_receipt_names(receipts_root)?;
    names.sort_unstable();
    Ok(names
        .into_iter()
        .map(|name| receipts_root.join(name))
        .collect())
}

fn archive_run_receipt(path: &Path, archive_path: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, path, CWD, archive_path, RenameFlags::NOREPLACE)
            .map_err(std::io::Error::from)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        // All product publishers hold the receipt root lock across this check.
        match std::fs::symlink_metadata(archive_path) {
            Ok(_) => Err(std::io::ErrorKind::AlreadyExists.into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::rename(path, archive_path)
            }
            Err(error) => Err(error),
        }
    }
}

// Called with the receipt root locked from publication through the last move.
// The ID is content-derived. On a busy day even the just-published receipt
// can be the first to rotate, so return its location under the same lock.
fn archive_excess_run_receipts(
    receipts_root: &Path,
    max_receipts: usize,
    mut published: PathBuf,
) -> Result<PathBuf> {
    let mut receipts = active_run_receipt_names(receipts_root)?;
    let overflow = receipts.len().saturating_sub(max_receipts);
    if overflow == 0 {
        return Ok(published);
    }
    // Steady state needs only the minimum. Still move a larger backlog in
    // the same deterministic order, including when a later move fails.
    receipts.select_nth_unstable(overflow - 1);
    receipts.truncate(overflow);
    receipts.sort_unstable();

    let archive_root = receipts_root.join("archive");
    for relative in receipts {
        let path = receipts_root.join(&relative);
        let archive_path = archive_root.join(&relative);
        if let Some(parent) = archive_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed creating {}", parent.display()))?;
        }
        archive_run_receipt(&path, &archive_path).with_context(|| {
            format!(
                "failed archiving old run receipt {} -> {}",
                path.display(),
                archive_path.display()
            )
        })?;
        if path == published {
            published = archive_path;
        }
    }

    Ok(published)
}

pub(crate) fn planned_run_execution_receipt_path(
    project_root: &Path,
    receipt: &RunExecutionReceipt,
) -> Result<PathBuf> {
    let receipts_root = run_execution_receipts_root(project_root)?;
    let ended_at = DateTime::parse_from_rfc3339(&receipt.core.end_time_utc)
        .context("run receipt end_time_utc was not valid RFC3339")?;
    let day_dir = receipts_root.join(ended_at.format("%Y-%m-%d").to_string());
    Ok(day_dir.join(format!("{}.json", receipt.core.receipt_id)))
}

pub(crate) fn persist_run_execution_receipt(
    project_root: &Path,
    receipt: &RunExecutionReceipt,
    max_receipts: usize,
) -> Result<PathBuf> {
    let receipts_root = run_execution_receipts_root(project_root)?;
    let ended_at = DateTime::parse_from_rfc3339(&receipt.core.end_time_utc)
        .context("run receipt end_time_utc was not valid RFC3339")?;
    let day_dir = receipts_root.join(ended_at.format("%Y-%m-%d").to_string());
    if !day_dir.is_dir() {
        std::fs::create_dir_all(&day_dir)
            .with_context(|| format!("failed creating {}", day_dir.display()))?;
    }

    let final_path = day_dir.join(format!("{}.json", receipt.core.receipt_id));
    let temp_path = day_dir.join(format!(
        "{}.json.tmp-{}",
        receipt.core.receipt_id,
        Uuid::now_v7()
    ));
    let mut temp_guard = TempFileGuard::new(temp_path.clone());
    let rendered = serde_json::to_vec_pretty(receipt)
        .context("failed serializing run execution receipt for persistence")?;
    {
        let mut temp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .with_context(|| format!("failed opening {}", temp_path.display()))?;
        use std::io::Write as _;
        temp_file
            .write_all(&rendered)
            .and_then(|()| temp_file.sync_all())
            .with_context(|| format!("failed writing {}", temp_path.display()))?;
    }
    // Keep staging and file fsync concurrent. Serialize only publication and
    // rotation so two processes cannot select the same receipt for archival.
    // The directory is stable across day boundaries and receipt renames.
    #[cfg(unix)]
    let publication = std::fs::File::open(&receipts_root);
    #[cfg(not(unix))]
    let publication = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(receipts_root.join(".publication.lock"));
    let publication = publication
        .with_context(|| format!("failed opening receipt lock in {}", receipts_root.display()))?;
    publication.lock().with_context(|| {
        format!(
            "failed locking receipt directory {}",
            receipts_root.display()
        )
    })?;
    std::fs::rename(&temp_path, &final_path).with_context(|| {
        format!(
            "failed promoting run execution receipt {} -> {}",
            temp_path.display(),
            final_path.display()
        )
    })?;
    temp_guard.defuse();
    sync_directory(&day_dir)?;

    archive_excess_run_receipts(&receipts_root, max_receipts, final_path)
}

/// Automatic incident capture (bd-reality-20260923-26n9r.8).
///
/// A run that trips a runtime security control — an SSRF violation, a denied
/// host effect, or a Sentinel escalation — is recorded as a provenance-bound
/// incident evidence package built from the run's signed host-effect ledger
/// (real per-effect timestamps and receipts, no hand-authored events), at the
/// location `incident bundle --id <id>` reads. Returns the captured incident id.
/// Schema of the payload `run` records in the durable evidence ledger.
pub(crate) const RUN_DECISION_EVIDENCE_SCHEMA: &str = "franken-node/run-decision-evidence/v1";
/// Schema of the payload for a run refused by its trust preflight.
pub(crate) const RUN_PREFLIGHT_DENIAL_EVIDENCE_SCHEMA: &str =
    "franken-node/run-preflight-denial-evidence/v1";
/// Schema of the payload for operator trust decisions (revoke, quarantine,
/// release).
pub(crate) const TRUST_DECISION_EVIDENCE_SCHEMA: &str = "franken-node/trust-decision-evidence/v1";

/// The evidence-ledger directory of a project (`.franken-node/state/`).
pub(crate) fn project_ledger_dir(project_root: &Path) -> PathBuf {
    project_root.join(".franken-node/state")
}

/// Append one decision as a signed, hash-chained entry to the durable
/// evidence ledger in `ledger_dir` (bd-reality-20260923-26n9r.15
/// deliverable 6). Signed with the receipt signing key `init` provisions;
/// returns `Ok(None)` without writing when no key is configured.
pub(crate) fn append_decision_evidence(
    ledger_dir: &Path,
    schema_version: &str,
    decision_id: &str,
    decision_kind: observability::evidence_ledger::DecisionKind,
    trace_id: &str,
    payload: serde_json::Value,
) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
    let signing = load_receipt_signing_material(None)?;
    append_decision_evidence_with_signing(
        ledger_dir,
        schema_version,
        decision_id,
        decision_kind,
        trace_id,
        payload,
        signing.as_ref(),
    )
}

pub(crate) fn append_decision_evidence_with_signing(
    ledger_dir: &Path,
    schema_version: &str,
    decision_id: &str,
    decision_kind: observability::evidence_ledger::DecisionKind,
    trace_id: &str,
    payload: serde_json::Value,
    signing: Option<&Ed25519SigningMaterial>,
) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
    let Some(signing) = signing else {
        return Ok(None);
    };
    let now = chrono::Utc::now();
    let entry = observability::evidence_ledger::EvidenceEntry {
        schema_version: schema_version.to_string(),
        entry_id: Some(decision_id.to_string()),
        decision_id: decision_id.to_string(),
        decision_kind,
        decision_time: now.to_rfc3339(),
        timestamp_ms: u64::try_from(now.timestamp_millis()).unwrap_or(0),
        trace_id: trace_id.to_string(),
        epoch_id: 0,
        payload,
        size_bytes: 0,
        signature: String::new(),
        prev_entry_hash: String::new(),
    };
    observability::evidence_ledger_durable::DurableEvidenceLedger::append_signed_chained_in(
        ledger_dir,
        entry,
        &signing.signing_key,
    )
    .map(Some)
    .context("failed appending to the durable evidence ledger")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_decision_evidence_with_preopened(
    ledger_dir: &Path,
    schema_version: &str,
    decision_id: &str,
    decision_kind: observability::evidence_ledger::DecisionKind,
    trace_id: &str,
    payload: serde_json::Value,
    signing_key: &ed25519_dalek::SigningKey,
    preopened: Option<observability::evidence_ledger_durable::PreopenedEvidenceLedger>,
) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
    let now = chrono::Utc::now();
    let entry = observability::evidence_ledger::EvidenceEntry {
        schema_version: schema_version.to_string(),
        entry_id: Some(decision_id.to_string()),
        decision_id: decision_id.to_string(),
        decision_kind,
        decision_time: now.to_rfc3339(),
        timestamp_ms: u64::try_from(now.timestamp_millis()).unwrap_or(0),
        trace_id: trace_id.to_string(),
        epoch_id: 0,
        payload,
        size_bytes: 0,
        signature: String::new(),
        prev_entry_hash: String::new(),
    };
    observability::evidence_ledger_durable::DurableEvidenceLedger::append_signed_chained_in_with_preopened(
        ledger_dir,
        entry,
        signing_key,
        preopened,
    )
    .map(Some)
    .context("failed appending to the durable evidence ledger")
}

pub(crate) struct RunEvidenceAppendJob {
    pub(crate) decision_id: String,
    pub(crate) decision_kind: observability::evidence_ledger::DecisionKind,
    pub(crate) trace_id: String,
    pub(crate) payload: serde_json::Value,
    pub(crate) signing_key: ed25519_dalek::SigningKey,
}

pub(crate) struct PrewarmedEvidenceWorker {
    pub(crate) job_tx: Option<std::sync::mpsc::SyncSender<RunEvidenceAppendJob>>,
    pub(crate) res_rx:
        std::sync::mpsc::Receiver<Result<Option<observability::evidence_ledger::EvidenceEntry>>>,
    pub(crate) handle: Option<std::thread::JoinHandle<()>>,
}

impl PrewarmedEvidenceWorker {
    pub(crate) fn spawn(ledger_dir: PathBuf) -> Option<Self> {
        let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<RunEvidenceAppendJob>(1);
        let (res_tx, res_rx) = std::sync::mpsc::sync_channel(1);
        let handle = std::thread::Builder::new()
            .name("franken-node-evidence-prewarm".to_string())
            .spawn(move || {
                let preopened =
                    observability::evidence_ledger_durable::PreopenedEvidenceLedger::open_existing_if_present(
                        &ledger_dir,
                    );
                if let Ok(job) = job_rx.recv() {
                    let result = append_decision_evidence_with_preopened(
                        &ledger_dir,
                        RUN_DECISION_EVIDENCE_SCHEMA,
                        &job.decision_id,
                        job.decision_kind,
                        &job.trace_id,
                        job.payload,
                        &job.signing_key,
                        preopened,
                    );
                    let _ = res_tx.send(result);
                }
            })
            .ok()?;
        Some(Self {
            job_tx: Some(job_tx),
            res_rx,
            handle: Some(handle),
        })
    }

    pub(crate) fn submit(&mut self, job: RunEvidenceAppendJob) -> bool {
        self.job_tx.take().is_some_and(|tx| tx.send(job).is_ok())
    }

    pub(crate) fn finish(
        mut self,
    ) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
        self.job_tx.take();
        let result = self.res_rx.recv().unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "evidence ledger append worker exited unexpectedly"
            ))
        });
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        result
    }
}

impl Drop for PrewarmedEvidenceWorker {
    fn drop(&mut self) {
        self.job_tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Keep native-session authority live until every project evidence consumer has
/// finished. The worker is declared after the finalizer so it joins first even
/// when persistence returns early or unwinds. The finalizer's Drop then records
/// the original observed outcome and releases the supervisor lease.
pub(crate) fn with_run_evidence_persistence<W, F, R>(
    evidence_worker: W,
    session_finalizer: F,
    persist: impl FnOnce(&mut W, &mut F) -> R,
) -> R {
    let mut session_finalizer = session_finalizer;
    let mut evidence_worker = evidence_worker;
    persist(&mut evidence_worker, &mut session_finalizer)
}

/// Return the exact committed entry for a signed export. A missing ledger
/// key or a failed append cannot undo the already persisted trust decision.
pub(crate) fn record_trust_decision_evidence(
    ledger_dir: &Path,
    decision_id: &str,
    decision_kind: observability::evidence_ledger::DecisionKind,
    payload: serde_json::Value,
) -> Option<observability::evidence_ledger::EvidenceEntry> {
    match append_decision_evidence(
        ledger_dir,
        TRUST_DECISION_EVIDENCE_SCHEMA,
        decision_id,
        decision_kind,
        "trace-cli-trust-decision",
        payload,
    ) {
        Ok(entry) => entry,
        Err(err) => {
            eprintln!("warning: evidence ledger append failed: {err:#}");
            None
        }
    }
}

/// Build the exact payload signed by the durable run-decision ledger. An
/// interruption includes its complete receipt snapshot, so the parent-observed
/// journal remains independently inspectable even if the receipt file is lost.
pub(crate) fn build_run_decision_evidence_payload(
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
) -> Result<serde_json::Value> {
    let containment_verdict = native_containment_action(&dispatch.runtime, dispatch.exit_code);
    let ledger = dispatch.host_effect_ledger.as_ref();
    let mut payload = serde_json::json!({
        "app_path": receipt.core.app_path,
        "profile": receipt.core.profile,
        "runtime": receipt.core.runtime_used,
        "exit_code": receipt.core.exit_code,
        "containment_verdict": containment_verdict,
        "violation_count": receipt.core.violation_count,
        "receipt_hash": receipt.receipt_hash,
        "receipt_path": receipt_path.display().to_string(),
        "host_effect_chain_head": ledger.map(|ledger| ledger.chain_head_hash.clone()),
        "host_effects_allowed": ledger.map(|ledger| ledger.allowed_count),
        "host_effects_denied": ledger.map(|ledger| ledger.denied_count),
    });
    if let Some(failure) = &receipt.core.execution_failure {
        payload["execution_failure"] = serde_json::Value::String(failure.clone());
    }
    #[cfg(feature = "engine")]
    if let Some(settings) = &dispatch.invocation_settings
        && let Some(stage) = settings.parser_refusal
    {
        anyhow::ensure!(
            dispatch.runtime == "franken_engine"
                && !dispatch.used_fallback_runtime
                && dispatch.exit_code == Some(1)
                && receipt.core.execution_failure.is_some()
                && receipt.core.interruption_evidence.is_none()
                && stage.requires_empty_ledger() == ledger.is_some()
                && ledger.is_none_or(|ledger| ledger.effect_count == 0)
                && dispatch.engine_decision.is_none()
                && dispatch.native_replay.is_none()
                && dispatch.captured_output.stdout.is_empty()
                && dispatch.captured_output.stderr.is_empty()
                && settings.execution_limits.selected_lane.is_none(),
            "cannot sign a parser refusal with conflicting execution evidence"
        );
        let capture = dispatch
            .runtime_evidence_identity_capture
            .as_ref()
            .context("parser refusal has no supervised session identity")?;
        payload["evidence_origin"] = if let Some(ledger) = ledger {
            // This run also has a separately verifiable signed run record.
            // It must never qualify for the ledgerless refusal verifier.
            payload["verified_final_host_effect_ledger"] = serde_json::to_value(ledger)?;
            serde_json::json!("native_traced_parser_refusal")
        } else {
            serde_json::json!("native_parser_refusal")
        };
        payload["refusal_stage"] = serde_json::to_value(stage)?;
        payload["invocation_settings"] = serde_json::to_value(settings)?;
        payload["guest_execution_started"] = serde_json::Value::Bool(false);
        payload["replay_certified"] = serde_json::Value::Bool(false);
        payload["run_receipt_snapshot"] = serde_json::to_value(receipt)?;
        payload["runtime_evidence_identity_capture"] = serde_json::to_value(capture)?;
    }
    #[cfg(feature = "engine")]
    if let Some(interruption) = &receipt.core.interruption_evidence {
        payload["interruption_evidence"] = serde_json::to_value(interruption)
            .context("failed serializing the parent-observed interruption journal")?;
        payload["run_receipt_snapshot"] = serde_json::to_value(receipt)
            .context("failed serializing the interrupted run receipt snapshot")?;
        payload["guest_output_available"] = serde_json::Value::Bool(false);
        payload["evidence_origin"] =
            serde_json::Value::String("parent_observed_native_session_wal".to_string());
        // This authenticates the identity the parent assigned to the session.
        // The WAL itself has no finalized engine signature or effect outcomes;
        // only the parent's retained observation is signed by this decision.
        payload["runtime_evidence_identity_capture"] =
            serde_json::to_value(&dispatch.runtime_evidence_identity_capture)
                .context("failed serializing interrupted session identity")?;
        payload["runtime_evidence_identity_capture_path"] =
            serde_json::to_value(&dispatch.runtime_evidence_identity_capture_path)
                .context("failed serializing interrupted session identity path")?;
        if let Some(ledger) = ledger {
            // A cooperative stop may also recover a validated final response.
            // Sign that complete ledger alongside the parent's WAL observation;
            // the observation itself never becomes an engine-signed receipt.
            payload["verified_final_host_effect_ledger"] = serde_json::to_value(ledger)
                .context("failed serializing the cooperatively stopped run's final ledger")?;
        }
    }
    Ok(payload)
}

/// Record the run's outcome in the durable evidence ledger.
#[allow(dead_code)]
pub(crate) fn append_run_evidence_entry(
    project_root: &Path,
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    trace_id: &str,
) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
    let signing = load_receipt_signing_material(None)?;
    append_run_evidence_entry_with_signing(
        project_root,
        receipt,
        receipt_path,
        dispatch,
        trace_id,
        signing.as_ref(),
    )
}

pub(crate) fn append_run_evidence_entry_with_signing(
    project_root: &Path,
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    trace_id: &str,
    signing: Option<&Ed25519SigningMaterial>,
) -> Result<Option<observability::evidence_ledger::EvidenceEntry>> {
    use observability::evidence_ledger::DecisionKind;

    let decision_kind = match native_containment_action(&dispatch.runtime, dispatch.exit_code) {
        Some("Quarantine") => DecisionKind::Quarantine,
        Some(_) => DecisionKind::Escalate,
        None if receipt.core.execution_failure.is_some() => DecisionKind::Deny,
        None => DecisionKind::Admit,
    };
    let payload = build_run_decision_evidence_payload(receipt, receipt_path, dispatch)?;
    append_decision_evidence_with_signing(
        &project_ledger_dir(project_root),
        RUN_DECISION_EVIDENCE_SCHEMA,
        &receipt.core.receipt_id,
        decision_kind,
        trace_id,
        payload,
        signing,
    )
}

/// The incident id `run` gives a captured run: `INC-RUN-` plus the first 16
/// hex digits of its host-effect chain head.
pub(crate) fn run_incident_id(chain_head_hash: &str) -> String {
    let head = chain_head_hash
        .trim_start_matches("sha256:")
        .chars()
        .take(16)
        .collect::<String>();
    format!("INC-RUN-{head}")
}

/// Runs without host effects share the ledger genesis. Their execution
/// evidence is identified by the authenticated run receipt instead. Derive
/// this from the authenticated chain head so retained decision inventory can
/// recover the same identity even when the full run ledger is missing.
pub(crate) fn run_execution_incident_id(chain_head_hash: &str, receipt_id: &str) -> String {
    if chain_head_hash != runtime::effect_receipt::EffectReceiptChain::new().head_hash() {
        return run_incident_id(chain_head_hash);
    }
    let digest = sha2::Sha256::digest(
        [
            b"franken-node/native-execution-incident/v1\0" as &[u8],
            receipt_id.as_bytes(),
        ]
        .concat(),
    );
    format!("INC-RUN-{}", hex::encode(&digest[..16]))
}

pub(crate) fn run_incident_evidence_relative_path(incident_id: &str) -> String {
    format!(
        "{INCIDENT_EVIDENCE_RELATIVE_DIR}/{}/{INCIDENT_EVIDENCE_FILE_NAME}",
        incident_id_slug(incident_id)
    )
}

/// The incident a run is captured as when it tripped a runtime security
/// control (an SSRF violation, a denied host effect, or a Sentinel
/// escalation) and recorded host effects. `None` for runs that tripped
/// nothing. Recorded on the run receipt before the evidence is written, so
/// the receipt references its incident.
pub(crate) fn planned_run_incident_capture(
    receipt: &RunExecutionReceipt,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
) -> Option<RunIncidentCaptureRef> {
    #[cfg(feature = "engine")]
    if receipt.core.interruption_evidence.is_some() {
        // A cooperative stop can recover a final ledger, but it remains an
        // interrupted attempt. Do not name a replay incident that the source
        // authenticator correctly refuses to certify.
        return None;
    }
    let ledger = dispatch.host_effect_ledger.as_ref()?;
    let tripped_control = !receipt.core.ssrf_violations.is_empty()
        || ledger.denied_count > 0
        || receipt.core.sentinel_enforcement.is_some();
    if !tripped_control || (ledger.entries.is_empty() && dispatch.native_replay.is_none()) {
        return None;
    }
    let incident_id = run_execution_incident_id(&ledger.chain_head_hash, &receipt.core.receipt_id);
    Some(RunIncidentCaptureRef {
        evidence_path: run_incident_evidence_relative_path(&incident_id),
        incident_id,
    })
}

/// A recorded run as incident capture sees it; shared by automatic capture
/// and `incident capture --from-run`.
pub(crate) struct RunIncidentSource<'a> {
    pub(crate) incident_id: &'a str,
    pub(crate) policy_mode: &'a str,
    pub(crate) app_path: &'a str,
    pub(crate) receipt_id: &'a str,
    pub(crate) receipt_hash: &'a str,
    /// Project-relative path of the run receipt.
    pub(crate) receipt_ref: &'a str,
    pub(crate) trace_id: &'a str,
    pub(crate) ssrf_violations: &'a [String],
    pub(crate) sentinel_enforced: bool,
    pub(crate) ledger: &'a ops::engine_dispatcher::HostEffectLedger,
    pub(crate) native_replay: Option<&'a ops::native_replay::NativeReplayCapture>,
    /// Original authenticated record bytes, including future signed fields.
    pub(crate) run_origin_record_json: &'a str,
    /// Public capture from the same read that authenticated the engine ledger.
    pub(crate) runtime_evidence_identity_capture: &'a serde_json::Value,
    pub(crate) ended_at: &'a str,
    pub(crate) execution_failure: Option<&'a str>,
    pub(crate) severity: tools::replay_bundle::IncidentSeverity,
    pub(crate) severity_declared_explicitly: bool,
    pub(crate) detector: &'a str,
    pub(crate) title: String,
    pub(crate) tags: Vec<String>,
}

/// Build an incident evidence package from a run's signed host-effect
/// ledger: one event per recorded effect, in chain order, each carrying its
/// effect-receipt chain entry (real per-effect timestamps, no authored
/// events).
pub(crate) fn build_run_incident_evidence(
    source: &RunIncidentSource<'_>,
) -> Result<tools::replay_bundle::IncidentEvidencePackage> {
    use frankenengine_node::tools::replay_bundle::{
        EventType, INCIDENT_EVIDENCE_SCHEMA, IncidentEvidenceEvent, IncidentEvidenceMetadata,
        IncidentEvidencePackage, validate_incident_evidence_package,
    };

    let millis_to_rfc3339 = |millis: u64| {
        chrono::DateTime::from_timestamp_millis(i64::try_from(millis).unwrap_or(i64::MAX))
            .unwrap_or_default()
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    };
    let ledger = source.ledger;
    let mut events = Vec::with_capacity(ledger.entries.len());
    let mut previous_event_id: Option<String> = None;
    for entry in &ledger.entries {
        let event_id = format!("effect-{:06}", entry.index);
        events.push(IncidentEvidenceEvent {
            event_id: event_id.clone(),
            timestamp: millis_to_rfc3339(entry.receipt.recorded_at_millis),
            event_type: EventType::PolicyEval,
            payload: serde_json::json!({ "effect_receipt_chain_entry": entry }),
            provenance_ref: source.receipt_ref.to_string(),
            parent_event_id: previous_event_id.replace(event_id),
            state_snapshot: None,
            policy_version: None,
        });
    }
    if events.is_empty() {
        let replay = source.native_replay.ok_or_else(|| {
            anyhow::anyhow!(
                "a run without host effects requires captured native execution evidence"
            )
        })?;
        // The signed receipt distinguishes a completed guest from a certified
        // exception prefix. Neither is represented as an invented host effect.
        let (event_id, payload) = match source.execution_failure {
            Some(failure) => (
                "run-failed",
                serde_json::json!({
                    "native_execution_failed": {
                        "run_receipt_id": source.receipt_id,
                        "run_receipt_hash": source.receipt_hash,
                        "payload_sha256": replay.payload_sha256,
                        "execution_failure": failure,
                    },
                }),
            ),
            None => (
                "run-completed",
                serde_json::json!({
                    "native_execution_completed": {
                        "run_receipt_id": source.receipt_id,
                        "run_receipt_hash": source.receipt_hash,
                        "payload_sha256": replay.payload_sha256,
                    },
                }),
            ),
        };
        events.push(IncidentEvidenceEvent {
            event_id: event_id.to_string(),
            timestamp: source.ended_at.to_string(),
            event_type: EventType::StateChange,
            payload,
            provenance_ref: source.receipt_ref.to_string(),
            parent_event_id: None,
            state_snapshot: None,
            policy_version: None,
        });
    }
    let mut initial_state_snapshot = serde_json::json!({
        "run_receipt_id": source.receipt_id,
        "run_receipt_hash": source.receipt_hash,
        "host_effect_chain_head": ledger.chain_head_hash,
        "effect_count": ledger.effect_count,
        "allowed_count": ledger.allowed_count,
        "denied_count": ledger.denied_count,
        "failed_count": ledger.failed_count,
        "ssrf_violations": source.ssrf_violations,
        "sentinel_enforced": source.sentinel_enforced,
        "run_origin": {
            "schema_version": INCIDENT_RUN_ORIGIN_SCHEMA,
            "record_json": source.run_origin_record_json,
        },
        "runtime_evidence_identity_capture": source.runtime_evidence_identity_capture,
        "severity_declared_explicitly": source.severity_declared_explicitly,
    });
    if let Some(failure) = source.execution_failure {
        initial_state_snapshot["execution_failure"] =
            serde_json::Value::String(failure.to_string());
    }
    if let Some(capture) = source.native_replay {
        capture
            .validate()
            .map_err(|error| anyhow::anyhow!("native replay capture is invalid: {error}"))?;
        initial_state_snapshot["native_replay"] = serde_json::to_value(capture)?;
    }
    let package = IncidentEvidencePackage {
        schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
        incident_id: source.incident_id.to_string(),
        collected_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        // The run's operator-visible trace id (`--trace-id`), which also keys
        // its structured logs and receipt; the ledger's own id is internal.
        trace_id: source.trace_id.to_string(),
        severity: source.severity,
        incident_type: "runtime-security-control".to_string(),
        detector: source.detector.to_string(),
        policy_version: source.policy_mode.to_string(),
        initial_state_snapshot,
        events,
        evidence_refs: vec![source.receipt_ref.to_string()],
        metadata: IncidentEvidenceMetadata {
            title: source.title.clone(),
            affected_components: vec![source.app_path.to_string()],
            tags: source.tags.clone(),
        },
    };
    validate_incident_evidence_package(&package, Some(source.incident_id))
        .map_err(|err| anyhow::anyhow!("captured incident evidence is invalid: {err}"))?;
    Ok(package)
}

pub(crate) fn project_relative_display(project_root: &Path, path: &Path) -> String {
    path.strip_prefix(project_root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn maybe_capture_run_incident(
    project_root: &Path,
    receipt: &RunExecutionReceipt,
) -> Result<Option<String>> {
    let Some(capture) = receipt.core.incident_capture.as_ref() else {
        return Ok(None);
    };
    // Capture only the durable authenticated statement already written by run.
    // Rebuilding or signing a new statement here would lose origin provenance.
    let authenticated =
        load_authenticated_run_ledger_record(project_root, &serde_json::to_value(receipt)?)?;
    let record = &authenticated.record;
    let package = build_run_incident_evidence(&RunIncidentSource {
        incident_id: &capture.incident_id,
        policy_mode: &record.policy_mode,
        app_path: &record.app_path,
        receipt_id: &record.receipt_id,
        receipt_hash: &record.receipt_hash,
        receipt_ref: &record.receipt_path,
        trace_id: &record.trace_id,
        ssrf_violations: &record.ssrf_violations,
        sentinel_enforced: record.sentinel_enforced,
        ledger: &record.host_effect_ledger,
        native_replay: record.native_replay.as_ref(),
        run_origin_record_json: &authenticated.record_json,
        runtime_evidence_identity_capture: &authenticated.runtime_evidence_identity_capture,
        ended_at: &receipt.core.end_time_utc,
        execution_failure: receipt.core.execution_failure.as_deref(),
        severity: tools::replay_bundle::IncidentSeverity::High,
        severity_declared_explicitly: false,
        detector: "franken-node run (automatic capture)",
        title: format!(
            "Run of {} tripped a runtime security control",
            record.app_path
        ),
        tags: vec!["auto-captured".to_string(), "run".to_string()],
    })?;
    write_captured_incident_evidence(&project_root.join(&capture.evidence_path), &package)?;
    Ok(Some(capture.incident_id.clone()))
}

/// Schema of the per-run host-effect ledger record `run` persists so an
/// operator can capture any recorded run later (`incident capture --from-run`).
pub(crate) const RUN_LEDGER_RECORD_SCHEMA: &str = "franken-node/run-host-effect-ledger-record/v1";
pub(crate) const RUN_LEDGER_RELATIVE_DIR: &str = ".franken-node/state/run-ledgers";
pub(crate) const INCIDENT_RUN_ORIGIN_SCHEMA: &str = "franken-node/incident-run-origin/v1";

// Readers own both captures. The run command serializes references to the
// dispatch report so signing and persistence never clone those trees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RunHostEffectLedgerRecord<
    Ledger = ops::engine_dispatcher::HostEffectLedger,
    Replay = ops::native_replay::NativeReplayCapture,
> {
    pub(crate) schema_version: String,
    pub(crate) receipt_id: String,
    pub(crate) receipt_hash: String,
    /// Project-relative path of the run receipt.
    pub(crate) receipt_path: String,
    pub(crate) app_path: String,
    pub(crate) policy_mode: String,
    pub(crate) trace_id: String,
    pub(crate) ssrf_violations: Vec<String>,
    pub(crate) sentinel_enforced: bool,
    /// The product-root-signed identity capture that authenticates the
    /// session key which signed `host_effect_ledger`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) runtime_evidence_identity_capture_path: Option<String>,
    pub(crate) host_effect_ledger: Ledger,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_replay: Option<Replay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) receipt_snapshot: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) record_signature: Option<String>,
}

impl<Ledger: Serialize, Replay: Serialize> RunHostEffectLedgerRecord<Ledger, Replay> {
    pub(crate) fn seal(mut self, key: &ed25519_dalek::SigningKey) -> Result<Self> {
        // The snapshot is already the complete JSON tree. Move it through
        // the signing view without serializing every nested field into a
        // second tree. Keep the typed outer order for the persisted record.
        let snapshot = self
            .receipt_snapshot
            .take()
            .context("run record has no receipt snapshot to sign")?;
        let mut unsigned = serde_json::to_value(&self)?;
        unsigned
            .as_object_mut()
            .context("unsigned run record is not an object")?
            .insert("receipt_snapshot".into(), snapshot);
        let signature = tools::replay_bundle::sign_run_ledger_record(&unsigned, key)?;
        self.receipt_snapshot = Some(
            unsigned
                .get_mut("receipt_snapshot")
                .context("signed run record lost its receipt snapshot")?
                .take(),
        );
        self.record_signature = Some(signature);
        Ok(self)
    }
}

pub(crate) struct AuthenticatedRunLedgerRecord {
    pub(crate) record: RunHostEffectLedgerRecord,
    pub(crate) record_path: PathBuf,
    pub(crate) product_root_key_id: String,
    pub(crate) runtime_evidence_identity_capture: serde_json::Value,
    /// Keep the exact authenticated input: narrowing to the typed record would
    /// discard signed extensions, and embedding a JSON string preserves the
    /// finite floating-point telemetry excluded from bundle event JSON.
    pub(crate) record_json: String,
}

/// Persist the run's signed host-effect ledger beside its receipt
/// (`.franken-node/state/run-ledgers/<day>/<receipt id>.json`). Runs that
/// recorded no ledger (non-native runtimes) persist nothing.
#[allow(dead_code)]
pub(crate) fn persist_run_host_effect_ledger(
    project_root: &Path,
    policy_mode: &str,
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    trace_id: &str,
) -> Result<Option<PathBuf>> {
    let signing = load_receipt_signing_material(None)?;
    persist_run_host_effect_ledger_with_signing(
        project_root,
        policy_mode,
        receipt,
        receipt_path,
        dispatch,
        trace_id,
        signing.as_ref(),
    )
}

pub(crate) fn persist_run_host_effect_ledger_with_signing(
    project_root: &Path,
    policy_mode: &str,
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    trace_id: &str,
    signing: Option<&Ed25519SigningMaterial>,
) -> Result<Option<PathBuf>> {
    let Some(ledger) = dispatch.host_effect_ledger.as_ref() else {
        return Ok(None);
    };
    let receipt_snapshot = serde_json::to_value(receipt)?;
    verify_native_replay_receipt_binding(dispatch.native_replay.as_ref(), &receipt_snapshot)?;
    #[cfg(feature = "engine")]
    let capture_path = dispatch.runtime_evidence_identity_capture_path.clone();
    #[cfg(not(feature = "engine"))]
    let capture_path: Option<String> = None;
    let record = RunHostEffectLedgerRecord {
        schema_version: RUN_LEDGER_RECORD_SCHEMA.to_string(),
        receipt_id: receipt.core.receipt_id.clone(),
        receipt_hash: receipt.receipt_hash.clone(),
        receipt_path: project_relative_display(project_root, receipt_path),
        app_path: receipt.core.app_path.clone(),
        policy_mode: policy_mode.to_string(),
        trace_id: trace_id.to_string(),
        ssrf_violations: receipt.core.ssrf_violations.clone(),
        sentinel_enforced: receipt.core.sentinel_enforcement.is_some(),
        runtime_evidence_identity_capture_path: capture_path,
        host_effect_ledger: ledger,
        native_replay: dispatch.native_replay.as_ref(),
        receipt_snapshot: Some(receipt_snapshot),
        record_signature: None,
    };
    let signing =
        signing.ok_or_else(|| missing_replay_bundle_signing_key_error("run-record signing"))?;
    let record = record.seal(&signing.signing_key)?;
    let ended_at = DateTime::parse_from_rfc3339(&receipt.core.end_time_utc)
        .context("run receipt end_time_utc was not valid RFC3339")?;
    let path = project_root
        .join(RUN_LEDGER_RELATIVE_DIR)
        .join(ended_at.format("%Y-%m-%d").to_string())
        .join(format!("{}.json", receipt.core.receipt_id));
    write_bytes_atomically(&path, &serde_json::to_vec_pretty(&record)?)?;
    Ok(Some(path))
}

/// Find `<root>/<day>/<id>.json` (and, under `include_archive`,
/// `<root>/archive/<day>/<id>.json`).
pub(crate) fn find_dated_record(
    root: &Path,
    record_id: &str,
    include_archive: bool,
) -> Result<Option<PathBuf>> {
    let file_name = format!("{record_id}.json");
    let mut roots = vec![root.to_path_buf()];
    if include_archive {
        roots.push(root.join("archive"));
    }
    for base in roots {
        if !base.is_dir() {
            continue;
        }
        let mut days: Vec<PathBuf> = std::fs::read_dir(&base)
            .with_context(|| format!("failed listing {}", base.display()))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.is_dir() && path.file_name().is_some_and(|name| name != "archive"))
            .collect();
        days.sort();
        for day in days.into_iter().rev() {
            let candidate = day.join(&file_name);
            if candidate.is_file() {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(None)
}

/// Every persisted run receipt, active and archived.
pub(crate) fn list_all_run_receipts(project_root: &Path) -> Result<Vec<PathBuf>> {
    let receipts_root = project_root.join(".franken-node/state/execution-receipts");
    let mut receipts = list_active_run_receipts(&receipts_root)?;
    receipts.extend(list_active_run_receipts(&receipts_root.join("archive"))?);
    receipts.sort();
    Ok(receipts)
}

pub(crate) fn validate_run_receipt_id(receipt_id: &str) -> Result<()> {
    if receipt_id.is_empty()
        || receipt_id.len() > 128
        || !receipt_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        anyhow::bail!(
            "`{receipt_id}` is neither an existing receipt file nor a run receipt id \
             ([A-Za-z0-9_-], at most 128 characters)"
        );
    }
    Ok(())
}

pub(crate) fn verify_native_replay_receipt_binding(
    capture: Option<&ops::native_replay::NativeReplayCapture>,
    receipt: &serde_json::Value,
) -> Result<()> {
    let binding = receipt.get("native_replay_payload_sha256");
    match capture {
        Some(capture) => {
            capture
                .validate()
                .map_err(|error| anyhow::anyhow!("native replay capture is invalid: {error}"))?;
            if binding.and_then(serde_json::Value::as_str) != Some(capture.payload_sha256.as_str())
            {
                anyhow::bail!("native replay payload does not match its authenticated run receipt");
            }
            let terminal_state = capture.terminal_state().map_err(|error| {
                anyhow::anyhow!("native replay terminal state is invalid: {error}")
            })?;
            let receipt_failed = match receipt.get("execution_failure") {
                None => false,
                Some(serde_json::Value::String(failure)) if !failure.is_empty() => true,
                Some(_) => anyhow::bail!("captured run receipt has an invalid execution failure"),
            };
            let capture_failed = matches!(
                terminal_state,
                ops::native_replay::NativeReplayTerminalState::UncaughtException
                    | ops::native_replay::NativeReplayTerminalState::EngineFailure
            );
            if capture_failed != receipt_failed {
                anyhow::bail!(
                    "native replay terminal state does not match its authenticated run receipt"
                );
            }
        }
        None if binding.is_some() => {
            anyhow::bail!(
                "the run receipt binds native replay evidence missing from its run record"
            );
        }
        None => {}
    }
    Ok(())
}

/// Authenticate the complete persisted record and its full receipt snapshot
/// before deserialization can discard unknown signed fields. The runtime
/// effect ledger is then checked against its independent product-root capture.
pub(crate) fn load_authenticated_run_ledger_record(
    project_root: &Path,
    receipt: &serde_json::Value,
) -> Result<AuthenticatedRunLedgerRecord> {
    let receipt_id = receipt["receipt_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("run receipt has no receipt_id"))?;
    validate_run_receipt_id(receipt_id)?;
    if receipt
        .get("interruption_evidence")
        .is_some_and(|evidence| !evidence.is_null())
    {
        anyhow::bail!(
            "run {receipt_id} has interrupted execution evidence; \
             a recovered final ledger does not make control-stopped execution eligible for replay certification"
        );
    }
    let record_path = find_dated_record(
        &project_root.join(RUN_LEDGER_RELATIVE_DIR),
        receipt_id,
        false,
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "run {receipt_id} has no persisted host-effect ledger; only native engine runs record one"
        )
    })?;
    let signing = load_receipt_signing_material(None)?
        .ok_or_else(|| missing_replay_bundle_signing_key_error("run-record verification"))?;
    let bytes = bounded_read(&record_path, MAX_CAPTURED_INCIDENT_BYTES)
        .with_context(|| format!("failed reading {}", record_path.display()))?;
    let authenticated = tools::replay_bundle::parse_verified_run_ledger_record(
        &bytes,
        receipt,
        &signing.signing_key.verifying_key(),
    )
    .with_context(|| format!("run record {} failed authentication", record_path.display()))?;
    let record: RunHostEffectLedgerRecord = serde_json::from_value(authenticated)
        .with_context(|| format!("{} is not a run ledger record", record_path.display()))?;
    verify_native_replay_receipt_binding(record.native_replay.as_ref(), receipt)?;
    let (product_root_key_id, runtime_evidence_identity_capture) =
        verify_run_ledger_record(project_root, &record)?;
    Ok(AuthenticatedRunLedgerRecord {
        record,
        record_path,
        product_root_key_id,
        runtime_evidence_identity_capture,
        record_json: String::from_utf8(bytes).context("authenticated run record is not UTF-8")?,
    })
}

pub(crate) fn maybe_auto_quarantine_run_dependencies(
    project_root: &Path,
    config: &config::Config,
    preflight: &RunPreFlightReport,
    violation_count: usize,
    now_secs: u64,
) -> Result<Vec<String>> {
    if violation_count < RUN_EXECUTION_RECEIPT_AUTO_QUARANTINE_THRESHOLD
        || !config.trust.quarantine_on_high_risk
    {
        return Ok(Vec::new());
    }
    quarantine_trusted_run_dependencies(
        project_root,
        config,
        preflight,
        now_secs,
        &format!(
            "Automatically quarantined after runtime policy violations ({violation_count} violation(s))"
        ),
        "trace-cli-run-auto-quarantine",
        None,
    )
}

/// Quarantine + risk-bump every admitted tracked dependency of the current run in the
/// authoritative trust registry. Shared by the SSRF-violation trigger above
/// and the Sentinel escalation trigger (bd-fp1je), which differ only in the
/// recorded rationale and evidence binding.
pub(crate) fn quarantine_trusted_run_dependencies(
    project_root: &Path,
    config: &config::Config,
    preflight: &RunPreFlightReport,
    now_secs: u64,
    risk_summary: &str,
    trace: &str,
    evidence_refs: Option<Vec<VerifiedEvidenceRef>>,
) -> Result<Vec<String>> {
    let registry_path =
        supply_chain::trust_card_registry_store::registry_snapshot_path(project_root);
    // Existing but unavailable authority must reach the guarded loader.
    // Only a project with no retained trust state may skip this mutation.
    if !supply_chain::trust_card_registry_store::authority_state_present(&registry_path) {
        tracing::warn!(
            registry_path = %registry_path.display(),
            "skipping automatic run quarantine because trust registry is unavailable"
        );
        return Ok(Vec::new());
    }

    let mut extension_ids = match &preflight.verdict {
        PreFlightVerdict::Passed { results, .. } | PreFlightVerdict::Blocked { results, .. } => {
            results
                .iter()
                .filter(|result| {
                    matches!(
                        result.status,
                        RunDependencyTrustStatus::Trusted | RunDependencyTrustStatus::Unverified
                    )
                })
                .map(|result| result.extension_id.clone())
                .collect::<Vec<_>>()
        }
        PreFlightVerdict::Skipped { .. } => Vec::new(),
    };
    extension_ids.sort();
    extension_ids.dedup();
    if extension_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut registry = TrustCardRegistry::load_authoritative_state_from_config(
        &registry_path,
        &config.trust,
        now_secs,
        SnapshotSourceContext::TrustedFile,
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let now_rfc3339 = rfc3339_timestamp_from_secs(now_secs);
    let mut quarantined = Vec::new();

    for extension_id in extension_ids {
        registry
            .update(
                &extension_id,
                TrustCardMutation {
                    certification_level: None,
                    revocation_status: None,
                    active_quarantine: Some(true),
                    reputation_score_basis_points: None,
                    reputation_trend: Some(ReputationTrend::Declining),
                    user_facing_risk_assessment: Some(RiskAssessment {
                        level: RiskLevel::High,
                        summary: risk_summary.to_string(),
                    }),
                    last_verified_timestamp: Some(now_rfc3339.clone()),
                    evidence_refs: evidence_refs.clone(),
                },
                now_secs,
                trace,
            )
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        quarantined.push(extension_id);
    }

    registry
        .persist_authoritative_state(&registry_path)
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    Ok(quarantined)
}

// ---------------------------------------------------------------------------
// bd-fp1je: Sentinel escalation -> product-side enforcement
// ---------------------------------------------------------------------------

/// Content address of the run target's bytes; the identity a sentinel
/// quarantine record is keyed by (paths can move, bytes are what escalated).
pub(crate) fn sentinel_subject_content_hash(project_paths: &RunProjectPaths) -> Result<String> {
    if let Some(hash) = project_paths.publisher_entrypoint_sha256() {
        return Ok(hash.to_owned());
    }
    let entrypoint = project_paths.entrypoint();
    // Callers pass the selected entrypoint, including for directory targets.
    // Re-resolving package `main` after execution could quarantine different
    // code if the application modified its manifest during the run.
    let digest =
        frankenengine_node::bounded_file_sha256(entrypoint, MAX_SENTINEL_QUARANTINE_SUBJECT_BYTES)
            .with_context(|| {
                format!(
                    "failed reading run entrypoint {} for sentinel subject hashing",
                    entrypoint.display()
                )
            })?;
    Ok(format!("sha256:{}", hex::encode(digest)))
}

pub(crate) fn sentinel_quarantine_record_path(
    project_root: &Path,
    app_content_hash: &str,
) -> Result<PathBuf> {
    let hex_digest = app_content_hash.strip_prefix("sha256:").ok_or_else(|| {
        anyhow::anyhow!("sentinel subject hash `{app_content_hash}` is not sha256:<hex>")
    })?;
    Ok(project_root
        .join(SENTINEL_QUARANTINE_STATE_RELATIVE_DIR)
        .join(format!("{hex_digest}.json")))
}

pub(crate) fn load_sentinel_quarantine_record(
    path: &Path,
) -> Result<Option<SentinelQuarantineRecord>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        crate::bounded_read(path, MAX_SENTINEL_QUARANTINE_RECORD_BYTES).with_context(|| {
            format!(
                "failed reading sentinel quarantine record {}",
                path.display()
            )
        })?;
    let record: SentinelQuarantineRecord = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "sentinel quarantine record {} is corrupt; refusing to guess (fail closed)",
            path.display()
        )
    })?;
    Ok(Some(record))
}

pub(crate) fn persist_sentinel_quarantine_record(
    path: &Path,
    record: &SentinelQuarantineRecord,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed creating sentinel quarantine dir {}",
                parent.display()
            )
        })?;
    }
    let rendered = serde_json::to_string_pretty(record)?;
    std::fs::write(path, rendered.as_bytes()).with_context(|| {
        format!(
            "failed writing sentinel quarantine record {}",
            path.display()
        )
    })?;
    Ok(())
}

pub(crate) fn sentinel_release_command(
    app_path: &str,
    publisher_source: Option<(&Path, &Path)>,
) -> String {
    let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    let source_args = publisher_source.map_or_else(String::new, |(manifest, key)| {
        format!(
            " --registry-artifact {} --publisher-public-key {}",
            quote(&manifest.display().to_string()),
            quote(&key.display().to_string()),
        )
    });
    let app_path = quote(app_path);
    format!(
        "franken-node trust release --app {app_path}{source_args} --operator-id <operator> --reason \"<remediation summary>\""
    )
}

/// bd-fp1je: consume a run's Sentinel escalation and drive product-side
/// enforcement. Writes are gated by the profile-differentiated
/// `trust.quarantine_on_high_risk` knob (strict/balanced act, legacy-risky
/// recommends); the run's own exit code stays with the engine's expected-loss
/// selector. Enforcement is idempotent per subject: an existing ACTIVE
/// quarantine record is preserved (first decision wins), a released one is
/// superseded by a fresh escalation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_enforce_sentinel_escalation(
    project_paths: &RunProjectPaths,
    config: &config::Config,
    profile: Profile,
    policy_mode: &str,
    app_path: &Path,
    publisher_source: Option<(&Path, &Path)>,
    preflight: &RunPreFlightReport,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    now_secs: u64,
) -> Result<Option<SentinelEnforcementSummary>> {
    let Some(sentinel) = dispatch.sentinel.as_ref() else {
        return Ok(None);
    };
    if !sentinel.escalated {
        return Ok(None);
    }
    let (Some(decision), Some(escalation_receipt)) = (
        sentinel.decision.as_ref(),
        sentinel.escalation_receipt.as_ref(),
    ) else {
        // `escalated` guarantees both today; stay fail-safe if that drifts.
        return Ok(None);
    };

    let project_root = project_paths.project_root();
    let app_content_hash = sentinel_subject_content_hash(project_paths)?;
    let release_command =
        sentinel_release_command(&app_path.display().to_string(), publisher_source);
    if !config.trust.quarantine_on_high_risk {
        return Ok(Some(SentinelEnforcementSummary {
            mode: "recommend-only".to_string(),
            decision_id: decision.decision_id.clone(),
            selected_action: decision.selected_action.as_str().to_string(),
            e_value_ppm: sentinel.e_value_ppm,
            false_alarm_bound_ppm: sentinel.false_alarm_bound_ppm,
            app_content_hash,
            quarantine_record_path: None,
            quarantine_record_preexisting: false,
            quarantined_extensions: Vec::new(),
            release_command,
        }));
    }

    let record_path = sentinel_quarantine_record_path(project_root, &app_content_hash)?;
    let preexisting_active =
        load_sentinel_quarantine_record(&record_path)?.is_some_and(|existing| !existing.released);
    if !preexisting_active {
        let record = SentinelQuarantineRecord {
            schema_version: SENTINEL_QUARANTINE_RECORD_SCHEMA_VERSION.to_string(),
            subject_id: sentinel.subject_id.clone(),
            app_content_hash: app_content_hash.clone(),
            trace_id: sentinel.trace_id.clone(),
            decision_id: decision.decision_id.clone(),
            selected_action: decision.selected_action.as_str().to_string(),
            e_value_ppm: sentinel.e_value_ppm,
            false_alarm_bound_ppm: sentinel.false_alarm_bound_ppm,
            posterior_malice_bp: sentinel.posterior_malice_bp,
            policy_mode: policy_mode.to_string(),
            profile: profile.to_string(),
            quarantined_at: rfc3339_timestamp_from_secs(now_secs),
            escalation_receipt: escalation_receipt.clone(),
            escalation_verifying_key_hex: sentinel.escalation_verifying_key_hex.clone(),
            release_command: release_command.clone(),
            released: false,
            released_at: None,
            release_operator: None,
            release_reason: None,
        };
        persist_sentinel_quarantine_record(&record_path, &record)?;
    }

    let quarantined_extensions = quarantine_trusted_run_dependencies(
        project_root,
        config,
        preflight,
        now_secs,
        &format!(
            "Automatically quarantined after Runtime Sentinel escalation (decision {}, action {}, e_value_ppm {})",
            decision.decision_id,
            decision.selected_action.as_str(),
            sentinel.e_value_ppm
        ),
        "trace-cli-run-sentinel-enforcement",
        Some(vec![VerifiedEvidenceRef {
            evidence_id: format!("sentinel-escalation:{}", decision.decision_id),
            evidence_type: EvidenceType::ReputationSignal,
            verified_at_epoch: now_secs,
            verification_receipt_hash: decision.evidence_hash.clone(),
        }]),
    )?;

    Ok(Some(SentinelEnforcementSummary {
        mode: "enforced".to_string(),
        decision_id: decision.decision_id.clone(),
        selected_action: decision.selected_action.as_str().to_string(),
        e_value_ppm: sentinel.e_value_ppm,
        false_alarm_bound_ppm: sentinel.false_alarm_bound_ppm,
        app_content_hash,
        quarantine_record_path: Some(record_path.display().to_string()),
        quarantine_record_preexisting: preexisting_active,
        quarantined_extensions,
        release_command,
    }))
}

/// bd-fp1je: fail-closed sentinel subject gate. An ACTIVE sentinel quarantine
/// record for this run target blocks the preflight in EVERY policy mode (the
/// same posture as revoked dependencies); the violation detail names the
/// exact release command.
pub(crate) fn apply_sentinel_subject_quarantine_gate(
    verdict: PreFlightVerdict,
    project_paths: &RunProjectPaths,
    app_path: &Path,
) -> Result<PreFlightVerdict> {
    let project_root = project_paths.project_root();
    let app_content_hash = match sentinel_subject_content_hash(project_paths) {
        Ok(hash) => hash,
        Err(err) => {
            // The dispatcher fails on an unreadable target anyway; an
            // unhashable subject cannot match a stored record.
            tracing::warn!(
                app_path = %app_path.display(),
                error = %err,
                "skipping sentinel quarantine gate: run target is unhashable"
            );
            return Ok(verdict);
        }
    };
    let record_path = sentinel_quarantine_record_path(project_root, &app_content_hash)?;
    let Some(record) = load_sentinel_quarantine_record(&record_path)? else {
        return Ok(verdict);
    };
    if record.released {
        return Ok(verdict);
    }

    let detail = format!(
        "run target {} is quarantined by the Runtime Sentinel (decision {}, action {}, e_value_ppm {}, quarantined_at {}); release with `{}` after remediation",
        app_path.display(),
        record.decision_id,
        record.selected_action,
        record.e_value_ppm,
        record.quarantined_at,
        record.release_command
    );
    let violation = TrustViolation {
        dependency_name: None,
        extension_id: None,
        kind: TrustViolationKind::SentinelQuarantined,
        detail: detail.clone(),
    };
    Ok(match verdict {
        PreFlightVerdict::Blocked {
            reason,
            warnings,
            mut violations,
            results,
        } => {
            violations.insert(0, violation);
            PreFlightVerdict::Blocked {
                reason: format!("{detail}; {reason}"),
                warnings,
                violations,
                results,
            }
        }
        PreFlightVerdict::Passed {
            warnings, results, ..
        } => PreFlightVerdict::Blocked {
            reason: detail,
            warnings,
            violations: vec![violation],
            results,
        },
        PreFlightVerdict::Skipped { reason } => PreFlightVerdict::Blocked {
            reason: detail,
            warnings: vec![reason],
            violations: vec![violation],
            results: Vec::new(),
        },
    })
}

pub(crate) fn render_run_execution_receipt_summary(
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
) -> String {
    format!(
        "run receipt: id={} runtime={} exit_code={} violations={} auto_quarantined={} path={}",
        receipt.core.receipt_id,
        receipt.core.runtime_used,
        receipt
            .core
            .exit_code
            .map_or_else(|| "signal".to_string(), |code| code.to_string()),
        receipt.core.violation_count,
        receipt.core.auto_quarantined_extensions.len(),
        receipt_path.display()
    )
}

// bd-muy9u: a native run that aborts after the engine has already performed or
// been denied host effects produces no completion report, so the ledger that
// `run --json` normally carries inside that report has nowhere to go. This
// self-describing envelope is that home: it exists only on the failure path and
// carries the identical, SDK-verifiable `HostEffectLedger` shape, so a denial
// stays visible instead of vanishing because the program aborted afterwards.
// v2 (bd-uqz71): the JSON envelope also carries `error` (why the run failed)
// and `captured_output` (what the guest printed before failing). v1 dropped
// both in --json mode -- a scripted consumer saw only the ledger and had to
// scrape the human `Error:` line off stderr to learn the failure reason.
pub(crate) const RUN_FAILURE_EFFECT_EVIDENCE_SCHEMA: &str =
    "franken-node/run-failure-effect-evidence/v2";

/// A claim about entries in one authenticated run record. Neither the local
/// trace label nor matching payload hashes identify a unique attempt.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum FailedRunEffects {
    VerifiedLedger {
        receipt_id: String,
        receipt_hash: String,
        session_nonce: String,
        product_root_key_id: String,
        record_sha256: String,
        chain_head_hash: String,
        recorded_entries: usize,
        completed_fs_write_operations: usize,
        denied_fs_write_operations: usize,
        failed_fs_write_operations: usize,
    },
    Unknown {
        reason_code: &'static str,
    },
}

fn failed_run_effects(
    ledger: Option<&ops::engine_dispatcher::HostEffectLedger>,
    persisted: Option<(&Path, &RunCommandOutput<'_>)>,
    persistence_error: Option<&str>,
) -> FailedRunEffects {
    use runtime::effect_receipt::{EffectKind, PolicyOutcome};
    let unknown = |reason_code| FailedRunEffects::Unknown { reason_code };
    if persistence_error.is_some() {
        return unknown("PERSISTENCE_FAILED");
    }
    let Some((project_root, output)) = persisted else {
        return unknown("NO_PERSISTED_RUN");
    };
    if ledger != output.dispatch.host_effect_ledger.as_ref() {
        return unknown("CONFLICTING_LEDGER_COPIES");
    }
    let Some(ledger) = ledger else {
        return unknown("NO_FINALIZED_LEDGER");
    };
    // Reopen the durable evidence via the incident verifier. Failure here
    // must not suppress the guest's original error or console output.
    let Ok(bytes) = bounded_read(
        Path::new(&output.receipt_path),
        crate::MAX_GENERAL_FILE_BYTES,
    ) else {
        return unknown("RECEIPT_UNREADABLE");
    };
    let Ok(receipt) = frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(&bytes)
    else {
        return unknown("RECEIPT_INVALID");
    };
    if serde_json::to_value(output.receipt).as_ref().ok() != Some(&receipt) {
        return unknown("RECEIPT_MISMATCH");
    }
    let Ok(authenticated) = load_authenticated_run_ledger_record(project_root, &receipt) else {
        return unknown("RUN_RECORD_UNVERIFIED");
    };
    if &authenticated.record.host_effect_ledger != ledger {
        return unknown("CONFLICTING_LEDGER_COPIES");
    }
    #[cfg(feature = "engine")]
    if output.dispatch.runtime_evidence_identity_capture_path
        != authenticated.record.runtime_evidence_identity_capture_path
        || serde_json::to_value(&output.dispatch.runtime_evidence_identity_capture)
            .ok()
            .as_ref()
            != Some(&authenticated.runtime_evidence_identity_capture)
    {
        return unknown("SESSION_IDENTITY_MISMATCH");
    }
    let Some(session_nonce) = authenticated.runtime_evidence_identity_capture["session_nonce"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return unknown("SESSION_IDENTITY_UNAVAILABLE");
    };
    let mut completed_fs_write_operations = 0;
    let mut denied_fs_write_operations = 0;
    let mut failed_fs_write_operations = 0;
    for entry in &ledger.entries {
        if entry.receipt.effect_kind == EffectKind::FsWrite {
            match &entry.receipt.policy_outcome {
                PolicyOutcome::Allowed { .. } => completed_fs_write_operations += 1,
                PolicyOutcome::Denied { .. } => denied_fs_write_operations += 1,
                PolicyOutcome::Failed { .. } => failed_fs_write_operations += 1,
            }
        }
    }
    FailedRunEffects::VerifiedLedger {
        receipt_id: authenticated.record.receipt_id,
        receipt_hash: authenticated.record.receipt_hash,
        session_nonce: session_nonce.to_owned(),
        product_root_key_id: authenticated.product_root_key_id,
        record_sha256: hex::encode(sha2::Sha256::digest(authenticated.record_json.as_bytes())),
        chain_head_hash: ledger.chain_head_hash.clone(),
        recorded_entries: ledger.entries.len(),
        completed_fs_write_operations,
        denied_fs_write_operations,
        failed_fs_write_operations,
    }
}

/// Surface the host-effect ledger recovered from a failed native run, plus the
/// failure reason and the guest's captured output.
///
/// The run stays failed; this only stops its receipts (and, in --json mode, the
/// reason and console) from being discarded. Console-only mode emits nothing,
/// for the same reason it suppresses the preflight banner: anything beyond the
/// guest's own streams registers as behavioral divergence when a reference
/// runtime is compared in lockstep.
pub(crate) fn emit_failed_run_effect_evidence(
    ledger: Option<&ops::engine_dispatcher::HostEffectLedger>,
    guest_output: &ops::engine_dispatcher::CapturedProcessOutput,
    error: &str,
    json: bool,
    console_only: bool,
    persisted: Option<(&Path, &RunCommandOutput<'_>)>,
    persistence_error: Option<&str>,
) -> Result<()> {
    if console_only {
        return Ok(());
    }
    let effects = failed_run_effects(ledger, persisted, persistence_error);
    if json {
        let mut evidence = serde_json::json!({
            "schema_version": RUN_FAILURE_EFFECT_EVIDENCE_SCHEMA,
            "success": false,
            "error": error,
            "captured_output": {
                "stdout": guest_output.stdout,
                "stderr": guest_output.stderr,
            },
            "host_effect_ledger": ledger,
            "effect_evidence": effects,
            "external_state": "unobserved",
        });
        if let Some((_, output)) = persisted {
            if let Some(stage) = output
                .dispatch
                .invocation_settings
                .as_ref()
                .and_then(|settings| settings.parser_refusal)
            {
                evidence["refusal_stage"] = serde_json::to_value(stage)?;
            }
            evidence["preflight"] = serde_json::to_value(output.preflight)?;
            evidence["dispatch"] = serde_json::to_value(output.dispatch)?;
            evidence["receipt"] = serde_json::to_value(output.receipt)?;
            evidence["receipt_path"] = serde_json::Value::String(output.receipt_path.clone());
        }
        if let Some(error) = persistence_error {
            evidence["persistence_error"] = serde_json::Value::String(error.to_string());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&evidence)
                .context("failed serializing failed-run host-effect evidence")?
        );
        return Ok(());
    }
    if let Some((_, output)) = persisted {
        println!(
            "{}",
            render_run_execution_receipt_summary(output.receipt, Path::new(&output.receipt_path))
        );
        use ops::engine_dispatcher::NativeWriteRefusal;
        match output.receipt.core.write_refusal {
            Some(NativeWriteRefusal::CapabilityGate) => {
                println!("Write refused at the capability gate before host admission.");
            }
            Some(NativeWriteRefusal::RecordedDenial { sequence }) => {
                println!("Write refusal recorded at host effect sequence {sequence}.");
            }
            None => {}
        }
    }
    match effects {
        FailedRunEffects::VerifiedLedger {
            recorded_entries,
            completed_fs_write_operations,
            denied_fs_write_operations,
            failed_fs_write_operations,
            ..
        } => println!(
            "Verified run ledger entries={recorded_entries}, completed fs_write operations={completed_fs_write_operations}, denied={denied_fs_write_operations}, host errors={failed_fs_write_operations}."
        ),
        FailedRunEffects::Unknown { reason_code } => {
            println!("Failed-run effects unknown ({reason_code}).");
        }
    }
    println!("External state unobserved. Check for prior effects before retrying.");
    if let Some(ledger) = ledger {
        if matches!(effects, FailedRunEffects::Unknown { .. }) {
            println!("Unverified dispatch data follows.");
        }
        println!("{}", render_host_effect_ledger_human(ledger));
    }
    if let Some(error) = persistence_error {
        eprintln!("failed-run evidence persistence failed: {error}");
    }
    Ok(())
}

/// Surface the parent-owned WAL prefix for a native session killed at its
/// deadline or interrupted by live controls. This sibling artifact is
/// deliberately not a HostEffectLedger:
/// replay remains uncertified and every unmatched admission is explicitly
/// `interrupted_indeterminate`.
#[cfg(feature = "engine")]
pub(crate) fn emit_interrupted_run_effect_evidence(
    interruption: &ops::engine_dispatcher::NativeRunInterruption,
    json: bool,
    console_only: bool,
    persisted: Option<&RunCommandOutput<'_>>,
    persistence_error: Option<&str>,
) -> Result<()> {
    if console_only {
        return Ok(());
    }
    let evidence = interruption.effect_evidence();
    let verified_final_ledger = interruption.verified_final_host_effect_ledger();
    if json {
        let mut envelope = serde_json::to_value(evidence)
            .context("failed serializing interrupted-run host-effect evidence")?;
        envelope["success"] = serde_json::Value::Bool(false);
        envelope["error"] = serde_json::Value::String(interruption.to_string());
        // Interrupted reports do not recover authenticated guest console, even
        // when the final ledger is available. Empty buffers do not prove silence.
        envelope["guest_output_available"] = serde_json::Value::Bool(false);
        if let Some(ledger) = verified_final_ledger {
            envelope["verified_final_host_effect_ledger"] = serde_json::to_value(ledger)
                .context("failed serializing the cooperative stop's verified final ledger")?;
        }
        if let Some(output) = persisted {
            envelope["preflight"] = serde_json::to_value(output.preflight)?;
            envelope["dispatch"] = serde_json::to_value(output.dispatch)?;
            envelope["receipt"] = serde_json::to_value(output.receipt)?;
            envelope["receipt_path"] = serde_json::Value::String(output.receipt_path.clone());
        } else if let Some(dispatch) = interruption.dispatch_report() {
            // Retain the product-signed identity capture needed to verify a
            // recovered ledger even when receipt storage itself failed.
            envelope["dispatch"] = serde_json::to_value(dispatch)?;
        }
        if let Some(error) = persistence_error {
            envelope["persistence_error"] = serde_json::Value::String(error.to_string());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&envelope)
                .context("failed serializing interrupted-run host-effect evidence")?
        );
        return Ok(());
    }
    if let Some(output) = persisted {
        println!(
            "{}",
            render_run_execution_receipt_summary(output.receipt, Path::new(&output.receipt_path))
        );
    }
    if let Some(ledger) = verified_final_ledger {
        println!(
            "run stopped by live control with a verified final host-effect ledger; the control refusal remains in effect and replay certification is refused"
        );
        println!("{}", render_host_effect_ledger_human(ledger));
    } else if evidence.terminal_state == "timeout_cleanup_unproven"
        || evidence.terminal_state == "control_cleanup_unproven"
        || evidence.terminal_state == "worker_exit_cleanup_unproven"
    {
        println!(
            "run interrupted, but worker termination and quiescence were not proven; replay certification refused (terminal-state={}, provider-returned={}, interrupted={}, journal-complete={})",
            evidence.terminal_state,
            evidence.completed_effect_count,
            evidence.interrupted_effect_count,
            evidence.journal_complete
        );
    } else {
        println!(
            "run terminated with indeterminate host-effect state; replay certification refused (terminal-state={}, provider-returned={}, interrupted={}, journal-complete={})",
            evidence.terminal_state,
            evidence.completed_effect_count,
            evidence.interrupted_effect_count,
            evidence.journal_complete
        );
    }
    if let Some(trigger) = &evidence.control_trigger {
        println!("  live_control={:?}: {}", trigger.kind, trigger.detail);
    }
    for entry in &evidence.entries {
        println!(
            "  effect[{}] kind={} request_hash={} state={}",
            entry.sequence,
            entry.effect_kind,
            entry.request_hash,
            match entry.state {
                ops::engine_dispatcher::NativeEffectWalState::ProviderReturned => {
                    "provider_returned"
                }
                ops::engine_dispatcher::NativeEffectWalState::InterruptedIndeterminate => {
                    "interrupted_indeterminate"
                }
            }
        );
    }
    if let Some(error) = evidence.protocol_error.as_deref() {
        println!("  journal_protocol_error={error}");
    }
    if let Some(error) = persistence_error {
        eprintln!("interrupted-run evidence persistence failed: {error}");
    }
    Ok(())
}

pub(crate) fn emit_run_completion_output(
    preflight: &RunPreFlightReport,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    receipt: &RunExecutionReceipt,
    receipt_path: &Path,
    json: bool,
    console_only: bool,
) -> Result<()> {
    if json {
        let output = RunCommandOutput {
            success: dispatch.exit_code == Some(0) && !dispatch.terminated_by_signal,
            preflight,
            dispatch,
            receipt,
            receipt_path: receipt_path.display().to_string(),
            containment_verdict: native_containment_action(&dispatch.runtime, dispatch.exit_code),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output)
                .context("failed serializing run completion output")?
        );
        return Ok(());
    }

    if !dispatch.captured_output.stdout.is_empty() {
        print!("{}", dispatch.captured_output.stdout);
    }
    if !dispatch.captured_output.stderr.is_empty() {
        eprint!("{}", dispatch.captured_output.stderr);
    }
    // bd-zi9hj: console-only mode ends at the guest's own streams — the
    // receipt summary and ledger lines below are runtime metadata that would
    // register as behavioral divergence when a reference runtime (bun/node)
    // is compared against this run in lockstep. Receipts are still persisted.
    if console_only {
        return Ok(());
    }
    println!(
        "{}",
        render_run_execution_receipt_summary(receipt, receipt_path)
    );
    if let Some(note) = native_containment_note(
        &dispatch.runtime,
        dispatch.exit_code,
        dispatch.engine_decision.as_ref(),
    ) {
        println!("{note}");
    }
    // bd-5r99w.12: surface the trust-native host-effect ledger in human output.
    if let Some(ledger) = dispatch.host_effect_ledger.as_ref()
        && ledger.effect_count > 0
    {
        println!("{}", render_host_effect_ledger_human(ledger));
    }
    // bd-bg2hy: surface the Runtime Sentinel verdict in human output.
    if let Some(sentinel) = dispatch.sentinel.as_ref()
        && let Some(decision) = sentinel.decision.as_ref()
    {
        println!(
            "runtime sentinel: action={} posterior_malice_bp={} e_value_ppm={} escalated={}",
            decision.selected_action.as_str(),
            sentinel.posterior_malice_bp,
            sentinel.e_value_ppm,
            sentinel.escalated,
        );
    }
    Ok(())
}

/// bd-5r99w.12: render the capability-metered host-effect ledger for human
/// `run` output — one line per effect with its kind, allow/deny verdict, and the
/// authorizing capability or refusal reason, plus the tamper-evident chain head.
pub(crate) fn render_host_effect_ledger_human(
    ledger: &ops::engine_dispatcher::HostEffectLedger,
) -> String {
    use runtime::effect_receipt::PolicyOutcome;
    let failed = if ledger.failed_count > 0 {
        format!(", {} failed", ledger.failed_count)
    } else {
        String::new()
    };
    let mut out = format!(
        "host-effect ledger: {} effect(s) ({} allowed, {} denied{failed}) chain_head={}",
        ledger.effect_count, ledger.allowed_count, ledger.denied_count, ledger.chain_head_hash,
    );
    for entry in &ledger.entries {
        let receipt = &entry.receipt;
        let (verdict, detail) = match &receipt.policy_outcome {
            PolicyOutcome::Allowed { capability_ref } => ("allowed", capability_ref.as_str()),
            PolicyOutcome::Denied { reason } => ("denied", reason.as_str()),
            PolicyOutcome::Failed { reason, .. } => ("failed", reason.as_str()),
        };
        out.push_str(&format!(
            "\n  [{}] {} {} ({})",
            entry.index,
            receipt.effect_kind.label(),
            verdict,
            detail,
        ));
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RunStructuredLogLine {
    pub(crate) timestamp: String,
    pub(crate) level: &'static str,
    pub(crate) event_code: String,
    pub(crate) message: String,
    pub(crate) trace_id: String,
    pub(crate) span_id: String,
    pub(crate) surface: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) details: Option<serde_json::Value>,
}

pub(crate) fn run_structured_log_line(
    timestamp: &str,
    event_code: &str,
    message: &str,
    trace_id: &str,
    span_name: &str,
) -> RunStructuredLogLine {
    run_structured_log_line_with_details(timestamp, event_code, message, trace_id, span_name, None)
}

pub(crate) fn run_structured_log_line_with_details(
    timestamp: &str,
    event_code: &str,
    message: &str,
    trace_id: &str,
    span_name: &str,
    details: Option<serde_json::Value>,
) -> RunStructuredLogLine {
    RunStructuredLogLine {
        timestamp: timestamp.to_string(),
        level: "info",
        event_code: event_code.to_string(),
        message: message.to_string(),
        trace_id: trace_id.to_string(),
        span_id: format!("run-{}", span_name),
        surface: "CLI-RUN",
        details,
    }
}

pub(crate) fn render_run_structured_logs_jsonl(
    preflight: &RunPreFlightReport,
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
    receipt: &RunExecutionReceipt,
    trace_id: &str,
    archetype: &DetectedProjectArchetype,
    elapsed_ms: u64,
    execution_error: Option<&str>,
) -> Result<String> {
    let mut lines = String::new();
    let now = chrono::Utc::now().to_rfc3339();

    // Event: preflight completed
    let preflight_verdict = if preflight.verdict.is_blocked() {
        "blocked"
    } else {
        "passed"
    };
    let preflight_event_code = if preflight.verdict.is_blocked() {
        "RUN-002"
    } else {
        "RUN-001"
    };
    let preflight_line = run_structured_log_line(
        &now,
        preflight_event_code,
        &format!(
            "run preflight {}: policy={}",
            preflight_verdict, preflight.policy_mode
        ),
        trace_id,
        "preflight",
    );
    lines.push_str(&serde_json::to_string(&preflight_line)?);
    lines.push('\n');

    // If blocked, emit FMP-004 pathway_failed and stop further events
    if preflight.verdict.is_blocked() {
        let fmp_failed = FmpPathwayTelemetryLine {
            timestamp: now.clone(),
            level: "error",
            event_code: "FMP-004",
            message: format!(
                "onboarding pathway step run blocked by policy preflight: policy={} archetype={}",
                preflight.policy_mode, archetype.slug
            ),
            trace_id: trace_id.to_string(),
            span_id: "fmp-run".to_string(),
            surface: "CLI-RUN",
            code: "FMP-004",
            step: "run",
            archetype: archetype.slug.to_string(),
            elapsed_ms,
            timestamp_utc: now,
            metadata: serde_json::json!({
                "error": "run preflight blocked by active trust policy",
                "policy": preflight.policy_mode,
                "archetype_id": archetype.archetype_id,
                "recovery": "Inspect policy diagnostics with `franken-node doctor --json` or `franken-node trust list`, then re-run.",
            }),
        };
        lines.push_str(&serde_json::to_string(&fmp_failed)?);
        lines.push('\n');
        return Ok(lines);
    }

    // Event: dispatch completed
    let dispatch_line = run_structured_log_line(
        &now,
        "RUN-003",
        &format!(
            "run dispatch completed: runtime={} exit_code={:?}",
            dispatch.runtime, dispatch.exit_code
        ),
        trace_id,
        "dispatch",
    );
    lines.push_str(&serde_json::to_string(&dispatch_line)?);
    lines.push('\n');

    // bd-ihtox: surface each host-effect receipt as the registered TNR event
    // FN-EFFECT-002 ("effect receipt chained",
    // docs/observability/tnr_event_metrics_registry.md) so SIEM filters can
    // pin host crossings without parsing the `--json` report. The signed
    // ledger remains the authority; these lines mirror its entries in chain
    // order and carry the CLI trace id like every other run event.
    if let Some(ledger) = dispatch.host_effect_ledger.as_ref() {
        for entry in &ledger.entries {
            let (outcome, outcome_detail) = match &entry.receipt.policy_outcome {
                runtime::effect_receipt::PolicyOutcome::Allowed { capability_ref } => {
                    ("allowed", capability_ref.as_str())
                }
                runtime::effect_receipt::PolicyOutcome::Denied { reason } => {
                    ("denied", reason.as_str())
                }
                runtime::effect_receipt::PolicyOutcome::Failed { reason, .. } => {
                    ("failed", reason.as_str())
                }
            };
            let effect_line = run_structured_log_line_with_details(
                &now,
                "FN-EFFECT-002",
                &format!(
                    "host effect receipt chained: kind={} outcome={outcome} index={}",
                    entry.receipt.effect_kind.label(),
                    entry.index
                ),
                trace_id,
                "host-effect",
                Some(serde_json::json!({
                    "effect_kind": entry.receipt.effect_kind.label(),
                    "outcome": outcome,
                    "outcome_detail": outcome_detail,
                    "index": entry.index,
                    "chain_hash": entry.chain_hash,
                    "chain_head_hash": ledger.chain_head_hash,
                })),
            );
            lines.push_str(&serde_json::to_string(&effect_line)?);
            lines.push('\n');

            // bd-plhag: surface the information-flow verdict as its registered
            // TNR event when the receipt carries a real (non-empty) label set.
            // FN-FLOW-001 = a labeled datum crossed the boundary; FN-FLOW-003 =
            // a forbidden-labeled effect was blocked (denied); FN-FLOW-004 = an
            // otherwise-forbidden flow rode a declassification receipt.
            use runtime::effect_receipt::{
                EFFECT_RECEIPT_EMPTY_LABEL_SET_COMMITMENT, FlowPolicyVerdict,
            };
            let carries_label =
                entry.receipt.label_set_commitment != EFFECT_RECEIPT_EMPTY_LABEL_SET_COMMITMENT;
            let flow_event = match entry.receipt.flow_policy_verdict {
                FlowPolicyVerdict::Blocked => Some(("FN-FLOW-003", "flow sink blocked")),
                FlowPolicyVerdict::Declassified => {
                    Some(("FN-FLOW-004", "flow declassification accepted"))
                }
                FlowPolicyVerdict::LabelClean if carries_label => {
                    Some(("FN-FLOW-001", "flow label attached"))
                }
                FlowPolicyVerdict::LabelClean => None,
            };
            if let Some((event_code, message)) = flow_event {
                let flow_line = run_structured_log_line_with_details(
                    &now,
                    event_code,
                    &format!(
                        "{message}: kind={} verdict={} index={}",
                        entry.receipt.effect_kind.label(),
                        entry.receipt.flow_policy_verdict.label(),
                        entry.index
                    ),
                    trace_id,
                    "host-effect-flow",
                    Some(serde_json::json!({
                        "effect_kind": entry.receipt.effect_kind.label(),
                        "flow_policy_verdict": entry.receipt.flow_policy_verdict.label(),
                        "label_set_commitment": entry.receipt.label_set_commitment,
                        "declassification_ref": entry.receipt.declassification_ref,
                        "index": entry.index,
                    })),
                );
                lines.push_str(&serde_json::to_string(&flow_line)?);
                lines.push('\n');
            }
        }
    }

    // bd-bg2hy: mirror the Runtime Sentinel's per-run feed as its registered
    // TNR events so SIEM filters can pin sentinel activity without parsing the
    // `--json` report. The report under `dispatch.sentinel` stays the
    // authority; these lines follow its derivation order: observation ingest
    // (FN-SENTINEL-001) → one e-process update per evidence item
    // (FN-SENTINEL-002) → expected-loss selection (FN-SENTINEL-007) → signed
    // escalation receipt when the run escalated (FN-SENTINEL-008).
    if let Some(sentinel) = dispatch.sentinel.as_ref() {
        use crate::policy::bayesian_diagnostics::{
            FN_SENTINEL_E_PROCESS_UPDATED, FN_SENTINEL_OBSERVATION_INGESTED,
        };
        use frankenengine_node::policy::runtime_sentinel::{
            FN_SENTINEL_ESCALATION_RECEIPT_SIGNED, FN_SENTINEL_EXPECTED_LOSS_SELECTED,
        };

        let observation_line = run_structured_log_line_with_details(
            &now,
            FN_SENTINEL_OBSERVATION_INGESTED,
            &format!(
                "sentinel observation ingested: signals={} subject={}",
                sentinel.observation.signals.len(),
                sentinel.subject_id
            ),
            trace_id,
            "sentinel",
            Some(serde_json::json!({
                "subject_id": sentinel.subject_id,
                "signal_count": sentinel.observation.signals.len(),
                "observation_hash": sentinel.observation_hash,
                "observation_log_digest": sentinel.observation_log_digest,
            })),
        );
        lines.push_str(&serde_json::to_string(&observation_line)?);
        lines.push('\n');

        for update in &sentinel.e_process_updates {
            let update_line = run_structured_log_line_with_details(
                &now,
                FN_SENTINEL_E_PROCESS_UPDATED,
                &format!(
                    "sentinel e-process updated: sequence={} signal={} e_value_ppm={}",
                    update.sequence, update.signal_id, update.posterior_e_value_ppm
                ),
                trace_id,
                "sentinel",
                Some(serde_json::json!({
                    "sequence": update.sequence,
                    "signal_id": update.signal_id,
                    "likelihood_ratio_ppm": update.likelihood_ratio_ppm,
                    "prior_e_value_ppm": update.prior_e_value_ppm,
                    "posterior_e_value_ppm": update.posterior_e_value_ppm,
                    "false_alarm_bound_ppm": update.false_alarm_bound_ppm,
                })),
            );
            lines.push_str(&serde_json::to_string(&update_line)?);
            lines.push('\n');
        }

        if let Some(decision) = sentinel.decision.as_ref() {
            let decision_line = run_structured_log_line_with_details(
                &now,
                FN_SENTINEL_EXPECTED_LOSS_SELECTED,
                &format!(
                    "sentinel expected-loss action selected: action={} posterior_malice_bp={} e_value_ppm={}",
                    decision.selected_action.as_str(),
                    decision.posterior_malice_bp,
                    decision.e_value_ppm
                ),
                trace_id,
                "sentinel",
                Some(serde_json::json!({
                    "decision_id": decision.decision_id,
                    "selected_action": decision.selected_action.as_str(),
                    "raw_selected_action": decision.raw_selected_action.as_str(),
                    "guardrail_applied": decision.guardrail_applied,
                    "posterior_malice_bp": decision.posterior_malice_bp,
                    "e_value_ppm": decision.e_value_ppm,
                    "false_alarm_bound_ppm": decision.false_alarm_bound_ppm,
                    "alpha_ppm": sentinel.alpha_ppm,
                    "escalated": sentinel.escalated,
                })),
            );
            lines.push_str(&serde_json::to_string(&decision_line)?);
            lines.push('\n');
        }

        if let Some(receipt_entry) = sentinel.escalation_receipt.as_ref() {
            let escalation_line = run_structured_log_line_with_details(
                &now,
                FN_SENTINEL_ESCALATION_RECEIPT_SIGNED,
                &format!(
                    "sentinel escalation receipt signed: decision={} e_value_ppm={}",
                    receipt_entry.decision_id, sentinel.e_value_ppm
                ),
                trace_id,
                "sentinel",
                Some(serde_json::json!({
                    "decision_id": receipt_entry.decision_id,
                    "e_value_ppm": sentinel.e_value_ppm,
                    "false_alarm_bound_ppm": sentinel.false_alarm_bound_ppm,
                    "verifying_key_hex": sentinel.escalation_verifying_key_hex,
                })),
            );
            lines.push_str(&serde_json::to_string(&escalation_line)?);
            lines.push('\n');
        }
    }

    // bd-fp1je: emitted only when the escalation actually drove product-side
    // action; recommend-only stays visible in the `--json` receipt alone.
    if let Some(enforcement) = receipt.core.sentinel_enforcement.as_ref()
        && enforcement.mode == "enforced"
    {
        use frankenengine_node::policy::runtime_sentinel::FN_SENTINEL_ESCALATION_ENFORCED;
        let enforcement_line = run_structured_log_line_with_details(
            &now,
            FN_SENTINEL_ESCALATION_ENFORCED,
            &format!(
                "sentinel escalation enforced: action={} subject_quarantined={} deps_quarantined={}",
                enforcement.selected_action,
                enforcement.quarantine_record_path.is_some(),
                enforcement.quarantined_extensions.len()
            ),
            trace_id,
            "sentinel",
            Some(serde_json::json!({
                "decision_id": enforcement.decision_id,
                "selected_action": enforcement.selected_action,
                "app_content_hash": enforcement.app_content_hash,
                "quarantine_record_path": enforcement.quarantine_record_path,
                "quarantine_record_preexisting": enforcement.quarantine_record_preexisting,
                "quarantined_extensions": enforcement.quarantined_extensions,
                "release_command": enforcement.release_command,
            })),
        );
        lines.push_str(&serde_json::to_string(&enforcement_line)?);
        lines.push('\n');
    }

    if let Some(compat) = receipt.core.compat_preflight.as_ref() {
        let status = compat
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let operation_count = compat
            .get("operation_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let total_cases = compat
            .get("total_cases")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let total_divergences = compat
            .get("total_divergences")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let compat_start = run_structured_log_line_with_details(
            &now,
            "FN-COMPAT-001",
            &format!(
                "run compat preflight {status}: operations={operation_count} cases={total_cases} divergences={total_divergences}"
            ),
            trace_id,
            "compat-preflight",
            Some(serde_json::json!({
                "status": status,
                "operation_count": operation_count,
                "total_cases": total_cases,
                "total_divergences": total_divergences,
            })),
        );
        lines.push_str(&serde_json::to_string(&compat_start)?);
        lines.push('\n');

        if let Some(operations) = compat
            .get("operations")
            .and_then(serde_json::Value::as_array)
        {
            for operation in operations {
                let signal = operation
                    .get("signal")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let event_code = if signal == "green" {
                    "FN-COMPAT-002"
                } else {
                    "FN-COMPAT-003"
                };
                let operation_id = operation
                    .get("operation_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let cases_tested = operation
                    .get("cases_tested")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let divergences = operation
                    .get("total_divergences")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let op_line = run_structured_log_line_with_details(
                    &now,
                    event_code,
                    &format!(
                        "compat operation {signal}: operation={operation_id} cases={cases_tested} divergences={divergences}"
                    ),
                    trace_id,
                    &format!("compat-{operation_id}"),
                    Some(serde_json::json!({
                        "operation_id": operation_id,
                        "signal": signal,
                        "cases_tested": cases_tested,
                        "total_divergences": divergences,
                    })),
                );
                lines.push_str(&serde_json::to_string(&op_line)?);
                lines.push('\n');
            }
        }

        if let Some(fixtures) = compat
            .get("emitted_fixtures")
            .and_then(serde_json::Value::as_array)
        {
            for fixture in fixtures.iter().filter_map(serde_json::Value::as_str) {
                let fixture_line = run_structured_log_line_with_details(
                    &now,
                    "FN-COMPAT-004",
                    &format!("compat divergence fixture emitted: {fixture}"),
                    trace_id,
                    "compat-fixture",
                    Some(serde_json::json!({ "path": fixture })),
                );
                lines.push_str(&serde_json::to_string(&fixture_line)?);
                lines.push('\n');
            }
        }
    }

    // Event: receipt written
    let receipt_line = run_structured_log_line(
        &now,
        "RUN-004",
        &format!(
            "run receipt written: id={} violations={}",
            receipt.core.receipt_id, receipt.core.violation_count
        ),
        trace_id,
        "receipt",
    );
    lines.push_str(&serde_json::to_string(&receipt_line)?);
    lines.push('\n');

    // bd-34d5: emit mutually exclusive FMP-002+FMP-003 (success) or FMP-004 (failure)
    if execution_error.is_none() && dispatch.exit_code == Some(0) {
        let fmp_step = FmpPathwayTelemetryLine {
            timestamp: now.clone(),
            level: "info",
            event_code: "FMP-002",
            message: format!(
                "onboarding pathway step run completed: archetype={} policy={} runtime={}",
                archetype.slug, preflight.policy_mode, dispatch.runtime
            ),
            trace_id: trace_id.to_string(),
            span_id: "fmp-run".to_string(),
            surface: "CLI-RUN",
            code: "FMP-002",
            step: "run",
            archetype: archetype.slug.to_string(),
            elapsed_ms,
            timestamp_utc: now.clone(),
            metadata: serde_json::json!({
                "archetype_id": archetype.archetype_id,
                "policy": preflight.policy_mode,
                "runtime": dispatch.runtime,
                "exit_code": dispatch.exit_code,
                "receipt_id": receipt.core.receipt_id,
            }),
        };
        lines.push_str(&serde_json::to_string(&fmp_step)?);
        lines.push('\n');

        let fmp_succeeded = FmpPathwayTelemetryLine {
            timestamp: now.clone(),
            level: "info",
            event_code: "FMP-003",
            message: format!(
                "onboarding pathway succeeded with active policy={}: archetype={} receipt_id={}",
                preflight.policy_mode, archetype.slug, receipt.core.receipt_id
            ),
            trace_id: trace_id.to_string(),
            span_id: "fmp-pathway".to_string(),
            surface: "CLI-RUN",
            code: "FMP-003",
            step: "run",
            archetype: archetype.slug.to_string(),
            elapsed_ms,
            timestamp_utc: now,
            metadata: serde_json::json!({
                "archetype_id": archetype.archetype_id,
                "archetype_label": archetype.label,
                "policy": preflight.policy_mode,
                "runtime": dispatch.runtime,
                "receipt_id": receipt.core.receipt_id,
                "violation_count": receipt.core.violation_count,
            }),
        };
        lines.push_str(&serde_json::to_string(&fmp_succeeded)?);
        lines.push('\n');
    } else {
        let error_desc = execution_error
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("application exited with code {:?}", dispatch.exit_code));
        let fmp_failed = FmpPathwayTelemetryLine {
            timestamp: now.clone(),
            level: "error",
            event_code: "FMP-004",
            message: format!(
                "onboarding pathway step run failed: archetype={} error={error_desc}",
                archetype.slug
            ),
            trace_id: trace_id.to_string(),
            span_id: "fmp-run".to_string(),
            surface: "CLI-RUN",
            code: "FMP-004",
            step: "run",
            archetype: archetype.slug.to_string(),
            elapsed_ms,
            timestamp_utc: now,
            metadata: serde_json::json!({
                "error": error_desc,
                "archetype_id": archetype.archetype_id,
                "policy": preflight.policy_mode,
                "runtime": dispatch.runtime,
                "exit_code": dispatch.exit_code,
                "receipt_id": receipt.core.receipt_id,
                "recovery": "Inspect the execution receipt and captured diagnostics with `franken-node doctor --json`, then resolve policy or runtime errors before re-running.",
            }),
        };
        lines.push_str(&serde_json::to_string(&fmp_failed)?);
        lines.push('\n');
    }

    Ok(lines)
}

pub(crate) fn run_preflight_decision(verdict: &PreFlightVerdict) -> Decision {
    match verdict {
        PreFlightVerdict::Passed { .. } => Decision::Approved,
        PreFlightVerdict::Blocked { .. } => Decision::Denied,
        PreFlightVerdict::Skipped { .. } => Decision::Escalated,
    }
}

pub(crate) fn sanitize_receipt_text_segment(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

pub(crate) fn truncate_utf8_to_bytes(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

pub(crate) fn bound_receipt_rationale_text(value: &str, max_bytes: usize) -> String {
    let sanitized = sanitize_receipt_text_segment(value);
    if sanitized.len() <= max_bytes {
        return sanitized;
    }
    const SUFFIX: &str = "... (truncated; full verdict committed in output_hash)";
    if max_bytes <= SUFFIX.len() {
        return truncate_utf8_to_bytes(&sanitized, max_bytes).to_string();
    }
    let prefix = truncate_utf8_to_bytes(&sanitized, max_bytes - SUFFIX.len());
    format!("{prefix}{SUFFIX}")
}

pub(crate) fn run_preflight_rationale(verdict: &PreFlightVerdict) -> String {
    let max_bytes = security::decision_receipt::MAX_RECEIPT_TEXT_FIELD_BYTES;
    match verdict {
        PreFlightVerdict::Passed {
            checked, warnings, ..
        } if warnings.is_empty() => {
            format!("trust preflight passed after checking {checked} dependency entries")
        }
        PreFlightVerdict::Passed { warnings, .. } => {
            let prefix = format!(
                "trust preflight passed with {} warning(s): ",
                warnings.len()
            );
            let sanitized_warnings: Vec<String> = warnings
                .iter()
                .map(|warning| sanitize_receipt_text_segment(warning))
                .collect();
            let full = format!("{prefix}{}", sanitized_warnings.join("; "));
            if full.len() <= max_bytes {
                return full;
            }
            // Real multi-dependency npm projects can emit dozens of preflight
            // warnings (>4 KiB joined). Keep the signed receipt's `rationale`
            // within `MAX_RECEIPT_TEXT_FIELD_BYTES` while the complete verdict
            // remains cryptographically committed in `Receipt::output_hash`.
            let total = sanitized_warnings.len();
            let mut out = prefix;
            let mut included = 0usize;
            for (idx, warning) in sanitized_warnings.iter().enumerate() {
                let omitted_after = total.saturating_sub(idx + 1);
                let tail = if omitted_after > 0 {
                    format!(
                        "; ... (+{omitted_after} more warning(s); full verdict committed in output_hash)"
                    )
                } else {
                    String::new()
                };
                let sep = if included == 0 { "" } else { "; " };
                if out.len() + sep.len() + warning.len() + tail.len() <= max_bytes {
                    out.push_str(sep);
                    out.push_str(warning);
                    included += 1;
                } else {
                    break;
                }
            }
            let omitted = total.saturating_sub(included);
            if included == 0 {
                let tail =
                    format!("... (+{total} warning(s); full verdict committed in output_hash)");
                let avail = max_bytes.saturating_sub(out.len() + tail.len() + 2);
                if avail > 0 {
                    out.push_str(truncate_utf8_to_bytes(&sanitized_warnings[0], avail));
                    out.push_str("; ");
                }
                out.push_str(&tail);
                return truncate_utf8_to_bytes(&out, max_bytes).to_string();
            }
            if omitted > 0 {
                let tail = format!(
                    "; ... (+{omitted} more warning(s); full verdict committed in output_hash)"
                );
                out.push_str(&tail);
            }
            bound_receipt_rationale_text(&out, max_bytes)
        }
        PreFlightVerdict::Blocked {
            reason, violations, ..
        } => {
            let suffix = format!(
                "; {} blocking trust violation(s) detected",
                violations.len()
            );
            let clean_reason = sanitize_receipt_text_segment(reason);
            let combined = format!("{clean_reason}{suffix}");
            if combined.len() <= max_bytes {
                combined
            } else {
                const TRUNC: &str = "... (full verdict in output_hash)";
                let budget = max_bytes.saturating_sub(suffix.len() + TRUNC.len());
                let head = truncate_utf8_to_bytes(&clean_reason, budget);
                format!("{head}{TRUNC}{suffix}")
            }
        }
        PreFlightVerdict::Skipped { reason } => bound_receipt_rationale_text(reason, max_bytes),
    }
}

pub(crate) fn run_preflight_confidence(verdict: &PreFlightVerdict) -> f64 {
    match verdict {
        PreFlightVerdict::Passed {
            warnings, results, ..
        } if warnings.is_empty() && !results.is_empty() => 0.97,
        PreFlightVerdict::Passed { warnings, .. } if warnings.is_empty() => 0.9,
        PreFlightVerdict::Passed { .. } => 0.78,
        PreFlightVerdict::Blocked { violations, .. } if violations.len() > 1 => 0.99,
        PreFlightVerdict::Blocked { .. } => 0.96,
        PreFlightVerdict::Skipped { .. } => 0.55,
    }
}

pub(crate) fn build_run_preflight_receipt(
    app_path: &Path,
    project_root: &Path,
    policy_mode: Profile,
    registry_path: Option<&Path>,
    verdict: &PreFlightVerdict,
) -> Result<Receipt> {
    let recovery_command = if matches!(
        verdict,
        PreFlightVerdict::Blocked { violations, .. }
            if violations.iter().any(|violation| violation.kind == TrustViolationKind::ArtifactMismatch)
    ) {
        "franken-node trust scan --refresh"
    } else if matches!(
        verdict,
        PreFlightVerdict::Blocked { violations, .. }
            if violations.iter().any(|violation| violation.kind == TrustViolationKind::Untracked)
    ) {
        "franken-node trust scan ."
    } else {
        "franken-node trust sync --force"
    };
    Receipt::new(
        "run_preflight_trust_gate",
        "franken-node run",
        "franken-node", // audience binding
        &serde_json::json!({
            "app_path": app_path.display().to_string(),
            "project_root": project_root.display().to_string(),
            "policy_mode": policy_mode.to_string(),
            "registry_path": registry_path.map(|path| path.display().to_string()),
        }),
        &serde_json::json!({
            "verdict": verdict,
            "registry_path": registry_path.map(|path| path.display().to_string()),
        }),
        run_preflight_decision(verdict),
        &run_preflight_rationale(verdict),
        registry_path
            .map(|path| vec![format!("state:{}", path.display())])
            .unwrap_or_default(),
        vec!["policy.run.preflight.trust".to_string()],
        run_preflight_confidence(verdict),
        recovery_command,
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))
}

pub(crate) fn evaluate_run_trust_preflight(
    app_path: &Path,
    project_paths: &RunProjectPaths,
    policy_mode: Profile,
    config: &config::Config,
    publisher_approval: Option<&PublisherSourceGraphApproval>,
    now_secs: u64,
) -> Result<RunPreFlightReport> {
    use supply_chain::trust_card::{DependencyArtifactMatch, match_trust_card_artifact};

    let project_root = project_paths.project_root();
    let (mut dependencies, dependency_capture) =
        match collect_run_package_dependencies(project_root)? {
            Some((dependencies, capture)) => (Some(dependencies), capture),
            None => (None, Default::default()),
        };
    let publisher_packages = publisher_approval
        .map(PublisherSourceGraphApproval::module_packages)
        .transpose()?
        .unwrap_or_default();
    if !publisher_packages.is_empty() {
        let dependencies = dependencies.get_or_insert_with(Vec::new);
        for package in publisher_packages {
            if dependencies
                .iter()
                .any(|dependency| dependency.extension_id == package.extension_id)
            {
                continue;
            }
            dependencies.push(RunPackageDependency {
                dependency_name: package
                    .extension_id
                    .strip_prefix("npm:")
                    .context("publisher module identity is not an npm package")?
                    .to_owned(),
                extension_id: package.extension_id,
                version_requirement: package.version.unwrap_or_else(|| "*".to_owned()),
                section: "publisher source capsule".to_owned(),
                lockfile_metadata: TrustScanLockfileMetadata::default(),
            });
        }
        dependencies.sort_by(|left, right| left.extension_id.cmp(&right.extension_id));
    }
    let dependency_ids = dependencies
        .as_ref()
        .into_iter()
        .flatten()
        .map(|dependency| dependency.extension_id.clone())
        .collect::<Vec<_>>();
    let mut registry_path = None::<PathBuf>;

    let verdict = match dependencies {
        None => PreFlightVerdict::Skipped {
            reason: format!(
                "package.json not found under {}; skipping dependency trust preflight",
                project_root.display()
            ),
        },
        Some(dependencies) if dependencies.is_empty() => PreFlightVerdict::Passed {
            checked: 0,
            warnings: Vec::new(),
            results: Vec::new(),
        },
        Some(dependencies) => {
            ensure_state_dir(project_root)?;
            let authoritative_registry =
                supply_chain::trust_card_registry_store::registry_snapshot_path(project_root);
            registry_path = Some(authoritative_registry.clone());

            // Only genuinely absent authority retains the legacy-risky
            // bootstrap allowance. A takeover marker without its database is
            // unavailable established authority and must reach the loader.
            if !supply_chain::trust_card_registry_store::authority_state_present(
                &authoritative_registry,
            ) {
                let reason = missing_trust_registry_message(&authoritative_registry, policy_mode);
                if policy_mode == Profile::LegacyRisky {
                    PreFlightVerdict::Skipped { reason }
                } else {
                    // Revocation-first execution: declared dependencies whose
                    // trust state cannot be consulted must not run silently.
                    PreFlightVerdict::Blocked {
                        reason: reason.clone(),
                        warnings: Vec::new(),
                        violations: vec![TrustViolation {
                            dependency_name: None,
                            extension_id: None,
                            kind: TrustViolationKind::RegistryMissing,
                            detail: reason,
                        }],
                        results: Vec::new(),
                    }
                }
            } else {
                match TrustCardRegistry::load_authoritative_state_from_config(
                    &authoritative_registry,
                    &config.trust,
                    now_secs,
                    SnapshotSourceContext::TrustedFile,
                ) {
                    Ok(mut registry) => {
                        let mut warnings = Vec::new();
                        let mut violations = Vec::new();
                        let mut results = Vec::new();

                        let policy_tier = match policy_mode {
                            Profile::Strict => SafetyTier::Dangerous,
                            Profile::Balanced => SafetyTier::Risky,
                            Profile::LegacyRisky => SafetyTier::Standard,
                        };

                        for dependency in dependencies {
                            let dependency_name = dependency.dependency_name.clone();
                            let extension_id = dependency.extension_id.clone();
                            match registry
                                .read(&extension_id, now_secs, "trace-run-trust-preflight")
                                .map_err(|err| anyhow::anyhow!(err.to_string()))?
                            {
                                None => {
                                    let detail = format!(
                                        "dependency `{extension_id}` is untracked in the authoritative trust registry"
                                    );
                                    if policy_mode == Profile::Strict {
                                        violations.push(TrustViolation {
                                            dependency_name: Some(dependency_name.clone()),
                                            extension_id: Some(extension_id.clone()),
                                            kind: TrustViolationKind::Untracked,
                                            detail: format!(
                                                "{detail}; strict policy requires a local trust card before execution"
                                            ),
                                        });
                                    } else {
                                        warnings.push(detail.clone());
                                    }
                                    results.push(RunDependencyTrustResult {
                                        dependency_name,
                                        version_requirement: dependency.version_requirement,
                                        section: dependency.section,
                                        extension_id,
                                        status: RunDependencyTrustStatus::Untracked,
                                        trust_card_version: None,
                                        risk_level: None,
                                        detail,
                                    });
                                }
                                Some(card) => {
                                    let risk_level = Some(
                                        format!("{:?}", card.user_facing_risk_assessment.level)
                                            .to_ascii_lowercase(),
                                    );

                                    if let RevocationStatus::Revoked { reason, .. } =
                                        &card.revocation_status
                                    {
                                        let detail = format!(
                                            "dependency `{extension_id}` is revoked: {reason}"
                                        );
                                        // Revoked dependencies always block, even in legacy-risky mode (fail-closed)
                                        violations.push(TrustViolation {
                                            dependency_name: Some(dependency_name.clone()),
                                            extension_id: Some(extension_id.clone()),
                                            kind: TrustViolationKind::Revoked,
                                            detail: detail.clone(),
                                        });

                                        results.push(RunDependencyTrustResult {
                                            dependency_name,
                                            version_requirement: dependency.version_requirement,
                                            section: dependency.section,
                                            extension_id,
                                            status: RunDependencyTrustStatus::Revoked,
                                            trust_card_version: Some(card.trust_card_version),
                                            risk_level,
                                            detail,
                                        });
                                        continue;
                                    }

                                    let artifact_match = match_trust_card_artifact(
                                        &card,
                                        dependency_capture
                                            .packages
                                            .get(&extension_id)
                                            .map_or(&[], Vec::as_slice),
                                    );
                                    if let DependencyArtifactMatch::Mismatch(reason) =
                                        &artifact_match
                                    {
                                        let detail = format!(
                                            "dependency `{extension_id}` has contradictory artifact evidence: {reason}; run `franken-node trust scan --refresh` against the current project"
                                        );
                                        violations.push(TrustViolation {
                                            dependency_name: Some(dependency_name.clone()),
                                            extension_id: Some(extension_id.clone()),
                                            kind: TrustViolationKind::ArtifactMismatch,
                                            detail: detail.clone(),
                                        });
                                        results.push(RunDependencyTrustResult {
                                            dependency_name,
                                            version_requirement: dependency.version_requirement,
                                            section: dependency.section,
                                            extension_id,
                                            status: RunDependencyTrustStatus::ArtifactMismatch,
                                            trust_card_version: Some(card.trust_card_version),
                                            risk_level,
                                            detail,
                                        });
                                        continue;
                                    }

                                    if card.active_quarantine {
                                        let detail =
                                            format!("dependency `{extension_id}` is quarantined");
                                        if policy_mode == Profile::LegacyRisky {
                                            warnings.push(detail.clone());
                                        } else {
                                            violations.push(TrustViolation {
                                                dependency_name: Some(dependency_name.clone()),
                                                extension_id: Some(extension_id.clone()),
                                                kind: TrustViolationKind::Quarantined,
                                                detail: detail.clone(),
                                            });
                                        }

                                        results.push(RunDependencyTrustResult {
                                            dependency_name,
                                            version_requirement: dependency.version_requirement,
                                            section: dependency.section,
                                            extension_id,
                                            status: RunDependencyTrustStatus::Quarantined,
                                            trust_card_version: Some(card.trust_card_version),
                                            risk_level,
                                            detail,
                                        });
                                        continue;
                                    }

                                    if matches!(
                                        card.user_facing_risk_assessment.level,
                                        RiskLevel::High | RiskLevel::Critical
                                    ) {
                                        let detail = format!(
                                            "dependency `{extension_id}` is {} risk: {}",
                                            risk_level.as_deref().unwrap_or("high"),
                                            card.user_facing_risk_assessment.summary
                                        );
                                        match policy_mode {
                                            Profile::Strict => {
                                                violations.push(TrustViolation {
                                                    dependency_name: Some(dependency_name.clone()),
                                                    extension_id: Some(extension_id.clone()),
                                                    kind: TrustViolationKind::HighRisk,
                                                    detail: detail.clone(),
                                                });
                                                results.push(RunDependencyTrustResult {
                                                    dependency_name,
                                                    version_requirement: dependency
                                                        .version_requirement,
                                                    section: dependency.section,
                                                    extension_id,
                                                    status: RunDependencyTrustStatus::HighRisk,
                                                    trust_card_version: Some(
                                                        card.trust_card_version,
                                                    ),
                                                    risk_level,
                                                    detail,
                                                });
                                                continue;
                                            }
                                            Profile::Balanced => warnings.push(detail),
                                            Profile::LegacyRisky => {}
                                        }
                                    }

                                    let (status, detail) = match artifact_match {
                                        DependencyArtifactMatch::Matched => (
                                            RunDependencyTrustStatus::Trusted,
                                            format!(
                                                "verified trust card v{} matches captured package version and integrity metadata; installed file bytes are not attested by this check",
                                                card.trust_card_version
                                            ),
                                        ),
                                        DependencyArtifactMatch::Unverified(reason) => {
                                            let detail = format!(
                                                "dependency `{extension_id}` has unverified artifact inventory: {reason}"
                                            );
                                            warnings.push(detail.clone());
                                            (RunDependencyTrustStatus::Unverified, detail)
                                        }
                                        DependencyArtifactMatch::Mismatch(_) => {
                                            unreachable!(
                                                "artifact contradictions are refused before risk evaluation"
                                            )
                                        }
                                    };
                                    results.push(RunDependencyTrustResult {
                                        dependency_name,
                                        version_requirement: dependency.version_requirement,
                                        section: dependency.section,
                                        extension_id,
                                        status,
                                        trust_card_version: Some(card.trust_card_version),
                                        risk_level,
                                        detail,
                                    });
                                }
                            }
                        }

                        // Revocation-first execution: admitting a dependency on
                        // the strength of its trust card requires that the
                        // registry's trust signals were refreshed recently
                        // enough for the profile tier. The frontier is a
                        // recorded fact (`trust sync --force`), never a file
                        // mtime, and a missing frontier is stale. Strict
                        // (Dangerous) refuses a stale frontier; balanced (Risky)
                        // admits with a warning so the default profile keeps
                        // working offline.
                        if results.iter().any(|result| {
                            matches!(
                                result.status,
                                RunDependencyTrustStatus::Trusted
                                    | RunDependencyTrustStatus::Unverified
                            )
                        }) && let Some(detail) = registry_revocation_freshness_denial(
                            &authoritative_registry,
                            &config.trust,
                            policy_tier,
                            now_secs,
                            "run-preflight",
                            "trace-run-trust-preflight",
                        ) {
                            if policy_tier == SafetyTier::Dangerous {
                                violations.push(TrustViolation {
                                    dependency_name: None,
                                    extension_id: None,
                                    kind: TrustViolationKind::RevocationStale,
                                    detail,
                                });
                            } else {
                                warnings.push(detail);
                            }
                        }

                        if violations.is_empty() {
                            PreFlightVerdict::Passed {
                                checked: results.len(),
                                warnings,
                                results,
                            }
                        } else {
                            let reason = violations
                                .iter()
                                .map(|violation| violation.detail.as_str())
                                .collect::<Vec<_>>()
                                .join("; ");
                            PreFlightVerdict::Blocked {
                                reason: format!("blocking trust findings detected: {reason}"),
                                warnings,
                                violations,
                                results,
                            }
                        }
                    }
                    Err(err) => {
                        let detail = format!(
                            "failed loading authoritative trust registry {}: {err}",
                            authoritative_registry.display()
                        );
                        // Established authority may contain permanent
                        // revocations. No profile can infer permission from
                        // losing the ability to authenticate those decisions.
                        PreFlightVerdict::Blocked {
                            reason: "authoritative trust registry is unreadable or corrupt"
                                .to_string(),
                            warnings: Vec::new(),
                            violations: vec![TrustViolation {
                                dependency_name: None,
                                extension_id: None,
                                kind: TrustViolationKind::RegistryCorrupt,
                                detail,
                            }],
                            results: Vec::new(),
                        }
                    }
                }
            }
        }
    };

    // bd-fp1je: the sentinel subject gate composes over the dependency
    // verdict and fails closed in every policy mode.
    let verdict = apply_sentinel_subject_quarantine_gate(verdict, project_paths, app_path)?;

    let receipt = build_run_preflight_receipt(
        app_path,
        project_root,
        policy_mode,
        registry_path.as_deref(),
        &verdict,
    )?;

    Ok(RunPreFlightReport {
        app_path: app_path.display().to_string(),
        project_root: project_root.display().to_string(),
        policy_mode: policy_mode.to_string(),
        registry_path: registry_path.map(|path| path.display().to_string()),
        dependency_ids,
        dependency_capture,
        verdict,
        receipt,
    })
}

pub(crate) fn render_run_preflight_human(report: &RunPreFlightReport) -> String {
    let mut lines = vec![format!(
        "run trust preflight: policy={} app={}",
        report.policy_mode, report.app_path
    )];

    match &report.verdict {
        PreFlightVerdict::Passed {
            checked,
            warnings,
            results,
        } => {
            lines.push(format!(
                "  verdict: passed checked={} warnings={} trusted={} unverified={} untracked={}",
                checked,
                warnings.len(),
                results
                    .iter()
                    .filter(|result| result.status == RunDependencyTrustStatus::Trusted)
                    .count(),
                results
                    .iter()
                    .filter(|result| result.status == RunDependencyTrustStatus::Unverified)
                    .count(),
                results
                    .iter()
                    .filter(|result| result.status == RunDependencyTrustStatus::Untracked)
                    .count()
            ));
            for warning in warnings {
                lines.push(format!("  warning: {warning}"));
            }
        }
        PreFlightVerdict::Blocked {
            reason,
            warnings,
            violations,
            ..
        } => {
            lines.push(format!(
                "  verdict: blocked violations={} reason={reason}",
                violations.len()
            ));
            for violation in violations {
                lines.push(format!("  violation: {}", violation.detail));
            }
            for warning in warnings {
                lines.push(format!("  warning: {warning}"));
            }
        }
        PreFlightVerdict::Skipped { reason } => {
            lines.push(format!("  verdict: skipped reason={reason}"));
        }
    }

    lines.join("\n")
}

pub(crate) fn emit_run_preflight_report(report: &RunPreFlightReport, json: bool) -> Result<()> {
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .context("failed serializing run preflight report")?;
        if report.verdict.is_blocked() {
            println!("{rendered}");
        } else {
            eprintln!("{rendered}");
        }
        return Ok(());
    }

    match &report.verdict {
        PreFlightVerdict::Passed { warnings, .. } if warnings.is_empty() => Ok(()),
        _ => {
            eprintln!("{}", render_run_preflight_human(report));
            Ok(())
        }
    }
}

pub(crate) fn dispatch_run_command(args: cli::RunArgs) -> Result<()> {
    let run_started = args.structured_logs_jsonl.then(std::time::Instant::now);
    let json = args.json;
    if let Err(err) = args.validate_paths() {
        return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
    }
    let cli::RunArgs {
        app_path,
        package_bin,
        policy,
        json,
        console_only,
        structured_logs_jsonl,
        trace_id,
        config,
        admitted_config_sha256,
        admitted_approval_sha256,
        admitted_operator_scope,
        admitted_operator_project,
        admitted_native_session_nonce,
        admitted_deployment_activation,
        runtime,
        engine_bin,
        compat_preflight,
        capture_replay,
        frozen_modules,
        script,
        frozen_module_symlinks,
        frozen_module_graph_hash,
        registry_artifact,
        publisher_public_key,
        module_conditions,
        output_grants,
        app_args,
    } = args;

    let deployment_activation = match admitted_deployment_activation
        .as_deref()
        .map(
            |encoded| -> Result<runtime::deployment::ActivationRestriction> {
                let restriction: runtime::deployment::ActivationRestriction =
                    serde_json::from_str(encoded)
                        .context("invalid admitted deployment activation")?;
                restriction.validate()?;
                Ok(restriction)
            },
        )
        .transpose()
    {
        Ok(restriction) => restriction,
        Err(error) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    };
    let profile_override = match parse_profile_override(policy.as_deref()) {
        Ok(profile) => profile,
        Err(err) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
        }
    };
    let mut config_reader = config::RunConfigReader::default();
    let overrides = CliOverrides {
        profile: profile_override,
    };
    let resolution = match (config.as_deref(), admitted_config_sha256.as_deref()) {
        (Some(path), Some(commitment)) => config::Config::resolve_pinned(path, commitment),
        (_, Some(_)) => Err(config::ConfigError::ValidationFailed(
            "an admitted deployment run requires --config".to_string(),
        )),
        (Some(path), None) => config::Config::resolve(Some(path), overrides),
        (None, None) => config_reader.resolve_run(overrides),
    };
    let mut resolved = match resolution.context("failed resolving configuration for run") {
        Ok(resolved) => resolved,
        Err(err) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
        }
    };
    // An omitted flag must preserve the configured or environment
    // profile. Use the resolved selection consistently for execution,
    // containment, receipts, and incident evidence.
    let policy = resolved.selected_profile.to_string();
    if frozen_modules || script {
        resolved.config.runtime.frozen_modules = Some(true);
    }
    resolved.config.runtime.script_entry = script;
    if let Some(allowed) = frozen_module_symlinks {
        resolved.config.runtime.frozen_module_symlinks = Some(allowed);
    }
    if let Some(hash) = frozen_module_graph_hash {
        resolved.config.runtime.frozen_module_graph_hash = Some(hash);
    }
    if !module_conditions.is_empty() {
        resolved.config.runtime.module_conditions = module_conditions;
    }
    if !output_grants.is_empty() {
        // Replace both lists before preflight, publisher checks and
        // worker admission. A file-only request must drop inherited
        // writable directories, even under legacy-risky.
        let (files, roots) = match output_grants.sets() {
            Ok(scope) => scope,
            Err(err) => {
                return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
            }
        };
        resolved.config.runtime.filesystem_write_files = files;
        resolved.config.runtime.filesystem_write_roots = roots;
        if let Err(error) = resolved.config.runtime.validate_filesystem_write_roots() {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    }
    let capture_replay =
        EngineDispatcher::apply_replay_capture_defaults(&mut resolved.config, capture_replay);
    if let Err(error) = resolved.config.runtime.validate_module_conditions() {
        return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
    }
    let operator_safe_mode_scope = match admitted_operator_scope
        .as_deref()
        .map(runtime::safe_mode::AdmittedSafeModeScope::capture)
        .transpose()
    {
        Ok(scope) => scope,
        Err(error) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    };
    if let Some(operator_project) = &admitted_operator_project {
        let check = (|| -> Result<()> {
            let scope = operator_safe_mode_scope
                .as_ref()
                .context("admitted operator project has no control anchor")?;
            scope.validate_project_root(operator_project)?;
            anyhow::ensure!(
                operator_project.canonicalize()?.as_path() == operator_project
                    && operator_project.is_dir(),
                "admitted operator project must be an existing canonical directory"
            );
            Ok(())
        })();
        if let Err(error) = check {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    }
    // Authenticate the source selection before resolving a capsule-only
    // directory. The external key's placement is checked against the
    // selected live project before any execution admission.
    let registry_artifact_approval = match (
        registry_artifact.as_deref(),
        publisher_public_key.as_deref(),
    ) {
        (Some(manifest), Some(key)) => match load_run_registry_artifact(manifest, key) {
            Ok(approval) => Some(approval),
            Err(err) => {
                return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
            }
        },
        _ => None,
    };
    // Resolve one canonical source authority after validating the
    // independent operator. A nested release keeps its narrow root
    // while retaining that exact operator's separately enforced policy.
    // The dispatcher and private worker revalidate both boundaries.
    let working_dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return named_cli_fail(
                "franken-node/run-error-cli/v1",
                "run",
                json,
                anyhow::Error::from(err),
            );
        }
    };
    // `enforce_active_fleet_policy_with_operator` immediately below
    // performs the full Unix `O_NOFOLLOW | O_DIRECTORY` ancestor walk
    // and active policy load for `project_paths.project_root()`,
    // preserving nested-fleet-policy error precedence before safe mode
    // without walking from `/` twice.
    let project_paths = match RunProjectPaths::resolve_for_run_deferring_fleet_policy_walk(
        &app_path,
        &working_dir,
        admitted_operator_project.as_deref(),
        registry_artifact_approval.as_ref(),
        package_bin.as_deref(),
    ) {
        Ok(project_paths) => project_paths,
        Err(err) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
        }
    };
    let active_fleet_policy =
        match control_plane::fleet_transport::enforce_active_fleet_policy_with_operator(
            project_paths.project_root(),
            &mut resolved.config,
            resolved.selected_profile,
            admitted_operator_project.as_deref(),
        ) {
            Ok(active) => active,
            Err(err) => {
                return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
            }
        };
    if let Err(err) = project_paths.enforce_safe_mode_after_resolution() {
        return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
    }
    let operator_fleet_policy = match admitted_operator_project
        .as_deref()
        .map(|project| {
            control_plane::fleet_transport::enforce_active_fleet_policy(
                project,
                &mut resolved.config,
                resolved.selected_profile,
            )
        })
        .transpose()
    {
        Ok(policy) => policy.flatten(),
        Err(error) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    };
    let operator_protected_paths =
        match run_operator_protected_paths(&resolved, project_paths.project_root(), &working_dir) {
            Ok(paths) => paths,
            Err(error) => {
                return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
            }
        };
    if let Err(error) = EngineDispatcher::apply_operator_source_capture_defaults_pre_resolved(
        &mut resolved.config,
        &project_paths,
        &operator_protected_paths,
    ) {
        return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
    }
    if resolved.config.runtime.frozen_module_symlinks == Some(true)
        && resolved.config.runtime.frozen_modules != Some(true)
    {
        return named_cli_fail(
            "franken-node/run-error-cli/v1",
            "run",
            json,
            anyhow::anyhow!(
                "contained module symlinks require frozen modules; enable --frozen-modules or set runtime.frozen_modules = true"
            ),
        );
    }
    if let (Some(approval), Some(key)) = (
        registry_artifact_approval.as_ref(),
        publisher_public_key.as_deref(),
    ) && let Err(err) =
        validate_run_registry_artifact(approval, key, &project_paths, &resolved.config)
    {
        return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
    }
    if let Some(expected) = admitted_approval_sha256.as_deref() {
        let binding = registry_artifact_approval
            .as_ref()
            .context("admitted deployment run is missing publisher approval")
            .and_then(|approval| {
                anyhow::ensure!(
                    approval.admission_sha256()? == expected,
                    "publisher approval changed after deployment admission"
                );
                Ok(())
            });
        if let Err(error) = binding {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    }
    if let Some(restriction) = &deployment_activation {
        let binding = (|| -> Result<()> {
            restriction.validate_release(
                project_paths.project_root(),
                admitted_config_sha256
                    .as_deref()
                    .context("admitted activation is missing its configuration pin")?,
                admitted_approval_sha256
                    .as_deref()
                    .context("admitted activation is missing its publisher approval pin")?,
            )
        })();
        if let Err(error) = binding {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, error);
        }
    }
    let preflight = match evaluate_run_trust_preflight(
        &app_path,
        &project_paths,
        resolved.selected_profile,
        &resolved.config,
        registry_artifact_approval.as_ref(),
        now_unix_secs(),
    ) {
        Ok(preflight) => preflight,
        Err(err) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
        }
    };
    // bd-zi9hj: in console-only mode the advisory preflight banner is
    // suppressed (it writes to stderr and would register as guest
    // divergence in lockstep comparison); blocking still blocks below.
    if !console_only {
        emit_run_preflight_report(&preflight, json)?;
    }
    if preflight.verdict.is_blocked() {
        // The refusal is a decision too: record it before exiting.
        // A ledger failure is reported, never allowed to unblock.
        if let Err(err) = append_decision_evidence(
            &project_ledger_dir(project_paths.project_root()),
            RUN_PREFLIGHT_DENIAL_EVIDENCE_SCHEMA,
            &preflight.receipt.receipt_id,
            observability::evidence_ledger::DecisionKind::Deny,
            &trace_id,
            serde_json::json!({
                "app_path": preflight.app_path,
                "policy_mode": preflight.policy_mode,
                "verdict": preflight.verdict,
            }),
        ) && !structured_logs_jsonl
        {
            eprintln!("warning: evidence ledger append failed: {err:#}");
        }
        if json {
            fail_closed_after_json();
        }
        return Err(run_preflight_block_error(&preflight).into());
    }

    let requested_runtime = match parse_runtime_override(runtime.as_deref()) {
        Ok(Some(config::PreferredRuntime::Node | config::PreferredRuntime::Bun)) if script => {
            return named_cli_fail(
                "franken-node/run-error-cli/v1",
                "run",
                json,
                anyhow::anyhow!("--script requires the native franken-engine runtime"),
            );
        }
        Ok(_) if script => config::PreferredRuntime::FrankenEngine,
        Ok(requested) => requested.unwrap_or(resolved.config.runtime.preferred),
        Err(err) => {
            return named_cli_fail("franken-node/run-error-cli/v1", "run", json, err);
        }
    };
    let project_root = project_paths.project_root().to_path_buf();
    let compat_preflight_report = if compat_preflight {
        Some(run_compat_preflight_report(
            &project_root,
            &trace_id,
            requested_runtime,
        )?)
    } else {
        None
    };

    // Retain every inspected identity for execution-time revalidation.
    // A previously untracked dependency may acquire a revocation while
    // the native worker starts, and legacy-allowed quarantines still
    // need the current revocation check.
    let preflight_dependency_ids = preflight.dependency_ids.clone();
    let preflight_registry_required = matches!(preflight.verdict, PreFlightVerdict::Passed { .. });
    // Every consulted card must remain present, including inventory
    // cards whose artifact binding is incomplete. Its revocation and
    // risk state still governed this admission.
    let trusted_extension_ids = match &preflight.verdict {
        PreFlightVerdict::Passed { results, .. } => results
            .iter()
            .filter(|result| result.trust_card_version.is_some())
            .map(|result| result.extension_id.clone())
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };

    // Linux resolves /proc/self/exe to the already-running executable
    // inode at spawn time, avoiding a path-replacement race between
    // worker selection and exec. Other platforms use the validated
    // absolute current-executable path.
    #[cfg(target_os = "linux")]
    let native_session_worker_path = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let native_session_worker_path = std::env::current_exe()
        .context("failed resolving current franken-node binary for native execution")?;
    let dispatcher = ops::engine_dispatcher::EngineDispatcher::new(engine_bin, requested_runtime)
        .with_native_session_worker_path(native_session_worker_path)
        .with_project_paths(project_paths.clone())
        .with_preflight_fleet_policy(active_fleet_policy)
        .with_preflight_dependency_ids(preflight_dependency_ids)
        .with_preflight_dependency_capture(Some(preflight.dependency_capture.clone()))
        .with_registry_artifact_approval(registry_artifact_approval)
        .with_operator_protected_paths(operator_protected_paths)
        .with_operator_safe_mode_scope(operator_safe_mode_scope)
        .with_operator_fleet_project(admitted_operator_project)
        .with_admitted_native_session_nonce(admitted_native_session_nonce)
        .with_preflight_operator_fleet_policy(operator_fleet_policy)
        .with_deployment_activation(deployment_activation)
        .with_preflight_registry_requirement(preflight_registry_required)
        .with_replay_capture(capture_replay)
        .with_app_args(app_args);
    // Pre-open an already-existing project `evidence-ledger.db` in the
    // background while the guest worker executes so its SQLite open,
    // Tier-1 pragmas, and WAL index load finish off the critical path.
    // Never creates files or directories on refused runs.
    let mut evidence_worker = PrewarmedEvidenceWorker::spawn(project_ledger_dir(&project_root));
    let (dispatch, session_finalizer, execution_error) = match dispatcher
        .dispatch_run_with_deferred_finalizer(
            &app_path,
            &resolved.config,
            &policy,
            &trusted_extension_ids,
            now_unix_secs(),
        ) {
        Ok((dispatch, session_finalizer)) => (dispatch, session_finalizer, None),
        Err(err) => {
            let recovered_dispatch = err
                .downcast_ref::<ops::engine_dispatcher::NativeRunFailure>()
                .and_then(ops::engine_dispatcher::NativeRunFailure::dispatch_report)
                .cloned();
            #[cfg(feature = "engine")]
            let recovered_dispatch = recovered_dispatch.or_else(|| {
                err.downcast_ref::<ops::engine_dispatcher::NativeRunInterruption>()
                    .and_then(ops::engine_dispatcher::NativeRunInterruption::dispatch_report)
                    .cloned()
            });
            if let Some(dispatch) = recovered_dispatch {
                // A failed or interrupted guest may already have
                // touched external state. Retain the evidence actually
                // recovered and apply the shared containment and durable
                // recording path before propagating the original error.
                (dispatch, None, Some(err))
            } else {
                // Always drain the background evidence pre-open thread
                // before any `std::process::exit` path below.
                drop(evidence_worker.take());
                if let Some(refusal) =
                    err.downcast_ref::<ops::engine_dispatcher::DeploymentActivationRefused>()
                {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "schema_version": "franken-node/run-error-cli/v1",
                                "command": "run",
                                "ok": false,
                                "outcome": "activation_interrupted",
                                "admission_only": true,
                                "error": refusal.to_string(),
                            }))?
                        );
                        fail_closed_after_json();
                    }
                    return Err(err);
                }
                // bd-muy9u: when the attempt aborted after the engine had
                // already performed or been denied host effects, those
                // receipts are recovered on the error. Emit them before
                // propagating: a denial must not become invisible merely
                // because the guest aborted afterwards. The run still
                // fails — only the evidence is preserved.
                let mut json_emitted = false;
                if let Some(failure) =
                    err.downcast_ref::<ops::engine_dispatcher::NativeRunFailure>()
                {
                    let guest_output = failure.guest_output();
                    // What the program printed before failing reaches the
                    // operator's streams first, as it does for a completed
                    // run (and under Node).
                    if !json {
                        if !guest_output.stdout.is_empty() {
                            print!("{}", guest_output.stdout);
                        }
                        if !guest_output.stderr.is_empty() {
                            eprint!("{}", guest_output.stderr);
                        }
                    }
                    // bd-uqz71: emit the v2 evidence envelope even when the
                    // attempt recorded no host-effect ledger (e.g. a pure
                    // compute throw), so a --json consumer still sees the
                    // failure reason and the guest's captured console
                    // instead of only a human `Error:` line on stderr.
                    emit_failed_run_effect_evidence(
                        failure.host_effect_ledger(),
                        guest_output,
                        &failure.to_string(),
                        json,
                        console_only,
                        None,
                        None,
                    )?;
                    json_emitted = json && !console_only;
                }
                #[cfg(feature = "engine")]
                if let Some(interruption) =
                    err.downcast_ref::<ops::engine_dispatcher::NativeRunInterruption>()
                {
                    emit_interrupted_run_effect_evidence(
                        interruption,
                        json,
                        console_only,
                        None,
                        None,
                    )?;
                    json_emitted = json && !console_only;
                }
                #[cfg(feature = "engine")]
                if let Some(panic) = err.downcast_ref::<ops::engine_dispatcher::NativeRunPanic>()
                    && json
                {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "schema_version": "franken-node/run-error-cli/v1",
                            "command": "run",
                            "ok": false,
                            "outcome": "native_engine_panic",
                            "error": panic.to_string(),
                            "session_nonce": panic.session_nonce(),
                            "observed_at_epoch_secs": panic.observed_at_epoch_secs(),
                            "cleanup_successful": panic.cleanup_successful(),
                            "runtime_evidence_identity_capture": panic.evidence_capture(),
                            "runtime_evidence_identity_capture_path": panic.evidence_capture_path(),
                            "crash_loop": panic.crash_loop_observation(),
                            "crash_loop_persistence_error": panic.crash_loop_persistence_error(),
                            "forensic_persistence_error": panic.forensic_persistence_error(),
                        }))?
                    );
                    fail_closed_after_json();
                }
                // bd-rpo4f: `dispatch_run` surfaces requested-runtime
                // unavailability as a typed error instead of exiting the
                // process from library code. The CLI boundary owns the
                // operator contract: actionable message on stderr, exit
                // 127 (pinned by test_native_engine_missing_binary_error_handling).
                if let Some(
                    unavailable @ ops::engine_dispatcher::DispatchResolutionError::RequestedRuntimeUnavailable(_),
                ) = err.downcast_ref::<ops::engine_dispatcher::DispatchResolutionError>()
                {
                    if json {
                        emit_named_cli_error_json(
                            "franken-node/run-error-cli/v1",
                            "run",
                            &unavailable.to_string(),
                        )?;
                        fail_closed_after_json_with_code(127);
                    }
                    eprintln!("{unavailable}");
                    std::process::exit(127);
                }
                if json && !json_emitted {
                    return named_cli_fail("franken-node/run-error-cli/v1", "run", true, err);
                }
                return Err(err);
            }
        }
    };
    #[cfg(feature = "engine")]
    type SessionFinalizerSlot =
        Option<ops::native_session_inventory::DeferredNativeSessionFinalizer>;
    #[cfg(not(feature = "engine"))]
    type SessionFinalizerSlot = Option<()>;
    let persist_run = |evidence_worker: &mut Option<PrewarmedEvidenceWorker>,
                       session_finalizer: &mut SessionFinalizerSlot| {
        let ssrf_violations = extract_ssrf_violations(&dispatch);
        let auto_quarantined_extensions = maybe_auto_quarantine_run_dependencies(
            &project_root,
            &resolved.config,
            &preflight,
            ssrf_violations.len(),
            now_unix_secs(),
        )?;
        // bd-fp1je: a Sentinel escalation drives product-side enforcement
        // (run-subject auto-quarantine + trust-card risk bump) per the
        // resolved profile's `trust.quarantine_on_high_risk`.
        let sentinel_enforcement = maybe_enforce_sentinel_escalation(
            &project_paths,
            &resolved.config,
            resolved.selected_profile,
            &policy,
            &app_path,
            registry_artifact
                .as_deref()
                .zip(publisher_public_key.as_deref()),
            &preflight,
            &dispatch,
            now_unix_secs(),
        )?;
        let mut receipt = build_run_execution_receipt(
            &app_path,
            &policy,
            resolved.selected_profile,
            &preflight,
            &dispatch,
            ssrf_violations,
            auto_quarantined_extensions,
            sentinel_enforcement,
            None,
            compat_preflight_report,
            execution_error.as_ref(),
        )?;
        // bd-reality-20260923-26n9r.8: the receipt names the incident a
        // tripped control is captured as, and its hash commits to it.
        if let Some(capture) = planned_run_incident_capture(&receipt, &dispatch) {
            receipt.core.incident_capture = Some(capture);
            receipt.receipt_hash = compute_run_execution_receipt_hash(&receipt.core)?;
        }
        let planned_receipt_path = planned_run_execution_receipt_path(&project_root, &receipt)?;
        let receipt_signing = crate::load_run_receipt_signing_material(config_reader);
        let receipt_limit = configured_run_receipt_limit(&resolved.config);
        // Persist the three project evidence stores concurrently. Keep
        // native-session authority live until they and incident capture
        // finish: compaction must not retire the admission or runtime
        // identity while a consumer is still publishing its evidence.
        let mut evidence_submitted = false;
        let mut evidence_fallback_error: Option<anyhow::Error> = None;
        let mut evidence_signing_present = false;
        match &receipt_signing {
            Ok(Some(signing)) => {
                evidence_signing_present = true;
                let decision_kind =
                    match native_containment_action(&dispatch.runtime, dispatch.exit_code) {
                        Some("Quarantine") => {
                            observability::evidence_ledger::DecisionKind::Quarantine
                        }
                        Some(_) => observability::evidence_ledger::DecisionKind::Escalate,
                        None if receipt.core.execution_failure.is_some() => {
                            observability::evidence_ledger::DecisionKind::Deny
                        }
                        None => observability::evidence_ledger::DecisionKind::Admit,
                    };
                match build_run_decision_evidence_payload(
                    &receipt,
                    &planned_receipt_path,
                    &dispatch,
                ) {
                    Ok(payload) => {
                        let job = RunEvidenceAppendJob {
                            decision_id: receipt.core.receipt_id.clone(),
                            decision_kind,
                            trace_id: trace_id.clone(),
                            payload,
                            signing_key: signing.signing_key.clone(),
                        };
                        if let Some(worker) = evidence_worker.as_mut() {
                            evidence_submitted = worker.submit(job);
                        }
                    }
                    Err(err) => {
                        evidence_fallback_error = Some(err);
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                evidence_fallback_error = Some(anyhow::anyhow!("{err:#}"));
            }
        }
        let (receipt_result, persisted_ledger, evidence_append_result) =
            std::thread::scope(|scope| {
                let receipt_handle = scope.spawn(|| {
                    persist_run_execution_receipt(&project_root, &receipt, receipt_limit)
                });
                let ledger_handle = scope.spawn(|| {
                    if dispatch.host_effect_ledger.is_none() {
                        Ok(None)
                    } else {
                        match &receipt_signing {
                            Ok(signing) => persist_run_host_effect_ledger_with_signing(
                                &project_root,
                                &policy,
                                &receipt,
                                &planned_receipt_path,
                                &dispatch,
                                &trace_id,
                                signing.as_ref(),
                            ),
                            Err(err) => Err(anyhow::anyhow!("{err:#}")),
                        }
                    }
                });
                let fallback_evidence_handle = if evidence_submitted
                    || !evidence_signing_present
                    || evidence_fallback_error.is_some()
                {
                    None
                } else {
                    Some(scope.spawn(|| match &receipt_signing {
                        Ok(signing) => append_run_evidence_entry_with_signing(
                            &project_root,
                            &receipt,
                            &planned_receipt_path,
                            &dispatch,
                            &trace_id,
                            signing.as_ref(),
                        ),
                        Err(err) => Err(anyhow::anyhow!("{err:#}")),
                    }))
                };

                // Overlap signing and `fsync`ing the `session-outcomes/`
                // receipt on the main thread with the three project-level
                // persistence streams. The supervisor lease remains live
                // and `native-sessions.db` stays pending until
                // `with_run_evidence_persistence` drops `session_finalizer`
                // after every consumer and incident capture finishes.
                #[cfg(feature = "engine")]
                if let Some(finalizer) = session_finalizer.as_mut() {
                    finalizer.prepare_outcome_receipt();
                }
                #[cfg(not(feature = "engine"))]
                let _ = session_finalizer;

                let receipt_result = receipt_handle.join().unwrap_or_else(|_| {
                    Err(anyhow::anyhow!(
                        "run execution receipt persistence panicked"
                    ))
                });
                let persisted_ledger = ledger_handle.join().unwrap_or_else(|_| {
                    Err(anyhow::anyhow!(
                        "run host-effect ledger persistence panicked"
                    ))
                });
                let evidence_append_result = if let Some(err) = evidence_fallback_error {
                    Err(err)
                } else if !evidence_signing_present {
                    Ok(None)
                } else if evidence_submitted {
                    match evidence_worker.take() {
                        Some(worker) => worker.finish(),
                        None => Err(anyhow::anyhow!(
                            "prewarmed evidence worker missing after submit"
                        )),
                    }
                } else if let Some(handle) = fallback_evidence_handle {
                    handle
                        .join()
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("evidence ledger append panicked")))
                } else {
                    Ok(None)
                };
                (receipt_result, persisted_ledger, evidence_append_result)
            });
        let receipt_path = receipt_result?;
        // Explicit replay capture and publisher-approved source must
        // be durably bound to a signed record before command success.
        if dispatch.native_replay.is_some() {
            persisted_ledger
                .context("failed persisting requested native replay capture")?
                .ok_or_else(|| {
                    anyhow::anyhow!("requested native replay capture has no signed run record")
                })?;
        } else if receipt
            .core
            .native_module_graph
            .as_ref()
            .is_some_and(|graph| graph.publisher_artifact.is_some())
        {
            persisted_ledger
                .context("failed persisting publisher-approved native run record")?
                .ok_or_else(|| {
                    anyhow::anyhow!("publisher-approved native run has no signed run record")
                })?;
        } else if let Err(err) = persisted_ledger
            && !console_only
        {
            eprintln!("warning: run host-effect ledger was not persisted: {err:#}");
        }
        // Capture only finalized evidence; a capture failure is reported
        // without rewriting the attempt's own exit semantics.
        let captured_incident = match maybe_capture_run_incident(&project_root, &receipt) {
            Ok(incident) => incident,
            Err(err) => {
                eprintln!("warning: automatic incident capture failed: {err:#}");
                None
            }
        };
        // Likewise a ledger append failure is reported, not fatal.
        if let Err(err) = evidence_append_result
            && !structured_logs_jsonl
        {
            eprintln!("warning: evidence ledger append failed: {err:#}");
        }
        Ok((receipt, receipt_path, captured_incident))
    };
    let persisted_run: Result<_> =
        with_run_evidence_persistence(evidence_worker, session_finalizer, persist_run);
    let (receipt, receipt_path, captured_incident) = match persisted_run {
        Ok(persisted) => persisted,
        Err(persistence_error) => {
            if let Some(error) = execution_error {
                // Persistence itself can fail (for example on a full
                // disk). Preserve the actual guest failure and console
                // instead of replacing them with the storage error.
                if !json {
                    if !dispatch.captured_output.stdout.is_empty() {
                        print!("{}", dispatch.captured_output.stdout);
                    }
                    if !dispatch.captured_output.stderr.is_empty() {
                        eprint!("{}", dispatch.captured_output.stderr);
                    }
                }
                let detail = format!("{persistence_error:#}");
                #[cfg(feature = "engine")]
                if let Some(interruption) =
                    error.downcast_ref::<ops::engine_dispatcher::NativeRunInterruption>()
                {
                    emit_interrupted_run_effect_evidence(
                        interruption,
                        json,
                        console_only,
                        None,
                        Some(&detail),
                    )?;
                    return Err(
                        error.context(format!("failed persisting the interrupted run: {detail}"))
                    );
                }
                emit_failed_run_effect_evidence(
                    dispatch.host_effect_ledger.as_ref(),
                    &dispatch.captured_output,
                    &error.to_string(),
                    json,
                    console_only,
                    None,
                    Some(&detail),
                )?;
                return Err(
                    error.context(format!("failed persisting the unsuccessful run: {detail}"))
                );
            }
            return Err(persistence_error);
        }
    };

    if structured_logs_jsonl {
        let run_project_root = if app_path.is_dir() {
            app_path.as_path()
        } else {
            app_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
        };
        let run_archetype = detect_project_archetype(run_project_root, &preflight.policy_mode);
        let run_elapsed_ms = run_started
            .map(|started| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let exec_err_text = execution_error.as_ref().map(ToString::to_string);
        eprint!(
            "{}",
            render_run_structured_logs_jsonl(
                &preflight,
                &dispatch,
                &receipt,
                &trace_id,
                &run_archetype,
                run_elapsed_ms,
                exec_err_text.as_deref(),
            )?
        );
    }

    if let Some(error) = execution_error.as_ref() {
        if !json {
            if !dispatch.captured_output.stdout.is_empty() {
                print!("{}", dispatch.captured_output.stdout);
            }
            if !dispatch.captured_output.stderr.is_empty() {
                eprint!("{}", dispatch.captured_output.stderr);
            }
        }
        if !console_only {
            let output = RunCommandOutput {
                success: false,
                preflight: &preflight,
                dispatch: &dispatch,
                receipt: &receipt,
                receipt_path: receipt_path.display().to_string(),
                containment_verdict: native_containment_action(
                    &dispatch.runtime,
                    dispatch.exit_code,
                ),
            };
            #[cfg(feature = "engine")]
            let interruption =
                error.downcast_ref::<ops::engine_dispatcher::NativeRunInterruption>();
            #[cfg(feature = "engine")]
            if let Some(interruption) = interruption {
                emit_interrupted_run_effect_evidence(
                    interruption,
                    json,
                    console_only,
                    Some(&output),
                    None,
                )?;
            }
            #[cfg(feature = "engine")]
            let emit_failure = interruption.is_none();
            #[cfg(not(feature = "engine"))]
            let emit_failure = true;
            if emit_failure {
                emit_failed_run_effect_evidence(
                    dispatch.host_effect_ledger.as_ref(),
                    &dispatch.captured_output,
                    &error.to_string(),
                    json,
                    console_only,
                    Some((&project_root, &output)),
                    None,
                )?;
            }
        }
    } else {
        emit_run_completion_output(
            &preflight,
            &dispatch,
            &receipt,
            &receipt_path,
            json,
            console_only,
        )?;
    }
    // `--console-only` streams are exactly the guest's (the lockstep
    // franken leg compares them against node/bun), so the capture
    // notice is metadata that must not appear there.
    if let Some(incident_id) = &captured_incident
        && !json
        && !console_only
    {
        eprintln!(
            "incident captured: {incident_id} (export with `franken-node incident bundle --id {incident_id} --verify`)"
        );
    }

    if let Some(error) = execution_error {
        return Err(error);
    }
    if dispatch.terminated_by_signal {
        if json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "run exited abnormally: runtime `{}` terminated by signal",
            dispatch.runtime
        );
    }
    if let Some(exit_code) = dispatch.exit_code
        && exit_code != 0
    {
        std::process::exit(exit_code);
    }
    Ok(())
}

#[cfg(test)]
mod run_evidence_persistence_tests {
    use super::with_run_evidence_persistence;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::Duration;

    struct EvidenceConsumer(Option<std::thread::JoinHandle<()>>);

    impl Drop for EvidenceConsumer {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                let _ = handle.join();
            }
        }
    }

    struct SessionFinalizer {
        finalized: Arc<AtomicBool>,
        consumer_finished: Arc<AtomicBool>,
        finalized_early: Arc<AtomicBool>,
    }

    impl Drop for SessionFinalizer {
        fn drop(&mut self) {
            self.finalized_early.store(
                !self.consumer_finished.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            self.finalized.store(true, Ordering::SeqCst);
        }
    }

    #[derive(Clone, Copy)]
    enum PersistenceExit {
        Success,
        Error,
        Panic,
    }

    fn assert_finalizes_after_pending_consumer(exit: PersistenceExit) {
        let timeout = Duration::from_secs(5);
        let finalized = Arc::new(AtomicBool::new(false));
        let consumer_finished = Arc::new(AtomicBool::new(false));
        let finalized_early = Arc::new(AtomicBool::new(false));
        let (release_tx, release_rx) = sync_channel(0);
        let consumer = {
            let finalized = Arc::clone(&finalized);
            let consumer_finished = Arc::clone(&consumer_finished);
            EvidenceConsumer(Some(std::thread::spawn(move || {
                release_rx
                    .recv_timeout(timeout)
                    .expect("bounded evidence persistence release");
                assert!(
                    !finalized.load(Ordering::SeqCst),
                    "evidence must not consume retired native-session authority"
                );
                consumer_finished.store(true, Ordering::SeqCst);
            })))
        };
        let finalizer = SessionFinalizer {
            finalized: Arc::clone(&finalized),
            consumer_finished: Arc::clone(&consumer_finished),
            finalized_early: Arc::clone(&finalized_early),
        };
        let (persisted_tx, persisted_rx) = sync_channel(1);
        let (returned_tx, returned_rx) = sync_channel(1);
        let owner = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_run_evidence_persistence(Some(consumer), finalizer, |_, _| {
                    persisted_tx.send(()).expect("announce persistence exit");
                    match exit {
                        PersistenceExit::Success => Ok(()),
                        PersistenceExit::Error => Err("project evidence persistence failed"),
                        PersistenceExit::Panic => panic!("project evidence persistence panicked"),
                    }
                })
            }));
            returned_tx.send(()).expect("announce completed cleanup");
            result
        });
        persisted_rx
            .recv_timeout(timeout)
            .expect("persistence must reach its exit");
        let premature_return = returned_rx.recv_timeout(Duration::from_millis(100));
        let premature_finalization = finalized.load(Ordering::SeqCst);
        // Always release the worker before assertions so a failing regression
        // cannot leave the owner blocked while unwinding the test itself.
        release_tx.send(()).expect("release evidence consumer");
        let result = owner.join().expect("join persistence owner");

        assert!(matches!(premature_return, Err(RecvTimeoutError::Timeout)));
        assert!(!premature_finalization);
        assert!(!finalized_early.load(Ordering::SeqCst));
        assert!(consumer_finished.load(Ordering::SeqCst));
        assert!(finalized.load(Ordering::SeqCst));
        match exit {
            PersistenceExit::Success => assert_eq!(result.expect("normal return"), Ok(())),
            PersistenceExit::Error => assert_eq!(
                result.expect("error return"),
                Err("project evidence persistence failed")
            ),
            PersistenceExit::Panic => assert!(result.is_err()),
        }
    }

    #[test]
    fn completed_persistence_keeps_authority_until_pending_evidence_finishes() {
        assert_finalizes_after_pending_consumer(PersistenceExit::Success);
    }

    #[test]
    fn failed_persistence_keeps_authority_until_pending_evidence_finishes() {
        assert_finalizes_after_pending_consumer(PersistenceExit::Error);
    }

    #[test]
    fn panicking_persistence_keeps_authority_until_pending_evidence_finishes() {
        assert_finalizes_after_pending_consumer(PersistenceExit::Panic);
    }
}
