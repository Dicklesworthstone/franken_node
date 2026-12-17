//! Migration Autopilot Rollout State Machine.
//!
//! Provides `audit -> rewrite -> validate -> rollout` progression. Selecting an
//! existing native rewrite's `txn-...` as the migration ID binds source recovery
//! to that exact journal. Rollback persists intent before restoring files and
//! records completion only after the native recovery protocol succeeds.
//! A complete authenticated current-project native regression can trigger that
//! same recovery path during promotion. Malformed, foreign, incomplete or
//! reference-disagreement evidence blocks promotion without restoring sources.
//! Legacy single-entry reports are trusted-local input only; automatic recovery
//! from them requires the explicit zero-threshold legacy policy.
//! Captured three-runtime project cohorts additionally bind the current tree
//! and quantify sample-size uncertainty. Single-entry lockstep reports do not
//! establish that confidence; default promotion requires the cohort report.
//!
//! Rollout stages are local control state, not a traffic-routing implementation.
//! Unbound rollouts can be aborted but never claim to restore source files.
//! Journals and transition digests are local recovery metadata, not signatures.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[path = "rollout_store.rs"]
mod store;
use store::{Store, invalid};

#[path = "rollout_cohort.rs"]
pub mod cohort;

pub const ROLLOUT_STATE_SCHEMA_VERSION: &str = "franken-node/migration-rollout-state/v1";
pub const ROLLOUT_REPORT_SCHEMA_VERSION: &str = "franken-node/migrate-rollout-cli/v1";

/// Current stage of workload rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStage {
    Shadow,
    Canary,
    Ramp,
    Default,
    Aborted,
}

impl RolloutStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Canary => "canary",
            Self::Ramp => "ramp",
            Self::Default => "default",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shadow" => Some(Self::Shadow),
            "canary" => Some(Self::Canary),
            "ramp" => Some(Self::Ramp),
            "default" => Some(Self::Default),
            "aborted" | "abort" | "rollback" => Some(Self::Aborted),
            _ => None,
        }
    }
}

impl std::fmt::Display for RolloutStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Execution status of the rollout. Aborted/Failed means restoration has NOT
/// completed; retry rollback with the same migration ID to resume recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStatus {
    Pending,
    Active,
    Completed,
    Failed,
    RolledBack,
}

impl RolloutStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
        }
    }
}

impl std::fmt::Display for RolloutStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

pub const ROLLOUT_TRANSITION_SIG_DOMAIN: &[u8] = b"franken_node.migration.rollout_transition.v1:";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RolloutTransitionEvent {
    pub from_stage: RolloutStage,
    pub to_stage: RolloutStage,
    pub action: String,
    pub reason: String,
    pub timestamp_utc: String,
    pub confidence_score: f64,
    pub ramp_pct: u8,
    /// Historical field name: pre-transition state SHA-256 digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_signature: Option<String>,
    /// Portable Ed25519 signature over the canonical transition transcript when
    /// an operator signing key is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition_ed25519_signature: Option<String>,
    /// Hex-encoded 32-byte Ed25519 verifying key that produced
    /// `transition_ed25519_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key_hex: Option<String>,
}

impl RolloutTransitionEvent {
    pub fn canonical_signing_bytes(&self, migration_id: &str) -> Result<Vec<u8>, String> {
        if !self.confidence_score.is_finite() {
            return Err("rollout transition confidence_score must be finite".into());
        }
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ROLLOUT_TRANSITION_SIG_DOMAIN);
        for field in [
            migration_id,
            self.from_stage.as_str(),
            self.to_stage.as_str(),
            self.action.as_str(),
            self.timestamp_utc.as_str(),
            self.reason.as_str(),
            self.receipt_signature.as_deref().unwrap_or(""),
        ] {
            buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
            buf.extend_from_slice(field.as_bytes());
        }
        buf.push(self.ramp_pct);
        buf.extend_from_slice(&self.confidence_score.to_le_bytes());
        Ok(buf)
    }

    pub fn sign_with_key(
        &mut self,
        migration_id: &str,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<(), String> {
        use ed25519_dalek::Signer as _;
        let msg = self.canonical_signing_bytes(migration_id)?;
        let sig = signing_key.sign(&msg);
        self.transition_ed25519_signature = Some(hex::encode(sig.to_bytes()));
        self.signer_public_key_hex = Some(hex::encode(signing_key.verifying_key().to_bytes()));
        Ok(())
    }

    pub fn verify_transition_signature(
        &self,
        migration_id: &str,
        verifying_key: &ed25519_dalek::VerifyingKey,
    ) -> Result<(), String> {
        use ed25519_dalek::Verifier as _;
        let sig_hex = self
            .transition_ed25519_signature
            .as_deref()
            .ok_or_else(|| {
                "rollout transition is missing transition_ed25519_signature".to_string()
            })?;
        let pk_hex = self
            .signer_public_key_hex
            .as_deref()
            .ok_or_else(|| "rollout transition is missing signer_public_key_hex".to_string())?;
        let expected_pk_hex = hex::encode(verifying_key.to_bytes());
        if pk_hex != expected_pk_hex {
            return Err(
                "rollout transition signer_public_key_hex does not match trusted authority".into(),
            );
        }
        let sig_bytes: [u8; 64] = hex::decode(sig_hex)
            .map_err(|e| format!("invalid rollout transition signature hex: {e}"))?
            .try_into()
            .map_err(|_| "rollout transition signature must be 64 bytes".to_string())?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        let msg = self.canonical_signing_bytes(migration_id)?;
        verifying_key
            .verify(&msg, &sig)
            .map_err(|_| "rollout transition Ed25519 signature verification failed".to_string())
    }
}

/// Durable rollout state in `.franken-node/state/rollout/<migration_id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RolloutState {
    pub schema_version: String,
    pub migration_id: String,
    pub project_path: String,
    pub current_stage: RolloutStage,
    pub status: RolloutStatus,
    pub ramp_pct: u8,
    pub confidence_score: f64,
    pub lockstep_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_plan_id: Option<String>,
    /// Canonical native journal digest admitted BEFORE a rollout can proceed.
    /// An ID without a pin is refused, never repaired by trusting new metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_journal_sha256: Option<String>,
    /// Last admitted cohort, not reusable authorization for another promotion.
    /// confidence_score remains a separate operator-supplied health ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_confidence: Option<cohort::CohortConfidence>,
    pub history: Vec<RolloutTransitionEvent>,
    pub created_at: String,
    pub updated_at: String,
}

impl RolloutState {
    pub fn new(migration_id: String, project_path: String) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        Self {
            schema_version: ROLLOUT_STATE_SCHEMA_VERSION.to_string(),
            migration_id,
            project_path,
            current_stage: RolloutStage::Shadow,
            status: RolloutStatus::Pending,
            ramp_pct: 0,
            confidence_score: 1.0,
            lockstep_verified: false,
            rollback_plan_id: None,
            rollback_journal_sha256: None,
            validation_confidence: None,
            history: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(ROLLOUT_STATE_SCHEMA_VERSION.as_bytes());
        hasher.update(self.migration_id.as_bytes());
        hasher.update(self.current_stage.as_str().as_bytes());
        hasher.update(self.status.as_str().as_bytes());
        hasher.update([self.ramp_pct]);
        hasher.update(self.confidence_score.to_le_bytes());
        hasher.update([u8::from(self.lockstep_verified)]);
        // Bind recovery identity without claiming this digest authenticates it.
        for field in [&self.rollback_plan_id, &self.rollback_journal_sha256] {
            hasher.update([u8::from(field.is_some())]);
            if let Some(value) = field {
                hasher.update((value.len() as u64).to_le_bytes());
                hasher.update(value.as_bytes());
            }
        }
        hasher.update([u8::from(self.validation_confidence.is_some())]);
        if let Some(confidence) = &self.validation_confidence {
            confidence.update_digest(&mut hasher);
        }
        hex::encode(hasher.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceRollbackSummary {
    pub transaction_id: String,
    pub journal_sha256: String,
    /// The bound transaction's restoration was recorded. This does not certify
    /// later user edits, stop services, or roll back external side effects.
    pub restoration_recorded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RolloutDeploymentSync {
    pub deployment: String,
    pub action: String,
    pub active_release_id: String,
    pub activation_sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RolloutFleetSync {
    pub zone_id: String,
    pub transport_kind: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    pub quarantine_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RolloutConfidenceDeltaSummary {
    pub observed_match_rate_bp: i64,
    pub wilson_lower_95_bp: i64,
    pub wilson_upper_95_bp: i64,
    pub uncertainty_width_95_bp: i64,
    pub operator_ceiling_bp: i64,
    pub delta_wilson_lower_vs_ceiling_bp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RolloutReport {
    pub schema_version: String,
    pub command: String,
    pub ok: bool,
    pub migration_id: String,
    pub project_path: String,
    pub stage: RolloutStage,
    pub status: RolloutStatus,
    pub ramp_pct: u8,
    pub confidence_score: f64,
    pub lockstep_verified: bool,
    pub rollback_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_rollback: Option<SourceRollbackSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_confidence: Option<cohort::CohortConfidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_delta_summary: Option<RolloutConfidenceDeltaSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_sync: Option<RolloutDeploymentSync>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_sync: Option<RolloutFleetSync>,
    pub message: String,
    pub history: Vec<RolloutTransitionEvent>,
}

impl RolloutReport {
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        let bar = match self.stage {
            RolloutStage::Shadow => "[■□□□] 0% (Shadow)".to_string(),
            RolloutStage::Canary => "[■■□□] 5% (Canary)".to_string(),
            RolloutStage::Ramp => {
                let filled = (self.ramp_pct / 25) as usize;
                let mut b = String::from("[");
                for i in 0..4 {
                    if i < filled {
                        b.push('■');
                    } else {
                        b.push('□');
                    }
                }
                b.push_str(&format!("] {}% (Ramp)", self.ramp_pct));
                b
            }
            RolloutStage::Default => "[■■■■] 100% (Default stage)".to_string(),
            RolloutStage::Aborted => "[XXXX] Aborted".to_string(),
        };
        writeln!(out, "Migration Rollout Status").unwrap();
        writeln!(out, "  Migration ID:       {}", self.migration_id).unwrap();
        writeln!(out, "  Project:            {}", self.project_path).unwrap();
        writeln!(
            out,
            "  Stage:              {} ({})",
            self.stage, self.status
        )
        .unwrap();
        writeln!(out, "  Progress:           {}", bar).unwrap();
        writeln!(
            out,
            "  Operator ceiling:   {:.2}%",
            self.confidence_score * 100.0
        )
        .unwrap();
        if let Some(confidence) = &self.validation_confidence {
            writeln!(
                out,
                "  Measured cohort:    {}/{} matched",
                confidence.matched_tests, confidence.total_tests
            )
            .unwrap();
            writeln!(
                out,
                "  conditional Wilson 95%: [{:.2}%, {:.2}%]",
                confidence.wilson_lower_95 * 100.0,
                confidence.wilson_upper_95 * 100.0
            )
            .unwrap();
            writeln!(
                out,
                "  Sampling independence: not verified; not a production-safety probability"
            )
            .unwrap();
        } else {
            writeln!(
                out,
                "  Measured cohort:    unavailable (operator ceiling is not measured confidence)"
            )
            .unwrap();
        }
        writeln!(out, "  Lockstep Verified:  {}", self.lockstep_verified).unwrap();
        writeln!(out, "  Rollback Triggered: {}", self.rollback_triggered).unwrap();
        if let Some(source) = &self.source_rollback {
            writeln!(out, "  Source transaction: {}", source.transaction_id).unwrap();
            writeln!(out, "  Restore recorded:   {}", source.restoration_recorded).unwrap();
        } else {
            writeln!(out, "  Source restoration: no transaction bound").unwrap();
        }
        if let Some(fleet) = &self.fleet_sync {
            writeln!(
                out,
                "  Fleet sync:         zone={} action={} transport={} qv={}",
                fleet.zone_id, fleet.action, fleet.transport_kind, fleet.quarantine_version
            )
            .unwrap();
        }
        writeln!(out, "  Summary:            {}", self.message).unwrap();
        if !self.history.is_empty() {
            writeln!(out, "\nTransition History:").unwrap();
            for ev in &self.history {
                writeln!(
                    out,
                    "  {} -> {}: {} ({}) at {}",
                    ev.from_stage, ev.to_stage, ev.action, ev.reason, ev.timestamp_utc
                )
                .unwrap();
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct RolloutConfig {
    pub ramp_step_pct: u8,
    /// Minimum conditional Wilson lower bound AND operator health ceiling.
    /// Zero explicitly opts into unquantified, trusted-local legacy evidence,
    /// including its unauthenticated regression classification for recovery.
    pub min_confidence_score: f64,
    pub require_lockstep_evidence: bool,
    /// Restore the bound native transaction on low confidence or a complete
    /// current-input blocking regression. Invalid evidence never triggers it.
    pub auto_rollback_on_failure: bool,
    pub force: bool,
    pub lockstep_report: Option<PathBuf>,
}

impl Default for RolloutConfig {
    fn default() -> Self {
        Self {
            ramp_step_pct: 25,
            min_confidence_score: 0.90,
            require_lockstep_evidence: true,
            auto_rollback_on_failure: true,
            force: false,
            lockstep_report: None,
        }
    }
}

const MAX_LOCKSTEP_REPORT_BYTES: u64 = 16 * 1024 * 1024;

/// Read ordinary bounded evidence. Unix refuses a substituted symlink and
/// opens nonblocking so a FIFO cannot hang promotion while the store is locked.
fn read_lockstep_file(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("lockstep input must be a regular file"));
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_LOCKSTEP_REPORT_BYTES {
        return Err(invalid(
            "lockstep input is nonregular or exceeds the evidence size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOCKSTEP_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LOCKSTEP_REPORT_BYTES {
        return Err(invalid("lockstep input exceeds the evidence size limit"));
    }
    Ok(bytes)
}

fn lockstep_input_payload(project: &Path) -> io::Result<Vec<u8>> {
    if fs::symlink_metadata(project)?.is_dir() {
        read_lockstep_file(&project.join("package.json"))
    } else {
        read_lockstep_file(project)
    }
}

/// Validate evidence without changing rollout state or restoring sources.
/// Cohorts authenticate a configured validator key and bind captured inputs;
/// legacy reports bind only the harness's explicit input and are unsigned.
/// Neither proves executable brands, statistical sampling assumptions or
/// transitive execution coverage. Source recovery is a separate locked action.
pub fn verify_lockstep_evidence(project: &Path, report_path: &Path) -> Result<String, String> {
    match assess_lockstep_evidence(project, report_path)? {
        LockstepEvidence::Passed(digest) => Ok(digest),
        LockstepEvidence::Measured(confidence) => {
            Ok(format!("sha256:{}", confidence.evidence_sha256))
        }
        LockstepEvidence::Regressed(reason) | LockstepEvidence::AuthenticatedRegression(reason) => {
            Err(reason)
        }
    }
}

/// Check a specific installed transaction and a signed validation of the
/// current project, without opening a rollout store or running project code.
/// The validator authenticates the complete captured tree, including the
/// journal. A passing small cohort does not authorize a rollout transition.
#[cfg(target_os = "linux")]
pub fn verify_applied_rewrite(
    project: &Path,
    transaction_id: &str,
    journal_sha256: &str,
    report_path: &Path,
) -> anyhow::Result<(super::rollback::HistoryEntry, cohort::CohortConfidence)> {
    use anyhow::Context as _;

    let raw = read_lockstep_file(report_path).context("read signed migration validation")?;
    super::rollback::with_pinned_applied(project, transaction_id, journal_sha256, |entry| {
        // Never dispatch to the unsigned single-entry lockstep format here.
        let confidence = cohort::assess(project, &raw).map_err(anyhow::Error::msg)?;
        Ok((entry, confidence))
    })
}

enum LockstepEvidence {
    Passed(String),
    Measured(cohort::CohortConfidence),
    Regressed(String),
    AuthenticatedRegression(String),
}

/// A report rejection is not necessarily evidence of a workload regression.
/// Only complete current-input product/reference disagreements may authorize
/// automatic source recovery. Parse errors, foreign evidence, incomplete legs,
/// inconsistent summaries and reference disagreement must not restore files.
fn assess_lockstep_evidence(
    project: &Path,
    report_path: &Path,
) -> Result<LockstepEvidence, String> {
    use frankenengine_node::runtime::nversion_oracle::{
        CheckOutcome, DivergenceReport, OracleVerdict, SCHEMA_VERSION,
    };
    use std::collections::BTreeMap;

    let raw = read_lockstep_file(report_path)
        .map_err(|e| format!("cannot read lockstep report {}: {e}", report_path.display()))?;
    #[derive(Deserialize)]
    struct Header {
        schema_version: String,
    }
    let header: Header = serde_json::from_slice(&raw)
        .map_err(|error| format!("invalid rollout evidence header: {error}"))?;
    if header.schema_version == cohort::REPORT_SCHEMA {
        // The same authenticated capture checks classify positive and negative
        // evidence. No malformed report or summary-only FAIL starts recovery.
        return cohort::assess_for_rollout(project, &raw);
    }
    let report: DivergenceReport = serde_json::from_slice(&raw)
        .map_err(|e| format!("lockstep report is not a `verify lockstep --json` report: {e}"))?;
    if report.schema_version != SCHEMA_VERSION || report.trace_id.trim().is_empty() {
        return Err("lockstep report has an unsupported schema or missing trace identity".into());
    }
    if report.checks.is_empty() {
        return Err("lockstep report contains no cross-runtime checks".to_string());
    }
    let has_product_leg = report.runtimes.values().any(|rt| !rt.is_reference);
    let has_reference_leg = report.runtimes.values().any(|rt| rt.is_reference);
    if !has_product_leg || !has_reference_leg {
        return Err("lockstep report must compare the franken product runtime against at least one reference runtime".to_string());
    }
    let mut fingerprints = BTreeSet::new();
    for (id, runtime) in &report.runtimes {
        if id.trim().is_empty()
            || id != &runtime.runtime_id
            || runtime.runtime_name.trim().is_empty()
            || runtime.version.trim().is_empty()
            || !fingerprints.insert(runtime.executor_fingerprint())
        {
            return Err("lockstep report has inconsistent or aliased runtime identities".into());
        }
    }
    let expected = lockstep_input_payload(project)
        .map_err(|e| format!("cannot read current lockstep input: {e}"))?;
    let mut checks = BTreeSet::new();
    let mut divergent_checks = BTreeMap::new();
    for check in &report.checks {
        if check.check_id.trim().is_empty()
            || !checks.insert(&check.check_id)
            || check.trace_id != report.trace_id
        {
            return Err("lockstep report has duplicate or foreign checks".into());
        }
        if check.input != expected {
            return Err(format!(
                "lockstep report check {} was produced for different input than this project's current state; re-run `franken-node verify lockstep {} --json`",
                check.check_id,
                project.display()
            ));
        }
        match check.outcome.as_ref() {
            Some(CheckOutcome::Agree { .. }) => {}
            Some(CheckOutcome::Diverge { outputs }) => {
                if outputs.len() != report.runtimes.len()
                    || !outputs.keys().eq(report.runtimes.keys())
                {
                    return Err("lockstep divergence has missing or unknown runtime outputs".into());
                }
                let mut references = report
                    .runtimes
                    .iter()
                    .filter(|(_, runtime)| runtime.is_reference)
                    .map(|(id, _)| &outputs[id]);
                let reference = references.next().ok_or("missing reference observation")?;
                if references.any(|output| output != reference) {
                    return Err(
                        "reference runtimes disagree; automatic source recovery is not authorized"
                            .into(),
                    );
                }
                if report
                    .runtimes
                    .iter()
                    .filter(|(_, runtime)| !runtime.is_reference)
                    .all(|(id, _)| &outputs[id] == reference)
                {
                    return Err(
                        "declared divergence contains agreeing product and reference outputs"
                            .into(),
                    );
                }
                divergent_checks.insert(check.check_id.as_str(), (check.boundary_scope, outputs));
            }
            None => return Err("lockstep report contains unfinished checks".into()),
        }
    }
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&raw)));
    if report.verdict == OracleVerdict::Pass {
        if !report.divergences.is_empty() || !divergent_checks.is_empty() {
            return Err(
                "lockstep report contains divergences despite its declared Pass verdict".into(),
            );
        }
        return Ok(LockstepEvidence::Passed(digest));
    }
    if divergent_checks.is_empty() {
        return Err(
            "lockstep report is not Pass but contains no measured product divergence".into(),
        );
    }
    let mut divergence_ids = BTreeSet::new();
    let mut blocking_ids = BTreeSet::new();
    let mut classified_checks = BTreeSet::new();
    for divergence in &report.divergences {
        let Some((scope, outputs)) = divergent_checks.get(divergence.check_id.as_str()) else {
            return Err("lockstep classification has no corresponding divergent check".into());
        };
        if divergence.divergence_id.trim().is_empty()
            || !divergence_ids.insert(divergence.divergence_id.as_str())
            || divergence.boundary_scope != *scope
            || &divergence.runtime_outputs != *outputs
        {
            return Err("lockstep divergence classifications disagree with measured checks".into());
        }
        if !divergence.resolved && divergence.risk_tier.blocks_release() {
            blocking_ids.insert(divergence.divergence_id.as_str());
        }
        classified_checks.insert(divergence.check_id.as_str());
    }
    if classified_checks.len() != divergent_checks.len() {
        return Err("lockstep report has unclassified divergent checks".into());
    }
    let declared_ids = match &report.verdict {
        OracleVerdict::BlockRelease {
            blocking_divergence_ids,
        } => blocking_divergence_ids,
        OracleVerdict::RequiresReceipt { .. } => {
            return Err("lockstep report is not Pass: policy receipt required; automatic source recovery is not authorized".into());
        }
        OracleVerdict::Pass => unreachable!(),
    };
    let mut verdict_ids = BTreeSet::new();
    if declared_ids.is_empty()
        || declared_ids.iter().any(|id| {
            !divergence_ids.contains(id.as_str())
                || !verdict_ids.insert(id.as_str())
                || !blocking_ids.contains(id.as_str())
        })
    {
        return Err(
            "lockstep blocking verdict names missing, duplicate or nonblocking divergences".into(),
        );
    }
    if verdict_ids != blocking_ids {
        return Err("lockstep blocking verdict omits unresolved blocking divergences".into());
    }
    // Never embed guest bytes or arbitrarily long identifiers in the recovery
    // reason. The digest binds the exact admitted report instead.
    Ok(LockstepEvidence::Regressed(format!(
        "lockstep report is not Pass: {} current-input product/reference divergence(s); evidence {digest}",
        divergent_checks.len()
    )))
}

pub struct RolloutManager {
    project_path: PathBuf,
    migration_id: String,
    signing_key_path: Option<PathBuf>,
}

impl RolloutManager {
    pub fn new(project_path: &Path, migration_id: Option<&str>) -> Self {
        // Keep store and native recovery on the same existing project even if
        // its caller-visible alias is subsequently retargeted.
        let project_path = project_path
            .canonicalize()
            .unwrap_or_else(|_| project_path.to_path_buf());
        Self {
            migration_id: migration_id
                .map(str::to_owned)
                .unwrap_or_else(|| Self::discover_or_generate_id(&project_path)),
            project_path,
            signing_key_path: None,
        }
    }

    #[must_use]
    pub fn with_signing_key(mut self, signing_key_path: Option<PathBuf>) -> Self {
        self.signing_key_path = signing_key_path;
        self
    }

    /// Validate an explicitly selected operator key before a composed migration
    /// changes source files. This reads existing authority only; it never learns
    /// a trust anchor from a report or initializes rollout storage. The writer
    /// repeats these checks, so preflight is not a reusable authorization token.
    pub fn preflight_signed_authority(&self) -> io::Result<String> {
        let selected = self.signing_key_path.as_deref().ok_or_else(|| {
            invalid("signed migration rollout requires an explicit operator signing key")
        })?;
        Store::preflight_signed_authority(&self.project_path.canonicalize()?, selected)
    }

    /// Initialize signed rollout recovery from the receipt returned by the
    /// writer that just installed this migration. Both the transaction ID and
    /// journal digest must match before publishing the first state. This is a
    /// pending Shadow state, not evidence of runtime validation or promotion.
    /// Measure the initialized installed tree before requesting promotion: its
    /// journals and rollout state are part of the captured input identity.
    #[cfg(target_os = "linux")]
    pub fn initialize_applied_rewrite(
        &self,
        applied: &super::rewrite_transaction::AppliedRewrite,
    ) -> io::Result<RolloutReport> {
        if applied.files == 0 || applied.transaction_id != self.migration_id {
            return Err(invalid(
                "signed rollout must name the exact nonempty applied rewrite transaction",
            ));
        }
        self.preflight_signed_authority()?;
        let store = self.open_store()?;
        let existing = self.load_existing(&store)?;
        let initialize = existing.is_none();
        let state = match existing {
            Some(state) => state,
            None => self.prepare_initial_state()?,
        };
        if state.current_stage != RolloutStage::Shadow || state.status != RolloutStatus::Pending {
            return Err(invalid(
                "composed rollout initialization requires a pending Shadow state; use explicit rollout controls for an existing transition or recovery",
            ));
        }
        if state.rollback_plan_id.as_deref() != Some(applied.transaction_id.as_str())
            || state.rollback_journal_sha256.as_deref() != Some(applied.journal_sha256.as_str())
        {
            return Err(invalid(
                "rollout recovery binding differs from the completed rewrite receipt",
            ));
        }
        self.verify_bound_source(&state).map_err(invalid)?;
        if initialize {
            self.persist_locked(&store, &state)?;
        }
        Ok(Self::report(
            state,
            true,
            if initialize {
                "Signed transaction-bound rollout initialized; installed-tree validation and promotion remain pending"
            } else {
                "Existing signed transaction-bound rollout verified; no transition performed"
            }
            .into(),
        ))
    }

    fn discover_or_generate_id(project_path: &Path) -> String {
        let canonical = project_path
            .canonicalize()
            .unwrap_or_else(|_| project_path.to_path_buf());
        let hex = hex::encode(Sha256::digest(canonical.to_string_lossy().as_bytes()));
        format!("mig-{}", &hex[..12])
    }

    fn open_store(&self) -> io::Result<Store> {
        if self.migration_id.is_empty()
            || self.migration_id.len() > 96
            || !self
                .migration_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid(
                "migration ID must be a bounded alphanumeric identifier, not a path",
            ));
        }
        Store::open_with_selected_key(
            &self.project_path.canonicalize()?,
            self.signing_key_path.as_deref(),
        )
    }

    fn state_name(&self) -> String {
        format!("{}.json", self.migration_id)
    }

    fn validate_state(&self, state: &RolloutState) -> io::Result<()> {
        if state.schema_version != ROLLOUT_STATE_SCHEMA_VERSION
            || state.migration_id != self.migration_id
            || Path::new(&state.project_path).canonicalize()? != self.project_path.canonicalize()?
            || !state.confidence_score.is_finite()
            || !(0.0..=1.0).contains(&state.confidence_score)
            || state.ramp_pct > 100
        {
            return Err(invalid(
                "rollout state identity, schema, confidence or percentage is invalid",
            ));
        }
        let stage_consistent = match state.current_stage {
            RolloutStage::Shadow => {
                state.ramp_pct == 0
                    && matches!(
                        state.status,
                        RolloutStatus::Pending | RolloutStatus::Active | RolloutStatus::Failed
                    )
            }
            RolloutStage::Canary => {
                state.ramp_pct == 5
                    && matches!(state.status, RolloutStatus::Active | RolloutStatus::Failed)
            }
            RolloutStage::Ramp => {
                state.ramp_pct > 0
                    && matches!(state.status, RolloutStatus::Active | RolloutStatus::Failed)
            }
            RolloutStage::Default => {
                state.ramp_pct == 100 && state.status == RolloutStatus::Completed
            }
            RolloutStage::Aborted => {
                state.ramp_pct == 0
                    && matches!(
                        state.status,
                        RolloutStatus::Failed | RolloutStatus::RolledBack
                    )
            }
        };
        if !stage_consistent {
            return Err(invalid("rollout stage, status and percentage disagree"));
        }
        if let Some(confidence) = &state.validation_confidence {
            confidence.validate().map_err(invalid)?;
            if !state.lockstep_verified {
                return Err(invalid(
                    "unverified rollout cannot retain an admitted cohort",
                ));
            }
        }
        match (&state.rollback_plan_id, &state.rollback_journal_sha256) {
            (None, None) if !state.migration_id.starts_with("txn-") => {}
            (Some(id), Some(pin))
                if id == &state.migration_id
                    && id.starts_with("txn-")
                    && id.len() > 4
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && pin.len() == 64
                    && pin
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {}
            _ => {
                return Err(invalid(
                    "native rollback binding is missing, incomplete or inconsistent; do not rebind from current journal bytes",
                ));
            }
        }
        if state.current_stage == RolloutStage::Aborted
            && (state.ramp_pct != 0
                || !matches!(
                    state.status,
                    RolloutStatus::Failed | RolloutStatus::RolledBack
                ))
        {
            return Err(invalid(
                "aborted rollout must be failed/pending recovery or rolled back at zero percent",
            ));
        }
        if state.status == RolloutStatus::RolledBack && state.current_stage != RolloutStage::Aborted
        {
            return Err(invalid("restored rollout cannot be active"));
        }
        Ok(())
    }

    fn load_existing(&self, store: &Store) -> io::Result<Option<RolloutState>> {
        store
            .read(&self.state_name())?
            .map(|bytes| {
                let state: RolloutState = serde_json::from_slice(&bytes)
                    .map_err(|e| invalid(format!("corrupted rollout state: {e}")))?;
                self.validate_state(&state)?;
                store.verify_signed_transitions(&state.migration_id, &state.history)?;
                Ok(state)
            })
            .transpose()
    }

    fn persist_locked(&self, store: &Store, state: &RolloutState) -> io::Result<()> {
        self.validate_state(state)?;
        store.verify_signed_transitions(&state.migration_id, &state.history)?;
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| invalid(e.to_string()))?;
        store.write(&self.state_name(), &bytes)
    }

    fn load_or_init_locked(&self, store: &Store) -> io::Result<RolloutState> {
        if let Some(state) = self.load_existing(store)? {
            return Ok(state);
        }
        let state = self.prepare_initial_state()?;
        self.persist_locked(store, &state)?;
        Ok(state)
    }

    fn prepare_initial_state(&self) -> io::Result<RolloutState> {
        let mut state = RolloutState::new(
            self.migration_id.clone(),
            self.project_path
                .canonicalize()?
                .to_string_lossy()
                .into_owned(),
        );
        if self.migration_id.starts_with("txn-") {
            self.bind_source_transaction(&mut state).map_err(invalid)?;
        }
        Ok(state)
    }

    /// Selecting an exact native transaction ID is explicit opt-in. Never infer
    /// the most recent transaction, and never execute rollback while binding.
    #[cfg(target_os = "linux")]
    fn bind_source_transaction(&self, state: &mut RolloutState) -> Result<(), String> {
        use super::rollback::{RollbackStatus, SourceState, TransactionState};
        let preview = super::rollback::run(&self.project_path, Some(&self.migration_id), false);
        let entry = preview.transaction.as_ref().ok_or_else(|| {
            format!(
                "cannot bind native rollback transaction: {}",
                preview.errors.join("; ")
            )
        })?;
        if preview.status != RollbackStatus::Ready
            || entry.state != TransactionState::Applied
            || preview.files.is_empty()
            || preview
                .files
                .iter()
                .any(|file| file.preflight_state != SourceState::Rewritten)
        {
            return Err("rollout requires an intact, fully applied native rewrite; recover interrupted or conflicting transactions with migrate rollback first".into());
        }
        state.rollback_plan_id = Some(entry.transaction_id.clone());
        state.rollback_journal_sha256 = Some(entry.journal_sha256.clone());
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn bind_source_transaction(&self, _state: &mut RolloutState) -> Result<(), String> {
        Err("native transaction-bound source rollback is supported on Linux only".into())
    }

    #[cfg(target_os = "linux")]
    fn verify_bound_source(&self, state: &RolloutState) -> Result<(), String> {
        use super::rollback::{RollbackStatus, SourceState, TransactionState};
        if let (Some(id), Some(pin)) = (&state.rollback_plan_id, &state.rollback_journal_sha256) {
            let preview = super::rollback::run_pinned(&self.project_path, id, pin, false);
            if preview.status != RollbackStatus::Ready
                || !preview
                    .transaction
                    .as_ref()
                    .is_some_and(|entry| entry.state == TransactionState::Applied)
                || preview.files.is_empty()
                || preview
                    .files
                    .iter()
                    .any(|file| file.preflight_state != SourceState::Rewritten)
            {
                return Err(format!(
                    "bound rewrite is not intact and applied; promotion refused: {:?}; {}",
                    preview.status,
                    preview.errors.join("; ")
                ));
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn verify_bound_source(&self, state: &RolloutState) -> Result<(), String> {
        if state.rollback_plan_id.is_some() {
            return Err(
                "native transaction-bound source rollback is supported on Linux only".into(),
            );
        }
        Ok(())
    }

    pub fn load_or_init(&self) -> io::Result<RolloutState> {
        let store = self.open_store()?;
        self.load_or_init_locked(&store)
    }

    /// Persist a confidence observation against the current lifecycle state.
    /// Initialization and lifecycle transitions must use their admission and
    /// recovery methods, never this observation API. In particular, callers
    /// cannot declare restoration complete without executing native recovery,
    /// alter trust/binding/history fields, or replay an earlier rollout stage.
    pub fn persist(&self, state: &RolloutState) -> io::Result<()> {
        let store = self.open_store()?;
        let mut observed = self.load_existing(&store)?.ok_or_else(|| {
            invalid("initialize and admit the rollout before recording confidence observations")
        })?;
        observed.confidence_score = state.confidence_score;
        if observed != *state {
            return Err(invalid(
                "state observations may update only confidence; lifecycle state changed or update attempts to bypass promotion/recovery",
            ));
        }
        self.persist_locked(&store, state)
    }

    fn report(state: RolloutState, ok: bool, message: String) -> RolloutReport {
        let source_rollback = state
            .rollback_plan_id
            .as_ref()
            .zip(state.rollback_journal_sha256.as_ref())
            .map(|(id, pin)| SourceRollbackSummary {
                transaction_id: id.clone(),
                journal_sha256: pin.clone(),
                restoration_recorded: state.status == RolloutStatus::RolledBack,
            });
        let confidence_delta_summary = state.validation_confidence.as_ref().map(|vc| {
            let obs_bp = (vc.observed_match_rate * 10_000.0).round() as i64;
            let low_bp = (vc.wilson_lower_95 * 10_000.0).round() as i64;
            let high_bp = (vc.wilson_upper_95 * 10_000.0).round() as i64;
            let ceil_bp = (state.confidence_score * 10_000.0).round() as i64;
            RolloutConfidenceDeltaSummary {
                observed_match_rate_bp: obs_bp,
                wilson_lower_95_bp: low_bp,
                wilson_upper_95_bp: high_bp,
                uncertainty_width_95_bp: high_bp.saturating_sub(low_bp),
                operator_ceiling_bp: ceil_bp,
                delta_wilson_lower_vs_ceiling_bp: low_bp.saturating_sub(ceil_bp),
            }
        });
        RolloutReport {
            schema_version: ROLLOUT_REPORT_SCHEMA_VERSION.into(),
            command: "migrate.rollout".into(),
            ok,
            migration_id: state.migration_id,
            project_path: state.project_path,
            stage: state.current_stage,
            status: state.status,
            ramp_pct: state.ramp_pct,
            confidence_score: state.confidence_score,
            lockstep_verified: state.lockstep_verified,
            rollback_triggered: state.current_stage == RolloutStage::Aborted,
            source_rollback,
            validation_confidence: state.validation_confidence,
            confidence_delta_summary,
            deployment_sync: None,
            fleet_sync: None,
            message,
            history: state.history,
        }
    }

    pub fn status(&self) -> io::Result<RolloutReport> {
        let store = self.open_store()?;
        let state = self.load_or_init_locked(&store)?;
        let message = format!(
            "Rollout is in stage '{}' with status '{}'{}",
            state.current_stage,
            state.status,
            if state.current_stage == RolloutStage::Aborted && state.status == RolloutStatus::Failed
            {
                "; source restoration is not recorded as complete; retry rollback with the same migration ID"
            } else {
                ""
            }
        );
        let ok = !matches!(
            state.status,
            RolloutStatus::Failed | RolloutStatus::RolledBack
        );
        Ok(Self::report(state, ok, message))
    }

    pub fn promote(
        &self,
        config: &RolloutConfig,
        target_stage: Option<RolloutStage>,
        target_ramp_pct: Option<u8>,
    ) -> Result<RolloutReport, String> {
        if !config.min_confidence_score.is_finite()
            || !(0.0..=1.0).contains(&config.min_confidence_score)
            || !(1..=100).contains(&config.ramp_step_pct)
        {
            return Err(
                "rollout confidence must be finite and in [0,1]; ramp step must be in [1,100]"
                    .into(),
            );
        }
        let store = self.open_store().map_err(|e| e.to_string())?;
        let existing = self.load_existing(&store).map_err(|e| e.to_string())?;
        let initialize = existing.is_none();
        let mut state = match existing {
            Some(state) => state,
            None => self.prepare_initial_state().map_err(|e| e.to_string())?,
        };
        if state.current_stage == RolloutStage::Aborted || state.status == RolloutStatus::Failed {
            return Err(
                "cannot promote an aborted/rolled-back migration or one awaiting recovery".into(),
            );
        }
        let from_stage = state.current_stage;
        let next_stage = target_stage.unwrap_or(match from_stage {
            RolloutStage::Shadow => RolloutStage::Canary,
            RolloutStage::Canary => RolloutStage::Ramp,
            RolloutStage::Ramp if state.ramp_pct >= 100 => RolloutStage::Default,
            RolloutStage::Ramp => RolloutStage::Ramp,
            RolloutStage::Default => RolloutStage::Default,
            RolloutStage::Aborted => RolloutStage::Aborted,
        });
        if next_stage == RolloutStage::Aborted {
            return Err(
                "use the rollback action to abort; promotion cannot bypass source recovery".into(),
            );
        }
        if matches!(
            (from_stage, next_stage),
            (
                RolloutStage::Default,
                RolloutStage::Shadow | RolloutStage::Canary | RolloutStage::Ramp
            ) | (
                RolloutStage::Ramp,
                RolloutStage::Shadow | RolloutStage::Canary
            ) | (
                RolloutStage::Canary,
                RolloutStage::Shadow | RolloutStage::Canary
            )
        ) {
            return Err(
                "promotion cannot reverse or repeat a canary; use rollback for recovery".into(),
            );
        }
        // Invalid requests must fail before confidence-triggered restoration.
        // Force may waive a forward stage, not percentage bounds or recovery.
        if target_ramp_pct.is_some() && next_stage != RolloutStage::Ramp {
            return Err("ramp_pct applies only to the Ramp stage".into());
        }
        let new_ramp_pct = match next_stage {
            RolloutStage::Shadow => 0,
            RolloutStage::Canary => 5,
            RolloutStage::Ramp => {
                let pct = target_ramp_pct.unwrap_or_else(|| {
                    state.ramp_pct.saturating_add(config.ramp_step_pct).min(100)
                });
                if pct > 100 || pct <= state.ramp_pct {
                    return Err("ramp percentage must increase and cannot exceed 100%".into());
                }
                pct
            }
            RolloutStage::Default => 100,
            RolloutStage::Aborted => unreachable!(),
        };
        if !config.force {
            if next_stage == RolloutStage::Default && from_stage == RolloutStage::Shadow {
                return Err("cannot skip from Shadow directly to Default; requires Canary and Ramp validation".into());
            }
            if !matches!(
                (from_stage, next_stage),
                (
                    RolloutStage::Shadow,
                    RolloutStage::Shadow | RolloutStage::Canary
                ) | (RolloutStage::Canary, RolloutStage::Ramp)
                    | (RolloutStage::Ramp, RolloutStage::Ramp)
                    | (RolloutStage::Default, RolloutStage::Default)
            ) && !(from_stage == RolloutStage::Ramp
                && state.ramp_pct == 100
                && next_stage == RolloutStage::Default)
            {
                return Err(
                    "promotion must follow Shadow -> Canary -> Ramp 100% -> Default".into(),
                );
            }
        }
        // Invalid transition intent must not create an initial state or signed
        // revision. Once the request is coherent, retain the same initialization
        // and recovery ordering as every other admitted rollout operation.
        if initialize {
            self.persist_locked(&store, &state)
                .map_err(|e| e.to_string())?;
        }
        if !config.force && state.confidence_score < config.min_confidence_score {
            let reason = format!(
                "confidence score {:.2} is below minimum threshold {:.2}",
                state.confidence_score, config.min_confidence_score
            );
            if config.auto_rollback_on_failure
                && let Err(error) = self.rollback_locked(&store, state, &reason)
            {
                return Err(format!(
                    "{reason}; automatic rollback did not complete: {error}"
                ));
            }
            return Err(reason);
        }
        // Idempotent stage requests must still examine supplied evidence: a
        // completed rollout is not permission to ignore an authenticated FAIL.
        // Retain the original state so a passing no-op cannot rewrite history
        // or claim a new authorization without a state transition.
        let unchanged = (from_stage == next_stage
            && matches!(next_stage, RolloutStage::Shadow | RolloutStage::Default))
        .then(|| state.clone());
        if unchanged.is_some() && config.lockstep_report.is_none() {
            self.verify_bound_source(&state)?;
            return Ok(Self::report(
                state,
                true,
                "requested rollout stage already recorded; no transition performed".into(),
            ));
        }
        let mut evidence_note = None;
        // A previously verified decision cannot authorize a later promotion.
        // Source transaction validation remains independent of this evidence;
        // invalid supplied reports fail even if forced.
        match config.lockstep_report.as_deref() {
            Some(report_path) => {
                match assess_lockstep_evidence(&self.project_path, report_path)? {
                    LockstepEvidence::Passed(digest) => {
                        if !config.force && config.min_confidence_score > 0.0 {
                            return Err("single-entry lockstep evidence has no measured cohort confidence; use a captured Node/Bun/Franken project report with filesystem comparison, or explicitly set the confidence threshold to zero".into());
                        }
                        state.lockstep_verified = true;
                        state.validation_confidence = None;
                        evidence_note = Some(format!("lockstep evidence {digest}"));
                    }
                    LockstepEvidence::Measured(confidence) => {
                        if !config.force && confidence.wilson_lower_95 < config.min_confidence_score
                        {
                            // Too few successful observations is not a workload
                            // regression and must not authorize source recovery.
                            return Err(format!(
                                "insufficient cohort evidence: {}/{} matched, conditional Wilson lower bound {:.6} below {:.6}; rollout unchanged, no source restoration",
                                confidence.matched_tests,
                                confidence.total_tests,
                                confidence.wilson_lower_95,
                                config.min_confidence_score
                            ));
                        }
                        evidence_note = Some(format!(
                            "cohort evidence sha256:{}; {}/{} matched; conditional Wilson 95% [{:.6},{:.6}]; independent sampling not verified{}",
                            confidence.evidence_sha256,
                            confidence.matched_tests,
                            confidence.total_tests,
                            confidence.wilson_lower_95,
                            confidence.wilson_upper_95,
                            if config.force {
                                "; forced admission threshold override"
                            } else {
                                ""
                            }
                        ));
                        state.lockstep_verified = true;
                        state.validation_confidence = Some(confidence);
                    }
                    LockstepEvidence::Regressed(reason) if config.min_confidence_score > 0.0 => {
                        return Err(format!(
                            "{reason}; unsigned legacy evidence cannot authorize automatic source restoration; use an authenticated cohort or explicit rollback"
                        ));
                    }
                    LockstepEvidence::Regressed(reason)
                    | LockstepEvidence::AuthenticatedRegression(reason) => {
                        if config.auto_rollback_on_failure && !config.force {
                            state.lockstep_verified = false;
                            state.validation_confidence = None;
                            return match self.rollback_locked(&store, state, &reason) {
                                Ok(report) => Err(format!("{reason}; {}", report.message)),
                                Err(error) => Err(format!(
                                    "{reason}; automatic rollback did not complete: {error}"
                                )),
                            };
                        }
                        return Err(reason);
                    }
                }
            }
            None if config.require_lockstep_evidence && !config.force => {
                return Err("promotion requires lockstep evidence: measure captured Node/Bun/Franken project tests with filesystem comparison and pass --lockstep-report /outside/project/cohort.json; see docs/migration_rollout_source_recovery.md".into());
            }
            None => {
                state.lockstep_verified = false;
                state.validation_confidence = None;
            }
        }
        // Successful progression still requires the exact admitted candidate.
        // Recovery checks its own pinned transaction and preserves conflicting
        // user edits, so a failed recovery remains durably aborted/retryable.
        self.verify_bound_source(&state)?;
        if let Some(unchanged) = unchanged {
            return Ok(Self::report(unchanged, true,
                "requested rollout stage already recorded; supplied evidence validated; no transition performed".into()));
        }
        let mut reason = if from_stage == next_stage && next_stage == RolloutStage::Ramp {
            format!("stepped rollout ramp to {new_ramp_pct}%")
        } else {
            format!("promoted from {from_stage} to {next_stage}")
        };
        if let Some(note) = evidence_note {
            reason.push_str("; ");
            reason.push_str(&note);
        } else {
            reason.push_str(if config.force {
                "; forced without lockstep evidence"
            } else {
                "; explicit configuration permits unverified promotion"
            });
        }
        let now = chrono::Utc::now().to_rfc3339();
        let mut promote_event = RolloutTransitionEvent {
            from_stage,
            to_stage: next_stage,
            action: "promote".into(),
            reason: reason.clone(),
            timestamp_utc: now.clone(),
            confidence_score: state.confidence_score,
            ramp_pct: new_ramp_pct,
            receipt_signature: Some(state.digest()),
            transition_ed25519_signature: None,
            signer_public_key_hex: None,
        };
        store
            .sign_transition(&state.migration_id, &mut promote_event)
            .map_err(|e| e.to_string())?;
        state.history.push(promote_event);
        state.current_stage = next_stage;
        state.ramp_pct = new_ramp_pct;
        state.status = if next_stage == RolloutStage::Default {
            RolloutStatus::Completed
        } else {
            RolloutStatus::Active
        };
        state.updated_at = now;
        self.persist_locked(&store, &state)
            .map_err(|e| e.to_string())?;
        Ok(Self::report(state, true, reason))
    }

    /// Stop local rollout progression and restore the explicitly bound native
    /// transaction, if any. There is no shell command or latest-ID inference.
    pub fn rollback(&self, reason: &str) -> Result<RolloutReport, String> {
        let store = self.open_store().map_err(|e| e.to_string())?;
        let state = self
            .load_or_init_locked(&store)
            .map_err(|e| e.to_string())?;
        self.rollback_locked(&store, state, reason)
    }

    fn rollback_locked(
        &self,
        store: &Store,
        mut state: RolloutState,
        reason: &str,
    ) -> Result<RolloutReport, String> {
        if reason.len() > 4096 {
            return Err("rollback reason exceeds 4096 bytes".into());
        }
        if state.current_stage == RolloutStage::Aborted && state.status == RolloutStatus::RolledBack
        {
            let message = if state.rollback_plan_id.is_some() {
                "Source rollback already recorded; current files were not changed or re-certified"
            } else {
                "Rollout already aborted; no source files restored (no transaction bound)"
            };
            return Ok(Self::report(state, true, message.into()));
        }
        // Persist a failed/aborted intent FIRST. This forbids promotion after a
        // crash, and retry retains the exact original binding. Native recovery
        // then owns its own per-file durable write-ahead journal.
        if !(state.current_stage == RolloutStage::Aborted && state.status == RolloutStatus::Failed)
        {
            let now = chrono::Utc::now().to_rfc3339();
            let mut event = RolloutTransitionEvent {
                from_stage: state.current_stage,
                to_stage: RolloutStage::Aborted,
                action: "rollback_started".into(),
                reason: reason.into(),
                timestamp_utc: now.clone(),
                confidence_score: state.confidence_score,
                ramp_pct: 0,
                receipt_signature: Some(state.digest()),
                transition_ed25519_signature: None,
                signer_public_key_hex: None,
            };
            store
                .sign_transition(&state.migration_id, &mut event)
                .map_err(|e| e.to_string())?;
            state.current_stage = RolloutStage::Aborted;
            state.status = RolloutStatus::Failed;
            state.ramp_pct = 0;
            state.lockstep_verified = false;
            state.validation_confidence = None;
            state.updated_at = now;
            state.history.push(event);
            self.persist_locked(store, &state)
                .map_err(|e| e.to_string())?;
        }
        let restoration = self.restore_bound_source(&state)?;
        let now = chrono::Utc::now().to_rfc3339();
        let mut event = RolloutTransitionEvent {
            from_stage: RolloutStage::Aborted,
            to_stage: RolloutStage::Aborted,
            action: "rollback".into(),
            reason: format!("{restoration}; {reason}"),
            timestamp_utc: now.clone(),
            confidence_score: state.confidence_score,
            ramp_pct: 0,
            receipt_signature: Some(state.digest()),
            transition_ed25519_signature: None,
            signer_public_key_hex: None,
        };
        store
            .sign_transition(&state.migration_id, &mut event)
            .map_err(|e| e.to_string())?;
        state.status = RolloutStatus::RolledBack;
        state.updated_at = now;
        state.history.push(event);
        // If this final write fails, the durable intent stays retryable. The
        // native completed receipt makes the next restore idempotent.
        self.persist_locked(store, &state).map_err(|e| {
            format!("{restoration}; completion state not persisted; retry rollback: {e}")
        })?;
        Ok(Self::report(
            state,
            true,
            format!("{restoration}; {reason}"),
        ))
    }

    #[cfg(target_os = "linux")]
    fn restore_bound_source(&self, state: &RolloutState) -> Result<String, String> {
        use super::rollback::RollbackStatus;
        let (Some(id), Some(pin)) = (&state.rollback_plan_id, &state.rollback_journal_sha256)
        else {
            return Ok("Rollout aborted; no source files restored (no transaction bound)".into());
        };
        let report = super::rollback::run_pinned(&self.project_path, id, pin, true);
        match report.status {
            RollbackStatus::RolledBack => Ok(format!(
                "Restored native rewrite {id}; journal_sha256={pin}; files={}",
                report.files.len()
            )),
            RollbackStatus::AlreadyRolledBack => Ok(format!(
                "Native rewrite {id} restoration already recorded; current files were not changed or re-certified"
            )),
            _ => {
                let details = report
                    .errors
                    .iter()
                    .map(String::as_str)
                    .chain(report.files.iter().filter_map(|file| file.error.as_deref()))
                    .collect::<Vec<_>>()
                    .join("; ");
                Err(format!(
                    "native source rollback {id} did not complete ({:?}); rollout remains aborted/failed; preserve journals and resolve conflicts, then retry the same migration ID: {details}",
                    report.status
                ))
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn restore_bound_source(&self, state: &RolloutState) -> Result<String, String> {
        self.verify_bound_source(state)?;
        Ok("Rollout aborted; no source files restored (no transaction bound)".into())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rollout_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_node::runtime::nversion_oracle::{
        BoundaryScope, RuntimeEntry, RuntimeOracle,
    };
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn write_lockstep_report(dir: &Path, input: &[u8], diverge: bool) -> PathBuf {
        let mut oracle = RuntimeOracle::new("rollout-test-trace", 100);
        for (id, is_reference) in [("node", true), ("franken-node", false)] {
            oracle
                .register_runtime(RuntimeEntry {
                    runtime_id: id.to_string(),
                    runtime_name: id.to_string(),
                    version: "test".to_string(),
                    is_reference,
                })
                .unwrap();
        }
        let mut outputs = BTreeMap::new();
        outputs.insert("node".to_string(), b"hello\n".to_vec());
        outputs.insert(
            "franken-node".to_string(),
            if diverge {
                b"goodbye\n".to_vec()
            } else {
                b"hello\n".to_vec()
            },
        );
        let check = oracle
            .run_cross_check("check-1", BoundaryScope::IO, input, &outputs)
            .unwrap();
        if let Some(frankenengine_node::runtime::nversion_oracle::CheckOutcome::Diverge {
            outputs: div_outputs,
        }) = check.outcome
        {
            oracle.classify_divergence(
                "div-1",
                "check-1",
                BoundaryScope::IO,
                frankenengine_node::runtime::nversion_oracle::RiskTier::High,
                &div_outputs,
            );
        }
        let report = oracle.generate_report(0);
        let path = dir.join(if diverge {
            "lockstep-diverged.json"
        } else {
            "lockstep.json"
        });
        fs::write(&path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        path
    }

    fn project_with_manifest(dir: &Path) -> Vec<u8> {
        let manifest = br#"{"name":"rollout-fixture","version":"1.0.0"}"#.to_vec();
        fs::write(dir.join("package.json"), &manifest).unwrap();
        manifest
    }

    #[test]
    fn declared_pass_requires_complete_consistent_oracle_records() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let path = write_lockstep_report(root.path(), &input, false);
        assert!(verify_lockstep_evidence(root.path(), &path).is_ok());
        let original: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for mutation in 0..8 {
            let mut report = original.clone();
            match mutation {
                0 => report["schema_version"] = "unknown".into(),
                1 => report["trace_id"] = "".into(),
                2 => report["checks"][0]["outcome"] = serde_json::Value::Null,
                3 => report["checks"][0]["trace_id"] = "foreign-trace".into(),
                4 => report["checks"][0]["check_id"] = "".into(),
                5 => {
                    let repeated = report["checks"][0].clone();
                    report["checks"].as_array_mut().unwrap().push(repeated);
                }
                6 => report["runtimes"]["node"]["runtime_id"] = "different-id".into(),
                7 => report["runtimes"]["franken-node"]["runtime_name"] = "node".into(),
                _ => unreachable!(),
            }
            fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
            assert!(
                verify_lockstep_evidence(root.path(), &path).is_err(),
                "{mutation}"
            );
        }
    }

    #[test]
    fn divergent_or_unfinished_checks_cannot_be_hidden_by_a_pass_summary() {
        use frankenengine_node::runtime::nversion_oracle::{DivergenceReport, OracleVerdict};
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let path = write_lockstep_report(root.path(), &input, true);
        let mut report: DivergenceReport =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        report.verdict = OracleVerdict::Pass;
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        assert!(verify_lockstep_evidence(root.path(), &path).is_err());
        report.divergences.clear();
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        assert!(verify_lockstep_evidence(root.path(), &path).is_err());
    }

    #[test]
    fn every_promotion_rechecks_evidence_and_current_input_after_restart() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let manager = RolloutManager::new(root.path(), Some("fresh-evidence"));
        let config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, false)),
            min_confidence_score: 0.0, // Isolate the legacy input/evidence gate.
            ..RolloutConfig::default()
        };
        manager.promote(&config, None, None).unwrap();
        let canary = manager.load_or_init().unwrap();
        let restarted = RolloutManager::new(root.path(), Some("fresh-evidence"));
        assert!(
            restarted
                .promote(&RolloutConfig::default(), None, None)
                .is_err()
        );
        assert_eq!(restarted.load_or_init().unwrap(), canary);
        fs::write(root.path().join("package.json"), br#"{"name":"changed"}"#).unwrap();
        assert!(restarted.promote(&config, None, None).is_err());
        assert_eq!(restarted.load_or_init().unwrap(), canary);
    }

    #[test]
    fn forced_followup_clears_old_verification_but_cannot_admit_a_bad_report() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let manager = RolloutManager::new(root.path(), Some("forced-followup"));
        let mut config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, false)),
            min_confidence_score: 0.0,
            ..RolloutConfig::default()
        };
        manager.promote(&config, None, None).unwrap();
        let before = manager.load_or_init().unwrap();
        config.force = true;
        config.lockstep_report = Some(write_lockstep_report(root.path(), &input, true));
        assert!(manager.promote(&config, None, None).is_err());
        assert_eq!(manager.load_or_init().unwrap(), before);
        config.lockstep_report = None;
        let report = manager.promote(&config, None, None).unwrap();
        assert!(!report.lockstep_verified);
        assert!(report.message.contains("forced without lockstep evidence"));
        assert_eq!(report.history.len(), 2);
    }

    #[test]
    fn explicit_unverified_policy_does_not_inherit_a_verified_flag() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let manager = RolloutManager::new(root.path(), Some("unverified-policy"));
        manager
            .promote(
                &RolloutConfig {
                    lockstep_report: Some(write_lockstep_report(root.path(), &input, false)),
                    min_confidence_score: 0.0,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let report = manager
            .promote(
                &RolloutConfig {
                    require_lockstep_evidence: false,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        assert!(!report.lockstep_verified);
        assert!(
            report
                .message
                .contains("configuration permits unverified promotion")
        );
        assert!(!report.message.contains("forced"));
    }

    #[test]
    fn unreadable_or_oversized_inputs_cannot_fall_back_to_empty_or_path_bytes() {
        let root = tempdir().unwrap();
        let path =
            write_lockstep_report(root.path(), root.path().to_string_lossy().as_bytes(), false);
        assert!(verify_lockstep_evidence(root.path(), &path).is_err());
        let input = File::create(root.path().join("package.json")).unwrap();
        input.set_len(MAX_LOCKSTEP_REPORT_BYTES + 1).unwrap();
        assert!(verify_lockstep_evidence(root.path(), &path).is_err());
        assert!(read_lockstep_file(root.path()).is_err());
        let report = File::create(&path).unwrap();
        report.set_len(MAX_LOCKSTEP_REPORT_BYTES + 1).unwrap();
        assert!(verify_lockstep_evidence(root.path(), &path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_evidence_is_rejected_before_reading_its_target() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let path = write_lockstep_report(root.path(), &input, false);
        let link = root.path().join("linked-report");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(verify_lockstep_evidence(root.path(), &link).is_err());
        assert!(verify_lockstep_evidence(root.path(), &path).is_ok());
    }

    #[test]
    fn leaving_shadow_without_lockstep_evidence_fails_closed() {
        let dir = tempdir().unwrap();
        project_with_manifest(dir.path());
        let mgr = RolloutManager::new(dir.path(), Some("mig-evidence-01"));
        let err = mgr
            .promote(&RolloutConfig::default(), None, None)
            .unwrap_err();
        assert!(err.contains("requires lockstep evidence"), "{err}");
        assert_eq!(
            mgr.load_or_init().unwrap().current_stage,
            RolloutStage::Shadow
        );
    }

    #[test]
    fn diverged_or_foreign_lockstep_report_is_rejected() {
        let dir = tempdir().unwrap();
        let manifest = project_with_manifest(dir.path());
        let mgr = RolloutManager::new(dir.path(), Some("mig-evidence-02"));
        let diverged = write_lockstep_report(dir.path(), &manifest, true);
        let cfg = RolloutConfig {
            lockstep_report: Some(diverged),
            auto_rollback_on_failure: false,
            ..RolloutConfig::default()
        };
        let err = mgr.promote(&cfg, None, None).unwrap_err();
        assert!(err.contains("not Pass"), "{err}");
        let foreign = write_lockstep_report(dir.path(), b"{\"name\":\"other-project\"}", false);
        let cfg = RolloutConfig {
            lockstep_report: Some(foreign),
            ..RolloutConfig::default()
        };
        let err = mgr.promote(&cfg, None, None).unwrap_err();
        assert!(err.contains("different input"), "{err}");
        assert!(!mgr.load_or_init().unwrap().lockstep_verified);
    }

    #[test]
    fn forced_promotion_never_claims_lockstep_verification() {
        let dir = tempdir().unwrap();
        project_with_manifest(dir.path());
        let mgr = RolloutManager::new(dir.path(), Some("mig-evidence-03"));
        let cfg = RolloutConfig {
            force: true,
            ..RolloutConfig::default()
        };
        let report = mgr.promote(&cfg, None, None).unwrap();
        assert_eq!(report.stage, RolloutStage::Canary);
        assert!(!report.lockstep_verified);
        assert!(report.message.contains("forced without lockstep evidence"));
    }

    #[test]
    fn fresh_rollout_initializes_in_shadow_stage() {
        let dir = tempdir().unwrap();
        let mgr = RolloutManager::new(dir.path(), Some("mig-test-01"));
        let state = mgr.load_or_init().unwrap();
        assert_eq!(state.migration_id, "mig-test-01");
        assert_eq!(state.current_stage, RolloutStage::Shadow);
        assert_eq!(state.status, RolloutStatus::Pending);
        assert_eq!(state.ramp_pct, 0);
        assert_eq!(state.confidence_score, 1.0);
    }

    #[test]
    fn promotion_advances_through_stages() {
        let dir = tempdir().unwrap();
        let manifest = project_with_manifest(dir.path());
        let mgr = RolloutManager::new(dir.path(), Some("mig-test-02"));
        let cfg = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(dir.path(), &manifest, false)),
            min_confidence_score: 0.0,
            ..RolloutConfig::default()
        };
        let rep1 = mgr.promote(&cfg, None, None).unwrap();
        assert_eq!(rep1.stage, RolloutStage::Canary);
        assert_eq!(rep1.ramp_pct, 5);
        assert!(rep1.lockstep_verified);
        assert!(rep1.message.contains("lockstep evidence sha256:"));
        let rep2 = mgr.promote(&cfg, None, None).unwrap();
        assert_eq!(rep2.stage, RolloutStage::Ramp);
        assert_eq!(rep2.ramp_pct, 30);
        let rep3 = mgr.promote(&cfg, None, None).unwrap();
        assert_eq!(rep3.stage, RolloutStage::Ramp);
        assert_eq!(rep3.ramp_pct, 55);
        let rep4 = mgr
            .promote(&cfg, Some(RolloutStage::Ramp), Some(100))
            .unwrap();
        assert_eq!(rep4.stage, RolloutStage::Ramp);
        assert_eq!(rep4.ramp_pct, 100);
        let rep5 = mgr.promote(&cfg, None, None).unwrap();
        assert_eq!(rep5.stage, RolloutStage::Default);
        assert_eq!(rep5.status, RolloutStatus::Completed);
        assert_eq!(rep5.ramp_pct, 100);
    }

    #[test]
    fn direct_skip_from_shadow_to_default_fails_without_force() {
        let dir = tempdir().unwrap();
        let mgr = RolloutManager::new(dir.path(), Some("mig-test-03"));
        let err = mgr
            .promote(&RolloutConfig::default(), Some(RolloutStage::Default), None)
            .unwrap_err();
        assert!(err.contains("cannot skip from Shadow directly to Default"));
    }

    #[test]
    fn invalid_initial_promotion_does_not_persist_an_admission() {
        for (stage, percentage, force) in [
            (Some(RolloutStage::Default), None, false),
            (Some(RolloutStage::Ramp), Some(25), false),
            (Some(RolloutStage::Aborted), None, true),
            (Some(RolloutStage::Canary), Some(25), true),
            (Some(RolloutStage::Ramp), Some(0), true),
            (Some(RolloutStage::Ramp), Some(101), true),
            (None, Some(25), true),
        ] {
            let dir = tempdir().unwrap();
            let mgr = RolloutManager::new(dir.path(), Some("invalid-intent"));
            let config = RolloutConfig {
                force,
                ..RolloutConfig::default()
            };
            assert!(
                mgr.promote(&config, stage, percentage).is_err(),
                "{stage:?} {percentage:?}"
            );
            assert!(
                !dir.path()
                    .join(".franken-node/state/rollout/invalid-intent.json")
                    .exists(),
                "a rejected transition must not become a durable rollout admission"
            );
        }
    }

    #[test]
    fn low_confidence_triggers_rollback() {
        let dir = tempdir().unwrap();
        let mgr = RolloutManager::new(dir.path(), Some("mig-test-04"));
        let mut state = mgr.load_or_init().unwrap();
        state.confidence_score = 0.50;
        mgr.persist(&state).unwrap();
        let err = mgr
            .promote(&RolloutConfig::default(), None, None)
            .unwrap_err();
        assert!(err.contains("confidence score 0.50 is below minimum threshold"));
        let status = mgr.status().unwrap();
        assert_eq!(status.stage, RolloutStage::Aborted);
        assert_eq!(status.status, RolloutStatus::RolledBack);
        assert!(status.rollback_triggered);
        assert!(status.source_rollback.is_none());
    }

    #[test]
    fn restart_safe_idempotency_preserves_state() {
        let dir = tempdir().unwrap();
        let manifest = project_with_manifest(dir.path());
        let mgr1 = RolloutManager::new(dir.path(), Some("mig-test-05"));
        let cfg = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(dir.path(), &manifest, false)),
            min_confidence_score: 0.0,
            ..RolloutConfig::default()
        };
        mgr1.promote(&cfg, None, None).unwrap();
        let mgr2 = RolloutManager::new(dir.path(), Some("mig-test-05"));
        let status = mgr2.status().unwrap();
        assert_eq!(status.stage, RolloutStage::Canary);
        assert_eq!(status.ramp_pct, 5);
        assert_eq!(status.history.len(), 1);
    }

    #[test]
    fn human_report_rendering() {
        let rep = RolloutReport {
            schema_version: ROLLOUT_REPORT_SCHEMA_VERSION.to_string(),
            command: "migrate.rollout".to_string(),
            ok: true,
            migration_id: "mig-test-render".to_string(),
            project_path: "/test/project".to_string(),
            stage: RolloutStage::Canary,
            status: RolloutStatus::Active,
            ramp_pct: 5,
            confidence_score: 0.98,
            lockstep_verified: true,
            rollback_triggered: false,
            validation_confidence: None,
            confidence_delta_summary: None,
            source_rollback: None,
            deployment_sync: None,
            fleet_sync: None,
            message: "canary running smoothly".to_string(),
            history: vec![],
        };
        let human = rep.render_human();
        assert!(human.contains("mig-test-render"));
        assert!(human.contains("Canary"));
        assert!(human.contains("98.00%"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observations_cannot_forge_completed_native_restoration() {
        use super::super::rewrite_transaction::{Edit, RewriteTransaction};
        use super::super::rollback::{self, RollbackStatus};
        let root = tempdir().unwrap();
        fs::write(root.path().join("app.js"), b"original").unwrap();
        RewriteTransaction::open(root.path())
            .unwrap()
            .apply(&[Edit {
                path: "app.js",
                before: b"original",
                after: b"rewritten",
            }])
            .unwrap();
        let history = rollback::run(root.path(), None, false);
        assert_eq!(history.status, RollbackStatus::History);
        let id = &history.history[0].transaction_id;
        let manager = RolloutManager::new(root.path(), Some(id));
        let before = manager.load_or_init().unwrap();
        let mut forged = before.clone();
        forged.current_stage = RolloutStage::Aborted;
        forged.status = RolloutStatus::RolledBack;
        forged.ramp_pct = 0;
        let error = manager.persist(&forged).unwrap_err();
        assert!(error.to_string().contains("only confidence"));
        assert_eq!(manager.load_or_init().unwrap(), before);
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"rewritten");
        assert!(
            !manager
                .status()
                .unwrap()
                .source_rollback
                .unwrap()
                .restoration_recorded
        );
        let restored = manager.rollback("actual restoration required").unwrap();
        assert!(restored.source_rollback.unwrap().restoration_recorded);
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"original");
    }

    #[test]
    fn stale_confidence_observation_cannot_overwrite_a_newer_promotion() {
        let root = tempdir().unwrap();
        let manager = RolloutManager::new(root.path(), Some("mig-stale-observation"));
        let mut stale = manager.load_or_init().unwrap();
        let config = RolloutConfig {
            force: true,
            ..RolloutConfig::default()
        };
        manager.promote(&config, None, None).unwrap();
        let promoted = manager.load_or_init().unwrap();
        stale.confidence_score = 0.2;
        assert!(manager.persist(&stale).is_err());
        assert_eq!(manager.load_or_init().unwrap(), promoted);
        let mut fresh = promoted;
        fresh.confidence_score = 0.75;
        manager.persist(&fresh).unwrap();
        assert_eq!(manager.load_or_init().unwrap(), fresh);
    }

    #[test]
    fn observations_cannot_replace_trust_fields_or_transition_history() {
        let root = tempdir().unwrap();
        let manager = RolloutManager::new(root.path(), Some("mig-observation-fields"));
        let original = manager.load_or_init().unwrap();
        let mut forged = original.clone();
        forged.lockstep_verified = true;
        assert!(manager.persist(&forged).is_err());
        let mut forged = original.clone();
        forged.updated_at = "forged timestamp".into();
        assert!(manager.persist(&forged).is_err());
        let mut forged = original.clone();
        forged.history.push(RolloutTransitionEvent {
            from_stage: RolloutStage::Shadow,
            to_stage: RolloutStage::Default,
            action: "promote".into(),
            reason: "not executed".into(),
            timestamp_utc: original.updated_at.clone(),
            confidence_score: 1.0,
            ramp_pct: 100,
            receipt_signature: None,
            transition_ed25519_signature: None,
            signer_public_key_hex: None,
        });
        assert!(manager.persist(&forged).is_err());
        assert_eq!(manager.load_or_init().unwrap(), original);
    }

    #[test]
    fn confidence_observations_require_the_initialization_admission_path() {
        let root = tempdir().unwrap();
        let manager = RolloutManager::new(root.path(), Some("mig-init-observation"));
        let state = RolloutState::new(
            "mig-init-observation".into(),
            root.path().to_string_lossy().into_owned(),
        );
        assert!(
            manager
                .persist(&state)
                .unwrap_err()
                .to_string()
                .contains("initialize")
        );
        assert!(
            !root
                .path()
                .join(".franken-node/state/rollout/mig-init-observation.json")
                .exists()
        );
        let mut admitted = manager.load_or_init().unwrap();
        admitted.confidence_score = 0.6;
        manager.persist(&admitted).unwrap();
        assert_eq!(manager.load_or_init().unwrap(), admitted);
    }

    #[test]
    fn force_cannot_reverse_stages_repeat_canaries_or_reduce_the_ramp() {
        let root = tempdir().unwrap();
        let manager = RolloutManager::new(root.path(), Some("force-bounds"));
        let config = RolloutConfig {
            force: true,
            ..RolloutConfig::default()
        };
        manager.promote(&config, None, None).unwrap();
        let canary = manager.load_or_init().unwrap();
        for stage in [
            RolloutStage::Shadow,
            RolloutStage::Canary,
            RolloutStage::Aborted,
        ] {
            assert!(manager.promote(&config, Some(stage), None).is_err());
            assert_eq!(manager.load_or_init().unwrap(), canary);
        }
        manager.promote(&config, None, None).unwrap();
        let ramp = manager.load_or_init().unwrap();
        for pct in [0, 1, ramp.ramp_pct, 101, 255] {
            assert!(
                manager
                    .promote(&config, Some(RolloutStage::Ramp), Some(pct))
                    .is_err()
            );
            assert_eq!(manager.load_or_init().unwrap(), ramp);
        }
        manager
            .promote(&config, Some(RolloutStage::Default), None)
            .unwrap();
        let completed = manager.load_or_init().unwrap();
        for stage in [
            RolloutStage::Shadow,
            RolloutStage::Canary,
            RolloutStage::Ramp,
        ] {
            assert!(manager.promote(&config, Some(stage), None).is_err());
            assert_eq!(manager.load_or_init().unwrap(), completed);
        }
    }

    #[test]
    fn malformed_state_stage_status_and_percentage_fail_before_progression() {
        let root = tempdir().unwrap();
        let manager = RolloutManager::new(root.path(), Some("inconsistent-stage"));
        let original = manager.load_or_init().unwrap();
        for (stage, status, pct) in [
            (RolloutStage::Shadow, RolloutStatus::Pending, 5),
            (RolloutStage::Canary, RolloutStatus::Active, 1),
            (RolloutStage::Ramp, RolloutStatus::Active, 0),
            (RolloutStage::Default, RolloutStatus::Active, 100),
            (RolloutStage::Default, RolloutStatus::Completed, 99),
        ] {
            let mut invalid = original.clone();
            invalid.current_stage = stage;
            invalid.status = status;
            invalid.ramp_pct = pct;
            let raw = serde_json::to_vec(&invalid).unwrap();
            {
                let store = manager.open_store().unwrap();
                store.write(&manager.state_name(), &raw).unwrap();
            }
            assert!(manager.load_or_init().is_err());
            assert!(
                manager
                    .promote(
                        &RolloutConfig {
                            force: true,
                            ..RolloutConfig::default()
                        },
                        None,
                        None
                    )
                    .is_err()
            );
            let store = manager.open_store().unwrap();
            assert_eq!(store.read(&manager.state_name()).unwrap().unwrap(), raw);
        }
    }

    #[cfg(unix)]
    #[test]
    fn store_and_recovery_keep_the_original_project_when_its_alias_is_retargeted() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let alias = root.path().join("alias");
        symlink(&first, &alias).unwrap();
        let manager = RolloutManager::new(&alias, Some("pinned-project"));
        fs::rename(&alias, root.path().join("original-alias")).unwrap();
        symlink(&second, &alias).unwrap();
        let state = manager.load_or_init().unwrap();
        assert_eq!(
            PathBuf::from(&state.project_path),
            first.canonicalize().unwrap()
        );
        assert!(
            first
                .join(".franken-node/state/rollout/pinned-project.json")
                .is_file()
        );
        assert!(!second.join(".franken-node").exists());
    }

    #[cfg(target_os = "linux")]
    fn applied_regression_project() -> (tempfile::TempDir, String, Vec<u8>) {
        use super::super::rewrite_transaction::{Edit, RewriteTransaction};
        use super::super::rollback::{self, TransactionState};
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        fs::write(root.path().join("app.js"), b"original").unwrap();
        RewriteTransaction::open(root.path())
            .unwrap()
            .apply(&[Edit {
                path: "app.js",
                before: b"original",
                after: b"candidate",
            }])
            .unwrap();
        let history = rollback::run(root.path(), None, false);
        let id = history
            .history
            .iter()
            .find(|entry| entry.state == TransactionState::Applied)
            .unwrap()
            .transaction_id
            .clone();
        (root, id, input)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_ramp_requests_cannot_trigger_automatic_recovery_side_effects() {
        let (root, id, _) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let mut low_confidence = manager.load_or_init().unwrap();
        low_confidence.confidence_score = 0.5;
        manager.persist(&low_confidence).unwrap();
        for pct in [0, 255] {
            let error = manager
                .promote(
                    &RolloutConfig::default(),
                    Some(RolloutStage::Ramp),
                    Some(pct),
                )
                .unwrap_err();
            assert!(error.contains("percentage"), "{error}");
            assert_eq!(manager.load_or_init().unwrap(), low_confidence);
            assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"candidate");
        }
        let error = manager
            .promote(&RolloutConfig::default(), None, None)
            .unwrap_err();
        assert!(error.contains("below minimum threshold"), "{error}");
        assert_eq!(manager.status().unwrap().status, RolloutStatus::RolledBack);
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"original");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn blocking_current_evidence_restores_the_bound_native_transaction() {
        let (root, id, input) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        let mut config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, false)),
            min_confidence_score: 0.0,
            ..RolloutConfig::default()
        };
        manager.promote(&config, None, None).unwrap();
        config.lockstep_report = Some(write_lockstep_report(root.path(), &input, true));
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(
            error.contains("not Pass") && error.contains("Restored native rewrite"),
            "{error}"
        );
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"original");
        let reopened = RolloutManager::new(root.path(), Some(&id));
        let state = reopened.load_or_init().unwrap();
        assert_eq!(state.current_stage, RolloutStage::Aborted);
        assert_eq!(state.status, RolloutStatus::RolledBack);
        assert!(!state.lockstep_verified);
        assert_eq!(state.history.len(), 3);
        assert!(state.history[1].reason.contains("evidence sha256:"));
        assert_eq!(state.history[1].action, "rollback_started");
        assert!(
            reopened
                .status()
                .unwrap()
                .source_rollback
                .unwrap()
                .restoration_recorded
        );
        assert!(
            reopened
                .promote(
                    &RolloutConfig {
                        force: true,
                        ..config
                    },
                    None,
                    None
                )
                .is_err()
        );
        fs::write(root.path().join("app.js"), b"later work").unwrap();
        reopened.rollback("retry completed recovery").unwrap();
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"later work");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incomplete_foreign_or_inconsistent_reports_never_restore_sources() {
        let (root, id, input) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let before = manager.load_or_init().unwrap();
        let path = write_lockstep_report(root.path(), &input, true);
        let original: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for mutation in 0..10 {
            let mut changed = original.clone();
            match mutation {
                0 => changed["checks"][0]["input"] = serde_json::json!([0]),
                1 => changed["verdict"] = "Pass".into(),
                2 => changed["checks"][0]["outcome"] = serde_json::Value::Null,
                3 => {
                    changed["checks"][0]["outcome"]["Diverge"]["outputs"]
                        .as_object_mut()
                        .unwrap()
                        .remove("node");
                }
                4 => changed["divergences"] = serde_json::json!([]),
                5 => changed["divergences"][0]["runtime_outputs"]["node"] = serde_json::json!([1]),
                6 => {
                    changed["verdict"]["BlockRelease"]["blocking_divergence_ids"] =
                        serde_json::json!(["unknown"])
                }
                7 => changed["divergences"][0]["resolved"] = true.into(),
                8 => changed["checks"][0]["trace_id"] = "foreign".into(),
                9 => {
                    let mut omitted = changed["divergences"][0].clone();
                    omitted["divergence_id"] = "omitted-blocker".into();
                    changed["divergences"].as_array_mut().unwrap().push(omitted);
                }
                _ => unreachable!(),
            }
            fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
            let config = RolloutConfig {
                lockstep_report: Some(path.clone()),
                ..RolloutConfig::default()
            };
            assert!(manager.promote(&config, None, None).is_err(), "{mutation}");
            assert_eq!(manager.load_or_init().unwrap(), before, "{mutation}");
            assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"candidate");
        }
        fs::write(&path, b"not JSON").unwrap();
        assert!(
            manager
                .promote(
                    &RolloutConfig {
                        lockstep_report: Some(path),
                        ..RolloutConfig::default()
                    },
                    None,
                    None
                )
                .is_err()
        );
        assert_eq!(manager.load_or_init().unwrap(), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reference_disagreement_and_receipt_review_do_not_authorize_restoration() {
        let (root, id, input) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let before = manager.load_or_init().unwrap();
        let path = write_lockstep_report(root.path(), &input, true);
        let original: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut changed = original.clone();
        changed["runtimes"]["bun"] = serde_json::json!({"runtime_id":"bun", "runtime_name":"bun", "version":"test", "is_reference":true});
        changed["checks"][0]["outcome"]["Diverge"]["outputs"]["bun"] = serde_json::json!([7]);
        changed["divergences"][0]["runtime_outputs"]["bun"] = serde_json::json!([7]);
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        let config = RolloutConfig {
            lockstep_report: Some(path.clone()),
            ..RolloutConfig::default()
        };
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(error.contains("reference runtimes disagree"), "{error}");
        assert_eq!(manager.load_or_init().unwrap(), before);
        let mut changed = original;
        changed["divergences"][0]["risk_tier"] = "Low".into();
        changed["verdict"] =
            serde_json::json!({"RequiresReceipt":{"pending_divergence_ids":["div-1"]}});
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(error.contains("policy receipt required"), "{error}");
        assert_eq!(manager.load_or_init().unwrap(), before);
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"candidate");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regression_recovery_respects_explicit_disable_and_force_without_claiming_pass() {
        for force in [false, true] {
            let (root, id, input) = applied_regression_project();
            let manager = RolloutManager::new(root.path(), Some(&id));
            manager
                .promote(
                    &RolloutConfig {
                        force: true,
                        ..RolloutConfig::default()
                    },
                    None,
                    None,
                )
                .unwrap();
            let before = manager.load_or_init().unwrap();
            let config = RolloutConfig {
                force,
                auto_rollback_on_failure: force,
                lockstep_report: Some(write_lockstep_report(root.path(), &input, true)),
                ..RolloutConfig::default()
            };
            assert!(
                manager
                    .promote(&config, None, None)
                    .unwrap_err()
                    .contains("not Pass")
            );
            assert_eq!(manager.load_or_init().unwrap(), before);
            assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"candidate");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regression_recovery_conflicts_are_durable_retryable_and_preserve_user_work() {
        let (root, id, input) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        fs::write(root.path().join("app.js"), b"independent user work").unwrap();
        let config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, true)),
            min_confidence_score: 0.0, // Explicitly exercise trusted-local legacy recovery.
            ..RolloutConfig::default()
        };
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(
            error.contains("automatic rollback did not complete"),
            "{error}"
        );
        assert_eq!(
            fs::read(root.path().join("app.js")).unwrap(),
            b"independent user work"
        );
        let reopened = RolloutManager::new(root.path(), Some(&id));
        let status = reopened.status().unwrap();
        assert_eq!(status.stage, RolloutStage::Aborted);
        assert_eq!(status.status, RolloutStatus::Failed);
        assert!(!status.source_rollback.unwrap().restoration_recorded);
        assert!(
            reopened
                .promote(
                    &RolloutConfig {
                        force: true,
                        ..config
                    },
                    None,
                    None
                )
                .is_err()
        );
        // The operator explicitly resolves this fixture's conflict; recovery
        // must never substitute this write for preserving the user's work.
        fs::write(root.path().join("app.js"), b"candidate").unwrap();
        reopened
            .rollback("resolved conflict; retry original transaction")
            .unwrap();
        assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"original");
    }

    #[test]
    fn unbound_regression_stops_progress_without_claiming_source_restoration() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        fs::write(root.path().join("app.js"), b"unbound source").unwrap();
        let manager = RolloutManager::new(root.path(), Some("unbound-regression"));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, true)),
            min_confidence_score: 0.0, // Explicitly exercise trusted-local legacy recovery.
            ..RolloutConfig::default()
        };
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(error.contains("no source files restored"), "{error}");
        assert_eq!(
            fs::read(root.path().join("app.js")).unwrap(),
            b"unbound source"
        );
        let status = manager.status().unwrap();
        assert_eq!(status.stage, RolloutStage::Aborted);
        assert!(status.source_rollback.is_none());
    }

    #[test]
    fn default_promotion_needs_measured_cohort_not_a_single_entry_pass() {
        let root = tempdir().unwrap();
        let input = project_with_manifest(root.path());
        let manager = RolloutManager::new(root.path(), Some("cohort-required"));
        let before = manager.load_or_init().unwrap();
        let mut config = RolloutConfig {
            lockstep_report: Some(write_lockstep_report(root.path(), &input, false)),
            ..RolloutConfig::default()
        };
        let error = manager.promote(&config, None, None).unwrap_err();
        assert!(error.contains("no measured cohort confidence"), "{error}");
        assert_eq!(manager.load_or_init().unwrap(), before);
        // Explicit zero waives quantified admission, not the existing oracle
        // consistency checks, and cannot invent a measured confidence record.
        config.min_confidence_score = 0.0;
        let report = manager.promote(&config, None, None).unwrap();
        assert!(report.lockstep_verified);
        assert!(report.validation_confidence.is_none());
        assert!(report.render_human().contains("unavailable"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_unsigned_regression_cannot_authorize_native_source_restoration() {
        let (root, id, input) = applied_regression_project();
        let manager = RolloutManager::new(root.path(), Some(&id));
        manager
            .promote(
                &RolloutConfig {
                    force: true,
                    ..RolloutConfig::default()
                },
                None,
                None,
            )
            .unwrap();
        let before = manager.load_or_init().unwrap();
        let path = write_lockstep_report(root.path(), &input, true);
        for force in [false, true] {
            let error = manager
                .promote(
                    &RolloutConfig {
                        force,
                        lockstep_report: Some(path.clone()),
                        ..RolloutConfig::default()
                    },
                    None,
                    None,
                )
                .unwrap_err();
            assert!(error.contains("unsigned legacy evidence"), "{error}");
            assert_eq!(manager.load_or_init().unwrap(), before);
            assert_eq!(fs::read(root.path().join("app.js")).unwrap(), b"candidate");
        }
    }
}
