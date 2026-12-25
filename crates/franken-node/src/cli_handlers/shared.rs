//! Shared CLI constants, report/receipt types, signing-key parsing, atomic file
//! helpers, operator surface rendering, and Clap fast-path parsing extracted
//! from `crates/franken-node/src/main.rs`.

use anyhow::{Context, Result};
use clap::Parser;
use frankenengine_node::ActionableError;
#[cfg(feature = "control-plane")]
use frankenengine_node::api::middleware::{AuthIdentity, AuthMethod, TraceContext};
use frankenengine_node::cli::{self, Cli, Command};
#[cfg(not(feature = "control-plane"))]
use frankenengine_node::cli_api::middleware::{AuthIdentity, AuthMethod, TraceContext};
use frankenengine_node::config::{self, Profile};
use frankenengine_node::ops;
use frankenengine_node::security;
use frankenengine_node::security::decision_receipt::{
    Decision, Receipt, ReceiptQuery, append_signed_receipt, export_receipts_to_path,
    write_receipts_markdown,
};
use frankenengine_node::supply_chain;
use frankenengine_node::supply_chain::trust_card::{TrustCard, TrustCardRegistry};
use frankenengine_node::supply_chain::vulnerability_audit::PackageAuditReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::{
    BENCH_RUN_ERROR_CLI_SCHEMA_VERSION, DEBUG_ERROR_CLI_SCHEMA_VERSION,
    DOCTOR_ERROR_CLI_SCHEMA_VERSION, FLEET_CLI_ERROR_SCHEMA_VERSION, INIT_ERROR_CLI_SCHEMA_VERSION,
    LTV_ERROR_CLI_SCHEMA, MAX_SIGNING_KEY_BYTES, MIGRATE_ERROR_CLI_SCHEMA_VERSION,
    OPS_ERROR_CLI_SCHEMA_VERSION, PROOFS_ERROR_CLI_SCHEMA_VERSION,
    RUNTIME_ERROR_CLI_SCHEMA_VERSION, SAFE_MODE_CLI_SCHEMA_VERSION,
    VERIFY_LOCKSTEP_ERROR_CLI_SCHEMA_VERSION, VERIFY_RELEASE_ERROR_CLI_SCHEMA_VERSION,
    VERIFY_SOURCE_GRAPH_ERROR_CLI_SCHEMA_VERSION, emit_named_cli_error_json, load_verifying_keys,
    parse_verifying_key_from_blob, push_bounded,
};

pub(crate) const PROFILE_EXAMPLES_TEMPLATE: &str =
    include_str!("../../../../config/franken_node.profile_examples.toml");

pub(crate) const INCIDENT_EVIDENCE_RELATIVE_DIR: &str = ".franken-node/state/incidents";
pub(crate) const INCIDENT_EVIDENCE_FILE_NAME: &str = "evidence.v1.json";
pub(crate) const RUN_EXECUTION_RECEIPT_SCHEMA_VERSION: &str =
    "franken-node/run-execution-receipt/v1";
pub(crate) const RUN_EXECUTION_RECEIPT_DEFAULT_MAX_RECEIPTS: usize = 100;
pub(crate) const RUN_EXECUTION_RECEIPT_AUTO_QUARANTINE_THRESHOLD: usize = 1;
// bd-fp1je: durable sentinel run-subject quarantine records, keyed by the
// sha256 of the run target's bytes, consulted fail-closed by the run
// preflight and released only by an explicit `trust release`.
pub(crate) const SENTINEL_QUARANTINE_RECORD_SCHEMA_VERSION: &str =
    "franken-node/sentinel-quarantine-record/v1";
pub(crate) const SENTINEL_QUARANTINE_STATE_RELATIVE_DIR: &str =
    ".franken-node/state/sentinel/quarantine";
pub(crate) const MAX_SENTINEL_QUARANTINE_RECORD_BYTES: u64 = 1 << 20;
pub(crate) const MAX_SENTINEL_QUARANTINE_SUBJECT_BYTES: u64 = 64 << 20;
pub(crate) const TRUST_SCAN_NPM_REGISTRY_BASE_URL: &str = "https://registry.npmjs.org";
pub(crate) const TRUST_SCAN_OSV_QUERY_URL: &str = "https://api.osv.dev/v1/query";
pub(crate) const TRUST_SCAN_OSV_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const TRUST_SCAN_OSV_TOTAL_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const TRUST_SCAN_OSV_MAX_REPORT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const TRUST_SCAN_OSV_MAX_PAGES: usize = 16;
pub(crate) const TRUST_SCAN_OSV_MAX_VULNERABILITIES: usize = 10_000;
pub(crate) const TRUST_SCAN_OSV_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const TRUST_SCAN_DEPS_DEV_BASE_URL: &str = "https://api.deps.dev/v3alpha";
pub(crate) const TRUST_SCAN_REMOTECAP_TOKEN_ENV: &str = "FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN";
/// RemoteCap signing key provisioned by `init`, used when
/// `FRANKEN_NODE_REMOTECAP_KEY` is unset (relative to the project root).
pub(crate) const REMOTECAP_SIGNING_KEY_RELATIVE_PATH: &str =
    ".franken-node/keys/remotecap-signing.key";
/// Default trust-scan egress token issued by `init`, used when
/// `FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN` is unset (relative to the
/// project root).
pub(crate) const TRUST_SCAN_DEFAULT_TOKEN_RELATIVE_PATH: &str =
    ".franken-node/remotecap/trust-scan-token.json";
/// Lifetime of the default trust-scan token; re-running `init` renews it.
pub(crate) const TRUST_SCAN_DEFAULT_TOKEN_TTL_SECS: u64 = 90 * 24 * 60 * 60;
#[cfg(feature = "http-client")]
pub(crate) const TRUST_SCAN_HTTP_TIMEOUT_MS_ENV: &str = "FRANKEN_NODE_TRUST_SCAN_HTTP_TIMEOUT_MS";
#[cfg(feature = "http-client")]
pub(crate) const TRUST_SCAN_HTTP_DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) use frankenengine_node::observability::evidence_ledger_durable::LEGACY_SPILL_FILE_CANDIDATES as OPS_HEALTH_LEDGER_FILE_CANDIDATES;

pub(crate) static OPS_HEALTH_CHECK_PROCESS_START: std::sync::LazyLock<Instant> =
    std::sync::LazyLock::new(Instant::now);

pub(crate) struct TrustCardCliRegistryState {
    pub(crate) path: PathBuf,
    pub(crate) registry: TrustCardRegistry,
    pub(crate) cache_ttl_secs: u64,
    /// The trust configuration the registry was loaded with; its signing key
    /// authenticates the revocation frontier `trust sync --force` records.
    pub(crate) trust_config: config::TrustConfig,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct VerifyContractOutput {
    pub(crate) command: String,
    pub(crate) contract_version: String,
    pub(crate) schema_version: String,
    pub(crate) compat_version: Option<u16>,
    pub(crate) verdict: String,
    pub(crate) status: String,
    pub(crate) exit_code: i32,
    pub(crate) reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyCorpusKindRequest {
    Auto,
    CorpusManifest,
    CompatibilityReport,
}

impl VerifyCorpusKindRequest {
    pub(crate) fn label(self) -> &'static str {
        match self {
            VerifyCorpusKindRequest::Auto => "auto",
            VerifyCorpusKindRequest::CorpusManifest => "corpus-manifest",
            VerifyCorpusKindRequest::CompatibilityReport => "compatibility-report",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VerifyCorpusArtifactKind {
    CorpusManifest,
    CompatibilityReport,
}

impl VerifyCorpusArtifactKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            VerifyCorpusArtifactKind::CorpusManifest => "corpus-manifest",
            VerifyCorpusArtifactKind::CompatibilityReport => "compatibility-report",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct VerifyCorpusInvariant {
    pub(crate) id: String,
    pub(crate) severity: String,
    pub(crate) passed: bool,
    pub(crate) message: String,
    pub(crate) remediation_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct VerifyCorpusValidationReport {
    pub(crate) manifest_path: String,
    pub(crate) validation_kind: VerifyCorpusArtifactKind,
    pub(crate) corpus_id: Option<String>,
    pub(crate) case_count: usize,
    pub(crate) coverage_summary: serde_json::Value,
    pub(crate) invariants: Vec<VerifyCorpusInvariant>,
    pub(crate) passed: bool,
}

pub(crate) const OPS_HEALTH_CHECK_CLI_SCHEMA_VERSION: &str = "franken-node/ops-health-check-cli/v1";
pub(crate) const OPS_METRICS_CLI_SCHEMA_VERSION: &str = "franken-node/ops-metrics-cli/v1";
pub(crate) const OPS_CONFIG_AUDIT_CLI_SCHEMA_VERSION: &str = "franken-node/ops-config-audit-cli/v1";
#[cfg(feature = "engine")]
pub(crate) const OPS_PROOF_CARRYING_EVIDENCE_CLI_SCHEMA_VERSION: &str =
    "franken-node/ops-proof-carrying-evidence-cli/v1";
#[cfg(feature = "engine")]
pub(crate) const OPS_COMPAT_CORPUS_RUN_CLI_SCHEMA_VERSION: &str =
    "franken-node/ops-compat-corpus-run-cli/v1";

pub(crate) const OPS_HEALTH_SESSION_COUNT_SOURCE: &str = "persisted_session_files";
pub(crate) const OPS_HEALTH_UPTIME_SOURCE: &str = "this_cli_process";
pub(crate) const OPS_HEALTH_PASS_SOURCE: &str = "compiled_git_sha_and_local_ledger_file";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsHealthCheckReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) uptime_seconds: u64,
    /// `uptime_seconds` is this CLI process, not a long-running node daemon.
    pub(crate) uptime_source: &'static str,
    pub(crate) active_session_count: usize,
    /// `active_session_count` is a directory listing, not a live SessionManager.
    pub(crate) session_count_source: &'static str,
    pub(crate) last_successful_evidence_ledger_flush_timestamp: Option<String>,
    pub(crate) build_version: String,
    pub(crate) git_sha: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) sibling_git_shas: std::collections::BTreeMap<&'static str, &'static str>,
    pub(crate) source_revision: Option<ops::SourceRevision>,
    pub(crate) pass: bool,
    /// `pass` is compiled git SHA plus a local ledger/receipt file, not per-surface liveness.
    pub(crate) pass_source: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsPrometheusMetricsReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) health: OpsHealthCheckReport,
    pub(crate) last_successful_evidence_ledger_flush_timestamp_seconds: u64,
    pub(crate) evidence_ledger_spill_entries: u64,
    pub(crate) incident_evidence_files: u64,
    pub(crate) execution_receipts: u64,
    pub(crate) fleet_active_quarantines: u64,
    pub(crate) fleet_node_records: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct OpsConfigAuditReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: String,
    pub(crate) trace_id: String,
    pub(crate) selected_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) source_path: Option<String>,
    pub(crate) merge_decisions: Vec<config::MergeDecision>,
    pub(crate) active_state: OpsConfigAuditState,
    pub(crate) dependency_impact: OpsConfigDependencyImpactReport,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct OpsConfigAuditState {
    pub(crate) compatibility_mode: String,
    pub(crate) trust: OpsConfigTrustState,
    pub(crate) fleet: OpsConfigFleetState,
    pub(crate) replay: OpsConfigReplayState,
    pub(crate) observability: OpsConfigObservabilityState,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct OpsConfigTrustState {
    pub(crate) risky_requires_fresh_revocation: bool,
    pub(crate) dangerous_requires_fresh_revocation: bool,
    pub(crate) quarantine_on_high_risk: bool,
    pub(crate) card_cache_ttl_secs: Option<u64>,
    pub(crate) freshness_window_secs: Option<u64>,
    pub(crate) min_trust_score: Option<f64>,
    pub(crate) decay_factor: Option<f64>,
    pub(crate) require_signatures: bool,
    pub(crate) require_provenance: bool,
    pub(crate) minimum_assurance_level: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigFleetState {
    pub(crate) state_dir: Option<String>,
    pub(crate) node_id: Option<String>,
    pub(crate) poll_interval_seconds: Option<u64>,
    pub(crate) convergence_timeout_seconds: u64,
    pub(crate) barrier_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigReplayState {
    pub(crate) persist_high_severity: bool,
    pub(crate) bundle_version: String,
    pub(crate) max_replay_capsule_freshness_secs: u64,
    pub(crate) capsule_freshness_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigObservabilityState {
    pub(crate) namespace: String,
    pub(crate) emit_structured_audit_events: bool,
    pub(crate) max_receipts: Option<usize>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigDependencyImpactReport {
    pub(crate) triggered_by: Vec<OpsConfigFieldImpact>,
    pub(crate) profile_diffs: Vec<OpsConfigProfileImpact>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigFieldImpact {
    pub(crate) field: String,
    pub(crate) stage: config::MergeStage,
    pub(crate) domains: Vec<String>,
    pub(crate) effect: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigProfileImpact {
    pub(crate) profile: String,
    pub(crate) changed_domains: Vec<String>,
    pub(crate) changes: Vec<OpsConfigValueChange>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct OpsConfigValueChange {
    pub(crate) domain: String,
    pub(crate) field: String,
    pub(crate) current: String,
    pub(crate) candidate: String,
    pub(crate) effect: String,
}

pub(crate) struct Ed25519SigningMaterial {
    pub(crate) path: PathBuf,
    pub(crate) source: &'static str,
    pub(crate) signing_key: ed25519_dalek::SigningKey,
}

/// Bundled context for receipt export with mandatory signing material.
///
/// When receipt export is requested (via `--receipt-out` or `--receipt-summary-out`),
/// this struct ensures signing material is always available. The type system
/// enforces the "sign-or-fail" contract: if you have a `ReceiptExportContext`,
/// you have everything needed to produce a signed receipt.
pub(crate) struct ReceiptExportContext {
    pub(crate) receipt_out: Option<PathBuf>,
    pub(crate) receipt_summary_out: Option<PathBuf>,
    pub(crate) signing_material: Ed25519SigningMaterial,
}

impl ReceiptExportContext {
    /// The atomic writer replaces the destination. Keep it separate from
    /// the material the receipt is supposed to attest to or be verified by.
    pub(crate) fn protect(&self, source: &Path) -> Result<()> {
        let protected = match source.canonicalize() {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => std::path::absolute(source)?,
            Err(err) => return Err(err.into()),
        };
        for path in [&self.receipt_out, &self.receipt_summary_out]
            .into_iter()
            .flatten()
        {
            // Preflight rejects symlink components, including dangling links.
            let destination = std::path::absolute(path)?;
            anyhow::ensure!(
                !destination.starts_with(&protected) && !protected.starts_with(&destination),
                "receipt destination {} overlaps protected path {}",
                path.display(),
                source.display(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct RunPackageDependency {
    pub(crate) dependency_name: String,
    pub(crate) version_requirement: String,
    pub(crate) section: String,
    pub(crate) extension_id: String,
    #[serde(skip)]
    pub(crate) lockfile_metadata: TrustScanLockfileMetadata,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunDependencyTrustStatus {
    Trusted,
    /// A signed package inventory exists, but it does not bind all selected
    /// placements to an exact version and comparable strong integrity digest.
    Unverified,
    /// Captured package metadata contradicts the card's exact artifact.
    ArtifactMismatch,
    Untracked,
    Revoked,
    Quarantined,
    /// Card risk is High/Critical (known advisories, typosquat); refused
    /// under strict.
    HighRisk,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub(crate) struct RunDependencyTrustResult {
    pub(crate) dependency_name: String,
    pub(crate) version_requirement: String,
    pub(crate) section: String,
    pub(crate) extension_id: String,
    pub(crate) status: RunDependencyTrustStatus,
    pub(crate) trust_card_version: Option<u64>,
    pub(crate) risk_level: Option<String>,
    pub(crate) detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustScanItemStatus {
    Created,
    /// An existing card re-derived from `--deep`/`--audit` evidence.
    Refreshed,
    SkippedExisting,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub(crate) struct TrustScanItem {
    pub(crate) dependency_name: String,
    pub(crate) section: String,
    pub(crate) extension_id: String,
    pub(crate) extension_version: String,
    pub(crate) status: TrustScanItemStatus,
    pub(crate) publisher_id: String,
    pub(crate) risk_level: String,
    pub(crate) integrity_hash_count: usize,
    pub(crate) vulnerability_count: usize,
    pub(crate) dependent_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) audit_coverage: Option<PackageAuditReport>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct TrustScanReport {
    pub(crate) schema_version: String,
    pub(crate) command: String,
    pub(crate) project_root: String,
    pub(crate) registry_path: String,
    pub(crate) scanned_dependencies: usize,
    pub(crate) created_cards: usize,
    pub(crate) refreshed_cards: usize,
    pub(crate) skipped_existing: usize,
    pub(crate) lockfile_entries: usize,
    pub(crate) deep: bool,
    pub(crate) audit: bool,
    pub(crate) refresh: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) metadata_source: Option<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) items: Vec<TrustScanItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustScanLockfileMetadata {
    pub(crate) resolved_versions: BTreeSet<String>,
    pub(crate) integrity_hashes: Vec<String>,
    pub(crate) has_unresolved_version: bool,
    pub(crate) has_lockfile_pin: bool,
}

impl TrustScanLockfileMetadata {
    pub(crate) fn resolved_version(&self) -> Option<&str> {
        if self.resolved_versions.len() == 1 && !self.has_unresolved_version {
            self.resolved_versions.first().map(String::as_str)
        } else {
            None
        }
    }

    pub(crate) fn ambiguous_versions(&self) -> bool {
        self.resolved_versions.len() > 1
            || (self.has_unresolved_version && !self.resolved_versions.is_empty())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustScanDeepMetadata {
    pub(crate) publisher_id: Option<String>,
    pub(crate) publisher_display_name: Option<String>,
    pub(crate) published_at: Option<String>,
    pub(crate) dependent_count: Option<u64>,
    pub(crate) resolved_version: Option<String>,
    pub(crate) registry_integrity_hashes: Vec<String>,
    /// Package recency and maintainer signals from the packument
    /// (`supply_chain::npm_registry_signals`).
    pub(crate) registry_signals: supply_chain::npm_registry_signals::RegistrySignals,
    /// The stable releases leading up to the resolved version, scored for
    /// behaviour drift (`supply_chain::release_history`).
    pub(crate) release_window: Vec<supply_chain::release_history::ReleaseCapabilities>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustScanAuditMetadata {
    pub(crate) vulnerability_ids: Vec<String>,
    pub(crate) risk_lowering_authenticated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustSyncAuditRefreshReport {
    pub(crate) refreshed_count: usize,
    pub(crate) vulnerabilities_found: usize,
    pub(crate) network_errors: usize,
    pub(crate) risk_lowering_rejections: usize,
    pub(crate) incomplete_version_scopes: usize,
    pub(crate) warnings: Vec<String>,
}

pub(crate) const TRUST_SYNC_CLI_SCHEMA_VERSION: &str = "franken-node/trust-sync-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct TrustSyncCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) force: bool,
    pub(crate) cards: usize,
    pub(crate) refreshed: usize,
    pub(crate) vulnerabilities: usize,
    pub(crate) network_errors: usize,
    pub(crate) risk_lowering_rejections: usize,
    pub(crate) incomplete_version_scopes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revocation_frontier_block_reason: Option<String>,
    pub(crate) cache_hits: usize,
    pub(crate) cache_misses: usize,
    pub(crate) stale_refreshes: usize,
    pub(crate) forced_refreshes: usize,
    pub(crate) revoked: usize,
    pub(crate) quarantined: usize,
    pub(crate) critical_risk: usize,
    pub(crate) warnings: Vec<String>,
}

pub(crate) const TRUST_QUARANTINE_CLI_SCHEMA_VERSION: &str = "franken-node/trust-quarantine-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct TrustQuarantineCliReport<'a> {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) artifact: &'a str,
    pub(crate) affected_cards: usize,
    pub(crate) fleet_incident_id: &'a str,
    pub(crate) transport: &'static str,
    pub(crate) live_control_plane: bool,
    pub(crate) activated_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<&'a str>,
    pub(crate) cards: &'a [TrustCard],
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustViolationKind {
    RegistryCorrupt,
    /// The signed card and selected package metadata name different artifacts.
    ArtifactMismatch,
    /// Strict admission requires a current card for every declared dependency.
    Untracked,
    Revoked,
    Quarantined,
    /// bd-fp1je: the run target itself is under an active Sentinel
    /// quarantine record; blocks in every policy mode until released.
    SentinelQuarantined,
    /// Product revocation snapshot is older than the profile's SafetyTier window.
    RevocationStale,
    /// Dependencies are declared but no authoritative trust registry exists, so
    /// their revocation state cannot be consulted (strict/balanced fail closed).
    RegistryMissing,
    /// A dependency's trust card assesses High/Critical risk: strict refuses
    /// it, balanced admits it with a warning, legacy-risky ignores it.
    HighRisk,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct TrustViolation {
    pub(crate) dependency_name: Option<String>,
    pub(crate) extension_id: Option<String>,
    pub(crate) kind: TrustViolationKind,
    pub(crate) detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum PreFlightVerdict {
    Passed {
        checked: usize,
        warnings: Vec<String>,
        results: Vec<RunDependencyTrustResult>,
    },
    Blocked {
        reason: String,
        warnings: Vec<String>,
        violations: Vec<TrustViolation>,
        results: Vec<RunDependencyTrustResult>,
    },
    Skipped {
        reason: String,
    },
}

impl PreFlightVerdict {
    pub(crate) const fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct RunPreFlightReport {
    pub(crate) app_path: String,
    pub(crate) project_root: String,
    pub(crate) policy_mode: String,
    pub(crate) registry_path: Option<String>,
    /// Captured graph identities retained even when legacy-risky skips an
    /// unavailable registry. The public verdict already describes that skip.
    #[serde(skip)]
    pub(crate) dependency_ids: Vec<String>,
    #[serde(skip)]
    pub(crate) dependency_capture: supply_chain::trust_card::CapturedDependencyTrust,
    pub(crate) verdict: PreFlightVerdict,
    pub(crate) receipt: Receipt,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct RunExecutionTelemetrySummary {
    pub(crate) final_state: Option<String>,
    pub(crate) accepted_total: u64,
    pub(crate) persisted_total: u64,
    pub(crate) shed_total: u64,
    pub(crate) dropped_total: u64,
    pub(crate) retry_total: u64,
    pub(crate) drain_completed: bool,
    pub(crate) drain_duration_ms: u64,
    pub(crate) recent_event_codes: Vec<String>,
}

/// bd-fp1je: what the run did (or would do) about a Sentinel escalation.
/// `enforced` means a durable run-subject quarantine record was written (or
/// already active) and any Trusted dependency trust cards were quarantined;
/// `recommend-only` means `trust.quarantine_on_high_risk` is disabled for the
/// resolved profile, so the escalation stays operator-facing evidence.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct SentinelEnforcementSummary {
    pub(crate) mode: String,
    pub(crate) decision_id: String,
    pub(crate) selected_action: String,
    pub(crate) e_value_ppm: u64,
    pub(crate) false_alarm_bound_ppm: u64,
    pub(crate) app_content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) quarantine_record_path: Option<String>,
    pub(crate) quarantine_record_preexisting: bool,
    pub(crate) quarantined_extensions: Vec<String>,
    pub(crate) release_command: String,
}

/// Durable proof-carrying record of a Sentinel-driven run-subject quarantine.
/// The embedded FN-SENTINEL-008 escalation receipt (plus its ephemeral
/// verifying key) makes the enforcement decision offline-verifiable. Release
/// never deletes the file; it flips `released` with an audited operator entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct SentinelQuarantineRecord {
    pub(crate) schema_version: String,
    pub(crate) subject_id: String,
    pub(crate) app_content_hash: String,
    pub(crate) trace_id: String,
    pub(crate) decision_id: String,
    pub(crate) selected_action: String,
    pub(crate) e_value_ppm: u64,
    pub(crate) false_alarm_bound_ppm: u64,
    pub(crate) posterior_malice_bp: u16,
    pub(crate) policy_mode: String,
    pub(crate) profile: String,
    pub(crate) quarantined_at: String,
    pub(crate) escalation_receipt:
        frankenengine_node::observability::evidence_ledger::EvidenceEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) escalation_verifying_key_hex: Option<String>,
    pub(crate) release_command: String,
    pub(crate) released: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) released_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) release_operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) release_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct RunExecutionReceiptCore {
    pub(crate) receipt_id: String,
    pub(crate) schema_version: String,
    pub(crate) app_path: String,
    pub(crate) policy_mode: String,
    pub(crate) profile: String,
    pub(crate) start_time_utc: String,
    pub(crate) end_time_utc: String,
    pub(crate) duration_ms: u64,
    pub(crate) exit_code: Option<i32>,
    /// The original native execution failure, committed before receipt identity
    /// and hashing. An unsuccessful attempt must not look like an ordinary exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) execution_failure: Option<String>,
    /// The bounded journal prefix observed by the parent before an interrupted
    /// worker could finalize its effect ledger. This never certifies replay or
    /// the external outcome of an unmatched provider admission.
    #[cfg(feature = "engine")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) interruption_evidence:
        Option<ops::engine_dispatcher::NativeEffectInterruptionEvidence>,
    pub(crate) runtime_used: String,
    pub(crate) runtime_version: Option<String>,
    /// Effective entrypoint/import parser limits reported for native invocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) parser_budget: Option<config::RuntimeParseBudget>,
    /// Exact ProcessShapeRead grant reported for native invocation.
    /// Missing historical or unreported settings do not imply a denied grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_shape_read_allowed: Option<bool>,
    /// Actual filesystem write capability and the operator's declared scope.
    /// Missing historical or incomplete decisions do not imply unrestricted
    /// authority. The grant, roots and individual files bind receipt identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) filesystem_write_policy: Option<ops::engine_dispatcher::FilesystemWritePolicyReport>,
    /// Commits to the effective package grants, environment names and publisher
    /// ceiling for completed and failed invocations with an installed provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) host_policy: Option<ops::engine_dispatcher::HostPolicyReport>,
    /// Typed terminal refusal, including attempts stopped before the host ledger.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) write_refusal: Option<ops::engine_dispatcher::NativeWriteRefusal>,
    /// Effective native limits. A selected lane is present only when reported
    /// by a completed engine decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) execution_limits: Option<ops::engine_dispatcher::EngineExecutionLimitsReport>,
    /// Hash of the exact opt-in native replay payload retained in the signed
    /// run record. Bind captured source, inputs and outcomes before deriving
    /// this receipt's identity; ordinary runs retain no replay payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_replay_payload_sha256: Option<String>,
    /// Exact immutable source identity reported by the native worker, including
    /// publisher approval when requested. Bound before receipt identity/hashing
    /// and retained in the signed run-record snapshot; no capability grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) native_module_graph: Option<ops::engine_dispatcher::NativeModuleGraphSummary>,
    /// Per-package source and runtime host-effect attribution across the root
    /// application and its resolved npm dependencies (`bd-reality-20260923-26n9r.15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) package_attribution: Option<ops::engine_dispatcher::PackageAttributionReport>,
    /// Canonical [`DeclassificationReceipt`](frankenengine_node::security::lineage_tracker::DeclassificationReceipt)s
    /// emitted when operator-signed `[[security.ifc.declassify]]` rules authorized
    /// secret-bearing payloads across exact network sinks (`bd-reality-20260923-26n9r.13`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) declassification_receipts:
        Vec<frankenengine_node::security::lineage_tracker::DeclassificationReceipt>,
    pub(crate) preflight_verdict: PreFlightVerdict,
    pub(crate) telemetry_summary: Option<RunExecutionTelemetrySummary>,
    pub(crate) ssrf_violations: Vec<String>,
    pub(crate) lockstep_verdict: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) compat_preflight: Option<serde_json::Value>,
    pub(crate) violation_count: usize,
    pub(crate) auto_quarantined_extensions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sentinel_enforcement: Option<SentinelEnforcementSummary>,
    /// The incident this run's tripped runtime control was captured as
    /// (bd-reality-20260923-26n9r.8); absent for runs that tripped nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) incident_capture: Option<RunIncidentCaptureRef>,
}

/// Where a run's automatically captured incident evidence lives.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RunIncidentCaptureRef {
    pub(crate) incident_id: String,
    /// Project-relative path of the evidence package.
    pub(crate) evidence_path: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct RunExecutionReceipt {
    #[serde(flatten)]
    pub(crate) core: RunExecutionReceiptCore,
    pub(crate) receipt_hash: String,
}

/// A synchronous view of the completed run. The dispatch can contain the
/// entire guest console and effect ledger, both still owned by the caller.
#[derive(Debug, Serialize)]
pub(crate) struct RunCommandOutput<'a> {
    pub(crate) success: bool,
    pub(crate) preflight: &'a RunPreFlightReport,
    pub(crate) dispatch: &'a ops::engine_dispatcher::RunDispatchReport,
    pub(crate) receipt: &'a RunExecutionReceipt,
    pub(crate) receipt_path: String,
    /// The engine's containment verdict when the exit code is one
    /// (`native_containment_action`); absent for ordinary program exits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) containment_verdict: Option<&'static str>,
}

/// RAII guard that orphans a temp file on drop (unless defused after rename).
#[must_use]
pub(crate) struct TempFileGuard(pub(crate) Option<PathBuf>);

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub(crate) fn abandoned_path(path: &Path) -> PathBuf {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("run-receipt.json.tmp");
        path.with_file_name(format!("{file_name}.orphaned-{}", Uuid::now_v7()))
    }

    pub(crate) fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && path.is_file()
        {
            let _ = std::fs::rename(&path, Self::abandoned_path(&path));
        }
    }
}

/// RAII guard that orphans a temp directory on drop (unless defused after rename).
#[must_use]
pub(crate) struct TempDirGuard(pub(crate) Option<PathBuf>);

impl TempDirGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub(crate) fn abandoned_path(path: &Path) -> PathBuf {
        let dir_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("registry-artifact.tmp");
        path.with_file_name(format!("{dir_name}.orphaned-{}", Uuid::now_v7()))
    }

    pub(crate) fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && path.is_dir()
        {
            let _ = std::fs::rename(&path, Self::abandoned_path(&path));
        }
    }
}

pub(crate) const BLOB_ENCODING_PREFIXES: &[&str] = &[
    "base64:",
    "b64:",
    "base64url:",
    "b64url:",
    "base64-url:",
    "b64-url:",
    "base64_url:",
    "b64_url:",
    "base64url-nopad:",
    "base64url-no-pad:",
    "base64url_no_pad:",
    "base64urlnopad:",
    "base64-url-nopad:",
    "base64-url-no-pad:",
    "b64url-nopad:",
    "b64url-no-pad:",
    "b64url_no_pad:",
    "b64urlnopad:",
    "b64-url-nopad:",
    "b64-url-no-pad:",
    "base64urlpad:",
    "base64url_pad:",
    "base64url-pad:",
    "base64url-padded:",
    "base64url_padded:",
    "base64_url_pad:",
    "base64_url_padded:",
    "base64-url-pad:",
    "base64-url-padded:",
    "b64urlpad:",
    "b64url_pad:",
    "b64url-pad:",
    "b64url-padded:",
    "b64url_padded:",
    "b64_url_pad:",
    "b64_url_padded:",
    "b64-url-pad:",
    "b64-url-padded:",
    "hex:",
];

pub(crate) fn encoding_prefix_for_blob(encoding: &str) -> Option<&'static str> {
    match encoding {
        "base64" | "b64" => Some("base64"),
        "base64url" | "b64url" | "base64-url" | "b64-url" | "base64_url" | "b64_url"
        | "base64url-nopad" | "base64url_no_pad" | "base64urlnopad" | "base64-url-nopad"
        | "base64url-no-pad" | "base64-url-no-pad" | "b64url-nopad" | "b64url_no_pad"
        | "b64urlnopad" | "b64url-no-pad" | "b64-url-nopad" | "b64-url-no-pad" | "base64urlpad"
        | "base64url_pad" | "base64url-pad" | "base64url-padded" | "base64url_padded"
        | "base64_url_pad" | "base64_url_padded" | "base64-url-pad" | "base64-url-padded"
        | "b64_url_pad" | "b64_url_padded" | "b64urlpad" | "b64url_pad" | "b64url-padded"
        | "b64url_padded" | "b64-url-pad" | "b64url-pad" | "b64-url-padded" => Some("base64url"),
        "hex" => Some("hex"),
        _ => None,
    }
}

pub(crate) fn parse_signing_key_from_blob(raw: &[u8]) -> Option<ed25519_dalek::SigningKey> {
    use base64::Engine;
    use std::borrow::Cow;

    fn signing_key_from_bytes(raw: &[u8]) -> Option<ed25519_dalek::SigningKey> {
        match raw.len() {
            32 => {
                let bytes = <[u8; 32]>::try_from(raw).ok()?;
                Some(ed25519_dalek::SigningKey::from_bytes(&bytes))
            }
            64 => {
                let seed = <[u8; 32]>::try_from(&raw[..32]).ok()?;
                let public = <[u8; 32]>::try_from(&raw[32..]).ok()?;
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
                let derived_public = signing_key.verifying_key().to_bytes();
                if security::constant_time::ct_eq_bytes(&derived_public, &public) {
                    Some(signing_key)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    if let Some(signing_key) = signing_key_from_bytes(raw) {
        return Some(signing_key);
    }

    let Ok(text) = std::str::from_utf8(raw) else {
        return None;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut candidates = vec![trimmed.to_string()];
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        fn parse_byte_array(values: &[serde_json::Value]) -> Option<Vec<u8>> {
            if values.len() != 32 && values.len() != 64 {
                return None;
            }
            let array_uses_hex_strings = values.iter().any(|value| {
                value.as_str().is_some_and(|text| {
                    let text = text.trim();
                    text.starts_with("0x")
                        || text.starts_with("0X")
                        || text
                            .chars()
                            .any(|ch| ch.is_ascii_hexdigit() && ch.is_ascii_alphabetic())
                })
            });
            let mut bytes = Vec::with_capacity(values.len());
            for value in values {
                let byte = match value {
                    serde_json::Value::Number(number) => {
                        number.as_u64().and_then(|value| u8::try_from(value).ok())?
                    }
                    serde_json::Value::String(text) => {
                        let text = text.trim();
                        if text.is_empty() {
                            return None;
                        }
                        if let Some(hex) =
                            text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                        {
                            u8::from_str_radix(hex, 16).ok()?
                        } else if array_uses_hex_strings {
                            u8::from_str_radix(text, 16).ok()?
                        } else {
                            text.parse::<u8>().ok()?
                        }
                    }
                    _ => return None,
                };
                bytes.push(byte);
            }
            Some(bytes)
        }
        fn extract_signing_key_candidates_from_object(
            obj: &serde_json::Map<String, serde_json::Value>,
        ) -> (Option<ed25519_dalek::SigningKey>, Vec<String>) {
            let mut local_candidates = Vec::new();
            for field in [
                "private_key",
                "signing_key",
                "secret_key",
                "ed25519_private_key",
                "private-key",
                "signing-key",
                "secret-key",
                "ed25519-private-key",
                "privateKey",
                "signingKey",
                "secretKey",
                "ed25519PrivateKey",
                "bytes",
                "hex",
                "base64",
                "b64",
                "base64url",
                "b64url",
                "base64Url",
                "b64Url",
                "base64URL",
                "b64URL",
                "base64-url",
                "b64-url",
                "base64_url",
                "b64_url",
                "seed",
                "signing_seed",
                "signing-seed",
                "signingSeed",
                "private_key_seed",
                "private-key-seed",
                "privateKeySeed",
            ] {
                if let Some(entry) = obj.get(field) {
                    if let Some(bytes) =
                        entry.as_array().and_then(|values| parse_byte_array(values))
                        && let Some(signing_key) = signing_key_from_bytes(&bytes)
                    {
                        return (Some(signing_key), local_candidates);
                    }
                    if let Some(entry) = entry.as_str() {
                        push_bounded(&mut local_candidates, entry.to_string(), 64);
                    }
                    if let Some(nested) = entry.as_object() {
                        let (maybe_key, extras) =
                            extract_signing_key_candidates_from_object(nested);
                        if let Some(signing_key) = maybe_key {
                            return (Some(signing_key), local_candidates);
                        }
                        for extra in extras {
                            push_bounded(&mut local_candidates, extra, 64);
                        }
                    }
                }
            }
            if let Some(value) = obj.get("value") {
                if let serde_json::Value::Array(entries) = value {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(signing_key) = signing_key_from_bytes(&bytes)
                    {
                        return (Some(signing_key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(signing_key) = signing_key_from_bytes(&bytes)
                                {
                                    return (Some(signing_key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_signing_key_candidates_from_object(nested);
                                if let Some(signing_key) = maybe_key {
                                    return (Some(signing_key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = value.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = value.as_object() {
                    let (maybe_key, extras) = extract_signing_key_candidates_from_object(nested);
                    if let Some(signing_key) = maybe_key {
                        return (Some(signing_key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(data) = obj.get("data") {
                if let serde_json::Value::Array(entries) = data {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(signing_key) = signing_key_from_bytes(&bytes)
                    {
                        return (Some(signing_key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(signing_key) = signing_key_from_bytes(&bytes)
                                {
                                    return (Some(signing_key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_signing_key_candidates_from_object(nested);
                                if let Some(signing_key) = maybe_key {
                                    return (Some(signing_key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = data.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = data.as_object() {
                    let (maybe_key, extras) = extract_signing_key_candidates_from_object(nested);
                    if let Some(signing_key) = maybe_key {
                        return (Some(signing_key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(payload) = obj.get("payload") {
                if let serde_json::Value::Array(entries) = payload {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(signing_key) = signing_key_from_bytes(&bytes)
                    {
                        return (Some(signing_key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(signing_key) = signing_key_from_bytes(&bytes)
                                {
                                    return (Some(signing_key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_signing_key_candidates_from_object(nested);
                                if let Some(signing_key) = maybe_key {
                                    return (Some(signing_key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = payload.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = payload.as_object() {
                    let (maybe_key, extras) = extract_signing_key_candidates_from_object(nested);
                    if let Some(signing_key) = maybe_key {
                        return (Some(signing_key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            (None, local_candidates)
        }

        match value {
            serde_json::Value::String(value) => push_bounded(&mut candidates, value, 64),
            serde_json::Value::Array(values) => {
                if let Some(bytes) = parse_byte_array(&values)
                    && let Some(signing_key) = signing_key_from_bytes(&bytes)
                {
                    return Some(signing_key);
                }
                for entry in values {
                    match entry {
                        serde_json::Value::String(value) => {
                            push_bounded(&mut candidates, value, 64)
                        }
                        serde_json::Value::Array(values) => {
                            if let Some(bytes) = parse_byte_array(&values)
                                && let Some(signing_key) = signing_key_from_bytes(&bytes)
                            {
                                return Some(signing_key);
                            }
                        }
                        serde_json::Value::Object(value) => {
                            let (maybe_key, extras) =
                                extract_signing_key_candidates_from_object(&value);
                            if let Some(signing_key) = maybe_key {
                                return Some(signing_key);
                            }
                            for extra in extras {
                                push_bounded(&mut candidates, extra, 64);
                            }
                        }
                        _ => {}
                    }
                }
            }
            serde_json::Value::Object(value) => {
                let (maybe_key, extras) = extract_signing_key_candidates_from_object(&value);
                if let Some(signing_key) = maybe_key {
                    return Some(signing_key);
                }
                for extra in extras {
                    push_bounded(&mut candidates, extra, 64);
                }
            }
            _ => {}
        }
    }

    fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
        if value
            .get(..prefix.len())
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
        {
            Some(&value[prefix.len()..])
        } else {
            None
        }
    }

    for candidate in candidates {
        let trimmed = candidate.trim();
        let mut normalized = trimmed;
        if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:") {
            normalized = remainder;
        }
        let mut stripped_encoding = false;
        for prefix in BLOB_ENCODING_PREFIXES {
            if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, prefix) {
                normalized = remainder;
                stripped_encoding = true;
                break;
            }
        }
        if stripped_encoding
            && let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:")
        {
            normalized = remainder;
        }
        let normalized = normalized.trim();
        if normalized.is_empty() {
            continue;
        }

        let normalized = if normalized.chars().any(|value| value.is_whitespace()) {
            Cow::Owned(normalized.split_whitespace().collect::<String>())
        } else {
            Cow::Borrowed(normalized)
        };
        let normalized = normalized.as_ref();

        let normalized_hex = normalized
            .strip_prefix("0x")
            .or_else(|| normalized.strip_prefix("0X"))
            .unwrap_or(normalized)
            .replace(['_', ':', '-'], "");
        if let Ok(decoded_hex) = hex::decode(&normalized_hex)
            && let Some(signing_key) = signing_key_from_bytes(&decoded_hex)
        {
            return Some(signing_key);
        }

        for engine in [
            base64::engine::general_purpose::STANDARD,
            base64::engine::general_purpose::STANDARD_NO_PAD,
            base64::engine::general_purpose::URL_SAFE,
            base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded_b64) = engine.decode(normalized)
                && let Some(signing_key) = signing_key_from_bytes(&decoded_b64)
            {
                return Some(signing_key);
            }
        }
    }

    None
}

fn resolve_receipt_signing_key_path(
    reader: config::RunConfigReader,
) -> Result<Option<(PathBuf, &'static str)>> {
    // We only need the OPTIONAL `security.decision_receipt_signing_key_path`
    // field here, so resolve through the merge pipeline WITHOUT running full
    // `Config::validate()`. Full validation enforces unrelated fail-closed
    // security boundaries (e.g. `trust.registry_signing_key` and
    // `security.authorized_api_keys` must be explicitly configured); enforcing
    // them while merely probing for an optional key path would make the command
    // abort with a misleading "failed resolving configuration" error in any
    // workspace that has not yet run `franken-node init`. When no key path is
    // discoverable we fall through to `Ok(None)` so the caller can emit the
    // specific, fail-closed "no signing key was configured" refusal. A genuinely
    // unreadable/malformed config file still surfaces its load error here.
    let resolved = reader
        .resolve_receipt()
        .context("failed resolving configuration for receipt export")?;
    if let Some(path) = resolved.config.security.decision_receipt_signing_key_path {
        let source = resolved
            .decisions
            .iter()
            .rev()
            .find(|decision| decision.field == "security.decision_receipt_signing_key_path")
            .map(|decision| match decision.stage {
                config::MergeStage::Env => "env",
                _ => "config",
            })
            .unwrap_or("config");
        return Ok(Some((path, source)));
    }

    // Fall back to default key path if it exists
    let default_path = PathBuf::from(".franken-node/keys/receipt-signing.key");
    if default_path.is_file() {
        return Ok(Some((default_path, "default")));
    }

    Ok(None)
}

pub(crate) fn load_ed25519_signing_material_from_path(
    path: &Path,
    label: &str,
    source: &'static str,
) -> Result<Ed25519SigningMaterial> {
    if !path.is_file() {
        anyhow::bail!("{label} must point to a file: {}", path.display());
    }

    let raw = crate::bounded_read(path, MAX_SIGNING_KEY_BYTES)
        .with_context(|| format!("failed reading {label} {}", path.display()))?;
    let Some(signing_key) = parse_signing_key_from_blob(&raw) else {
        anyhow::bail!("failed decoding Ed25519 {label} from {}", path.display());
    };

    Ok(Ed25519SigningMaterial {
        path: path.to_path_buf(),
        source,
        signing_key,
    })
}

pub(crate) fn load_receipt_signing_material(
    cli_override: Option<&Path>,
) -> Result<Option<Ed25519SigningMaterial>> {
    if let Some(path) = cli_override {
        return load_ed25519_signing_material_from_path(path, "receipt signing key", "cli")
            .map(Some);
    }
    load_run_receipt_signing_material(config::RunConfigReader::default())
}

pub(crate) fn load_run_receipt_signing_material(
    reader: config::RunConfigReader,
) -> Result<Option<Ed25519SigningMaterial>> {
    let Some((path, source)) = resolve_receipt_signing_key_path(reader)? else {
        return Ok(None);
    };

    load_ed25519_signing_material_from_path(&path, "receipt signing key", source).map(Some)
}

/// Mints `.franken-node/keys/receipt-signing.key`. Fleet CLI must not call this:
/// a missing fleet signing key is fail-closed, not a prompt to mint a key.
#[allow(dead_code)]
pub(crate) fn bootstrap_receipt_signing_key() -> Result<()> {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::fs;

    // Create the default key directory
    let key_dir = std::path::Path::new(".franken-node/keys");
    fs::create_dir_all(key_dir)
        .with_context(|| format!("failed creating key directory {}", key_dir.display()))?;

    // Generate a new Ed25519 signing key
    let signing_key = SigningKey::generate(&mut OsRng);
    let key_bytes = signing_key.to_bytes();

    // Save as hex-encoded private key (32 bytes)
    let hex_key = hex::encode(key_bytes);
    let key_path = key_dir.join("receipt-signing.key");

    fs::write(&key_path, hex_key)
        .with_context(|| format!("failed writing signing key to {}", key_path.display()))?;

    write_human_line(
        std::io::stderr().lock(),
        &format!("✓ Generated fleet signing key: {}", key_path.display()),
    )
}

pub(crate) fn load_fleet_signing_material() -> Result<Ed25519SigningMaterial> {
    match load_receipt_signing_material(None)? {
        Some(material) => Ok(material),
        None => Err(ActionableError::new(
            "fleet convergence receipt signing requires a configured fleet-level signing key; a key found only in the fleet state directory is self-attestation and is not trusted",
            receipt_signing_key_fix_command(),
        )
        .into()),
    }
}

pub(crate) fn receipt_signing_key_fix_command() -> &'static str {
    "mkdir -p .franken-node/keys && openssl rand -hex 32 > .franken-node/keys/receipt-signing.key"
}

pub(crate) fn missing_receipt_signing_key_error() -> ActionableError {
    ActionableError::new(
        "receipt export requested but no signing key was configured; pass --receipt-signing-key, set FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH, or configure security.decision_receipt_signing_key_path",
        receipt_signing_key_fix_command(),
    )
}

pub(crate) fn missing_replay_bundle_signing_key_error(action: &str) -> ActionableError {
    ActionableError::new(
        format!(
            "incident replay bundle {action} requires a configured fleet-level signing key; pass --receipt-signing-key for export, set FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH, or configure security.decision_receipt_signing_key_path"
        ),
        receipt_signing_key_fix_command(),
    )
}

pub(crate) fn missing_counterfactual_promotion_signing_key_error() -> ActionableError {
    ActionableError::new(
        "counterfactual promotion requires an operator signing key; pass --promotion-signing-key, set FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH, or configure security.decision_receipt_signing_key_path",
        receipt_signing_key_fix_command(),
    )
}

pub(crate) fn missing_replay_trust_anchor_error() -> ActionableError {
    ActionableError::new(
        "incident replay requires a trusted public key; pass --trusted-public-key or --key-dir so the embedded bundle anchor can be verified against the current trust set",
        "franken-node incident replay --bundle <bundle.fnbundle> --trusted-public-key <publisher.pub>",
    )
}

pub(crate) fn verifying_key_id(verifying_key: &ed25519_dalek::VerifyingKey) -> String {
    frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(verifying_key)
        .to_string()
}

pub(crate) fn signing_material_key_id(signing_material: &Ed25519SigningMaterial) -> String {
    verifying_key_id(&signing_material.signing_key.verifying_key())
}

pub(crate) fn load_replay_trust_anchor(path: &Path) -> Result<ed25519_dalek::VerifyingKey> {
    if !path.is_file() {
        anyhow::bail!(
            "--trusted-public-key must point to a file: {}",
            path.display()
        );
    }

    let raw = crate::bounded_read(path, MAX_SIGNING_KEY_BYTES).with_context(|| {
        format!(
            "failed reading trusted replay public key {}",
            path.display()
        )
    })?;
    parse_verifying_key_from_blob(&raw).ok_or_else(|| {
        anyhow::anyhow!(
            "failed decoding Ed25519 trusted replay public key from {}",
            path.display()
        )
    })
}

pub(crate) fn replay_trusted_key_ids(
    trusted_public_key: Option<&Path>,
    trusted_key_dir: Option<&Path>,
) -> Result<Vec<String>> {
    let mut key_ids = BTreeSet::new();
    if let Some(path) = trusted_public_key {
        key_ids.insert(verifying_key_id(&load_replay_trust_anchor(path)?));
    }
    if let Some(key_dir) = trusted_key_dir {
        for verifying_key in load_verifying_keys(key_dir)? {
            key_ids.insert(verifying_key_id(&verifying_key));
        }
    }
    if key_ids.is_empty() {
        return Err(missing_replay_trust_anchor_error().into());
    }

    Ok(key_ids.into_iter().collect())
}

pub(crate) fn missing_trust_registry_message(path: &Path, policy_mode: Profile) -> String {
    // Single-line by contract: this text flows into signed decision-receipt
    // fields, which reject control characters (newlines included).
    format!(
        "authoritative trust registry missing at {}; bootstrap trust state before running (run `franken-node init --profile {policy_mode} --scan`)",
        path.display()
    )
}

pub(crate) fn run_preflight_block_error(report: &RunPreFlightReport) -> ActionableError {
    match &report.verdict {
        PreFlightVerdict::Blocked {
            reason, violations, ..
        } if violations
            .iter()
            .any(|violation| violation.kind == TrustViolationKind::ArtifactMismatch) =>
        {
            ActionableError::new(
                format!("run blocked by contradictory package trust evidence: {reason}"),
                "franken-node trust scan --refresh",
            )
        }
        PreFlightVerdict::Blocked {
            reason, violations, ..
        } if violations
            .iter()
            .any(|violation| violation.kind == TrustViolationKind::Untracked) =>
        {
            ActionableError::new(
                format!("run blocked by untracked dependencies under strict policy: {reason}"),
                "franken-node trust scan .",
            )
        }
        // A refresh alone cannot remediate a revoked or quarantined package.
        PreFlightVerdict::Blocked {
            reason, violations, ..
        } if !violations.is_empty()
            && violations
                .iter()
                .all(|violation| violation.kind == TrustViolationKind::RevocationStale) =>
        {
            ActionableError::new(
                format!("run blocked by trust preflight: {reason}"),
                report.receipt.rollback_command.as_str(),
            )
        }
        PreFlightVerdict::Blocked { reason, .. } => ActionableError::new(
            format!(
                "run blocked by trust preflight: {reason}. Refresh trust state with `{}` after remediation",
                report.receipt.rollback_command
            ),
            "franken-node trust list --revoked true",
        ),
        _ => ActionableError::new(
            "run blocked by trust preflight",
            "franken-node trust list --revoked true",
        ),
    }
}

pub(crate) fn trust_card_not_found_error(extension_id: &str) -> ActionableError {
    ActionableError::new(
        format!("trust card not found: {extension_id}"),
        "franken-node trust scan .",
    )
}

pub(crate) fn trust_card_cli_identity() -> AuthIdentity {
    AuthIdentity {
        principal: "cli-trust-card-operator".to_string(),
        method: AuthMethod::BearerToken,
        roles: vec![
            "operator".to_string(),
            "verifier".to_string(),
            "reader".to_string(),
            "trust-admin".to_string(),
        ],
    }
}

pub(crate) fn trust_card_cli_trace(trace_id: &str) -> TraceContext {
    TraceContext {
        trace_id: trace_id.to_string(),
        span_id: "0000000000000001".to_string(),
        trace_flags: 1,
    }
}

/// Prepare receipt export context with mandatory signing material.
///
/// Returns `None` if no receipt export is requested (both paths are `None`).
/// Returns `Some(ReceiptExportContext)` with required signing material if export is requested.
/// Fails immediately if export is requested but no signing key is configured.
pub(crate) fn prepare_receipt_export_context(
    receipt_out: Option<&Path>,
    receipt_summary_out: Option<&Path>,
    cli_override: Option<&Path>,
) -> Result<Option<ReceiptExportContext>> {
    if receipt_out.is_none() && receipt_summary_out.is_none() {
        return Ok(None);
    }

    let signing_material = load_receipt_signing_material(cli_override)?
        .ok_or_else(missing_receipt_signing_key_error)?;
    security::decision_receipt::validate_receipt_export_paths(receipt_out, receipt_summary_out)?;

    let context = ReceiptExportContext {
        receipt_out: receipt_out.map(Path::to_path_buf),
        receipt_summary_out: receipt_summary_out.map(Path::to_path_buf),
        signing_material,
    };
    context.protect(&context.signing_material.path)?;
    // The registry, fleet transport and evidence ledger each have multiple
    // authority files, including sidecars created during the decision.
    context.protect(Path::new(".franken-node/state"))?;
    context.protect(Path::new(".franken-node/keys"))?;
    context.protect(Path::new("franken_node.toml"))?;
    Ok(Some(context))
}

/// Commit to the semantic request and the same result returned by `--json`,
/// including for human output. Export paths and key material stay out of both
/// hashes. An approved receipt records the completed operator action.
pub(crate) fn export_signed_receipts(
    action_name: &str,
    actor_identity: &str,
    rationale: &str,
    request: &impl Serialize,
    result: &impl Serialize,
    evidence_refs: Vec<String>,
    ctx: &ReceiptExportContext,
) -> Result<()> {
    let mut chain = Vec::new();
    anyhow::ensure!(
        !evidence_refs.is_empty(),
        "receipt requires decision evidence"
    );
    let receipt = Receipt::new(
        action_name,
        actor_identity,
        "franken-node", // audience binding
        request,
        result,
        Decision::Approved,
        rationale,
        evidence_refs,
        vec!["policy.rule.high-impact-receipt".to_string()],
        0.93,
        // A trust refresh cannot undo a revocation, release containment or
        // retract a bundle. None of these actions has an automatic rollback.
        "",
    )?;
    let signed = append_signed_receipt(&mut chain, receipt, &ctx.signing_material.signing_key)?;

    let filter = ReceiptQuery::default();
    if let Some(ref path) = ctx.receipt_out {
        export_receipts_to_path(&chain, &filter, path)
            .with_context(|| format!("failed writing receipt export to {}", path.display()))?;
    }
    if let Some(ref path) = ctx.receipt_summary_out {
        write_receipts_markdown(&chain, path)
            .with_context(|| format!("failed writing receipt summary to {}", path.display()))?;
    }
    write_human_line(
        std::io::stderr().lock(),
        &format!(
            "receipt export signed: action={} signer_key_id={} signing_source={} signing_key_path={}",
            action_name,
            signed.signer_key_id,
            ctx.signing_material.source,
            ctx.signing_material.path.display()
        ),
    )
}

pub(crate) fn incident_id_slug(incident_id: &str) -> String {
    let mut slug = String::new();
    for ch in incident_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    if slug.is_empty() {
        slug.push_str("incident");
    }
    slug
}

pub(crate) fn incident_bundle_output_path(incident_id: &str) -> PathBuf {
    PathBuf::from(format!("{}.fnbundle", incident_id_slug(incident_id)))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct IncidentListEntry {
    pub(crate) incident_id: String,
    pub(crate) severity: String,
    pub(crate) event_count: usize,
    pub(crate) created_at: String,
    pub(crate) path: String,
    /// `bundle` (a signed `.fnbundle`), `captured` (finalized run evidence),
    /// or `native_session` (retained supervisor evidence, not a replay bundle).
    pub(crate) source: String,
    /// `verified` / `valid`, or why the entry could not be read or verified.
    /// One unreadable entry is reported here instead of failing the listing.
    pub(crate) status: String,
}

pub(crate) fn normalize_incident_severity_label(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "critical" => Some("critical"),
        "unknown" => Some("unknown"),
        _ => None,
    }
}

pub(crate) fn parse_incident_severity_filter(raw: Option<&str>) -> Result<Option<String>> {
    raw.map(|value| {
        normalize_incident_severity_label(value)
            .map(str::to_string)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --severity `{value}`; expected one of: low, medium, high, critical, unknown"
                )
            })
    })
    .transpose()
}

pub(crate) fn now_unix_secs() -> u64 {
    let ts = chrono::Utc::now().timestamp();
    if ts <= 0 { 0 } else { ts as u64 }
}

pub(crate) fn emit_json_or_human<T: Serialize>(
    value: &T,
    json: bool,
    human: impl FnOnce() -> String,
) -> Result<()> {
    if json {
        write_json_line(std::io::stdout().lock(), value, true)
    } else {
        let text = human();
        write_human_line(std::io::stdout().lock(), &text)
    }
}

fn write_json_line(
    mut output: impl std::io::Write,
    value: &impl Serialize,
    pretty: bool,
) -> Result<()> {
    // Complete serialization before touching the stream. An error must never
    // leave a partial JSON document mixed with a subsequent diagnostic.
    let mut bytes = if pretty {
        serde_json::to_vec_pretty(value)?
    } else {
        serde_json::to_vec(value)?
    };
    bytes.push(b'\n');
    output.write_all(&bytes)?;
    Ok(())
}

/// Select evidence before running any built-in scenario. An explicit path
/// always wins, so a failed read cannot fall back to a passing self-test.
pub(crate) fn audit_input_source(
    flags: &cli::AuditEvidenceArgs,
    command: &str,
    supplied: Option<&'static str>,
) -> Result<&'static str> {
    if let Some(source) = supplied {
        return Ok(source);
    }
    if flags.self_test_fixture {
        return Ok("synthetic_self_test_fixture");
    }
    let hint = match command {
        "runtime.supervision-audit" | "runtime.region-quiescence-audit" => {
            "Supply --session <uuid> from run --json, or pass"
        }
        "migrate.kit-plan" => "Supply --project-path or a pinned capsule for minimization, or pass",
        "ops.dgis-fixture-suite" => "Supply --fixture-file or --seed-file, or pass",
        _ => "Pass",
    };
    let message = format!(
        "{command} has no live input. {hint} --self-test-fixture to run the built-in self-test."
    );
    if flags.structured_logs_jsonl {
        write_json_line(
            std::io::stderr().lock(),
            &serde_json::json!({
                "command": command,
                "ok": false,
                "source": "none",
                "evidence_class": "refusal",
                "input_source": "none",
                "live_state_backed": false,
                "error": message,
            }),
            false,
        )?;
    }
    anyhow::bail!(message)
}

pub(crate) fn emit_audit_diagnostic(
    flags: &cli::AuditEvidenceArgs,
    report: &serde_json::Value,
) -> Result<()> {
    if flags.structured_logs_jsonl {
        let mut diagnostic = serde_json::json!({
            "command": report["command"],
            "ok": report["ok"],
            "source": report["source"],
            "input_source": report["input_source"],
            "evidence_class": report["evidence_class"],
            "live_state_backed": report["live_state_backed"],
        });
        if let Some(session) = report.get("session_nonce") {
            diagnostic["session_nonce"] = session.clone();
            diagnostic["scope"] = report["scope"].clone();
            diagnostic["incomplete_reasons"] = report["incomplete_reasons"].clone();
        }
        if let Some(economics) = report.get("proof_economics_slo") {
            diagnostic["proof_economics_slo"] = serde_json::json!({
                "source": economics["source"],
                "receipt_count": economics["receipt_count"],
                "overall_slo_status": economics["overall_slo_status"],
                "input_digest": economics["input_digest"],
            });
            diagnostic["invariants_passed"] = report["graph_seed"]["invariants_passed"].clone();
        }
        write_json_line(std::io::stderr().lock(), &diagnostic, false)?;
    }
    Ok(())
}

/// After a `--json` report has already been written to stdout, fail closed
/// without appending a second human `Error:` line on stderr.
pub(crate) fn fail_closed_after_json() -> ! {
    fail_closed_after_json_with_code(1)
}

pub(crate) fn fail_closed_after_json_with_code(code: i32) -> ! {
    let _ = std::io::Write::flush(&mut std::io::stdout());
    std::process::exit(code);
}

pub(crate) fn parse_profile_override(raw: Option<&str>) -> Result<Option<Profile>> {
    raw.map(|value| {
        value
            .parse::<Profile>()
            .map_err(|err| anyhow::anyhow!(err.to_string()))
    })
    .transpose()
}

pub(crate) fn parse_runtime_override(
    raw: Option<&str>,
) -> Result<Option<config::PreferredRuntime>> {
    raw.map(|value| {
        value
            .parse::<config::PreferredRuntime>()
            .map_err(|err| anyhow::anyhow!(err.to_string()))
    })
    .transpose()
}

#[cfg(feature = "control-plane")]
pub(crate) fn sanitize_run_trace_segment(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "run".to_string()
    } else {
        cleaned
    }
}

/// Copy only the cells populated since the previous flush. A wide glyph
/// already includes its continuation columns in the terminal text.
fn append_operator_cells(row: &frankentui::Buffer, used: u16, text: &mut String) {
    text.extend(
        row.row_cells(0)
            .iter()
            .take(usize::from(used))
            .filter(|cell| !cell.is_continuation())
            .map(|cell| cell.content.as_char().unwrap_or(' ')),
    );
}

enum OperatorLayout {
    Surface,
    Verbatim,
}

fn append_operator_text(
    row: &mut frankentui::Buffer,
    text: &mut String,
    chars: impl Iterator<Item = char>,
    layout: OperatorLayout,
) {
    let mut used = 0;
    for ch in chars {
        if matches!(layout, OperatorLayout::Verbatim) && ch.is_ascii_control() {
            // Tabs, line endings and embedded controls are part of the plain
            // command text, whereas the screen normalizes tabs into cells.
            append_operator_cells(row, used, text);
            used = 0;
            text.push(ch);
            continue;
        }
        let cell = frankentui::Cell::from_char(ch);
        let columns = if ch.is_ascii() {
            1
        } else {
            u16::try_from(cell.content.width()).unwrap_or(1).max(1)
        };
        if columns > row.width() - used {
            append_operator_cells(row, used, text);
            used = 0;
        }
        row.set(used, 0, cell);
        used += columns;
    }
    append_operator_cells(row, used, text);
}

fn render_operator_text(rendered: &str, layout: OperatorLayout) -> String {
    // Reuse a single bounded row. One long line in an otherwise narrow report
    // used to allocate and scan the maximum width for every line.
    let width = u16::try_from(rendered.len().clamp(4, 256)).unwrap_or(256);
    let mut row = frankentui::Buffer::new(width, 1);
    let mut text = String::with_capacity(rendered.len().min(64 * 1024));
    match layout {
        OperatorLayout::Verbatim => {
            append_operator_text(&mut row, &mut text, rendered.chars(), layout);
        }
        OperatorLayout::Surface => {
            let limit = usize::from(u16::MAX);
            for (index, line) in rendered.lines().take(limit).enumerate() {
                if index > 0 {
                    text.push('\n');
                }
                append_operator_text(
                    &mut row,
                    &mut text,
                    line.chars().take(limit),
                    OperatorLayout::Surface,
                );
                while text.ends_with(' ') {
                    text.pop();
                }
            }
        }
    }
    text
}

fn write_human_line(mut output: impl std::io::Write, rendered: &str) -> Result<()> {
    let mut text = render_operator_text(rendered, OperatorLayout::Verbatim);
    text.push('\n');
    output.write_all(text.as_bytes())?;
    Ok(())
}

pub(crate) fn render_operator_surface_with_frankentui(
    _surface_name: &str,
    rendered: &str,
) -> String {
    render_operator_text(rendered, OperatorLayout::Surface)
}

pub(crate) fn emit_operator_surface_output(surface_name: &str, rendered: &str) -> Result<()> {
    use std::io::Write as _;

    let surface = render_operator_surface_with_frankentui(surface_name, rendered);
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(surface.as_bytes())?;
    stdout.write_all(b"\n")?;
    Ok(())
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("failed syncing directory {}", path.display()))
}

pub(crate) fn normalized_directory(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

pub(crate) fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = normalized_directory(path.parent().unwrap_or_else(|| Path::new(".")));
    let parent_existed = parent.is_dir();
    if !parent_existed {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("failed deriving file name for {}", path.display()))?;
    let temp_path = path.with_file_name(format!("{file_name}.tmp-{}", Uuid::now_v7()));
    let mut temp_guard = TempFileGuard::new(temp_path.clone());
    {
        let mut temp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .with_context(|| format!("failed opening {}", temp_path.display()))?;
        use std::io::Write as _;
        temp_file
            .write_all(bytes)
            .and_then(|()| temp_file.sync_all())
            .with_context(|| format!("failed writing {}", temp_path.display()))?;
    }
    std::fs::rename(&temp_path, path).with_context(|| {
        format!(
            "failed promoting temporary artifact {} -> {}",
            temp_path.display(),
            path.display()
        )
    })?;
    temp_guard.defuse();
    sync_directory(parent)?;
    if !parent_existed && let Some(ancestor) = parent.parent() {
        let ancestor = normalized_directory(ancestor);
        if ancestor != parent {
            sync_directory(ancestor)?;
        }
    }
    Ok(())
}

pub(crate) fn clap_error_should_emit_json(err: &clap::Error) -> bool {
    use clap::error::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            | ErrorKind::DisplayVersion
            // bd-ymbjw: an unknown/removed subcommand has no handler and no
            // command-specific error schema. It must keep clap's native
            // usage-error contract (human stderr, exit code 2) even when
            // `--json` appears elsewhere on the command line, so removed or
            // mistyped subcommands fail at CLI parsing instead of being
            // converted into a fabricated command error envelope.
            | ErrorKind::InvalidSubcommand
    ) {
        return false;
    }
    std::env::args().any(|arg| arg == "--json")
}

pub(crate) fn clap_json_error_surface() -> (&'static str, &'static str) {
    let positional: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    let top = positional.first().map(String::as_str).unwrap_or("cli");
    let sub = positional.get(1).map(String::as_str);
    match (top, sub) {
        ("remotecap", Some("issue")) => ("franken-node/remotecap-error-cli/v1", "remotecap.issue"),
        ("remotecap", Some("use")) => ("franken-node/remotecap-error-cli/v1", "remotecap.use"),
        ("remotecap", Some("invoke")) => {
            ("franken-node/remotecap-error-cli/v1", "remotecap.invoke")
        }
        ("remotecap", Some("verify")) => {
            ("franken-node/remotecap-error-cli/v1", "remotecap.verify")
        }
        ("remotecap", Some("revoke")) => {
            ("franken-node/remotecap-error-cli/v1", "remotecap.revoke")
        }
        ("debug", Some("trace")) => (DEBUG_ERROR_CLI_SCHEMA_VERSION, "debug.trace"),
        ("debug", Some("explain")) => (DEBUG_ERROR_CLI_SCHEMA_VERSION, "debug.explain"),
        ("debug", Some("evidence")) => (DEBUG_ERROR_CLI_SCHEMA_VERSION, "debug.evidence"),
        ("trust", Some("revoke")) => ("franken-node/trust-error-cli/v1", "trust.revoke"),
        ("trust", Some("quarantine")) => ("franken-node/trust-error-cli/v1", "trust.quarantine"),
        ("trust", Some("release")) => ("franken-node/trust-release-error/v1", "trust.release"),
        ("trust", Some("zk-attest")) => ("franken-node/trust-error-cli/v1", "trust.zk-attest"),
        ("trust", Some("vef-prove")) => ("franken-node/trust-error-cli/v1", "trust.vef-prove"),
        ("trust", Some("resolution-receipt")) => (
            "franken-node/trust-error-cli/v1",
            "trust.resolution-receipt",
        ),
        ("trust", Some("ecosystem-telemetry")) => (
            "franken-node/trust-error-cli/v1",
            "trust.ecosystem-telemetry",
        ),
        ("trust", Some("governance-audit")) => {
            ("franken-node/trust-error-cli/v1", "trust.governance-audit")
        }
        ("trust-card", Some("show")) => ("franken-node/trust-card-error-cli/v1", "trust-card.show"),
        ("trust-card", Some("export")) => {
            ("franken-node/trust-card-error-cli/v1", "trust-card.export")
        }
        ("trust-card", Some("compare")) => {
            ("franken-node/trust-card-error-cli/v1", "trust-card.compare")
        }
        ("trust-card", Some("diff")) => ("franken-node/trust-card-error-cli/v1", "trust-card.diff"),
        ("trust-card", Some("reputation")) => (
            "franken-node/trust-card-error-cli/v1",
            "trust-card.reputation",
        ),
        ("fleet", Some("release")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.release"),
        ("fleet", Some("agent")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.agent"),
        ("fleet", Some("describe")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.describe"),
        ("fleet", Some("status")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.status"),
        ("fleet", Some("reconcile")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.reconcile"),
        ("fleet", Some("hold")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.hold"),
        ("fleet", Some("resume")) => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet.resume"),
        ("ltv", Some("attest")) => (LTV_ERROR_CLI_SCHEMA, "ltv.attest"),
        ("ltv", Some("verify-as-of")) => (LTV_ERROR_CLI_SCHEMA, "ltv.verify-as-of"),
        ("incident", Some("bundle")) => ("franken-node/incident-error-cli/v1", "incident.bundle"),
        ("incident", Some("replay")) => ("franken-node/incident-error-cli/v1", "incident.replay"),
        ("incident", Some("counterfactual")) => (
            "franken-node/incident-error-cli/v1",
            "incident.counterfactual",
        ),
        ("safe-mode", Some("enter")) => (SAFE_MODE_CLI_SCHEMA_VERSION, "safe-mode.enter"),
        ("safe-mode", Some("exit")) => (SAFE_MODE_CLI_SCHEMA_VERSION, "safe-mode.exit"),
        ("safe-mode", Some("status")) => (SAFE_MODE_CLI_SCHEMA_VERSION, "safe-mode.status"),
        ("registry", Some("search")) => ("franken-node/registry-error-cli/v1", "registry.search"),
        ("registry", Some("verify")) => ("franken-node/registry-error-cli/v1", "registry.verify"),
        ("registry", Some("publish")) => ("franken-node/registry-error-cli/v1", "registry.publish"),
        ("registry", Some("gc")) => ("franken-node/registry-error-cli/v1", "registry.gc"),
        ("ops", Some("compat-corpus-run")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.compat-corpus-run")
        }
        ("ops", Some("validation-closeout")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.validation-closeout")
        }
        ("ops", Some("session-inventory")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.session-inventory")
        }
        ("ops", Some("health-check")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.health-check"),
        ("ops", Some("resource-governor")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.resource-governor")
        }
        ("ops", Some("validation-readiness")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.validation-readiness")
        }
        ("ops", Some("config-audit")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.config-audit"),
        ("ops", Some("metrics")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.metrics"),
        ("ops", Some("proof-carrying-evidence")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.proof-carrying-evidence")
        }
        ("ops", Some("evidence-index")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.evidence-index"),
        ("ops", Some("swarm-handoff")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.swarm-handoff"),
        ("ops", Some("swarm-scenario")) => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.swarm-scenario"),
        ("ops", Some("fault-schedule-audit")) => {
            (OPS_ERROR_CLI_SCHEMA_VERSION, "ops.fault-schedule-audit")
        }
        ("doctor", Some("evidence-readiness")) => {
            (DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor.evidence-readiness")
        }
        ("doctor", Some("close-condition")) => {
            (DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor.close-condition")
        }
        ("doctor", Some("workspace-pressure")) => {
            (DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor.workspace-pressure")
        }
        ("doctor", Some("process-spawn-readiness")) => (
            DOCTOR_ERROR_CLI_SCHEMA_VERSION,
            "doctor.process-spawn-readiness",
        ),
        ("migrate", Some("audit")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.audit"),
        ("migrate", Some("autopilot")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.autopilot"),
        ("migrate", Some("rewrite")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.rewrite"),
        ("migrate", Some("validate")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.validate"),
        ("migrate", Some("rollout")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.rollout"),
        ("migrate", Some("report")) => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate.report"),
        ("runtime", Some("lane")) => match positional.get(2).map(String::as_str) {
            Some("assign") => (RUNTIME_ERROR_CLI_SCHEMA_VERSION, "runtime.lane.assign"),
            Some("status") => (RUNTIME_ERROR_CLI_SCHEMA_VERSION, "runtime.lane.status"),
            _ => (RUNTIME_ERROR_CLI_SCHEMA_VERSION, "runtime.lane"),
        },
        ("runtime", Some("epoch")) => (RUNTIME_ERROR_CLI_SCHEMA_VERSION, "runtime.epoch"),
        ("runtime", Some("supervision-audit")) => (
            RUNTIME_ERROR_CLI_SCHEMA_VERSION,
            "runtime.supervision-audit",
        ),
        ("verify", Some("release")) => (VERIFY_RELEASE_ERROR_CLI_SCHEMA_VERSION, "verify.release"),
        ("verify", Some("source-graph")) => (
            VERIFY_SOURCE_GRAPH_ERROR_CLI_SCHEMA_VERSION,
            "verify.source-graph",
        ),
        ("verify", Some("lockstep")) => {
            (VERIFY_LOCKSTEP_ERROR_CLI_SCHEMA_VERSION, "verify.lockstep")
        }
        ("verify", Some("module")) => ("franken-node/verify-error-cli/v1", "verify.module"),
        ("verify", Some("migration")) => ("franken-node/verify-error-cli/v1", "verify.migration"),
        ("verify", Some("compatibility")) => {
            ("franken-node/verify-error-cli/v1", "verify.compatibility")
        }
        ("verify", Some("corpus")) => ("franken-node/verify-error-cli/v1", "verify.corpus"),
        ("verify", Some("transparency-log")) => (
            "franken-node/verify-error-cli/v1",
            "verify.transparency-log",
        ),
        ("verify", Some("recovery-runbook")) => (
            "franken-node/verify-error-cli/v1",
            "verify.recovery-runbook",
        ),
        ("verify", Some("zk-attestation")) => {
            ("franken-node/verify-error-cli/v1", "verify.zk-attestation")
        }
        ("verify", Some("vef-proof")) => ("franken-node/verify-error-cli/v1", "verify.vef-proof"),
        ("proofs", Some("queue")) => (PROOFS_ERROR_CLI_SCHEMA_VERSION, "proofs.queue.status"),
        ("proofs", Some("workers")) => (PROOFS_ERROR_CLI_SCHEMA_VERSION, "proofs.workers.restart"),
        ("bench", Some("run")) => (BENCH_RUN_ERROR_CLI_SCHEMA_VERSION, "bench.run"),
        _ => match top {
            "doctor" => (DOCTOR_ERROR_CLI_SCHEMA_VERSION, "doctor"),
            "init" => (INIT_ERROR_CLI_SCHEMA_VERSION, "init"),
            "run" => ("franken-node/run-error-cli/v1", "run"),
            "ltv" => (LTV_ERROR_CLI_SCHEMA, "ltv"),
            "ops" => (OPS_ERROR_CLI_SCHEMA_VERSION, "ops"),
            "debug" => (DEBUG_ERROR_CLI_SCHEMA_VERSION, "debug"),
            "migrate" => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate"),
            "runtime" => (RUNTIME_ERROR_CLI_SCHEMA_VERSION, "runtime"),
            "proofs" => (PROOFS_ERROR_CLI_SCHEMA_VERSION, "proofs"),
            "trust" => ("franken-node/trust-error-cli/v1", "trust"),
            "fleet" => (FLEET_CLI_ERROR_SCHEMA_VERSION, "fleet"),
            "registry" => ("franken-node/registry-error-cli/v1", "registry"),
            "remotecap" => ("franken-node/remotecap-error-cli/v1", "remotecap"),
            "incident" => ("franken-node/incident-error-cli/v1", "incident"),
            "safe-mode" => (SAFE_MODE_CLI_SCHEMA_VERSION, "safe-mode"),
            "verify" => ("franken-node/verify-error-cli/v1", "verify"),
            "bench" => (BENCH_RUN_ERROR_CLI_SCHEMA_VERSION, "bench"),
            "trust-card" => ("franken-node/trust-card-error-cli/v1", "trust-card"),
            "migrate-report" => (MIGRATE_ERROR_CLI_SCHEMA_VERSION, "migrate-report"),
            _ => ("franken-node/cli-error/v1", "cli"),
        },
    }
}

/// Fast-path CLI wrapper for `franken-node run ...` that avoids constructing
/// the full ~9.7k-line multi-subcommand `clap::Command` tree on every script
/// execution. Any parse failure (including `--help`, `-h`, `--version`, `-V`,
/// flag conflicts, or unknown flags) falls back unconditionally to `Cli`,
/// guaranteeing byte-for-byte identical help, version, and error behavior.
#[derive(Debug, clap::Parser)]
#[command(
    name = "franken-node",
    version,
    about,
    long_about = None,
    propagate_version = true
)]
pub(crate) struct RunOnlyCli {
    #[command(subcommand)]
    pub(crate) command: RunOnlyCommand,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum RunOnlyCommand {
    /// Run app under policy-governed runtime controls.
    Run(cli::RunArgs),
}

// Audit, rewrite and validate often run as three consecutive processes.
// Build only the migration subtree on success, without adding it to the
// run parser. The full CLI below owns all diagnostics and help text.
#[derive(Debug, clap::Parser)]
#[command(name = "franken-node", version, propagate_version = true)]
pub(crate) enum MigrationOnlyCli {
    #[command(subcommand)]
    Migrate(cli::MigrateCommand),
}

pub(crate) fn try_parse_cli_from<I, T>(args: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    if args.get(1).is_some_and(|arg| arg == "run")
        && let Ok(RunOnlyCli {
            command: RunOnlyCommand::Run(run_args),
        }) = RunOnlyCli::try_parse_from(args.iter())
    {
        return Ok(Cli {
            command: Command::Run(run_args),
        });
    }
    if args.get(1).is_some_and(|arg| arg == "migrate")
        && let Ok(MigrationOnlyCli::Migrate(command)) =
            MigrationOnlyCli::try_parse_from(args.iter())
    {
        return Ok(Cli {
            command: Command::Migrate(command),
        });
    }
    Cli::try_parse_from(args)
}

pub(crate) fn parse_cli() -> Cli {
    match try_parse_cli_from(std::env::args_os()) {
        Ok(cli) => cli,
        Err(err) => {
            if clap_error_should_emit_json(&err) {
                let (schema, command) = clap_json_error_surface();
                let message = err.to_string();
                let _ = emit_named_cli_error_json(schema, command, message.trim());
                fail_closed_after_json();
            }
            err.exit()
        }
    }
}

#[cfg(test)]
pub(crate) fn test_cwd_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(test)]
mod operator_output_tests {
    use super::*;

    #[test]
    fn operator_surface_preserves_glyphs_across_row_and_chunk_boundaries() {
        let surface = |s: &str| render_operator_surface_with_frankentui("test", s);
        assert_eq!(surface(""), "");
        assert_eq!(surface("\n\n"), "\n");
        assert_eq!(surface("x\tz   \r\n  \n  y \n"), "x z\n\n  y");
        let prefix = "A".repeat(255);
        let wide = "界".repeat(129);
        let source = format!("{prefix}界t\n{wide}    \nZ\n\n界x\ne\u{301}\n界");
        assert_eq!(
            surface(&source),
            format!("{prefix}界t\n{wide}\nZ\n\n界x\ne\u{301}\n界")
        );
    }

    #[test]
    fn operator_surface_bounds_both_axes_without_truncating_plain_output() {
        let limit = usize::from(u16::MAX);
        let long = "x".repeat(limit);
        let source = format!("{long}extra\ns");
        assert_eq!(
            render_operator_surface_with_frankentui("test", &source),
            format!("{long}\ns")
        );
        let tall = "z\n".repeat(limit);
        assert_eq!(
            render_operator_surface_with_frankentui("test", &format!("{tall}extra")),
            tall.trim_end()
        );
        let verbatim = format!("{source}\n{tall}界\t \0\r\n  ");
        let mut bytes = Vec::new();
        write_human_line(&mut bytes, &verbatim).unwrap();
        assert_eq!(bytes, format!("{verbatim}\n").as_bytes());
    }

    #[test]
    fn operator_json_keeps_protocol_escaping_and_no_partial_serialization() {
        let report = serde_json::json!({"line": "a\n界\t  "});
        let mut bytes = Vec::new();
        write_json_line(&mut bytes, &report, false).unwrap();
        assert_eq!(bytes, "{\"line\":\"a\\n界\\t  \"}\n".as_bytes());
        bytes.clear();
        write_json_line(&mut bytes, &report, true).unwrap();
        assert_eq!(bytes, "{\n  \"line\": \"a\\n界\\t  \"\n}\n".as_bytes());
        bytes.clear();
        let invalid = std::collections::BTreeMap::from([(vec![1, 2], true)]);
        assert!(write_json_line(&mut bytes, &invalid, true).is_err());
        assert!(bytes.is_empty());
        let mut short = [0_u8; 2];
        assert!(write_json_line(&mut short[..], &report, false).is_err());
        assert!(write_human_line(&mut short[..], "x界").is_err());
    }
}
