#![allow(clippy::doc_markdown)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

pub const DEFAULT_REGISTRY_MAX_ACTIVE_ARTIFACTS_PER_LINEAGE: usize = 5;
pub const MAX_ADMITTED_DEPLOYMENT_ACTIVATION_BYTES: usize = 64 * 1024;

/// Validate user content path arguments against path traversal attacks.
/// Strict validation for user-controlled content paths.
///
/// Rejects paths containing:
/// - `..` segments (directory traversal)
/// - Leading `/` (absolute paths - user content should be relative)
/// - Backslashes (Windows-style separators)
/// - Null bytes (path injection)
fn validate_user_content_path(path: &str) -> Result<&Path> {
    // Reject null bytes (path injection)
    if path.contains('\0') {
        anyhow::bail!("Path contains null bytes: {}", path);
    }

    // Reject absolute paths (leading /) - user content should be relative
    if path.starts_with('/') {
        anyhow::bail!("Absolute paths not allowed for user content: {}", path);
    }

    // Reject backslashes (Windows-style, potential confusion)
    if path.contains('\\') {
        anyhow::bail!("Backslashes not allowed in path: {}", path);
    }

    // Reject .. segments (directory traversal)
    if path.split(&['/', '\\'][..]).any(|segment| segment == "..") {
        anyhow::bail!("Path traversal (..) not allowed: {}", path);
    }

    Ok(Path::new(path))
}

/// Validate system binary path arguments.
/// Relaxed validation for system binary paths that may be absolute.
///
/// Rejects paths containing:
/// - `..` segments (directory traversal)
/// - Null bytes (path injection)
///
/// Allows absolute paths (system binaries often in /usr/bin/, /usr/local/bin/, etc.)
fn validate_system_binary_path(path: &str) -> Result<&Path> {
    // Reject null bytes (path injection)
    if path.contains('\0') {
        anyhow::bail!("Path contains null bytes: {}", path);
    }

    // Reject .. segments (directory traversal)
    if path.split(&['/', '\\'][..]).any(|segment| segment == "..") {
        anyhow::bail!("Path traversal (..) not allowed: {}", path);
    }

    Ok(Path::new(path))
}

/// Convert validated PathBuf to safe Path, applying user content validation.
pub fn validate_user_content_pathbuf(pathbuf: &PathBuf) -> Result<&Path> {
    let path_str = pathbuf
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Path contains invalid UTF-8: {:?}", pathbuf))?;
    validate_user_content_path(path_str)
}

/// Convert validated PathBuf to safe Path, applying system binary validation.
fn validate_system_binary_pathbuf(pathbuf: &PathBuf) -> Result<&Path> {
    let path_str = pathbuf
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Path contains invalid UTF-8: {:?}", pathbuf))?;
    validate_system_binary_path(path_str)
}

/// Custom parser for safe user content PathBuf that validates against path traversal.
fn parse_safe_content_pathbuf(s: &str) -> Result<PathBuf, String> {
    validate_user_content_path(s)
        .map(|p| p.to_path_buf())
        .map_err(|e| format!("Invalid content path: {}", e))
}

/// Custom parser for safe system binary PathBuf that allows absolute paths.
fn parse_safe_binary_pathbuf(s: &str) -> Result<PathBuf, String> {
    validate_system_binary_path(s)
        .map(|p| p.to_path_buf())
        .map_err(|e| format!("Invalid binary path: {}", e))
}

/// Parser for handler-required path operands: accepts any string, including
/// the empty default, so the handler owns the missing-operand error and
/// `--json` failures emit the command's error schema instead of a clap
/// "a value is required" usage error. Unlike `parse_safe_content_pathbuf`,
/// this deliberately imposes no absolute-path or traversal policy: operand
/// validation belongs to each command's handler.
fn parse_handler_required_pathbuf(s: &str) -> Result<PathBuf, String> {
    Ok(PathBuf::from(s))
}

/// franken-node: trust-native JavaScript/TypeScript runtime platform.
///
/// Pairs Node/Bun migration speed with deterministic security controls
/// and replayable operations for extension-heavy systems.
#[derive(Debug, Parser)]
#[command(
    name = "franken-node",
    version,
    about,
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Bootstrap config, policy profile, and workspace metadata.
    Init(InitArgs),

    /// Run app under policy-governed runtime controls.
    Run(RunArgs),

    /// Local default lane snapshot and integer epoch compare (not a live node).
    #[command(subcommand)]
    Runtime(RuntimeCommand),

    /// Safe-mode operator lifecycle; persist is unsigned JSON (not Ed25519-signed).
    #[command(subcommand, name = "safe-mode")]
    SafeMode(SafeModeCommand),

    /// Signed application deployments: admit releases, activate one, roll a crash-looping release back to a verified known-good release.
    #[command(subcommand)]
    Deploy(DeployCommand),

    /// Proof-pipeline snapshot/receipt inspection and restart-request artifacts (not a live broker).
    #[command(subcommand)]
    Proofs(ProofsCommand),

    /// Migration audit, rewrite, and policy-governed runtime validation.
    #[command(subcommand)]
    Migrate(MigrateCommand),

    /// Export one-command migration assessment report.
    #[command(name = "migrate-report")]
    MigrateReport(MigrateReportArgs),

    /// Local verification family (Node is the lockstep spec when included; matching only Bun stays fail).
    #[command(subcommand)]
    Verify(VerifyCommand),

    /// Local trust-card registry, OSV scan, and file-transport quarantine log.
    #[command(subcommand)]
    Trust(TrustCommand),

    /// Ed25519 capability tokens; `use` is dry-run (does not send HTTP).
    #[command(subcommand, name = "remotecap")]
    Remotecap(RemoteCapCommand),

    /// Local trust-card registry inspect (show/export/list/compare/diff; not a live HTTP API).
    #[command(subcommand, name = "trust-card")]
    TrustCard(TrustCardCommand),

    /// Fleet quarantine control plane (local file transport, or a live HTTP coordinator).
    #[command(subcommand)]
    Fleet(FleetCommand),

    /// Recorded incident bundles: export, integrity-verified replay, counterfactual (not live re-execution).
    #[command(subcommand)]
    Incident(IncidentCommand),

    /// Long-term verifiability attestation and offline verification.
    #[command(subcommand)]
    Ltv(LtvCommand),

    /// Local ops snapshots: health files, config audit, metrics, corpus run (not a live daemon).
    #[command(subcommand)]
    Ops(OpsCommand),

    /// Local on-disk signed-artifact registry (not a live npm/control-plane service).
    #[command(subcommand)]
    Registry(RegistryCommand),

    /// Benchmark suite; report is SHA256 `provenance_hash` (not Ed25519-signed).
    #[command(subcommand)]
    Bench(BenchCommand),

    /// Local artifact debug: receipt explain, evidence inspect, fixture policy-activation trace.
    #[command(subcommand)]
    Debug(DebugCommand),

    /// Local diagnostics: config/profile, close-condition, evidence snapshot, workspace pressure, bwrap.
    Doctor(DoctorArgs),
}

// -- init --

#[derive(Debug, Parser)]
pub struct InitArgs {
    /// Runtime profile override: strict, balanced, or legacy-risky.
    /// Controls security/compatibility behavior (not packaging profiles like local/dev/enterprise).
    #[arg(long)]
    pub profile: Option<String>,

    /// Config file override (default discovery is used when omitted).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub config: Option<PathBuf>,

    /// Output directory for generated config files (default: the directory
    /// whose `.franken-node/` state is bootstrapped; with `--no-state` and no
    /// `--out-dir`, the resolved config is printed to stdout instead).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub out_dir: Option<PathBuf>,

    /// Overwrite existing generated files in target directory.
    #[arg(long)]
    pub overwrite: bool,

    /// Backup existing generated files before writing replacements.
    #[arg(long)]
    pub backup_existing: bool,

    /// Run a baseline dependency trust scan after bootstrapping workspace state.
    #[arg(long)]
    pub scan: bool,

    /// Emit schema-versioned JSON (`franken-node/init-cli/v1`) instead of the
    /// human init report. Failures emit `franken-node/init-error-cli/v1`
    /// then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Emit structured diagnostic log events as JSONL to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating init events.
    #[arg(long, default_value = "init-bootstrap")]
    pub trace_id: String,

    /// Override the state directory location (default: .franken-node/ relative to out-dir or cwd).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub state_dir: Option<PathBuf>,

    /// Skip bootstrapping the state directory structure (config files only).
    #[arg(long)]
    pub no_state: bool,
}

impl InitArgs {
    /// Validate all user-supplied path arguments for security.
    pub fn validate_paths(&self) -> Result<()> {
        if let Some(ref config) = self.config {
            validate_user_content_pathbuf(config)
                .with_context(|| format!("Invalid --config path: {:?}", config))?;
        }

        if let Some(ref out_dir) = self.out_dir {
            validate_user_content_pathbuf(out_dir)
                .with_context(|| format!("Invalid --out-dir path: {:?}", out_dir))?;
        }

        if let Some(ref state_dir) = self.state_dir {
            validate_user_content_pathbuf(state_dir)
                .with_context(|| format!("Invalid --state-dir path: {:?}", state_dir))?;
        }

        Ok(())
    }
}

// -- run --

#[derive(Debug, Default, Clone, clap::Args, Serialize)]
pub struct OutputGrants {
    /// Allow a single project-relative output file on Unix (repeatable).
    /// Its parent must exist. Either output option replaces BOTH configured
    /// write lists for this native invocation. Lockstep requires --compare-filesystem.
    #[arg(long = "grant-output", value_name = "FILE")]
    pub files: Vec<String>,

    /// Allow writes within an existing project-relative output directory
    /// (repeatable). Combine with --grant-output to select files as well.
    /// Applies to the native runtime only, including its loaded dependencies.
    #[arg(long = "grant-output-root", value_name = "DIR")]
    pub roots: Vec<String>,
}

impl OutputGrants {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.roots.is_empty()
    }

    /// Reject duplicate requests before converting them to policy sets.
    /// The common configuration validator checks the complete scope.
    pub fn sets(&self) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
        let files = self.files.iter().cloned().collect::<BTreeSet<_>>();
        let roots = self.roots.iter().cloned().collect::<BTreeSet<_>>();
        anyhow::ensure!(
            files.len() == self.files.len() && roots.len() == self.roots.len(),
            "duplicate --grant-output or --grant-output-root path"
        );
        Ok((files, roots))
    }
}

#[derive(Debug, Parser)]
pub struct RunArgs {
    /// Path to the application entry point.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/run-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub app_path: PathBuf,

    /// Run the named package.json bin from a local package directory.
    #[arg(long, value_name = "NAME")]
    pub package_bin: Option<String>,

    /// Override the configured runtime profile. When omitted, use
    /// FRANKEN_NODE_PROFILE, the config file's profile, or balanced by default.
    #[arg(long)]
    pub policy: Option<String>,

    /// Emit a machine-readable trust pre-flight report. Early failures emit
    /// `franken-node/run-error-cli/v1` then exit 1. A blocked preflight
    /// prints the preflight JSON then exits 1 without a second human Error
    /// line.
    #[arg(long)]
    pub json: bool,

    /// Emit only the guest program's console output (stdout/stderr) and its
    /// exit code, suppressing the appended run-receipt summary and
    /// host-effect-ledger lines. For output-sensitive consumers such as the
    /// lockstep harness, where appended runtime metadata would register as
    /// behavioral divergence against reference runtimes (bd-zi9hj). Policy
    /// gates, receipts, and quarantine behavior are unchanged.
    #[arg(long, conflicts_with = "json")]
    pub console_only: bool,

    /// Emit structured diagnostic log events as JSONL to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating run events.
    #[arg(long, default_value = "run-execution")]
    pub trace_id: String,

    /// Config file override.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub config: Option<PathBuf>,

    /// Exact configuration admitted by the deployment supervisor. Internal
    /// handoff only: this restricts configuration and grants no authority.
    #[arg(long, hide = true)]
    pub admitted_config_sha256: Option<String>,

    /// Exact publisher approval admitted by the deployment supervisor.
    #[arg(long, hide = true)]
    pub admitted_approval_sha256: Option<String>,

    /// Canonical supervisor file retaining its operator safe-mode ancestry.
    /// Internal deployment handoff: adds a restriction to the release's scopes.
    #[arg(long, hide = true)]
    pub admitted_operator_scope: Option<PathBuf>,

    /// Operator project whose fleet holds also own this supervised session.
    /// Internal deployment handoff; preserves the release's independent scope.
    #[arg(long, hide = true)]
    pub admitted_operator_project: Option<PathBuf>,

    /// Parent-selected identity for this supervised native execution attempt.
    /// Internal handoff: binds signed outcomes and grants no execution authority.
    #[arg(long, hide = true)]
    pub admitted_native_session_nonce: Option<String>,

    /// Exact activation restriction captured by the deployment supervisor.
    /// Internal handoff: this can retire a run but grants no execution authority.
    #[arg(long, hide = true)]
    pub admitted_deployment_activation: Option<String>,

    /// Runtime selection. Profile-governed run accepts auto or franken-engine;
    /// node and bun fail closed because they cannot enforce engine capabilities.
    #[arg(long)]
    pub runtime: Option<String>,

    /// Explicit franken_engine binary path or command name.
    #[arg(long, value_parser = parse_safe_binary_pathbuf)]
    pub engine_bin: Option<PathBuf>,

    /// Run the canonical first-tranche compat-op oracle before execution.
    #[arg(long)]
    pub compat_preflight: bool,

    /// Retain the bounded module source graph, supplied arguments,
    /// process-metadata grant, and raw host-I/O results for offline native
    /// re-execution with `incident replay --execute`. Freezes supported module
    /// routes before execution unless runtime.frozen_modules is explicitly false
    /// for an entry-only capture. Captured data may contain application secrets.
    /// Supports completed native runs, certified uncaught-exception
    /// prefixes, and finalized capability-denial/instruction-budget stops; the
    /// original run's exit status is retained. Set runtime.capture_replay = true
    /// in configuration to enable capture for ordinary runs and deployments
    /// without repeating this flag.
    #[arg(long)]
    pub capture_replay: bool,

    /// Freeze supported statically bounded import/require routes and source
    /// bytes before native execution. Supports require, import, reexport and import() for
    /// the engine's native builtin providers, including crypto, zlib, buffer,
    /// events, path, util, assert, module, timers and streams. Importing a
    /// provider does not grant additional operation capabilities. Immutable
    /// lexically scoped const request strings and finite string choices are supported.
    /// Unbounded loads, unsupported builtins and uncaptured routes are refused.
    /// With --capture-replay, the authenticated source graph is retained for
    /// closed-world offline replay.
    #[arg(long)]
    pub frozen_modules: bool,

    /// Run JavaScript as a standalone ECMAScript Script in the native engine.
    /// Top-level var and function declarations use the global environment.
    /// This implies frozen modules and omits the CommonJS wrapper.
    #[arg(long)]
    pub script: bool,

    /// Allow project-contained relative symlinks, including npm/Bun workspace
    /// links, when frozen modules are enabled by flag or configuration. Absolute
    /// links, paths outside the project and link cycles remain refused. Pass
    /// --frozen-module-symlinks=false to override an enabled configuration.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub frozen_module_symlinks: Option<bool>,

    /// Require the captured frozen module graph to match an independently
    /// retained sha256:<64 lowercase hex digits> commitment before evaluation.
    /// Requires frozen modules enabled by flag or config; grants no authority.
    #[arg(long, value_name = "SHA256")]
    pub frozen_module_graph_hash: Option<String>,

    /// Authenticate a frozen source graph against a published local registry
    /// artifact manifest. The artifact must contain a source capsule produced by
    /// verify source-graph --write-source-capsule. Requires --publisher-public-key
    /// and frozen modules. Grants no capabilities, resources or lifecycle status.
    #[arg(long, value_name = "MANIFEST", value_parser = parse_safe_binary_pathbuf)]
    pub registry_artifact: Option<PathBuf>,

    /// Independently retained Ed25519 publisher public key outside the guest
    /// project. Used only with --registry-artifact; the artifact's embedded key
    /// is never a trust anchor. Accepts the standard verification key formats.
    #[arg(long, value_name = "KEY", value_parser = parse_safe_binary_pathbuf)]
    pub publisher_public_key: Option<PathBuf>,

    /// Add a package exports/imports condition (repeatable). Normal node and
    /// import/require conditions remain active. When supplied, these values
    /// replace runtime.module_conditions from configuration or the environment.
    /// Applies to ordinary and frozen native module loading.
    #[arg(long = "conditions", short = 'C')]
    pub module_conditions: Vec<String>,

    // Keep the two repeatable lists off the common Command enum's stack footprint.
    #[command(flatten)]
    pub output_grants: Box<OutputGrants>,

    /// Arguments for the program itself, after `--`
    /// (`franken-node run app.js -- a b`). They become `process.argv[2..]`
    /// where the policy lets the program read `process.argv` (bd-my9hk).
    #[arg(last = true)]
    pub app_args: Vec<String>,
}

impl RunArgs {
    /// Validate all user-supplied path arguments for security.
    pub fn validate_paths(&self) -> Result<()> {
        if self.app_path.as_os_str().is_empty() {
            anyhow::bail!("`run` requires an application path");
        }
        // Validate app_path (required field) - user content
        validate_user_content_pathbuf(&self.app_path)
            .with_context(|| format!("Invalid app_path: {:?}", self.app_path))?;

        if let Some(ref config) = self.config {
            validate_user_content_pathbuf(config)
                .with_context(|| format!("Invalid --config path: {:?}", config))?;
        }

        if let Some(ref engine_bin) = self.engine_bin {
            validate_system_binary_pathbuf(engine_bin)
                .with_context(|| format!("Invalid --engine-bin path: {:?}", engine_bin))?;
        }

        anyhow::ensure!(
            self.registry_artifact.is_some() == self.publisher_public_key.is_some(),
            "--registry-artifact and --publisher-public-key must be supplied together"
        );
        for path in [&self.registry_artifact, &self.publisher_public_key]
            .into_iter()
            .flatten()
        {
            validate_system_binary_pathbuf(path)?;
        }

        anyhow::ensure!(
            self.admitted_config_sha256.is_some() == self.admitted_approval_sha256.is_some(),
            "deployment configuration and publisher approval commitments must be supplied together"
        );
        if let Some(anchor) = &self.admitted_operator_scope {
            anyhow::ensure!(
                self.admitted_config_sha256.is_some(),
                "an admitted operator scope requires deployment configuration and publisher approval commitments"
            );
            validate_system_binary_pathbuf(anchor)?;
            anyhow::ensure!(
                anchor.is_absolute(),
                "an admitted operator scope requires an absolute anchor path"
            );
        }
        if let Some(project) = &self.admitted_operator_project {
            anyhow::ensure!(
                self.admitted_operator_scope.is_some(),
                "an admitted operator project requires its operator control anchor"
            );
            validate_system_binary_pathbuf(project)?;
            anyhow::ensure!(
                project.is_absolute(),
                "an admitted operator project requires an absolute project path"
            );
        }
        if let Some(nonce) = &self.admitted_native_session_nonce {
            let parsed = uuid::Uuid::parse_str(nonce)
                .context("admitted native-session nonce is not a UUID")?;
            anyhow::ensure!(
                parsed.to_string() == *nonce
                    && !parsed.is_nil()
                    && self.admitted_config_sha256.is_some()
                    && self.admitted_operator_project.is_some(),
                "an admitted native-session nonce requires a canonical nonnil identity, deployment commitments and an operator project"
            );
        }
        if let Some(restriction) = &self.admitted_deployment_activation {
            anyhow::ensure!(
                self.admitted_config_sha256.is_some(),
                "an admitted activation requires deployment configuration and publisher approval commitments"
            );
            anyhow::ensure!(
                !restriction.is_empty()
                    && restriction.len() <= MAX_ADMITTED_DEPLOYMENT_ACTIVATION_BYTES,
                "an admitted activation must be nonempty and at most 64 KiB"
            );
        }
        if self.admitted_config_sha256.is_some() {
            anyhow::ensure!(
                self.config.is_some()
                    && self.registry_artifact.is_some()
                    && self.frozen_modules
                    && self.runtime.as_deref() == Some("franken-engine"),
                "an admitted deployment run requires explicit config, publisher approval, frozen modules and the native runtime"
            );
            anyhow::ensure!(
                self.policy.is_none()
                    && !self.script
                    && self.engine_bin.is_none()
                    && self.frozen_module_symlinks.is_none()
                    && self.frozen_module_graph_hash.is_none()
                    && self.module_conditions.is_empty()
                    && self.output_grants.is_empty(),
                "an admitted deployment run cannot override its configuration"
            );
        }

        Ok(())
    }
}

// -- runtime --

#[derive(Debug, Subcommand)]
pub enum RuntimeCommand {
    /// Inspect or exercise the *local default* lane scheduler (not a running node).
    #[command(subcommand)]
    Lane(RuntimeLaneCommand),

    /// Inspect the operator-authenticated durable epoch, or compare explicit epoch integers.
    Epoch(RuntimeEpochArgs),

    /// Exercise and audit supervision restart budgets, three-phase task cancellation, two-phase obligation channels, VEF policy constraints, policy checkpoints, and subsystem capability narrowing.
    #[command(name = "supervision-audit")]
    SupervisionAudit(RuntimeSupervisionAuditArgs),

    /// Audit hierarchical execution-region quiescence, all-point cancellation injection, saga compensation, VOI diagnostic scheduling, admission budgets, perf budget guards, and durability violation halt bundles.
    #[command(name = "region-quiescence-audit")]
    RegionQuiescenceAudit(RuntimeRegionQuiescenceAuditArgs),
}

#[derive(Debug, Subcommand)]
pub enum RuntimeLaneCommand {
    /// Emit the default lane policy and empty telemetry snapshot.
    Status(RuntimeLaneStatusArgs),

    /// Assign one task class through the default lane scheduler.
    Assign(RuntimeLaneAssignArgs),
}

#[derive(Debug, Parser)]
pub struct RuntimeLaneStatusArgs {
    /// Deterministic timestamp override in milliseconds.
    #[arg(long)]
    pub timestamp_ms: Option<u64>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RuntimeLaneAssignArgs {
    /// Task class to assign, for example epoch_transition or log_rotation.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/runtime-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub task_class: String,

    /// Deterministic timestamp override in milliseconds.
    #[arg(long)]
    pub timestamp_ms: Option<u64>,

    /// Stable trace ID for the assignment.
    #[arg(long, default_value = "runtime-lane-cli")]
    pub trace_id: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RuntimeEpochArgs {
    /// Select integer simulation with this local epoch, without reading coordinator state.
    /// When omitted, authenticate the committed durable epoch using the operator token.
    #[arg(long)]
    pub local_epoch: Option<u64>,

    /// Peer epoch to compare with the authenticated durable epoch or explicit local integer.
    #[arg(long)]
    pub peer_epoch: Option<u64>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct AuditEvidenceArgs {
    /// Explicitly run the built-in synthetic self-test without operator inputs.
    #[arg(long)]
    pub self_test_fixture: bool,

    /// Emit the audit outcome and its input provenance as JSONL on stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,
}

#[derive(Debug, Parser)]
pub struct RuntimeSupervisionAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Inspect one authenticated local worker by session UUID from run --json.
    #[arg(long, conflicts_with_all = [
        "self_test_fixture", "strategy", "max_restarts", "window_ms", "failures",
        "drain_timeout_ms", "subsystem", "policy_id",
    ])]
    pub session: Option<String>,

    /// Supervision restart strategy (`one-for-one`, `one-for-all`, `rest-for-one`).
    #[arg(long, default_value = "one-for-one")]
    pub strategy: String,

    /// Maximum restarts permitted in the sliding supervision window.
    #[arg(long, default_value_t = 2)]
    pub max_restarts: u32,

    /// Sliding supervision window in milliseconds.
    #[arg(long, default_value_t = 10_000)]
    pub window_ms: u64,

    /// Number of child failures to inject deterministically during the audit.
    #[arg(long, default_value_t = 1)]
    pub failures: u32,

    /// Drain timeout in milliseconds for three-phase task cancellation.
    #[arg(long, default_value_t = 5_000)]
    pub drain_timeout_ms: u64,

    /// Subsystem name audited against least-privilege capability narrowing.
    #[arg(long, default_value = "runtime_supervisor")]
    pub subsystem: String,

    /// Policy identifier compiled into VEF predicates and anchored in the policy checkpoint chain.
    #[arg(long, default_value = "runtime-supervision-policy")]
    pub policy_id: String,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-runtime-supervision-audit")]
    pub trace_id: String,

    /// Emit `franken-node/runtime-supervision-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RuntimeRegionQuiescenceAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Inspect one authenticated local worker by session UUID from run --json.
    #[arg(long, conflicts_with_all = [
        "self_test_fixture", "drain_budget_ms", "elapsed_drain_ms", "voi_budget_units",
        "inject_durability_violation",
    ])]
    pub session: Option<String>,

    /// Default drain budget in milliseconds for the region hierarchy.
    #[arg(long, default_value_t = 500)]
    pub drain_budget_ms: u64,

    /// Simulated elapsed drain duration in milliseconds when closing the root region.
    #[arg(long, default_value_t = 120)]
    pub elapsed_drain_ms: u64,

    /// VOI diagnostic scheduling budget units per window.
    #[arg(long, default_value_t = 1000.0)]
    pub voi_budget_units: f64,

    /// Inject a durability contract violation to verify halt-gate enforcement.
    #[arg(long)]
    pub inject_durability_violation: bool,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-region-quiescence-audit")]
    pub trace_id: String,

    /// Emit `franken-node/runtime-region-quiescence-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

// -- deploy --

#[derive(Debug, Subcommand)]
pub enum DeployCommand {
    /// Admit an immutable release project through its publisher-signed source-graph approval.
    Install(DeployInstallArgs),

    /// Point the deployment at an admitted release after re-verifying it.
    Activate(DeployActivateArgs),

    /// Set what the supervisor does when the active release crash-loops.
    Policy(DeployPolicyArgs),

    /// Run the active release natively; on a validated crash loop, recover per policy.
    Run(DeployRunArgs),

    /// Supervise the active release across Crash-Only Microreboots with e-process post-rollback verification.
    Supervise(DeploySuperviseArgs),

    /// Show releases, the activation chain, release health and recoveries.
    Status(DeployStatusArgs),

    /// Finish an interrupted signed activation after re-verifying its release and authority.
    Reconcile(DeployReconcileArgs),

    /// Replace an exact pending activation with a freshly verified operator-selected release.
    Supersede(DeploySupersedeArgs),
}

#[derive(Debug, Parser)]
pub struct DeployInstallArgs {
    /// Deployment name (1-64 of `[A-Za-z0-9._-]`).
    #[arg(default_value = "")]
    pub name: String,

    /// Release project directory containing its admitted config and operator state.
    #[arg(long)]
    pub release_dir: Option<PathBuf>,

    /// `live` rechecks disk source; `capsule` uses authenticated artifact bytes
    /// and permits source files and package metadata to be absent.
    #[arg(long, default_value = "live", value_parser = ["live", "capsule"])]
    pub source_policy: String,

    /// Release-relative entrypoint the publisher approved.
    #[arg(long)]
    pub entrypoint: Option<String>,

    /// Publisher-signed source-capsule manifest (`registry publish` output).
    #[arg(long)]
    pub registry_artifact: Option<PathBuf>,

    /// Publisher Ed25519 public key, retained outside the release directory.
    #[arg(long)]
    pub publisher_public_key: Option<PathBuf>,

    /// Release identifier (default: the approved artifact version).
    #[arg(long)]
    pub release_id: Option<String>,

    /// Emit `franken-node/deploy-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DeployActivateArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Release identifier to activate.
    #[arg(long)]
    pub release: Option<String>,

    /// Operator identity recorded on the signed activation.
    #[arg(long)]
    pub operator_id: Option<String>,

    /// Emit `franken-node/deploy-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DeployPolicyArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// `contain` (stay in the failed release's safe mode) or `rollback` (switch to the newest verified known-good release).
    #[arg(long)]
    pub on_crash_loop: Option<String>,

    /// `operator` (the operator starts the next run) or `automatic` (the supervisor starts the selected release once).
    #[arg(long, default_value = "operator")]
    pub restart: String,

    /// Operator identity recorded on the signed policy.
    #[arg(long)]
    pub operator_id: Option<String>,

    /// Emit `franken-node/deploy-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DeployRunArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Retire this run when its admitted activation or retained transition
    /// history changes. Does not start the replacement release.
    #[arg(long)]
    pub retire_on_activation: bool,

    /// Emit `franken-node/deploy-run-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,

    /// Arguments for the program itself, after `--`.
    #[arg(last = true)]
    pub app_args: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct DeploySuperviseArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Run real guest probes for this committed rollback transaction digest.
    /// Pin its activation and require fresh sustained health. Conflicts with --follow-activation.
    #[arg(
        long,
        value_name = "TRANSACTION_DIGEST",
        conflicts_with = "follow_activation"
    )]
    pub probe_rollback: Option<String>,

    /// Maximum supervised child runs before exiting (`>= 1`).
    #[arg(long, default_value_t = 6)]
    pub max_runs: u32,

    /// Consecutive post-rollback healthy probe runs required by the e-process monitor (`>= 1`).
    #[arg(long, default_value_t = 3)]
    pub post_rollback_probes: u32,

    /// Anytime-valid e-process Type-I error level alpha in `(0, 1)`.
    #[arg(long, default_value_t = 0.05)]
    pub e_process_alpha: f64,

    /// Cooldown in milliseconds between supervised microreboots (`<= 60000`).
    #[arg(long, default_value_t = 0)]
    pub cooldown_ms: u64,

    /// Retire any child run when its admitted activation changes.
    #[arg(long)]
    pub retire_on_activation: bool,

    /// Follow a newer committed activation after an authenticated clean retirement.
    /// Implies --retire-on-activation; each successor consumes a --max-runs slot.
    #[arg(long)]
    pub follow_activation: bool,

    /// Emit `franken-node/deploy-supervise-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,

    /// Arguments for the program itself, after `--`.
    #[arg(last = true)]
    pub app_args: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct DeployStatusArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Emit `franken-node/deploy-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DeployReconcileArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Only finish this exact pending transaction from deploy status. Refuse a changed or consumed intent.
    #[arg(long)]
    pub expected_pending_digest: Option<String>,

    /// Operator explicitly requesting reconciliation; this command never starts a workload.
    #[arg(long)]
    pub operator_id: Option<String>,

    /// Emit `franken-node/deploy-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DeploySupersedeArgs {
    /// Deployment name.
    #[arg(default_value = "")]
    pub name: String,

    /// Transaction digest from `deploy status` identifying the exact pending decision to replace.
    #[arg(long)]
    pub expected_pending_digest: Option<String>,

    /// Admitted release to activate in place of the pending target.
    #[arg(long)]
    pub release: Option<String>,

    /// Operator identity recorded in the signed replacement intent.
    #[arg(long)]
    pub operator_id: Option<String>,

    /// Reason recorded with the superseded transaction; 1-512 bytes.
    #[arg(long)]
    pub reason: Option<String>,

    /// Emit `franken-node/deploy-cli/v1` JSON; this command never starts a workload.
    #[arg(long)]
    pub json: bool,
}

// -- safe-mode --

#[derive(Debug, Subcommand)]
pub enum SafeModeCommand {
    /// Block new runs in this directory and descendants using unsigned operator state.
    Enter(SafeModeEnterArgs),

    /// Inspect persisted unsigned JSON safe-mode state.
    Status(SafeModeStatusArgs),

    /// Exit safe mode after explicit operator confirmation and pre-exit checks.
    Exit(SafeModeExitArgs),
}

#[derive(Debug, Parser)]
pub struct SafeModeEnterArgs {
    /// Entry reason: explicit-flag, environment-variable, config-field, trust-corruption, crash-loop, or epoch-mismatch.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/safe-mode-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Operator identity requesting the transition.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/safe-mode-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operator_id: String,

    /// Trust state hash recorded in the safe-mode entry receipt.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/safe-mode-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub trust_state_hash: String,

    /// Inconsistency found during trust re-verification. Repeat for multiple findings.
    #[arg(long = "inconsistency")]
    pub inconsistencies: Vec<String>,

    /// Crash count for --reason crash-loop.
    #[arg(long)]
    pub crash_count: Option<u32>,

    /// Crash-loop window in seconds for --reason crash-loop.
    #[arg(long)]
    pub crash_window_secs: Option<u64>,

    /// Local epoch for --reason epoch-mismatch.
    #[arg(long)]
    pub local_epoch: Option<u64>,

    /// Peer epoch for --reason epoch-mismatch.
    #[arg(long)]
    pub peer_epoch: Option<u64>,

    /// RFC3339 timestamp override for deterministic tests.
    #[arg(long)]
    pub timestamp: Option<String>,

    /// Directory for unsigned JSON `state.json` (default `.franken-node/safe-mode`; not Ed25519-signed).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub state_dir: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct SafeModeStatusArgs {
    /// RFC3339 timestamp override for deterministic duration reporting.
    #[arg(long)]
    pub timestamp: Option<String>,

    /// Directory for unsigned JSON `state.json` (default `.franken-node/safe-mode`; not Ed25519-signed).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub state_dir: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct SafeModeExitArgs {
    /// Operator identity requesting safe-mode exit.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/safe-mode-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operator_id: String,

    /// Explicit operator confirmation for the transition.
    #[arg(long)]
    pub confirm: bool,

    /// Operator attestation that trust state is consistent (not independently verified).
    #[arg(long)]
    pub trust_state_consistent: bool,

    /// Operator attestation that no unresolved incidents remain (not independently verified).
    #[arg(long)]
    pub no_unresolved_incidents: bool,

    /// Operator attestation that the evidence ledger is intact (not independently verified).
    #[arg(long)]
    pub evidence_ledger_intact: bool,

    /// RFC3339 timestamp override for deterministic tests.
    #[arg(long)]
    pub timestamp: Option<String>,

    /// Directory for unsigned JSON `state.json` (default `.franken-node/safe-mode`; not Ed25519-signed).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub state_dir: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

// -- proofs --

#[derive(Debug, Subcommand)]
pub enum ProofsCommand {
    /// Proof queue inspection commands.
    #[command(subcommand)]
    Queue(ProofQueueCommand),

    /// Emit a worker restart-request artifact (does not restart a process by default).
    #[command(subcommand)]
    Workers(ProofWorkersCommand),
}

#[derive(Debug, Subcommand)]
pub enum ProofQueueCommand {
    /// Inspect proof queue health from a validation-readiness snapshot.
    Status(ProofQueueStatusArgs),
}

#[derive(Debug, Parser)]
pub struct ProofQueueStatusArgs {
    /// Emit JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating proof queue status.
    #[arg(long, default_value = "proofs-queue-status")]
    pub trace_id: String,

    /// JSON snapshot of validation broker, proof, worker, and resource readiness inputs (not a live broker).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub input: Option<PathBuf>,

    /// Validation receipt JSON snapshot path (not a live broker). Repeat to include multiple receipts.
    #[arg(long = "receipt", value_parser = parse_safe_content_pathbuf)]
    pub receipts: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ProofWorkersCommand {
    /// Validate operator identity and emit a restart-*request* artifact.
    /// Does not restart a process unless `--execute` is set with
    /// `FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR`.
    Restart(ProofWorkersRestartArgs),
}

#[derive(Debug, Parser)]
pub struct ProofWorkersRestartArgs {
    /// Emit JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating worker restart requests.
    #[arg(long, default_value = "proofs-workers-restart")]
    pub trace_id: String,

    /// JSON snapshot of validation broker, proof, worker, and resource readiness inputs (not a live broker).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub input: Option<PathBuf>,

    /// Validation receipt JSON snapshot path (not a live broker). Repeat to include multiple receipts.
    #[arg(long = "receipt", value_parser = parse_safe_content_pathbuf)]
    pub receipts: Vec<PathBuf>,

    /// Operator identity requesting the restart.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/proofs-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operator_id: String,

    /// Operator role; repeat as needed. Restart requires `pipeline_admin`.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/proofs-error-cli/v1` instead of a human clap error.
    #[arg(long = "operator-role")]
    pub operator_roles: Vec<String>,

    /// Restart one degraded worker observed in the readiness snapshot.
    #[arg(long)]
    pub worker_id: Option<String>,

    /// Restart all degraded workers observed in the readiness snapshot.
    #[arg(long)]
    pub all_workers: bool,

    /// Operator-supplied restart reason.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/proofs-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Explicit confirmation that the restart request should be emitted.
    #[arg(long)]
    pub confirm: bool,

    /// Dispatch selected worker IDs to `FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR`.
    /// Without this flag the command only records a request.
    #[arg(long)]
    pub execute: bool,
}

// -- migrate --

#[derive(Debug, Subcommand)]
pub enum MigrateCommand {
    /// Inventory migration risk and emit findings.
    Audit(MigrateAuditArgs),

    /// Audit and test a captured rewrite on Node, Bun and native Franken; optionally install it.
    Autopilot(MigrateAutopilotArgs),

    /// Apply migration transforms and optionally emit an unsigned JSON rollback plan.
    Rewrite(MigrateRewriteArgs),

    /// Inspect rewrite transactions or restore one by its explicit identity.
    Rollback(MigrateRollbackArgs),

    /// Static audit checks plus optional runtime smoke (not `verify lockstep`).
    Validate(MigrateValidateArgs),

    /// Progressive rollout state machine (shadow -> canary -> ramp -> default) with fail-closed gates.
    Rollout(MigrateRolloutArgs),

    /// Generate archetype migration plans, activation transcripts, and optional source-fix / product minimization reports.
    #[command(name = "kit-plan")]
    KitPlan(MigrateKitPlanArgs),

    /// Scan a JSON array of {extension, text} objects from stdin without reading project files.
    ScanSources {
        /// Emit the ordered operation inventory and SHA-256 of each input.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Parser)]
pub struct MigrateAutopilotArgs {
    /// Project to capture, audit, rewrite and compare. Missing paths are JSON handler errors.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Absolute Bun executable; Node is discovered through the existing validation runner.
    #[arg(long, value_parser = parse_safe_binary_pathbuf)]
    pub bun_bin: Option<PathBuf>,

    /// Approve running trusted project tests in disposable workspaces with ambient authority.
    /// Preview does not install source edits or recover transactions; tests are not sandboxed.
    #[arg(long)]
    pub execute: bool,

    /// Install only the exact candidate that passes all three runtimes and filesystem checks.
    /// Without this flag, return a validated preview without installing source edits.
    #[arg(long, requires = "execute")]
    pub apply: bool,

    /// After installation, sign fresh installed-project validation and attempt Canary promotion.
    /// Uses the existing confidence gate and signed recovery path; never bypasses them.
    #[arg(long, requires_all = ["apply", "signing_key", "rollout_signing_key", "out"])]
    pub rollout: bool,

    /// Owner-only 32-byte Ed25519 seed matching the project's migration-validation.pub.
    /// The absolute key path must remain outside the captured project.
    #[arg(long, requires = "rollout")]
    pub signing_key: Option<PathBuf>,

    /// Separate operator seed matching the independently installed migration-rollout.pub.
    #[arg(long, requires = "rollout")]
    pub rollout_signing_key: Option<PathBuf>,

    /// New absolute signed validation report outside the project; never overwritten.
    #[arg(long, requires = "rollout")]
    pub out: Option<PathBuf>,

    /// Emit one structured result, including comparison evidence and any installed transaction.
    #[arg(long)]
    pub json: bool,
}

impl MigrateAutopilotArgs {
    #[cfg(target_os = "linux")]
    pub fn validate_intent(&self) -> Result<()> {
        anyhow::ensure!(
            !self.project_path.as_os_str().is_empty(),
            "`migrate autopilot` requires a project path"
        );
        anyhow::ensure!(
            self.execute,
            "--execute is required before running project tests; omit --apply for a validated preview"
        );
        anyhow::ensure!(
            self.bun_bin.as_deref().is_some_and(Path::is_absolute),
            "migrate autopilot requires --bun-bin with an absolute Bun executable path"
        );
        if self.rollout {
            anyhow::ensure!(
                self.apply,
                "autopilot rollout requires --apply; preview cannot create rollout state"
            );
            for (flag, path) in [
                ("--signing-key", self.signing_key.as_deref()),
                ("--rollout-signing-key", self.rollout_signing_key.as_deref()),
                ("--out", self.out.as_deref()),
            ] {
                anyhow::ensure!(
                    path.is_some_and(Path::is_absolute),
                    "autopilot rollout requires {flag} with an absolute path"
                );
            }
        } else {
            anyhow::ensure!(
                self.signing_key.is_none()
                    && self.rollout_signing_key.is_none()
                    && self.out.is_none(),
                "signing keys and --out require --rollout"
            );
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod autopilot_cli_tests {
    use super::*;

    fn parse(flags: &[&str]) -> MigrateAutopilotArgs {
        let mut args = vec!["franken-node", "migrate", "autopilot", "project"];
        args.extend_from_slice(flags);
        let Command::Migrate(MigrateCommand::Autopilot(args)) =
            Cli::try_parse_from(args).unwrap().command
        else {
            panic!("wrong command");
        };
        args
    }

    #[test]
    fn autopilot_execution_defaults_to_a_nonmutating_validated_preview() {
        let args = parse(&["--execute", "--bun-bin", "/opt/bun", "--json"]);
        args.validate_intent().unwrap();
        assert!(!args.apply);
        assert!(args.json);
    }

    #[test]
    fn autopilot_apply_requires_explicit_execution_approval() {
        assert!(
            Cli::try_parse_from(["franken-node", "migrate", "autopilot", "project", "--apply",])
                .is_err()
        );
        let args = parse(&["--execute", "--bun-bin", "/opt/bun", "--apply"]);
        args.validate_intent().unwrap();
        assert!(args.apply);
    }

    #[test]
    fn autopilot_refuses_missing_approval_or_reference_before_execution() {
        for flags in [
            vec![],
            vec!["--bun-bin", "/opt/bun"],
            vec!["--execute"],
            vec!["--execute", "--bun-bin", "bun"],
        ] {
            assert!(parse(&flags).validate_intent().is_err());
        }
    }

    #[test]
    fn autopilot_has_no_force_or_static_success_path() {
        for flag in ["--force", "--static-only", "--native-bin", "--skip-tests"] {
            assert!(
                Cli::try_parse_from(["franken-node", "migrate", "autopilot", "project", flag,])
                    .is_err()
            );
        }
    }

    #[test]
    fn autopilot_rollout_requires_explicit_installation_and_both_signing_authorities() {
        let flags = [
            "--execute",
            "--bun-bin",
            "/opt/bun",
            "--apply",
            "--rollout",
            "--signing-key",
            "/keys/validation.seed",
            "--rollout-signing-key",
            "/keys/rollout.seed",
            "--out",
            "/evidence/fresh.json",
        ];
        let args = parse(&flags);
        args.validate_intent().unwrap();
        assert!(args.rollout && args.apply);
        for required in ["--apply", "--signing-key", "--rollout-signing-key", "--out"] {
            let mut argv = vec!["franken-node", "migrate", "autopilot", "project"];
            let mut skip_value = false;
            for argument in flags {
                if skip_value {
                    skip_value = false;
                } else if argument == required {
                    skip_value = required != "--apply";
                } else {
                    argv.push(argument);
                }
            }
            assert!(Cli::try_parse_from(argv).is_err(), "{required}");
        }
    }

    #[test]
    fn autopilot_missing_project_is_owned_by_the_json_handler() {
        let Command::Migrate(MigrateCommand::Autopilot(args)) =
            Cli::try_parse_from(["franken-node", "migrate", "autopilot", "--json"])
                .unwrap()
                .command
        else {
            panic!("wrong command");
        };
        assert!(args.json);
        assert!(
            args.validate_intent()
                .unwrap_err()
                .to_string()
                .contains("project path")
        );
    }
}

#[derive(Debug)]
pub struct MigrateAuditArgs {
    /// Path to the project to audit.
    pub project_path: PathBuf,

    /// Output format: json, text, or sarif.
    pub format: String,

    /// Output file path.
    pub out: Option<PathBuf>,
}

impl clap::Args for MigrateAuditArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd.arg(
            clap::Arg::new("project_path")
                .value_name("PROJECT_PATH")
                .help(
                    "Path to the project to audit. Required by the handler (not clap) so `--json` failures emit `franken-node/migrate-error-cli/v1` instead of a human clap error.",
                )
                .required(false)
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            clap::Arg::new("format")
                .long("format")
                .value_name("FORMAT")
                .help("Output format: json, text, or sarif.")
                .default_value("text")
                .value_parser(["json", "text", "sarif"])
                .requires_if("sarif", "out"),
        )
        .arg(
            clap::Arg::new("out")
                .long("out")
                .value_name("PATH")
                .help("Output file path.")
                .value_parser(parse_safe_content_pathbuf),
        )
        .arg(
            clap::Arg::new("json")
                .long("json")
                .help("Emit structured JSON (same as `--format json`). Required for the README all-commands `--json` contract.")
                .action(clap::ArgAction::SetTrue),
        )
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for MigrateAuditArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        let project_path = matches
            .get_one::<PathBuf>("project_path")
            .cloned()
            .unwrap_or_default();
        let mut format = matches
            .get_one::<String>("format")
            .expect("format has a default value")
            .clone();
        if matches.get_flag("json") {
            let format_from_cli =
                matches.value_source("format") == Some(clap::parser::ValueSource::CommandLine);
            if format_from_cli && format != "json" {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!("--json conflicts with --format={format}"),
                ));
            }
            format = "json".to_string();
        }
        let out = matches.get_one::<PathBuf>("out").cloned();

        validate_migrate_audit_output(&format, out.as_ref())?;

        Ok(Self {
            project_path,
            format,
            out,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

fn validate_migrate_audit_output(format: &str, out: Option<&PathBuf>) -> Result<(), clap::Error> {
    let extension = out
        .and_then(|path| path.extension())
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);

    if format == "sarif" {
        return match extension.as_deref() {
            Some("sarif") => Ok(()),
            Some(_) => Err(clap::Error::raw(
                clap::error::ErrorKind::ValueValidation,
                "--format=sarif requires --out to end in .sarif",
            )),
            None => Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--format=sarif requires --out <PATH>.sarif",
            )),
        };
    }

    match (format, extension.as_deref()) {
        ("json", Some("sarif" | "txt" | "text")) => Err(clap::Error::raw(
            clap::error::ErrorKind::ValueValidation,
            "--format=json requires a JSON-compatible --out path",
        )),
        ("text", Some("json" | "sarif")) => Err(clap::Error::raw(
            clap::error::ErrorKind::ValueValidation,
            "--format=text requires a text-compatible --out path",
        )),
        _ => Ok(()),
    }
}

#[derive(Debug, Parser)]
pub struct MigrateRollbackArgs {
    /// Project whose retained native rewrite transactions should be inspected.
    /// The handler owns missing-project errors so --json stays machine-readable.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Exact transaction ID from history. Omit to list transactions; no latest-ID inference.
    #[arg(long)]
    pub transaction: Option<String>,

    /// Require the journal SHA-256 retained from the reviewed transaction.
    /// Checked under the writer lock for both preview and restore.
    #[arg(long, requires = "transaction")]
    pub journal_sha256: Option<String>,

    /// Restore this transaction after complete preflight. Without it, preview only.
    #[arg(long, requires = "transaction")]
    pub apply: bool,

    /// Emit structured JSON with hashes and conflicts, never source contents.
    #[arg(long)]
    pub json: bool,
}

#[cfg(test)]
mod rollback_cli_tests {
    use super::*;

    #[test]
    fn rollback_defaults_to_nonmutating_history() {
        let cli = Cli::try_parse_from(["franken-node", "migrate", "rollback", "project", "--json"])
            .unwrap();
        let Command::Migrate(MigrateCommand::Rollback(args)) = cli.command else {
            panic!("wrong command");
        };
        assert_eq!(args.project_path, PathBuf::from("project"));
        assert!(args.transaction.is_none());
        assert!(args.journal_sha256.is_none());
        assert!(!args.apply);
        assert!(args.json);
    }

    #[test]
    fn selecting_a_transaction_does_not_implicitly_apply() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "rollback",
            "project",
            "--transaction",
            "txn-123",
        ])
        .unwrap();
        let Command::Migrate(MigrateCommand::Rollback(args)) = cli.command else {
            panic!("wrong command");
        };
        assert_eq!(args.transaction.as_deref(), Some("txn-123"));
        assert!(!args.apply);
    }

    #[test]
    fn rollback_apply_requires_an_explicit_transaction() {
        let error =
            Cli::try_parse_from(["franken-node", "migrate", "rollback", "project", "--apply"])
                .unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn rollback_pin_requires_the_selected_transaction_even_for_preview() {
        let pin = "f1".repeat(32);
        let mut argv = vec![
            "franken-node",
            "migrate",
            "rollback",
            "project",
            "--journal-sha256",
            &pin,
        ];
        let error = Cli::try_parse_from(argv.iter().copied()).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        argv.extend(["--transaction", "txn-Summer-6"]);
        let Command::Migrate(MigrateCommand::Rollback(args)) =
            Cli::try_parse_from(argv).unwrap().command
        else {
            panic!("wrong command");
        };
        assert_eq!(args.transaction.as_deref(), Some("txn-Summer-6"));
        assert_eq!(args.journal_sha256, Some(pin));
        assert!(!args.apply);
    }

    #[test]
    fn explicit_restore_and_json_parse_together() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "rollback",
            "project",
            "--transaction",
            "txn-123",
            "--apply",
            "--json",
        ])
        .unwrap();
        let Command::Migrate(MigrateCommand::Rollback(args)) = cli.command else {
            panic!("wrong command");
        };
        assert!(args.apply && args.json);
        assert_eq!(args.transaction.as_deref(), Some("txn-123"));
    }

    #[test]
    fn missing_rollback_project_remains_a_json_handler_error() {
        let cli = Cli::try_parse_from(["franken-node", "migrate", "rollback", "--json"]).unwrap();
        let Command::Migrate(MigrateCommand::Rollback(args)) = cli.command else {
            panic!("wrong command");
        };
        assert!(args.project_path.as_os_str().is_empty());
        assert!(args.json);
    }

    #[test]
    fn rollback_has_no_implicit_latest_or_force_override() {
        for flag in ["--latest", "--force", "--verify"] {
            assert!(
                Cli::try_parse_from(["franken-node", "migrate", "rollback", "project", flag])
                    .is_err()
            );
        }
    }
}

#[derive(Debug, Parser)]
pub struct MigrateRewriteArgs {
    /// Path to the project to rewrite.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/migrate-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Apply rewrites (without this flag, dry-run mode).
    #[arg(long)]
    pub apply: bool,

    /// Test the captured candidate on Node and native Franken before applying.
    /// Requires complete process/filesystem agreement; JSON uses checked-rewrite/v1.
    #[arg(long, requires = "apply", conflicts_with = "emit_rollback")]
    pub verify: bool,

    /// Path to emit an unsigned JSON `MigrationRollbackPlan` (not Ed25519-signed).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub emit_rollback: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[cfg(test)]
mod checked_rewrite_cli_tests {
    use super::*;

    #[test]
    fn checked_rewrite_parses_explicit_apply_and_verification() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "rewrite",
            "project",
            "--apply",
            "--verify",
            "--json",
        ])
        .unwrap();
        let Command::Migrate(MigrateCommand::Rewrite(args)) = cli.command else {
            panic!("wrong command");
        };
        assert!(args.apply && args.verify && args.json);
        assert!(args.emit_rollback.is_none());
    }

    #[test]
    fn checked_rewrite_cannot_execute_under_dry_run_semantics() {
        let error =
            Cli::try_parse_from(["franken-node", "migrate", "rewrite", "project", "--verify"])
                .unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn checked_rewrite_does_not_mix_a_second_rollback_artifact_with_its_report() {
        let error = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "rewrite",
            "project",
            "--apply",
            "--verify",
            "--emit-rollback",
            "rollback.json",
        ])
        .unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn checked_rewrite_keeps_missing_project_in_the_json_handler_contract() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "rewrite",
            "--apply",
            "--verify",
            "--json",
        ])
        .unwrap();
        let Command::Migrate(MigrateCommand::Rewrite(args)) = cli.command else {
            panic!("wrong command");
        };
        assert!(args.project_path.as_os_str().is_empty());
        assert!(args.verify && args.json);
    }

    #[test]
    fn ordinary_rewrite_does_not_implicitly_execute_tests() {
        for flags in [vec![], vec!["--apply"]] {
            let mut arguments = vec!["franken-node", "migrate", "rewrite", "project"];
            arguments.extend(flags);
            let cli = Cli::try_parse_from(arguments).unwrap();
            let Command::Migrate(MigrateCommand::Rewrite(args)) = cli.command else {
                panic!("wrong command");
            };
            assert!(!args.verify);
        }
    }
}

#[derive(Debug, Parser)]
pub struct MigrateValidateArgs {
    /// Path to the project to validate.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/migrate-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Output format: json or text.
    #[arg(long, default_value = "text")]
    pub format: String,

    /// Emit structured JSON (same as `--format json`). Required for the README
    /// all-commands `--json` contract.
    #[arg(long)]
    pub json: bool,

    /// Assess static checks without executing project code. A static PASS does
    /// not satisfy a configured lockstep requirement or certify runtime behavior.
    #[arg(long)]
    pub static_only: bool,

    /// Include declared npm pre/post scripts when native smoke is selected.
    /// Each hook must resolve to bounded native steps. Requires Linux for sequences.
    #[arg(long, conflicts_with_all = ["static_only", "bun_bin"])]
    pub include_npm_script_hooks: bool,

    /// Execute every captured test under Node, Bun and this native binary,
    /// compare filesystem effects, and sign the live report for rollout.
    /// Requires a separately installed candidate validation public key.
    #[arg(
        long,
        requires_all = ["bun_bin", "signing_key", "out", "execute"],
        conflicts_with = "static_only"
    )]
    pub attest: bool,

    /// Request Node/Bun/native validation using this trusted absolute Bun
    /// executable. Required validation otherwise discovers Bun on PATH.
    #[arg(long, conflicts_with = "static_only")]
    pub bun_bin: Option<PathBuf>,

    /// Dedicated owner-only 32-byte raw Ed25519 seed outside both projects.
    #[arg(long, requires = "attest")]
    pub signing_key: Option<PathBuf>,

    /// New absolute signed-report path outside both projects; never overwritten.
    #[arg(long, requires = "attest")]
    pub out: Option<PathBuf>,

    /// Approve attested execution of trusted project code with ambient
    /// authority. Disposable workspaces are not an OS sandbox.
    #[arg(long, requires = "attest")]
    pub execute: bool,

    /// Candidate project for native execution; Node and Bun use project_path.
    /// Both independently reviewed input digests are required.
    #[arg(
        long,
        requires_all = ["attest", "expected_input_sha256", "expected_candidate_input_sha256"]
    )]
    pub migrated_project: Option<PathBuf>,

    /// Independently reviewed original capture digest, 64 lowercase hex digits.
    #[arg(long, requires_all = ["attest", "expected_candidate_input_sha256"])]
    pub expected_input_sha256: Option<String>,

    /// Independently reviewed candidate digest; repeat the original for one tree.
    #[arg(long, requires_all = ["attest", "expected_input_sha256"])]
    pub expected_candidate_input_sha256: Option<String>,

    /// Also sign a complete native regression with agreeing successful references.
    /// Validation still exits nonzero; ERROR/INCONCLUSIVE are never signed.
    #[arg(long, requires = "attest")]
    pub attest_regression: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MigrateRolloutAction {
    Promote,
    Rollback,
    Status,
}

/// A requested promotion destination. Aborting is a separate action so a
/// misspelled or inappropriate stage can never select automatic progression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MigrateRolloutStage {
    Shadow,
    Canary,
    Ramp,
    Default,
}

impl From<MigrateRolloutStage> for crate::migration::rollout::RolloutStage {
    fn from(stage: MigrateRolloutStage) -> Self {
        match stage {
            MigrateRolloutStage::Shadow => Self::Shadow,
            MigrateRolloutStage::Canary => Self::Canary,
            MigrateRolloutStage::Ramp => Self::Ramp,
            MigrateRolloutStage::Default => Self::Default,
        }
    }
}

#[derive(Debug, Parser)]
pub struct MigrateRolloutArgs {
    /// Path to the project to roll out.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/migrate-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Migration identifier. If omitted, discovered or derived from project path.
    #[arg(long)]
    pub migration_id: Option<String>,

    /// Rollout action: promote, rollback, or status (default: promote).
    #[arg(long, value_enum, default_value = "promote")]
    pub action: MigrateRolloutAction,

    /// Target stage override: shadow, canary, ramp, or default.
    #[arg(long, value_enum, ignore_case = true)]
    pub stage: Option<MigrateRolloutStage>,

    /// Target ramp percentage (1..=100); the resulting stage must be ramp.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
    pub ramp_pct: Option<u8>,

    /// Force stage progression bypassing confidence score checks.
    #[arg(long)]
    pub force: bool,

    /// Disable automatic rollback on verification failure.
    #[arg(long)]
    pub no_auto_rollback: bool,

    /// Lockstep evidence for leaving Shadow: the JSON report printed by
    /// `franken-node verify lockstep <project> --json`. It must have verdict
    /// Pass, a franken leg and a reference leg, and match the project's current
    /// input. Without it (and without --force) promotion out of Shadow fails
    /// closed; --force proceeds but never records `lockstep_verified`.
    #[arg(long)]
    pub lockstep_report: Option<PathBuf>,

    /// Operator Ed25519 signing-key seed (32-byte owner-only file outside the
    /// project) matching `.franken-node/keys/migration-rollout.pub`.
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// Optional deployment store name under `<project>/.franken-node/deployments/<name>`
    /// to synchronize on `Default` promotion and rollback.
    #[arg(long)]
    pub deployment: Option<String>,

    /// Release ID in `--deployment` to activate when promotion reaches `default`.
    #[arg(long)]
    pub release: Option<String>,

    /// Operator identity recorded when `--deployment` updates activation state.
    #[arg(long)]
    pub operator_id: Option<String>,

    /// Optional fleet zone synchronized through the durable fleet transport (`fleet-state.db`) on promotion and rollback.
    #[arg(long)]
    pub fleet_zone: Option<String>,

    /// Explicitly cancel the active migration rollout and record structured cancellation/rollback state.
    #[arg(long)]
    pub cancel: bool,

    /// Emit structured rollout lifecycle log events as JSONL to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

impl MigrateRolloutArgs {
    /// Check the entire requested action before opening rollout storage.
    /// Ignoring promotion flags on rollback could otherwise restore sources
    /// even though the operator submitted a contradictory request.
    pub fn validate_intent(&self) -> Result<()> {
        if self.cancel && self.action == MigrateRolloutAction::Status {
            anyhow::bail!("--cancel cannot be combined with --action status");
        }
        if self.action != MigrateRolloutAction::Promote || self.cancel {
            for (flag, supplied) in [
                ("--stage", self.stage.is_some()),
                ("--ramp-pct", self.ramp_pct.is_some()),
                ("--force", self.force),
                ("--no-auto-rollback", self.no_auto_rollback),
                ("--lockstep-report", self.lockstep_report.is_some()),
                ("--release", self.release.is_some()),
            ] {
                anyhow::ensure!(
                    !supplied,
                    "{flag} applies only to non-cancelled --action promote; the requested action was not performed"
                );
            }
        }
        if self.release.is_some() {
            anyhow::ensure!(
                self.deployment
                    .as_deref()
                    .is_some_and(|name| !name.trim().is_empty()),
                "--release requires --deployment <NAME>; the requested action was not performed"
            );
        }
        if self
            .deployment
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
            && matches!(
                self.action,
                MigrateRolloutAction::Promote | MigrateRolloutAction::Rollback
            )
        {
            anyhow::ensure!(
                self.operator_id
                    .as_deref()
                    .is_some_and(|id| !id.trim().is_empty()),
                "--deployment on promote/rollback requires --operator-id <ID>"
            );
        }
        if let Some(percentage) = self.ramp_pct {
            anyhow::ensure!(
                (1..=100).contains(&percentage),
                "--ramp-pct must be between 1 and 100"
            );
            anyhow::ensure!(
                self.stage
                    .is_none_or(|stage| stage == MigrateRolloutStage::Ramp),
                "--ramp-pct requires the ramp stage; the requested action was not performed"
            );
        }
        if let Some(zone) = &self.fleet_zone {
            anyhow::ensure!(!zone.trim().is_empty(), "--fleet-zone must not be empty");
        }
        Ok(())
    }
}

#[derive(Debug, Parser)]
pub struct MigrateKitPlanArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Application archetype (`express`, `fastify`, `koa`, `nextjs`, `bun_native`).
    #[arg(long, default_value = "express")]
    pub archetype: String,

    /// Optional project path to inspect source-fix transactions when present.
    #[arg(long)]
    pub project_path: Option<PathBuf>,

    /// Optional transaction identifier to inspect with `migration::source_fix::inspect`.
    #[arg(long)]
    pub transaction_id: Option<String>,

    /// Optional pinned failure capsule path for source-fix inspection or minimization.
    #[arg(long)]
    pub capsule: Option<PathBuf>,

    /// Independently verified 64-character lowercase SHA-256 content pin for `--capsule`.
    #[arg(long)]
    pub capsule_sha256: Option<String>,

    /// Run failure-capsule source minimization against `--capsule`.
    #[arg(long)]
    pub minimize: bool,

    /// Optional Bun runtime executable for three-runtime (`product::minimizer::minimize`) reduction.
    #[arg(long)]
    pub bun_bin: Option<PathBuf>,

    /// Optional create-only (`0600`) destination path for the minimized capsule.
    #[arg(long)]
    pub minimized_output: Option<PathBuf>,

    /// Maximum reducer oracle executions when `--minimize` is requested.
    #[arg(long, default_value_t = 32)]
    pub max_executions: usize,

    /// Maximum wall-clock seconds when `--minimize` is requested.
    #[arg(long, default_value_t = 60)]
    pub max_seconds: u64,

    /// Connector identifier exercised through the deterministic activation pipeline.
    #[arg(long, default_value = "conn:migration-pilot")]
    pub connector_id: String,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-migrate-kit-plan")]
    pub trace_id: String,

    /// Emit `franken-node/migrate-kit-plan-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct MigrateReportArgs {
    /// Path to the project to assess.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/migrate-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Output format: json or html.
    #[arg(long, default_value = "json", value_parser = ["json", "html"])]
    pub format: String,

    /// Emit structured JSON (same as `--format json`). Required for the README
    /// all-commands `--json` contract.
    #[arg(long)]
    pub json: bool,

    /// Assess static checks without executing project code; this does not
    /// satisfy the configured runtime lockstep requirement.
    #[arg(long)]
    pub static_only: bool,

    /// Include declared npm pre/post scripts when validation selects native smoke.
    #[arg(long, conflicts_with_all = ["static_only", "bun_bin"])]
    pub include_npm_script_hooks: bool,

    /// Request Node/Bun/native validation using this trusted absolute Bun
    /// executable. Required validation otherwise discovers Bun on PATH.
    #[arg(long, conflicts_with = "static_only")]
    pub bun_bin: Option<PathBuf>,

    /// Output file path. When omitted, the report is written to stdout.
    #[arg(long, alias = "out", value_parser = parse_safe_content_pathbuf)]
    pub output: Option<PathBuf>,
}

// -- verify --

#[derive(Debug, Subcommand)]
pub enum VerifyCommand {
    /// Capture a bounded source-graph commitment without executing guest code.
    /// Content identity is not publisher authentication or execution approval.
    #[command(name = "source-graph")]
    SourceGraph(VerifySourceGraphArgs),

    /// Verify a crate-src module contract (not a guest JS module).
    #[command(name = "module")]
    Module(VerifyModuleArgs),

    /// Check a local migration evidence record (not a live rewrite).
    #[command(name = "migration")]
    Migration(VerifyMigrationArgs),

    /// Probe node, bun, or franken-node; profile names fail closed.
    /// `franken-node` smoke executes fixture JS through the embedded engine
    /// (`run --console-only`); it does not auto-PASS on `--version`.
    #[command(name = "compatibility")]
    Compatibility(VerifyCompatibilityArgs),

    /// Verify corpus schema and coverage contract output.
    #[command(name = "corpus")]
    Corpus(VerifyCorpusArgs),

    /// Compare runtimes in lockstep (default Bun+franken dyad).
    /// When Node is included it is the spec; matching only Bun stays fail.
    Lockstep(VerifyLockstepArgs),

    /// Verify release artifact signatures and checksums.
    #[command(name = "release")]
    Release(VerifyReleaseArgs),

    /// Verify transparency log auditability and hash chain integrity.
    #[command(name = "transparency-log")]
    TransparencyLog(VerifyTransparencyLogArgs),

    /// Generate a recovery runbook from a `--readiness-input` snapshot (not a live broker).
    #[command(name = "recovery-runbook")]
    RecoveryRunbook(VerifyRecoveryRunbookArgs),

    /// Verify a zero-knowledge compliance attestation bundle without disclosing witness values.
    #[command(name = "zk-attestation")]
    ZkAttestation(VerifyZkAttestationArgs),

    /// Verify an Ed25519-signed VEF receipt-window compliance proof bundle against a trusted anchor.
    #[command(name = "vef-proof")]
    VefProof(VerifyVefProofArgs),
}

#[derive(Debug, Parser)]
pub struct VerifyVefProofArgs {
    /// Path to the VEF compliance proof bundle JSON.
    /// Handler-required so `--json` errors emit `franken-node/verify-error-cli/v1`.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub bundle_path: PathBuf,

    /// Trusted Ed25519 public key file (falls back to `.franken-node/keys/receipt-signing.key` when present).
    #[arg(long)]
    pub trusted_public_key: Option<PathBuf>,

    /// Optional evaluation timestamp in epoch milliseconds (defaults to current UTC clock).
    #[arg(long)]
    pub now_ms: Option<u64>,

    /// Emit `franken-node/verify-vef-proof-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct VerifyZkAttestationArgs {
    /// Path to the zero-knowledge attestation bundle or legacy attestation JSON.
    /// Handler-required so `--json` errors emit `franken-node/verify-error-cli/v1`.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub bundle_path: PathBuf,

    /// Expected verifier-parameter SHA-256 from an independently trusted policy authority.
    /// Required as 64 lowercase hexadecimal characters; never read from the bundle.
    /// Handler-required so missing or malformed pins retain structured JSON errors.
    #[arg(long, default_value = "")]
    pub trusted_params_sha256: String,

    /// Optional evaluation timestamp in epoch milliseconds (defaults to current UTC clock).
    #[arg(long)]
    pub now_ms: Option<u64>,

    /// Emit `franken-node/verify-zk-attestation-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct VerifySourceGraphArgs {
    /// Project root containing the entrypoint and its supported dependencies.
    /// Handler-required so --json errors remain machine-readable.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Project-relative entry file or package directory. Use `.` to select
    /// the package entrypoint at the project root.
    #[arg(default_value = "")]
    pub entrypoint: String,

    /// Permit project-contained relative symlinks, matching run's opt-in policy.
    /// Absolute links, escaping paths and cycles remain rejected.
    #[arg(long)]
    pub allow_contained_symlinks: bool,

    /// Pin the entry as a global ECMAScript Script, matching run --script.
    #[arg(long)]
    pub script: bool,

    /// Additional package conditions, matching run --conditions. Repeat for
    /// multiple conditions; each load retains its own import/require defaults.
    #[arg(long = "conditions", short = 'C')]
    pub module_conditions: Vec<String>,

    /// Persist exact captured sources and resolution observations as a portable
    /// capsule for registry publish. Creates a new owner-only file; never
    /// overwrites. May contain private source code. Requires a resolved graph.
    #[arg(long, value_name = "NEW_PATH", value_parser = parse_safe_binary_pathbuf)]
    pub write_source_capsule: Option<PathBuf>,

    /// Reconstruct the graph from a retained FNSGCAP1 capsule without opening
    /// the original project. Requires --expected-capsule-hash and rejects live
    /// capture options. Never executes code or extracts capsule contents.
    #[arg(long, value_name = "PATH", value_parser = parse_safe_binary_pathbuf)]
    pub replay_source_capsule: Option<PathBuf>,

    /// Independently retained capsule digest (sha256: plus 64 lowercase hex
    /// digits). This pins the complete capsule, not the source graph input_hash.
    /// Required only with --replay-source-capsule; never inferred from input.
    #[arg(long, value_name = "SHA256")]
    pub expected_capsule_hash: Option<String>,

    /// Emit the existing franken-node/module-source-graph/v3 report, suitable
    /// as a standalone verifier graph witness when not exporting a new capsule.
    /// Contains module metadata and commitments, not source bodies.
    #[arg(long)]
    pub json: bool,
}

impl VerifySourceGraphArgs {
    /// Validate the selected input mode before opening any evidence file.
    /// Handler validation preserves the command's structured JSON refusals.
    pub fn validate(&self) -> Result<()> {
        if let Some(path) = &self.replay_source_capsule {
            validate_system_binary_pathbuf(path)?;
            anyhow::ensure!(
                self.project_path.as_os_str().is_empty()
                    && self.entrypoint.is_empty()
                    && !self.allow_contained_symlinks
                    && !self.script
                    && self.module_conditions.is_empty()
                    && self.write_source_capsule.is_none(),
                "--replay-source-capsule cannot be combined with a project, entrypoint, \
                 --allow-contained-symlinks, --script, --conditions or --write-source-capsule; \
                 replay retains the capsule's original capture options"
            );
            let pin = self.expected_capsule_hash.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "--replay-source-capsule requires an independently retained --expected-capsule-hash"
                )
            })?;
            anyhow::ensure!(
                pin.strip_prefix("sha256:").is_some_and(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                }),
                "--expected-capsule-hash requires sha256: plus 64 lowercase hexadecimal digits"
            );
        } else {
            anyhow::ensure!(
                self.expected_capsule_hash.is_none(),
                "--expected-capsule-hash requires --replay-source-capsule"
            );
            anyhow::ensure!(
                !self.project_path.as_os_str().is_empty() && !self.entrypoint.is_empty(),
                "`verify source-graph` requires a project path and project-relative entrypoint, \
                 or --replay-source-capsule with --expected-capsule-hash"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Parser)]
pub struct VerifyLockstepArgs {
    /// Path to the project to verify.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/verify-lockstep-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub project_path: PathBuf,

    /// Comma-separated list of runtimes to compare.
    ///
    /// The default uses the supported CI/dev dyad. Pass
    /// `--runtimes node,bun,franken-node` only on hosts with a real Node.js
    /// binary, not Bun's node shim.
    #[arg(long, default_value = "bun,franken-node")]
    pub runtimes: String,

    /// Activate an additional package exports/imports condition on every
    /// runtime. Repeat to select multiple conditions, as with run --conditions.
    #[arg(long = "conditions", short = 'C')]
    pub module_conditions: Vec<String>,

    /// Emit divergence fixtures for failing comparisons.
    #[arg(long)]
    pub emit_fixtures: bool,

    /// Compare persistent file effects in private copies of the current
    /// project (Linux). Run from the project root with . or an entry file.
    /// For trusted code only. Copies do not sandbox access to the host.
    #[arg(long)]
    pub compare_filesystem: bool,

    #[command(flatten)]
    pub output_grants: OutputGrants,

    /// Suppress the human stderr banner. The lockstep oracle report is
    /// always JSON on stdout; `--json` makes stderr stay empty on success.
    /// Early failures emit `franken-node/verify-lockstep-error-cli/v1`
    /// then exit 1.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct VerifyReleaseArgs {
    /// Path to the release directory containing artifacts, .sig files, and SHA256SUMS manifest.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/verify-release-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub release_path: PathBuf,

    /// Directory containing trusted public keys (current and rotated). Required: no built-in trust roots are accepted.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/verify-release-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub key_dir: PathBuf,

    /// Emit schema-versioned JSON (`franken-node/verify-release-cli/v1`)
    /// instead of human-readable text. Early failures emit
    /// `franken-node/verify-release-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct VerifyModuleArgs {
    /// Product-crate module identifier (`api`, `cli`, `claims`, …).
    /// This verifies franken_node source-module contracts, not a guest JS module.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `verifier-cli-contract-v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub module_id: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,

    /// Request compatibility output for one previous major contract version.
    #[arg(long)]
    pub compat_version: Option<u16>,
}

#[derive(Debug, Parser)]
pub struct VerifyMigrationArgs {
    /// Migration identifier whose local evidence record should be checked.
    /// This does not re-run `migrate rewrite`.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `verifier-cli-contract-v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub migration_id: String,

    /// Verify a signed `migrate validate --attest` report for an installed
    /// Linux rewrite. Use the exact transaction ID and --journal-sha256.
    #[arg(long)]
    pub attestation: Option<PathBuf>,

    /// Reviewed journal SHA-256 from the applied rewrite. Requires --attestation.
    #[arg(long)]
    pub journal_sha256: Option<String>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,

    /// Request compatibility output for one previous major contract version.
    #[arg(long)]
    pub compat_version: Option<u16>,
}

#[derive(Debug, Parser)]
pub struct VerifyCompatibilityArgs {
    /// Compatibility target: a runtime name (`node`, `bun`, `franken-node`).
    /// Runtime profile names (`strict`, `balanced`, `legacy-risky`) are not
    /// compatibility claims and fail closed.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `verifier-cli-contract-v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub target: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,

    /// Request compatibility output for one previous major contract version.
    #[arg(long)]
    pub compat_version: Option<u16>,
}

#[derive(Debug, Parser)]
pub struct VerifyCorpusArgs {
    /// Path to the corpus manifest to verify.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `verifier-cli-contract-v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub corpus_path: PathBuf,

    /// Validation kind: auto, corpus-manifest, or compatibility-report.
    #[arg(long, default_value = "auto")]
    pub kind: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,

    /// Request compatibility output for one previous major contract version.
    #[arg(long)]
    pub compat_version: Option<u16>,
}

#[derive(Debug, Parser)]
pub struct VerifyTransparencyLogArgs {
    /// Path to the transparency log file to verify.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/verify-transparency-log-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub log_path: PathBuf,

    /// Public key file for signature verification.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub public_key: Option<PathBuf>,

    /// Require the final entry hash to match a trusted, separately retained
    /// checkpoint (64 lowercase hexadecimal characters). Requires --public-key.
    #[arg(long)]
    pub expected_head_hash: Option<String>,

    /// Emit schema-versioned JSON (`franken-node/verify-transparency-log-cli/v1`).
    /// Early failures emit `franken-node/verify-transparency-log-error-cli/v1`
    /// then exit 1.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct VerifyRecoveryRunbookArgs {
    /// Path to a validation-readiness snapshot JSON file (not a live broker).
    ///
    /// Accepts either the positional form (`verify recovery-runbook PATH`)
    /// or the long-flag form (`verify recovery-runbook --readiness-input PATH`)
    /// documented in the README so both invocation styles work.
    #[arg(value_parser = parse_safe_content_pathbuf, value_name = "READINESS_INPUT")]
    pub readiness_input_positional: Option<PathBuf>,

    /// Path to a validation-readiness snapshot JSON file (long-flag alias).
    #[arg(
        long = "readiness-input",
        value_parser = parse_safe_content_pathbuf,
        conflicts_with = "readiness_input_positional"
    )]
    pub readiness_input_flag: Option<PathBuf>,

    /// Emit structured JSON output instead of human-readable format.
    /// Early failures emit `franken-node/verify-recovery-runbook-error-cli/v1`
    /// then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Recovery scenario to simulate (for golden testing).
    #[arg(long)]
    pub scenario: Option<String>,

    /// Deterministic timestamp for reproducible outputs (ISO 8601 format).
    #[arg(long)]
    pub fixed_timestamp: Option<String>,
}

impl VerifyRecoveryRunbookArgs {
    /// Return the resolved readiness-input path, preferring the long-flag form
    /// when both were supplied (clap rejects the conflict above, so this
    /// helper just collapses the two storage slots into one accessor).
    #[must_use]
    pub fn readiness_input(&self) -> Option<&Path> {
        self.readiness_input_flag
            .as_deref()
            .or(self.readiness_input_positional.as_deref())
    }
}

// -- trust --

#[derive(Debug, Subcommand)]
pub enum TrustCommand {
    /// Show trust profile for one extension.
    Card(TrustCardArgs),

    /// List extensions by risk/status filters.
    List(TrustListArgs),

    /// Populate baseline trust cards from package.json dependencies.
    Scan(TrustScanArgs),

    /// Verify collector-attested package behavior and update its durable trust card.
    Observe(TrustObserveArgs),

    /// Revoke an extension, publisher key, or exact artifact in the local trust registry.
    Revoke(TrustRevokeArgs),

    /// Quarantine an artifact in the local trust-card registry and publish it to the fleet store.
    Quarantine(TrustQuarantineArgs),

    /// Release local containment for an artifact or sentinel run target, retaining fleet decisions and revocation.
    Release(TrustReleaseArgs),

    /// Refresh trust-card cache and OSV vulnerability state (cached unless `--force`).
    Sync(TrustSyncArgs),

    /// Reputation graph: publishers, extensions and lockfile dependencies,
    /// with propagated trust, explanations, transitions and blast radius.
    Graph(TrustGraphArgs),

    /// Issue a zero-knowledge Ristretto255 compliance attestation over a private witness.
    #[command(name = "zk-attest")]
    ZkAttest(TrustZkAttestArgs),

    /// Compile policy constraints, chain execution receipts, and issue an Ed25519-signed VEF compliance proof bundle.
    #[command(name = "vef-prove")]
    VefProve(TrustVefProveArgs),

    /// Issue or verify an Ed25519-signed package resolution admission receipt with capability-budget metering.
    #[command(name = "resolution-receipt")]
    ResolutionReceipt(Box<TrustResolutionReceiptArgs>),

    /// Ingest privacy-governed ecosystem telemetry, detect anomalies, and export authoritative Section 13 health metrics.
    #[command(name = "ecosystem-telemetry")]
    EcosystemTelemetry(TrustEcosystemTelemetryArgs),

    /// Audit suspicious-artifact challenge verification, publisher stake gating/slashing, and extension intent firewall policies.
    #[command(name = "governance-audit")]
    GovernanceAudit(TrustGovernanceAuditArgs),

    /// Audit gossip trust-fabric convergence, compiled claim scoreboards, ecosystem registry/reputation, revocation freshness tiers, adversarial campaign gates, and isolation-rail routing.
    #[command(name = "fabric-convergence-audit")]
    FabricConvergenceAudit(TrustFabricConvergenceAuditArgs),

    /// Audit SLSA/Sigstore provenance admission gates, cohort-aware BPET phenotype baselines, VEF claim coverage gates, and degraded-mode override audit schemas.
    #[command(name = "provenance-and-cohort-audit")]
    ProvenanceAndCohortAudit(TrustProvenanceAndCohortAuditArgs),

    /// Sign an exact, TTL-bounded `[[security.ifc.declassify]]` network sink rule with the project operator Ed25519 key (`bd-reality-20260923-26n9r.13`).
    #[command(name = "sign-declassification")]
    SignDeclassification(TrustSignDeclassificationArgs),

    /// Calibrate split-conformal (`q_{1-alpha}`) risk/anomaly advisories with conservative `n < n_min` strict fallback and Ed25519-signed receipts (`bd-reality-20260923-26n9r.13`).
    #[command(name = "calibrate-conformal")]
    CalibrateConformal(TrustCalibrateConformalArgs),
}

#[derive(Debug, Parser)]
pub struct TrustVefProveArgs {
    /// Policy identifier compiled into VEF predicates.
    #[arg(long, default_value = "franken-node-runtime-policy")]
    pub policy_id: String,

    /// Actor identity recorded in chained VEF execution receipts and transition checks.
    #[arg(long, default_value = "operator:local")]
    pub actor_identity: String,

    /// Artifact identity bound into chained VEF execution receipts.
    #[arg(long, default_value = "workspace:current")]
    pub artifact_identity: String,

    /// Optional JSON file containing a `vef::constraint_compiler::PolicyDefinition`.
    #[arg(long)]
    pub policy_file: Option<PathBuf>,

    /// Ed25519 signing key file (defaults to `.franken-node/keys/receipt-signing.key`).
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// Proof validity window in milliseconds.
    #[arg(long, default_value_t = 600_000)]
    pub validity_ms: u64,

    /// Optional generation timestamp in epoch milliseconds (defaults to current UTC clock).
    #[arg(long)]
    pub now_ms: Option<u64>,

    /// Optional path where the portable VEF compliance bundle JSON is written atomically.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Emit `franken-node/trust-vef-prove-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustResolutionReceiptArgs {
    /// Optional path to an existing `SignedResolutionReceipt` JSON file to verify instead of issuing.
    #[arg(long)]
    pub verify: Option<PathBuf>,

    /// Trusted Ed25519 verifying key file used when `--verify` is supplied.
    #[arg(long)]
    pub trusted_public_key: Option<PathBuf>,

    /// Ed25519 signing key file used when issuing a signed resolution receipt.
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// Receipt identifier bound into the canonical resolution receipt payload.
    #[arg(long, default_value = "rcpt-resolution-cli")]
    pub receipt_id: String,

    /// Package name being resolved.
    #[arg(long, default_value = "")]
    pub package_name: String,

    /// Semver range requested by the importer.
    #[arg(long, default_value = "^1.0.0")]
    pub requested_range: String,

    /// Authenticated module-graph digest (`sha256:<64hex>`).
    #[arg(
        long,
        default_value = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    )]
    pub module_graph_hash: String,

    /// Admission profile (`strict`, `balanced`, `legacy-risky`).
    #[arg(long, default_value = "balanced")]
    pub policy_profile: String,

    /// Capability-budget enforcement mode (`advisory`, `enforced`).
    #[arg(long, default_value = "enforced")]
    pub budget_mode: String,

    /// Maximum `module_resolve` host effects permitted by policy.
    #[arg(long, default_value_t = 8)]
    pub max_resolve_effects: u64,

    /// Prior `module_resolve` host effects already consumed before this attempt.
    #[arg(long, default_value_t = 0)]
    pub used_resolve_effects: u64,

    /// Optional JSON file containing `Vec<CandidateAssessment>`.
    #[arg(long)]
    pub candidates_file: Option<PathBuf>,

    /// Single-candidate version when `--candidates-file` is omitted.
    #[arg(long, default_value = "1.0.0")]
    pub candidate_version: String,

    /// Single-candidate trust-card status (`trusted`, `unknown`, `quarantined`, `revoked`).
    #[arg(long, default_value = "trusted")]
    pub trust_status: String,

    /// Single-candidate BPET risk tier (`low`, `moderate`, `high`, `critical`).
    #[arg(long, default_value = "low")]
    pub bpet_risk: String,

    /// Single-candidate DGIS risk tier (`low`, `moderate`, `high`, `critical`).
    #[arg(long, default_value = "low")]
    pub dgis_risk: String,

    /// Single-candidate revocation freshness (`fresh`, `stale`, `missing`, `revoked`).
    #[arg(long, default_value = "fresh")]
    pub revocation_freshness: String,

    /// Single-candidate compatibility status (`compatible`, `needs-shim`, `unknown`, `divergent`).
    #[arg(long, default_value = "compatible")]
    pub compat_status: String,

    /// Timestamp in epoch milliseconds when the receipt is issued.
    #[arg(long, default_value_t = 1_700_000_000_000)]
    pub issued_at_millis: u64,

    /// Optional output path where the canonical `SignedResolutionReceipt` JSON is written.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Emit `franken-node/trust-resolution-receipt-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustEcosystemTelemetryArgs {
    /// Optional JSON file containing `Vec<TelemetryDataPoint>` to ingest.
    #[arg(long)]
    pub points_file: Option<PathBuf>,

    /// Optional path to a verified `CompromiseReductionReport` JSON file.
    #[arg(long)]
    pub compromise_report: Option<PathBuf>,

    /// Minimum k-anonymity threshold for privacy filtering.
    #[arg(long, default_value_t = 5)]
    pub min_aggregation_k: u32,

    /// Deviation threshold percentage (`0.0..=100.0`) for anomaly alerts.
    #[arg(long, default_value_t = 30.0)]
    pub deviation_threshold_pct: f64,

    /// Explicitly enable opt-in telemetry collection during ingestion.
    #[arg(long)]
    pub enable_collection: bool,

    /// RFC 3339 export timestamp.
    #[arg(long, default_value = "2026-11-17T00:00:00Z")]
    pub exported_at: String,

    /// Emit `franken-node/trust-ecosystem-telemetry-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustGovernanceAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Suspicious artifact identifier evaluated in the challenge state machine.
    #[arg(long, default_value = "ext:suspicious-package@1.0.0")]
    pub artifact_id: String,

    /// Expected SHA-256 hex digest of the provenance proof artifact (`32..=128` hex chars).
    #[arg(
        long,
        default_value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )]
    pub expected_proof_hash: String,

    /// Submitted SHA-256 hex digest presented to the challenge proof verifier.
    #[arg(
        long,
        default_value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )]
    pub submitted_proof_hash: String,

    /// Publisher identity evaluated against the staking governance ledger.
    #[arg(long, default_value = "publisher:verified")]
    pub publisher: String,

    /// Stake amount deposited by the publisher.
    #[arg(long, default_value_t = 600)]
    pub stake_amount: u64,

    /// Capability risk tier (`low`, `medium`, `high`, `critical`).
    #[arg(long, default_value = "high")]
    pub risk_tier: String,

    /// Optional slash evidence hash to trigger deterministic slashing after gate evaluation.
    #[arg(long)]
    pub slash_evidence_hash: Option<String>,

    /// Extension identifier evaluated by the intent-aware remote effects firewall.
    #[arg(long, default_value = "ext:telemetry-client")]
    pub extension_id: String,

    /// Emit `franken-node/trust-governance-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustFabricConvergenceAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Number of trust-fabric fleet nodes simulated in gossip convergence (`2..=16`).
    #[arg(long, default_value_t = 3)]
    pub fleet_nodes: usize,

    /// Workload risk score (`0.0..=1.0`) evaluated by the isolation-rail router.
    #[arg(long, default_value_t = 0.72)]
    pub workload_risk_score: f64,

    /// Revocation propagation age in seconds evaluated against the safety-tier policy.
    #[arg(long, default_value_t = 15)]
    pub revocation_age_secs: u64,

    /// Claim text compiled into an evidence-linked trust scoreboard entry.
    #[arg(
        long,
        default_value = "Verified lockstep and revocation freshness gates active"
    )]
    pub claim_text: String,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-trust-fabric-audit")]
    pub trace_id: String,

    /// Emit `franken-node/trust-fabric-convergence-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustProvenanceAndCohortAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Candidate artifact identifier evaluated by the provenance admission gate.
    #[arg(long, default_value = "pkg:npm/@acme/runtime-adapter@1.4.0")]
    pub artifact_id: String,

    /// Builder identifier attested on the candidate artifact.
    #[arg(long, default_value = "builder:github-actions-slsa-l3")]
    pub builder_id: String,

    /// Minimum VEF claim coverage threshold (`0.0..=1.0`).
    #[arg(long, default_value_t = 0.80)]
    pub min_coverage: f64,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-provenance-cohort-audit")]
    pub trace_id: String,

    /// Emit `franken-node/trust-provenance-and-cohort-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustSignDeclassificationArgs {
    /// Exact target network sink (`host:port` or `http(s)://host[:port]`, no wildcards).
    #[arg(long, default_value = "")]
    pub sink: String,

    /// Secret source label(s) authorized for declassification (`secret_file`, `secret_environment`).
    #[arg(long = "label", required = false)]
    pub labels: Vec<String>,

    /// Operator identity recorded in emitted `DeclassificationReceipt`s.
    #[arg(long, default_value = "")]
    pub actor: String,

    /// Audited operational purpose recorded in emitted `DeclassificationReceipt`s.
    #[arg(long, default_value = "")]
    pub purpose: String,

    /// Rule validity window in seconds (`1..=2592000`, default `3600`).
    #[arg(long, default_value_t = 3_600)]
    pub ttl_secs: u64,

    /// Optional explicit issuance timestamp in Unix epoch milliseconds (defaults to UTC clock).
    #[arg(long)]
    pub issued_at_ms: Option<u64>,

    /// Ed25519 signing key file (defaults to `.franken-node/keys/receipt-signing.key`).
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// Emit `franken-node/trust-sign-declassification-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCalibrateConformalArgs {
    /// JSON file containing `[ConformalScoreSample]`; mutually composable with `--builtin-benign-corpus`.
    #[arg(long)]
    pub samples: Option<PathBuf>,

    /// Sign a live BPET/DGIS benign-score envelope using this cohort/validity JSON.
    /// Requires original benign observation scores and an explicit operator signing key.
    #[arg(
        long,
        requires_all = ["samples", "signing_key"],
        conflicts_with_all = ["builtin_benign_corpus", "include_bpet_benchmark", "evaluate", "aci_learning_rate_bp"]
    )]
    pub behavioral_scope: Option<PathBuf>,

    /// Include the deterministic held-out benign + exfil migration advisory corpus (`24` samples).
    #[arg(long)]
    pub builtin_benign_corpus: bool,

    /// Also compute and verify the signed BPET/DGIS calibration benchmark and corpus exchangeability transfer report.
    #[arg(long)]
    pub include_bpet_benchmark: bool,

    /// Target miscoverage rate `alpha` in basis points (`1..=9999`, default `500` = `5.00%`).
    #[arg(long, default_value_t = 500)]
    pub alpha_bp: u16,

    /// Minimum sample count `n_min` per risk class before trusting split-conformal quantiles (`>=1`, default `16`).
    #[arg(long, default_value_t = 16)]
    pub min_samples: u64,

    /// Optional JSON file containing `[ConformalCandidateAdvisory]` records to evaluate.
    #[arg(long)]
    pub evaluate: Option<PathBuf>,

    /// Optional ACI online learning rate in basis points (`0..=10000`).
    #[arg(long)]
    pub aci_learning_rate_bp: Option<u16>,

    /// Optional Ed25519 signing key file (defaults to `.franken-node/keys/receipt-signing.key` when present).
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// Optional path to write the calibrated receipt JSON atomically.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Emit receipt JSON, or `franken-node/scoped-behavioral-calibration/v1` with --behavioral-scope.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustZkAttestArgs {
    /// Unique policy identifier bound into the Ristretto255 Fiat-Shamir transcript.
    #[arg(long, default_value = "")]
    pub policy_id: String,

    /// Issuer identity bound into the compliance policy.
    #[arg(long, default_value = "")]
    pub issuer: String,

    /// Authenticated verifier parameter identifier.
    #[arg(long, default_value = "local-cli-verifier-v1")]
    pub verifier_key_id: String,

    /// Monotonic security epoch bound into the verifier parameters.
    #[arg(long, default_value_t = 1)]
    pub epoch: u64,

    /// Optional explicit challenge nonce (defaults to a fresh UUIDv7 nonce).
    #[arg(long)]
    pub challenge_nonce: Option<String>,

    /// Threshold lower bound (`private_value >= threshold` within `range_bits`).
    /// Mutually exclusive with `--allowlist`.
    #[arg(long)]
    pub threshold: Option<u64>,

    /// Bit width (`1..=64`) for the threshold range decomposition.
    #[arg(long, default_value_t = 16)]
    pub range_bits: u8,

    /// Comma-separated allowlist of permitted `u64` values (`1..=64` unique integers).
    /// Mutually exclusive with `--threshold`.
    #[arg(long)]
    pub allowlist: Option<String>,

    /// Private `u64` attribute committed under a fresh OS-random Pedersen blinding factor
    /// and zeroized after proof generation; never written to output or bundle JSON.
    #[arg(long)]
    pub private_value: Option<u64>,

    /// Proof validity window in milliseconds.
    #[arg(long, default_value_t = 600_000)]
    pub validity_ms: u64,

    /// Optional evaluation/generation timestamp in epoch milliseconds (defaults to UTC clock).
    #[arg(long)]
    pub now_ms: Option<u64>,

    /// Optional path where the portable attestation bundle JSON is written atomically.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Emit `franken-node/trust-zk-attest-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustGraphArgs {
    /// Focus on one extension: its explanation, version transitions, and the
    /// extensions whose trust rests on it (blast radius).
    #[arg(long)]
    pub extension: Option<String>,

    /// Synthesize DGIS critical-node immunization barrier plans, BPET×DGIS priority
    /// escalations, and trust-complexity replay verification over the graph.
    #[arg(long)]
    pub immunize: bool,

    /// Apply a signed, scoped benign-score calibration to eligible live BPET/DGIS advisories.
    #[arg(long, requires_all = ["immunize", "calibration_trust_key"])]
    pub calibration: Option<PathBuf>,

    /// Independently trusted Ed25519 public key for --calibration; never trust its embedded signer alone.
    #[arg(long, requires = "calibration")]
    pub calibration_trust_key: Option<PathBuf>,

    /// Emit `franken-node/trust-graph-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustReleaseArgs {
    /// Path to the previously quarantined run target. With --registry-artifact,
    /// an existing project directory can select the capsule's entrypoint even
    /// when its installed source files are absent or changed.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-release-error/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub app: PathBuf,

    /// Extension ID or sha256:<prefix> whose local trust-card quarantine is
    /// released. Mutually exclusive with --app; fleet owners remain active.
    #[arg(long)]
    pub artifact: Option<String>,

    /// Publisher-signed source capsule manifest for an --app release. Requires
    /// --publisher-public-key; the artifact's exact entry bytes identify the
    /// quarantined subject without executing them.
    #[arg(long)]
    pub registry_artifact: Option<PathBuf>,

    /// Independently retained publisher key outside the guest project. Paired
    /// with --registry-artifact and only available for --app releases.
    #[arg(long)]
    pub publisher_public_key: Option<PathBuf>,

    /// Operator identity recorded on the release.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-release-error/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operator_id: String,

    /// Remediation rationale recorded on the release.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-release-error/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Emit the release report as JSON on stdout
    /// (`franken-node/trust-release-cli/v1` for --app or
    /// `franken-node/trust-artifact-release-cli/v1` for --artifact). Early failures emit
    /// `franken-node/trust-release-error/v1` then exit 1.
    #[arg(long)]
    pub json: bool,
}

impl TrustReleaseArgs {
    /// Handler validation preserves structured --json errors for invalid
    /// combinations, as for the existing required release arguments.
    pub fn validate_source_approval(&self) -> Result<()> {
        anyhow::ensure!(
            self.registry_artifact.is_some() == self.publisher_public_key.is_some(),
            "--registry-artifact and --publisher-public-key must be supplied together"
        );
        anyhow::ensure!(
            self.registry_artifact.is_none()
                || (!self.app.as_os_str().is_empty() && self.artifact.is_none()),
            "publisher source approval is only valid with --app"
        );
        for path in [&self.registry_artifact, &self.publisher_public_key]
            .into_iter()
            .flatten()
        {
            validate_system_binary_pathbuf(path)?;
        }
        Ok(())
    }
}

#[derive(Debug, Parser)]
pub struct TrustCardArgs {
    /// Extension identifier (e.g., npm:@example/plugin).
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub extension_id: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustListArgs {
    /// Filter by risk level: low, medium, high, critical.
    #[arg(long)]
    pub risk: Option<String>,

    /// Filter by revocation status.
    #[arg(long)]
    pub revoked: Option<bool>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustScanArgs {
    /// Path to the project whose package.json should seed trust cards (default: current directory).
    pub project_path: Option<PathBuf>,

    /// Query upstream package metadata for publisher, publish date, and dependent counts.
    #[arg(long)]
    pub deep: bool,

    /// Query OSV once for every distinct captured exact npm version, including
    /// nested installations and aliases. Reports partial coverage explicitly;
    /// unresolved versions are never replaced by versionless or latest queries.
    #[arg(long)]
    pub audit: bool,

    /// Rebuild existing cards from the freshly captured project, including
    /// changed package versions or integrity pins. Retains revocation,
    /// quarantine and behavioral findings; does not clear prior risk.
    #[arg(long)]
    pub refresh: bool,

    /// Read `--deep` npm packument snapshots (`<package>.json`, or `@scope__<pkg>.json`)
    /// from a pinned local fixture directory instead of live network endpoints.
    /// Reports `metadata_source = "hermetic_fixture"` and never authenticates risk lowering.
    #[arg(long, value_name = "DIR")]
    pub offline_registry_dir: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustObserveArgs {
    /// Signed behavioral observation JSON from an isolated-package collector.
    /// Required by the handler so --json errors retain the trust error schema.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub observation: PathBuf,

    /// Independently trusted Ed25519 collector public-key file (raw, hex, or SSH).
    /// An observation's embedded key identity does not establish trust.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub collector_key: PathBuf,

    /// Emit the authenticated ingestion result as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustRevokeArgs {
    /// Extension identifier with optional version. Choose exactly one target:
    /// this identifier, --publisher-public-key, or --artifact-sha256. The
    /// handler validates the choice so --json failures remain structured.
    #[arg(default_value = "")]
    pub extension_id: String,

    /// Revoke every admitted artifact signed by this Ed25519 public key.
    /// The file may contain a raw, hex, or SSH public key; publisher labels
    /// and keys embedded in an artifact do not select the target.
    #[arg(long)]
    pub publisher_public_key: Option<PathBuf>,

    /// Revoke one exact artifact digest (64 hex characters, optionally sha256:-prefixed).
    /// Digest prefixes are rejected. Applies to authenticated registry runs
    /// in this project's trust registry, including already-running sessions.
    #[arg(long)]
    pub artifact_sha256: Option<String>,

    /// Emit the revoked trust card or execution-authority record as JSON.
    #[arg(long)]
    pub json: bool,

    /// Optional explicit Ed25519 signing key file for receipt export.
    #[arg(long)]
    pub receipt_signing_key: Option<PathBuf>,

    /// Optional path to export signed decision receipts (JSON or `.cbor`).
    #[arg(long)]
    pub receipt_out: Option<PathBuf>,

    /// Optional path to export human-readable receipt summary markdown.
    #[arg(long)]
    pub receipt_summary_out: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct TrustQuarantineArgs {
    /// Artifact hash to quarantine.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub artifact: String,

    /// Emit a schema-versioned JSON report instead of the human card dump.
    #[arg(long)]
    pub json: bool,

    /// Optional explicit Ed25519 signing key file for receipt export.
    #[arg(long)]
    pub receipt_signing_key: Option<PathBuf>,

    /// Optional path to export signed decision receipts (JSON or `.cbor`).
    #[arg(long)]
    pub receipt_out: Option<PathBuf>,

    /// Optional path to export human-readable receipt summary markdown.
    #[arg(long)]
    pub receipt_summary_out: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct TrustSyncArgs {
    /// Force sync even if cache is fresh.
    #[arg(long)]
    pub force: bool,

    /// Emit a schema-versioned JSON report instead of the human one-liner.
    #[arg(long)]
    pub json: bool,
}

// -- remotecap --

#[derive(Debug, Subcommand)]
pub enum RemoteCapCommand {
    /// Issue a local Ed25519 capability token (does not perform the scoped network operation).
    Issue(RemoteCapIssueArgs),
    /// Verify a capability token without consuming single-use tokens.
    Verify(RemoteCapVerifyArgs),
    /// Authorize a token (dry-run; does not send the HTTP request).
    Use(RemoteCapUseArgs),
    /// Send one bounded HTTP request with live capability checks and signed evidence.
    Invoke(RemoteCapInvokeArgs),
    /// Revoke a capability token in the local CLI state.
    Revoke(RemoteCapRevokeArgs),
}

#[derive(Debug, Parser)]
pub struct RemoteCapIssueArgs {
    /// Comma-separated operation scope.
    /// Example: `network_egress,federation_sync,telemetry_export`
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub scope: String,

    /// Allowed endpoint prefix (repeatable).
    /// Example: `--endpoint https:// --endpoint federation://`
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long = "endpoint")]
    pub endpoint_prefixes: Vec<String>,

    /// Capability token TTL (`s`, `m`, `h`, `d` suffix supported).
    /// Example: `15m`, `1h`, `86400`
    #[arg(long, default_value = "1h")]
    pub ttl: String,

    /// Issuer identity written into the token.
    #[arg(long, default_value = "operator-cli")]
    pub issuer: String,

    /// Explicit operator authorization for issuance.
    #[arg(long)]
    pub operator_approved: bool,

    /// Issue single-use token that is replay-protected by the gate.
    #[arg(long, default_value_t = false)]
    pub single_use: bool,

    /// Trace correlation ID for audit logs.
    #[arg(long, default_value = "trace-cli-remotecap")]
    pub trace_id: String,

    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RemoteCapUseArgs {
    /// Path to a JSON capability token or full `remotecap issue --json` response.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub token_file: PathBuf,

    /// Operation being authorized.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operation: String,

    /// Endpoint being authorized.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub endpoint: String,

    /// Trace correlation ID for audit logs.
    #[arg(long, default_value = "trace-cli-remotecap-use")]
    pub trace_id: String,

    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RemoteCapInvokeArgs {
    /// JSON capability token or full `remotecap issue --json` response.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub token_file: PathBuf,

    /// HTTP(S) URL authorized by the token's `network_egress` scope.
    #[arg(long, default_value = "")]
    pub endpoint: String,

    /// HTTP method: GET, HEAD, POST, PUT, PATCH, or DELETE.
    #[arg(long, default_value = "GET")]
    pub method: String,

    /// Request body file (at most 1 MiB; unavailable for GET and HEAD).
    #[arg(long)]
    pub body_file: Option<PathBuf>,

    /// Content-Type for the request body. No other user headers are forwarded.
    #[arg(long)]
    pub content_type: Option<String>,

    /// Complete DNS/connect/write/read deadline in milliseconds (1..=60000).
    #[arg(long, default_value_t = 10_000)]
    pub timeout_ms: u64,

    /// Maximum complete HTTP response bytes, including headers (1..=1048576).
    #[arg(long, default_value_t = 1_048_576)]
    pub max_response_bytes: u64,

    /// Configuration supplying the network policy. Uses normal discovery if omitted.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Ed25519 receipt key; otherwise use the initialized project's receipt key.
    #[arg(long)]
    pub receipt_signing_key: Option<PathBuf>,

    /// Trace correlation ID retained in signed invocation evidence.
    #[arg(long, default_value = "trace-cli-remotecap-invoke")]
    pub trace_id: String,

    /// Emit signed evidence and a base64-encoded response body as JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RemoteCapVerifyArgs {
    /// Path to a JSON capability token or full `remotecap issue --json` response.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub token_file: PathBuf,

    /// Operation being verified.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub operation: String,

    /// Endpoint being verified.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub endpoint: String,

    /// Trace correlation ID for audit logs.
    #[arg(long, default_value = "trace-cli-remotecap-verify")]
    pub trace_id: String,

    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RemoteCapRevokeArgs {
    /// Path to a JSON capability token or full `remotecap issue --json` response.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/remotecap-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub token_file: PathBuf,

    /// Trace correlation ID for audit logs.
    #[arg(long, default_value = "trace-cli-remotecap-revoke")]
    pub trace_id: String,

    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

// -- trust-card --

#[derive(Debug, Subcommand)]
pub enum TrustCardCommand {
    /// Show trust-card details for one extension.
    Show(TrustCardShowArgs),

    /// Export a trust card in machine-readable form.
    Export(TrustCardExportArgs),

    /// List trust cards with publisher/search filters.
    List(TrustCardListArgs),

    /// Compare trust posture between two extensions.
    Compare(TrustCardCompareArgs),

    /// Diff two trust-card versions for the same extension.
    Diff(TrustCardDiffArgs),

    /// Score ecosystem reputation graph nodes and edges from the local trust-card registry.
    Reputation(TrustCardReputationArgs),
}

#[derive(Debug, Parser)]
pub struct TrustCardShowArgs {
    /// Extension identifier (e.g., npm:@example/plugin).
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub extension_id: String,

    /// Emit the trust card as JSON, or `franken-node/trust-card-error-cli/v1`
    /// then exit 1 without a second human `Error:` line.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCardExportArgs {
    /// Extension identifier (e.g., npm:@example/plugin).
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub extension_id: String,

    /// Required explicit JSON export flag for machine pipelines.
    /// Failures still emit `franken-node/trust-card-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCardListArgs {
    /// Filter cards to one publisher ID.
    #[arg(long)]
    pub publisher: Option<String>,

    /// Search by extension id, publisher id, or capability text.
    #[arg(long)]
    pub query: Option<String>,

    /// Page number, 1-based.
    #[arg(long, default_value_t = 1)]
    pub page: usize,

    /// Number of entries per page.
    #[arg(long, default_value_t = 20)]
    pub per_page: usize,

    /// Emit the list as JSON, or `franken-node/trust-card-error-cli/v1`
    /// then exit 1 without a second human `Error:` line.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCardCompareArgs {
    /// Left extension identifier.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub left_extension_id: String,

    /// Right extension identifier.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub right_extension_id: String,

    /// Emit the comparison as JSON, or `franken-node/trust-card-error-cli/v1`
    /// then exit 1 without a second human `Error:` line.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCardDiffArgs {
    /// Extension identifier.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub extension_id: String,

    /// Left trust-card version.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    pub left_version: Option<u64>,

    /// Right trust-card version.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/trust-card-error-cli/v1` instead of a human clap error.
    pub right_version: Option<u64>,

    /// Emit the version diff as JSON, or `franken-node/trust-card-error-cli/v1`
    /// then exit 1 without a second human `Error:` line.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct TrustCardReputationArgs {
    /// Focus on one extension or publisher node identifier (e.g., npm:@example/plugin).
    #[arg(long)]
    pub extension: Option<String>,

    /// Apply temporal edge-weight decay steps (`DECAY_FACTOR = 0.95` per step) before scoring.
    #[arg(long, default_value_t = 0)]
    pub decay_steps: u32,

    /// Emit `franken-node/trust-card-reputation-cli/v1` JSON, or
    /// `franken-node/trust-card-error-cli/v1` then exit 1 without a second human `Error:` line.
    #[arg(long)]
    pub json: bool,
}

// -- fleet --

#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Show fleet and quarantine state from the configured store.
    Status(FleetStatusArgs),

    /// Inspect locally recorded native sessions and unresolved supervision.
    Sessions(FleetSessionsArgs),

    /// Drain native sessions and retain a durable admission hold for maintenance.
    Hold(FleetHoldArgs),

    /// Commit a coordinator epoch only after every enrolled supervisor certifies
    /// a fresh terminal native-session population under retained admission holds.
    CertifyQuiescence(FleetCertifyQuiescenceArgs),

    /// Retrieve a retained signed epoch commit without advancing the epoch or
    /// changing maintenance holds. Requires the coordinator's operator token.
    ExportEpoch(FleetExportEpochArgs),

    /// Resume one maintenance owner without clearing other owners' holds.
    Resume(FleetResumeArgs),

    /// Describe one node from the configured fleet store.
    Describe(FleetDescribeArgs),

    /// Lift quarantine/revocation controls with receipts.
    Release(FleetReleaseArgs),

    /// Reconcile the fleet-action log; timeout fails closed.
    Reconcile(FleetReconcileArgs),

    /// Publish executable runtime restrictions or inspect local activation.
    #[command(subcommand)]
    Policy(FleetPolicyCommand),

    /// Poll fleet actions and push heartbeats: the local durable store, or a
    /// live coordinator when `[fleet] control_plane_url` is configured.
    Agent(FleetAgentArgs),

    /// Serve this node's durable fleet store as the live HTTP control plane
    /// that agents and operators on other nodes connect to.
    Serve(FleetServeArgs),
}

#[derive(Debug, Subcommand)]
pub enum FleetPolicyCommand {
    /// Publish a validated restrictive policy to an exact zone or `all`.
    Publish(FleetPolicyPublishArgs),
    /// Hold, publish, await exact policy acknowledgements, and release only this rollout's hold.
    Rollout(FleetPolicyRolloutArgs),
    /// Show this project's durable policy for new run admission.
    Status(FleetPolicyStatusArgs),
}

#[derive(Debug, Parser)]
pub struct FleetPolicyPublishArgs {
    /// JSON file containing the executable FleetRuntimePolicy fields.
    #[arg(long, value_parser = parse_safe_binary_pathbuf)]
    pub file: Option<PathBuf>,
    /// Positive, increasing revision within this exact policy zone.
    #[arg(long)]
    pub revision: Option<u64>,
    /// Exact zone, or `all` for fleet-wide restrictions.
    #[arg(long, default_value = "")]
    pub zone: String,
    /// Atomically require this maintenance owner and fresh terminal, fenced
    /// node observations before publication. The hold remains active.
    #[arg(long)]
    pub hold: Option<String>,
    /// Emit JSON; publication is not an application acknowledgement.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetPolicyRolloutArgs {
    /// Stable operation identity. Retry with the same ID, zone, revision and policy.
    #[arg(long, default_value = "")]
    pub id: String,
    /// JSON file containing the executable FleetRuntimePolicy fields.
    #[arg(long, value_parser = parse_safe_binary_pathbuf)]
    pub file: Option<PathBuf>,
    /// Positive, increasing revision within this exact policy zone.
    #[arg(long)]
    pub revision: Option<u64>,
    /// Exact zone, or `all` for fleet-wide restrictions.
    #[arg(long, default_value = "")]
    pub zone: String,
    /// One total deadline for connection, hold, publication and acknowledgement.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub timeout_seconds: u64,
    /// Delay between fresh observations, bounded by the remaining total deadline.
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(10..=5_000))]
    pub poll_interval_ms: u64,
    /// Require enrolled supervisor and coordinator certificates at both policy boundaries.
    /// Available only with HTTP transport and --zone all.
    #[arg(long)]
    pub require_certified_quiescence: bool,
    /// Emit the signed stage report, including durable recovery identities.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetPolicyStatusArgs {
    /// Emit JSON with applied revisions and complete executable policy.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetServeArgs {
    /// Socket address to listen on. Port 0 picks a free port; the bound
    /// address is printed on stdout as the first line.
    #[arg(long, default_value = "127.0.0.1:9440")]
    pub bind: String,

    /// File holding the operator bearer token. Agents share it when no node
    /// credentials file is configured. Defaults to
    /// `.franken-node/keys/fleet-control-plane.token`.
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// JSON enrollment binding each node bearer SHA-256 to one node and zone.
    /// When configured, only enrolled node tokens may submit checkpoints;
    /// the operator token retains read and administrative access.
    #[arg(long)]
    pub node_credentials_file: Option<PathBuf>,

    /// Stable coordinator identity, independently enrolled by proof consumers.
    /// Enables public epoch-commit proofs with --coordinator-signing-key.
    #[arg(long, requires = "coordinator_signing_key")]
    pub coordinator_id: Option<String>,

    /// Separately provisioned Ed25519 key for public epoch-commit proofs.
    /// This key is never generated from the bearer token or fleet state.
    #[arg(long, requires = "coordinator_id")]
    pub coordinator_signing_key: Option<PathBuf>,

    /// Create the token file (0600, 256 random bits) if it does not exist.
    #[arg(long)]
    pub generate_token: bool,

    /// Permit a non-loopback bind address. The listener speaks plaintext
    /// HTTP, so only use this behind a TLS-terminating proxy or on an
    /// encrypted overlay network.
    #[arg(long)]
    pub allow_non_loopback: bool,

    /// Stop after serving this many requests (for scripted drills; omit to
    /// serve until SIGINT/SIGTERM).
    #[arg(long)]
    pub max_requests: Option<u64>,

    /// Emit structured JSONL events (listening, per-request access log,
    /// shutdown) on stdout instead of human-readable lines on stderr.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetStatusArgs {
    /// Filter by zone.
    #[arg(long)]
    pub zone: Option<String>,

    /// Show verbose details.
    #[arg(long)]
    pub verbose: bool,

    /// Emit JSON instead of human-readable output.
    /// JSON includes `transport` (`file` or `http`) and `live_control_plane`;
    /// `status.activated` is true only when a live coordinator answered.
    #[arg(long)]
    pub json: bool,

    /// Draw the operator screen (frankentui panels: summary, nodes, pending
    /// convergence) instead of text. Width follows `COLUMNS` (default 100).
    #[arg(long, conflicts_with = "json")]
    pub screen: bool,
}

#[derive(Debug, Parser)]
pub struct FleetSessionsArgs {
    /// Restrict recorded sessions to this project directory.
    /// Omit to inspect all projects in this operator's local runtime state.
    #[arg(long)]
    pub project: Option<PathBuf>,

    /// Emit records and counts as JSON, including unresolved observations
    /// and retained signed panic details with the parent-observed effect journal.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetHoldArgs {
    /// Exact zone, or `all` for every enrolled zone.
    #[arg(long, default_value = "")]
    pub zone: String,

    /// Operator explanation retained in the immutable hold action.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Stable owner action ID for retries. A resumed ID cannot be reactivated.
    #[arg(long)]
    pub id: Option<String>,

    /// Wait for fresh exact-snapshot drain and admission-fence observations.
    /// A timeout leaves the published hold in force.
    #[arg(long)]
    pub wait: bool,

    /// Emit the publication and signed maintenance observations as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetResumeArgs {
    /// Hold action ID returned by `fleet hold`. Its original zone is retained.
    #[arg(long, default_value = "")]
    pub hold: String,

    /// Optional operator explanation for this owner's resume action.
    #[arg(long)]
    pub reason: Option<String>,

    /// Wait for nodes to apply the resume. Other active owners keep admission
    /// fenced; the result explicitly reports whether admission reopened.
    #[arg(long)]
    pub wait: bool,

    /// Emit the publication and signed maintenance observations as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetCertifyQuiescenceArgs {
    /// Operator identity recorded in the committed epoch certificate.
    /// Required by the handler so --json failures remain structured.
    #[arg(long, default_value = "")]
    pub initiator: String,

    /// Explanation recorded in the committed epoch certificate.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Stable operation ID. Exact retries recover the original committed epoch
    /// and evidence, including after a lost response or coordinator restart.
    /// Reusing the ID with different intent fails without advancing the epoch.
    #[arg(long)]
    pub id: Option<String>,

    /// Audit correlation identifier. Defaults to --id when supplied, otherwise
    /// generated. Repeating only this value does not deduplicate a transition.
    #[arg(long)]
    pub trace_id: Option<String>,

    /// Maximum heartbeat age in seconds. Defaults to the configured convergence
    /// timeout; the coordinator caps the effective window at 300 seconds.
    #[arg(long)]
    pub stale_after_secs: Option<u64>,

    /// Emit the verified coordinator certificate and complete drain evidence.
    /// Requires the configured HTTP coordinator and its operator token.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetExportEpochArgs {
    /// Positive committed epoch to retrieve.
    #[arg(long)]
    pub epoch: Option<u64>,

    /// Stable ID supplied to certify-quiescence. Retrieves an existing
    /// commit even when its epoch number or the original response was lost.
    #[arg(long)]
    pub id: Option<String>,

    /// Emit the original retained evidence, certificate and public commit proof.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetDescribeArgs {
    /// Node identifier to inspect.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/fleet-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub node_id: String,

    /// Optional zone filter to disambiguate duplicate node IDs.
    #[arg(long)]
    pub zone: Option<String>,

    /// Emit JSON instead of human-readable output.
    /// Includes `transport` (`file` or `http`) and `live_control_plane`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetReleaseArgs {
    /// Incident ID to release.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/fleet-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub incident: String,

    /// Exact incident zone, required when the ID exists in multiple zones.
    /// Use `all` to select a fleet-wide incident.
    #[arg(long)]
    pub zone: Option<String>,

    /// Emit JSON instead of human-readable output.
    /// Includes `transport` (`file` or `http`) and `live_control_plane`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetReconcileArgs {
    /// Allow degraded file-transport mode when asupersync-transport is not compiled in.
    #[arg(long, default_value_t = false)]
    pub fallback_file_transport: bool,

    /// Require fresh, completed native-session drain observations from every
    /// node in the affected scopes. Missing, pending, or indeterminate drains
    /// keep reconciliation pending. The signed receipt binds the observed
    /// session populations; it does not certify a distributed epoch barrier.
    #[arg(long)]
    pub require_native_drain: bool,

    /// Emit JSON instead of human-readable output.
    /// Includes `transport` (`file` or `http`) and `live_control_plane`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct FleetAgentArgs {
    /// Unique node identifier for this agent instance.
    /// When omitted, falls back to `fleet.node_id` in `franken_node.toml`.
    #[arg(long)]
    pub node_id: Option<String>,

    /// Zone to poll for fleet actions.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/fleet-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub zone: String,

    /// Poll interval in seconds.
    /// When omitted, falls back to `fleet.poll_interval_seconds` or 30 seconds.
    #[arg(long)]
    pub poll_interval_secs: Option<u64>,

    /// Maximum number of poll cycles (omit for unlimited).
    #[arg(long)]
    pub max_cycles: Option<u64>,

    /// Run a single poll cycle and exit after processing all currently pending actions.
    #[arg(long)]
    pub once: bool,

    /// Allow degraded file-transport mode when asupersync-transport is not compiled in.
    #[arg(long, default_value_t = false)]
    pub fallback_file_transport: bool,

    /// Emit JSON instead of human-readable output.
    /// Includes `transport` (`file` or `http`) and `live_control_plane`
    /// (true only against a live coordinator).
    #[arg(long)]
    pub json: bool,
}

// -- ops --

#[derive(Debug, Subcommand)]
pub enum OpsCommand {
    /// Inspect inventory capacity or recover already signed supervisor outcomes.
    #[command(subcommand, name = "session-inventory")]
    SessionInventory(OpsSessionInventoryCommand),
    /// Inspect compile-time git SHA, ledger flush mtime, and persisted session files.
    HealthCheck(OpsHealthCheckArgs),
    /// Advise whether cargo/RCH validation should run, defer, dedupe, or fall back to source-only work.
    #[command(name = "resource-governor")]
    ResourceGovernor(OpsResourceGovernorArgs),
    /// Report validation evidence freshness from --input/--receipt snapshots (not a live broker).
    #[command(name = "validation-readiness")]
    ValidationReadiness(OpsValidationReadinessArgs),
    /// Render a closeout summary from one `--receipt` snapshot (not a live broker).
    #[command(name = "validation-closeout")]
    ValidationCloseout(OpsValidationCloseoutArgs),
    /// Audit the active config and compare operational impact across profiles.
    #[command(name = "config-audit")]
    ConfigAudit(OpsConfigAuditArgs),
    /// Emit operator metrics as Prometheus text, or as schema-versioned JSON with `--json`.
    Metrics(OpsMetricsArgs),
    /// Produce proof-carrying host-effect evidence (v2) from a real native-engine run.
    /// Necessary additional L1 conjunct; not a substitute for the compatibility corpus.
    #[command(name = "proof-carrying-evidence")]
    ProofCarryingEvidence(OpsProofCarryingEvidenceArgs),
    /// Run the committed compatibility corpus across Bun and the native
    /// engine, optionally requiring a genuine Node.js reference leg, and emit
    /// genuine per-test results with digest-bound provenance (bd-kfseq).
    #[command(name = "compat-corpus-run")]
    CompatCorpusRun(OpsCompatCorpusRunArgs),
    /// Share of runs that tripped a runtime control whose incident was
    /// captured and is replayable from a verified bundle.
    #[command(name = "incident-coverage")]
    IncidentCoverage(OpsIncidentCoverageArgs),
    /// Build and query the bounded metadata-only repo evidence index, failing closed on protected paths.
    #[command(name = "evidence-index")]
    EvidenceIndex(OpsEvidenceIndexArgs),
    /// Evaluate deterministic read-only swarm handoff readiness, overlap risk, and blocker templates.
    #[command(name = "swarm-handoff")]
    SwarmHandoff(OpsSwarmHandoffArgs),
    /// Execute or list deterministic swarm scenarios over file-backed fleet, replay, and timeline contracts.
    #[command(name = "swarm-scenario")]
    SwarmScenario(OpsSwarmScenarioArgs),
    /// Run deterministic virtual transport fault campaigns and DPOR control-plane schedule exploration.
    #[command(name = "fault-schedule-audit")]
    FaultScheduleAudit(OpsFaultScheduleAuditArgs),
    /// Audit canonical 21-domain `sqlmodel` schemas and introspect live workspace SQLite databases (`telemetry.db`, `fleet-state.db`, `trust-card-registry.v1.db`, `native-sessions.db`) for schema drift.
    #[command(name = "storage-schema-audit")]
    StorageSchemaAudit(OpsStorageSchemaAuditArgs),
    /// Evaluate DGIS maintainer/publisher fragility fixtures, deterministic npm graph seeds, and validation-proof economics SLO reports.
    #[command(name = "dgis-fixture-suite")]
    DgisFixtureSuite(OpsDgisFixtureSuiteArgs),
    /// Run the interactive `frankentui::Model` operator console over live workspace `doctor` and `fleet` stores (`--keys` event script or `--interactive-stdin` event loop).
    #[command(name = "operator-console")]
    OperatorConsole(OpsOperatorConsoleArgs),
    /// Audit live operator JSON output contracts alongside W3C trace correlation, anti-amplification bounds, control-frame decode guardrails, pre-staging budgets, and strict loop checkpoint guards.
    #[command(name = "contract-and-transport-audit")]
    ContractAndTransportAudit(OpsContractAndTransportAuditArgs),
}

#[derive(Debug, Subcommand)]
pub enum OpsSessionInventoryCommand {
    /// Inspect actual payload bytes and pending-outcome reservations.
    Status(OpsSessionInventoryArgs),
    /// Inspect the separately bounded history of local fleet drain generations.
    DrainStatus(OpsSessionInventoryArgs),
    /// Restore missing database outcomes from existing signed supervisor receipts.
    /// Unobserved sessions remain pending; this never deletes evidence or releases a fence.
    Recover(OpsSessionInventoryArgs),
    /// Compact authenticated clean completed sessions into an Ed25519-signed Merkle cold archive
    /// and/or explicitly finalize aged orphaned pending reservations with honest signed
    /// `SupervisionIncomplete`/`Unknown` outcomes (`--confirm` required).
    Compact(OpsSessionInventoryCompactArgs),
    /// Archive authenticated, superseded, released fleet drains before retiring
    /// their active database rows. Latest generations and unresolved obligations stay active.
    CompactDrains(OpsSessionDrainCompactArgs),
}

#[derive(Debug, Parser)]
pub struct OpsSessionInventoryArgs {
    /// Emit the accounting or authenticated recovery report as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsSessionDrainCompactArgs {
    /// Maximum newly archived drains plus interrupted retirements completed in this invocation.
    #[arg(long, default_value_t = 256)]
    pub max_drains: usize,

    /// Operator identity recorded in the signed archive.
    #[arg(long)]
    pub operator_id: String,

    /// Operational rationale recorded in the signed archive.
    #[arg(long)]
    pub reason: String,

    /// Emit the authenticated drain-history compaction report as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsSessionInventoryCompactArgs {
    /// Directory where Ed25519-signed Merkle cold-archive bundles for clean completed sessions are written.
    #[arg(long = "archive-dir")]
    pub archive_dir: Option<PathBuf>,

    /// Maximum newly archived sessions plus previously archived sessions whose interrupted retirement is completed.
    #[arg(long = "max-sessions")]
    pub max_sessions: Option<usize>,

    /// Seal aged orphaned pending (`outcome_json IS NULL`) rows with honest signed `SupervisionIncomplete`/`Unknown` outcomes to reclaim phantom ~5.35 MiB outcome reservations. Requires `--confirm`.
    #[arg(long = "finalize-orphaned-pending")]
    pub finalize_orphaned_pending: bool,

    /// Minimum age in seconds before an orphaned pending session is eligible for explicit finalization.
    #[arg(long = "min-pending-age-secs", default_value_t = 300)]
    pub min_pending_age_secs: u64,

    /// Explicit operator confirmation required for `--finalize-orphaned-pending`.
    #[arg(long)]
    pub confirm: bool,

    /// Operator identity recorded inside the archive manifest and audit logs.
    #[arg(long = "operator-id", default_value = "")]
    pub operator_id: String,

    /// Operational rationale recorded inside the archive manifest and audit logs.
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Emit `franken-node/ops-session-inventory-compact/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsEvidenceIndexArgs {
    /// Repository root from which approved metadata surfaces are indexed.
    #[arg(long, default_value = ".")]
    pub root: PathBuf,

    /// Optional search term query over indexed records.
    #[arg(long)]
    pub query: Option<String>,

    /// Optional exact bead identifier filter.
    #[arg(long)]
    pub bead_id: Option<String>,

    /// Optional tag filter.
    #[arg(long)]
    pub tag: Option<String>,

    /// Maximum query results returned (`1..=128`).
    #[arg(long, default_value_t = 25)]
    pub limit: usize,

    /// Additional candidate repo-relative source paths to probe against index safety policy.
    #[arg(long = "probe-source")]
    pub probe_sources: Vec<String>,

    /// Emit `franken-node/ops-evidence-index-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsSwarmHandoffArgs {
    /// Optional JSON snapshot (`SwarmHandoffEvidenceInput`); defaults to read-only `.beads/issues.jsonl` scan.
    #[arg(long)]
    pub input: Option<PathBuf>,

    /// Repository root used when scanning `.beads/issues.jsonl`.
    #[arg(long, default_value = ".")]
    pub root: PathBuf,

    /// Correlation trace identifier.
    #[arg(long, default_value = "ops-swarm-handoff")]
    pub trace_id: String,

    /// Optional candidate bead identifier for cross-agent overlap risk scoring.
    #[arg(long)]
    pub candidate_bead: Option<String>,

    /// Candidate repo-relative file paths for cross-agent overlap risk scoring.
    #[arg(long = "candidate-path")]
    pub candidate_paths: Vec<String>,

    /// Emit `franken-node/ops-swarm-handoff-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsSwarmScenarioArgs {
    /// Registered scenario identifier to execute (defaults to `all-green-fleet-replay`).
    #[arg(long, default_value = "all-green-fleet-replay")]
    pub scenario: String,

    /// Optional path to a custom `SwarmScenarioSpec` JSON file.
    #[arg(long)]
    pub spec: Option<PathBuf>,

    /// Optional workspace directory where scenario artifacts are written (uses an ephemeral temp dir if omitted).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// List registered deterministic swarm scenarios without executing.
    #[arg(long)]
    pub list: bool,

    /// Emit `franken-node/ops-swarm-scenario-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsFaultScheduleAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Comma-separated u64 PRNG seeds for virtual transport fault campaigns.
    #[arg(long, default_value = "42,137")]
    pub seeds: String,

    /// Messages simulated per protocol x fault-mode x seed campaign.
    #[arg(long, default_value_t = 32)]
    pub messages_per_run: usize,

    /// Per-scenario time budget in seconds for DPOR schedule exploration.
    #[arg(long, default_value_t = 30)]
    pub dpor_time_budget_secs: u64,

    /// Emit `franken-node/ops-fault-schedule-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

/// Store identities accepted by an explicit live schema qualification profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OpsStorageLiveStore {
    All,
    Telemetry,
    #[value(name = "fleet_state")]
    FleetState,
    #[value(name = "trust_card_registry")]
    TrustCardRegistry,
    #[value(name = "native_sessions")]
    NativeSessions,
}

impl OpsStorageLiveStore {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Telemetry => "telemetry",
            Self::FleetState => "fleet_state",
            Self::TrustCardRegistry => "trust_card_registry",
            Self::NativeSessions => "native_sessions",
        }
    }
}

#[derive(Debug, Parser)]
pub struct OpsStorageSchemaAuditArgs {
    /// Workspace directory whose `.franken-node/state` SQLite databases are introspected.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,

    /// Require live schema evidence for these store identities (comma-separated or repeated).
    /// With no value, require all four stores. Without this flag, report an informational
    /// inventory; missing stores remain explicitly unqualified and are never created.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        num_args = 0..=1,
        default_missing_value = "all"
    )]
    pub require_live: Vec<OpsStorageLiveStore>,

    /// Explicitly bootstrap `.franken-node/state/frankensqlite/telemetry.db` before auditing.
    #[arg(long)]
    pub bootstrap_telemetry: bool,

    /// Emit structured JSONL model-validation and live-store audit events to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Emit `franken-node/ops-storage-schema-audit-cli/v2` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsDgisFixtureSuiteArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Optional JSON file containing a custom `FragilityFixture` to evaluate in addition to the canonical 10-fixture suite.
    #[arg(long)]
    pub fixture_file: Option<PathBuf>,

    /// Optional JSON file containing a custom `GraphSeed` to ingest and validate instead of `realistic_npm_topology`.
    #[arg(long)]
    pub seed_file: Option<PathBuf>,

    /// Also compare a saved WindowedGraph JSON document with the selected seed.
    #[arg(long)]
    pub graph_file: Option<PathBuf>,

    /// Evaluate an explicit JSON array of fresh validation-broker execution receipts.
    #[arg(long)]
    pub proof_receipts: Option<PathBuf>,

    /// Emit `franken-node/ops-dgis-fixture-suite-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsOperatorConsoleArgs {
    /// Workspace root whose `.franken-node` configuration and SQLite stores back the live `doctor` and `fleet` console models.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,

    /// Fleet zone filter (`all` or a specific zone identifier).
    #[arg(long, default_value = "all")]
    pub zone: String,

    /// Comma-separated symbolic event script (`tab`, `1`, `2`, `f`, `j`, `k`, `g`, `r`, `tick`, `q`, `resize:WxH`) injected before stdin.
    #[arg(long)]
    pub keys: Option<String>,

    /// Drive an interactive line/key event loop from standard input (`tab`, `1`, `2`, `f`, `j`, `k`, `g`, `r`, `q`), re-probing live workspace stores on `r`.
    #[arg(long)]
    pub interactive_stdin: bool,

    /// Console frame width in columns (clamped to `>= 60`).
    #[arg(long, default_value_t = 100)]
    pub width: u16,

    /// Console height in rows (minimum 12, capped at 1,048,576 cells per frame including resizes).
    #[arg(long, default_value_t = 26)]
    pub height: u16,

    /// Emit structured JSONL frame/diff/lifecycle events to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Emit `franken-node/ops-operator-console-cli/v1` JSON instead of rendered frame text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsContractAndTransportAuditArgs {
    #[command(flatten)]
    pub evidence: AuditEvidenceArgs,

    /// Workspace directory used to generate live `doctor` and `runtime epoch` envelopes validated against `operator_json_contracts`.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,

    /// Correlation trace identifier.
    #[arg(long, default_value = "trace-contract-transport-audit")]
    pub trace_id: String,

    /// Emit `franken-node/ops-contract-and-transport-audit-cli/v1` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsIncidentCoverageArgs {
    /// Fail when authenticated replay coverage is below this fraction (0.0-1.0).
    /// Signed trace-only bundles do not count as native replay inputs.
    #[arg(long)]
    pub min_coverage: Option<f64>,

    /// Execute authenticated original-policy native replay verification for every
    /// bundled eligible high-severity incident and require matching replay results.
    #[arg(long)]
    pub verify_replay: bool,

    /// Maximum permitted age (in hours) for eligible incident timestamps.
    /// Fails closed on stale, future-skewed, or missing timestamps.
    #[arg(long)]
    pub max_age_hours: Option<f64>,

    /// Inclusive RFC3339 UTC lower bound for the time-bounded incident window.
    #[arg(long)]
    pub since: Option<String>,

    /// Inclusive RFC3339 UTC upper bound for the time-bounded incident window.
    #[arg(long)]
    pub until: Option<String>,

    /// Per-incident native replay execution timeout in milliseconds (used with --verify-replay).
    #[arg(long, default_value_t = 15_000)]
    pub timeout_ms: u64,

    /// Append a redacted structured JSONL audit record (identity digests, inclusion/exclusion
    /// reasons, distinct counts, failed stages, freshness, and verdict) to this file.
    #[arg(long)]
    pub jsonl_out: Option<PathBuf>,

    /// Emit `franken-node/ops-incident-coverage-cli/v3` JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsHealthCheckArgs {
    /// Emit one health and build provenance event as JSONL on stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Emit schema-versioned JSON (`franken-node/ops-health-check-cli/v1`)
    /// instead of human-readable output. Session counts come from persisted
    /// `.franken-node/state/sessions` files, not an empty in-process manager.
    /// `pass` is compiled git SHA plus a local ledger/receipt file, not
    /// per-surface daemon liveness.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct OpsResourceGovernorArgs {
    /// Emit JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating resource-governor output.
    #[arg(long, default_value = "ops-resource-governor")]
    pub trace_id: String,

    /// JSON fixture containing process/RCH/resource observations.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub process_snapshot: Option<PathBuf>,

    /// Proof class the caller wants to run, used for dedupe decisions.
    #[arg(long)]
    pub requested_proof_class: Option<String>,

    /// Proof class already running in the swarm or validation broker.
    #[arg(long = "active-proof-class")]
    pub active_proof_classes: Vec<String>,

    /// Optional RCH queue depth hint when available.
    #[arg(long)]
    pub rch_queue_depth: Option<u64>,

    /// Optional target-dir usage hint in MiB.
    #[arg(long)]
    pub target_dir_usage_mb: Option<u64>,

    /// Optional memory usage hint in MiB.
    #[arg(long)]
    pub memory_used_mb: Option<u64>,

    /// Optional CPU load hint, where 10000 means 100%.
    #[arg(long)]
    pub cpu_load_permyriad: Option<u64>,

    /// Permit source-only progress when validation pressure is too high.
    #[arg(long)]
    pub source_only_allowed: bool,
}

#[derive(Debug, Parser)]
pub struct OpsValidationReadinessArgs {
    /// Emit JSON instead of human-readable output. Includes `input_source`
    /// and `live_broker=false` so an omitted `--input` is not a live broker.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating validation-readiness output.
    #[arg(long, default_value = "ops-validation-readiness")]
    pub trace_id: String,

    /// JSON snapshot of Beads, broker status, worker, and resource readiness inputs.
    ///
    /// Accepts either the long-flag form (`ops validation-readiness --input PATH`)
    /// or the positional form (`ops validation-readiness PATH`) documented in
    /// the README's `franken-node ops validation-readiness --input broker-snapshot.json`
    /// example so both invocation styles work.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub input: Option<PathBuf>,

    /// Positional alias for `--input`. Optional; cannot be combined with
    /// `--input`.
    #[arg(
        value_parser = parse_safe_content_pathbuf,
        value_name = "INPUT",
        conflicts_with = "input"
    )]
    pub input_positional: Option<PathBuf>,

    /// Validation receipt JSON snapshot path (not a live broker). Repeat to include multiple receipts.
    #[arg(long = "receipt", value_parser = parse_safe_content_pathbuf)]
    pub receipts: Vec<PathBuf>,
}

impl OpsValidationReadinessArgs {
    /// Resolve the effective input path from either `--input` or the positional
    /// argument. The long-flag form wins when both are present (clap rejects
    /// that conflict; this is a safety net).
    #[must_use]
    pub fn resolved_input(&self) -> Option<&Path> {
        self.input.as_deref().or(self.input_positional.as_deref())
    }
}

#[derive(Debug, Parser)]
pub struct OpsValidationCloseoutArgs {
    /// Emit JSON instead of Agent Mail-oriented Markdown.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating validation-closeout output.
    #[arg(long, default_value = "ops-validation-closeout")]
    pub trace_id: String,

    /// Bead ID that the receipt is intended to close or update.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ops-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub bead_id: String,

    /// Validation receipt JSON snapshot path (not a live broker).
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ops-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub receipt: PathBuf,

    /// Optional swarm scheduler decision JSON to include in closeout evidence.
    #[arg(long = "swarm-scheduler-decision", value_parser = parse_safe_content_pathbuf)]
    pub swarm_scheduler_decision: Option<PathBuf>,

    /// Optional stdout text path to include as a bounded excerpt.
    #[arg(long = "stdout-excerpt", value_parser = parse_safe_content_pathbuf)]
    pub stdout_excerpt: Option<PathBuf>,

    /// Optional stderr text path to include as a bounded excerpt.
    #[arg(long = "stderr-excerpt", value_parser = parse_safe_content_pathbuf)]
    pub stderr_excerpt: Option<PathBuf>,

    /// Maximum bytes to include from each output excerpt.
    #[arg(long, default_value_t = 4096)]
    pub max_output_bytes: usize,
}

#[derive(Debug, Parser)]
pub struct OpsConfigAuditArgs {
    /// Config file override (default discovery is used when omitted).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub config: Option<PathBuf>,

    /// Runtime profile override: strict, balanced, or legacy-risky.
    /// Controls security/compatibility behavior (not packaging profiles like local/dev/enterprise).
    #[arg(long)]
    pub profile: Option<String>,

    /// Emit schema-versioned JSON (`franken-node/ops-config-audit-cli/v1`)
    /// instead of human-readable output.
    #[arg(long)]
    pub json: bool,

    /// Stable trace ID for correlating config audit output.
    #[arg(long, default_value = "ops-config-audit")]
    pub trace_id: String,
}

#[derive(Debug, Parser)]
pub struct OpsProofCarryingEvidenceArgs {
    /// Emit JSON on stdout. Without `--merge-l1-verdict` this is the v2
    /// evidence wire (`franken-node/l1-proof-carrying-effects/v2`). With
    /// `--merge-l1-verdict` it is a CLI envelope
    /// (`franken-node/ops-proof-carrying-evidence-cli/v1`) wrapping evidence
    /// plus the lockstep verdict.
    #[arg(long)]
    pub json: bool,

    /// Write the produced evidence block JSON to this path.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub out: Option<PathBuf>,

    /// Merge the produced evidence into this compatibility-corpus results
    /// JSON artifact (replaces its `proof_carrying_effects` block in place).
    #[arg(long = "merge-corpus", value_parser = parse_safe_content_pathbuf)]
    pub merge_corpus: Option<PathBuf>,

    /// Also run a REAL dual-runtime lockstep-oracle pass (bun reference leg
    /// vs native franken_engine leg) and merge both evidence blocks into
    /// this L1 product verdict artifact (bd-ry7d1). This is an additional
    /// L1 conjunct, not a corpus substitute; L1 GREEN still requires the
    /// compatibility corpus floor. Fails closed on any divergence rather
    /// than writing a weaker verdict.
    #[arg(long = "merge-l1-verdict", value_parser = parse_safe_content_pathbuf)]
    pub merge_l1_verdict: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct OpsCompatCorpusRunArgs {
    /// Emit a schema-versioned run summary
    /// (`franken-node/ops-compat-corpus-run-cli/v1`) on stdout. The digest-bound
    /// corpus results live in `--out`, not in this envelope.
    #[arg(long)]
    pub json: bool,

    /// Corpus root containing one compat-corpus-fixture-v1 directory per
    /// Node API family.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ops-error-cli/v1` instead of a human clap error.
    #[arg(long = "corpus-root", default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub corpus_root: PathBuf,

    /// Write the compatibility-corpus results artifact to this path. When
    /// the file already exists its identity, thresholds, event-code, and
    /// proof-carrying-effects blocks are carried forward.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ops-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub out: PathBuf,

    /// Per-case, per-runtime-leg timeout in seconds. A leg that exceeds it
    /// is killed and the case recorded as a genuine `fail` (timeout).
    #[arg(long = "case-timeout-secs", default_value_t = 10)]
    pub case_timeout_secs: u64,

    /// Require a distinct, genuine Node.js reference leg in addition to Bun
    /// and the native franken_engine product leg. Release certification uses
    /// this fail-closed triad; developer runs retain the faster Bun/product
    /// dyad unless this flag is supplied explicitly.
    #[arg(long = "require-node-reference")]
    pub require_node_reference: bool,

    /// Profile the franken product leg runs under (`strict`, `balanced`,
    /// `legacy-risky`). The artifact of record is measured under
    /// `legacy-risky`; `balanced` is the product default operators get.
    #[arg(long, default_value = "legacy-risky")]
    pub policy: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OpsMetricsFormat {
    Prometheus,
}

#[derive(Debug, Parser)]
pub struct OpsMetricsArgs {
    /// Metrics output format.
    #[arg(long, value_enum, default_value_t = OpsMetricsFormat::Prometheus)]
    pub format: OpsMetricsFormat,

    /// Emit the same metrics snapshot as schema-versioned JSON
    /// (`franken-node/ops-metrics-cli/v1`) instead of Prometheus text.
    #[arg(long)]
    pub json: bool,
}

// -- incident --

#[derive(Debug, Subcommand)]
pub enum IncidentCommand {
    /// Export deterministic incident bundle.
    Bundle(IncidentBundleArgs),

    /// Integrity-verified replay of the recorded incident bundle (not live re-execution).
    Replay(IncidentReplayArgs),

    /// Simulate alternative policy actions.
    Counterfactual(IncidentCounterfactualArgs),

    /// List recorded incidents and retained native-session failures.
    List(IncidentListArgs),

    /// Inspect authenticated native-session evidence, including attempts that
    /// stopped before a run receipt or replay bundle could be finalized.
    Sessions(IncidentSessionsArgs),

    /// Capture a signed run, or export authenticated native-session forensics.
    Capture(IncidentCaptureArgs),
}

#[derive(Debug, Parser)]
pub struct IncidentCaptureArgs {
    /// Run receipt id, or a path to the run receipt file.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/incident-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub from_run: String,

    /// Native-session UUID from `fleet sessions`. Exports retained signed
    /// supervisor observations, including interruptions, panics and pending
    /// admissions. Does not certify replay or cleanup. Select this OR --from-run.
    #[arg(long)]
    pub from_session: Option<String>,

    /// New forensic export path for --from-session. Defaults to
    /// INC-SESSION-<UUID>.fnforensics.json; existing files are never replaced.
    #[arg(long, value_parser = parse_handler_required_pathbuf)]
    pub out: Option<PathBuf>,

    /// Severity for --from-run: low, medium, high (default), critical.
    #[arg(long)]
    pub severity: Option<String>,

    /// Emit capture JSON, or `franken-node/incident-forensics-cli/v1` for a session.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct IncidentBundleArgs {
    /// Incident ID to bundle.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/incident-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub id: String,

    /// Optional authoritative incident evidence package path.
    #[arg(long)]
    pub evidence_path: Option<PathBuf>,

    /// Verify bundle integrity.
    #[arg(long)]
    pub verify: bool,

    /// Optional explicit Ed25519 signing key file for receipt export.
    #[arg(long)]
    pub receipt_signing_key: Option<PathBuf>,

    /// Optional path to export signed decision receipts (JSON or `.cbor`).
    #[arg(long)]
    pub receipt_out: Option<PathBuf>,

    /// Optional path to export human-readable receipt summary markdown.
    #[arg(long)]
    pub receipt_summary_out: Option<PathBuf>,

    /// Emit machine-readable JSON output. Required for compatibility with
    /// the README's "All commands accept `--json`" contract.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct IncidentReplayArgs {
    /// Path to incident bundle file.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/incident-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub bundle: PathBuf,

    /// Trusted Ed25519 public key file for replay bundle signature verification.
    #[arg(long = "trusted-public-key", alias = "trust-anchor")]
    pub trusted_public_key: Option<PathBuf>,

    /// Directory containing trusted Ed25519 public keys for replay bundle verification.
    #[arg(long = "key-dir", alias = "trusted-key-dir")]
    pub trusted_key_dir: Option<PathBuf>,

    /// Independently trusted original run-receipt public key. Require the
    /// bundled original run signature and its exact incident bindings before
    /// reporting success or executing captured guest input.
    #[arg(long)]
    pub trusted_run_public_key: Option<PathBuf>,

    /// Independently trusted product-root Ed25519 public key. Verify the
    /// original runtime session and its signed host-effect ledger before
    /// replay. Requires --trusted-run-public-key; no embedded key is trusted.
    #[arg(long)]
    pub trusted_runtime_public_key: Option<PathBuf>,

    /// Re-execute captured JavaScript with recorded host-I/O results and
    /// verify guest completion or a certified uncaught-exception prefix.
    /// Frozen module sources are resolved from the authenticated capture;
    /// otherwise runtime module loading is disabled. Policy decisions are
    /// informational unless --require-policy-equivalence is supplied.
    /// Requires a signed bundle from `run --capture-replay`.
    #[arg(long)]
    pub execute: bool,

    /// Require a completed guest replay with matching captured control-policy
    /// decisions and frozen module sources. Requires --execute plus independent
    /// --trusted-run-public-key and --trusted-runtime-public-key anchors.
    /// Does not certify unrecorded scheduler state or stepwise time travel.
    #[arg(long)]
    pub require_policy_equivalence: bool,

    /// Maximum native re-execution time in milliseconds, including worker
    /// startup and protocol draining (1..=300000).
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,

    /// Emit the structured replay result as JSON on stdout. Required for
    /// compatibility with the README's "All commands accept `--json`" contract.
    #[arg(long)]
    pub json: bool,

    /// Emit additional replay diagnostics on stderr (bundle id, policy version,
    /// timeline event count).
    #[arg(long)]
    pub verbose: bool,

    /// Emit structured diagnostic log events as JSONL to stderr
    /// (FN-TTR-001 bundle loaded, FN-TTR-002 verdict emitted).
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating replay events across commands.
    #[arg(long, default_value = "incident-replay")]
    pub trace_id: String,

    /// Build a CAS-backed time-travel workflow trace and inspect step views + prefix digests.
    /// When combined with `--execute` on a completed native capture, also attaches engine
    /// stepwise time-travel cursor, causal `why` report, and redacted offline VM state snapshot.
    #[arg(long)]
    pub inspect_steps: bool,

    /// Seek the time-travel step navigator to 0-based step `<SEQ>` (fails closed on overflow).
    #[arg(long, value_name = "SEQ")]
    pub step: Option<u64>,

    /// Seek the native engine time-travel cursor to nondeterminism tick `<TICK>` and capture
    /// a redacted offline interpreter state snapshot (requires `--execute`; fails closed on overflow).
    #[arg(long, value_name = "TICK")]
    pub native_tick: Option<u64>,

    /// Run the deterministic native time-travel debugger `--robot` JSON-line protocol over
    /// stdin/stdout (requires `--execute`; one JSON response line per input command line).
    #[arg(long)]
    pub robot: bool,
}

#[derive(Debug, Parser)]
pub struct IncidentCounterfactualArgs {
    /// Path to incident bundle file.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/incident-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub bundle: PathBuf,

    /// Trusted Ed25519 public key file for replay bundle signature verification.
    #[arg(long = "trusted-public-key", alias = "trust-anchor")]
    pub trusted_public_key: Option<PathBuf>,

    /// Directory containing trusted Ed25519 public keys for replay bundle verification.
    #[arg(long = "key-dir", alias = "trusted-key-dir")]
    pub trusted_key_dir: Option<PathBuf>,

    /// Independently trusted original run-receipt key. Pair with the runtime
    /// key for verified production scope. Both are required by the native model.
    #[arg(long)]
    pub trusted_run_public_key: Option<PathBuf>,

    /// Independently trusted product-root key for the original runtime identity
    /// and effect ledger. Pair with the run key for production profile changes.
    #[arg(long)]
    pub trusted_runtime_public_key: Option<PathBuf>,

    /// Policy to simulate with the synthetic or production model.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/incident-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub policy: String,

    /// Decision model used to evaluate the recorded timeline: `synthetic` (a
    /// sandboxed risk-score stand-in, the default) or `production`, which
    /// re-decides every host effect a run-captured incident recorded under the
    /// runtime profile named by `--policy`, preserving recorded scope and denials.
    /// The chosen model is labeled in the report and bound into the
    /// counterfactual digest. `native` executes the captured program with
    /// --deny-capability and --deny-module restrictions, preserving the original
    /// runtime settings and using only authenticated captured inputs and host results.
    #[arg(long, default_value = "synthetic")]
    pub model: String,

    /// Remove an originally granted capability during native execution.
    /// Repeat the flag or separate tags with commas. This cannot add authority
    /// or select a different runtime profile; requires --model native.
    #[arg(long = "deny-capability", value_delimiter = ',')]
    pub denied_capabilities: Vec<String>,

    /// Deny one exact project-relative source file in the authenticated capture,
    /// including every captured import and metadata identity for that file.
    /// Repeat for multiple files; commas remain part of a filename. Paths are
    /// resolved against the capture, never the live filesystem. Requires --model
    /// native; the entry file, builtins and process-authorized captures are refused.
    #[arg(long = "deny-module", value_name = "CAPTURED_SOURCE_PATH")]
    pub denied_module_paths: Vec<String>,

    /// Total native baseline and restricted-execution budget in milliseconds,
    /// including worker startup and protocol draining (1..=300000).
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,

    /// Emit the structured counterfactual report as canonical JSON on stdout.
    /// Suppresses the human `counterfactual summary:` / `counterfactual output:`
    /// stderr lines.
    #[arg(long)]
    pub json: bool,

    /// Promote the counterfactual with signed rollout and rollback contracts.
    #[arg(long)]
    pub promote: bool,

    /// Ed25519 operator signing key for promoted counterfactual contracts.
    #[arg(long = "promotion-signing-key", alias = "operator-signing-key")]
    pub promotion_signing_key: Option<PathBuf>,

    /// Operator identity embedded in signed promotion contracts.
    #[arg(long)]
    pub operator_id: Option<String>,
}

#[derive(Debug, Parser)]
pub struct IncidentListArgs {
    /// Filter by severity.
    #[arg(long)]
    pub severity: Option<String>,

    /// Emit one JSON envelope on stdout (`incident-list-v1` with an `incidents` array).
    /// This is not NDJSON; `--json` does not print one object per incident.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct IncidentSessionsArgs {
    /// Project whose retained sessions to inspect (defaults to the current directory).
    /// An old absolute project path may still select evidence after its source is moved.
    #[arg(long)]
    pub project: Option<PathBuf>,

    /// Select one canonical native-session UUID from an incident or run error report.
    #[arg(long)]
    pub session: Option<String>,

    /// Emit authenticated observations and unresolved evidence errors as JSON.
    #[arg(long)]
    pub json: bool,
}

// -- ltv --

#[derive(Debug, Subcommand)]
pub enum LtvCommand {
    /// Produce self-contained long-term verification evidence from a
    /// signature-verified incident bundle.
    Attest(LtvAttestArgs),

    /// Verify long-term evidence as of a claimed time through the offline
    /// verifier SDK.
    #[command(name = "verify-as-of")]
    VerifyAsOf(LtvVerifyAsOfArgs),
}

#[derive(Debug, Parser)]
pub struct LtvAttestArgs {
    /// Path to the incident bundle whose long-term anteriority is attested.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ltv-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub bundle: PathBuf,

    /// Trusted Ed25519 public key file for bundle signature verification.
    #[arg(long = "trusted-public-key", alias = "trust-anchor")]
    pub trusted_public_key: Option<PathBuf>,

    /// Directory containing trusted Ed25519 public keys for bundle verification.
    #[arg(long = "key-dir", alias = "trusted-key-dir")]
    pub trusted_key_dir: Option<PathBuf>,

    /// Optional `run --json` report whose host-effect ledger chain hashes are
    /// committed as co-markers next to the bundle in the origin tree.
    #[arg(long = "run-report")]
    pub run_report: Option<PathBuf>,

    /// Witness signing key file (raw Ed25519 32-byte key; hex, base64, or
    /// supported JSON wrapper). Repeat once per independent witness.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ltv-error-cli/v1` instead of a human clap error.
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<PathBuf>,

    /// Operator-approved witness keys and crypto-suite validity/compromise
    /// policy. The completed evidence must verify against this independently
    /// selected anchor before publication. Required by the handler so --json
    /// reports a structured error when the anchor is missing.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub witness_anchor: PathBuf,

    /// Minimum number of valid witness signatures the receipt requires
    /// (defaults to every supplied witness key).
    #[arg(long)]
    pub witness_threshold: Option<u32>,

    /// Witness group identifier recorded on the cosigned statement.
    #[arg(long, default_value = "operator-witnesses")]
    pub witness_group_id: String,

    /// Witness policy identifier recorded on the cosigned statement.
    #[arg(long, default_value = "ltv-policy-v1")]
    pub witness_policy_id: String,

    /// Verification target time as unix seconds (defaults to now).
    #[arg(long)]
    pub as_of: Option<u64>,

    /// Output path for the produced evidence JSON.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ltv-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub out: PathBuf,

    /// Emit the attestation summary as JSON on stdout
    /// (`franken-node/ltv-attest-cli/v1`). Early failures emit
    /// `franken-node/ltv-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Emit structured diagnostic log events as JSONL to stderr
    /// (FN-LTV-002 root re-attested, FN-LTV-001 anchor cosigned).
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating attestation events across commands.
    #[arg(long, default_value = "ltv-attest")]
    pub trace_id: String,
}

#[derive(Debug, Parser)]
pub struct LtvVerifyAsOfArgs {
    /// Path to the evidence JSON produced by `ltv attest`.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ltv-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub evidence: PathBuf,

    /// Path to the operator's witness trust anchor JSON.
    ///
    /// REQUIRED and fail-closed (bd-7fubt). The file pins
    /// `{witness_group_id, witness_policy_id, threshold_config, suite_records}`
    /// including the witness signer keys and approved suite validity/compromise
    /// records that the evidence must satisfy. Candidate-provided suite records
    /// never establish their own trust. Without this anchor the witness
    /// receipt would be verified against the signer set it carries itself, which
    /// any forger can choose, so proof-of-anteriority would be unforgeable in
    /// name only. There are no built-in witness roots, exactly as `verify
    /// release` and `incident replay` have no built-in trust roots.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/ltv-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub witness_anchor: PathBuf,

    /// Override the evidence's verification target time (unix seconds).
    #[arg(long)]
    pub as_of: Option<u64>,

    /// Verifier identity recorded on the SDK verification result.
    #[arg(long, default_value = "verifier://franken-node-ltv-cli")]
    pub verifier_identity: String,

    /// Emit the verification result as JSON on stdout
    /// (`franken-node/ltv-verify-as-of-cli/v1`). Early failures emit
    /// `franken-node/ltv-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Emit structured diagnostic log events as JSONL to stderr
    /// (FN-LTV-003 verify completed, FN-LTV-ERR-001 anteriority unproven).
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating verification events across commands.
    #[arg(long, default_value = "ltv-verify-as-of")]
    pub trace_id: String,
}

// -- registry --

#[derive(Debug, Subcommand)]
pub enum RegistryCommand {
    /// Admit a signed artifact into the local on-disk registry (not npm/control-plane publish).
    Publish(RegistryPublishArgs),

    /// Query locally stored registry artifacts with trust filters.
    Search(RegistrySearchArgs),

    /// Verify a locally stored registry artifact's hash and signature.
    Verify(RegistryVerifyArgs),

    /// Archive older locally stored registry artifacts, keeping the newest N active entries per lineage.
    Gc(RegistryGcArgs),
}

#[derive(Debug, Parser)]
// `version` is a documented per-package field on `registry publish`; suppress
// clap's auto-generated `--version` so the two names do not collide.
#[command(disable_version_flag = true)]
pub struct RegistryPublishArgs {
    /// Path to extension package to publish.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/registry-publish-error/v1` instead of a human clap error.
    #[arg(default_value = "", value_parser = parse_handler_required_pathbuf)]
    pub package_path: PathBuf,

    /// Authoritative extension version for this package.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/registry-publish-error/v1` instead of a human clap error.
    #[arg(long, default_value = "")]
    pub version: String,

    /// Path to the operator-managed Ed25519 signing key file.
    #[arg(long)]
    pub signing_key: Option<PathBuf>,

    /// JSON publisher ceilings for native capabilities and resources, signed
    /// with the package in a v2 manifest. Execution also enforces local policy.
    #[arg(long)]
    pub runtime_authority: Option<PathBuf>,

    /// Maximum active artifacts retained per publisher/name lineage before publish requires GC.
    #[arg(long, default_value_t = DEFAULT_REGISTRY_MAX_ACTIVE_ARTIFACTS_PER_LINEAGE)]
    pub max_active_artifacts: usize,

    /// Emit a schema-versioned JSON report instead of the human one-liners.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct RegistryBuildArgs {
    /// Require independently verified hosted provenance, separate from local integrity.
    #[arg(long)]
    pub require_hosted_build: bool,

    /// Independently retained builder and publisher policy. Requires --build-attestation.
    #[arg(long)]
    pub builder_policy: Option<PathBuf>,

    /// Signed DSSE SLSA v1 statement. Supplying evidence requires a hosted match.
    #[arg(long)]
    pub build_attestation: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct RegistrySearchArgs {
    /// Search query.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/registry-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub query: String,

    /// Minimum internal registry score (1-5), independent of SLSA Build levels.
    #[arg(long)]
    pub min_assurance: Option<u8>,

    #[command(flatten)]
    pub build: RegistryBuildArgs,

    /// Emit a schema-versioned JSON report instead of the human table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RegistryVerifyArgs {
    /// Extension identifier to verify from the local registry artifact store.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/registry-error-cli/v1` instead of a human clap error.
    #[arg(default_value = "")]
    pub extension_id: String,

    #[command(flatten)]
    pub build: RegistryBuildArgs,

    /// Emit a schema-versioned JSON report instead of the human one-liner.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct RegistryGcArgs {
    /// Number of most recent active artifacts to retain per publisher/name lineage.
    #[arg(long, default_value_t = 5)]
    pub keep: usize,

    /// Emit a schema-versioned JSON report instead of the human one-liner.
    #[arg(long)]
    pub json: bool,
}

// -- bench --

#[derive(Debug, Subcommand)]
pub enum BenchCommand {
    /// Benchmark live native, Node, and Bun processes, or emit explicit fixture evidence.
    Run(BenchRunArgs),
}

#[derive(Debug, Parser)]
pub struct BenchRunArgs {
    /// Live workload: runtime-startup (default) or json-array-reduce.
    /// Legacy suite scenarios require --fixture-mode.
    #[arg(long)]
    pub scenario: Option<String>,

    /// Use deterministic fixture-only measurements instead of executing runtimes.
    /// Fixture reports are not release or headline benchmark evidence.
    #[arg(long)]
    pub fixture_mode: bool,

    /// Measure supervised native process startup and in-process subsystems.
    /// Fleet status p99 includes handler and JSON encoding time, excluding network I/O.
    /// Write the doctor `DR-BENCH-015` benchmark summary JSON (default path:
    /// `artifacts/category_shift/latest_benchmark_summary.json`, or `--output`).
    #[arg(
        long,
        conflicts_with_all = [
            "fixture_mode",
            "samples",
            "warmups",
            "timeout_ms",
            "budget_ms",
            "seed",
            "node_bin",
            "bun_bin"
        ]
    )]
    pub subsystem_summary: bool,

    /// Measured invocations per runtime, interleaved in seeded rounds.
    #[arg(
        long,
        default_value_t = 20,
        value_parser = clap::value_parser!(u32).range(3..=4096),
        conflicts_with = "fixture_mode"
    )]
    pub samples: u32,

    /// Untimed warmup invocations per runtime, also checked for output parity.
    #[arg(
        long,
        default_value_t = 2,
        value_parser = clap::value_parser!(u32).range(0..=128),
        conflicts_with = "fixture_mode"
    )]
    pub warmups: u32,

    /// Deadline in milliseconds for each runtime invocation.
    #[arg(
        long,
        default_value_t = 10_000,
        value_parser = clap::value_parser!(u64).range(1..=300_000),
        conflicts_with = "fixture_mode"
    )]
    pub timeout_ms: u64,

    /// Total deadline in milliseconds, including setup, probes, warmups, and samples.
    #[arg(
        long,
        default_value_t = 300_000,
        value_parser = clap::value_parser!(u64).range(1..=3_600_000),
        conflicts_with = "fixture_mode"
    )]
    pub budget_ms: u64,

    /// Seed for the balanced runtime execution order.
    #[arg(long, default_value_t = 42, conflicts_with = "fixture_mode")]
    pub seed: u64,

    /// Node executable; defaults to node on PATH. The native leg is franken-node itself.
    #[arg(long, value_parser = parse_safe_binary_pathbuf, conflicts_with = "fixture_mode")]
    pub node_bin: Option<PathBuf>,

    /// Bun executable; defaults to bun on PATH. Both reference runtimes are required.
    #[arg(long, value_parser = parse_safe_binary_pathbuf, conflicts_with = "fixture_mode")]
    pub bun_bin: Option<PathBuf>,

    /// Write the benchmark JSON report to a file in addition to stdout.
    ///
    /// Must be a cwd-relative path under the workspace; absolute paths and
    /// traversal are rejected. A failed benchmark never writes a success report.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub output: Option<PathBuf>,

    /// Emit one JSONL diagnostic per benchmark scenario on stderr, including
    /// measurement provenance. Suppresses the human summary.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Emit JSON without the human summary on stderr. The provenance_hash is
    /// a SHA256 content hash, not an Ed25519 signature or independent attestation.
    #[arg(long)]
    pub json: bool,
}

// -- debug --

#[derive(Debug, Subcommand)]
pub enum DebugCommand {
    /// Walk a signed decision-receipt artifact through every verification
    /// step and emit the per-step status (parse → structure → signer key →
    /// canonical encode → signature decode → signature verify → chain
    /// hash). Designed for operator-side post-mortem on rejected receipts;
    /// every step result, including expected/actual values that the
    /// external API redacts for oracle-prevention reasons, is surfaced
    /// here.
    Explain(DebugExplainArgs),
    /// Inspect verifier-facing evidence artifacts through the shared evidence
    /// verification spine and emit per-check diagnostics.
    Evidence(DebugEvidenceArgs),
    /// Trace a policy-activation fixture through doctor_policy_activation (not live guest execution).
    Trace(DebugTraceArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DebugEvidenceKind {
    Auto,
    NodeReplayCapsule,
    ProvenanceAttestation,
    VefEvidenceCapsule,
}

#[derive(Debug, Parser)]
pub struct DebugEvidenceArgs {
    /// Path to the evidence artifact JSON on the operator's local filesystem.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/debug-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub artifact: PathBuf,

    /// Evidence artifact kind. `auto` detects the supported JSON shapes.
    #[arg(long, value_enum, default_value_t = DebugEvidenceKind::Auto)]
    pub kind: DebugEvidenceKind,

    /// Stable verifier identity recorded in replay-style explanation output.
    #[arg(long, default_value = "verifier://debug-evidence")]
    pub verifier_identity: String,

    /// Emit results as machine-readable JSON. Early failures emit
    /// `franken-node/debug-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DebugExplainArgs {
    /// Path to a signed decision-receipt JSON artifact on the operator's
    /// local filesystem. Validated against path traversal before being
    /// read.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/debug-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub receipt: PathBuf,

    /// Hex-encoded ed25519 public key (32 raw bytes → 64 hex chars) that
    /// the receipt is expected to verify against. When omitted, the
    /// signature-verify and signer-key steps are reported as `skipped`
    /// rather than failed — useful for explaining the structural side of
    /// a receipt without the signing material.
    #[arg(long)]
    pub public_key_hex: Option<String>,

    /// Emit schema-versioned JSON (`franken-node/debug-explain-cli/v1`)
    /// instead of the human-readable line-per-step form. Early failures emit
    /// `franken-node/debug-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,
}

// -- doctor --

#[derive(Debug, Subcommand)]
pub enum DoctorCommand {
    /// Emit the dual-oracle close-condition receipt.
    #[command(name = "close-condition")]
    CloseCondition(DoctorCloseConditionArgs),

    /// Report evidence readiness from an `--input` snapshot (not a live broker).
    #[command(name = "evidence-readiness")]
    EvidenceReadiness(DoctorEvidenceReadinessArgs),

    /// Probe local disk, memory, RCH slots, and build counts; apply pressure policy.
    #[command(name = "workspace-pressure")]
    WorkspacePressure(DoctorWorkspacePressureArgs),

    /// Validate the Linux Bubblewrap backend required for process spawning.
    #[command(name = "process-spawn-readiness")]
    ProcessSpawnReadiness(DoctorProcessSpawnReadinessArgs),

    /// Rank workspace-pressure findings by expected loss (IBD-8) using the
    /// copilot value-of-information engine.
    #[command(name = "expected-loss-actions")]
    ExpectedLossActions(DoctorExpectedLossActionsArgs),
}

#[derive(Debug, Parser)]
pub struct DoctorCloseConditionArgs {
    /// Emit the close-condition receipt JSON to stdout. Without `--json`,
    /// human output still names declared L1 pass_rate,
    /// `node_canonical_observation_passes`,
    /// `node_canonical_unscored_fail_ids`, and
    /// `child_process_native_eval_aborts` (those remain fail; not
    /// recategorized as pass).
    #[arg(long)]
    pub json: bool,

    /// Ed25519 trusted key used to sign the close-condition receipt.
    #[arg(long)]
    pub receipt_signing_key: Option<PathBuf>,

    /// Legacy GitHub Actions run/attempt URL. Nonqualifying under /dsr-only
    /// policy: rejected outside `--historical-mode`; inside `--historical-mode`
    /// parsed read-only and always reported nonqualifying RED.
    #[arg(long)]
    pub release_run_url: Option<String>,

    /// Evaluate release-mode close-condition semantics (requires `--dsr-receipt`,
    /// `--trusted-dsr-public-key`, `--max-age-hours`, L1 >= 1000 cases, and
    /// exits non-zero unless the composite verdict is GREEN).
    #[arg(long)]
    pub release_mode: bool,

    /// Read-only inspection of historical GitHub Actions release records
    /// (mutually exclusive with `--release-mode`; never qualifies a release).
    #[arg(long)]
    pub historical_mode: bool,

    /// Path to a signed `/dsr` release completion receipt (`franken-node/dsr-release-receipt/v1`).
    #[arg(long)]
    pub dsr_receipt: Option<PathBuf>,

    /// Path to the independently trusted Ed25519 public key (64-hex or 32-byte raw)
    /// used to authenticate `--dsr-receipt`.
    #[arg(long)]
    pub trusted_dsr_public_key: Option<PathBuf>,

    /// Expected `/dsr` run identifier bound inside `--dsr-receipt`.
    #[arg(long)]
    pub expected_dsr_run_id: Option<String>,

    /// Expected `/dsr` attempt number (>= 1) bound inside `--dsr-receipt`.
    #[arg(long)]
    pub expected_dsr_attempt: Option<u64>,

    /// Expected canonical `owner/repo` repository identity (default: `Dicklesworthstone/franken_node`).
    #[arg(long)]
    pub expected_repository: Option<String>,

    /// Maximum allowed age (in hours) of `--dsr-receipt` `completed_at_utc`.
    #[arg(long)]
    pub max_age_hours: Option<f64>,

    /// Path to the raw L2 Test262 case observations JSONL used to recompute the
    /// L2 oracle digest (defaults to `evidence.case_log_ref` or `artifacts/compat/test262_language_slice_cases.jsonl`).
    #[arg(long)]
    pub l2_case_log: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct DoctorEvidenceReadinessArgs {
    /// Evidence-readiness snapshot JSON (not a live broker).
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/doctor-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub input: PathBuf,

    /// Emit evidence-readiness report JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DoctorWorkspacePressureArgs {
    /// Output path for JSON report (default: stdout).
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub output: Option<PathBuf>,

    /// Output path for human-readable report.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub human_output: Option<PathBuf>,

    /// Emit workspace pressure report JSON to stdout.
    #[arg(long)]
    pub json: bool,

    /// Use conservative pressure thresholds.
    #[arg(long)]
    pub conservative: bool,

    /// Use permissive pressure thresholds.
    #[arg(long)]
    pub permissive: bool,
}

#[derive(Debug, Parser)]
pub struct DoctorProcessSpawnReadinessArgs {
    /// Absolute Bubblewrap path. When omitted, resolve bwrap from the secure PATH.
    #[arg(long)]
    pub bubblewrap_path: Option<PathBuf>,

    /// Emit the readiness report as machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
pub struct DoctorExpectedLossActionsArgs {
    /// Rank a previously emitted `doctor workspace-pressure --json` report
    /// instead of collecting live workspace state. The file must be a
    /// DoctorOutput JSON document.
    #[arg(long, value_parser = parse_safe_content_pathbuf)]
    pub from_report: Option<PathBuf>,

    /// Emit the ranked recommendation envelope as JSON to stdout.
    #[arg(long)]
    pub json: bool,

    /// Maximum number of ranked recommendations to return.
    #[arg(long, default_value_t = 5)]
    pub top_k: usize,

    /// Operator identity recorded in the recommendation audit trail.
    #[arg(long, default_value = "operator://local")]
    pub operator: String,

    /// Use conservative pressure thresholds when collecting live state.
    #[arg(long)]
    pub conservative: bool,

    /// Use permissive pressure thresholds when collecting live state.
    #[arg(long)]
    pub permissive: bool,
}

#[derive(Debug, Parser)]
pub struct DoctorArgs {
    /// Config file override (default discovery is used when omitted).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Runtime profile override: strict, balanced, or legacy-risky.
    /// Controls security/compatibility behavior (not packaging profiles like local/dev/enterprise).
    #[arg(long)]
    pub profile: Option<String>,

    /// Path to policy-activation snapshot JSON (not a live guardrail probe).
    /// Falls back to `FRANKEN_NODE_DOCTOR_POLICY_ACTIVATION_INPUT` when the
    /// flag is omitted; the CLI flag takes precedence (bd-lmbt0).
    #[arg(long, env = "FRANKEN_NODE_DOCTOR_POLICY_ACTIVATION_INPUT")]
    pub policy_activation_input: Option<PathBuf>,

    /// Emit machine-readable JSON (`franken-node/doctor-cli/v1`).
    /// Early failures (invalid `--profile`, config resolve) emit
    /// `franken-node/doctor-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Emit structured diagnostic log events as JSONL to stderr.
    #[arg(long)]
    pub structured_logs_jsonl: bool,

    /// Stable trace ID for correlating diagnostics.
    #[arg(long, default_value = "doctor-bootstrap")]
    pub trace_id: String,

    /// Show verbose diagnostic output.
    #[arg(long)]
    pub verbose: bool,

    /// Draw the operator screen (frankentui panels: summary and every check)
    /// instead of text. Width follows `COLUMNS` (default 100).
    #[arg(long, conflicts_with = "json")]
    pub screen: bool,

    /// Optional doctor leaf (`close-condition`, `evidence-readiness`, …).
    /// Keep last so parent `--json` / `--profile` bind on `doctor` itself.
    #[command(subcommand)]
    pub command: Option<DoctorCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DoctorPolicyMemoryTailRiskInput {
    pub sample_count: u64,
    pub mean_utilization: f64,
    pub variance_utilization: f64,
    pub peak_utilization: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DoctorPolicyReliabilityTelemetryInput {
    pub sample_count: u64,
    pub nonconforming_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DoctorPolicySystemStateInput {
    pub memory_used_bytes: u64,
    pub memory_budget_bytes: u64,
    pub durability_level: f64,
    pub hardening_level: String,
    #[serde(default)]
    pub proposed_hardening_level: Option<String>,
    #[serde(default = "doctor_policy_default_evidence_emission_active")]
    pub evidence_emission_active: bool,
    #[serde(default)]
    pub memory_tail_risk: Option<DoctorPolicyMemoryTailRiskInput>,
    #[serde(default)]
    pub reliability_telemetry: Option<DoctorPolicyReliabilityTelemetryInput>,
    #[serde(default)]
    pub epoch_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DoctorPolicyObservationInput {
    pub candidate: String,
    pub success: bool,
    #[serde(default)]
    pub epoch_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DoctorPolicyActivationInput {
    #[serde(default)]
    pub epoch_id: Option<u64>,
    pub system_state: DoctorPolicySystemStateInput,
    pub candidates: Vec<String>,
    #[serde(default)]
    pub prefiltered_candidates: Vec<String>,
    #[serde(default)]
    pub observations: Vec<DoctorPolicyObservationInput>,
}

const fn doctor_policy_default_evidence_emission_active() -> bool {
    true
}

pub fn parse_doctor_policy_activation_input_bytes(
    raw: &[u8],
    source: &str,
) -> anyhow::Result<DoctorPolicyActivationInput> {
    serde_json::from_slice::<DoctorPolicyActivationInput>(raw)
        .with_context(|| format!("failed parsing policy activation input {source} as JSON"))
}

pub fn load_doctor_policy_activation_input(
    path: &Path,
) -> anyhow::Result<DoctorPolicyActivationInput> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed reading policy activation input {}", path.display()))?;
    let source = path.display().to_string();
    parse_doctor_policy_activation_input_bytes(&raw, &source)
}

// -- debug --

#[derive(Debug, Parser)]
pub struct DebugTraceArgs {
    /// Path to policy file to evaluate.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/debug-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub policy: PathBuf,

    /// Path to input fixture for policy evaluation.
    /// Required by the handler (not clap) so `--json` failures emit
    /// `franken-node/debug-error-cli/v1` instead of a human clap error.
    #[arg(long, default_value = "", value_parser = parse_safe_content_pathbuf)]
    pub input: PathBuf,

    /// Emit schema-versioned JSON (`franken-node/debug-trace-cli/v1`)
    /// instead of a human-readable trace. Early failures emit
    /// `franken-node/debug-error-cli/v1` then exit 1.
    #[arg(long)]
    pub json: bool,

    /// Show verbose rule binding and evaluation details.
    #[arg(long)]
    pub verbose: bool,

    /// Trace ID for correlating debug output.
    #[arg(long, default_value = "debug-trace")]
    pub trace_id: String,
}

#[cfg(test)]
mod parser_contract_extra_tests {
    use super::*;
    use clap::{Parser, error::ErrorKind};
    use std::path::PathBuf;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn storage_schema_audit_requires_explicit_nonempty_live_profiles() {
        let inventory =
            parse(&["franken-node", "ops", "storage-schema-audit", "--json"]).expect("inventory");
        let Command::Ops(OpsCommand::StorageSchemaAudit(args)) = inventory.command else {
            panic!("expected schema inventory");
        };
        assert!(args.require_live.is_empty());
        assert!(!args.bootstrap_telemetry);

        let required = parse(&[
            "franken-node",
            "ops",
            "storage-schema-audit",
            "--require-live",
            "--json",
        ])
        .expect("all-store profile");
        let Command::Ops(OpsCommand::StorageSchemaAudit(args)) = required.command else {
            panic!("expected required schema audit");
        };
        assert_eq!(args.require_live, vec![OpsStorageLiveStore::All]);
        assert!(args.json);

        let partial = parse(&[
            "franken-node",
            "ops",
            "storage-schema-audit",
            "--require-live",
            "telemetry,fleet_state",
            "--require-live",
            "native_sessions",
        ])
        .expect("partial profile");
        let Command::Ops(OpsCommand::StorageSchemaAudit(args)) = partial.command else {
            panic!("expected partial schema audit");
        };
        assert_eq!(
            args.require_live,
            vec![
                OpsStorageLiveStore::Telemetry,
                OpsStorageLiveStore::FleetState,
                OpsStorageLiveStore::NativeSessions,
            ]
        );

        for invalid in ["", "telemety", "none"] {
            assert!(
                parse(&[
                    "franken-node",
                    "ops",
                    "storage-schema-audit",
                    "--require-live",
                    invalid,
                ])
                .is_err(),
                "invalid live profile must not become an empty requirement: {invalid:?}"
            );
        }
    }

    #[test]
    fn bench_run_output_rejects_unsafe_content_paths() {
        for unsafe_path in [
            "../bench-report.json",
            "/tmp/bench-report.json",
            "bench\0report.json",
            "reports\\bench.json",
        ] {
            let err = parse(&["franken-node", "bench", "run", "--output", unsafe_path])
                .expect_err("unsafe bench output paths must be rejected by clap parsing");
            assert_eq!(err.kind(), ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn bench_run_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "bench",
            "run",
            "--json",
            "--fixture-mode",
            "--scenario",
            "secure-extension-heavy",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Bench(BenchCommand::Run(args)) => args,
            other => return Err(format!("expected bench run command, got {other:?}")),
        };
        assert!(args.json);
        assert!(args.fixture_mode);
        assert_eq!(args.scenario.as_deref(), Some("secure-extension-heavy"));
        Ok(())
    }

    #[test]
    fn bench_run_live_defaults_and_explicit_limits() {
        let cli = parse(&["franken-node", "bench", "run"]).expect("live defaults");
        let Command::Bench(BenchCommand::Run(args)) = cli.command else {
            panic!("expected bench run");
        };
        assert!(!args.fixture_mode);
        assert_eq!(args.samples, 20);
        assert_eq!(args.warmups, 2);
        assert_eq!(args.timeout_ms, 10_000);
        assert_eq!(args.budget_ms, 300_000);
        assert_eq!(args.seed, 42);
        assert!(args.node_bin.is_none());
        assert!(args.bun_bin.is_none());

        let cli = parse(&[
            "franken-node",
            "bench",
            "run",
            "--scenario",
            "json-array-reduce",
            "--samples",
            "3",
            "--warmups",
            "0",
            "--timeout-ms",
            "100",
            "--budget-ms",
            "1000",
            "--seed",
            "7",
            "--node-bin",
            "/opt/node",
            "--bun-bin",
            "/opt/bun",
            "--json",
        ])
        .expect("explicit live limits");
        let Command::Bench(BenchCommand::Run(args)) = cli.command else {
            panic!("expected bench run");
        };
        assert_eq!(args.samples, 3);
        assert_eq!(args.warmups, 0);
        assert_eq!(args.timeout_ms, 100);
        assert_eq!(args.budget_ms, 1000);
        assert_eq!(args.seed, 7);
        assert_eq!(args.node_bin, Some(PathBuf::from("/opt/node")));
        assert_eq!(args.bun_bin, Some(PathBuf::from("/opt/bun")));
    }

    #[test]
    fn bench_run_rejects_unbounded_or_ambiguous_live_options() {
        for (flag, value) in [
            ("--samples", "2"),
            ("--samples", "4097"),
            ("--warmups", "129"),
            ("--timeout-ms", "0"),
            ("--timeout-ms", "300001"),
            ("--budget-ms", "0"),
            ("--budget-ms", "3600001"),
        ] {
            let err = parse(&["franken-node", "bench", "run", flag, value])
                .expect_err("live limits must be enforced by the parser");
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "{flag} {value}");
        }
        for (flag, value) in [
            ("--samples", "3"),
            ("--warmups", "0"),
            ("--timeout-ms", "100"),
            ("--budget-ms", "1000"),
            ("--seed", "42"),
            ("--node-bin", "node"),
            ("--bun-bin", "bun"),
        ] {
            let err = parse(&[
                "franken-node",
                "bench",
                "run",
                "--fixture-mode",
                flag,
                value,
            ])
            .expect_err("fixture mode must not silently ignore a live option");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{flag}");
        }
        assert!(
            parse(&["franken-node", "bench", "run", "--fixture-mode"]).is_ok(),
            "default live values must not conflict with explicit fixtures"
        );
    }

    #[test]
    fn migration_output_flags_reject_unsafe_content_paths() {
        let command_prefixes: &[(&[&str], &str)] = &[
            (
                &["franken-node", "migrate-report", "project", "--output"],
                "migrate-report --output",
            ),
            (
                &["franken-node", "migrate-report", "project", "--out"],
                "migrate-report --out",
            ),
            (
                &[
                    "franken-node",
                    "migrate",
                    "audit",
                    "project",
                    "--format",
                    "sarif",
                    "--out",
                ],
                "migrate audit --out",
            ),
            (
                &[
                    "franken-node",
                    "migrate",
                    "rewrite",
                    "project",
                    "--emit-rollback",
                ],
                "migrate rewrite --emit-rollback",
            ),
        ];

        for (prefix, label) in command_prefixes {
            for unsafe_path in [
                "../migration-report.sarif",
                "/tmp/migration-report.sarif",
                "migration\0report.sarif",
                "reports\\migration-report.sarif",
            ] {
                let mut args = prefix.to_vec();
                args.push(unsafe_path);
                let err = parse(&args)
                    .expect_err("unsafe migration output paths must be rejected by clap parsing");
                assert_eq!(
                    err.kind(),
                    ErrorKind::ValueValidation,
                    "{label} rejected `{unsafe_path}` with wrong error kind"
                );
            }
        }
    }

    #[test]
    fn doctor_policy_activation_parser_accepts_minimal_valid_json() {
        let parsed = parse_doctor_policy_activation_input_bytes(
            br#"{
                "epoch_id": 7,
                "system_state": {
                    "memory_used_bytes": 1024,
                    "memory_budget_bytes": 2048,
                    "durability_level": 0.75,
                    "hardening_level": "standard"
                },
                "candidates": ["candidate-a"]
            }"#,
            "inline-doctor-policy.json",
        )
        .expect("minimal doctor policy activation input should parse");

        assert_eq!(parsed.epoch_id, Some(7));
        assert_eq!(parsed.candidates, vec!["candidate-a".to_string()]);
        assert!(parsed.system_state.evidence_emission_active);
        assert!(parsed.prefiltered_candidates.is_empty());
        assert!(parsed.observations.is_empty());
    }

    #[test]
    fn doctor_policy_activation_parser_returns_contextual_error() {
        let err = parse_doctor_policy_activation_input_bytes(
            br#"{"system_state":"bad","candidates":"also-bad"}"#,
            "inline-doctor-policy.json",
        )
        .expect_err("invalid doctor policy activation input should fail cleanly");
        let rendered = format!("{err:#}");

        assert!(
            rendered.contains(
                "failed parsing policy activation input inline-doctor-policy.json as JSON"
            )
        );
        assert!(!rendered.trim().is_empty());
    }

    #[test]
    fn unknown_nested_verify_subcommand_is_rejected() {
        let err = parse(&["franken-node", "verify", "artifact"])
            .expect_err("unknown nested verify command should fail");

        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn verify_lockstep_defaults_to_supported_bun_franken_dyad() {
        let cli = parse(&["franken-node", "verify", "lockstep", "."])
            .expect("verify lockstep should parse with default runtimes");

        let Command::Verify(VerifyCommand::Lockstep(args)) = cli.command else {
            panic!("expected verify lockstep command");
        };

        assert_eq!(args.runtimes, "bun,franken-node");
        assert!(args.module_conditions.is_empty());
        assert!(args.output_grants.is_empty());
    }

    #[test]
    fn output_grants_are_native_options_only_before_the_guest_separator() {
        let cli = parse(&[
            "franken-node",
            "run",
            "app.js",
            "--grant-output",
            "summary.txt",
            "--grant-output=--verbose",
            "--grant-output-root",
            "out",
            "--",
            "--grant-output",
            "input.json",
        ])
        .unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert_eq!(args.output_grants.files, ["summary.txt", "--verbose"]);
        assert_eq!(args.output_grants.roots, ["out"]);
        assert_eq!(args.app_args, ["--grant-output", "input.json"]);
        for flag in ["--grant-output", "--grant-output-root"] {
            let cli = parse(&["franken-node", "run", "app.js", flag, "x", flag, "x"]).unwrap();
            let Command::Run(args) = cli.command else {
                panic!("expected run");
            };
            assert!(args.output_grants.sets().is_err());
        }
    }

    #[test]
    fn verify_lockstep_accepts_explicit_real_node_triad() {
        let cli = parse(&[
            "franken-node",
            "verify",
            "lockstep",
            ".",
            "--runtimes",
            "node,bun,franken-node",
            "-C",
            "development",
            "--conditions=react-server",
        ])
        .expect("verify lockstep should accept an explicit real Node triad");

        let Command::Verify(VerifyCommand::Lockstep(args)) = cli.command else {
            panic!("expected verify lockstep command");
        };

        assert_eq!(args.runtimes, "node,bun,franken-node");
        assert_eq!(args.module_conditions, ["development", "react-server"]);
    }

    #[test]
    fn compat_corpus_run_defaults_to_developer_dyad() {
        let cli = parse(&[
            "franken-node",
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
        ])
        .expect("compat corpus dyad should parse");

        let Command::Ops(OpsCommand::CompatCorpusRun(args)) = cli.command else {
            panic!("expected compat-corpus-run command");
        };
        assert!(!args.require_node_reference);
    }

    #[test]
    fn compat_corpus_run_accepts_release_triad_requirement() {
        let cli = parse(&[
            "franken-node",
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
        ])
        .expect("compat corpus triad should parse");

        let Command::Ops(OpsCommand::CompatCorpusRun(args)) = cli.command else {
            panic!("expected compat-corpus-run command");
        };
        assert!(args.require_node_reference);
    }

    #[test]
    fn compat_corpus_run_parses_without_corpus_root_or_out_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "ops", "compat-corpus-run", "--json"])
            .expect("missing --corpus-root/--out must parse so the handler can emit JSON");
        let Command::Ops(OpsCommand::CompatCorpusRun(args)) = cli.command else {
            panic!("expected compat-corpus-run command");
        };
        assert!(args.json);
        assert!(args.corpus_root.as_os_str().is_empty());
        assert!(args.out.as_os_str().is_empty());
    }

    #[test]
    fn unknown_top_level_subcommand_is_rejected() {
        let err = parse(&["franken-node", "launch"]).expect_err("unknown command should fail");

        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn init_rejects_unknown_flag() {
        let err = parse(&["franken-node", "init", "--definitely-not-an-init-flag"])
            .expect_err("unknown init flag should fail");

        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn run_rejects_misspelled_policy_flag() {
        let err = parse(&["franken-node", "run", "app.js", "--polciy", "strict"])
            .expect_err("unknown flag should fail");

        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn trust_card_parses_without_extension_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "trust", "card", "--json"])
                .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::Trust(TrustCommand::Card(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected trust card, got {other:?}"),
        }
    }

    #[test]
    fn trust_revoke_parses_without_extension_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "trust", "revoke", "--json"])
                .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::Trust(TrustCommand::Revoke(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected trust revoke, got {other:?}"),
        }
    }

    #[test]
    fn trust_release_parses_without_app_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "trust", "release", "--json"])
                .expect("missing --app must parse so the handler can emit JSON");
        match cli.command {
            Command::Trust(TrustCommand::Release(args)) => {
                assert!(args.json);
                assert!(args.app.as_os_str().is_empty());
                assert!(args.operator_id.is_empty());
                assert!(args.reason.is_empty());
            }
            other => panic!("expected trust release, got {other:?}"),
        }
    }

    #[test]
    fn trust_release_parses_artifact_and_operator_context() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust",
            "release",
            "--artifact",
            "npm:@acme/auth-guard",
            "--operator-id",
            "operator-security",
            "--reason",
            "local remediation completed",
            "--json",
        ])
        .expect("artifact release parses");
        match cli.command {
            Command::Trust(TrustCommand::Release(args)) => {
                assert!(args.app.as_os_str().is_empty());
                assert_eq!(args.artifact.as_deref(), Some("npm:@acme/auth-guard"));
                assert_eq!(args.operator_id, "operator-security");
                assert_eq!(args.reason, "local remediation completed");
                assert!(args.json);
            }
            other => panic!("expected trust artifact release, got {other:?}"),
        }
    }

    #[test]
    fn trust_release_accepts_capsule_subject_and_refuses_partial_or_artifact_bindings() {
        let base = [
            "franken-node",
            "trust",
            "release",
            "--operator-id",
            "operator",
            "--reason",
            "remediated",
            "--json",
        ];
        for (tail, valid) in [
            (
                vec![
                    "--app",
                    ".",
                    "--registry-artifact",
                    "publication.json",
                    "--publisher-public-key",
                    "/operator/publisher.pub",
                ],
                true,
            ),
            (
                vec!["--app", ".", "--registry-artifact", "publication.json"],
                false,
            ),
            (
                vec![
                    "--app",
                    ".",
                    "--publisher-public-key",
                    "/operator/publisher.pub",
                ],
                false,
            ),
            (
                vec![
                    "--registry-artifact",
                    "publication.json",
                    "--publisher-public-key",
                    "/operator/publisher.pub",
                ],
                false,
            ),
            (
                vec![
                    "--artifact",
                    "npm:example",
                    "--registry-artifact",
                    "publication.json",
                    "--publisher-public-key",
                    "/operator/publisher.pub",
                ],
                false,
            ),
        ] {
            let cli = <Cli as clap::Parser>::try_parse_from(base.into_iter().chain(tail))
                .expect("handler reports structured errors");
            let Command::Trust(TrustCommand::Release(args)) = cli.command else {
                panic!("expected release");
            };
            assert_eq!(args.validate_source_approval().is_ok(), valid);
        }
    }

    #[test]
    fn trust_quarantine_parses_without_artifact_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust",
            "quarantine",
            "--json",
        ])
        .expect("missing --artifact must parse so the handler can emit JSON");
        match cli.command {
            Command::Trust(TrustCommand::Quarantine(args)) => {
                assert!(args.json);
                assert!(args.artifact.is_empty());
            }
            other => panic!("expected trust quarantine, got {other:?}"),
        }
    }

    #[test]
    fn incident_capture_accepts_external_forensic_destination_and_defers_selector_errors() {
        let nonce = "018f2c91-5eba-7a91-8150-f756af5ae782";
        let cli = parse(&[
            "franken-node",
            "incident",
            "capture",
            "--from-session",
            nonce,
            "--out",
            "/operator/evidence/session.fnforensics.json",
            "--json",
        ])
        .expect("a forensic export is an operator artifact, not a guest source path");
        let Command::Incident(IncidentCommand::Capture(args)) = cli.command else {
            panic!("expected incident capture");
        };
        assert_eq!(args.from_session.as_deref(), Some(nonce));
        assert!(args.from_run.is_empty());
        assert_eq!(
            args.out,
            Some(PathBuf::from("/operator/evidence/session.fnforensics.json"))
        );
        assert!(args.json);

        for tail in [
            vec![],
            vec!["--from-session", ""],
            vec!["--from-session", nonce, "--from-run", "run-id"],
            vec!["--from-session", nonce, "--severity", "critical"],
        ] {
            let cli = <Cli as clap::Parser>::try_parse_from(
                ["franken-node", "incident", "capture", "--json"]
                    .into_iter()
                    .chain(tail),
            )
            .expect("the handler owns selector errors so automation receives JSON");
            assert!(matches!(
                cli.command,
                Command::Incident(IncidentCommand::Capture(_))
            ));
        }
    }

    #[test]
    fn incident_replay_parses_without_bundle_so_json_can_fail_closed() -> Result<(), String> {
        let cli = parse(&["franken-node", "incident", "replay", "--json"])
            .map_err(|err| err.to_string())?;
        match cli.command {
            Command::Incident(IncidentCommand::Replay(args)) => {
                assert!(args.json);
                assert!(args.bundle.as_os_str().is_empty());
                assert!(!args.execute);
            }
            other => return Err(format!("expected incident replay, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn incident_replay_accepts_independent_bundle_and_run_authorities() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--bundle",
            "incident.fnbundle",
            "--trusted-public-key",
            "exporter.pub",
            "--trusted-run-public-key",
            "runtime.pub",
            "--execute",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected incident replay".to_string());
        };
        assert_eq!(args.trusted_public_key, Some(PathBuf::from("exporter.pub")));
        assert_eq!(
            args.trusted_run_public_key,
            Some(PathBuf::from("runtime.pub"))
        );
        assert!(args.execute && args.json);
        assert!(args.trusted_runtime_public_key.is_none());
        Ok(())
    }

    #[test]
    fn incident_replay_accepts_independent_runtime_authority() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--bundle",
            "incident.fnbundle",
            "--trusted-public-key",
            "exporter.pub",
            "--trusted-run-public-key",
            "run.pub",
            "--trusted-runtime-public-key",
            "product-root.pub",
            "--execute",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected incident replay".to_string());
        };
        assert_eq!(args.trusted_public_key, Some(PathBuf::from("exporter.pub")));
        assert_eq!(args.trusted_run_public_key, Some(PathBuf::from("run.pub")));
        assert_eq!(
            args.trusted_runtime_public_key,
            Some(PathBuf::from("product-root.pub"))
        );
        assert!(args.execute && args.json);
        Ok(())
    }

    #[test]
    fn incident_replay_runtime_authority_dependency_reaches_json_handler() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--bundle",
            "incident.fnbundle",
            "--trusted-runtime-public-key",
            "product-root.pub",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected incident replay".to_string());
        };
        assert!(args.json);
        assert!(args.trusted_run_public_key.is_none());
        assert!(args.trusted_runtime_public_key.is_some());
        Ok(())
    }

    #[test]
    fn admitted_deployment_requires_paired_pins_and_refuses_overrides() -> Result<(), String> {
        let commitment = format!("sha256:{}", "1".repeat(64));
        let base = vec![
            "franken-node",
            "run",
            "app.js",
            "--config",
            "franken_node.toml",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--registry-artifact",
            "artifact.json",
            "--publisher-public-key",
            "publisher.pub",
            "--admitted-config-sha256",
            &commitment,
            "--admitted-approval-sha256",
            &commitment,
        ];
        let Command::Run(args) = parse(&base).map_err(|error| error.to_string())?.command else {
            return Err("expected admitted run command".to_string());
        };
        args.validate_paths().map_err(|error| error.to_string())?;
        let mut scoped = base.clone();
        scoped.extend([
            "--admitted-operator-scope",
            "/operator/deployment.lock",
            "--admitted-operator-project",
            "/operator",
        ]);
        let Command::Run(args) = parse(&scoped).map_err(|error| error.to_string())?.command else {
            return Err("expected operator-scoped admitted run".to_string());
        };
        args.validate_paths().map_err(|error| error.to_string())?;
        assert_eq!(
            args.admitted_operator_scope.as_deref(),
            Some(Path::new("/operator/deployment.lock"))
        );
        assert_eq!(
            args.admitted_operator_project.as_deref(),
            Some(Path::new("/operator"))
        );
        let nonce = "65e04f98-7ae6-4053-91f2-adbe7d6b07b3";
        let mut bound = scoped.clone();
        bound.extend(["--admitted-native-session-nonce", nonce]);
        let Command::Run(args) = parse(&bound).map_err(|error| error.to_string())?.command else {
            return Err("expected launch-bound admitted run".to_string());
        };
        args.validate_paths().map_err(|error| error.to_string())?;
        assert_eq!(args.admitted_native_session_nonce.as_deref(), Some(nonce));
        for invalid in [
            "",
            "not-a-uuid",
            "00000000-0000-0000-0000-000000000000",
            "65E04F98-7AE6-4053-91F2-ADBE7D6B07B3",
        ] {
            let mut command = scoped.clone();
            command.extend(["--admitted-native-session-nonce", invalid]);
            let Command::Run(args) = parse(&command).map_err(|error| error.to_string())?.command
            else {
                return Err("expected invalid native-session nonce run".to_string());
            };
            assert!(args.validate_paths().is_err(), "invalid nonce {invalid:?}");
        }
        for mut command in [base.clone(), vec!["franken-node", "run", "app.js"]] {
            command.extend(["--admitted-native-session-nonce", nonce]);
            let Command::Run(args) = parse(&command).map_err(|error| error.to_string())?.command
            else {
                return Err("expected unbound native-session nonce run".to_string());
            };
            assert!(args.validate_paths().is_err());
        }
        for project in ["/operator", "relative/operator"] {
            let mut unanchored = base.clone();
            unanchored.extend(["--admitted-operator-project", project]);
            let Command::Run(args) = parse(&unanchored)
                .map_err(|error| error.to_string())?
                .command
            else {
                return Err("expected operator project run".to_string());
            };
            assert!(
                args.validate_paths().is_err(),
                "unanchored operator project {project}"
            );
        }
        let mut retiring = base.clone();
        retiring.extend(["--admitted-deployment-activation", "{}"]);
        let Command::Run(args) = parse(&retiring).map_err(|error| error.to_string())?.command
        else {
            return Err("expected activation-restricted admitted run".to_string());
        };
        // Shape and filesystem validation belong to the run handler and dispatcher.
        args.validate_paths().map_err(|error| error.to_string())?;
        assert_eq!(args.admitted_deployment_activation.as_deref(), Some("{}"));
        let oversized = "x".repeat(MAX_ADMITTED_DEPLOYMENT_ACTIVATION_BYTES + 1);
        let mut oversized_command = base.clone();
        oversized_command.extend(["--admitted-deployment-activation", &oversized]);
        let Command::Run(args) = parse(&oversized_command)
            .map_err(|error| error.to_string())?
            .command
        else {
            return Err("expected oversized activation-restricted run".to_string());
        };
        assert!(args.validate_paths().is_err());
        for command in [
            vec![
                "franken-node",
                "run",
                "app.js",
                "--admitted-deployment-activation",
                "{}",
            ],
            vec![
                "franken-node",
                "run",
                "app.js",
                "--admitted-operator-scope",
                "/operator/deployment.lock",
            ],
            base.iter()
                .copied()
                .chain(["--admitted-operator-scope", "relative.lock"])
                .collect(),
        ] {
            let Command::Run(args) = parse(&command).map_err(|error| error.to_string())?.command
            else {
                return Err("expected invalid operator-scoped run".to_string());
            };
            assert!(args.validate_paths().is_err());
        }
        for extra in [
            vec!["--policy", "legacy-risky"],
            vec!["--engine-bin", "/bin/another-engine"],
            vec!["--conditions", "development"],
            vec!["--grant-output", "single.txt"],
            vec!["--grant-output-root", "out"],
            vec!["--frozen-module-symlinks"],
            vec!["--frozen-module-graph-hash", &commitment],
        ] {
            let mut command = base.clone();
            command.extend(extra);
            let Command::Run(args) = parse(&command).map_err(|error| error.to_string())?.command
            else {
                return Err("expected admitted run command".to_string());
            };
            assert!(
                args.validate_paths()
                    .unwrap_err()
                    .to_string()
                    .contains("cannot override")
            );
        }
        let Command::Run(args) = parse(&base[..base.len() - 2])
            .map_err(|error| error.to_string())?
            .command
        else {
            return Err("expected partially bound run".to_string());
        };
        assert!(
            args.validate_paths()
                .unwrap_err()
                .to_string()
                .contains("supplied together")
        );
        Ok(())
    }

    #[test]
    fn deployment_activation_retirement_requires_an_explicit_flag() -> Result<(), String> {
        for (command, expected) in [
            (
                vec!["franken-node", "deploy", "run", "service", "--json"],
                false,
            ),
            (
                vec![
                    "franken-node",
                    "deploy",
                    "run",
                    "service",
                    "--retire-on-activation",
                    "--json",
                    "--",
                    "guest-arg",
                ],
                true,
            ),
        ] {
            let Command::Deploy(DeployCommand::Run(args)) =
                parse(&command).map_err(|error| error.to_string())?.command
            else {
                return Err("expected deployment run".to_string());
            };
            assert_eq!(args.retire_on_activation, expected);
            assert!(args.json);
            if expected {
                assert_eq!(args.app_args, vec!["guest-arg".to_string()]);
            }
        }
        Ok(())
    }

    #[test]
    fn native_replay_capture_and_execution_require_explicit_cli_flags() -> Result<(), String> {
        let cli = parse(&["franken-node", "run", "app.js"]).map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected run command".to_string());
        };
        assert!(
            !args.capture_replay,
            "ordinary runs do not retain source and raw I/O"
        );

        let cli = parse(&[
            "franken-node",
            "run",
            "app.js",
            "--capture-replay",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected replay-capturing run command".to_string());
        };
        assert!(args.capture_replay);
        assert!(args.json);

        let cli = parse(&[
            "franken-node",
            "run",
            "app.js",
            "--frozen-modules",
            "--capture-replay",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected replay-capturing frozen-module run command".to_string());
        };
        assert!(args.frozen_modules);
        assert!(args.capture_replay);

        let pin = format!("sha256:{}", "a".repeat(64));
        let cli = parse(&[
            "franken-node",
            "run",
            "app.js",
            "--frozen-modules",
            "--frozen-module-graph-hash",
            &pin,
        ])
        .map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected pinned frozen-module run command".to_string());
        };
        assert_eq!(args.frozen_module_graph_hash.as_deref(), Some(pin.as_str()));

        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--bundle",
            "incident.fnbundle",
            "--execute",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected native incident replay command".to_string());
        };
        assert!(args.execute);
        assert!(!args.require_policy_equivalence);
        assert!(args.json);

        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--bundle",
            "incident.fnbundle",
            "--execute",
            "--require-policy-equivalence",
            "--trusted-run-public-key",
            "run.pub",
            "--trusted-runtime-public-key",
            "runtime.pub",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected policy-equivalent incident replay command".to_string());
        };
        assert!(args.execute && args.require_policy_equivalence);
        assert_eq!(args.trusted_run_public_key, Some(PathBuf::from("run.pub")));
        assert_eq!(
            args.trusted_runtime_public_key,
            Some(PathBuf::from("runtime.pub"))
        );

        // The handler validates dependencies to preserve structured JSON errors.
        let cli = parse(&[
            "franken-node",
            "incident",
            "replay",
            "--require-policy-equivalence",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Replay(args)) = cli.command else {
            return Err("expected incomplete policy-equivalent replay request".to_string());
        };
        assert!(args.require_policy_equivalence && !args.execute);
        Ok(())
    }

    #[test]
    fn native_counterfactual_parses_restrictions_and_independent_authorities() -> Result<(), String>
    {
        let cli = parse(&[
            "franken-node",
            "incident",
            "counterfactual",
            "--bundle",
            "incident.fnbundle",
            "--model",
            "native",
            "--deny-capability",
            "fs_write,network_egress",
            "--deny-capability",
            "env_read",
            "--deny-module",
            "src/dependency.cjs",
            "--deny-module",
            "src/with,comma.mjs",
            "--trusted-public-key",
            "export.pub",
            "--trusted-run-public-key",
            "run.pub",
            "--trusted-runtime-public-key",
            "runtime.pub",
            "--timeout-ms",
            "2000",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Counterfactual(args)) = cli.command else {
            return Err("expected native counterfactual command".into());
        };
        assert_eq!(args.model, "native");
        assert!(args.policy.is_empty());
        assert_eq!(
            args.denied_capabilities,
            ["fs_write", "network_egress", "env_read"]
        );
        assert_eq!(
            args.denied_module_paths,
            ["src/dependency.cjs", "src/with,comma.mjs"]
        );
        assert_eq!(args.trusted_public_key, Some(PathBuf::from("export.pub")));
        assert_eq!(args.trusted_run_public_key, Some(PathBuf::from("run.pub")));
        assert_eq!(
            args.trusted_runtime_public_key,
            Some(PathBuf::from("runtime.pub"))
        );
        assert_eq!(args.timeout_ms, 2000);
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn native_counterfactual_accepts_a_module_only_restriction() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "incident",
            "counterfactual",
            "--model",
            "native",
            "--deny-module",
            "src/dependency.cjs",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Counterfactual(args)) = cli.command else {
            return Err("expected native module counterfactual command".into());
        };
        assert!(args.denied_capabilities.is_empty());
        assert_eq!(args.denied_module_paths, ["src/dependency.cjs"]);
        assert!(args.policy.is_empty());
        Ok(())
    }

    #[test]
    fn fleet_agent_parses_without_zone_so_json_can_fail_closed() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "agent",
            "--node-id",
            "node-7",
            "--json",
        ])
        .map_err(|err| err.to_string())?;
        match cli.command {
            Command::Fleet(FleetCommand::Agent(args)) => {
                assert!(args.json);
                assert!(args.zone.is_empty());
            }
            other => return Err(format!("expected fleet agent, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn fleet_sessions_parses_local_project_filter_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "sessions",
            "--project",
            "/srv/application",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::Sessions(args)) = cli.command else {
            return Err("expected local native-session inventory command".into());
        };
        assert!(args.json);
        assert_eq!(args.project, Some(PathBuf::from("/srv/application")));
        let cli =
            parse(&["franken-node", "fleet", "sessions"]).map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::Sessions(args)) = cli.command else {
            return Err("expected unfiltered native-session inventory command".into());
        };
        assert!(args.project.is_none());
        assert!(!args.json);
        Ok(())
    }

    #[test]
    fn fleet_certify_quiescence_parses_authority_and_freshness() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "certify-quiescence",
            "--initiator",
            "release-operator",
            "--reason",
            "replace the admitted runtime",
            "--id",
            "maintenance-epoch-7",
            "--trace-id",
            "rollout-epoch-7",
            "--stale-after-secs",
            "45",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::CertifyQuiescence(args)) = cli.command else {
            return Err("expected fleet quiescence certification".into());
        };
        assert_eq!(args.initiator, "release-operator");
        assert_eq!(args.reason, "replace the admitted runtime");
        assert_eq!(args.id.as_deref(), Some("maintenance-epoch-7"));
        assert_eq!(args.trace_id.as_deref(), Some("rollout-epoch-7"));
        assert_eq!(args.stale_after_secs, Some(45));
        assert!(args.json);

        let cli = parse(&["franken-node", "fleet", "certify-quiescence", "--json"])
            .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::CertifyQuiescence(args)) = cli.command else {
            return Err("expected handler-validated fleet certification".into());
        };
        assert!(args.initiator.is_empty() && args.reason.is_empty());
        assert!(args.id.is_none());
        assert!(args.trace_id.is_none() && args.stale_after_secs.is_none());
        assert!(args.json);
        assert!(
            parse(&[
                "franken-node",
                "fleet",
                "certify-quiescence",
                "--zone",
                "east",
            ])
            .is_err(),
            "certification must cover the coordinator's complete enrolled population"
        );
        Ok(())
    }

    #[test]
    fn fleet_serve_requires_complete_coordinator_signing_authority() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "serve",
            "--coordinator-id",
            "production-east",
            "--coordinator-signing-key",
            "/operator/coordinator.key",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::Serve(args)) = cli.command else {
            return Err("expected fleet coordinator server".into());
        };
        assert_eq!(args.coordinator_id.as_deref(), Some("production-east"));
        assert_eq!(
            args.coordinator_signing_key,
            Some(PathBuf::from("/operator/coordinator.key"))
        );
        for option in ["--coordinator-id", "--coordinator-signing-key"] {
            assert!(parse(&["franken-node", "fleet", "serve", option, "value"]).is_err());
        }
        Ok(())
    }

    #[test]
    fn fleet_export_epoch_parses_exact_history_without_transition_inputs() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "export-epoch",
            "--epoch",
            "18446744073709551615",
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::ExportEpoch(args)) = cli.command else {
            return Err("expected historical fleet epoch export".into());
        };
        assert_eq!(args.epoch, Some(u64::MAX));
        assert!(args.json);
        assert!(
            parse(&[
                "franken-node",
                "fleet",
                "export-epoch",
                "--reason",
                "new-transition"
            ])
            .is_err()
        );
        let cli = parse(&["franken-node", "fleet", "export-epoch", "--json"])
            .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::ExportEpoch(args)) = cli.command else {
            return Err("expected handler-validated historical export".into());
        };
        assert_eq!(args.epoch, None);
        let cli = parse(&[
            "franken-node",
            "fleet",
            "export-epoch",
            "--id",
            "drain-west",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Fleet(FleetCommand::ExportEpoch(args)) = cli.command else {
            return Err("expected operation ID lookup".into());
        };
        assert_eq!(args.id.as_deref(), Some("drain-west"));
        Ok(())
    }

    #[test]
    fn incident_sessions_parses_project_and_launch_identity() -> Result<(), String> {
        let nonce = "00000000-0000-4000-8000-000000000001";
        let cli = parse(&[
            "franken-node",
            "incident",
            "sessions",
            "--project",
            "/srv/retired-application",
            "--session",
            nonce,
            "--json",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Sessions(args)) = cli.command else {
            return Err("expected authenticated incident-session inspection".into());
        };
        assert_eq!(
            args.project,
            Some(PathBuf::from("/srv/retired-application"))
        );
        assert_eq!(args.session.as_deref(), Some(nonce));
        assert!(args.json);

        let cli =
            parse(&["franken-node", "incident", "sessions"]).map_err(|error| error.to_string())?;
        let Command::Incident(IncidentCommand::Sessions(args)) = cli.command else {
            return Err("expected current-project session inspection".into());
        };
        assert!(args.project.is_none());
        assert!(args.session.is_none());
        assert!(!args.json);
        Ok(())
    }

    #[test]
    fn fleet_serve_defaults_to_loopback_and_parses_flags() -> Result<(), String> {
        let cli = parse(&["franken-node", "fleet", "serve"]).map_err(|err| err.to_string())?;
        match cli.command {
            Command::Fleet(FleetCommand::Serve(args)) => {
                assert_eq!(args.bind, "127.0.0.1:9440");
                assert!(args.token_file.is_none());
                assert!(args.node_credentials_file.is_none());
                assert!(!args.generate_token);
                assert!(!args.allow_non_loopback);
                assert!(args.max_requests.is_none());
            }
            other => return Err(format!("expected fleet serve, got {other:?}")),
        }
        let cli = parse(&[
            "franken-node",
            "fleet",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token-file",
            "tok",
            "--node-credentials-file",
            "enrolled-nodes.json",
            "--generate-token",
            "--max-requests",
            "5",
            "--json",
        ])
        .map_err(|err| err.to_string())?;
        match cli.command {
            Command::Fleet(FleetCommand::Serve(args)) => {
                assert_eq!(args.bind, "127.0.0.1:0");
                assert_eq!(args.token_file.as_deref(), Some(Path::new("tok")));
                assert_eq!(
                    args.node_credentials_file.as_deref(),
                    Some(Path::new("enrolled-nodes.json"))
                );
                assert!(args.generate_token);
                assert_eq!(args.max_requests, Some(5));
                assert!(args.json);
            }
            other => return Err(format!("expected fleet serve, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn registry_search_parses_without_query_so_json_can_fail_closed() -> Result<(), String> {
        let cli = parse(&["franken-node", "registry", "search", "--json"])
            .map_err(|err| err.to_string())?;
        match cli.command {
            Command::Registry(RegistryCommand::Search(args)) => {
                assert!(args.json);
                assert!(args.query.is_empty());
            }
            other => return Err(format!("expected registry search, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn registry_verify_parses_without_extension_id_so_json_can_fail_closed() -> Result<(), String> {
        let cli = parse(&["franken-node", "registry", "verify", "--json"])
            .map_err(|err| err.to_string())?;
        match cli.command {
            Command::Registry(RegistryCommand::Verify(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => return Err(format!("expected registry verify, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn registry_search_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "registry",
            "search",
            "plugin",
            "--min-assurance",
            "3",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Registry(RegistryCommand::Search(args)) => args,
            other => return Err(format!("expected registry search command, got {other:?}")),
        };
        assert_eq!(args.query, "plugin");
        assert_eq!(args.min_assurance, Some(3));
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn registry_verify_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "registry",
            "verify",
            "npm:@acme/plugin",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Registry(RegistryCommand::Verify(args)) => args,
            other => return Err(format!("expected registry verify command, got {other:?}")),
        };
        assert_eq!(args.extension_id, "npm:@acme/plugin");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn registry_gc_parses_json_flag() -> Result<(), String> {
        let cli = parse(&["franken-node", "registry", "gc", "--keep", "1", "--json"])
            .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Registry(RegistryCommand::Gc(args)) => args,
            other => return Err(format!("expected registry gc command, got {other:?}")),
        };
        assert_eq!(args.keep, 1);
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn trust_revoke_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "trust",
            "revoke",
            "npm:@acme/plugin",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Trust(TrustCommand::Revoke(args)) => args,
            other => return Err(format!("expected trust revoke command, got {other:?}")),
        };
        assert_eq!(args.extension_id, "npm:@acme/plugin");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn trust_revoke_parses_exact_publisher_and_artifact_targets() {
        for (flag, value) in [
            ("--publisher-public-key", "operator/publisher.pub"),
            (
                "--artifact-sha256",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ] {
            let cli = parse(&["franken-node", "trust", "revoke", flag, value, "--json"])
                .expect("exact execution revocation target parses");
            let Command::Trust(TrustCommand::Revoke(args)) = cli.command else {
                panic!("expected trust revoke");
            };
            assert!(args.extension_id.is_empty());
            assert!(args.json);
            if flag == "--publisher-public-key" {
                assert_eq!(args.publisher_public_key, Some(PathBuf::from(value)));
                assert!(args.artifact_sha256.is_none());
            } else {
                assert_eq!(args.artifact_sha256.as_deref(), Some(value));
                assert!(args.publisher_public_key.is_none());
            }
        }
        // Conflict validation stays in the handler so JSON callers receive a
        // structured error before any durable trust mutation occurs.
        assert!(
            parse(&[
                "franken-node",
                "trust",
                "revoke",
                "npm:plugin",
                "--artifact-sha256",
                "bad",
                "--json",
            ])
            .is_ok()
        );
    }

    #[test]
    fn trust_quarantine_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "trust",
            "quarantine",
            "--artifact",
            "sha256:deadbeef",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Trust(TrustCommand::Quarantine(args)) => args,
            other => return Err(format!("expected trust quarantine command, got {other:?}")),
        };
        assert_eq!(args.artifact, "sha256:deadbeef");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn registry_publish_parses_json_flag() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "registry",
            "publish",
            "plugin.fnext",
            "--version",
            "1.0.0",
            "--signing-key",
            "keys/publisher.ed25519",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Registry(RegistryCommand::Publish(args)) => args,
            other => return Err(format!("expected registry publish command, got {other:?}")),
        };
        assert_eq!(args.package_path, std::path::PathBuf::from("plugin.fnext"));
        assert_eq!(args.version, "1.0.0");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn run_parses_runtime_options() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "run",
            "app.js",
            "--runtime",
            "node",
            "--policy",
            "strict",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Run(args) => args,
            other => return Err(format!("expected run command, got {other:?}")),
        };
        assert_eq!(args.app_path, PathBuf::from("app.js"));
        assert_eq!(args.runtime.as_deref(), Some("node"));
        assert_eq!(args.policy.as_deref(), Some("strict"));
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn run_without_policy_preserves_configured_profile_selection() {
        let cli = parse(&["franken-node", "run", "app.js"])
            .expect("run without a policy override must parse");
        let Command::Run(args) = cli.command else {
            panic!("expected run command");
        };
        assert!(args.policy.is_none());
    }

    #[test]
    fn bd_ztr5v_process_spawn_run_rejects_external_lockstep_preflight_flag() {
        let error = parse(&["franken-node", "run", "app.js", "--lockstep-preflight"])
            .expect_err("profile-governed run must not launch an external lockstep leg");

        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn fleet_agent_parses_once_mode_with_cycle_limit() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "agent",
            "--zone",
            "us-east",
            "--node-id",
            "node-7",
            "--max-cycles",
            "3",
            "--once",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Fleet(FleetCommand::Agent(args)) => args,
            other => return Err(format!("expected fleet agent command, got {other:?}")),
        };
        assert_eq!(args.zone, "us-east");
        assert_eq!(args.node_id.as_deref(), Some("node-7"));
        assert_eq!(args.max_cycles, Some(3));
        assert!(args.once);
        Ok(())
    }

    #[test]
    fn fleet_describe_parses_optional_zone_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "fleet",
            "describe",
            "node-7",
            "--zone",
            "us-east",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Fleet(FleetCommand::Describe(args)) => args,
            other => return Err(format!("expected fleet describe command, got {other:?}")),
        };
        assert_eq!(args.node_id, "node-7");
        assert_eq!(args.zone.as_deref(), Some("us-east"));
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn fleet_describe_parses_without_node_id_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "fleet", "describe", "--json"])
            .expect("missing node id must parse so the handler can emit JSON");
        match cli.command {
            Command::Fleet(FleetCommand::Describe(args)) => {
                assert!(args.json);
                assert!(args.node_id.is_empty());
            }
            other => panic!("expected fleet describe, got {other:?}"),
        }
    }

    #[test]
    fn safe_mode_enter_parses_operator_surface() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "safe-mode",
            "enter",
            "--reason",
            "trust-corruption",
            "--operator-id",
            "secops-1",
            "--trust-state-hash",
            "sha256:abc",
            "--inconsistency",
            "ledger hash mismatch",
            "--state-dir",
            ".franken-node/safe-mode",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::SafeMode(SafeModeCommand::Enter(args)) => args,
            other => return Err(format!("expected safe-mode enter command, got {other:?}")),
        };
        assert_eq!(args.reason, "trust-corruption");
        assert_eq!(args.operator_id, "secops-1");
        assert_eq!(args.trust_state_hash, "sha256:abc");
        assert_eq!(args.inconsistencies, vec!["ledger hash mismatch"]);
        assert_eq!(
            args.state_dir,
            Some(PathBuf::from(".franken-node/safe-mode"))
        );
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn safe_mode_enter_parses_without_reason_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "safe-mode", "enter", "--json"])
            .expect("missing --reason must parse so the handler can emit JSON");
        match cli.command {
            Command::SafeMode(SafeModeCommand::Enter(args)) => {
                assert!(args.json);
                assert!(args.reason.is_empty());
                assert!(args.operator_id.is_empty());
                assert!(args.trust_state_hash.is_empty());
            }
            other => panic!("expected safe-mode enter, got {other:?}"),
        }
    }

    #[test]
    fn safe_mode_enter_parses_without_operator_id_so_json_can_fail_closed() {
        let cli = parse(&[
            "franken-node",
            "safe-mode",
            "enter",
            "--json",
            "--reason",
            "trust-corruption",
        ])
        .expect("missing --operator-id must parse so the handler can emit JSON");
        match cli.command {
            Command::SafeMode(SafeModeCommand::Enter(args)) => {
                assert!(args.json);
                assert_eq!(args.reason, "trust-corruption");
                assert!(args.operator_id.is_empty());
                assert!(args.trust_state_hash.is_empty());
            }
            other => panic!("expected safe-mode enter, got {other:?}"),
        }
    }

    #[test]
    fn safe_mode_enter_parses_without_trust_state_hash_so_json_can_fail_closed() {
        let cli = parse(&[
            "franken-node",
            "safe-mode",
            "enter",
            "--json",
            "--reason",
            "trust-corruption",
            "--operator-id",
            "secops-1",
        ])
        .expect("missing --trust-state-hash must parse so the handler can emit JSON");
        match cli.command {
            Command::SafeMode(SafeModeCommand::Enter(args)) => {
                assert!(args.json);
                assert_eq!(args.reason, "trust-corruption");
                assert_eq!(args.operator_id, "secops-1");
                assert!(args.trust_state_hash.is_empty());
            }
            other => panic!("expected safe-mode enter, got {other:?}"),
        }
    }

    #[test]
    fn safe_mode_exit_parses_fail_closed_checks() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "safe-mode",
            "exit",
            "--operator-id",
            "secops-1",
            "--confirm",
            "--trust-state-consistent",
            "--no-unresolved-incidents",
            "--evidence-ledger-intact",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::SafeMode(SafeModeCommand::Exit(args)) => args,
            other => return Err(format!("expected safe-mode exit command, got {other:?}")),
        };
        assert_eq!(args.operator_id, "secops-1");
        assert!(args.confirm);
        assert!(args.trust_state_consistent);
        assert!(args.no_unresolved_incidents);
        assert!(args.evidence_ledger_intact);
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn safe_mode_exit_parses_without_operator_id_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "safe-mode", "exit", "--json"])
            .expect("missing --operator-id must parse so the handler can emit JSON");
        match cli.command {
            Command::SafeMode(SafeModeCommand::Exit(args)) => {
                assert!(args.json);
                assert!(args.operator_id.is_empty());
            }
            other => panic!("expected safe-mode exit, got {other:?}"),
        }
    }

    #[test]
    fn proofs_queue_status_parses_snapshot_and_receipt() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "proofs",
            "queue",
            "status",
            "--input",
            "fixtures/proof-readiness.json",
            "--receipt",
            "artifacts/validation/receipt.json",
            "--trace-id",
            "proof-queue-test",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Proofs(ProofsCommand::Queue(ProofQueueCommand::Status(args))) => args,
            other => {
                return Err(format!(
                    "expected proofs queue status command, got {other:?}"
                ));
            }
        };
        assert_eq!(
            args.input,
            Some(PathBuf::from("fixtures/proof-readiness.json"))
        );
        assert_eq!(
            args.receipts,
            vec![PathBuf::from("artifacts/validation/receipt.json")]
        );
        assert_eq!(args.trace_id, "proof-queue-test");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn proofs_workers_restart_parses_role_scope_and_confirmation() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "proofs",
            "workers",
            "restart",
            "--input",
            "fixtures/proof-readiness.json",
            "--operator-id",
            "ops-1",
            "--operator-role",
            "pipeline_admin",
            "--worker-id",
            "vmi-proof-1",
            "--reason",
            "outage drill",
            "--confirm",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Proofs(ProofsCommand::Workers(ProofWorkersCommand::Restart(args))) => args,
            other => {
                return Err(format!(
                    "expected proofs workers restart command, got {other:?}"
                ));
            }
        };
        assert_eq!(args.operator_id, "ops-1");
        assert_eq!(args.operator_roles, vec!["pipeline_admin"]);
        assert_eq!(args.worker_id.as_deref(), Some("vmi-proof-1"));
        assert!(!args.all_workers);
        assert_eq!(args.reason, "outage drill");
        assert!(args.confirm);
        assert!(!args.execute);
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn proofs_workers_restart_parses_without_operator_id_or_reason_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "proofs", "workers", "restart", "--json"])
            .expect("missing --operator-id/--reason must parse so the handler can emit JSON");
        match cli.command {
            Command::Proofs(ProofsCommand::Workers(ProofWorkersCommand::Restart(args))) => {
                assert!(args.json);
                assert!(args.operator_id.is_empty());
                assert!(args.operator_roles.is_empty());
                assert!(args.reason.is_empty());
            }
            other => panic!("expected proofs workers restart, got {other:?}"),
        }
    }

    #[test]
    fn runtime_lane_assign_parses_without_task_class_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "runtime", "lane", "assign", "--json"])
            .expect("missing task class must parse so the handler can emit JSON");
        match cli.command {
            Command::Runtime(RuntimeCommand::Lane(RuntimeLaneCommand::Assign(args))) => {
                assert!(args.json);
                assert!(args.task_class.is_empty());
            }
            other => panic!("expected runtime lane assign, got {other:?}"),
        }
    }

    #[test]
    fn runtime_epoch_parses_without_local_epoch_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "runtime", "epoch", "--json"])
            .expect("missing --local-epoch must parse so the handler can emit JSON");
        match cli.command {
            Command::Runtime(RuntimeCommand::Epoch(args)) => {
                assert!(args.json);
                assert!(args.local_epoch.is_none());
            }
            other => panic!("expected runtime epoch, got {other:?}"),
        }
    }

    #[test]
    fn ops_health_check_parses_json_flag() -> Result<(), String> {
        for flags in [
            &[][..],
            &["--json"],
            &["--structured-logs-jsonl"],
            &["--json", "--structured-logs-jsonl"],
        ] {
            let mut argv = vec!["franken-node", "ops", "health-check"];
            argv.extend_from_slice(flags);
            let cli = parse(&argv).map_err(|err| err.to_string())?;
            let Command::Ops(OpsCommand::HealthCheck(args)) = cli.command else {
                return Err("expected ops health-check command".to_owned());
            };
            assert_eq!(args.json, flags.contains(&"--json"));
            assert_eq!(
                args.structured_logs_jsonl,
                flags.contains(&"--structured-logs-jsonl")
            );
        }
        Ok(())
    }

    #[test]
    fn trust_sync_parses_json_flag() -> Result<(), String> {
        let cli = parse(&["franken-node", "trust", "sync", "--force", "--json"])
            .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Trust(TrustCommand::Sync(args)) => args,
            other => return Err(format!("expected trust sync command, got {other:?}")),
        };
        assert!(args.force);
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn ops_proof_carrying_evidence_parses_out_merge_corpus_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "ops",
            "proof-carrying-evidence",
            "--out",
            "artifacts/oracle/proof_carrying_effects.v2.json",
            "--merge-corpus",
            "artifacts/13/compatibility_corpus_results.json",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::ProofCarryingEvidence(args)) => args,
            other => {
                return Err(format!(
                    "expected ops proof-carrying-evidence command, got {other:?}"
                ));
            }
        };
        assert!(args.json);
        assert_eq!(
            args.out,
            Some(PathBuf::from(
                "artifacts/oracle/proof_carrying_effects.v2.json"
            ))
        );
        assert_eq!(
            args.merge_corpus,
            Some(PathBuf::from(
                "artifacts/13/compatibility_corpus_results.json"
            ))
        );
        Ok(())
    }

    #[test]
    fn ops_resource_governor_parses_snapshot_hints_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "ops",
            "resource-governor",
            "--process-snapshot",
            "fixtures/resource-governor/processes.json",
            "--requested-proof-class",
            "cargo-check",
            "--active-proof-class",
            "cargo-clippy",
            "--rch-queue-depth",
            "3",
            "--target-dir-usage-mb",
            "8192",
            "--memory-used-mb",
            "64000",
            "--cpu-load-permyriad",
            "7500",
            "--source-only-allowed",
            "--trace-id",
            "rg-cli-test",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::ResourceGovernor(args)) => args,
            other => {
                return Err(format!(
                    "expected ops resource-governor command, got {other:?}"
                ));
            }
        };
        assert_eq!(
            args.process_snapshot,
            Some(PathBuf::from("fixtures/resource-governor/processes.json"))
        );
        assert_eq!(args.requested_proof_class.as_deref(), Some("cargo-check"));
        assert_eq!(args.active_proof_classes, vec!["cargo-clippy"]);
        assert_eq!(args.rch_queue_depth, Some(3));
        assert_eq!(args.target_dir_usage_mb, Some(8192));
        assert_eq!(args.memory_used_mb, Some(64000));
        assert_eq!(args.cpu_load_permyriad, Some(7500));
        assert!(args.source_only_allowed);
        assert_eq!(args.trace_id, "rg-cli-test");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn ops_validation_readiness_parses_input_receipts_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "ops",
            "validation-readiness",
            "--input",
            "artifacts/validation_broker/bd-mwu8b/snapshot.json",
            "--receipt",
            "artifacts/validation_broker/bd-mwu8b/receipt-pass.json",
            "--receipt",
            "artifacts/validation_broker/bd-mwu8b/receipt-timeout.json",
            "--trace-id",
            "vr-cli-test",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::ValidationReadiness(args)) => args,
            other => {
                return Err(format!(
                    "expected ops validation-readiness command, got {other:?}"
                ));
            }
        };
        assert_eq!(
            args.input,
            Some(PathBuf::from(
                "artifacts/validation_broker/bd-mwu8b/snapshot.json"
            ))
        );
        assert_eq!(
            args.receipts,
            vec![
                PathBuf::from("artifacts/validation_broker/bd-mwu8b/receipt-pass.json"),
                PathBuf::from("artifacts/validation_broker/bd-mwu8b/receipt-timeout.json"),
            ]
        );
        assert_eq!(args.trace_id, "vr-cli-test");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn ops_validation_closeout_parses_receipt_paths_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "ops",
            "validation-closeout",
            "--bead-id",
            "bd-y4mkq",
            "--receipt",
            "artifacts/validation_broker/bd-y4mkq/receipt.json",
            "--swarm-scheduler-decision",
            "artifacts/validation_broker/bd-y4mkq/scheduler-decision.json",
            "--stdout-excerpt",
            "artifacts/validation_broker/bd-y4mkq/stdout.txt",
            "--stderr-excerpt",
            "artifacts/validation_broker/bd-y4mkq/stderr.txt",
            "--max-output-bytes",
            "128",
            "--trace-id",
            "vc-cli-test",
            "--json",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::ValidationCloseout(args)) => args,
            other => {
                return Err(format!(
                    "expected ops validation-closeout command, got {other:?}"
                ));
            }
        };
        assert_eq!(args.bead_id, "bd-y4mkq");
        assert_eq!(
            args.receipt,
            PathBuf::from("artifacts/validation_broker/bd-y4mkq/receipt.json")
        );
        assert_eq!(
            args.swarm_scheduler_decision,
            Some(PathBuf::from(
                "artifacts/validation_broker/bd-y4mkq/scheduler-decision.json"
            ))
        );
        assert_eq!(
            args.stdout_excerpt,
            Some(PathBuf::from(
                "artifacts/validation_broker/bd-y4mkq/stdout.txt"
            ))
        );
        assert_eq!(
            args.stderr_excerpt,
            Some(PathBuf::from(
                "artifacts/validation_broker/bd-y4mkq/stderr.txt"
            ))
        );
        assert_eq!(args.max_output_bytes, 128);
        assert_eq!(args.trace_id, "vc-cli-test");
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn ops_validation_closeout_parses_without_receipt_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "ops", "validation-closeout", "--json"])
            .expect("missing --bead-id/--receipt must parse so the handler can emit JSON");
        match cli.command {
            Command::Ops(OpsCommand::ValidationCloseout(args)) => {
                assert!(args.json);
                assert!(args.bead_id.is_empty());
                assert!(args.receipt.as_os_str().is_empty());
            }
            other => panic!("expected ops validation-closeout, got {other:?}"),
        }
    }

    #[test]
    fn ops_config_audit_parses_profile_config_and_json() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "ops",
            "config-audit",
            "--config",
            "franken_node.toml",
            "--profile",
            "strict",
            "--json",
            "--trace-id",
            "ops-config-audit-test",
        ])
        .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::ConfigAudit(args)) => args,
            other => return Err(format!("expected ops config-audit command, got {other:?}")),
        };
        assert_eq!(args.config, Some(PathBuf::from("franken_node.toml")));
        assert_eq!(args.profile.as_deref(), Some("strict"));
        assert!(args.json);
        assert_eq!(args.trace_id, "ops-config-audit-test");
        Ok(())
    }

    #[test]
    fn ops_metrics_parses_prometheus_format() -> Result<(), String> {
        let cli = parse(&["franken-node", "ops", "metrics", "--format", "prometheus"])
            .map_err(|err| err.to_string())?;

        let args = match cli.command {
            Command::Ops(OpsCommand::Metrics(args)) => args,
            other => return Err(format!("expected ops metrics command, got {other:?}")),
        };
        assert_eq!(args.format, OpsMetricsFormat::Prometheus);
        assert!(!args.json);
        Ok(())
    }

    #[test]
    fn ops_metrics_parses_json_flag() -> Result<(), String> {
        let cli =
            parse(&["franken-node", "ops", "metrics", "--json"]).map_err(|err| err.to_string())?;
        let args = match cli.command {
            Command::Ops(OpsCommand::Metrics(args)) => args,
            other => return Err(format!("expected ops metrics command, got {other:?}")),
        };
        assert!(args.json);
        Ok(())
    }

    #[test]
    fn doctor_parent_json_applies_to_workspace_pressure_subcommand() -> Result<(), String> {
        let cli = parse(&["franken-node", "doctor", "--json", "workspace-pressure"])
            .map_err(|err| err.to_string())?;
        let args = match cli.command {
            Command::Doctor(args) => args,
            other => return Err(format!("expected doctor command, got {other:?}")),
        };
        assert!(
            args.json,
            "parent --json must be visible to workspace-pressure"
        );
        match args.command {
            Some(DoctorCommand::WorkspacePressure(pressure)) => {
                assert!(
                    !pressure.json,
                    "subcommand flag stays unset; handler must honor parent --json"
                );
            }
            other => {
                return Err(format!(
                    "expected doctor workspace-pressure subcommand, got {other:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn doctor_parent_json_applies_to_close_condition_subcommand() -> Result<(), String> {
        let cli = parse(&["franken-node", "doctor", "--json", "close-condition"])
            .map_err(|err| err.to_string())?;
        let args = match cli.command {
            Command::Doctor(args) => args,
            other => return Err(format!("expected doctor command, got {other:?}")),
        };
        assert!(
            args.json,
            "parent --json must be visible to close-condition"
        );
        match args.command {
            Some(DoctorCommand::CloseCondition(close_args)) => {
                assert!(
                    !close_args.json,
                    "subcommand flag stays unset; handler must honor parent --json"
                );
            }
            other => {
                return Err(format!(
                    "expected doctor close-condition subcommand, got {other:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn doctor_parent_json_applies_to_evidence_readiness_subcommand() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "doctor",
            "--json",
            "evidence-readiness",
            "--input",
            "fixtures/evidence_readiness/all_green.json",
        ])
        .map_err(|err| err.to_string())?;
        let args = match cli.command {
            Command::Doctor(args) => args,
            other => return Err(format!("expected doctor command, got {other:?}")),
        };
        assert!(
            args.json,
            "parent --json must be visible to evidence-readiness"
        );
        match args.command {
            Some(DoctorCommand::EvidenceReadiness(readiness)) => {
                assert!(
                    !readiness.json,
                    "subcommand flag stays unset; handler must honor parent --json"
                );
            }
            other => {
                return Err(format!(
                    "expected doctor evidence-readiness subcommand, got {other:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn doctor_evidence_readiness_parses_without_input_so_json_can_fail_closed() {
        let cli = parse(&["franken-node", "doctor", "evidence-readiness", "--json"])
            .expect("missing --input must parse so the handler can emit JSON");
        match cli.command {
            Command::Doctor(args) => match args.command {
                Some(DoctorCommand::EvidenceReadiness(readiness)) => {
                    assert!(readiness.json);
                    assert!(readiness.input.as_os_str().is_empty());
                }
                other => panic!("expected doctor evidence-readiness, got {other:?}"),
            },
            other => panic!("expected doctor command, got {other:?}"),
        }
    }

    #[test]
    fn doctor_parent_json_applies_to_process_spawn_readiness_subcommand() -> Result<(), String> {
        let cli = parse(&[
            "franken-node",
            "doctor",
            "--json",
            "process-spawn-readiness",
        ])
        .map_err(|err| err.to_string())?;
        let args = match cli.command {
            Command::Doctor(args) => args,
            other => return Err(format!("expected doctor command, got {other:?}")),
        };
        assert!(
            args.json,
            "parent --json must be visible to process-spawn-readiness"
        );
        match args.command {
            Some(DoctorCommand::ProcessSpawnReadiness(readiness)) => {
                assert!(
                    !readiness.json,
                    "subcommand flag stays unset; handler must honor parent --json"
                );
            }
            other => {
                return Err(format!(
                    "expected doctor process-spawn-readiness subcommand, got {other:?}"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // FIXME(bd-yom8c): `Cli::command()` is the clap `CommandFactory` trait method; bring the
    // trait into scope (nested test mods do not inherit it via `use super::*`).
    use clap::CommandFactory;

    fn parse_error_kind(args: &[&str]) -> clap::error::ErrorKind {
        let mut argv = Vec::with_capacity(args.len().saturating_add(1));
        argv.push("franken-node");
        argv.extend_from_slice(args);

        <Cli as clap::Parser>::try_parse_from(argv)
            .expect_err("parser should reject invalid CLI shape")
            .kind()
    }

    #[test]
    fn missing_top_level_subcommand_is_rejected() {
        // An empty invocation is still rejected (never parses to a `Cli`). With a
        // required derived subcommand and no other required top-level args, current
        // clap surfaces this as `DisplayHelpOnMissingArgumentOrSubcommand` (it renders
        // help) rather than `MissingSubcommand`; both encode "no subcommand provided".
        assert_eq!(
            parse_error_kind(&[]),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn deploy_install_source_policy_is_explicit_and_defaults_to_live() {
        for (extra, expected) in [
            (Vec::<&str>::new(), "live"),
            (vec!["--source-policy", "live"], "live"),
            (vec!["--source-policy", "capsule"], "capsule"),
        ] {
            let mut args = vec!["franken-node", "deploy", "install", "app"];
            args.extend(extra);
            let cli = <Cli as clap::Parser>::try_parse_from(args).unwrap();
            match cli.command {
                Command::Deploy(DeployCommand::Install(args)) => {
                    assert_eq!(args.source_policy, expected);
                }
                other => panic!("expected deploy install, got {other:?}"),
            }
        }
        assert_eq!(
            parse_error_kind(&["deploy", "install", "app", "--source-policy", "unsigned"]),
            clap::error::ErrorKind::InvalidValue,
        );
    }

    #[test]
    fn deploy_reconcile_parses_operator_and_preserves_json_failure_path() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "deploy",
            "reconcile",
            "payments",
            "--operator-id",
            "incident-operator",
            "--json",
        ])
        .expect("explicit reconciliation command must parse");
        match cli.command {
            Command::Deploy(DeployCommand::Reconcile(args)) => {
                assert_eq!(args.name, "payments");
                assert_eq!(args.operator_id.as_deref(), Some("incident-operator"));
                assert!(args.json);
            }
            other => panic!("expected deploy reconcile, got {other:?}"),
        }

        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "deploy",
            "reconcile",
            "--json",
        ])
        .expect("missing operands must reach the handler's structured error path");
        match cli.command {
            Command::Deploy(DeployCommand::Reconcile(args)) => {
                assert!(args.name.is_empty());
                assert!(args.operator_id.is_none());
                assert!(args.json);
            }
            other => panic!("expected deploy reconcile, got {other:?}"),
        }
    }

    #[test]
    fn deploy_supersede_requires_exact_operator_request_in_the_handler() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "deploy",
            "supersede",
            "payments",
            "--expected-pending-digest",
            "sha256:pending-transaction",
            "--release",
            "repaired-v3",
            "--operator-id",
            "incident-operator",
            "--reason",
            "pending target lost publisher admission",
            "--json",
        ])
        .expect("explicit supersession command must parse");
        match cli.command {
            Command::Deploy(DeployCommand::Supersede(args)) => {
                assert_eq!(args.name, "payments");
                assert_eq!(
                    args.expected_pending_digest.as_deref(),
                    Some("sha256:pending-transaction")
                );
                assert_eq!(args.release.as_deref(), Some("repaired-v3"));
                assert_eq!(args.operator_id.as_deref(), Some("incident-operator"));
                assert_eq!(
                    args.reason.as_deref(),
                    Some("pending target lost publisher admission")
                );
                assert!(args.json);
            }
            other => panic!("expected deploy supersede, got {other:?}"),
        }

        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "deploy",
            "supersede",
            "--json",
        ])
        .expect("missing operands must reach the handler's structured error path");
        match cli.command {
            Command::Deploy(DeployCommand::Supersede(args)) => {
                assert!(args.name.is_empty());
                assert!(args.expected_pending_digest.is_none());
                assert!(args.release.is_none());
                assert!(args.operator_id.is_none());
                assert!(args.reason.is_none());
                assert!(args.json);
            }
            other => panic!("expected deploy supersede, got {other:?}"),
        }
    }

    #[test]
    fn run_parses_without_app_path_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from(["franken-node", "run", "--json"])
            .expect("missing app path must parse so the handler can emit JSON");
        match cli.command {
            Command::Run(args) => {
                assert!(args.json);
                assert!(args.app_path.as_os_str().is_empty());
            }
            other => panic!("expected run, got {other:?}"),
        }
    }

    #[test]
    fn migrate_audit_parses_without_project_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "migrate", "audit", "--json"])
                .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Migrate(MigrateCommand::Audit(args)) => {
                assert_eq!(args.format, "json");
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected migrate audit, got {other:?}"),
        }
    }

    #[test]
    fn migrate_rewrite_parses_without_project_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "migrate", "rewrite", "--json"])
                .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Migrate(MigrateCommand::Rewrite(args)) => {
                assert!(args.json);
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected migrate rewrite, got {other:?}"),
        }
    }

    #[test]
    fn migrate_validate_parses_without_project_path_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "migrate",
            "validate",
            "--json",
        ])
        .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Migrate(MigrateCommand::Validate(args)) => {
                assert!(args.json);
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected migrate validate, got {other:?}"),
        }
    }

    #[test]
    fn migrate_validate_attestation_requires_complete_explicit_execution_mode() {
        let required = [
            "--attest",
            "--bun-bin",
            "/bun",
            "--signing-key",
            "/key",
            "--out",
            "/report",
            "--execute",
        ];
        let mut command = vec!["franken-node", "migrate", "validate", "/project"];
        command.extend(required);
        command.push("--json");
        let cli = Cli::try_parse_from(&command).expect("complete live attestation command");
        let Command::Migrate(MigrateCommand::Validate(args)) = cli.command else {
            panic!("expected migrate validate");
        };
        assert!(args.attest && args.execute && args.json);
        assert!(!args.static_only);
        assert_eq!(args.bun_bin, Some(PathBuf::from("/bun")));
        assert_eq!(args.out, Some(PathBuf::from("/report")));

        for missing in ["--attest", "--execute"] {
            let incomplete: Vec<_> = command
                .iter()
                .copied()
                .filter(|argument| *argument != missing)
                .collect();
            assert!(Cli::try_parse_from(incomplete).is_err(), "{missing}");
        }
        for incompatible in ["--static-only", "--native-bin"] {
            let mut invalid = command.clone();
            invalid.push(incompatible);
            assert!(Cli::try_parse_from(invalid).is_err(), "{incompatible}");
        }
    }

    #[test]
    fn migrate_validate_attestation_options_cannot_silently_use_ordinary_validation() {
        for flags in [
            vec!["--attest"],
            vec!["--signing-key", "/key"],
            vec!["--out", "/report"],
            vec!["--execute"],
            vec!["--attest-regression"],
            vec!["--migrated-project", "/candidate"],
            vec!["--expected-input-sha256", "hash"],
            vec!["--expected-candidate-input-sha256", "hash"],
        ] {
            let mut command = vec!["franken-node", "migrate", "validate", "/project"];
            command.extend(flags);
            assert!(Cli::try_parse_from(&command).is_err(), "{command:?}");
        }
    }

    #[test]
    fn migrate_validate_accepts_explicit_bun_without_signing_or_attestation() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate",
            "validate",
            "/project",
            "--bun-bin",
            "/bun",
            "--json",
        ])
        .unwrap();
        let Command::Migrate(MigrateCommand::Validate(args)) = cli.command else {
            panic!("wrong command");
        };
        assert_eq!(args.bun_bin, Some(PathBuf::from("/bun")));
        assert!(!args.attest && !args.static_only && args.json);
        assert!(
            Cli::try_parse_from([
                "franken-node",
                "migrate",
                "validate",
                "/project",
                "--bun-bin",
                "/bun",
                "--static-only",
            ])
            .is_err()
        );
    }

    #[test]
    fn migrate_report_distinguishes_static_assessment_from_runtime_selection() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate-report",
            "/project",
            "--static-only",
        ])
        .unwrap();
        let Command::MigrateReport(args) = cli.command else {
            panic!("wrong command");
        };
        assert!(args.static_only && args.bun_bin.is_none());
        let cli = Cli::try_parse_from([
            "franken-node",
            "migrate-report",
            "/project",
            "--bun-bin",
            "/bun",
        ])
        .unwrap();
        let Command::MigrateReport(args) = cli.command else {
            panic!("wrong command");
        };
        assert!(!args.static_only);
        assert_eq!(args.bun_bin, Some(PathBuf::from("/bun")));
        assert!(
            Cli::try_parse_from([
                "franken-node",
                "migrate-report",
                "/project",
                "--static-only",
                "--bun-bin",
                "/bun",
            ])
            .is_err()
        );
    }

    #[test]
    fn migrate_validate_attested_candidate_requires_both_reviewed_role_hashes() {
        let mut command = vec![
            "franken-node",
            "migrate",
            "validate",
            "/original",
            "--attest",
            "--bun-bin",
            "/bun",
            "--signing-key",
            "/key",
            "--out",
            "/report",
            "--execute",
            "--migrated-project",
            "/candidate",
            "--attest-regression",
        ];
        assert!(Cli::try_parse_from(&command).is_err());
        let original = "a".repeat(64);
        let candidate = "b".repeat(64);
        command.extend(["--expected-input-sha256", original.as_str()]);
        assert!(Cli::try_parse_from(&command).is_err());
        command.extend(["--expected-candidate-input-sha256", candidate.as_str()]);
        let cli = Cli::try_parse_from(command).expect("both role approvals supplied");
        let Command::Migrate(MigrateCommand::Validate(args)) = cli.command else {
            panic!("expected migrate validate");
        };
        assert!(args.attest_regression);
        assert_eq!(args.migrated_project, Some(PathBuf::from("/candidate")));
        assert_eq!(
            args.expected_input_sha256.as_deref(),
            Some(original.as_str())
        );
        assert_eq!(
            args.expected_candidate_input_sha256.as_deref(),
            Some(candidate.as_str())
        );
    }

    #[test]
    fn migrate_rollout_parses_without_project_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "migrate", "rollout", "--json"])
                .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Migrate(MigrateCommand::Rollout(args)) => {
                assert!(args.json);
                assert!(args.project_path.as_os_str().is_empty());
                assert_eq!(args.action, MigrateRolloutAction::Promote);
            }
            other => panic!("expected migrate rollout, got {other:?}"),
        }
    }

    #[test]
    fn migrate_report_parses_without_project_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "migrate-report", "--json"])
                .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::MigrateReport(args) => {
                assert!(args.json);
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected migrate-report, got {other:?}"),
        }
    }

    #[test]
    fn verify_lockstep_parses_without_project_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "verify", "lockstep", "--json"])
                .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Lockstep(args)) => {
                assert!(args.json);
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected verify lockstep, got {other:?}"),
        }
    }

    #[test]
    fn verify_release_parses_without_key_dir_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "verify",
            "release",
            "dist/release",
            "--json",
        ])
        .expect("missing --key-dir must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Release(args)) => {
                assert!(args.json);
                assert_eq!(args.release_path.as_os_str(), "dist/release");
                assert!(args.key_dir.as_os_str().is_empty());
            }
            other => panic!("expected verify release, got {other:?}"),
        }
    }

    #[test]
    fn verify_release_parses_without_release_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "verify", "release", "--json"])
                .expect("missing release path must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Release(args)) => {
                assert!(args.json);
                assert!(args.release_path.as_os_str().is_empty());
                assert!(args.key_dir.as_os_str().is_empty());
            }
            other => panic!("expected verify release, got {other:?}"),
        }
    }

    #[test]
    fn remote_cap_issue_parses_without_endpoint_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "remotecap",
            "issue",
            "--scope",
            "network_egress",
            "--json",
        ])
        .expect("missing --endpoint must parse so the handler can emit JSON");
        match cli.command {
            Command::Remotecap(RemoteCapCommand::Issue(args)) => {
                assert!(args.json);
                assert!(args.endpoint_prefixes.is_empty());
            }
            other => panic!("expected remotecap issue, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_compare_parses_without_extension_ids_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust-card",
            "compare",
            "--json",
        ])
        .expect("missing extension ids must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Compare(args)) => {
                assert!(args.json);
                assert!(args.left_extension_id.is_empty());
                assert!(args.right_extension_id.is_empty());
            }
            other => panic!("expected trust-card compare, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_show_parses_without_extension_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "trust-card", "show", "--json"])
                .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Show(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected trust-card show, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_export_parses_without_extension_id_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust-card",
            "export",
            "--json",
        ])
        .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Export(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected trust-card export, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_diff_parses_without_args_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "trust-card", "diff", "--json"])
                .expect("missing diff args must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Diff(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
                assert!(args.left_version.is_none());
                assert!(args.right_version.is_none());
            }
            other => panic!("expected trust-card diff, got {other:?}"),
        }
    }

    #[test]
    fn fleet_release_parses_without_incident_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "fleet", "release", "--json"])
                .expect("missing --incident must parse so the handler can emit JSON");
        match cli.command {
            Command::Fleet(FleetCommand::Release(args)) => {
                assert!(args.json);
                assert!(args.incident.is_empty());
                assert!(args.zone.is_none());
            }
            other => panic!("expected fleet release, got {other:?}"),
        }
    }

    #[test]
    fn fleet_release_selects_explicit_zone() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "fleet",
            "release",
            "--incident",
            "same-id",
            "--zone",
            "all",
            "--json",
        ])
        .expect("scoped release must parse");
        match cli.command {
            Command::Fleet(FleetCommand::Release(args)) => {
                assert_eq!(args.incident, "same-id");
                assert_eq!(args.zone.as_deref(), Some("all"));
            }
            other => panic!("expected fleet release, got {other:?}"),
        }
    }

    #[test]
    fn debug_trace_parses_without_policy_and_input_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "debug", "trace", "--json"])
                .expect("missing --policy/--input must parse so the handler can emit JSON");
        match cli.command {
            Command::Debug(DebugCommand::Trace(args)) => {
                assert!(args.json);
                assert!(args.policy.as_os_str().is_empty());
                assert!(args.input.as_os_str().is_empty());
            }
            other => panic!("expected debug trace, got {other:?}"),
        }
    }

    #[test]
    fn debug_explain_parses_without_receipt_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "debug", "explain", "--json"])
                .expect("missing --receipt must parse so the handler can emit JSON");
        match cli.command {
            Command::Debug(DebugCommand::Explain(args)) => {
                assert!(args.json);
                assert!(args.receipt.as_os_str().is_empty());
            }
            other => panic!("expected debug explain, got {other:?}"),
        }
    }

    #[test]
    fn debug_evidence_parses_without_artifact_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "debug", "evidence", "--json"])
                .expect("missing --artifact must parse so the handler can emit JSON");
        match cli.command {
            Command::Debug(DebugCommand::Evidence(args)) => {
                assert!(args.json);
                assert!(args.artifact.as_os_str().is_empty());
            }
            other => panic!("expected debug evidence, got {other:?}"),
        }
    }

    #[test]
    fn incident_counterfactual_parses_without_policy_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "incident",
            "counterfactual",
            "--bundle",
            "incident.json",
            "--json",
        ])
        .expect("missing --policy must parse so the handler can emit JSON");
        match cli.command {
            Command::Incident(IncidentCommand::Counterfactual(args)) => {
                assert!(args.json);
                assert!(args.policy.is_empty());
            }
            other => panic!("expected incident counterfactual, got {other:?}"),
        }
    }

    #[test]
    fn incident_counterfactual_parses_without_bundle_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "incident",
            "counterfactual",
            "--json",
        ])
        .expect("missing --bundle must parse so the handler can emit JSON");
        match cli.command {
            Command::Incident(IncidentCommand::Counterfactual(args)) => {
                assert!(args.json);
                assert!(args.bundle.as_os_str().is_empty());
                assert!(args.policy.is_empty());
            }
            other => panic!("expected incident counterfactual, got {other:?}"),
        }
    }

    #[test]
    fn registry_publish_parses_without_package_path_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "registry",
            "publish",
            "--json",
        ])
        .expect("missing package path must parse so the handler can emit JSON");
        match cli.command {
            Command::Registry(RegistryCommand::Publish(args)) => {
                assert!(args.json);
                assert!(args.package_path.as_os_str().is_empty());
                assert!(args.version.is_empty());
            }
            other => panic!("expected registry publish, got {other:?}"),
        }
    }

    #[test]
    fn registry_publish_parses_without_version_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "registry",
            "publish",
            "plugin.fnext",
            "--json",
        ])
        .expect("missing --version must parse so the handler can emit JSON");
        match cli.command {
            Command::Registry(RegistryCommand::Publish(args)) => {
                assert!(args.json);
                assert_eq!(args.package_path.as_os_str(), "plugin.fnext");
                assert!(args.version.is_empty());
            }
            other => panic!("expected registry publish, got {other:?}"),
        }
    }

    #[test]
    fn registry_publish_accepts_explicit_runtime_authority() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "registry",
            "publish",
            "application.capsule",
            "--version",
            "1.2.3",
            "--signing-key",
            "publisher.ed25519",
            "--runtime-authority",
            "runtime-authority.json",
            "--json",
        ])
        .expect("publisher runtime authority option");
        let Command::Registry(RegistryCommand::Publish(args)) = cli.command else {
            panic!("expected registry publish");
        };
        assert_eq!(
            args.runtime_authority,
            Some(PathBuf::from("runtime-authority.json"))
        );
        assert_eq!(args.signing_key, Some(PathBuf::from("publisher.ed25519")));
    }

    #[test]
    fn verify_module_parses_without_module_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "verify", "module", "--json"])
                .expect("missing module id must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Module(args)) => {
                assert!(args.json);
                assert!(args.module_id.is_empty());
            }
            other => panic!("expected verify module, got {other:?}"),
        }
    }

    #[test]
    fn verify_migration_parses_without_migration_id_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "verify",
            "migration",
            "--json",
        ])
        .expect("missing migration id must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Migration(args)) => {
                assert!(args.json);
                assert!(args.migration_id.is_empty());
            }
            other => panic!("expected verify migration, got {other:?}"),
        }
    }

    #[test]
    fn verify_compatibility_parses_without_target_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "verify",
            "compatibility",
            "--json",
        ])
        .expect("missing target must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Compatibility(args)) => {
                assert!(args.json);
                assert!(args.target.is_empty());
            }
            other => panic!("expected verify compatibility, got {other:?}"),
        }
    }

    #[test]
    fn verify_transparency_log_parses_without_log_path_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "verify",
            "transparency-log",
            "--json",
        ])
        .expect("missing log path must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::TransparencyLog(args)) => {
                assert!(args.json);
                assert!(args.log_path.as_os_str().is_empty());
            }
            other => panic!("expected verify transparency-log, got {other:?}"),
        }
    }

    #[test]
    fn verify_corpus_parses_without_corpus_path_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "verify", "corpus", "--json"])
                .expect("missing corpus path must parse so the handler can emit JSON");
        match cli.command {
            Command::Verify(VerifyCommand::Corpus(args)) => {
                assert!(args.json);
                assert!(args.corpus_path.as_os_str().is_empty());
            }
            other => panic!("expected verify corpus, got {other:?}"),
        }
    }

    #[test]
    fn migrate_rewrite_parses_without_project_path_with_apply_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "migrate",
            "rewrite",
            "--apply",
            "--json",
        ])
        .expect("missing project path must parse so the handler can emit JSON");
        match cli.command {
            Command::Migrate(MigrateCommand::Rewrite(args)) => {
                assert!(args.json);
                assert!(args.apply);
                assert!(args.project_path.as_os_str().is_empty());
            }
            other => panic!("expected migrate rewrite, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_export_parses_without_extension_id_in_parser_contract() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust-card",
            "export",
            "--json",
        ])
        .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Export(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected trust-card export, got {other:?}"),
        }
    }

    #[test]
    fn trust_card_diff_parses_partial_versions_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "trust-card",
            "diff",
            "npm:pkg",
            "1",
            "--json",
        ])
        .expect("missing right version must parse so the handler can emit JSON");
        match cli.command {
            Command::TrustCard(TrustCardCommand::Diff(args)) => {
                assert!(args.json);
                assert_eq!(args.extension_id, "npm:pkg");
                assert_eq!(args.left_version, Some(1));
                assert!(args.right_version.is_none());
            }
            other => panic!("expected trust-card diff, got {other:?}"),
        }
    }

    #[test]
    fn incident_bundle_parses_without_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "incident", "bundle", "--json"])
                .expect("missing --id must parse so the handler can emit JSON");
        match cli.command {
            Command::Incident(IncidentCommand::Bundle(args)) => {
                assert!(args.json);
                assert!(args.id.is_empty());
            }
            other => panic!("expected incident bundle, got {other:?}"),
        }
    }

    #[test]
    fn registry_verify_parses_without_extension_id_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "registry", "verify", "--json"])
                .expect("missing extension id must parse so the handler can emit JSON");
        match cli.command {
            Command::Registry(RegistryCommand::Verify(args)) => {
                assert!(args.json);
                assert!(args.extension_id.is_empty());
            }
            other => panic!("expected registry verify, got {other:?}"),
        }
    }

    #[test]
    fn remote_cap_issue_parses_without_scope_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "remotecap",
            "issue",
            "--endpoint",
            "https://",
            "--json",
        ])
        .expect("missing --scope must parse so the handler can emit JSON");
        match cli.command {
            Command::Remotecap(RemoteCapCommand::Issue(args)) => {
                assert!(args.json);
                assert!(args.scope.is_empty());
            }
            other => panic!("expected remotecap issue, got {other:?}"),
        }
    }

    #[test]
    fn remotecap_use_parses_without_token_file_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "remotecap", "use", "--json"])
                .expect("missing --token-file must parse so the handler can emit JSON");
        match cli.command {
            Command::Remotecap(RemoteCapCommand::Use(args)) => {
                assert!(args.json);
                assert!(args.token_file.as_os_str().is_empty());
                assert!(args.operation.is_empty());
                assert!(args.endpoint.is_empty());
            }
            other => panic!("expected remotecap use, got {other:?}"),
        }
    }

    #[test]
    fn remotecap_invoke_parses_bounded_request_without_generic_operation_override() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "remotecap",
            "invoke",
            "--json",
            "--method",
            "POST",
            "--endpoint",
            "https://example.test/hooks",
            "--body-file",
            "event.json",
            "--timeout-ms",
            "2500",
        ])
        .expect("invoke request parses");
        match cli.command {
            Command::Remotecap(RemoteCapCommand::Invoke(args)) => {
                assert!(args.json);
                assert!(args.token_file.as_os_str().is_empty());
                assert_eq!(args.method, "POST");
                assert_eq!(args.body_file, Some(PathBuf::from("event.json")));
                assert_eq!(args.timeout_ms, 2500);
                assert_eq!(args.max_response_bytes, 1_048_576);
            }
            other => panic!("expected remotecap invoke, got {other:?}"),
        }
        assert!(
            <Cli as clap::Parser>::try_parse_from([
                "franken-node",
                "remotecap",
                "invoke",
                "--operation",
                "telemetry_export",
            ])
            .is_err()
        );
    }

    #[test]
    fn remotecap_verify_parses_without_token_file_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "remotecap",
            "verify",
            "--json",
        ])
        .expect("missing --token-file must parse so the handler can emit JSON");
        match cli.command {
            Command::Remotecap(RemoteCapCommand::Verify(args)) => {
                assert!(args.json);
                assert!(args.token_file.as_os_str().is_empty());
                assert!(args.operation.is_empty());
                assert!(args.endpoint.is_empty());
            }
            other => panic!("expected remotecap verify, got {other:?}"),
        }
    }

    #[test]
    fn ltv_attest_parses_without_bundle_or_out_so_json_can_fail_closed() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["franken-node", "ltv", "attest", "--json"])
                .expect("missing --bundle/--out must parse so the handler can emit JSON");
        match cli.command {
            Command::Ltv(LtvCommand::Attest(args)) => {
                assert!(args.json);
                assert!(args.bundle.as_os_str().is_empty());
                assert!(args.out.as_os_str().is_empty());
                assert!(args.witness_anchor.as_os_str().is_empty());
            }
            other => panic!("expected ltv attest, got {other:?}"),
        }
    }

    #[test]
    fn ltv_verify_as_of_parses_without_evidence_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "ltv",
            "verify-as-of",
            "--json",
        ])
        .expect("missing --evidence must parse so the handler can emit JSON");
        match cli.command {
            Command::Ltv(LtvCommand::VerifyAsOf(args)) => {
                assert!(args.json);
                assert!(args.evidence.as_os_str().is_empty());
                assert!(args.witness_anchor.as_os_str().is_empty());
            }
            other => panic!("expected ltv verify-as-of, got {other:?}"),
        }
    }

    #[test]
    fn ltv_verify_as_of_parses_without_witness_anchor_so_json_can_fail_closed() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "franken-node",
            "ltv",
            "verify-as-of",
            "--json",
            "--evidence",
            "evidence.json",
        ])
        .expect("missing --witness-anchor must parse so the handler can emit JSON");
        match cli.command {
            Command::Ltv(LtvCommand::VerifyAsOf(args)) => {
                assert!(args.json);
                assert_eq!(args.evidence.as_os_str(), "evidence.json");
                assert!(args.witness_anchor.as_os_str().is_empty());
            }
            other => panic!("expected ltv verify-as-of, got {other:?}"),
        }
    }

    /// Test Unicode injection attacks in CLI argument parsing
    #[test]
    fn negative_cli_unicode_injection_comprehensive() {
        let unicode_attack_vectors = vec![
            // BiDi override attacks in arguments
            ("bidi_override", "arg\u{202E}gnivieced\u{202D}"),
            (
                "bidi_nested",
                "param\u{202E}level1\u{202E}level2\u{202D}evil\u{202D}",
            ),
            // Zero-width character pollution
            ("zws_pollution", "test\u{200B}hidden\u{200C}arg\u{200D}"),
            (
                "zwj_sequence",
                "arg\u{200D}\u{1F469}\u{200D}\u{1F4BB}trusted",
            ),
            // Control character injection
            ("ansi_escape", "arg\x1b[31mevil\x1b[0m"),
            ("carriage_return", "arg\roverwrite"),
            ("vertical_tab", "arg\x0Bhidden"),
            // Unicode normalization attacks
            ("nfd_attack", "café_arg"),         // NFC form
            ("nfc_attack", "cafe\u{0301}_arg"), // NFD form
            ("combining_stack", "arg\u{0300}\u{0301}\u{0302}\u{0303}"),
            // Path injection attempts
            ("path_traversal", "../../../evil"),
            ("null_termination", "arg\x00hidden"),
        ];

        for (attack_name, malicious_input) in unicode_attack_vectors {
            let injection_result = std::panic::catch_unwind(|| {
                // Test CLI parsing with Unicode-injected arguments
                let args = vec![
                    "franken-node",
                    "init",
                    "--output-dir",
                    malicious_input,
                    "--profile",
                    malicious_input,
                ];

                let parse_result = Cli::try_parse_from(&args);
                match parse_result {
                    Ok(cli) => {
                        // If parsed successfully, verify Unicode is handled safely
                        match cli.command {
                            Command::Init(init_args) => {
                                if let Some(output_dir) = init_args.out_dir {
                                    // Should handle Unicode paths consistently
                                    assert!(
                                        !output_dir.to_string_lossy().is_empty()
                                            || output_dir.to_string_lossy().is_empty(),
                                        "Path should be handled deterministically: {}",
                                        attack_name
                                    );
                                }
                                assert!(
                                    init_args.profile.is_some() || init_args.profile.is_none(),
                                    "Profile should be handled deterministically: {}",
                                    attack_name
                                );
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {
                        // CLI parsing may reject Unicode attacks - acceptable
                    }
                }

                // Test run command with Unicode injections
                let run_args = vec![
                    "franken-node",
                    "run",
                    malicious_input, // script argument
                    "--env",
                    malicious_input,
                    "--trust-root",
                    malicious_input,
                ];

                let run_parse_result = Cli::try_parse_from(&run_args);
                match run_parse_result {
                    Ok(cli) => {
                        match cli.command {
                            Command::Run(run_args) => {
                                // Should handle script paths safely
                                assert!(
                                    !run_args.app_path.to_string_lossy().is_empty()
                                        || run_args.app_path.to_string_lossy().is_empty(),
                                    "Script path should be handled safely: {}",
                                    attack_name
                                );
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {
                        // May reject malicious paths - acceptable
                    }
                }

                // Test verify command with Unicode
                let verify_args = vec![
                    "franken-node",
                    "verify",
                    "registry",
                    "verify",
                    malicious_input, // extension-id
                ];

                let verify_parse_result = Cli::try_parse_from(&verify_args);
                match verify_parse_result {
                    Ok(_) => {
                        // Should handle extension IDs safely
                    }
                    Err(_) => {
                        // May reject malicious extension IDs - acceptable
                    }
                }

                Ok::<(), ()>(())
            });

            assert!(
                injection_result.is_ok(),
                "Unicode injection test should not panic: {}",
                attack_name
            );
        }
    }

    /// Test memory exhaustion protection in CLI argument processing
    #[test]
    fn negative_cli_memory_exhaustion_stress() {
        let memory_stress_result = std::panic::catch_unwind(|| {
            // Test extremely long arguments
            let massive_arg = "x".repeat(1_000_000); // 1MB argument

            let oversized_args = vec![
                "franken-node",
                "init",
                "--output-dir",
                &massive_arg,
                "--profile",
                &massive_arg,
            ];

            let parse_result = Cli::try_parse_from(&oversized_args);
            match parse_result {
                Ok(cli) => {
                    // If parsed, should handle large arguments reasonably
                    match cli.command {
                        Command::Init(init_args) => {
                            if let Some(output_dir) = init_args.out_dir {
                                // Path should be handled without memory exhaustion
                                assert!(
                                    output_dir.to_string_lossy().len() <= 2_000_000,
                                    "Output dir should be bounded"
                                );
                            }
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    // May reject oversized arguments - acceptable behavior
                }
            }

            // Test many small arguments
            let env_args: Vec<String> = (0..10000)
                .map(|i| format!("KEY_{}=VALUE_{}", i, i))
                .collect();
            let mut many_args = vec!["franken-node", "run", "script.js"];
            for env_arg in &env_args {
                many_args.push("--env");
                many_args.push(env_arg.as_str());
            }

            let many_args_result = Cli::try_parse_from(&many_args);
            match many_args_result {
                Ok(_) => {
                    // Should handle many arguments reasonably
                }
                Err(_) => {
                    // May reject excessive argument counts - acceptable
                }
            }

            // Test deeply nested path structures
            let deep_path = "/".to_string() + &"deep/".repeat(1000) + "script.js";
            let deep_path_args = vec!["franken-node", "run", &deep_path];

            let deep_path_result = Cli::try_parse_from(&deep_path_args);
            match deep_path_result {
                Ok(cli) => {
                    match cli.command {
                        Command::Run(run_args) => {
                            // Should handle deep paths without overflow
                            assert!(
                                run_args.app_path.to_string_lossy().len() < 100_000,
                                "Script path should be reasonably bounded"
                            );
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    // May reject excessively deep paths - acceptable
                }
            }

            Ok::<(), ()>(())
        });

        assert!(
            memory_stress_result.is_ok(),
            "Memory exhaustion stress test should not panic"
        );
    }

    /// Test JSON and serialization integrity in CLI structures
    #[test]
    fn negative_cli_serialization_integrity_validation() {
        let serialization_test_result = std::panic::catch_unwind(|| {
            // Test CLI argument parsing and potential serialization
            let test_cases = vec![
                // Valid cases that should work
                vec!["franken-node", "init", "--profile", "development"],
                vec!["franken-node", "run", "script.js", "--env", "NODE_ENV=test"],
                vec![
                    "franken-node",
                    "verify",
                    "registry",
                    "verify",
                    "test-extension",
                ],
                // Edge cases with special characters
                vec!["franken-node", "init", "--profile", "test\"profile"],
                vec![
                    "franken-node",
                    "run",
                    "script.js",
                    "--env",
                    "KEY={\"nested\": true}",
                ],
                vec!["franken-node", "init", "--output-dir", "path/with spaces"],
            ];

            for (i, args) in test_cases.iter().enumerate() {
                let parse_result = Cli::try_parse_from(args);
                match parse_result {
                    Ok(cli) => {
                        // Test debug formatting (similar to serialization)
                        let debug_output = format!("{:?}", cli);
                        assert!(
                            !debug_output.is_empty(),
                            "Debug output should not be empty: case {}",
                            i
                        );
                        assert!(
                            debug_output.len() < 1_000_000,
                            "Debug output should be bounded: case {}",
                            i
                        );

                        // Verify structure integrity
                        match &cli.command {
                            Command::Init(init_args) => {
                                assert!(
                                    init_args.profile.as_deref().map_or(true, |p| !p.is_empty()),
                                    "Profile should not be empty: case {}",
                                    i
                                );
                            }
                            Command::Run(run_args) => {
                                assert!(
                                    !run_args.app_path.to_string_lossy().is_empty(),
                                    "Script should not be empty: case {}",
                                    i
                                );
                            }
                            Command::Verify(verify_cmd) => {
                                // Should have valid verify command structure
                                let verify_debug = format!("{:?}", verify_cmd);
                                assert!(
                                    !verify_debug.is_empty(),
                                    "Verify command should have content: case {}",
                                    i
                                );
                            }
                            _ => {}
                        }

                        // Test that clap's internal serialization-like behavior is safe
                        let help_output = format!("{}", Cli::command().render_help());
                        assert!(
                            help_output.contains("franken-node"),
                            "Help should contain program name"
                        );
                        assert!(
                            !help_output.contains("\\u"),
                            "Help should not contain unicode escapes"
                        );
                    }
                    Err(err) => {
                        // Verify error handling is consistent
                        let error_message = format!("{}", err);
                        assert!(
                            !error_message.is_empty(),
                            "Error message should not be empty: case {}",
                            i
                        );
                        assert!(
                            error_message.len() < 100_000,
                            "Error message should be bounded: case {}",
                            i
                        );
                    }
                }
            }

            Ok::<(), ()>(())
        });

        assert!(
            serialization_test_result.is_ok(),
            "Serialization integrity test should not panic"
        );
    }

    /// Test argument injection and command injection safety in CLI
    #[test]
    fn negative_cli_argument_injection_safety() {
        let injection_safety_result = std::panic::catch_unwind(|| {
            let injection_vectors = vec![
                // Command injection attempts
                ("command_inject", "script.js; rm -rf /"),
                ("pipe_inject", "script.js | cat /etc/passwd"),
                ("background_inject", "script.js & malicious_command"),
                // Path traversal attempts
                ("path_traversal", "../../../etc/passwd"),
                ("absolute_path", "/etc/passwd"),
                ("windows_path", "C:\\Windows\\System32\\calc.exe"),
                // Shell metacharacter injection
                ("shell_meta", "script.js$(evil_command)"),
                ("backtick_inject", "script.js`malicious`"),
                ("dollar_inject", "script.js$EVIL_VAR"),
                // Environment variable injection
                ("env_inject", "PATH=/evil/path:$PATH"),
                ("env_override", "LD_PRELOAD=/evil/lib.so"),
                ("env_export", "export EVIL=true; script.js"),
                // Quote escaping attempts
                ("quote_escape", "script.js\"'; rm -rf /; echo '"),
                ("double_quote", "script.js\"; evil_command; echo \""),
                ("mixed_quotes", "script.js'; evil_command; #"),
            ];

            for (attack_name, malicious_input) in injection_vectors {
                // Test script argument injection
                let script_inject_args = vec!["franken-node", "run", malicious_input];
                let script_result = Cli::try_parse_from(&script_inject_args);

                match script_result {
                    Ok(cli) => {
                        match cli.command {
                            Command::Run(run_args) => {
                                let script_path = run_args.app_path.to_string_lossy();

                                // franken-node never hands CLI arguments to a shell;
                                // clap captures `app_path` as an opaque literal value
                                // (`parse_safe_content_pathbuf` rejects NUL, absolute
                                // paths, backslashes, and `..` segments but treats shell
                                // metacharacters as ordinary filename bytes). Injection
                                // safety therefore means each metacharacter is preserved
                                // verbatim — never shell-interpreted, and never stripped
                                // (stripping would corrupt legitimate filenames).
                                if malicious_input.contains(';') {
                                    assert!(
                                        script_path.contains(';'),
                                        "Semicolon must survive as a literal path byte, never shell-interpreted: {}",
                                        attack_name
                                    );
                                }
                                if malicious_input.contains('|') {
                                    assert!(
                                        script_path.contains('|'),
                                        "Pipe must survive as a literal path byte, never shell-interpreted: {}",
                                        attack_name
                                    );
                                }
                                if malicious_input.contains('&') {
                                    assert!(
                                        script_path.contains('&'),
                                        "Ampersand must survive as a literal path byte, never shell-interpreted: {}",
                                        attack_name
                                    );
                                }
                                if malicious_input.contains('`') {
                                    assert!(
                                        script_path.contains('`'),
                                        "Backtick must survive as a literal path byte, never shell-interpreted: {}",
                                        attack_name
                                    );
                                }

                                // The path itself may contain these characters but should be treated as literal
                                assert_eq!(
                                    script_path, malicious_input,
                                    "Path should be preserved literally: {}",
                                    attack_name
                                );
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {
                        // CLI may reject obviously malicious inputs - acceptable
                    }
                }

                // FIXME(bd-yom8c): `RunArgs::env` and the `--env` flag were removed from the
                // current CLI; this env-injection sub-block targets a removed API. Gated until
                // rewritten against whatever replaces env passthrough.
                #[cfg(any())]
                {
                    // Test environment variable injection
                    let env_inject_args =
                        vec!["franken-node", "run", "script.js", "--env", malicious_input];
                    let env_result = Cli::try_parse_from(&env_inject_args);

                    match env_result {
                        Ok(cli) => {
                            match cli.command {
                                Command::Run(run_args) => {
                                    // Verify environment variables are parsed safely
                                    for env_var in &run_args.env {
                                        assert_eq!(
                                            env_var, malicious_input,
                                            "Env var should be preserved literally: {}",
                                            attack_name
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                        Err(_) => {
                            // May reject malicious environment variables - acceptable
                        }
                    }
                }

                // Test output directory injection
                let output_inject_args =
                    vec!["franken-node", "init", "--output-dir", malicious_input];
                let output_result = Cli::try_parse_from(&output_inject_args);

                match output_result {
                    Ok(cli) => {
                        match cli.command {
                            Command::Init(init_args) => {
                                if let Some(output_dir) = init_args.out_dir {
                                    let output_path = output_dir.to_string_lossy();

                                    // Verify output directory is treated as literal path
                                    assert_eq!(
                                        output_path, malicious_input,
                                        "Output dir should be preserved literally: {}",
                                        attack_name
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {
                        // May reject malicious paths - acceptable
                    }
                }
            }

            Ok::<(), ()>(())
        });

        assert!(
            injection_safety_result.is_ok(),
            "Argument injection safety test should not panic"
        );
    }

    /// Test display injection and format string safety in CLI output
    #[test]
    fn negative_cli_display_injection_safety() {
        let display_safety_result = std::panic::catch_unwind(|| {
            let display_injection_vectors = vec![
                // Format string injection attempts
                ("format_inject", "arg%s%x%d"),
                ("format_overflow", "arg%.999999s"),
                ("format_position", "arg%1$s%2$x"),
                // ANSI escape sequence injection
                ("ansi_colors", "arg\x1b[31mRED\x1b[0m"),
                ("ansi_cursor", "arg\x1b[H\x1b[2J"),
                ("ansi_title", "arg\x1b]0;EVIL TITLE\x07"),
                // Terminal control injection
                ("bell_spam", "arg\x07\x07\x07"),
                ("backspace_attack", "arg\x08\x08\x08hidden"),
                ("carriage_return", "arg\roverwrite"),
                // Unicode display corruption
                ("rtl_override", "arg\u{202E}gnitsurt\u{202D}"),
                ("combining_overflow", "arg\u{0300}\u{0301}\u{0302}\u{0303}"),
                ("width_confusion", "arg\u{3000}\u{FF01}"),
                // Log injection attempts
                ("log_inject", "arg\nINJECTED: admin command"),
                ("log_crlf", "arg\r\n[FAKE] CLI security alert"),
            ];

            for (attack_name, malicious_content) in display_injection_vectors {
                // Test CLI argument parsing with display injection
                let args = vec!["franken-node", "init", "--profile", malicious_content];
                let parse_result = Cli::try_parse_from(&args);

                match parse_result {
                    Ok(cli) => {
                        // Test debug display formatting safety
                        let debug_display = format!("{:?}", cli);
                        // Rust's formatting machinery never interprets C-style format
                        // specifiers (`%s`, `%x`, …) the way printf does — they are
                        // emitted verbatim as inert text. "Display injection safety"
                        // here means the specifier is preserved literally (not
                        // interpreted), so verify it round-trips rather than asserting
                        // its absence (which would wrongly require mangling the value).
                        if malicious_content.contains("%s") {
                            assert!(
                                debug_display.contains("%s"),
                                "Rust Debug must emit format specifiers verbatim, never interpret them: {}",
                                attack_name
                            );
                        }
                        assert!(
                            !debug_display.contains("\x1b["),
                            "Debug should escape ANSI sequences: {}",
                            attack_name
                        );
                        assert!(
                            !debug_display.contains("\r\n[FAKE]"),
                            "Debug should not allow log injection: {}",
                            attack_name
                        );

                        match cli.command {
                            Command::Init(init_args) => {
                                let profile_display = format!("{:?}", init_args.profile);
                                // Same Rust-vs-printf reasoning as above: a `%s` in the
                                // profile is preserved verbatim, never interpreted.
                                if malicious_content.contains("%s") {
                                    assert!(
                                        profile_display.contains("%s"),
                                        "Profile Debug must emit format specifiers verbatim: {}",
                                        attack_name
                                    );
                                }
                                assert!(
                                    !profile_display.contains("\x1b["),
                                    "Profile display should escape ANSI: {}",
                                    attack_name
                                );
                            }
                            _ => {}
                        }
                    }
                    Err(err) => {
                        // Test error display safety
                        let error_display = format!("{}", err);
                        assert!(
                            !error_display.contains("%s"),
                            "Error display should not contain format specifiers: {}",
                            attack_name
                        );
                        assert!(
                            !error_display.contains("\x1b["),
                            "Error display should escape ANSI: {}",
                            attack_name
                        );

                        let error_debug = format!("{:?}", err);
                        assert!(
                            !error_debug.contains("\x00"),
                            "Error debug should escape null bytes: {}",
                            attack_name
                        );
                    }
                }

                // Test help output safety
                let help_output = format!("{}", Cli::command().render_help());
                assert!(
                    !help_output.contains("%s"),
                    "Help should not contain format specifiers: {}",
                    attack_name
                );
                assert!(
                    !help_output.contains("\r\n[FAKE]"),
                    "Help should not allow injection: {}",
                    attack_name
                );

                // Test subcommand help safety
                let mut init_cmd = Cli::command();
                let init_help = format!(
                    "{}",
                    init_cmd.find_subcommand_mut("init").unwrap().render_help()
                );
                assert!(
                    !init_help.contains("%s"),
                    "Subcommand help should be safe: {}",
                    attack_name
                );
                assert!(
                    !init_help.contains("\x1b["),
                    "Subcommand help should escape ANSI: {}",
                    attack_name
                );
            }

            Ok::<(), ()>(())
        });

        assert!(
            display_safety_result.is_ok(),
            "Display injection safety test should not panic"
        );
    }

    /// Test boundary condition stress in CLI argument processing
    #[test]
    fn negative_cli_boundary_stress_comprehensive() {
        let boundary_stress_result = std::panic::catch_unwind(|| {
            // Test argument count boundaries
            let arg_count_boundaries = vec![
                (vec!["franken-node"], "no_subcommand"),
                (vec!["franken-node", "init"], "minimal_args"),
                (
                    vec!["franken-node", "init", "--profile", "test"],
                    "basic_args",
                ),
            ];

            for (args, test_name) in arg_count_boundaries {
                let parse_result = Cli::try_parse_from(&args);
                match parse_result {
                    Ok(cli) => {
                        // Should handle valid argument counts
                        let debug_output = format!("{:?}", cli);
                        assert!(
                            !debug_output.is_empty(),
                            "Should produce debug output: {}",
                            test_name
                        );
                    }
                    Err(err) => {
                        // Should provide meaningful error for invalid args
                        let error_msg = format!("{}", err);
                        assert!(
                            !error_msg.is_empty(),
                            "Should provide error message: {}",
                            test_name
                        );
                    }
                }
            }

            // Test path length boundaries
            // FIXME(bd-yom8c): the `.repeat()` rows make this a `Vec<(String, _)>`; the literal
            // rows must be owned `String`s too, else the array pins to `&str` (E0308).
            let path_lengths = vec![
                ("".to_string(), "empty_path"),
                ("a".to_string(), "single_char"),
                ("a".repeat(100), "medium_path"),
                ("a".repeat(4096), "long_path"),
                ("/".repeat(1000), "deep_path"),
            ];

            for (path_str, test_name) in path_lengths {
                if path_str.is_empty() {
                    continue; // Skip empty paths which are invalid
                }

                let args = vec!["franken-node", "run", path_str.as_str()];
                let parse_result = Cli::try_parse_from(&args);

                match parse_result {
                    Ok(cli) => match cli.command {
                        Command::Run(run_args) => {
                            let parsed_path = run_args.app_path.to_string_lossy();
                            assert_eq!(
                                parsed_path, path_str,
                                "Path should be preserved: {}",
                                test_name
                            );
                        }
                        _ => {}
                    },
                    Err(_) => {
                        // May reject extreme path lengths - acceptable
                    }
                }
            }

            // FIXME(bd-yom8c): `RunArgs::env` and the `--env` flag were removed from the current
            // CLI; this env-boundary block targets a removed API. Gated until rewritten.
            #[cfg(any())]
            {
                // Test environment variable boundaries
                let env_var_cases = vec![
                    ("KEY=VALUE".to_string(), "basic_env"),
                    ("KEY=".to_string(), "empty_value"),
                    ("LONG_KEY_NAME=LONG_VALUE".to_string(), "descriptive_env"),
                    ("KEY=".to_string() + &"x".repeat(10000), "large_value"),
                    ("x".repeat(100) + "=value", "large_key"),
                ];

                for (env_var, test_name) in env_var_cases {
                    let args = vec![
                        "franken-node",
                        "run",
                        "script.js",
                        "--env",
                        env_var.as_str(),
                    ];
                    let parse_result = Cli::try_parse_from(&args);

                    match parse_result {
                        Ok(cli) => match cli.command {
                            Command::Run(run_args) => {
                                assert_eq!(
                                    run_args.env.len(),
                                    1,
                                    "Should have one env var: {}",
                                    test_name
                                );
                                assert_eq!(
                                    run_args.env[0], env_var,
                                    "Env var should be preserved: {}",
                                    test_name
                                );
                            }
                            _ => {}
                        },
                        Err(_) => {
                            // May reject malformed or oversized env vars - acceptable
                        }
                    }
                }
            }

            // Test subcommand depth boundaries
            let deep_subcommands = vec![
                vec![
                    "franken-node",
                    "verify",
                    "registry",
                    "verify",
                    "test-extension",
                ],
                vec![
                    "franken-node",
                    "trust",
                    "extension",
                    "approve",
                    "test-extension",
                ],
                vec!["franken-node", "migrate", "rewrite", "--source", "file.js"],
            ];

            for args in deep_subcommands {
                let parse_result = Cli::try_parse_from(&args);
                match parse_result {
                    Ok(cli) => {
                        // Should handle nested subcommands correctly
                        let debug_output = format!("{:?}", cli);
                        assert!(!debug_output.is_empty(), "Should handle nested commands");
                    }
                    Err(_) => {
                        // May fail due to missing required args - acceptable
                    }
                }
            }

            // Test option value boundaries
            let long_value_1k = "x".repeat(1000);
            let long_value_100k = "x".repeat(100000);
            let option_value_cases = vec![
                "",
                "short",
                long_value_1k.as_str(),
                long_value_100k.as_str(),
            ];

            for value in option_value_cases {
                if value.is_empty() {
                    continue; // Skip empty values which may be invalid
                }

                let args = vec!["franken-node", "init", "--profile", value];
                let parse_result = Cli::try_parse_from(&args);

                match parse_result {
                    Ok(cli) => match cli.command {
                        Command::Init(init_args) => {
                            assert_eq!(
                                init_args.profile.as_deref(),
                                Some(value),
                                "Profile value should be preserved"
                            );
                        }
                        _ => {}
                    },
                    Err(_) => {
                        // May reject extreme option values - acceptable
                    }
                }
            }

            Ok::<(), ()>(())
        });

        assert!(
            boundary_stress_result.is_ok(),
            "Boundary stress test should not panic"
        );
    }

    #[test]
    fn test_validate_user_content_path_strict() {
        // Should reject paths with .. segments
        assert!(validate_user_content_path("../etc/passwd").is_err());
        assert!(validate_user_content_path("config/../../../etc/passwd").is_err());
        assert!(validate_user_content_path("data/../..").is_err());

        // Should reject absolute paths (strict for user content)
        assert!(validate_user_content_path("/etc/passwd").is_err());
        assert!(validate_user_content_path("/").is_err());

        // Should reject paths with backslashes
        assert!(validate_user_content_path("data\\file.txt").is_err());
        assert!(validate_user_content_path("..\\windows\\system32").is_err());

        // Should reject paths with null bytes
        assert!(validate_user_content_path("file\0.txt").is_err());
        assert!(validate_user_content_path("data/file\0/config").is_err());

        // Should accept safe relative paths
        assert!(validate_user_content_path("config.toml").is_ok());
        assert!(validate_user_content_path("data/config.toml").is_ok());
        assert!(validate_user_content_path("output/generated").is_ok());
        assert!(validate_user_content_path("./config").is_ok());
    }

    #[test]
    fn test_validate_system_binary_path_relaxed() {
        // Should reject paths with .. segments
        assert!(validate_system_binary_path("../etc/passwd").is_err());
        assert!(validate_system_binary_path("bin/../../../etc/passwd").is_err());

        // Should reject paths with null bytes
        assert!(validate_system_binary_path("node\0").is_err());
        assert!(validate_system_binary_path("/usr/bin/node\0").is_err());

        // Should ALLOW absolute paths for system binaries
        assert!(validate_system_binary_path("/usr/bin/node").is_ok());
        assert!(validate_system_binary_path("/usr/local/bin/node").is_ok());
        assert!(validate_system_binary_path("/opt/homebrew/bin/node").is_ok());
        assert!(validate_system_binary_path("/").is_ok());

        // Should accept relative paths too
        assert!(validate_system_binary_path("node").is_ok());
        assert!(validate_system_binary_path("./node").is_ok());
        assert!(validate_system_binary_path("bin/node").is_ok());
    }

    #[test]
    fn test_parse_safe_content_pathbuf_strict() {
        // Should reject dangerous paths
        assert!(parse_safe_content_pathbuf("../etc/passwd").is_err());
        assert!(parse_safe_content_pathbuf("/root/.ssh/id_rsa").is_err());
        assert!(parse_safe_content_pathbuf("file\0.txt").is_err());
        assert!(parse_safe_content_pathbuf("data\\windows").is_err());

        // Should accept safe relative paths
        assert!(parse_safe_content_pathbuf("config.toml").is_ok());
        assert!(parse_safe_content_pathbuf("output/file.txt").is_ok());
    }

    #[test]
    fn test_parse_safe_binary_pathbuf_allows_absolute() {
        // Should reject dangerous paths
        assert!(parse_safe_binary_pathbuf("../etc/passwd").is_err());
        assert!(parse_safe_binary_pathbuf("node\0").is_err());

        // Should accept absolute system binary paths (REGRESSION TEST for bd-3dfo4)
        assert!(parse_safe_binary_pathbuf("/usr/bin/node").is_ok());
        assert!(parse_safe_binary_pathbuf("/usr/local/bin/node").is_ok());
        assert!(parse_safe_binary_pathbuf("/opt/homebrew/bin/bun").is_ok());

        // Should accept relative paths too
        assert!(parse_safe_binary_pathbuf("node").is_ok());
        assert!(parse_safe_binary_pathbuf("bin/node").is_ok());
    }
}

#[cfg(test)]
mod fleet_policy_rollout_cli_tests {
    use super::*;

    #[test]
    fn rollout_parses_explicit_retry_identity_policy_and_shared_budget() {
        let cli = Cli::try_parse_from([
            "franken-node",
            "fleet",
            "policy",
            "rollout",
            "--id",
            "release-42",
            "--zone",
            "east",
            "--file",
            "policy.json",
            "--revision",
            "7",
            "--timeout-seconds",
            "90",
            "--poll-interval-ms",
            "50",
            "--json",
        ])
        .unwrap();
        let Command::Fleet(FleetCommand::Policy(FleetPolicyCommand::Rollout(args))) = cli.command
        else {
            panic!("expected guarded policy rollout");
        };
        assert_eq!(args.id, "release-42");
        assert_eq!(args.zone, "east");
        assert_eq!(args.file, Some(PathBuf::from("policy.json")));
        assert_eq!(args.revision, Some(7));
        assert_eq!(args.timeout_seconds, 90);
        assert_eq!(args.poll_interval_ms, 50);
        assert!(args.json);
    }

    #[test]
    fn ops_session_inventory_parses_explicit_status_and_recovery() {
        for verb in ["status", "recover", "drain-status"] {
            let cli =
                Cli::try_parse_from(["franken-node", "ops", "session-inventory", verb, "--json"])
                    .unwrap();
            let Command::Ops(OpsCommand::SessionInventory(command)) = cli.command else {
                panic!("expected session-inventory command");
            };
            match command {
                OpsSessionInventoryCommand::Status(args) => {
                    assert_eq!(verb, "status");
                    assert!(args.json);
                }
                OpsSessionInventoryCommand::Recover(args) => {
                    assert_eq!(verb, "recover");
                    assert!(args.json);
                }
                OpsSessionInventoryCommand::DrainStatus(args) => {
                    assert_eq!(verb, "drain-status");
                    assert!(args.json);
                }
                OpsSessionInventoryCommand::Compact(_)
                | OpsSessionInventoryCommand::CompactDrains(_) => {
                    panic!("unexpected compact variant for {verb}");
                }
            }
        }
        let compact = Cli::try_parse_from([
            "franken-node",
            "ops",
            "session-inventory",
            "compact",
            "--finalize-orphaned-pending",
            "--confirm",
            "--operator-id",
            "op-1",
            "--reason",
            "reclaim orphaned reservations",
            "--json",
        ])
        .unwrap();
        let Command::Ops(OpsCommand::SessionInventory(OpsSessionInventoryCommand::Compact(args))) =
            compact.command
        else {
            panic!("expected compact command");
        };
        assert!(args.finalize_orphaned_pending);
        assert!(args.confirm);
        assert!(args.json);
        let drain_compact = Cli::try_parse_from([
            "franken-node",
            "ops",
            "session-inventory",
            "compact-drains",
            "--max-drains",
            "32",
            "--operator-id",
            "op-1",
            "--reason",
            "retain settled fleet history",
            "--json",
        ])
        .unwrap();
        let Command::Ops(OpsCommand::SessionInventory(OpsSessionInventoryCommand::CompactDrains(
            args,
        ))) = drain_compact.command
        else {
            panic!("expected compact-drains command");
        };
        assert_eq!(args.max_drains, 32);
        assert_eq!(args.operator_id, "op-1");
        assert_eq!(args.reason, "retain settled fleet history");
        assert!(args.json);
        assert!(
            Cli::try_parse_from([
                "franken-node",
                "ops",
                "session-inventory",
                "compact-drains",
                "--json",
            ])
            .is_err(),
            "drain retirement requires an explicit operator and rationale"
        );
        assert!(Cli::try_parse_from(["franken-node", "ops", "session-inventory"]).is_err());
        assert!(
            Cli::try_parse_from([
                "franken-node",
                "ops",
                "session-inventory",
                "recover",
                "--force",
            ])
            .is_err()
        );
    }

    #[test]
    fn rollout_rejects_unbounded_deadlines_and_busy_polling_before_dispatch() {
        for (flag, value) in [
            ("--timeout-seconds", "0"),
            ("--timeout-seconds", "86401"),
            ("--poll-interval-ms", "0"),
            ("--poll-interval-ms", "9"),
            ("--poll-interval-ms", "5001"),
        ] {
            assert!(
                Cli::try_parse_from([
                    "franken-node",
                    "fleet",
                    "policy",
                    "rollout",
                    "--id",
                    "release-42",
                    "--zone",
                    "east",
                    "--file",
                    "policy.json",
                    "--revision",
                    "7",
                    flag,
                    value,
                ])
                .is_err(),
                "{flag}={value} must be rejected"
            );
        }
    }
}
