//! CLI handlers for `franken-node fleet` (`status`, `sessions`, `hold`, `certify-quiescence`,
//! `export-epoch`, `resume`, `describe`, `release`, `reconcile`).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
#[cfg(all(test, feature = "control-plane"))]
use frankenengine_node::api::fleet_quarantine::{
    RevocationScope as PersistedRevocationScope, RevocationSeverity as PersistedRevocationSeverity,
};
#[cfg(feature = "http-client")]
use frankenengine_node::bounded_read_to_string;
use frankenengine_node::control_plane::fleet_transport::{
    FleetAction as PersistedFleetAction, FleetActionRecord as PersistedFleetActionRecord,
    FleetConvergenceReceiptSignature, FleetNativeDrainEvidence, FleetNativeSessionHoldEvidence,
    FleetNativeSessionHoldTarget, FleetSharedState, FleetTargetKind as PersistedFleetTargetKind,
    FleetTransport as PersistedFleetTransport, FleetTransportError,
    NodeHealth as PersistedNodeHealth, NodeStatus as PersistedNodeStatus,
    fleet_convergence_receipt_verdict, fleet_native_drain_evidence,
    fleet_native_session_hold_evidence, fleet_native_session_holds,
    sign_fleet_convergence_receipt_payload, wait_until_fleet_converged_or_timeout,
};
use frankenengine_node::control_plane::fleet_transport_durable;
#[cfg(feature = "engine")]
use frankenengine_node::ops;
use frankenengine_node::ops::engine_dispatcher::EngineDispatcher;
use frankenengine_node::{config, control_plane, observability, tools};
use serde::Serialize;
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

use crate::api::{
    fleet_quarantine::{
        ConvergencePhase, ConvergenceState, DecisionReceipt, DecisionReceiptPayload,
        FLEET_RECONCILE_COMPLETED, FLEET_RELEASED, FleetActionResult, FleetStatus,
        canonical_decision_receipt_payload_hash, sign_decision_receipt,
    },
    middleware::{AuthIdentity, AuthMethod, TraceContext},
};
use crate::cli::{self, FleetCommand};
use crate::{
    DoctorReport, Ed25519SigningMaterial, active_fleet_quarantines, ensure_state_dir,
    fail_closed_after_json, load_fleet_signing_material, record_trust_decision_evidence,
    render_operator_surface_with_frankentui, run_fleet_agent, run_fleet_policy_publish,
    run_fleet_policy_rollout, run_fleet_policy_status, run_fleet_serve,
};

pub(crate) fn fleet_cli_identity() -> AuthIdentity {
    AuthIdentity {
        principal: "cli-fleet-operator".to_string(),
        method: AuthMethod::MtlsClientCert,
        roles: vec!["fleet-admin".to_string(), "operator".to_string()],
    }
}

pub(crate) fn fleet_cli_trace(trace_id: &str) -> TraceContext {
    TraceContext {
        trace_id: trace_id.to_string(),
        span_id: "0000000000000001".to_string(),
        trace_flags: 1,
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliPendingIncident {
    pub(crate) incident_id: String,
    pub(crate) zone_id: String,
    pub(crate) target_id: String,
    pub(crate) target_kind: PersistedFleetTargetKind,
    pub(crate) reason: String,
    pub(crate) quarantine_version: u64,
    pub(crate) emitted_at: DateTime<Utc>,
    pub(crate) convergence: ConvergenceState,
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedFleetState {
    pub(crate) state_dir: PathBuf,
    pub(crate) convergence_timeout_seconds: u64,
    pub(crate) state: FleetSharedState,
    pub(crate) stale_nodes: Vec<PersistedNodeStatus>,
    pub(crate) active_incidents: Vec<FleetCliPendingIncident>,
    pub(crate) transport_kind: FleetTransportKind,
    pub(crate) control_plane_url: Option<String>,
}

impl LoadedFleetState {
    fn same_scope(&self, other: &Self) -> bool {
        self.transport_kind == other.transport_kind
            && self.control_plane_url == other.control_plane_url
            && self.state_dir == other.state_dir
            && self.convergence_timeout_seconds == other.convergence_timeout_seconds
    }
}

pub(crate) const FLEET_CLI_STATUS_SCHEMA_VERSION: &str = "franken-node/fleet-status-cli/v1";
pub(crate) const FLEET_CLI_DESCRIBE_SCHEMA_VERSION: &str = "franken-node/fleet-describe-cli/v1";
pub(crate) const FLEET_CLI_ACTION_SCHEMA_VERSION: &str = "franken-node/fleet-action-cli/v1";
pub(crate) const FLEET_CLI_AGENT_SCHEMA_VERSION: &str = "franken-node/fleet-agent-cli/v1";
pub(crate) const FLEET_CLI_ERROR_SCHEMA_VERSION: &str = "franken-node/fleet-error-cli/v1";
pub(crate) const FLEET_CLI_TRANSPORT: &str = "file";
pub(crate) const FLEET_CLI_ACTIVATED_SOURCE: &str = "file_transport_not_live";
pub(crate) const FLEET_CLI_HTTP_TRANSPORT: &str = "http";
pub(crate) const FLEET_CLI_HTTP_ACTIVATED_SOURCE: &str = "http_control_plane_live";

pub(crate) fn emit_fleet_error_json(command: &str, message: &str) -> Result<()> {
    // A failure never proves liveness, so `live_control_plane` stays false
    // even when the configured transport is the HTTP coordinator.
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": FLEET_CLI_ERROR_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
            "transport": configured_fleet_transport_kind().label(),
            "live_control_plane": false,
        }))?
    );
    Ok(())
}

pub(crate) fn fleet_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_fleet_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliStatusReport {
    pub(crate) schema_version: &'static str,
    /// `file` (local durable store) or `http` (live coordinator).
    pub(crate) transport: &'static str,
    /// True only when the state was read from a coordinator that answered.
    pub(crate) live_control_plane: bool,
    /// Why `status.activated` has its value (`file_transport_not_live` or
    /// `http_control_plane_live`).
    pub(crate) activated_source: &'static str,
    /// Coordinator origin when `transport=http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<String>,
    pub(crate) status: FleetStatus,
    pub(crate) state_dir: PathBuf,
    pub(crate) convergence_timeout_seconds: u64,
    pub(crate) stale_nodes: Vec<PersistedNodeStatus>,
    pub(crate) active_incidents: Vec<FleetCliPendingIncident>,
    pub(crate) state: FleetSharedState,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliNodeReport {
    pub(crate) schema_version: &'static str,
    pub(crate) transport: &'static str,
    pub(crate) live_control_plane: bool,
    /// Why `zone_status.activated` has its value.
    pub(crate) activated_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<String>,
    pub(crate) node: PersistedNodeStatus,
    pub(crate) stale: bool,
    pub(crate) zone_status: FleetStatus,
    pub(crate) zone_active_incidents: Vec<FleetCliPendingIncident>,
    pub(crate) state_dir: PathBuf,
    pub(crate) convergence_timeout_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliActionReport {
    pub(crate) schema_version: &'static str,
    pub(crate) transport: &'static str,
    pub(crate) live_control_plane: bool,
    /// Why `status.activated` has its value.
    pub(crate) activated_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<String>,
    pub(crate) action: FleetActionResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) convergence_receipt: Option<FleetCliConvergenceReceipt>,
    pub(crate) status: FleetStatus,
    pub(crate) state_dir: PathBuf,
    pub(crate) convergence_timeout_seconds: u64,
    pub(crate) stale_nodes: Vec<PersistedNodeStatus>,
    pub(crate) active_incidents: Vec<FleetCliPendingIncident>,
    pub(crate) state: FleetSharedState,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliConvergenceReceipt {
    #[serde(flatten)]
    pub(crate) payload: FleetCliConvergenceReceiptPayload,
    pub(crate) signature: FleetConvergenceReceiptSignature,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliConvergenceReceiptPayload {
    pub(crate) schema_version: String,
    pub(crate) operation_id: String,
    pub(crate) event_code: String,
    pub(crate) completed_at: String,
    pub(crate) verdict: String,
    pub(crate) elapsed_ms: u64,
    pub(crate) poll_interval_ms: u64,
    pub(crate) timeout_ms: u64,
    pub(crate) timed_out: bool,
    pub(crate) convergence: Option<ConvergenceState>,
    /// Present only in v2 receipts requested with --require-native-drain.
    /// These are the observed local drain populations, not an epoch certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_session_drain: Option<FleetCliNativeDrainObservation>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FleetCliNativeDrainObservation {
    pub(crate) transport: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) state_dir: Option<PathBuf>,
    #[serde(flatten)]
    pub(crate) evidence: FleetNativeDrainEvidence,
}

pub(crate) struct FleetCliConvergenceObservation {
    pub(crate) convergence: Option<ConvergenceState>,
    pub(crate) native_session_drain: Option<FleetCliNativeDrainObservation>,
}

#[derive(Serialize)]
pub(crate) struct FleetCliMaintenanceReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) ok: bool,
    pub(crate) receipt: FleetCliMaintenanceReceipt,
}

#[derive(Serialize)]
pub(crate) struct FleetCliMaintenanceReceipt {
    #[serde(flatten)]
    pub(crate) payload: FleetCliMaintenanceReceiptPayload,
    pub(crate) signature: FleetConvergenceReceiptSignature,
}

#[derive(Serialize)]
pub(crate) struct FleetCliMaintenanceReceiptPayload {
    pub(crate) schema_version: &'static str,
    pub(crate) operation: &'static str,
    pub(crate) hold_action_id: String,
    pub(crate) zone_id: String,
    pub(crate) published_action: PersistedFleetActionRecord,
    pub(crate) publication_created: bool,
    pub(crate) wait_requested: bool,
    pub(crate) outcome: &'static str,
    pub(crate) completed_at: DateTime<Utc>,
    pub(crate) elapsed_ms: u64,
    pub(crate) timeout_ms: u64,
    pub(crate) timed_out: bool,
    pub(crate) transport: &'static str,
    pub(crate) live_control_plane: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_plane_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) evidence: Option<FleetNativeSessionHoldEvidence>,
    pub(crate) observation_error: Option<String>,
    pub(crate) fleet_quiescence_certified: bool,
}

pub(crate) enum FleetMaintenanceRequest<'a> {
    Hold {
        zone: &'a str,
        reason: &'a str,
        id: Option<&'a str>,
    },
    Resume {
        hold: &'a str,
        reason: Option<&'a str>,
    },
}

/// A permissive telemetry count must never certify a missing, legacy, redirected
/// or unavailable configured store. Standalone workspaces need no enrollment.
pub(crate) fn recovery_fleet_clear(root: &Path) -> Option<bool> {
    let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default()).ok()?;
    let fleet = &resolved.config.fleet;
    if fleet.control_plane_url.is_some() {
        return None;
    }
    let configured = fleet.state_dir.is_some();
    let directory = if configured {
        resolve_fleet_state_dir(root, &resolved).ok()?
    } else {
        root.join(".franken-node/state/fleet")
    };
    match std::fs::symlink_metadata(&directory) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !configured => Some(true),
        Ok(meta) if meta.is_dir() => {
            // init creates this empty directory even without fleet enrollment.
            if !configured && std::fs::read_dir(&directory).ok()?.next().is_none() {
                return Some(true);
            }
            fleet_transport_durable::recovery_holds_clear(&directory).ok()?
        }
        _ => None,
    }
}

pub(crate) fn resolve_fleet_state_dir(
    project_root: &Path,
    resolved: &config::ResolvedConfig,
) -> Result<PathBuf> {
    if let Some(path) = &resolved.config.fleet.state_dir {
        if path.is_absolute() {
            return Ok(path.clone());
        }
        if let Some(source_root) = resolved.source_path.as_deref().and_then(Path::parent) {
            return Ok(source_root.join(path));
        }
        return Ok(project_root.join(path));
    }

    Ok(ensure_state_dir(project_root)?.join("fleet"))
}

/// Which fleet store a command reached: the local WAL-durable database, or a
/// live coordinator (`franken-node fleet serve`) over its HTTP API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FleetTransportKind {
    File,
    Http,
}

impl FleetTransportKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::File => FLEET_CLI_TRANSPORT,
            Self::Http => FLEET_CLI_HTTP_TRANSPORT,
        }
    }

    /// Only a coordinator that answered over HTTP is a live control plane.
    pub(crate) const fn live(self) -> bool {
        matches!(self, Self::Http)
    }

    pub(crate) const fn activated_source(self) -> &'static str {
        match self {
            Self::File => FLEET_CLI_ACTIVATED_SOURCE,
            Self::Http => FLEET_CLI_HTTP_ACTIVATED_SOURCE,
        }
    }
}

/// The transport a fleet command talks to. Both arms implement the same
/// [`PersistedFleetTransport`] contract, so every fleet code path is shared.
pub(crate) enum FleetTransportHandle {
    Durable(Box<fleet_transport_durable::DurableFleetTransport>),
    #[cfg(feature = "http-client")]
    Http(control_plane::fleet_transport_http::HttpFleetTransport),
}

impl FleetTransportHandle {
    pub(crate) const fn kind(&self) -> FleetTransportKind {
        match self {
            Self::Durable(_) => FleetTransportKind::File,
            #[cfg(feature = "http-client")]
            Self::Http(_) => FleetTransportKind::Http,
        }
    }

    pub(crate) fn control_plane_url(&self) -> Option<String> {
        match self {
            Self::Durable(_) => None,
            #[cfg(feature = "http-client")]
            Self::Http(transport) => Some(transport.url().as_str().to_string()),
        }
    }
}

impl PersistedFleetTransport for FleetTransportHandle {
    fn supports_certified_maintenance(&self) -> bool {
        match self {
            Self::Durable(transport) => transport.supports_certified_maintenance(),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.supports_certified_maintenance(),
        }
    }

    fn certify_maintenance_epoch(
        &self,
        operation: &control_plane::fleet_transport::FleetEpochBarrierOperation,
    ) -> std::result::Result<
        control_plane::fleet_transport::FleetCertifiedEpochBoundary,
        FleetTransportError,
    > {
        match self {
            Self::Durable(transport) => transport.certify_maintenance_epoch(operation),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.certify_maintenance_epoch(operation),
        }
    }

    fn set_operation_deadline(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> std::result::Result<(), FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.set_operation_deadline(deadline),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.set_operation_deadline(deadline),
        }
    }

    fn resume_native_sessions_with_maintenance_guard(
        &mut self,
        request: &control_plane::fleet_transport::GuardedFleetNativeSessionResume,
    ) -> std::result::Result<
        control_plane::fleet_transport::FleetGuardedResumeReceipt,
        FleetTransportError,
    > {
        match self {
            Self::Durable(transport) => {
                transport.resume_native_sessions_with_maintenance_guard(request)
            }
            #[cfg(feature = "http-client")]
            Self::Http(transport) => {
                transport.resume_native_sessions_with_maintenance_guard(request)
            }
        }
    }

    fn initialize(&mut self) -> std::result::Result<(), FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.initialize(),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.initialize(),
        }
    }

    fn publish_action(
        &mut self,
        action: &PersistedFleetActionRecord,
    ) -> std::result::Result<(), FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.publish_action(action),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.publish_action(action),
        }
    }

    fn publish_policy_with_maintenance_guard(
        &mut self,
        request: &control_plane::fleet_transport::GuardedFleetPolicyPublication,
    ) -> std::result::Result<
        control_plane::fleet_transport::FleetGuardedPolicyReceipt,
        FleetTransportError,
    > {
        match self {
            Self::Durable(transport) => transport.publish_policy_with_maintenance_guard(request),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.publish_policy_with_maintenance_guard(request),
        }
    }

    fn list_actions(
        &self,
    ) -> std::result::Result<Vec<PersistedFleetActionRecord>, FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.list_actions(),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.list_actions(),
        }
    }

    fn upsert_node_status(
        &mut self,
        status: &PersistedNodeStatus,
    ) -> std::result::Result<(), FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.upsert_node_status(status),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.upsert_node_status(status),
        }
    }

    fn list_node_statuses(
        &self,
    ) -> std::result::Result<Vec<PersistedNodeStatus>, FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.list_node_statuses(),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.list_node_statuses(),
        }
    }

    fn read_shared_state(&self) -> std::result::Result<FleetSharedState, FleetTransportError> {
        match self {
            Self::Durable(transport) => transport.read_shared_state(),
            #[cfg(feature = "http-client")]
            Self::Http(transport) => transport.read_shared_state(),
        }
    }
}

/// Resolve a configured path relative to the config file that named it (or
/// the project root when it came from the environment).
pub(crate) fn resolve_fleet_config_path(
    project_root: &Path,
    resolved: &config::ResolvedConfig,
    path: &Path,
) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    if let Some(source_root) = resolved.source_path.as_deref().and_then(Path::parent) {
        return source_root.join(path);
    }
    project_root.join(path)
}

/// Preserve the exact operator inputs selected by configuration resolution.
/// Receipt keys and TLS roots use invocation-relative paths; fleet inputs
/// follow their existing config-directory-relative semantics.
pub(crate) fn run_operator_protected_paths(
    resolved: &config::ResolvedConfig,
    project_root: &Path,
    invocation_root: &Path,
) -> Result<Vec<PathBuf>> {
    let absolute = |path: &Path| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            invocation_root.join(path)
        }
    };
    let mut paths = Vec::new();
    if let Some(source) = &resolved.source_path {
        paths.push(absolute(source));
    }
    if let Some(key) = &resolved.config.security.decision_receipt_signing_key_path {
        paths.push(absolute(key));
    }
    if let Some(roots) = &resolved
        .config
        .security
        .network_policy
        .tls_extra_roots_pem_path
    {
        paths.push(absolute(Path::new(roots)));
    }
    if let Some(token) = &resolved.config.fleet.control_plane_token_path {
        paths.push(absolute(&resolve_fleet_config_path(
            project_root,
            resolved,
            token,
        )));
    }
    if let Some(state) = &resolved.config.fleet.state_dir {
        paths.push(absolute(&resolve_fleet_config_path(
            project_root,
            resolved,
            state,
        )));
    }
    EngineDispatcher::operator_protected_paths_with_defaults(&paths, project_root, invocation_root)
}

/// Read the coordinator bearer token from `path` (trimmed; must validate).
#[cfg(feature = "http-client")]
pub(crate) fn read_fleet_control_plane_token(path: &Path) -> Result<String> {
    let raw = bounded_read_to_string(path, 4 << 10).with_context(|| {
        format!(
            "failed reading fleet control-plane token {}; the coordinator writes it with \
             `franken-node fleet serve --generate-token`",
            path.display()
        )
    })?;
    let token = raw.trim().to_string();
    control_plane::fleet_transport_http::validate_bearer_token(&token)
        .map_err(|reason| anyhow::anyhow!("{}: {reason}", path.display()))?;
    Ok(token)
}

/// The transport kind fleet commands would use, from `[fleet]` settings alone
/// (no network access); used to label failures truthfully.
pub(crate) fn configured_fleet_transport_kind() -> FleetTransportKind {
    config::Config::resolve_for_fleet(None, config::CliOverrides::default())
        .ok()
        .and_then(|resolved| resolved.config.fleet.control_plane_url)
        .map_or(FleetTransportKind::File, |_| FleetTransportKind::Http)
}

pub(crate) fn open_fleet_transport(
    project_root: &Path,
) -> Result<(u64, PathBuf, FleetTransportHandle)> {
    open_fleet_transport_with_deadline(project_root, None)
}

pub(crate) fn open_fleet_transport_with_deadline(
    project_root: &Path,
    deadline: Option<std::time::Instant>,
) -> Result<(u64, PathBuf, FleetTransportHandle)> {
    // bd-ph79w: fleet transport consumes only `[fleet]` settings; full config
    // validation would abort every fleet command in workspaces that have not
    // run `init` with an unrelated trust.registry_signing_key error.
    let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let state_dir = resolve_fleet_state_dir(project_root, &resolved)?;
    if let Some(url) = resolved.config.fleet.control_plane_url.as_deref() {
        return open_http_fleet_transport(project_root, &resolved, url, deadline).map(
            |transport| {
                (
                    resolved.config.fleet.convergence_timeout_seconds,
                    state_dir,
                    transport,
                )
            },
        );
    }
    // bd-reality-20260820-w0fc6.3: the authoritative store is now the
    // WAL-durable frankensqlite database; the legacy JSONL layout is imported
    // once at initialize and deleting the db files rolls back to it.
    let mut transport = fleet_transport_durable::DurableFleetTransport::new_with_deadline(
        state_dir.clone(),
        deadline,
    )?;
    transport.initialize()?;
    Ok((
        resolved.config.fleet.convergence_timeout_seconds,
        state_dir,
        FleetTransportHandle::Durable(Box::new(transport)),
    ))
}

/// Connect to a live coordinator. Fails closed: a missing token, an
/// unreachable coordinator or a refused token is an error, never a silent
/// fallback to the local store.
#[cfg(feature = "http-client")]
pub(crate) fn open_http_fleet_transport(
    project_root: &Path,
    resolved: &config::ResolvedConfig,
    url: &str,
    deadline: Option<std::time::Instant>,
) -> Result<FleetTransportHandle> {
    let token_path = resolved
        .config
        .fleet
        .control_plane_token_path
        .as_deref()
        .map(|path| resolve_fleet_config_path(project_root, resolved, path))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "fleet.control_plane_url is set but no token is configured; set \
                 [fleet] control_plane_token_path or FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH \
                 to the coordinator's token file"
            )
        })?;
    let token = read_fleet_control_plane_token(&token_path)?;
    let mut transport = control_plane::fleet_transport_http::HttpFleetTransport::new(
        url,
        &token,
        control_plane::fleet_transport_http::FLEET_HTTP_DEFAULT_TIMEOUT,
    )?;
    transport.set_operation_deadline(deadline)?;
    transport.initialize()?;
    Ok(FleetTransportHandle::Http(transport))
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn open_http_fleet_transport(
    _project_root: &Path,
    _resolved: &config::ResolvedConfig,
    url: &str,
    _deadline: Option<std::time::Instant>,
) -> Result<FleetTransportHandle> {
    anyhow::bail!(
        "fleet.control_plane_url={url} requires the `http-client` feature, which this build omits"
    )
}

pub(crate) fn fleet_operation_id(kind: &str) -> String {
    format!("fleet-op-{kind}-{}", Uuid::now_v7().simple())
}

pub(crate) fn build_fleet_decision_receipt(
    operation_id: &str,
    principal: &str,
    zone_id: &str,
    issued_at: &str,
    decision_payload: DecisionReceiptPayload,
    signing_material: &Ed25519SigningMaterial,
) -> DecisionReceipt {
    let payload_hash = canonical_decision_receipt_payload_hash(
        operation_id,
        principal,
        zone_id,
        issued_at,
        &decision_payload,
    );
    let mut receipt = DecisionReceipt {
        operation_id: operation_id.to_string(),
        receipt_id: format!("rcpt-{operation_id}"),
        issuer: principal.to_string(),
        issued_at: issued_at.to_string(),
        zone_id: zone_id.to_string(),
        payload_hash,
        decision_payload,
        signature: None,
    };
    receipt.signature = Some(sign_decision_receipt(
        &receipt,
        &signing_material.signing_key,
        signing_material.source,
        "fleet-control-plane",
    ));
    receipt
}

pub(crate) fn zone_matches_filter(action_zone: &str, requested_zone: &str) -> bool {
    requested_zone == "all" || action_zone == "all" || action_zone == requested_zone
}

pub(crate) fn fleet_action_applies_to_zone(action_zone: &str, agent_zone: &str) -> bool {
    action_zone == "all" || action_zone == agent_zone
}

pub(crate) fn persisted_fleet_action_zone(action: &PersistedFleetAction) -> &str {
    match action {
        PersistedFleetAction::Quarantine { zone_id, .. }
        | PersistedFleetAction::Release { zone_id, .. }
        | PersistedFleetAction::NativeSessionHold { zone_id, .. }
        | PersistedFleetAction::NativeSessionResume { zone_id, .. }
        | PersistedFleetAction::PolicyUpdate { zone_id, .. } => zone_id,
        #[cfg(feature = "control-plane")]
        PersistedFleetAction::Revoke { scope, .. } => &scope.zone_id,
    }
}

pub(crate) fn node_matches_filter(node: &PersistedNodeStatus, requested_zone: &str) -> bool {
    requested_zone == "all" || node.zone_id == requested_zone
}

pub(crate) fn convergence_phase(
    total_nodes: u32,
    converged_nodes: u32,
    stale_node_count: usize,
) -> ConvergencePhase {
    if total_nodes == 0 {
        ConvergencePhase::Pending
    } else if converged_nodes == total_nodes {
        ConvergencePhase::Converged
    } else if stale_node_count > 0 {
        ConvergencePhase::TimedOut
    } else {
        ConvergencePhase::Propagating
    }
}

pub(crate) fn convergence_progress(converged_nodes: u32, total_nodes: u32) -> u8 {
    if total_nodes == 0 {
        return 0;
    }

    let progress = (u64::from(converged_nodes) * 100) / u64::from(total_nodes);
    u8::try_from(progress).unwrap_or(100)
}

pub(crate) fn duration_millis_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn fleet_expected_application_checkpoints(
    state: &FleetSharedState,
) -> BTreeMap<String, control_plane::fleet_transport::FleetApplicationCheckpoint> {
    state
        .nodes
        .iter()
        .map(|node| node.zone_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|zone| {
            control_plane::fleet_transport::fleet_application_checkpoint(&state.actions, &zone)
                .ok()
                .map(|checkpoint| (zone, checkpoint))
        })
        .collect()
}

pub(crate) fn derive_active_fleet_incidents(
    state: &FleetSharedState,
    stale_nodes: &[PersistedNodeStatus],
) -> Vec<FleetCliPendingIncident> {
    let mut active_by_incident = BTreeMap::<(String, String), PersistedFleetActionRecord>::new();
    for action in &state.actions {
        match &action.action {
            PersistedFleetAction::Quarantine {
                zone_id,
                incident_id,
                ..
            } => {
                active_by_incident.insert((zone_id.clone(), incident_id.clone()), action.clone());
            }
            PersistedFleetAction::Release {
                zone_id,
                incident_id,
                ..
            } => {
                active_by_incident.remove(&(zone_id.clone(), incident_id.clone()));
            }
            #[cfg(feature = "control-plane")]
            PersistedFleetAction::Revoke { .. } => {}
            PersistedFleetAction::PolicyUpdate { .. }
            | PersistedFleetAction::NativeSessionHold { .. }
            | PersistedFleetAction::NativeSessionResume { .. } => {}
        }
    }

    let expected_checkpoints = fleet_expected_application_checkpoints(state);
    let active_ids_by_zone: BTreeMap<String, BTreeSet<&str>> = expected_checkpoints
        .keys()
        .map(|zone| {
            (
                zone.clone(),
                active_fleet_quarantines(&state.actions, zone)
                    .into_values()
                    .flatten()
                    .map(|record| record.action_id.as_str())
                    .collect(),
            )
        })
        .collect();
    let stale_ids: BTreeSet<(&str, &str)> = stale_nodes
        .iter()
        .map(|node| (node.zone_id.as_str(), node.node_id.as_str()))
        .collect();
    let mut incidents = active_by_incident
        .into_values()
        .filter_map(|record| match record.action {
            PersistedFleetAction::Quarantine {
                zone_id,
                incident_id,
                target_id,
                target_kind,
                reason,
                quarantine_version,
            } => {
                let relevant_nodes: Vec<&PersistedNodeStatus> = state
                    .nodes
                    .iter()
                    .filter(|node| node_matches_filter(node, &zone_id))
                    .filter(|node| {
                        active_ids_by_zone
                            .get(&node.zone_id)
                            .is_some_and(|ids| ids.contains(record.action_id.as_str()))
                    })
                    .collect();
                let stale_node_count = relevant_nodes
                    .iter()
                    .filter(|node| {
                        stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str()))
                    })
                    .count();
                let total_nodes = u32::try_from(relevant_nodes.len()).unwrap_or(u32::MAX);
                let converged_nodes = u32::try_from(
                    relevant_nodes
                        .iter()
                        .filter(|node| {
                            node.health == PersistedNodeHealth::Healthy
                                && !stale_ids
                                    .contains(&(node.zone_id.as_str(), node.node_id.as_str()))
                                && node.applied_actions.as_ref().is_some_and(|checkpoint| {
                                    expected_checkpoints.get(&node.zone_id) == Some(checkpoint)
                                })
                        })
                        .count(),
                )
                .unwrap_or(u32::MAX);
                let phase = convergence_phase(total_nodes, converged_nodes, stale_node_count);
                let eta_seconds = match phase {
                    ConvergencePhase::Converged => Some(0),
                    ConvergencePhase::Pending => None,
                    ConvergencePhase::Propagating => {
                        Some(total_nodes.saturating_sub(converged_nodes))
                    }
                    ConvergencePhase::TimedOut => None,
                };

                Some(FleetCliPendingIncident {
                    incident_id,
                    zone_id,
                    target_id,
                    target_kind,
                    reason,
                    quarantine_version,
                    emitted_at: record.emitted_at,
                    convergence: ConvergenceState {
                        converged_nodes,
                        total_nodes,
                        progress_pct: convergence_progress(converged_nodes, total_nodes),
                        eta_seconds,
                        phase,
                    },
                })
            }
            PersistedFleetAction::Release { .. }
            | PersistedFleetAction::PolicyUpdate { .. }
            | PersistedFleetAction::NativeSessionHold { .. }
            | PersistedFleetAction::NativeSessionResume { .. } => None,
            #[cfg(feature = "control-plane")]
            PersistedFleetAction::Revoke { .. } => None,
        })
        .collect::<Vec<_>>();

    incidents.sort_by(|left, right| {
        left.zone_id
            .cmp(&right.zone_id)
            .then_with(|| left.incident_id.cmp(&right.incident_id))
    });
    incidents
}

pub(crate) fn count_active_fleet_revocations(
    state: &FleetSharedState,
    requested_zone: &str,
) -> u32 {
    #[cfg(not(feature = "control-plane"))]
    let _ = requested_zone;

    let active_revocations = state
        .actions
        .iter()
        .filter(|record| match &record.action {
            #[cfg(feature = "control-plane")]
            PersistedFleetAction::Revoke { scope, .. } => {
                zone_matches_filter(&scope.zone_id, requested_zone)
            }
            _ => false,
        })
        .count();

    u32::try_from(active_revocations).unwrap_or(u32::MAX)
}

fn stale_snapshot_nodes(
    state: &FleetSharedState,
    now: DateTime<Utc>,
    threshold: Duration,
) -> Result<Vec<PersistedNodeStatus>> {
    let threshold = chrono::TimeDelta::from_std(threshold)
        .map_err(|err| FleetTransportError::stale_state(format!("invalid threshold: {err}")))?;
    let mut stale: Vec<_> = state
        .nodes
        .iter()
        .filter(|node| now.signed_duration_since(node.last_seen) >= threshold)
        .cloned()
        .collect();
    stale.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    Ok(stale)
}

// Keep the authenticated handle for any publication based on this read.
// Resolving the config twice could send an action to a different store.
fn load_fleet_state(project_root: &Path) -> Result<(LoadedFleetState, FleetTransportHandle)> {
    let (convergence_timeout_seconds, state_dir, transport) = open_fleet_transport(project_root)?;
    let state = transport
        .read_shared_state()
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    // Both stores return actions and validated node checkpoints together.
    // A second node read could cross a heartbeat or an application commit.
    let stale_nodes = stale_snapshot_nodes(
        &state,
        Utc::now(),
        Duration::from_secs(convergence_timeout_seconds),
    )?;
    let active_incidents = derive_active_fleet_incidents(&state, &stale_nodes);

    let loaded = LoadedFleetState {
        state_dir,
        convergence_timeout_seconds,
        state,
        stale_nodes,
        active_incidents,
        transport_kind: transport.kind(),
        control_plane_url: transport.control_plane_url(),
    };
    Ok((loaded, transport))
}

pub(crate) fn fleet_status_from_loaded_state(
    loaded: &LoadedFleetState,
    requested_zone: &str,
) -> FleetStatus {
    let stale_ids: BTreeSet<(&str, &str)> = loaded
        .stale_nodes
        .iter()
        .map(|node| (node.zone_id.as_str(), node.node_id.as_str()))
        .collect();
    let relevant_nodes: Vec<&PersistedNodeStatus> = loaded
        .state
        .nodes
        .iter()
        .filter(|node| node_matches_filter(node, requested_zone))
        .collect();
    let healthy_nodes = u32::try_from(
        relevant_nodes
            .iter()
            .filter(|node| {
                node.health == PersistedNodeHealth::Healthy
                    && !stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str()))
            })
            .count(),
    )
    .unwrap_or(u32::MAX);
    let total_nodes = u32::try_from(relevant_nodes.len()).unwrap_or(u32::MAX);
    let active_quarantines = loaded
        .active_incidents
        .iter()
        .filter(|incident| zone_matches_filter(&incident.zone_id, requested_zone))
        .count();
    let pending_convergences = fleet_snapshot_convergence(loaded, requested_zone)
        .into_iter()
        .collect();

    FleetStatus {
        zone_id: requested_zone.to_string(),
        active_quarantines: u32::try_from(active_quarantines).unwrap_or(u32::MAX),
        active_revocations: count_active_fleet_revocations(&loaded.state, requested_zone),
        healthy_nodes,
        total_nodes,
        // Activation is claimed only when the state came from a live
        // coordinator; the local file transport is never a live fleet API.
        activated: loaded.transport_kind.live(),
        pending_convergences,
    }
}

pub(crate) fn handle_ops_session_inventory(
    command: &cli::OpsSessionInventoryCommand,
) -> Result<()> {
    #[cfg(not(feature = "engine"))]
    {
        let _ = command;
        anyhow::bail!("`ops session-inventory` requires a native-engine build");
    }
    #[cfg(feature = "engine")]
    {
        use ops::native_session_inventory::{
            NativeSessionDrainCompactRequest, NativeSessionInventoryCompactRequest,
            compact_local_native_session_drains, compact_local_native_session_inventory,
            read_local_native_session_capacity, read_local_native_session_drain_history_status,
            recover_local_native_session_capacity,
        };
        match command {
            cli::OpsSessionInventoryCommand::Status(args) => {
                let report = read_local_native_session_capacity()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Native-session inventory capacity");
                    println!(
                        "  sessions={}/{} pending_outcomes={} utilization={}%",
                        report.retained_sessions,
                        report.max_retained_sessions,
                        report.pending_null_outcomes,
                        report.pct_full,
                    );
                    println!(
                        "  payload_bytes={} reserved_bytes={}/{}",
                        report.actual_bytes, report.reserved_bytes, report.max_reserved_bytes,
                    );
                    println!("  database={}", report.database_path.display());
                    println!("  recovery_command={}", report.recovery_command);
                    println!("  scope={}; quiescence_certified=false", report.scope);
                }
            }
            cli::OpsSessionInventoryCommand::Recover(args) => {
                let report = recover_local_native_session_capacity()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Native-session signed-outcome recovery");
                    println!(
                        "  recovered={} reclaimed_reserved_bytes={} pending_outcomes={}",
                        report.recovered_sessions,
                        report.reclaimed_reserved_bytes,
                        report.after.pending_null_outcomes,
                    );
                    println!(
                        "  reserved_bytes={} -> {}; retained_sessions={}",
                        report.before.reserved_bytes,
                        report.after.reserved_bytes,
                        report.after.retained_sessions,
                    );
                    println!("  scope={}; quiescence_certified=false", report.scope);
                    println!(
                        "  Missing signed outcomes remain pending; fleet fences are unchanged."
                    );
                }
            }
            cli::OpsSessionInventoryCommand::DrainStatus(args) => {
                let history = read_local_native_session_drain_history_status()?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "schema_version": "franken-node/native-session-drain-history/v1",
                            "scope": "local_retained_drain_accounting",
                            "quiescence_certified": false,
                            "history": history,
                        }))?
                    );
                } else {
                    println!("Native-session fleet drain history");
                    println!(
                        "  drains={}/{} retained_bytes={}/{}",
                        history.retained_drains,
                        history.max_drains,
                        history.retained_bytes,
                        history.max_retained_bytes,
                    );
                    println!("  scope=local_retained_drain_accounting; quiescence_certified=false");
                }
            }
            cli::OpsSessionInventoryCommand::CompactDrains(args) => {
                let report =
                    compact_local_native_session_drains(&NativeSessionDrainCompactRequest {
                        max_drains_to_archive: args.max_drains,
                        operator_id: args.operator_id.clone(),
                        reason: args.reason.clone(),
                    })?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Native-session fleet drain history compaction");
                    println!(
                        "  archived_drains={} retired_archived_drains={}",
                        report.archived_drains, report.retired_archived_drains,
                    );
                    println!(
                        "  retained_drains={} -> {}; retained_bytes={} -> {}",
                        report.before.retained_drains,
                        report.after.retained_drains,
                        report.before.retained_bytes,
                        report.after.retained_bytes,
                    );
                    if let Some(path) = &report.archive_path {
                        println!(
                            "  drain_archive={} sha256={}",
                            path.display(),
                            report.archive_sha256.as_deref().unwrap_or(""),
                        );
                    }
                    println!("  Latest generations and unresolved obligations remain active.");
                }
            }
            cli::OpsSessionInventoryCommand::Compact(args) => {
                let request = NativeSessionInventoryCompactRequest {
                    archive_dir: args.archive_dir.clone(),
                    max_sessions_to_archive: args.max_sessions,
                    finalize_orphaned_pending: args.finalize_orphaned_pending,
                    min_pending_age_secs: args.min_pending_age_secs,
                    confirm: args.confirm,
                    operator_id: Some(args.operator_id.clone()),
                    reason: Some(args.reason.clone()),
                };
                let report = compact_local_native_session_inventory(&request)?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Native-session inventory compaction");
                    println!(
                        "  recovered_signed_outcomes={} finalized_orphaned_pending={} archived_clean_sessions={}",
                        report.recovered_signed_outcomes,
                        report.finalized_orphaned_pending,
                        report.archived_clean_sessions,
                    );
                    println!(
                        "  retired_archived_sessions={} retired_archived_sidecars={}",
                        report.retired_archived_sessions, report.retired_archived_sidecars,
                    );
                    println!(
                        "  reserved_bytes={} -> {} ({:.2}% -> {:.2}%)",
                        report.before.reserved_bytes,
                        report.after.reserved_bytes,
                        report.before.utilization_pct,
                        report.after.utilization_pct,
                    );
                    if let Some(path) = &report.archive_path {
                        println!(
                            "  cold_archive={} merkle_root={}",
                            path.display(),
                            report.archive_merkle_root_sha256.as_deref().unwrap_or(""),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn handle_fleet_sessions(args: &cli::FleetSessionsArgs) -> Result<()> {
    #[cfg(not(feature = "engine"))]
    {
        let _ = args;
        anyhow::bail!("`fleet sessions` requires a native-engine build");
    }
    #[cfg(feature = "engine")]
    {
        let report = ops::native_session_inventory::read_local_native_session_inventory(
            args.project.as_deref(),
        )?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("Local native-session observations");
            println!(
                "  recorded={} retained_total={} pending={} worker_reaped={} process_unproven={} effects_unknown={}",
                report.records.len(),
                report.total_stored_sessions,
                report.pending_sessions,
                report.terminal_sessions,
                report.unproven_process_sessions,
                report.unknown_effect_sessions,
            );
            println!(
                "  identity_captures_without_lifecycle={}",
                report.untracked_identity_captures.len(),
            );
            println!("  coverage={}", report.coverage);
            println!("  quiescence_certified={}", report.quiescence_certified);
            for record in &report.records {
                let outcome = record.outcome.as_ref().map_or_else(
                    || "pending; process and effects unknown".to_string(),
                    |outcome| format!("{:?}; process={:?}", outcome.kind, outcome.process),
                );
                println!(
                    "  {} project={} entrypoint={} security_epoch={} outcome={}",
                    record.admission.session_nonce,
                    record.admission.project_root.display(),
                    record.admission.entrypoint.display(),
                    record.admission.security_epoch,
                    outcome,
                );
            }
        }
        Ok(())
    }
}

#[cfg(feature = "http-client")]
pub(crate) fn fleet_epoch_cli_payload(
    command: &str,
    control_plane_url: &str,
    response: &control_plane::fleet_transport_http::FleetHttpEpochBarrierResponse,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "schema_version": if response.commit_proof.is_some() {
            "franken-node/fleet-quiescence-cli/v2"
        } else {
            "franken-node/fleet-quiescence-cli/v1"
        },
        "command": command,
        "ok": true,
        "transport": FLEET_CLI_HTTP_TRANSPORT,
        "live_control_plane": true,
        "control_plane_url": control_plane_url,
        "already_committed": response.already_committed,
        "evidence": response.evidence,
        "certificate": response.certificate,
    });
    if let Some(proof) = &response.commit_proof {
        payload["commit_proof"] = serde_json::json!(proof);
    }
    payload
}

pub(crate) fn handle_fleet_export_epoch(args: &cli::FleetExportEpochArgs) -> Result<()> {
    use control_plane::fleet_transport::FleetEpochCommitLookup;
    let lookup = match (args.epoch, &args.id) {
        (Some(epoch), None) => FleetEpochCommitLookup::Epoch(epoch),
        (None, Some(id)) => FleetEpochCommitLookup::OperationId(id.clone()),
        _ => anyhow::bail!("`fleet export-epoch` requires exactly one of --epoch or --id"),
    };
    lookup.validate()?;
    #[cfg(not(feature = "http-client"))]
    {
        anyhow::bail!("`fleet export-epoch` requires the `http-client` feature");
    }
    #[cfg(feature = "http-client")]
    {
        let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let url = resolved.config.fleet.control_plane_url.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "`fleet export-epoch` requires the configured HTTP coordinator and its operator token"
            )
        })?;
        let FleetTransportHandle::Http(transport) =
            open_http_fleet_transport(Path::new("."), &resolved, url, None)?
        else {
            anyhow::bail!("`fleet export-epoch` requires the HTTP coordinator");
        };
        let response = transport
            .find_epoch_commit(&lookup)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let proof = response.commit_proof.as_ref().ok_or_else(|| {
            anyhow::anyhow!("retained epoch has no independent coordinator commit proof")
        })?;
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&fleet_epoch_cli_payload(
                    "fleet.export-epoch",
                    transport.url().as_str(),
                    &response,
                ))?
            );
        } else {
            println!(
                "Retained signed fleet epoch {}",
                response.certificate.committed_epoch
            );
            println!(
                "  coordinator={} signer={}",
                proof.statement.coordinator_id, proof.statement.coordinator_key_id
            );
            println!(
                "  transition={} certified_at={} participants={}",
                response.certificate.transition_id,
                response.certificate.certified_at,
                response.certificate.participants.len()
            );
            println!(
                "  Export preserves the historical observation; current quiescence is not asserted."
            );
        }
        Ok(())
    }
}

pub(crate) fn handle_fleet_certify_quiescence(
    args: &cli::FleetCertifyQuiescenceArgs,
) -> Result<()> {
    if let Some(operation_id) = &args.id {
        control_plane::fleet_transport::validate_action_id(operation_id)?;
    }
    if args.initiator.trim().is_empty() || args.reason.trim().is_empty() {
        anyhow::bail!("`fleet certify-quiescence` requires nonempty --initiator and --reason");
    }
    if args
        .trace_id
        .as_ref()
        .is_some_and(|trace| trace.trim().is_empty())
    {
        anyhow::bail!("`fleet certify-quiescence` requires a nonempty --trace-id when supplied");
    }
    if args.stale_after_secs == Some(0) {
        anyhow::bail!("`fleet certify-quiescence` requires a positive --stale-after-secs");
    }

    #[cfg(not(feature = "http-client"))]
    {
        anyhow::bail!("`fleet certify-quiescence` requires the `http-client` feature");
    }
    #[cfg(feature = "http-client")]
    {
        // Certification needs the coordinator's complete enrolled population
        // and pinned supervisor roots. Opening a local store would neither
        // establish that authority nor be an acceptable transport fallback.
        let resolved = config::Config::resolve_for_fleet(None, config::CliOverrides::default())
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let url = resolved
            .config
            .fleet
            .control_plane_url
            .as_deref()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "`fleet certify-quiescence` requires a configured HTTP coordinator; set \
                 [fleet] control_plane_url and control_plane_token_path to the coordinator's \
                 operator token; local file transport cannot certify enrolled supervisors"
                )
            })?;
        let FleetTransportHandle::Http(transport) =
            open_http_fleet_transport(Path::new("."), &resolved, url, None)?
        else {
            anyhow::bail!("`fleet certify-quiescence` requires the live HTTP coordinator");
        };
        let request = control_plane::fleet_transport_http::FleetHttpEpochBarrierRequest {
            operation_id: args.id.clone(),
            expected_action_log: None,
            initiator: args.initiator.clone(),
            reason: args.reason.clone(),
            trace_id: args
                .trace_id
                .clone()
                .or_else(|| args.id.clone())
                .unwrap_or_else(|| fleet_operation_id("certify-quiescence")),
            stale_after: Duration::from_secs(
                args.stale_after_secs
                    .unwrap_or(resolved.config.fleet.convergence_timeout_seconds),
            ),
        };
        // The canonical client validates the request binding, every signed
        // participant observation, and the complete epoch/evidence relationship
        // before any successful operator-facing verdict is emitted.
        let response = transport
            .certify_epoch_barrier(&request)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&fleet_epoch_cli_payload(
                    "fleet.certify-quiescence",
                    transport.url().as_str(),
                    &response,
                ))?
            );
        } else {
            let certificate = &response.certificate;
            println!(
                "{} enrolled native-session quiescence: epoch {} -> {}",
                if response.already_committed {
                    "Recovered committed"
                } else {
                    "Certified"
                },
                certificate.pre_epoch,
                certificate.committed_epoch,
            );
            println!("  coordinator={}", transport.url().as_str());
            println!(
                "  transition={} participants={} actions={} freshness_seconds={}",
                certificate.transition_id,
                certificate.participants.len(),
                certificate.action_log_checkpoint.action_count,
                response.evidence.stale_after.as_secs(),
            );
            println!("  trace_id={}", certificate.trace_id);
            if let Some(operation_id) = &certificate.operation_id {
                println!("  operation_id={operation_id}");
            }
            println!("  certified_at={}", certificate.certified_at);
            if let Some(proof) = &response.commit_proof {
                println!(
                    "  commit_proof=ed25519 coordinator={} signer={}",
                    proof.statement.coordinator_id, proof.statement.coordinator_key_id
                );
            }
            for participant in &certificate.participants {
                println!(
                    "  {}/{} terminal={}/{} holds={}",
                    participant.zone_id,
                    participant.node_id,
                    participant.terminal_sessions,
                    participant.admitted_sessions,
                    participant.active_hold_ids.join(","),
                );
            }
            if response.already_committed {
                println!(
                    "  This is the original historical commit; current quiescence and active holds are not asserted."
                );
            } else {
                println!(
                    "  Admission holds remain active; resume them explicitly after maintenance."
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn fleet_maintenance_report(
    project_root: &Path,
    request: FleetMaintenanceRequest<'_>,
    wait: bool,
) -> Result<FleetCliMaintenanceReport> {
    use control_plane::fleet_transport::{
        validate_action_record, validate_fleet_native_session_publication, validate_zone_id,
    };
    let (command, operation, target) = match &request {
        FleetMaintenanceRequest::Hold { zone, reason, .. } => {
            validate_zone_id(zone)?;
            if reason.trim().is_empty() {
                anyhow::bail!("`fleet hold` requires --reason");
            }
            ("fleet.hold", "hold", FleetNativeSessionHoldTarget::Held)
        }
        FleetMaintenanceRequest::Resume { hold, .. } => {
            if hold.is_empty() {
                anyhow::bail!("`fleet resume` requires --hold");
            }
            (
                "fleet.resume",
                "resume",
                FleetNativeSessionHoldTarget::Resumed,
            )
        }
    };
    // Resolve the signer before publishing a durable action. Keep this exact
    // transport handle for every observation: a config edit cannot switch the
    // coordinator, store, token or timeout midway through maintenance.
    let signing_material = load_fleet_signing_material()?;
    let (timeout_seconds, state_dir, mut transport) = open_fleet_transport(project_root)?;
    let timeout = Duration::from_secs(timeout_seconds);
    let initial = transport.read_shared_state()?;
    fleet_native_drain_evidence(&initial, &BTreeSet::new(), Utc::now(), timeout)?;

    let (hold_action_id, zone_id, published_action, publication_created) = match request {
        FleetMaintenanceRequest::Hold { zone, reason, id } => {
            let owner = id.map_or_else(|| fleet_operation_id("hold"), str::to_owned);
            let action = PersistedFleetAction::NativeSessionHold {
                zone_id: zone.to_owned(),
                reason: reason.to_owned(),
            };
            let (record, created) = match initial.actions.iter().find(|r| r.action_id == owner) {
                Some(record) => {
                    if record.action != action {
                        anyhow::bail!(
                            "hold ID `{owner}` already names a different action or reason"
                        );
                    }
                    if !fleet_native_session_holds(&initial.actions, zone)?.contains(&owner) {
                        anyhow::bail!("hold `{owner}` was already resumed; use a new owner ID");
                    }
                    (record.clone(), false)
                }
                None => (
                    PersistedFleetActionRecord {
                        action_id: owner.clone(),
                        emitted_at: Utc::now(),
                        action,
                    },
                    true,
                ),
            };
            (owner, zone.to_owned(), record, created)
        }
        FleetMaintenanceRequest::Resume { hold, reason } => {
            let zone = initial
                .actions
                .iter()
                .find_map(|record| {
                    if record.action_id != hold {
                        return None;
                    }
                    match &record.action {
                        PersistedFleetAction::NativeSessionHold { zone_id, .. } => {
                            Some(zone_id.clone())
                        }
                        _ => None,
                    }
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("hold `{hold}` is not present in the retained action history")
                })?;
            let previous = initial.actions.iter().find(|record| {
                matches!(&record.action, PersistedFleetAction::NativeSessionResume { hold_action_id, .. }
                    if hold_action_id == hold)
            });
            let (record, created) = if let Some(previous) = previous {
                if let PersistedFleetAction::NativeSessionResume {
                    reason: old_reason, ..
                } = &previous.action
                    && reason.is_some_and(|reason| old_reason.as_deref() != Some(reason))
                {
                    anyhow::bail!("hold `{hold}` already has a resume with a different reason");
                }
                (previous.clone(), false)
            } else {
                // Concurrent retries collide on one immutable resume identity
                // instead of appending fresh checkpoints that drain new work.
                let action_id = format!(
                    "fleet-native-resume-{}",
                    hex::encode(sha2::Sha256::digest(hold.as_bytes())),
                );
                (
                    PersistedFleetActionRecord {
                        action_id,
                        emitted_at: Utc::now(),
                        action: PersistedFleetAction::NativeSessionResume {
                            zone_id: zone.clone(),
                            hold_action_id: hold.to_owned(),
                            reason: reason.map(str::to_owned),
                        },
                    },
                    true,
                )
            };
            (hold.to_owned(), zone, record, created)
        }
    };
    validate_action_record(&published_action)?;
    validate_fleet_native_session_publication(&published_action, &initial.actions)?;
    let mut retained_actions = initial.actions;
    let mut required_nodes: BTreeSet<(String, String)> = initial
        .nodes
        .iter()
        .filter(|node| node_matches_filter(node, &zone_id))
        .map(|node| (node.zone_id.clone(), node.node_id.clone()))
        .collect();
    if publication_created {
        transport.publish_action(&published_action).with_context(|| {
            format!("maintenance publication for hold `{hold_action_id}` was not acknowledged; retry with the same owner ID")
        })?;
    }

    let started = std::time::Instant::now();
    let mut evidence = None;
    let mut observe = || -> std::result::Result<bool, FleetTransportError> {
        let state = transport.read_shared_state()?;
        if !state.actions.starts_with(&retained_actions) {
            return Err(FleetTransportError::stale_state(
                "maintenance observation lost or changed its retained action history",
            ));
        }
        // Include nodes first seen while waiting and never forget a missing
        // participant. The evidence helper enforces the combined bounded set.
        required_nodes.extend(
            state
                .nodes
                .iter()
                .filter(|node| node_matches_filter(node, &zone_id))
                .map(|node| (node.zone_id.clone(), node.node_id.clone())),
        );
        let found = state
            .actions
            .iter()
            .find(|record| record.action_id == published_action.action_id);
        if let Some(found) = found {
            if found != &published_action {
                return Err(FleetTransportError::stale_state(
                    "maintenance observation substituted the published action",
                ));
            }
            let observed = fleet_native_session_hold_evidence(
                &state,
                &hold_action_id,
                target,
                &required_nodes,
                Utc::now(),
                timeout,
            )?;
            let complete = observed.complete;
            evidence = Some(observed);
            retained_actions = state.actions;
            Ok(complete)
        } else {
            fleet_native_drain_evidence(&state, &required_nodes, Utc::now(), timeout)?;
            retained_actions = state.actions;
            evidence = None;
            Ok(false)
        }
    };
    let (mut timed_out, observation_error) = if wait {
        match wait_until_fleet_converged_or_timeout(timeout, &mut observe) {
            Ok(result) => (result.timed_out, None),
            Err(error) => (false, Some(error.to_string())),
        }
    } else {
        (false, observe().err().map(|error| error.to_string()))
    };
    let elapsed = started.elapsed();
    // A blocking transport read may finish after the budget. Its observations
    // can be retained as evidence, but cannot turn a late result into success.
    timed_out |= wait && elapsed >= timeout;
    let complete = evidence.as_ref().is_some_and(|observed| observed.complete);
    let ok = observation_error.is_none() && (!wait || (!timed_out && complete));
    let outcome = if observation_error.is_some() {
        "published_observation_failed"
    } else if timed_out {
        "published_timed_out"
    } else if !wait {
        "published"
    } else if target == FleetNativeSessionHoldTarget::Held {
        "held"
    } else if evidence
        .as_ref()
        .is_some_and(|observed| observed.admission_resumed)
    {
        "admission_resumed"
    } else {
        "owner_resumed_admission_still_held"
    };
    let payload = FleetCliMaintenanceReceiptPayload {
        schema_version: "franken-node/fleet-maintenance-receipt/v1",
        operation,
        hold_action_id,
        zone_id,
        published_action,
        publication_created,
        wait_requested: wait,
        outcome,
        completed_at: Utc::now(),
        elapsed_ms: duration_millis_u64(elapsed),
        timeout_ms: timeout_seconds.saturating_mul(1_000),
        timed_out,
        transport: transport.kind().label(),
        live_control_plane: transport.kind().live(),
        control_plane_url: transport.control_plane_url(),
        state_dir: (transport.kind() == FleetTransportKind::File).then_some(state_dir),
        evidence,
        observation_error,
        fleet_quiescence_certified: false,
    };
    let signature = sign_fleet_convergence_receipt_payload(
        &payload,
        &signing_material.signing_key,
        signing_material.source,
        "fleet-control-plane",
    )
    .with_context(|| {
        format!(
            "hold `{}` was published but its receipt could not be signed",
            payload.hold_action_id
        )
    })?;
    Ok(FleetCliMaintenanceReport {
        schema_version: "franken-node/fleet-maintenance-cli/v1",
        command,
        ok,
        receipt: FleetCliMaintenanceReceipt { payload, signature },
    })
}

pub(crate) fn handle_fleet_maintenance(
    request: FleetMaintenanceRequest<'_>,
    wait: bool,
    json: bool,
) -> Result<()> {
    let report = fleet_maintenance_report(Path::new("."), request, wait)?;
    let payload = &report.receipt.payload;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.ok {
            fail_closed_after_json();
        }
    } else {
        println!(
            "{}: hold={} zone={} outcome={} action={}",
            report.command,
            payload.hold_action_id,
            payload.zone_id,
            payload.outcome,
            payload.published_action.action_id
        );
        if let Some(observed) = &payload.evidence {
            println!(
                "  observed_nodes={} complete={} admission_resumed={} fleet_quiescence_certified=false",
                observed.nodes.len(),
                observed.complete,
                observed.admission_resumed
            );
        }
        if !wait {
            println!(
                "  Publication is not an application acknowledgement; use --wait with the same hold ID to observe readiness."
            );
        }
        if !report.ok {
            anyhow::bail!(
                "maintenance for hold `{}` was published but readiness was not established: {}",
                payload.hold_action_id,
                payload
                    .observation_error
                    .as_deref()
                    .unwrap_or("convergence timed out; the action remains in force")
            );
        }
    }
    Ok(())
}

pub(crate) fn fleet_status_report(
    project_root: &Path,
    requested_zone: &str,
) -> Result<FleetCliStatusReport> {
    let (loaded, _) = load_fleet_state(project_root)?;
    let status = fleet_status_from_loaded_state(&loaded, requested_zone);
    Ok(FleetCliStatusReport {
        schema_version: FLEET_CLI_STATUS_SCHEMA_VERSION,
        transport: loaded.transport_kind.label(),
        live_control_plane: loaded.transport_kind.live(),
        activated_source: loaded.transport_kind.activated_source(),
        control_plane_url: loaded.control_plane_url,
        status,
        state_dir: loaded.state_dir,
        convergence_timeout_seconds: loaded.convergence_timeout_seconds,
        stale_nodes: loaded.stale_nodes,
        active_incidents: loaded.active_incidents,
        state: loaded.state,
    })
}

pub(crate) fn fleet_describe_report(
    project_root: &Path,
    node_id: &str,
    requested_zone: Option<&str>,
) -> Result<FleetCliNodeReport> {
    let (loaded, _) = load_fleet_state(project_root)?;
    let matching_nodes = loaded.state.matching_nodes(node_id, requested_zone);
    let node = match matching_nodes.as_slice() {
        [] => {
            if let Some(zone_id) = requested_zone {
                anyhow::bail!("node `{node_id}` not found in zone `{zone_id}`");
            }
            anyhow::bail!("node `{node_id}` not found");
        }
        [node] => (*node).clone(),
        matches => {
            let zones = matches
                .iter()
                .map(|node| node.zone_id.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::bail!("node `{node_id}` is ambiguous across zones: {zones}; rerun with --zone");
        }
    };
    let stale = loaded
        .stale_nodes
        .iter()
        .any(|candidate| candidate.zone_id == node.zone_id && candidate.node_id == node.node_id);
    let zone_active_incidents = loaded
        .active_incidents
        .iter()
        .filter(|incident| zone_matches_filter(&incident.zone_id, &node.zone_id))
        .cloned()
        .collect::<Vec<_>>();
    let zone_status = fleet_status_from_loaded_state(&loaded, &node.zone_id);
    Ok(FleetCliNodeReport {
        schema_version: FLEET_CLI_DESCRIBE_SCHEMA_VERSION,
        transport: loaded.transport_kind.label(),
        live_control_plane: loaded.transport_kind.live(),
        activated_source: loaded.transport_kind.activated_source(),
        control_plane_url: loaded.control_plane_url.clone(),
        node,
        stale,
        zone_status,
        zone_active_incidents,
        state_dir: loaded.state_dir,
        convergence_timeout_seconds: loaded.convergence_timeout_seconds,
    })
}

/// Reconcile and status cover every retained action, including histories with
/// no active quarantine. Count each applicable node once and require coverage
/// of every explicitly targeted scope before certifying the full snapshot.
pub(crate) fn fleet_snapshot_convergence(
    loaded: &LoadedFleetState,
    requested_zone: &str,
) -> Option<ConvergenceState> {
    let action_zones: BTreeSet<&str> = loaded
        .state
        .actions
        .iter()
        .map(|record| persisted_fleet_action_zone(&record.action))
        .filter(|zone| zone_matches_filter(zone, requested_zone))
        .collect();
    if action_zones.is_empty() {
        return None;
    }
    let relevant_nodes: Vec<&PersistedNodeStatus> = loaded
        .state
        .nodes
        .iter()
        .filter(|node| {
            node_matches_filter(node, requested_zone)
                && (action_zones.contains("all") || action_zones.contains(node.zone_id.as_str()))
        })
        .collect();
    let registered_zones: BTreeSet<&str> = relevant_nodes
        .iter()
        .map(|node| node.zone_id.as_str())
        .collect();
    let uncovered_scope = action_zones.iter().any(|zone| {
        if *zone == "all" {
            relevant_nodes.is_empty()
        } else {
            !registered_zones.contains(zone)
        }
    });
    let expected_checkpoints = fleet_expected_application_checkpoints(&loaded.state);
    let stale_ids: BTreeSet<(&str, &str)> = loaded
        .stale_nodes
        .iter()
        .map(|node| (node.zone_id.as_str(), node.node_id.as_str()))
        .collect();
    let total_nodes = u32::try_from(relevant_nodes.len()).unwrap_or(u32::MAX);
    let converged_nodes = u32::try_from(
        relevant_nodes
            .iter()
            .filter(|node| {
                node.health == PersistedNodeHealth::Healthy
                    && !stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str()))
                    && node.applied_actions.as_ref().is_some_and(|checkpoint| {
                        expected_checkpoints.get(&node.zone_id) == Some(checkpoint)
                    })
            })
            .count(),
    )
    .unwrap_or(u32::MAX);
    let stale_count = relevant_nodes
        .iter()
        .filter(|node| stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str())))
        .count();
    let phase = if uncovered_scope {
        ConvergencePhase::Pending
    } else {
        convergence_phase(total_nodes, converged_nodes, stale_count)
    };
    let eta_seconds = match phase {
        ConvergencePhase::Converged => Some(0),
        ConvergencePhase::Pending => None,
        ConvergencePhase::Propagating => Some(total_nodes.saturating_sub(converged_nodes)),
        ConvergencePhase::TimedOut => None,
    };

    Some(ConvergenceState {
        converged_nodes,
        total_nodes,
        // Scope coverage is unknown until a node registers there; a healthy
        // node in another scope cannot turn that absence into 100% progress.
        progress_pct: if uncovered_scope {
            0
        } else {
            convergence_progress(converged_nodes, total_nodes)
        },
        eta_seconds,
        phase,
    })
}

pub(crate) fn wait_for_fleet_cli_convergence(
    project_root: &Path,
    mut loaded: LoadedFleetState,
    require_native_drain: bool,
) -> Result<(
    LoadedFleetState,
    bool,
    u64,
    Option<FleetNativeDrainEvidence>,
)> {
    // Start with the command's first observation, before any republish, so a
    // disappearing node or truncated history cannot escape this attempt.
    let timeout = Duration::from_secs(loaded.convergence_timeout_seconds);
    let mut retained_actions = if require_native_drain {
        loaded.state.actions.clone()
    } else {
        Vec::new()
    };
    let mut required_nodes = BTreeSet::new();
    let mut native_drain = if require_native_drain {
        let evidence =
            fleet_native_drain_evidence(&loaded.state, &required_nodes, Utc::now(), timeout)?;
        required_nodes.extend(
            evidence
                .nodes
                .iter()
                .map(|node| (node.zone_id.clone(), node.node_id.clone())),
        );
        Some(evidence)
    } else {
        None
    };
    let outcome = wait_until_fleet_converged_or_timeout(timeout, || {
        let (next, _) = load_fleet_state(project_root)
            .map_err(|err| FleetTransportError::stale_state(err.to_string()))?;
        if !loaded.same_scope(&next) {
            return Err(FleetTransportError::stale_state(if require_native_drain {
                "fleet native drain reconciliation changed its transport, store, or convergence timeout"
            } else {
                "fleet reconciliation changed its transport, store, or convergence timeout"
            }));
        }
        loaded = next;
        if require_native_drain {
            // A later release, compaction, or rewritten snapshot cannot erase
            // an obligation observed by this reconciliation attempt.
            if !loaded.state.actions.starts_with(&retained_actions) {
                return Err(FleetTransportError::stale_state(
                    "fleet native drain reconciliation lost or changed its retained action history",
                ));
            }
            retained_actions.clone_from(&loaded.state.actions);
            let evidence =
                fleet_native_drain_evidence(&loaded.state, &required_nodes, Utc::now(), timeout)?;
            required_nodes.extend(
                evidence
                    .nodes
                    .iter()
                    .map(|node| (node.zone_id.clone(), node.node_id.clone())),
            );
            native_drain = Some(evidence);
        }
        Ok(fleet_snapshot_convergence(&loaded, "all")
            .is_none_or(|convergence| convergence.phase == ConvergencePhase::Converged)
            && native_drain
                .as_ref()
                .is_none_or(|evidence| evidence.complete))
    })
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    Ok((
        loaded,
        outcome.timed_out,
        duration_millis_u64(outcome.elapsed),
        native_drain,
    ))
}

pub(crate) fn fleet_release_convergence_state(
    loaded: &LoadedFleetState,
    zone_id: &str,
    release_action_id: &str,
) -> ConvergenceState {
    let expected_checkpoints = fleet_expected_application_checkpoints(&loaded.state);
    let release_retained = loaded.state.actions.iter().any(|action| {
        action.action_id == release_action_id
            && matches!(&action.action, PersistedFleetAction::Release { zone_id: release_zone, .. } if release_zone == zone_id)
    });
    let stale_ids: BTreeSet<(&str, &str)> = loaded
        .stale_nodes
        .iter()
        .map(|node| (node.zone_id.as_str(), node.node_id.as_str()))
        .collect();
    let relevant_nodes = loaded
        .state
        .nodes
        .iter()
        .filter(|node| node_matches_filter(node, zone_id))
        .collect::<Vec<_>>();
    let total_nodes = u32::try_from(relevant_nodes.len()).unwrap_or(u32::MAX);
    let converged_nodes = u32::try_from(
        relevant_nodes
            .iter()
            .filter(|node| {
                release_retained
                    && node.health == PersistedNodeHealth::Healthy
                    && !stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str()))
                    && node.applied_actions.as_ref().is_some_and(|checkpoint| {
                        expected_checkpoints.get(&node.zone_id) == Some(checkpoint)
                    })
            })
            .count(),
    )
    .unwrap_or(u32::MAX);
    let phase = if total_nodes == 0 || !release_retained {
        ConvergencePhase::Pending
    } else if converged_nodes == total_nodes {
        ConvergencePhase::Converged
    } else if relevant_nodes
        .iter()
        .any(|node| stale_ids.contains(&(node.zone_id.as_str(), node.node_id.as_str())))
    {
        ConvergencePhase::TimedOut
    } else {
        ConvergencePhase::Propagating
    };
    let eta_seconds = match phase {
        ConvergencePhase::Converged => Some(0),
        ConvergencePhase::Pending => None,
        ConvergencePhase::Propagating => Some(total_nodes.saturating_sub(converged_nodes)),
        ConvergencePhase::TimedOut => None,
    };
    let progress_pct = convergence_progress(converged_nodes, total_nodes);

    ConvergenceState {
        converged_nodes,
        total_nodes,
        progress_pct,
        eta_seconds,
        phase,
    }
}

pub(crate) fn fleet_release_converged(
    loaded: &LoadedFleetState,
    zone_id: &str,
    incident_id: &str,
    release_action_id: &str,
) -> bool {
    let incident_cleared = loaded
        .active_incidents
        .iter()
        .all(|incident| incident.zone_id != zone_id || incident.incident_id != incident_id);
    incident_cleared
        && fleet_release_convergence_state(loaded, zone_id, release_action_id).phase
            == ConvergencePhase::Converged
}

pub(crate) fn wait_for_fleet_cli_release_convergence(
    project_root: &Path,
    mut loaded: LoadedFleetState,
    zone_id: &str,
    incident_id: &str,
    release_action_id: &str,
) -> Result<(LoadedFleetState, bool, u64)> {
    let timeout = Duration::from_secs(loaded.convergence_timeout_seconds);
    let outcome = wait_until_fleet_converged_or_timeout(timeout, || {
        let (next, _) = load_fleet_state(project_root)
            .map_err(|err| FleetTransportError::stale_state(err.to_string()))?;
        if !loaded.same_scope(&next) {
            return Err(FleetTransportError::stale_state(
                "fleet release changed its transport, store, or convergence timeout",
            ));
        }
        loaded = next;
        Ok(fleet_release_converged(
            &loaded,
            zone_id,
            incident_id,
            release_action_id,
        ))
    })
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    Ok((
        loaded,
        outcome.timed_out,
        duration_millis_u64(outcome.elapsed),
    ))
}

pub(crate) fn fleet_convergence_verdict(
    timed_out: bool,
    elapsed_ms: u64,
    timeout_seconds: u64,
    convergence: &Option<ConvergenceState>,
) -> &'static str {
    let converged = match convergence {
        Some(convergence) => convergence.phase == ConvergencePhase::Converged,
        None => true,
    };
    fleet_convergence_receipt_verdict(timed_out, elapsed_ms, timeout_seconds, converged)
}

pub(crate) fn build_fleet_convergence_receipt(
    operation_id: &str,
    event_code: &str,
    timed_out: bool,
    elapsed_ms: u64,
    timeout_seconds: u64,
    observation: FleetCliConvergenceObservation,
    signing_material: &Ed25519SigningMaterial,
) -> Result<FleetCliConvergenceReceipt> {
    let FleetCliConvergenceObservation {
        convergence,
        native_session_drain,
    } = observation;
    let schema_version = if native_session_drain.is_some() {
        "franken-node/fleet-convergence-receipt/v2"
    } else {
        "franken-node/fleet-convergence-receipt/v1"
    };
    let verdict = if native_session_drain
        .as_ref()
        .is_some_and(|observation| !observation.evidence.complete)
    {
        "non_converged"
    } else {
        fleet_convergence_verdict(timed_out, elapsed_ms, timeout_seconds, &convergence)
    };
    let payload = FleetCliConvergenceReceiptPayload {
        schema_version: schema_version.to_string(),
        operation_id: operation_id.to_string(),
        event_code: event_code.to_string(),
        completed_at: Utc::now().to_rfc3339(),
        verdict: verdict.to_string(),
        elapsed_ms,
        poll_interval_ms: duration_millis_u64(
            frankenengine_node::control_plane::fleet_transport::FLEET_CONVERGENCE_POLL_INTERVAL,
        ),
        timeout_ms: timeout_seconds.saturating_mul(1_000),
        timed_out,
        convergence,
        native_session_drain,
    };
    let signature = sign_fleet_convergence_receipt_payload(
        &payload,
        &signing_material.signing_key,
        signing_material.source,
        "fleet-control-plane",
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    Ok(FleetCliConvergenceReceipt { payload, signature })
}

pub(crate) fn fleet_action_report(
    loaded: &LoadedFleetState,
    requested_zone: &str,
    action: FleetActionResult,
    convergence_receipt: Option<FleetCliConvergenceReceipt>,
) -> Result<FleetCliActionReport> {
    // Keep the report and its signed convergence receipt on the same observed
    // snapshot. A later publication must not be attached to an earlier proof.
    let status = fleet_status_from_loaded_state(loaded, requested_zone);
    Ok(FleetCliActionReport {
        schema_version: FLEET_CLI_ACTION_SCHEMA_VERSION,
        transport: loaded.transport_kind.label(),
        live_control_plane: loaded.transport_kind.live(),
        activated_source: loaded.transport_kind.activated_source(),
        control_plane_url: loaded.control_plane_url.clone(),
        action,
        convergence_receipt,
        status,
        state_dir: loaded.state_dir.clone(),
        convergence_timeout_seconds: loaded.convergence_timeout_seconds,
        stale_nodes: loaded.stale_nodes.clone(),
        active_incidents: loaded.active_incidents.clone(),
        state: loaded.state.clone(),
    })
}

/// `--screen` width: the terminal's `COLUMNS`, else the screen default.
pub(crate) fn operator_screen_width() -> u16 {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|columns| columns.trim().parse::<u16>().ok())
        .unwrap_or(tools::operator_screens::DEFAULT_SCREEN_WIDTH)
}

pub(crate) fn serde_label<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(ToString::to_string))
        .unwrap_or_default()
}

/// The fleet screen shows the same report `fleet status` prints: the zone
/// summary, every node heartbeat in the zone, and pending convergences.
pub(crate) fn fleet_screen_model(
    report: &FleetCliStatusReport,
) -> tools::operator_screens::FleetScreenModel {
    use tools::operator_screens::{FleetScreenConvergence, FleetScreenModel, FleetScreenNode};
    let zone = &report.status.zone_id;
    FleetScreenModel {
        zone_id: zone.clone(),
        transport: report.transport.to_string(),
        live_control_plane: report.live_control_plane,
        control_plane_url: report.control_plane_url.clone(),
        activated: report.status.activated,
        healthy_nodes: report.status.healthy_nodes,
        total_nodes: report.status.total_nodes,
        active_quarantines: report.status.active_quarantines,
        active_revocations: report.status.active_revocations,
        nodes: report
            .state
            .nodes
            .iter()
            .filter(|node| zone_matches_filter(&node.zone_id, zone))
            .map(|node| FleetScreenNode {
                node_id: node.node_id.clone(),
                zone_id: node.zone_id.clone(),
                health: serde_label(&node.health),
                quarantine_version: node.quarantine_version,
                last_seen: node
                    .last_seen
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            })
            .collect(),
        convergences: report
            .active_incidents
            .iter()
            .filter(|incident| zone_matches_filter(&incident.zone_id, zone))
            .map(|incident| FleetScreenConvergence {
                incident_id: incident.incident_id.clone(),
                target_kind: serde_label(&incident.target_kind),
                target: incident.target_id.clone(),
                progress_pct: incident.convergence.progress_pct,
            })
            .collect(),
    }
}

pub(crate) fn doctor_screen_model(
    report: &DoctorReport,
) -> tools::operator_screens::DoctorScreenModel {
    tools::operator_screens::DoctorScreenModel {
        overall_status: report.overall_status.as_str().to_string(),
        profile: report.selected_profile.clone(),
        checks: report
            .checks
            .iter()
            .map(|check| tools::operator_screens::DoctorScreenCheck {
                status: check.status.as_str().to_string(),
                code: check.code.clone(),
                scope: check.scope.clone(),
                message: check.message.clone(),
            })
            .collect(),
    }
}

pub(crate) fn emit_fleet_status_report(
    report: &FleetCliStatusReport,
    json: bool,
    verbose: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        let kind = if report.live_control_plane {
            FleetTransportKind::Http
        } else {
            FleetTransportKind::File
        };
        println!(
            "{}",
            render_fleet_status_human(&report.status, verbose, kind)
        );
        for node in report
            .state
            .nodes
            .iter()
            .filter(|node| node_matches_filter(node, &report.status.zone_id))
        {
            if let Some(line) = render_fleet_native_drain_human(node) {
                println!("{line}");
            }
        }
    }
    Ok(())
}

pub(crate) fn emit_fleet_node_report(report: &FleetCliNodeReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        println!("{}", render_fleet_node_human(report));
    }
    Ok(())
}

pub(crate) fn emit_fleet_action_report(report: &FleetCliActionReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        let kind = if report.live_control_plane {
            FleetTransportKind::Http
        } else {
            FleetTransportKind::File
        };
        let mut rendered = render_fleet_action_human(&report.action, kind);
        if let Some(receipt) = &report.convergence_receipt {
            rendered.push_str(&format!(
                "\n  convergence_receipt_elapsed_ms={} timed_out={}",
                receipt.payload.elapsed_ms, receipt.payload.timed_out
            ));
            if let Some(observation) = &receipt.payload.native_session_drain {
                let evidence = &observation.evidence;
                rendered.push_str(&format!(
                    "\n  required_native_drains_complete={} observed_nodes={} fleet_quiescence_certified={}",
                    evidence.complete,
                    evidence.nodes.len(),
                    evidence.fleet_quiescence_certified,
                ));
            }
        }
        for node in report
            .state
            .nodes
            .iter()
            .filter(|node| node_matches_filter(node, &report.status.zone_id))
        {
            if let Some(line) = render_fleet_native_drain_human(node) {
                rendered.push('\n');
                rendered.push_str(&line);
            }
        }
        println!("{rendered}");
    }
    Ok(())
}

pub(crate) fn next_quarantine_version(state: &FleetSharedState, zone_id: &str) -> u64 {
    state
        .actions
        .iter()
        .filter_map(|record| match &record.action {
            PersistedFleetAction::Quarantine {
                zone_id: action_zone,
                quarantine_version,
                ..
            } if action_zone == zone_id => Some(*quarantine_version),
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

pub(crate) fn append_trust_quarantine_action(
    project_root: &Path,
    artifact: &str,
    affected_cards: usize,
) -> Result<(String, FleetTransportKind, Option<String>)> {
    // The same transport fleet commands use: the local durable store, or the
    // live coordinator when `[fleet] control_plane_url` is configured, so a
    // quarantine issued on one node reaches every agent polling it.
    let (loaded, mut transport) = load_fleet_state(project_root)?;

    let operation_id = fleet_operation_id("quarantine");
    let incident_id = format!("inc-{operation_id}");
    let now = Utc::now();
    let quarantine_version = next_quarantine_version(&loaded.state, "all");
    transport
        .publish_action(&PersistedFleetActionRecord {
            action_id: operation_id,
            emitted_at: now,
            action: PersistedFleetAction::Quarantine {
                zone_id: "all".to_string(),
                incident_id: incident_id.clone(),
                target_id: artifact.to_string(),
                target_kind: PersistedFleetTargetKind::Artifact,
                reason: format!("manual trust quarantine via CLI; affected_cards={affected_cards}"),
                quarantine_version,
            },
        })
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    Ok((incident_id, transport.kind(), loaded.control_plane_url))
}

#[derive(Debug, Clone)]
pub struct FleetStatusPresentationModel {
    pub zone_id: String,
    pub transport: String,
    pub live_control_plane: bool,
    pub activated_source: String,
    pub activated: bool,
    pub active_quarantines: u32,
    pub active_revocations: u32,
    pub healthy_nodes: u32,
    pub total_nodes: u32,
    pub pending_convergences: Vec<String>,
    pub verbose_convergences: Vec<String>,
    pub verbose: bool,
}

pub struct FleetStatusPresentationView;

impl FleetStatusPresentationView {
    pub fn render(model: &FleetStatusPresentationModel) -> String {
        eprintln!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event_code": "FRANKENTUI_RENDER_COMPLETED",
                "surface": "fleet_status",
                "zone_id": model.zone_id,
                "healthy_nodes": model.healthy_nodes,
                "total_nodes": model.total_nodes,
                "verbose": model.verbose,
                "charter_status": "frankentui_presentation_model_rendered",
            }))
            .unwrap_or_default()
        );

        let mut lines = vec![
            format!("fleet status: zone={}", model.zone_id),
            format!(
                "  transport={} live_control_plane={} activated_source={}",
                model.transport, model.live_control_plane, model.activated_source
            ),
            format!("  activated={}", model.activated),
            format!(
                "  quarantines={} revocations={}",
                model.active_quarantines, model.active_revocations
            ),
            format!(
                "  healthy_nodes={}/{}",
                model.healthy_nodes, model.total_nodes
            ),
        ];

        lines.push(format!(
            "  pending_convergences={}",
            model.pending_convergences.len()
        ));

        if !model.pending_convergences.is_empty() {
            let summary = model.pending_convergences.join(", ");
            lines.push(format!("  convergence={summary}"));
        }

        if model.verbose {
            for line in &model.verbose_convergences {
                lines.push(format!("  {line}"));
            }
        }

        let raw = lines.join("\n");
        render_operator_surface_with_frankentui("fleet_status_surface", &raw)
    }
}

pub(crate) fn render_fleet_status_human(
    status: &FleetStatus,
    verbose: bool,
    kind: FleetTransportKind,
) -> String {
    let pending_convergences = status
        .pending_convergences
        .iter()
        .map(|convergence| {
            format!(
                "{}/{} ({}%) {:?}",
                convergence.converged_nodes,
                convergence.total_nodes,
                convergence.progress_pct,
                convergence.phase
            )
        })
        .collect();

    let verbose_convergences = if verbose {
        status
            .pending_convergences
            .iter()
            .enumerate()
            .map(|(index, convergence)| {
                format!(
                    "convergence[{index}]={}/{} ({}%) phase={:?} eta_seconds={:?}",
                    convergence.converged_nodes,
                    convergence.total_nodes,
                    convergence.progress_pct,
                    convergence.phase,
                    convergence.eta_seconds
                )
            })
            .collect()
    } else {
        Vec::new()
    };

    let model = FleetStatusPresentationModel {
        zone_id: status.zone_id.clone(),
        transport: kind.label().to_string(),
        live_control_plane: kind.live(),
        activated_source: kind.activated_source().to_string(),
        activated: status.activated,
        active_quarantines: status.active_quarantines,
        active_revocations: status.active_revocations,
        healthy_nodes: status.healthy_nodes,
        total_nodes: status.total_nodes,
        pending_convergences,
        verbose_convergences,
        verbose,
    };

    FleetStatusPresentationView::render(&model)
}

pub(crate) fn render_fleet_native_drain_human(node: &PersistedNodeStatus) -> Option<String> {
    node.native_session_drain.as_ref().map(|drain| {
        format!(
            "  local_native_drain node={} zone={} state={:?} actions={} admitted={} terminal={} pending={} indeterminate={} admission_fenced={}",
            node.node_id,
            node.zone_id,
            drain.state(),
            drain.applied_actions.action_count,
            drain.admitted_sessions,
            drain.terminal_sessions,
            drain.pending_sessions,
            drain.indeterminate_sessions,
            drain.fence_held,
        )
    })
}

pub(crate) fn render_fleet_node_human(report: &FleetCliNodeReport) -> String {
    let node = &report.node;
    let mut lines = vec![
        format!("fleet node: id={} zone={}", node.node_id, node.zone_id),
        format!("  health={:?} stale={}", node.health, report.stale),
        format!("  quarantine_version={}", node.quarantine_version),
        format!("  last_seen={}", node.last_seen.to_rfc3339()),
        format!(
            "  zone_quarantines={} healthy_nodes={}/{}",
            report.zone_status.active_quarantines,
            report.zone_status.healthy_nodes,
            report.zone_status.total_nodes
        ),
        format!(
            "  zone_pending_convergences={}",
            report.zone_status.pending_convergences.len()
        ),
    ];
    if !report.zone_active_incidents.is_empty() {
        let incidents = report
            .zone_active_incidents
            .iter()
            .map(|incident| incident.incident_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("  active_incidents={incidents}"));
    }
    if let Some(line) = render_fleet_native_drain_human(node) {
        lines.push(line);
    }
    lines.push(format!(
        "  transport={} live_control_plane={} activated_source={}",
        report.transport, report.live_control_plane, report.activated_source
    ));
    lines.join("\n")
}

pub(crate) fn render_fleet_action_human(
    action: &FleetActionResult,
    kind: FleetTransportKind,
) -> String {
    let mut lines = vec![
        format!(
            "fleet action: type={} operation_id={}",
            action.action_type, action.operation_id
        ),
        format!("  success={}", action.success),
        format!("  event_code={}", action.event_code),
        format!(
            "  receipt_id={} issuer={} zone={}",
            action.receipt.receipt_id, action.receipt.issuer, action.receipt.zone_id
        ),
    ];

    if let Some(convergence) = &action.convergence {
        lines.push(format!(
            "  convergence={}/{} ({}%) phase={:?} eta_seconds={:?}",
            convergence.converged_nodes,
            convergence.total_nodes,
            convergence.progress_pct,
            convergence.phase,
            convergence.eta_seconds
        ));
    }
    lines.push(format!(
        "  transport={} live_control_plane={} activated_source={}",
        kind.label(),
        kind.live(),
        kind.activated_source()
    ));
    lines.join("\n")
}

pub(crate) fn dispatch_fleet_command(sub: FleetCommand) -> Result<()> {
    match sub {
        FleetCommand::Status(args) => {
            let zone_id = args.zone.unwrap_or_else(|| "all".to_string());
            let report = match fleet_status_report(Path::new("."), &zone_id) {
                Ok(report) => report,
                Err(err) => return fleet_fail("fleet.status", args.json, err),
            };
            if args.screen {
                println!(
                    "{}",
                    tools::operator_screens::render_fleet_screen(
                        &fleet_screen_model(&report),
                        operator_screen_width(),
                    )
                );
            } else if let Err(err) = emit_fleet_status_report(&report, args.json, args.verbose) {
                return fleet_fail("fleet.status", args.json, err);
            }
        }
        FleetCommand::Sessions(args) => {
            if let Err(err) = handle_fleet_sessions(&args) {
                return fleet_fail("fleet.sessions", args.json, err);
            }
        }
        FleetCommand::Hold(args) => {
            let request = FleetMaintenanceRequest::Hold {
                zone: &args.zone,
                reason: &args.reason,
                id: args.id.as_deref(),
            };
            if let Err(err) = handle_fleet_maintenance(request, args.wait, args.json) {
                return fleet_fail("fleet.hold", args.json, err);
            }
        }
        FleetCommand::CertifyQuiescence(args) => {
            if let Err(error) = handle_fleet_certify_quiescence(&args) {
                return fleet_fail("fleet.certify-quiescence", args.json, error);
            }
        }
        FleetCommand::ExportEpoch(args) => {
            if let Err(error) = handle_fleet_export_epoch(&args) {
                return fleet_fail("fleet.export-epoch", args.json, error);
            }
        }
        FleetCommand::Resume(args) => {
            let request = FleetMaintenanceRequest::Resume {
                hold: &args.hold,
                reason: args.reason.as_deref(),
            };
            if let Err(err) = handle_fleet_maintenance(request, args.wait, args.json) {
                return fleet_fail("fleet.resume", args.json, err);
            }
        }
        FleetCommand::Describe(args) => {
            if args.node_id.trim().is_empty() {
                return fleet_fail(
                    "fleet.describe",
                    args.json,
                    "`fleet describe` requires a node id",
                );
            }
            let report =
                match fleet_describe_report(Path::new("."), &args.node_id, args.zone.as_deref()) {
                    Ok(report) => report,
                    Err(err) => return fleet_fail("fleet.describe", args.json, err),
                };
            if let Err(err) = emit_fleet_node_report(&report, args.json) {
                return fleet_fail("fleet.describe", args.json, err);
            }
        }
        FleetCommand::Release(args) => {
            if args.incident.trim().is_empty() {
                return fleet_fail(
                    "fleet.release",
                    args.json,
                    "`fleet release` requires --incident",
                );
            }
            if let Some(zone) = args.zone.as_deref()
                && let Err(err) = control_plane::fleet_transport::validate_zone_id(zone)
            {
                return fleet_fail("fleet.release", args.json, err);
            }
            let identity = fleet_cli_identity();
            let trace = fleet_cli_trace("trace-cli-fleet-release");
            let (loaded, mut transport) = match load_fleet_state(Path::new(".")) {
                Ok(loaded) => loaded,
                Err(err) => return fleet_fail("fleet.release", args.json, err),
            };
            let matching_incidents = loaded
                .active_incidents
                .iter()
                .filter(|incident| {
                    incident.incident_id == args.incident
                        && args
                            .zone
                            .as_ref()
                            .is_none_or(|zone| incident.zone_id == *zone)
                })
                .cloned()
                .collect::<Vec<_>>();
            let incident = match matching_incidents.as_slice() {
                [incident] => incident.clone(),
                [] => {
                    return fleet_fail(
                        "fleet.release",
                        args.json,
                        match args.zone.as_deref() {
                            Some(zone) => {
                                format!("incident `{}` not found in zone `{zone}`", args.incident)
                            }
                            None => format!("incident `{}` not found", args.incident),
                        },
                    );
                }
                _ => {
                    return fleet_fail(
                        "fleet.release",
                        args.json,
                        format!(
                            "incident `{}` exists in multiple zones; select its exact scope with --zone",
                            args.incident
                        ),
                    );
                }
            };
            let fleet_signing_material = match load_fleet_signing_material() {
                Ok(material) => material,
                Err(err) => return fleet_fail("fleet.release", args.json, err),
            };
            let operation_id = fleet_operation_id("release");
            let release_emitted_at = Utc::now();
            let issued_at = release_emitted_at.to_rfc3339();
            if let Err(err) = transport.publish_action(&PersistedFleetActionRecord {
                action_id: operation_id.clone(),
                emitted_at: release_emitted_at,
                action: PersistedFleetAction::Release {
                    zone_id: incident.zone_id.clone(),
                    incident_id: incident.incident_id.clone(),
                    reason: Some("manual release via fleet CLI".to_string()),
                },
            }) {
                return fleet_fail("fleet.release", args.json, err.to_string());
            }
            drop(transport);
            let (converged_state, timed_out, elapsed_ms) =
                match wait_for_fleet_cli_release_convergence(
                    Path::new("."),
                    loaded,
                    &incident.zone_id,
                    &incident.incident_id,
                    &operation_id,
                ) {
                    Ok(result) => result,
                    Err(err) => return fleet_fail("fleet.release", args.json, err),
                };
            let convergence =
                fleet_release_convergence_state(&converged_state, &incident.zone_id, &operation_id);
            if timed_out {
                return fleet_fail(
                    "fleet.release",
                    args.json,
                    format!(
                        "fleet release convergence timed out after {}s for incident `{}`",
                        converged_state.convergence_timeout_seconds, incident.incident_id
                    ),
                );
            }
            let report = match fleet_action_report(
                &converged_state,
                &incident.zone_id,
                FleetActionResult {
                    operation_id: operation_id.clone(),
                    action_type: "release".to_string(),
                    success: true,
                    receipt: build_fleet_decision_receipt(
                        &operation_id,
                        &identity.principal,
                        &incident.zone_id,
                        &issued_at,
                        DecisionReceiptPayload::release(
                            &incident.incident_id,
                            &incident.zone_id,
                            "manual release via fleet CLI",
                        ),
                        &fleet_signing_material,
                    ),
                    convergence: Some(convergence.clone()),
                    trace_id: trace.trace_id.clone(),
                    event_code: FLEET_RELEASED.to_string(),
                },
                Some(
                    match build_fleet_convergence_receipt(
                        &operation_id,
                        FLEET_RELEASED,
                        timed_out,
                        elapsed_ms,
                        converged_state.convergence_timeout_seconds,
                        FleetCliConvergenceObservation {
                            convergence: Some(convergence),
                            native_session_drain: None,
                        },
                        &fleet_signing_material,
                    ) {
                        Ok(receipt) => receipt,
                        Err(err) => return fleet_fail("fleet.release", args.json, err),
                    },
                ),
            ) {
                Ok(report) => report,
                Err(err) => return fleet_fail("fleet.release", args.json, err),
            };
            let state_dir = &report.state_dir;
            // Fleet decisions are recorded beside the fleet state (the
            // project's `.franken-node/state/` for the default layout).
            let _ = record_trust_decision_evidence(
                state_dir.parent().unwrap_or(state_dir),
                &format!("fleet-release:{operation_id}"),
                observability::evidence_ledger::DecisionKind::Release,
                serde_json::json!({
                    "action": "fleet_release",
                    "operation_id": operation_id,
                    "incident_id": incident.incident_id,
                    "zone_id": incident.zone_id,
                    "transport": report.transport,
                    "live_control_plane": report.live_control_plane,
                    "activated_source": report.activated_source,
                    "control_plane_url": report.control_plane_url,
                    "trace_id": trace.trace_id,
                }),
            );
            if let Err(err) = emit_fleet_action_report(&report, args.json) {
                return fleet_fail("fleet.release", args.json, err);
            }
        }
        FleetCommand::Reconcile(args) => {
            let identity = fleet_cli_identity();
            let trace = fleet_cli_trace("trace-cli-fleet-reconcile");
            let (loaded, mut transport) = match load_fleet_state(Path::new(".")) {
                Ok(loaded) => loaded,
                Err(err) => return fleet_fail("fleet.reconcile", args.json, err),
            };
            if !loaded.stale_nodes.is_empty() && !loaded.active_incidents.is_empty() {
                let republished_at = Utc::now();
                for incident in &loaded.active_incidents {
                    if let Err(err) = transport.publish_action(&PersistedFleetActionRecord {
                        action_id: fleet_operation_id("reconcile-republish"),
                        emitted_at: republished_at,
                        action: PersistedFleetAction::Quarantine {
                            zone_id: incident.zone_id.clone(),
                            incident_id: incident.incident_id.clone(),
                            target_id: incident.target_id.clone(),
                            target_kind: incident.target_kind,
                            reason: incident.reason.clone(),
                            quarantine_version: incident.quarantine_version,
                        },
                    }) {
                        return fleet_fail("fleet.reconcile", args.json, err.to_string());
                    }
                }
            }

            drop(transport);
            let operation_id = fleet_operation_id("reconcile");
            let (converged_state, timed_out, elapsed_ms, native_drain) =
                match wait_for_fleet_cli_convergence(
                    Path::new("."),
                    loaded,
                    args.require_native_drain,
                ) {
                    Ok(result) => result,
                    Err(err) => return fleet_fail("fleet.reconcile", args.json, err),
                };
            let convergence = fleet_snapshot_convergence(&converged_state, "all");
            let fleet_signing_material = match load_fleet_signing_material() {
                Ok(material) => material,
                Err(err) => return fleet_fail("fleet.reconcile", args.json, err),
            };
            let issued_at = Utc::now().to_rfc3339();
            if timed_out {
                return fleet_fail(
                    "fleet.reconcile",
                    args.json,
                    format!(
                        "fleet reconcile convergence timed out after {}s{}",
                        converged_state.convergence_timeout_seconds,
                        if args.require_native_drain {
                            "; fresh completed native-session drain observations are required; inspect fleet status --json for missing, pending, or indeterminate populations"
                        } else {
                            ""
                        }
                    ),
                );
            }
            let convergence_receipt = match build_fleet_convergence_receipt(
                &operation_id,
                FLEET_RECONCILE_COMPLETED,
                timed_out,
                elapsed_ms,
                converged_state.convergence_timeout_seconds,
                FleetCliConvergenceObservation {
                    convergence: convergence.clone(),
                    native_session_drain: native_drain.map(|evidence| {
                        FleetCliNativeDrainObservation {
                            transport: converged_state.transport_kind.label(),
                            control_plane_url: converged_state.control_plane_url.clone(),
                            state_dir: matches!(
                                converged_state.transport_kind,
                                FleetTransportKind::File
                            )
                            .then(|| converged_state.state_dir.clone()),
                            evidence,
                        }
                    }),
                },
                &fleet_signing_material,
            ) {
                Ok(receipt) => receipt,
                Err(err) => return fleet_fail("fleet.reconcile", args.json, err),
            };
            let report = match fleet_action_report(
                &converged_state,
                "all",
                FleetActionResult {
                    operation_id: operation_id.clone(),
                    action_type: "reconcile".to_string(),
                    success: true,
                    receipt: build_fleet_decision_receipt(
                        &operation_id,
                        &identity.principal,
                        "all",
                        &issued_at,
                        DecisionReceiptPayload::reconcile(),
                        &fleet_signing_material,
                    ),
                    convergence: convergence.clone(),
                    trace_id: trace.trace_id.clone(),
                    event_code: FLEET_RECONCILE_COMPLETED.to_string(),
                },
                Some(convergence_receipt),
            ) {
                Ok(report) => report,
                Err(err) => return fleet_fail("fleet.reconcile", args.json, err),
            };
            if let Err(err) = emit_fleet_action_report(&report, args.json) {
                return fleet_fail("fleet.reconcile", args.json, err);
            }
        }
        FleetCommand::Policy(command) => match command {
            cli::FleetPolicyCommand::Publish(args) => {
                if let Err(error) = run_fleet_policy_publish(&args) {
                    return fleet_fail("fleet.policy.publish", args.json, error);
                }
            }
            cli::FleetPolicyCommand::Rollout(args) => {
                if let Err(error) = run_fleet_policy_rollout(&args) {
                    return fleet_fail("fleet.policy.rollout", args.json, error);
                }
            }
            cli::FleetPolicyCommand::Status(args) => {
                if let Err(error) = run_fleet_policy_status(&args) {
                    return fleet_fail("fleet.policy.status", args.json, error);
                }
            }
        },
        FleetCommand::Agent(args) => {
            if let Err(err) = run_fleet_agent(&args) {
                return fleet_fail("fleet.agent", args.json, err);
            }
        }
        FleetCommand::Serve(args) => {
            if let Err(err) = run_fleet_serve(&args) {
                return fleet_fail("fleet.serve", args.json, err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod fleet_command_tests {
    use super::*;
    use crate::api::fleet_quarantine::{ConvergencePhase, ConvergenceState, DecisionReceipt};

    #[test]
    fn fleet_cli_identity_has_operator_and_admin_roles() {
        let identity = fleet_cli_identity();
        assert_eq!(identity.principal, "cli-fleet-operator");
        assert_eq!(identity.method, AuthMethod::MtlsClientCert);
        assert!(identity.roles.iter().any(|role| role == "fleet-admin"));
        assert!(identity.roles.iter().any(|role| role == "operator"));
    }

    #[test]
    fn fleet_cli_trace_uses_supplied_trace_id() {
        let trace = fleet_cli_trace("trace-test-fleet");
        assert_eq!(trace.trace_id, "trace-test-fleet");
        assert_eq!(trace.trace_flags, 1);
    }

    #[test]
    fn fleet_status_render_includes_activation_and_counts() {
        let status = FleetStatus {
            zone_id: "zone-1".to_string(),
            active_quarantines: 2,
            active_revocations: 1,
            healthy_nodes: 9,
            total_nodes: 10,
            activated: false,
            pending_convergences: Vec::new(),
        };
        let rendered = render_fleet_status_human(&status, true, FleetTransportKind::File);
        assert!(rendered.contains("fleet status: zone=zone-1"));
        assert!(rendered.contains("activated=false"));
        assert!(rendered.contains(
            "transport=file live_control_plane=false activated_source=file_transport_not_live"
        ));
        assert!(rendered.contains("quarantines=2 revocations=1"));
        assert!(rendered.contains("healthy_nodes=9/10"));
        assert!(rendered.contains("pending_convergences=0"));
    }

    #[test]
    fn fleet_action_render_includes_convergence_details() {
        let action = FleetActionResult {
            operation_id: "fleet-op-7".to_string(),
            action_type: "reconcile".to_string(),
            success: true,
            receipt: DecisionReceipt {
                operation_id: "fleet-op-7".to_string(),
                receipt_id: "rcpt-7".to_string(),
                issuer: "cli-fleet-operator".to_string(),
                issued_at: "2026-02-25T00:00:00Z".to_string(),
                zone_id: "all".to_string(),
                payload_hash: canonical_decision_receipt_payload_hash(
                    "fleet-op-7",
                    "cli-fleet-operator",
                    "all",
                    "2026-02-25T00:00:00Z",
                    &DecisionReceiptPayload::reconcile(),
                ),
                decision_payload: DecisionReceiptPayload::reconcile(),
                signature: None,
            },
            convergence: Some(ConvergenceState {
                converged_nodes: 4,
                total_nodes: 5,
                progress_pct: 80,
                eta_seconds: Some(5),
                phase: ConvergencePhase::Propagating,
            }),
            trace_id: "trace-fleet".to_string(),
            event_code: "FLEET-005".to_string(),
        };
        let rendered = render_fleet_action_human(&action, FleetTransportKind::File);
        assert!(rendered.contains("fleet action: type=reconcile operation_id=fleet-op-7"));
        assert!(rendered.contains("success=true"));
        assert!(rendered.contains("event_code=FLEET-005"));
        assert!(rendered.contains("convergence=4/5 (80%)"));
        assert!(rendered.contains(
            "transport=file live_control_plane=false activated_source=file_transport_not_live"
        ));
    }

    #[test]
    fn derive_active_fleet_incidents_excludes_released_incidents() {
        let mut state = FleetSharedState {
            schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA.to_string(),
            actions: vec![
                PersistedFleetActionRecord {
                    action_id: "fleet-op-q1".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-q1".to_string(),
                        target_id: "sha256:q1".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "quarantine-1".to_string(),
                        quarantine_version: 3,
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-q2".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:05:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-q2".to_string(),
                        target_id: "sha256:q2".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "quarantine-2".to_string(),
                        quarantine_version: 4,
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-release".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:06:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Release {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-q1".to_string(),
                        reason: Some("resolved".to_string()),
                    },
                },
            ],
            nodes: vec![PersistedNodeStatus {
                zone_id: "prod".to_string(),
                node_id: "node-1".to_string(),
                last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:06:30Z")
                    .expect("timestamp")
                    .with_timezone(&Utc),
                quarantine_version: 4,
                health: PersistedNodeHealth::Healthy,
                applied_actions: None,
                native_session_drain: None,
            }],
        };

        let incidents = derive_active_fleet_incidents(&state, &[]);
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].incident_id, "inc-q2");
        assert_eq!(incidents[0].convergence.progress_pct, 0);
        state.nodes[0].applied_actions = Some(
            control_plane::fleet_transport::fleet_application_checkpoint(&state.actions, "prod")
                .expect("application checkpoint"),
        );
        let incidents = derive_active_fleet_incidents(&state, &[]);
        assert_eq!(incidents[0].convergence.progress_pct, 100);
    }

    #[test]
    fn fleet_snapshot_staleness_includes_exact_boundary_and_preserves_zone_identity() {
        let now = DateTime::parse_from_rfc3339("2026-04-06T01:08:30Z")
            .expect("timestamp")
            .with_timezone(&Utc);
        let last_seen = now - chrono::TimeDelta::seconds(120);
        let node = |zone: &str, id: &str, last_seen| PersistedNodeStatus {
            zone_id: zone.to_string(),
            node_id: id.to_string(),
            last_seen,
            quarantine_version: 0,
            health: PersistedNodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        };
        let mut state = FleetSharedState {
            schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA.to_string(),
            nodes: Vec::new(),
            actions: Vec::new(),
        };
        let threshold = Duration::from_secs(120);
        let empty = stale_snapshot_nodes(&state, now, threshold).expect("empty snapshot");
        assert!(empty.is_empty());
        assert!(stale_snapshot_nodes(&state, now, Duration::MAX).is_err());
        state.nodes = vec![
            node("dev", "worker-b", last_seen),
            node(
                "prod",
                "worker-a",
                last_seen - chrono::TimeDelta::seconds(1),
            ),
            node("prod", "worker-b", last_seen),
            node(
                "prod",
                "worker-c",
                last_seen + chrono::TimeDelta::nanoseconds(1),
            ),
            node("prod", "worker-d", now + chrono::TimeDelta::seconds(1)),
        ];
        let stale = stale_snapshot_nodes(&state, now, threshold).expect("stale nodes");
        let identities: Vec<_> = stale
            .iter()
            .map(|node| (node.zone_id.as_str(), node.node_id.as_str()))
            .collect();
        assert_eq!(
            identities,
            [
                ("prod", "worker-a"),
                ("dev", "worker-b"),
                ("prod", "worker-b")
            ]
        );
        assert_eq!(state.nodes.len(), 5);
        assert_eq!(state.nodes[0].node_id, "worker-b");
    }

    #[test]
    fn fleet_convergence_requires_the_same_store_and_timeout_across_polls() {
        let initial = LoadedFleetState {
            state_dir: PathBuf::from("fleet"),
            convergence_timeout_seconds: 120,
            state: FleetSharedState {
                schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA
                    .to_string(),
                nodes: Vec::new(),
                actions: Vec::new(),
            },
            stale_nodes: Vec::new(),
            active_incidents: Vec::new(),
            transport_kind: FleetTransportKind::Http,
            control_plane_url: Some("http://127.0.0.1:8080".to_string()),
        };
        let mut next = initial.clone();
        assert!(initial.same_scope(&next));
        next.convergence_timeout_seconds = 121;
        assert!(!initial.same_scope(&next));
        next = initial.clone();
        next.state_dir.push("another");
        assert!(!initial.same_scope(&next));
        next = initial.clone();
        next.control_plane_url = Some("http://127.0.0.1:8081".to_string());
        assert!(!initial.same_scope(&next));
        next = initial.clone();
        next.transport_kind = FleetTransportKind::File;
        assert!(!initial.same_scope(&next));
    }

    #[test]
    fn fleet_status_from_loaded_state_uses_real_shared_state_counts() {
        let mut loaded = LoadedFleetState {
            state_dir: PathBuf::from("/tmp/fleet"),
            convergence_timeout_seconds: 120,
            state: FleetSharedState {
                schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA
                    .to_string(),
                actions: vec![PersistedFleetActionRecord {
                    action_id: "status-quarantine".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:05:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-q2".to_string(),
                        target_id: "sha256:q2".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "quarantine-2".to_string(),
                        quarantine_version: 4,
                    },
                }],
                nodes: vec![
                    PersistedNodeStatus {
                        zone_id: "prod".to_string(),
                        node_id: "node-1".to_string(),
                        last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:06:30Z")
                            .expect("timestamp")
                            .with_timezone(&Utc),
                        quarantine_version: 4,
                        health: PersistedNodeHealth::Healthy,
                        applied_actions: None,
                        native_session_drain: None,
                    },
                    PersistedNodeStatus {
                        zone_id: "prod".to_string(),
                        node_id: "node-2".to_string(),
                        last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                            .expect("timestamp")
                            .with_timezone(&Utc),
                        quarantine_version: 1,
                        health: PersistedNodeHealth::Degraded,
                        applied_actions: None,
                        native_session_drain: None,
                    },
                ],
            },
            stale_nodes: vec![PersistedNodeStatus {
                zone_id: "prod".to_string(),
                node_id: "node-2".to_string(),
                last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                    .expect("timestamp")
                    .with_timezone(&Utc),
                quarantine_version: 1,
                health: PersistedNodeHealth::Degraded,
                applied_actions: None,
                native_session_drain: None,
            }],
            active_incidents: Vec::new(),
            transport_kind: FleetTransportKind::File,
            control_plane_url: None,
        };
        loaded.state.nodes[0].applied_actions = Some(
            control_plane::fleet_transport::fleet_application_checkpoint(
                &loaded.state.actions,
                "prod",
            )
            .expect("status checkpoint"),
        );
        loaded.active_incidents = derive_active_fleet_incidents(&loaded.state, &loaded.stale_nodes);

        let status = fleet_status_from_loaded_state(&loaded, "prod");
        assert!(!status.activated);
        assert_eq!(status.active_quarantines, 1);
        assert_eq!(status.healthy_nodes, 1);
        assert_eq!(status.total_nodes, 2);
        assert_eq!(status.pending_convergences.len(), 1);
        assert_eq!(status.pending_convergences[0].progress_pct, 50);
        assert_eq!(
            status.pending_convergences[0].phase,
            ConvergencePhase::TimedOut
        );
    }

    #[test]
    #[cfg(feature = "control-plane")]
    fn fleet_status_counts_revoke_actions_by_zone() {
        let revoke_record = |action_id: &str, zone_id: &str| PersistedFleetActionRecord {
            action_id: action_id.to_string(),
            emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                .expect("timestamp")
                .with_timezone(&Utc),
            action: PersistedFleetAction::Revoke {
                extension_id: format!("npm:@acme/{action_id}"),
                scope: PersistedRevocationScope {
                    zone_id: zone_id.to_string(),
                    tenant_id: None,
                    severity: PersistedRevocationSeverity::Mandatory,
                    reason: "publisher key compromised".to_string(),
                },
            },
        };
        let loaded = LoadedFleetState {
            state_dir: PathBuf::from("/tmp/fleet"),
            convergence_timeout_seconds: 120,
            state: FleetSharedState {
                schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA
                    .to_string(),
                actions: vec![
                    revoke_record("fleet-op-prod-revoke", "prod"),
                    revoke_record("fleet-op-staging-revoke", "staging"),
                ],
                nodes: Vec::new(),
            },
            stale_nodes: Vec::new(),
            active_incidents: Vec::new(),
            transport_kind: FleetTransportKind::File,
            control_plane_url: None,
        };

        let prod_status = fleet_status_from_loaded_state(&loaded, "prod");
        assert_eq!(prod_status.active_revocations, 1);
        let all_status = fleet_status_from_loaded_state(&loaded, "all");
        assert_eq!(all_status.active_revocations, 2);
    }

    #[test]
    fn fleet_zone_filters_match_all_and_exact_zones_only() {
        assert!(zone_matches_filter("prod", "all"));
        assert!(zone_matches_filter("all", "prod"));
        assert!(zone_matches_filter("prod", "prod"));
        assert!(!zone_matches_filter("prod", "staging"));

        let node = PersistedNodeStatus {
            zone_id: "prod".to_string(),
            node_id: "node-1".to_string(),
            last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                .expect("timestamp")
                .with_timezone(&Utc),
            quarantine_version: 1,
            health: PersistedNodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        };
        assert!(node_matches_filter(&node, "all"));
        assert!(node_matches_filter(&node, "prod"));
        assert!(!node_matches_filter(&node, "staging"));
    }

    #[test]
    fn fleet_zone_filters_do_not_match_prefixes_or_substrings() {
        assert!(!zone_matches_filter("prod-west", "prod"));
        assert!(!zone_matches_filter("prod", "prod-west"));
        assert!(!zone_matches_filter("us-prod", "prod"));

        let node = PersistedNodeStatus {
            zone_id: "prod-west".to_string(),
            node_id: "node-1".to_string(),
            last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                .expect("timestamp")
                .with_timezone(&Utc),
            quarantine_version: 1,
            health: PersistedNodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        };
        assert!(!node_matches_filter(&node, "prod"));
        assert!(!node_matches_filter(&node, "west"));
    }

    #[test]
    fn fleet_next_quarantine_version_is_zone_scoped() {
        let state = FleetSharedState {
            schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA.to_string(),
            actions: vec![
                PersistedFleetActionRecord {
                    action_id: "fleet-op-prod-1".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-prod-1".to_string(),
                        target_id: "sha256:prod-1".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "prod".to_string(),
                        quarantine_version: 4,
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-stage-1".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:01:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "staging".to_string(),
                        incident_id: "inc-stage-1".to_string(),
                        target_id: "sha256:stage-1".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "staging".to_string(),
                        quarantine_version: 9,
                    },
                },
            ],
            nodes: Vec::new(),
        };

        assert_eq!(next_quarantine_version(&state, "prod"), 5);
        assert_eq!(next_quarantine_version(&state, "staging"), 10);
        assert_eq!(next_quarantine_version(&state, "dev"), 1);
    }

    #[test]
    fn fleet_snapshot_convergence_counts_nodes_once_across_overlapping_scopes() {
        let emitted_at = DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
            .expect("timestamp")
            .with_timezone(&Utc);
        let actions = ["all", "prod"]
            .into_iter()
            .map(|zone| PersistedFleetActionRecord {
                action_id: format!("release-{zone}"),
                emitted_at,
                action: PersistedFleetAction::Release {
                    zone_id: zone.to_string(),
                    incident_id: "retired-incident".to_string(),
                    reason: None,
                },
            })
            .collect::<Vec<_>>();
        let fresh = PersistedNodeStatus {
            zone_id: "prod".to_string(),
            node_id: "fresh".to_string(),
            last_seen: emitted_at,
            quarantine_version: 0,
            health: PersistedNodeHealth::Healthy,
            applied_actions: Some(
                control_plane::fleet_transport::fleet_application_checkpoint(&actions, "prod")
                    .expect("checkpoint"),
            ),
            native_session_drain: None,
        };
        let stale = PersistedNodeStatus {
            zone_id: "prod".to_string(),
            node_id: "stale".to_string(),
            last_seen: emitted_at,
            quarantine_version: 0,
            health: PersistedNodeHealth::Degraded,
            applied_actions: None,
            native_session_drain: None,
        };
        let loaded = LoadedFleetState {
            state_dir: PathBuf::from("/tmp/fleet"),
            convergence_timeout_seconds: 120,
            state: FleetSharedState {
                schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA
                    .to_string(),
                actions,
                nodes: vec![fresh, stale.clone()],
            },
            stale_nodes: vec![stale],
            active_incidents: Vec::new(),
            transport_kind: FleetTransportKind::File,
            control_plane_url: None,
        };
        let aggregate = fleet_snapshot_convergence(&loaded, "all").expect("snapshot rollup");
        assert_eq!(aggregate.converged_nodes, 1);
        assert_eq!(aggregate.total_nodes, 2);
        assert_eq!(aggregate.progress_pct, 50);
        assert_eq!(aggregate.phase, ConvergencePhase::TimedOut);
        assert_eq!(aggregate.eta_seconds, None);
    }

    #[test]
    fn derive_active_fleet_incidents_ignores_release_for_different_incident() {
        let state = FleetSharedState {
            schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA.to_string(),
            actions: vec![
                PersistedFleetActionRecord {
                    action_id: "fleet-op-q-active".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-active".to_string(),
                        target_id: "sha256:active".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "active quarantine".to_string(),
                        quarantine_version: 3,
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-release-other".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:01:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Release {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-other".to_string(),
                        reason: Some("operator typo".to_string()),
                    },
                },
            ],
            nodes: vec![PersistedNodeStatus {
                zone_id: "prod".to_string(),
                node_id: "node-1".to_string(),
                last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:02:00Z")
                    .expect("timestamp")
                    .with_timezone(&Utc),
                quarantine_version: 3,
                health: PersistedNodeHealth::Healthy,
                applied_actions: None,
                native_session_drain: None,
            }],
        };

        let incidents = derive_active_fleet_incidents(&state, &[]);

        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].incident_id, "inc-active");
        assert_eq!(incidents[0].target_id, "sha256:active");
    }

    #[test]
    fn derive_active_fleet_incidents_keeps_requarantine_after_release() {
        let state = FleetSharedState {
            schema_version: control_plane::fleet_transport::FLEET_SHARED_STATE_SCHEMA.to_string(),
            actions: vec![
                PersistedFleetActionRecord {
                    action_id: "fleet-op-q1".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:00:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-repeat".to_string(),
                        target_id: "sha256:old".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "first quarantine".to_string(),
                        quarantine_version: 1,
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-release".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:01:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Release {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-repeat".to_string(),
                        reason: Some("cleared".to_string()),
                    },
                },
                PersistedFleetActionRecord {
                    action_id: "fleet-op-q2".to_string(),
                    emitted_at: DateTime::parse_from_rfc3339("2026-04-06T01:02:00Z")
                        .expect("timestamp")
                        .with_timezone(&Utc),
                    action: PersistedFleetAction::Quarantine {
                        zone_id: "prod".to_string(),
                        incident_id: "inc-repeat".to_string(),
                        target_id: "sha256:new".to_string(),
                        target_kind: PersistedFleetTargetKind::Artifact,
                        reason: "repeat quarantine".to_string(),
                        quarantine_version: 2,
                    },
                },
            ],
            nodes: vec![PersistedNodeStatus {
                zone_id: "prod".to_string(),
                node_id: "node-1".to_string(),
                last_seen: DateTime::parse_from_rfc3339("2026-04-06T01:03:00Z")
                    .expect("timestamp")
                    .with_timezone(&Utc),
                quarantine_version: 2,
                health: PersistedNodeHealth::Healthy,
                applied_actions: None,
                native_session_drain: None,
            }],
        };

        let incidents = derive_active_fleet_incidents(&state, &[]);

        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].incident_id, "inc-repeat");
        assert_eq!(incidents[0].target_id, "sha256:new");
        assert_eq!(incidents[0].quarantine_version, 2);
        assert_eq!(
            incidents[0].convergence.phase,
            ConvergencePhase::Propagating
        );
    }
}
