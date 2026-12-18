//! bd-p9mpd.5: Doctor output for workspace pressure decisions.
//!
//! Surfaces workspace pressure governance decisions, resource status,
//! and recommended actions in both JSON and human-readable formats for operators.

use crate::ops::workspace_pressure_policy::{
    AdmissionDecision, PolicyDecision, PolicyThresholds, WorkCostClass, WorkspacePressureInputs,
    WorkspacePressurePolicy,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::push_bounded;

/// Maximum diagnostic messages to include in doctor output.
const MAX_DOCTOR_DIAGNOSTICS: usize = 20;

/// Maximum recommended actions to include in doctor output.
const MAX_RECOMMENDED_ACTIONS: usize = 10;

/// Schema version for doctor output format.
pub const DOCTOR_OUTPUT_SCHEMA_VERSION: &str = "franken-node/doctor/workspace-pressure/v1";

/// Exact process names for both the live build census and the operator's recheck.
pub const BUILD_PROCESS_PATTERN: &str =
    "cargo(-rch-real|-clippy|-nextest)?|rustc|clippy-driver|rustdoc";

/// Doctor output status levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStatus {
    /// All systems healthy, no pressure detected.
    Healthy,
    /// Minor issues detected, monitor but continue operating.
    Warning,
    /// Significant pressure detected, action recommended.
    Degraded,
    /// Critical pressure, immediate action required.
    Critical,
}

impl DoctorStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Warning => "WARNING",
            Self::Degraded => "DEGRADED",
            Self::Critical => "CRITICAL",
        }
    }

    #[must_use]
    pub const fn emoji(self) -> &'static str {
        match self {
            Self::Healthy => "✅",
            Self::Warning => "⚠️",
            Self::Degraded => "🔶",
            Self::Critical => "🚨",
        }
    }
}

/// Workspace resource summary for doctor output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSummary {
    /// Free disk space in bytes.
    pub free_disk_bytes: u64,
    /// Free disk space as human-readable string.
    pub free_disk_human: String,
    /// Target directory size in bytes.
    pub target_dir_bytes: u64,
    /// Target directory size as human-readable string.
    pub target_dir_human: String,
    /// Active cargo/rustc build processes.
    pub active_builds: u32,
    /// Memory pressure ratio (0.0-1.0).
    pub memory_pressure: f32,
    /// RCH worker availability.
    pub rch_status: RchStatus,
    /// File reservation activity.
    pub active_reservations: u32,
    /// Agent Mail coordination health.
    pub coordination_healthy: bool,
    /// Structured Agent Mail coordination diagnostics.
    pub agent_mail_coordination: AgentMailCoordinationSummary,
}

/// Agent Mail coordination health state surfaced by workspace-pressure doctor output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMailHealthState {
    /// Agent Mail health probes and coordination archives are consistent.
    Healthy,
    /// Agent Mail is in read-only/degraded mode.
    DegradedReadOnly,
    /// The archive contains durable state that is ahead of the SQLite index.
    ArchiveAheadIndex,
    /// A repair or mailbox lock owner is active.
    LockOwnerActive,
    /// Agent Mail reports an explicit repair recommendation.
    RepairRecommended,
    /// Agent Mail could not be probed.
    Unavailable,
    /// Agent Mail was reachable but did not expose enough structured state.
    Unknown,
}

impl AgentMailHealthState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::DegradedReadOnly => "degraded_read_only",
            Self::ArchiveAheadIndex => "archive_ahead_index",
            Self::LockOwnerActive => "lock_owner_active",
            Self::RepairRecommended => "repair_recommended",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

/// File-reservation hygiene state surfaced by Agent Mail coordination diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationHygieneState {
    /// Agent Mail reported no stale or expired active reservations.
    Healthy,
    /// Agent Mail reported unreleased reservations that are expired or stale.
    StaleReservations,
    /// Agent Mail is degraded, so normal release/contact flows may fail.
    DegradedMail,
    /// Reservation state was incomplete or not reported.
    Unknown,
}

impl ReservationHygieneState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::StaleReservations => "stale_reservations",
            Self::DegradedMail => "degraded_mail",
            Self::Unknown => "unknown",
        }
    }
}

/// A single Agent Mail file reservation lease included in hygiene diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailReservationLease {
    /// Stable reservation identifier, when Agent Mail reports one.
    pub reservation_id: String,
    /// Agent or holder that owns the lease.
    pub owner: String,
    /// Affected file path or glob.
    pub path_pattern: String,
    /// Lease expiry timestamp as reported by Agent Mail.
    pub expires_ts: Option<String>,
    /// Whether the lease is expired at diagnostic-generation time.
    pub expired: bool,
    /// Whether Agent Mail explicitly marked the lease stale.
    pub stale: bool,
}

/// Structured diagnostic for Agent Mail reservation leaks and degraded release paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationHygieneSummary {
    /// Overall reservation hygiene state.
    pub state: ReservationHygieneState,
    /// Whether Agent Mail coordination is degraded while reservation action is needed.
    pub backend_degraded: bool,
    /// Count of active unreleased reservations known to the diagnostic.
    pub active_count: u32,
    /// Count of active reservations marked stale.
    pub stale_count: u32,
    /// Count of active reservations whose expiry timestamp is in the past.
    pub expired_count: u32,
    /// Active unreleased reservation details, capped for operator output.
    pub reservations: Vec<AgentMailReservationLease>,
    /// Whether force-release escalation requires explicit human approval.
    pub force_release_requires_human: bool,
    /// Safe next action for operators and agents.
    pub safe_next_action: String,
    /// Compact text suitable for a Beads comment.
    pub beads_comment: String,
    /// Markdown text suitable for an Agent Mail status message.
    pub agent_mail_status_body: String,
}

impl ReservationHygieneSummary {
    #[must_use]
    pub fn not_reported(backend_degraded: bool) -> Self {
        Self::from_parts(backend_degraded, None, Vec::new(), false)
    }

    #[must_use]
    pub fn from_health_payload(payload: &serde_json::Value, backend_degraded: bool) -> Self {
        let reservations = reservation_entries_from_payload(payload);
        let reported = !reservations.is_empty()
            || nested_u64(
                payload,
                &[
                    &["file_reservations", "active_count"],
                    &["file_reservations", "count"],
                    &["active_reservation_count"],
                    &["active_reservations_count"],
                    &["active_reservations"],
                ],
            )
            .is_some();
        let active_count = nested_u64(
            payload,
            &[
                &["file_reservations", "active_count"],
                &["file_reservations", "count"],
                &["active_reservation_count"],
                &["active_reservations_count"],
                &["active_reservations"],
            ],
        )
        .map(saturating_u32_from_u64);

        Self::from_parts(backend_degraded, active_count, reservations, reported)
    }

    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        matches!(self.state, ReservationHygieneState::Healthy)
    }

    #[must_use]
    pub fn has_reportable_details(&self) -> bool {
        self.backend_degraded
            || self.active_count > 0
            || self.stale_count > 0
            || self.expired_count > 0
            || !self.reservations.is_empty()
            || matches!(self.state, ReservationHygieneState::Unknown)
    }

    #[must_use]
    pub fn diagnostic_reason(&self) -> String {
        format!(
            "reservation_hygiene={}; active_reservations={}; stale_reservations={}; expired_reservations={}; backend_degraded={}; force_release_requires_human={}",
            self.state.as_str(),
            self.active_count,
            self.stale_count,
            self.expired_count,
            self.backend_degraded,
            self.force_release_requires_human
        )
    }

    fn from_parts(
        backend_degraded: bool,
        active_count: Option<u32>,
        reservations: Vec<AgentMailReservationLease>,
        reported: bool,
    ) -> Self {
        let computed_active_count =
            active_count.unwrap_or_else(|| u32::try_from(reservations.len()).unwrap_or(u32::MAX));
        let stale_count = saturating_u32_from_usize(
            reservations
                .iter()
                .filter(|reservation| reservation.stale)
                .count(),
        );
        let expired_count = saturating_u32_from_usize(
            reservations
                .iter()
                .filter(|reservation| reservation.expired)
                .count(),
        );
        let state = reservation_hygiene_state(
            backend_degraded,
            reported,
            computed_active_count,
            stale_count,
            expired_count,
        );
        let force_release_requires_human = true;
        let safe_next_action = reservation_hygiene_safe_next_action(
            state,
            backend_degraded,
            computed_active_count,
            stale_count,
            expired_count,
        );
        let beads_comment = render_reservation_hygiene_beads_comment(
            state,
            backend_degraded,
            computed_active_count,
            stale_count,
            expired_count,
            &reservations,
            &safe_next_action,
        );
        let agent_mail_status_body = render_reservation_hygiene_agent_mail_body(
            state,
            backend_degraded,
            &reservations,
            &safe_next_action,
        );

        Self {
            state,
            backend_degraded,
            active_count: computed_active_count,
            stale_count,
            expired_count,
            reservations,
            force_release_requires_human,
            safe_next_action,
            beads_comment,
            agent_mail_status_body,
        }
    }
}

/// Structured Agent Mail coordination diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailCoordinationSummary {
    /// Whether the coordination state is healthy enough for normal work.
    pub healthy: bool,
    /// Primary health state.
    pub health_state: AgentMailHealthState,
    /// Additional machine-readable signals observed during probing.
    pub signals: Vec<String>,
    /// Message count visible in the durable archive, when reported.
    pub archive_message_count: Option<u64>,
    /// Message count visible in the SQLite/indexed view, when reported.
    pub index_message_count: Option<u64>,
    /// Agent count visible in the durable archive, when reported.
    pub archive_agent_count: Option<u64>,
    /// Agent count visible in the SQLite/indexed view, when reported.
    pub index_agent_count: Option<u64>,
    /// PID holding a mailbox or repair lock, when reported.
    pub lock_owner_pid: Option<u32>,
    /// Command holding a mailbox or repair lock, when reported.
    pub lock_owner_command: Option<String>,
    /// Whether a repair flow is recommended by the health payload.
    pub repair_recommended: bool,
    /// Structured reservation leak and degraded-release diagnostics.
    pub reservation_hygiene: ReservationHygieneSummary,
    /// Safe next action for operators and agents.
    pub safe_next_action: String,
    /// Compact diagnostic detail for logs and Beads comments.
    pub detail: String,
}

impl AgentMailCoordinationSummary {
    #[must_use]
    pub fn from_legacy_health(healthy: bool) -> Self {
        if healthy {
            Self::healthy()
        } else {
            Self::degraded(
                AgentMailHealthState::Unknown,
                "agent_mail_coordination_degraded",
                "Inspect Agent Mail health and use Beads-visible handoff until coordination recovers.",
            )
        }
    }

    #[must_use]
    pub fn healthy() -> Self {
        let reservation_hygiene = ReservationHygieneSummary::not_reported(false);
        Self {
            healthy: true,
            health_state: AgentMailHealthState::Healthy,
            signals: vec!["agent_mail_health=healthy".to_string()],
            archive_message_count: None,
            index_message_count: None,
            archive_agent_count: None,
            index_agent_count: None,
            lock_owner_pid: None,
            lock_owner_command: None,
            repair_recommended: false,
            reservation_hygiene,
            safe_next_action: "No Agent Mail coordination action required.".to_string(),
            detail: "agent_mail_health=healthy".to_string(),
        }
    }

    #[must_use]
    pub fn degraded(
        health_state: AgentMailHealthState,
        detail: impl Into<String>,
        safe_next_action: impl Into<String>,
    ) -> Self {
        let detail = detail.into();
        let reservation_hygiene = ReservationHygieneSummary::not_reported(true);
        Self {
            healthy: false,
            health_state,
            signals: vec![health_state.as_str().to_string()],
            archive_message_count: None,
            index_message_count: None,
            archive_agent_count: None,
            index_agent_count: None,
            lock_owner_pid: None,
            lock_owner_command: None,
            repair_recommended: matches!(health_state, AgentMailHealthState::RepairRecommended),
            reservation_hygiene,
            safe_next_action: safe_next_action.into(),
            detail,
        }
    }

    #[must_use]
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::degraded(
            AgentMailHealthState::Unavailable,
            detail,
            "Use Beads-visible coordination and retry Agent Mail health after the service is available.",
        )
    }

    #[must_use]
    pub fn from_health_payload(payload: &serde_json::Value) -> Self {
        let archive_message_count = nested_u64(
            payload,
            &[
                &["archive_inventory", "messages"],
                &["archive_inventory", "message_count"],
                &["archive", "messages"],
                &["archive", "message_count"],
            ],
        );
        let index_message_count = nested_u64(
            payload,
            &[
                &["database_inventory", "messages"],
                &["database_inventory", "message_count"],
                &["index_inventory", "messages"],
                &["index_inventory", "message_count"],
                &["sqlite_inventory", "messages"],
                &["sqlite_inventory", "message_count"],
                &["database", "messages"],
                &["database", "message_count"],
            ],
        );
        let archive_agent_count = nested_u64(
            payload,
            &[
                &["archive_inventory", "agents"],
                &["archive_inventory", "agent_count"],
                &["archive", "agents"],
                &["archive", "agent_count"],
            ],
        );
        let index_agent_count = nested_u64(
            payload,
            &[
                &["database_inventory", "agents"],
                &["database_inventory", "agent_count"],
                &["index_inventory", "agents"],
                &["index_inventory", "agent_count"],
                &["sqlite_inventory", "agents"],
                &["sqlite_inventory", "agent_count"],
                &["database", "agents"],
                &["database", "agent_count"],
            ],
        );

        let status = first_nested_str(
            payload,
            &[
                &["status"],
                &["health_level"],
                &["semantic_readiness", "status"],
                &["readiness", "status"],
            ],
        );
        let durability_state = first_nested_str(
            payload,
            &[
                &["durability_state"],
                &["recovery_mode"],
                &["semantic_readiness", "recovery_mode"],
                &["readiness", "recovery_mode"],
            ],
        );
        let next_action = first_nested_str(
            payload,
            &[
                &["next_action"],
                &["semantic_readiness", "next_action"],
                &["readiness", "next_action"],
            ],
        );
        let lock_owner_pid = nested_u64(
            payload,
            &[
                &["lock_owner", "pid"],
                &["repair_lock_owner", "pid"],
                &["mailbox_lock_owner", "pid"],
                &["lock_owner_pid"],
            ],
        )
        .and_then(|pid| u32::try_from(pid).ok());
        let lock_owner_command = first_nested_str(
            payload,
            &[
                &["lock_owner", "command"],
                &["lock_owner", "cmd"],
                &["repair_lock_owner", "command"],
                &["mailbox_lock_owner", "command"],
                &["lock_owner_command"],
            ],
        )
        .map(ToString::to_string);

        let mut signals = Vec::new();
        if let Some(status) = status {
            push_signal(&mut signals, format!("agent_mail_status={status}"));
        }
        if let Some(durability_state) = durability_state {
            push_signal(
                &mut signals,
                format!("agent_mail_recovery_mode={durability_state}"),
            );
        }
        if archive_is_ahead(archive_message_count, index_message_count)
            || archive_is_ahead(archive_agent_count, index_agent_count)
        {
            push_signal(&mut signals, "archive_ahead_index".to_string());
        }
        if lock_owner_pid.is_some() || lock_owner_command.is_some() {
            push_signal(&mut signals, "lock_owner_active".to_string());
        }

        // Agent Mail's readiness endpoint reports "not_probed" even when
        // its database is ready. In that case the server explicitly reports
        // read and write availability, including any durability refusal.
        let readiness = durability_state == Some("not_probed");
        let unavailable = payload.get("writes_refused").is_some()
            || (readiness && (status != Some("ready") || payload.get("reason").is_some()))
            || ((readiness || payload.get("capabilities").is_some())
                && ["mail_read", "mail_write"].iter().any(|key| {
                    payload
                        .get("capabilities")
                        .and_then(|caps| caps.get(*key))
                        .and_then(serde_json::Value::as_bool)
                        != Some(true)
                }));
        if unavailable {
            push_signal(&mut signals, "mail_read_write_unavailable".to_string());
        }
        let degraded_read_only = matches!(
            durability_state.map(normalized_health_word).as_deref(),
            Some("degraded_read_only" | "read_only")
        );
        let repair_recommended = next_action
            .is_some_and(|value| value.to_ascii_lowercase().contains("repair"))
            || degraded_read_only;
        if repair_recommended {
            push_signal(&mut signals, "repair_recommended".to_string());
        }

        let health_state = if lock_owner_pid.is_some() || lock_owner_command.is_some() {
            AgentMailHealthState::LockOwnerActive
        } else if archive_is_ahead(archive_message_count, index_message_count)
            || archive_is_ahead(archive_agent_count, index_agent_count)
        {
            AgentMailHealthState::ArchiveAheadIndex
        } else if degraded_read_only {
            AgentMailHealthState::DegradedReadOnly
        } else if repair_recommended {
            AgentMailHealthState::RepairRecommended
        } else if unavailable {
            AgentMailHealthState::Unavailable
        } else if matches!(
            status.map(normalized_health_word).as_deref(),
            Some("ready" | "healthy" | "ok" | "pass" | "green")
        ) {
            AgentMailHealthState::Healthy
        } else {
            AgentMailHealthState::Unknown
        };

        if signals.is_empty() {
            push_signal(&mut signals, health_state.as_str().to_string());
        }

        let healthy = matches!(health_state, AgentMailHealthState::Healthy);
        let reservation_hygiene = ReservationHygieneSummary::from_health_payload(payload, !healthy);
        if reservation_hygiene.has_reportable_details() {
            push_signal(
                &mut signals,
                format!("reservation_hygiene={}", reservation_hygiene.state.as_str()),
            );
        }
        let safe_next_action = safe_next_action_for_agent_mail(
            health_state,
            lock_owner_pid,
            lock_owner_command.as_deref(),
            next_action,
        );
        let detail = format_agent_mail_detail(
            health_state,
            &signals,
            archive_message_count,
            index_message_count,
            archive_agent_count,
            index_agent_count,
            lock_owner_pid,
            lock_owner_command.as_deref(),
            &reservation_hygiene,
        );

        Self {
            healthy,
            health_state,
            signals,
            archive_message_count,
            index_message_count,
            archive_agent_count,
            index_agent_count,
            lock_owner_pid,
            lock_owner_command,
            repair_recommended,
            reservation_hygiene,
            safe_next_action,
            detail,
        }
    }

    #[must_use]
    pub fn diagnostic_reason(&self) -> String {
        if self.reservation_hygiene.has_reportable_details() {
            format!(
                "{}; {}",
                self.detail,
                self.reservation_hygiene.diagnostic_reason()
            )
        } else {
            self.detail.clone()
        }
    }
}

fn nested_u64(payload: &serde_json::Value, paths: &[&[&str]]) -> Option<u64> {
    paths
        .iter()
        .find_map(|path| nested_value(payload, path).and_then(serde_json::Value::as_u64))
}

fn first_nested_str<'a>(payload: &'a serde_json::Value, paths: &[&[&str]]) -> Option<&'a str> {
    paths
        .iter()
        .find_map(|path| nested_value(payload, path).and_then(serde_json::Value::as_str))
}

fn nested_value<'a>(
    payload: &'a serde_json::Value,
    path: &[&str],
) -> Option<&'a serde_json::Value> {
    path.iter()
        .try_fold(payload, |current, key| current.get(*key))
}

fn normalized_health_word(value: &str) -> String {
    value.trim().to_ascii_lowercase().replace('-', "_")
}

fn archive_is_ahead(archive_count: Option<u64>, index_count: Option<u64>) -> bool {
    matches!((archive_count, index_count), (Some(archive), Some(index)) if archive > index)
}

fn first_nested_array<'a>(
    payload: &'a serde_json::Value,
    paths: &[&[&str]],
) -> Option<&'a Vec<serde_json::Value>> {
    paths
        .iter()
        .find_map(|path| nested_value(payload, path).and_then(serde_json::Value::as_array))
}

fn first_nested_owned_str(payload: &serde_json::Value, paths: &[&[&str]]) -> Option<String> {
    paths.iter().find_map(|path| {
        nested_value(payload, path).and_then(|value| {
            value
                .as_str()
                .map(ToString::to_string)
                .or_else(|| value.as_u64().map(|number| number.to_string()))
        })
    })
}

fn first_nested_bool(payload: &serde_json::Value, paths: &[&[&str]]) -> Option<bool> {
    paths
        .iter()
        .find_map(|path| nested_value(payload, path).and_then(serde_json::Value::as_bool))
}

fn reservation_entries_from_payload(payload: &serde_json::Value) -> Vec<AgentMailReservationLease> {
    let Some(entries) = first_nested_array(
        payload,
        &[
            &["file_reservations", "active"],
            &["file_reservations", "leases"],
            &["file_reservations", "items"],
            &["active_reservations"],
            &["reservations"],
        ],
    ) else {
        return Vec::new();
    };

    entries
        .iter()
        .filter_map(parse_reservation_entry)
        .take(MAX_DOCTOR_DIAGNOSTICS)
        .collect()
}

fn parse_reservation_entry(value: &serde_json::Value) -> Option<AgentMailReservationLease> {
    if value
        .get("released_ts")
        .is_some_and(|released_ts| !released_ts.is_null())
    {
        return None;
    }

    let reservation_id = first_nested_owned_str(
        value,
        &[
            &["reservation_id"],
            &["file_reservation_id"],
            &["id"],
            &["lease_id"],
        ],
    )
    .unwrap_or_else(|| "unknown".to_string());
    let owner = first_nested_owned_str(
        value,
        &[
            &["agent_name"],
            &["owner"],
            &["holder"],
            &["holder", "agent_name"],
            &["holder", "name"],
        ],
    )
    .unwrap_or_else(|| "unknown".to_string());
    let path_pattern = first_nested_owned_str(
        value,
        &[
            &["path_pattern"],
            &["path"],
            &["pattern"],
            &["affected_path"],
        ],
    )
    .unwrap_or_else(|| "unknown".to_string());
    let expires_ts = first_nested_owned_str(value, &[&["expires_ts"], &["expires_at"]]);
    let expired = first_nested_bool(value, &[&["expired"], &["is_expired"]])
        .unwrap_or_else(|| expires_ts.as_deref().is_some_and(reservation_is_expired));
    let stale = first_nested_bool(value, &[&["stale"], &["is_stale"]]).unwrap_or(expired);

    Some(AgentMailReservationLease {
        reservation_id,
        owner,
        path_pattern,
        expires_ts,
        expired,
        stale,
    })
}

fn reservation_is_expired(expires_ts: &str) -> bool {
    DateTime::parse_from_rfc3339(expires_ts)
        .map(|expires_at| expires_at.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(false)
}

fn saturating_u32_from_u64(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn saturating_u32_from_usize(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn reservation_hygiene_state(
    backend_degraded: bool,
    reported: bool,
    active_count: u32,
    stale_count: u32,
    expired_count: u32,
) -> ReservationHygieneState {
    if backend_degraded && (active_count > 0 || stale_count > 0 || expired_count > 0) {
        ReservationHygieneState::DegradedMail
    } else if stale_count > 0 || expired_count > 0 {
        ReservationHygieneState::StaleReservations
    } else if reported || active_count == 0 {
        ReservationHygieneState::Healthy
    } else {
        ReservationHygieneState::Unknown
    }
}

fn reservation_hygiene_safe_next_action(
    state: ReservationHygieneState,
    backend_degraded: bool,
    active_count: u32,
    stale_count: u32,
    expired_count: u32,
) -> String {
    match state {
        ReservationHygieneState::Healthy if active_count > 0 => {
            "Respect active Agent Mail reservations; contact the owner and wait for ack or renewal before editing overlapping paths.".to_string()
        }
        ReservationHygieneState::Healthy => {
            "No Agent Mail reservation hygiene action required.".to_string()
        }
        ReservationHygieneState::StaleReservations => format!(
            "Contact reservation owners and request release or renewal for {stale_count} stale / {expired_count} expired leases; force-release only after explicit human approval."
        ),
        ReservationHygieneState::DegradedMail if backend_degraded => format!(
            "Keep Beads-visible coordination, retry normal Agent Mail release after repair, and treat {active_count} active leases as protected; force-release only with explicit human approval."
        ),
        ReservationHygieneState::DegradedMail => {
            "Retry Agent Mail reservation probe before changing lease state; force-release only with explicit human approval.".to_string()
        }
        ReservationHygieneState::Unknown => {
            "Retry Agent Mail reservation probe and keep Beads-visible handoff until reservation ownership is known.".to_string()
        }
    }
}

fn render_reservation_hygiene_beads_comment(
    state: ReservationHygieneState,
    backend_degraded: bool,
    active_count: u32,
    stale_count: u32,
    expired_count: u32,
    reservations: &[AgentMailReservationLease],
    safe_next_action: &str,
) -> String {
    let mut lines = vec![
        format!("reservation_hygiene={}", state.as_str()),
        format!("active_reservations={active_count}"),
        format!("stale_reservations={stale_count}"),
        format!("expired_reservations={expired_count}"),
        format!("backend_degraded={backend_degraded}"),
        "force_release_requires_human=true".to_string(),
    ];
    for reservation in reservations.iter().take(5) {
        lines.push(format!(
            "reservation id={} owner={} path={} expires={} stale={} expired={}",
            reservation.reservation_id,
            reservation.owner,
            reservation.path_pattern,
            reservation.expires_ts.as_deref().unwrap_or("unknown"),
            reservation.stale,
            reservation.expired
        ));
    }
    lines.push(format!("safe_next_action={safe_next_action}"));
    lines.join("; ")
}

fn render_reservation_hygiene_agent_mail_body(
    state: ReservationHygieneState,
    backend_degraded: bool,
    reservations: &[AgentMailReservationLease],
    safe_next_action: &str,
) -> String {
    let mut body = format!(
        "Reservation hygiene: `{}`; backend_degraded={backend_degraded}; force_release_requires_human=true.\n\nSafe next action: {safe_next_action}",
        state.as_str()
    );
    if !reservations.is_empty() {
        body.push_str("\n\nActive reservations:");
        for reservation in reservations.iter().take(5) {
            body.push_str(&format!(
                "\n- id `{}` owner `{}` path `{}` expires `{}` stale={} expired={}",
                reservation.reservation_id,
                reservation.owner,
                reservation.path_pattern,
                reservation.expires_ts.as_deref().unwrap_or("unknown"),
                reservation.stale,
                reservation.expired
            ));
        }
    }
    body
}

fn push_signal(signals: &mut Vec<String>, signal: String) {
    if !signals.iter().any(|existing| existing == &signal) {
        push_bounded(signals, signal, MAX_DOCTOR_DIAGNOSTICS);
    }
}

fn safe_next_action_for_agent_mail(
    health_state: AgentMailHealthState,
    lock_owner_pid: Option<u32>,
    lock_owner_command: Option<&str>,
    next_action: Option<&str>,
) -> String {
    if let Some(pid) = lock_owner_pid {
        let command = lock_owner_command.unwrap_or("unknown command");
        return format!(
            "Wait for Agent Mail lock owner pid {pid} ({command}) or ask the human before interrupting it; then run `am doctor repair --dry-run`."
        );
    }

    match health_state {
        AgentMailHealthState::Healthy => "No Agent Mail coordination action required.".to_string(),
        AgentMailHealthState::LockOwnerActive => {
            "Wait for the Agent Mail lock owner or ask the human before interrupting it; then run `am doctor repair --dry-run`.".to_string()
        }
        AgentMailHealthState::ArchiveAheadIndex
        | AgentMailHealthState::DegradedReadOnly
        | AgentMailHealthState::RepairRecommended => next_action
            .map(|action| format!("Run `{action}` in dry-run/review mode first; keep Beads-visible handoff until Agent Mail is healthy."))
            .unwrap_or_else(|| {
                "Run `am doctor repair --dry-run` and keep Beads-visible handoff until Agent Mail is healthy.".to_string()
            }),
        AgentMailHealthState::Unavailable | AgentMailHealthState::Unknown => {
            "Use Beads-visible coordination and retry Agent Mail health before relying on mailbox state.".to_string()
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "diagnostic detail intentionally lists every optional Agent Mail probe field"
)]
fn format_agent_mail_detail(
    health_state: AgentMailHealthState,
    signals: &[String],
    archive_message_count: Option<u64>,
    index_message_count: Option<u64>,
    archive_agent_count: Option<u64>,
    index_agent_count: Option<u64>,
    lock_owner_pid: Option<u32>,
    lock_owner_command: Option<&str>,
    reservation_hygiene: &ReservationHygieneSummary,
) -> String {
    let mut parts = vec![format!("health_state={}", health_state.as_str())];
    if !signals.is_empty() {
        parts.push(format!("signals={}", signals.join(",")));
    }
    if let Some(count) = archive_message_count {
        parts.push(format!("archive_messages={count}"));
    }
    if let Some(count) = index_message_count {
        parts.push(format!("index_messages={count}"));
    }
    if let Some(count) = archive_agent_count {
        parts.push(format!("archive_agents={count}"));
    }
    if let Some(count) = index_agent_count {
        parts.push(format!("index_agents={count}"));
    }
    if let Some(pid) = lock_owner_pid {
        parts.push(format!("lock_owner_pid={pid}"));
    }
    if let Some(command) = lock_owner_command {
        parts.push(format!("lock_owner_command={command}"));
    }
    if reservation_hygiene.has_reportable_details() {
        parts.push(reservation_hygiene.diagnostic_reason());
    }
    parts.join("; ")
}

/// RCH worker status summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RchStatus {
    /// Whether RCH is available.
    pub available: bool,
    /// Number of available worker slots (if known).
    pub available_slots: Option<u32>,
    /// Human-readable status description.
    pub status_desc: String,
}

/// Recommended action for operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecommendedAction {
    /// Action priority: "high", "medium", "low".
    pub priority: String,
    /// Short action description.
    pub action: String,
    /// Detailed explanation and rationale.
    pub explanation: String,
    /// Command to run (if applicable).
    pub command: Option<String>,
    /// Expected impact description.
    pub impact: String,
}

/// Complete doctor output for workspace pressure status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorOutput {
    /// Schema version for compatibility.
    pub schema_version: String,
    /// Timestamp when this report was generated.
    pub timestamp: DateTime<Utc>,
    /// Overall workspace health status.
    pub status: DoctorStatus,
    /// One-line summary of workspace state.
    pub summary: String,
    /// Resource utilization summary.
    pub resources: ResourceSummary,
    /// Policy decisions for different work classes.
    pub policy_decisions: BTreeMap<String, PolicyDecisionSummary>,
    /// Recommended actions for operator.
    pub recommended_actions: Vec<RecommendedAction>,
    /// Detailed diagnostic messages.
    pub diagnostics: Vec<String>,
    /// Machine-readable metadata.
    pub metadata: BTreeMap<String, String>,
}

/// Summary of policy decision for a work class.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecisionSummary {
    /// Work class name.
    pub work_class: String,
    /// Current admission decision.
    pub admission: String,
    /// Reason for the decision.
    pub reason_code: String,
    /// Human-readable summary.
    pub summary: String,
    /// Decision confidence (0.0-1.0).
    pub confidence: f32,
    /// Number of cleanup candidates available.
    pub cleanup_candidates_count: usize,
}

/// Workspace pressure doctor for generating operator reports.
#[derive(Debug, Clone)]
pub struct WorkspacePressureDoctor {
    /// Policy engine for admission decisions.
    policy: WorkspacePressurePolicy,
}

impl WorkspacePressureDoctor {
    /// Create new doctor with balanced policy thresholds.
    #[must_use]
    pub fn new() -> Self {
        Self {
            policy: WorkspacePressurePolicy::with_balanced_defaults(),
        }
    }

    /// Create new doctor with custom policy thresholds.
    #[must_use]
    pub fn with_thresholds(thresholds: PolicyThresholds) -> Self {
        Self {
            policy: WorkspacePressurePolicy::new(thresholds),
        }
    }

    /// Generate complete doctor report for current workspace state.
    pub fn generate_report(&self, inputs: &WorkspacePressureInputs) -> DoctorOutput {
        self.generate_report_with_agent_mail_coordination(
            inputs,
            AgentMailCoordinationSummary::from_legacy_health(inputs.coordination_healthy),
        )
    }

    /// Generate complete doctor report with structured Agent Mail coordination details.
    pub fn generate_report_with_agent_mail_coordination(
        &self,
        inputs: &WorkspacePressureInputs,
        agent_mail_coordination: AgentMailCoordinationSummary,
    ) -> DoctorOutput {
        let timestamp = Utc::now();
        let mut diagnostics = Vec::new();
        let mut recommended_actions = Vec::new();
        let mut metadata = BTreeMap::new();

        // Generate policy decisions for all work classes
        let work_classes = [
            (WorkCostClass::SourceOnly, 3),
            (WorkCostClass::DocsGate, 3),
            (WorkCostClass::Validation, 2),
            (WorkCostClass::Benchmark, 1),
            (WorkCostClass::Fuzzing, 1),
            (WorkCostClass::Cleanup, 2),
        ];

        let mut policy_decisions = BTreeMap::new();
        let mut has_critical_decisions = false;
        let mut has_degraded_decisions = false;
        let mut total_cleanup_candidates: usize = 0;

        for (work_class, priority) in &work_classes {
            let decision = self.policy.decide_admission(*work_class, *priority, inputs);
            let work_class_str = format!("{:?}", work_class);

            // Check for degraded/critical decisions
            match &decision.admission {
                AdmissionDecision::RefuseLocalFallback => has_critical_decisions = true,
                AdmissionDecision::Queue { .. } | AdmissionDecision::Wait { .. } => {
                    has_degraded_decisions = true;
                }
                _ => {}
            }

            total_cleanup_candidates =
                total_cleanup_candidates.saturating_add(decision.cleanup_candidates.len());

            // Add cleanup recommendations if candidates exist
            if !decision.cleanup_candidates.is_empty() {
                self.add_cleanup_recommendations(
                    &decision,
                    &mut recommended_actions,
                    &work_class_str,
                );
            }

            // Add decision diagnostics
            for diag in &decision.diagnostic_reasons {
                push_bounded(
                    &mut diagnostics,
                    format!("{}: {}", work_class_str, diag),
                    MAX_DOCTOR_DIAGNOSTICS,
                );
            }

            let decision_summary = PolicyDecisionSummary {
                work_class: work_class_str.clone(),
                admission: self.format_admission_decision(&decision.admission),
                reason_code: decision.reason_code,
                summary: decision.summary,
                confidence: decision.confidence,
                cleanup_candidates_count: decision.cleanup_candidates.len(),
            };

            policy_decisions.insert(work_class_str, decision_summary);
        }

        // Generate resource summary
        let resources = self.generate_resource_summary(inputs, agent_mail_coordination);
        if resources
            .agent_mail_coordination
            .reservation_hygiene
            .has_reportable_details()
        {
            push_bounded(
                &mut diagnostics,
                format!(
                    "AgentMailReservations: {}",
                    resources
                        .agent_mail_coordination
                        .reservation_hygiene
                        .diagnostic_reason()
                ),
                MAX_DOCTOR_DIAGNOSTICS,
            );
        }

        // Determine overall status
        let has_coordination_issues = !resources.coordination_healthy
            || !resources.agent_mail_coordination.healthy
            || !resources
                .agent_mail_coordination
                .reservation_hygiene
                .is_healthy();
        let status = if has_critical_decisions {
            DoctorStatus::Critical
        } else if has_degraded_decisions || inputs.memory_pressure > 0.8 || has_coordination_issues
        {
            DoctorStatus::Degraded
        } else if inputs.memory_pressure > 0.6 || total_cleanup_candidates > 0 {
            DoctorStatus::Warning
        } else {
            DoctorStatus::Healthy
        };

        // Generate summary
        let summary = self.generate_summary(&status, inputs, total_cleanup_candidates);

        // Add resource pressure recommendations
        self.add_resource_recommendations(inputs, &mut recommended_actions);
        self.add_coordination_recommendations(
            &resources.agent_mail_coordination,
            &mut recommended_actions,
        );

        // Populate metadata
        metadata.insert(
            "total_cleanup_candidates".to_string(),
            total_cleanup_candidates.to_string(),
        );
        metadata.insert(
            "policy_decisions_count".to_string(),
            policy_decisions.len().to_string(),
        );
        metadata.insert(
            "rch_available".to_string(),
            inputs.rch_available_slots.is_some().to_string(),
        );

        DoctorOutput {
            schema_version: DOCTOR_OUTPUT_SCHEMA_VERSION.to_string(),
            timestamp,
            status,
            summary,
            resources,
            policy_decisions,
            recommended_actions,
            diagnostics,
            metadata,
        }
    }

    /// Generate human-readable report text from doctor output.
    pub fn format_human_report(&self, output: &DoctorOutput) -> String {
        let mut report = String::new();

        // Header
        report.push_str(&format!(
            "{} Workspace Pressure Report ({})\n",
            output.status.emoji(),
            output.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        report.push_str(&format!(
            "Status: {} - {}\n\n",
            output.status.as_str(),
            output.summary
        ));

        // Resource summary
        report.push_str("📊 Resource Summary:\n");
        report.push_str(&format!(
            "  • Free Disk: {}\n",
            output.resources.free_disk_human
        ));
        report.push_str(&format!(
            "  • Target Dir: {}\n",
            output.resources.target_dir_human
        ));
        report.push_str(&format!(
            "  • Active Builds: {}\n",
            output.resources.active_builds
        ));
        report.push_str(&format!(
            "  • Memory Pressure: {:.1}%\n",
            output.resources.memory_pressure * 100.0
        ));
        report.push_str(&format!(
            "  • RCH Status: {}\n",
            output.resources.rch_status.status_desc
        ));
        report.push_str(&format!(
            "  • File Reservations: {}\n",
            output.resources.active_reservations
        ));
        report.push_str(&format!(
            "  • Coordination: {} ({})\n",
            if output.resources.coordination_healthy {
                "Healthy"
            } else {
                "Degraded"
            },
            output
                .resources
                .agent_mail_coordination
                .health_state
                .as_str()
        ));
        report.push_str(&format!(
            "  • Coordination Action: {}\n\n",
            output.resources.agent_mail_coordination.safe_next_action
        ));
        let reservation_hygiene = &output.resources.agent_mail_coordination.reservation_hygiene;
        report.push_str(&format!(
            "  • Reservation Hygiene: {} (active={}, stale={}, expired={}, mail_degraded={})\n",
            reservation_hygiene.state.as_str(),
            reservation_hygiene.active_count,
            reservation_hygiene.stale_count,
            reservation_hygiene.expired_count,
            reservation_hygiene.backend_degraded
        ));
        for reservation in reservation_hygiene.reservations.iter().take(5) {
            report.push_str(&format!(
                "    └─ id={} owner={} path={} expires={} stale={} expired={}\n",
                reservation.reservation_id,
                reservation.owner,
                reservation.path_pattern,
                reservation.expires_ts.as_deref().unwrap_or("unknown"),
                reservation.stale,
                reservation.expired
            ));
        }
        report.push_str(&format!(
            "  • Reservation Action: {}\n\n",
            reservation_hygiene.safe_next_action
        ));

        // Policy decisions
        if !output.policy_decisions.is_empty() {
            report.push_str("🎯 Policy Decisions:\n");
            for decision in output.policy_decisions.values() {
                let confidence_emoji = if decision.confidence >= 0.9 {
                    "🟢"
                } else if decision.confidence >= 0.7 {
                    "🟡"
                } else {
                    "🔴"
                };
                report.push_str(&format!(
                    "  • {}: {} {} (confidence: {:.0}%)\n",
                    decision.work_class,
                    decision.admission,
                    confidence_emoji,
                    decision.confidence * 100.0
                ));
                if decision.cleanup_candidates_count > 0 {
                    report.push_str(&format!(
                        "    └─ {} cleanup candidates available\n",
                        decision.cleanup_candidates_count
                    ));
                }
            }
            report.push('\n');
        }

        // Recommended actions
        if !output.recommended_actions.is_empty() {
            report.push_str("🔧 Recommended Actions:\n");
            for action in &output.recommended_actions {
                let priority_emoji = match action.priority.as_str() {
                    "high" => "🔴",
                    "medium" => "🟡",
                    "low" => "🟢",
                    _ => "⚪",
                };
                report.push_str(&format!("  {} {}\n", priority_emoji, action.action));
                report.push_str(&format!("    └─ {}\n", action.explanation));
                if let Some(command) = &action.command {
                    report.push_str(&format!("    └─ Run: {}\n", command));
                }
            }
            report.push('\n');
        }

        // Diagnostics (if any significant ones)
        if !output.diagnostics.is_empty() && output.status != DoctorStatus::Healthy {
            report.push_str("🔍 Diagnostics:\n");
            for (i, diag) in output.diagnostics.iter().enumerate() {
                if i >= 5 {
                    // Limit to top 5 for human readability
                    report.push_str(&format!(
                        "  ... and {} more\n",
                        output.diagnostics.len() - 5
                    ));
                    break;
                }
                report.push_str(&format!("  • {}\n", diag));
            }
            report.push('\n');
        }

        report.push_str(&format!(
            "Generated at {} with {} schema\n",
            output.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            output.schema_version
        ));

        report
    }

    fn generate_resource_summary(
        &self,
        inputs: &WorkspacePressureInputs,
        agent_mail_coordination: AgentMailCoordinationSummary,
    ) -> ResourceSummary {
        let rch_status = if let Some(slots) = inputs.rch_available_slots {
            RchStatus {
                available: true,
                available_slots: Some(slots),
                status_desc: if slots == 0 {
                    "Available (saturated)".to_string()
                } else {
                    format!("Available ({} slots)", slots)
                },
            }
        } else {
            RchStatus {
                available: false,
                available_slots: None,
                status_desc: "Unavailable".to_string(),
            }
        };

        ResourceSummary {
            free_disk_bytes: inputs.free_disk_bytes,
            free_disk_human: format_bytes(inputs.free_disk_bytes),
            target_dir_bytes: inputs.target_dir_bytes,
            target_dir_human: format_bytes(inputs.target_dir_bytes),
            active_builds: inputs.active_build_count,
            memory_pressure: inputs.memory_pressure,
            rch_status,
            active_reservations: inputs.active_reservations,
            coordination_healthy: inputs.coordination_healthy,
            agent_mail_coordination,
        }
    }

    fn generate_summary(
        &self,
        status: &DoctorStatus,
        inputs: &WorkspacePressureInputs,
        cleanup_candidates: usize,
    ) -> String {
        match status {
            DoctorStatus::Healthy => {
                "Workspace pressure is low, all systems operating normally".to_string()
            }
            DoctorStatus::Warning => {
                if cleanup_candidates > 0 {
                    format!(
                        "Minor resource pressure detected, {} cleanup opportunities available",
                        cleanup_candidates
                    )
                } else {
                    "Minor resource pressure detected, monitoring recommended".to_string()
                }
            }
            DoctorStatus::Degraded => {
                format!(
                    "Significant workspace pressure: {:.0}% memory, {} active builds",
                    inputs.memory_pressure * 100.0,
                    inputs.active_build_count
                )
            }
            DoctorStatus::Critical => {
                if inputs.free_disk_bytes < 100_000_000 {
                    // < 100MB
                    "Critical disk pressure detected, immediate cleanup required".to_string()
                } else {
                    "Critical workspace pressure, blocking high-cost operations".to_string()
                }
            }
        }
    }

    fn format_admission_decision(&self, admission: &AdmissionDecision) -> String {
        match admission {
            AdmissionDecision::AllowLocal => "ALLOW_LOCAL".to_string(),
            AdmissionDecision::RequireRch => "REQUIRE_RCH".to_string(),
            AdmissionDecision::Queue { retry_after_ms } => {
                format!("QUEUE (retry in {}ms)", retry_after_ms)
            }
            AdmissionDecision::Wait { retry_after_ms } => {
                format!("WAIT (retry in {}ms)", retry_after_ms)
            }
            AdmissionDecision::RefuseLocalFallback => "REFUSE_LOCAL_FALLBACK".to_string(),
        }
    }

    fn add_cleanup_recommendations(
        &self,
        decision: &PolicyDecision,
        recommendations: &mut Vec<RecommendedAction>,
        work_class: &str,
    ) {
        if decision.cleanup_candidates.is_empty() {
            return;
        }

        let total_size: u64 = decision
            .cleanup_candidates
            .iter()
            .map(|c| c.size_bytes)
            .sum();
        let priority = if total_size > 1_000_000_000 {
            // > 1GB
            "high"
        } else if total_size > 100_000_000 {
            // > 100MB
            "medium"
        } else {
            "low"
        };

        let action = RecommendedAction {
            priority: priority.to_string(),
            action: format!(
                "Clean up {} targets for {}",
                decision.cleanup_candidates.len(),
                work_class
            ),
            explanation: format!(
                "Review {} of approved cleanup candidates through the audited cleanup executor ({})",
                format_bytes(total_size),
                decision.cleanup_candidates[0].reason
            ),
            command: None,
            impact: format!(
                "Potentially free {} of disk space after explicit approved cleanup mode",
                format_bytes(total_size)
            ),
        };

        push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
    }

    fn add_resource_recommendations(
        &self,
        inputs: &WorkspacePressureInputs,
        recommendations: &mut Vec<RecommendedAction>,
    ) {
        // Memory pressure recommendations
        if inputs.memory_pressure > 0.9 {
            let action = RecommendedAction {
                priority: "high".to_string(),
                action: "Reduce memory pressure".to_string(),
                explanation: format!(
                    "Memory usage at {:.0}%, close to exhaustion",
                    inputs.memory_pressure * 100.0
                ),
                command: Some("killall -TERM cargo rustc".to_string()),
                impact: "Prevent OOM kills and system instability".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        } else if inputs.memory_pressure > 0.8 {
            let action = RecommendedAction {
                priority: "medium".to_string(),
                action: "Monitor memory usage".to_string(),
                explanation: format!(
                    "Memory usage at {:.0}%, approaching limits",
                    inputs.memory_pressure * 100.0
                ),
                command: Some("free -h && ps aux --sort=-%mem | head -10".to_string()),
                impact: "Prevent memory exhaustion".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        }

        // Build pressure recommendations
        if inputs.active_build_count > 8 {
            let action = RecommendedAction {
                priority: "medium".to_string(),
                action: "Reduce concurrent builds".to_string(),
                explanation: format!(
                    "{} active builds detected, may cause resource contention",
                    inputs.active_build_count
                ),
                command: Some(format!("pgrep -x '{BUILD_PROCESS_PATTERN}' | wc -l")),
                impact: "Improve build performance and reduce system load".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        }

        // RCH recommendations
        if inputs.rch_available_slots.is_none() {
            let action = RecommendedAction {
                priority: "low".to_string(),
                action: "Check RCH availability".to_string(),
                explanation: "RCH workers unavailable, falling back to local builds".to_string(),
                command: Some("rch status".to_string()),
                impact: "Enable build offloading to reduce local resource usage".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        }

        // Coordination health recommendations
        if !inputs.coordination_healthy {
            let action = RecommendedAction {
                priority: "medium".to_string(),
                action: "Check Agent Mail coordination".to_string(),
                explanation: "Agent coordination health degraded, may affect file reservations"
                    .to_string(),
                command: None,
                impact: "Restore reliable inter-agent coordination".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        }
    }

    fn add_coordination_recommendations(
        &self,
        coordination: &AgentMailCoordinationSummary,
        recommendations: &mut Vec<RecommendedAction>,
    ) {
        if !coordination.reservation_hygiene.is_healthy() {
            let action = RecommendedAction {
                priority: "medium".to_string(),
                action: "Review Agent Mail reservations".to_string(),
                explanation: coordination.reservation_hygiene.safe_next_action.clone(),
                command: None,
                impact: "Avoid conflicting edits while preserving human-approved escalation for stale leases.".to_string(),
            };
            push_bounded(recommendations, action, MAX_RECOMMENDED_ACTIONS);
        }
    }
}

impl Default for WorkspacePressureDoctor {
    fn default() -> Self {
        Self::new()
    }
}

/// Format byte count as human-readable string.
fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;

    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx = unit_idx.saturating_add(1);
    }

    if unit_idx == 0 {
        format!("{} {}", bytes, UNITS[unit_idx])
    } else {
        format!("{:.1} {}", size, UNITS[unit_idx])
    }
}

/// Generate doctor report from workspace inputs and write to JSON file.
pub fn generate_doctor_report_file(
    inputs: &WorkspacePressureInputs,
    output_path: &Path,
) -> Result<DoctorOutput, Box<dyn std::error::Error>> {
    let doctor = WorkspacePressureDoctor::new();
    let output = doctor.generate_report(inputs);

    let json = serde_json::to_string_pretty(&output)?;
    fs::write(output_path, json)?;

    Ok(output)
}

/// Generate human-readable doctor report and write to text file.
pub fn generate_human_report_file(
    inputs: &WorkspacePressureInputs,
    output_path: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let doctor = WorkspacePressureDoctor::new();
    let output = doctor.generate_report(inputs);
    let human_report = doctor.format_human_report(&output);

    fs::write(output_path, &human_report)?;

    Ok(human_report)
}

// ── IBD-8: expected-loss-ranked remediation (copilot_engine wire) ─────────────
//
// bd-reality-20260923-26n9r.14 found `security::copilot_engine`
// (ActionRecommendationEngine, ~2.5k LOC) was compiled by default but reachable
// from no CLI path — a "decorative control" the charter §4 forbids. This bridge
// makes it load-bearing: it turns the workspace-pressure doctor's OBSERVED
// findings into the copilot's expected-loss / value-of-information (VoI) ranking
// so an operator sees which action most reduces expected loss, with a widened
// uncertainty band under degraded mode and a served-recommendation audit trail.

/// Schema version for the copilot expected-loss action envelope emitted by
/// `franken-node doctor expected-loss-actions`.
pub const DOCTOR_EXPECTED_LOSS_ACTIONS_SCHEMA_VERSION: &str =
    "franken-node/doctor/expected-loss-actions/v1";

/// Rank a doctor report's recommended actions by expected loss (IBD-8).
///
/// Bridges [`DoctorOutput`] into
/// [`crate::security::copilot_engine::ActionRecommendationEngine`], returning a
/// [`CopilotResponse`](crate::security::copilot_engine::CopilotResponse) whose
/// recommendations are ordered highest-VoI first.
///
/// # Honesty contract
///
/// Charter §4 forbids decorative controls without measurable behavior, and this
/// bead's own history warns against feeding engines fabricated defaults. Every
/// loss value here is derived from a signal the doctor actually observed:
/// - the per-action `priority` string ("high"/"medium"/"low"),
/// - the overall [`DoctorStatus`] (healthy/warning/degraded/critical),
/// - observed `memory_pressure` (`0.0..=1.0`),
/// - the observed target-dir-vs-free-disk ratio, and
/// - observed agent-mail `coordination_healthy`.
///
/// No constant stands in for an unobserved input. An advisory doctor
/// recommendation mutates no state, so it reports its rollback truthfully as
/// "none" rather than inventing one.
#[must_use]
pub fn rank_doctor_actions_by_expected_loss(
    report: &DoctorOutput,
    operator_identity: &str,
    recommendation_id: &str,
    trace_id: &str,
    top_k: usize,
) -> crate::security::copilot_engine::CopilotResponse {
    use crate::security::copilot_engine::{
        ActionCandidate, ActionRecommendationEngine, ConfidenceContext, ConfidenceInterval,
        DataSourceInfo, DegradedModeInfo, ExpectedLossVector, SystemState,
    };
    use std::time::Duration;

    let served_at = report.timestamp.to_rfc3339();

    // Observed overall-health severity multiplier.
    let status_mult = match report.status {
        DoctorStatus::Healthy => 0.25,
        DoctorStatus::Warning => 0.5,
        DoctorStatus::Degraded => 1.0,
        DoctorStatus::Critical => 1.5,
    };

    // Observed pressure scalars, each in [0, 1].
    let mem_pressure = f64::from(report.resources.memory_pressure).clamp(0.0, 1.0);
    let target = report.resources.target_dir_bytes as f64;
    let free = report.resources.free_disk_bytes as f64;
    let disk_pressure = if target + free <= 0.0 {
        0.0
    } else {
        // Fraction of (reclaimable target dir + free disk) consumed by the build
        // target dir: rises as free disk shrinks relative to what a clean could
        // reclaim.
        target / (target + free)
    };
    let env_pressure = mem_pressure.max(disk_pressure);
    let build_contention = f64::from(report.resources.active_builds).min(8.0);

    let candidates: Vec<ActionCandidate> = report
        .recommended_actions
        .iter()
        .enumerate()
        .map(|(i, action)| {
            let base = match action.priority.to_ascii_lowercase().as_str() {
                "high" => 3.0,
                "medium" => 2.0,
                _ => 1.0,
            };

            // Coordination-related actions threaten integrity (uncoordinated
            // edits / conflicting reservations); resource-pressure actions
            // threaten availability (builds stall). Classify from observed text.
            let text = format!("{} {}", action.action, action.explanation).to_ascii_lowercase();
            let is_coordination = text.contains("coordination")
                || text.contains("reservation")
                || text.contains("agent mail")
                || text.contains("agent-mail");

            // Expected loss if the operator WAITS: grows with observed severity
            // and environmental pressure.
            let wait_scale = base * status_mult * (1.0 + env_pressure);
            let (avail_w, integ_w) = if is_coordination {
                (0.2 * wait_scale, wait_scale)
            } else {
                (wait_scale, 0.2 * wait_scale)
            };
            let financial_w = 0.1 * wait_scale * build_contention;

            let expected_loss_if_wait = ExpectedLossVector {
                availability_loss: avail_w,
                integrity_loss: integ_w,
                confidentiality_loss: 0.0,
                financial_loss: financial_w,
                reputation_loss: 0.0,
            };
            // Acting resolves most of the risk; a residual fraction plus a small
            // fixed execution cost remains, so VoI = wait.total - act.total > 0.
            let residual = 0.2;
            let expected_loss_if_act = ExpectedLossVector {
                availability_loss: avail_w * residual,
                integrity_loss: integ_w * residual,
                confidentiality_loss: 0.0,
                financial_loss: financial_w * residual + 0.05,
                reputation_loss: 0.0,
            };

            let wait_total = expected_loss_if_wait.total();
            let uncertainty_band = ConfidenceInterval {
                lower_bound: wait_total * 0.75,
                upper_bound: wait_total * 1.25 + 0.1,
                confidence_level: 0.8,
            };

            let slug: String = action
                .action
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            let slug = slug.trim_matches('-');
            let action_id = format!(
                "doctor-{i:02}-{}",
                if slug.is_empty() { "action" } else { slug }
            );

            let description = if action.explanation.trim().is_empty() {
                if action.impact.trim().is_empty() {
                    "Advisory workspace-pressure recommendation.".to_owned()
                } else {
                    action.impact.clone()
                }
            } else {
                action.explanation.clone()
            };

            let confidence = ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "doctor.workspace-pressure".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: false,
                    staleness_secs: 0,
                }],
                assumptions: vec![
                    format!("doctor priority = {}", action.priority),
                    format!("overall status = {}", report.status.as_str()),
                ],
                sensitivity: format!(
                    "Flips if overall status severity drops below {status_mult:.2}x or observed \
                     pressure ({env_pressure:.2}) clears"
                ),
            };

            ActionCandidate {
                action_id,
                display_name: if action.action.trim().is_empty() {
                    "workspace recommendation".to_owned()
                } else {
                    action.action.clone()
                },
                description,
                expected_loss_if_act,
                expected_loss_if_wait,
                uncertainty_band,
                preconditions: Vec::new(),
                estimated_duration: Duration::from_secs(0),
                // A saved report is untrusted. In particular its forward command
                // must never be copied into an operator's recovery instructions.
                rollback_command: "none: advisory diagnostic (no verified inverse)".to_owned(),
                rollback_validated: false,
                confidence,
            }
        })
        .collect();

    let degraded_mode = matches!(
        report.status,
        DoctorStatus::Degraded | DoctorStatus::Critical
    ) || !report.resources.coordination_healthy;
    let degraded_details = degraded_mode.then(|| DegradedModeInfo {
        stale_inputs: Vec::new(),
        reason: if report.summary.trim().is_empty() {
            format!("workspace status {}", report.status.as_str())
        } else {
            report.summary.clone()
        },
        entered_at: served_at.clone(),
    });

    let state = SystemState {
        degraded_mode,
        degraded_details,
        active_incidents: Vec::new(),
        trust_state_age_secs: 0,
        pending_operations: Vec::new(),
    };

    let mut engine = ActionRecommendationEngine::new(top_k.max(1));
    engine.recommend(
        &candidates,
        &state,
        operator_identity,
        recommendation_id,
        trace_id,
        &served_at,
    )
}

/// Trust-card registry staleness horizon (1 hour) matching default `TrustCardRegistry` TTL.
pub const TRUST_STATE_STALE_AFTER_SECS: u64 = 3_600;

/// Maximum operational entries retained per workspace telemetry vector.
const MAX_WORKSPACE_TELEMETRY_ITEMS: usize = 64;

/// Live operational telemetry observed from `<workspace_root>/.franken-node/` for IBD-8 VoI ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTelemetrySnapshot {
    /// True when `<workspace_root>/.franken-node/state` exists on disk.
    pub state_dir_present: bool,
    /// Captured incident IDs under `.franken-node/state/incidents/`.
    pub active_incidents: Vec<String>,
    /// True when `.franken-node/safe-mode/state.json` (or `.franken-node/state/safe-mode/state.json`)
    /// is present and active, or unreadable/corrupt (fail-closed containment).
    pub safe_mode_active: bool,
    /// Entry reason or fail-closed read error when `safe_mode_active` is true.
    pub safe_mode_reason: Option<String>,
    /// The reader also supports state stored below the workspace state directory.
    /// Status must address whichever location actually triggered containment.
    #[serde(default)]
    pub safe_mode_in_state_dir: bool,
    /// True when `trust-card-registry.v1.db` or `trust-card-registry.v1.json` exists.
    pub trust_state_present: bool,
    /// Age in seconds of the newest trust-card registry artifact (`0` when absent).
    pub trust_state_age_secs: u64,
    /// True when `trust_state_present && trust_state_age_secs > TRUST_STATE_STALE_AFTER_SECS`.
    pub trust_state_stale: bool,
    /// Count of active fleet quarantine holds observed in `fleet-state.db` or `actions.jsonl`.
    pub active_fleet_quarantines: u64,
    /// Pending deployment, quarantine, or queued runtime-lane operations.
    pub pending_operations: Vec<String>,
    /// Signed interrupted activations observed without taking a write lock.
    /// A snapshot is never permission to resume or supersede an activation.
    #[serde(default)]
    pub pending_activations: BTreeMap<String, PendingActivationObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingActivationObservation {
    pub release_id: String,
    pub sequence: u64,
    pub transaction_digest: String,
    #[serde(default)]
    pub planned_rollback: bool,
}

fn push_sorted_bounded(target: &mut Vec<String>, entries: std::collections::BTreeSet<String>) {
    for entry in entries {
        push_bounded(target, entry, MAX_WORKSPACE_TELEMETRY_ITEMS);
    }
}

fn probe_fleet_active_quarantines(fleet_state_dir: &Path) -> u64 {
    if fleet_state_dir.join("fleet-state.db").is_file()
        && let Ok(count) =
            crate::control_plane::fleet_transport_durable::count_active_quarantine_actions(
                fleet_state_dir,
            )
    {
        return count;
    }

    let actions_path = fleet_state_dir.join("actions.jsonl");
    let Ok(raw) = fs::read_to_string(actions_path) else {
        return 0;
    };
    let mut active = BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let action = value.get("action").unwrap_or(&value);
        let kind = action
            .get("type")
            .or_else(|| action.get("kind"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if let Some(incident_id) = action
            .get("incident_id")
            .and_then(serde_json::Value::as_str)
        {
            let zone = action
                .get("zone_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("all");
            if kind.contains("quarantine") {
                if let Some(ids) = active.get_mut(zone) {
                    ids.insert(incident_id.to_owned());
                } else {
                    active.insert(zone.to_owned(), [incident_id.to_owned()].into());
                }
            } else if kind.contains("release")
                && let Some(ids) = active.get_mut(zone)
            {
                ids.remove(incident_id);
            }
        }
    }
    active.values().fold(0_u64, |total, ids| {
        total.saturating_add(u64::try_from(ids.len()).unwrap_or(u64::MAX))
    })
}

/// Probe `<workspace_root>/.franken-node/` for live incidents, safe-mode containment,
/// trust-card registry freshness, fleet quarantines, and deployment recovery work.
#[must_use]
pub fn collect_workspace_operational_telemetry(
    workspace_root: &Path,
    now: DateTime<Utc>,
    authority: Option<&crate::runtime::deployment::DeploymentAuthority>,
) -> WorkspaceTelemetrySnapshot {
    let dot_dir = workspace_root.join(".franken-node");
    let state_dir = dot_dir.join("state");
    let state_dir_present = state_dir.is_dir();

    // 1. Active incidents under `.franken-node/state/incidents/`.
    let mut incident_ids = std::collections::BTreeSet::new();
    let incidents_dir = state_dir.join("incidents");
    if let Ok(entries) = fs::read_dir(&incidents_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if (path.join("evidence.v1.json").is_file()
                    || path.join("incident_evidence.json").is_file())
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && !name.trim().is_empty()
                {
                    incident_ids.insert(name.to_owned());
                }
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && !stem.trim().is_empty()
            {
                incident_ids.insert(stem.to_owned());
            }
        }
    }
    let mut active_incidents = Vec::new();
    push_sorted_bounded(&mut active_incidents, incident_ids);

    // 2. Safe-mode containment (fail closed if unreadable/malformed).
    let mut safe_mode_active = false;
    let mut safe_mode_reason = None;
    let mut safe_mode_in_state_dir = false;
    for (candidate, in_state_dir) in [
        (dot_dir.join("safe-mode/state.json"), false),
        (state_dir.join("safe-mode/state.json"), true),
    ] {
        match crate::runtime::safe_mode::read_persisted_safe_mode(&candidate) {
            Ok(Some(controller)) if controller.is_active() => {
                safe_mode_active = true;
                safe_mode_in_state_dir = in_state_dir;
                safe_mode_reason = Some(
                    controller
                        .entry_reason()
                        .map_or_else(|| "SafeModeActive".to_owned(), |r| format!("{r:?}")),
                );
                break;
            }
            Ok(_) => {}
            Err(err) => {
                safe_mode_active = true;
                safe_mode_in_state_dir = in_state_dir;
                safe_mode_reason = Some(format!("unreadable safe-mode state: {err}"));
                break;
            }
        }
    }

    // 3. Trust-card registry freshness (`trust-card-registry.v1.db` or `.json`).
    let now_secs = u64::try_from(now.timestamp().max(0)).unwrap_or(0);
    let mut newest_trust_mtime_secs: Option<u64> = None;
    for candidate in [
        state_dir.join("trust-card-registry.v1.db"),
        state_dir.join("trust-card-registry.v1.json"),
    ] {
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH)
        {
            let mtime = dur.as_secs();
            newest_trust_mtime_secs =
                Some(newest_trust_mtime_secs.map_or(mtime, |cur| cur.max(mtime)));
        }
    }
    let trust_state_present = newest_trust_mtime_secs.is_some();
    let trust_state_age_secs =
        newest_trust_mtime_secs.map_or(0, |mtime| now_secs.saturating_sub(mtime));
    let trust_state_stale =
        trust_state_present && trust_state_age_secs > TRUST_STATE_STALE_AFTER_SECS;

    // 4. Active fleet quarantines + pending deployment/quarantine/lane operations.
    let fleet_state_dir = state_dir.join("fleet");
    let active_fleet_quarantines = probe_fleet_active_quarantines(&fleet_state_dir);

    let mut pending_set = std::collections::BTreeSet::new();
    if active_fleet_quarantines > 0 {
        pending_set.insert(format!("fleet:quarantine-holds={active_fleet_quarantines}"));
    }

    let deployments_dir = workspace_root.join(crate::runtime::deployment::DEPLOYMENTS_RELATIVE_DIR);
    let mut pending_activations = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(&deployments_dir) {
        for entry in entries.flatten() {
            let dep_path = entry.path();
            let Some(dep_name) = dep_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(store) =
                crate::runtime::deployment::DeploymentStore::open(workspace_root, dep_name)
            else {
                continue;
            };
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => {}
                Ok(kind) if !kind.is_symlink() => continue,
                _ => {
                    pending_set.insert(format!("deploy:{dep_name}:unverified-history"));
                    continue;
                }
            }
            // A pointer, activation or recovery may survive a lost transaction
            // journal. Let the signed store validate the whole history even in
            // that case. Do not follow redirected history directories.
            let mut has_history = false;
            let mut invalid_history = false;
            for component in [
                "transactions",
                "activations",
                "recoveries",
                "active.json",
                "releases",
                "health",
                "policy.json",
            ] {
                match fs::symlink_metadata(dep_path.join(component)) {
                    Ok(meta) => {
                        has_history |= matches!(
                            component,
                            "transactions" | "activations" | "recoveries" | "active.json"
                        );
                        invalid_history |= if matches!(component, "active.json" | "policy.json") {
                            !meta.is_file()
                        } else {
                            !meta.is_dir()
                        };
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => invalid_history = true,
                }
            }
            if invalid_history {
                pending_set.insert(format!("deploy:{dep_name}:unverified-history"));
                continue;
            }
            if has_history {
                let Some(status) = authority.and_then(|key| store.activation_status(key).ok())
                else {
                    pending_set.insert(format!("deploy:{dep_name}:unverified-history"));
                    continue;
                };
                if let Some(pending) = status.pending {
                    pending_set.insert(format!("deploy:{dep_name}:incomplete-activation-txn"));
                    pending_activations.insert(
                        dep_name.to_owned(),
                        PendingActivationObservation {
                            release_id: pending.activation.release_id,
                            sequence: pending.activation.sequence,
                            transaction_digest: pending.transaction_digest,
                            planned_rollback: pending.planned_recovery.is_some(),
                        },
                    );
                    continue;
                }
                if !status.activations.is_empty() {
                    continue;
                }
            }
            if dep_path.join("transaction.json").is_file() {
                pending_set.insert(format!("deploy:{dep_name}:incomplete-activation-txn"));
            } else if !dep_path.join("current.json").is_file() {
                match store.release_ids() {
                    Ok(ids) if !ids.is_empty() => {
                        pending_set.insert(format!("deploy:{dep_name}:staged-unactivated"));
                    }
                    Err(_) => {
                        pending_set.insert(format!("deploy:{dep_name}:unverified-history"));
                    }
                    _ => {}
                }
            }
        }
    }

    let lane_state_path = state_dir.join("runtime/lane_assignments.json");
    if let Ok(raw) = fs::read_to_string(&lane_state_path)
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(entries) = parsed.get("entries").and_then(serde_json::Value::as_array)
        && !entries.is_empty()
    {
        pending_set.insert(format!("runtime:lane-active-tasks={}", entries.len()));
    }

    let mut pending_operations = Vec::new();
    push_sorted_bounded(&mut pending_operations, pending_set);
    pending_activations.retain(|name, _| {
        pending_operations.contains(&format!("deploy:{name}:incomplete-activation-txn"))
    });

    WorkspaceTelemetrySnapshot {
        state_dir_present,
        active_incidents,
        safe_mode_active,
        safe_mode_reason,
        safe_mode_in_state_dir,
        trust_state_present,
        trust_state_age_secs,
        trust_state_stale,
        active_fleet_quarantines,
        pending_operations,
        pending_activations,
    }
}

/// Rank doctor actions AND live `.franken-node/` operational telemetry by expected loss (IBD-8).
///
/// Used by `franken-node doctor expected-loss-actions` on live workspace probes so
/// active incidents, safe-mode containment, stale trust-card state, fleet quarantines,
/// and pending deployment transactions enter the copilot `SystemState` and compete
/// directly on Value-of-Information (`VoI = L_wait - L_act`).
#[must_use]
pub fn rank_doctor_actions_by_expected_loss_with_workspace(
    report: &DoctorOutput,
    workspace_root: &Path,
    authority: Option<&crate::runtime::deployment::DeploymentAuthority>,
    operator_identity: &str,
    recommendation_id: &str,
    trace_id: &str,
    top_k: usize,
) -> (
    crate::security::copilot_engine::CopilotResponse,
    WorkspaceTelemetrySnapshot,
) {
    use crate::security::copilot_engine::{
        ActionCandidate, ActionRecommendationEngine, ConfidenceContext, ConfidenceInterval,
        DataSourceInfo, DegradedModeInfo, ExpectedLossVector, StaleInput, SystemState,
    };
    use std::time::Duration;

    let telemetry =
        collect_workspace_operational_telemetry(workspace_root, report.timestamp, authority);
    let served_at = report.timestamp.to_rfc3339();

    // Seed with the pure workspace-pressure candidates by scoring unlimited top-k first,
    // then merge live operational candidates before running the unified VoI engine.
    let base_unlimited = rank_doctor_actions_by_expected_loss(
        report,
        operator_identity,
        recommendation_id,
        trace_id,
        usize::MAX,
    );
    let mut candidates: Vec<ActionCandidate> = base_unlimited
        .recommendations
        .into_iter()
        .map(|rec| {
            // Reconstruct the exact wait vector (`total = act.total() + voi_score`) while
            // preserving dominant-dimension attribution from the pure doctor scorer.
            let act = rec.expected_loss;
            let wait_avail = act.availability_loss * 5.0;
            let wait_integ = act.integrity_loss * 5.0;
            let wait_fin = (act.financial_loss - 0.05).max(0.0) * 5.0;
            ActionCandidate {
                action_id: rec.action_id,
                display_name: rec.display_name,
                description: rec.description,
                expected_loss_if_act: act,
                expected_loss_if_wait: ExpectedLossVector {
                    availability_loss: wait_avail,
                    integrity_loss: wait_integ,
                    confidentiality_loss: 0.0,
                    financial_loss: wait_fin,
                    reputation_loss: 0.0,
                },
                uncertainty_band: rec.uncertainty_band,
                preconditions: rec.preconditions,
                estimated_duration: rec.estimated_duration,
                rollback_command: rec.rollback_command,
                rollback_validated: rec.rollback_validated,
                confidence: rec.confidence,
            }
        })
        .collect();

    if telemetry.safe_mode_active {
        let reason = telemetry
            .safe_mode_reason
            .as_deref()
            .unwrap_or("SafeModeActive");
        let wait = ExpectedLossVector {
            availability_loss: 6.5,
            integrity_loss: 4.5,
            confidentiality_loss: 0.5,
            financial_loss: 1.5,
            reputation_loss: 1.0,
        };
        let act = ExpectedLossVector {
            availability_loss: 0.8,
            integrity_loss: 0.5,
            confidentiality_loss: 0.1,
            financial_loss: 0.25,
            reputation_loss: 0.15,
        };
        let wait_total = wait.total();
        candidates.push(ActionCandidate {
            action_id: "doctor-live-safe-mode-containment".to_owned(),
            display_name: "Inspect safe-mode containment".to_owned(),
            description: "Keep containment active. Unsigned safe-mode state cannot establish a healthy recovery target.".to_owned(),
            expected_loss_if_act: act,
            expected_loss_if_wait: wait,
            uncertainty_band: ConfidenceInterval {
                lower_bound: wait_total * 0.8,
                upper_bound: wait_total * 1.2 + 0.1,
                confidence_level: 0.9,
            },
            preconditions: vec!["Confirm the original trigger and verify recovery independently.".to_owned()],
            estimated_duration: Duration::from_secs(30),
            rollback_command: "none: no authenticated recovery target".to_owned(),
            rollback_validated: false,
            confidence: ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "runtime.safe_mode".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: false,
                    staleness_secs: 0,
                }],
                assumptions: vec![format!("safe_mode_reason = {reason}")],
                sensitivity: "Clears once safe-mode state exits cleanly and known-good release passes supervision"
                    .to_owned(),
            },
        });
    }

    if !telemetry.active_incidents.is_empty() {
        let count = telemetry.active_incidents.len() as f64;
        let wait = ExpectedLossVector {
            availability_loss: 2.0 + 0.75 * count,
            integrity_loss: 3.5 + 1.25 * count,
            confidentiality_loss: 0.5 * count,
            financial_loss: 0.5 * count,
            reputation_loss: 0.75 * count,
        };
        let act = ExpectedLossVector {
            availability_loss: 0.35 * count.min(3.0),
            integrity_loss: 0.45 * count.min(3.0),
            confidentiality_loss: 0.1,
            financial_loss: 0.15,
            reputation_loss: 0.1,
        };
        let wait_total = wait.total();
        candidates.push(ActionCandidate {
            action_id: "doctor-live-incident-triage".to_owned(),
            display_name: format!(
                "Inspect {} recorded incident(s)",
                telemetry.active_incidents.len()
            ),
            description:
                "Inspect the incident list and verify the evidence before considering recovery."
                    .to_owned(),
            expected_loss_if_act: act,
            expected_loss_if_wait: wait,
            uncertainty_band: ConfidenceInterval {
                lower_bound: wait_total * 0.75,
                upper_bound: wait_total * 1.25 + 0.1,
                confidence_level: 0.85,
            },
            preconditions: Vec::new(),
            estimated_duration: Duration::from_secs(45),
            rollback_command: "none: incident inspection only".to_owned(),
            rollback_validated: false,
            confidence: ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "ops.incident_evidence".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: false,
                    staleness_secs: 0,
                }],
                assumptions: vec![format!(
                    "active_incidents = {}",
                    telemetry.active_incidents.len()
                )],
                sensitivity: "Drops to zero once active incidents are resolved and archived"
                    .to_owned(),
            },
        });
    }

    if telemetry.trust_state_stale {
        let staleness_hours = (telemetry.trust_state_age_secs as f64 / 3_600.0).clamp(1.0, 12.0);
        let wait = ExpectedLossVector {
            availability_loss: 0.5,
            integrity_loss: 2.2 * staleness_hours.sqrt(),
            confidentiality_loss: 1.4 * staleness_hours.sqrt(),
            financial_loss: 0.4,
            reputation_loss: 0.8 * staleness_hours.sqrt(),
        };
        let act = ExpectedLossVector {
            availability_loss: 0.1,
            integrity_loss: 0.3,
            confidentiality_loss: 0.2,
            financial_loss: 0.1,
            reputation_loss: 0.1,
        };
        let wait_total = wait.total();
        candidates.push(ActionCandidate {
            action_id: "doctor-live-trust-sync".to_owned(),
            display_name: "Inspect stale trust-card registry".to_owned(),
            description: format!(
                "Local trust-card registry is {}s old (> {}s freshness SLA). Verify fresh revocation and publisher state before approving a change.",
                telemetry.trust_state_age_secs, TRUST_STATE_STALE_AFTER_SECS
            ),
            expected_loss_if_act: act,
            expected_loss_if_wait: wait,
            uncertainty_band: ConfidenceInterval {
                lower_bound: wait_total * 0.7,
                upper_bound: wait_total * 1.3 + 0.1,
                confidence_level: 0.8,
            },
            preconditions: Vec::new(),
            estimated_duration: Duration::from_secs(15),
            rollback_command: "none: stale trust evidence".to_owned(),
            rollback_validated: false,
            confidence: ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "supply_chain.trust_card_registry".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: true,
                    staleness_secs: telemetry.trust_state_age_secs,
                }],
                assumptions: vec![format!(
                    "trust_state_age_secs = {} (threshold {}s)",
                    telemetry.trust_state_age_secs, TRUST_STATE_STALE_AFTER_SECS
                )],
                sensitivity: "Clears as soon as trust-card registry mtime falls within 3600s"
                    .to_owned(),
            },
        });
    }

    if telemetry.active_fleet_quarantines > 0 {
        let q = (telemetry.active_fleet_quarantines as f64).min(10.0);
        let wait = ExpectedLossVector {
            availability_loss: 1.8 + 0.6 * q,
            integrity_loss: 2.5 + 0.8 * q,
            confidentiality_loss: 0.3 * q,
            financial_loss: 0.5 * q,
            reputation_loss: 0.5 * q,
        };
        let act = ExpectedLossVector {
            availability_loss: 0.35,
            integrity_loss: 0.4,
            confidentiality_loss: 0.05,
            financial_loss: 0.1,
            reputation_loss: 0.1,
        };
        let wait_total = wait.total();
        candidates.push(ActionCandidate {
            action_id: "doctor-live-fleet-reconcile".to_owned(),
            display_name: format!(
                "Inspect {} active fleet quarantine hold(s)",
                telemetry.active_fleet_quarantines
            ),
            description:
                "Keep quarantine in place. Check convergence and authority before any release."
                    .to_owned(),
            expected_loss_if_act: act,
            expected_loss_if_wait: wait,
            uncertainty_band: ConfidenceInterval {
                lower_bound: wait_total * 0.75,
                upper_bound: wait_total * 1.25 + 0.1,
                confidence_level: 0.85,
            },
            preconditions: Vec::new(),
            estimated_duration: Duration::from_secs(20),
            rollback_command: "none: active quarantine hold".to_owned(),
            rollback_validated: false,
            confidence: ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "control_plane.fleet_state".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: false,
                    staleness_secs: 0,
                }],
                assumptions: vec![format!(
                    "active_fleet_quarantines = {}",
                    telemetry.active_fleet_quarantines
                )],
                sensitivity: "Clears once fleet quarantine incidents are reconciled or released"
                    .to_owned(),
            },
        });
    }

    if telemetry
        .pending_operations
        .iter()
        .any(|op| op.starts_with("deploy:"))
    {
        let wait = ExpectedLossVector {
            availability_loss: 2.8,
            integrity_loss: 3.0,
            confidentiality_loss: 0.0,
            financial_loss: 0.6,
            reputation_loss: 0.4,
        };
        let act = ExpectedLossVector {
            availability_loss: 0.4,
            integrity_loss: 0.35,
            confidentiality_loss: 0.0,
            financial_loss: 0.1,
            reputation_loss: 0.05,
        };
        let wait_total = wait.total();
        candidates.push(ActionCandidate {
            action_id: "doctor-live-deploy-reconcile".to_owned(),
            display_name: "Inspect deployment state".to_owned(),
            description: "Verify the named deployment, pending intent and prior release health before any recovery."
                .to_owned(),
            expected_loss_if_act: act,
            expected_loss_if_wait: wait,
            uncertainty_band: ConfidenceInterval {
                lower_bound: wait_total * 0.75,
                upper_bound: wait_total * 1.25 + 0.1,
                confidence_level: 0.85,
            },
            preconditions: Vec::new(),
            estimated_duration: Duration::from_secs(15),
            rollback_command: "none: no authorized inverse established".to_owned(),
            rollback_validated: false,
            confidence: ConfidenceContext {
                data_sources: vec![DataSourceInfo {
                    source_id: "runtime.deployment_store".to_owned(),
                    freshness: served_at.clone(),
                    is_stale: false,
                    staleness_secs: 0,
                }],
                assumptions: telemetry
                    .pending_operations
                    .iter()
                    .filter(|op| op.starts_with("deploy:"))
                    .cloned()
                    .collect(),
                sensitivity: "Clears once deployment activation commits or rolls back cleanly"
                    .to_owned(),
            },
        });
    }

    let mut stale_inputs = Vec::new();
    if telemetry.trust_state_stale {
        stale_inputs.push(StaleInput {
            input_id: "supply_chain.trust_card_registry".to_owned(),
            staleness_secs: telemetry.trust_state_age_secs,
            expected_refresh_secs: TRUST_STATE_STALE_AFTER_SECS,
        });
    }

    let degraded_mode = matches!(
        report.status,
        DoctorStatus::Degraded | DoctorStatus::Critical
    ) || !report.resources.coordination_healthy
        || telemetry.safe_mode_active
        || telemetry.trust_state_stale
        || !telemetry.active_incidents.is_empty();

    let degraded_details = degraded_mode.then(|| {
        let mut reasons = Vec::new();
        if matches!(
            report.status,
            DoctorStatus::Degraded | DoctorStatus::Critical
        ) || !report.resources.coordination_healthy
        {
            reasons.push(if report.summary.trim().is_empty() {
                format!("workspace status {}", report.status.as_str())
            } else {
                report.summary.clone()
            });
        }
        if telemetry.safe_mode_active {
            reasons.push(format!(
                "safe-mode containment active ({})",
                telemetry
                    .safe_mode_reason
                    .as_deref()
                    .unwrap_or("SafeModeActive")
            ));
        }
        if !telemetry.active_incidents.is_empty() {
            reasons.push(format!(
                "{} active incident(s) pending triage",
                telemetry.active_incidents.len()
            ));
        }
        if telemetry.trust_state_stale {
            reasons.push(format!(
                "trust-card registry stale ({}s > {}s)",
                telemetry.trust_state_age_secs, TRUST_STATE_STALE_AFTER_SECS
            ));
        }
        DegradedModeInfo {
            stale_inputs,
            reason: reasons.join("; "),
            entered_at: served_at.clone(),
        }
    });

    let state = SystemState {
        degraded_mode,
        degraded_details,
        active_incidents: telemetry.active_incidents.clone(),
        trust_state_age_secs: telemetry.trust_state_age_secs,
        pending_operations: telemetry.pending_operations.clone(),
    };

    let mut engine = ActionRecommendationEngine::new(top_k.max(1));
    let response = engine.recommend(
        &candidates,
        &state,
        operator_identity,
        recommendation_id,
        trace_id,
        &served_at,
    );
    (response, telemetry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn test_doctor_status_formatting() {
        assert_eq!(DoctorStatus::Healthy.as_str(), "HEALTHY");
        assert_eq!(DoctorStatus::Warning.as_str(), "WARNING");
        assert_eq!(DoctorStatus::Degraded.as_str(), "DEGRADED");
        assert_eq!(DoctorStatus::Critical.as_str(), "CRITICAL");
    }

    #[test]
    fn build_process_names_exclude_command_wrappers() {
        let exact = regex::Regex::new(&format!("^({BUILD_PROCESS_PATTERN})$")).unwrap();
        for name in [
            "cargo",
            "cargo-rch-real",
            "cargo-clippy",
            "cargo-nextest",
            "rustc",
            "clippy-driver",
            "rustdoc",
        ] {
            assert!(exact.is_match(name), "{name}");
        }
        for name in [
            "sh",
            "zsh",
            "rch-wkr",
            "rch",
            "rabsd",
            "cargo-fmt",
            "rustc-wrapper",
        ] {
            assert!(!exact.is_match(name), "{name}");
        }
    }

    #[test]
    fn test_doctor_output_healthy_scenario() {
        let inputs = WorkspacePressureInputs {
            free_disk_bytes: 10_000_000_000, // 10GB
            target_dir_bytes: 1_000_000_000, // 1GB
            active_build_count: 1,
            rch_available_slots: Some(4),
            memory_pressure: 0.3,
            active_reservations: 5,
            coordination_healthy: true,
        };

        let doctor = WorkspacePressureDoctor::new();
        let output = doctor.generate_report(&inputs);

        assert_eq!(output.status, DoctorStatus::Healthy);
        assert!(output.summary.contains("low"));
        assert_eq!(output.resources.active_builds, 1);
        assert_eq!(output.policy_decisions.len(), 6);

        // A ready backend cannot compensate for a stale message archive
        // or a missing reservation census, even with ample RCH capacity.
        let stale = WorkspacePressureInputs {
            coordination_healthy: false,
            ..inputs
        };
        let report = doctor.generate_report_with_agent_mail_coordination(
            &stale,
            AgentMailCoordinationSummary::healthy(),
        );
        assert_eq!(report.status, DoctorStatus::Degraded);
        assert!(!report.resources.coordination_healthy);
        assert!(report.resources.agent_mail_coordination.healthy);
    }

    #[test]
    fn test_doctor_output_critical_scenario() {
        let inputs = WorkspacePressureInputs {
            free_disk_bytes: 50_000_000,     // 50MB - critical
            target_dir_bytes: 5_000_000_000, // 5GB
            active_build_count: 10,
            rch_available_slots: None,
            memory_pressure: 0.95,
            active_reservations: 50,
            coordination_healthy: false,
        };

        let doctor = WorkspacePressureDoctor::new();
        let output = doctor.generate_report(&inputs);

        assert_eq!(output.status, DoctorStatus::Critical);
        assert!(output.summary.contains("Critical"));
        let census = output
            .recommended_actions
            .iter()
            .find(|action| action.action == "Reduce concurrent builds")
            .expect("process census recommendation");
        let expected = format!("pgrep -x '{BUILD_PROCESS_PATTERN}' | wc -l");
        assert_eq!(census.command.as_deref(), Some(expected.as_str()));
        assert!(!output.recommended_actions.is_empty());
        assert!(
            output
                .recommended_actions
                .iter()
                .any(|a| a.priority == "high")
        );
    }

    #[test]
    fn test_cleanup_recommendations_do_not_emit_destructive_shell_commands() {
        let inputs = WorkspacePressureInputs {
            free_disk_bytes: 50_000_000,      // 50MB - critical
            target_dir_bytes: 15_000_000_000, // 15GB
            active_build_count: 3,
            rch_available_slots: Some(2),
            memory_pressure: 0.7,
            active_reservations: 10,
            coordination_healthy: true,
        };

        let doctor = WorkspacePressureDoctor::new();
        let output = doctor.generate_report(&inputs);
        let human_report = doctor.format_human_report(&output);

        assert!(!output.recommended_actions.is_empty());
        for action in &output.recommended_actions {
            if let Some(command) = &action.command {
                assert!(!command.contains("rm -rf"));
                assert!(!command.contains("git clean"));
                assert!(!command.contains("git reset"));
            }
        }
        assert!(!human_report.contains("rm -rf"));
        assert!(!human_report.contains("git clean"));
        assert!(!human_report.contains("git reset"));
        assert!(
            output.recommended_actions.iter().any(|action| {
                action.action.starts_with("Clean up") && action.command.is_none()
            })
        );
    }

    #[test]
    fn test_human_report_formatting() {
        let inputs = WorkspacePressureInputs {
            free_disk_bytes: 2_000_000_000,  // 2GB
            target_dir_bytes: 3_000_000_000, // 3GB
            active_build_count: 3,
            rch_available_slots: Some(2),
            memory_pressure: 0.6,
            active_reservations: 10,
            coordination_healthy: true,
        };

        let doctor = WorkspacePressureDoctor::new();
        let output = doctor.generate_report(&inputs);
        let human_report = doctor.format_human_report(&output);

        assert!(human_report.contains("Workspace Pressure Report"));
        assert!(human_report.contains("📊 Resource Summary"));
        assert!(human_report.contains("🎯 Policy Decisions"));
        // `format_bytes` uses binary (1024) units, so the decimal byte inputs render
        // as 2_000_000_000 B → "1.9 GB" and 3_000_000_000 B → "2.8 GB"
        // (bd-o776s: reconcile expectation to current prod formatter).
        assert!(human_report.contains("1.9 GB")); // Free disk formatting
        assert!(human_report.contains("2.8 GB")); // Target dir formatting
        assert!(human_report.contains("60.0%")); // Memory pressure
    }

    #[test]
    fn agent_mail_summary_detects_archive_ahead_index_and_lock_owner() {
        let payload = serde_json::json!({
            "status": "error",
            "recovery_mode": "degraded_read_only",
            "next_action": "am doctor repair",
            "archive_inventory": {
                "messages": 17_017_u64,
                "agents": 1_760_u64
            },
            "database_inventory": {
                "messages": 0_u64,
                "agents": 0_u64
            },
            "lock_owner": {
                "pid": 4_134_220_u64,
                "command": "am"
            }
        });

        let summary = AgentMailCoordinationSummary::from_health_payload(&payload);

        assert!(!summary.healthy);
        assert_eq!(summary.health_state, AgentMailHealthState::LockOwnerActive);
        assert!(
            summary
                .signals
                .iter()
                .any(|signal| signal == "archive_ahead_index")
        );
        assert!(
            summary
                .signals
                .iter()
                .any(|signal| signal == "lock_owner_active")
        );
        assert!(
            summary
                .signals
                .iter()
                .any(|signal| signal == "repair_recommended")
        );
        assert_eq!(summary.archive_message_count, Some(17_017));
        assert_eq!(summary.index_message_count, Some(0));
        assert_eq!(summary.archive_agent_count, Some(1_760));
        assert_eq!(summary.index_agent_count, Some(0));
        assert_eq!(summary.lock_owner_pid, Some(4_134_220));
        assert_eq!(summary.lock_owner_command.as_deref(), Some("am"));
        assert!(summary.repair_recommended);
        assert!(
            summary
                .safe_next_action
                .contains("am doctor repair --dry-run")
        );
        assert!(summary.detail.contains("archive_messages=17017"));
        assert!(summary.detail.contains("index_messages=0"));
    }

    #[test]
    fn doctor_report_exposes_agent_mail_coordination_contract() {
        let inputs = WorkspacePressureInputs {
            free_disk_bytes: 2_000_000_000,
            target_dir_bytes: 3_000_000_000,
            active_build_count: 2,
            rch_available_slots: Some(4),
            memory_pressure: 0.4,
            active_reservations: 2,
            coordination_healthy: false,
        };
        let agent_mail_coordination =
            AgentMailCoordinationSummary::from_health_payload(&serde_json::json!({
                "status": "error",
                "recovery_mode": "degraded_read_only",
                "archive_inventory": {"messages": 9_u64, "agents": 3_u64},
                "database_inventory": {"messages": 1_u64, "agents": 1_u64},
                "next_action": "am doctor repair"
            }));

        let doctor = WorkspacePressureDoctor::new();
        let output =
            doctor.generate_report_with_agent_mail_coordination(&inputs, agent_mail_coordination);
        let json = serde_json::to_value(&output).expect("doctor report serializes");
        let human = doctor.format_human_report(&output);

        assert_eq!(
            json["resources"]["agent_mail_coordination"]["health_state"],
            "archive_ahead_index"
        );
        assert_eq!(
            json["resources"]["agent_mail_coordination"]["archive_message_count"],
            9
        );
        assert_eq!(
            json["resources"]["agent_mail_coordination"]["index_message_count"],
            1
        );
        assert!(
            json["resources"]["agent_mail_coordination"]["safe_next_action"]
                .as_str()
                .is_some_and(|action| action.contains("am doctor repair"))
        );
        assert!(human.contains("Coordination: Degraded (archive_ahead_index)"));
        assert!(human.contains("Coordination Action:"));
    }

    // ── IBD-8 bridge (rank_doctor_actions_by_expected_loss) ──────────────────

    fn ibd8_resources(
        coordination_healthy: bool,
        memory_pressure: f32,
        active_builds: u32,
    ) -> ResourceSummary {
        ResourceSummary {
            free_disk_bytes: 1_000_000_000,
            free_disk_human: "1.0 GB".to_owned(),
            target_dir_bytes: 1_000_000_000,
            target_dir_human: "1.0 GB".to_owned(),
            active_builds,
            memory_pressure,
            rch_status: RchStatus {
                available: true,
                available_slots: Some(4),
                status_desc: "ok".to_owned(),
            },
            active_reservations: 0,
            coordination_healthy,
            agent_mail_coordination: AgentMailCoordinationSummary::healthy(),
        }
    }

    fn ibd8_action(
        priority: &str,
        name: &str,
        explanation: &str,
        command: Option<&str>,
    ) -> RecommendedAction {
        RecommendedAction {
            priority: priority.to_owned(),
            action: name.to_owned(),
            explanation: explanation.to_owned(),
            command: command.map(str::to_owned),
            impact: "test impact".to_owned(),
        }
    }

    fn ibd8_report(
        status: DoctorStatus,
        actions: Vec<RecommendedAction>,
        resources: ResourceSummary,
    ) -> DoctorOutput {
        DoctorOutput {
            schema_version: DOCTOR_OUTPUT_SCHEMA_VERSION.to_owned(),
            timestamp: Utc::now(),
            status,
            summary: "test summary".to_owned(),
            resources,
            policy_decisions: BTreeMap::new(),
            recommended_actions: actions,
            diagnostics: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn ibd8_ranks_actions_highest_voi_first() {
        let report = ibd8_report(
            DoctorStatus::Degraded,
            vec![
                ibd8_action("low", "tidy caches", "minor cleanup", None),
                ibd8_action(
                    "high",
                    "free disk",
                    "critical disk pressure",
                    Some("cargo clean"),
                ),
                ibd8_action(
                    "medium",
                    "reduce builds",
                    "throttle concurrent builds",
                    None,
                ),
            ],
            ibd8_resources(true, 0.5, 2),
        );
        let resp =
            rank_doctor_actions_by_expected_loss(&report, "operator://test", "rec-1", "trace-1", 5);
        assert_eq!(resp.recommendations.len(), 3);
        // Strictly non-increasing VoI (highest first).
        for pair in resp.recommendations.windows(2) {
            assert!(
                pair[0].voi_score >= pair[1].voi_score,
                "recommendations not VoI-descending: {:?}",
                resp.recommendations
                    .iter()
                    .map(|r| r.voi_score)
                    .collect::<Vec<_>>()
            );
        }
        // The observed high-priority action outranks medium and low.
        assert_eq!(resp.recommendations[0].display_name, "free disk");
        assert_eq!(resp.recommendations[2].display_name, "tidy caches");
        // Acting beats waiting: VoI is positive and the rationale surfaces it.
        assert!(resp.recommendations[0].voi_score > 0.0);
        assert!(resp.recommendations[0].rationale.contains("VOI="));
        // Resource-pressure actions are availability-dominant.
        assert_eq!(
            resp.recommendations[0].expected_loss.dominant_dimension(),
            "availability"
        );
        // Advisory action with no command reports its rollback truthfully.
        let tidy = resp
            .recommendations
            .iter()
            .find(|r| r.display_name == "tidy caches")
            .expect("tidy caches present");
        assert!(tidy.rollback_command.starts_with("none:"));
    }

    #[test]
    fn ibd8_degraded_status_widens_uncertainty_and_warns() {
        let report = ibd8_report(
            DoctorStatus::Critical,
            vec![ibd8_action(
                "high",
                "free disk",
                "critical disk pressure",
                Some("cargo clean"),
            )],
            ibd8_resources(true, 0.9, 4),
        );
        let resp = rank_doctor_actions_by_expected_loss(&report, "op", "rec-2", "trace-2", 5);
        assert!(resp.system_degraded);
        assert!(resp.degraded_warning.is_some());
        let rec = &resp.recommendations[0];
        assert!(rec.degraded_confidence);
        assert!(rec.adjusted_uncertainty.is_some());
    }

    #[test]
    fn ibd8_coordination_action_is_integrity_dominant() {
        let report = ibd8_report(
            DoctorStatus::Warning,
            vec![ibd8_action(
                "high",
                "repair agent-mail coordination",
                "reservation index divergence detected",
                Some("am doctor repair"),
            )],
            ibd8_resources(true, 0.2, 1),
        );
        let resp = rank_doctor_actions_by_expected_loss(&report, "op", "rec-3", "trace-3", 5);
        assert_eq!(
            resp.recommendations[0].expected_loss.dominant_dimension(),
            "integrity"
        );
    }

    #[test]
    fn ibd8_unhealthy_coordination_marks_system_degraded() {
        // Even a Warning-level status is degraded when coordination is unhealthy.
        let report = ibd8_report(
            DoctorStatus::Warning,
            vec![ibd8_action(
                "medium",
                "reduce builds",
                "throttle builds",
                None,
            )],
            ibd8_resources(false, 0.4, 3),
        );
        let resp = rank_doctor_actions_by_expected_loss(&report, "op", "rec-6", "trace-6", 5);
        assert!(resp.system_degraded);
        assert!(resp.degraded_warning.is_some());
    }

    #[test]
    fn ibd8_healthy_report_yields_no_recommendations() {
        let report = ibd8_report(
            DoctorStatus::Healthy,
            Vec::new(),
            ibd8_resources(true, 0.1, 0),
        );
        let resp = rank_doctor_actions_by_expected_loss(&report, "op", "rec-4", "trace-4", 5);
        assert!(resp.recommendations.is_empty());
        assert!(!resp.system_degraded);
        assert!(resp.degraded_warning.is_none());
    }

    #[test]
    fn ibd8_top_k_truncates_ranking() {
        let report = ibd8_report(
            DoctorStatus::Degraded,
            vec![
                ibd8_action("high", "a", "x", None),
                ibd8_action("medium", "b", "y", None),
                ibd8_action("low", "c", "z", None),
            ],
            ibd8_resources(true, 0.5, 2),
        );
        let resp = rank_doctor_actions_by_expected_loss(&report, "op", "rec-5", "trace-5", 2);
        assert_eq!(resp.recommendations.len(), 2);
        assert_eq!(resp.recommendations[0].display_name, "a");
    }

    #[test]
    fn ibd8_clean_workspace_without_state_dir_synthesizes_no_false_alarms() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let report = ibd8_report(
            DoctorStatus::Healthy,
            Vec::new(),
            ibd8_resources(true, 0.1, 0),
        );
        let (resp, telemetry) = rank_doctor_actions_by_expected_loss_with_workspace(
            &report,
            tmp.path(),
            None,
            "op",
            "rec-ws-clean",
            "trace-ws-clean",
            5,
        );
        assert!(!telemetry.state_dir_present);
        assert!(telemetry.active_incidents.is_empty());
        assert!(!telemetry.safe_mode_active);
        assert!(!telemetry.trust_state_stale);
        assert_eq!(telemetry.active_fleet_quarantines, 0);
        assert!(telemetry.pending_operations.is_empty());
        assert!(resp.recommendations.is_empty());
        assert!(!resp.system_degraded);
    }

    #[test]
    fn ibd8_workspace_telemetry_ranks_safe_mode_incidents_stale_trust_and_pending_ops() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dot = tmp.path().join(".franken-node");
        let state = dot.join("state");
        fs::create_dir_all(state.join("incidents/INC-2026-9001")).expect("incidents dir");
        fs::write(
            state.join("incidents/INC-2026-9001/incident_evidence.json"),
            r#"{"incident_id":"INC-2026-9001"}"#,
        )
        .expect("incident evidence");

        // Persist active safe-mode controller.
        fs::create_dir_all(dot.join("safe-mode")).expect("safe-mode dir");
        let mut sm = crate::runtime::safe_mode::SafeModeController::with_default_config();
        sm.enter_safe_mode(
            crate::runtime::safe_mode::SafeModeEntryReason::CrashLoop {
                crash_count: 3,
                window_secs: 60,
            },
            "2026-11-12T00:00:00Z",
            "sha256:trusted",
            Vec::new(),
        );
        fs::write(
            dot.join("safe-mode/state.json"),
            serde_json::to_vec(&sm).expect("serialize safe-mode"),
        )
        .expect("write safe-mode");

        // Write trust-card registry file, then evaluate 3 hours in the future so it is stale.
        fs::write(state.join("trust-card-registry.v1.json"), "{}").expect("trust registry");

        // Write active fleet quarantine in actions.jsonl + pending deployment transaction.
        fs::create_dir_all(state.join("fleet")).expect("fleet dir");
        fs::write(
            state.join("fleet/actions.jsonl"),
            concat!(
                "{\"action\":{\"type\":\"quarantine\",\"incident_id\":\"INC-Q-1\"}}\n",
                "{\"action\":{\"kind\":\"quarantine\",\"zone_id\":\"east\",\"incident_id\":\"INC-Q-1\"}}\n",
                "{\"action\":{\"kind\":\"release\",\"zone_id\":\"east\",\"incident_id\":\"INC-Q-1\"}}\n",
            ),
        )
        .expect("fleet actions");
        fs::create_dir_all(state.join("deployments/default")).expect("deploy dir");
        fs::write(state.join("deployments/default/transaction.json"), "{}").expect("deploy txn");

        let mut report = ibd8_report(
            DoctorStatus::Healthy,
            Vec::new(),
            ibd8_resources(true, 0.2, 1),
        );
        report.timestamp = Utc::now() + chrono::Duration::seconds(10_800);

        let (resp, telemetry) = rank_doctor_actions_by_expected_loss_with_workspace(
            &report,
            tmp.path(),
            None,
            "operator-1",
            "rec-ws-live",
            "trace-ws-live",
            10,
        );

        assert!(telemetry.state_dir_present);
        assert_eq!(telemetry.active_incidents, vec!["INC-2026-9001"]);
        assert!(telemetry.safe_mode_active);
        assert!(telemetry.trust_state_stale);
        assert!(telemetry.trust_state_age_secs >= 10_000);
        assert_eq!(telemetry.active_fleet_quarantines, 1);
        assert!(
            telemetry
                .pending_operations
                .iter()
                .any(|op| op == "deploy:default:incomplete-activation-txn")
        );

        assert!(resp.system_degraded);
        let warning = resp.degraded_warning.as_ref().expect("degraded warning");
        assert_eq!(warning.stale_inputs.len(), 1);
        assert_eq!(
            warning.stale_inputs[0].input_id,
            "supply_chain.trust_card_registry"
        );

        assert_eq!(resp.recommendations.len(), 5);
        assert_eq!(
            resp.recommendations[0].action_id,
            "doctor-live-safe-mode-containment"
        );
        // All five signals justify investigation. None establishes a verified
        // inverse, even the highest-ranked safe-mode containment action.
        for rec in &resp.recommendations {
            assert!(!rec.rollback_validated, "{}", rec.action_id);
            assert!(
                rec.rollback_command.starts_with("none:"),
                "{}",
                rec.action_id
            );
        }
        for pair in resp.recommendations.windows(2) {
            assert!(pair[0].voi_score >= pair[1].voi_score);
        }
    }

    #[test]
    fn doctor_reports_unverified_journals_without_inventing_a_pending_target() {
        let project = tempfile::tempdir().unwrap();
        let state = project.path().join(".franken-node/state");
        let journal = state.join("deployments/west-2/transactions");
        fs::create_dir_all(&journal).unwrap();
        let record = journal.join("0000000001.json");
        fs::write(&record, b"{}").unwrap();
        let authority = crate::runtime::deployment::DeploymentAuthority::new(
            ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        );
        for key in [None, Some(&authority)] {
            let snapshot = collect_workspace_operational_telemetry(project.path(), Utc::now(), key);
            assert_eq!(
                snapshot.pending_operations,
                ["deploy:west-2:unverified-history"]
            );
            assert!(snapshot.pending_activations.is_empty());
            assert_eq!(fs::read(&record).unwrap(), b"{}");
        }
    }

    #[test]
    fn doctor_checks_remaining_history_when_the_transaction_directory_is_absent() {
        let project = tempfile::tempdir().unwrap();
        let deployments = project
            .path()
            .join(crate::runtime::deployment::DEPLOYMENTS_RELATIVE_DIR);
        for path in [
            "east/active.json",
            "north/activations/0000000001.json",
            "south/recoveries/0000000001.json",
            "west/releases/1.0.0.json",
        ] {
            let record = deployments.join(path);
            fs::create_dir_all(record.parent().unwrap()).unwrap();
            fs::write(record, b"{}").unwrap();
        }
        fs::create_dir_all(deployments.join("empty/releases")).unwrap();
        fs::create_dir_all(deployments.join("west/activations")).unwrap();
        let key = crate::runtime::deployment::DeploymentAuthority::new(
            ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
        );
        let snapshot =
            collect_workspace_operational_telemetry(project.path(), Utc::now(), Some(&key));
        assert_eq!(
            snapshot.pending_operations,
            [
                "deploy:east:unverified-history",
                "deploy:north:unverified-history",
                "deploy:south:unverified-history",
                "deploy:west:staged-unactivated",
            ]
        );
        assert!(snapshot.pending_activations.is_empty());
        assert!(!deployments.join("east/deployment.lock").exists());
    }
}
