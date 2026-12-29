//! bd-1v65: Typed model definitions for sqlmodel_rust integration.
//!
//! Contains persistence-layer model structs for all 21 domains classified in
//! the sqlmodel_rust usage policy (bd-bt82). Each struct represents the
//! schema contract between Rust types and the frankensqlite storage engine.
//!
//! # Classification Summary
//!
//! - **Mandatory (12):** Fencing, lease service, lease quorum, rollout state,
//!   health gate policy, control channel, artifact journal, tiered trust,
//!   canonical state roots, durability mode, durable claim audit, schema migration.
//! - **Should-use (7):** Snapshot policy, CRDT merge, quarantine store,
//!   quarantine promotion, retention policy, repair cycle audit, lease conflict.
//! - **Optional (2):** Offline coverage metrics, lifecycle transition cache.
//!
//! # Event Codes
//!
//! - `SQLMODEL_MODEL_REGISTERED`: A model was registered with the gate
//! - `SQLMODEL_SCHEMA_DRIFT_DETECTED`: Schema drift was detected for a model
//! - `SQLMODEL_ROUND_TRIP_PASS`: Round-trip serialisation/deserialisation passed
//! - `SQLMODEL_ROUND_TRIP_FAIL`: Round-trip serialisation/deserialisation failed
//! - `SQLMODEL_VERSION_COMPAT_FAIL`: Version compatibility check failed

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Model version constant
// ---------------------------------------------------------------------------

pub const MODEL_SCHEMA_VERSION: &str = "1.0.0";

// ---------------------------------------------------------------------------
// Mandatory models (12)
// ---------------------------------------------------------------------------

/// Fencing lease record — persists singleton-writer fencing tokens.
///
/// Owner: `connector::fencing`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencingLeaseRecord {
    pub lease_seq: u64,
    pub object_id: String,
    pub holder_id: String,
    pub epoch: u64,
    pub acquired_at: String,
    pub expires_at: String,
    pub fence_version: u32,
}

impl FencingLeaseRecord {
    pub fn model_name() -> &'static str {
        "FencingLeaseRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "fencing_leases"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "lease_seq",
            "object_id",
            "holder_id",
            "epoch",
            "acquired_at",
            "expires_at",
            "fence_version",
        ]
    }
}

/// Lease service record — persists lease lifecycle state.
///
/// Owner: `connector::lease_service`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseServiceRecord {
    pub lease_id: String,
    pub holder_id: String,
    pub resource_key: String,
    pub state: String,
    pub epoch: u64,
    pub granted_at: String,
    pub expires_at: String,
    pub renewed_count: u32,
}

impl LeaseServiceRecord {
    pub fn model_name() -> &'static str {
        "LeaseServiceRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "lease_service_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "lease_id",
            "holder_id",
            "resource_key",
            "state",
            "epoch",
            "granted_at",
            "expires_at",
            "renewed_count",
        ]
    }
}

/// Lease quorum record — persists quorum-based lease coordination state.
///
/// Owner: `connector::lease_coordinator`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseQuorumRecord {
    pub quorum_id: String,
    pub resource_key: String,
    pub participants: Vec<String>,
    pub ack_count: u32,
    pub required_acks: u32,
    pub epoch: u64,
    pub decided_at: Option<String>,
    pub outcome: String,
}

impl LeaseQuorumRecord {
    pub fn model_name() -> &'static str {
        "LeaseQuorumRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "lease_quorum_coordination"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "quorum_id",
            "resource_key",
            "participants",
            "ack_count",
            "required_acks",
            "epoch",
            "decided_at",
            "outcome",
        ]
    }
}

/// Rollout state record — persists connector rollout phase and lifecycle state.
///
/// Owner: `connector::rollout_state`
/// Classification: mandatory
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutStateRecord {
    pub connector_id: String,
    pub rollout_epoch: u64,
    pub lifecycle_state: String,
    pub health_gate_passed: bool,
    pub rollout_phase: String,
    pub activated_at: Option<String>,
    pub persisted_at: String,
    pub version: u32,
}

impl RolloutStateRecord {
    pub fn model_name() -> &'static str {
        "RolloutStateRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "rollout_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "connector_id",
            "rollout_epoch",
            "lifecycle_state",
            "health_gate_passed",
            "rollout_phase",
            "activated_at",
            "persisted_at",
            "version",
        ]
    }
}

/// Health gate policy record — persists health gate evaluation results.
///
/// Owner: `connector::health_gate`
/// Classification: mandatory
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthGatePolicyRecord {
    pub gate_id: String,
    pub connector_id: String,
    pub check_name: String,
    pub required: bool,
    pub passed: bool,
    pub message: Option<String>,
    pub evaluated_at: String,
    pub epoch: u64,
}

impl HealthGatePolicyRecord {
    pub fn model_name() -> &'static str {
        "HealthGatePolicyRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "health_gate_policy_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "gate_id",
            "connector_id",
            "check_name",
            "required",
            "passed",
            "message",
            "evaluated_at",
            "epoch",
        ]
    }
}

/// Control channel state record — persists sequence window for control messages.
///
/// Owner: `connector::control_channel`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlChannelStateRecord {
    pub channel_id: String,
    pub last_seq: u64,
    pub window_low: u64,
    pub window_high: u64,
    pub epoch: u64,
    pub updated_at: String,
}

impl ControlChannelStateRecord {
    pub fn model_name() -> &'static str {
        "ControlChannelStateRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "control_channel_sequence_window"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "channel_id",
            "last_seq",
            "window_low",
            "window_high",
            "epoch",
            "updated_at",
        ]
    }

    /// Validates one control-channel sequence replay window before WAL replay.
    pub fn validate_replay_window(&self) -> Result<(), String> {
        if self.channel_id.is_empty() {
            return Err("channel_id cannot be empty".to_string());
        }
        if self.window_high < self.window_low {
            return Err(format!(
                "window_high {} is below window_low {}",
                self.window_high, self.window_low
            ));
        }
        if self.last_seq < self.window_low {
            return Err(format!(
                "last_seq {} is below window_low {}",
                self.last_seq, self.window_low
            ));
        }
        if self.last_seq > self.window_high {
            return Err(format!(
                "last_seq {} is above window_high {}",
                self.last_seq, self.window_high
            ));
        }
        Ok(())
    }

    /// Validates WAL-ordered control-channel records for monotonic replay.
    pub fn validate_sequence_monotonicity_replay(records: &[Self]) -> Result<(), String> {
        let mut last_by_channel: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();

        for record in records {
            record.validate_replay_window()?;

            if let Some((previous_seq, previous_low, previous_high)) =
                last_by_channel.get(record.channel_id.as_str()).copied()
            {
                if record.last_seq <= previous_seq {
                    return Err(format!(
                        "channel {} last_seq {} is not greater than previous {}",
                        record.channel_id.as_str(),
                        record.last_seq,
                        previous_seq
                    ));
                }
                if record.window_low < previous_low {
                    return Err(format!(
                        "channel {} window_low {} is below previous {}",
                        record.channel_id.as_str(),
                        record.window_low,
                        previous_low
                    ));
                }
                if record.window_high < previous_high {
                    return Err(format!(
                        "channel {} window_high {} is below previous {}",
                        record.channel_id.as_str(),
                        record.window_high,
                        previous_high
                    ));
                }
            }

            last_by_channel.insert(
                record.channel_id.as_str(),
                (record.last_seq, record.window_low, record.window_high),
            );
        }

        Ok(())
    }
}

/// Artifact journal record — persists artifact write/read audit entries.
///
/// Owner: `connector::artifact_persistence`
/// Classification: mandatory
/// Source: codegen
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactJournalRecord {
    pub entry_id: String,
    pub artifact_hash: String,
    pub operation: String,
    pub actor_id: String,
    pub epoch: u64,
    pub timestamp: String,
    pub metadata_json: Option<String>,
}

impl std::fmt::Debug for ArtifactJournalRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactJournalRecord")
            .field("entry_id", &self.entry_id)
            .field("artifact_hash", &"[REDACTED]")
            .field("operation", &self.operation)
            .field("actor_id", &self.actor_id)
            .field("epoch", &self.epoch)
            .field("timestamp", &self.timestamp)
            .field("metadata_json", &self.metadata_json)
            .finish()
    }
}

impl ArtifactJournalRecord {
    pub fn model_name() -> &'static str {
        "ArtifactJournalRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "artifact_journal"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "entry_id",
            "artifact_hash",
            "operation",
            "actor_id",
            "epoch",
            "timestamp",
            "metadata_json",
        ]
    }
}

/// Tiered trust artifact record — persists trust artifacts with tier classification.
///
/// Owner: `connector::tiered_trust_storage`
/// Classification: mandatory
/// Source: codegen
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredTrustArtifactRecord {
    pub artifact_id: String,
    pub trust_tier: String,
    pub publisher_id: String,
    pub signature: String,
    pub assurance_level: u32,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked: bool,
}

impl std::fmt::Debug for TieredTrustArtifactRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TieredTrustArtifactRecord")
            .field("artifact_id", &self.artifact_id)
            .field("trust_tier", &self.trust_tier)
            .field("publisher_id", &self.publisher_id)
            .field("signature", &"[REDACTED]")
            .field("assurance_level", &self.assurance_level)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl TieredTrustArtifactRecord {
    pub fn model_name() -> &'static str {
        "TieredTrustArtifactRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "tiered_trust_storage"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "artifact_id",
            "trust_tier",
            "publisher_id",
            "signature",
            "assurance_level",
            "created_at",
            "expires_at",
            "revoked",
        ]
    }
}

/// Canonical state root record — persists state root hashes for integrity.
///
/// Owner: `connector::state_model`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalStateRootRecord {
    pub root_hash: String,
    pub epoch: u64,
    pub computed_at: String,
    pub input_count: u64,
    pub algorithm: String,
}

impl std::fmt::Debug for CanonicalStateRootRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanonicalStateRootRecord")
            .field("root_hash", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .field("computed_at", &self.computed_at)
            .field("input_count", &self.input_count)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl CanonicalStateRootRecord {
    pub fn model_name() -> &'static str {
        "CanonicalStateRootRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "canonical_state_roots"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "root_hash",
            "epoch",
            "computed_at",
            "input_count",
            "algorithm",
        ]
    }
}

/// Durability mode record — persists durability policy per domain.
///
/// Owner: `connector::durability`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurabilityModeRecord {
    pub domain_name: String,
    pub mode: String,
    pub wal_enabled: bool,
    pub sync_interval_ms: u64,
    pub updated_at: String,
}

impl DurabilityModeRecord {
    pub fn model_name() -> &'static str {
        "DurabilityModeRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "durability_mode_controls"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "domain_name",
            "mode",
            "wal_enabled",
            "sync_interval_ms",
            "updated_at",
        ]
    }
}

/// Durable claim audit record — persists audit trail for durable claim gate.
///
/// Owner: `connector::durable_claim_gate`
/// Classification: mandatory
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableClaimAuditRecord {
    pub claim_id: String,
    pub actor_id: String,
    pub claim_type: String,
    pub decision: String,
    pub reason: String,
    pub epoch: u64,
    pub decided_at: String,
}

impl DurableClaimAuditRecord {
    pub fn model_name() -> &'static str {
        "DurableClaimAuditRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "durable_claim_gate_audit"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "claim_id",
            "actor_id",
            "claim_type",
            "decision",
            "reason",
            "epoch",
            "decided_at",
        ]
    }
}

/// Schema migration record — tracks applied schema migrations.
///
/// Owner: `connector::schema_migration`
/// Classification: mandatory
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub migration_id: String,
    pub version_from: String,
    pub version_to: String,
    pub applied_at: String,
    pub checksum: String,
    pub reversible: bool,
}

impl SchemaMigrationRecord {
    pub fn model_name() -> &'static str {
        "SchemaMigrationRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "schema_migration_registry"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "migration_id",
            "version_from",
            "version_to",
            "applied_at",
            "checksum",
            "reversible",
        ]
    }
}

// ---------------------------------------------------------------------------
// Should-use models (7)
// ---------------------------------------------------------------------------

/// Snapshot policy record — persists snapshot scheduling state.
///
/// Owner: `connector::snapshot_policy`
/// Classification: should_use
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPolicyRecord {
    pub policy_id: String,
    pub domain_name: String,
    pub interval_seconds: u64,
    pub last_snapshot_at: Option<String>,
    pub next_snapshot_at: String,
    pub retention_count: u32,
}

impl SnapshotPolicyRecord {
    pub fn model_name() -> &'static str {
        "SnapshotPolicyRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "snapshot_policy_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "policy_id",
            "domain_name",
            "interval_seconds",
            "last_snapshot_at",
            "next_snapshot_at",
            "retention_count",
        ]
    }
}

/// CRDT merge state record — persists CRDT merge vector state.
///
/// Owner: `connector::crdt`
/// Classification: should_use
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtMergeStateRecord {
    pub crdt_id: String,
    pub crdt_type: String,
    pub vector_clock_json: String,
    pub merge_count: u64,
    pub last_merged_at: String,
}

impl CrdtMergeStateRecord {
    pub fn model_name() -> &'static str {
        "CrdtMergeStateRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "crdt_merge_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "crdt_id",
            "crdt_type",
            "vector_clock_json",
            "merge_count",
            "last_merged_at",
        ]
    }
}

/// Quarantine entry record — persists quarantined artifact state.
///
/// Owner: `connector::quarantine_store`
/// Classification: should_use
/// Source: codegen
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntryRecord {
    pub entry_id: String,
    pub artifact_hash: String,
    pub reason: String,
    pub severity: String,
    pub quarantined_at: String,
    pub quarantined_by: String,
    pub released: bool,
}

impl std::fmt::Debug for QuarantineEntryRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineEntryRecord")
            .field("entry_id", &self.entry_id)
            .field("artifact_hash", &"[REDACTED]")
            .field("reason", &self.reason)
            .field("severity", &self.severity)
            .field("quarantined_at", &self.quarantined_at)
            .field("quarantined_by", &self.quarantined_by)
            .field("released", &self.released)
            .finish()
    }
}

impl QuarantineEntryRecord {
    pub fn model_name() -> &'static str {
        "QuarantineEntryRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "quarantine_store_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "entry_id",
            "artifact_hash",
            "reason",
            "severity",
            "quarantined_at",
            "quarantined_by",
            "released",
        ]
    }
}

/// Quarantine promotion record — persists promotion/release receipts.
///
/// Owner: `connector::quarantine_promotion`
/// Classification: should_use
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePromotionRecord {
    pub promotion_id: String,
    pub entry_id: String,
    pub promoted_by: String,
    pub promoted_at: String,
    pub justification: String,
}

impl QuarantinePromotionRecord {
    pub fn model_name() -> &'static str {
        "QuarantinePromotionRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "quarantine_promotion_receipts"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "promotion_id",
            "entry_id",
            "promoted_by",
            "promoted_at",
            "justification",
        ]
    }
}

/// Retention policy record — persists data retention scheduling.
///
/// Owner: `connector::retention_policy`
/// Classification: should_use
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicyRecord {
    pub policy_id: String,
    pub domain_name: String,
    pub max_age_seconds: u64,
    pub max_entries: u64,
    pub last_purge_at: Option<String>,
    pub next_purge_at: String,
}

impl RetentionPolicyRecord {
    pub fn model_name() -> &'static str {
        "RetentionPolicyRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "retention_policy_state"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "policy_id",
            "domain_name",
            "max_age_seconds",
            "max_entries",
            "last_purge_at",
            "next_purge_at",
        ]
    }
}

/// Repair cycle audit record — persists repair cycle outcomes.
///
/// Owner: `connector::repair_controller`
/// Classification: should_use
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairCycleAuditRecord {
    pub cycle_id: String,
    pub domain_name: String,
    pub trigger: String,
    pub items_repaired: u64,
    pub items_failed: u64,
    pub started_at: String,
    pub completed_at: String,
}

impl RepairCycleAuditRecord {
    pub fn model_name() -> &'static str {
        "RepairCycleAuditRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "repair_cycle_audit"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "cycle_id",
            "domain_name",
            "trigger",
            "items_repaired",
            "items_failed",
            "started_at",
            "completed_at",
        ]
    }
}

/// Lease conflict audit record — persists lease conflict resolution events.
///
/// Owner: `connector::lease_conflict`
/// Classification: should_use
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseConflictAuditRecord {
    pub conflict_id: String,
    pub resource_key: String,
    pub holder_a: String,
    pub holder_b: String,
    pub resolution: String,
    pub resolved_at: String,
    pub epoch: u64,
}

impl LeaseConflictAuditRecord {
    pub fn model_name() -> &'static str {
        "LeaseConflictAuditRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "lease_conflict_audit"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "conflict_id",
            "resource_key",
            "holder_a",
            "holder_b",
            "resolution",
            "resolved_at",
            "epoch",
        ]
    }
}

// ---------------------------------------------------------------------------
// Optional models (2)
// ---------------------------------------------------------------------------

/// Offline coverage metric record — persists coverage tracking metrics.
///
/// Owner: `connector::offline_coverage`
/// Classification: optional
/// Source: codegen
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineCoverageMetricRecord {
    pub metric_id: String,
    pub domain_name: String,
    pub coverage_pct: f64,
    pub sampled_at: String,
    pub sample_size: u64,
}

impl OfflineCoverageMetricRecord {
    pub fn model_name() -> &'static str {
        "OfflineCoverageMetricRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "offline_coverage_metrics"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "metric_id",
            "domain_name",
            "coverage_pct",
            "sampled_at",
            "sample_size",
        ]
    }
}

/// Lifecycle transition cache record — caches recent state transitions.
///
/// Owner: `connector::lifecycle`
/// Classification: optional
/// Source: hand_authored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleTransitionCacheRecord {
    pub transition_id: String,
    pub connector_id: String,
    pub from_state: String,
    pub to_state: String,
    pub triggered_by: String,
    pub transitioned_at: String,
}

impl LifecycleTransitionCacheRecord {
    pub fn model_name() -> &'static str {
        "LifecycleTransitionCacheRecord"
    }

    pub fn model_version() -> &'static str {
        MODEL_SCHEMA_VERSION
    }

    pub fn table_name() -> &'static str {
        "lifecycle_transition_cache"
    }

    pub fn column_names() -> &'static [&'static str] {
        &[
            "transition_id",
            "connector_id",
            "from_state",
            "to_state",
            "triggered_by",
            "transitioned_at",
        ]
    }
}

// ---------------------------------------------------------------------------
// Model registry — enumerates all defined models
// ---------------------------------------------------------------------------

/// Metadata for a single model definition.
pub struct ModelMeta {
    pub name: &'static str,
    pub version: &'static str,
    pub table: &'static str,
    pub columns: &'static [&'static str],
    pub classification: &'static str,
    pub source: &'static str,
    pub owner_module: &'static str,
}

/// Returns metadata for all 21 typed models in canonical order.
///
/// # Examples
///
/// ```
/// use frankenengine_node::storage::models::all_model_metadata;
/// let metadata = all_model_metadata();
/// assert_eq!(metadata.len(), 21);
/// assert_eq!(metadata[0].name, "FencingLeaseRecord");
/// ```
pub fn all_model_metadata() -> Vec<ModelMeta> {
    vec![
        // Mandatory (12)
        ModelMeta {
            name: FencingLeaseRecord::model_name(),
            version: FencingLeaseRecord::model_version(),
            table: FencingLeaseRecord::table_name(),
            columns: FencingLeaseRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::fencing",
        },
        ModelMeta {
            name: LeaseServiceRecord::model_name(),
            version: LeaseServiceRecord::model_version(),
            table: LeaseServiceRecord::table_name(),
            columns: LeaseServiceRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::lease_service",
        },
        ModelMeta {
            name: LeaseQuorumRecord::model_name(),
            version: LeaseQuorumRecord::model_version(),
            table: LeaseQuorumRecord::table_name(),
            columns: LeaseQuorumRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::lease_coordinator",
        },
        ModelMeta {
            name: RolloutStateRecord::model_name(),
            version: RolloutStateRecord::model_version(),
            table: RolloutStateRecord::table_name(),
            columns: RolloutStateRecord::column_names(),
            classification: "mandatory",
            source: "codegen",
            owner_module: "connector::rollout_state",
        },
        ModelMeta {
            name: HealthGatePolicyRecord::model_name(),
            version: HealthGatePolicyRecord::model_version(),
            table: HealthGatePolicyRecord::table_name(),
            columns: HealthGatePolicyRecord::column_names(),
            classification: "mandatory",
            source: "codegen",
            owner_module: "connector::health_gate",
        },
        ModelMeta {
            name: ControlChannelStateRecord::model_name(),
            version: ControlChannelStateRecord::model_version(),
            table: ControlChannelStateRecord::table_name(),
            columns: ControlChannelStateRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::control_channel",
        },
        ModelMeta {
            name: ArtifactJournalRecord::model_name(),
            version: ArtifactJournalRecord::model_version(),
            table: ArtifactJournalRecord::table_name(),
            columns: ArtifactJournalRecord::column_names(),
            classification: "mandatory",
            source: "codegen",
            owner_module: "connector::artifact_persistence",
        },
        ModelMeta {
            name: TieredTrustArtifactRecord::model_name(),
            version: TieredTrustArtifactRecord::model_version(),
            table: TieredTrustArtifactRecord::table_name(),
            columns: TieredTrustArtifactRecord::column_names(),
            classification: "mandatory",
            source: "codegen",
            owner_module: "connector::tiered_trust_storage",
        },
        ModelMeta {
            name: CanonicalStateRootRecord::model_name(),
            version: CanonicalStateRootRecord::model_version(),
            table: CanonicalStateRootRecord::table_name(),
            columns: CanonicalStateRootRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::state_model",
        },
        ModelMeta {
            name: DurabilityModeRecord::model_name(),
            version: DurabilityModeRecord::model_version(),
            table: DurabilityModeRecord::table_name(),
            columns: DurabilityModeRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::durability",
        },
        ModelMeta {
            name: DurableClaimAuditRecord::model_name(),
            version: DurableClaimAuditRecord::model_version(),
            table: DurableClaimAuditRecord::table_name(),
            columns: DurableClaimAuditRecord::column_names(),
            classification: "mandatory",
            source: "hand_authored",
            owner_module: "connector::durable_claim_gate",
        },
        ModelMeta {
            name: SchemaMigrationRecord::model_name(),
            version: SchemaMigrationRecord::model_version(),
            table: SchemaMigrationRecord::table_name(),
            columns: SchemaMigrationRecord::column_names(),
            classification: "mandatory",
            source: "codegen",
            owner_module: "connector::schema_migration",
        },
        // Should-use (7)
        ModelMeta {
            name: SnapshotPolicyRecord::model_name(),
            version: SnapshotPolicyRecord::model_version(),
            table: SnapshotPolicyRecord::table_name(),
            columns: SnapshotPolicyRecord::column_names(),
            classification: "should_use",
            source: "codegen",
            owner_module: "connector::snapshot_policy",
        },
        ModelMeta {
            name: CrdtMergeStateRecord::model_name(),
            version: CrdtMergeStateRecord::model_version(),
            table: CrdtMergeStateRecord::table_name(),
            columns: CrdtMergeStateRecord::column_names(),
            classification: "should_use",
            source: "hand_authored",
            owner_module: "connector::crdt",
        },
        ModelMeta {
            name: QuarantineEntryRecord::model_name(),
            version: QuarantineEntryRecord::model_version(),
            table: QuarantineEntryRecord::table_name(),
            columns: QuarantineEntryRecord::column_names(),
            classification: "should_use",
            source: "codegen",
            owner_module: "connector::quarantine_store",
        },
        ModelMeta {
            name: QuarantinePromotionRecord::model_name(),
            version: QuarantinePromotionRecord::model_version(),
            table: QuarantinePromotionRecord::table_name(),
            columns: QuarantinePromotionRecord::column_names(),
            classification: "should_use",
            source: "codegen",
            owner_module: "connector::quarantine_promotion",
        },
        ModelMeta {
            name: RetentionPolicyRecord::model_name(),
            version: RetentionPolicyRecord::model_version(),
            table: RetentionPolicyRecord::table_name(),
            columns: RetentionPolicyRecord::column_names(),
            classification: "should_use",
            source: "hand_authored",
            owner_module: "connector::retention_policy",
        },
        ModelMeta {
            name: RepairCycleAuditRecord::model_name(),
            version: RepairCycleAuditRecord::model_version(),
            table: RepairCycleAuditRecord::table_name(),
            columns: RepairCycleAuditRecord::column_names(),
            classification: "should_use",
            source: "hand_authored",
            owner_module: "connector::repair_controller",
        },
        ModelMeta {
            name: LeaseConflictAuditRecord::model_name(),
            version: LeaseConflictAuditRecord::model_version(),
            table: LeaseConflictAuditRecord::table_name(),
            columns: LeaseConflictAuditRecord::column_names(),
            classification: "should_use",
            source: "hand_authored",
            owner_module: "connector::lease_conflict",
        },
        // Optional (2)
        ModelMeta {
            name: OfflineCoverageMetricRecord::model_name(),
            version: OfflineCoverageMetricRecord::model_version(),
            table: OfflineCoverageMetricRecord::table_name(),
            columns: OfflineCoverageMetricRecord::column_names(),
            classification: "optional",
            source: "codegen",
            owner_module: "connector::offline_coverage",
        },
        ModelMeta {
            name: LifecycleTransitionCacheRecord::model_name(),
            version: LifecycleTransitionCacheRecord::model_version(),
            table: LifecycleTransitionCacheRecord::table_name(),
            columns: LifecycleTransitionCacheRecord::column_names(),
            classification: "optional",
            source: "hand_authored",
            owner_module: "connector::lifecycle",
        },
    ]
}

// ---------------------------------------------------------------------------
// Production sqlmodel_rust typed schema & drift-audit boundary (bd-tenx3.1)
// ---------------------------------------------------------------------------

pub const EVENT_SQLMODEL_MODEL_REGISTERED: &str = "SQLMODEL_MODEL_REGISTERED";
pub const EVENT_SQLMODEL_SCHEMA_DRIFT_DETECTED: &str = "SQLMODEL_SCHEMA_DRIFT_DETECTED";
pub const EVENT_SQLMODEL_ROUND_TRIP_PASS: &str = "SQLMODEL_ROUND_TRIP_PASS";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSchemaAuditReport {
    pub store_id: String,
    pub event_code: String,
    pub is_drift_free: bool,
    pub expected_table_count: usize,
    pub observed_table_count: usize,
    pub expected_tables: Vec<String>,
    pub observed_tables: Vec<String>,
    pub operation_count: usize,
    pub destructive_operation_count: usize,
    pub operations_summary: Vec<String>,
    pub remediation_ddl: Vec<String>,
}

/// Build a typed [`sqlmodel_schema::ColumnInfo`] from [`sqlmodel_core::SqlType`].
pub fn typed_column(
    name: &str,
    sql_type: sqlmodel_core::SqlType,
    nullable: bool,
    primary_key: bool,
    auto_increment: bool,
) -> sqlmodel_schema::ColumnInfo {
    let type_name = sql_type.sql_name_for(sqlmodel_core::Dialect::Sqlite);
    sqlmodel_schema::ColumnInfo {
        name: name.to_string(),
        parsed_type: sqlmodel_schema::ParsedSqlType::parse(&type_name),
        sql_type: type_name,
        sqlite_collation: None,
        sqlite_generated: None,
        mysql: None,
        postgres: None,
        nullable,
        default: None,
        primary_key,
        auto_increment,
        comment: None,
    }
}

/// Build a typed [`sqlmodel_schema::TableInfo`] with explicit primary keys and unique constraints.
pub fn typed_table(
    name: &str,
    columns: Vec<sqlmodel_schema::ColumnInfo>,
    primary_key: Vec<&str>,
    unique_sets: Vec<(&str, Vec<&str>)>,
) -> sqlmodel_schema::TableInfo {
    let primary_key: Vec<String> = primary_key.into_iter().map(str::to_string).collect();
    let sqlite_autoincrement = primary_key.len() == 1
        && columns
            .iter()
            .any(|col| col.name == primary_key[0] && col.auto_increment);
    sqlmodel_schema::TableInfo {
        name: name.to_string(),
        columns,
        primary_key,
        foreign_keys: Vec::new(),
        unique_constraints: unique_sets
            .into_iter()
            .map(|(uk_name, cols)| sqlmodel_schema::UniqueConstraintInfo {
                name: if uk_name.is_empty() {
                    None
                } else {
                    Some(uk_name.to_string())
                },
                columns: cols.into_iter().map(str::to_string).collect(),
                postgres: None,
                sqlite_key_collations: Vec::new(),
            })
            .collect(),
        check_constraints: Vec::new(),
        indexes: Vec::new(),
        comment: None,
        sqlite_autoincrement,
        sqlite_strict: false,
        sqlite_without_rowid: false,
        sqlite_inline_desc_pk: None,
        sqlite_conflict_policies: Default::default(),
    }
}

fn infer_domain_column_spec(
    model_table: &str,
    col_name: &str,
    idx: usize,
) -> (sqlmodel_core::SqlType, bool) {
    use sqlmodel_core::SqlType;
    let nullable = matches!(
        (model_table, col_name),
        ("lease_quorum_coordination", "decided_at")
            | ("rollout_state", "activated_at")
            | ("health_gate_policy_state", "message")
            | ("artifact_journal", "metadata_json")
            | ("tiered_trust_storage", "expires_at")
            | ("snapshot_policy_state", "last_snapshot_at")
            | ("retention_policy_state", "last_purge_at")
    );
    let sql_type = if matches!(
        col_name,
        "health_gate_passed"
            | "required"
            | "passed"
            | "revoked"
            | "wal_enabled"
            | "reversible"
            | "released"
    ) {
        SqlType::Boolean
    } else if col_name == "coverage_pct" {
        SqlType::Real
    } else if matches!(
        col_name,
        "lease_seq"
            | "epoch"
            | "rollout_epoch"
            | "last_seq"
            | "window_low"
            | "window_high"
            | "input_count"
            | "sync_interval_ms"
            | "interval_seconds"
            | "merge_count"
            | "max_age_seconds"
            | "max_entries"
            | "items_repaired"
            | "items_failed"
            | "sample_size"
    ) {
        SqlType::BigInt
    } else if matches!(
        col_name,
        "fence_version"
            | "renewed_count"
            | "ack_count"
            | "required_acks"
            | "version"
            | "assurance_level"
            | "retention_count"
    ) {
        SqlType::Integer
    } else {
        let _ = idx;
        SqlType::Text
    };
    (sql_type, nullable)
}

/// Construct the canonical [`sqlmodel_schema::DatabaseSchema`] for all 21 classified domain models.
pub fn canonical_domain_database_schema() -> sqlmodel_schema::DatabaseSchema {
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    for meta in all_model_metadata() {
        let mut cols = Vec::with_capacity(meta.columns.len());
        let mut pk_cols = Vec::new();
        for (idx, &col_name) in meta.columns.iter().enumerate() {
            let (sql_type, nullable) = infer_domain_column_spec(meta.table, col_name, idx);
            let is_pk = idx == 0;
            if is_pk {
                pk_cols.push(col_name);
            }
            cols.push(typed_column(
                col_name,
                sql_type,
                nullable && !is_pk,
                is_pk,
                false,
            ));
        }
        let table = typed_table(meta.table, cols, pk_cols, Vec::new());
        schema.tables.insert(meta.table.to_string(), table);
    }
    schema
}

/// Render deterministic SQLite DDL statements for all 21 domain models via [`sqlmodel_schema::SqliteDdlGenerator`].
pub fn canonical_domain_sqlite_ddl() -> Vec<String> {
    use sqlmodel_schema::DdlGenerator as _;
    let expected = canonical_domain_database_schema();
    let empty = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    let mut table_names: Vec<&String> = expected.tables.keys().collect();
    table_names.sort();
    let ops: Vec<sqlmodel_schema::diff::SchemaOperation> = table_names
        .into_iter()
        .filter_map(|name| expected.tables.get(name).cloned())
        .map(sqlmodel_schema::diff::SchemaOperation::CreateTable)
        .collect();
    let _ = empty;
    sqlmodel_schema::SqliteDdlGenerator.generate_all(&ops)
}

/// Expected [`sqlmodel_schema::DatabaseSchema`] for `.franken-node/state/frankensqlite/telemetry.db`.
pub fn expected_telemetry_store_schema() -> sqlmodel_schema::DatabaseSchema {
    use sqlmodel_core::SqlType;
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    schema.tables.insert(
        "adapter_store".to_string(),
        typed_table(
            "adapter_store",
            vec![
                typed_column("class", SqlType::Text, false, true, false),
                typed_column("key", SqlType::Text, false, true, false),
                typed_column("value", SqlType::Blob, false, false, false),
                typed_column("updated_at", SqlType::Text, false, false, false),
            ],
            vec!["class", "key"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "adapter_audit_journal".to_string(),
        typed_table(
            "adapter_audit_journal",
            vec![
                typed_column("seq", SqlType::Integer, true, true, true),
                typed_column("class", SqlType::Text, false, false, false),
                typed_column("key", SqlType::Text, false, false, false),
                typed_column("value_sha256", SqlType::Text, false, false, false),
                typed_column("recorded_at", SqlType::Text, false, false, false),
            ],
            vec!["seq"],
            vec![("uk_adapter_audit_journal_key", vec!["key"])],
        ),
    );
    schema.tables.insert(
        "adapter_schema_versions".to_string(),
        typed_table(
            "adapter_schema_versions",
            vec![
                typed_column("version", SqlType::Integer, true, true, false),
                typed_column("applied_at", SqlType::Text, false, false, false),
                typed_column("description", SqlType::Text, false, false, false),
            ],
            vec!["version"],
            Vec::new(),
        ),
    );
    schema
}

/// Expected [`sqlmodel_schema::DatabaseSchema`] for `.franken-node/state/fleet-state.db`.
pub fn expected_fleet_store_schema() -> sqlmodel_schema::DatabaseSchema {
    use sqlmodel_core::SqlType;
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    schema.tables.insert(
        "fleet_meta".to_string(),
        typed_table(
            "fleet_meta",
            vec![
                typed_column("key", SqlType::Text, true, true, false),
                typed_column("value", SqlType::Text, false, false, false),
            ],
            vec!["key"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "fleet_actions".to_string(),
        typed_table(
            "fleet_actions",
            vec![
                typed_column("seq", SqlType::Integer, true, true, true),
                typed_column("action_id", SqlType::Text, false, false, false),
                typed_column("emitted_at", SqlType::Text, false, false, false),
                typed_column("action_json", SqlType::Text, false, false, false),
            ],
            vec!["seq"],
            vec![("uk_fleet_actions_action_id", vec!["action_id"])],
        ),
    );
    for table_name in ["fleet_nodes", "fleet_node_supervisor_heads"] {
        schema.tables.insert(
            table_name.to_string(),
            typed_table(
                table_name,
                vec![
                    typed_column("zone_id", SqlType::Text, false, true, false),
                    typed_column("node_id", SqlType::Text, false, true, false),
                    typed_column("status_json", SqlType::Text, false, false, false),
                ],
                vec!["zone_id", "node_id"],
                Vec::new(),
            ),
        );
    }
    schema.tables.insert(
        "fleet_epoch_commits".to_string(),
        typed_table(
            "fleet_epoch_commits",
            vec![
                typed_column("epoch", SqlType::Text, true, true, false),
                typed_column("commit_json", SqlType::Text, false, false, false),
            ],
            vec!["epoch"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "fleet_guarded_policy_publications".to_string(),
        typed_table(
            "fleet_guarded_policy_publications",
            vec![
                typed_column("action_id", SqlType::Text, true, true, false),
                typed_column("hold_action_id", SqlType::Text, false, false, false),
                typed_column("receipt_json", SqlType::Text, false, false, false),
            ],
            vec!["action_id"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "fleet_guarded_native_resumes".to_string(),
        typed_table(
            "fleet_guarded_native_resumes",
            vec![
                typed_column("action_id", SqlType::Text, true, true, false),
                typed_column("receipt_json", SqlType::Text, false, false, false),
            ],
            vec!["action_id"],
            Vec::new(),
        ),
    );
    schema
}

/// Expected [`sqlmodel_schema::DatabaseSchema`] for `.franken-node/state/trust-card-registry.v1.db`.
pub fn expected_trust_card_registry_schema() -> sqlmodel_schema::DatabaseSchema {
    use sqlmodel_core::SqlType;
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    schema.tables.insert(
        "registry_meta".to_string(),
        typed_table(
            "registry_meta",
            vec![
                typed_column("key", SqlType::Text, true, true, false),
                typed_column("value", SqlType::Text, false, false, false),
            ],
            vec!["key"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "registry_state".to_string(),
        typed_table(
            "registry_state",
            vec![
                typed_column("slot", SqlType::Text, true, true, false),
                typed_column("canonical_json", SqlType::Text, false, false, false),
            ],
            vec!["slot"],
            Vec::new(),
        ),
    );
    schema
}

/// Expected [`sqlmodel_schema::DatabaseSchema`] for `.franken-node/state/native-sessions.db`.
pub fn expected_native_sessions_schema() -> sqlmodel_schema::DatabaseSchema {
    use sqlmodel_core::SqlType;
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    schema.tables.insert(
        "native_sessions".to_string(),
        typed_table(
            "native_sessions",
            vec![
                typed_column("session_nonce", SqlType::Text, false, true, false),
                typed_column("admission_json", SqlType::Text, false, false, false),
                typed_column("outcome_json", SqlType::Text, true, false, false),
            ],
            vec!["session_nonce"],
            Vec::new(),
        ),
    );
    schema.tables.insert(
        "native_session_drains".to_string(),
        typed_table(
            "native_session_drains",
            vec![
                typed_column("drain_id", SqlType::Text, false, true, false),
                typed_column("project_root", SqlType::Text, false, false, false),
                typed_column("generation", SqlType::Integer, false, false, false),
                typed_column("state_json", SqlType::Text, false, false, false),
            ],
            vec!["drain_id"],
            vec![(
                "uk_native_session_drains_project_root_generation",
                vec!["project_root", "generation"],
            )],
        ),
    );
    schema.tables.insert(
        "native_session_admission_serialization".to_string(),
        typed_table(
            "native_session_admission_serialization",
            vec![
                typed_column("project_root", SqlType::Text, false, true, false),
                typed_column("transaction_nonce", SqlType::Text, false, false, false),
            ],
            vec!["project_root"],
            Vec::new(),
        ),
    );
    schema
}

fn describe_schema_operation(op: &sqlmodel_schema::diff::SchemaOperation) -> String {
    use sqlmodel_schema::diff::SchemaOperation;
    match op {
        SchemaOperation::UnsupportedTableIdentity { name } => {
            format!("unsupported_table_identity:{name}")
        }
        SchemaOperation::UnsupportedSqliteGeneratedKey { table, column } => {
            format!("unsupported_sqlite_generated_key:{table}.{column}")
        }
        SchemaOperation::UnsupportedSqliteColumn { table, column } => {
            format!("unsupported_sqlite_column:{table}.{column}")
        }
        SchemaOperation::UnsupportedPostgresColumn { table, column } => {
            format!("unsupported_postgres_column:{table}.{column}")
        }
        SchemaOperation::UnsupportedMysqlColumn { table, column } => {
            format!("unsupported_mysql_column:{table}.{column}")
        }
        SchemaOperation::CreateTable(t) => format!("missing_table:{}", t.name),
        SchemaOperation::DropTable(name) => format!("unexpected_table:{name}"),
        SchemaOperation::RenameTable { from, to } => format!("rename_table:{from}->{to}"),
        SchemaOperation::AddColumn { table, column } => {
            format!("missing_column:{table}.{}", column.name)
        }
        SchemaOperation::AddSqliteDefaultColumn { table_info, column } => {
            format!(
                "missing_sqlite_default_column:{}.{}",
                table_info.name, column.name
            )
        }
        SchemaOperation::AddSqliteColumns {
            table_info,
            columns,
        } => {
            let names = columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            format!("missing_sqlite_columns:{}({names})", table_info.name)
        }
        SchemaOperation::DropSqliteColumns {
            table_info,
            columns,
        } => {
            format!(
                "unexpected_sqlite_columns:{}({})",
                table_info.name,
                columns.join(",")
            )
        }
        SchemaOperation::DropColumn { table, column, .. } => {
            format!("unexpected_column:{table}.{column}")
        }
        SchemaOperation::AlterColumnType {
            table,
            column,
            from_type,
            to_type,
            ..
        } => format!("column_type_drift:{table}.{column}:{from_type}->{to_type}"),
        SchemaOperation::AlterColumnNullable {
            table,
            column,
            from_nullable,
            to_nullable,
            ..
        } => format!(
            "column_nullability_drift:{table}.{}:{from_nullable}->{to_nullable}",
            column.name
        ),
        SchemaOperation::AlterColumnDefault { table, column, .. } => {
            format!("column_default_drift:{table}.{column}")
        }
        SchemaOperation::AlterSqliteColumnCollation {
            table_info,
            column,
            from_collation,
            to_collation,
        } => format!(
            "column_collation_drift:{}.{column}:{}->{}",
            table_info.name,
            from_collation.as_deref().unwrap_or("BINARY"),
            to_collation.as_deref().unwrap_or("BINARY")
        ),
        SchemaOperation::AlterMysqlColumn {
            from,
            to,
            table_info,
        } => format!(
            "mysql_column_drift:{}.{}:{}->{}",
            table_info.name, to.name, from.sql_type, to.sql_type
        ),
        SchemaOperation::AlterPostgresColumn {
            from,
            to,
            table_info,
        } => format!(
            "postgres_column_drift:{}.{}:{}->{}",
            table_info.name, to.name, from.sql_type, to.sql_type
        ),
        SchemaOperation::AlterSqliteGeneratedColumn {
            from,
            to,
            table_info,
        } => format!(
            "sqlite_generated_column_drift:{}.{}:{}->{}",
            table_info.name, to.name, from.sql_type, to.sql_type
        ),
        SchemaOperation::RenameColumn { table, from, to } => {
            format!("rename_column:{table}.{from}->{to}")
        }
        SchemaOperation::AddPrimaryKey { table, columns, .. } => {
            format!("missing_pk:{table}({})", columns.join(","))
        }
        SchemaOperation::DropPrimaryKey { table, .. } => format!("unexpected_pk:{table}"),
        SchemaOperation::ReorderPrimaryKey {
            table_info,
            columns,
        } => format!("reorder_pk:{}({})", table_info.name, columns.join(",")),
        SchemaOperation::UnsupportedCompositeForeignKey { table, name } => {
            format!("unsupported_composite_fk:{table}.{name}")
        }
        SchemaOperation::SetCompositeForeignKey {
            table_info,
            members,
            ..
        } => {
            let cols = members
                .iter()
                .map(|m| m.column.as_str())
                .collect::<Vec<_>>()
                .join(",");
            format!("composite_fk:{}({cols})", table_info.name)
        }
        SchemaOperation::AddForeignKey { table, fk, .. } => {
            format!("missing_fk:{table}.{}", fk.column)
        }
        SchemaOperation::DropForeignKey { table, name, .. } => {
            format!("unexpected_fk:{table}.{name}")
        }
        SchemaOperation::UnsupportedUniqueDefinition { table } => {
            format!("unsupported_unique:{table}")
        }
        SchemaOperation::AddUnique {
            table, constraint, ..
        } => format!("missing_unique:{table}({})", constraint.columns.join(",")),
        SchemaOperation::DropUnique { table, name, .. } => {
            format!("unexpected_unique:{table}.{name}")
        }
        SchemaOperation::AlterCheckConstraints { table_info, .. } => {
            format!("check_constraints_drift:{}", table_info.name)
        }
        SchemaOperation::CreateIndex { table, index } => {
            format!("missing_index:{table}.{}", index.name)
        }
        SchemaOperation::DropIndex { table, name, .. } => {
            format!("unexpected_index:{table}.{name}")
        }
    }
}

/// Compare an introspected [`sqlmodel_schema::DatabaseSchema`] against an expected schema.
///
/// SQLite's omitted model collations mean BINARY for qualification, even though
/// the migration diff treats omitted native policies as requests to preserve
/// live settings. Audit an explicit clone of that contract without changing the
/// caller's expected model. Equivalent generated unique indexes and automatic
/// constraint names are normalized only after their key semantics match.
pub fn audit_database_schema(
    store_id: &str,
    observed: &sqlmodel_schema::DatabaseSchema,
    expected: &sqlmodel_schema::DatabaseSchema,
) -> StoreSchemaAuditReport {
    use sqlmodel_schema::DdlGenerator as _;
    let mut normalized_expected = expected.clone();
    if normalized_expected.dialect == sqlmodel_schema::Dialect::Sqlite {
        for table in normalized_expected.tables.values_mut() {
            for column in &mut table.columns {
                column
                    .sqlite_collation
                    .get_or_insert_with(|| "BINARY".to_string());
            }
            let column_collations: std::collections::BTreeMap<_, _> = table
                .columns
                .iter()
                .map(|column| {
                    (
                        column.name.clone(),
                        column
                            .sqlite_collation
                            .clone()
                            .unwrap_or_else(|| "BINARY".to_string()),
                    )
                })
                .collect();
            for constraint in &mut table.unique_constraints {
                constraint.sqlite_key_collations = constraint
                    .columns
                    .iter()
                    .enumerate()
                    .map(|(ordinal, column)| {
                        Some(
                            constraint
                                .sqlite_key_collations
                                .get(ordinal)
                                .cloned()
                                .flatten()
                                .or_else(|| column_collations.get(column).cloned())
                                .unwrap_or_else(|| "BINARY".to_string()),
                        )
                    })
                    .collect();
            }
        }
    }
    let mut normalized_observed = observed.clone();
    for (table_name, obs_table) in &mut normalized_observed.tables {
        if let Some(exp_table) = normalized_expected.tables.get(table_name) {
            // SqliteDdlGenerator emits named unique constraints as standalone
            // CREATE UNIQUE INDEX statements. Match their full-table uniqueness
            // semantics without hiding partial/expression indexes or duplicates.
            let mut standalone_indexes = Vec::with_capacity(obs_table.indexes.len());
            for index in obs_table.indexes.drain(..) {
                let equivalent_unique = if index.unique
                    && index.native_terms.is_none()
                    && index.sqlite_terms.is_none()
                    && !exp_table
                        .indexes
                        .iter()
                        .any(|expected| expected.name == index.name)
                    && !obs_table
                        .unique_constraints
                        .iter()
                        .any(|constraint| constraint.columns == index.columns)
                {
                    exp_table.unique_constraints.iter().find(|constraint| {
                        constraint.columns == index.columns
                            && constraint.columns.iter().enumerate().all(|(ordinal, _)| {
                                let actual = index
                                    .sqlite_key_collations
                                    .get(ordinal)
                                    .and_then(Option::as_deref)
                                    .unwrap_or("BINARY");
                                let expected = constraint
                                    .sqlite_key_collations
                                    .get(ordinal)
                                    .and_then(Option::as_deref)
                                    .unwrap_or("BINARY");
                                actual.eq_ignore_ascii_case(expected)
                            })
                    })
                } else {
                    None
                };
                if let Some(constraint) = equivalent_unique {
                    obs_table
                        .unique_constraints
                        .push(sqlmodel_schema::UniqueConstraintInfo {
                            name: constraint.name.clone(),
                            columns: index.columns,
                            postgres: None,
                            sqlite_key_collations: constraint.sqlite_key_collations.clone(),
                        });
                } else {
                    standalone_indexes.push(index);
                }
            }
            obs_table.indexes = standalone_indexes;
            for obs_uk in &mut obs_table.unique_constraints {
                if let Some(exp_uk) = exp_table
                    .unique_constraints
                    .iter()
                    .find(|candidate| candidate.columns == obs_uk.columns)
                {
                    obs_uk.name.clone_from(&exp_uk.name);
                }
            }
        }
    }

    let mut diff = sqlmodel_schema::diff::schema_diff(&normalized_observed, &normalized_expected);
    if normalized_expected.dialect == sqlmodel_schema::Dialect::Sqlite {
        // The migration diff preserves SQLite allocator policy. Qualification
        // must reject a changed AUTOINCREMENT contract even when the remaining
        // column metadata is identical; applying that change needs a migration.
        for (table_name, expected_table) in &normalized_expected.tables {
            let Some(observed_table) = normalized_observed.table(table_name) else {
                continue;
            };
            for expected_column in &expected_table.columns {
                let Some(observed_column) = observed_table.column(&expected_column.name) else {
                    continue;
                };
                if observed_column.auto_increment != expected_column.auto_increment
                    && !diff.operations.iter().any(|operation| {
                        matches!(
                            operation,
                            sqlmodel_schema::diff::SchemaOperation::UnsupportedSqliteColumn {
                                table,
                                column,
                            } if table == table_name && column == &expected_column.name
                        )
                    })
                {
                    diff.operations.push(
                        sqlmodel_schema::diff::SchemaOperation::UnsupportedSqliteColumn {
                            table: table_name.clone(),
                            column: expected_column.name.clone(),
                        },
                    );
                }
            }
        }
    }
    let mut expected_tables: Vec<String> = expected.tables.keys().cloned().collect();
    expected_tables.sort();
    let mut observed_tables: Vec<String> = normalized_observed.tables.keys().cloned().collect();
    observed_tables.sort();

    let operations_summary: Vec<String> =
        diff.operations
            .iter()
            .map(|operation| {
                if let sqlmodel_schema::diff::SchemaOperation::UnsupportedSqliteColumn {
                    table,
                    column,
                } = operation
                    && let (Some(actual), Some(expected)) = (
                        normalized_observed
                            .table(table)
                            .and_then(|table| table.column(column)),
                        normalized_expected
                            .table(table)
                            .and_then(|table| table.column(column)),
                    )
                {
                    if actual.auto_increment != expected.auto_increment {
                        return format!(
                            "column_auto_increment_drift:{table}.{column}:{}->{}",
                            actual.auto_increment, expected.auto_increment
                        );
                    }
                    let actual = actual.sqlite_collation.as_deref().unwrap_or("BINARY");
                    let expected = expected.sqlite_collation.as_deref().unwrap_or("BINARY");
                    if !actual.eq_ignore_ascii_case(expected) {
                        return format!(
                            "column_collation_drift:{table}.{column}:{actual}->{expected}"
                        );
                    }
                }
                describe_schema_operation(operation)
            })
            .collect();
    let remediation_ddl = sqlmodel_schema::SqliteDdlGenerator.generate_all(&diff.operations);
    let is_drift_free = diff.is_empty();

    StoreSchemaAuditReport {
        store_id: store_id.to_string(),
        event_code: if is_drift_free {
            EVENT_SQLMODEL_ROUND_TRIP_PASS.to_string()
        } else {
            EVENT_SQLMODEL_SCHEMA_DRIFT_DETECTED.to_string()
        },
        is_drift_free,
        expected_table_count: expected_tables.len(),
        observed_table_count: observed_tables.len(),
        expected_tables,
        observed_tables,
        operation_count: diff.len(),
        destructive_operation_count: diff.destructive_operations().len(),
        operations_summary,
        remediation_ddl,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn control_channel_record(
        channel_id: &str,
        last_seq: u64,
        window_low: u64,
        window_high: u64,
    ) -> ControlChannelStateRecord {
        ControlChannelStateRecord {
            channel_id: channel_id.to_string(),
            last_seq,
            window_low,
            window_high,
            epoch: 7,
            updated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn all_model_metadata_returns_21_entries() {
        assert_eq!(all_model_metadata().len(), 21);
    }

    #[test]
    fn mandatory_models_count_is_12() {
        let count = all_model_metadata()
            .iter()
            .filter(|m| m.classification == "mandatory")
            .count();
        assert_eq!(count, 12);
    }

    #[test]
    fn should_use_models_count_is_7() {
        let count = all_model_metadata()
            .iter()
            .filter(|m| m.classification == "should_use")
            .count();
        assert_eq!(count, 7);
    }

    #[test]
    fn optional_models_count_is_2() {
        let count = all_model_metadata()
            .iter()
            .filter(|m| m.classification == "optional")
            .count();
        assert_eq!(count, 2);
    }

    #[test]
    fn all_model_names_unique() {
        let meta = all_model_metadata();
        let mut names: Vec<&str> = meta.iter().map(|m| m.name).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), total, "duplicate model names found");
    }

    #[test]
    fn all_table_names_unique() {
        let meta = all_model_metadata();
        let mut tables: Vec<&str> = meta.iter().map(|m| m.table).collect();
        let total = tables.len();
        tables.sort();
        tables.dedup();
        assert_eq!(tables.len(), total, "duplicate table names found");
    }

    #[test]
    fn all_models_have_nonempty_columns() {
        for m in all_model_metadata() {
            assert!(!m.columns.is_empty(), "model {} has no columns", m.name);
        }
    }

    #[test]
    fn all_models_have_version_1_0_0() {
        for m in all_model_metadata() {
            assert_eq!(
                m.version, "1.0.0",
                "model {} has unexpected version {}",
                m.name, m.version
            );
        }
    }

    #[test]
    fn fencing_lease_record_serde_roundtrip() {
        let record = FencingLeaseRecord {
            lease_seq: 42,
            object_id: "obj-1".into(),
            holder_id: "holder-a".into(),
            epoch: 7,
            acquired_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T01:00:00Z".into(),
            fence_version: 1,
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: FencingLeaseRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn rollout_state_record_serde_roundtrip() {
        let record = RolloutStateRecord {
            connector_id: "conn-1".into(),
            rollout_epoch: 5,
            lifecycle_state: "active".into(),
            health_gate_passed: true,
            rollout_phase: "canary".into(),
            activated_at: Some("2026-01-01T00:00:00Z".into()),
            persisted_at: "2026-01-01T00:01:00Z".into(),
            version: 3,
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: RolloutStateRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn schema_migration_record_serde_roundtrip() {
        let record = SchemaMigrationRecord {
            migration_id: "mig-001".into(),
            version_from: "0.9.0".into(),
            version_to: "1.0.0".into(),
            applied_at: "2026-01-15T12:00:00Z".into(),
            checksum: "sha256:abc123".into(),
            reversible: true,
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: SchemaMigrationRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn quarantine_entry_record_serde_roundtrip() {
        let record = QuarantineEntryRecord {
            entry_id: "qe-1".into(),
            artifact_hash: "sha256:def456".into(),
            reason: "suspicious behavior".into(),
            severity: "high".into(),
            quarantined_at: "2026-02-01T00:00:00Z".into(),
            quarantined_by: "system".into(),
            released: false,
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: QuarantineEntryRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn lifecycle_transition_serde_roundtrip() {
        let record = LifecycleTransitionCacheRecord {
            transition_id: "lt-1".into(),
            connector_id: "conn-2".into(),
            from_state: "initializing".into(),
            to_state: "active".into(),
            triggered_by: "health_gate_pass".into(),
            transitioned_at: "2026-02-10T08:00:00Z".into(),
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: LifecycleTransitionCacheRecord =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn fencing_lease_record_rejects_missing_required_holder_id() {
        let value = serde_json::json!({
            "lease_seq": 42,
            "object_id": "obj-1",
            "epoch": 7,
            "acquired_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T01:00:00Z",
            "fence_version": 1
        });

        let err = serde_json::from_value::<FencingLeaseRecord>(value)
            .expect_err("missing holder_id must fail deserialization");

        assert!(err.to_string().contains("holder_id"));
    }

    #[test]
    fn lease_service_record_rejects_null_non_optional_state() {
        let value = serde_json::json!({
            "lease_id": "lease-1",
            "holder_id": "holder-a",
            "resource_key": "resource-a",
            "state": null,
            "epoch": 7,
            "granted_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T01:00:00Z",
            "renewed_count": 0
        });

        let err = serde_json::from_value::<LeaseServiceRecord>(value)
            .expect_err("null state must fail deserialization");

        // serde type-mismatch errors do not embed the field name; assert the
        // rejection is a schema/data error (cf. is_syntax() for malformed JSON).
        assert!(err.is_data());
    }

    #[test]
    fn lease_quorum_record_rejects_string_ack_count() {
        let value = serde_json::json!({
            "quorum_id": "quorum-1",
            "resource_key": "resource-a",
            "participants": ["a", "b"],
            "ack_count": "2",
            "required_acks": 2,
            "epoch": 7,
            "decided_at": null,
            "outcome": "pending"
        });

        let err = serde_json::from_value::<LeaseQuorumRecord>(value)
            .expect_err("string ack_count must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn rollout_state_record_rejects_string_health_gate_flag() {
        let value = serde_json::json!({
            "connector_id": "conn-1",
            "rollout_epoch": 5,
            "lifecycle_state": "active",
            "health_gate_passed": "true",
            "rollout_phase": "canary",
            "activated_at": null,
            "persisted_at": "2026-01-01T00:01:00Z",
            "version": 3
        });

        let err = serde_json::from_value::<RolloutStateRecord>(value)
            .expect_err("string health gate flag must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn schema_migration_record_rejects_boolean_checksum() {
        let value = serde_json::json!({
            "migration_id": "mig-001",
            "version_from": "0.9.0",
            "version_to": "1.0.0",
            "applied_at": "2026-01-15T12:00:00Z",
            "checksum": true,
            "reversible": true
        });

        let err = serde_json::from_value::<SchemaMigrationRecord>(value)
            .expect_err("boolean checksum must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn offline_coverage_metric_rejects_string_coverage_pct() {
        let value = serde_json::json!({
            "metric_id": "metric-1",
            "domain_name": "connector",
            "coverage_pct": "0.99",
            "sampled_at": "2026-01-01T00:00:00Z",
            "sample_size": 100
        });

        let err = serde_json::from_value::<OfflineCoverageMetricRecord>(value)
            .expect_err("string coverage_pct must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn lifecycle_transition_cache_rejects_null_required_state() {
        let value = serde_json::json!({
            "transition_id": "lt-1",
            "connector_id": "conn-2",
            "from_state": "initializing",
            "to_state": null,
            "triggered_by": "health_gate_pass",
            "transitioned_at": "2026-02-10T08:00:00Z"
        });

        let err = serde_json::from_value::<LifecycleTransitionCacheRecord>(value)
            .expect_err("null to_state must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn malformed_json_rejects_model_deserialization() {
        let err = serde_json::from_str::<FencingLeaseRecord>("{not-json")
            .expect_err("malformed JSON must fail deserialization");

        assert!(err.is_syntax());
    }

    #[test]
    fn health_gate_policy_rejects_null_required_flag() {
        let value = serde_json::json!({
            "gate_id": "gate-1",
            "connector_id": "conn-1",
            "check_name": "startup",
            "required": null,
            "passed": true,
            "message": null,
            "evaluated_at": "2026-01-01T00:00:00Z",
            "epoch": 7
        });

        let err = serde_json::from_value::<HealthGatePolicyRecord>(value)
            .expect_err("null required flag must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn control_channel_state_rejects_negative_window_low() {
        let value = serde_json::json!({
            "channel_id": "chan-1",
            "last_seq": 10,
            "window_low": -1,
            "window_high": 32,
            "epoch": 7,
            "updated_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<ControlChannelStateRecord>(value)
            .expect_err("negative window_low must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn control_channel_sequence_monotonicity_replay_accepts_strictly_increasing_windows() {
        let records = vec![
            control_channel_record("chan-a", 10, 1, 10),
            control_channel_record("chan-b", 1, 1, 1),
            control_channel_record("chan-a", 11, 2, 11),
            control_channel_record("chan-b", 3, 1, 3),
        ];

        ControlChannelStateRecord::validate_sequence_monotonicity_replay(&records)
            .expect("strictly increasing per-channel windows must validate");
    }

    #[test]
    fn control_channel_sequence_monotonicity_replay_rejects_duplicate_last_seq() {
        let records = vec![
            control_channel_record("chan-a", 10, 1, 10),
            control_channel_record("chan-a", 10, 1, 10),
        ];

        let err = ControlChannelStateRecord::validate_sequence_monotonicity_replay(&records)
            .expect_err("duplicate sequence number must fail replay validation");

        assert!(err.contains("not greater than previous"));
    }

    #[test]
    fn control_channel_sequence_monotonicity_replay_rejects_window_regression() {
        let records = vec![
            control_channel_record("chan-a", 10, 5, 10),
            control_channel_record("chan-a", 11, 4, 11),
        ];

        let err = ControlChannelStateRecord::validate_sequence_monotonicity_replay(&records)
            .expect_err("replay window regression must fail validation");

        assert!(err.contains("window_low"));
    }

    #[test]
    fn artifact_journal_rejects_object_metadata_json() {
        let value = serde_json::json!({
            "entry_id": "entry-1",
            "artifact_hash": "sha256:abc",
            "operation": "write",
            "actor_id": "actor-1",
            "epoch": 7,
            "timestamp": "2026-01-01T00:00:00Z",
            "metadata_json": {"unexpected": true}
        });

        let err = serde_json::from_value::<ArtifactJournalRecord>(value)
            .expect_err("object metadata_json must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn tiered_trust_artifact_rejects_string_assurance_level() {
        let value = serde_json::json!({
            "artifact_id": "artifact-1",
            "trust_tier": "high",
            "publisher_id": "publisher-1",
            "signature": "sig-1",
            "assurance_level": "3",
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": null,
            "revoked": false
        });

        let err = serde_json::from_value::<TieredTrustArtifactRecord>(value)
            .expect_err("string assurance_level must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn canonical_state_root_rejects_array_root_hash() {
        let value = serde_json::json!({
            "root_hash": ["sha256:abc"],
            "epoch": 7,
            "computed_at": "2026-01-01T00:00:00Z",
            "input_count": 3,
            "algorithm": "sha256"
        });

        let err = serde_json::from_value::<CanonicalStateRootRecord>(value)
            .expect_err("array root_hash must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn durability_mode_rejects_string_wal_enabled() {
        let value = serde_json::json!({
            "domain_name": "connector",
            "mode": "strict",
            "wal_enabled": "true",
            "sync_interval_ms": 1000,
            "updated_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<DurabilityModeRecord>(value)
            .expect_err("string wal_enabled must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn durable_claim_audit_rejects_missing_decided_at() {
        let value = serde_json::json!({
            "claim_id": "claim-1",
            "actor_id": "actor-1",
            "claim_type": "durability",
            "decision": "deny",
            "reason": "insufficient evidence",
            "epoch": 7
        });

        let err = serde_json::from_value::<DurableClaimAuditRecord>(value)
            .expect_err("missing decided_at must fail deserialization");

        assert!(err.to_string().contains("decided_at"));
    }

    #[test]
    fn snapshot_policy_rejects_string_retention_count() {
        let value = serde_json::json!({
            "policy_id": "snapshot-1",
            "domain_name": "connector",
            "interval_seconds": 60,
            "last_snapshot_at": null,
            "next_snapshot_at": "2026-01-01T00:01:00Z",
            "retention_count": "10"
        });

        let err = serde_json::from_value::<SnapshotPolicyRecord>(value)
            .expect_err("string retention_count must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn crdt_merge_state_rejects_object_vector_clock_json() {
        let value = serde_json::json!({
            "crdt_id": "crdt-1",
            "crdt_type": "lww",
            "vector_clock_json": {"node-a": 1},
            "merge_count": 3,
            "last_merged_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<CrdtMergeStateRecord>(value)
            .expect_err("object vector_clock_json must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn retention_policy_rejects_negative_max_entries() {
        let value = serde_json::json!({
            "policy_id": "retention-1",
            "domain_name": "connector",
            "max_age_seconds": 3600,
            "max_entries": -1,
            "last_purge_at": null,
            "next_purge_at": "2026-01-01T01:00:00Z"
        });

        let err = serde_json::from_value::<RetentionPolicyRecord>(value)
            .expect_err("negative max_entries must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn lease_service_record_rejects_negative_renewed_count() {
        let value = serde_json::json!({
            "lease_id": "lease-1",
            "holder_id": "holder-a",
            "resource_key": "resource-a",
            "state": "granted",
            "epoch": 7,
            "granted_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T01:00:00Z",
            "renewed_count": -1
        });

        let err = serde_json::from_value::<LeaseServiceRecord>(value)
            .expect_err("negative renewed_count must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn lease_quorum_record_rejects_non_array_participants() {
        let value = serde_json::json!({
            "quorum_id": "quorum-1",
            "resource_key": "resource-a",
            "participants": "node-a,node-b",
            "ack_count": 2,
            "required_acks": 2,
            "epoch": 7,
            "decided_at": null,
            "outcome": "pending"
        });

        let err = serde_json::from_value::<LeaseQuorumRecord>(value)
            .expect_err("non-array participants must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn quarantine_entry_record_rejects_string_released_flag() {
        let value = serde_json::json!({
            "entry_id": "qe-1",
            "artifact_hash": "sha256:def456",
            "reason": "suspicious behavior",
            "severity": "high",
            "quarantined_at": "2026-02-01T00:00:00Z",
            "quarantined_by": "system",
            "released": "false"
        });

        let err = serde_json::from_value::<QuarantineEntryRecord>(value)
            .expect_err("string released flag must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn quarantine_promotion_record_rejects_missing_justification() {
        let value = serde_json::json!({
            "promotion_id": "promotion-1",
            "entry_id": "qe-1",
            "promoted_by": "operator-1",
            "promoted_at": "2026-02-01T01:00:00Z"
        });

        let err = serde_json::from_value::<QuarantinePromotionRecord>(value)
            .expect_err("missing justification must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn repair_cycle_audit_rejects_float_items_repaired() {
        let value = serde_json::json!({
            "cycle_id": "repair-1",
            "domain_name": "connector",
            "trigger": "integrity_sweep",
            "items_repaired": 1.5,
            "items_failed": 0,
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:01:00Z"
        });

        let err = serde_json::from_value::<RepairCycleAuditRecord>(value)
            .expect_err("float items_repaired must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn lease_conflict_audit_rejects_null_holder_b() {
        let value = serde_json::json!({
            "conflict_id": "conflict-1",
            "resource_key": "resource-a",
            "holder_a": "holder-a",
            "holder_b": null,
            "resolution": "deny-second-holder",
            "resolved_at": "2026-01-01T00:00:00Z",
            "epoch": 7
        });

        let err = serde_json::from_value::<LeaseConflictAuditRecord>(value)
            .expect_err("null holder_b must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn offline_coverage_metric_rejects_negative_sample_size() {
        let value = serde_json::json!({
            "metric_id": "metric-1",
            "domain_name": "connector",
            "coverage_pct": 0.99,
            "sampled_at": "2026-01-01T00:00:00Z",
            "sample_size": -1
        });

        let err = serde_json::from_value::<OfflineCoverageMetricRecord>(value)
            .expect_err("negative sample_size must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn lifecycle_transition_cache_rejects_numeric_triggered_by() {
        let value = serde_json::json!({
            "transition_id": "lt-1",
            "connector_id": "conn-2",
            "from_state": "initializing",
            "to_state": "active",
            "triggered_by": 42,
            "transitioned_at": "2026-02-10T08:00:00Z"
        });

        let err = serde_json::from_value::<LifecycleTransitionCacheRecord>(value)
            .expect_err("numeric triggered_by must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn fencing_lease_record_rejects_string_lease_seq() {
        let value = serde_json::json!({
            "lease_seq": "42",
            "object_id": "obj-1",
            "holder_id": "holder-a",
            "epoch": 7,
            "acquired_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T01:00:00Z",
            "fence_version": 1
        });

        let err = serde_json::from_value::<FencingLeaseRecord>(value)
            .expect_err("string lease_seq must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn control_channel_state_rejects_missing_updated_at() {
        let value = serde_json::json!({
            "channel_id": "chan-1",
            "last_seq": 10,
            "window_low": 1,
            "window_high": 32,
            "epoch": 7
        });

        let err = serde_json::from_value::<ControlChannelStateRecord>(value)
            .expect_err("missing updated_at must fail deserialization");

        assert!(err.to_string().contains("updated_at"));
    }

    #[test]
    fn tiered_trust_artifact_rejects_string_revoked_flag() {
        let value = serde_json::json!({
            "artifact_id": "artifact-1",
            "trust_tier": "high",
            "publisher_id": "publisher-1",
            "signature": "sig-1",
            "assurance_level": 3,
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": null,
            "revoked": "false"
        });

        let err = serde_json::from_value::<TieredTrustArtifactRecord>(value)
            .expect_err("string revoked flag must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn canonical_state_root_rejects_negative_input_count() {
        let value = serde_json::json!({
            "root_hash": "sha256:abc",
            "epoch": 7,
            "computed_at": "2026-01-01T00:00:00Z",
            "input_count": -1,
            "algorithm": "sha256"
        });

        let err = serde_json::from_value::<CanonicalStateRootRecord>(value)
            .expect_err("negative input_count must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn durability_mode_rejects_negative_sync_interval() {
        let value = serde_json::json!({
            "domain_name": "connector",
            "mode": "strict",
            "wal_enabled": true,
            "sync_interval_ms": -1,
            "updated_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<DurabilityModeRecord>(value)
            .expect_err("negative sync_interval_ms must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn snapshot_policy_rejects_null_next_snapshot_at() {
        let value = serde_json::json!({
            "policy_id": "snapshot-1",
            "domain_name": "connector",
            "interval_seconds": 60,
            "last_snapshot_at": null,
            "next_snapshot_at": null,
            "retention_count": 10
        });

        let err = serde_json::from_value::<SnapshotPolicyRecord>(value)
            .expect_err("null next_snapshot_at must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn crdt_merge_state_rejects_negative_merge_count() {
        let value = serde_json::json!({
            "crdt_id": "crdt-1",
            "crdt_type": "lww",
            "vector_clock_json": "{\"node-a\":1}",
            "merge_count": -1,
            "last_merged_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<CrdtMergeStateRecord>(value)
            .expect_err("negative merge_count must fail deserialization");

        assert!(err.is_data());
    }

    #[test]
    fn repair_cycle_audit_rejects_missing_completed_at() {
        let value = serde_json::json!({
            "cycle_id": "repair-1",
            "domain_name": "connector",
            "trigger": "integrity_sweep",
            "items_repaired": 1,
            "items_failed": 0,
            "started_at": "2026-01-01T00:00:00Z"
        });

        let err = serde_json::from_value::<RepairCycleAuditRecord>(value)
            .expect_err("missing completed_at must fail deserialization");

        assert!(err.to_string().contains("completed_at"));
    }

    #[test]
    fn owner_module_uniqueness_per_model() {
        let meta = all_model_metadata();
        for m in &meta {
            let count = meta.iter().filter(|other| other.name == m.name).count();
            assert_eq!(count, 1, "model {} appears {} times", m.name, count);
        }
    }

    #[test]
    fn negative_fencing_lease_record_with_u64_max_epoch_serializes_safely() {
        let record = FencingLeaseRecord {
            lease_seq: u64::MAX,
            object_id: "obj-max".into(),
            holder_id: "holder-max".into(),
            epoch: u64::MAX,
            acquired_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T01:00:00Z".into(),
            fence_version: u32::MAX,
        };

        // Should serialize without overflow or panic
        let json_result = serde_json::to_string(&record);
        assert!(json_result.is_ok());

        let json = json_result.unwrap();
        let parsed_result: Result<FencingLeaseRecord, _> = serde_json::from_str(&json);
        assert!(parsed_result.is_ok());

        let parsed = parsed_result.unwrap();
        assert_eq!(parsed.epoch, u64::MAX);
        assert_eq!(parsed.fence_version, u32::MAX);
    }

    #[test]
    fn negative_lease_quorum_record_with_extremely_large_participants_list() {
        // Create a very large participants list to test memory handling
        let large_participants: Vec<String> =
            (0..10000).map(|i| format!("participant-{}", i)).collect();

        let record = LeaseQuorumRecord {
            quorum_id: "large-quorum".into(),
            resource_key: "resource-large".into(),
            participants: large_participants.clone(),
            ack_count: 0,
            required_acks: u32::try_from(large_participants.len()).unwrap_or(u32::MAX),
            epoch: 1,
            decided_at: None,
            outcome: "pending".into(),
        };

        // Should handle large data structures without panic
        let start = std::time::Instant::now();
        let json_result = serde_json::to_string(&record);
        let serialize_duration = start.elapsed();

        assert!(json_result.is_ok());
        assert!(serialize_duration < std::time::Duration::from_secs(5));

        // Test deserialization
        let json = json_result.unwrap();
        let parse_start = std::time::Instant::now();
        let parsed_result: Result<LeaseQuorumRecord, _> = serde_json::from_str(&json);
        let parse_duration = parse_start.elapsed();

        assert!(parsed_result.is_ok());
        assert!(parse_duration < std::time::Duration::from_secs(5));

        let parsed = parsed_result.unwrap();
        assert_eq!(parsed.participants.len(), 10000);
    }

    #[test]
    fn negative_artifact_journal_record_with_unicode_injection_in_metadata() {
        // Test various Unicode edge cases in JSON metadata field
        let malicious_metadata_values = vec![
            r#"{"key":"\u0000null_byte"}"#,
            r#"{"bidi":"\u202Eoverride\u202D"}"#,
            r#"{"zwsp":"\u200Binvisible"}"#,
            r#"{"emoji":"💀\uD83D\uDC80"}"#,
            r#"{"combining":"e\u0301acute"}"#,
            r#"{"control":"\u001F\u007F\u0001"}"#,
        ];

        for metadata_json in malicious_metadata_values {
            let record = ArtifactJournalRecord {
                entry_id: "unicode-test".into(),
                artifact_hash: "sha256:test".into(),
                operation: "write".into(),
                actor_id: "test-actor".into(),
                epoch: 1,
                timestamp: "2026-01-01T00:00:00Z".into(),
                metadata_json: Some(metadata_json.to_string()),
            };

            // Should serialize/deserialize with Unicode content literally preserved
            let json_result = serde_json::to_string(&record);
            assert!(json_result.is_ok());

            let json = json_result.unwrap();
            let parsed_result: Result<ArtifactJournalRecord, _> = serde_json::from_str(&json);
            assert!(parsed_result.is_ok());

            let parsed = parsed_result.unwrap();
            assert_eq!(parsed.metadata_json, record.metadata_json);
        }
    }

    #[test]
    fn negative_offline_coverage_metric_with_extreme_floating_point_values() {
        let extreme_float_values = vec![
            f64::MAX,
            f64::MIN,
            f64::MIN_POSITIVE,
            f64::EPSILON,
            std::f64::consts::PI,
            std::f64::consts::E,
            1e308,  // Near overflow
            1e-308, // Near underflow
        ];

        for coverage_pct in extreme_float_values {
            let record = OfflineCoverageMetricRecord {
                metric_id: format!("metric-{}", coverage_pct),
                domain_name: "test".into(),
                coverage_pct,
                sampled_at: "2026-01-01T00:00:00Z".into(),
                sample_size: 1,
            };

            // Should handle extreme float values safely
            let json_result = serde_json::to_string(&record);
            assert!(json_result.is_ok());

            let json = json_result.unwrap();
            let parsed_result: Result<OfflineCoverageMetricRecord, _> = serde_json::from_str(&json);

            // Either parse successfully or fail gracefully (no panic)
            if let Ok(parsed) = parsed_result {
                // If parsed successfully, value should be preserved or appropriately bounded
                assert!(parsed.coverage_pct.is_finite() || coverage_pct.is_finite());
            }
        }
    }

    #[test]
    fn negative_offline_coverage_metric_with_non_finite_float_values() {
        let non_finite_values = vec![f64::NAN, f64::INFINITY, f64::NEG_INFINITY];

        for coverage_pct in non_finite_values {
            let json_value = serde_json::json!({
                "metric_id": "nan-test",
                "domain_name": "test",
                "coverage_pct": coverage_pct,
                "sampled_at": "2026-01-01T00:00:00Z",
                "sample_size": 1
            });

            // Non-finite values should be handled gracefully in JSON
            let json_result = serde_json::to_string(&json_value);
            assert!(json_result.is_ok());

            // But parsing into the struct might reject non-finite values
            let parsed_result: Result<OfflineCoverageMetricRecord, _> =
                serde_json::from_value(json_value);

            // Should either succeed (if serde allows) or fail gracefully (no panic)
            match parsed_result {
                Ok(record) => {
                    // If it succeeded, check if the value was preserved or normalized
                    if coverage_pct.is_nan() {
                        assert!(record.coverage_pct.is_nan() || record.coverage_pct.is_finite());
                    }
                }
                Err(err) => {
                    // Graceful failure is acceptable for non-finite values.
                    // serde_json maps non-finite floats to JSON null, so the
                    // rejection is a schema/data error (no field name embedded).
                    assert!(err.is_data());
                }
            }
        }
    }

    #[test]
    fn negative_control_channel_state_with_sequence_window_boundary_violations() {
        let boundary_test_cases = vec![(100, 50, 75), (10, 20, 5), (10, 20, 25)];

        for (window_low, window_high, last_seq) in boundary_test_cases {
            let channel_id = format!("chan-{}-{}-{}", window_low, window_high, last_seq);
            let record =
                control_channel_record(channel_id.as_str(), last_seq, window_low, window_high);

            let json_result = serde_json::to_string(&record);
            assert!(json_result.is_ok());

            let json = json_result.unwrap();
            let parsed_result: Result<ControlChannelStateRecord, _> = serde_json::from_str(&json);
            assert!(parsed_result.is_ok());

            let parsed = parsed_result.unwrap();
            assert_eq!(parsed.window_low, window_low);
            assert_eq!(parsed.window_high, window_high);
            assert_eq!(parsed.last_seq, last_seq);
            assert!(
                parsed.validate_replay_window().is_err(),
                "invalid replay window should fail storage conformance validation: {parsed:?}"
            );
        }

        assert!(
            control_channel_record("chan-max", u64::MAX, u64::MAX, u64::MAX)
                .validate_replay_window()
                .is_ok(),
            "maximal closed replay window remains valid"
        );
    }

    #[test]
    fn negative_schema_migration_record_with_malformed_version_strings() {
        let malformed_versions = vec![
            "",                  // Empty version
            "not.a.version",     // Non-semver
            "1.0.0-alpha+build", // Complex semver
            "v1.0.0",            // Prefixed version
            "1.0",               // Incomplete version
            "1.0.0.0",           // Too many components
            "∞.∞.∞",             // Unicode numbers
            "1.0.0\x00",         // Null byte
            "1.0.0\n",           // Newline
            " 1.0.0 ",           // Whitespace padding
        ];

        for version_str in malformed_versions {
            let record = SchemaMigrationRecord {
                migration_id: "malformed-version-test".into(),
                version_from: version_str.to_string(),
                version_to: "1.0.0".into(),
                applied_at: "2026-01-01T00:00:00Z".into(),
                checksum: "sha256:test".into(),
                reversible: true,
            };

            // Should serialize malformed version strings literally
            let json_result = serde_json::to_string(&record);
            assert!(json_result.is_ok());

            let json = json_result.unwrap();
            let parsed_result: Result<SchemaMigrationRecord, _> = serde_json::from_str(&json);
            assert!(parsed_result.is_ok());

            let parsed = parsed_result.unwrap();
            assert_eq!(parsed.version_from, version_str);
        }
    }

    #[test]
    fn negative_crdt_merge_state_with_deeply_nested_vector_clock_json() {
        // Create deeply nested JSON structure to test parsing limits
        let mut deep_json = String::new();
        for _ in 0..1000 {
            deep_json.push_str(r#"{"nested":"#);
        }
        deep_json.push_str("\"value\"");
        for _ in 0..1000 {
            deep_json.push('}');
        }

        let record = CrdtMergeStateRecord {
            crdt_id: "deep-json-test".into(),
            crdt_type: "lww".into(),
            vector_clock_json: deep_json.clone(),
            merge_count: 1,
            last_merged_at: "2026-01-01T00:00:00Z".into(),
        };

        // Should handle deeply nested JSON string as literal content
        let start = std::time::Instant::now();
        let json_result = serde_json::to_string(&record);
        let serialize_duration = start.elapsed();

        assert!(json_result.is_ok());
        assert!(serialize_duration < std::time::Duration::from_secs(10));

        let json = json_result.unwrap();
        let parse_start = std::time::Instant::now();
        let parsed_result: Result<CrdtMergeStateRecord, _> = serde_json::from_str(&json);
        let parse_duration = parse_start.elapsed();

        assert!(parsed_result.is_ok());
        assert!(parse_duration < std::time::Duration::from_secs(10));

        let parsed = parsed_result.unwrap();
        assert_eq!(parsed.vector_clock_json, deep_json);
    }

    #[test]
    fn negative_tiered_trust_artifact_with_zero_and_maximum_assurance_levels() {
        let extreme_assurance_levels = vec![0, u32::MAX];

        for assurance_level in extreme_assurance_levels {
            let record = TieredTrustArtifactRecord {
                artifact_id: format!("artifact-assurance-{}", assurance_level),
                trust_tier: "test".into(),
                publisher_id: "test-publisher".into(),
                signature: "test-signature".into(),
                assurance_level,
                created_at: "2026-01-01T00:00:00Z".into(),
                expires_at: None,
                revoked: false,
            };

            // Should handle extreme assurance levels safely
            let json_result = serde_json::to_string(&record);
            assert!(json_result.is_ok());

            let json = json_result.unwrap();
            let parsed_result: Result<TieredTrustArtifactRecord, _> = serde_json::from_str(&json);
            assert!(parsed_result.is_ok());

            let parsed = parsed_result.unwrap();
            assert_eq!(parsed.assurance_level, assurance_level);
        }
    }

    #[test]
    fn negative_all_models_handle_extremely_long_string_fields_without_panic() {
        // Test with 1MB string values in various string fields
        let huge_string = "x".repeat(1_000_000);

        // Test a few representative models with long string values
        let fencing_record = FencingLeaseRecord {
            lease_seq: 1,
            object_id: huge_string.clone(),
            holder_id: "holder".into(),
            epoch: 1,
            acquired_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T01:00:00Z".into(),
            fence_version: 1,
        };

        let start = std::time::Instant::now();
        let json_result = serde_json::to_string(&fencing_record);
        let duration = start.elapsed();

        assert!(json_result.is_ok());
        assert!(duration < std::time::Duration::from_secs(30));

        // Test parsing large JSON back
        let json = json_result.unwrap();
        assert!(json.len() > 1_000_000);

        let parse_start = std::time::Instant::now();
        let parsed_result: Result<FencingLeaseRecord, _> = serde_json::from_str(&json);
        let parse_duration = parse_start.elapsed();

        assert!(parsed_result.is_ok());
        assert!(parse_duration < std::time::Duration::from_secs(30));

        let parsed = parsed_result.unwrap();
        assert_eq!(parsed.object_id.len(), 1_000_000);
    }

    #[test]
    fn negative_model_metadata_consistency_under_memory_pressure() {
        // Test all_model_metadata under repeated calls to check for memory leaks/issues
        for _ in 0..1000 {
            let meta = all_model_metadata();
            assert_eq!(meta.len(), 21);

            // Verify structure consistency
            for m in &meta {
                assert!(!m.name.is_empty());
                assert!(!m.table.is_empty());
                assert!(!m.columns.is_empty());
                assert!(!m.classification.is_empty());
                assert!(!m.source.is_empty());
                assert!(!m.owner_module.is_empty());
                assert_eq!(m.version, "1.0.0");
            }
        }
    }

    #[test]
    fn canonical_domain_database_schema_covers_all_21_models_and_generates_ddl() {
        let schema = canonical_domain_database_schema();
        assert_eq!(schema.tables.len(), 21);
        for meta in all_model_metadata() {
            let table = schema
                .table(meta.table)
                .expect("every classified model must map to a TableInfo");
            assert_eq!(table.columns.len(), meta.columns.len());
            assert_eq!(table.primary_key, vec![meta.columns[0].to_string()]);
        }
        let ddl = canonical_domain_sqlite_ddl();
        assert_eq!(ddl.len(), 21);
        let audit = crate::storage::durable_adapter::DurableFrankensqliteAdapter::audit_materialized_schema(
            "canonical_21",
            &ddl,
            &schema,
        )
        .expect("generated domain DDL must execute and introspect");
        assert!(audit.is_drift_free, "{:?}", audit.operations_summary);
        assert_eq!(audit.event_code, EVENT_SQLMODEL_ROUND_TRIP_PASS);
        assert_eq!(audit.operation_count, 0);
    }

    #[test]
    fn audit_reports_sqlite_collation_direction_bd_ucnom() {
        let expected = expected_telemetry_store_schema();
        let mut observed = expected.clone();
        let column = observed
            .tables
            .get_mut("adapter_store")
            .unwrap()
            .columns
            .iter_mut()
            .find(|c| c.name == "updated_at")
            .unwrap();
        column.sqlite_collation = Some("NOCASE".into());
        let audit = audit_database_schema("telemetry", &observed, &expected);
        assert!(!audit.is_drift_free);
        assert_eq!(
            audit.operations_summary,
            ["column_collation_drift:adapter_store.updated_at:NOCASE->BINARY"]
        );
        assert!(!audit.remediation_ddl.is_empty());
    }

    #[test]
    fn audit_database_schema_detects_missing_table_and_column_drift() {
        let expected = expected_telemetry_store_schema();
        let mut drifted = expected.clone();
        drifted.tables.remove("adapter_schema_versions");
        if let Some(store_table) = drifted.tables.get_mut("adapter_store") {
            store_table.columns.pop();
        }
        let audit = audit_database_schema("telemetry", &drifted, &expected);
        assert!(!audit.is_drift_free);
        assert_eq!(audit.event_code, EVENT_SQLMODEL_SCHEMA_DRIFT_DETECTED);
        assert!(audit.operation_count >= 2);
        assert!(
            audit
                .operations_summary
                .iter()
                .any(|op| op == "missing_table:adapter_schema_versions")
        );
        assert!(
            audit
                .operations_summary
                .iter()
                .any(|op| op == "missing_column:adapter_store.updated_at")
        );
        assert!(!audit.remediation_ddl.is_empty());
    }
}
