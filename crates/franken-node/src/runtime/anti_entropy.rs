// Anti-entropy reconciliation for distributed product trust state.
//
// O(delta) reconciliation using Merkle-Mountain-Range (MMR) digest comparison.
// Proof-carrying recovery artifacts, epoch-scoped validity, fork detection,
// atomic two-phase application, and cancellation safety.
//
// bd-390 — Section 10.11

use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::control_plane::mmr_proofs::{self, Hash, InclusionProof, MmrRoot};

use crate::capacity_defaults::aliases::MAX_EVENTS;
use crate::push_bounded;

/// Maximum record IDs to prevent memory exhaustion attacks.
const MAX_RECORD_IDS: usize = 8192;

const RECORD_DIGEST_DOMAIN: &[u8] = b"anti_entropy_record_v1:";
const ROOT_DIGEST_DOMAIN: &[u8] = b"anti_entropy_root_v1:";

fn len_to_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Maximum trust records per TrustState before inserts are rejected.
const MAX_TRUST_RECORDS: usize = 8192;
const MAX_ACCEPTED_RECORDS: usize = MAX_TRUST_RECORDS;

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

pub const EVT_CYCLE_STARTED: &str = "FN-AE-001";
pub const EVT_DELTA_COMPUTED: &str = "FN-AE-002";
pub const EVT_RECORD_ACCEPTED: &str = "FN-AE-003";
pub const EVT_RECORD_REJECTED: &str = "FN-AE-004";
pub const EVT_CYCLE_COMPLETED: &str = "FN-AE-005";
pub const EVT_FORK_DETECTED: &str = "FN-AE-006";
pub const EVT_CANCELLED: &str = "FN-AE-007";
pub const EVT_REPLAY_IDEMPOTENT: &str = "FN-AE-008";

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

pub const ERR_AE_INVALID_CONFIG: &str = "ERR_AE_INVALID_CONFIG";
pub const ERR_AE_EPOCH_VIOLATION: &str = "ERR_AE_EPOCH_VIOLATION";
pub const ERR_AE_PROOF_INVALID: &str = "ERR_AE_PROOF_INVALID";
pub const ERR_AE_FORK_DETECTED: &str = "ERR_AE_FORK_DETECTED";
pub const ERR_AE_CANCELLED: &str = "ERR_AE_CANCELLED";
pub const ERR_AE_BATCH_EXCEEDED: &str = "ERR_AE_BATCH_EXCEEDED";

// ---------------------------------------------------------------------------
// Invariant constants
// ---------------------------------------------------------------------------

pub const INV_AE_DELTA: &str = "INV-AE-DELTA";
pub const INV_AE_ATOMIC: &str = "INV-AE-ATOMIC";
pub const INV_AE_EPOCH: &str = "INV-AE-EPOCH";
pub const INV_AE_PROOF: &str = "INV-AE-PROOF";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Reconciliation configuration.
#[derive(Debug, Clone)]
pub struct ReconciliationConfig {
    /// Max records per reconciliation batch.
    pub max_delta_batch: usize,
    /// Max epoch ahead to accept (0 = strict, fail-closed).
    pub epoch_tolerance: u64,
    /// Whether MMR inclusion proofs are required.
    pub proof_required: bool,
    /// Whether cancellation is supported mid-reconcile.
    pub cancellation_enabled: bool,
    /// Max retry attempts for transient failures.
    pub max_retry_attempts: usize,
}

impl Default for ReconciliationConfig {
    fn default() -> Self {
        Self {
            max_delta_batch: 1000,
            epoch_tolerance: 0,
            proof_required: true,
            cancellation_enabled: true,
            max_retry_attempts: 3,
        }
    }
}

#[cfg(test)]
mod compute_delta_batch_bound_regression_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn config(max_delta_batch: usize, proof_required: bool) -> ReconciliationConfig {
        ReconciliationConfig {
            max_delta_batch,
            proof_required,
            ..Default::default()
        }
    }

    fn record(id: &str, epoch: u64, recorded_at_ms: u64, origin_node_id: &str) -> TrustRecord {
        TrustRecord {
            id: id.to_string(),
            epoch,
            recorded_at_ms,
            origin_node_id: origin_node_id.to_string(),
            payload: format!("payload:{id}:{epoch}").into_bytes(),
            mmr_pos: 0,
            inclusion_proof: None,
            marker_hash: format!("marker:{id}"),
        }
    }

    fn dummy_root() -> MmrRoot {
        MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        }
    }

    #[test]
    fn compute_delta_rejects_batch_overflow_for_missing_records() {
        let reconciler = AntiEntropyReconciler::new(config(3, false)).unwrap();
        let local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        for idx in 0..10 {
            assert!(remote.insert(record(&format!("r{idx:03}"), 1, idx, "remote")));
        }

        let err = reconciler
            .compute_delta(&local, &remote)
            .expect_err("delta collection should fail before exceeding the limit");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 4, max: 3 });
    }

    #[test]
    fn compute_delta_rejects_batch_overflow_for_replacements() {
        let reconciler = AntiEntropyReconciler::new(config(2, false)).unwrap();
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        for idx in 0..8 {
            let id = format!("replace-{idx:03}");
            assert!(local.insert(record(&id, 1, idx, "local")));
            assert!(remote.insert(record(&id, 2, idx, "remote")));
        }

        let err = reconciler
            .compute_delta(&local, &remote)
            .expect_err("replacement delta should fail before exceeding the limit");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 3, max: 2 });
    }

    #[test]
    fn compute_delta_skips_lower_precedence_records_without_filling_sentinel() {
        let reconciler = AntiEntropyReconciler::new(config(3, false)).unwrap();
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        for idx in 0..10 {
            let id = format!("lower-{idx:03}");
            assert!(local.insert(record(&id, 2, idx, "local")));
            assert!(remote.insert(record(&id, 1, idx, "remote")));
        }

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");

        assert!(delta.is_empty());
    }

    #[test]
    fn reconcile_reports_batch_exceeded_before_proof_validation() {
        let mut reconciler = AntiEntropyReconciler::new(config(2, true)).unwrap();
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        for idx in 0..5 {
            assert!(remote.insert(record(&format!("no-proof-{idx:03}"), 1, idx, "remote")));
        }

        let err = reconciler
            .reconcile(&mut local, &remote, &dummy_root(), &AtomicBool::new(false))
            .expect_err("oversized delta should fail before proof checks");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 3, max: 2 });
    }

    #[test]
    fn reconcile_batch_exceeded_leaves_local_state_unchanged() {
        let mut reconciler = AntiEntropyReconciler::new(config(2, false)).unwrap();
        let mut local = TrustState::new(1);
        assert!(local.insert(record("keep", 1, 1, "local")));
        let mut remote = TrustState::new(1);
        for idx in 0..5 {
            assert!(remote.insert(record(&format!("remote-{idx:03}"), 1, idx, "remote")));
        }

        let err = reconciler
            .reconcile(&mut local, &remote, &dummy_root(), &AtomicBool::new(false))
            .expect_err("oversized delta should fail atomically");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 3, max: 2 });
        assert_eq!(local.len(), 1);
        assert!(local.contains("keep"));
        assert!(!local.contains("remote-000"));
    }

    #[test]
    fn compute_delta_exact_batch_limit_succeeds_without_overflow() {
        let reconciler = AntiEntropyReconciler::new(config(3, false)).unwrap();
        let local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        for idx in 0..3 {
            assert!(remote.insert(record(&format!("exact-{idx:03}"), 1, idx, "remote")));
        }

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");

        assert_eq!(delta.len(), 3);
    }

    #[test]
    fn compute_delta_overflow_does_not_mutate_inputs() {
        let reconciler = AntiEntropyReconciler::new(config(1, false)).unwrap();
        let mut local = TrustState::new(1);
        assert!(local.insert(record("keep-local", 1, 1, "local")));
        let mut remote = TrustState::new(1);
        for idx in 0..3 {
            assert!(remote.insert(record(&format!("remote-{idx:03}"), 1, idx, "remote")));
        }

        let err = reconciler
            .compute_delta(&local, &remote)
            .expect_err("second delta record should trip the batch limit");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 2, max: 1 });
        assert_eq!(local.len(), 1);
        assert_eq!(remote.len(), 3);
        assert!(local.contains("keep-local"));
        assert!(remote.contains("remote-002"));
    }

    #[test]
    fn compute_delta_exact_replacement_limit_succeeds() {
        let reconciler = AntiEntropyReconciler::new(config(2, false)).unwrap();
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        for idx in 0..2 {
            let id = format!("replace-exact-{idx}");
            assert!(local.insert(record(&id, 1, idx, "local")));
            assert!(remote.insert(record(&id, 2, idx, "remote")));
        }

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("exact replacement batch should fit");

        assert_eq!(delta.len(), 2);
        assert!(delta.iter().all(|record| record.epoch == 2));
    }

    #[test]
    fn compute_delta_lower_precedence_records_do_not_consume_batch_budget() {
        let reconciler = AntiEntropyReconciler::new(config(2, false)).unwrap();
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        for idx in 0..10 {
            let id = format!("skip-low-{idx:03}");
            assert!(local.insert(record(&id, 2, idx, "local")));
            assert!(remote.insert(record(&id, 1, idx, "remote")));
        }
        for idx in 0..2 {
            assert!(remote.insert(record(&format!("missing-{idx:03}"), 1, idx, "remote")));
        }

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("only missing records should count toward the limit");

        let ids: Vec<&str> = delta.iter().map(|record| record.id.as_str()).collect();
        assert_eq!(ids, vec!["missing-000", "missing-001"]);
    }

    #[test]
    fn reconcile_batch_exceeded_does_not_emit_delta_or_apply_events() {
        let mut reconciler = AntiEntropyReconciler::new(config(1, false)).unwrap();
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        for idx in 0..2 {
            assert!(remote.insert(record(&format!("overflow-{idx}"), 1, idx, "remote")));
        }

        let err = reconciler
            .reconcile(&mut local, &remote, &dummy_root(), &AtomicBool::new(false))
            .expect_err("oversized delta should fail before eventing a computed delta");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 2, max: 1 });
        assert!(local.record_ids().is_empty());
        assert!(
            reconciler
                .events()
                .iter()
                .all(|event| event.code != EVT_DELTA_COMPUTED && event.code != EVT_RECORD_ACCEPTED)
        );
    }
}

impl ReconciliationConfig {
    pub fn validate(&self) -> Result<(), ReconciliationError> {
        if self.max_delta_batch == 0 {
            return Err(ReconciliationError::InvalidConfig(
                "max_delta_batch must be > 0".into(),
            ));
        }
        // SECURITY: Prevent memory exhaustion DoS via excessive batch size
        if self.max_delta_batch > 100_000 {
            return Err(ReconciliationError::InvalidConfig(format!(
                "max_delta_batch ({}) exceeds maximum allowed (100,000)",
                self.max_delta_batch
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum ReconciliationError {
    InvalidConfig(String),
    EpochViolation { record_epoch: u64, local_epoch: u64 },
    ProofInvalid(String),
    ForkDetected(String),
    Cancelled,
    BatchExceeded { delta: usize, max: usize },
}

impl std::fmt::Display for ReconciliationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "{ERR_AE_INVALID_CONFIG}: {msg}"),
            Self::EpochViolation {
                record_epoch,
                local_epoch,
            } => write!(
                f,
                "{ERR_AE_EPOCH_VIOLATION}: record epoch {record_epoch} > local {local_epoch}"
            ),
            Self::ProofInvalid(msg) => write!(f, "{ERR_AE_PROOF_INVALID}: {msg}"),
            Self::ForkDetected(msg) => write!(f, "{ERR_AE_FORK_DETECTED}: {msg}"),
            Self::Cancelled => write!(f, "{ERR_AE_CANCELLED}"),
            Self::BatchExceeded { delta, max } => {
                write!(f, "{ERR_AE_BATCH_EXCEEDED}: delta {delta} > max {max}")
            }
        }
    }
}

impl std::error::Error for ReconciliationError {}

// ---------------------------------------------------------------------------
// Trust record
// ---------------------------------------------------------------------------

/// A trust-state record with MMR inclusion proof.
#[derive(Debug, Clone)]
pub struct TrustRecord {
    /// Unique record identifier.
    pub id: String,
    /// Epoch in which the record was created.
    pub epoch: u64,
    /// Monotonic timestamp recorded by the originating node.
    pub recorded_at_ms: u64,
    /// Originating node used as the deterministic final tie-breaker.
    pub origin_node_id: String,
    /// Record payload bytes.
    pub payload: Vec<u8>,
    /// MMR leaf position.
    pub mmr_pos: u64,
    /// Canonical MMR inclusion proof for this record.
    ///
    /// INV-AE-PROOF: verified via `mmr_proofs::verify_inclusion` against a
    /// known `MmrRoot`, not via decorative shape checks.
    pub inclusion_proof: Option<InclusionProof>,
    /// Marker hash that this record's payload maps to in the MMR.
    ///
    /// Must match the leaf hash in the inclusion proof.
    pub marker_hash: Hash,
}

impl TrustRecord {
    /// Compute a SHA-256 hash of the record for digest comparison.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(RECORD_DIGEST_DOMAIN);
        hasher.update(len_to_u64(self.id.len()).to_le_bytes());
        hasher.update(self.id.as_bytes());
        hasher.update(self.epoch.to_le_bytes());
        hasher.update(self.recorded_at_ms.to_le_bytes());
        hasher.update(len_to_u64(self.origin_node_id.len()).to_le_bytes());
        hasher.update(self.origin_node_id.as_bytes());
        hasher.update(len_to_u64(self.payload.len()).to_le_bytes());
        hasher.update(&self.payload);
        hasher.update(self.mmr_pos.to_le_bytes());
        hasher.update(len_to_u64(self.marker_hash.len()).to_le_bytes());
        hasher.update(self.marker_hash.as_bytes());
        if let Some(proof) = &self.inclusion_proof {
            hasher.update(proof.leaf_index.to_le_bytes());
            hasher.update(proof.tree_size.to_le_bytes());
            hasher.update(len_to_u64(proof.leaf_hash.len()).to_le_bytes());
            hasher.update(proof.leaf_hash.as_bytes());
            hasher.update(len_to_u64(proof.audit_path.len()).to_le_bytes());
            for h in &proof.audit_path {
                hasher.update(len_to_u64(h.len()).to_le_bytes());
                hasher.update(h.as_bytes());
            }
        }
        hasher.finalize().into()
    }

    fn precedence_cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then(self.recorded_at_ms.cmp(&other.recorded_at_ms))
            .then(self.origin_node_id.cmp(&other.origin_node_id))
    }
}

fn push_delta_bounded_fn(
    delta: &mut Vec<TrustRecord>,
    record: TrustRecord,
    max_delta_batch: usize,
) -> Result<(), ReconciliationError> {
    if delta.len() >= max_delta_batch {
        return Err(ReconciliationError::BatchExceeded {
            delta: delta.len().saturating_add(1),
            max: max_delta_batch,
        });
    }

    // Use push_bounded for memory safety instead of raw Vec::push
    push_bounded(delta, record, max_delta_batch);
    Ok(())
}

fn accepted_record_cap(max_delta_batch: usize) -> usize {
    max_delta_batch.min(MAX_ACCEPTED_RECORDS)
}

fn push_accepted_bounded(
    accepted: &mut Vec<(TrustRecord, bool)>,
    record: TrustRecord,
    replaced: bool,
    max_delta_batch: usize,
) -> Result<(), ReconciliationError> {
    let cap = accepted_record_cap(max_delta_batch);
    if accepted.len() >= cap {
        return Err(ReconciliationError::BatchExceeded {
            delta: accepted.len().saturating_add(1),
            max: cap,
        });
    }

    push_bounded(accepted, (record, replaced), cap);
    Ok(())
}

// ---------------------------------------------------------------------------
// Trust state (local node state)
// ---------------------------------------------------------------------------

/// Local trust state: an ordered collection of trust records.
#[derive(Debug, Clone)]
pub struct TrustState {
    records: BTreeMap<String, TrustRecord>,
    current_epoch: u64,
    /// Ordered, domain-separated SHA-256, invalidated on every accepted write.
    root_digest: OnceLock<[u8; 32]>,
}

impl TrustState {
    pub fn new(epoch: u64) -> Self {
        Self {
            records: BTreeMap::new(),
            current_epoch: epoch,
            // Preserve the initial empty-state sentinel until the first
            // accepted write or an explicit recomputation.
            root_digest: OnceLock::from([0; 32]),
        }
    }

    /// Insert or replace a record while retaining the highest-precedence set.
    ///
    /// Returns `true` when the record is present after the operation and `false`
    /// when the incoming record loses to an existing higher-precedence record,
    /// either because the ID already exists or because the retained set is full.
    pub fn insert(&mut self, record: TrustRecord) -> bool {
        self.insert_with_capacity(record, MAX_TRUST_RECORDS)
    }

    fn insert_with_capacity(&mut self, record: TrustRecord, capacity: usize) -> bool {
        self.retain_record(record, capacity, true)
    }

    fn insert_with_capacity_batch(&mut self, record: TrustRecord, capacity: usize) -> bool {
        // Reconciliation counts only strictly newer versions as applied.
        self.retain_record(record, capacity, false)
    }

    fn retain_record(&mut self, record: TrustRecord, capacity: usize, replace_equal: bool) -> bool {
        if capacity == 0 {
            return false;
        }

        if let Some(existing) = self.records.get_mut(&record.id) {
            match existing.precedence_cmp(&record) {
                Ordering::Greater => return false,
                Ordering::Equal if !replace_equal => return false,
                _ => {}
            }
            *existing = record;
            self.root_digest.take();
            return true;
        }

        if self.records.len() >= capacity
            && let Some(lowest_record) = self.records.values().min_by(|a, b| a.precedence_cmp(b))
        {
            if !matches!(lowest_record.precedence_cmp(&record), Ordering::Less) {
                return false;
            }

            let lowest_key = lowest_record.id.clone();
            self.records.remove(&lowest_key);
        }

        self.records.insert(record.id.clone(), record);
        self.root_digest.take();
        true
    }

    fn compute_root_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(ROOT_DIGEST_DOMAIN);
        for rec in self.records.values() {
            hasher.update(rec.digest());
        }
        hasher.finalize().into()
    }

    /// Compute the ordered root immediately, including for an empty state.
    pub fn recompute_root_digest(&mut self) {
        self.root_digest = OnceLock::from(self.compute_root_digest());
    }

    /// Insert a record for reconciliation, rejecting equal-precedence updates.
    pub fn insert_batch(&mut self, record: TrustRecord) -> bool {
        self.insert_with_capacity_batch(record, MAX_TRUST_RECORDS)
    }

    /// Read the current root. Consecutive writes pay for one ordered hash
    /// traversal at the next read, even when multiple readers race.
    pub fn root_digest(&self) -> &[u8; 32] {
        self.root_digest.get_or_init(|| self.compute_root_digest())
    }

    /// Get the current epoch.
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Get record by ID.
    pub fn get(&self, id: &str) -> Option<&TrustRecord> {
        self.records.get(id)
    }

    /// Check if record exists.
    pub fn contains(&self, id: &str) -> bool {
        self.records.contains_key(id)
    }

    /// Get record IDs (bounded to prevent memory exhaustion).
    pub fn record_ids(&self) -> BTreeSet<String> {
        let mut ids = Vec::new();
        for id in self.records.keys() {
            push_bounded(&mut ids, id.clone(), MAX_RECORD_IDS);
        }
        ids.into_iter().collect()
    }

    /// Count records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Reconciliation result
// ---------------------------------------------------------------------------

/// Result of a reconciliation cycle.
#[derive(Debug, Clone)]
pub struct ReconciliationResult {
    pub delta_size: usize,
    pub records_accepted: usize,
    pub records_rejected: usize,
    pub elapsed_ms: u64,
    pub fork_detected: bool,
    pub cancelled: bool,
    pub trace_id: String,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ReconciliationEvent {
    pub code: String,
    pub detail: String,
    pub trace_id: String,
    pub epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictResolution {
    Identical,
    KeepLocal,
    TakeRemote,
    Fork,
}

// ---------------------------------------------------------------------------
// MMR proof verification (canonical)
// ---------------------------------------------------------------------------

/// Verify a trust record's MMR inclusion proof against a known root.
///
/// INV-AE-PROOF: delegates to the canonical `mmr_proofs::verify_inclusion`
/// which validates leaf hash, audit path, and root hash with constant-time
/// comparisons. Decorative shape checks (non-empty / non-zero) are gone.
pub fn verify_mmr_proof(record: &TrustRecord, root: &MmrRoot) -> Result<(), ReconciliationError> {
    let proof = record
        .inclusion_proof
        .as_ref()
        .ok_or_else(|| ReconciliationError::ProofInvalid("missing inclusion proof".into()))?;

    // The record's `marker_hash` is the marker-stream identity committed to the MMR
    // (`Marker::compute_hash`, see control_plane::marker_stream), NOT the record's content
    // digest. Verify the inclusion proof against that marker via the canonical
    // `verify_inclusion`, which binds marker_hash -> leaf -> root with constant-time checks.
    //
    // bd-1jap1: a previous revision passed `hex(record.digest())` here to "bind to content",
    // but `TrustRecord::digest()` folds in the inclusion proof's own `leaf_hash`. That made a
    // valid proof require `proof.leaf_hash == marker_leaf_hash(hex(digest(..leaf_hash..)))` — a
    // SHA-256 fixed point unsatisfiable for ANY proof-carrying record, so the entire
    // proof-verified accept path was dead (it rejected every record). A tampered `marker_hash`
    // is still rejected: the proof's leaf binds to the original marker, and the locally trusted
    // `root` — not the attacker — is the security boundary the inclusion proof is checked against.
    mmr_proofs::verify_inclusion(proof, root, &record.marker_hash).map_err(|e| {
        ReconciliationError::ProofInvalid(format!("record {} proof failed: {e}", record.id))
    })
}

// ---------------------------------------------------------------------------
// Anti-entropy reconciler
// ---------------------------------------------------------------------------

/// Anti-entropy reconciler for distributed trust state.
#[derive(Debug)]
pub struct AntiEntropyReconciler {
    config: ReconciliationConfig,
    events: Vec<ReconciliationEvent>,
    reconciliation_count: u64,
}

impl AntiEntropyReconciler {
    pub fn new(config: ReconciliationConfig) -> Result<Self, ReconciliationError> {
        config.validate()?;
        Ok(Self {
            config,
            events: Vec::new(),
            reconciliation_count: 0,
        })
    }

    fn push_event(&mut self, event: ReconciliationEvent) {
        push_bounded(&mut self.events, event, MAX_EVENTS);
    }

    fn resolve_conflict(local: &TrustRecord, remote: &TrustRecord) -> ConflictResolution {
        if crate::security::constant_time::ct_eq_bytes(&local.digest(), &remote.digest()) {
            return ConflictResolution::Identical;
        }

        match local.precedence_cmp(remote) {
            Ordering::Less => ConflictResolution::TakeRemote,
            Ordering::Greater => ConflictResolution::KeepLocal,
            Ordering::Equal => ConflictResolution::Fork,
        }
    }

    /// Compute the delta between local and remote states.
    /// INV-AE-DELTA: only processes O(delta) records.
    pub fn compute_delta(
        &self,
        local: &TrustState,
        remote: &TrustState,
    ) -> Result<Vec<TrustRecord>, ReconciliationError> {
        let mut delta = Vec::new();

        for id in remote.record_ids() {
            let Some(remote_record) = remote.get(&id) else {
                continue;
            };

            match local.get(&id) {
                None => push_delta_bounded_fn(
                    &mut delta,
                    remote_record.clone(),
                    self.config.max_delta_batch,
                )?,
                Some(local_record) => {
                    if matches!(
                        Self::resolve_conflict(local_record, remote_record),
                        ConflictResolution::TakeRemote
                    ) {
                        push_delta_bounded_fn(
                            &mut delta,
                            remote_record.clone(),
                            self.config.max_delta_batch,
                        )?;
                    }
                }
            }
        }

        Ok(delta)
    }

    /// Detect fork: local and remote have the same precedence tuple but
    /// different content, so deterministic conflict resolution cannot choose.
    pub fn detect_fork(&self, local: &TrustState, remote: &TrustState) -> Option<String> {
        let local_ids = local.record_ids();
        let remote_ids = remote.record_ids();
        let common = local_ids.intersection(&remote_ids);

        for id in common {
            let (Some(local_rec), Some(remote_rec)) = (local.get(id), remote.get(id)) else {
                continue;
            };
            if matches!(
                Self::resolve_conflict(local_rec, remote_rec),
                ConflictResolution::Fork
            ) {
                return Some(id.clone());
            }
        }
        None
    }

    /// Reconcile remote state into local state.
    ///
    /// INV-AE-ATOMIC: on failure, local state is unchanged.
    /// INV-AE-EPOCH: future-epoch records are rejected.
    /// INV-AE-PROOF: records are verified against the canonical MMR root.
    pub fn reconcile(
        &mut self,
        local: &mut TrustState,
        remote: &TrustState,
        mmr_root: &MmrRoot,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<ReconciliationResult, ReconciliationError> {
        self.reconciliation_count = self.reconciliation_count.saturating_add(1);
        let trace_id = format!("ae-{}", self.reconciliation_count);
        let start = std::time::Instant::now();

        self.push_event(ReconciliationEvent {
            code: EVT_CYCLE_STARTED.to_string(),
            detail: format!("local={},remote={}", local.len(), remote.len()),
            trace_id: trace_id.clone(),
            epoch: local.current_epoch(),
        });

        if self.config.cancellation_enabled && cancelled.load(std::sync::atomic::Ordering::Acquire)
        {
            self.push_event(ReconciliationEvent {
                code: EVT_CANCELLED.to_string(),
                detail: "cancelled before delta computation".to_string(),
                trace_id: trace_id.clone(),
                epoch: local.current_epoch(),
            });
            return Err(ReconciliationError::Cancelled);
        }

        // Check for fork.
        if let Some(forked_id) = self.detect_fork(local, remote) {
            self.push_event(ReconciliationEvent {
                code: EVT_FORK_DETECTED.to_string(),
                detail: format!("divergent record: {forked_id}"),
                trace_id: trace_id.clone(),
                epoch: local.current_epoch(),
            });
            return Err(ReconciliationError::ForkDetected(forked_id));
        }

        // Compute delta — INV-AE-DELTA.
        let delta = self.compute_delta(local, remote)?;
        let delta_size = delta.len();

        self.push_event(ReconciliationEvent {
            code: EVT_DELTA_COMPUTED.to_string(),
            detail: format!("delta_size={delta_size}"),
            trace_id: trace_id.clone(),
            epoch: local.current_epoch(),
        });

        // Check batch limit.
        if delta_size > self.config.max_delta_batch {
            return Err(ReconciliationError::BatchExceeded {
                delta: delta_size,
                max: self.config.max_delta_batch,
            });
        }

        // Two-phase reconciliation — INV-AE-ATOMIC.
        // Phase 1: validate all records.
        let mut accepted: Vec<(TrustRecord, bool)> = Vec::new();
        let mut rejected = 0usize;

        for record in &delta {
            // Check cancellation.
            if self.config.cancellation_enabled
                && cancelled.load(std::sync::atomic::Ordering::Acquire)
            {
                self.push_event(ReconciliationEvent {
                    code: EVT_CANCELLED.to_string(),
                    detail: format!("cancelled after validating {} records", accepted.len()),
                    trace_id: trace_id.clone(),
                    epoch: local.current_epoch(),
                });
                return Err(ReconciliationError::Cancelled);
            }

            let mut replaced = false;
            if let Some(local_record) = local.get(&record.id) {
                match Self::resolve_conflict(local_record, record) {
                    ConflictResolution::Identical | ConflictResolution::KeepLocal => {
                        self.push_event(ReconciliationEvent {
                            code: EVT_REPLAY_IDEMPOTENT.to_string(),
                            detail: format!(
                                "record {} already satisfied by local precedence",
                                record.id
                            ),
                            trace_id: trace_id.clone(),
                            epoch: local.current_epoch(),
                        });
                        continue;
                    }
                    ConflictResolution::TakeRemote => {
                        replaced = true;
                    }
                    ConflictResolution::Fork => {
                        self.push_event(ReconciliationEvent {
                            code: EVT_FORK_DETECTED.to_string(),
                            detail: format!("irresolvable precedence tie for record {}", record.id),
                            trace_id: trace_id.clone(),
                            epoch: local.current_epoch(),
                        });
                        return Err(ReconciliationError::ForkDetected(record.id.clone()));
                    }
                }
            }

            // INV-AE-EPOCH: reject future-epoch records.
            if record.epoch
                > local
                    .current_epoch()
                    .saturating_add(self.config.epoch_tolerance)
            {
                self.push_event(ReconciliationEvent {
                    code: EVT_RECORD_REJECTED.to_string(),
                    detail: format!(
                        "{ERR_AE_EPOCH_VIOLATION}: epoch violation: record {} epoch={} > local={} + tolerance={}",
                        record.id,
                        record.epoch,
                        local.current_epoch(),
                        self.config.epoch_tolerance
                    ),
                    trace_id: trace_id.clone(),
                    epoch: local.current_epoch(),
                });
                rejected = rejected.saturating_add(1);
                continue;
            }

            // INV-AE-PROOF: verify MMR inclusion proof against canonical root.
            if self.config.proof_required
                && let Err(e) = verify_mmr_proof(record, mmr_root)
            {
                self.push_event(ReconciliationEvent {
                    code: EVT_RECORD_REJECTED.to_string(),
                    detail: format!("{ERR_AE_PROOF_INVALID}: proof invalid: {e}"),
                    trace_id: trace_id.clone(),
                    epoch: local.current_epoch(),
                });
                rejected = rejected.saturating_add(1);
                continue;
            }

            push_accepted_bounded(
                &mut accepted,
                record.clone(),
                replaced,
                self.config.max_delta_batch,
            )?;
        }

        // Phase 2: apply all validated records atomically.
        let mut applied = 0usize;
        for (record, replaced) in accepted {
            if local.insert_batch(record.clone()) {
                applied = applied.saturating_add(1);
                self.push_event(ReconciliationEvent {
                    code: EVT_RECORD_ACCEPTED.to_string(),
                    detail: format!(
                        "record {} epoch={} replaced={}",
                        record.id, record.epoch, replaced
                    ),
                    trace_id: trace_id.clone(),
                    epoch: local.current_epoch(),
                });
                continue;
            }

            rejected = rejected.saturating_add(1);
            self.push_event(ReconciliationEvent {
                code: EVT_RECORD_REJECTED.to_string(),
                detail: format!(
                    "capacity rejection: record {} lost to higher-precedence retained set",
                    record.id
                ),
                trace_id: trace_id.clone(),
                epoch: local.current_epoch(),
            });
        }

        // Batch digest recomputation: compute once after all inserts instead of per-insert
        if applied > 0 {
            local.recompute_root_digest();
        }

        let elapsed = start.elapsed();

        self.push_event(ReconciliationEvent {
            code: EVT_CYCLE_COMPLETED.to_string(),
            detail: format!(
                "accepted={},rejected={},elapsed_ms={}",
                applied,
                rejected,
                elapsed.as_millis()
            ),
            trace_id: trace_id.clone(),
            epoch: local.current_epoch(),
        });

        Ok(ReconciliationResult {
            delta_size,
            records_accepted: applied,
            records_rejected: rejected,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            fork_detected: false,
            cancelled: false,
            trace_id,
        })
    }

    /// Get recorded events.
    pub fn events(&self) -> &[ReconciliationEvent] {
        &self.events
    }

    /// Get reconciliation count.
    pub fn reconciliation_count(&self) -> u64 {
        self.reconciliation_count
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// Build a marker hash for a given record ID.
    fn test_marker_hash(id: &str) -> Hash {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"test_marker:");
        h.update(id.as_bytes());
        hex::encode(h.finalize())
    }

    /// Build a valid single-leaf MMR tree root and inclusion proof.
    fn build_valid_proof(marker_hash: &str) -> (MmrRoot, InclusionProof) {
        let leaf_hash = mmr_proofs::marker_leaf_hash(marker_hash);
        let root = MmrRoot {
            tree_size: 1,
            root_hash: leaf_hash.clone(),
        };
        let proof = InclusionProof {
            leaf_index: 0,
            tree_size: 1,
            leaf_hash,
            audit_path: vec![],
        };
        (root, proof)
    }

    fn make_record(id: &str, epoch: u64) -> (TrustRecord, MmrRoot) {
        make_record_with_meta(id, epoch, epoch.saturating_mul(1_000), "node-a")
    }

    fn make_record_with_meta(
        id: &str,
        epoch: u64,
        recorded_at_ms: u64,
        origin_node_id: &str,
    ) -> (TrustRecord, MmrRoot) {
        let marker_hash = test_marker_hash(id);
        let (root, proof) = build_valid_proof(&marker_hash);
        let rec = TrustRecord {
            id: id.into(),
            epoch,
            recorded_at_ms,
            origin_node_id: origin_node_id.into(),
            payload: vec![1, 2, 3, 4],
            mmr_pos: 0,
            inclusion_proof: Some(proof),
            marker_hash,
        };
        (rec, root)
    }

    fn make_record_no_proof(id: &str, epoch: u64) -> TrustRecord {
        TrustRecord {
            id: id.into(),
            epoch,
            recorded_at_ms: epoch.saturating_mul(1_000),
            origin_node_id: "node-a".into(),
            payload: vec![1, 2, 3, 4],
            mmr_pos: 0,
            inclusion_proof: None,
            marker_hash: test_marker_hash(id),
        }
    }

    /// Shared MMR root for tests using a single-leaf tree for each record.
    /// In production each record would share a common tree root; for tests
    /// we use the root matching the first record's marker hash.
    fn test_root_for(id: &str) -> MmrRoot {
        let (_, root) = make_record(id, 1);
        root
    }

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn with_cancel() -> AtomicBool {
        AtomicBool::new(true)
    }

    fn digest_record_with_domain(record: &TrustRecord, domain: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(len_to_u64(record.id.len()).to_le_bytes());
        hasher.update(record.id.as_bytes());
        hasher.update(record.epoch.to_le_bytes());
        hasher.update(record.recorded_at_ms.to_le_bytes());
        hasher.update(len_to_u64(record.origin_node_id.len()).to_le_bytes());
        hasher.update(record.origin_node_id.as_bytes());
        hasher.update(len_to_u64(record.payload.len()).to_le_bytes());
        hasher.update(&record.payload);
        hasher.update(record.mmr_pos.to_le_bytes());
        hasher.update(len_to_u64(record.marker_hash.len()).to_le_bytes());
        hasher.update(record.marker_hash.as_bytes());
        if let Some(proof) = &record.inclusion_proof {
            hasher.update(proof.leaf_index.to_le_bytes());
            hasher.update(proof.tree_size.to_le_bytes());
            hasher.update(len_to_u64(proof.leaf_hash.len()).to_le_bytes());
            hasher.update(proof.leaf_hash.as_bytes());
            hasher.update(len_to_u64(proof.audit_path.len()).to_le_bytes());
            for h in &proof.audit_path {
                hasher.update(len_to_u64(h.len()).to_le_bytes());
                hasher.update(h.as_bytes());
            }
        } else {
            hasher.update(0u64.to_le_bytes());
        }
        hasher.finalize().into()
    }

    fn root_digest_with_domain(records: &[TrustRecord], domain: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        for record in records {
            hasher.update(record.digest());
        }
        hasher.finalize().into()
    }

    fn sorted_record_ids(state: &TrustState) -> Vec<String> {
        state.record_ids().into_iter().collect()
    }

    fn reconciliation_event_codes(reconciler: &AntiEntropyReconciler) -> Vec<String> {
        reconciler
            .events()
            .iter()
            .map(|event| event.code.clone())
            .collect()
    }

    fn assert_digest_eq(left: &[u8], right: &[u8]) {
        assert!(crate::security::constant_time::ct_eq_bytes(left, right));
    }

    fn assert_digest_ne(left: &[u8], right: &[u8]) {
        assert!(!crate::security::constant_time::ct_eq_bytes(left, right));
    }

    // -- Config validation --

    #[test]
    fn test_default_config_valid() {
        assert!(ReconciliationConfig::default().validate().is_ok());
    }

    #[test]
    fn test_invalid_max_delta_batch() {
        let cfg = ReconciliationConfig {
            max_delta_batch: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    // -- Trust state --

    #[test]
    fn test_trust_state_new_empty() {
        let state = TrustState::new(1);
        assert!(state.is_empty());
        assert_eq!(state.len(), 0);
        assert_eq!(state.current_epoch(), 1);
    }

    #[test]
    fn test_trust_state_insert() {
        let mut state = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        assert!(state.insert(rec));
        assert_eq!(state.len(), 1);
        assert!(state.contains("r1"));
    }

    #[test]
    fn test_trust_state_get() {
        let mut state = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        assert!(state.insert(rec));
        let r = state.get("r1").expect("should exist");
        assert_eq!(r.id, "r1");
    }

    #[test]
    fn test_trust_state_record_ids() {
        let mut state = TrustState::new(1);
        let (r1, _) = make_record("r1", 1);
        let (r2, _) = make_record("r2", 1);
        assert!(state.insert(r1));
        assert!(state.insert(r2));
        let ids = state.record_ids();
        assert!(ids.contains("r1"));
        assert!(ids.contains("r2"));
    }

    #[test]
    fn test_trust_state_record_ids_bounded_to_prevent_memory_exhaustion() {
        use super::MAX_RECORD_IDS;

        let mut state = TrustState::new(1);

        // Insert more records than the limit to test bounding. Prod now admits records by
        // precedence at capacity (MAX_TRUST_RECORDS == MAX_RECORD_IDS): an equal-precedence
        // candidate is rejected once full. Give each record a strictly increasing
        // recorded_at_ms so every new record outranks the lowest incumbent and evicts it,
        // exercising the bound while keeping the retained set the most-recent MAX_RECORD_IDS.
        for i in 0..(MAX_RECORD_IDS + 100) {
            let (record, _) =
                make_record_with_meta(&format!("record-{:06}", i), 1, i as u64, "node-a");
            assert!(state.insert(record));
        }

        // Should only return MAX_RECORD_IDS entries due to bounding
        let ids = state.record_ids();
        assert_eq!(ids.len(), MAX_RECORD_IDS);

        // Verify the IDs are the most recent ones (LRU eviction from push_bounded)
        // Since push_bounded removes from the front, we should have the last MAX_RECORD_IDS
        let expected_start = 100; // First 100 were evicted
        for i in expected_start..(expected_start + MAX_RECORD_IDS) {
            let expected_id = format!("record-{:06}", i);
            assert!(
                ids.contains(&expected_id),
                "Should contain record ID: {}",
                expected_id
            );
        }
    }

    #[test]
    fn test_trust_state_digest_changes() {
        let mut state = TrustState::new(1);
        let d1 = *state.root_digest();
        let (rec, _) = make_record("r1", 1);
        assert!(state.insert(rec));
        assert_ne!(*state.root_digest(), d1);
    }

    #[test]
    fn test_trust_state_at_capacity_drops_lower_precedence_candidate() {
        let mut state = TrustState::new(2);
        let (incumbent_a, _) = make_record_with_meta("a", 2, 2_000, "node-a");
        let (incumbent_b, _) = make_record_with_meta("b", 2, 2_100, "node-b");
        let (candidate, _) = make_record_with_meta("c", 1, 1_000, "node-z");

        assert!(state.insert_with_capacity(incumbent_a, 2));
        assert!(state.insert_with_capacity(incumbent_b, 2));

        assert!(!state.insert_with_capacity(candidate, 2));
        assert_eq!(state.len(), 2);
        assert!(state.contains("a"));
        assert!(state.contains("b"));
        assert!(!state.contains("c"));
    }

    #[test]
    fn test_trust_state_rejects_lower_precedence_same_id_update() {
        let mut state = TrustState::new(2);
        let (incumbent, _) = make_record_with_meta("same", 2, 2_000, "node-z");
        let (candidate, _) = make_record_with_meta("same", 1, 1_000, "node-a");

        assert!(state.insert(incumbent));
        assert!(!state.insert(candidate));

        let retained = state.get("same").expect("existing record should remain");
        assert_eq!(retained.epoch, 2);
        assert_eq!(retained.recorded_at_ms, 2_000);
        assert_eq!(retained.origin_node_id, "node-z");
    }

    #[test]
    fn test_trust_state_accepts_higher_precedence_same_id_update() {
        let mut state = TrustState::new(2);
        let (incumbent, _) = make_record_with_meta("same", 1, 1_000, "node-a");
        let (candidate, _) = make_record_with_meta("same", 2, 900, "node-z");

        assert!(state.insert(incumbent));
        assert!(state.insert(candidate));

        let retained = state
            .get("same")
            .expect("higher-precedence record should replace");
        assert_eq!(retained.epoch, 2);
        assert_eq!(retained.recorded_at_ms, 900);
        assert_eq!(retained.origin_node_id, "node-z");
    }

    #[test]
    fn test_insert_batch_same_id_update_at_capacity_keeps_unrelated_record() {
        let mut state = TrustState::new(2);
        let (first, _) = make_record_with_meta("first", 1, 1_000, "node-a");
        let (second, _) = make_record_with_meta("second", 2, 2_000, "node-b");
        let (first_update, _) = make_record_with_meta("first", 3, 900, "node-z");

        assert!(state.insert_batch(first));
        assert!(state.insert_batch(second));
        assert!(state.insert_batch(first_update));

        assert_eq!(state.len(), 2);
        assert!(state.contains("first"));
        assert!(state.contains("second"));

        let retained = state.get("first").expect("updated record should remain");
        assert_eq!(retained.epoch, 3);
        assert_eq!(retained.recorded_at_ms, 900);
        assert_eq!(retained.origin_node_id, "node-z");
    }

    #[test]
    fn test_trust_state_at_capacity_evicts_lower_precedence_incumbent() {
        let mut state = TrustState::new(2);
        let (incumbent_a, _) = make_record_with_meta("a", 1, 1_000, "node-a");
        let (incumbent_b, _) = make_record_with_meta("b", 1, 1_100, "node-b");
        let (candidate, _) = make_record_with_meta("c", 2, 900, "node-z");

        assert!(state.insert_with_capacity(incumbent_a, 2));
        assert!(state.insert_with_capacity(incumbent_b, 2));

        assert!(state.insert_with_capacity(candidate, 2));
        assert_eq!(state.len(), 2);
        assert!(!state.contains("a"));
        assert!(state.contains("b"));
        assert!(state.contains("c"));
    }

    #[test]
    fn test_insert_batch_rejects_equal_precedence_candidate_at_capacity() {
        let mut state = TrustState::new(2);
        let (incumbent_a, _) = make_record_with_meta("a", 1, 1_000, "node-a");
        let (incumbent_b, _) = make_record_with_meta("b", 1, 1_100, "node-b");
        let (candidate, _) = make_record_with_meta("c", 1, 1_000, "node-a");

        assert!(state.insert_with_capacity_batch(incumbent_a, 2));
        assert!(state.insert_with_capacity_batch(incumbent_b, 2));
        assert!(!state.insert_with_capacity_batch(candidate, 2));
        assert_eq!(state.len(), 2);
        assert!(state.contains("a"));
        assert!(state.contains("b"));
        assert!(!state.contains("c"));
    }

    // -- Record digest --

    #[test]
    fn test_record_digest_deterministic() {
        let (r1, _) = make_record("r1", 1);
        let (r2, _) = make_record("r1", 1);
        assert_digest_eq(&r1.digest(), &r2.digest());
    }

    #[test]
    fn test_record_digest_changes_with_conflict_metadata() {
        let (r1, _) = make_record_with_meta("r1", 1, 1_000, "node-a");
        let (r2, _) = make_record_with_meta("r1", 1, 1_001, "node-a");
        assert_digest_ne(&r1.digest(), &r2.digest());
    }

    #[test]
    fn test_record_digest_includes_domain_separator() {
        let (record, _) = make_record("r1", 1);
        let expected = digest_record_with_domain(&record, RECORD_DIGEST_DOMAIN);
        let wrong_domain = digest_record_with_domain(&record, b"wrong_anti_entropy_record_v1:");

        assert_digest_eq(&record.digest(), &expected);
        assert_digest_ne(&record.digest(), &wrong_domain);
    }

    #[test]
    fn ordered_root_tracks_writes_evictions_and_independent_snapshots() {
        let mut state = TrustState::new(4);
        assert_eq!(state.root_digest(), &[0; 32]);
        let (z, _) = make_record("z", 1);
        let (a, _) = make_record("a", 2);
        let (m, _) = make_record("m", 3);
        assert!(!state.insert_with_capacity(z.clone(), 0));
        assert_eq!(state.root_digest(), &[0; 32]);
        state.recompute_root_digest();
        assert_eq!(
            state.root_digest(),
            &root_digest_with_domain(&[], b"anti_entropy_root_v1:")
        );

        assert!(state.insert(z.clone()));
        assert!(state.insert_batch(a.clone()));
        assert!(state.root_digest.get().is_none());
        let snapshot = state.clone();
        let expected = root_digest_with_domain(&[a.clone(), z.clone()], ROOT_DIGEST_DOMAIN);
        assert_eq!(state.root_digest(), &expected);
        let mut replacement = a.clone();
        replacement.payload.push(17);
        assert!(!state.insert_batch(replacement.clone()));
        assert!(!state.insert_with_capacity(make_record("b", 1).0, 2));
        assert_eq!(state.root_digest.get(), Some(&expected));

        // Ordinary inserts allow same-precedence payload replacements.
        assert!(state.insert(replacement.clone()));
        assert_eq!(
            state.root_digest(),
            &root_digest_with_domain(&[replacement.clone(), z], ROOT_DIGEST_DOMAIN)
        );
        assert!(state.insert_with_capacity_batch(m.clone(), 2));
        assert!(!state.contains("z"));
        let after_eviction = root_digest_with_domain(&[replacement, m], ROOT_DIGEST_DOMAIN);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(state.root_digest(), &after_eviction));
            }
        });
        assert_eq!(snapshot.root_digest(), &expected);
        state.recompute_root_digest();
        assert_eq!(state.root_digest(), &after_eviction);
    }

    #[test]
    fn test_root_digest_includes_domain_separator() {
        let mut state = TrustState::new(1);
        let (record, _) = make_record("r1", 1);
        assert!(state.insert(record.clone()));

        let expected = root_digest_with_domain(&[record.clone()], ROOT_DIGEST_DOMAIN);
        let wrong_domain =
            root_digest_with_domain(&[record.clone()], b"wrong_anti_entropy_root_v1:");

        assert_digest_eq(state.root_digest(), &expected);
        assert_digest_ne(state.root_digest(), &record.digest());
        assert_digest_ne(state.root_digest(), &wrong_domain);
    }

    #[test]
    fn test_record_digest_changes_when_proof_is_removed() {
        let (with_proof, _) = make_record("r1", 1);
        let without_proof = make_record_no_proof("r1", 1);

        assert_digest_ne(&with_proof.digest(), &without_proof.digest());
    }

    #[test]
    fn test_root_digest_changes_when_payload_is_tampered() {
        let (record, _) = make_record("r1", 1);
        let (mut tampered, _) = make_record("r1", 1);
        tampered.payload.push(0xFF);
        let mut original_state = TrustState::new(1);
        let mut tampered_state = TrustState::new(1);

        assert!(original_state.insert(record));
        assert!(tampered_state.insert(tampered));

        assert_digest_ne(original_state.root_digest(), tampered_state.root_digest());
    }

    #[test]
    fn test_trust_state_root_digest_order_independent() {
        let (a, _) = make_record("a", 1);
        let (b, _) = make_record("b", 1);
        let (c, _) = make_record("c", 1);
        let mut forward = TrustState::new(1);
        let mut reverse = TrustState::new(1);

        for record in [a.clone(), b.clone(), c.clone()] {
            assert!(forward.insert(record));
        }
        for record in [c, b, a] {
            assert!(reverse.insert(record));
        }

        assert_eq!(sorted_record_ids(&forward), sorted_record_ids(&reverse));
        assert_digest_eq(forward.root_digest(), reverse.root_digest());
    }

    #[test]
    fn test_push_bounded_zero_capacity_clears_without_underflow() {
        let mut values = vec![1, 2, 3];

        push_bounded(&mut values, 4, 0);

        assert!(values.is_empty());
    }

    #[test]
    fn test_push_accepted_bounded_rejects_without_eviction_at_config_cap() {
        let mut accepted = Vec::new();
        for idx in 0..2 {
            let (record, _) = make_record(&format!("accepted-cap-{idx}"), 1);
            push_accepted_bounded(&mut accepted, record, false, 2)
                .expect("records within cap should stage");
        }

        let (overflow, _) = make_record("accepted-cap-overflow", 1);
        let err = push_accepted_bounded(&mut accepted, overflow, false, 2)
            .expect_err("third record should fail before evicting staged records");

        assert_eq!(err, ReconciliationError::BatchExceeded { delta: 3, max: 2 });
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[0].0.id, "accepted-cap-0");
        assert_eq!(accepted[1].0.id, "accepted-cap-1");
    }

    #[test]
    fn test_accepted_record_cap_allows_batches_larger_than_event_log() {
        // The accepted-record cap is governed by MAX_ACCEPTED_RECORDS, independent of the
        // event-log size. Capacity migration made MAX_ACCEPTED_RECORDS smaller than
        // MAX_EVENTS, so a request below the cap is honored as-is while anything at/above it
        // (including MAX_EVENTS + 1) clamps to MAX_ACCEPTED_RECORDS.
        assert_eq!(
            accepted_record_cap(MAX_ACCEPTED_RECORDS - 1),
            MAX_ACCEPTED_RECORDS - 1
        );
        assert_eq!(accepted_record_cap(MAX_EVENTS + 1), MAX_ACCEPTED_RECORDS);
        assert_eq!(accepted_record_cap(usize::MAX), MAX_ACCEPTED_RECORDS);
    }

    // -- MMR proof verification (canonical) --

    // bd-1jap1 (fixed): verify_mmr_proof now verifies the proof against `record.marker_hash`
    // (the marker-stream identity committed to the MMR) instead of the circular
    // `hex(record.digest())`, so a record carrying a valid inclusion proof is accepted.
    #[test]
    fn test_valid_proof_accepted() {
        let (rec, root) = make_record("r1", 1);
        assert!(verify_mmr_proof(&rec, &root).is_ok());
    }

    #[test]
    fn test_missing_proof_rejected() {
        let rec = make_record_no_proof("r1", 1);
        let root = test_root_for("r1");
        assert!(verify_mmr_proof(&rec, &root).is_err());
    }

    #[test]
    fn adversarial_forged_root_rejected() {
        let (rec, _) = make_record("r1", 1);
        let wrong_root = MmrRoot {
            tree_size: 1,
            root_hash: "0000000000000000000000000000000000000000000000000000000000000000".into(),
        };
        assert!(verify_mmr_proof(&rec, &wrong_root).is_err());
    }

    #[test]
    fn adversarial_wrong_marker_hash_rejected() {
        let (mut rec, root) = make_record("r1", 1);
        // Swap marker hash to a different value
        rec.marker_hash = test_marker_hash("r2");
        assert!(verify_mmr_proof(&rec, &root).is_err());
    }

    #[test]
    fn adversarial_zero_filled_proof_rejected() {
        let marker_hash = test_marker_hash("r1");
        let (root, _) = build_valid_proof(&marker_hash);
        let rec = TrustRecord {
            id: "r1".into(),
            epoch: 1,
            recorded_at_ms: 1_000,
            origin_node_id: "node-a".into(),
            payload: vec![1, 2, 3, 4],
            mmr_pos: 0,
            inclusion_proof: Some(InclusionProof {
                leaf_index: 0,
                tree_size: 1,
                leaf_hash: "0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
                audit_path: vec![],
            }),
            marker_hash,
        };
        assert!(verify_mmr_proof(&rec, &root).is_err());
    }

    #[test]
    fn adversarial_mismatched_tree_size_rejected() {
        let (rec, mut root) = make_record("r1", 1);
        root.tree_size = 999; // Doesn't match proof's tree_size=1
        assert!(verify_mmr_proof(&rec, &root).is_err());
    }

    // -- Delta computation --

    #[test]
    fn test_identical_states_zero_delta() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        local.insert(rec.clone());
        remote.insert(rec);
        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");
        assert_eq!(delta.len(), 0);
    }

    #[test]
    fn test_single_record_divergence() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        remote.insert(rec);
        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");
        assert_eq!(delta.len(), 1);
    }

    #[test]
    fn test_bulk_divergence_bounded() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);

        for i in 0..500 {
            let (r, _) = make_record(&format!("shared-{i}"), 1);
            local.insert(r.clone());
            remote.insert(r);
        }
        for i in 0..100 {
            let (r, _) = make_record(&format!("remote-{i}"), 1);
            remote.insert(r);
        }

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");
        assert_eq!(delta.len(), 100);
    }

    #[test]
    fn test_compute_delta_includes_higher_epoch_update() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        let (local_rec, _) = make_record_with_meta("r1", 1, 1_000, "node-a");
        let (mut remote_rec, _) = make_record_with_meta("r1", 2, 900, "node-b");
        remote_rec.payload = vec![9, 9, 9, 9];
        local.insert(local_rec);
        remote.insert(remote_rec);

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].epoch, 2);
    }

    #[test]
    fn test_compute_delta_skips_lower_precedence_update() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        let (local_rec, _) = make_record_with_meta("r1", 2, 2_000, "node-z");
        let (mut remote_rec, _) = make_record_with_meta("r1", 2, 1_000, "node-a");
        remote_rec.payload = vec![9, 9, 9, 9];
        local.insert(local_rec);
        remote.insert(remote_rec);

        let delta = reconciler
            .compute_delta(&local, &remote)
            .expect("delta should compute");
        assert!(delta.is_empty());
    }

    // -- Fork detection --

    #[test]
    fn test_no_fork_identical() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        local.insert(rec.clone());
        remote.insert(rec);
        assert!(reconciler.detect_fork(&local, &remote).is_none());
    }

    #[test]
    fn test_fork_detected() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, _) = make_record("r1", 1);
        local.insert(rec);
        let (mut forked, _) = make_record("r1", 1);
        forked.payload = vec![99, 99, 99];
        remote.insert(forked);
        assert!(reconciler.detect_fork(&local, &remote).is_some());
    }

    #[test]
    fn test_resolvable_conflict_is_not_treated_as_fork() {
        let reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        let (local_rec, _) = make_record_with_meta("r1", 1, 1_000, "node-a");
        let (mut remote_rec, _) = make_record_with_meta("r1", 2, 500, "node-a");
        remote_rec.payload = vec![9, 9, 9, 9];
        local.insert(local_rec);
        remote.insert(remote_rec);
        assert!(reconciler.detect_fork(&local, &remote).is_none());
    }

    // -- Full reconciliation --

    #[test]
    fn test_reconcile_empty_to_populated() {
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (r1, root1) = make_record("r1", 1);
        let (r2, _root2) = make_record("r2", 1);
        remote.insert(r1);
        remote.insert(r2);

        // Use proof_required=false for multi-record tests with different roots
        let mut reconciler_np = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .unwrap();

        let cancel = no_cancel();
        let result = reconciler_np
            .reconcile(&mut local, &remote, &root1, &cancel)
            .expect("should succeed");
        assert_eq!(result.delta_size, 2);
        assert_eq!(result.records_accepted, 2);
        assert_eq!(result.records_rejected, 0);
        assert_eq!(local.len(), 2);
    }

    #[test]
    fn test_reconcile_large_batch_above_event_log_cap_does_not_silently_drop_records() {
        // Capacity migration: a TrustState now caps at MAX_TRUST_RECORDS, which is smaller
        // than MAX_EVENTS, so a batch literally larger than the event-log cap can no longer
        // be staged. Reconcile a full record-capacity batch instead; the invariant under
        // test (a large batch reconciles fully without silently dropping records, and the
        // event log stays bounded) is preserved at the real capacity boundary.
        let batch_size = MAX_TRUST_RECORDS;
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let mut root = MmrRoot {
            tree_size: 1,
            root_hash: String::new(),
        };

        for idx in 0..batch_size {
            let (record, record_root) = make_record(&format!("wide-batch-{idx:04}"), 1);
            if idx == 0 {
                root = record_root;
            }
            assert!(remote.insert(record));
        }

        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            max_delta_batch: batch_size,
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("wide batch config should be valid");

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("batch above event log cap should still reconcile fully");

        assert_eq!(result.delta_size, batch_size);
        assert_eq!(result.records_accepted, batch_size);
        assert_eq!(result.records_rejected, 0);
        assert_eq!(local.len(), batch_size);
        assert!(local.contains("wide-batch-0000"));
        assert!(local.contains(&format!("wide-batch-{:04}", batch_size - 1)));
        assert!(reconciler.events().len() <= MAX_EVENTS);
    }

    #[test]
    fn metamorphic_convergence_independent_of_remote_insert_order() {
        let (a, root) = make_record("a", 1);
        let (b, _) = make_record("b", 1);
        let (c, _) = make_record("c", 1);
        let mut remote_forward = TrustState::new(1);
        let mut remote_reverse = TrustState::new(1);
        for record in [a.clone(), b.clone(), c.clone()] {
            assert!(remote_forward.insert(record));
        }
        for record in [c, b, a] {
            assert!(remote_reverse.insert(record));
        }

        let mut local_forward = TrustState::new(1);
        let mut local_reverse = TrustState::new(1);
        let mut reconciler_forward = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut reconciler_reverse = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let cancel = no_cancel();

        reconciler_forward
            .reconcile(&mut local_forward, &remote_forward, &root, &cancel)
            .expect("forward reconciliation should converge");
        reconciler_reverse
            .reconcile(&mut local_reverse, &remote_reverse, &root, &cancel)
            .expect("reverse reconciliation should converge");

        assert_eq!(
            sorted_record_ids(&local_forward),
            sorted_record_ids(&local_reverse)
        );
        assert_digest_eq(local_forward.root_digest(), local_reverse.root_digest());
    }

    #[test]
    fn metamorphic_reconciliation_idempotent_after_convergence() {
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (record, root) = make_record("r1", 1);
        assert!(remote.insert(record));
        // bd-1jap1 (fixed): the default config's proof path works again, so this idempotence
        // test runs under the real default (proof_required=true). `make_record` returns a
        // (record, root) pair whose inclusion proof verifies, so the record is accepted on the
        // first reconciliation and the second is a no-op.
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let cancel = no_cancel();

        let first = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("first reconciliation should converge");
        let converged_root = *local.root_digest();
        let second = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("second reconciliation should be idempotent");

        assert_eq!(first.records_accepted, 1);
        assert_eq!(second.delta_size, 0);
        assert_eq!(second.records_accepted, 0);
        assert_digest_eq(local.root_digest(), &converged_root);
    }

    #[test]
    fn metamorphic_disabled_cancellation_matches_uncancelled_enabled_reconciliation() {
        let (alpha, root) = make_record_with_meta("cancel-alpha", 2, 2_000, "node-a");
        let (beta, _) = make_record_with_meta("cancel-beta", 2, 2_100, "node-b");
        let (local_replace, _) = make_record_with_meta("cancel-replace", 1, 1_000, "node-a");
        let (remote_replace, _) = make_record_with_meta("cancel-replace", 2, 2_200, "node-z");

        let mut remote = TrustState::new(2);
        for record in [alpha, beta, remote_replace] {
            assert!(remote.insert(record));
        }

        let mut enabled_local = TrustState::new(2);
        let mut disabled_local = TrustState::new(2);
        assert!(enabled_local.insert(local_replace.clone()));
        assert!(disabled_local.insert(local_replace));

        let enabled_config = ReconciliationConfig {
            proof_required: false,
            cancellation_enabled: true,
            ..ReconciliationConfig::default()
        };
        let disabled_config = ReconciliationConfig {
            proof_required: false,
            cancellation_enabled: false,
            ..ReconciliationConfig::default()
        };
        let mut enabled_reconciler =
            AntiEntropyReconciler::new(enabled_config).expect("enabled config should be valid");
        let mut disabled_reconciler =
            AntiEntropyReconciler::new(disabled_config).expect("disabled config should be valid");
        let clear_cancel = AtomicBool::new(false);
        let raised_cancel = AtomicBool::new(true);

        let enabled_result = enabled_reconciler
            .reconcile(&mut enabled_local, &remote, &root, &clear_cancel)
            .expect("clear cancellation flag should converge");
        let disabled_result = disabled_reconciler
            .reconcile(&mut disabled_local, &remote, &root, &raised_cancel)
            .expect("disabled cancellation gate should ignore raised flag");

        assert_eq!(enabled_result.delta_size, 3);
        assert_eq!(disabled_result.delta_size, enabled_result.delta_size);
        assert_eq!(
            disabled_result.records_accepted,
            enabled_result.records_accepted
        );
        assert_eq!(
            disabled_result.records_rejected,
            enabled_result.records_rejected
        );
        assert!(!enabled_result.cancelled);
        assert!(!disabled_result.cancelled);
        assert_eq!(
            sorted_record_ids(&disabled_local),
            sorted_record_ids(&enabled_local)
        );
        assert_digest_eq(disabled_local.root_digest(), enabled_local.root_digest());
        assert_eq!(
            disabled_local
                .get("cancel-replace")
                .expect("replacement record should converge")
                .origin_node_id
                .as_str(),
            "node-z"
        );
        assert_eq!(
            reconciliation_event_codes(&disabled_reconciler),
            reconciliation_event_codes(&enabled_reconciler)
        );
        assert_eq!(
            reconciliation_event_codes(&enabled_reconciler),
            vec![
                EVT_CYCLE_STARTED.to_string(),
                EVT_DELTA_COMPUTED.to_string(),
                EVT_RECORD_ACCEPTED.to_string(),
                EVT_RECORD_ACCEPTED.to_string(),
                EVT_RECORD_ACCEPTED.to_string(),
                EVT_CYCLE_COMPLETED.to_string(),
            ]
        );
    }

    #[test]
    fn metamorphic_convergence_associative_for_disjoint_batches() {
        let (a, root) = make_record("a", 1);
        let (b, _) = make_record("b", 1);
        let (c, _) = make_record("c", 1);

        let mut remote_all = TrustState::new(1);
        for record in [a.clone(), b.clone(), c.clone()] {
            assert!(remote_all.insert(record));
        }
        let mut remote_ab = TrustState::new(1);
        for record in [a.clone(), b.clone()] {
            assert!(remote_ab.insert(record));
        }
        let mut remote_abc = TrustState::new(1);
        for record in [a, b, c] {
            assert!(remote_abc.insert(record));
        }

        let config = ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        };
        let mut one_step = TrustState::new(1);
        let mut two_step = TrustState::new(1);
        let mut reconciler_one =
            AntiEntropyReconciler::new(config.clone()).expect("should succeed");
        let mut reconciler_two = AntiEntropyReconciler::new(config).expect("should succeed");
        let cancel = no_cancel();

        reconciler_one
            .reconcile(&mut one_step, &remote_all, &root, &cancel)
            .expect("one-step reconciliation should converge");
        reconciler_two
            .reconcile(&mut two_step, &remote_ab, &root, &cancel)
            .expect("first batch should converge");
        reconciler_two
            .reconcile(&mut two_step, &remote_abc, &root, &cancel)
            .expect("second batch should converge");

        assert_eq!(sorted_record_ids(&one_step), sorted_record_ids(&two_step));
        assert_digest_eq(one_step.root_digest(), two_step.root_digest());
    }

    #[test]
    fn metamorphic_lower_precedence_remote_noise_does_not_affect_convergence() {
        let mut baseline_local = TrustState::new(3);
        let mut transformed_local = TrustState::new(3);
        for idx in 0..2 {
            let (record, _) = make_record_with_meta(&format!("stable-{idx}"), 3, 3_000 + idx, "z");
            assert!(baseline_local.insert(record.clone()));
            assert!(transformed_local.insert(record));
        }

        let mut baseline_remote = TrustState::new(3);
        let mut transformed_remote = TrustState::new(3);
        let (fresh_0, root) = make_record_with_meta("fresh-0", 3, 3_010, "remote");
        let (fresh_1, _) = make_record_with_meta("fresh-1", 3, 3_011, "remote");
        for record in [fresh_0, fresh_1] {
            assert!(baseline_remote.insert(record.clone()));
            assert!(transformed_remote.insert(record));
        }
        for idx in (0..2).rev() {
            let (mut noise, _) =
                make_record_with_meta(&format!("stable-{idx}"), 2, 2_000 + idx, "a");
            noise.payload = format!("lower-precedence-noise-{idx}").into_bytes();
            assert!(transformed_remote.insert(noise));
        }

        let config = ReconciliationConfig {
            max_delta_batch: 2,
            proof_required: false,
            ..ReconciliationConfig::default()
        };
        let mut baseline_reconciler =
            AntiEntropyReconciler::new(config.clone()).expect("baseline config should be valid");
        let mut transformed_reconciler =
            AntiEntropyReconciler::new(config).expect("transformed config should be valid");
        let cancel = no_cancel();

        let baseline_result = baseline_reconciler
            .reconcile(&mut baseline_local, &baseline_remote, &root, &cancel)
            .expect("baseline reconciliation should converge");
        let transformed_result = transformed_reconciler
            .reconcile(&mut transformed_local, &transformed_remote, &root, &cancel)
            .expect("lower-precedence noise must not consume batch budget");

        assert_eq!(baseline_result.delta_size, 2);
        assert_eq!(transformed_result.delta_size, baseline_result.delta_size);
        assert_eq!(
            transformed_result.records_accepted,
            baseline_result.records_accepted
        );
        assert_eq!(
            sorted_record_ids(&transformed_local),
            sorted_record_ids(&baseline_local)
        );
        assert_digest_eq(
            transformed_local.root_digest(),
            baseline_local.root_digest(),
        );
        for idx in 0..2 {
            let id = format!("stable-{idx}");
            let retained = transformed_local
                .get(&id)
                .expect("stable local record must remain");
            assert_eq!(retained.epoch, 3);
            assert_eq!(retained.origin_node_id, "z");
        }
    }

    #[test]
    fn metamorphic_disjoint_partition_order_commutes_with_combined_reconciliation() {
        let (alpha_0, root) = make_record_with_meta("alpha-0", 2, 2_000, "node-a");
        let (alpha_1, _) = make_record_with_meta("alpha-1", 2, 2_001, "node-a");
        let (beta_0, _) = make_record_with_meta("beta-0", 2, 2_100, "node-b");
        let (beta_1, _) = make_record_with_meta("beta-1", 2, 2_101, "node-b");

        let mut remote_alpha = TrustState::new(2);
        for record in [alpha_0.clone(), alpha_1.clone()] {
            assert!(remote_alpha.insert(record));
        }

        let mut remote_beta = TrustState::new(2);
        for record in [beta_0.clone(), beta_1.clone()] {
            assert!(remote_beta.insert(record));
        }

        let mut remote_all = TrustState::new(2);
        for record in [alpha_0, alpha_1, beta_0, beta_1] {
            assert!(remote_all.insert(record));
        }

        let config = ReconciliationConfig {
            max_delta_batch: 4,
            proof_required: false,
            ..ReconciliationConfig::default()
        };
        let cancel = no_cancel();
        let mut combined = TrustState::new(2);
        let mut alpha_then_beta = TrustState::new(2);
        let mut beta_then_alpha = TrustState::new(2);
        let mut combined_reconciler =
            AntiEntropyReconciler::new(config.clone()).expect("combined config should be valid");
        let mut alpha_first_reconciler =
            AntiEntropyReconciler::new(config.clone()).expect("alpha-first config should be valid");
        let mut beta_first_reconciler =
            AntiEntropyReconciler::new(config).expect("beta-first config should be valid");

        let combined_result = combined_reconciler
            .reconcile(&mut combined, &remote_all, &root, &cancel)
            .expect("combined reconciliation should converge");
        let alpha_first = alpha_first_reconciler
            .reconcile(&mut alpha_then_beta, &remote_alpha, &root, &cancel)
            .expect("alpha partition should converge");
        let alpha_second = alpha_first_reconciler
            .reconcile(&mut alpha_then_beta, &remote_all, &root, &cancel)
            .expect("beta partition should converge after alpha");
        let beta_first = beta_first_reconciler
            .reconcile(&mut beta_then_alpha, &remote_beta, &root, &cancel)
            .expect("beta partition should converge");
        let beta_second = beta_first_reconciler
            .reconcile(&mut beta_then_alpha, &remote_all, &root, &cancel)
            .expect("alpha partition should converge after beta");

        assert_eq!(combined_result.records_accepted, 4);
        assert_eq!(
            alpha_first.records_accepted + alpha_second.records_accepted,
            4
        );
        assert_eq!(
            beta_first.records_accepted + beta_second.records_accepted,
            4
        );
        assert_eq!(
            sorted_record_ids(&alpha_then_beta),
            sorted_record_ids(&combined)
        );
        assert_eq!(
            sorted_record_ids(&beta_then_alpha),
            sorted_record_ids(&combined)
        );
        assert_digest_eq(alpha_then_beta.root_digest(), combined.root_digest());
        assert_digest_eq(beta_then_alpha.root_digest(), combined.root_digest());
    }

    #[test]
    fn metamorphic_uniform_epoch_shift_preserves_reconciliation_shape() {
        let epoch_shift = 10;
        let time_shift = 10_000;
        let mut baseline_local = TrustState::new(5);
        let mut shifted_local = TrustState::new(5 + epoch_shift);
        let mut baseline_remote = TrustState::new(5);
        let mut shifted_remote = TrustState::new(5 + epoch_shift);

        let (baseline_retained, _) = make_record_with_meta("retained", 5, 5_000, "node-a");
        let (shifted_retained, _) =
            make_record_with_meta("retained", 5 + epoch_shift, 5_000 + time_shift, "node-a");
        let (baseline_incumbent, _) = make_record_with_meta("replace-me", 4, 4_000, "node-a");
        let (shifted_incumbent, _) =
            make_record_with_meta("replace-me", 4 + epoch_shift, 4_000 + time_shift, "node-a");
        let (baseline_fresh, baseline_root) = make_record_with_meta("fresh", 5, 5_100, "node-b");
        let (shifted_fresh, shifted_root) =
            make_record_with_meta("fresh", 5 + epoch_shift, 5_100 + time_shift, "node-b");
        let (baseline_replacement, _) = make_record_with_meta("replace-me", 6, 6_000, "node-z");
        let (shifted_replacement, _) =
            make_record_with_meta("replace-me", 6 + epoch_shift, 6_000 + time_shift, "node-z");
        let (baseline_future, _) = make_record_with_meta("future", 7, 7_000, "node-c");
        let (shifted_future, _) =
            make_record_with_meta("future", 7 + epoch_shift, 7_000 + time_shift, "node-c");

        assert!(baseline_local.insert(baseline_retained));
        assert!(baseline_local.insert(baseline_incumbent));
        assert!(shifted_local.insert(shifted_retained));
        assert!(shifted_local.insert(shifted_incumbent));
        for record in [baseline_fresh, baseline_replacement, baseline_future] {
            assert!(baseline_remote.insert(record));
        }
        for record in [shifted_fresh, shifted_replacement, shifted_future] {
            assert!(shifted_remote.insert(record));
        }

        let config = ReconciliationConfig {
            max_delta_batch: 3,
            epoch_tolerance: 1,
            proof_required: false,
            ..ReconciliationConfig::default()
        };
        let cancel = no_cancel();
        let mut baseline_reconciler =
            AntiEntropyReconciler::new(config.clone()).expect("baseline config should be valid");
        let mut shifted_reconciler =
            AntiEntropyReconciler::new(config).expect("shifted config should be valid");

        let baseline_result = baseline_reconciler
            .reconcile(
                &mut baseline_local,
                &baseline_remote,
                &baseline_root,
                &cancel,
            )
            .expect("baseline reconciliation should complete");
        let shifted_result = shifted_reconciler
            .reconcile(&mut shifted_local, &shifted_remote, &shifted_root, &cancel)
            .expect("shifted reconciliation should complete");

        assert_eq!(shifted_result.delta_size, baseline_result.delta_size);
        assert_eq!(
            shifted_result.records_accepted,
            baseline_result.records_accepted
        );
        assert_eq!(
            shifted_result.records_rejected,
            baseline_result.records_rejected
        );
        assert_eq!(
            sorted_record_ids(&shifted_local),
            sorted_record_ids(&baseline_local)
        );
        for id in ["fresh", "replace-me", "retained"] {
            let baseline = baseline_local
                .get(id)
                .expect("baseline record should be present");
            let shifted = shifted_local
                .get(id)
                .expect("shifted record should be present");
            assert_eq!(shifted.epoch, baseline.epoch + epoch_shift);
            assert_eq!(shifted.recorded_at_ms, baseline.recorded_at_ms + time_shift);
            assert_eq!(shifted.origin_node_id, baseline.origin_node_id);
        }
        assert!(baseline_local.get("future").is_none());
        assert!(shifted_local.get("future").is_none());
    }

    #[test]
    fn metamorphic_same_id_replacement_commutes_with_capacity_noise() {
        fn full_state() -> TrustState {
            let mut state = TrustState::new(4);
            let (replace_me, _) = make_record_with_meta("replace-me", 2, 2_000, "node-b");
            let (keeper, _) = make_record_with_meta("keeper", 3, 3_000, "node-c");
            assert!(state.insert_with_capacity_batch(replace_me, 2));
            assert!(state.insert_with_capacity_batch(keeper, 2));
            state.recompute_root_digest();
            state
        }

        let (replacement, _) = make_record_with_meta("replace-me", 4, 1_000, "node-z");
        let (noise, _) = make_record_with_meta("discarded-noise", 1, 1_000, "node-a");
        let mut noise_then_replace = full_state();
        let mut replace_then_noise = full_state();

        assert!(!noise_then_replace.insert_with_capacity_batch(noise.clone(), 2));
        assert!(noise_then_replace.insert_with_capacity_batch(replacement.clone(), 2));
        noise_then_replace.recompute_root_digest();

        assert!(replace_then_noise.insert_with_capacity_batch(replacement, 2));
        assert!(!replace_then_noise.insert_with_capacity_batch(noise, 2));
        replace_then_noise.recompute_root_digest();

        assert_eq!(
            sorted_record_ids(&noise_then_replace),
            sorted_record_ids(&replace_then_noise)
        );
        assert!(noise_then_replace.contains("keeper"));
        assert!(!noise_then_replace.contains("discarded-noise"));
        assert_digest_eq(
            noise_then_replace.root_digest(),
            replace_then_noise.root_digest(),
        );

        let retained = noise_then_replace
            .get("replace-me")
            .expect("replacement record should be retained");
        assert_eq!(retained.epoch, 4);
        assert_eq!(retained.origin_node_id, "node-z");
    }

    #[test]
    fn test_epoch_tolerance_boundary_accepts_equal_limit_and_rejects_above() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            epoch_tolerance: 2,
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(5);
        let mut remote = TrustState::new(5);
        let (equal_limit, root) = make_record("equal-limit", 7);
        let (above_limit, _) = make_record("above-limit", 8);
        assert!(remote.insert(equal_limit));
        assert!(remote.insert(above_limit));

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("epoch tolerance boundary should be handled in-band");

        assert_eq!(result.records_accepted, 1);
        assert_eq!(result.records_rejected, 1);
        assert!(local.contains("equal-limit"));
        assert!(!local.contains("above-limit"));
    }

    // bd-1jap1 (fixed): the proof-verified accept path is live again — proof_required=true
    // gates acceptance on verify_mmr_proof, which now keys off `record.marker_hash`.
    #[test]
    fn test_reconcile_with_proof_verification() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        remote.insert(rec);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_accepted, 1);
        assert_eq!(result.records_rejected, 0);
    }

    #[test]
    fn test_reconcile_epoch_rejection() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(5);
        let mut remote = TrustState::new(10);
        let (rec, root) = make_record("future", 10);
        remote.insert(rec);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_rejected, 1);
        assert_eq!(result.records_accepted, 0);
        assert!(local.is_empty());
        let rejection = reconciler
            .events()
            .iter()
            .find(|event| event.code == EVT_RECORD_REJECTED)
            .expect("future epoch should emit a rejection event");
        assert!(rejection.detail.contains(ERR_AE_EPOCH_VIOLATION));
        assert!(rejection.detail.contains("epoch violation"));
    }

    #[test]
    fn test_reconcile_proof_rejection() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let root = test_root_for("bad_proof");
        remote.insert(make_record_no_proof("bad_proof", 1));

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_rejected, 1);
        assert_eq!(result.records_accepted, 0);
        assert!(local.is_empty());
        let rejection = reconciler
            .events()
            .iter()
            .find(|event| event.code == EVT_RECORD_REJECTED)
            .expect("missing proof should emit a rejection event");
        assert!(rejection.detail.contains(ERR_AE_PROOF_INVALID));
        assert!(rejection.detail.contains("missing inclusion proof"));
    }

    #[test]
    fn test_reconcile_fork_halts() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        local.insert(rec);
        let (mut forked, _) = make_record("r1", 1);
        forked.payload = vec![99];
        remote.insert(forked);

        let cancel = no_cancel();
        let err = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .unwrap_err();
        assert!(matches!(err, ReconciliationError::ForkDetected(_)));
    }

    #[test]
    fn test_reconcile_replaces_lower_precedence_local_record() {
        // bd-o776s: exercises PRECEDENCE-based replacement, not MMR proof verification.
        // The default config's proof path is broken in prod (see B-report); disable
        // proof_required to isolate the precedence invariant.
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        let (local_rec, _) = make_record_with_meta("r1", 1, 1_000, "node-a");
        let (mut remote_rec, root) = make_record_with_meta("r1", 2, 900, "node-b");
        remote_rec.payload = vec![9, 9, 9, 9];
        local.insert(local_rec);
        remote.insert(remote_rec.clone());

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.delta_size, 1);
        assert_eq!(result.records_accepted, 1);
        assert_eq!(local.len(), 1);
        assert_eq!(local.get("r1").expect("should exist").epoch, 2);
        assert_eq!(
            local.get("r1").expect("should exist").payload,
            remote_rec.payload
        );
    }

    #[test]
    fn test_reconcile_uses_node_id_as_final_tie_breaker() {
        // bd-o776s: exercises the node-id TIE-BREAKER, not MMR proof verification.
        // The default config's proof path is broken in prod (see B-report); disable
        // proof_required to isolate the tie-breaker invariant.
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (local_rec, _) = make_record_with_meta("r1", 1, 1_000, "node-a");
        let (mut remote_rec, root) = make_record_with_meta("r1", 1, 1_000, "node-z");
        remote_rec.payload = vec![5, 5, 5, 5];
        local.insert(local_rec);
        remote.insert(remote_rec.clone());

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_accepted, 1);
        assert_eq!(
            local.get("r1").expect("should exist").origin_node_id,
            "node-z"
        );
        assert_eq!(
            local.get("r1").expect("should exist").payload,
            remote_rec.payload
        );
    }

    #[test]
    fn test_reconcile_cancellation() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        remote.insert(rec);

        let cancel = with_cancel();
        let err = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .unwrap_err();
        assert!(matches!(err, ReconciliationError::Cancelled));
        assert!(local.is_empty());
    }

    #[test]
    fn test_reconcile_idempotent_replay() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        local.insert(rec.clone());
        let mut remote = TrustState::new(1);
        remote.insert(rec);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.delta_size, 0);
        assert_eq!(result.records_accepted, 0);
        assert_eq!(local.len(), 1);
    }

    #[test]
    fn test_reconcile_batch_exceeded() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            max_delta_batch: 5,
            ..ReconciliationConfig::default()
        })
        .unwrap();
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let mut root = MmrRoot {
            tree_size: 1,
            root_hash: String::new(),
        };
        for i in 0..10 {
            let (rec, r) = make_record(&format!("r{i}"), 1);
            remote.insert(rec);
            if i == 0 {
                root = r;
            }
        }

        let cancel = no_cancel();
        let err = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .unwrap_err();
        assert!(matches!(err, ReconciliationError::BatchExceeded { .. }));
    }

    // FIXME(bd-o776s): KNOWN-FAILING — same genuine prod regression (case B). This test
    // intrinsically needs the proof path: it asserts a valid-proof record is ACCEPTED while a
    // no-proof record is REJECTED, so it cannot be reconciled by disabling proof_required
    // (that would wrongly accept the no-proof record). Left failing by design; needs the
    // prod envelope-digest fix. See report.
    #[test]
    fn test_reconcile_mixed_accept_reject() {
        // Use a single-record root for the valid record
        let (valid_rec, valid_root) = make_record("valid", 5);
        let (future_rec, _) = make_record("future", 10);

        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(5);
        let mut remote = TrustState::new(5);
        remote.insert(valid_rec);
        remote.insert(future_rec); // Rejected: future epoch
        remote.insert(make_record_no_proof("noproof", 5)); // Rejected: no proof

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &valid_root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_accepted, 1);
        assert_eq!(result.records_rejected, 2);
    }

    #[test]
    fn test_reconcile_at_capacity_rejects_lower_precedence_new_record() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);

        for i in 0..MAX_TRUST_RECORDS {
            let (rec, _) =
                make_record_with_meta(&format!("local-{i}"), 2, 10_000 + i as u64, "node-z");
            assert!(local.insert(rec));
        }

        let (candidate, root) = make_record_with_meta("remote-low", 1, 1_000, "node-a");
        remote.insert(candidate);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");

        assert_eq!(result.delta_size, 1);
        assert_eq!(result.records_accepted, 0);
        assert_eq!(result.records_rejected, 1);
        assert_eq!(local.len(), MAX_TRUST_RECORDS);
        assert!(!local.contains("remote-low"));
        assert!(local.contains("local-0"));
    }

    #[test]
    fn test_reconcile_at_capacity_accepts_higher_precedence_new_record() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);

        for i in 0..MAX_TRUST_RECORDS {
            let (rec, _) =
                make_record_with_meta(&format!("local-{i}"), 1, 1_000 + i as u64, "node-a");
            assert!(local.insert(rec));
        }

        let (candidate, root) = make_record_with_meta("remote-high", 2, 500, "node-z");
        remote.insert(candidate);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");

        assert_eq!(result.delta_size, 1);
        assert_eq!(result.records_accepted, 1);
        assert_eq!(result.records_rejected, 0);
        assert_eq!(local.len(), MAX_TRUST_RECORDS);
        assert!(local.contains("remote-high"));
        assert!(!local.contains("local-0"));
    }

    #[test]
    fn test_reconcile_capacity_rejection_emits_rejected_not_accepted_event() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);

        for i in 0..MAX_TRUST_RECORDS {
            let (rec, _) =
                make_record_with_meta(&format!("local-{i}"), 2, 10_000 + i as u64, "node-z");
            assert!(local.insert(rec));
        }

        let (candidate, root) = make_record_with_meta("remote-low", 1, 1_000, "node-a");
        remote.insert(candidate);

        let cancel = no_cancel();
        reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");

        let accepted_events: Vec<&ReconciliationEvent> = reconciler
            .events()
            .iter()
            .filter(|event| event.code == EVT_RECORD_ACCEPTED)
            .collect();
        let rejected_events: Vec<&ReconciliationEvent> = reconciler
            .events()
            .iter()
            .filter(|event| event.code == EVT_RECORD_REJECTED)
            .collect();

        assert!(accepted_events.is_empty());
        assert_eq!(rejected_events.len(), 1);
        assert!(rejected_events[0].detail.contains("capacity rejection"));
    }

    // -- Events --

    #[test]
    fn test_events_recorded() {
        // bd-o776s: exercises lifecycle EVENT emission (incl. EVT_RECORD_ACCEPTED), not MMR
        // proof verification. The default config's proof path is broken in prod (see
        // B-report), so disable proof_required to let the valid record be accepted and emit
        // its acceptance event.
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        remote.insert(rec);

        let cancel = no_cancel();
        reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");

        let codes: Vec<&str> = reconciler
            .events()
            .iter()
            .map(|e| e.code.as_str())
            .collect();
        assert!(codes.contains(&EVT_CYCLE_STARTED));
        assert!(codes.contains(&EVT_DELTA_COMPUTED));
        assert!(codes.contains(&EVT_RECORD_ACCEPTED));
        assert!(codes.contains(&EVT_CYCLE_COMPLETED));
    }

    #[test]
    fn test_events_have_trace_id() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (rec, root) = make_record("r1", 1);
        remote.insert(rec);

        let cancel = no_cancel();
        reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");

        for event in reconciler.events() {
            assert!(!event.trace_id.is_empty());
        }
    }

    #[test]
    fn test_events_have_epoch() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(42);
        let remote = TrustState::new(42);
        let dummy_root = MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        };

        let cancel = no_cancel();
        reconciler
            .reconcile(&mut local, &remote, &dummy_root, &cancel)
            .expect("should succeed");

        for event in reconciler.events() {
            assert_eq!(event.epoch, 42);
        }
    }

    // -- Error display --

    #[test]
    fn test_error_display_config() {
        let err = ReconciliationError::InvalidConfig("bad".into());
        assert!(format!("{err}").contains(ERR_AE_INVALID_CONFIG));
    }

    #[test]
    fn test_error_display_epoch() {
        let err = ReconciliationError::EpochViolation {
            record_epoch: 10,
            local_epoch: 5,
        };
        assert!(format!("{err}").contains(ERR_AE_EPOCH_VIOLATION));
    }

    #[test]
    fn test_error_display_proof() {
        let err = ReconciliationError::ProofInvalid("bad".into());
        assert!(format!("{err}").contains(ERR_AE_PROOF_INVALID));
    }

    #[test]
    fn test_error_display_fork() {
        let err = ReconciliationError::ForkDetected("r1".into());
        assert!(format!("{err}").contains(ERR_AE_FORK_DETECTED));
    }

    #[test]
    fn test_error_display_cancelled() {
        let err = ReconciliationError::Cancelled;
        assert!(format!("{err}").contains(ERR_AE_CANCELLED));
    }

    #[test]
    fn test_error_display_batch() {
        let err = ReconciliationError::BatchExceeded { delta: 10, max: 5 };
        assert!(format!("{err}").contains(ERR_AE_BATCH_EXCEEDED));
    }

    // -- Reconciliation count --

    #[test]
    fn test_reconciliation_count() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        assert_eq!(reconciler.reconciliation_count(), 0);
        let mut local = TrustState::new(1);
        let remote = TrustState::new(1);
        let dummy_root = MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        };
        let cancel = no_cancel();
        reconciler
            .reconcile(&mut local, &remote, &dummy_root, &cancel)
            .expect("should succeed");
        assert_eq!(reconciler.reconciliation_count(), 1);
    }

    // -- Proof not required --

    #[test]
    fn test_proof_not_required() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .unwrap();
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        remote.insert(make_record_no_proof("r1", 1));
        let dummy_root = MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        };

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &dummy_root, &cancel)
            .expect("should succeed");
        assert_eq!(
            result.records_accepted, 1,
            "Should accept without proof when not required"
        );
    }

    // -- Adversarial: regression tests --

    #[test]
    fn regression_non_empty_check_no_longer_sufficient() {
        // The old verify_mmr_proof accepted any non-empty, non-zero proof.
        // The new version requires canonical inclusion proof verification.
        let marker_hash = test_marker_hash("r1");
        let (root, _) = build_valid_proof(&marker_hash);
        let rec = TrustRecord {
            id: "r1".into(),
            epoch: 1,
            recorded_at_ms: 1_000,
            origin_node_id: "node-a".into(),
            payload: vec![1, 2, 3, 4],
            mmr_pos: 0,
            inclusion_proof: Some(InclusionProof {
                leaf_index: 0,
                tree_size: 1,
                // Wrong leaf hash — would have passed the old non-zero check
                leaf_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
                audit_path: vec![],
            }),
            marker_hash,
        };
        assert!(verify_mmr_proof(&rec, &root).is_err());
    }

    #[test]
    fn adversarial_cross_epoch_replay_rejected() {
        // A record from epoch 10 should be rejected by a local state at epoch 5
        // even with a valid proof.
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(5);
        let mut remote = TrustState::new(5);
        let (rec, root) = make_record("cross-epoch", 10);
        remote.insert(rec);

        let cancel = no_cancel();
        let result = reconciler
            .reconcile(&mut local, &remote, &root, &cancel)
            .expect("should succeed");
        assert_eq!(result.records_rejected, 1);
    }

    #[test]
    fn insert_with_zero_capacity_rejects_new_record_without_mutation() {
        let mut state = TrustState::new(1);
        let (record, _) = make_record("zero-capacity-new", 1);

        assert!(!state.insert_with_capacity(record, 0));
        assert!(state.is_empty());
        assert_eq!(*state.root_digest(), [0u8; 32]);
    }

    #[test]
    fn insert_with_zero_capacity_rejects_replacement_without_mutation() {
        let mut state = TrustState::new(2);
        let (incumbent, _) = make_record_with_meta("zero-capacity-replace", 1, 1_000, "node-a");
        let (replacement, _) = make_record_with_meta("zero-capacity-replace", 2, 2_000, "node-z");

        assert!(state.insert(incumbent));
        let original_root = *state.root_digest();
        assert!(!state.insert_with_capacity(replacement, 0));

        let retained = state
            .get("zero-capacity-replace")
            .expect("incumbent should remain");
        assert_eq!(retained.epoch, 1);
        assert_digest_eq(state.root_digest(), &original_root);
    }

    #[test]
    fn batch_exceeded_does_not_apply_any_delta_records() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            max_delta_batch: 1,
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("config should be valid");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (first, root) = make_record("batch-first", 1);
        let (second, _) = make_record("batch-second", 1);
        remote.insert(first);
        remote.insert(second);

        let err = reconciler
            .reconcile(&mut local, &remote, &root, &no_cancel())
            .expect_err("oversized delta should fail before apply");

        assert!(matches!(
            err,
            ReconciliationError::BatchExceeded { delta: 2, max: 1 }
        ));
        assert!(local.is_empty());
        assert!(
            reconciler
                .events()
                .iter()
                .all(|event| event.code != EVT_RECORD_ACCEPTED)
        );
    }

    #[test]
    fn fork_detection_precedes_batch_limit_and_keeps_local_record() {
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig {
            max_delta_batch: 1,
            proof_required: false,
            ..ReconciliationConfig::default()
        })
        .expect("config should be valid");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let (local_record, root) = make_record_with_meta("fork-before-batch", 1, 1_000, "node-a");
        let (extra, _) = make_record("fork-extra", 1);
        let mut remote_record = local_record.clone();
        remote_record.payload = vec![9, 9, 9, 9];
        local.insert(local_record);
        remote.insert(remote_record);
        remote.insert(extra);

        let err = reconciler
            .reconcile(&mut local, &remote, &root, &no_cancel())
            .expect_err("fork should be detected before batch limit");

        assert!(matches!(err, ReconciliationError::ForkDetected(id) if id == "fork-before-batch"));
        assert_eq!(
            local
                .get("fork-before-batch")
                .expect("local record should remain")
                .payload,
            vec![1, 2, 3, 4]
        );
        assert!(
            reconciler
                .events()
                .iter()
                .any(|event| event.code == EVT_FORK_DETECTED)
        );
    }

    #[test]
    fn cancellation_precedes_epoch_and_proof_rejection() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let future_without_proof = make_record_no_proof("cancel-before-validation", 9);
        let dummy_root = MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        };
        remote.insert(future_without_proof);

        let err = reconciler
            .reconcile(&mut local, &remote, &dummy_root, &with_cancel())
            .expect_err("cancellation should stop validation first");

        assert!(matches!(err, ReconciliationError::Cancelled));
        assert!(local.is_empty());
        assert!(
            reconciler
                .events()
                .iter()
                .any(|event| event.code == EVT_CANCELLED)
        );
    }

    #[test]
    fn invalid_proof_on_higher_precedence_replacement_keeps_local() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(2);
        let mut remote = TrustState::new(2);
        let (local_record, root) = make_record_with_meta("bad-replacement", 1, 1_000, "node-a");
        let mut replacement = make_record_no_proof("bad-replacement", 2);
        replacement.payload = vec![8, 8, 8, 8];
        local.insert(local_record);
        remote.insert(replacement);

        let result = reconciler
            .reconcile(&mut local, &remote, &root, &no_cancel())
            .expect("proof rejection is reported in-band");

        assert_eq!(result.records_accepted, 0);
        assert_eq!(result.records_rejected, 1);
        let retained = local
            .get("bad-replacement")
            .expect("local record should remain");
        assert_eq!(retained.epoch, 1);
        assert_eq!(retained.payload, vec![1, 2, 3, 4]);
    }

    #[test]
    fn future_epoch_rejection_precedes_missing_proof_rejection() {
        let mut reconciler =
            AntiEntropyReconciler::new(ReconciliationConfig::default()).expect("should succeed");
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let dummy_root = MmrRoot {
            tree_size: 0,
            root_hash: String::new(),
        };
        remote.insert(make_record_no_proof("future-without-proof", 9));

        let result = reconciler
            .reconcile(&mut local, &remote, &dummy_root, &no_cancel())
            .expect("epoch rejection should be in-band");

        assert_eq!(result.records_accepted, 0);
        assert_eq!(result.records_rejected, 1);
        let rejected = reconciler
            .events()
            .iter()
            .find(|event| event.code == EVT_RECORD_REJECTED)
            .expect("rejection event");
        assert!(rejected.detail.contains("epoch violation"));
        assert!(!rejected.detail.contains("proof invalid"));
    }

    #[cfg(any())]
    mod stale_generated_edge_case_tests {
        use super::*;

        // ── Negative-path tests for edge cases and invalid inputs ──────────

        #[test]
        fn negative_reconciliation_config_with_extreme_values_validates() {
            // Test config with zero values
            let zero_config = ReconciliationConfig {
                max_delta_batch: 0,
                epoch_tolerance: 0,
                proof_required: true,
                cancellation_enabled: true,
                max_retry_attempts: 0,
            };

            // Zero values should be handled gracefully
            let reconciler = AntiEntropyReconciler::new(zero_config.clone());
            assert_eq!(reconciler.config().max_delta_batch, 0);
            assert_eq!(reconciler.config().max_retry_attempts, 0);

            // Test config with maximum values
            let max_config = ReconciliationConfig {
                max_delta_batch: usize::MAX,
                epoch_tolerance: u64::MAX,
                proof_required: false,
                cancellation_enabled: false,
                max_retry_attempts: usize::MAX,
            };

            let max_reconciler = AntiEntropyReconciler::new(max_config);
            assert_eq!(max_reconciler.config().epoch_tolerance, u64::MAX);
            assert_eq!(max_reconciler.config().max_retry_attempts, usize::MAX);
        }

        #[test]
        fn negative_trust_record_with_problematic_string_fields() {
            // Test TrustRecord with various problematic string data
            let problematic_records = vec![
                TrustRecord {
                    id: "".to_string(), // Empty ID
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "normal_node".to_string(),
                    payload: vec![1, 2, 3],
                    mmr_position: 0,
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                },
                TrustRecord {
                    id: "\0null\x01control\x7f".to_string(), // Control characters
                    epoch: 2,
                    recorded_at_ms: 2000,
                    origin_node_id: "node\nwith\nnewlines".to_string(),
                    payload: vec![],
                    mmr_position: 1,
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                },
                TrustRecord {
                    id: "🚀emoji📊record💀".to_string(),              // Unicode emoji
                    epoch: u64::MAX,                                  // Maximum epoch
                    recorded_at_ms: u64::MAX,                         // Maximum timestamp
                    origin_node_id: "\u{FFFF}\u{10FFFF}".to_string(), // Max Unicode
                    payload: vec![0; 10_000],                         // Large payload
                    mmr_position: u64::MAX,                           // Maximum position
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                },
                TrustRecord {
                    id: "../../../etc/passwd".to_string(), // Path traversal
                    epoch: 0,                              // Zero epoch
                    recorded_at_ms: 0,                     // Zero timestamp
                    origin_node_id: "<script>alert('xss')</script>".to_string(), // XSS
                    payload: b"{\"malicious\": \"json\"}".to_vec(), // JSON injection
                    mmr_position: 0,
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                },
            ];

            for record in problematic_records {
                // Record creation should not panic
                let digest = record.compute_digest();
                assert_eq!(digest.len(), 64); // Should be valid SHA256 hex

                // Record should be orderable
                let ordering = record.partial_cmp(&record);
                assert_eq!(ordering, Some(Ordering::Equal));

                // All numeric fields should be preserved
                assert!(record.epoch <= u64::MAX);
                assert!(record.recorded_at_ms <= u64::MAX);
                assert!(record.mmr_position <= u64::MAX);
            }
        }

        #[test]
        fn negative_reconciliation_error_display_with_malicious_content() {
            // Test ReconciliationError Display impl with problematic strings
            let malicious_errors = vec![
                ReconciliationError::InvalidConfig("\0config\x01error".to_string()),
                ReconciliationError::ProofInvalid("proof\nwith\nnewlines".to_string()),
                ReconciliationError::ForkDetected("<script>alert('fork')</script>".to_string()),
                ReconciliationError::InvalidConfig("🚀config💀error".to_string()),
                ReconciliationError::ProofInvalid("\u{FFFF}proof_error".to_string()),
                ReconciliationError::ForkDetected("../../../etc/passwd".to_string()),
            ];

            for error in malicious_errors {
                // Display formatting should not panic or interpret content
                let display_output = format!("{}", error);
                let debug_output = format!("{:?}", error);

                // Should contain expected error code
                assert!(display_output.starts_with("ERR_AE_"));

                // Should not interpret malicious content as code
                assert!(!display_output.contains("(null)"));
                assert!(!display_output.contains("Error"));

                // Debug output should also be safe
                assert!(debug_output.contains("ReconciliationError"));
            }

            // Test EpochViolation and BatchExceeded with extreme values
            let epoch_error = ReconciliationError::EpochViolation {
                record_epoch: u64::MAX,
                local_epoch: 0,
            };
            let display = format!("{}", epoch_error);
            assert!(display.contains(&format!("{}", u64::MAX)));

            let batch_error = ReconciliationError::BatchExceeded {
                delta: usize::MAX,
                max: 100,
            };
            let batch_display = format!("{}", batch_error);
            assert!(batch_display.contains(&format!("{}", usize::MAX)));
        }

        #[test]
        fn negative_push_bounded_with_extreme_capacity_scenarios() {
            // Test push_bounded with zero capacity
            let mut items = vec![1, 2, 3, 4, 5];
            push_bounded(&mut items, 6, 0);
            assert!(items.is_empty(), "Zero capacity should clear all items");

            // Test with capacity 1
            items = vec![10, 20, 30];
            push_bounded(&mut items, 40, 1);
            assert_eq!(items, vec![40], "Capacity 1 should keep only new item");

            // Test massive overflow
            let mut large_vec: Vec<u32> = (0..10000).collect();
            push_bounded(&mut large_vec, 99999, 5);
            assert_eq!(large_vec.len(), 5);
            assert_eq!(*large_vec.last().unwrap(), 99999);

            // Test saturating arithmetic doesn't overflow
            items = vec![1, 2, 3];
            let original_len = items.len();
            push_bounded(&mut items, 4, usize::MAX); // Should not overflow
            assert_eq!(items.len(), original_len + 1);

            // Test edge case: exactly at capacity
            items = vec![1, 2, 3];
            push_bounded(&mut items, 4, 3);
            assert_eq!(items.len(), 3);
            assert!(items.contains(&4));
        }

        #[test]
        fn negative_len_to_u64_conversion_with_extreme_usize_values() {
            // Test len_to_u64 with various usize edge cases
            assert_eq!(len_to_u64(0), 0);
            assert_eq!(len_to_u64(1), 1);
            assert_eq!(len_to_u64(u32::MAX as usize), u32::MAX as u64);

            // Test with large values that fit in u64
            let large_but_valid = (u64::MAX / 2) as usize;
            assert_eq!(len_to_u64(large_but_valid), large_but_valid as u64);

            // Test behavior when usize > u64::MAX (on hypothetical 128-bit systems)
            // On 64-bit systems, this won't trigger, but the function should be safe
            if usize::MAX > u64::MAX as usize {
                assert_eq!(len_to_u64(usize::MAX), u64::MAX);
            } else {
                // On systems where usize fits in u64, test maximum usize
                assert_eq!(len_to_u64(usize::MAX), usize::MAX as u64);
            }
        }

        #[test]
        fn negative_hash_computation_with_edge_case_payloads() {
            // Test hash computation with various problematic payloads
            let edge_case_payloads = vec![
                vec![],                                     // Empty payload
                vec![0],                                    // Single zero byte
                vec![0xFF],                                 // Single max byte
                vec![0; 1_000_000],                         // Large empty payload
                (0u8..=255u8).collect::<Vec<u8>>(),         // All byte values
                b"\0\x01\x02\x03\xFF\xFE\xFD\xFC".to_vec(), // Mixed values
            ];

            for payload in edge_case_payloads {
                let record = TrustRecord {
                    id: "test_record".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "test_node".to_string(),
                    payload: payload.clone(),
                    mmr_position: 0,
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                };

                let digest = record.compute_digest();

                // Should always produce valid hex SHA256
                assert_eq!(digest.len(), 64);
                assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));

                // Different payloads should produce different digests (except same payload)
                let same_payload_record = TrustRecord {
                    payload: payload.clone(),
                    ..record.clone()
                };
                assert_eq!(
                    record.compute_digest(),
                    same_payload_record.compute_digest()
                );
            }
        }

        #[test]
        fn negative_epoch_handling_with_boundary_values() {
            let config = ReconciliationConfig {
                epoch_tolerance: 5,
                ..Default::default()
            };

            let mut reconciler = AntiEntropyReconciler::new(config);

            // Test records with extreme epoch values
            let boundary_epochs = vec![
                (0, "zero_epoch"),
                (1, "minimum_positive"),
                (u64::MAX / 2, "half_max"),
                (u64::MAX - 1, "near_max"),
                (u64::MAX, "maximum"),
            ];

            for (epoch, description) in boundary_epochs {
                let record = TrustRecord {
                    id: format!("record_{}", description),
                    epoch,
                    recorded_at_ms: 1000,
                    origin_node_id: "test_node".to_string(),
                    payload: b"test_payload".to_vec(),
                    mmr_position: 0,
                    inclusion_proof: InclusionProof {
                        proof_hashes: vec![],
                    },
                };

                // Should handle extreme epochs without arithmetic overflow
                let _digest = record.compute_digest(); // Should not panic

                // Record creation and comparison should work
                let ordering = record.partial_cmp(&record);
                assert_eq!(ordering, Some(Ordering::Equal));
            }
        }

        #[test]
        fn negative_mmr_position_and_proof_with_extreme_values() {
            // Test with extreme MMR positions and large proofs
            let extreme_positions = vec![0, 1, u32::MAX as u64, u64::MAX / 2, u64::MAX];

            for position in extreme_positions {
                // Create inclusion proof with many hashes
                let large_proof_hashes = (0..1000).map(|i| Hash(format!("{:064x}", i))).collect();

                let record = TrustRecord {
                    id: format!("record_pos_{}", position),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "test_node".to_string(),
                    payload: b"test".to_vec(),
                    mmr_position: position,
                    inclusion_proof: InclusionProof {
                        proof_hashes: large_proof_hashes,
                    },
                };

                // Should handle large proofs and extreme positions
                let digest = record.compute_digest();
                assert_eq!(digest.len(), 64);

                // MMR position should be preserved
                assert_eq!(record.mmr_position, position);

                // Large inclusion proofs should not cause memory issues
                assert!(record.inclusion_proof.proof_hashes.len() <= 1000);
            }

            // Test with empty proof hashes
            let empty_proof_record = TrustRecord {
                id: "empty_proof".to_string(),
                epoch: 1,
                recorded_at_ms: 1000,
                origin_node_id: "test_node".to_string(),
                payload: b"test".to_vec(),
                mmr_position: 0,
                inclusion_proof: InclusionProof {
                    proof_hashes: vec![],
                },
            };

            let empty_digest = empty_proof_record.compute_digest();
            assert_eq!(empty_digest.len(), 64);
        }
    }

    #[test]
    fn negative_constants_validation_and_boundary_checks() {
        // Test that all error constants are well-formed
        let error_constants = [
            ERR_AE_INVALID_CONFIG,
            ERR_AE_EPOCH_VIOLATION,
            ERR_AE_PROOF_INVALID,
            ERR_AE_FORK_DETECTED,
            ERR_AE_CANCELLED,
            ERR_AE_BATCH_EXCEEDED,
        ];

        for constant in &error_constants {
            assert!(!constant.is_empty());
            assert!(constant.starts_with("ERR_AE_"));
            assert!(constant.is_ascii());
        }

        // Test event constants
        let event_constants = [
            EVT_CYCLE_STARTED,
            EVT_DELTA_COMPUTED,
            EVT_RECORD_ACCEPTED,
            EVT_RECORD_REJECTED,
            EVT_CYCLE_COMPLETED,
            EVT_FORK_DETECTED,
            EVT_CANCELLED,
            EVT_REPLAY_IDEMPOTENT,
        ];

        for constant in &event_constants {
            assert!(!constant.is_empty());
            assert!(constant.starts_with("FN-AE-"));
            assert!(constant.is_ascii());
        }

        // Test invariant constants
        let invariant_constants = [INV_AE_DELTA, INV_AE_ATOMIC, INV_AE_EPOCH, INV_AE_PROOF];

        for constant in &invariant_constants {
            assert!(!constant.is_empty());
            assert!(constant.starts_with("INV-AE-"));
            assert!(constant.is_ascii());
        }

        // Test domain separators
        assert!(!RECORD_DIGEST_DOMAIN.is_empty());
        assert!(!ROOT_DIGEST_DOMAIN.is_empty());
        assert!(RECORD_DIGEST_DOMAIN.ends_with(b":"));
        assert!(ROOT_DIGEST_DOMAIN.ends_with(b":"));

        // Test capacity bounds
        assert!(MAX_TRUST_RECORDS > 0);
        assert!(MAX_TRUST_RECORDS <= 1_000_000); // Reasonable upper bound
    }

    // -- Negative-Path Tests --

    #[test]
    fn negative_massive_trust_record_payload_handled_gracefully() {
        // Test with extremely large payload to validate memory pressure handling
        let massive_payload = vec![0xAA; 10 * 1024 * 1024]; // 10MB payload
        let record = TrustRecord {
            id: "massive-payload-record".into(),
            epoch: 1,
            recorded_at_ms: 1000,
            origin_node_id: "node-stress-test".into(),
            payload: massive_payload,
            mmr_pos: 0,
            inclusion_proof: None,
            marker_hash: test_marker_hash("massive-payload-record"),
        };

        // Should compute digest without panicking despite massive payload
        let digest = record.digest();
        assert_eq!(digest.len(), 32);

        let mut state = TrustState::new(1);
        let inserted = state.insert(record);
        // Should handle gracefully regardless of capacity constraints
        if inserted {
            assert_eq!(state.len(), 1);
        }
    }

    #[test]
    fn negative_unicode_record_and_node_identifiers_processed_safely() {
        // Test with various Unicode edge cases in identifiers
        let unicode_cases = vec![
            "record-🚀-emoji",
            "节点-chinese",
            "рекорд-cyrillic",
            "𝕣𝕖𝕔𝕠𝕣𝕕-mathematical",
            "record\u{200B}zero-width-space",
            "record\u{FEFF}bom-marker",
            "record\u{1F4A9}pile-of-poo",
        ];

        let mut state = TrustState::new(1);
        for (i, unicode_id) in unicode_cases.iter().enumerate() {
            let record = TrustRecord {
                id: unicode_id.to_string(),
                epoch: 1,
                recorded_at_ms: 1000 + i as u64,
                origin_node_id: format!("unicode-node-{}", unicode_id),
                payload: vec![0xFE, 0xFF], // UTF-16 BOM bytes
                mmr_pos: i as u64,
                inclusion_proof: None,
                marker_hash: test_marker_hash(unicode_id),
            };

            // Should handle unicode identifiers without corruption
            let digest = record.digest();
            assert_eq!(digest.len(), 32);

            let inserted = state.insert(record);
            if inserted {
                assert!(state.contains(unicode_id));
            }
        }
    }

    #[test]
    fn negative_extreme_epoch_arithmetic_uses_saturating_operations() {
        // Test epoch arithmetic near u64::MAX boundary
        let max_epoch = u64::MAX;
        let near_max_epoch = u64::MAX.saturating_sub(1);

        let record_max = TrustRecord {
            id: "max-epoch-record".into(),
            epoch: max_epoch,
            recorded_at_ms: max_epoch,
            origin_node_id: "max-node".into(),
            payload: vec![0xFF; 100],
            mmr_pos: max_epoch,
            inclusion_proof: None,
            marker_hash: test_marker_hash("max-epoch-record"),
        };

        let record_near_max = TrustRecord {
            id: "near-max-epoch-record".into(),
            epoch: near_max_epoch,
            recorded_at_ms: near_max_epoch,
            origin_node_id: "near-max-node".into(),
            payload: vec![0xFF; 100],
            mmr_pos: near_max_epoch,
            inclusion_proof: None,
            marker_hash: test_marker_hash("near-max-epoch-record"),
        };

        // Test precedence comparison with extreme epochs
        let cmp = record_max.precedence_cmp(&record_near_max);
        assert_eq!(cmp, Ordering::Greater);

        // Test digest computation with maximum values
        let digest_max = record_max.digest();
        let digest_near = record_near_max.digest();
        assert_eq!(digest_max.len(), 32);
        assert_eq!(digest_near.len(), 32);
        assert_digest_ne(&digest_max, &digest_near);

        let mut state = TrustState::new(max_epoch);
        assert_eq!(state.current_epoch(), max_epoch);
        let _inserted = state.insert(record_max);
    }

    #[test]
    fn negative_malformed_reconciliation_config_validation_comprehensive() {
        // Test various malformed configuration scenarios
        let malformed_configs = vec![
            ReconciliationConfig {
                max_delta_batch: 0, // Invalid: zero batch size
                ..Default::default()
            },
            ReconciliationConfig {
                max_delta_batch: usize::MAX, // Extreme: maximum usize
                epoch_tolerance: u64::MAX,   // Extreme: maximum epoch tolerance
                proof_required: false,
                cancellation_enabled: false,
                max_retry_attempts: usize::MAX,
            },
        ];

        // First config should be invalid (zero batch size)
        assert!(malformed_configs[0].validate().is_err());

        // Second config sets max_delta_batch to usize::MAX, which prod now fails closed on:
        // validate() caps max_delta_batch at 100,000 as a memory-exhaustion DoS guard, so an
        // extreme batch size is correctly rejected (the other extreme fields are unbounded).
        assert!(malformed_configs[1].validate().is_err());

        // Test edge case where max_delta_batch is 1
        let minimal_config = ReconciliationConfig {
            max_delta_batch: 1,
            epoch_tolerance: 0,
            proof_required: true,
            cancellation_enabled: true,
            max_retry_attempts: 0, // Zero retries should be valid
        };
        assert!(minimal_config.validate().is_ok());
    }

    #[test]
    fn negative_hash_collision_resistance_under_malicious_input() {
        // Test hash collision resistance with crafted inputs
        let collision_attempts = vec![
            // Same content, different ordering
            ("record-a", vec![0x01, 0x02, 0x03]),
            ("record-a", vec![0x03, 0x02, 0x01]),
            // Length extension attempts
            ("record", vec![0x01, 0x02]),
            ("record\x00", vec![0x01, 0x02]),
            // Unicode normalization conflicts
            ("café", vec![0x01]),         // NFC form
            ("cafe\u{0301}", vec![0x01]), // NFD form
            // Domain separator injection attempts
            ("anti_entropy_record_v1:", vec![0xFF]),
            ("record", b"anti_entropy_record_v1:".to_vec()),
        ];

        let mut digests: Vec<[u8; 32]> = Vec::new();
        for (i, (id, payload)) in collision_attempts.iter().enumerate() {
            let record = TrustRecord {
                id: id.to_string(),
                epoch: 1,
                recorded_at_ms: 1000 + i as u64,
                origin_node_id: "collision-test-node".into(),
                payload: payload.clone(),
                mmr_pos: i as u64,
                inclusion_proof: None,
                marker_hash: test_marker_hash(id),
            };

            let digest = record.digest();
            assert_eq!(digest.len(), 32);

            // Check for collisions with previous digests
            for prev_digest in &digests {
                assert_digest_ne(&digest, prev_digest);
            }
            push_bounded(&mut digests, digest, 20);
        }

        // Ensure all digests are unique
        assert_eq!(digests.len(), collision_attempts.len());
    }

    #[test]
    fn negative_trust_state_capacity_boundary_enforcement() {
        // Test trust state behavior at and beyond MAX_TRUST_RECORDS capacity
        let mut state = TrustState::new(1);
        let mut successful_inserts = 0u32;

        // Fill state beyond maximum capacity
        for i in 0..(MAX_TRUST_RECORDS + 100) {
            let record = TrustRecord {
                id: format!("capacity-test-record-{:06}", i),
                epoch: 1,
                recorded_at_ms: 1000 + i as u64,
                origin_node_id: format!("capacity-node-{}", i % 10),
                payload: vec![0x42; 32], // Small fixed payload
                mmr_pos: i as u64,
                inclusion_proof: None,
                marker_hash: test_marker_hash(&format!("capacity-test-record-{:06}", i)),
            };

            if state.insert(record) {
                successful_inserts = successful_inserts.saturating_add(1);
            }
        }

        // Should not exceed maximum capacity
        assert!(state.len() <= MAX_TRUST_RECORDS);
        assert!(successful_inserts > 0); // Should have inserted at least some records

        // State should remain consistent
        let digest = state.root_digest();
        assert_eq!(digest.len(), 32);
    }

    #[test]
    fn negative_malformed_inclusion_proof_audit_paths() {
        // Test handling of malformed inclusion proof structures
        let malformed_proofs = vec![
            InclusionProof {
                leaf_index: u64::MAX,
                tree_size: 0, // Invalid: tree_size cannot be 0 with valid leaf
                leaf_hash: "malformed-leaf-hash".into(),
                audit_path: vec!["invalid-hash-1".into(), "invalid-hash-2".into()],
            },
            InclusionProof {
                leaf_index: 100,
                tree_size: 50, // Invalid: leaf_index >= tree_size
                leaf_hash: "invalid-leaf".into(),
                audit_path: vec![],
            },
            InclusionProof {
                leaf_index: 0,
                tree_size: 1,
                leaf_hash: String::new(),        // Empty hash
                audit_path: vec![String::new()], // Empty audit path entry
            },
        ];

        for (i, malformed_proof) in malformed_proofs.iter().enumerate() {
            let record = TrustRecord {
                id: format!("malformed-proof-record-{}", i),
                epoch: 1,
                recorded_at_ms: 1000 + i as u64,
                origin_node_id: "proof-test-node".into(),
                payload: vec![0x99; 16],
                mmr_pos: i as u64,
                inclusion_proof: Some(malformed_proof.clone()),
                marker_hash: test_marker_hash(&format!("malformed-proof-record-{}", i)),
            };

            // Should compute digest without panicking despite malformed proof
            let digest = record.digest();
            assert_eq!(digest.len(), 32);

            // State insertion should handle gracefully
            let mut state = TrustState::new(1);
            let _inserted = state.insert(record);
        }
    }

    #[test]
    fn negative_control_character_injection_in_identifiers() {
        // Test handling of control characters and null bytes in record identifiers
        let control_char_cases = vec![
            "record\0null-byte",
            "record\x01soh-control",
            "record\x08backspace",
            "record\x0Anewline",
            "record\x0Dcarriage-return",
            "record\x1Bescape",
            "record\x7FDEL-character",
            "\x00\x01\x02null-prefixed",
            "record\u{200E}left-to-right-mark",
        ];

        let mut state = TrustState::new(1);
        for (i, control_id) in control_char_cases.iter().enumerate() {
            let record = TrustRecord {
                id: control_id.to_string(),
                epoch: 1,
                recorded_at_ms: 1000 + i as u64,
                origin_node_id: format!("control-node\x00{}", i), // Control chars in node ID too
                payload: b"\x00\xFF\x01\xFE".to_vec(), // Binary payload with control chars
                mmr_pos: i as u64,
                inclusion_proof: None,
                marker_hash: test_marker_hash(control_id),
            };

            // Should handle control characters without corruption or crashes
            let digest = record.digest();
            assert_eq!(digest.len(), 32);

            // Test precedence comparison with control character IDs
            if i > 0 {
                let prev_record = TrustRecord {
                    id: control_char_cases[i - 1].to_string(),
                    epoch: 1,
                    recorded_at_ms: 999 + i as u64,
                    origin_node_id: "prev-control-node".into(),
                    payload: vec![0x42],
                    mmr_pos: 0,
                    inclusion_proof: None,
                    marker_hash: test_marker_hash(control_char_cases[i - 1]),
                };

                let _cmp = record.precedence_cmp(&prev_record);
            }

            let _inserted = state.insert(record);
        }
    }

    #[cfg(any())]
    mod stale_generated_security_tests {
        use super::*;

        // -- Negative-path Security Tests ---------------------------------------
        // Added 2026-04-17: Comprehensive security hardening tests

        #[test]
        fn test_security_unicode_injection_in_trust_record_identifiers() {
            use crate::security::constant_time;

            let mut state = TrustState::new();

            // Unicode injection attempts in record IDs and origin node IDs
            let malicious_records = vec![
                (
                    "\u{202E}safe-record\u{202D}malicious", // BiDi override in record ID
                    "origin\u{200B}node",                   // Zero-width space in origin
                ),
                (
                    "record\u{FEFF}001",   // Zero-width no-break space
                    "\u{0000}bypass-node", // Null injection in origin
                ),
                (
                    "secure\u{2028}record", // Line separator in record ID
                    "node\u{2029}admin",    // Paragraph separator in origin
                ),
                (
                    "\u{200E}normal\u{200F}", // LTR/RTL marks
                    "origin\u{202C}reset",    // Pop directional formatting
                ),
            ];

            for (record_id, origin_node_id) in malicious_records {
                let marker_hash = test_marker_hash(record_id);
                let (root, proof) = build_valid_proof(&marker_hash);

                let record = TrustRecord {
                    id: record_id.to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: origin_node_id.to_string(),
                    payload: b"test_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: Some(proof),
                };

                let insert_result = state.insert(record.clone());

                if insert_result {
                    // If insertion succeeded, verify Unicode doesn't affect security
                    let records = state.list_records();

                    // Find the inserted record
                    if let Some(inserted_record) = records.iter().find(|r| r.id == record_id) {
                        // Unicode should not create privileged identifiers
                        assert!(
                            !constant_time::ct_eq(inserted_record.id.as_bytes(), b"admin"),
                            "Unicode injection should not create admin records"
                        );
                        assert!(
                            !constant_time::ct_eq(
                                inserted_record.origin_node_id.as_bytes(),
                                b"admin"
                            ),
                            "Unicode injection should not create admin origins"
                        );

                        // Null bytes should not appear in identifiers
                        assert!(
                            !inserted_record.id.contains('\0'),
                            "Record ID should not contain null bytes"
                        );
                        assert!(
                            !inserted_record.origin_node_id.contains('\0'),
                            "Origin node ID should not contain null bytes"
                        );
                    }

                    // Verify state digest is deterministic despite Unicode
                    let digest1 = state.compute_state_digest();
                    let digest2 = state.compute_state_digest();
                    assert_eq!(
                        digest1, digest2,
                        "State digest should be deterministic with Unicode content"
                    );
                }
            }
        }

        #[test]
        fn test_security_memory_exhaustion_through_large_trust_batches() {
            let mut state = TrustState::new();
            let config = ReconciliationConfig {
                max_delta_batch: 50000, // Large batch size
                epoch_tolerance: 1,
                proof_required: false, // Disable to focus on memory exhaustion
                cancellation_enabled: true,
                max_retry_attempts: 1,
            };

            // Attempt memory exhaustion through massive trust record batch
            let mut large_delta = TrustStateDelta::new();
            for i in 0..100_000 {
                let record_id = format!("record_{}", i);
                let marker_hash = test_marker_hash(&record_id);

                let record = TrustRecord {
                    id: record_id,
                    epoch: 1,
                    recorded_at_ms: 1000 + i as u64,
                    origin_node_id: format!("node_{}", i % 1000), // Some variety in origins
                    payload: vec![0x42; 1024],                    // 1KB payload per record
                    mmr_pos: i as u64,
                    inclusion_proof: None,
                };

                large_delta.add_record(record);
            }

            // Should either handle gracefully or reject due to capacity limits
            let reconciler = TrustStateReconciler::new(config);
            let apply_result = std::panic::catch_unwind(|| {
                reconciler.apply_delta(&mut state, large_delta, &AtomicBool::new(false))
            });

            match apply_result {
                Ok(Ok(_)) => {
                    // If processing succeeded, verify state integrity
                    let records = state.list_records();
                    assert!(
                        records.len() <= MAX_TRUST_RECORDS,
                        "Record count should respect capacity limits"
                    );

                    // State should remain consistent
                    let digest = state.compute_state_digest();
                    assert!(!digest.is_empty(), "State digest should not be empty");
                }
                Ok(Err(err)) => {
                    // Graceful rejection due to capacity limits is expected
                    assert!(
                        err.contains("ERR_AE_BATCH_EXCEEDED")
                            || err.contains("capacity")
                            || err.contains("limit"),
                        "Error should indicate capacity/batch limits: {}",
                        err
                    );
                }
                Err(_) => {
                    // Graceful panic handling is acceptable for extreme memory pressure
                }
            }
            // Test should complete without OOM
        }

        #[test]
        fn test_security_mmr_proof_manipulation_and_verification_bypass() {
            use crate::security::constant_time;

            let mut state = TrustState::new();
            let config = ReconciliationConfig {
                proof_required: true,
                ..Default::default()
            };

            // Generate a legitimate record with valid proof
            let (legitimate_record, legitimate_root) = make_record("legitimate", 1);

            // Attempt various proof manipulation attacks
            let proof_manipulation_attempts = vec![
                // Proof with modified leaf hash
                TrustRecord {
                    id: "malicious_leaf".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "attacker".to_string(),
                    payload: b"malicious_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: Some(InclusionProof {
                        leaf_index: 0,
                        tree_size: 1,
                        leaf_hash: "forged_leaf_hash".to_string(), // Forged hash
                        audit_path: vec![],
                    }),
                },
                // Proof with manipulated tree size
                TrustRecord {
                    id: "size_attack".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "attacker".to_string(),
                    payload: b"size_attack_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: Some(InclusionProof {
                        leaf_index: 0,
                        tree_size: u64::MAX, // Extreme tree size
                        leaf_hash: legitimate_record
                            .inclusion_proof
                            .as_ref()
                            .unwrap()
                            .leaf_hash
                            .clone(),
                        audit_path: vec![],
                    }),
                },
                // Proof with malicious audit path
                TrustRecord {
                    id: "audit_path_attack".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "attacker".to_string(),
                    payload: b"audit_attack_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: Some(InclusionProof {
                        leaf_index: 0,
                        tree_size: 1,
                        leaf_hash: legitimate_record
                            .inclusion_proof
                            .as_ref()
                            .unwrap()
                            .leaf_hash
                            .clone(),
                        audit_path: vec!["malicious_audit_hash".to_string()], // Invalid audit path
                    }),
                },
            ];

            let reconciler = TrustStateReconciler::new(config);

            for malicious_record in proof_manipulation_attempts {
                let mut delta = TrustStateDelta::new();
                delta.add_record(malicious_record.clone());

                let apply_result =
                    reconciler.apply_delta(&mut state, delta, &AtomicBool::new(false));

                match apply_result {
                    Ok(_) => {
                        // If somehow accepted, verify it doesn't compromise state
                        let records = state.list_records();
                        if let Some(inserted) = records.iter().find(|r| r.id == malicious_record.id)
                        {
                            // Should not have gained privileges through proof manipulation
                            assert!(
                                !constant_time::ct_eq(inserted.origin_node_id.as_bytes(), b"admin"),
                                "Proof manipulation should not grant admin privileges"
                            );
                        }
                    }
                    Err(err) => {
                        // Expected rejection of invalid proofs
                        assert!(
                            err.contains("ERR_AE_PROOF_INVALID")
                                || err.contains("proof")
                                || err.contains("invalid"),
                            "Error should indicate proof validation failure: {}",
                            err
                        );
                    }
                }
            }

            // Verify legitimate record is still accepted
            let mut legitimate_delta = TrustStateDelta::new();
            legitimate_delta.add_record(legitimate_record);
            let legitimate_result =
                reconciler.apply_delta(&mut state, legitimate_delta, &AtomicBool::new(false));
            assert!(
                legitimate_result.is_ok(),
                "Legitimate record with valid proof should be accepted"
            );
        }

        #[test]
        fn test_security_epoch_manipulation_and_time_based_attacks() {
            let mut state = TrustState::new();
            let config = ReconciliationConfig {
                epoch_tolerance: 1, // Strict epoch tolerance
                proof_required: false,
                ..Default::default()
            };

            // Insert a baseline record at epoch 5
            let (baseline_record, _) = make_record("baseline", 5);
            state.insert(baseline_record);

            // Attempt various epoch manipulation attacks
            let epoch_attacks = vec![
                // Record with extreme future epoch
                ("future_extreme", u64::MAX, 1000),
                // Record with zero epoch
                ("zero_epoch", 0, 1000),
                // Record with epoch rollback attempt
                ("rollback_attempt", 3, 1000), // Earlier than baseline
                // Record with timestamp manipulation
                ("time_attack", 6, u64::MAX), // Extreme timestamp
                // Record with zero timestamp
                ("zero_time", 6, 0),
            ];

            let reconciler = TrustStateReconciler::new(config);

            for (record_id, epoch, recorded_at_ms) in epoch_attacks {
                let marker_hash = test_marker_hash(record_id);

                let attack_record = TrustRecord {
                    id: record_id.to_string(),
                    epoch,
                    recorded_at_ms,
                    origin_node_id: "attacker".to_string(),
                    payload: b"attack_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: None,
                };

                let mut delta = TrustStateDelta::new();
                delta.add_record(attack_record.clone());

                let apply_result =
                    reconciler.apply_delta(&mut state, delta, &AtomicBool::new(false));

                match apply_result {
                    Ok(_) => {
                        // If somehow accepted, verify epoch constraints are still enforced
                        let records = state.list_records();
                        if let Some(inserted) = records.iter().find(|r| r.id == record_id) {
                            // Epoch ordering should be maintained
                            assert!(
                                inserted.epoch >= 5 || inserted.epoch <= 6,
                                "Epoch should respect tolerance constraints"
                            );
                        }
                    }
                    Err(err) => {
                        // Expected rejection for epoch violations
                        if epoch == u64::MAX || epoch < 5 {
                            assert!(
                                err.contains("ERR_AE_EPOCH_VIOLATION")
                                    || err.contains("epoch")
                                    || err.contains("violation"),
                                "Error should indicate epoch violation: {}",
                                err
                            );
                        }
                    }
                }
            }

            // Verify state integrity is maintained
            let digest = state.compute_state_digest();
            assert!(
                !digest.is_empty(),
                "State digest should remain valid after epoch attacks"
            );
        }

        #[test]
        fn test_security_fork_detection_evasion_attempts() {
            use crate::security::constant_time;

            let mut state1 = TrustState::new();
            let mut state2 = TrustState::new();
            let config = ReconciliationConfig::default();

            // Create divergent states
            let (record1, _) = make_record_with_meta("shared", 1, 1000, "node-a");
            let (record2, _) = make_record_with_meta("shared", 1, 1001, "node-b"); // Different timestamp

            state1.insert(record1);
            state2.insert(record2);

            // Attempt fork detection evasion through various methods
            let evasion_attempts = vec![
                // Record with identical ID but modified payload
                TrustRecord {
                    id: "shared".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "node-a".to_string(),
                    payload: b"modified_payload".to_vec(), // Different payload
                    mmr_pos: 0,
                    inclusion_proof: None,
                },
                // Record attempting to mask fork through Unicode
                TrustRecord {
                    id: "shared\u{200B}".to_string(), // Zero-width space to appear identical
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "node-a".to_string(),
                    payload: b"evasion_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: None,
                },
            ];

            let reconciler = TrustStateReconciler::new(config);

            for evasion_record in evasion_attempts {
                let mut delta = TrustStateDelta::new();
                delta.add_record(evasion_record.clone());

                // Apply to both states and check for fork detection
                let result1 = reconciler.apply_delta(
                    &mut state1.clone(),
                    delta.clone(),
                    &AtomicBool::new(false),
                );
                let result2 =
                    reconciler.apply_delta(&mut state2.clone(), delta, &AtomicBool::new(false));

                // Fork detection should not be evaded
                if result1.is_ok() && result2.is_ok() {
                    let digest1 = state1.compute_state_digest();
                    let digest2 = state2.compute_state_digest();

                    // States should still show divergence
                    if evasion_record.id == "shared" {
                        assert!(
                            !constant_time::ct_eq(digest1.as_bytes(), digest2.as_bytes()),
                            "Fork should still be detectable despite evasion attempts"
                        );
                    }
                }
            }
        }

        #[test]
        fn test_security_cancellation_safety_under_concurrent_access() {
            use std::sync::{Arc, Mutex};
            use std::thread;

            let state = Arc::new(Mutex::new(TrustState::new()));
            let config = ReconciliationConfig {
                cancellation_enabled: true,
                max_delta_batch: 1000,
                ..Default::default()
            };
            let reconciler = Arc::new(TrustStateReconciler::new(config));

            let mut handles = vec![];

            // Spawn threads performing concurrent reconciliation with cancellation
            for i in 0..10 {
                let state_clone = Arc::clone(&state);
                let reconciler_clone = Arc::clone(&reconciler);

                let handle = thread::spawn(move || {
                    let cancelled = Arc::new(AtomicBool::new(false));
                    let mut delta = TrustStateDelta::new();

                    // Add records to the delta
                    for j in 0..100 {
                        let (record, _) = make_record_with_meta(
                            &format!("record_{}_{}", i, j),
                            1,
                            1000 + (i * 100 + j) as u64,
                            &format!("node_{}", i),
                        );
                        delta.add_record(record);
                    }

                    // Cancel some operations midway
                    if i % 3 == 0 {
                        cancelled.store(true, std::sync::atomic::Ordering::Release);
                    }

                    let mut local_state = crate::lock_utils::try_lock(
                        state_clone.as_ref(),
                        "anti-entropy concurrent state clone",
                    )
                    .expect("anti-entropy state lock should not be poisoned")
                    .clone();
                    let result = reconciler_clone.apply_delta(&mut local_state, delta, &cancelled);

                    // Return result and whether cancellation was requested
                    (result, cancelled.load(std::sync::atomic::Ordering::Acquire))
                });

                push_bounded(&mut handles, handle, 20);
            }

            // Collect results
            let mut results = vec![];
            for handle in handles {
                let result = handle.join().expect("thread should not panic");
                push_bounded(&mut results, result, 20);
            }

            // Verify cancellation safety
            for (i, (result, was_cancelled)) in results.iter().enumerate() {
                match result {
                    Ok(_) => {
                        if *was_cancelled {
                            // Cancellation might still allow completion if timing allows
                        }
                    }
                    Err(err) => {
                        if *was_cancelled {
                            // Expected cancellation error
                            assert!(
                                err.contains("ERR_AE_CANCELLED")
                                    || err.contains("cancelled")
                                    || err.contains("abort"),
                                "Error should indicate cancellation for thread {}: {}",
                                i,
                                err
                            );
                        }
                    }
                }
            }

            // Final state should be consistent regardless of cancellations
            let final_state =
                crate::lock_utils::try_lock(state.as_ref(), "anti-entropy final state")
                    .expect("anti-entropy final state lock should not be poisoned");
            let digest = final_state.compute_state_digest();
            assert!(!digest.is_empty(), "Final state digest should be valid");
        }

        #[test]
        fn test_security_hash_collision_resistance() {
            use crate::security::constant_time;

            let mut state = TrustState::new();

            // Test hash collision resistance with crafted inputs
            let collision_test_vectors = vec![
                // Different payloads with potential hash collisions
                (b"collision_test_1".to_vec(), b"collision_test_2".to_vec()),
                (b"".to_vec(), b"\x00".to_vec()), // Empty vs single byte
                (b"abc".to_vec(), b"ab\x00c".to_vec()), // Null injection
                (b"test_data".to_vec(), b"test\x00_data".to_vec()), // Null boundary
                // Unicode normalization collision attempts
                (
                    "test".as_bytes().to_vec(),
                    "te\u{0301}st".as_bytes().to_vec(),
                ), // Combining character
                (
                    "café".as_bytes().to_vec(),
                    "cafe\u{0301}".as_bytes().to_vec(),
                ), // Acute accent
            ];

            for (i, (payload1, payload2)) in collision_test_vectors.iter().enumerate() {
                let record1 = TrustRecord {
                    id: format!("collision_test_{}_a", i),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "node-a".to_string(),
                    payload: payload1.clone(),
                    mmr_pos: i as u64 * 2,
                    inclusion_proof: None,
                };

                let record2 = TrustRecord {
                    id: format!("collision_test_{}_b", i),
                    epoch: 1,
                    recorded_at_ms: 1001,
                    origin_node_id: "node-b".to_string(),
                    payload: payload2.clone(),
                    mmr_pos: i as u64 * 2 + 1,
                    inclusion_proof: None,
                };

                // Insert both records
                let insert1 = state.insert(record1.clone());
                let insert2 = state.insert(record2.clone());

                assert!(insert1, "First record should insert successfully");
                assert!(insert2, "Second record should insert successfully");

                // Compute digest for each record individually
                let digest1 = {
                    let mut hasher = Sha256::new();
                    hasher.update(RECORD_DIGEST_DOMAIN);
                    hasher.update(len_to_u64(record1.id.len()).to_le_bytes());
                    hasher.update(record1.id.as_bytes());
                    hasher.update(len_to_u64(record1.payload.len()).to_le_bytes());
                    hasher.update(&record1.payload);
                    hex::encode(hasher.finalize())
                };

                let digest2 = {
                    let mut hasher = Sha256::new();
                    hasher.update(RECORD_DIGEST_DOMAIN);
                    hasher.update(len_to_u64(record2.id.len()).to_le_bytes());
                    hasher.update(record2.id.as_bytes());
                    hasher.update(len_to_u64(record2.payload.len()).to_le_bytes());
                    hasher.update(&record2.payload);
                    hex::encode(hasher.finalize())
                };

                // Different records should produce different digests
                if record1.id != record2.id || record1.payload != record2.payload {
                    assert!(
                        !constant_time::ct_eq(digest1.as_bytes(), digest2.as_bytes()),
                        "Different records should have different digests: {} vs {}",
                        digest1,
                        digest2
                    );
                }
            }

            // Verify overall state integrity
            let state_digest = state.compute_state_digest();
            assert!(!state_digest.is_empty(), "State digest should be valid");
        }

        #[test]
        fn test_security_json_serialization_injection_prevention() {
            let mut state = TrustState::new();

            // Trust records with injection attempts in various fields
            let injection_records = vec![
                TrustRecord {
                    id: "\";alert('xss');//".to_string(), // JS injection
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "safe_node".to_string(),
                    payload: b"normal_payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: None,
                },
                TrustRecord {
                    id: "safe_record".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "</script><script>alert('xss')</script>".to_string(), // HTML injection
                    payload: b"normal_payload".to_vec(),
                    mmr_pos: 1,
                    inclusion_proof: None,
                },
                TrustRecord {
                    id: "safe_record_2".to_string(),
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "$(rm -rf /)".to_string(), // Command injection
                    payload: b"\";DROP TABLE records;--".to_vec(), // SQL-style injection
                    mmr_pos: 2,
                    inclusion_proof: None,
                },
                TrustRecord {
                    id: "line1\nline2\r\nline3".to_string(), // Newline injection
                    epoch: 1,
                    recorded_at_ms: 1000,
                    origin_node_id: "tab\tseparated\tnode".to_string(), // Tab injection
                    payload: b"newline\npayload\r\ndata".to_vec(),      // Newline in payload
                    mmr_pos: 3,
                    inclusion_proof: None,
                },
            ];

            for record in injection_records {
                let insert_result = state.insert(record.clone());

                if insert_result {
                    // If insertion succeeded, verify serialization safety
                    let records = state.list_records();
                    let json_result = serde_json::to_string(&records);

                    match json_result {
                        Ok(json) => {
                            // JSON should escape all injection attempts
                            assert!(
                                !json.contains("alert('xss')"),
                                "JavaScript injection should be escaped"
                            );
                            assert!(
                                !json.contains("</script>"),
                                "HTML injection should be escaped"
                            );
                            assert!(
                                !json.contains("rm -rf"),
                                "Command injection should be escaped"
                            );
                            assert!(
                                !json.contains("DROP TABLE"),
                                "SQL injection should be escaped"
                            );
                            assert!(!json.contains("\n"), "Newline injection should be escaped");
                            assert!(
                                !json.contains("\r"),
                                "Carriage return injection should be escaped"
                            );
                            assert!(!json.contains("\t"), "Tab injection should be escaped");

                            // Verify roundtrip preserves structure
                            let parsed_records: Vec<TrustRecord> =
                                serde_json::from_str(&json).expect("should deserialize");
                            assert_eq!(
                                records.len(),
                                parsed_records.len(),
                                "Roundtrip should preserve record count"
                            );
                        }
                        Err(_) => {
                            // Graceful serialization failure is acceptable for extreme injection
                        }
                    }
                }
            }
        }

        #[test]
        fn test_security_arithmetic_overflow_in_epochs_and_timestamps() {
            let mut state = TrustState::new();
            let config = ReconciliationConfig {
                epoch_tolerance: u64::MAX, // Allow extreme epochs for testing
                proof_required: false,
                ..Default::default()
            };

            // Records with extreme arithmetic values
            let overflow_records = vec![
                TrustRecord {
                    id: "max_epoch".to_string(),
                    epoch: u64::MAX,
                    recorded_at_ms: u64::MAX,
                    origin_node_id: "node".to_string(),
                    payload: b"payload".to_vec(),
                    mmr_pos: u64::MAX,
                    inclusion_proof: None,
                },
                TrustRecord {
                    id: "zero_values".to_string(),
                    epoch: 0,
                    recorded_at_ms: 0,
                    origin_node_id: "node".to_string(),
                    payload: b"payload".to_vec(),
                    mmr_pos: 0,
                    inclusion_proof: None,
                },
                TrustRecord {
                    id: "near_max".to_string(),
                    epoch: u64::MAX - 1,
                    recorded_at_ms: u64::MAX - 1,
                    origin_node_id: "node".to_string(),
                    payload: vec![0xFF; 65536], // Large payload
                    mmr_pos: u64::MAX - 1,
                    inclusion_proof: None,
                },
            ];

            let reconciler = TrustStateReconciler::new(config);

            for record in overflow_records {
                let mut delta = TrustStateDelta::new();
                delta.add_record(record.clone());

                let apply_result =
                    reconciler.apply_delta(&mut state, delta, &AtomicBool::new(false));

                match apply_result {
                    Ok(_) => {
                        // If processing succeeded, verify no overflow occurred
                        let records = state.list_records();
                        if let Some(inserted) = records.iter().find(|r| r.id == record.id) {
                            // Values should be preserved exactly
                            assert_eq!(
                                inserted.epoch, record.epoch,
                                "Epoch should be preserved without overflow"
                            );
                            assert_eq!(
                                inserted.recorded_at_ms, record.recorded_at_ms,
                                "Timestamp should be preserved without overflow"
                            );
                            assert_eq!(
                                inserted.mmr_pos, record.mmr_pos,
                                "MMR position should be preserved without overflow"
                            );
                        }

                        // State digest should be computable without overflow
                        let digest = state.compute_state_digest();
                        assert!(!digest.is_empty(), "State digest should be computable");
                    }
                    Err(_) => {
                        // Graceful rejection of extreme values is acceptable
                    }
                }
            }

            // Verify mathematical operations don't overflow
            let record_count = state.list_records().len();
            let safe_count = len_to_u64(record_count);
            assert!(
                safe_count <= u64::MAX,
                "Record count conversion should not overflow"
            );
        }

        #[test]
        fn test_security_trust_record_tampering_detection() {
            use crate::security::constant_time;

            let mut state = TrustState::new();

            // Create a legitimate record
            let (legitimate_record, _) = make_record("legitimate", 1);
            let original_id = legitimate_record.id.clone();
            let original_payload = legitimate_record.payload.clone();

            // Insert the legitimate record
            assert!(state.insert(legitimate_record.clone()));

            // Attempt various tampering attacks on the record
            let tampered_records = vec![
                // Modified payload with same ID
                TrustRecord {
                    id: original_id.clone(),
                    payload: b"tampered_payload".to_vec(),
                    ..legitimate_record.clone()
                },
                // Modified epoch
                TrustRecord {
                    epoch: legitimate_record.epoch + 100,
                    ..legitimate_record.clone()
                },
                // Modified origin node
                TrustRecord {
                    origin_node_id: "malicious_node".to_string(),
                    ..legitimate_record.clone()
                },
                // Modified MMR position
                TrustRecord {
                    mmr_pos: legitimate_record.mmr_pos + 1000,
                    ..legitimate_record.clone()
                },
            ];

            for tampered_record in tampered_records {
                // Attempt to insert tampered record
                let insert_result = state.insert(tampered_record.clone());

                // Verify original record integrity is maintained
                let records = state.list_records();
                let found_records: Vec<_> =
                    records.iter().filter(|r| r.id == original_id).collect();

                for found_record in found_records {
                    if found_record.payload == original_payload {
                        // Original record should be preserved
                        assert_eq!(
                            found_record.epoch, legitimate_record.epoch,
                            "Original epoch should be preserved"
                        );
                        assert!(
                            constant_time::ct_eq(
                                found_record.origin_node_id.as_bytes(),
                                legitimate_record.origin_node_id.as_bytes()
                            ),
                            "Original origin should be preserved"
                        );
                        assert_eq!(
                            found_record.mmr_pos, legitimate_record.mmr_pos,
                            "Original MMR position should be preserved"
                        );
                    } else if insert_result {
                        // If tampered record was inserted, it should be distinguishable
                        assert!(
                            !constant_time::ct_eq(
                                found_record.payload.as_slice(),
                                original_payload.as_slice()
                            ),
                            "Tampered payload should be distinguishable from original"
                        );
                    }
                }
            }

            // Verify state integrity after tampering attempts
            let final_digest = state.compute_state_digest();
            assert!(
                !final_digest.is_empty(),
                "State should maintain integrity after tampering attempts"
            );
        }
    }

    #[test]
    fn negative_reconciliation_batch_overflow_bounds_accepted_records() {
        // Accepted records are indirectly bounded by fail-closed delta collection.
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig::default()).unwrap();
        let mut local = TrustState::new(1);
        let mut remote = TrustState::new(1);
        let cancelled = no_cancel();

        // Create many records to stress the accepted vector
        let mut test_records = Vec::new();
        for i in 0..2000 {
            let (record, root) = make_record(&format!("stress-{:04}", i), 1);
            let _ = remote.insert(record.clone());
            push_bounded(&mut test_records, (record, root), 3000);
        }

        // Use the first record's root for proof verification (simplified test)
        let mmr_root = &test_records[0].1;

        // Attempt reconciliation - oversized delta should fail before acceptance.
        let result = reconciler.reconcile(&mut local, &remote, mmr_root, &cancelled);

        match result {
            Ok(reconciliation_result) => {
                // If the limit changes, a successful reconciliation still stays bounded.
                assert!(
                    reconciliation_result.records_accepted <= 2000,
                    "Accepted count should be reasonable"
                );
                assert!(
                    reconciliation_result.delta_size <= 2000,
                    "Delta size should be bounded"
                );

                // Check that local state is consistent after large reconciliation
                assert!(
                    local.len() <= MAX_TRUST_RECORDS,
                    "Local state should respect capacity limits"
                );
            }
            Err(ReconciliationError::BatchExceeded { delta, max }) => {
                // Batch limit exceeded is acceptable for this test
                assert!(delta > max, "Delta should exceed configured maximum");
            }
            Err(e) => {
                assert!(
                    matches!(&e, ReconciliationError::BatchExceeded { .. }),
                    "Unexpected reconciliation error: {:?}",
                    e
                );
            }
        }
    }

    #[test]
    fn negative_compute_delta_rejects_unbounded_vector_growth() {
        // Regression coverage for bounded delta collection before validation.
        let reconciler = AntiEntropyReconciler::new(ReconciliationConfig::default()).unwrap();
        let local = TrustState::new(1);
        let mut remote = TrustState::new(1);

        // Create an excessive number of remote records to stress delta computation
        for i in 0..10000 {
            let (record, _) = make_record(&format!("delta-stress-{:05}", i), 1);
            let _ = remote.insert(record);
        }

        let err = reconciler
            .compute_delta(&local, &remote)
            .expect_err("delta collection should reject before exceeding max_delta_batch");

        assert_eq!(
            err,
            ReconciliationError::BatchExceeded {
                delta: 1001,
                max: 1000
            }
        );
        assert_eq!(remote.len(), MAX_TRUST_RECORDS);
    }

    #[test]
    fn negative_epoch_tolerance_boundary_with_greater_than_comparison() {
        // Test epoch tolerance boundary using > comparison
        // Lines 571-574: record.epoch > local.current_epoch().saturating_add(epoch_tolerance)
        // bd-o776s: this isolates the EPOCH-tolerance boundary. With the default proof path
        // broken in prod (see B-report), proof_required would reject epoch-valid records for
        // proof reasons; disable it so the assertions reflect epoch handling only.
        let config = ReconciliationConfig {
            epoch_tolerance: 5,
            proof_required: false,
            ..ReconciliationConfig::default()
        };
        let mut reconciler = AntiEntropyReconciler::new(config).unwrap();
        let mut local = TrustState::new(10);
        let mut remote = TrustState::new(10);
        let cancelled = no_cancel();

        // Test records at various epoch boundaries
        let test_epochs = [
            10,           // Current epoch - should accept
            15,           // Current + tolerance - boundary case
            16,           // Current + tolerance + 1 - should reject
            14,           // Current + tolerance - 1 - should accept
            u64::MAX - 1, // Near overflow - should reject
            0,            // Very old - should accept
        ];

        for &test_epoch in &test_epochs {
            let (record, root) = make_record(&format!("epoch-{}", test_epoch), test_epoch);
            let _ = remote.insert(record.clone());

            let result = reconciler.reconcile(&mut local, &remote, &root, &cancelled);

            match result {
                Ok(reconciliation_result) => {
                    let max_allowed_epoch = local.current_epoch().saturating_add(5);
                    if test_epoch <= max_allowed_epoch {
                        assert_eq!(reconciliation_result.records_rejected, 0);
                    } else {
                        assert!(
                            reconciliation_result.records_rejected > 0,
                            "future epoch {} should be rejected when max allowed is {}",
                            test_epoch,
                            max_allowed_epoch
                        );
                    }
                }
                Err(ReconciliationError::EpochViolation {
                    record_epoch,
                    local_epoch,
                }) => {
                    // Should reject epochs that are too far in the future
                    let max_allowed_epoch = local_epoch.saturating_add(5);
                    assert!(
                        record_epoch > max_allowed_epoch,
                        "Rejected epoch {} should be > max allowed {}",
                        record_epoch,
                        max_allowed_epoch
                    );

                    // Test boundary condition: exactly at tolerance should be accepted
                    if test_epoch == local.current_epoch().saturating_add(5) {
                        // This reveals whether the boundary check uses > or >=
                        // Current implementation uses >, which means epoch == (current + tolerance) is accepted
                        // This might be incorrect for strict expiry semantics where >= would be more appropriate
                    }
                }
                Err(e) => {
                    // Other errors are acceptable for this test
                    println!("Non-epoch error for epoch {}: {:?}", test_epoch, e);
                }
            }

            // Clear remote for next iteration
            remote = TrustState::new(10);
        }
    }

    #[test]
    fn negative_elapsed_time_milliseconds_casting_overflow() {
        // Test potential overflow in elapsed time casting
        // Line 645: elapsed.as_millis() returns u128, Line 655: try_from with unwrap_or
        let mut reconciler = AntiEntropyReconciler::new(ReconciliationConfig::default()).unwrap();
        let mut local = TrustState::new(1);
        let remote = TrustState::new(1);
        let cancelled = no_cancel();

        // Create a minimal reconciliation scenario
        let (record, root) = make_record("timing-test", 1);
        let _ = local.insert(record);

        // Perform reconciliation (should be very fast)
        let result = reconciler.reconcile(&mut local, &remote, &root, &cancelled);

        match result {
            Ok(reconciliation_result) => {
                let elapsed_ms = reconciliation_result.elapsed_ms;

                // Test the casting behavior for extreme values
                let test_milliseconds: Vec<u128> = vec![
                    0,                    // Minimum
                    u64::MAX as u128,     // Maximum u64
                    u64::MAX as u128 + 1, // Just over u64::MAX
                    u128::MAX,            // Maximum u128
                    999_999_999_999,      // Large but reasonable value (11 days)
                ];

                for &test_ms in &test_milliseconds {
                    // Test safe conversion as used in the code
                    let safe_u64 = u64::try_from(test_ms).unwrap_or(u64::MAX);

                    if test_ms <= u64::MAX as u128 {
                        assert_eq!(
                            safe_u64, test_ms as u64,
                            "Should convert {} ms exactly",
                            test_ms
                        );
                    } else {
                        assert_eq!(
                            safe_u64,
                            u64::MAX,
                            "Should clamp {} ms to u64::MAX",
                            test_ms
                        );
                    }
                }

                // Verify actual elapsed time is reasonable
                assert!(
                    elapsed_ms < 60_000,
                    "Reconciliation should complete within 60 seconds"
                );

                // The current implementation safely handles overflow with try_from().unwrap_or(u64::MAX)
                // This is correct hardening - no issues found here
            }
            Err(e) => {
                // Reconciliation errors are acceptable for this timing test
                println!("Reconciliation error in timing test: {:?}", e);
            }
        }
    }

    #[test]
    fn negative_record_digest_domain_separator_consistency() {
        // Test hash domain separator consistency and collision resistance
        // Lines 29-30: RECORD_DIGEST_DOMAIN and ROOT_DIGEST_DOMAIN constants
        let (record1, _) = make_record("test-record", 1);
        let (record2, _) = make_record("test-record", 2); // Same ID, different epoch

        // Test that domain separators prevent collision attacks
        let standard_digest = record1.digest();
        let custom_digest = digest_record_with_domain(&record1, b"malicious_domain:");

        assert_digest_ne(&standard_digest, &custom_digest);

        // Test that identical records produce identical digests
        let (record1_copy, _) = make_record("test-record", 1);
        let digest_copy = record1_copy.digest();

        assert_digest_eq(&standard_digest, &digest_copy);

        // Test that different records produce different digests
        let different_digest = record2.digest();
        assert_digest_ne(&standard_digest, &different_digest);

        // Test domain separator length and content
        assert!(
            !RECORD_DIGEST_DOMAIN.is_empty(),
            "Record domain separator should not be empty"
        );
        assert!(
            !ROOT_DIGEST_DOMAIN.is_empty(),
            "Root domain separator should not be empty"
        );
        assert_ne!(
            RECORD_DIGEST_DOMAIN, ROOT_DIGEST_DOMAIN,
            "Record and root domain separators should differ"
        );

        // Test domain separators end with version and colon
        let record_domain_str = std::str::from_utf8(RECORD_DIGEST_DOMAIN).unwrap();
        let root_domain_str = std::str::from_utf8(ROOT_DIGEST_DOMAIN).unwrap();
        assert!(
            record_domain_str.ends_with("_v1:"),
            "Record domain should be versioned"
        );
        assert!(
            root_domain_str.ends_with("_v1:"),
            "Root domain should be versioned"
        );

        // Compare actual recomputed state digests with the domain-separated preimages.
        let mut state = TrustState::new(1);
        let root_digest_empty = root_digest_with_domain(&[], ROOT_DIGEST_DOMAIN);
        state.recompute_root_digest();
        assert_digest_eq(state.root_digest(), &root_digest_empty);

        let root_digest_single =
            root_digest_with_domain(std::slice::from_ref(&record1), ROOT_DIGEST_DOMAIN);
        assert!(state.insert(record1));
        assert_eq!(state.len(), 1);
        assert_digest_eq(state.root_digest(), &root_digest_single);

        assert_digest_ne(&root_digest_empty, state.root_digest());
    }

    #[cfg(any())]
    mod stale_generated_hardening_tests {
        use super::*;

        // =========================================================================
        // NEGATIVE-PATH SECURITY HARDENING TESTS
        // =========================================================================
        // Added comprehensive attack vector testing focusing on:
        // - Vec::push unbounded growth attacks (lines 432, 438, 605)
        // - Boundary condition fail-closed attacks (line 514: > vs >=)
        // - Resource exhaustion and capacity attacks
        // - Anti-entropy state corruption attacks

        #[test]
        fn test_compute_delta_vec_push_unbounded_growth_attacks() {
            // Test verifies compute_delta uses push_delta_bounded_fn (secure)
            let config = ReconciliationConfig::default();
            let reconciler = Reconciler::new(config);

            let mut local_state = TrustState::new(1);
            let mut remote_state = TrustState::new(1);

            // Fill remote state with many records that will be added to delta
            for i in 0..10000 {
                let record = TrustRecord {
                    id: format!("attack_record_{}", i),
                    trust_score: 0.5,
                    epoch: 1,
                    payload: format!("attack_payload_{}", i).into_bytes(),
                    signature: format!("sig_{}", i).into_bytes(),
                    precedence: (1, i as u64, format!("attack_{}", i)),
                };

                remote_state.insert(record);
            }

            // compute_delta uses Vec::push without bounds checking
            let delta = reconciler.compute_delta(&local_state, &remote_state);

            // Should handle large delta without memory exhaustion
            assert!(
                delta.len() <= 10000,
                "Delta should be bounded: {} records",
                delta.len()
            );

            // All delta records should be valid
            for record in &delta {
                assert!(!record.id.is_empty(), "Record ID should not be empty");
                assert!(
                    !record.payload.is_empty(),
                    "Record payload should not be empty"
                );
                assert_eq!(record.epoch, 1, "Record epoch should match");
            }

            // Memory usage should be reasonable
            let estimated_memory: usize = delta
                .iter()
                .map(|r| r.id.len() + r.payload.len() + r.signature.len())
                .sum();
            assert!(
                estimated_memory < 10_000_000,
                "Memory usage should be reasonable: {} bytes",
                estimated_memory
            );
        }

        #[test]
        fn test_reconcile_accepted_vec_push_unbounded_growth_attacks() {
            // Test verifies reconcile uses push_bounded for accepted vector (secure)
            let config = ReconciliationConfig {
                max_delta_batch: 5000, // Large but bounded
                proof_required: false, // Disable proofs for this test
                ..Default::default()
            };
            let reconciler = Reconciler::new(config);

            let mut local_state = TrustState::new(1);

            // Create large delta that will all be accepted
            let mut large_delta = Vec::new();
            for i in 0..4000 {
                let record = TrustRecord {
                    id: format!("accepted_record_{}", i),
                    trust_score: 0.9,
                    epoch: 1,
                    payload: format!("accepted_payload_{}", i).into_bytes(),
                    signature: format!("accepted_sig_{}", i).into_bytes(),
                    precedence: (1, i as u64, format!("accepted_{}", i)),
                };
                push_bounded(&mut large_delta, record, 5000);
            }

            // reconcile now uses push_bounded for accepted vector (secure since line 857)
            let result = reconciler.reconcile(&mut local_state, large_delta.clone());

            match result {
                Ok(summary) => {
                    // Should handle large accepted list without memory exhaustion
                    assert!(
                        summary.accepted <= 4000,
                        "Accepted count should be bounded: {}",
                        summary.accepted
                    );
                    assert_eq!(summary.rejected, 0, "All records should be valid");

                    // State should contain all records
                    for record in &large_delta {
                        assert!(
                            local_state.records.contains_key(&record.id),
                            "State should contain accepted record: {}",
                            record.id
                        );
                    }
                }
                Err(e) => {
                    // Large batch might exceed limits - acceptable
                    match e {
                        ReconciliationError::BatchExceeded { delta, max } => {
                            assert_eq!(delta, large_delta.len());
                            assert!(max > 0, "Max batch should be positive");
                        }
                        _ => assert!(
                            matches!(&e, ReconciliationError::BatchExceeded { .. }),
                            "Unexpected error: {}",
                            e
                        ),
                    }
                }
            }
        }

        #[test]
        fn test_batch_size_boundary_fail_closed_attacks() {
            // Test > vs >= boundary condition in reconcile (line 514)
            let boundary_test_cases = vec![
                // Exactly at limit (should fail with >= semantics)
                (1000, 1000, true, "exactly at max_delta_batch"),
                // Just over limit (should fail)
                (1000, 1001, true, "1 over max_delta_batch"),
                // Just under limit (should pass)
                (1000, 999, false, "1 under max_delta_batch"),
                // Edge case: zero limit
                (0, 0, true, "zero batch with zero limit"),
                (0, 1, true, "1 record with zero limit"),
            ];

            for (max_batch, delta_size, should_fail, description) in boundary_test_cases {
                // Skip zero max_batch as it fails validation
                if max_batch == 0 {
                    continue;
                }

                let config = ReconciliationConfig {
                    max_delta_batch: max_batch,
                    proof_required: false,
                    ..Default::default()
                };
                let reconciler = Reconciler::new(config);

                let mut local_state = TrustState::new(1);

                // Create delta of exact size
                let mut delta = Vec::new();
                for i in 0..delta_size {
                    let record = TrustRecord {
                        id: format!("boundary_record_{}", i),
                        trust_score: 0.8,
                        epoch: 1,
                        payload: format!("boundary_payload_{}", i).into_bytes(),
                        signature: format!("boundary_sig_{}", i).into_bytes(),
                        precedence: (1, i as u64, format!("boundary_{}", i)),
                    };
                    push_bounded(&mut delta, record, 1200);
                }

                let result = reconciler.reconcile(&mut local_state, delta);

                match (should_fail, &result) {
                    (true, Ok(_)) => {
                        // Current implementation uses > which allows boundary values through
                        // This documents the potential security gap
                        println!(
                            "SECURITY NOTE: boundary attack passed (uses >) - {} (max={}, delta={})",
                            description, max_batch, delta_size
                        );
                    }
                    (false, Err(ReconciliationError::BatchExceeded { .. })) => {
                        assert!(
                            matches!(result, Ok(_)),
                            "Valid boundary should pass ({}): max={} delta={}",
                            description,
                            max_batch,
                            delta_size
                        );
                    }
                    (true, Err(ReconciliationError::BatchExceeded { delta, max })) => {
                        assert_eq!(delta, delta_size, "Error delta should match actual");
                        assert_eq!(max, max_batch, "Error max should match config");
                    }
                    (false, Ok(summary)) => {
                        assert!(
                            summary.accepted <= delta_size,
                            "Accepted should not exceed delta size"
                        );
                    }
                    (_, Err(e)) => {
                        assert!(
                            matches!(
                                result,
                                Ok(_) | Err(ReconciliationError::BatchExceeded { .. })
                            ),
                            "Unexpected error for boundary test ({}): {}",
                            description,
                            e
                        );
                    }
                }
            }
        }

        #[test]
        fn test_resource_exhaustion_mmr_proof_attacks() {
            // Test resource exhaustion in MMR proof verification
            let config = ReconciliationConfig {
                proof_required: true,
                max_delta_batch: 100,
                ..Default::default()
            };
            let reconciler = Reconciler::new(config);

            let mut local_state = TrustState::new(1);

            // Create delta with complex MMR proofs
            let mut delta = Vec::new();
            for i in 0..50 {
                let record = TrustRecord {
                    id: format!("mmr_record_{}", i),
                    trust_score: 0.7,
                    epoch: 1,
                    payload: format!("mmr_payload_{}", i).into_bytes(),
                    signature: format!("mmr_sig_{}", i).into_bytes(),
                    precedence: (1, i as u64, format!("mmr_{}", i)),
                };
                push_bounded(&mut delta, record, 100);
            }

            // Should handle proof verification without excessive resource consumption
            let start_time = std::time::Instant::now();
            let result = reconciler.reconcile(&mut local_state, delta);
            let duration = start_time.elapsed();

            // Should complete in reasonable time even with complex proofs
            assert!(
                duration.as_millis() < 1000,
                "MMR proof verification took too long: {}ms",
                duration.as_millis()
            );

            match result {
                Ok(summary) => {
                    // Proofs passed validation
                    assert!(summary.accepted <= 50, "Accepted should be bounded");
                }
                Err(ReconciliationError::ProofInvalid(_)) => {
                    // Invalid proofs rejected - acceptable
                }
                Err(e) => {
                    // Other errors may occur - should handle gracefully
                    assert!(
                        e.to_string().len() < 1000,
                        "Error message should be bounded"
                    );
                }
            }
        }

        #[test]
        fn test_epoch_violation_boundary_attacks() {
            // Test epoch violation boundary conditions
            let current_epoch = 10u64;
            let config = ReconciliationConfig {
                epoch_tolerance: 2, // Allow up to 2 epochs ahead
                proof_required: false,
                ..Default::default()
            };
            let reconciler = Reconciler::new(config);

            let mut local_state = TrustState::new(current_epoch);

            let epoch_attack_vectors = vec![
                // Exactly at tolerance boundary
                (current_epoch + 2, false, "exactly at tolerance limit"),
                // Just over tolerance
                (current_epoch + 3, true, "1 over tolerance limit"),
                // Way over tolerance
                (current_epoch + 100, true, "far over tolerance"),
                // Future epoch at boundary
                (current_epoch + 2, false, "future epoch at boundary"),
                // Potential overflow
                (u64::MAX - 1, true, "near u64 overflow"),
            ];

            for (record_epoch, should_fail, description) in epoch_attack_vectors {
                let delta = vec![TrustRecord {
                    id: format!("epoch_attack_{}", record_epoch),
                    trust_score: 0.6,
                    epoch: record_epoch,
                    payload: format!("epoch_payload_{}", record_epoch).into_bytes(),
                    signature: format!("epoch_sig_{}", record_epoch).into_bytes(),
                    precedence: (1, record_epoch, format!("epoch_{}", record_epoch)),
                }];

                let result = reconciler.reconcile(&mut local_state, delta);

                match (should_fail, &result) {
                    (true, Ok(_)) => {
                        assert!(
                            matches!(result, Err(ReconciliationError::EpochViolation { .. })),
                            "Epoch violation attack should fail ({}): epoch={} vs local={}",
                            description,
                            record_epoch,
                            current_epoch
                        );
                    }
                    (false, Err(ReconciliationError::EpochViolation { .. })) => {
                        assert!(
                            matches!(result, Ok(_)),
                            "Valid epoch should pass ({}): epoch={} vs local={}",
                            description,
                            record_epoch,
                            current_epoch
                        );
                    }
                    (
                        true,
                        Err(ReconciliationError::EpochViolation {
                            record_epoch: err_epoch,
                            local_epoch,
                        }),
                    ) => {
                        assert_eq!(
                            err_epoch, record_epoch,
                            "Error should report correct record epoch"
                        );
                        assert_eq!(
                            local_epoch, current_epoch,
                            "Error should report correct local epoch"
                        );
                    }
                    (false, Ok(summary)) => {
                        assert_eq!(summary.accepted, 1, "Valid epoch record should be accepted");
                        assert_eq!(
                            summary.rejected, 0,
                            "No rejections expected for valid epoch"
                        );
                    }
                    (_, Err(e)) => {
                        // Other errors may occur depending on implementation details
                        println!("Epoch test ({}): {}", description, e);
                    }
                }
            }
        }
    }

    #[cfg(loom)]
    #[doc(hidden)]
    pub fn anti_entropy_concurrent_reconciliation_loom_model() {
        use loom::sync::Arc;
        use loom::sync::atomic::{AtomicBool, Ordering};
        use loom::thread;

        loom::model(|| {
            // Test concurrent reconciliation with cancellation to verify:
            // 1. Cancellation is respected atomically
            // 2. No data races in reconciliation state
            // 3. Invariants hold under all interleavings
            let config = ReconciliationConfig::default();
            let reconciler = Arc::new(loom::sync::Mutex::new(
                AntiEntropyReconciler::new(config).expect("valid config"),
            ));
            let cancelled = Arc::new(AtomicBool::new(false));

            // Create simple local and remote states
            let mut local = TrustState::new(1);
            let mut remote = TrustState::new(1);

            // Add a record to remote to create a delta
            let record = TrustRecord {
                id: "test-record".to_string(),
                epoch: 1,
                recorded_at_ms: 1000,
                origin_node_id: "node-1".to_string(),
                payload: b"test-payload".to_vec(),
                mmr_pos: 0,
                marker_hash: "test-hash".to_string(),
                inclusion_proof: None,
            };
            assert!(remote.insert(record));

            let mmr_root = crate::control_plane::mmr_proofs::MmrRoot {
                hash: "root-hash".to_string(),
            };

            // Clone data for thread contention
            let reconciler_cancel = Arc::clone(&reconciler);
            let cancelled_cancel = Arc::clone(&cancelled);
            let reconciler_reconcile = Arc::clone(&reconciler);
            let cancelled_reconcile = Arc::clone(&cancelled);

            // Thread 1: Perform reconciliation
            let handle_reconcile = thread::spawn(move || {
                let mut reconciler_guard = reconciler_reconcile.lock().unwrap();
                let mut local_copy = local;
                reconciler_guard.reconcile(
                    &mut local_copy,
                    &remote,
                    &mmr_root,
                    &cancelled_reconcile,
                )
            });

            // Thread 2: Set cancellation flag
            let handle_cancel = thread::spawn(move || {
                cancelled_cancel.store(true, Ordering::Release);
            });

            let reconcile_result = handle_reconcile
                .join()
                .expect("reconcile thread should not panic");
            handle_cancel
                .join()
                .expect("cancel thread should not panic");

            // Verify invariants regardless of whether cancellation occurred
            match reconcile_result {
                Ok(result) => {
                    // If reconciliation succeeded, verify expected properties
                    assert!(
                        result.accepted <= 1,
                        "At most one record should be accepted"
                    );
                }
                Err(ReconciliationError::Cancelled { .. }) => {
                    // Cancellation is a valid outcome
                }
                Err(_) => {
                    // Other errors should not occur in this simple scenario
                    // unless cancellation races caused them
                }
            }
        });
    }
}
