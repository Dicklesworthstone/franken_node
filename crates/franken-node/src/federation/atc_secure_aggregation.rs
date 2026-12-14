//! Section 10.19 ATC privacy envelope, poisoning-resilient aggregation, and
//! privacy-preserving urgent routing (`bd-ukh7`, `bd-2ozr`, `bd-1eot`).
//!
//! All three mechanisms share strict deterministic, fail-closed federation
//! semantics:
//! 1. **Secure aggregation + DP privacy budget (`bd-ukh7`)**: pairwise zero-sum
//!    mask cancellation over cohorts of size `>= 3`, mask integrity verification,
//!    and strict `(epsilon, delta)` budget accounting.
//! 2. **Poisoning-resilient aggregation (`bd-2ozr`)**: coordinate-wise trimmed
//!    mean + MAD outlier detection that bounds degradation under bounded
//!    adversarial submissions and fails closed on threshold breach.
//! 3. **Privacy-preserving urgent routing (`bd-1eot`)**: fast-lane routing for
//!    `RevocationHint` and `QuarantineEvent` envelopes with mandatory metadata
//!    redaction checks, latency SLO enforcement, and Ed25519 signed replayable
//!    route decisions.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::capacity_defaults::aliases::MAX_AUDIT_LOG_ENTRIES;
use crate::federation::atc_signal_extractor::SignalKind;
use crate::push_bounded;

/// Domain separator for pairwise zero-sum secure-aggregation masks.
pub const SECAGG_MASK_DOMAIN: &[u8] = b"atc_secagg_mask_v1:";
/// Domain separator for deterministic Laplace DP noise derivation.
pub const DP_NOISE_DOMAIN: &[u8] = b"atc_dp_noise_v1:";
/// Domain separator for privacy-budget ledger hashing.
pub const DP_LEDGER_DOMAIN: &[u8] = b"atc_dp_ledger_v1:";
/// Domain separator for robust-aggregation outcome digests.
pub const ROBUST_AGG_DOMAIN: &[u8] = b"atc_robust_agg_v1:";
/// Domain separator for Ed25519-signed urgent route decisions.
pub const URGENT_ROUTE_DOMAIN: &[u8] = b"atc_urgent_route_v1:";

/// Hard safety floor on cohort size so single-participant values cannot be isolated.
pub const MIN_SECURE_COHORT_SIZE: usize = 3;

/// Structured event codes across `bd-ukh7`, `bd-2ozr`, and `bd-1eot`.
pub mod event_codes {
    pub const COHORT_INITIALIZED: &str = "ATC-PRIV-001";
    pub const CONTRIBUTION_ACCEPTED: &str = "ATC-PRIV-002";
    pub const AGGREGATE_RELEASED: &str = "ATC-PRIV-003";
    pub const DP_BUDGET_DEBITED: &str = "ATC-PRIV-004";
    pub const ERR_INSUFFICIENT_COHORT: &str = "ATC-PRIV-ERR-001";
    pub const ERR_MASK_MISMATCH: &str = "ATC-PRIV-ERR-002";
    pub const ERR_DP_BUDGET_EXHAUSTED: &str = "ATC-PRIV-ERR-003";
    pub const ERR_INVALID_CONTRIBUTION: &str = "ATC-PRIV-ERR-004";

    pub const ROBUST_AGG_COMPLETE: &str = "ATC-POISON-001";
    pub const ERR_POISONING_BREACH: &str = "ATC-POISON-ERR-001";

    pub const URGENT_ADMITTED: &str = "ATC-URGENT-001";
    pub const URGENT_PRIVACY_VERIFIED: &str = "ATC-URGENT-002";
    pub const URGENT_ROUTE_SIGNED: &str = "ATC-URGENT-003";
    pub const ERR_UNREDACTED_PAYLOAD: &str = "ATC-URGENT-ERR-001";
    pub const ERR_EXPIRED_SIGNAL: &str = "ATC-URGENT-ERR-002";
    pub const ERR_INVALID_SIGNATURE: &str = "ATC-URGENT-ERR-003";
    pub const ERR_SLO_BREACHED: &str = "ATC-URGENT-ERR-004";
}

/// Invariant markers tracked by Section 10.19 specs and verification gates.
pub mod invariants {
    pub const INV_ATC_PRIV_MASK_CANCEL: &str = "INV-ATC-PRIV-MASK-CANCEL";
    pub const INV_ATC_PRIV_MIN_COHORT: &str = "INV-ATC-PRIV-MIN-COHORT";
    pub const INV_ATC_PRIV_MASK_INTEGRITY: &str = "INV-ATC-PRIV-MASK-INTEGRITY";
    pub const INV_ATC_PRIV_DP_BUDGET: &str = "INV-ATC-PRIV-DP-BUDGET";
    pub const INV_ATC_POISON_TRIMMED_MEAN: &str = "INV-ATC-POISON-TRIMMED-MEAN";
    pub const INV_ATC_POISON_OUTLIER_BOUND: &str = "INV-ATC-POISON-OUTLIER-BOUND";
    pub const INV_ATC_POISON_FAIL_CLOSED: &str = "INV-ATC-POISON-FAIL-CLOSED";
    pub const INV_ATC_URGENT_SLO: &str = "INV-ATC-URGENT-SLO";
    pub const INV_ATC_URGENT_PRIVACY: &str = "INV-ATC-URGENT-PRIVACY";
    pub const INV_ATC_URGENT_SIGNED_REPLAY: &str = "INV-ATC-URGENT-SIGNED-REPLAY";
}

#[derive(Debug, Clone, Error, PartialEq)]
pub enum PrivacyEnvelopeError {
    #[error("insufficient cohort size: observed {observed}, required >= {required}")]
    InsufficientCohort { observed: usize, required: usize },

    #[error("participant {participant_id} is not an attested member of round {round_id}")]
    UnauthorizedParticipant {
        round_id: String,
        participant_id: String,
    },

    #[error("duplicate contribution from participant {participant_id} in round {round_id}")]
    DuplicateContribution {
        round_id: String,
        participant_id: String,
    },

    #[error("mask integrity failure in round {round_id}: {detail}")]
    MaskMismatch { round_id: String, detail: String },

    #[error(
        "differential privacy budget exhausted: requested ({req_eps}, {req_delta}), remaining ({rem_eps}, {rem_delta})"
    )]
    BudgetExhausted {
        req_eps: f64,
        req_delta: f64,
        rem_eps: f64,
        rem_delta: f64,
    },

    #[error("invalid policy or numeric input: {detail}")]
    InvalidInput { detail: String },

    #[error(
        "poisoning threshold breached: outlier fraction {observed_fraction:.4} exceeds limit {max_fraction:.4} (inliers={inliers})"
    )]
    PoisoningThresholdBreached {
        observed_fraction: f64,
        max_fraction: f64,
        inliers: usize,
    },

    #[error("signal kind {kind:?} is not eligible for urgent revocation/quarantine routing")]
    NonUrgentSignalKind { kind: SignalKind },

    #[error("unredacted sensitive field detected in urgent envelope: {field}")]
    UnredactedPayloadRejected { field: String },

    #[error("urgent signal expired: current_epoch={current_epoch} >= expires_at={expires_at}")]
    ExpiredSignal { current_epoch: u64, expires_at: u64 },

    #[error("urgent routing latency {observed_ms}ms exceeded SLO {slo_ms}ms")]
    SloBreached { observed_ms: u64, slo_ms: u64 },

    #[error("urgent route decision signature verification failed: {detail}")]
    SignatureVerificationFailed { detail: String },
}

// ---------------------------------------------------------------------------
// 1. Privacy Envelope: Secure Aggregation + Differential Privacy Budget (bd-ukh7)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivacyBudgetPolicy {
    pub max_epsilon: f64,
    pub max_delta: f64,
    pub min_cohort_size: usize,
    pub sensitivity: f64,
}

impl Default for PrivacyBudgetPolicy {
    fn default() -> Self {
        Self {
            max_epsilon: 2.0,
            max_delta: 1e-5,
            min_cohort_size: MIN_SECURE_COHORT_SIZE,
            sensitivity: 1.0,
        }
    }
}

impl PrivacyBudgetPolicy {
    pub fn validate(&self) -> Result<(), PrivacyEnvelopeError> {
        if !self.max_epsilon.is_finite() || self.max_epsilon <= 0.0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "max_epsilon must be finite and > 0".to_string(),
            });
        }
        if !self.max_delta.is_finite() || !(0.0..1.0).contains(&self.max_delta) {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "max_delta must be finite and in [0.0, 1.0)".to_string(),
            });
        }
        if self.min_cohort_size < MIN_SECURE_COHORT_SIZE {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: format!("min_cohort_size must be >= {MIN_SECURE_COHORT_SIZE}"),
            });
        }
        if !self.sensitivity.is_finite() || self.sensitivity <= 0.0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "sensitivity must be finite and > 0".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivacyDebitRecord {
    pub round_id: String,
    pub epsilon: f64,
    pub delta: f64,
    pub cohort_size: usize,
    pub cumulative_epsilon: f64,
    pub cumulative_delta: f64,
    pub event_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivacyBudgetLedger {
    pub tenant_scope: String,
    pub epoch_window: u64,
    pub policy: PrivacyBudgetPolicy,
    pub spent_epsilon: f64,
    pub spent_delta: f64,
    pub rounds_debited: u64,
    pub history: Vec<PrivacyDebitRecord>,
}

impl PrivacyBudgetLedger {
    pub fn new(
        tenant_scope: impl Into<String>,
        epoch_window: u64,
        policy: PrivacyBudgetPolicy,
    ) -> Result<Self, PrivacyEnvelopeError> {
        policy.validate()?;
        Ok(Self {
            tenant_scope: tenant_scope.into(),
            epoch_window,
            policy,
            spent_epsilon: 0.0,
            spent_delta: 0.0,
            rounds_debited: 0,
            history: Vec::new(),
        })
    }

    #[must_use]
    pub fn remaining_epsilon(&self) -> f64 {
        (self.policy.max_epsilon - self.spent_epsilon).max(0.0)
    }

    #[must_use]
    pub fn remaining_delta(&self) -> f64 {
        (self.policy.max_delta - self.spent_delta).max(0.0)
    }

    pub fn debit(
        &mut self,
        round_id: impl Into<String>,
        epsilon: f64,
        delta: f64,
        cohort_size: usize,
    ) -> Result<PrivacyDebitRecord, PrivacyEnvelopeError> {
        if !epsilon.is_finite() || epsilon <= 0.0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "epsilon debit must be finite and > 0".to_string(),
            });
        }
        if !delta.is_finite() || delta < 0.0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "delta debit must be finite and >= 0".to_string(),
            });
        }
        let next_eps = self.spent_epsilon + epsilon;
        let next_delta = self.spent_delta + delta;
        if next_eps > self.policy.max_epsilon + 1e-12 || next_delta > self.policy.max_delta + 1e-15
        {
            return Err(PrivacyEnvelopeError::BudgetExhausted {
                req_eps: epsilon,
                req_delta: delta,
                rem_eps: self.remaining_epsilon(),
                rem_delta: self.remaining_delta(),
            });
        }
        self.spent_epsilon = next_eps;
        self.spent_delta = next_delta;
        self.rounds_debited = self.rounds_debited.saturating_add(1);
        let rec = PrivacyDebitRecord {
            round_id: round_id.into(),
            epsilon,
            delta,
            cohort_size,
            cumulative_epsilon: self.spent_epsilon,
            cumulative_delta: self.spent_delta,
            event_code: event_codes::DP_BUDGET_DEBITED.to_string(),
        };
        push_bounded(&mut self.history, rec.clone(), MAX_AUDIT_LOG_ENTRIES);
        Ok(rec)
    }

    #[must_use]
    pub fn ledger_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(DP_LEDGER_DOMAIN);
        update_lp(&mut hasher, self.tenant_scope.as_bytes());
        hasher.update(self.epoch_window.to_le_bytes());
        hasher.update(self.spent_epsilon.to_bits().to_le_bytes());
        hasher.update(self.spent_delta.to_bits().to_le_bytes());
        hasher.update(self.rounds_debited.to_le_bytes());
        hex::encode(hasher.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaskedContribution {
    pub round_id: String,
    pub participant_id: String,
    pub masked_value: f64,
    pub mask_commitment_hex: String,
    pub attestation_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecureAggregateResult {
    pub round_id: String,
    pub cohort_size: usize,
    pub raw_sum: f64,
    pub raw_mean: f64,
    pub dp_noise: f64,
    pub noisy_mean: f64,
    pub epsilon_spent: f64,
    pub delta_spent: f64,
    pub remaining_epsilon: f64,
    pub remaining_delta: f64,
    pub mask_cancellation_residual: f64,
    pub aggregate_hash: String,
    pub ledger_hash: String,
}

#[derive(Debug, Clone)]
pub struct SecureAggregationRound {
    round_id: String,
    cohort: BTreeSet<String>,
    min_cohort_size: usize,
    contributions: BTreeMap<String, MaskedContribution>,
}

impl SecureAggregationRound {
    pub fn new(
        round_id: impl Into<String>,
        cohort_members: impl IntoIterator<Item = String>,
        min_cohort_size: usize,
    ) -> Result<Self, PrivacyEnvelopeError> {
        let round_id = round_id.into();
        if round_id.trim().is_empty() {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "round_id must not be empty".to_string(),
            });
        }
        let required = min_cohort_size.max(MIN_SECURE_COHORT_SIZE);
        let cohort: BTreeSet<String> = cohort_members
            .into_iter()
            .filter(|id| !id.trim().is_empty())
            .collect();
        if cohort.len() < required {
            return Err(PrivacyEnvelopeError::InsufficientCohort {
                observed: cohort.len(),
                required,
            });
        }
        Ok(Self {
            round_id,
            cohort,
            min_cohort_size: required,
            contributions: BTreeMap::new(),
        })
    }

    /// Derive anti-symmetric deterministic pairwise mask `m(a, b) == -m(b, a)`.
    #[must_use]
    pub fn derive_pairwise_mask(round_id: &str, a: &str, b: &str) -> f64 {
        if a == b {
            return 0.0;
        }
        let (low, high, sign) = if a < b { (a, b, 1.0) } else { (b, a, -1.0) };
        let mut hasher = Sha256::new();
        hasher.update(SECAGG_MASK_DOMAIN);
        update_lp(&mut hasher, round_id.as_bytes());
        update_lp(&mut hasher, low.as_bytes());
        update_lp(&mut hasher, high.as_bytes());
        let digest = hasher.finalize();
        let raw = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        // Scale into deterministic bounded mask in [-100.0, 100.0] while keeping f64 cancellation exact to < 1e-12.
        let unit = (raw % 100_000) as f64 / 1_000.0;
        sign * unit
    }

    /// Compute the total pairwise mask offset for `participant_id` across `cohort`.
    #[must_use]
    pub fn participant_mask_offset(&self, participant_id: &str) -> f64 {
        self.cohort
            .iter()
            .map(|peer| Self::derive_pairwise_mask(&self.round_id, participant_id, peer))
            .sum()
    }

    /// Compute the canonical commitment digest for a participant's pairwise mask.
    #[must_use]
    pub fn mask_commitment(&self, participant_id: &str) -> String {
        let offset = self.participant_mask_offset(participant_id);
        let mut hasher = Sha256::new();
        hasher.update(SECAGG_MASK_DOMAIN);
        update_lp(&mut hasher, b"commitment");
        update_lp(&mut hasher, self.round_id.as_bytes());
        update_lp(&mut hasher, participant_id.as_bytes());
        hasher.update(offset.to_bits().to_le_bytes());
        hex::encode(hasher.finalize())
    }

    /// Mask a raw contribution in `[0.0, 1.0]` for submission without exposing the raw scalar.
    pub fn mask_contribution(
        &self,
        participant_id: &str,
        raw_value: f64,
        attestation_verified: bool,
    ) -> Result<MaskedContribution, PrivacyEnvelopeError> {
        if !self.cohort.contains(participant_id) {
            return Err(PrivacyEnvelopeError::UnauthorizedParticipant {
                round_id: self.round_id.clone(),
                participant_id: participant_id.to_string(),
            });
        }
        if !raw_value.is_finite() || !(0.0..=1.0).contains(&raw_value) {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: format!("raw contribution must be finite in [0.0, 1.0], got {raw_value}"),
            });
        }
        let offset = self.participant_mask_offset(participant_id);
        Ok(MaskedContribution {
            round_id: self.round_id.clone(),
            participant_id: participant_id.to_string(),
            masked_value: raw_value + offset,
            mask_commitment_hex: self.mask_commitment(participant_id),
            attestation_verified,
        })
    }

    pub fn submit(&mut self, contribution: MaskedContribution) -> Result<(), PrivacyEnvelopeError> {
        if contribution.round_id != self.round_id {
            return Err(PrivacyEnvelopeError::MaskMismatch {
                round_id: self.round_id.clone(),
                detail: format!("contribution round_id {} mismatch", contribution.round_id),
            });
        }
        if !contribution.attestation_verified || !self.cohort.contains(&contribution.participant_id)
        {
            return Err(PrivacyEnvelopeError::UnauthorizedParticipant {
                round_id: self.round_id.clone(),
                participant_id: contribution.participant_id,
            });
        }
        if !contribution.masked_value.is_finite() {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "masked_value must be finite".to_string(),
            });
        }
        if self
            .contributions
            .contains_key(&contribution.participant_id)
        {
            return Err(PrivacyEnvelopeError::DuplicateContribution {
                round_id: self.round_id.clone(),
                participant_id: contribution.participant_id,
            });
        }
        let expected_commit = self.mask_commitment(&contribution.participant_id);
        if contribution.mask_commitment_hex != expected_commit {
            return Err(PrivacyEnvelopeError::MaskMismatch {
                round_id: self.round_id.clone(),
                detail: format!(
                    "mask commitment mismatch for participant {}",
                    contribution.participant_id
                ),
            });
        }
        self.contributions
            .insert(contribution.participant_id.clone(), contribution);
        Ok(())
    }

    /// Finalize round: verify full cohort participation, exact zero-sum mask
    /// cancellation, debit DP budget fail-closed, and release bounded noisy mean.
    pub fn finalize(
        &self,
        ledger: &mut PrivacyBudgetLedger,
        epsilon: f64,
        delta: f64,
    ) -> Result<SecureAggregateResult, PrivacyEnvelopeError> {
        if self.contributions.len() < self.min_cohort_size {
            return Err(PrivacyEnvelopeError::InsufficientCohort {
                observed: self.contributions.len(),
                required: self.min_cohort_size,
            });
        }
        if self.contributions.len() != self.cohort.len() {
            return Err(PrivacyEnvelopeError::MaskMismatch {
                round_id: self.round_id.clone(),
                detail: format!(
                    "incomplete cohort: received {}/{} masked shares",
                    self.contributions.len(),
                    self.cohort.len()
                ),
            });
        }
        let mask_residual: f64 = self
            .cohort
            .iter()
            .map(|id| self.participant_mask_offset(id))
            .sum();
        if mask_residual.abs() > 1e-9 {
            return Err(PrivacyEnvelopeError::MaskMismatch {
                round_id: self.round_id.clone(),
                detail: format!("non-zero mask cancellation residual {mask_residual}"),
            });
        }

        // Fail-closed budget debit BEFORE computing/releasing noisy output.
        ledger.debit(self.round_id.clone(), epsilon, delta, self.cohort.len())?;

        let raw_sum: f64 = self.contributions.values().map(|c| c.masked_value).sum();
        let cohort_size = self.contributions.len();
        let raw_mean = (raw_sum / cohort_size as f64).clamp(0.0, 1.0);

        // Deterministic Laplace-scaled bounded noise derived from round + ledger state.
        let scale = ledger.policy.sensitivity / (epsilon * cohort_size as f64);
        let dp_noise = deterministic_bounded_laplace(&self.round_id, &ledger.ledger_hash(), scale);
        let noisy_mean = (raw_mean + dp_noise).clamp(0.0, 1.0);

        let mut hasher = Sha256::new();
        hasher.update(SECAGG_MASK_DOMAIN);
        update_lp(&mut hasher, b"aggregate");
        update_lp(&mut hasher, self.round_id.as_bytes());
        hasher.update((cohort_size as u64).to_le_bytes());
        hasher.update(noisy_mean.to_bits().to_le_bytes());
        let aggregate_hash = hex::encode(hasher.finalize());

        Ok(SecureAggregateResult {
            round_id: self.round_id.clone(),
            cohort_size,
            raw_sum,
            raw_mean,
            dp_noise,
            noisy_mean,
            epsilon_spent: epsilon,
            delta_spent: delta,
            remaining_epsilon: ledger.remaining_epsilon(),
            remaining_delta: ledger.remaining_delta(),
            mask_cancellation_residual: mask_residual,
            aggregate_hash,
            ledger_hash: ledger.ledger_hash(),
        })
    }
}

fn deterministic_bounded_laplace(round_id: &str, ledger_hash: &str, scale: f64) -> f64 {
    let mut hasher = Sha256::new();
    hasher.update(DP_NOISE_DOMAIN);
    update_lp(&mut hasher, round_id.as_bytes());
    update_lp(&mut hasher, ledger_hash.as_bytes());
    let digest = hasher.finalize();
    let bits = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    // Map uniform into (-0.499, +0.499) for bounded Laplace inverse-CDF.
    let u = ((bits % 998_000) as f64 / 1_000_000.0) - 0.499;
    let sign = if u < 0.0 { -1.0 } else { 1.0 };
    let mag = (1.0 - 2.0 * u.abs()).max(1e-6);
    let raw = -scale * sign * mag.ln();
    let cap = (2.0 * scale).min(0.25);
    raw.clamp(-cap, cap)
}

// ---------------------------------------------------------------------------
// 2. Poisoning-Resilient Robust Aggregation (bd-2ozr)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RobustAggregationPolicy {
    pub trim_fraction: f64,
    pub max_byzantine_fraction: f64,
    pub outlier_mad_threshold: f64,
    pub min_inliers: usize,
    pub max_allowed_drift: f64,
}

impl Default for RobustAggregationPolicy {
    fn default() -> Self {
        Self {
            trim_fraction: 0.20,
            max_byzantine_fraction: 0.25,
            outlier_mad_threshold: 3.0,
            min_inliers: 3,
            max_allowed_drift: 0.08,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignalSubmission {
    pub participant_id: String,
    pub value: f64,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RobustAggregateOutcome {
    pub robust_prior: f64,
    pub median: f64,
    pub mad: f64,
    pub total_submissions: usize,
    pub trimmed_count: usize,
    pub inlier_count: usize,
    pub flagged_outliers: Vec<String>,
    pub observed_outlier_fraction: f64,
    pub aggregate_hash: String,
}

#[derive(Debug, Clone)]
pub struct RobustAggregator {
    policy: RobustAggregationPolicy,
}

impl RobustAggregator {
    pub fn new(policy: RobustAggregationPolicy) -> Result<Self, PrivacyEnvelopeError> {
        if !policy.trim_fraction.is_finite() || !(0.0..0.5).contains(&policy.trim_fraction) {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "trim_fraction must be in [0.0, 0.5)".to_string(),
            });
        }
        if !policy.max_byzantine_fraction.is_finite()
            || !(0.0..0.5).contains(&policy.max_byzantine_fraction)
        {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "max_byzantine_fraction must be in [0.0, 0.5)".to_string(),
            });
        }
        if !policy.outlier_mad_threshold.is_finite() || policy.outlier_mad_threshold <= 0.0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "outlier_mad_threshold must be > 0".to_string(),
            });
        }
        if policy.min_inliers == 0 {
            return Err(PrivacyEnvelopeError::InvalidInput {
                detail: "min_inliers must be > 0".to_string(),
            });
        }
        Ok(Self { policy })
    }

    pub fn aggregate(
        &self,
        submissions: &[SignalSubmission],
    ) -> Result<RobustAggregateOutcome, PrivacyEnvelopeError> {
        if submissions.len() < self.policy.min_inliers {
            return Err(PrivacyEnvelopeError::InsufficientCohort {
                observed: submissions.len(),
                required: self.policy.min_inliers,
            });
        }

        let mut seen = BTreeSet::new();
        for sub in submissions {
            if sub.participant_id.trim().is_empty() {
                return Err(PrivacyEnvelopeError::InvalidInput {
                    detail: "participant_id must not be empty".to_string(),
                });
            }
            if !seen.insert(sub.participant_id.clone()) {
                return Err(PrivacyEnvelopeError::DuplicateContribution {
                    round_id: "robust-aggregation".to_string(),
                    participant_id: sub.participant_id.clone(),
                });
            }
            if !sub.value.is_finite() || !(0.0..=1.0).contains(&sub.value) {
                return Err(PrivacyEnvelopeError::InvalidInput {
                    detail: format!(
                        "submission value for {} must be finite in [0.0, 1.0], got {}",
                        sub.participant_id, sub.value
                    ),
                });
            }
            if !sub.weight.is_finite() || sub.weight <= 0.0 {
                return Err(PrivacyEnvelopeError::InvalidInput {
                    detail: format!(
                        "submission weight for {} must be finite and > 0, got {}",
                        sub.participant_id, sub.weight
                    ),
                });
            }
        }

        let mut ordered: Vec<&SignalSubmission> = submissions.iter().collect();
        ordered.sort_by(|a, b| {
            a.value
                .total_cmp(&b.value)
                .then_with(|| a.participant_id.cmp(&b.participant_id))
        });

        let values: Vec<f64> = ordered.iter().map(|s| s.value).collect();
        let median = sorted_median(&values);
        let mut abs_devs: Vec<f64> = values.iter().map(|v| (v - median).abs()).collect();
        abs_devs.sort_by(f64::total_cmp);
        let mad = sorted_median(&abs_devs);
        // Minimum scale floor prevents false-positive division-by-zero when all honest peers agree tightly.
        let effective_scale = mad.max(0.05);

        let mut flagged_outliers: Vec<String> = ordered
            .iter()
            .filter(|s| {
                (s.value - median).abs() > self.policy.outlier_mad_threshold * effective_scale
            })
            .map(|s| s.participant_id.clone())
            .collect();
        flagged_outliers.sort();

        let observed_outlier_fraction = flagged_outliers.len() as f64 / ordered.len() as f64;
        if observed_outlier_fraction > self.policy.max_byzantine_fraction + 1e-12 {
            return Err(PrivacyEnvelopeError::PoisoningThresholdBreached {
                observed_fraction: observed_outlier_fraction,
                max_fraction: self.policy.max_byzantine_fraction,
                inliers: ordered.len().saturating_sub(flagged_outliers.len()),
            });
        }

        let outlier_set: BTreeSet<&str> = flagged_outliers.iter().map(String::as_str).collect();
        let trim_each = ((ordered.len() as f64) * self.policy.trim_fraction).floor() as usize;
        let lo = trim_each.min(ordered.len());
        let hi = ordered.len().saturating_sub(trim_each).max(lo);
        let surviving: Vec<&SignalSubmission> = ordered[lo..hi]
            .iter()
            .copied()
            .filter(|s| !outlier_set.contains(s.participant_id.as_str()))
            .collect();

        if surviving.len() < self.policy.min_inliers {
            return Err(PrivacyEnvelopeError::PoisoningThresholdBreached {
                observed_fraction: observed_outlier_fraction,
                max_fraction: self.policy.max_byzantine_fraction,
                inliers: surviving.len(),
            });
        }

        let weight_sum: f64 = surviving.iter().map(|s| s.weight).sum();
        let weighted_sum: f64 = surviving.iter().map(|s| s.value * s.weight).sum();
        let robust_prior = (weighted_sum / weight_sum).clamp(0.0, 1.0);

        let mut hasher = Sha256::new();
        hasher.update(ROBUST_AGG_DOMAIN);
        hasher.update((ordered.len() as u64).to_le_bytes());
        hasher.update((surviving.len() as u64).to_le_bytes());
        hasher.update(robust_prior.to_bits().to_le_bytes());
        for outlier in &flagged_outliers {
            update_lp(&mut hasher, outlier.as_bytes());
        }

        Ok(RobustAggregateOutcome {
            robust_prior,
            median,
            mad,
            total_submissions: ordered.len(),
            trimmed_count: ordered.len().saturating_sub(surviving.len()),
            inlier_count: surviving.len(),
            flagged_outliers,
            observed_outlier_fraction,
            aggregate_hash: hex::encode(hasher.finalize()),
        })
    }
}

fn sorted_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

// ---------------------------------------------------------------------------
// 3. Privacy-Preserving Urgent Routing (bd-1eot)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UrgentSeverity {
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrgentRoutingPolicy {
    pub max_routing_slo_ms: u64,
    pub forbidden_fields: BTreeSet<String>,
    pub target_zones: Vec<String>,
}

impl Default for UrgentRoutingPolicy {
    fn default() -> Self {
        let forbidden = [
            "secret_token",
            "raw_payload",
            "tenant_id",
            "host_ip",
            "source_ip",
            "user_email",
            "private_key",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        Self {
            max_routing_slo_ms: 250,
            forbidden_fields: forbidden,
            target_zones: vec![
                "enterprise_federated".to_string(),
                "production_tier1".to_string(),
                "verifier_mesh".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrgentSignalEnvelope {
    pub signal_id: String,
    pub kind: SignalKind,
    pub severity: UrgentSeverity,
    pub indicator_hash: String,
    pub source_epoch: u64,
    pub expires_at_epoch: u64,
    pub sanitized_metadata: BTreeMap<String, String>,
    pub raw_fields_present: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrgentRouteDecision {
    pub decision_id: String,
    pub signal_id: String,
    pub kind: SignalKind,
    pub severity: UrgentSeverity,
    pub indicator_hash: String,
    pub source_epoch: u64,
    pub expires_at_epoch: u64,
    pub target_zones: Vec<String>,
    pub privacy_envelope_verified: bool,
    pub routing_latency_ms: u64,
    pub within_slo: bool,
    pub canonical_hash: String,
    pub signature_hex: String,
    pub signer_pubkey_hex: String,
}

#[derive(Debug, Clone)]
pub struct UrgentSignalRouter {
    policy: UrgentRoutingPolicy,
}

impl UrgentSignalRouter {
    #[must_use]
    pub fn new(policy: UrgentRoutingPolicy) -> Self {
        Self { policy }
    }

    pub fn route_and_sign(
        &self,
        envelope: &UrgentSignalEnvelope,
        current_epoch: u64,
        observed_latency_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<UrgentRouteDecision, PrivacyEnvelopeError> {
        if !matches!(
            envelope.kind,
            SignalKind::RevocationHint | SignalKind::QuarantineEvent
        ) {
            return Err(PrivacyEnvelopeError::NonUrgentSignalKind {
                kind: envelope.kind,
            });
        }
        if current_epoch >= envelope.expires_at_epoch {
            return Err(PrivacyEnvelopeError::ExpiredSignal {
                current_epoch,
                expires_at: envelope.expires_at_epoch,
            });
        }
        if let Some(raw_field) = envelope.raw_fields_present.first() {
            return Err(PrivacyEnvelopeError::UnredactedPayloadRejected {
                field: raw_field.clone(),
            });
        }
        for key in envelope.sanitized_metadata.keys() {
            if self.policy.forbidden_fields.contains(key) {
                return Err(PrivacyEnvelopeError::UnredactedPayloadRejected { field: key.clone() });
            }
        }
        if observed_latency_ms > self.policy.max_routing_slo_ms {
            return Err(PrivacyEnvelopeError::SloBreached {
                observed_ms: observed_latency_ms,
                slo_ms: self.policy.max_routing_slo_ms,
            });
        }

        let mut target_zones = self.policy.target_zones.clone();
        target_zones.sort();
        target_zones.dedup();

        let preimage = urgent_route_preimage(
            &envelope.signal_id,
            envelope.kind,
            envelope.severity,
            &envelope.indicator_hash,
            envelope.source_epoch,
            envelope.expires_at_epoch,
            &target_zones,
            true,
            observed_latency_ms,
        );
        let canonical_hash = hex::encode(Sha256::digest(&preimage));
        let decision_id = format!("urgent-route-{}", &canonical_hash[..16]);
        let sig = signing_key.sign(&preimage);

        Ok(UrgentRouteDecision {
            decision_id,
            signal_id: envelope.signal_id.clone(),
            kind: envelope.kind,
            severity: envelope.severity,
            indicator_hash: envelope.indicator_hash.clone(),
            source_epoch: envelope.source_epoch,
            expires_at_epoch: envelope.expires_at_epoch,
            target_zones,
            privacy_envelope_verified: true,
            routing_latency_ms: observed_latency_ms,
            within_slo: true,
            canonical_hash,
            signature_hex: hex::encode(sig.to_bytes()),
            signer_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        })
    }

    pub fn verify_route_decision(
        decision: &UrgentRouteDecision,
        verifying_key: &VerifyingKey,
    ) -> Result<(), PrivacyEnvelopeError> {
        if !decision.privacy_envelope_verified {
            return Err(PrivacyEnvelopeError::SignatureVerificationFailed {
                detail: "privacy_envelope_verified flag is false".to_string(),
            });
        }
        let preimage = urgent_route_preimage(
            &decision.signal_id,
            decision.kind,
            decision.severity,
            &decision.indicator_hash,
            decision.source_epoch,
            decision.expires_at_epoch,
            &decision.target_zones,
            decision.privacy_envelope_verified,
            decision.routing_latency_ms,
        );
        let expected_hash = hex::encode(Sha256::digest(&preimage));
        if expected_hash != decision.canonical_hash {
            return Err(PrivacyEnvelopeError::SignatureVerificationFailed {
                detail: "canonical_hash mismatch".to_string(),
            });
        }
        let sig_bytes = hex::decode(&decision.signature_hex).map_err(|e| {
            PrivacyEnvelopeError::SignatureVerificationFailed {
                detail: format!("invalid signature hex: {e}"),
            }
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            PrivacyEnvelopeError::SignatureVerificationFailed {
                detail: "signature must be 64 bytes".to_string(),
            }
        })?;
        let signature = Signature::from_bytes(&sig_array);
        verifying_key.verify(&preimage, &signature).map_err(|e| {
            PrivacyEnvelopeError::SignatureVerificationFailed {
                detail: format!("ed25519 verification failed: {e}"),
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn urgent_route_preimage(
    signal_id: &str,
    kind: SignalKind,
    severity: UrgentSeverity,
    indicator_hash: &str,
    source_epoch: u64,
    expires_at_epoch: u64,
    target_zones: &[String],
    privacy_envelope_verified: bool,
    routing_latency_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(URGENT_ROUTE_DOMAIN);
    push_lp(&mut buf, signal_id.as_bytes());
    push_lp(&mut buf, kind.as_str().as_bytes());
    let sev_str = match severity {
        UrgentSeverity::High => b"high".as_slice(),
        UrgentSeverity::Critical => b"critical".as_slice(),
    };
    push_lp(&mut buf, sev_str);
    push_lp(&mut buf, indicator_hash.as_bytes());
    buf.extend_from_slice(&source_epoch.to_le_bytes());
    buf.extend_from_slice(&expires_at_epoch.to_le_bytes());
    buf.extend_from_slice(&(target_zones.len() as u64).to_le_bytes());
    for zone in target_zones {
        push_lp(&mut buf, zone.as_bytes());
    }
    buf.push(u8::from(privacy_envelope_verified));
    buf.extend_from_slice(&routing_latency_ms.to_le_bytes());
    buf
}

fn update_lp(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_aggregation_cancels_pairwise_masks_and_debits_budget() {
        let members = vec![
            "peer-a".to_string(),
            "peer-b".to_string(),
            "peer-c".to_string(),
            "peer-d".to_string(),
        ];
        let mut round = SecureAggregationRound::new("round-001", members, 3).expect("valid round");
        let mut ledger =
            PrivacyBudgetLedger::new("atc-global", 100, PrivacyBudgetPolicy::default())
                .expect("valid ledger");

        let raw_values = [
            ("peer-a", 0.20),
            ("peer-b", 0.40),
            ("peer-c", 0.60),
            ("peer-d", 0.80),
        ];
        for (peer, val) in raw_values {
            let masked = round
                .mask_contribution(peer, val, true)
                .expect("mask succeeds");
            // Individual masked values hide the raw scalar
            assert!((masked.masked_value - val).abs() > 1e-6);
            round.submit(masked).expect("submit succeeds");
        }

        let res = round
            .finalize(&mut ledger, 0.5, 1e-6)
            .expect("finalize succeeds");
        assert_eq!(res.cohort_size, 4);
        assert!((res.raw_mean - 0.50).abs() < 1e-9);
        assert!(res.mask_cancellation_residual.abs() < 1e-9);
        assert!((res.remaining_epsilon - 1.5).abs() < 1e-9);
    }

    #[test]
    fn secure_aggregation_fails_closed_below_min_cohort_and_on_budget_exhaustion() {
        let err = SecureAggregationRound::new(
            "tiny-round",
            vec!["peer-a".to_string(), "peer-b".to_string()],
            3,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PrivacyEnvelopeError::InsufficientCohort { .. }
        ));

        let members = vec![
            "peer-a".to_string(),
            "peer-b".to_string(),
            "peer-c".to_string(),
        ];
        let mut round = SecureAggregationRound::new("round-budget", members, 3).unwrap();
        for (p, v) in [("peer-a", 0.1), ("peer-b", 0.2), ("peer-c", 0.3)] {
            let m = round.mask_contribution(p, v, true).unwrap();
            round.submit(m).unwrap();
        }
        let mut ledger = PrivacyBudgetLedger::new(
            "atc-global",
            100,
            PrivacyBudgetPolicy {
                max_epsilon: 0.4,
                max_delta: 1e-5,
                min_cohort_size: 3,
                sensitivity: 1.0,
            },
        )
        .unwrap();
        let budget_err = round.finalize(&mut ledger, 0.5, 1e-6).unwrap_err();
        assert!(matches!(
            budget_err,
            PrivacyEnvelopeError::BudgetExhausted { .. }
        ));
    }

    #[test]
    fn robust_aggregator_resists_bounded_poisoning_and_halts_on_breach() {
        let agg = RobustAggregator::new(RobustAggregationPolicy::default()).unwrap();
        // 8 honest near 0.15 + 2 poisoned at 1.0 (20% <= 25%)
        let mut subs = Vec::new();
        for i in 0..8 {
            subs.push(SignalSubmission {
                participant_id: format!("honest-{i}"),
                value: 0.15 + (i as f64) * 0.002,
                weight: 1.0,
            });
        }
        subs.push(SignalSubmission {
            participant_id: "poison-1".to_string(),
            value: 1.0,
            weight: 1.0,
        });
        subs.push(SignalSubmission {
            participant_id: "poison-2".to_string(),
            value: 1.0,
            weight: 1.0,
        });

        let out = agg.aggregate(&subs).expect("bounded poisoning succeeds");
        assert!((out.robust_prior - 0.157).abs() < 0.02);
        assert_eq!(out.flagged_outliers.len(), 2);

        // Add 2 more poisoned (4/12 = 33.3% > 25%) -> fail closed
        subs.push(SignalSubmission {
            participant_id: "poison-3".to_string(),
            value: 1.0,
            weight: 1.0,
        });
        subs.push(SignalSubmission {
            participant_id: "poison-4".to_string(),
            value: 1.0,
            weight: 1.0,
        });
        let err = agg.aggregate(&subs).unwrap_err();
        assert!(matches!(
            err,
            PrivacyEnvelopeError::PoisoningThresholdBreached { .. }
        ));
    }

    #[test]
    fn urgent_router_enforces_privacy_slo_and_ed25519_signature() {
        let router = UrgentSignalRouter::new(UrgentRoutingPolicy::default());
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();

        let clean = UrgentSignalEnvelope {
            signal_id: "sig-urgent-001".to_string(),
            kind: SignalKind::RevocationHint,
            severity: UrgentSeverity::Critical,
            indicator_hash: "a".repeat(64),
            source_epoch: 50,
            expires_at_epoch: 56,
            sanitized_metadata: BTreeMap::from([(
                "subject_kind".to_string(),
                "connector".to_string(),
            )]),
            raw_fields_present: Vec::new(),
        };
        let decision = router
            .route_and_sign(&clean, 51, 42, &sk)
            .expect("clean urgent route succeeds");
        UrgentSignalRouter::verify_route_decision(&decision, &vk).expect("signature valid");

        // Tampering fails verification
        let mut tampered = decision.clone();
        tampered.target_zones.push("rogue_zone".to_string());
        assert!(UrgentSignalRouter::verify_route_decision(&tampered, &vk).is_err());

        // Unredacted secret_token fails closed
        let mut leaky = clean.clone();
        leaky
            .sanitized_metadata
            .insert("secret_token".to_string(), "leak".to_string());
        assert!(matches!(
            router.route_and_sign(&leaky, 51, 42, &sk),
            Err(PrivacyEnvelopeError::UnredactedPayloadRejected { .. })
        ));
    }
}
