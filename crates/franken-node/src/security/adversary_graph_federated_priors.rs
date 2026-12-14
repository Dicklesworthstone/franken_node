//! bd-253o: Integrate ATC global priors into Bayesian adversary graph and risk scoring.
//!
//! Plan reference: Section 10.19 — Adversarial Trust Commons Execution Track (9M).
//!
//! Blends verified ATC ecosystem global priors into local [`AdversaryGraph`]
//! Beta-Binomial posteriors under an explicit, fail-closed weighting policy so:
//! - Global priors influence local posteriors deterministically without ever
//!   overriding strong local evidence past `max_global_weight_ratio`.
//! - Unverified, stale, low-cohort, low-attestation, or poisoned global priors
//!   are rejected fail-closed before touching risk scores.
//! - Every posterior decision emits explainable local-vs-global attribution and
//!   a domain-separated SHA-256 decision digest.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::security::adversary_graph::AdversaryGraph;

/// Domain separator for federated prior posterior decision digests.
pub const FEDERATED_PRIOR_DOMAIN: &[u8] = b"adversary_graph_federated_prior_v1:";

/// Structured event codes for `bd-253o`.
pub mod event_codes {
    pub const PRIOR_BLENDED: &str = "ATC-PRIOR-001";
    pub const PRIOR_CLAMPED: &str = "ATC-PRIOR-002";
    pub const ERR_UNVERIFIED_PRIOR: &str = "ATC-PRIOR-ERR-001";
    pub const ERR_STALE_PRIOR: &str = "ATC-PRIOR-ERR-002";
    pub const ERR_POISONED_PRIOR: &str = "ATC-PRIOR-ERR-003";
}

/// Invariant tags for `bd-253o`.
pub mod invariants {
    pub const INV_ATC_PRIOR_WEIGHT_CAP: &str = "INV-ATC-PRIOR-WEIGHT-CAP";
    pub const INV_ATC_PRIOR_EXPLAINABLE: &str = "INV-ATC-PRIOR-EXPLAINABLE";
    pub const INV_ATC_PRIOR_FAIL_CLOSED: &str = "INV-ATC-PRIOR-FAIL-CLOSED";
    pub const INV_ATC_PRIOR_DETERMINISM: &str = "INV-ATC-PRIOR-DETERMINISM";
}

#[derive(Debug, Clone, Error, PartialEq)]
pub enum FederatedPriorError {
    #[error("global prior for {principal_id} is not verified by ATC verifier/aggregation proof")]
    UnverifiedPrior { principal_id: String },

    #[error(
        "global prior for {principal_id} is stale: current_epoch={current_epoch}, issued_epoch={issued_epoch}, max_age={max_age}"
    )]
    StalePrior {
        principal_id: String,
        current_epoch: u64,
        issued_epoch: u64,
        max_age: u64,
    },

    #[error("global prior cohort size {observed} is below required minimum {required}")]
    InsufficientCohort { observed: usize, required: usize },

    #[error("global prior outlier fraction {observed:.4} exceeds policy ceiling {max_allowed:.4}")]
    PoisonedPrior { observed: f64, max_allowed: f64 },

    #[error("global prior attestation confidence {observed:.4} below minimum {required:.4}")]
    LowAttestationConfidence { observed: f64, required: f64 },

    #[error("invalid global prior risk or policy parameter: {detail}")]
    InvalidParameter { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedPriorPolicy {
    /// Maximum fraction of total effective Beta weight attributable to global prior.
    pub max_global_weight_ratio: f64,
    /// Maximum allowed age in control-plane epochs between prior issuance and evaluation.
    pub max_prior_staleness_epochs: u64,
    /// Minimum distinct ATC participants contributing to the global prior.
    pub min_cohort_size: usize,
    /// Maximum tolerated outlier fraction from robust aggregation.
    pub max_outlier_fraction: f64,
    /// Minimum aggregate attestation confidence in `[0.0, 1.0]`.
    pub min_attestation_confidence: f64,
}

impl Default for FederatedPriorPolicy {
    fn default() -> Self {
        Self {
            max_global_weight_ratio: 0.35,
            max_prior_staleness_epochs: 12,
            min_cohort_size: 3,
            max_outlier_fraction: 0.25,
            min_attestation_confidence: 0.60,
        }
    }
}

impl FederatedPriorPolicy {
    pub fn validate(&self) -> Result<(), FederatedPriorError> {
        if !self.max_global_weight_ratio.is_finite()
            || !(0.0..1.0).contains(&self.max_global_weight_ratio)
        {
            return Err(FederatedPriorError::InvalidParameter {
                detail: "max_global_weight_ratio must be finite and in [0.0, 1.0)".to_string(),
            });
        }
        if self.min_cohort_size < 3 {
            return Err(FederatedPriorError::InvalidParameter {
                detail: "min_cohort_size must be >= 3".to_string(),
            });
        }
        if !self.max_outlier_fraction.is_finite()
            || !(0.0..0.5).contains(&self.max_outlier_fraction)
        {
            return Err(FederatedPriorError::InvalidParameter {
                detail: "max_outlier_fraction must be finite and in [0.0, 0.5)".to_string(),
            });
        }
        if !self.min_attestation_confidence.is_finite()
            || !(0.0..=1.0).contains(&self.min_attestation_confidence)
        {
            return Err(FederatedPriorError::InvalidParameter {
                detail: "min_attestation_confidence must be in [0.0, 1.0]".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GlobalPriorUpdate {
    pub principal_id: String,
    pub global_prior_risk: f64,
    pub effective_sample_weight: u64,
    pub cohort_size: usize,
    pub outlier_fraction: f64,
    pub attestation_confidence: f64,
    pub issued_epoch: u64,
    pub prior_digest: String,
    pub verified_by_atc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PriorAttribution {
    pub local_posterior: f64,
    pub local_alpha: u64,
    pub local_beta: u64,
    pub local_evidence_weight: u64,
    pub global_prior_risk: f64,
    pub raw_global_weight: u64,
    pub clamped_global_weight: u64,
    pub global_prior_clamped: bool,
    pub local_weight_fraction: f64,
    pub global_weight_fraction: f64,
    pub posterior_delta: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedPosteriorDecision {
    pub principal_id: String,
    pub blended_posterior: f64,
    pub blended_alpha: u64,
    pub blended_beta: u64,
    pub attribution: PriorAttribution,
    pub event_code: String,
    pub decision_hash: String,
}

/// Evaluate a principal's risk posterior by blending local [`AdversaryGraph`]
/// state with a verified ATC [`GlobalPriorUpdate`] under [`FederatedPriorPolicy`].
pub fn evaluate_federated_posterior(
    graph: &AdversaryGraph,
    update: &GlobalPriorUpdate,
    current_epoch: u64,
    policy: &FederatedPriorPolicy,
) -> Result<FederatedPosteriorDecision, FederatedPriorError> {
    policy.validate()?;

    if update.principal_id.trim().is_empty() {
        return Err(FederatedPriorError::InvalidParameter {
            detail: "principal_id must not be empty".to_string(),
        });
    }
    if !update.verified_by_atc || update.prior_digest.trim().is_empty() {
        return Err(FederatedPriorError::UnverifiedPrior {
            principal_id: update.principal_id.clone(),
        });
    }
    if !update.global_prior_risk.is_finite() || !(0.0..=1.0).contains(&update.global_prior_risk) {
        return Err(FederatedPriorError::InvalidParameter {
            detail: format!(
                "global_prior_risk must be finite in [0.0, 1.0], got {}",
                update.global_prior_risk
            ),
        });
    }
    if update.effective_sample_weight == 0 {
        return Err(FederatedPriorError::InvalidParameter {
            detail: "effective_sample_weight must be > 0".to_string(),
        });
    }
    if update.issued_epoch > current_epoch
        || current_epoch.saturating_sub(update.issued_epoch) > policy.max_prior_staleness_epochs
    {
        return Err(FederatedPriorError::StalePrior {
            principal_id: update.principal_id.clone(),
            current_epoch,
            issued_epoch: update.issued_epoch,
            max_age: policy.max_prior_staleness_epochs,
        });
    }
    if update.cohort_size < policy.min_cohort_size {
        return Err(FederatedPriorError::InsufficientCohort {
            observed: update.cohort_size,
            required: policy.min_cohort_size,
        });
    }
    if !update.outlier_fraction.is_finite()
        || update.outlier_fraction > policy.max_outlier_fraction + 1e-12
    {
        return Err(FederatedPriorError::PoisonedPrior {
            observed: update.outlier_fraction,
            max_allowed: policy.max_outlier_fraction,
        });
    }
    if !update.attestation_confidence.is_finite()
        || update.attestation_confidence < policy.min_attestation_confidence
    {
        return Err(FederatedPriorError::LowAttestationConfidence {
            observed: update.attestation_confidence,
            required: policy.min_attestation_confidence,
        });
    }

    // Look up local Beta parameters from AdversaryGraph (default prior alpha=1, beta=9 if unseen).
    let (local_alpha, local_beta, local_posterior) = graph
        .posteriors()
        .into_iter()
        .find(|p| p.principal_id == update.principal_id)
        .map_or_else(
            || (1_u64, 9_u64, graph.get_risk_posterior(&update.principal_id)),
            |p| (p.alpha, p.beta, p.posterior),
        );
    let local_weight = local_alpha.saturating_add(local_beta);

    // Enforce INV-ATC-PRIOR-WEIGHT-CAP: g / (local + g) <= r  <=>  g <= floor(local * r / (1 - r)).
    let max_global_weight = ((local_weight as f64) * policy.max_global_weight_ratio
        / (1.0 - policy.max_global_weight_ratio))
        .floor()
        .max(0.0) as u64;
    let clamped_global_weight = update.effective_sample_weight.min(max_global_weight);
    let global_prior_clamped = clamped_global_weight < update.effective_sample_weight;

    let global_alpha = ((clamped_global_weight as f64) * update.global_prior_risk)
        .round()
        .clamp(0.0, clamped_global_weight as f64) as u64;
    let global_beta = clamped_global_weight.saturating_sub(global_alpha);

    let blended_alpha = local_alpha.saturating_add(global_alpha);
    let blended_beta = local_beta.saturating_add(global_beta);
    let total_weight = blended_alpha.saturating_add(blended_beta).max(1);
    let blended_posterior = (blended_alpha as f64) / (total_weight as f64);

    let local_weight_fraction = (local_weight as f64) / (total_weight as f64);
    let global_weight_fraction = (clamped_global_weight as f64) / (total_weight as f64);
    let posterior_delta = blended_posterior - local_posterior;

    let event_code = if global_prior_clamped {
        event_codes::PRIOR_CLAMPED.to_string()
    } else {
        event_codes::PRIOR_BLENDED.to_string()
    };

    let mut hasher = Sha256::new();
    hasher.update(FEDERATED_PRIOR_DOMAIN);
    hasher.update((update.principal_id.len() as u64).to_le_bytes());
    hasher.update(update.principal_id.as_bytes());
    hasher.update(local_alpha.to_le_bytes());
    hasher.update(local_beta.to_le_bytes());
    hasher.update(blended_alpha.to_le_bytes());
    hasher.update(blended_beta.to_le_bytes());
    hasher.update((update.prior_digest.len() as u64).to_le_bytes());
    hasher.update(update.prior_digest.as_bytes());
    let decision_hash = hex::encode(hasher.finalize());

    Ok(FederatedPosteriorDecision {
        principal_id: update.principal_id.clone(),
        blended_posterior,
        blended_alpha,
        blended_beta,
        attribution: PriorAttribution {
            local_posterior,
            local_alpha,
            local_beta,
            local_evidence_weight: local_weight,
            global_prior_risk: update.global_prior_risk,
            raw_global_weight: update.effective_sample_weight,
            clamped_global_weight,
            global_prior_clamped,
            local_weight_fraction,
            global_weight_fraction,
            posterior_delta,
        },
        event_code,
        decision_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::adversary_graph::AdversaryObservation;

    fn sample_prior(principal: &str, risk: f64, weight: u64) -> GlobalPriorUpdate {
        GlobalPriorUpdate {
            principal_id: principal.to_string(),
            global_prior_risk: risk,
            effective_sample_weight: weight,
            cohort_size: 8,
            outlier_fraction: 0.10,
            attestation_confidence: 0.90,
            issued_epoch: 100,
            prior_digest: "deadbeef".repeat(8),
            verified_by_atc: true,
        }
    }

    #[test]
    fn blends_global_prior_with_bounded_weight_and_attribution() {
        let mut graph = AdversaryGraph::new();
        graph
            .ingest(&AdversaryObservation::new("pkg-alpha", 0.20, 90, "ev-1", "trace-1").unwrap())
            .unwrap();
        let policy = FederatedPriorPolicy::default();
        // Raw weight 200 exceeds 35% cap against local weight 100 -> clamped to 53
        let update = sample_prior("pkg-alpha", 0.90, 200);
        let decision = evaluate_federated_posterior(&graph, &update, 102, &policy).unwrap();
        assert!(decision.attribution.global_prior_clamped);
        assert!(
            decision.attribution.global_weight_fraction <= policy.max_global_weight_ratio + 1e-9
        );
        assert!(
            (decision.attribution.local_weight_fraction
                + decision.attribution.global_weight_fraction
                - 1.0)
                .abs()
                < 1e-9
        );
        assert!(decision.blended_posterior > decision.attribution.local_posterior);
        assert!(decision.blended_posterior < 0.90);
    }

    #[test]
    fn rejects_unverified_stale_and_poisoned_priors() {
        let graph = AdversaryGraph::new();
        let policy = FederatedPriorPolicy::default();

        let mut unverified = sample_prior("pkg-x", 0.8, 10);
        unverified.verified_by_atc = false;
        assert!(matches!(
            evaluate_federated_posterior(&graph, &unverified, 102, &policy),
            Err(FederatedPriorError::UnverifiedPrior { .. })
        ));

        let stale = sample_prior("pkg-x", 0.8, 10);
        assert!(matches!(
            evaluate_federated_posterior(&graph, &stale, 150, &policy),
            Err(FederatedPriorError::StalePrior { .. })
        ));

        let mut poisoned = sample_prior("pkg-x", 0.8, 10);
        poisoned.outlier_fraction = 0.40;
        assert!(matches!(
            evaluate_federated_posterior(&graph, &poisoned, 102, &policy),
            Err(FederatedPriorError::PoisonedPrior { .. })
        ));
    }
}
