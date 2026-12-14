//! bd-19k2: Expected-loss cascade economics and ROI-aware mitigation ranking.
//!
//! Plan reference: Section 10.20 — Dependency Graph Immune System (DGIS).
//!
//! Computes expected cascade loss for dependency-graph chokepoints and ranks
//! barrier mitigations deterministically by net expected benefit and ROI ratio
//! under an explicit cost budget. All floats are `is_finite()`-guarded and
//! invalid costs/probabilities fail closed.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separator for cascade economics ranking hashes.
pub const CASCADE_ECONOMICS_DOMAIN: &[u8] = b"dgis_cascade_economics_v1:";

pub mod event_codes {
    pub const RANKING_COMPUTED: &str = "DGIS-ECON-001";
    pub const PORTFOLIO_SELECTED: &str = "DGIS-ECON-002";
    pub const ERR_INVALID_INPUT: &str = "DGIS-ECON-ERR-001";
    pub const ERR_INVALID_BUDGET: &str = "DGIS-ECON-ERR-002";
}

pub mod invariants {
    pub const INV_DGIS_ECON_FINITE: &str = "INV-DGIS-ECON-FINITE";
    pub const INV_DGIS_ECON_DETERMINISTIC_RANK: &str = "INV-DGIS-ECON-DETERMINISTIC-RANK";
    pub const INV_DGIS_ECON_BUDGET_BOUND: &str = "INV-DGIS-ECON-BUDGET-BOUND";
}

#[derive(Debug, Clone, Error, PartialEq)]
pub enum CascadeEconomicsError {
    #[error("invalid candidate '{node_id}': {detail}")]
    InvalidCandidate { node_id: String, detail: String },

    #[error("invalid budget {budget}: must be finite and >= 0.0")]
    InvalidBudget { budget: f64 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MitigationCandidate {
    pub node_id: String,
    pub mitigation_id: String,
    pub barrier_kind: String,
    pub compromise_probability: f64,
    pub direct_asset_value: f64,
    pub blast_radius_nodes: u64,
    pub downstream_unit_loss: f64,
    pub reduction_fraction: f64,
    pub mitigation_cost: f64,
}

impl MitigationCandidate {
    pub fn validate(&self) -> Result<(), CascadeEconomicsError> {
        if self.node_id.trim().is_empty() || self.mitigation_id.trim().is_empty() {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "node_id and mitigation_id must not be empty".to_string(),
            });
        }
        if !self.compromise_probability.is_finite()
            || !(0.0..=1.0).contains(&self.compromise_probability)
        {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "compromise_probability must be finite in [0.0, 1.0]".to_string(),
            });
        }
        if !self.direct_asset_value.is_finite() || self.direct_asset_value < 0.0 {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "direct_asset_value must be finite and >= 0".to_string(),
            });
        }
        if !self.downstream_unit_loss.is_finite() || self.downstream_unit_loss < 0.0 {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "downstream_unit_loss must be finite and >= 0".to_string(),
            });
        }
        if !self.reduction_fraction.is_finite()
            || self.reduction_fraction <= 0.0
            || self.reduction_fraction > 1.0
        {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "reduction_fraction must be finite in (0.0, 1.0]".to_string(),
            });
        }
        if !self.mitigation_cost.is_finite() || self.mitigation_cost <= 0.0 {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: self.node_id.clone(),
                detail: "mitigation_cost must be finite and > 0".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedMitigation {
    pub rank: usize,
    pub node_id: String,
    pub mitigation_id: String,
    pub barrier_kind: String,
    pub expected_loss_baseline: f64,
    pub expected_loss_avoided: f64,
    pub mitigation_cost: f64,
    pub net_expected_benefit: f64,
    pub roi_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MitigationPortfolio {
    pub max_budget: f64,
    pub total_cost: f64,
    pub total_expected_loss_avoided: f64,
    pub total_net_benefit: f64,
    pub selected: Vec<RankedMitigation>,
    pub ranking_hash: String,
}

/// Rank all valid mitigation candidates deterministically by descending ROI ratio.
pub fn rank_mitigations(
    candidates: &[MitigationCandidate],
) -> Result<Vec<RankedMitigation>, CascadeEconomicsError> {
    let mut ranked: Vec<RankedMitigation> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        cand.validate()?;
        let total_exposure =
            cand.direct_asset_value + (cand.blast_radius_nodes as f64) * cand.downstream_unit_loss;
        let expected_loss_baseline = cand.compromise_probability * total_exposure;
        let expected_loss_avoided = expected_loss_baseline * cand.reduction_fraction;
        let net_expected_benefit = expected_loss_avoided - cand.mitigation_cost;
        let roi_ratio = net_expected_benefit / cand.mitigation_cost;
        if !expected_loss_baseline.is_finite() || !roi_ratio.is_finite() {
            return Err(CascadeEconomicsError::InvalidCandidate {
                node_id: cand.node_id.clone(),
                detail: "computed cascade loss overflowed finite f64 range".to_string(),
            });
        }
        ranked.push(RankedMitigation {
            rank: 0,
            node_id: cand.node_id.clone(),
            mitigation_id: cand.mitigation_id.clone(),
            barrier_kind: cand.barrier_kind.clone(),
            expected_loss_baseline,
            expected_loss_avoided,
            mitigation_cost: cand.mitigation_cost,
            net_expected_benefit,
            roi_ratio,
        });
    }

    ranked.sort_by(|a, b| {
        b.roi_ratio
            .total_cmp(&a.roi_ratio)
            .then_with(|| b.expected_loss_avoided.total_cmp(&a.expected_loss_avoided))
            .then_with(|| a.node_id.cmp(&b.node_id))
            .then_with(|| a.mitigation_id.cmp(&b.mitigation_id))
    });

    for (idx, item) in ranked.iter_mut().enumerate() {
        item.rank = idx.saturating_add(1);
    }
    Ok(ranked)
}

/// Select the highest-ROI positive-benefit mitigations fitting strictly within `max_budget`.
pub fn select_budgeted_portfolio(
    candidates: &[MitigationCandidate],
    max_budget: f64,
) -> Result<MitigationPortfolio, CascadeEconomicsError> {
    if !max_budget.is_finite() || max_budget < 0.0 {
        return Err(CascadeEconomicsError::InvalidBudget { budget: max_budget });
    }
    let ranked = rank_mitigations(candidates)?;
    let mut selected = Vec::new();
    let mut total_cost = 0.0;
    let mut total_avoided = 0.0;

    for item in ranked {
        if item.net_expected_benefit <= 0.0 {
            continue;
        }
        if total_cost + item.mitigation_cost <= max_budget + 1e-9 {
            total_cost += item.mitigation_cost;
            total_avoided += item.expected_loss_avoided;
            selected.push(item);
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(CASCADE_ECONOMICS_DOMAIN);
    hasher.update(max_budget.to_bits().to_le_bytes());
    hasher.update((selected.len() as u64).to_le_bytes());
    for item in &selected {
        hasher.update((item.node_id.len() as u64).to_le_bytes());
        hasher.update(item.node_id.as_bytes());
        hasher.update((item.mitigation_id.len() as u64).to_le_bytes());
        hasher.update(item.mitigation_id.as_bytes());
        hasher.update(item.roi_ratio.to_bits().to_le_bytes());
    }

    Ok(MitigationPortfolio {
        max_budget,
        total_cost,
        total_expected_loss_avoided: total_avoided,
        total_net_benefit: total_avoided - total_cost,
        selected,
        ranking_hash: hex::encode(hasher.finalize()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_candidates() -> Vec<MitigationCandidate> {
        vec![
            MitigationCandidate {
                node_id: "pkg-core-crypto".to_string(),
                mitigation_id: "mit-pin-crypto".to_string(),
                barrier_kind: "VerifiedForkPin".to_string(),
                compromise_probability: 0.20,
                direct_asset_value: 20_000.0,
                blast_radius_nodes: 40,
                downstream_unit_loss: 2_000.0,
                reduction_fraction: 0.85,
                mitigation_cost: 2_000.0,
            },
            MitigationCandidate {
                node_id: "pkg-leaf-helper".to_string(),
                mitigation_id: "mit-sandbox-leaf".to_string(),
                barrier_kind: "SandboxEscalation".to_string(),
                compromise_probability: 0.05,
                direct_asset_value: 1_000.0,
                blast_radius_nodes: 2,
                downstream_unit_loss: 500.0,
                reduction_fraction: 0.60,
                mitigation_cost: 1_500.0,
            },
        ]
    }

    #[test]
    fn ranks_chokepoint_above_low_roi_leaf_and_respects_budget() {
        let ranked = rank_mitigations(&sample_candidates()).expect("ranking succeeds");
        assert_eq!(ranked[0].node_id, "pkg-core-crypto");
        assert!(ranked[0].roi_ratio > 5.0);
        assert!(ranked[1].net_expected_benefit < 0.0);

        let portfolio =
            select_budgeted_portfolio(&sample_candidates(), 5_000.0).expect("portfolio succeeds");
        assert_eq!(portfolio.selected.len(), 1);
        assert!(portfolio.total_cost <= 5_000.0);
        assert_eq!(portfolio.ranking_hash.len(), 64);
    }

    #[test]
    fn rejects_zero_cost_and_non_finite_probability() {
        let mut bad = sample_candidates();
        bad[0].mitigation_cost = 0.0;
        assert!(rank_mitigations(&bad).is_err());

        bad[0].mitigation_cost = 100.0;
        bad[0].compromise_probability = f64::NAN;
        assert!(rank_mitigations(&bad).is_err());
    }
}
