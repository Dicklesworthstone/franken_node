//! bd-1b9x: Discrete-time proportional-hazard survival model for BPET compromise propensity.
//!
//! Plan reference: Section 10.21 — Behavioral Phenotype Evolution Tracker (BPET).
//!
//! Forecasts per-epoch compromise hazard, survival probability `S(H | x)`,
//! cumulative compromise probability `P_compromise(H | x)`, and evaluates
//! Brier score + Expected Calibration Error (ECE) over labeled trajectories.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separator for hazard forecast hashes.
pub const HAZARD_MODEL_DOMAIN: &[u8] = b"bpet_hazard_model_v1:";

pub mod event_codes {
    pub const FORECAST_EMITTED: &str = "BPET-HAZARD-001";
    pub const CALIBRATION_COMPUTED: &str = "BPET-HAZARD-002";
    pub const ERR_INVALID_COVARIATE: &str = "BPET-HAZARD-ERR-001";
}

pub mod invariants {
    pub const INV_BPET_HAZARD_MONOTONE: &str = "INV-BPET-HAZARD-MONOTONE";
    pub const INV_BPET_HAZARD_CALIBRATED: &str = "INV-BPET-HAZARD-CALIBRATED";
    pub const INV_BPET_HAZARD_FAIL_CLOSED: &str = "INV-BPET-HAZARD-FAIL-CLOSED";
}

#[derive(Debug, Clone, Error, PartialEq)]
pub enum HazardModelError {
    #[error("invalid hazard parameter or covariate: {detail}")]
    InvalidInput { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HazardModel {
    pub baseline_hazard: f64,
    pub w_drift: f64,
    pub w_capability_creep: f64,
    pub w_regime_shift: f64,
    pub w_maintainer_fragility: f64,
}

impl Default for HazardModel {
    fn default() -> Self {
        Self {
            baseline_hazard: 0.015,
            w_drift: 1.4,
            w_capability_creep: 1.6,
            w_regime_shift: 2.0,
            w_maintainer_fragility: 1.1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HazardCovariates {
    pub package_name: String,
    pub drift_magnitude: f64,
    pub capability_creep: f64,
    pub regime_shift_score: f64,
    pub maintainer_fragility: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HazardForecast {
    pub package_name: String,
    pub horizon_epochs: u32,
    pub linear_predictor: f64,
    pub per_epoch_hazard: f64,
    pub survival_probability: f64,
    pub compromise_probability: f64,
    pub forecast_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CalibrationSample {
    pub predicted_probability: f64,
    pub observed_compromise: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CalibrationSummary {
    pub sample_count: usize,
    pub brier_score: f64,
    pub expected_calibration_error: f64,
    pub calibrated_within_budget: bool,
}

impl HazardModel {
    pub fn validate(&self) -> Result<(), HazardModelError> {
        if !self.baseline_hazard.is_finite()
            || self.baseline_hazard <= 0.0
            || self.baseline_hazard >= 1.0
        {
            return Err(HazardModelError::InvalidInput {
                detail: "baseline_hazard must be finite in (0.0, 1.0)".to_string(),
            });
        }
        for (name, w) in [
            ("w_drift", self.w_drift),
            ("w_capability_creep", self.w_capability_creep),
            ("w_regime_shift", self.w_regime_shift),
            ("w_maintainer_fragility", self.w_maintainer_fragility),
        ] {
            if !w.is_finite() || w < 0.0 {
                return Err(HazardModelError::InvalidInput {
                    detail: format!("{name} must be finite and >= 0"),
                });
            }
        }
        Ok(())
    }

    pub fn forecast(
        &self,
        cov: &HazardCovariates,
        horizon_epochs: u32,
    ) -> Result<HazardForecast, HazardModelError> {
        self.validate()?;
        if cov.package_name.trim().is_empty() {
            return Err(HazardModelError::InvalidInput {
                detail: "package_name must not be empty".to_string(),
            });
        }
        if horizon_epochs == 0 {
            return Err(HazardModelError::InvalidInput {
                detail: "horizon_epochs must be > 0".to_string(),
            });
        }
        for (name, val) in [
            ("drift_magnitude", cov.drift_magnitude),
            ("capability_creep", cov.capability_creep),
            ("regime_shift_score", cov.regime_shift_score),
            ("maintainer_fragility", cov.maintainer_fragility),
        ] {
            if !val.is_finite() || !(0.0..=1.0).contains(&val) {
                return Err(HazardModelError::InvalidInput {
                    detail: format!("{name} must be finite in [0.0, 1.0], got {val}"),
                });
            }
        }

        let eta = self.w_drift * cov.drift_magnitude
            + self.w_capability_creep * cov.capability_creep
            + self.w_regime_shift * cov.regime_shift_score
            + self.w_maintainer_fragility * cov.maintainer_fragility;
        let rate = (self.baseline_hazard * eta.exp()).min(50.0);
        let per_epoch_hazard = (1.0 - (-rate).exp()).clamp(0.0, 1.0);
        let survival_probability = (1.0 - per_epoch_hazard)
            .powi(i32::try_from(horizon_epochs).unwrap_or(i32::MAX))
            .clamp(0.0, 1.0);
        let compromise_probability = (1.0 - survival_probability).clamp(0.0, 1.0);

        let mut hasher = Sha256::new();
        hasher.update(HAZARD_MODEL_DOMAIN);
        hasher.update((cov.package_name.len() as u64).to_le_bytes());
        hasher.update(cov.package_name.as_bytes());
        hasher.update(horizon_epochs.to_le_bytes());
        hasher.update(compromise_probability.to_bits().to_le_bytes());

        Ok(HazardForecast {
            package_name: cov.package_name.clone(),
            horizon_epochs,
            linear_predictor: eta,
            per_epoch_hazard,
            survival_probability,
            compromise_probability,
            forecast_hash: hex::encode(hasher.finalize()),
        })
    }
}

/// Evaluate Brier score and Expected Calibration Error across `num_bins` uniform bins.
pub fn evaluate_calibration(
    samples: &[CalibrationSample],
    num_bins: usize,
) -> Result<CalibrationSummary, HazardModelError> {
    if samples.is_empty() || num_bins == 0 {
        return Err(HazardModelError::InvalidInput {
            detail: "samples and num_bins must be non-empty".to_string(),
        });
    }
    let mut brier_sum = 0.0;
    let mut bin_counts = vec![0usize; num_bins];
    let mut bin_pred_sum = vec![0.0f64; num_bins];
    let mut bin_obs_sum = vec![0.0f64; num_bins];

    for sample in samples {
        if !sample.predicted_probability.is_finite()
            || !(0.0..=1.0).contains(&sample.predicted_probability)
        {
            return Err(HazardModelError::InvalidInput {
                detail: "predicted_probability must be finite in [0.0, 1.0]".to_string(),
            });
        }
        let y = if sample.observed_compromise { 1.0 } else { 0.0 };
        brier_sum += (sample.predicted_probability - y).powi(2);
        let idx = ((sample.predicted_probability * num_bins as f64).floor() as usize)
            .min(num_bins.saturating_sub(1));
        bin_counts[idx] = bin_counts[idx].saturating_add(1);
        bin_pred_sum[idx] += sample.predicted_probability;
        bin_obs_sum[idx] += y;
    }

    let n = samples.len() as f64;
    let brier_score = brier_sum / n;
    let mut ece = 0.0;
    for i in 0..num_bins {
        if bin_counts[i] > 0 {
            let cnt = bin_counts[i] as f64;
            let avg_pred = bin_pred_sum[i] / cnt;
            let avg_obs = bin_obs_sum[i] / cnt;
            ece += (cnt / n) * (avg_pred - avg_obs).abs();
        }
    }

    Ok(CalibrationSummary {
        sample_count: samples.len(),
        brier_score,
        expected_calibration_error: ece,
        calibrated_within_budget: brier_score <= 0.15 && ece <= 0.10,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hazard_is_monotone_in_horizon_and_covariate_severity() {
        let model = HazardModel::default();
        let low = HazardCovariates {
            package_name: "pkg-low".to_string(),
            drift_magnitude: 0.05,
            capability_creep: 0.02,
            regime_shift_score: 0.0,
            maintainer_fragility: 0.10,
        };
        let high = HazardCovariates {
            package_name: "pkg-high".to_string(),
            drift_magnitude: 0.70,
            capability_creep: 0.80,
            regime_shift_score: 0.90,
            maintainer_fragility: 0.85,
        };

        let f_low_3 = model.forecast(&low, 3).unwrap();
        let f_low_12 = model.forecast(&low, 12).unwrap();
        let f_high_3 = model.forecast(&high, 3).unwrap();
        assert!(f_low_12.compromise_probability >= f_low_3.compromise_probability);
        assert!(f_high_3.compromise_probability > f_low_3.compromise_probability);
    }

    #[test]
    fn rejects_non_finite_covariates_and_computes_calibration() {
        let model = HazardModel::default();
        let bad = HazardCovariates {
            package_name: "pkg-nan".to_string(),
            drift_magnitude: f64::NAN,
            capability_creep: 0.1,
            regime_shift_score: 0.1,
            maintainer_fragility: 0.1,
        };
        assert!(model.forecast(&bad, 5).is_err());

        let samples = vec![
            CalibrationSample {
                predicted_probability: 0.05,
                observed_compromise: false,
            },
            CalibrationSample {
                predicted_probability: 0.10,
                observed_compromise: false,
            },
            CalibrationSample {
                predicted_probability: 0.92,
                observed_compromise: true,
            },
            CalibrationSample {
                predicted_probability: 0.88,
                observed_compromise: true,
            },
        ];
        let cal = evaluate_calibration(&samples, 5).unwrap();
        assert!(cal.calibrated_within_budget);
    }
}
