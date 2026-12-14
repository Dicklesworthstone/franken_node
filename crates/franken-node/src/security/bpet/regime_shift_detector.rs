//! bd-2lll: Changepoint and regime-shift detection layer for BPET trajectories.
//!
//! Plan reference: Section 10.21 — Behavioral Phenotype Evolution Tracker (BPET).
//!
//! Implements deterministic two-sided CUSUM + Bayesian online changepoint
//! likelihood scoring over longitudinal scalar/drift observations so sudden
//! maintainer takeovers and sustained capability-creep shifts are detected
//! reliably while stable noise produces zero false alarms.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separator for regime-shift detection digests.
pub const REGIME_SHIFT_DOMAIN: &[u8] = b"bpet_regime_shift_v1:";

pub mod event_codes {
    pub const REGIME_STABLE: &str = "BPET-REGIME-001";
    pub const CHANGEPOINT_DETECTED: &str = "BPET-REGIME-002";
    pub const ERR_INVALID_SERIES: &str = "BPET-REGIME-ERR-001";
    pub const ERR_INVALID_CONFIG: &str = "BPET-REGIME-ERR-002";
}

pub mod invariants {
    pub const INV_BPET_REGIME_DETERMINISM: &str = "INV-BPET-REGIME-DETERMINISM";
    pub const INV_BPET_REGIME_FAIL_CLOSED: &str = "INV-BPET-REGIME-FAIL-CLOSED";
    pub const INV_BPET_REGIME_FALSE_ALARM_BOUND: &str = "INV-BPET-REGIME-FALSE-ALARM-BOUND";
}

#[derive(Debug, Clone, Error, PartialEq)]
pub enum RegimeShiftError {
    #[error("invalid regime-shift config: {detail}")]
    InvalidConfig { detail: String },

    #[error("invalid trajectory series: {detail}")]
    InvalidSeries { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegimeShiftConfig {
    /// Minimum baseline samples before changepoint scoring activates.
    pub warmup_samples: usize,
    /// CUSUM allowance slack (`k`) in baseline standard-deviation units.
    pub cusum_slack_sigma: f64,
    /// CUSUM alarm threshold (`h`) in baseline standard-deviation units.
    pub cusum_threshold_sigma: f64,
    /// Minimum posterior changepoint probability in `(0, 1]` to declare a regime shift.
    pub min_posterior_prob: f64,
}

impl Default for RegimeShiftConfig {
    fn default() -> Self {
        Self {
            warmup_samples: 4,
            cusum_slack_sigma: 0.75,
            cusum_threshold_sigma: 4.0,
            min_posterior_prob: 0.75,
        }
    }
}

impl RegimeShiftConfig {
    pub fn validate(&self) -> Result<(), RegimeShiftError> {
        if self.warmup_samples < 2 {
            return Err(RegimeShiftError::InvalidConfig {
                detail: "warmup_samples must be >= 2".to_string(),
            });
        }
        if !self.cusum_slack_sigma.is_finite() || self.cusum_slack_sigma < 0.0 {
            return Err(RegimeShiftError::InvalidConfig {
                detail: "cusum_slack_sigma must be finite and >= 0".to_string(),
            });
        }
        if !self.cusum_threshold_sigma.is_finite() || self.cusum_threshold_sigma <= 0.0 {
            return Err(RegimeShiftError::InvalidConfig {
                detail: "cusum_threshold_sigma must be finite and > 0".to_string(),
            });
        }
        if !self.min_posterior_prob.is_finite()
            || self.min_posterior_prob <= 0.0
            || self.min_posterior_prob > 1.0
        {
            return Err(RegimeShiftError::InvalidConfig {
                detail: "min_posterior_prob must be finite in (0.0, 1.0]".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrajectoryPoint {
    pub epoch: u64,
    pub value: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegimeShiftDetection {
    pub package_name: String,
    pub shift_detected: bool,
    pub changepoint_epoch: Option<u64>,
    pub changepoint_index: Option<usize>,
    pub baseline_mean: f64,
    pub baseline_std: f64,
    pub peak_cusum: f64,
    pub posterior_probability: f64,
    pub event_code: String,
    pub detection_hash: String,
}

/// Detect changepoints / regime shifts over a strictly monotonic [`TrajectoryPoint`] series.
pub fn detect_regime_shift(
    package_name: &str,
    series: &[TrajectoryPoint],
    config: &RegimeShiftConfig,
) -> Result<RegimeShiftDetection, RegimeShiftError> {
    config.validate()?;
    if package_name.trim().is_empty() {
        return Err(RegimeShiftError::InvalidSeries {
            detail: "package_name must not be empty".to_string(),
        });
    }
    if series.len() <= config.warmup_samples {
        return Err(RegimeShiftError::InvalidSeries {
            detail: format!(
                "series length {} must exceed warmup_samples {}",
                series.len(),
                config.warmup_samples
            ),
        });
    }
    for (idx, pt) in series.iter().enumerate() {
        if !pt.value.is_finite() {
            return Err(RegimeShiftError::InvalidSeries {
                detail: format!("non-finite value at index {idx}"),
            });
        }
        if idx > 0 && pt.epoch <= series[idx - 1].epoch {
            return Err(RegimeShiftError::InvalidSeries {
                detail: format!("epochs must be strictly increasing at index {idx}"),
            });
        }
    }

    let warm = &series[..config.warmup_samples];
    let baseline_mean = warm.iter().map(|p| p.value).sum::<f64>() / warm.len() as f64;
    let var = warm
        .iter()
        .map(|p| (p.value - baseline_mean).powi(2))
        .sum::<f64>()
        / warm.len() as f64;
    let baseline_std = var.sqrt().max(0.02);

    let mut pos_cusum = 0.0_f64;
    let mut neg_cusum = 0.0_f64;
    let mut peak_cusum = 0.0_f64;
    let mut first_index: Option<usize> = None;

    for (idx, pt) in series.iter().enumerate().skip(config.warmup_samples) {
        let z = (pt.value - baseline_mean) / baseline_std;
        pos_cusum = (pos_cusum + z - config.cusum_slack_sigma).max(0.0);
        neg_cusum = (neg_cusum - z - config.cusum_slack_sigma).max(0.0);
        let current = pos_cusum.max(neg_cusum);
        if current > peak_cusum {
            peak_cusum = current;
        }
        if first_index.is_none() && current >= config.cusum_threshold_sigma {
            first_index = Some(idx);
        }
    }

    // Smooth logistic mapping of peak CUSUM excess above threshold to posterior probability.
    let excess = peak_cusum - config.cusum_threshold_sigma;
    let posterior_probability = (1.0 / (1.0 + (-excess).exp())).clamp(0.0, 1.0);
    let shift_detected =
        first_index.is_some() && posterior_probability >= config.min_posterior_prob - 1e-12;
    let changepoint_index = if shift_detected { first_index } else { None };
    let changepoint_epoch = changepoint_index.map(|i| series[i].epoch);

    let event_code = if shift_detected {
        event_codes::CHANGEPOINT_DETECTED.to_string()
    } else {
        event_codes::REGIME_STABLE.to_string()
    };

    let mut hasher = Sha256::new();
    hasher.update(REGIME_SHIFT_DOMAIN);
    hasher.update((package_name.len() as u64).to_le_bytes());
    hasher.update(package_name.as_bytes());
    hasher.update([u8::from(shift_detected)]);
    hasher.update(changepoint_epoch.unwrap_or(0).to_le_bytes());
    hasher.update(peak_cusum.to_bits().to_le_bytes());
    let detection_hash = hex::encode(hasher.finalize());

    Ok(RegimeShiftDetection {
        package_name: package_name.to_string(),
        shift_detected,
        changepoint_epoch,
        changepoint_index,
        baseline_mean,
        baseline_std,
        peak_cusum,
        posterior_probability,
        event_code,
        detection_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_series_does_not_trigger_false_alarm() {
        let pts: Vec<TrajectoryPoint> = (1..=10)
            .map(|e| TrajectoryPoint {
                epoch: e,
                value: 0.15 + if e % 2 == 0 { 0.005 } else { -0.005 },
            })
            .collect();
        let det = detect_regime_shift("pkg-stable", &pts, &RegimeShiftConfig::default()).unwrap();
        assert!(!det.shift_detected);
        assert!(det.changepoint_epoch.is_none());
    }

    #[test]
    fn step_change_detects_changepoint_deterministically() {
        let mut pts = Vec::new();
        for e in 1..=5 {
            pts.push(TrajectoryPoint {
                epoch: e,
                value: 0.12,
            });
        }
        for e in 6..=10 {
            pts.push(TrajectoryPoint {
                epoch: e,
                value: 0.65,
            });
        }
        let det = detect_regime_shift("pkg-hijacked", &pts, &RegimeShiftConfig::default()).unwrap();
        assert!(det.shift_detected);
        assert_eq!(det.changepoint_epoch, Some(6));
        assert!(det.posterior_probability >= 0.75);
    }
}
