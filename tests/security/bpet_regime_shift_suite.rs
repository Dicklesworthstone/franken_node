//! bd-2lll / bd-1b9x: Security suite for BPET regime-shift detection and hazard calibration.
//!
//! Plan reference: Section 10.21 — Behavioral Phenotype Evolution Tracker (BPET).

use frankenengine_node::security::bpet::hazard_model::{
    CalibrationSample, HazardCovariates, HazardModel, evaluate_calibration,
};
use frankenengine_node::security::bpet::regime_shift_detector::{
    RegimeShiftConfig, TrajectoryPoint, detect_regime_shift,
};
use std::path::PathBuf;

#[test]
fn regime_shift_detector_distinguishes_stable_step_change_and_slow_roll_creep() {
    let cfg = RegimeShiftConfig::default();

    // 1. Stable benign trajectory -> no false alarm
    let stable: Vec<TrajectoryPoint> = (1..=12)
        .map(|e| TrajectoryPoint {
            epoch: e,
            value: 0.14 + if e % 2 == 0 { 0.004 } else { -0.004 },
        })
        .collect();
    let d_stable = detect_regime_shift("pkg-stable", &stable, &cfg).unwrap();
    assert!(!d_stable.shift_detected);

    // 2. Sudden maintainer handover step jump at epoch 6
    let mut step = Vec::new();
    for e in 1..=5 {
        step.push(TrajectoryPoint {
            epoch: e,
            value: 0.11,
        });
    }
    for e in 6..=10 {
        step.push(TrajectoryPoint {
            epoch: e,
            value: 0.68,
        });
    }
    let d_step = detect_regime_shift("pkg-takeover", &step, &cfg).unwrap();
    assert!(d_step.shift_detected);
    assert_eq!(d_step.changepoint_epoch, Some(6));

    // 3. Slow-roll capability creep accumulating past CUSUM threshold
    let mut slow = Vec::new();
    for e in 1..=4 {
        slow.push(TrajectoryPoint {
            epoch: e,
            value: 0.10,
        });
    }
    for e in 5..=14 {
        slow.push(TrajectoryPoint {
            epoch: e,
            value: 0.10 + (e - 4) as f64 * 0.045,
        });
    }
    let d_slow = detect_regime_shift("pkg-slow-roll", &slow, &cfg).unwrap();
    assert!(d_slow.shift_detected);
    assert!(d_slow.changepoint_epoch.unwrap() >= 5);

    // Deterministic replay
    let d_slow_2 = detect_regime_shift("pkg-slow-roll", &slow, &cfg).unwrap();
    assert_eq!(d_slow, d_slow_2);
}

#[test]
fn regime_shift_detector_fails_closed_on_non_finite_and_non_monotonic_epochs() {
    let cfg = RegimeShiftConfig::default();
    let bad_nan = vec![
        TrajectoryPoint {
            epoch: 1,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 2,
            value: f64::NAN,
        },
        TrajectoryPoint {
            epoch: 3,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 4,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 5,
            value: 0.1,
        },
    ];
    assert!(detect_regime_shift("pkg-nan", &bad_nan, &cfg).is_err());

    let bad_order = vec![
        TrajectoryPoint {
            epoch: 1,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 2,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 2,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 4,
            value: 0.1,
        },
        TrajectoryPoint {
            epoch: 5,
            value: 0.1,
        },
    ];
    assert!(detect_regime_shift("pkg-dup-epoch", &bad_order, &cfg).is_err());
}

#[test]
fn hazard_model_monotone_and_calibration_within_budget() {
    let model = HazardModel::default();
    let benign = HazardCovariates {
        package_name: "pkg-benign".to_string(),
        drift_magnitude: 0.04,
        capability_creep: 0.02,
        regime_shift_score: 0.0,
        maintainer_fragility: 0.08,
    };
    let compromised = HazardCovariates {
        package_name: "pkg-compromised".to_string(),
        drift_magnitude: 0.82,
        capability_creep: 0.78,
        regime_shift_score: 0.94,
        maintainer_fragility: 0.88,
    };
    let f_b6 = model.forecast(&benign, 6).unwrap();
    let f_b24 = model.forecast(&benign, 24).unwrap();
    let f_c6 = model.forecast(&compromised, 6).unwrap();
    assert!(f_b24.compromise_probability >= f_b6.compromise_probability);
    assert!(f_c6.compromise_probability > f_b6.compromise_probability);
    assert!(f_c6.compromise_probability > 0.70);

    let samples = vec![
        CalibrationSample {
            predicted_probability: f_b6.compromise_probability,
            observed_compromise: false,
        },
        CalibrationSample {
            predicted_probability: 0.08,
            observed_compromise: false,
        },
        CalibrationSample {
            predicted_probability: f_c6.compromise_probability,
            observed_compromise: true,
        },
        CalibrationSample {
            predicted_probability: 0.91,
            observed_compromise: true,
        },
    ];
    let cal = evaluate_calibration(&samples, 5).unwrap();
    assert!(cal.calibrated_within_budget);
}

#[test]
fn committed_regime_shift_and_hazard_artifacts_match_contract() {
    let reg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.21/bpet_regime_shift_eval.json");
    let reg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&reg_path).expect("regime shift eval exists"),
    )
    .expect("valid json");
    assert_eq!(reg["bead_id"], "bd-2lll");
    assert_eq!(reg["verdict"], "PASS");

    let haz_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.21/bpet_hazard_calibration_report.json");
    let haz: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&haz_path).expect("hazard calibration report exists"),
    )
    .expect("valid json");
    assert_eq!(haz["bead_id"], "bd-1b9x");
    assert_eq!(haz["verdict"], "PASS");
    assert!(haz["calibration"]["brier_score"].as_f64().unwrap() <= 0.15);
    assert!(
        haz["calibration"]["expected_calibration_error"]
            .as_f64()
            .unwrap()
            <= 0.10
    );
}
