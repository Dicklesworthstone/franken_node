//! bd-2ao3: Stability, determinism, and finite-guard tests for BPET temporal drift features.
//!
//! Plan reference: Section 10.21 — Behavioral Phenotype Evolution Tracker (BPET).

use frankenengine_node::security::bpet::drift_features::{
    DriftEngine, DriftError, DriftWindow, PhenotypeSample,
};
use std::path::PathBuf;

fn sample_window(perturbation: f64) -> DriftWindow {
    let mut win = DriftWindow::new(1000, 1400);
    for (i, ts) in [1000_i64, 1100, 1200, 1300, 1400].into_iter().enumerate() {
        let t = i as f64;
        win.push(PhenotypeSample::new(
            ts,
            [
                (
                    "capability_invocation_intensity",
                    0.10 + 0.08 * t + perturbation,
                ),
                ("network_surface_area", 0.05 + 0.06 * t + perturbation),
                ("filesystem_surface_area", 0.04 + 0.03 * t),
                ("code_complexity", 0.25 + 0.02 * t),
            ],
        ));
    }
    win
}

#[test]
fn drift_features_are_byte_identical_across_replays_and_stable_under_small_noise() {
    let engine = DriftEngine::new();
    let w1 = sample_window(0.0);
    let w2 = sample_window(0.0);
    let f1 = engine.compute(&w1).expect("compute succeeds");
    let f2 = engine.compute(&w2).expect("compute succeeds");
    assert_eq!(
        serde_json::to_string(&f1).unwrap(),
        serde_json::to_string(&f2).unwrap()
    );

    let perturbed = sample_window(1e-4);
    let fp = engine
        .compute(&perturbed)
        .expect("perturbed compute succeeds");
    for (k, v1) in &f1.velocity {
        let vp = fp.velocity[k];
        assert!(
            (v1 - vp).abs() < 1e-4,
            "velocity instability on {k}: {v1} vs {vp}"
        );
    }
    assert!(f1.capability_creep_gradient.is_finite());
    assert!((f1.capability_creep_gradient - fp.capability_creep_gradient).abs() < 1e-3);
}

#[test]
fn drift_engine_drops_non_finite_inputs_and_fails_closed_on_invalid_windows() {
    let sample = PhenotypeSample::new(
        1000,
        [
            ("good_metric", 0.42),
            ("nan_metric", f64::NAN),
            ("inf_metric", f64::INFINITY),
        ],
    );
    assert!(sample.fields.contains_key("good_metric"));
    assert!(!sample.fields.contains_key("nan_metric"));
    assert!(!sample.fields.contains_key("inf_metric"));

    let engine = DriftEngine::new();
    let empty = DriftWindow::new(1000, 2000);
    assert_eq!(engine.compute(&empty).unwrap_err(), DriftError::EmptyWindow);

    let mut non_mono = DriftWindow::new(1000, 2000);
    non_mono.push(PhenotypeSample::new(1200, [("x", 0.1)]));
    non_mono.push(PhenotypeSample::new(1100, [("x", 0.2)]));
    assert!(engine.compute(&non_mono).is_err());
}

#[test]
fn committed_drift_feature_matrix_csv_is_valid_and_finite() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.21/bpet_drift_feature_matrix.csv");
    let text = std::fs::read_to_string(&path).expect("drift feature matrix csv exists");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(lines.len() >= 5);
    assert_eq!(
        lines[0],
        "package_name,window_id,velocity_cap,acceleration_cap,entropy_cap,novelty_score,capability_creep_gradient,stable_under_perturbation"
    );
    for row in &lines[1..] {
        let cols: Vec<&str> = row.split(',').collect();
        assert_eq!(cols.len(), 8, "malformed row: {row}");
        for col in &cols[2..=6] {
            let val: f64 = col.parse().expect("numeric feature");
            assert!(val.is_finite());
        }
        assert_eq!(cols[7], "true");
    }
}
