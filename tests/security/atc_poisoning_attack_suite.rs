//! bd-2ozr: Security attack suite for ATC poisoning-resilient aggregation.
//!
//! Plan reference: Section 10.19 — Adversarial Trust Commons Execution Track.

#![cfg(feature = "advanced-features")]

use frankenengine_node::federation::atc_secure_aggregation::{
    PrivacyEnvelopeError, RobustAggregationPolicy, RobustAggregator, SignalSubmission,
};
use std::path::PathBuf;

fn honest_cohort(count: usize, base: f64) -> Vec<SignalSubmission> {
    (0..count)
        .map(|i| SignalSubmission {
            participant_id: format!("honest-peer-{i:02}"),
            value: (base + (i as f64) * 0.002).clamp(0.0, 1.0),
            weight: 1.0,
        })
        .collect()
}

#[test]
fn honest_baseline_has_zero_outliers_and_exact_mean() {
    let agg = RobustAggregator::new(RobustAggregationPolicy::default()).expect("valid policy");
    let subs = honest_cohort(10, 0.20);
    let out = agg.aggregate(&subs).expect("honest baseline passes");
    assert!(out.flagged_outliers.is_empty());
    assert_eq!(out.observed_outlier_fraction, 0.0);
    assert!((out.robust_prior - 0.209).abs() < 0.005);
}

#[test]
fn bounded_extreme_value_poisoning_bounds_degradation() {
    let policy = RobustAggregationPolicy::default();
    let agg = RobustAggregator::new(policy.clone()).expect("valid policy");
    let honest = honest_cohort(8, 0.15);
    let honest_mean: f64 = honest.iter().map(|s| s.value).sum::<f64>() / honest.len() as f64;

    let mut mixed = honest;
    // 20% adversarial high-value injection (<= 25% policy ceiling)
    mixed.push(SignalSubmission {
        participant_id: "adversary-hi-01".to_string(),
        value: 1.0,
        weight: 1.0,
    });
    mixed.push(SignalSubmission {
        participant_id: "adversary-hi-02".to_string(),
        value: 0.99,
        weight: 1.0,
    });

    let out = agg
        .aggregate(&mixed)
        .expect("bounded poisoning succeeds with trimmed degradation");
    let drift = (out.robust_prior - honest_mean).abs();
    assert!(
        drift <= policy.max_allowed_drift,
        "drift {drift:.4} exceeded max_allowed_drift {:.4}",
        policy.max_allowed_drift
    );
    assert_eq!(out.flagged_outliers.len(), 2);
}

#[test]
fn label_flip_suppression_attack_preserves_threat_prior() {
    let policy = RobustAggregationPolicy::default();
    let agg = RobustAggregator::new(policy.clone()).expect("valid policy");
    let honest = honest_cohort(8, 0.86);
    let honest_mean: f64 = honest.iter().map(|s| s.value).sum::<f64>() / honest.len() as f64;

    let mut mixed = honest;
    // 20% adversaries injecting 0.0 to suppress a malicious package prior
    mixed.push(SignalSubmission {
        participant_id: "adversary-flip-01".to_string(),
        value: 0.0,
        weight: 1.0,
    });
    mixed.push(SignalSubmission {
        participant_id: "adversary-flip-02".to_string(),
        value: 0.01,
        weight: 1.0,
    });

    let out = agg.aggregate(&mixed).expect("bounded label-flip resisted");
    assert!(out.robust_prior > 0.80, "threat signal was suppressed");
    assert!((out.robust_prior - honest_mean).abs() <= policy.max_allowed_drift);
}

#[test]
fn threshold_breach_byzantine_collusion_fails_closed() {
    let agg = RobustAggregator::new(RobustAggregationPolicy::default()).expect("valid policy");
    let mut mixed = honest_cohort(6, 0.12);
    // 40% Byzantine collusion exceeds 25% threshold -> must halt fail-closed
    for i in 0..4 {
        mixed.push(SignalSubmission {
            participant_id: format!("sybil-colluder-{i:02}"),
            value: 0.99,
            weight: 1.0,
        });
    }

    let err = agg.aggregate(&mixed).unwrap_err();
    assert!(matches!(
        err,
        PrivacyEnvelopeError::PoisoningThresholdBreached { .. }
    ));
}

#[test]
fn non_finite_and_out_of_range_submissions_fail_closed() {
    let agg = RobustAggregator::new(RobustAggregationPolicy::default()).expect("valid policy");
    let mut subs = honest_cohort(4, 0.25);
    subs[0].value = f64::NAN;
    assert!(matches!(
        agg.aggregate(&subs),
        Err(PrivacyEnvelopeError::InvalidInput { .. })
    ));

    subs[0].value = 1.5;
    assert!(matches!(
        agg.aggregate(&subs),
        Err(PrivacyEnvelopeError::InvalidInput { .. })
    ));
}

#[test]
fn committed_poisoning_resilience_results_artifact_matches_policy() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.19/atc_poisoning_resilience_results.json");
    let text =
        std::fs::read_to_string(&path).expect("poisoning resilience results artifact exists");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(doc["bead_id"], "bd-2ozr");
    assert_eq!(doc["verdict"], "PASS");
    let scenarios = doc["scenarios"].as_array().expect("scenarios array");
    assert!(scenarios.len() >= 4);
    assert!(
        scenarios
            .iter()
            .any(|s| s["scenario"] == "byzantine_threshold_breach_40pct"
                && s["fail_closed_halted"] == true)
    );
}
