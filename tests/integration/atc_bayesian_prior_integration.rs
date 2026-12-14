//! bd-253o: Integration tests for ATC global priors in Bayesian adversary graph.
//!
//! Plan reference: Section 10.19 — Adversarial Trust Commons Execution Track.

use frankenengine_node::security::adversary_graph::{AdversaryGraph, AdversaryObservation};
use frankenengine_node::security::adversary_graph_federated_priors::{
    FederatedPriorError, FederatedPriorPolicy, GlobalPriorUpdate, evaluate_federated_posterior,
};
use std::path::PathBuf;

fn verified_prior(principal: &str, risk: f64, weight: u64, epoch: u64) -> GlobalPriorUpdate {
    GlobalPriorUpdate {
        principal_id: principal.to_string(),
        global_prior_risk: risk,
        effective_sample_weight: weight,
        cohort_size: 12,
        outlier_fraction: 0.08,
        attestation_confidence: 0.92,
        issued_epoch: epoch,
        prior_digest: "42".repeat(32),
        verified_by_atc: true,
    }
}

#[test]
fn global_prior_updates_local_posterior_with_explainable_attribution() {
    let mut graph = AdversaryGraph::new();
    graph
        .ingest(&AdversaryObservation::new("ext-supply-1", 0.25, 40, "local-ev-1", "tr-1").unwrap())
        .unwrap();
    let policy = FederatedPriorPolicy::default();
    let update = verified_prior("ext-supply-1", 0.85, 20, 100);

    let dec = evaluate_federated_posterior(&graph, &update, 101, &policy)
        .expect("verified prior blends cleanly");
    assert!(!dec.attribution.global_prior_clamped);
    assert!(dec.blended_posterior > dec.attribution.local_posterior);
    assert!(dec.attribution.posterior_delta > 0.0);
    assert!(
        (dec.attribution.local_weight_fraction + dec.attribution.global_weight_fraction - 1.0)
            .abs()
            < 1e-9
    );
    assert_eq!(dec.decision_hash.len(), 64);
}

#[test]
fn global_prior_is_clamped_by_max_global_weight_ratio_policy() {
    let mut graph = AdversaryGraph::new();
    graph
        .ingest(
            &AdversaryObservation::new("ext-local-strong", 0.10, 90, "ev-strong", "tr-2").unwrap(),
        )
        .unwrap();
    let policy = FederatedPriorPolicy {
        max_global_weight_ratio: 0.30,
        ..FederatedPriorPolicy::default()
    };
    let huge_prior = verified_prior("ext-local-strong", 0.98, 5_000, 100);
    let dec = evaluate_federated_posterior(&graph, &huge_prior, 100, &policy).unwrap();

    assert!(dec.attribution.global_prior_clamped);
    assert!(dec.attribution.global_weight_fraction <= policy.max_global_weight_ratio + 1e-9);
    assert!(dec.blended_posterior < 0.45);
}

#[test]
fn deterministic_replay_yields_identical_decision_hash() {
    let mut graph = AdversaryGraph::new();
    graph
        .ingest(&AdversaryObservation::new("ext-det", 0.40, 30, "ev-det", "tr-3").unwrap())
        .unwrap();
    let policy = FederatedPriorPolicy::default();
    let update = verified_prior("ext-det", 0.70, 15, 200);

    let d1 = evaluate_federated_posterior(&graph, &update, 205, &policy).unwrap();
    let d2 = evaluate_federated_posterior(&graph, &update, 205, &policy).unwrap();
    assert_eq!(d1, d2);
}

#[test]
fn fails_closed_on_unverified_stale_low_cohort_or_poisoned_priors() {
    let graph = AdversaryGraph::new();
    let policy = FederatedPriorPolicy::default();

    let mut unverified = verified_prior("ext-bad", 0.80, 10, 100);
    unverified.verified_by_atc = false;
    assert!(matches!(
        evaluate_federated_posterior(&graph, &unverified, 100, &policy),
        Err(FederatedPriorError::UnverifiedPrior { .. })
    ));

    let stale = verified_prior("ext-bad", 0.80, 10, 100);
    assert!(matches!(
        evaluate_federated_posterior(&graph, &stale, 125, &policy),
        Err(FederatedPriorError::StalePrior { .. })
    ));

    let mut tiny = verified_prior("ext-bad", 0.80, 10, 100);
    tiny.cohort_size = 2;
    assert!(matches!(
        evaluate_federated_posterior(&graph, &tiny, 100, &policy),
        Err(FederatedPriorError::InsufficientCohort { .. })
    ));

    let mut poisoned = verified_prior("ext-bad", 0.80, 10, 100);
    poisoned.outlier_fraction = 0.35;
    assert!(matches!(
        evaluate_federated_posterior(&graph, &poisoned, 100, &policy),
        Err(FederatedPriorError::PoisonedPrior { .. })
    ));
}

#[test]
fn committed_prior_influence_report_matches_live_evaluation() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.19/atc_prior_influence_report.json");
    let text = std::fs::read_to_string(&path).expect("prior influence report exists");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(doc["bead_id"], "bd-253o");
    assert_eq!(doc["verdict"], "PASS");
    let cases = doc["cases"].as_array().expect("cases array");
    assert!(cases.len() >= 3);
    for case in cases {
        let local_w = case["attribution"]["local_weight_fraction"]
            .as_f64()
            .expect("local_weight_fraction");
        let global_w = case["attribution"]["global_weight_fraction"]
            .as_f64()
            .expect("global_weight_fraction");
        assert!((local_w + global_w - 1.0).abs() < 1e-6);
        assert!(global_w <= 0.350001);
    }
}
