//! bd-1eot: Integration latency, privacy, and signature tests for ATC urgent routing.
//!
//! Plan reference: Section 10.19 — Adversarial Trust Commons Execution Track.

#![cfg(feature = "advanced-features")]

use ed25519_dalek::SigningKey;
use frankenengine_node::federation::atc_secure_aggregation::{
    PrivacyEnvelopeError, UrgentRoutingPolicy, UrgentSeverity, UrgentSignalEnvelope,
    UrgentSignalRouter,
};
use frankenengine_node::federation::atc_signal_extractor::SignalKind;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

fn sample_urgent_envelope(kind: SignalKind, signal_id: &str) -> UrgentSignalEnvelope {
    UrgentSignalEnvelope {
        signal_id: signal_id.to_string(),
        kind,
        severity: UrgentSeverity::Critical,
        indicator_hash: "ab".repeat(32),
        source_epoch: 1026,
        expires_at_epoch: 1032,
        sanitized_metadata: BTreeMap::from([
            ("reason_code".to_string(), "signature_mismatch".to_string()),
            ("subject_kind".to_string(), "connector".to_string()),
        ]),
        raw_fields_present: Vec::new(),
    }
}

#[test]
fn urgent_revocation_and_quarantine_route_within_slo_and_verify_signature() {
    let policy = UrgentRoutingPolicy::default();
    let router = UrgentSignalRouter::new(policy.clone());
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let vk = sk.verifying_key();

    for (idx, kind) in [SignalKind::RevocationHint, SignalKind::QuarantineEvent]
        .into_iter()
        .enumerate()
    {
        let env = sample_urgent_envelope(kind, &format!("urgent-sig-{idx:03}"));
        let t0 = Instant::now();
        let observed_ms = t0.elapsed().as_millis() as u64;
        let decision = router
            .route_and_sign(&env, 1027, observed_ms, &sk)
            .expect("urgent route within SLO");
        assert!(decision.within_slo);
        assert!(decision.privacy_envelope_verified);
        assert!(decision.routing_latency_ms <= policy.max_routing_slo_ms);
        UrgentSignalRouter::verify_route_decision(&decision, &vk).expect("valid Ed25519 signature");

        // Replay produces identical decision_id, canonical_hash, and signature
        let replayed = router
            .route_and_sign(&env, 1027, observed_ms, &sk)
            .expect("deterministic replay");
        assert_eq!(decision, replayed);
    }
}

#[test]
fn rejects_non_urgent_kinds_expired_signals_unredacted_fields_and_slo_breaches() {
    let router = UrgentSignalRouter::new(UrgentRoutingPolicy::default());
    let sk = SigningKey::from_bytes(&[0x44u8; 32]);

    // Routine anomaly does not bypass batch lane
    let non_urgent = sample_urgent_envelope(SignalKind::AnomalyObservation, "sig-non-urgent");
    assert!(matches!(
        router.route_and_sign(&non_urgent, 1027, 10, &sk),
        Err(PrivacyEnvelopeError::NonUrgentSignalKind { .. })
    ));

    // Expired revocation rejected
    let rev = sample_urgent_envelope(SignalKind::RevocationHint, "sig-expired");
    assert!(matches!(
        router.route_and_sign(&rev, 1032, 10, &sk),
        Err(PrivacyEnvelopeError::ExpiredSignal { .. })
    ));

    // Unredacted tenant_id rejected
    let mut leaky = rev.clone();
    leaky
        .sanitized_metadata
        .insert("tenant_id".to_string(), "acme-corp".to_string());
    assert!(matches!(
        router.route_and_sign(&leaky, 1027, 10, &sk),
        Err(PrivacyEnvelopeError::UnredactedPayloadRejected { .. })
    ));

    // SLO breach rejected fail-closed
    assert!(matches!(
        router.route_and_sign(&rev, 1027, 500, &sk),
        Err(PrivacyEnvelopeError::SloBreached { .. })
    ));
}

#[test]
fn tampered_route_decision_fails_ed25519_verification() {
    let router = UrgentSignalRouter::new(UrgentRoutingPolicy::default());
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = sk.verifying_key();
    let env = sample_urgent_envelope(SignalKind::QuarantineEvent, "sig-tamper");
    let mut decision = router.route_and_sign(&env, 1027, 15, &sk).unwrap();
    decision.severity = UrgentSeverity::High;
    assert!(matches!(
        UrgentSignalRouter::verify_route_decision(&decision, &vk),
        Err(PrivacyEnvelopeError::SignatureVerificationFailed { .. })
    ));
}

#[test]
fn committed_urgent_routing_telemetry_csv_meets_slo_and_privacy_contract() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.19/atc_urgent_routing_telemetry.csv");
    let text = std::fs::read_to_string(&path).expect("urgent routing telemetry CSV exists");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(lines.len() >= 5, "expected header + >=4 telemetry rows");
    assert_eq!(
        lines[0],
        "decision_id,signal_id,kind,severity,routing_latency_ms,slo_ms,within_slo,privacy_envelope_verified,signature_verified,target_zone_count"
    );
    for row in &lines[1..] {
        let cols: Vec<&str> = row.split(',').collect();
        assert_eq!(cols.len(), 10, "malformed csv row: {row}");
        let latency: u64 = cols[4].parse().expect("latency ms");
        let slo: u64 = cols[5].parse().expect("slo ms");
        assert!(latency <= slo, "telemetry row breached SLO: {row}");
        assert_eq!(cols[6], "true");
        assert_eq!(cols[7], "true");
        assert_eq!(cols[8], "true");
    }
}
