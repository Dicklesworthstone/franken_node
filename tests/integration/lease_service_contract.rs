//! Integration tests for bd-bq6y: Generic lease service.
//!
//! Verifies deterministic expiry, renewal semantics, stale rejection,
//! and purpose enforcement.

use frankenengine_node::connector::lease_service::*;

#[test]
fn inv_ls_expiry_deterministic() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::Operation, 60, 100, "tr", "ts")
        .unwrap();
    // INV-LS-EXPIRY grants exactly 60 seconds, [100, 160).
    assert!(!lease.is_expired(159));
    assert_eq!(lease.remaining(159), 1);
    assert!(lease.is_expired(160));
    assert_eq!(lease.remaining(160), 0);
    assert!(lease.is_expired(161));
    assert_eq!(svc.active_count(159), 1);
    assert_eq!(svc.active_count(160), 0);
    let err = svc
        .use_lease(&lease.lease_id, LeasePurpose::Operation, 160, "tr2", "ts2")
        .unwrap_err();
    assert_eq!(err.code(), "LS_STALE_USE");
}

#[test]
fn inv_ls_renewal_active_only() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::StateWrite, 60, 100, "tr", "ts")
        .unwrap();
    let renewed = svc.renew(&lease.lease_id, 150, "tr2", "ts2").unwrap();
    assert_eq!(renewed.granted_at, 100);
    assert_eq!(renewed.renewed_at, 150);
    assert!(renewed.is_active(200));
    assert_eq!(renewed.remaining(209), 1);
    for now in [210, 300] {
        let err = svc.renew(&lease.lease_id, now, "tr3", "ts3").unwrap_err();
        assert_eq!(err.code(), "LS_EXPIRED", "INV-LS-RENEWAL");
        assert_eq!(svc.get(&lease.lease_id).unwrap().renewed_at, 150);
    }
}

#[test]
fn inv_ls_stale_reject_expired() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::Operation, 60, 100, "tr", "ts")
        .unwrap();
    let err = svc
        .use_lease(&lease.lease_id, LeasePurpose::Operation, 200, "tr2", "ts2")
        .unwrap_err();
    assert_eq!(err.code(), "LS_STALE_USE", "INV-LS-STALE-REJECT violated");
    let decision = svc.decisions.last().unwrap();
    assert!(!decision.allowed);
    assert_eq!(decision.reason, "lease expired");
    assert_eq!(decision.lease_id, lease.lease_id);
}

#[test]
fn inv_ls_stale_reject_revoked() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::Operation, 60, 100, "tr", "ts")
        .unwrap();
    svc.revoke(&lease.lease_id, "tr", "ts").unwrap();
    let err = svc
        .use_lease(&lease.lease_id, LeasePurpose::Operation, 110, "tr2", "ts2")
        .unwrap_err();
    assert_eq!(err.code(), "LS_STALE_USE", "INV-LS-STALE-REJECT");
    let decision = svc.decisions.last().unwrap();
    assert!(!decision.allowed);
    assert_eq!(decision.reason, "lease revoked");
    assert_eq!(decision.lease_id, lease.lease_id);
    let renewal = svc.renew(&lease.lease_id, 111, "tr3", "ts3").unwrap_err();
    assert_eq!(renewal.code(), "LS_ALREADY_REVOKED");
    assert_eq!(svc.active_count(111), 0);
}

#[test]
fn inv_ls_purpose_enforced() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::Operation, 60, 100, "tr", "ts")
        .unwrap();
    let err = svc
        .use_lease(
            &lease.lease_id,
            LeasePurpose::MigrationHandoff,
            110,
            "tr2",
            "ts2",
        )
        .unwrap_err();
    assert_eq!(err.code(), "LS_PURPOSE_MISMATCH", "INV-LS-PURPOSE violated");
    assert_eq!(
        err,
        LeaseError::PurposeMismatch {
            lease_id: lease.lease_id.clone(),
            expected: "MigrationHandoff".into(),
            actual: "Operation".into(),
        }
    );
    assert!(!svc.decisions.last().unwrap().allowed);
    let retry = svc
        .use_lease(&lease.lease_id, LeasePurpose::Operation, 111, "tr3", "ts3")
        .unwrap();
    assert!(retry.allowed);
}

#[test]
fn all_three_purposes_supported() {
    let mut svc = LeaseService::new();
    let purposes = [
        LeasePurpose::Operation,
        LeasePurpose::StateWrite,
        LeasePurpose::MigrationHandoff,
    ];
    let leases = purposes.map(|purpose| svc.grant("h", purpose, 60, 100, "tr", "ts").unwrap());
    assert_eq!(svc.active_count(110), 3);
    for (lease, purpose) in leases.iter().zip(purposes) {
        assert_eq!(lease.purpose, purpose);
        let decision = svc
            .use_lease(&lease.lease_id, purpose, 110, "tr", "ts")
            .unwrap();
        assert!(decision.allowed);
        assert_eq!(decision.lease_id, lease.lease_id);
    }
}

#[test]
fn audit_trail_complete() {
    let mut svc = LeaseService::new();
    let lease = svc
        .grant("h", LeasePurpose::Operation, 60, 100, "tr", "ts")
        .unwrap();
    svc.use_lease(&lease.lease_id, LeasePurpose::Operation, 110, "tr2", "ts2")
        .unwrap();
    svc.revoke(&lease.lease_id, "tr3", "ts3").unwrap();
    assert_eq!(svc.decisions.len(), 3);
    let expected = [
        ("grant", "tr", "ts", "granted Operation lease to h"),
        ("use", "tr2", "ts2", "lease valid"),
        ("revoke", "tr3", "ts3", "revoked"),
    ];
    for (decision, (action, trace, timestamp, reason)) in svc.decisions.iter().zip(expected) {
        assert_eq!(decision.lease_id, lease.lease_id);
        assert_eq!(decision.action, action);
        assert!(decision.allowed);
        assert_eq!(decision.trace_id, trace);
        assert_eq!(decision.timestamp, timestamp);
        assert_eq!(decision.reason, reason);
    }
}
