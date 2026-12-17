//! Integration tests for bd-3b8m: Anti-amplification response bounds.

use frankenengine_node::connector::anti_amplification::{
    AmplificationPolicy, BoundCheckRequest, BoundViolation, ResponseBound, check_response_bound,
    enforced_limit, run_adversarial_harness,
};

fn policy() -> AmplificationPolicy {
    AmplificationPolicy {
        max_response_ratio: 10.0,
        unauth_max_bytes: 1_000,
        auth_max_bytes: 10_000,
        max_items_per_response: 50,
    }
}

fn bound(bytes: u64, items: u32) -> ResponseBound {
    ResponseBound {
        max_bytes: bytes,
        max_items: items,
    }
}

fn req(
    id: &str,
    peer: &str,
    auth: bool,
    req_bytes: u64,
    decl_bytes: u64,
    actual: u64,
    items: u32,
) -> BoundCheckRequest {
    BoundCheckRequest {
        request_id: id.into(),
        peer_id: peer.into(),
        authenticated: auth,
        request_bytes: req_bytes,
        declared_bound: bound(decl_bytes, 50),
        actual_response_bytes: actual,
        actual_items: items,
    }
}

#[test]
fn inv_aar_bounded() {
    let r = req("r1", "p1", true, 100, 5_000, 6_000, 10);
    let (v, audit) = check_response_bound(&r, &policy(), "tr", "ts").expect("valid policy");
    assert!(
        !v.allowed,
        "INV-AAR-BOUNDED: response exceeding declared bound must be blocked"
    );
    assert_eq!(v.enforced_limit, 5_000);
    assert_eq!(
        v.violations,
        [
            BoundViolation::ResponseTooLarge {
                actual: 6_000,
                limit: 5_000,
            },
            BoundViolation::RatioExceeded {
                ratio: 60.0,
                max_ratio: 10.0,
            },
        ]
    );
    assert_eq!(audit.verdict, "BLOCK");

    // Isolate the byte bound while the ratio and item count remain legal.
    let oversize = req("r2", "p1", true, 600, 5_000, 5_001, 50);
    let (v, _) = check_response_bound(&oversize, &policy(), "tr", "ts").expect("valid policy");
    assert!(!v.allowed);
    assert_eq!(
        v.violations,
        [BoundViolation::ResponseTooLarge {
            actual: 5_001,
            limit: 5_000,
        }]
    );
}

#[test]
fn inv_aar_unauth_strict() {
    let p = policy();
    let unauth = enforced_limit(&p, &bound(50_000, 50), false);
    let auth = enforced_limit(&p, &bound(50_000, 50), true);
    assert_eq!((unauth, auth), (1_000, 10_000));
    assert!(
        unauth < auth,
        "INV-AAR-UNAUTH-STRICT: unauth limit must be stricter than auth"
    );

    // Unauth peer at auth-level bytes → blocked
    let mut r = req("r1", "p1", false, 100, 50_000, 5_000, 10);
    let (v, _) = check_response_bound(&r, &p, "tr", "ts").expect("valid policy");
    assert!(
        !v.allowed,
        "INV-AAR-UNAUTH-STRICT: unauth peer above strict limit must be blocked"
    );
    assert!(v.violations.contains(&BoundViolation::UnauthLimit {
        actual: 5_000,
        limit: 1_000,
    }));

    // Eliminate the ratio violation, then change only authentication.
    r.request_bytes = 500;
    let (blocked, audit) = check_response_bound(&r, &p, "tr", "ts").expect("valid policy");
    assert!(!blocked.allowed);
    assert_eq!(blocked.enforced_limit, unauth);
    assert_eq!(audit.verdict, "BLOCK");
    r.authenticated = true;
    let (allowed, audit) = check_response_bound(&r, &p, "tr", "ts").expect("valid policy");
    assert!(allowed.allowed);
    assert!(allowed.violations.is_empty());
    assert_eq!(allowed.enforced_limit, auth);
    assert_eq!(audit.verdict, "ALLOW");
}

#[test]
fn inv_aar_auditable() {
    let r = req("r1", "p1", true, 100, 5_000, 500, 10);
    let (v, audit) =
        check_response_bound(&r, &policy(), "trace-xyz", "2026-01-15").expect("valid policy");
    assert!(v.allowed);
    assert_eq!(v.trace_id, "trace-xyz");
    assert_eq!(audit.request_id, "r1");
    assert_eq!(audit.peer_id, "p1");
    assert_eq!(audit.timestamp, "2026-01-15");
    assert!(audit.authenticated);
    assert_eq!(audit.declared_bound_bytes, 5_000);
    assert_eq!(audit.enforced_limit, 5_000);
    assert_eq!(audit.actual_bytes, 500);
    assert_eq!(audit.ratio.to_bits(), 5.0_f64.to_bits());
    assert_eq!(audit.verdict, "ALLOW", "INV-AAR-AUDITABLE: wrong verdict");
}

#[test]
fn inv_aar_deterministic() {
    let requests = [
        req("r1", "p1", true, 100, 5_000, 500, 10),
        req("r2", "p1", true, 100, 5_000, 500, 51),
        req("r3", "p2", false, 100, 5_000, 1_000, 50),
    ];
    let batch = run_adversarial_harness(&requests, &policy(), "tr", "ts").expect("valid batch");
    assert_eq!(batch.len(), requests.len());
    assert_eq!(
        batch[1].0.violations,
        [BoundViolation::ItemsExceeded {
            actual: 51,
            limit: 50,
        }]
    );
    for (request, (v1, a1)) in requests.iter().zip(batch) {
        let (v2, a2) = check_response_bound(request, &policy(), "tr", "ts").expect("valid policy");
        assert_eq!(v1.request_id, request.request_id);
        assert_eq!(a1.request_id, request.request_id);
        assert_eq!(v1.allowed, request.actual_items <= 50);
        assert_eq!(v1.allowed, v2.allowed, "INV-AAR-DETERMINISTIC");
        assert_eq!(v1.enforced_limit, v2.enforced_limit);
        assert_eq!(v1.violations, v2.violations);
        assert_eq!(a1.verdict, a2.verdict);
        assert_eq!(a1.ratio.to_bits(), a2.ratio.to_bits());
    }
}
