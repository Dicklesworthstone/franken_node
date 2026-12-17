//! Integration tests for bd-2k74: Per-peer admission budget enforcement.

use frankenengine_node::connector::admission_budget::{
    AdmissionBudget, AdmissionBudgetTracker, AdmissionError, AdmissionRequest, BudgetDimension,
    check_admission_stateless,
};

fn budget() -> AdmissionBudget {
    AdmissionBudget {
        max_bytes: 10_000,
        max_symbols: 5_000,
        max_failed_auth: 3,
        max_inflight_decode: 5,
        max_decode_cpu_ms: 3_000,
    }
}

fn request(peer: &str, bytes: u64, symbols: u64, cpu: u64) -> AdmissionRequest {
    AdmissionRequest {
        peer_id: peer.into(),
        bytes_requested: bytes,
        symbols_requested: symbols,
        decode_cpu_estimate_ms: cpu,
    }
}

#[test]
fn inv_pab_enforced() {
    let mut tracker = AdmissionBudgetTracker::new(budget()).expect("valid budget");
    let req = request("p1", 100, 50, 200);
    let (verdict, records) = tracker.check_admission(&req, "tr", "ts");
    assert!(verdict.admitted);
    let dims: Vec<_> = records.iter().map(|r| r.dimension.as_str()).collect();
    assert_eq!(
        dims,
        [
            "bytes",
            "symbols",
            "failed_auth",
            "inflight_decode",
            "decode_cpu",
        ],
        "INV-PAB-ENFORCED: every dimension must be checked once"
    );

    // At the failed-auth limit the peer can still use a free decode slot.
    for _ in 0..3 {
        tracker.record_failed_auth("p1").expect("within limit");
    }
    for _ in 0..5 {
        tracker.record_decode_start("p1").expect("available slot");
    }
    let (busy, _) = tracker.admit(&req, "tr", "ts");
    assert!(!busy.admitted);
    assert_eq!(busy.violated_dimensions, [BudgetDimension::InflightDecode]);
    tracker.record_decode_complete("p1");
    assert!(tracker.admit(&req, "tr", "ts").0.admitted);
    assert_eq!(
        tracker.record_failed_auth("p1"),
        Err(AdmissionError::AuthExceeded {
            peer_id: "p1".into(),
            count: 4,
            limit: 3,
        })
    );
    let (blocked, _) = tracker.admit(&req, "tr", "ts");
    assert!(!blocked.admitted);
    assert_eq!(blocked.violated_dimensions, [BudgetDimension::FailedAuth]);
    assert_eq!(tracker.get_usage("p1").bytes_used, 100);
    let other_peer = request("p2", 100, 50, 200);
    assert!(tracker.admit(&other_peer, "tr", "ts").0.admitted);
}

#[test]
fn inv_pab_bounded() {
    let mut tracker = AdmissionBudgetTracker::new(budget()).expect("valid budget");
    // Peer exceeds bytes → rejected before processing
    let req = request("p1", 10_001, 0, 0);
    let (verdict, _) = tracker.admit(&req, "tr", "ts");
    assert!(
        !verdict.admitted,
        "INV-PAB-BOUNDED: should reject over-budget"
    );
    assert_eq!(verdict.violated_dimensions, [BudgetDimension::Bytes]);
    // Usage should NOT have been updated
    let usage = tracker.get_usage("p1");
    assert_eq!(
        usage.bytes_used, 0,
        "INV-PAB-BOUNDED: rejected request must not update usage"
    );
    assert!(tracker.snapshot().is_empty());
}

#[test]
fn inv_pab_bounded_at_u64_max() {
    let limits = AdmissionBudget {
        max_bytes: u64::MAX,
        max_symbols: u64::MAX,
        max_decode_cpu_ms: u64::MAX,
        ..budget()
    };
    let mut tracker = AdmissionBudgetTracker::new(limits).expect("maximum budget");
    let almost = u64::MAX - 1;
    let preload = request("p1", almost, almost, almost);
    assert!(tracker.admit(&preload, "tr", "ts").0.admitted);

    let last = request("p1", 1, 1, 1);
    let (exact, charged) = tracker.admit(&last, "tr", "ts");
    assert!(exact.admitted);
    assert!(exact.violated_dimensions.is_empty());
    assert_eq!(charged.len(), 5);
    assert!(charged.iter().all(|record| record.verdict == "PASS"));

    let (over, records) = tracker.admit(&last, "tr", "ts");
    assert!(
        !over.admitted,
        "saturated counters must not admit another unit"
    );
    assert_eq!(
        over.violated_dimensions,
        [
            BudgetDimension::Bytes,
            BudgetDimension::Symbols,
            BudgetDimension::DecodeCpu,
        ]
    );
    assert_eq!(records.len(), 5);
    let failed: Vec<_> = records
        .iter()
        .filter(|record| record.verdict == "FAIL")
        .map(|record| {
            assert_eq!(record.usage_before, u64::MAX);
            assert_eq!(record.requested, 1);
            assert_eq!(record.limit, u64::MAX);
            record.dimension.as_str()
        })
        .collect();
    assert_eq!(failed, ["bytes", "symbols", "decode_cpu"]);
    assert_eq!(over.remaining.bytes_remaining, 0);
    assert_eq!(over.remaining.symbols_remaining, 0);
    assert_eq!(over.remaining.decode_cpu_remaining, 0);
    let usage = tracker.get_usage("p1");
    assert_eq!(usage.bytes_used, u64::MAX);
    assert_eq!(usage.symbols_used, u64::MAX);
    assert_eq!(usage.decode_cpu_ms, u64::MAX);
}

#[test]
fn inv_pab_auditable() {
    let tracker = AdmissionBudgetTracker::new(budget()).expect("valid budget");
    let req = request("p1", 100, 50, 200);
    let (verdict, records) = tracker.check_admission(&req, "trace-abc", "2026-01-01");
    assert_eq!(verdict.trace_id, "trace-abc");
    assert_eq!(verdict.peer_id, "p1");
    assert!(verdict.admitted);
    assert_eq!(records.len(), 5);
    let expected = [
        ("bytes", 100, 10_000),
        ("symbols", 50, 5_000),
        ("failed_auth", 0, 3),
        ("inflight_decode", 1, 5),
        ("decode_cpu", 200, 3_000),
    ];
    for (r, (dimension, requested, limit)) in records.iter().zip(expected) {
        assert_eq!(r.peer_id, "p1");
        assert_eq!(r.timestamp, "2026-01-01");
        assert_eq!(r.dimension, dimension, "INV-PAB-AUDITABLE: wrong label");
        assert_eq!(r.usage_before, 0);
        assert_eq!(r.requested, requested);
        assert_eq!(r.limit, limit);
        assert_eq!(r.verdict, "PASS");
    }
}

#[test]
fn inv_pab_deterministic() {
    let mut tracker = AdmissionBudgetTracker::new(budget()).expect("valid budget");
    let first = request("p1", 9_900, 4_951, 2_800);
    assert!(tracker.admit(&first, "tr", "ts").0.admitted);
    let req = request("p1", 100, 50, 200);
    let (v1, r1) = tracker.check_admission(&req, "tr", "ts");
    let (v2, r2) = tracker.check_admission(&req, "tr", "ts");
    let (replay, records) =
        check_admission_stateless(&req, &tracker.get_usage("p1"), &budget(), "tr", "ts")
            .expect("replay saved usage");
    assert!(!v1.admitted);
    assert_eq!(v1.violated_dimensions, [BudgetDimension::Symbols]);
    assert_eq!(v1.admitted, v2.admitted, "INV-PAB-DETERMINISTIC violated");
    assert_eq!(v1.violated_dimensions, v2.violated_dimensions);
    assert!(!replay.admitted);
    assert_eq!(replay.violated_dimensions, v1.violated_dimensions);
    assert_eq!(records.len(), 5);
    assert_eq!(records[1].usage_before, 4_951);
    assert_eq!(records[1].requested, 50);
    assert_eq!(records[1].verdict, "FAIL");
    assert_eq!(r1.len(), 5);
    assert_eq!(r2.len(), 5);
    for (a, b) in r1.iter().zip(r2.iter()) {
        assert_eq!(a.dimension, b.dimension);
        assert_eq!(a.verdict, b.verdict);
        assert_eq!(a.usage_before, b.usage_before);
        assert_eq!(a.requested, b.requested);
        assert_eq!(a.limit, b.limit);
    }
}
