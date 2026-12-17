//! Integration tests for bd-3tzl: Bounded parser guardrails.

use frankenengine_node::connector::frame_parser::{
    FrameInput, GuardrailViolation, ParserConfig, ParserError, check_batch, check_frame,
};

fn config() -> ParserConfig {
    ParserConfig {
        max_frame_bytes: 1_000,
        max_nesting_depth: 10,
        max_decode_cpu_ms: 50,
    }
}

fn frame(id: &str, bytes: u64, depth: u32, cpu: u64) -> FrameInput {
    FrameInput {
        frame_id: id.into(),
        raw_bytes_len: bytes,
        nesting_depth: depth,
        decode_cpu_ms: cpu,
    }
}

#[test]
fn inv_bpg_size_bounded() {
    for bytes in [1_000, 1_001, u64::MAX] {
        let f = frame("f1", bytes, 5, 20);
        let (v, audit) = check_frame(&f, &config(), "ts").expect("valid config");
        assert!(!v.allowed, "INV-BPG-SIZE-BOUNDED");
        assert_eq!(
            v.violations,
            [GuardrailViolation::SizeExceeded {
                actual: bytes,
                limit: 1_000,
            }]
        );
        assert_eq!(v.resource_usage.bytes_parsed, bytes);
        assert_eq!(audit.size, bytes);
        assert_eq!(audit.verdict, "BLOCK");
    }
}

#[test]
fn inv_bpg_depth_bounded() {
    for depth in [10, 11, u32::MAX] {
        let f = frame("f1", 500, depth, 20);
        let (v, audit) = check_frame(&f, &config(), "ts").expect("valid config");
        assert!(!v.allowed, "INV-BPG-DEPTH-BOUNDED");
        assert_eq!(
            v.violations,
            [GuardrailViolation::DepthExceeded {
                actual: depth,
                limit: 10,
            }]
        );
        assert_eq!(v.resource_usage.nesting_depth, depth);
        assert_eq!(audit.depth, depth);
        assert_eq!(audit.verdict, "BLOCK");
    }
}

#[test]
fn inv_bpg_cpu_bounded() {
    for cpu in [50, 51, u64::MAX] {
        let f = frame("f1", 500, 5, cpu);
        let (v, audit) = check_frame(&f, &config(), "ts").expect("valid config");
        assert!(!v.allowed, "INV-BPG-CPU-BOUNDED");
        assert_eq!(
            v.violations,
            [GuardrailViolation::CpuExceeded {
                actual: cpu,
                limit: 50,
            }]
        );
        assert_eq!(v.resource_usage.cpu_ms, cpu);
        assert_eq!(audit.cpu_used, cpu);
        assert_eq!(audit.verdict, "BLOCK");
    }
}

#[test]
fn inv_bpg_auditable() {
    let frames = [
        frame("f1", 500, 5, 20),
        frame("blocked", 1_000, 10, 50),
        frame("below", 999, 9, 49),
    ];
    let rows = check_batch(&frames, &config(), "2026-01-01").expect("valid batch");
    assert_eq!(rows.len(), frames.len());
    let (first, audit) = &rows[0];
    assert!(first.allowed);
    assert_eq!(audit.frame_id, "f1");
    assert_eq!(audit.timestamp, "2026-01-01");
    assert_eq!(audit.verdict, "ALLOW", "INV-BPG-AUDITABLE: wrong verdict");
    assert_eq!(audit.size_limit, 1_000);
    assert_eq!(audit.depth_limit, 10);
    assert_eq!(audit.cpu_limit, 50);
    assert_eq!((audit.size, audit.depth, audit.cpu_used), (500, 5, 20));
    let (blocked, audit) = &rows[1];
    assert_eq!(blocked.frame_id, "blocked");
    assert!(!blocked.allowed);
    assert_eq!(audit.verdict, "BLOCK");
    assert_eq!(
        blocked.violations,
        [
            GuardrailViolation::SizeExceeded {
                actual: 1_000,
                limit: 1_000,
            },
            GuardrailViolation::DepthExceeded {
                actual: 10,
                limit: 10,
            },
            GuardrailViolation::CpuExceeded {
                actual: 50,
                limit: 50,
            },
        ]
    );
    let (below, audit) = &rows[2];
    assert_eq!(audit.frame_id, "below");
    assert!(below.allowed);
    assert!(below.violations.is_empty());
    assert_eq!(audit.verdict, "ALLOW");

    let malformed = [frames[0].clone(), frame("bad\0id", 1, 1, 1)];
    let err = check_batch(&malformed, &config(), "ts").expect_err("malformed batch");
    assert!(matches!(
        err,
        ParserError::MalformedFrame { frame_id, reason }
            if frame_id == "(invalid)" && reason.contains("NUL")
    ));
}
