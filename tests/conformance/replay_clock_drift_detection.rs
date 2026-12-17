//! Clock effects are part of the trace commitment. A changed sample always
//! changes the effect digest. Only drift above one second merits a separate
//! ERR_REPLAY_CLOCK_DRIFT diagnostic.

use chrono::{TimeDelta, TimeZone, Utc};
use frankenengine_node::replay::time_travel_engine::{
    DivergenceKind, EnvironmentSnapshot, ReplayEngine, ReplayVerdict, SideEffect, TimeTravelError,
    TraceBuilder, TraceStep, WorkflowTrace, error_codes, event_codes,
};
use std::collections::BTreeMap;

const START: u64 = 1_704_067_200_000_000_000;
const SECOND: u64 = 1_000_000_000;

fn clock(ns: u64) -> SideEffect {
    SideEffect::new("clock_read", ns.to_le_bytes().to_vec())
}

// The input specifies a delay. The recorded end of the wait is an independent
// observation, so replay can discover a late wakeup even if the start matches.
fn capture(waits: &[(u64, u64)]) -> WorkflowTrace {
    let env = EnvironmentSnapshot::new(START, BTreeMap::new(), "linux", "1.0.0");
    let mut builder = TraceBuilder::new("waits", "scheduler", env);
    for (index, &(delay, observed)) in waits.iter().enumerate() {
        let seq = u64::try_from(index).unwrap();
        let effects = vec![
            clock(START + seq * SECOND),
            SideEffect::new("wake", vec![1]),
            clock(observed),
        ];
        assert_eq!(
            builder.record_step(
                delay.to_le_bytes().to_vec(),
                seq.to_le_bytes().to_vec(),
                effects,
                observed,
            ),
            seq
        );
    }
    builder.build().unwrap().0
}

fn replay_wait(step: &TraceStep, env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
    let delay = u64::from_le_bytes(step.input.as_slice().try_into().unwrap());
    let start = env.clock_seed_ns + step.seq * SECOND;
    let effects = vec![
        clock(start),
        SideEffect::new("wake", vec![1]),
        clock(start + delay),
    ];
    (step.seq.to_le_bytes().to_vec(), effects)
}

fn registered(trace: WorkflowTrace) -> ReplayEngine {
    let mut engine = ReplayEngine::new();
    engine.register_trace(trace).unwrap();
    engine
}

#[test]
fn basic_replay_without_clock_drift() {
    let trace = capture(&[
        (0, START),
        (1, START + SECOND + 1),
        (1_000, START + 2 * SECOND + 1_000),
        (SECOND, START + 4 * SECOND),
    ]);
    let mut engine = registered(trace);
    let result = engine.replay("waits", replay_wait).unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Identical);
    assert!(result.divergences.is_empty());
    assert_eq!(result.steps_replayed, 4);
    assert_eq!(result.replay_duration_ns, START + 4 * SECOND);
    let events: Vec<_> = engine
        .audit_log()
        .iter()
        .map(|e| e.event_code.as_str())
        .collect();
    assert_eq!(
        events,
        [
            "TTR-004", "TTR-005", "TTR-005", "TTR-005", "TTR-005", "TTR-007"
        ]
    );
}

#[test]
fn test_clock_drift_detection_with_custom_replay() {
    let mut engine = registered(capture(&[(0, START), (7, START + 11 * SECOND + 7)]));
    let result = engine.replay("waits", replay_wait).unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
    assert_eq!(result.divergences.len(), 2, "{:?}", result.divergences);
    let drift = &result.divergences[0];
    let effects = &result.divergences[1];
    assert_eq!((drift.step_seq, effects.step_seq), (1, 1));
    assert_eq!(
        drift.kind,
        DivergenceKind::ClockDrift {
            expected_ns: START + 11 * SECOND + 7,
            actual_ns: START + SECOND + 7,
            drift_ns: 10 * SECOND,
            tolerance_ns: SECOND,
        }
    );
    assert_eq!(effects.kind, DivergenceKind::SideEffectMismatch);
    assert_ne!(effects.actual_digest, effects.expected_digest);
    assert!(
        drift
            .explanation
            .contains(error_codes::ERR_REPLAY_CLOCK_DRIFT)
    );
    let log = engine.audit_log();
    assert_eq!(log.len(), 5);
    assert_eq!(log[2].event_code, event_codes::TTR_006);
    assert_eq!(log[2].detail, drift.explanation);
    assert_eq!(log[2].timestamp_ns, START + 11 * SECOND + 7);
    assert_eq!(log[3].detail, effects.explanation);
}

#[test]
fn monotonic_timestamp_validation() {
    // Concurrent waits can finish out of order. Sequence numbers govern
    // playback, and the maximum supplied timestamp determines duration.
    let trace = capture(&[(2 * SECOND, START + 2 * SECOND), (0, START + SECOND)]);
    let result = registered(trace.clone())
        .replay("waits", replay_wait)
        .unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Identical);
    assert_eq!(result.replay_duration_ns, START + 2 * SECOND);

    let mut edited = trace.clone();
    edited.steps[1].timestamp_ns += 1;
    assert!(matches!(
        ReplayEngine::new().register_trace(edited),
        Err(TimeTravelError::DigestMismatch { .. })
    ));
    let mut reordered = trace;
    reordered.steps.swap(0, 1);
    assert!(matches!(
        ReplayEngine::new().register_trace(reordered.with_canonical_digest()),
        Err(TimeTravelError::SequenceGap {
            expected: 0,
            found: 1,
            ..
        })
    ));
}

#[test]
fn deterministic_clock_integration_demo() {
    let start = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap();
    let wake = start + TimeDelta::seconds(1);
    let observed = u64::try_from(wake.timestamp_nanos_opt().unwrap()).unwrap();
    let trace = capture(&[(SECOND, observed)]);
    let encoded = serde_json::to_vec(&trace).unwrap();
    let mut engine = registered(serde_json::from_slice(&encoded).unwrap());
    let first = engine.replay("waits", replay_wait).unwrap();
    assert_eq!(first.verdict, ReplayVerdict::Identical);
    assert_eq!(first.replay_duration_ns, START + SECOND);
    let second = engine.replay("waits", replay_wait).unwrap();
    assert_eq!(
        serde_json::to_vec(&second).unwrap(),
        serde_json::to_vec(&first).unwrap()
    );
}

#[test]
fn test_timestamp_precision_boundary_conditions() {
    for delta in [1, 1_000, 1_000_000, SECOND - 1, SECOND, SECOND + 1] {
        for (delay, observed) in [(0, START + delta), (delta, START)] {
            let mut engine = registered(capture(&[(delay, observed)]));
            let result = engine.replay("waits", replay_wait).unwrap();
            assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
            let mut expected = Vec::new();
            if delta > SECOND {
                expected.push(DivergenceKind::ClockDrift {
                    expected_ns: observed,
                    actual_ns: START + delay,
                    drift_ns: delta,
                    tolerance_ns: SECOND,
                });
            }
            expected.push(DivergenceKind::SideEffectMismatch);
            let kinds: Vec<_> = result.divergences.into_iter().map(|d| d.kind).collect();
            assert_eq!(kinds, expected, "delay={delay}, observed={observed}");
        }
    }
}

#[test]
fn clock_drift_invariant_documentation_test() {
    // Malformed reads still occupy a slot. Skipping one before pairing would
    // compare the *second* recorded read with the *first* replayed read.
    for width in [0, 7, 9] {
        let mut trace = capture(&[(3 * SECOND, START + 3 * SECOND)]);
        trace.steps[0].side_effects[0] = SideEffect::new("clock_read", vec![0; width]);
        let mut engine = registered(trace.with_canonical_digest());
        let result = engine.replay("waits", replay_wait).unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(result.divergences.len(), 1);
        assert_eq!(
            result.divergences[0].kind,
            DivergenceKind::SideEffectMismatch
        );

        let result = engine
            .replay("waits", |_, _| {
                (
                    b"unexpected".to_vec(),
                    vec![clock(START), clock(START + 9 * SECOND)],
                )
            })
            .unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(result.divergences.len(), 2);
        assert_eq!(
            result.divergences[0].kind,
            DivergenceKind::ClockDrift {
                expected_ns: START + 3 * SECOND,
                actual_ns: START + 9 * SECOND,
                drift_ns: 6 * SECOND,
                tolerance_ns: SECOND,
            }
        );
        let both = &result.divergences[1];
        assert_eq!(both.kind, DivergenceKind::FullMismatch);
        // Independent SHA-256 of replay_step_output_v1: || le64(len) || bytes.
        assert_eq!(
            both.expected_digest,
            "aa9f6ab7aea57e667cefa8cfe1484f74babe480b6d3b98532e8d845c50f9c5b1"
        );
        assert_eq!(
            both.actual_digest,
            "7343c49e6b908c0e00e5f970afcb0a98047c9870e2cdbce7679c18dc79c51587"
        );
    }
}
