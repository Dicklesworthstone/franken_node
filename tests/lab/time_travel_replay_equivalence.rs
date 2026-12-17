//! bd-1xbc: Conformance tests for deterministic time-travel capture/replay.
//!
//! Validates that the replay engine produces byte-for-byte equivalent control
//! decisions under the same seed/input, supports stepwise navigation, and
//! provides structured divergence explanations.

use frankenengine_node::replay::time_travel_engine::{
    DivergenceKind, EnvironmentSnapshot, ReplayEngine, ReplayVerdict, SideEffect, TimeTravelError,
    TraceBuilder, TraceStep, WorkflowTrace,
};
use std::collections::BTreeMap;

fn demo_env() -> EnvironmentSnapshot {
    EnvironmentSnapshot::new(
        1_000_000,
        BTreeMap::from([("FRANKEN_NODE_PROFILE".to_string(), "balanced".to_string())]),
        "linux-x86_64",
        "0.1.0",
    )
}

// Opening stock, requested units and independently recorded remaining stock.
fn capture(id: &str, count: usize) -> WorkflowTrace {
    let rows = [
        (20, 3, 17),
        (17, 0, 17),
        (17, 5, 12),
        (12, 12, 0),
        (0, 0, 0),
        (100, 25, 75),
        (75, 4, 71),
        (71, 23, 48),
        (48, 47, 1),
        (1, 1, 0),
    ];
    let mut builder = TraceBuilder::new(id, "fulfilment", demo_env());
    for (index, &(opening, units, remaining)) in rows[..count].iter().enumerate() {
        builder.record_step(
            vec![opening, units],
            vec![remaining],
            vec![SideEffect::new("debit", vec![units])],
            1_000_000 + u64::try_from(index).unwrap(),
        );
    }
    builder.build().unwrap().0
}

fn fulfil(step: &TraceStep, env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
    assert_eq!(step.timestamp_ns, env.clock_seed_ns + step.seq);
    let [opening, units]: [u8; 2] = step
        .input
        .as_slice()
        .try_into()
        .expect("stock and quantity");
    let remaining = opening.checked_sub(units).expect("sufficient stock");
    (vec![remaining], vec![SideEffect::new("debit", vec![units])])
}

#[test]
fn fixture_identity_replay_produces_identical_verdict() {
    let mut engine = ReplayEngine::new();
    let trace = capture("equiv-1", 10);
    engine.register_trace(trace.clone()).unwrap();
    let result = engine.replay_fixture_identity("equiv-1").unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Identical);
    assert!(result.divergences.is_empty());
    assert_eq!(result.steps_replayed, 10);
    let replay = engine.replay("equiv-1", fulfil).unwrap();
    assert_eq!(replay.verdict, ReplayVerdict::Identical);
    assert_eq!(replay.steps_replayed, 10);

    // The fixture control repeats an incorrect stored result, while replay
    // from the original quantities must locate it even on a resealed trace.
    let mut altered = trace;
    altered.trace_id = "recount".to_owned();
    altered.steps[7].output[0] += 1;
    engine
        .register_trace(altered.with_canonical_digest())
        .unwrap();
    let control = engine.replay_fixture_identity("recount").unwrap();
    assert_eq!(control.verdict, ReplayVerdict::Identical);
    let replay = engine.replay("recount", fulfil).unwrap();
    assert_eq!(replay.verdict, ReplayVerdict::Diverged(1));
    assert_eq!(replay.divergences.len(), 1);
    assert_eq!(replay.divergences[0].step_seq, 7);
    assert_eq!(replay.divergences[0].kind, DivergenceKind::OutputMismatch);
}

#[test]
fn two_identical_captures_produce_same_digest() {
    let trace_a = capture("det-a", 5);
    let trace_b = capture("det-a", 5);
    assert_eq!(trace_a.trace_digest, trace_b.trace_digest);
    let renamed = capture("det-b", 5);
    assert_eq!(renamed.steps, trace_a.steps);
    assert_ne!(renamed.trace_digest, trace_a.trace_digest);
}

#[test]
fn replay_single_step_trace() {
    let mut engine = ReplayEngine::new();
    engine.register_trace(capture("single", 1)).unwrap();
    let result = engine.replay("single", fulfil).unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Identical);
    assert_eq!(result.steps_replayed, 1);
    let mut cursor = engine.navigator("single").unwrap();
    let start = cursor.current();
    assert_eq!(start.seq, 0);
    assert!(cursor.step_backward().is_err());
    assert!(cursor.step_forward().is_err());
    assert!(cursor.step_to(u64::MAX).is_err());
    assert_eq!(cursor.current(), start);
}

// ---------------------------------------------------------------------------
// Divergence detection
// ---------------------------------------------------------------------------

#[test]
fn divergent_replay_function_detected() {
    let mut engine = ReplayEngine::new();
    engine.register_trace(capture("div-test", 3)).unwrap();

    fn bad_replay(step: &TraceStep, env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
        let (mut output, effects) = fulfil(step, env);
        output.push(0xFF);
        (output, effects)
    }

    let result = engine.replay("div-test", bad_replay).unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Diverged(3));
    assert_eq!(result.divergences.len(), 3);
    for (index, div) in result.divergences.iter().enumerate() {
        assert_eq!(div.step_seq, u64::try_from(index).unwrap());
        assert_eq!(div.kind, DivergenceKind::OutputMismatch);
        assert_ne!(div.expected_digest, div.actual_digest);
        assert!(
            div.explanation
                .contains("output_match=false, effects_match=true")
        );
    }
}

#[test]
fn side_effect_divergence_detected() {
    let mut engine = ReplayEngine::new();
    engine.register_trace(capture("se-div", 1)).unwrap();

    fn bad_effects(step: &TraceStep, env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
        let (output, mut effects) = fulfil(step, env);
        effects[0].capability_ref = "unrelated".to_owned();
        (output, effects)
    }

    let result = engine.replay("se-div", bad_effects).unwrap();
    assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
    assert_eq!(result.divergences.len(), 1);
    assert_ne!(
        result.divergences[0].expected_digest,
        result.divergences[0].actual_digest
    );
    assert_eq!(
        result.divergences[0].kind,
        DivergenceKind::SideEffectMismatch
    );
}

// ---------------------------------------------------------------------------
// Trace validation
// ---------------------------------------------------------------------------

#[test]
fn valid_trace_passes_validation() {
    let trace = capture("valid", 5);
    assert!(trace.validate().is_ok());
    let mut engine = ReplayEngine::new();
    engine.register_trace(trace).unwrap();
    let mut cursor = engine.navigator("valid").unwrap();
    let first = cursor.current();
    let second = cursor.step_forward().unwrap();
    assert_eq!(second.seq, 1);
    assert_eq!(first.output_digest, second.output_digest);
    assert_ne!(first.prefix_digest, second.prefix_digest);
    assert_eq!(cursor.step_backward().unwrap(), first);
    assert_eq!(cursor.step_to(1).unwrap(), second);
}

#[test]
fn trace_with_tampered_digest_fails_validation() {
    let mut trace = capture("tampered", 3);
    let replacement = if trace.trace_digest.starts_with('0') {
        "1"
    } else {
        "0"
    };
    trace.trace_digest.replace_range(..1, replacement);
    assert!(matches!(
        trace.validate(),
        Err(TimeTravelError::DigestMismatch { .. })
    ));
}

// ---------------------------------------------------------------------------
// TraceBuilder
// ---------------------------------------------------------------------------

#[test]
fn trace_builder_produces_valid_trace() {
    let env = demo_env();
    let mut builder = TraceBuilder::new("builder-1", "workflow-builder", env);
    builder.record_step(vec![1, 2], vec![3, 4], vec![], 100);
    builder.record_step(vec![5], vec![6], vec![SideEffect::new("log", vec![7])], 200);
    let (trace, audit) = builder.build().unwrap();
    assert_eq!(trace.steps.len(), 2);
    assert!(trace.validate().is_ok());
    let codes: Vec<_> = audit
        .iter()
        .map(|event| event.event_code.as_str())
        .collect();
    assert_eq!(
        codes,
        [
            "TTR-001", "TTR-008", "TTR-002", "TTR-002", "TTR-003", "TTR-009"
        ]
    );
}

// ---------------------------------------------------------------------------
// Engine operations
// ---------------------------------------------------------------------------

#[test]
fn engine_rejects_duplicate_trace() {
    let mut engine = ReplayEngine::new();
    engine.register_trace(capture("dup", 1)).unwrap();
    let err = engine.register_trace(capture("dup", 2));
    assert!(matches!(err, Err(TimeTravelError::DuplicateTrace { .. })));
    assert_eq!(engine.replay("dup", fulfil).unwrap().steps_replayed, 1);
}

#[test]
fn engine_remove_trace_works() {
    let mut engine = ReplayEngine::new();
    let trace = capture("rm", 1);
    engine.register_trace(trace.clone()).unwrap();
    assert_eq!(engine.remove_trace("rm"), Some(trace));
    assert_eq!(engine.trace_count(), 0);
    assert!(matches!(
        engine.replay("rm", fulfil),
        Err(TimeTravelError::TraceNotFound { .. })
    ));
    engine.register_trace(capture("rm", 2)).unwrap();
    assert_eq!(engine.replay("rm", fulfil).unwrap().steps_replayed, 2);
}

#[test]
fn engine_trace_ids_sorted() {
    let mut engine = ReplayEngine::new();
    for id in ["z", "a", "m"] {
        engine.register_trace(capture(id, 1)).unwrap();
    }
    assert_eq!(engine.trace_ids(), vec!["a", "m", "z"]);
    assert!(engine.remove_trace("m").is_some());
    assert_eq!(engine.trace_ids(), vec!["a", "z"]);
}

// ---------------------------------------------------------------------------
// Serde round-trip
// ---------------------------------------------------------------------------

#[test]
fn workflow_trace_serde_roundtrip() {
    let trace = capture("serde", 3);
    let json = serde_json::to_string(&trace).unwrap();
    let deserialized: WorkflowTrace = serde_json::from_str(&json).unwrap();
    assert_eq!(trace, deserialized);
    let mut engine = ReplayEngine::new();
    engine.register_trace(deserialized).unwrap();
    assert_eq!(
        engine.replay("serde", fulfil).unwrap().verdict,
        ReplayVerdict::Identical
    );
}
