//! Conformance tests for bd-tyr2: control evidence replay integration.
//!
//! Verifies that every policy-influenced decision type can be replayed via the
//! canonical evidence-ledger replay validator (bd-2ona) and that DIVERGED or
//! ERROR verdicts block the control-plane gate.

use frankenengine_node::connector::control_evidence::{
    ControlEvidenceEntry, DecisionOutcome, DecisionType, map_decision_kind,
};
use frankenengine_node::connector::control_evidence_replay::{
    ControlReplayGate, INV_CRG_BLOCK_DIVERGED, INV_CRG_CANONICAL, INV_CRG_COMPLETE,
    INV_CRG_DETERMINISTIC, ReplayVerdict, event_codes, to_ledger_entry,
};
use frankenengine_node::observability::evidence_ledger::DecisionKind as LedgerDecisionKind;
use frankenengine_node::tools::evidence_replay_validator::{
    Candidate, Constraint, EvidenceReplayValidator, ReplayContext, ReplayResult,
};

// ── Event codes (local aliases for assertion) ────────────────────────────────

const RPL_001: &str = "RPL-001";
const RPL_002: &str = "RPL-002";
const RPL_003: &str = "RPL-003";
const RPL_004: &str = "RPL-004";
const RPL_005: &str = "RPL-005";

// ── Invariant constants (local aliases) ──────────────────────────────────────

const INV_RPL_CANONICAL: &str = "INV-CRG-CANONICAL";
const INV_RPL_DETERMINISTIC: &str = "INV-CRG-DETERMINISTIC";
const INV_RPL_FAIL_CLOSED: &str = "INV-CRG-BLOCK-DIVERGED";
const INV_RPL_COMPLETE: &str = "INV-CRG-COMPLETE";

// ── Helpers ──────────────────────────────────────────────────────────────────

fn make_entry(
    decision_type: DecisionType,
    outcome: DecisionOutcome,
    decision_id: &str,
    ts: u64,
) -> ControlEvidenceEntry {
    ControlEvidenceEntry {
        schema_version: "1.0".to_string(),
        decision_id: decision_id.to_string(),
        decision_type,
        decision_kind: map_decision_kind(decision_type, outcome),
        policy_inputs: vec!["test_input=true".to_string()],
        candidates_considered: vec!["candidate-a".to_string(), "candidate-b".to_string()],
        chosen_action: format!("{outcome:?}"),
        rejection_reasons: vec![],
        epoch: 42,
        trace_id: format!("trace-{decision_id}"),
        timestamp_ms: ts,
    }
}

// Supply an independent choice and constraint to the validator. A context
// reconstructed from the recorded winner could also reproduce a wrong ID.
fn policy_choice(id: &str, kind: LedgerDecisionKind, permitted: bool) -> ReplayContext {
    ReplayContext::new(
        vec![Candidate {
            id: id.into(),
            decision_kind: kind,
            score: 0.75,
            metadata: serde_json::json!({}),
        }],
        vec![Constraint {
            id: "eligible".into(),
            description: "candidate passes the policy threshold".into(),
            satisfied: permitted,
        }],
        42,
        "policy-v1",
    )
}

// ── Decision type replay tests ───────────────────────────────────────────────

#[test]
fn test_replay_health_gate_eval_admit() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "hg-001",
        1000,
    );
    let ctx = policy_choice("hg-001", LedgerDecisionKind::Admit, true);
    assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
}

#[test]
fn test_replay_health_gate_eval_deny() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Fail,
        "hg-002",
        1000,
    );
    let deny = policy_choice("hg-002", LedgerDecisionKind::Deny, true);
    assert!(gate.verify(&entry, &deny).is_reproduced());
    // An unsatisfied constraint leaves no winner. That reproduces denial.
    let blocked = policy_choice("hg-002", LedgerDecisionKind::Admit, false);
    assert!(gate.verify(&entry, &blocked).is_reproduced());
    assert!(gate.gate_pass());
}

#[test]
fn test_replay_rollout_transition_admit() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::RolloutTransition,
        DecisionOutcome::Proceed,
        "ro-001",
        1000,
    );
    let ctx = policy_choice("ro-001", LedgerDecisionKind::Admit, true);
    assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
}

#[test]
fn test_replay_quarantine_action() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::QuarantineAction,
        DecisionOutcome::Promote,
        "qt-001",
        1000,
    );
    let ctx = policy_choice("qt-001", LedgerDecisionKind::Release, true);
    assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
}

#[test]
fn test_replay_fencing_decision_admit() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::FencingDecision,
        DecisionOutcome::Grant,
        "fc-001",
        1000,
    );
    let ctx = policy_choice("fc-001", LedgerDecisionKind::Admit, true);
    assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
}

#[test]
fn test_replay_migration_decision_admit() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::MigrationDecision,
        DecisionOutcome::Proceed,
        "mg-001",
        1000,
    );
    let ctx = policy_choice("mg-001", LedgerDecisionKind::Admit, true);
    assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
}

// ── DIVERGED / ERROR tests ───────────────────────────────────────────────────

#[test]
fn test_diverged_blocks_gate() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "hg-003",
        1000,
    );
    // Provide context where a different candidate wins
    let ctx = ReplayContext::new(
        vec![
            Candidate {
                id: "alt-winner".to_string(),
                decision_kind: LedgerDecisionKind::Deny,
                score: 1.0,
                metadata: serde_json::json!({}),
            },
            Candidate {
                id: "hg-003".to_string(),
                decision_kind: LedgerDecisionKind::Admit,
                score: 0.5,
                metadata: serde_json::json!({}),
            },
        ],
        vec![Constraint {
            id: "c1".to_string(),
            description: "test".to_string(),
            satisfied: true,
        }],
        42,
        "policy-v1",
    );
    let v = gate.verify(&entry, &ctx);
    assert!(v.is_diverged(), "Divergence should be detected");
    assert!(!gate.gate_pass(), "DIVERGED should block gate");
}

#[test]
fn test_error_blocks_gate() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "err-001",
        1000,
    );
    // Empty candidates → invalid context → ERROR
    let ctx = ReplayContext::new(vec![], vec![], 42, "policy-v1");
    let v = gate.verify(&entry, &ctx);
    assert!(v.is_error(), "Invalid context should produce ERROR");
    assert!(!gate.gate_pass(), "ERROR should block gate");
}

#[test]
fn test_epoch_mismatch_detected() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "hg-epoch",
        1000,
    );
    // Context epoch doesn't match entry.epoch (42 vs 999)
    let ctx = ReplayContext::new(
        vec![Candidate {
            id: "hg-epoch".to_string(),
            decision_kind: LedgerDecisionKind::Admit,
            score: 1.0,
            metadata: serde_json::json!({}),
        }],
        vec![],
        999,
        "policy-v1",
    );
    let v = gate.verify(&entry, &ctx);
    assert!(matches!(v, ReplayVerdict::Error { reason } if reason.contains("epoch mismatch")));
    assert!(!gate.gate_pass(), "Epoch mismatch should block gate");
}

// ── Determinism ──────────────────────────────────────────────────────────────

#[test]
fn test_replay_deterministic_across_runs() {
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "det-001",
        1000,
    );
    let ctx = policy_choice("det-001", LedgerDecisionKind::Admit, true);
    for _ in 0..50 {
        let mut gate = ControlReplayGate::new();
        assert_eq!(gate.verify(&entry, &ctx), ReplayVerdict::Reproduced);
    }
}

// ── Batch validation ─────────────────────────────────────────────────────────

#[test]
fn test_batch_validation_all_decision_types() {
    let mut gate = ControlReplayGate::new();
    let outcomes = [
        (DecisionType::HealthGateEval, DecisionOutcome::Pass),
        (DecisionType::RolloutTransition, DecisionOutcome::Proceed),
        (DecisionType::QuarantineAction, DecisionOutcome::Promote),
        (DecisionType::FencingDecision, DecisionOutcome::Grant),
        (DecisionType::MigrationDecision, DecisionOutcome::Proceed),
    ];
    for (i, (dt, outcome)) in outcomes.iter().enumerate() {
        let entry = make_entry(
            *dt,
            *outcome,
            &format!("batch-{i:03}"),
            (u64::try_from(i).unwrap() + 1) * 100,
        );
        let v = gate.verify_from_entry(&entry, "policy-v1");
        assert!(
            v.is_reproduced(),
            "{} should replay as REPRODUCED, got {}",
            dt.label(),
            v
        );
    }
    assert!(gate.gate_pass());
    assert_eq!(gate.summary().total, 5);
    assert_eq!(gate.summary().reproduced, 5);
}

// ── Event code tests ─────────────────────────────────────────────────────────

#[test]
fn test_event_codes_defined() {
    assert_eq!(RPL_001, event_codes::RPL_001_REPLAY_INITIATED);
    assert_eq!(RPL_002, event_codes::RPL_002_REPRODUCED);
    assert_eq!(RPL_003, event_codes::RPL_003_DIVERGED);
    assert_eq!(RPL_004, event_codes::RPL_004_ERROR);
    assert_eq!(RPL_005, event_codes::RPL_005_GATE_DECISION);
}

#[test]
fn test_replay_event_codes_from_validator() {
    use frankenengine_node::tools::evidence_replay_validator::event_codes as erv;
    assert_eq!(erv::REPLAY_START, "EVD-REPLAY-001");
    assert_eq!(erv::REPLAY_MATCH, "EVD-REPLAY-002");
    assert_eq!(erv::REPLAY_MISMATCH, "EVD-REPLAY-003");
    assert_eq!(erv::REPLAY_UNRESOLVABLE, "EVD-REPLAY-004");
}

// ── Invariant tests ──────────────────────────────────────────────────────────

#[test]
fn test_invariant_canonical_validator() {
    assert_eq!(INV_RPL_CANONICAL, INV_CRG_CANONICAL);
    let entry = make_entry(
        DecisionType::FencingDecision,
        DecisionOutcome::Grant,
        "original",
        1,
    );
    let ctx = policy_choice("replacement", LedgerDecisionKind::Deny, true);
    let mut validator = EvidenceReplayValidator::new();
    let ReplayResult::Mismatch { diff, .. } = validator.validate(&to_ledger_entry(&entry), &ctx)
    else {
        panic!("different winner and action must both diverge");
    };
    assert_eq!(diff.field_count(), 2);
    assert_eq!(
        ControlReplayGate::new().verify(&entry, &ctx),
        ReplayVerdict::Diverged {
            diff_summary: diff.to_string(),
            diff_field_count: 2,
        }
    );
}

#[test]
fn test_invariant_deterministic() {
    assert_eq!(INV_RPL_DETERMINISTIC, INV_CRG_DETERMINISTIC);
    let entry = make_entry(
        DecisionType::MigrationDecision,
        DecisionOutcome::Proceed,
        "migration",
        1,
    );
    let mut ctx = policy_choice("migration", LedgerDecisionKind::Admit, true);
    ctx.candidates.push(Candidate {
        id: "another".into(),
        decision_kind: LedgerDecisionKind::Deny,
        score: 0.75,
        metadata: serde_json::json!({}),
    });
    let mut gate = ControlReplayGate::new();
    assert!(gate.verify(&entry, &ctx).is_reproduced());
    ctx.candidates.reverse();
    assert!(gate.verify(&entry, &ctx).is_diverged());
    ctx.candidates.reverse();
    assert!(gate.verify(&entry, &ctx).is_reproduced());
    assert!(!gate.gate_pass());
}

#[test]
fn test_invariant_fail_closed() {
    assert_eq!(INV_RPL_FAIL_CLOSED, INV_CRG_BLOCK_DIVERGED);
    const LIMIT: usize = 4096;
    for bad_context in [
        policy_choice("stale", LedgerDecisionKind::Deny, true),
        ReplayContext::new(Vec::new(), Vec::new(), 42, "policy-v1"),
    ] {
        let mut gate = ControlReplayGate::new();
        let mut entry = make_entry(
            DecisionType::HealthGateEval,
            DecisionOutcome::Pass,
            "first",
            1,
        );
        let failure = gate.verify(&entry, &bad_context);
        assert!(!failure.is_reproduced());
        assert!(!gate.gate_pass());
        let mut valid = policy_choice("unused", LedgerDecisionKind::Admit, true);
        for i in 1..=LIMIT + 1 {
            entry.decision_id = format!("next-{i}");
            valid.candidates[0].id.clone_from(&entry.decision_id);
            assert!(gate.verify(&entry, &valid).is_reproduced());
            if i >= LIMIT - 1 {
                assert_eq!(gate.verdicts().len(), LIMIT);
                assert!(!gate.gate_pass());
                assert!(!gate.summary().gate_pass());
                assert_eq!(gate.events().back().unwrap().verdict, "BLOCK");
            }
        }
        assert_eq!(gate.verdicts().front().unwrap().0, "next-2");
        assert_eq!(gate.verdicts().back().unwrap().0, "next-4097");
        assert!(gate.verdicts().iter().all(|(_, _, v)| v.is_reproduced()));
        let report = gate.to_report();
        assert_eq!(report["gate_pass"], false);
        assert_eq!(report["retained_verdicts"], LIMIT);
        assert_eq!(report["summary"]["total"], LIMIT + 2);
        assert_eq!(report["summary"]["reproduced"], LIMIT + 1);
        let error = bad_context.candidates.is_empty();
        assert_eq!(report["summary"]["errors"], u64::from(error));
        assert_eq!(report["summary"]["diverged"], u64::from(!error));
        let rows = &report["per_decision_type"]["health_gate_eval"];
        assert_eq!(rows.as_array().unwrap().len(), LIMIT);
        assert_eq!(rows[0]["decision_id"], "next-2");
        assert_eq!(rows[LIMIT - 1]["decision_id"], "next-4097");
    }
}

#[test]
fn test_invariant_complete() {
    assert_eq!(INV_RPL_COMPLETE, INV_CRG_COMPLETE);
    let mut gate = ControlReplayGate::new();
    let mut batch = Vec::new();
    for &kind in DecisionType::all() {
        let outcome = match kind {
            DecisionType::HealthGateEval => DecisionOutcome::Fail,
            DecisionType::RolloutTransition | DecisionType::MigrationDecision => {
                DecisionOutcome::Abort
            }
            DecisionType::FencingDecision => DecisionOutcome::Deny,
            DecisionType::QuarantineAction => DecisionOutcome::Demote,
        };
        let expected = if kind == DecisionType::QuarantineAction {
            LedgerDecisionKind::Quarantine
        } else {
            LedgerDecisionKind::Deny
        };
        batch.push((
            make_entry(kind, outcome, kind.label(), 1),
            policy_choice(kind.label(), expected, true),
        ));
    }
    assert_eq!(
        gate.verify_batch(&batch),
        vec![ReplayVerdict::Reproduced; 5]
    );
    let report = gate.to_report();
    assert_eq!(report["gate_pass"], true);
    for kind in DecisionType::all() {
        let row = &report["per_decision_type"][kind.label()][0];
        assert_eq!(row["decision_id"], kind.label());
        assert_eq!(row["verdict"], "REPRODUCED");
    }
}

// ── Summary report ───────────────────────────────────────────────────────────

#[test]
fn test_summary_report_after_batch() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "sum-001",
        1000,
    );
    gate.verify_from_entry(&entry, "policy-v1");
    let s = gate.summary();
    assert_eq!(s.total, 1);
    assert!(s.gate_pass());
}

#[test]
fn test_gate_verdict_match_passes() {
    let mut gate = ControlReplayGate::new();
    let entry = make_entry(
        DecisionType::HealthGateEval,
        DecisionOutcome::Pass,
        "vp-001",
        1000,
    );
    let v = gate.verify_from_entry(&entry, "policy-v1");
    assert!(v.is_reproduced());
    assert!(gate.gate_pass());
}
