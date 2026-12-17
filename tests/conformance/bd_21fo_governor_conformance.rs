//! bd-21fo Governor Conformance Test Harness
//!
//! This module implements a comprehensive conformance test suite for the
//! bd-21fo self-evolving optimization governor specification.
//!
//! ## Specification Compliance
//!
//! Tests every MUST/SHOULD clause from the bd-21fo specification:
//!
//! ### MUST Requirements (Acceptance Criteria)
//! - AC-1: Candidate optimizations require shadow evaluation plus anytime-valid safety checks
//! - AC-2: Unsafe or non-beneficial policies auto-reject or auto-revert with evidence
//! - AC-3: Governor can only adjust exposed runtime knobs, not local engine-core internals
//!
//! ### MUST Requirements (Invariants)
//! - INV-GOVERNOR-SHADOW-REQUIRED: shadow evaluation performed before any knob change
//! - INV-GOVERNOR-SAFETY-ENVELOPE: rejects proposals whose predicted metrics breach safety envelope
//! - INV-GOVERNOR-AUTO-REVERT: callers may invoke live_check to trigger auto-revert
//! - INV-GOVERNOR-ENGINE-BOUNDARY: adjusts only exposed RuntimeKnob variants
//!
//! ### SHOULD Requirements (Event/Error Code Compliance)
//! - Event codes: GOVERNOR_CANDIDATE_PROPOSED, GOVERNOR_SHADOW_EVAL_START, etc.
//! - Error codes: ERR_GOVERNOR_UNSAFE_CANDIDATE, ERR_GOVERNOR_SHADOW_EVAL_FAILED, etc.
//!
//! Cargo and the conformance binary run the same cases and require a complete pass.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use frankenengine_node::perf::optimization_governor::{
    GOV_009_DISPATCH_HOOK, GOV_010_KNOB_DISPATCHED, GovernorDecision, GovernorGate,
    OptimizationGovernor, OptimizationProposal, PredictedMetrics, RejectionReason, RuntimeKnob,
    error_codes, event_codes,
};

/// Test requirement levels from the bd-21fo specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequirementLevel {
    Must,
    Should,
    May,
}

/// Test categories for organization and reporting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TestCategory {
    AcceptanceCriteria,
    Invariants,
    EventCodes,
    ErrorCodes,
    EdgeCases,
}

/// Result of a conformance test execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum TestResult {
    Pass,
    Fail { reason: String },
    Skipped { reason: String },
    ExpectedFailure { reason: String }, // Known divergences (XFAIL)
}

/// A single conformance test case derived from the bd-21fo specification.
#[derive(Debug, Clone)]
pub struct ConformanceCase {
    /// Unique test identifier (e.g., "BD21FO-AC-1")
    pub id: &'static str,
    /// Specification section reference
    pub section: &'static str,
    /// Requirement level (MUST > SHOULD > MAY)
    pub level: RequirementLevel,
    /// Test category for organization
    pub category: TestCategory,
    /// Human-readable test description
    pub description: &'static str,
    /// Test execution function
    pub test_fn: fn() -> Result<()>,
}

/// bd-21fo conformance test suite definition.
pub const BD21FO_CONFORMANCE_CASES: &[ConformanceCase] = &[
    // MUST Requirements: Acceptance Criteria
    ConformanceCase {
        id: "BD21FO-AC-1",
        section: "acceptance-criteria",
        level: RequirementLevel::Must,
        category: TestCategory::AcceptanceCriteria,
        description: "Candidate optimizations require shadow evaluation plus anytime-valid safety checks",
        test_fn: test_ac_1_shadow_evaluation_required,
    },
    ConformanceCase {
        id: "BD21FO-AC-2",
        section: "acceptance-criteria",
        level: RequirementLevel::Must,
        category: TestCategory::AcceptanceCriteria,
        description: "Unsafe or non-beneficial policies auto-reject or auto-revert with evidence",
        test_fn: test_ac_2_auto_reject_with_evidence,
    },
    ConformanceCase {
        id: "BD21FO-AC-3",
        section: "acceptance-criteria",
        level: RequirementLevel::Must,
        category: TestCategory::AcceptanceCriteria,
        description: "Governor can only adjust exposed runtime knobs, not engine-core internals",
        test_fn: test_ac_3_engine_boundary_protection,
    },
    // MUST Requirements: Invariants
    ConformanceCase {
        id: "BD21FO-INV-SHADOW",
        section: "invariants",
        level: RequirementLevel::Must,
        category: TestCategory::Invariants,
        description: "INV-GOVERNOR-SHADOW-REQUIRED: shadow evaluation performed before any knob change",
        test_fn: test_inv_shadow_required,
    },
    ConformanceCase {
        id: "BD21FO-INV-ENVELOPE",
        section: "invariants",
        level: RequirementLevel::Must,
        category: TestCategory::Invariants,
        description: "INV-GOVERNOR-SAFETY-ENVELOPE: rejects proposals whose metrics breach safety envelope",
        test_fn: test_inv_safety_envelope,
    },
    ConformanceCase {
        id: "BD21FO-INV-REVERT",
        section: "invariants",
        level: RequirementLevel::Must,
        category: TestCategory::Invariants,
        description: "INV-GOVERNOR-AUTO-REVERT: live_check triggers auto-revert of breaching policies",
        test_fn: test_inv_auto_revert,
    },
    ConformanceCase {
        id: "BD21FO-INV-BOUNDARY",
        section: "invariants",
        level: RequirementLevel::Must,
        category: TestCategory::Invariants,
        description: "INV-GOVERNOR-ENGINE-BOUNDARY: adjusts only exposed RuntimeKnob variants",
        test_fn: test_inv_engine_boundary,
    },
    // SHOULD Requirements: Event Codes
    ConformanceCase {
        id: "BD21FO-EVENT-PROPOSED",
        section: "event-codes",
        level: RequirementLevel::Should,
        category: TestCategory::EventCodes,
        description: "GOVERNOR_CANDIDATE_PROPOSED event emitted for all proposals",
        test_fn: test_event_candidate_proposed,
    },
    ConformanceCase {
        id: "BD21FO-EVENT-SHADOW",
        section: "event-codes",
        level: RequirementLevel::Should,
        category: TestCategory::EventCodes,
        description: "GOVERNOR_SHADOW_EVAL_START event emitted for shadow evaluation",
        test_fn: test_event_shadow_eval_start,
    },
    ConformanceCase {
        id: "BD21FO-EVENT-SAFETY",
        section: "event-codes",
        level: RequirementLevel::Should,
        category: TestCategory::EventCodes,
        description: "GOVERNOR_SAFETY_CHECK_PASS event emitted for approved proposals",
        test_fn: test_event_safety_check_pass,
    },
    ConformanceCase {
        id: "BD21FO-EVENT-APPLIED",
        section: "event-codes",
        level: RequirementLevel::Should,
        category: TestCategory::EventCodes,
        description: "GOVERNOR_POLICY_APPLIED event emitted when policy is applied",
        test_fn: test_event_policy_applied,
    },
    ConformanceCase {
        id: "BD21FO-EVENT-REVERTED",
        section: "event-codes",
        level: RequirementLevel::Should,
        category: TestCategory::EventCodes,
        description: "GOVERNOR_POLICY_REVERTED event emitted for reverted policies",
        test_fn: test_event_policy_reverted,
    },
    // SHOULD Requirements: Error Codes
    ConformanceCase {
        id: "BD21FO-ERR-UNSAFE",
        section: "error-codes",
        level: RequirementLevel::Should,
        category: TestCategory::ErrorCodes,
        description: "ERR_GOVERNOR_UNSAFE_CANDIDATE for envelope violations",
        test_fn: test_error_unsafe_candidate,
    },
    ConformanceCase {
        id: "BD21FO-ERR-SHADOW-FAIL",
        section: "error-codes",
        level: RequirementLevel::Should,
        category: TestCategory::ErrorCodes,
        description: "ERR_GOVERNOR_SHADOW_EVAL_FAILED for invalid proposals",
        test_fn: test_error_shadow_eval_failed,
    },
    ConformanceCase {
        id: "BD21FO-ERR-BENEFIT",
        section: "error-codes",
        level: RequirementLevel::Should,
        category: TestCategory::ErrorCodes,
        description: "ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD for non-beneficial policies",
        test_fn: test_error_benefit_below_threshold,
    },
    ConformanceCase {
        id: "BD21FO-ERR-BOUNDARY",
        section: "error-codes",
        level: RequirementLevel::Should,
        category: TestCategory::ErrorCodes,
        description: "ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION for engine-internal attempts",
        test_fn: test_error_engine_boundary_violation,
    },
    ConformanceCase {
        id: "BD21FO-ERR-READONLY",
        section: "error-codes",
        level: RequirementLevel::Should,
        category: TestCategory::ErrorCodes,
        description: "ERR_GOVERNOR_KNOB_READONLY for locked knobs",
        test_fn: test_error_knob_readonly,
    },
    // Edge Cases
    ConformanceCase {
        id: "BD21FO-EDGE-AUDIT-CAPACITY",
        section: "edge-cases",
        level: RequirementLevel::Should,
        category: TestCategory::EdgeCases,
        description: "Audit trail maintains capacity bounds under high load",
        test_fn: test_edge_audit_capacity,
    },
    ConformanceCase {
        id: "BD21FO-EDGE-CONCURRENT-SUBMIT",
        section: "edge-cases",
        level: RequirementLevel::Should,
        category: TestCategory::EdgeCases,
        description: "Concurrent proposal submissions maintain consistency",
        test_fn: test_edge_concurrent_submissions,
    },
];

fn candidate(id: &str, knob: RuntimeKnob, old: u64, new: u64) -> OptimizationProposal {
    OptimizationProposal {
        proposal_id: id.to_owned(),
        knob,
        old_value: old,
        new_value: new,
        rationale: "Tune a public runtime setting".to_owned(),
        trace_id: format!("trace-{id}"),
        predicted: PredictedMetrics {
            latency_ms: 100,
            throughput_rps: 1000,
            error_rate_pct: 0.1,
            memory_mb: 512,
        },
    }
}

fn breach() -> PredictedMetrics {
    PredictedMetrics {
        latency_ms: u64::MAX,
        throughput_rps: 0,
        error_rate_pct: 100.0,
        memory_mb: u64::MAX,
    }
}

fn test_ac_1_shadow_evaluation_required() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let change = candidate("ac1", RuntimeKnob::ConcurrencyLimit, 64, 128);
    let initial = gate.inner().snapshot();
    let shadow = gate.inner().shadow_evaluate(&change);
    ensure!(shadow.within_envelope && shadow.is_beneficial);
    ensure!(
        gate.inner().snapshot() == initial,
        "shadow changed live state"
    );
    let (decision, payload) = gate.submit_and_dispatch(change);
    ensure!(decision == GovernorDecision::Approved, "{decision:?}");
    let payload = payload.context("no dispatch after approval")?;
    ensure!(
        payload
            .env_vars
            .get("FRANKEN_GOV_CONCURRENCY_LIMIT")
            .map(String::as_str)
            == Some("128")
    );
    let events = gate
        .audit_trail()
        .iter()
        .map(|event| event.event_code.as_str());
    ensure!(
        events.eq([
            event_codes::GOVERNOR_CANDIDATE_PROPOSED,
            event_codes::GOVERNOR_SHADOW_EVAL_START,
            event_codes::GOVERNOR_SAFETY_CHECK_PASS,
            event_codes::GOVERNOR_POLICY_APPLIED,
            GOV_009_DISPATCH_HOOK,
            GOV_010_KNOB_DISPATCHED,
        ]),
        "approval or dispatch events are out of order"
    );
    Ok(())
}

fn test_ac_2_auto_reject_with_evidence() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let mut change = candidate("ac2", RuntimeKnob::ConcurrencyLimit, 64, u64::MAX);
    change.predicted = breach();
    let (decision, payload) = gate.submit_and_dispatch(change);
    ensure!(
        matches!(&decision, GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(v)) if v.len() == 4),
        "{decision:?}"
    );
    ensure!(payload.is_none() && gate.inner().applied_count() == 0);
    ensure!(gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit) == Some(64));
    let event = gate.audit_trail().back().context("no violation")?;
    ensure!(event.event_code == error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE);
    ensure!(event.proposal_id == "ac2" && !event.detail.is_empty());
    let record = gate.inner().decision_log().back().context("no refusal")?;
    ensure!(record.event_code == event_codes::GOV_004 && record.decision == decision);
    ensure!(
        record
            .evidence
            .as_ref()
            .is_some_and(|text| !text.is_empty())
    );
    Ok(())
}

fn test_ac_3_engine_boundary_protection() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let initial = gate.inner().snapshot();
    let error = gate
        .reject_engine_internal_adjustment("heap_allocator")
        .err()
        .context("accepted engine internal adjustment")?;
    ensure!(error.contains(error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION));
    let event = gate.audit_trail().back().context("missing denial event")?;
    ensure!(event.event_code == error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION);
    ensure!(event.detail.contains("heap_allocator") && event.proposal_id.is_empty());
    ensure!(gate.inner().snapshot() == initial);
    Ok(())
}

fn test_inv_shadow_required() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    for (id, old) in [("fresh", 128), ("stale", 32)] {
        let start = gate.audit_trail().len();
        let decision = gate.submit(candidate(id, RuntimeKnob::BatchSize, old, 64));
        if id == "fresh" {
            ensure!(decision == GovernorDecision::Approved, "{decision:?}");
        } else {
            ensure!(matches!(
                decision,
                GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
            ));
        }
        let mut events = gate.audit_trail().range(start..);
        let proposed = events.next().context("missing submission")?;
        let shadow = events.next().context("missing shadow evaluation")?;
        ensure!(proposed.event_code == event_codes::GOVERNOR_CANDIDATE_PROPOSED);
        ensure!(shadow.event_code == event_codes::GOVERNOR_SHADOW_EVAL_START);
        ensure!(proposed.proposal_id == id && shadow.proposal_id == id);
        ensure!(events.all(|e| e.event_code != event_codes::GOVERNOR_SHADOW_EVAL_START));
    }
    Ok(())
}

fn test_inv_safety_envelope() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let change = candidate("within", RuntimeKnob::ConcurrencyLimit, 64, 128);
    ensure!(gate.submit(change) == GovernorDecision::Approved);
    let mut unsafe_change = candidate("outside", RuntimeKnob::ConcurrencyLimit, 128, u64::MAX);
    unsafe_change.predicted = breach();
    ensure!(matches!(
        gate.submit(unsafe_change),
        GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(_))
    ));
    let checks = gate
        .audit_trail()
        .iter()
        .filter_map(|row| match row.event_code.as_str() {
            event_codes::GOVERNOR_SAFETY_CHECK_PASS => Some((row.proposal_id.as_str(), true)),
            error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE => Some((row.proposal_id.as_str(), false)),
            _ => None,
        });
    ensure!(checks.eq([("within", true), ("outside", false)]));
    ensure!(gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit) == Some(128));
    Ok(())
}

fn test_inv_auto_revert() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let knob = RuntimeKnob::BatchSize;
    for (id, old, new) in [("first", 128, 256), ("second", 256, 96)] {
        ensure!(gate.submit(candidate(id, knob, old, new)) == GovernorDecision::Approved);
    }
    let initial = gate.audit_trail().len();
    ensure!(gate.live_check(&breach()) == ["second", "first"]);
    ensure!(gate.inner().knob_value(&knob) == Some(128));
    ensure!(gate.inner().applied_count() == 0 && gate.live_check(&breach()).is_empty());
    let events = gate.audit_trail().range(initial..);
    ensure!(
        events
            .map(|e| (e.proposal_id.as_str(), e.event_code.as_str()))
            .eq([
                ("second", event_codes::GOVERNOR_POLICY_REVERTED),
                ("first", event_codes::GOVERNOR_POLICY_REVERTED),
            ])
    );
    Ok(())
}

fn test_inv_engine_boundary() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let list = gate.enumerate_knobs();
    let expected = [
        RuntimeKnob::ConcurrencyLimit,
        RuntimeKnob::BatchSize,
        RuntimeKnob::CacheCapacity,
        RuntimeKnob::DrainTimeoutMs,
        RuntimeKnob::RetryBudget,
    ];
    ensure!(list.count() == expected.len());
    for knob in expected {
        let desc = list.get(&knob).context("missing public knob")?;
        ensure!(desc.label == knob.as_str() && !desc.locked);
        ensure!((desc.min_value..=desc.max_value).contains(&desc.current_value));
    }
    Ok(())
}

fn test_event_candidate_proposed() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let change = candidate("cache", RuntimeKnob::CacheCapacity, 1024, 2048);
    ensure!(gate.submit(change) == GovernorDecision::Approved);
    let first = gate.audit_trail().front().context("missing proposal")?;
    ensure!(first.event_code == event_codes::GOVERNOR_CANDIDATE_PROPOSED);
    ensure!(first.proposal_id == "cache");
    ensure!(first.detail == "knob=cache_capacity old=1024 new=2048");
    Ok(())
}

fn test_event_shadow_eval_start() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let change = candidate("drain", RuntimeKnob::DrainTimeoutMs, 30_000, 10_000);
    ensure!(gate.submit(change) == GovernorDecision::Approved);
    let shadow = gate.audit_trail().get(1).context("missing shadow event")?;
    ensure!(shadow.event_code == event_codes::GOVERNOR_SHADOW_EVAL_START);
    ensure!(shadow.proposal_id == "drain" && !shadow.detail.is_empty());
    Ok(())
}

fn test_event_safety_check_pass() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let mut change = candidate("safe", RuntimeKnob::BatchSize, 128, 96);
    change.predicted = PredictedMetrics {
        latency_ms: 500,
        throughput_rps: 100,
        error_rate_pct: 1.0,
        memory_mb: 4096,
    };
    ensure!(gate.submit(change) == GovernorDecision::Approved);
    let check = gate.audit_trail().get(2).context("no envelope check")?;
    ensure!(check.event_code == event_codes::GOVERNOR_SAFETY_CHECK_PASS);
    ensure!(check.proposal_id == "safe" && !check.detail.is_empty());
    Ok(())
}

fn test_event_policy_applied() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let knob = RuntimeKnob::RetryBudget;
    ensure!(gate.submit(candidate("retry", knob, 3, 5)) == GovernorDecision::Approved);
    let applied = gate.audit_trail().back().context("no apply event")?;
    ensure!(applied.event_code == event_codes::GOVERNOR_POLICY_APPLIED);
    ensure!(applied.proposal_id == "retry" && gate.inner().knob_value(&knob) == Some(5));
    Ok(())
}

fn test_event_policy_reverted() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    let knob = RuntimeKnob::CacheCapacity;
    let change = candidate("cache", knob, 1024, 2048);
    let mut live = change.predicted.clone();
    ensure!(gate.submit(change) == GovernorDecision::Approved);
    ensure!(gate.live_check(&live).is_empty());
    live.memory_mb = 4097;
    ensure!(gate.live_check(&live) == ["cache"]);
    let reverted = gate.audit_trail().back().context("no revert event")?;
    ensure!(reverted.event_code == event_codes::GOVERNOR_POLICY_REVERTED);
    ensure!(reverted.proposal_id == "cache" && !reverted.detail.is_empty());
    let record = gate
        .inner()
        .decision_log()
        .back()
        .context("missing reversion decision")?;
    ensure!(record.event_code == event_codes::GOV_005 && record.proposal_id == "cache");
    let evidence = record.evidence.as_ref().context("no rollback evidence")?;
    ensure!(evidence.contains("2048 to 1024"));
    ensure!(gate.inner().knob_value(&knob) == Some(1024));
    Ok(())
}

fn check_rejection(
    mut gate: GovernorGate,
    change: OptimizationProposal,
    code: &str,
) -> Result<RejectionReason> {
    let knob = change.knob;
    let id = change.proposal_id.clone();
    let before = gate.inner().knob_value(&knob);
    let (decision, payload) = gate.submit_and_dispatch(change);
    let GovernorDecision::Rejected(reason) = decision else {
        anyhow::bail!("expected rejection, received {decision:?}");
    };
    ensure!(payload.is_none() && gate.inner().applied_count() == 0);
    ensure!(gate.inner().knob_value(&knob) == before);
    let trail = gate.audit_trail();
    ensure!(
        trail.len() == 3 && trail[2].event_code == code,
        "expected {code}, received {trail:?}"
    );
    ensure!(trail[2].proposal_id == id && !trail[2].detail.is_empty());
    Ok(reason)
}

fn test_error_unsafe_candidate() -> Result<()> {
    let mut change = candidate("unsafe", RuntimeKnob::ConcurrencyLimit, 64, u64::MAX);
    change.predicted = breach();
    let reason = check_rejection(
        GovernorGate::with_defaults(),
        change,
        error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE,
    )?;
    ensure!(matches!(reason, RejectionReason::EnvelopeViolation(_)));
    Ok(())
}

fn test_error_shadow_eval_failed() -> Result<()> {
    let mut change = candidate("invalid", RuntimeKnob::BatchSize, 128, 64);
    change.trace_id.clear();
    let reason = check_rejection(
        GovernorGate::with_defaults(),
        change,
        error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED,
    )?;
    ensure!(matches!(reason, RejectionReason::InvalidProposal(_)));
    Ok(())
}

fn test_error_benefit_below_threshold() -> Result<()> {
    let change = candidate("unchanged", RuntimeKnob::BatchSize, 128, 128);
    let reason = check_rejection(
        GovernorGate::with_defaults(),
        change,
        error_codes::ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD,
    )?;
    ensure!(reason == RejectionReason::NonBeneficial);
    Ok(())
}

fn test_error_engine_boundary_violation() -> Result<()> {
    let mut gate = GovernorGate::with_defaults();
    ensure!(
        gate.reject_engine_internal_adjustment("test_engine_internal")
            .is_err()
    );
    let events = gate.audit_trail();
    ensure!(events.len() == 1);
    ensure!(events[0].event_code == error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION);
    ensure!(events[0].detail.contains("test_engine_internal") && events[0].proposal_id.is_empty());
    Ok(())
}

fn test_error_knob_readonly() -> Result<()> {
    let knob = RuntimeKnob::RetryBudget;
    let mut governor = OptimizationGovernor::with_defaults();
    governor.lock_knob(knob);
    let reason = check_rejection(
        GovernorGate::new(governor),
        candidate("locked", knob, 3, 4),
        error_codes::ERR_GOVERNOR_KNOB_READONLY,
    )?;
    ensure!(reason == RejectionReason::KnobLocked);
    Ok(())
}

fn test_edge_audit_capacity() -> Result<()> {
    use frankenengine_node::capacity_defaults::aliases::MAX_AUDIT_TRAIL_ENTRIES;
    let mut gate = GovernorGate::with_defaults();
    let pattern = [
        event_codes::GOVERNOR_CANDIDATE_PROPOSED,
        event_codes::GOVERNOR_SHADOW_EVAL_START,
        event_codes::GOVERNOR_SAFETY_CHECK_PASS,
        event_codes::GOVERNOR_POLICY_APPLIED,
    ];
    let count = (MAX_AUDIT_TRAIL_ENTRIES / pattern.len() + 2).max(1000);
    for i in 0..count {
        let phase = (i % 2) as u64;
        let change = candidate(
            &format!("capacity-{i}"),
            RuntimeKnob::RetryBudget,
            3 + phase,
            4 - phase,
        );
        ensure!(
            gate.submit(change) == GovernorDecision::Approved,
            "failed to apply {i}"
        );
        ensure!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
    }
    let trail = gate.audit_trail();
    ensure!(trail.len() == MAX_AUDIT_TRAIL_ENTRIES);
    for (offset, row) in trail.iter().rev().enumerate() {
        let index = count * pattern.len() - 1 - offset;
        ensure!(row.proposal_id == format!("capacity-{}", index / pattern.len()));
        ensure!(row.event_code == pattern[index % pattern.len()]);
    }
    Ok(())
}

fn test_edge_concurrent_submissions() -> Result<()> {
    use std::sync::Mutex;
    let knob = RuntimeKnob::BatchSize;
    let mut sequential = GovernorGate::with_defaults();
    for i in 0..10 {
        let change = candidate(&format!("concurrent-{i}"), knob, 128 + i, 129 + i);
        ensure!(sequential.submit(change) == GovernorDecision::Approved);
    }
    let proposed = sequential
        .audit_trail()
        .iter()
        .filter(|event| event.event_code == event_codes::GOVERNOR_CANDIDATE_PROPOSED)
        .map(|event| event.proposal_id.as_str());
    ensure!(proposed.eq((0..10).map(|i| format!("concurrent-{i}"))));

    // All callers observed the same baseline. Any arrival order is valid,
    // but exactly one mutation can commit and the nine others must be stale.
    let gate = Mutex::new(GovernorGate::with_defaults());
    let poisoned = |_| anyhow::anyhow!("governor mutex poisoned");
    let outcomes = std::thread::scope(|scope| -> Result<_> {
        // A failed spawn also drops the guard and releases existing callers.
        let initial = gate.lock().map_err(poisoned)?;
        let mut handles = Vec::new();
        for i in 0..10 {
            let change = candidate(&format!("race-{i}"), knob, 128, 129 + i);
            let shared = &gate;
            let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                let mut live = shared.lock().map_err(poisoned)?;
                Ok(live.submit(change))
            })?;
            handles.push(worker);
        }
        drop(initial);
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| anyhow::anyhow!("worker panicked"))?)
            .collect::<Result<Vec<_>>>()
    })?;
    let gate = gate
        .into_inner()
        .map_err(|_| anyhow::anyhow!("worker panicked"))?;
    ensure!(gate.inner().applied_count() == 1 && gate.inner().decision_log().len() == 10);
    let mut winners = 0;
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let id = format!("race-{i}");
        let record = gate
            .inner()
            .decision_log()
            .iter()
            .find(|r| r.proposal_id == id)
            .context("missing concurrent decision")?;
        ensure!(record.decision == outcome);
        match outcome {
            GovernorDecision::Approved => {
                winners += 1;
                ensure!(gate.inner().knob_value(&knob) == Some(129 + i as u64));
            }
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(msg)) => {
                ensure!(msg.contains("stale old_value"));
            }
            other => anyhow::bail!("unexpected concurrent decision {other:?}"),
        }
    }
    ensure!(winners == 1);
    Ok(())
}

/// Execute the complete bd-21fo conformance test suite.
pub fn run_bd21fo_conformance_tests() -> ConformanceReport {
    let mut results = BTreeMap::new();
    let mut stats = ConformanceStats::default();

    for case in BD21FO_CONFORMANCE_CASES {
        let start_time = std::time::Instant::now();
        let result = match (case.test_fn)() {
            Ok(()) => TestResult::Pass,
            Err(error) => TestResult::Fail {
                reason: format!("{error:#}"),
            },
        };
        let duration = start_time.elapsed();

        // Update statistics
        match (&result, case.level) {
            (TestResult::Pass, RequirementLevel::Must) => stats.must_pass += 1,
            (TestResult::Pass, RequirementLevel::Should) => stats.should_pass += 1,
            (TestResult::Pass, RequirementLevel::May) => stats.may_pass += 1,
            (TestResult::Fail { .. }, RequirementLevel::Must) => stats.must_fail += 1,
            (TestResult::Fail { .. }, RequirementLevel::Should) => stats.should_fail += 1,
            (TestResult::Fail { .. }, RequirementLevel::May) => stats.may_fail += 1,
            (TestResult::ExpectedFailure { .. }, _) => stats.expected_failures += 1,
            (TestResult::Skipped { .. }, _) => stats.skipped += 1,
        }

        let test_record = TestRecord {
            id: case.id.to_string(),
            section: case.section.to_string(),
            level: case.level,
            category: case.category.clone(),
            description: case.description.to_string(),
            result,
            duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        };

        results.insert(case.id.to_string(), test_record);
    }

    ConformanceReport {
        specification: "bd-21fo".to_string(),
        version: "1.0".to_string(),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        stats,
        results,
    }
}

/// Summary statistics for conformance test results.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceStats {
    pub must_pass: u32,
    pub must_fail: u32,
    pub should_pass: u32,
    pub should_fail: u32,
    pub may_pass: u32,
    pub may_fail: u32,
    pub expected_failures: u32,
    pub skipped: u32,
}

/// Record of a single conformance test execution.
#[derive(Debug, Serialize, Deserialize)]
pub struct TestRecord {
    pub id: String,
    pub section: String,
    pub level: RequirementLevel,
    pub category: TestCategory,
    pub description: String,
    pub result: TestResult,
    pub duration_ms: u64,
}

/// Complete conformance test report.
#[derive(Debug, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub specification: String,
    pub version: String,
    pub timestamp: u64,
    pub stats: ConformanceStats,
    pub results: BTreeMap<String, TestRecord>,
}

impl ConformanceReport {
    fn passed_case(&self, case: &ConformanceCase) -> bool {
        self.results.get(case.id).is_some_and(|row| {
            row.id == case.id
                && row.section == case.section
                && row.level == case.level
                && row.category == case.category
                && row.description == case.description
                && matches!(row.result, TestResult::Pass)
        })
    }

    /// Missing and skipped requirements remain in the denominator.
    pub fn compliance_score(&self) -> f64 {
        let mut passed = 0_u32;
        let mut required = 0_u32;
        for case in BD21FO_CONFORMANCE_CASES {
            if case.level == RequirementLevel::Must {
                required += 1;
                passed += u32::from(self.passed_case(case));
            }
        }
        f64::from(passed) / f64::from(required.max(1))
    }

    /// The command and Cargo test both require every declared case.
    pub fn passed(&self) -> bool {
        let expected = ConformanceStats {
            must_pass: 7,
            should_pass: 12,
            ..ConformanceStats::default()
        };
        self.specification == "bd-21fo"
            && self.version == "1.0"
            && self.stats == expected
            && self.results.len() == BD21FO_CONFORMANCE_CASES.len()
            && BD21FO_CONFORMANCE_CASES
                .iter()
                .all(|case| self.passed_case(case))
    }

    pub fn to_markdown(&self) -> String {
        let verdict = if self.passed() { "PASS" } else { "FAIL" };
        let mut md = format!(
            "# bd-21fo Conformance Test Report\n\n**{verdict}** · version {} · Unix time {}\n\n\
             Compliance Score for MUST requirements is {:.1}%.\n\n\
             | Level | Pass | Fail |\n|---|---:|---:|\n\
             | MUST | {} | {} |\n| SHOULD | {} | {} |\n| MAY | {} | {} |\n\n\
             {} skipped, {} expected failures.\n\n\
             | Case | Level | Requirement | Result |\n|---|---|---|---|\n",
            self.version,
            self.timestamp,
            self.compliance_score() * 100.0,
            self.stats.must_pass,
            self.stats.must_fail,
            self.stats.should_pass,
            self.stats.should_fail,
            self.stats.may_pass,
            self.stats.may_fail,
            self.stats.skipped,
            self.stats.expected_failures,
        );
        for case in BD21FO_CONFORMANCE_CASES {
            let result = match self.results.get(case.id).map(|row| &row.result) {
                Some(TestResult::Pass) if self.passed_case(case) => "PASS".to_owned(),
                Some(TestResult::Fail { reason }) => format!("FAIL — {reason}"),
                Some(TestResult::Skipped { reason }) => format!("SKIP — {reason}"),
                Some(TestResult::ExpectedFailure { reason }) => format!("XFAIL — {reason}"),
                _ => "FAIL — missing or mismatched record".to_owned(),
            };
            let detail = result.replace('|', "\\|").replace(['\n', '\r'], " ");
            md.push_str(&format!(
                "| {} | {:?} | {} | {} |\n",
                case.id, case.level, case.description, detail
            ));
        }
        md
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_bd21fo_conformance_suite() {
        let mut report = run_bd21fo_conformance_tests();
        assert_eq!(report.results.len(), BD21FO_CONFORMANCE_CASES.len());
        let markdown = report.to_markdown();
        assert!(report.passed(), "{markdown}");
        assert_eq!(report.compliance_score(), 1.0);
        assert!(markdown.contains("bd-21fo Conformance Test Report"));
        assert!(markdown.contains("Compliance Score"));

        // Keep the summary green and change only a single observed result.
        // Neither partial reports nor a skipped SHOULD can claim a full pass.
        for case in BD21FO_CONFORMANCE_CASES {
            let mut record = report.results.remove(case.id).unwrap();
            assert!(!report.passed());
            if case.level == RequirementLevel::Must {
                assert!(report.compliance_score() < 1.0);
            }
            for result in [
                TestResult::Fail {
                    reason: "missing decision".into(),
                },
                TestResult::Skipped {
                    reason: "skipped".into(),
                },
                TestResult::ExpectedFailure {
                    reason: "known failure".into(),
                },
            ] {
                record.result = result;
                report.results.insert(case.id.into(), record);
                assert!(!report.passed(), "accepted invalid result for {}", case.id);
                record = report.results.remove(case.id).unwrap();
            }
            record.result = TestResult::Pass;
            report.results.insert(case.id.into(), record);
        }
        assert!(report.passed());
        report.stats.should_pass -= 1;
        assert!(!report.passed());
    }

    #[test]
    fn registered_command_runs_the_cases_and_returns_one_json_report() {
        use std::process::Command;
        let output = Command::new(env!("CARGO_BIN_EXE_bd-21fo-governor-conformance"))
            .arg("--json")
            .output()
            .expect("start the governor conformance binary");
        let report: ConformanceReport = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|err| panic!("{err}: {}", String::from_utf8_lossy(&output.stderr)));
        assert!(output.status.success(), "{}", report.to_markdown());
        assert!(report.passed(), "{}", report.to_markdown());
        assert_eq!(report.stats.must_pass, 7);
        assert_eq!(report.stats.should_pass, 12);
        let invalid = Command::new(env!("CARGO_BIN_EXE_bd-21fo-governor-conformance"))
            .arg("--json=extra")
            .output()
            .unwrap();
        assert_eq!(invalid.status.code(), Some(2));
        assert!(invalid.stdout.is_empty());
        assert!(!invalid.stderr.is_empty());
    }

    #[test]
    fn test_conformance_case_coverage() {
        // Verify we have test cases for all major specification sections
        let mut has_acceptance_criteria = false;
        let mut has_invariants = false;
        let mut has_event_codes = false;
        let mut has_error_codes = false;
        let mut edge_cases = 0;

        for case in BD21FO_CONFORMANCE_CASES {
            match case.category {
                TestCategory::AcceptanceCriteria => has_acceptance_criteria = true,
                TestCategory::Invariants => has_invariants = true,
                TestCategory::EventCodes => has_event_codes = true,
                TestCategory::ErrorCodes => has_error_codes = true,
                TestCategory::EdgeCases => edge_cases += 1,
            }
        }

        assert!(has_acceptance_criteria, "Missing acceptance criteria tests");
        assert!(has_invariants, "Missing invariant tests");
        assert!(has_event_codes, "Missing event code tests");
        assert!(has_error_codes, "Missing error code tests");
        assert_eq!(edge_cases, 2);
        assert_eq!(BD21FO_CONFORMANCE_CASES.len(), 19);
    }
}
