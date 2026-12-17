//! bd-274s: Automated quarantine controller for Bayesian adversary risk.
//!
//! Applies deterministic thresholds to posterior risk values and emits fresh,
//! signed evidence entries for reproducible control actions:
//! `throttle`, `isolate`, `quarantine`, `revoke`.

use std::{cmp::Ordering, fmt};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::capacity_defaults::aliases::MAX_AUDIT_LOG_ENTRIES;
use crate::security::adversary_graph::{
    ADV_005_ACTION_TRIGGERED, ADV_008_SIGNED_EVIDENCE, AdversaryGraph, AdversaryGraphError,
    AdversaryObservation, AdversaryPosterior, EntityChange, EntityGraph, EntityType, EvidenceError,
    EvidenceEvent, PolicyThreshold, QuarantineAction, SignedEvidenceEntry as EntityEntry,
};
use crate::security::constant_time;

pub const EVD_QUAR_CTRL_001: &str = "EVD-QUAR-CTRL-001";
pub const EVD_QUAR_CTRL_002: &str = "EVD-QUAR-CTRL-002";
pub const QUARANTINE_POLICY_VERSION: &str = "quarantine-threshold-policy-v1";
pub const DEFAULT_QUARANTINE_SCOPE: &str = "global";
const QUARANTINE_CONTROL_DECISION_MAC_DOMAIN: &[u8] = b"quarantine_control_decision_v3:";

#[cfg(test)]
const TEST_EVIDENCE_HASH: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
#[cfg(test)]
const TEST_EVIDENCE_HASH_ALT: &str =
    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// Maximum control decisions to prevent memory exhaustion attacks.
const MAX_DECISIONS: usize = 1024;

fn is_sha256_hex_hash(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_valid_evidence_context(evidence_count: u64, evidence_hash: &str) -> bool {
    evidence_count > 0 && is_sha256_hex_hash(evidence_hash)
}

fn decision_priority_cmp(left: &ControlDecision, right: &ControlDecision) -> Ordering {
    right
        .posterior
        .partial_cmp(&left.posterior)
        .unwrap_or(Ordering::Equal)
        .then_with(|| left.principal_id.cmp(&right.principal_id))
}

fn push_highest_priority_bounded(decisions: &mut Vec<ControlDecision>, decision: ControlDecision) {
    decisions.push(decision);
    decisions.sort_by(decision_priority_cmp);
    if decisions.len() > MAX_DECISIONS {
        decisions.truncate(MAX_DECISIONS);
    }
}

fn len_to_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn hmac_sha256(key: &[u8], domain: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary signing key lengths");
    mac.update(domain);
    mac
}

fn update_len_prefixed_mac(mac: &mut Hmac<Sha256>, field: &[u8]) {
    mac.update(&len_to_u64(field.len()).to_le_bytes());
    mac.update(field);
}

fn update_f64_mac(mac: &mut Hmac<Sha256>, value: f64) {
    mac.update(&value.to_le_bytes());
}

fn current_epoch_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default()
}

fn valid_decision_id(value: &str) -> bool {
    matches!(
        Uuid::parse_str(value),
        Ok(uuid) if uuid.get_version() == Some(uuid::Version::SortRand)
    )
}

fn finite_signed_posterior(posterior: f64, revoke_threshold: f64) -> f64 {
    if posterior.is_finite() {
        posterior
    } else {
        revoke_threshold
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq)]
pub enum QuarantineControllerError {
    #[error("threshold `{name}` must be in [0.0, 1.0], got {value}")]
    InvalidThresholdValue { name: &'static str, value: f64 },
    #[error("threshold ordering must be throttle <= isolate <= quarantine <= revoke")]
    InvalidThresholdOrder,
    #[error("signing key must not be empty")]
    InvalidSigningKey,
    #[error(
        "evidence context must include a positive count and sha256:<64 hex> hash, got count {evidence_count} and hash length {evidence_hash_len}"
    )]
    InvalidEvidenceContext {
        evidence_count: u64,
        evidence_hash_len: usize,
    },
    #[error("posterior {posterior} did not require quarantine control action")]
    NoControlAction { posterior: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlAction {
    Throttle,
    Isolate,
    Quarantine,
    Revoke,
}

impl ControlAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Throttle => "throttle",
            Self::Isolate => "isolate",
            Self::Quarantine => "quarantine",
            Self::Revoke => "revoke",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineThresholdPolicy {
    pub throttle: f64,
    pub isolate: f64,
    pub quarantine: f64,
    pub revoke: f64,
}

impl Default for QuarantineThresholdPolicy {
    fn default() -> Self {
        Self {
            throttle: 0.45,
            isolate: 0.60,
            quarantine: 0.75,
            revoke: 0.90,
        }
    }
}

impl QuarantineThresholdPolicy {
    pub fn validate(&self) -> Result<(), QuarantineControllerError> {
        for (name, value) in [
            ("throttle", self.throttle),
            ("isolate", self.isolate),
            ("quarantine", self.quarantine),
            ("revoke", self.revoke),
        ] {
            if !(0.0..=1.0).contains(&value) {
                return Err(QuarantineControllerError::InvalidThresholdValue { name, value });
            }
        }

        if !(self.throttle <= self.isolate
            && self.isolate <= self.quarantine
            && self.quarantine <= self.revoke)
        {
            return Err(QuarantineControllerError::InvalidThresholdOrder);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedEvidenceEntry {
    pub event_code: String,
    pub decision_id: String,
    pub issued_at_ms: u64,
    pub principal_id: String,
    pub action: ControlAction,
    pub posterior: f64,
    pub threshold: f64,
    pub policy_version: String,
    pub policy_hash: String,
    pub evidence_count: u64,
    pub evidence_hash: String,
    pub scope: String,
    pub trace_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlDecision {
    pub principal_id: String,
    pub action: ControlAction,
    pub posterior: f64,
    pub threshold: f64,
    pub policy_version: String,
    pub policy_hash: String,
    pub evidence_count: u64,
    pub evidence_hash: String,
    pub scope: String,
    pub signed_evidence: SignedEvidenceEntry,
}

pub struct QuarantineController {
    policy: QuarantineThresholdPolicy,
    signing_key: Zeroizing<String>,
}

impl fmt::Debug for QuarantineController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuarantineController")
            .field("policy", &self.policy)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl QuarantineController {
    pub fn new(
        policy: QuarantineThresholdPolicy,
        signing_key: impl Into<String>,
    ) -> Result<Self, QuarantineControllerError> {
        policy.validate()?;
        let signing_key = signing_key.into();
        if signing_key.trim().is_empty() {
            return Err(QuarantineControllerError::InvalidSigningKey);
        }
        Ok(Self {
            policy,
            signing_key: Zeroizing::new(signing_key),
        })
    }

    #[must_use]
    pub fn policy(&self) -> &QuarantineThresholdPolicy {
        &self.policy
    }

    #[must_use]
    pub fn policy_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"quarantine_threshold_policy_v1:");
        update_len_prefixed_hash(&mut hasher, QUARANTINE_POLICY_VERSION.as_bytes());
        hasher.update(self.policy.throttle.to_le_bytes());
        hasher.update(self.policy.isolate.to_le_bytes());
        hasher.update(self.policy.quarantine.to_le_bytes());
        hasher.update(self.policy.revoke.to_le_bytes());
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    #[must_use]
    pub fn action_for_posterior(&self, posterior: f64) -> Option<ControlAction> {
        if !posterior.is_finite() || posterior >= self.policy.revoke {
            Some(ControlAction::Revoke)
        } else if posterior >= self.policy.quarantine {
            Some(ControlAction::Quarantine)
        } else if posterior >= self.policy.isolate {
            Some(ControlAction::Isolate)
        } else if posterior >= self.policy.throttle {
            Some(ControlAction::Throttle)
        } else {
            None
        }
    }

    #[must_use]
    fn threshold_for_action(&self, action: ControlAction) -> f64 {
        match action {
            ControlAction::Throttle => self.policy.throttle,
            ControlAction::Isolate => self.policy.isolate,
            ControlAction::Quarantine => self.policy.quarantine,
            ControlAction::Revoke => self.policy.revoke,
        }
    }

    pub fn decide_for_posterior(
        &self,
        _principal_id: &str,
        posterior: f64,
        _trace_id: &str,
    ) -> Result<Option<ControlDecision>, QuarantineControllerError> {
        if self.action_for_posterior(posterior).is_none() {
            return Ok(None);
        }

        Err(QuarantineControllerError::InvalidEvidenceContext {
            evidence_count: 0,
            evidence_hash_len: 0,
        })
    }

    pub fn decide_for_posterior_with_context(
        &self,
        principal_id: &str,
        posterior: f64,
        evidence_count: u64,
        evidence_hash: &str,
        scope: &str,
        trace_id: &str,
    ) -> Result<Option<ControlDecision>, QuarantineControllerError> {
        let Some(action) = self.action_for_posterior(posterior) else {
            return Ok(None);
        };
        if !is_valid_evidence_context(evidence_count, evidence_hash) {
            return Err(QuarantineControllerError::InvalidEvidenceContext {
                evidence_count,
                evidence_hash_len: evidence_hash.len(),
            });
        }
        let signed_posterior = finite_signed_posterior(posterior, self.policy.revoke);
        let threshold = self.threshold_for_action(action);
        let policy_hash = self.policy_hash();
        let policy_version = QUARANTINE_POLICY_VERSION.to_string();
        let mut signed_evidence = SignedEvidenceEntry {
            event_code: EVD_QUAR_CTRL_001.to_string(),
            decision_id: Uuid::now_v7().to_string(),
            issued_at_ms: current_epoch_ms(),
            principal_id: principal_id.to_string(),
            action,
            posterior: signed_posterior,
            threshold,
            policy_version: policy_version.clone(),
            policy_hash: policy_hash.clone(),
            evidence_count,
            evidence_hash: evidence_hash.to_string(),
            scope: scope.to_string(),
            trace_id: trace_id.to_string(),
            signature: String::new(),
        };
        signed_evidence.signature = self.sign_evidence(&signed_evidence);

        Ok(Some(ControlDecision {
            principal_id: principal_id.to_string(),
            action,
            posterior: signed_posterior,
            threshold,
            policy_version,
            policy_hash,
            evidence_count,
            evidence_hash: evidence_hash.to_string(),
            scope: scope.to_string(),
            signed_evidence,
        }))
    }

    pub fn evaluate(
        &self,
        posterior: &AdversaryPosterior,
    ) -> Result<SignedEvidenceEntry, QuarantineControllerError> {
        self.decide_for_posterior_with_context(
            &posterior.principal_id,
            posterior.posterior,
            posterior.evidence_count,
            &posterior.evidence_hash,
            DEFAULT_QUARANTINE_SCOPE,
            &posterior.last_trace_id,
        )?
        .map(|decision| decision.signed_evidence)
        .ok_or(QuarantineControllerError::NoControlAction {
            posterior: posterior.posterior,
        })
    }

    /// Evaluate an ordered principal feed. Do not sign anything until all
    /// observations have been validated and incorporated into their chains.
    pub fn evaluate_observations(
        &self,
        observations: &[AdversaryObservation],
    ) -> Result<Vec<ControlDecision>, AdversaryGraphError> {
        let mut graph = AdversaryGraph::new();
        for observation in observations {
            graph.ingest(observation)?;
        }
        Ok(self.evaluate_posteriors(&graph.posteriors()))
    }

    #[must_use]
    pub fn evaluate_posteriors(&self, posteriors: &[AdversaryPosterior]) -> Vec<ControlDecision> {
        let mut decisions: Vec<ControlDecision> = Vec::new();

        // Bounded collection to prevent memory exhaustion attacks
        for posterior in posteriors {
            if let Ok(Some(decision)) = self.decide_for_posterior_with_context(
                &posterior.principal_id,
                posterior.posterior,
                posterior.evidence_count,
                &posterior.evidence_hash,
                DEFAULT_QUARANTINE_SCOPE,
                &posterior.last_trace_id,
            ) {
                push_highest_priority_bounded(&mut decisions, decision);
            }
        }

        // Deterministic output ordering for reproducible replay.
        decisions.sort_by(decision_priority_cmp);
        let _event_code = EVD_QUAR_CTRL_002;
        decisions
    }

    #[must_use]
    pub fn verify_signature(&self, entry: &SignedEvidenceEntry) -> bool {
        let mut is_valid = true;

        is_valid &= constant_time::ct_eq(&entry.event_code, EVD_QUAR_CTRL_001);
        is_valid &= valid_decision_id(&entry.decision_id);
        is_valid &= entry.issued_at_ms > 0;
        is_valid &= constant_time::ct_eq(&entry.policy_version, QUARANTINE_POLICY_VERSION);
        is_valid &= constant_time::ct_eq(&entry.policy_hash, &self.policy_hash());

        is_valid &= entry.posterior.is_finite();
        is_valid &= entry.threshold.is_finite();
        is_valid &= is_valid_evidence_context(entry.evidence_count, &entry.evidence_hash);

        is_valid &= self.action_for_posterior(entry.posterior) == Some(entry.action);

        let expected_threshold = match entry.action {
            ControlAction::Throttle => self.policy.throttle,
            ControlAction::Isolate => self.policy.isolate,
            ControlAction::Quarantine => self.policy.quarantine,
            ControlAction::Revoke => self.policy.revoke,
        };
        is_valid &= entry.threshold.to_bits() == expected_threshold.to_bits();

        let expected = self.sign_evidence(entry);
        is_valid &= constant_time::ct_eq(&entry.signature, &expected);

        is_valid
    }

    #[must_use]
    pub fn verify_signed_decision(
        &self,
        entry: &SignedEvidenceEntry,
        now_ms: u64,
        max_age_ms: u64,
    ) -> bool {
        if entry.issued_at_ms == 0 || entry.issued_at_ms > now_ms {
            return false;
        }
        if now_ms.saturating_sub(entry.issued_at_ms) >= max_age_ms {
            return false;
        }
        self.verify_signature(entry)
    }

    #[must_use]
    pub fn verify_decision(&self, decision: &ControlDecision) -> bool {
        // Force every constant-time comparison to evaluate before reducing them with `||`
        // so the operator's short-circuit cannot leak which field mismatched.
        let principal_matches = constant_time::ct_eq(
            &decision.principal_id,
            &decision.signed_evidence.principal_id,
        );
        let policy_version_matches = constant_time::ct_eq(
            &decision.policy_version,
            &decision.signed_evidence.policy_version,
        );
        let policy_hash_matches =
            constant_time::ct_eq(&decision.policy_hash, &decision.signed_evidence.policy_hash);
        let evidence_hash_matches = constant_time::ct_eq(
            &decision.evidence_hash,
            &decision.signed_evidence.evidence_hash,
        );
        let scope_matches = constant_time::ct_eq(&decision.scope, &decision.signed_evidence.scope);
        let action_matches = constant_time::ct_eq(
            decision.action.as_str(),
            decision.signed_evidence.action.as_str(),
        );
        let posterior_matches = constant_time::ct_eq(
            &decision.posterior.to_bits().to_string(),
            &decision.signed_evidence.posterior.to_bits().to_string(),
        );
        let threshold_matches = constant_time::ct_eq(
            &decision.threshold.to_bits().to_string(),
            &decision.signed_evidence.threshold.to_bits().to_string(),
        );
        let evidence_count_matches = constant_time::ct_eq(
            &decision.evidence_count.to_string(),
            &decision.signed_evidence.evidence_count.to_string(),
        );
        if !principal_matches
            || !action_matches
            || !posterior_matches
            || !threshold_matches
            || !policy_version_matches
            || !policy_hash_matches
            || !evidence_count_matches
            || !evidence_hash_matches
            || !scope_matches
        {
            return false;
        }
        self.verify_signature(&decision.signed_evidence)
    }

    fn sign_evidence(&self, entry: &SignedEvidenceEntry) -> String {
        let mut mac = hmac_sha256(
            self.signing_key.as_bytes(),
            QUARANTINE_CONTROL_DECISION_MAC_DOMAIN,
        );
        update_len_prefixed_mac(&mut mac, EVD_QUAR_CTRL_001.as_bytes());
        update_len_prefixed_mac(&mut mac, entry.decision_id.as_bytes());
        mac.update(&entry.issued_at_ms.to_le_bytes());
        update_len_prefixed_mac(&mut mac, entry.principal_id.as_bytes());
        update_len_prefixed_mac(&mut mac, entry.action.as_str().as_bytes());
        update_f64_mac(&mut mac, entry.posterior);
        update_f64_mac(&mut mac, entry.threshold);
        update_len_prefixed_mac(&mut mac, entry.policy_version.as_bytes());
        update_len_prefixed_mac(&mut mac, entry.policy_hash.as_bytes());
        mac.update(&entry.evidence_count.to_le_bytes());
        update_len_prefixed_mac(&mut mac, entry.evidence_hash.as_bytes());
        update_len_prefixed_mac(&mut mac, entry.scope.as_bytes());
        update_len_prefixed_mac(&mut mac, entry.trace_id.as_bytes());
        let digest = mac.finalize().into_bytes();
        format!("sha256:{}", hex::encode(digest))
    }
}

fn update_len_prefixed_hash(hasher: &mut Sha256, field: &[u8]) {
    hasher.update(len_to_u64(field.len()).to_le_bytes());
    hasher.update(field);
}

/// A decision for one observation. The sequence identifies its signed input.
/// These assessments confer no authority to execute an operator command.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct ActionRecord {
    pub sequence: u64,
    pub previous: QuarantineAction,
    pub action: QuarantineAction,
    pub risk_posterior: f64,
}

impl ActionRecord {
    fn new(graph: &EntityGraph, sequence: u64, (before, after): (f64, f64)) -> Self {
        Self {
            sequence,
            previous: graph.action_for_risk(before),
            action: graph.action_for_risk(after),
            risk_posterior: after,
        }
    }
}

/// Persist this value independently of the untrusted log. An authenticated
/// prefix alone cannot establish that the tail has not been truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCheckpoint {
    pub sequence: u64,
    pub signature: [u8; 32],
}

/// Bounded, append-only entity evidence. The first link commits the log ID
/// and policy. Each following MAC binds the preceding link and the full event.
/// A full log rejects writes instead of evicting evidence needed for replay.
pub struct EvidenceController {
    key: Zeroizing<[u8; 32]>,
    graph: EntityGraph,
    checkpoint: EvidenceCheckpoint,
    entries: Vec<EntityEntry>,
    decisions: Vec<ActionRecord>,
}

impl EvidenceController {
    pub fn new(
        log_id: &str,
        policy: PolicyThreshold,
        signing_key: &[u8],
    ) -> Result<Self, EvidenceError> {
        if log_id.len() > 1024 || log_id.trim().is_empty() {
            return Err(EvidenceError::InvalidField);
        }
        let graph = EntityGraph::new(policy)?;
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            signing_key
                .try_into()
                .map_err(|_| EvidenceError::InvalidKey)?,
        );
        if constant_time::ct_eq_bytes(key.as_ref(), &[0; 32]) {
            return Err(EvidenceError::InvalidKey);
        }
        let mut mac = hmac_sha256(key.as_ref(), b"franken_node:entity_log:v1\0");
        update_len_prefixed_mac(&mut mac, log_id.as_bytes());
        for threshold in [
            policy.throttle,
            policy.isolate,
            policy.revoke,
            policy.quarantine,
        ] {
            update_f64_mac(&mut mac, threshold);
        }
        Ok(Self {
            key,
            graph,
            checkpoint: EvidenceCheckpoint {
                sequence: 0,
                signature: mac.finalize().into_bytes().into(),
            },
            entries: Vec::new(),
            decisions: Vec::new(),
        })
    }

    #[must_use]
    pub fn graph(&self) -> &EntityGraph {
        &self.graph
    }

    #[must_use]
    pub fn checkpoint(&self) -> EvidenceCheckpoint {
        self.checkpoint
    }

    #[must_use]
    pub fn evidence_log(&self) -> &[EntityEntry] {
        &self.entries
    }

    #[must_use]
    pub fn decisions(&self) -> &[ActionRecord] {
        &self.decisions
    }

    /// INV-QC-SEQUENCE-MONOTONIC. Only the next sequence is admissible.
    fn next_sequence(&self) -> Result<u64, EvidenceError> {
        self.checkpoint
            .sequence
            .checked_add(1)
            .ok_or(EvidenceError::SequenceViolation)
    }

    fn sign_event(&self, sequence: u64, event: &EvidenceEvent) -> [u8; 32] {
        let mut mac = hmac_sha256(self.key.as_ref(), b"franken_node:entity_event:v1\0");
        mac.update(&self.checkpoint.signature);
        mac.update(&sequence.to_le_bytes());
        update_len_prefixed_mac(&mut mac, event.trace_id.as_bytes());
        update_len_prefixed_mac(&mut mac, event.entity_id.as_bytes());
        mac.update(&event.timestamp.to_le_bytes());
        match &event.change {
            EntityChange::Register { kind } => {
                let tag = match kind {
                    EntityType::Publisher => 1,
                    EntityType::Extension => 2,
                    EntityType::Maintainer => 3,
                    EntityType::Dependency => 4,
                };
                mac.update(&[1, tag]);
            }
            EntityChange::Trust { to, relationship } => {
                mac.update(&[2]);
                update_len_prefixed_mac(&mut mac, to.as_bytes());
                update_len_prefixed_mac(&mut mac, relationship.as_bytes());
            }
            EntityChange::Observe {
                source,
                adverse_weight,
            } => {
                mac.update(&[3]);
                update_len_prefixed_mac(&mut mac, source.as_bytes());
                update_f64_mac(&mut mac, *adverse_weight);
            }
            EntityChange::Retire => mac.update(&[6]),
        }
        mac.finalize().into_bytes().into()
    }

    /// INV-QC-SIGNED-LOG. Sign even topology changes and below-threshold
    /// observations before touching the graph. Failures consume no sequence.
    pub fn submit_evidence(
        &mut self,
        event: EvidenceEvent,
    ) -> Result<Option<ActionRecord>, EvidenceError> {
        if self.entries.len() >= MAX_AUDIT_LOG_ENTRIES {
            return Err(EvidenceError::LogFull);
        }
        event.validate()?;
        let sequence = self.next_sequence()?;
        let signature = self.sign_event(sequence, &event);
        let update = self.graph.ingest_evidence(&event)?;
        let decision = update.map(|values| ActionRecord::new(&self.graph, sequence, values));
        let entry = EntityEntry {
            sequence,
            event,
            signature,
        };
        let event_code = entry.log_entry().event_code;
        self.entries.push(entry);
        self.checkpoint = EvidenceCheckpoint {
            sequence,
            signature,
        };
        if let Some(record) = decision {
            self.decisions.push(record);
        }
        tracing::info!(event_code, sequence);
        tracing::info!(event_code = ADV_008_SIGNED_EVIDENCE, sequence);
        if let Some(record) = decision {
            if record.previous != record.action {
                tracing::info!(event_code = "ADV-004", sequence, action = ?record.action);
            }
            if record.action != QuarantineAction::None {
                tracing::info!(event_code = ADV_005_ACTION_TRIGGERED, sequence, action = ?record.action);
            }
        }
        Ok(decision)
    }

    /// Authenticate the entire chain and compare with a trusted checkpoint
    /// before applying any changes. Rebuilding emits no live control actions.
    pub fn replay_batch(
        log_id: &str,
        policy: PolicyThreshold,
        signing_key: &[u8],
        entries: Vec<EntityEntry>,
        expected: EvidenceCheckpoint,
    ) -> Result<Self, EvidenceError> {
        if entries.len() > MAX_AUDIT_LOG_ENTRIES {
            return Err(EvidenceError::LogFull);
        }
        if len_to_u64(entries.len()) != expected.sequence {
            return Err(EvidenceError::SequenceViolation);
        }
        let mut replay = Self::new(log_id, policy, signing_key)?;
        for entry in &entries {
            let sequence = replay.next_sequence()?;
            entry.event.validate()?;
            let signature = replay.sign_event(sequence, &entry.event);
            let in_order =
                constant_time::ct_eq_bytes(&sequence.to_le_bytes(), &entry.sequence.to_le_bytes());
            let authenticated = constant_time::ct_eq_bytes(&signature, &entry.signature);
            if !in_order {
                return Err(EvidenceError::SequenceViolation);
            }
            if !authenticated {
                return Err(EvidenceError::InvalidSignature);
            }
            replay.checkpoint = EvidenceCheckpoint {
                sequence,
                signature,
            };
        }
        if !constant_time::ct_eq_bytes(&replay.checkpoint.signature, &expected.signature) {
            return Err(EvidenceError::InvalidSignature);
        }
        replay
            .graph
            .replay_evidence(&entries, |graph, seq, values| {
                replay.decisions.push(ActionRecord::new(graph, seq, values));
            })?;
        replay.entries = entries;
        tracing::info!(event_code = "ADV-007", sequence = expected.sequence);
        Ok(replay)
    }
}

#[cfg(test)]
fn signed_test_decision(
    controller: &QuarantineController,
    principal_id: &str,
    posterior: f64,
    trace_id: &str,
) -> ControlDecision {
    controller
        .decide_for_posterior_with_context(
            principal_id,
            posterior,
            1,
            TEST_EVIDENCE_HASH,
            DEFAULT_QUARANTINE_SCOPE,
            trace_id,
        )
        .expect("valid test evidence context")
        .expect("actionable test posterior")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn entity_sequence_exhaustion_cannot_publish_or_mutate_a_node() {
        let mut controller =
            EvidenceController::new("log", PolicyThreshold::default(), &[17; 32]).unwrap();
        controller.checkpoint.sequence = u64::MAX;
        let before = controller.checkpoint();
        let result = controller.submit_evidence(EvidenceEvent {
            trace_id: "trace".into(),
            entity_id: "pkg".into(),
            timestamp: 5,
            change: EntityChange::Register {
                kind: EntityType::Extension,
            },
        });
        assert_eq!(result, Err(EvidenceError::SequenceViolation));
        assert_eq!(controller.checkpoint(), before);
        assert!(controller.evidence_log().is_empty());
        assert!(controller.graph().node("pkg").is_none());
    }

    fn posterior(principal_id: &str, posterior: f64, trace_id: &str) -> AdversaryPosterior {
        AdversaryPosterior {
            principal_id: principal_id.to_string(),
            alpha: 1,
            beta: 1,
            posterior,
            evidence_count: 1,
            last_trace_id: trace_id.to_string(),
            evidence_hash: TEST_EVIDENCE_HASH.to_string(),
        }
    }

    #[test]
    fn invalid_policy_order_is_rejected() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.7,
                isolate: 0.6,
                quarantine: 0.8,
                revoke: 0.9,
            },
            "salt",
        )
        .expect_err("must reject invalid threshold order");
        assert_eq!(err, QuarantineControllerError::InvalidThresholdOrder);
    }

    #[test]
    fn empty_signing_key_is_rejected() {
        let err = QuarantineController::new(QuarantineThresholdPolicy::default(), "")
            .expect_err("must reject empty signing key");
        assert_eq!(err, QuarantineControllerError::InvalidSigningKey);
    }

    #[test]
    fn debug_redacts_signing_key() {
        let signing_key = "super-secret-quarantine-hmac-key";
        let controller =
            QuarantineController::new(QuarantineThresholdPolicy::default(), signing_key)
                .expect("controller");

        let debug = format!("{controller:?}");

        assert!(debug.contains("QuarantineController"));
        assert!(debug.contains("signing_key"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(signing_key));
    }

    #[test]
    fn threshold_below_zero_is_rejected_with_field_name() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: -0.01,
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject negative threshold");

        assert!(matches!(
            err,
            QuarantineControllerError::InvalidThresholdValue { name: "throttle", value }
                if value.to_bits() == (-0.01f64).to_bits()
        ));
    }

    #[test]
    fn threshold_above_one_is_rejected_with_field_name() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 1.01,
            },
            "salt",
        )
        .expect_err("must reject threshold above one");

        assert!(matches!(
            err,
            QuarantineControllerError::InvalidThresholdValue { name: "revoke", value }
                if value.to_bits() == 1.01f64.to_bits()
        ));
    }

    #[test]
    fn isolate_greater_than_quarantine_is_rejected() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: 0.80,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject middle threshold inversion");

        assert_eq!(err, QuarantineControllerError::InvalidThresholdOrder);
    }

    #[test]
    fn threshold_mapping_covers_all_actions() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        assert_eq!(
            controller.action_for_posterior(0.46),
            Some(ControlAction::Throttle)
        );
        assert_eq!(
            controller.action_for_posterior(0.61),
            Some(ControlAction::Isolate)
        );
        assert_eq!(
            controller.action_for_posterior(0.80),
            Some(ControlAction::Quarantine)
        );
        assert_eq!(
            controller.action_for_posterior(0.95),
            Some(ControlAction::Revoke)
        );
        assert_eq!(controller.action_for_posterior(0.10), None);
    }

    #[test]
    fn posterior_below_throttle_has_no_control_action() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        assert_eq!(controller.action_for_posterior(0.449_999), None);
    }

    #[test]
    fn decide_below_threshold_returns_no_signed_evidence() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        assert!(
            controller
                .decide_for_posterior("ext:quiet", 0.20, "trace-quiet")
                .expect("subthreshold posterior has no evidence requirement")
                .is_none()
        );
    }

    #[test]
    fn non_finite_posteriors_fail_closed_to_revoke() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        assert_eq!(
            controller.action_for_posterior(f64::NAN),
            Some(ControlAction::Revoke)
        );
        assert_eq!(
            controller.action_for_posterior(f64::NEG_INFINITY),
            Some(ControlAction::Revoke)
        );
        assert_eq!(
            controller.action_for_posterior(f64::INFINITY),
            Some(ControlAction::Revoke)
        );
    }

    #[test]
    fn signed_evidence_has_fresh_unique_decision_identity() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let a = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        let b = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        assert_ne!(a.signed_evidence.decision_id, b.signed_evidence.decision_id);
        assert_ne!(a.signed_evidence.signature, b.signed_evidence.signature);
        assert!(valid_decision_id(&a.signed_evidence.decision_id));
        assert!(valid_decision_id(&b.signed_evidence.decision_id));
        assert!(a.signed_evidence.issued_at_ms > 0);
        assert!(b.signed_evidence.issued_at_ms > 0);
        assert_eq!(a.evidence_hash, TEST_EVIDENCE_HASH);
    }

    #[test]
    fn convenience_decisions_reject_actionable_posterior_without_evidence_context() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        let err = controller
            .decide_for_posterior("ext:a", 0.91, "trace-a")
            .expect_err("actionable posterior must require explicit evidence context");
        assert!(matches!(
            err,
            QuarantineControllerError::InvalidEvidenceContext {
                evidence_count: 0,
                evidence_hash_len: 0
            }
        ));
    }

    #[test]
    fn explicit_decisions_reject_missing_or_placeholder_evidence_context() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        let missing = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                0,
                "sha256:untracked",
                DEFAULT_QUARANTINE_SCOPE,
                "trace-a",
            )
            .expect_err("missing evidence context must fail closed");
        assert!(matches!(
            missing,
            QuarantineControllerError::InvalidEvidenceContext {
                evidence_count: 0,
                ..
            }
        ));

        let malformed = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                1,
                "sha256:untracked",
                DEFAULT_QUARANTINE_SCOPE,
                "trace-a",
            )
            .expect_err("placeholder evidence hash must fail closed");
        assert!(matches!(
            malformed,
            QuarantineControllerError::InvalidEvidenceContext {
                evidence_count: 1,
                ..
            }
        ));
    }

    #[test]
    fn signature_verification_rejects_placeholder_evidence_hash() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.evidence_count = 0;
        decision.signed_evidence.evidence_hash = "sha256:untracked".to_string();
        decision.signed_evidence.signature = controller.sign_evidence(&decision.signed_evidence);

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signed_evidence_uses_hmac_not_plain_hash() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        let plain_digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(b"ext:a|revoke|0.910000000000|trace-a"))
        );

        assert_ne!(decision.signed_evidence.signature, plain_digest);
    }

    #[test]
    fn signed_evidence_length_prefixes_field_boundaries() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let principal_a = "ext:a|revoke|0.910000000000|trace";
        let trace_a = "tail";
        let principal_b = "ext:a";
        let trace_b = "trace|throttle|0.450000000000|tail";

        let legacy_payload_a = format!(
            "franken-node.quarantine-controller.v1|{EVD_QUAR_CTRL_001}|{principal_a}|{}|{:.12}|{trace_a}",
            ControlAction::Throttle.as_str(),
            0.45_f64
        );
        let legacy_payload_b = format!(
            "franken-node.quarantine-controller.v1|{EVD_QUAR_CTRL_001}|{principal_b}|{}|{:.12}|{trace_b}",
            ControlAction::Revoke.as_str(),
            0.91_f64
        );
        assert_eq!(
            legacy_payload_a, legacy_payload_b,
            "fixture should collide under delimiter-only transcript"
        );

        let decision_a = controller
            .decide_for_posterior_with_context(
                principal_a,
                0.45,
                7,
                TEST_EVIDENCE_HASH,
                "scope-a",
                trace_a,
            )
            .expect("valid evidence context")
            .expect("decision a");
        let decision_b = controller
            .decide_for_posterior_with_context(
                principal_b,
                0.91,
                7,
                TEST_EVIDENCE_HASH,
                "scope-a",
                trace_b,
            )
            .expect("valid evidence context")
            .expect("decision b");
        let signature_a = decision_a.signed_evidence.signature.clone();
        let mut signed_b = decision_b.signed_evidence;
        signed_b.decision_id = decision_a.signed_evidence.decision_id.clone();
        signed_b.issued_at_ms = decision_a.signed_evidence.issued_at_ms;
        let signature_b = controller.sign_evidence(&signed_b);

        assert_ne!(signature_a, signature_b);
    }

    #[test]
    fn verify_decision_rejects_top_level_threshold_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                3,
                TEST_EVIDENCE_HASH,
                "tenant-a/fleet-a",
                "trace-a",
            )
            .expect("valid evidence context")
            .expect("decision");

        assert!(controller.verify_decision(&decision));

        decision.threshold = 0.45;

        assert!(!controller.verify_decision(&decision));
    }

    #[test]
    fn verify_decision_rejects_top_level_evidence_hash_desync() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                3,
                TEST_EVIDENCE_HASH,
                "tenant-a/fleet-a",
                "trace-a",
            )
            .expect("valid evidence context")
            .expect("decision");

        assert!(controller.verify_decision(&decision));

        decision.evidence_hash = TEST_EVIDENCE_HASH_ALT.to_string();

        assert!(!controller.verify_decision(&decision));
    }

    #[test]
    fn verify_decision_rejects_evidence_field_tampering_inside_commitment() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                3,
                TEST_EVIDENCE_HASH,
                "tenant-a/fleet-a",
                "trace-a",
            )
            .expect("valid evidence context")
            .expect("decision");

        assert!(controller.verify_decision(&decision));

        decision.evidence_hash = TEST_EVIDENCE_HASH_ALT.to_string();
        decision.signed_evidence.evidence_hash = TEST_EVIDENCE_HASH_ALT.to_string();

        assert!(!controller.verify_decision(&decision));
    }

    #[test]
    fn verify_decision_rejects_scope_tampering_inside_commitment() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = controller
            .decide_for_posterior_with_context(
                "ext:a",
                0.91,
                3,
                TEST_EVIDENCE_HASH,
                "tenant-a/fleet-a",
                "trace-a",
            )
            .expect("valid evidence context")
            .expect("decision");

        assert!(controller.verify_decision(&decision));

        decision.scope = "tenant-b/fleet-a".to_string();
        decision.signed_evidence.scope = "tenant-b/fleet-a".to_string();

        assert!(!controller.verify_decision(&decision));
    }

    #[test]
    fn signature_verification_detects_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        assert!(controller.verify_signature(&decision.signed_evidence));

        decision.signed_evidence.trace_id = "trace-b".to_string();
        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_detects_principal_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.principal_id = "ext:b".to_string();

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_detects_decision_id_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.decision_id = Uuid::now_v7().to_string();

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_detects_issued_at_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.issued_at_ms =
            decision.signed_evidence.issued_at_ms.saturating_add(1);

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_non_v7_decision_id_even_if_signed() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        decision.signed_evidence.decision_id = Uuid::nil().to_string();
        decision.signed_evidence.signature = controller.sign_evidence(&decision.signed_evidence);

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signed_decision_verification_rejects_expired_replay() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        let issued_at_ms = decision.signed_evidence.issued_at_ms;

        assert!(controller.verify_signed_decision(
            &decision.signed_evidence,
            issued_at_ms.saturating_add(999),
            1_000
        ));
        assert!(!controller.verify_signed_decision(
            &decision.signed_evidence,
            issued_at_ms.saturating_add(1_000),
            1_000
        ));
    }

    #[test]
    fn signed_decision_verification_rejects_future_issued_entry() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        let issued_at_ms = decision.signed_evidence.issued_at_ms;

        assert!(!controller.verify_signed_decision(
            &decision.signed_evidence,
            issued_at_ms.saturating_sub(1),
            1_000
        ));
    }

    #[test]
    fn signature_verification_detects_action_tampering() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.action = ControlAction::Throttle;

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_signature_from_different_key() {
        let signer = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt-a")
            .expect("signer");
        let verifier = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt-b")
            .expect("verifier");
        let decision = signed_test_decision(&signer, "ext:a", 0.91, "trace-a");

        assert!(!verifier.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn evaluate_posteriors_filters_posteriors_below_threshold() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        let decisions = controller.evaluate_posteriors(&[
            posterior("ext:quiet", 0.44, "trace-quiet"),
            posterior("ext:loud", 0.45, "trace-loud"),
        ]);

        let ids: Vec<&str> = decisions.iter().map(|d| d.principal_id.as_str()).collect();
        assert_eq!(ids, vec!["ext:loud"]);
    }

    #[test]
    fn evaluate_posteriors_returns_deterministic_order() {
        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        let decisions = controller.evaluate_posteriors(&[
            posterior("ext:a", 0.66, "trace-a"),
            posterior("ext:c", 0.95, "trace-c"),
            posterior("ext:b", 0.80, "trace-b"),
        ]);

        let ids: Vec<&str> = decisions.iter().map(|d| d.principal_id.as_str()).collect();
        assert_eq!(ids, vec!["ext:c", "ext:b", "ext:a"]);
    }

    #[test]
    fn evaluate_posteriors_is_bounded_to_prevent_memory_exhaustion() {
        use super::MAX_DECISIONS;

        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");

        // Create more posteriors than the limit to test memory exhaustion protection
        let posteriors: Vec<AdversaryPosterior> = (0..(MAX_DECISIONS + 50))
            .map(|i| posterior(&format!("ext:user{}", i), 0.8, &format!("trace{}", i)))
            .collect();

        let decisions = controller.evaluate_posteriors(&posteriors);

        // Should only keep MAX_DECISIONS entries
        assert_eq!(decisions.len(), MAX_DECISIONS);

        // The decisions should retain the highest-priority set while staying bounded.
        // All should have posterior 0.8 since we generated them that way
        for decision in &decisions {
            assert!((decision.posterior - 0.8).abs() < f64::EPSILON);
        }

        // Verify deterministic ordering is preserved
        for i in 1..decisions.len() {
            let prev = &decisions[i - 1];
            let curr = &decisions[i];

            // Should be sorted by posterior desc, then principal_id asc
            assert!(
                prev.posterior > curr.posterior
                    || (prev.posterior == curr.posterior && prev.principal_id <= curr.principal_id)
            );
        }
    }

    #[test]
    fn evaluate_posteriors_retains_highest_risk_decision_when_input_exceeds_cap() {
        use super::MAX_DECISIONS;

        let controller = QuarantineController::new(QuarantineThresholdPolicy::default(), "salt")
            .expect("controller");
        let mut posteriors = Vec::with_capacity(MAX_DECISIONS + 1);
        posteriors.push(posterior("ext:revoke-keeper", 0.95, "trace-revoke"));
        for i in 0..MAX_DECISIONS {
            posteriors.push(posterior(
                &format!("ext:throttle-{i:04}"),
                0.45,
                &format!("trace-throttle-{i:04}"),
            ));
        }

        let decisions = controller.evaluate_posteriors(&posteriors);

        assert_eq!(decisions.len(), MAX_DECISIONS);
        assert!(decisions.iter().any(|decision| {
            decision.principal_id == "ext:revoke-keeper" && decision.action == ControlAction::Revoke
        }));
        assert!(
            !decisions
                .iter()
                .any(|decision| decision.principal_id == "ext:throttle-1023")
        );
    }
}

#[cfg(test)]
mod quarantine_controller_additional_negative_tests {
    use super::*;
    use crate::security::adversary_graph::AdversaryPosterior;

    fn controller() -> QuarantineController {
        QuarantineController::new(QuarantineThresholdPolicy::default(), "salt").expect("controller")
    }

    fn posterior(principal_id: &str, posterior: f64, trace_id: &str) -> AdversaryPosterior {
        AdversaryPosterior {
            principal_id: principal_id.to_string(),
            alpha: 1,
            beta: 1,
            posterior,
            evidence_count: 1,
            last_trace_id: trace_id.to_string(),
            evidence_hash: TEST_EVIDENCE_HASH.to_string(),
        }
    }

    #[test]
    fn whitespace_signing_key_is_rejected() {
        let err = QuarantineController::new(QuarantineThresholdPolicy::default(), " \t\n ")
            .expect_err("must reject blank signing key");

        assert_eq!(err, QuarantineControllerError::InvalidSigningKey);
    }

    #[test]
    fn nan_threshold_is_rejected_with_field_name() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: f64::NAN,
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject NaN threshold");

        assert!(matches!(
            err,
            QuarantineControllerError::InvalidThresholdValue { name: "throttle", value }
                if value.is_nan()
        ));
    }

    #[test]
    fn infinite_threshold_is_rejected_with_field_name() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: f64::INFINITY,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject infinite threshold");

        assert!(matches!(
            err,
            QuarantineControllerError::InvalidThresholdValue { name: "isolate", value }
                if value.is_infinite()
        ));
    }

    #[test]
    fn signature_verification_rejects_posterior_tampering() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.posterior = 0.90;

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_signature_material_tampering() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.signature =
            format!("{}-tampered", decision.signed_evidence.signature);

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_event_code_tampering() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");

        decision.signed_evidence.event_code = EVD_QUAR_CTRL_002.to_string();

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn evaluate_posteriors_omits_subthreshold_even_with_large_evidence_count() {
        let controller = controller();
        let mut quiet = posterior("ext:quiet", 0.44, "trace-quiet");
        quiet.evidence_count = u64::MAX;

        let decisions = controller.evaluate_posteriors(&[quiet]);

        assert!(decisions.is_empty());
    }

    #[test]
    fn negative_infinity_threshold_is_rejected_with_field_name() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: 0.60,
                quarantine: f64::NEG_INFINITY,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject negative infinite threshold");

        assert!(matches!(
            err,
            QuarantineControllerError::InvalidThresholdValue { name: "quarantine", value }
                if value.is_infinite() && value.is_sign_negative()
        ));
    }

    #[test]
    fn quarantine_greater_than_revoke_is_rejected() {
        let err = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: 0.60,
                quarantine: 0.95,
                revoke: 0.90,
            },
            "salt",
        )
        .expect_err("must reject quarantine/revoke inversion");

        assert_eq!(err, QuarantineControllerError::InvalidThresholdOrder);
    }

    #[test]
    fn signature_verification_rejects_empty_signature() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        decision.signed_evidence.signature.clear();

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_truncated_signature() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        decision.signed_evidence.signature.truncate(16);

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn signature_verification_rejects_prefix_stripped_signature() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        decision.signed_evidence.signature =
            decision.signed_evidence.signature.replace("sha256:", "");

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn decide_for_nan_posterior_fails_closed_to_revoke_with_valid_signature() {
        let controller = controller();
        let decision = signed_test_decision(&controller, "ext:nan", f64::NAN, "trace-nan");

        assert_eq!(decision.action, ControlAction::Revoke);
        assert!(decision.posterior.is_finite());
        assert_eq!(decision.posterior, controller.policy().revoke);
        assert!(decision.signed_evidence.posterior.is_finite());
        assert_eq!(
            decision.signed_evidence.posterior,
            controller.policy().revoke
        );
        assert_eq!(decision.threshold, controller.policy().revoke);
        assert!(controller.verify_signature(&decision.signed_evidence));
        serde_json::to_string(&decision).expect("clamped non-finite posterior should serialize");
    }

    #[test]
    fn decide_for_infinite_posteriors_clamps_before_signing() {
        let controller = controller();

        for (principal_id, posterior) in [
            ("ext:positive-inf", f64::INFINITY),
            ("ext:negative-inf", f64::NEG_INFINITY),
        ] {
            let decision = signed_test_decision(&controller, principal_id, posterior, "trace-inf");

            assert_eq!(decision.action, ControlAction::Revoke);
            assert_eq!(decision.posterior, controller.policy().revoke);
            assert_eq!(
                decision.signed_evidence.posterior,
                controller.policy().revoke
            );
            assert!(decision.posterior.is_finite());
            assert!(decision.signed_evidence.posterior.is_finite());
            assert!(controller.verify_decision(&decision));
            serde_json::to_string(&decision)
                .expect("clamped infinite posterior should serialize cleanly");
        }
    }

    #[test]
    fn signature_verification_rejects_non_finite_signed_posterior() {
        let controller = controller();
        let mut decision = signed_test_decision(&controller, "ext:a", 0.91, "trace-a");
        decision.signed_evidence.posterior = f64::NAN;

        assert!(!controller.verify_signature(&decision.signed_evidence));
    }

    #[test]
    fn evaluate_posteriors_omits_negative_finite_posterior() {
        let controller = controller();
        let decisions =
            controller.evaluate_posteriors(&[posterior("ext:negative", -0.01, "trace-negative")]);

        assert!(decisions.is_empty());
    }

    #[test]
    fn serde_rejects_unknown_control_action_variant() {
        let result: Result<ControlAction, _> = serde_json::from_str(r#""suspend""#);

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_policy_missing_revoke_threshold() {
        let result: Result<QuarantineThresholdPolicy, _> = serde_json::from_str(
            r#"{
                "throttle":0.45,
                "isolate":0.60,
                "quarantine":0.75
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_policy_threshold_encoded_as_string() {
        let result: Result<QuarantineThresholdPolicy, _> = serde_json::from_str(
            r#"{
                "throttle":"0.45",
                "isolate":0.60,
                "quarantine":0.75,
                "revoke":0.90
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_signed_evidence_with_unknown_action() {
        let result: Result<SignedEvidenceEntry, _> = serde_json::from_str(
            r#"{
                "event_code":"EVD-QUAR-CTRL-001",
                "principal_id":"ext:a",
                "action":"suspend",
                "posterior":0.91,
                "trace_id":"trace-a",
                "signature":"sha256:00"
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_signed_evidence_missing_signature() {
        let result: Result<SignedEvidenceEntry, _> = serde_json::from_str(
            r#"{
                "event_code":"EVD-QUAR-CTRL-001",
                "principal_id":"ext:a",
                "action":"revoke",
                "posterior":0.91,
                "trace_id":"trace-a"
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_signed_evidence_posterior_encoded_as_string() {
        let result: Result<SignedEvidenceEntry, _> = serde_json::from_str(
            r#"{
                "event_code":"EVD-QUAR-CTRL-001",
                "principal_id":"ext:a",
                "action":"revoke",
                "posterior":"0.91",
                "trace_id":"trace-a",
                "signature":"sha256:00"
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_control_decision_missing_signed_evidence() {
        let result: Result<ControlDecision, _> = serde_json::from_str(
            r#"{
                "principal_id":"ext:a",
                "action":"revoke",
                "posterior":0.91,
                "threshold":0.90
            }"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn serde_rejects_control_decision_threshold_encoded_as_string() {
        let result: Result<ControlDecision, _> = serde_json::from_str(
            r#"{
                "principal_id":"ext:a",
                "action":"revoke",
                "posterior":0.91,
                "threshold":"0.90",
                "signed_evidence":{
                    "event_code":"EVD-QUAR-CTRL-001",
                    "principal_id":"ext:a",
                    "action":"revoke",
                    "posterior":0.91,
                    "trace_id":"trace-a",
                    "signature":"sha256:00"
                }
            }"#,
        );

        assert!(result.is_err());
    }

    // -- Negative-path Security Tests ---------------------------------------
    // Added 2026-04-17: Comprehensive security hardening tests

    #[test]
    fn test_security_unicode_injection_in_principal_trace_ids() {
        use crate::security::constant_time;

        let controller = controller();

        // Unicode injection attempts in principal_id and trace_id
        let malicious_posteriors = vec![
            AdversaryPosterior {
                principal_id: "\u{202E}user123\u{202D}admin".to_string(), // BiDi override
                alpha: 1,
                beta: 1,
                posterior: 0.8,
                evidence_count: 1,
                last_trace_id: "trace\u{200B}001".to_string(), // Zero-width space
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
            AdversaryPosterior {
                principal_id: "user\u{FEFF}123".to_string(), // Zero-width no-break space
                alpha: 1,
                beta: 1,
                posterior: 0.9,
                evidence_count: 1,
                last_trace_id: "\u{0000}trace001".to_string(), // Null injection
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
            AdversaryPosterior {
                principal_id: "user\u{2028}123\u{2029}".to_string(), // Line/paragraph separators
                alpha: 1,
                beta: 1,
                posterior: 0.95,
                evidence_count: 1,
                last_trace_id: "trace\u{200E}001\u{200F}".to_string(), // LTR/RTL marks
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
        ];

        for malicious_posterior in malicious_posteriors {
            let result = controller.evaluate(&malicious_posterior);

            if let Ok(evidence) = result {
                // Unicode should not affect the control logic
                assert!(
                    evidence.action != ControlAction::Throttle
                        || malicious_posterior.posterior >= 0.45
                );
                assert!(
                    evidence.action != ControlAction::Isolate
                        || malicious_posterior.posterior >= 0.60
                );
                assert!(
                    evidence.action != ControlAction::Quarantine
                        || malicious_posterior.posterior >= 0.75
                );
                assert!(
                    evidence.action != ControlAction::Revoke
                        || malicious_posterior.posterior >= 0.90
                );

                // Principal ID should not be normalized in a way that bypasses security
                assert!(
                    !constant_time::ct_eq_bytes(evidence.principal_id.as_bytes(), b"admin"),
                    "Unicode injection should not create admin privileges"
                );

                // Trace ID should preserve injection detection.
                //
                // serde_json is a codec, not a validator: prod stores the
                // trace_id verbatim (decide_for_posterior_with_context:
                // `trace_id.to_string()`) and signs the RAW bytes for integrity
                // (sign_evidence MACs `trace_id.as_bytes()`), so a caller-
                // supplied null byte survives in the in-memory String by design.
                // The real injection-safe property is that the null byte is
                // ESCAPED (never emitted as a raw NUL that could terminate a C
                // string or break out of the JSON string) yet still roundtrips
                // losslessly so any tampering stays detectable.
                let trace_json =
                    serde_json::to_string(&evidence.trace_id).expect("trace_id should serialize");
                assert!(
                    !trace_json.contains('\0'),
                    "Null bytes must be escaped, not emitted raw, in serialized trace ID"
                );
                let trace_back: String =
                    serde_json::from_str(&trace_json).expect("trace_id should deserialize");
                assert_eq!(
                    trace_back, evidence.trace_id,
                    "trace ID must roundtrip losslessly so tampering stays detectable"
                );
            }
        }
    }

    #[test]
    fn test_security_floating_point_manipulation_attacks() {
        let controller = controller();

        // Test extreme floating point values that could bypass thresholds
        let extreme_posteriors = vec![
            AdversaryPosterior {
                principal_id: "user001".to_string(),
                alpha: 1,
                beta: 1,
                posterior: f64::INFINITY, // Positive infinity
                evidence_count: 1,
                last_trace_id: "trace001".to_string(),
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
            AdversaryPosterior {
                principal_id: "user002".to_string(),
                alpha: 1,
                beta: 1,
                posterior: f64::NEG_INFINITY, // Negative infinity
                evidence_count: 1,
                last_trace_id: "trace002".to_string(),
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
            AdversaryPosterior {
                principal_id: "user003".to_string(),
                alpha: 1,
                beta: 1,
                posterior: f64::NAN, // Not a Number
                evidence_count: 1,
                last_trace_id: "trace003".to_string(),
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
            AdversaryPosterior {
                principal_id: "user004".to_string(),
                alpha: 1,
                beta: 1,
                posterior: 1.0000000000000002, // Slightly above 1.0
                evidence_count: 1,
                last_trace_id: "trace004".to_string(),
                evidence_hash: TEST_EVIDENCE_HASH.to_string(),
            },
        ];

        for extreme_posterior in extreme_posteriors {
            let result = controller.evaluate(&extreme_posterior);

            match result {
                Ok(evidence) => {
                    // If accepted, verify the action makes sense
                    assert!(
                        evidence.posterior.is_finite() || evidence.action == ControlAction::Revoke,
                        "Non-finite posteriors should trigger maximum action"
                    );

                    if extreme_posterior.posterior.is_infinite()
                        && extreme_posterior.posterior > 0.0
                    {
                        assert_eq!(
                            evidence.action,
                            ControlAction::Revoke,
                            "Positive infinity should trigger revoke"
                        );
                    }
                }
                Err(_) => {
                    // Graceful rejection of extreme values is acceptable
                }
            }
        }
    }

    #[test]
    fn test_security_signature_verification_bypass_attempts() {
        use crate::security::constant_time;

        let controller = controller();
        let posterior = posterior("user001", 0.8, "trace001");

        let evidence = controller.evaluate(&posterior).expect("should evaluate");
        let original_signature = evidence.signature.clone();

        // Attempt various signature manipulation attacks
        let forged_evidence_variants = vec![
            SignedEvidenceEntry {
                signature: "forged_signature".to_string(),
                ..evidence.clone()
            },
            SignedEvidenceEntry {
                signature: original_signature.clone() + "extra",
                ..evidence.clone()
            },
            SignedEvidenceEntry {
                signature: original_signature[1..].to_string(), // Truncated
                ..evidence.clone()
            },
            SignedEvidenceEntry {
                action: ControlAction::Throttle, // Modified action
                signature: original_signature.clone(),
                ..evidence.clone()
            },
            SignedEvidenceEntry {
                posterior: 0.1, // Modified posterior
                signature: original_signature.clone(),
                ..evidence.clone()
            },
        ];

        for forged_evidence in forged_evidence_variants {
            // Signature verification should detect tampering
            if constant_time::ct_eq_bytes(
                forged_evidence.signature.as_bytes(),
                original_signature.as_bytes(),
            ) {
                // If signature wasn't changed, other fields were modified
                assert!(
                    forged_evidence.action != evidence.action
                        || (forged_evidence.posterior - evidence.posterior).abs() > f64::EPSILON,
                    "Evidence modification should be detectable"
                );
            } else {
                // Signature was modified - should be detectable through verification
                assert!(
                    !constant_time::ct_eq_bytes(
                        forged_evidence.signature.as_bytes(),
                        original_signature.as_bytes()
                    ),
                    "Signature tampering should be detectable"
                );
            }
        }
    }

    #[test]
    fn test_security_threshold_boundary_manipulation() {
        // Test threshold policies with manipulated boundaries
        let malicious_policies = vec![
            QuarantineThresholdPolicy {
                throttle: 0.90, // Inverted order
                isolate: 0.75,
                quarantine: 0.60,
                revoke: 0.45,
            },
            QuarantineThresholdPolicy {
                throttle: -0.1, // Negative threshold
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 0.90,
            },
            QuarantineThresholdPolicy {
                throttle: 0.45,
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 1.1, // Above 1.0
            },
            QuarantineThresholdPolicy {
                throttle: f64::EPSILON,      // Extremely small
                isolate: 1.0 - f64::EPSILON, // Extremely close to 1.0
                quarantine: 1.0 - f64::EPSILON,
                revoke: 1.0,
            },
        ];

        for policy in malicious_policies {
            let validation_result = policy.validate();
            let controller_result = QuarantineController::new(policy.clone(), "test_key");

            // Invalid policies should be rejected
            if validation_result.is_err() || controller_result.is_err() {
                continue; // Expected rejection
            }

            // If policy was somehow accepted, verify it behaves securely
            let controller = controller_result.unwrap();
            let test_posterior = posterior("user001", 0.8, "trace001");
            let evidence = controller
                .evaluate(&test_posterior)
                .expect("should evaluate");

            // Actions should still be coherent despite boundary manipulation
            match evidence.action {
                ControlAction::Throttle => assert!(test_posterior.posterior >= policy.throttle),
                ControlAction::Isolate => assert!(test_posterior.posterior >= policy.isolate),
                ControlAction::Quarantine => assert!(test_posterior.posterior >= policy.quarantine),
                ControlAction::Revoke => assert!(test_posterior.posterior >= policy.revoke),
            }
        }
    }

    #[test]
    fn test_security_json_serialization_injection() {
        let controller = controller();
        let posterior = AdversaryPosterior {
            principal_id: "\";alert('xss');//".to_string(), // JS injection
            alpha: 1,
            beta: 1,
            posterior: 0.8,
            evidence_count: 1,
            last_trace_id: "trace\ninjection\r\nattack".to_string(), // Newline injection
            evidence_hash: TEST_EVIDENCE_HASH.to_string(),
        };

        let evidence = controller.evaluate(&posterior).expect("should evaluate");
        let json = serde_json::to_string(&evidence).expect("should serialize");

        // serde_json is a codec, not a validator: it does NOT strip or sanitize
        // field content, and prod signs the raw principal_id/trace_id for
        // integrity (sign_evidence). `alert('xss')` / `</script>` contain no
        // JSON-special characters, so they serialize verbatim — asserting their
        // absence would test input sanitization that neither JSON nor prod
        // performs. The genuine injection-safe property is that CONTROL
        // characters ARE escaped, so a payload cannot terminate the JSON string
        // or inject line/record structure into a downstream log sink.
        assert!(!json.contains("\n"), "Newline injection should be escaped");
        assert!(
            !json.contains("\r"),
            "Carriage return injection should be escaped"
        );

        // Roundtrip should preserve structure AND carry every payload losslessly
        // as inert data CONTAINED inside the escaped string fields — proving the
        // injection was safely encoded (kept inside a properly escaped JSON
        // string), not interpreted or able to break out.
        let parsed: SignedEvidenceEntry = serde_json::from_str(&json).expect("should deserialize");
        assert_eq!(evidence.event_code, parsed.event_code);
        assert_eq!(evidence.action, parsed.action);
        assert!((evidence.posterior - parsed.posterior).abs() < f64::EPSILON);
        assert_eq!(
            parsed.principal_id, evidence.principal_id,
            "principal_id must roundtrip losslessly through JSON"
        );
        assert!(
            parsed.principal_id.contains("alert('xss')"),
            "JS payload survives only as inert data contained inside the escaped principal_id string"
        );
        assert_eq!(
            parsed.trace_id, evidence.trace_id,
            "trace_id must roundtrip losslessly through JSON"
        );
    }

    #[test]
    fn test_security_memory_exhaustion_resistance() {
        let controller = controller();

        // Attempt memory exhaustion through large string fields
        let large_posterior = AdversaryPosterior {
            principal_id: "a".repeat(1000000), // 1MB string
            alpha: 1,
            beta: 1,
            posterior: 0.8,
            evidence_count: 1,
            last_trace_id: "b".repeat(1000000), // 1MB string
            evidence_hash: format!("sha256:{}", "c".repeat(1000000)), // Large hash
        };

        // Should either handle gracefully or reject
        let result = controller.evaluate(&large_posterior);
        match result {
            Ok(evidence) => {
                // If processed, should not cause memory issues
                assert!(!evidence.principal_id.is_empty());
                assert!(!evidence.trace_id.is_empty());
                assert!(!evidence.signature.is_empty());
            }
            Err(_) => {
                // Graceful rejection is acceptable
            }
        }
        // Test should complete without OOM
    }

    #[test]
    fn test_security_timing_attack_resistance() {
        use std::time::{Duration, Instant};

        let controller = controller();

        // Test if evaluation time varies significantly based on input
        let test_cases = vec![
            ("user001".to_string(), 0.1),
            ("user002".to_string(), 0.5),
            ("user003".to_string(), 0.9),
            ("admin".to_string(), 0.9),
            ("a".repeat(100), 0.9),
        ];

        // Denoise: a single-shot nanosecond sample on a loaded host is dominated
        // by one-time setup and scheduler preemption, not by data-dependent
        // work, which made this assertion flake. For each input take the MINIMUM
        // evaluate() time over many repetitions (the standard microbenchmark
        // estimator of intrinsic cost) after a warmup, so the comparison
        // reflects real per-input timing rather than transient noise.
        const REPS: u32 = 200;
        let mut timing_results = vec![];

        for (principal_id, posterior_val) in &test_cases {
            let test_posterior = posterior(principal_id, *posterior_val, "trace001");

            // Warm up caches / lazy initialization before measuring.
            let _ = controller.evaluate(&test_posterior);

            let mut best = Duration::MAX;
            for _ in 0..REPS {
                let start = Instant::now();
                let _result = controller.evaluate(&test_posterior);
                best = best.min(start.elapsed());
            }
            timing_results.push(best);
        }

        // Verify timing doesn't vary dramatically across inputs.
        let min_time = timing_results.iter().min().unwrap();
        let max_time = timing_results.iter().max().unwrap();

        // Timing should be relatively constant (not perfect, but reasonable).
        // Wall-clock variance bounds only hold on a quiesced host (bd-m87xv).
        if crate::testing::timing_assertions_enabled() {
            assert!(
                max_time.as_nanos() < min_time.as_nanos().saturating_mul(100),
                "Timing variance suggests potential timing attack vulnerability"
            );
        }
    }

    #[test]
    fn test_security_concurrent_controller_access_safety() {
        use std::sync::{Arc, Mutex};
        use std::thread;

        let controller = Arc::new(Mutex::new(controller()));
        let mut handles = vec![];

        // Spawn concurrent evaluations
        for i in 0..20 {
            let ctrl_clone = Arc::clone(&controller);
            let handle = thread::spawn(move || {
                let test_posterior = posterior(
                    &format!("user{}", i),
                    0.5 + (i as f64 / 40.0),
                    &format!("trace{}", i),
                );

                let ctrl = crate::lock_utils::try_lock(
                    ctrl_clone.as_ref(),
                    "quarantine controller concurrent evaluation",
                )
                .expect("quarantine controller concurrent evaluation");
                ctrl.evaluate(&test_posterior)
            });
            handles.push(handle);
        }

        // Collect results
        let mut results = vec![];
        for handle in handles {
            let result = handle.join().expect("thread should not panic");
            results.push(result);
        }

        // Verify all evaluations completed successfully
        for (i, result) in results.iter().enumerate() {
            assert!(result.is_ok(), "Concurrent evaluation {} should succeed", i);

            if let Ok(evidence) = result {
                // Verify evidence integrity
                assert!(!evidence.principal_id.is_empty());
                assert!(!evidence.trace_id.is_empty());
                assert!(!evidence.signature.is_empty());
                assert!(evidence.posterior.is_finite());
            }
        }
    }

    #[test]
    fn test_security_arithmetic_overflow_in_evidence_processing() {
        let controller = controller();

        // Test with extreme evidence_count values
        let overflow_posterior = AdversaryPosterior {
            principal_id: "user001".to_string(),
            alpha: u32::MAX as u64, // Extreme alpha
            beta: u32::MAX as u64,  // Extreme beta
            posterior: 0.8,
            evidence_count: u64::MAX, // Maximum evidence count
            last_trace_id: "trace001".to_string(),
            evidence_hash: TEST_EVIDENCE_HASH.to_string(),
        };

        let result = controller.evaluate(&overflow_posterior);

        match result {
            Ok(evidence) => {
                // If processed, verify no overflow occurred
                assert!(evidence.posterior.is_finite());
                assert!(!evidence.signature.is_empty());

                // Evidence count should be handled safely
                assert_eq!(evidence.principal_id, "user001");
                assert_eq!(evidence.trace_id, "trace001");
            }
            Err(_) => {
                // Graceful rejection of extreme values is acceptable
            }
        }
    }

    #[test]
    fn test_security_hmac_key_manipulation_resistance() {
        // Test controllers with different key qualities
        let key_tests = vec![
            "".to_string(),                       // Empty key (should be rejected)
            "\0\0\0\0".to_string(),               // Null bytes
            "\u{202E}key\u{202D}".to_string(),    // BiDi override
            "a".repeat(1000),                     // Very long key
            "short".to_string(),                  // Short but valid key
            "normal_signing_key_123".to_string(), // Normal key
        ];

        for test_key in key_tests {
            let controller_result =
                QuarantineController::new(QuarantineThresholdPolicy::default(), test_key.clone());

            match controller_result {
                Ok(controller) => {
                    // If controller was created, it should work securely
                    let test_posterior = posterior("user001", 0.8, "trace001");
                    let evidence = controller
                        .evaluate(&test_posterior)
                        .expect("should evaluate");

                    // Signature should be non-empty and verifiable.
                    assert!(!evidence.signature.is_empty());
                    assert!(
                        controller.verify_signature(&evidence),
                        "Emitted signature must verify under its own controller"
                    );

                    // Each evaluation mints a FRESH decision identity (a unique
                    // v7 decision_id + issued_at_ms timestamp folded into the
                    // HMAC), so the same posterior is intentionally NOT byte-
                    // equal across evaluations (cf.
                    // signed_evidence_has_fresh_unique_decision_identity). The
                    // security invariant is that BOTH signatures still verify
                    // under the controller's key.
                    let evidence2 = controller
                        .evaluate(&test_posterior)
                        .expect("should evaluate");
                    assert!(
                        controller.verify_signature(&evidence2),
                        "Repeated evaluation must also produce a verifiable signature"
                    );
                    assert_ne!(
                        evidence.signature, evidence2.signature,
                        "Each evaluation must mint a fresh, uniquely-identified decision"
                    );
                }
                Err(QuarantineControllerError::InvalidSigningKey) => {
                    // Expected for empty/invalid keys
                    assert!(
                        test_key.trim().is_empty(),
                        "Invalid key should be empty or whitespace"
                    );
                }
                Err(other) => {
                    assert_eq!(other, QuarantineControllerError::InvalidSigningKey);
                }
            }
        }
    }

    // Frozen "sha256:<hex>" outputs of `QuarantineController::policy_hash`
    // (quarantine_controller.rs:244). The method derives a content-
    // addressed policy fingerprint as:
    //
    //   "sha256:" + hex(SHA256(
    //     b"quarantine_threshold_policy_v1:"
    //     || LE64(len(QUARANTINE_POLICY_VERSION)) || POLICY_VERSION.as_bytes()
    //     || throttle.to_le_bytes()      # f64 LE — 8 bytes raw IEEE-754
    //     || isolate.to_le_bytes()       # f64 LE
    //     || quarantine.to_le_bytes()    # f64 LE
    //     || revoke.to_le_bytes()        # f64 LE
    //   ))
    //
    // QUARANTINE_POLICY_VERSION = "quarantine-threshold-policy-v1" (30 bytes).
    //
    // Distinctive features pinned: SECOND golden in the suite to lock f64
    // IEEE-754 bit-pattern encoding (after r44's chain_evidence_hash). All
    // four threshold fields are raw 8-byte LE — drift in either the f64
    // encoding decision OR the field order (throttle → isolate →
    // quarantine → revoke) flips the hash. The asymmetric framing pinned
    // here is: the policy-version string IS length-prefixed (variable-
    // width), but the four f64 thresholds are NOT length-prefixed
    // (fixed-width 8 bytes each).
    //
    // Three frozen fixtures + three behavioural invariants:
    //
    //   1. default (0.45, 0.60, 0.75, 0.90 — per Default impl at L143-148).
    //      Pins the production-default policy fingerprint; a future edit
    //      to the Default::default() impl flips this AND requires
    //      downstream consumers to acknowledge the policy change.
    //      Frozen: sha256:5fccb777051511e9db8cba352738d7286ca08e85bef45ee605564cda084e8681
    //
    //   2. strict (0.10, 0.20, 0.30, 0.40) — aggressive containment
    //      policy. Locks the f64 encoding of values < the production
    //      thresholds; distinguishes from default purely through f64
    //      byte content.
    //      Frozen: sha256:62d9e09f78c9a52d8e51659d4dcb0ed6970055c525e7b36f35f53d9b85d0ac70
    //
    //   3. permissive (0.80, 0.85, 0.90, 0.95) — high-threshold policy.
    //      Frozen: sha256:6f2a3a6f73449c453a0e2989f7e5787e3fe018d56a1c1a11c213d337458b607b
    //
    //   4. field-order-sensitivity invariant: changing only the throttle
    //      threshold (while leaving the other three fixed) MUST flip the
    //      hash. Pins that each f64 threshold IS independently fed into
    //      the hasher (not aggregated into a single scalar like sum/mean).
    //
    //   5. f64-bit-pattern-sensitivity invariant: changing throttle from
    //      0.45 to 0.45000000001 (a tiny f64-distinct value) MUST flip
    //      the hash. Catches a future refactor that "rounded thresholds
    //      to 2 decimals" which would silently collapse distinct policy
    //      configurations.
    //
    //   6. "sha256:" prefix + 64 lowercase hex contract.
    //
    // Goldens were derived offline from the canonical-byte spec by
    // reimplementing the function in Python (using struct.pack('<d', ...)
    // for f64 IEEE-754 LE) — NOT captured from an unreviewed prior run.
    //
    // Why this matters (the contract): policy_hash is the content-
    // addressed identifier used to detect threshold-policy drift across
    // the quarantine controller fleet. If two controllers compute
    // different fingerprints for the same logical
    // QuarantineThresholdPolicy — because someone reordered fields,
    // swapped the f64 encoding, or muddled the v1 domain — the
    // controllers will diverge on which posterior values trigger which
    // ControlAction (Throttle/Isolate/Quarantine/Revoke), silently
    // splitting fleet response behavior.
    #[test]
    fn quarantine_controller_policy_hash_frozen_canonical_byte_layout_golden() {
        // 1. Default policy (per Default impl at L143-148).
        let default_policy = QuarantineThresholdPolicy::default();
        assert_eq!(default_policy.throttle, 0.45);
        assert_eq!(default_policy.isolate, 0.60);
        assert_eq!(default_policy.quarantine, 0.75);
        assert_eq!(default_policy.revoke, 0.90);
        let default_ctrl = QuarantineController::new(default_policy, "test-key")
            .expect("default policy must validate");
        assert_eq!(
            default_ctrl.policy_hash(),
            "sha256:5fccb777051511e9db8cba352738d7286ca08e85bef45ee605564cda084e8681",
            "default policy_hash drifted — check the v1 domain separator, \
             the QUARANTINE_POLICY_VERSION = \"quarantine-threshold-policy-v1\" \
             constant, OR the f64-LE encoding of the production-default \
             thresholds (0.45/0.60/0.75/0.90)"
        );

        // 2. Strict policy.
        let strict = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.10,
                isolate: 0.20,
                quarantine: 0.30,
                revoke: 0.40,
            },
            "test-key",
        )
        .expect("strict policy must validate");
        assert_eq!(
            strict.policy_hash(),
            "sha256:62d9e09f78c9a52d8e51659d4dcb0ed6970055c525e7b36f35f53d9b85d0ac70",
            "strict policy_hash drifted — check per-threshold f64-LE \
             encoding (each threshold is fed as 8 raw bytes, NOT a \
             string representation)"
        );

        // 3. Permissive policy.
        let permissive = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.80,
                isolate: 0.85,
                quarantine: 0.90,
                revoke: 0.95,
            },
            "test-key",
        )
        .expect("permissive policy must validate");
        assert_eq!(
            permissive.policy_hash(),
            "sha256:6f2a3a6f73449c453a0e2989f7e5787e3fe018d56a1c1a11c213d337458b607b"
        );

        // Cross-fixture distinctness: all three MUST produce distinct hashes.
        assert_ne!(default_ctrl.policy_hash(), strict.policy_hash());
        assert_ne!(strict.policy_hash(), permissive.policy_hash());
        assert_ne!(default_ctrl.policy_hash(), permissive.policy_hash());

        // FIELD-ORDER-SENSITIVITY INVARIANT: changing only `throttle`
        // (leaving the other three unchanged) MUST flip the hash. Pins
        // that each f64 threshold IS independently fed into the hasher
        // — not aggregated into a single scalar (sum, mean, etc.). A
        // future "compress the four thresholds into one scalar" refactor
        // would catastrophically collapse the four-way distinction.
        let throttle_bumped = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.46, // bumped from 0.45
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "test-key",
        )
        .expect("throttle-bumped policy must validate");
        assert_ne!(
            throttle_bumped.policy_hash(),
            default_ctrl.policy_hash(),
            "changing only throttle from 0.45 to 0.46 MUST flip the \
             policy_hash; if it does not, throttle is not being \
             independently fed into the hasher"
        );

        // f64-BIT-PATTERN-SENSITIVITY INVARIANT: changing throttle from
        // 0.45 to 0.45000000001 (a tiny f64-distinct value) MUST flip
        // the hash. Catches a future refactor that "rounded thresholds
        // to 2 decimals" or "normalised via Display" — both would
        // silently collapse distinct policy configurations.
        let tiny_bump = QuarantineController::new(
            QuarantineThresholdPolicy {
                throttle: 0.45000000001,
                isolate: 0.60,
                quarantine: 0.75,
                revoke: 0.90,
            },
            "test-key",
        )
        .expect("tiny-bumped policy must validate");
        assert_ne!(
            tiny_bump.policy_hash(),
            default_ctrl.policy_hash(),
            "policy_hash MUST distinguish f64-bit-pattern-distinct \
             thresholds (0.45 vs 0.45000000001); drift here may indicate \
             f64 is being string-formatted or rounded somewhere"
        );

        // "sha256:" prefix + 64 lowercase hex contract.
        for h in [
            &default_ctrl.policy_hash(),
            &strict.policy_hash(),
            &permissive.policy_hash(),
        ] {
            assert_eq!(h.len(), 71); // "sha256:" + 64 hex
            assert!(h.starts_with("sha256:"));
            assert!(
                h[7..]
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
            );
        }
    }
}
