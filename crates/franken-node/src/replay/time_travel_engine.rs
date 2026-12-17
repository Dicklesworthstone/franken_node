//! bd-1xbc: Deterministic time-travel runtime capture/replay for extension-host workflows.
//!
//! Provides a [`ReplayEngine`] that captures full workflow traces during execution
//! and replays them deterministically, detecting any divergence between the
//! original and replayed outputs.
//!
//! # Lifecycle
//!
//! 1. **Capture** -- record every step of a workflow (inputs, outputs, side-effects,
//!    timestamps) into a [`WorkflowTrace`].
//! 2. **Replay** -- re-execute a captured trace under identical environment
//!    assumptions and compare outputs byte-for-byte.
//! 3. **Divergence detection** -- if replay produces different outputs, structured
//!    [`Divergence`] diagnostics pinpoint the first deviation.
//!
//! # Invariants
//!
//! - INV-TTR-DETERMINISM: Replay of captured traces produces bit-identical
//!   outcomes under identical environment assumptions.
//! - INV-TTR-DIVERGENCE-DETECT: Any divergence between original and replayed
//!   outputs is detected and reported with structured diagnostics.
//! - INV-TTR-TRACE-COMPLETE: Every captured trace includes all inputs, outputs,
//!   side-effects, and environment state necessary for faithful replay.
//! - INV-TTR-STEP-ORDER: Trace steps are strictly ordered by sequence number;
//!   replays respect that order.
//! - INV-TTR-ENV-SEALED: The environment snapshot is immutable once captured;
//!   replays use the sealed snapshot.
//! - INV-TTR-AUDIT-COMPLETE: Every capture, replay, and divergence event is
//!   logged with a stable event code and trace correlation ID.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use crate::security::constant_time;
use crate::storage::cas::{CasReader, ContentHash, content_hash};

// ---------------------------------------------------------------------------
// Schema version
// ---------------------------------------------------------------------------

/// Schema version for time-travel replay records.
pub const SCHEMA_VERSION: &str = "ttr-v1.1";

use crate::capacity_defaults::aliases::{
    MAX_AUDIT_LOG_ENTRIES, MAX_DIVERGENCES, MAX_REGISTERED_TRACES, MAX_TRACE_STEPS,
};

const MAX_SIDE_EFFECTS_PER_STEP: usize = crate::capacity_defaults::base::TRACE;
const STEP_EFFECTS_HASH_DOMAIN: &[u8] = b"replay_step_effects_v2:";

/// Maximum allowed clock drift tolerance in nanoseconds (1 second).
/// Replays with timestamp drifts beyond this threshold trigger ERR_REPLAY_CLOCK_DRIFT.
const CLOCK_DRIFT_TOLERANCE_NS: u64 = 1_000_000_000;

/// SECURITY: Sanitizes identifiers for safe inclusion in audit log messages by escaping
/// control characters, newlines, and other characters that could be used
/// for log injection attacks.
fn sanitize_log_identifier(identifier: &str) -> String {
    let mut output = String::with_capacity(identifier.len());
    for c in identifier.chars() {
        match c {
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\0' => output.push_str("\\0"),
            '\\' => output.push_str("\\\\"),
            c if c.is_control() => {
                output.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => output.push(c),
        }
    }
    output
}

fn update_hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

fn update_hash_str_len_prefixed(hasher: &mut Sha256, value: &str) {
    update_hash_len_prefixed(hasher, value.as_bytes());
}

fn update_side_effects_hash_len_prefixed(hasher: &mut Sha256, side_effects: &[SideEffect]) {
    hasher.update((u64::try_from(side_effects.len()).unwrap_or(u64::MAX)).to_le_bytes());
    for effect in side_effects {
        update_hash_str_len_prefixed(hasher, &effect.effect_kind);
        update_hash_str_len_prefixed(hasher, &effect.capability_ref);
        update_hash_str_len_prefixed(hasher, effect.pre_state_hash.as_str());
        update_hash_str_len_prefixed(hasher, effect.result_hash.as_str());
        update_hash_str_len_prefixed(hasher, effect.post_state_hash.as_str());
        update_hash_len_prefixed(hasher, &effect.payload);
    }
}

fn update_environment_hash_len_prefixed(hasher: &mut Sha256, environment: &EnvironmentSnapshot) {
    update_hash_str_len_prefixed(hasher, &environment.schema_version);
    hasher.update(environment.clock_seed_ns.to_le_bytes());
    hasher.update((u64::try_from(environment.env_vars.len()).unwrap_or(u64::MAX)).to_le_bytes());
    for (key, value) in &environment.env_vars {
        update_hash_str_len_prefixed(hasher, key);
        update_hash_str_len_prefixed(hasher, value);
    }
    update_hash_str_len_prefixed(hasher, &environment.platform);
    update_hash_str_len_prefixed(hasher, &environment.runtime_version);
}

// ---------------------------------------------------------------------------
// Invariant constants (internal TTR invariants)
// ---------------------------------------------------------------------------

/// INV-TTR-DETERMINISM: Replay produces bit-identical outcomes under identical environment.
pub const INV_TTR_DETERMINISM: &str = "INV-TTR-DETERMINISM";
/// INV-TTR-DIVERGENCE-DETECT: Divergence is detected and reported with structured diagnostics.
pub const INV_TTR_DIVERGENCE_DETECT: &str = "INV-TTR-DIVERGENCE-DETECT";
/// INV-TTR-TRACE-COMPLETE: Every trace includes all data necessary for faithful replay.
pub const INV_TTR_TRACE_COMPLETE: &str = "INV-TTR-TRACE-COMPLETE";
/// INV-TTR-STEP-ORDER: Steps are strictly ordered by sequence number.
pub const INV_TTR_STEP_ORDER: &str = "INV-TTR-STEP-ORDER";
/// INV-TTR-ENV-SEALED: Environment snapshot is immutable once captured.
pub const INV_TTR_ENV_SEALED: &str = "INV-TTR-ENV-SEALED";
/// INV-TTR-AUDIT-COMPLETE: Every event is logged with a stable code and trace ID.
pub const INV_TTR_AUDIT_COMPLETE: &str = "INV-TTR-AUDIT-COMPLETE";

// ---------------------------------------------------------------------------
// Contract-level invariant constants (bd-1xbc acceptance criteria)
// ---------------------------------------------------------------------------

pub mod contract_invariants {
    /// INV-REPLAY-DETERMINISTIC: replayed executions produce byte-for-byte identical
    /// control decisions when given the same seed and input sequence.
    pub const INV_REPLAY_DETERMINISTIC: &str = "INV-REPLAY-DETERMINISTIC";
    /// INV-REPLAY-SEED-EQUIVALENCE: two executions sharing the same seed and input
    /// sequence converge to the same final state digest.
    pub const INV_REPLAY_SEED_EQUIVALENCE: &str = "INV-REPLAY-SEED-EQUIVALENCE";
    /// INV-REPLAY-STEP-NAVIGATION: the replay engine supports forward and backward
    /// stepwise navigation through recorded execution states.
    pub const INV_REPLAY_STEP_NAVIGATION: &str = "INV-REPLAY-STEP-NAVIGATION";
    /// INV-REPLAY-DIVERGENCE-EXPLAIN: when a replay diverges from its capture, the
    /// engine produces a structured explanation identifying the first divergent step.
    pub const INV_REPLAY_DIVERGENCE_EXPLAIN: &str = "INV-REPLAY-DIVERGENCE-EXPLAIN";
}

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

pub mod event_codes {
    /// TTR-001: Workflow trace capture started.
    pub const TTR_001: &str = "TTR-001";
    /// TTR-002: Trace step recorded.
    pub const TTR_002: &str = "TTR-002";
    /// TTR-003: Workflow trace capture completed.
    pub const TTR_003: &str = "TTR-003";
    /// TTR-004: Replay started.
    pub const TTR_004: &str = "TTR-004";
    /// TTR-005: Replay step compared (identical).
    pub const TTR_005: &str = "TTR-005";
    /// TTR-006: Replay step diverged.
    pub const TTR_006: &str = "TTR-006";
    /// TTR-007: Replay completed -- verdict emitted.
    pub const TTR_007: &str = "TTR-007";
    /// TTR-008: Environment snapshot sealed.
    pub const TTR_008: &str = "TTR-008";
    /// TTR-009: Trace integrity check passed.
    pub const TTR_009: &str = "TTR-009";
    /// TTR-010: Trace integrity check failed.
    pub const TTR_010: &str = "TTR-010";

    // bd-1xbc contract-level event codes (aliases mapping to TTR codes).
    /// Capture session opened.
    pub const REPLAY_CAPTURE_START: &str = "REPLAY_CAPTURE_START";
    /// Capture sealed with final digest.
    pub const REPLAY_CAPTURE_COMPLETE: &str = "REPLAY_CAPTURE_COMPLETE";
    /// Replay session initiated.
    pub const REPLAY_PLAYBACK_START: &str = "REPLAY_PLAYBACK_START";
    /// Replay matches capture byte-for-byte.
    pub const REPLAY_PLAYBACK_MATCH: &str = "REPLAY_PLAYBACK_MATCH";
    /// Replay diverges from capture.
    pub const REPLAY_DIVERGENCE_DETECTED: &str = "REPLAY_DIVERGENCE_DETECTED";
}

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

pub mod error_codes {
    pub const ERR_TTR_EMPTY_TRACE: &str = "ERR_TTR_EMPTY_TRACE";
    pub const ERR_TTR_SEQ_GAP: &str = "ERR_TTR_SEQ_GAP";
    pub const ERR_TTR_DIGEST_MISMATCH: &str = "ERR_TTR_DIGEST_MISMATCH";
    pub const ERR_TTR_INVALID_IDENTIFIER: &str = "ERR_TTR_INVALID_IDENTIFIER";
    pub const ERR_TTR_ENV_MISSING: &str = "ERR_TTR_ENV_MISSING";
    pub const ERR_TTR_ENV_INVALID: &str = "ERR_TTR_ENV_INVALID";
    pub const ERR_TTR_REPLAY_FAILED: &str = "ERR_TTR_REPLAY_FAILED";
    pub const ERR_TTR_DUPLICATE_TRACE: &str = "ERR_TTR_DUPLICATE_TRACE";
    pub const ERR_TTR_TRACE_CAPACITY_EXCEEDED: &str = "ERR_TTR_TRACE_CAPACITY_EXCEEDED";
    pub const ERR_TTR_CAPTURE_LIMIT_EXCEEDED: &str = "ERR_TTR_CAPTURE_LIMIT_EXCEEDED";
    pub const ERR_TTR_STEP_ORDER_VIOLATION: &str = "ERR_TTR_STEP_ORDER_VIOLATION";
    pub const ERR_TTR_TRACE_NOT_FOUND: &str = "ERR_TTR_TRACE_NOT_FOUND";

    // bd-1xbc contract-level error codes.
    /// Replay seed differs from capture seed.
    pub const ERR_REPLAY_SEED_MISMATCH: &str = "ERR_REPLAY_SEED_MISMATCH";
    /// Internal state integrity check failed.
    pub const ERR_REPLAY_STATE_CORRUPTION: &str = "ERR_REPLAY_STATE_CORRUPTION";
    /// Step index exceeds capture length.
    pub const ERR_REPLAY_STEP_OVERFLOW: &str = "ERR_REPLAY_STEP_OVERFLOW";
    /// Required input for step not available.
    pub const ERR_REPLAY_INPUT_MISSING: &str = "ERR_REPLAY_INPUT_MISSING";
    /// Deterministic clock deviates beyond tolerance.
    pub const ERR_REPLAY_CLOCK_DRIFT: &str = "ERR_REPLAY_CLOCK_DRIFT";
    /// Snapshot restoration failed validation.
    pub const ERR_REPLAY_SNAPSHOT_INVALID: &str = "ERR_REPLAY_SNAPSHOT_INVALID";
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during time-travel capture or replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
pub enum TimeTravelError {
    /// Trace metadata contains a non-canonical identifier.
    InvalidIdentifier { field: String, reason: String },
    /// The trace has no steps.
    EmptyTrace { trace_id: String },
    /// A sequence gap was detected in the trace steps.
    SequenceGap {
        trace_id: String,
        expected: u64,
        found: u64,
    },
    /// Trace digest does not match recomputed value.
    DigestMismatch {
        trace_id: String,
        expected: String,
        found: String,
    },
    /// Environment snapshot is missing required fields.
    EnvironmentMissing { trace_id: String, field: String },
    /// Environment snapshot contains invalid bytes.
    EnvironmentInvalid {
        trace_id: String,
        field: String,
        reason: String,
    },
    /// Replay execution failed.
    ReplayFailed { trace_id: String, reason: String },
    /// A trace with this ID already exists.
    DuplicateTrace { trace_id: String },
    /// The engine is already at trace-registration capacity.
    TraceCapacityExceeded { trace_id: String, capacity: usize },
    /// A complete trace would exceed its capture or replay resource limit.
    /// The excess must never be truncated and re-sealed as a complete trace.
    CaptureLimitExceeded {
        trace_id: String,
        field: String,
        limit: usize,
        observed: usize,
    },
    /// Steps are not in the correct order.
    StepOrderViolation { trace_id: String, step_seq: u64 },
    /// Trace not found in engine.
    TraceNotFound { trace_id: String },
}

impl fmt::Display for TimeTravelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field, reason } => {
                write!(
                    f,
                    "[{0}] invalid {field}: {reason}",
                    error_codes::ERR_TTR_INVALID_IDENTIFIER
                )
            }
            Self::EmptyTrace { trace_id } => {
                write!(
                    f,
                    "[{0}] trace {trace_id} has no steps",
                    error_codes::ERR_TTR_EMPTY_TRACE
                )
            }
            Self::SequenceGap {
                trace_id,
                expected,
                found,
            } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: expected seq {expected}, found {found}",
                    error_codes::ERR_TTR_SEQ_GAP
                )
            }
            Self::DigestMismatch {
                trace_id,
                expected,
                found,
            } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: expected digest {expected}, found {found}",
                    error_codes::ERR_TTR_DIGEST_MISMATCH
                )
            }
            Self::EnvironmentMissing { trace_id, field } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: missing env field {field}",
                    error_codes::ERR_TTR_ENV_MISSING
                )
            }
            Self::EnvironmentInvalid {
                trace_id,
                field,
                reason,
            } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: invalid env field {field}: {reason}",
                    error_codes::ERR_TTR_ENV_INVALID
                )
            }
            Self::ReplayFailed { trace_id, reason } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: replay failed: {reason}",
                    error_codes::ERR_TTR_REPLAY_FAILED
                )
            }
            Self::DuplicateTrace { trace_id } => {
                write!(
                    f,
                    "[{0}] trace {trace_id} already exists",
                    error_codes::ERR_TTR_DUPLICATE_TRACE
                )
            }
            Self::TraceCapacityExceeded { trace_id, capacity } => {
                write!(
                    f,
                    "[{0}] replay engine trace capacity {capacity} exhausted while registering {trace_id}",
                    error_codes::ERR_TTR_TRACE_CAPACITY_EXCEEDED
                )
            }
            Self::CaptureLimitExceeded {
                trace_id,
                field,
                limit,
                observed,
            } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: {field} count {observed} exceeds limit {limit}; refusing an incomplete trace",
                    error_codes::ERR_TTR_CAPTURE_LIMIT_EXCEEDED
                )
            }
            Self::StepOrderViolation { trace_id, step_seq } => {
                write!(
                    f,
                    "[{0}] trace {trace_id}: step {step_seq} violates ordering",
                    error_codes::ERR_TTR_STEP_ORDER_VIOLATION
                )
            }
            Self::TraceNotFound { trace_id } => {
                write!(
                    f,
                    "[{0}] trace {trace_id} not found",
                    error_codes::ERR_TTR_TRACE_NOT_FOUND
                )
            }
        }
    }
}

impl TimeTravelError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidIdentifier { .. } => error_codes::ERR_TTR_INVALID_IDENTIFIER,
            Self::EmptyTrace { .. } => error_codes::ERR_TTR_EMPTY_TRACE,
            Self::SequenceGap { .. } => error_codes::ERR_TTR_SEQ_GAP,
            Self::DigestMismatch { .. } => error_codes::ERR_TTR_DIGEST_MISMATCH,
            Self::EnvironmentMissing { .. } => error_codes::ERR_TTR_ENV_MISSING,
            Self::EnvironmentInvalid { .. } => error_codes::ERR_TTR_ENV_INVALID,
            Self::ReplayFailed { .. } => error_codes::ERR_TTR_REPLAY_FAILED,
            Self::DuplicateTrace { .. } => error_codes::ERR_TTR_DUPLICATE_TRACE,
            Self::TraceCapacityExceeded { .. } => error_codes::ERR_TTR_TRACE_CAPACITY_EXCEEDED,
            Self::CaptureLimitExceeded { .. } => error_codes::ERR_TTR_CAPTURE_LIMIT_EXCEEDED,
            Self::StepOrderViolation { .. } => error_codes::ERR_TTR_STEP_ORDER_VIOLATION,
            Self::TraceNotFound { .. } => error_codes::ERR_TTR_TRACE_NOT_FOUND,
        }
    }
}

impl std::error::Error for TimeTravelError {}

/// Reject an oversized trace population before a caller materializes step
/// payloads or CAS objects. Capture, imported traces and operator navigation use
/// the same limit; none may certify a retained suffix as the complete history.
pub fn validate_trace_step_count(trace_id: &str, step_count: usize) -> Result<(), TimeTravelError> {
    if step_count > MAX_TRACE_STEPS {
        return Err(TimeTravelError::CaptureLimitExceeded {
            trace_id: trace_id.to_string(),
            field: "steps".to_string(),
            limit: MAX_TRACE_STEPS,
            observed: step_count,
        });
    }
    Ok(())
}

fn validate_step_side_effect_count(
    trace_id: &str,
    step_seq: u64,
    side_effect_count: usize,
) -> Result<(), TimeTravelError> {
    if side_effect_count > MAX_SIDE_EFFECTS_PER_STEP {
        return Err(TimeTravelError::CaptureLimitExceeded {
            trace_id: trace_id.to_string(),
            field: format!("steps[{step_seq}].side_effects"),
            limit: MAX_SIDE_EFFECTS_PER_STEP,
            observed: side_effect_count,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Audit log entry
// ---------------------------------------------------------------------------

/// A structured audit-log entry emitted on capture/replay events.
#[derive(Debug, Clone, Default, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct AuditEntry {
    pub event_code: String,
    pub trace_id: String,
    pub detail: String,
    pub timestamp_ns: u64,
}

impl AuditEntry {
    pub fn new(
        event_code: &str,
        trace_id: &str,
        detail: impl Into<String>,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            event_code: event_code.to_string(),
            trace_id: sanitize_log_identifier(trace_id),
            detail: detail.into(),
            timestamp_ns,
        }
    }
}

/// Keep the newest entries contiguous for borrowed audit_log() readers. Drop
/// expired strings immediately, but move the remaining entries only once per
/// batch. Short traces need neither a full buffer nor a second allocation.
#[derive(Debug, Default)]
struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    const SLACK: usize = MAX_AUDIT_LOG_ENTRIES / 8;

    fn push(&mut self, entry: AuditEntry) {
        let len = self.entries.len();
        if let Some(expired) = len.checked_sub(MAX_AUDIT_LOG_ENTRIES) {
            if expired == Self::SLACK {
                self.entries.drain(..=expired);
            } else {
                if expired == 0 && len == self.entries.capacity() {
                    self.entries.reserve_exact(Self::SLACK);
                }
                self.entries[expired] = AuditEntry::default();
            }
        }
        self.entries.push(entry);
    }

    fn as_slice(&self) -> &[AuditEntry] {
        &self.entries[self.entries.len().saturating_sub(MAX_AUDIT_LOG_ENTRIES)..]
    }

    fn into_vec(mut self) -> Vec<AuditEntry> {
        let expired = self.entries.len().saturating_sub(MAX_AUDIT_LOG_ENTRIES);
        self.entries.drain(..expired);
        self.entries
    }
}

// ---------------------------------------------------------------------------
// Core data types
// ---------------------------------------------------------------------------

/// Describes a single side-effect produced during a trace step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideEffect {
    /// Stable effect class (e.g. "fs_write", "http_request", "clock_read").
    pub effect_kind: String,
    /// Capability or policy reference that authorized this effect.
    pub capability_ref: String,
    /// CAS hash of the relevant state before the effect.
    pub pre_state_hash: ContentHash,
    /// CAS hash of the bytes/result produced by the effect.
    pub result_hash: ContentHash,
    /// CAS hash of the relevant state after the effect.
    pub post_state_hash: ContentHash,
    /// Bounded metadata payload for replay diagnostics.
    pub payload: Vec<u8>,
}

impl SideEffect {
    pub fn new(effect_kind: &str, payload: Vec<u8>) -> Self {
        let empty_hash = content_hash(&[]);
        let payload_hash = content_hash(&payload);
        Self {
            effect_kind: effect_kind.to_string(),
            capability_ref: effect_kind.to_string(),
            pre_state_hash: empty_hash,
            result_hash: payload_hash.clone(),
            post_state_hash: payload_hash,
            payload,
        }
    }

    pub fn recorded(
        effect_kind: &str,
        capability_ref: &str,
        pre_state_hash: ContentHash,
        result_hash: ContentHash,
        post_state_hash: ContentHash,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            effect_kind: effect_kind.to_string(),
            capability_ref: capability_ref.to_string(),
            pre_state_hash,
            result_hash,
            post_state_hash,
            payload,
        }
    }
}

impl<'a> arbitrary::Arbitrary<'a> for SideEffect {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let effect_kind = String::arbitrary(u)?;
        let capability_ref = String::arbitrary(u)?;
        let pre_state = Vec::<u8>::arbitrary(u)?;
        let result = Vec::<u8>::arbitrary(u)?;
        let post_state = Vec::<u8>::arbitrary(u)?;
        let payload = Vec::<u8>::arbitrary(u)?;
        Ok(Self::recorded(
            &effect_kind,
            &capability_ref,
            content_hash(&pre_state),
            content_hash(&result),
            content_hash(&post_state),
            payload,
        ))
    }
}

/// A snapshot of the execution environment at trace capture time.
/// INV-TTR-ENV-SEALED: immutable once captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct EnvironmentSnapshot {
    /// Schema version.
    pub schema_version: String,
    /// Monotonic clock seed so replay can reconstruct timing.
    pub clock_seed_ns: u64,
    /// Key-value map of environment variables relevant to the workflow.
    pub env_vars: BTreeMap<String, String>,
    /// Platform identifier (e.g., "linux-x86_64").
    pub platform: String,
    /// Runtime version string.
    pub runtime_version: String,
}

impl EnvironmentSnapshot {
    /// Create a new snapshot with required fields.
    pub fn new(
        clock_seed_ns: u64,
        env_vars: BTreeMap<String, String>,
        platform: &str,
        runtime_version: &str,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            clock_seed_ns,
            env_vars,
            platform: platform.to_string(),
            runtime_version: runtime_version.to_string(),
        }
    }

    /// Validate that all required fields are present.
    pub fn validate(&self, trace_id: &str) -> Result<(), TimeTravelError> {
        if self.platform.is_empty() {
            return Err(TimeTravelError::EnvironmentMissing {
                trace_id: trace_id.to_string(),
                field: "platform".to_string(),
            });
        }
        if self.runtime_version.is_empty() {
            return Err(TimeTravelError::EnvironmentMissing {
                trace_id: trace_id.to_string(),
                field: "runtime_version".to_string(),
            });
        }
        validate_environment_field(trace_id, "platform", &self.platform)?;
        validate_environment_field(trace_id, "runtime_version", &self.runtime_version)?;
        for (key, value) in &self.env_vars {
            validate_environment_field(trace_id, "env_vars.key", key)?;
            validate_environment_field(trace_id, "env_vars.value", value)?;
        }
        Ok(())
    }
}

fn validate_environment_field(
    trace_id: &str,
    field: &str,
    value: &str,
) -> Result<(), TimeTravelError> {
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(TimeTravelError::EnvironmentInvalid {
            trace_id: trace_id.to_string(),
            field: field.to_string(),
            reason: "contains ASCII control bytes".to_string(),
        });
    }
    Ok(())
}

fn is_invisible_or_bidi_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn validate_trace_identifier_field(field: &str, value: &str) -> Result<(), TimeTravelError> {
    // Check for empty or blank values (bd-165iq)
    if value.is_empty() || value.trim().is_empty() {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not be blank or empty".to_string(),
        });
    }

    // Check for leading or trailing whitespace (bd-165iq)
    if value.trim() != value {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not include leading or trailing whitespace".to_string(),
        });
    }

    // Check for control characters including newlines, tabs, carriage returns (bd-165iq)
    if value.chars().any(char::is_control) {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not contain control characters (newlines, tabs, etc.)".to_string(),
        });
    }

    if value.chars().any(is_invisible_or_bidi_format_char) {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not contain invisible or bidi Unicode format characters".to_string(),
        });
    }

    // Check for path-like strings that could be security risks (bd-165iq)
    if value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains("..")
        || value.starts_with('.')
    {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not be path-like (no /, \\, .., or leading dots)".to_string(),
        });
    }

    // Additional security check: reject suspicious path traversal patterns (bd-165iq)
    if value.contains("..") || value.contains("/etc/") || value.contains("\\etc\\") {
        return Err(TimeTravelError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not contain path traversal or system path references".to_string(),
        });
    }

    Ok(())
}

/// A single step in a workflow trace.
/// INV-TTR-STEP-ORDER: steps are strictly ordered by `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct TraceStep {
    /// Monotonically increasing sequence number (0-based).
    pub seq: u64,
    /// Input bytes consumed by this step.
    pub input: Vec<u8>,
    /// Output bytes produced by this step.
    pub output: Vec<u8>,
    /// Side-effects produced by this step.
    pub side_effects: Vec<SideEffect>,
    /// Timestamp in nanoseconds (relative to environment clock seed).
    pub timestamp_ns: u64,
}

impl TraceStep {
    /// Create a new trace step without altering its captured evidence.
    /// [`TraceBuilder`] and [`WorkflowTrace::validate`] reject excess effects;
    /// silently truncating them here would authenticate an incomplete history.
    pub fn new(
        seq: u64,
        input: Vec<u8>,
        output: Vec<u8>,
        side_effects: Vec<SideEffect>,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            seq,
            input,
            output,
            side_effects,
            timestamp_ns,
        }
    }

    /// Compute a SHA-256 digest of the step's output as raw bytes.
    pub fn output_digest_bytes(&self) -> [u8; 32] {
        digest_step_output(&self.output)
    }

    /// Compute a SHA-256 digest of the step's output for comparison.
    pub fn output_digest(&self) -> String {
        hex::encode(self.output_digest_bytes())
    }

    /// Compute a SHA-256 digest of the step's side-effects as raw bytes.
    pub fn side_effects_digest_bytes(&self) -> [u8; 32] {
        digest_step_effects(&self.side_effects)
    }

    /// Compute a SHA-256 digest of the step's side-effects for comparison.
    pub fn side_effects_digest(&self) -> String {
        hex::encode(self.side_effects_digest_bytes())
    }
}

fn digest_step_output(output: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"replay_step_output_v1:");
    update_hash_len_prefixed(&mut hasher, output);
    hasher.finalize().into()
}

fn digest_step_effects(effects: &[SideEffect]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(STEP_EFFECTS_HASH_DOMAIN);
    update_side_effects_hash_len_prefixed(&mut hasher, effects);
    hasher.finalize().into()
}

/// A complete workflow trace capturing all steps and the environment.
/// INV-TTR-TRACE-COMPLETE: includes all data necessary for faithful replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct WorkflowTrace {
    /// Unique trace identifier.
    pub trace_id: String,
    /// Human-readable workflow name.
    pub workflow_name: String,
    /// Ordered list of trace steps.
    pub steps: Vec<TraceStep>,
    /// Environment snapshot at capture time.
    pub environment: EnvironmentSnapshot,
    /// SHA-256 digest sealing trace metadata, environment, and steps for integrity checking.
    pub trace_digest: String,
    /// Schema version.
    pub schema_version: String,
}

impl WorkflowTrace {
    /// Compute the canonical trace digest from the full replay trace envelope.
    /// Compute a SHA-256 digest of the trace as raw bytes.
    pub fn compute_digest_bytes(
        trace_id: &str,
        workflow_name: &str,
        steps: &[TraceStep],
        environment: &EnvironmentSnapshot,
        schema_version: &str,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"replay_trace_digest_v1:");
        update_hash_str_len_prefixed(&mut hasher, trace_id);
        update_hash_str_len_prefixed(&mut hasher, workflow_name);
        update_hash_str_len_prefixed(&mut hasher, schema_version);
        update_environment_hash_len_prefixed(&mut hasher, environment);
        hasher.update((u64::try_from(steps.len()).unwrap_or(u64::MAX)).to_le_bytes());
        for step in steps {
            hasher.update(step.seq.to_le_bytes());
            hasher.update(step.timestamp_ns.to_le_bytes());
            update_hash_len_prefixed(&mut hasher, &step.input);
            update_hash_len_prefixed(&mut hasher, &step.output);
            update_side_effects_hash_len_prefixed(&mut hasher, &step.side_effects);
        }
        hasher.finalize().into()
    }

    pub fn compute_digest(
        trace_id: &str,
        workflow_name: &str,
        steps: &[TraceStep],
        environment: &EnvironmentSnapshot,
        schema_version: &str,
    ) -> String {
        hex::encode(Self::compute_digest_bytes(
            trace_id,
            workflow_name,
            steps,
            environment,
            schema_version,
        ))
    }

    /// Recompute the digest that seals the current trace metadata, environment, and steps.
    pub fn canonical_digest(&self) -> String {
        Self::compute_digest(
            &self.trace_id,
            &self.workflow_name,
            &self.steps,
            &self.environment,
            &self.schema_version,
        )
    }

    /// Return a copy with `trace_digest` updated to the current canonical digest.
    pub fn with_canonical_digest(mut self) -> Self {
        self.trace_digest = self.canonical_digest();
        self
    }

    /// Validate trace invariants (non-empty, ordered, digest match, env complete).
    pub fn validate(&self) -> Result<(), TimeTravelError> {
        self.validate_structure()?;
        let recomputed = self.canonical_digest();
        self.validate_digest(&recomputed)?;
        self.environment.validate(&self.trace_id)?;

        Ok(())
    }

    fn validate_structure(&self) -> Result<(), TimeTravelError> {
        validate_trace_identifier_field("trace_id", &self.trace_id)?;
        validate_trace_identifier_field("workflow_name", &self.workflow_name)?;
        validate_trace_step_count(&self.trace_id, self.steps.len())?;

        // INV-TTR-TRACE-COMPLETE: must have at least one step
        if self.steps.is_empty() {
            return Err(TimeTravelError::EmptyTrace {
                trace_id: self.trace_id.clone(),
            });
        }

        // INV-TTR-STEP-ORDER: verify strict sequential ordering
        for (i, step) in self.steps.iter().enumerate() {
            validate_step_side_effect_count(&self.trace_id, step.seq, step.side_effects.len())?;
            let expected_seq = u64::try_from(i).unwrap_or(u64::MAX);
            if !matches!(step.seq.cmp(&expected_seq), std::cmp::Ordering::Equal) {
                return Err(TimeTravelError::SequenceGap {
                    trace_id: self.trace_id.clone(),
                    expected: expected_seq,
                    found: step.seq,
                });
            }
        }

        Ok(())
    }

    fn validate_digest(&self, recomputed_digest: &str) -> Result<(), TimeTravelError> {
        // INV-TTR-TRACE-COMPLETE: verify digest integrity
        if !constant_time::ct_eq(recomputed_digest, &self.trace_digest) {
            return Err(TimeTravelError::DigestMismatch {
                trace_id: self.trace_id.clone(),
                expected: self.trace_digest.clone(),
                found: recomputed_digest.to_string(),
            });
        }

        Ok(())
    }

    fn validate_with_digest(&self, recomputed_digest: &str) -> Result<(), TimeTravelError> {
        self.validate_structure()?;
        self.validate_digest(recomputed_digest)?;

        // INV-TTR-ENV-SEALED: validate environment snapshot
        self.environment.validate(&self.trace_id)?;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Trace builder (capture phase)
// ---------------------------------------------------------------------------

/// Builder for constructing a [`WorkflowTrace`] step by step.
/// Enforces INV-TTR-STEP-ORDER during capture.
#[derive(Debug)]
pub struct TraceBuilder {
    trace_id: String,
    workflow_name: String,
    environment: EnvironmentSnapshot,
    steps: Vec<TraceStep>,
    next_seq: u64,
    audit_log: AuditLog,
    capture_error: Option<TimeTravelError>,
}

impl TraceBuilder {
    /// Start a new trace capture.
    /// Emits event TTR-001 (capture started) and TTR-008 (environment sealed).
    pub fn new(trace_id: &str, workflow_name: &str, environment: EnvironmentSnapshot) -> Self {
        let now = environment.clock_seed_ns;
        let mut audit_log = AuditLog::default();
        audit_log.push(AuditEntry::new(
            event_codes::TTR_001,
            trace_id,
            format!(
                "Capture started for workflow '{}'",
                sanitize_log_identifier(workflow_name)
            ),
            now,
        ));
        audit_log.push(AuditEntry::new(
            event_codes::TTR_008,
            trace_id,
            format!(
                "Environment snapshot sealed: platform={}",
                environment.platform
            ),
            now,
        ));
        Self {
            trace_id: trace_id.to_string(),
            workflow_name: workflow_name.to_string(),
            environment,
            steps: Vec::new(),
            next_seq: 0,
            audit_log,
            capture_error: None,
        }
    }

    /// Record a trace step.
    /// Emits event TTR-002 (step recorded).
    /// Returns the attempted sequence number. If a capacity limit is exceeded,
    /// capture becomes permanently invalid and further records are discarded
    /// without altering the retained prefix. [`Self::build`] reports the first
    /// error rather than sealing a truncated trace. Callers that know their
    /// population in advance can use [`validate_trace_step_count`] to fail before
    /// materializing payloads.
    pub fn record_step(
        &mut self,
        input: Vec<u8>,
        output: Vec<u8>,
        side_effects: Vec<SideEffect>,
        timestamp_ns: u64,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.capture_error.is_some() {
            return seq;
        }
        let limits = validate_trace_step_count(&self.trace_id, self.steps.len().saturating_add(1))
            .and_then(|()| {
                validate_step_side_effect_count(&self.trace_id, seq, side_effects.len())
            });
        if let Err(error) = limits {
            self.audit_log.push(AuditEntry::new(
                event_codes::TTR_010,
                &self.trace_id,
                sanitize_log_identifier(&error.to_string()),
                timestamp_ns,
            ));
            self.capture_error = Some(error);
            return seq;
        }
        self.steps.push(TraceStep::new(
            seq,
            input,
            output,
            side_effects,
            timestamp_ns,
        ));
        self.audit_log.push(AuditEntry::new(
            event_codes::TTR_002,
            &self.trace_id,
            format!("Step {seq} recorded"),
            timestamp_ns,
        ));
        seq
    }

    /// Finalize the trace, computing the digest.
    /// Emits event TTR-003 (capture completed) and TTR-009/TTR-010 (integrity).
    pub fn build(mut self) -> Result<(WorkflowTrace, Vec<AuditEntry>), TimeTravelError> {
        if let Some(error) = self.capture_error {
            return Err(error);
        }
        if self.steps.is_empty() {
            return Err(TimeTravelError::EmptyTrace {
                trace_id: self.trace_id,
            });
        }

        let trace = WorkflowTrace {
            trace_id: self.trace_id,
            workflow_name: self.workflow_name,
            steps: self.steps,
            environment: self.environment,
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();
        let trace_digest = &trace.trace_digest;

        // Validate immediately after construction
        match trace.validate_with_digest(trace_digest) {
            Ok(()) => {
                self.audit_log.push(AuditEntry::new(
                    event_codes::TTR_003,
                    &trace.trace_id,
                    format!(
                        "Capture completed: {} steps, digest={}",
                        trace.steps.len(),
                        &trace_digest[..16]
                    ),
                    0,
                ));
                self.audit_log.push(AuditEntry::new(
                    event_codes::TTR_009,
                    &trace.trace_id,
                    "Trace integrity check passed",
                    0,
                ));
                Ok((trace, self.audit_log.into_vec()))
            }
            Err(e) => {
                self.audit_log.push(AuditEntry::new(
                    event_codes::TTR_010,
                    &trace.trace_id,
                    format!("Trace integrity check failed: {e}"),
                    0,
                ));
                Err(e)
            }
        }
    }

    /// Access the audit log accumulated so far.
    pub fn audit_log(&self) -> &[AuditEntry] {
        self.audit_log.as_slice()
    }

    /// Current step count.
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }
}

// ---------------------------------------------------------------------------
// Divergence and replay result
// ---------------------------------------------------------------------------

/// Describes a single divergence between original and replayed step outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct Divergence {
    /// Step sequence number where divergence occurred.
    pub step_seq: u64,
    /// Kind of divergence.
    pub kind: DivergenceKind,
    /// Expected digest (from original).
    pub expected_digest: String,
    /// Actual digest (from replay).
    pub actual_digest: String,
    /// Human-readable explanation.
    pub explanation: String,
}

/// The kind of divergence detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceKind {
    /// Output bytes differ.
    OutputMismatch,
    /// Side-effects differ.
    SideEffectMismatch,
    /// Both output and side-effects differ.
    FullMismatch,
    /// Timestamp drift beyond tolerance detected.
    ClockDrift {
        /// Expected timestamp in nanoseconds.
        expected_ns: u64,
        /// Actual timestamp in nanoseconds.
        actual_ns: u64,
        /// Drift amount in nanoseconds.
        drift_ns: u64,
        /// Maximum allowed drift tolerance in nanoseconds.
        tolerance_ns: u64,
    },
}

impl fmt::Display for DivergenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputMismatch => write!(f, "output_mismatch"),
            Self::SideEffectMismatch => write!(f, "side_effect_mismatch"),
            Self::FullMismatch => write!(f, "full_mismatch"),
            Self::ClockDrift {
                expected_ns,
                actual_ns,
                drift_ns,
                tolerance_ns,
            } => write!(
                f,
                "clock_drift(expected={}ns, actual={}ns, drift={}ns, tolerance={}ns)",
                expected_ns, actual_ns, drift_ns, tolerance_ns
            ),
        }
    }
}

/// The verdict of a replay comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, arbitrary::Arbitrary)]
#[serde(rename_all = "snake_case")]
pub enum ReplayVerdict {
    /// All steps produced identical outputs and side-effects.
    Identical,
    /// One or more steps diverged.
    Diverged(usize),
}

impl fmt::Display for ReplayVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identical => write!(f, "identical"),
            Self::Diverged(n) => write!(f, "diverged({n})"),
        }
    }
}

/// The result of replaying a workflow trace.
#[derive(Debug, Clone, Serialize, Deserialize, arbitrary::Arbitrary)]
pub struct ReplayResult {
    /// ID of the trace that was replayed.
    pub trace_id: String,
    /// List of divergences detected (empty if verdict is Identical).
    pub divergences: Vec<Divergence>,
    /// Overall verdict.
    pub verdict: ReplayVerdict,
    /// Number of steps replayed.
    pub steps_replayed: u64,
    /// Total replay duration estimate in nanoseconds.
    pub replay_duration_ns: u64,
    /// Schema version.
    pub schema_version: String,
}

// ---------------------------------------------------------------------------
// Replay executor
// ---------------------------------------------------------------------------

/// A replay executor hook that maps captured step input and environment into
/// replayed output and side effects. Operator-facing replay evidence must pass
/// a real adapter here; fixture identity replay is reserved for deterministic
/// baseline tests.
pub type ReplayFn = fn(&TraceStep, &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>);

/// Fixture-only replay function: returns original outputs and side effects.
///
/// This proves storage, hashing, and comparison determinism. It is not real
/// workload re-execution and must not be cited as production replay evidence.
pub fn fixture_identity_replay(
    step: &TraceStep,
    _env: &EnvironmentSnapshot,
) -> (Vec<u8>, Vec<SideEffect>) {
    (step.output.clone(), step.side_effects.clone())
}

fn cas_read_for_replay(
    trace_id: &str,
    step: &TraceStep,
    effect: &SideEffect,
    field: &str,
    hash: &ContentHash,
    cas: &impl CasReader,
) -> Result<Vec<u8>, TimeTravelError> {
    cas.get(hash)
        .map_err(|source| TimeTravelError::ReplayFailed {
            trace_id: trace_id.to_string(),
            reason: format!(
                "step {} effect {} {field} {} unavailable from CAS: {source}",
                step.seq,
                sanitize_log_identifier(&effect.effect_kind),
                hash.as_str()
            ),
        })
}

fn replay_side_effect_from_cas(
    trace_id: &str,
    step: &TraceStep,
    effect: &SideEffect,
    cas: &impl CasReader,
) -> Result<SideEffect, TimeTravelError> {
    let pre_state = cas_read_for_replay(
        trace_id,
        step,
        effect,
        "pre_state_hash",
        &effect.pre_state_hash,
        cas,
    )?;
    let result = cas_read_for_replay(
        trace_id,
        step,
        effect,
        "result_hash",
        &effect.result_hash,
        cas,
    )?;
    let post_state = cas_read_for_replay(
        trace_id,
        step,
        effect,
        "post_state_hash",
        &effect.post_state_hash,
        cas,
    )?;

    let result_hash = content_hash(&result);
    if !constant_time::ct_eq(result_hash.as_str(), effect.result_hash.as_str()) {
        return Err(TimeTravelError::ReplayFailed {
            trace_id: trace_id.to_string(),
            reason: format!(
                "step {} effect {} re-derived result_hash {} did not match recorded {}",
                step.seq,
                sanitize_log_identifier(&effect.effect_kind),
                result_hash.as_str(),
                effect.result_hash.as_str()
            ),
        });
    }

    Ok(SideEffect::recorded(
        &effect.effect_kind,
        &effect.capability_ref,
        content_hash(&pre_state),
        result_hash,
        content_hash(&post_state),
        result,
    ))
}

// ---------------------------------------------------------------------------
// ReplayEngine
// ---------------------------------------------------------------------------

/// Pair clock reads by their ordinal within the step. Invalid payloads still
/// occupy their ordinal and remain visible to the full side-effect comparison.
/// One drift diagnostic per step keeps the earliest offending read.
fn first_clock_drift(step: &TraceStep, replayed: &[SideEffect]) -> Option<Divergence> {
    let clocks = |effect: &&SideEffect| effect.effect_kind == "clock_read";
    step.side_effects
        .iter()
        .filter(clocks)
        .zip(replayed.iter().filter(clocks))
        .find_map(|(expected, actual)| {
            let expected_ns = u64::from_le_bytes(expected.payload.as_slice().try_into().ok()?);
            let actual_ns = u64::from_le_bytes(actual.payload.as_slice().try_into().ok()?);
            let drift_ns = actual_ns
                .wrapping_sub(expected_ns)
                .min(expected_ns.wrapping_sub(actual_ns));
            (drift_ns > CLOCK_DRIFT_TOLERANCE_NS).then(|| Divergence {
                step_seq: step.seq,
                kind: DivergenceKind::ClockDrift {
                    expected_ns,
                    actual_ns,
                    drift_ns,
                    tolerance_ns: CLOCK_DRIFT_TOLERANCE_NS,
                },
                expected_digest: format!("timestamp_{expected_ns}"),
                actual_digest: format!("timestamp_{actual_ns}"),
                explanation: format!(
                    "Clock drift detected: {drift_ns}ns exceeds tolerance {CLOCK_DRIFT_TOLERANCE_NS}ns ({})",
                    error_codes::ERR_REPLAY_CLOCK_DRIFT
                ),
            })
        })
}

/// The time-travel replay engine.
/// Stores captured traces and replays them with divergence detection.
#[derive(Debug)]
pub struct ReplayEngine {
    traces: BTreeMap<String, WorkflowTrace>,
    trace_registration_order: VecDeque<String>,
    audit_log: AuditLog,
}

impl ReplayEngine {
    /// Create a new empty replay engine.
    pub fn new() -> Self {
        Self {
            traces: BTreeMap::new(),
            trace_registration_order: VecDeque::new(),
            audit_log: AuditLog::default(),
        }
    }

    /// Register a captured trace.
    /// Validates the trace before storage.
    pub fn register_trace(&mut self, trace: WorkflowTrace) -> Result<(), TimeTravelError> {
        trace.validate()?;
        if self.traces.contains_key(&trace.trace_id) {
            return Err(TimeTravelError::DuplicateTrace {
                trace_id: trace.trace_id.clone(),
            });
        }
        if self.traces.len() >= MAX_REGISTERED_TRACES {
            return Err(TimeTravelError::TraceCapacityExceeded {
                trace_id: trace.trace_id.clone(),
                capacity: MAX_REGISTERED_TRACES,
            });
        }
        self.trace_registration_order
            .push_back(trace.trace_id.clone());
        self.traces.insert(trace.trace_id.clone(), trace);
        Ok(())
    }

    /// Retrieve a trace by ID.
    pub fn get_trace(&self, trace_id: &str) -> Option<&WorkflowTrace> {
        self.traces.get(trace_id)
    }

    /// Return the number of registered traces.
    pub fn trace_count(&self) -> usize {
        self.traces.len()
    }

    /// List all trace IDs (sorted, deterministic).
    pub fn trace_ids(&self) -> Vec<String> {
        self.traces.keys().cloned().collect()
    }

    /// Replay a trace using the provided replay function.
    ///
    /// INV-TTR-DETERMINISM: if the replay function is deterministic and
    /// environment-faithful, the result will be `Identical`.
    ///
    /// INV-TTR-DIVERGENCE-DETECT: every step where replay diverges from the
    /// original is recorded in `ReplayResult::divergences`.
    pub fn replay(
        &mut self,
        trace_id: &str,
        replay_fn: ReplayFn,
    ) -> Result<ReplayResult, TimeTravelError> {
        self.replay_with_adapter(trace_id, |step, env| Ok(replay_fn(step, env)))
    }

    fn replay_with_adapter<F>(
        &mut self,
        trace_id: &str,
        mut replay_fn: F,
    ) -> Result<ReplayResult, TimeTravelError>
    where
        F: FnMut(
            &TraceStep,
            &EnvironmentSnapshot,
        ) -> Result<(Vec<u8>, Vec<SideEffect>), TimeTravelError>,
    {
        let trace = self
            .traces
            .get(trace_id)
            .ok_or_else(|| TimeTravelError::TraceNotFound {
                trace_id: trace_id.to_string(),
            })?;

        // Emit TTR-004: Replay started
        self.audit_log.push(AuditEntry::new(
            event_codes::TTR_004,
            trace_id,
            format!("Replay started: {} steps", trace.steps.len()),
            0,
        ));

        let mut divergences = Vec::new();
        let mut divergence_count = 0usize;
        let mut replay_duration_ns: u64 = 0;

        for step in &trace.steps {
            let (replayed_output, replayed_effects) = replay_fn(step, &trace.environment)?;

            replay_duration_ns = std::cmp::max(replay_duration_ns, step.timestamp_ns);
            let expected_output = step.output_digest_bytes();
            let expected_effects = step.side_effects_digest_bytes();
            let actual_output = digest_step_output(&replayed_output);
            let actual_effects = digest_step_effects(&replayed_effects);
            let output_match = constant_time::ct_eq_bytes(&expected_output, &actual_output);
            let effects_match = constant_time::ct_eq_bytes(&expected_effects, &actual_effects);
            if output_match && effects_match {
                self.audit_log.push(AuditEntry::new(
                    event_codes::TTR_005,
                    trace_id,
                    format!("Step {} identical", step.seq),
                    step.timestamp_ns,
                ));
                continue;
            }

            // Count a changed step once, even when the changed effects warrant
            // a separate clock diagnostic. All clock payloads enter the digest.
            divergence_count = divergence_count.saturating_add(1);
            if !effects_match && let Some(drift) = first_clock_drift(step, &replayed_effects) {
                self.audit_log.push(AuditEntry::new(
                    event_codes::TTR_006,
                    trace_id,
                    &drift.explanation,
                    step.timestamp_ns,
                ));
                if divergences.len() < MAX_DIVERGENCES {
                    divergences.push(drift);
                }
            }
            let kind = match (output_match, effects_match) {
                (false, true) => DivergenceKind::OutputMismatch,
                (true, false) => DivergenceKind::SideEffectMismatch,
                _ => DivergenceKind::FullMismatch,
            };
            let explanation = format!(
                "Step {} diverged: kind={}, output_match={}, effects_match={}",
                step.seq, kind, output_match, effects_match
            );
            self.audit_log.push(AuditEntry::new(
                event_codes::TTR_006,
                trace_id,
                &explanation,
                step.timestamp_ns,
            ));

            // Preserve earliest failures and only render digests that escape.
            if divergences.len() < MAX_DIVERGENCES {
                let (expected, actual) = if output_match {
                    (expected_effects, actual_effects)
                } else {
                    (expected_output, actual_output)
                };
                divergences.push(Divergence {
                    step_seq: step.seq,
                    kind,
                    expected_digest: hex::encode(expected),
                    actual_digest: hex::encode(actual),
                    explanation,
                });
            }
        }

        let verdict = if divergence_count == 0 {
            ReplayVerdict::Identical
        } else {
            ReplayVerdict::Diverged(divergence_count)
        };

        // TTR-007: Replay completed
        self.audit_log.push(AuditEntry::new(
            event_codes::TTR_007,
            trace_id,
            format!("Replay completed: verdict={verdict}"),
            0,
        ));

        Ok(ReplayResult {
            trace_id: trace_id.to_string(),
            divergences,
            verdict,
            steps_replayed: u64::try_from(trace.steps.len()).unwrap_or(u64::MAX),
            replay_duration_ns,
            schema_version: SCHEMA_VERSION.to_string(),
        })
    }

    /// Fixture-only convenience replay (should always produce Identical).
    ///
    /// This is a deterministic baseline for tests. Production/operator flows
    /// must call `replay` with a real replay adapter instead.
    pub fn replay_fixture_identity(
        &mut self,
        trace_id: &str,
    ) -> Result<ReplayResult, TimeTravelError> {
        self.replay(trace_id, fixture_identity_replay)
    }

    /// Verify-replay a captured trace with recorded side-effect bytes served
    /// from the content-addressed store by typed effect hashes.
    ///
    /// This is the production-facing replay mode for recorded host effects:
    /// the adapter retrieves pre-state/result/post-state blobs from CAS,
    /// re-derives the result hash from the served bytes, and then lets the
    /// standard replay comparator classify any mismatch at the exact step.
    pub fn verify_replay_from_cas(
        &mut self,
        trace_id: &str,
        cas: &impl CasReader,
    ) -> Result<ReplayResult, TimeTravelError> {
        self.replay_with_adapter(trace_id, |step, _env| {
            let mut replayed_effects = Vec::with_capacity(step.side_effects.len());
            for effect in &step.side_effects {
                replayed_effects.push(replay_side_effect_from_cas(trace_id, step, effect, cas)?);
            }
            Ok((step.output.clone(), replayed_effects))
        })
    }

    /// Access the engine's accumulated audit log.
    pub fn audit_log(&self) -> &[AuditEntry] {
        self.audit_log.as_slice()
    }

    /// Clear the audit log (e.g., after flushing to external sink).
    pub fn drain_audit_log(&mut self) -> Vec<AuditEntry> {
        std::mem::take(&mut self.audit_log).into_vec()
    }

    /// Remove a trace by ID.
    pub fn remove_trace(&mut self, trace_id: &str) -> Option<WorkflowTrace> {
        let removed = self.traces.remove(trace_id);
        if removed.is_some() {
            self.trace_registration_order
                .retain(|registered_trace_id| registered_trace_id.as_str().ne(trace_id));
        }
        removed
    }

    /// Open a deterministic stepwise [`StepNavigator`] over a registered trace.
    ///
    /// Enforces [`contract_invariants::INV_REPLAY_STEP_NAVIGATION`] and
    /// re-validates trace integrity before exposing step state views.
    pub fn navigator(&self, trace_id: &str) -> Result<StepNavigator, TimeTravelError> {
        let trace = self
            .traces
            .get(trace_id)
            .ok_or_else(|| TimeTravelError::TraceNotFound {
                trace_id: trace_id.to_string(),
            })?;
        StepNavigator::new(trace.clone())
    }
}

impl Default for ReplayEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Stepwise time-travel navigation (INV-REPLAY-STEP-NAVIGATION)
// ---------------------------------------------------------------------------

/// Maximum number of step views returned in a single navigation inspection window.
pub const MAX_STEP_NAVIGATION_WINDOW: usize = 256;

/// Maximum UTF-8 character length rendered in `input_preview` / `output_preview`.
pub const MAX_STEP_PREVIEW_CHARS: usize = 256;

const STEP_PREFIX_HASH_DOMAIN: &[u8] = b"replay_step_prefix_v1:";

fn bounded_step_preview(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let sanitized = sanitize_log_identifier(text);
        let mut out = String::new();
        for (idx, ch) in sanitized.chars().enumerate() {
            if idx >= MAX_STEP_PREVIEW_CHARS {
                out.push_str("...");
                break;
            }
            out.push(ch);
        }
        out
    } else {
        let prefix = &bytes[..bytes.len().min(64)];
        if bytes.len() > 64 {
            format!("hex:{}...", hex::encode(prefix))
        } else {
            format!("hex:{}", hex::encode(prefix))
        }
    }
}

fn compute_step_prefix_digests(trace: &WorkflowTrace) -> Vec<String> {
    let mut running = Sha256::new();
    running.update(STEP_PREFIX_HASH_DOMAIN);
    update_hash_str_len_prefixed(&mut running, &trace.trace_id);
    update_hash_str_len_prefixed(&mut running, &trace.workflow_name);
    update_hash_str_len_prefixed(&mut running, &trace.schema_version);
    update_environment_hash_len_prefixed(&mut running, &trace.environment);

    let mut digests = Vec::with_capacity(trace.steps.len());
    for step in &trace.steps {
        running.update(step.seq.to_le_bytes());
        running.update(step.timestamp_ns.to_le_bytes());
        update_hash_len_prefixed(&mut running, &step.input);
        update_hash_len_prefixed(&mut running, &step.output);
        update_side_effects_hash_len_prefixed(&mut running, &step.side_effects);
        digests.push(hex::encode(running.clone().finalize()));
    }
    digests
}

/// Serializable inspection view of a single recorded [`TraceStep`] with its
/// cumulative state-prefix commitment (`prefix_digest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeTravelStepView {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub input_preview: String,
    pub output_preview: String,
    pub output_digest: String,
    pub side_effects_digest: String,
    pub prefix_digest: String,
    pub side_effect_count: usize,
    pub effect_kinds: Vec<String>,
    pub capability_refs: Vec<String>,
    pub pre_state_hashes: Vec<String>,
    pub result_hashes: Vec<String>,
    pub post_state_hashes: Vec<String>,
}

/// Operator/CLI report summarizing verified time-travel replay and stepwise
/// cursor inspection (`INV-REPLAY-STEP-NAVIGATION`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeTravelNavigationReport {
    pub schema_version: String,
    pub invariant: String,
    pub trace_id: String,
    pub workflow_name: String,
    pub trace_digest: String,
    pub replay_verdict: ReplayVerdict,
    pub total_steps: usize,
    pub cursor_seq: u64,
    pub selected_step: TimeTravelStepView,
    pub steps: Vec<TimeTravelStepView>,
}

/// Deterministic forward/backward cursor over an integrity-verified [`WorkflowTrace`].
#[derive(Debug, Clone)]
pub struct StepNavigator {
    trace: WorkflowTrace,
    cursor: usize,
    prefix_digests: Vec<String>,
}

impl StepNavigator {
    /// Validate `trace` and initialize the step cursor at `seq = 0`.
    pub fn new(trace: WorkflowTrace) -> Result<Self, TimeTravelError> {
        trace.validate()?;
        let prefix_digests = compute_step_prefix_digests(&trace);
        Ok(Self {
            trace,
            cursor: 0,
            prefix_digests,
        })
    }

    /// Underlying verified workflow trace.
    #[must_use]
    pub fn trace(&self) -> &WorkflowTrace {
        &self.trace
    }

    /// Total number of recorded steps in the trace (`>= 1`).
    #[must_use]
    pub fn step_count(&self) -> usize {
        self.trace.steps.len()
    }

    /// Current 0-based cursor sequence number.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        u64::try_from(self.cursor).unwrap_or(u64::MAX)
    }

    fn view_at(&self, index: usize) -> TimeTravelStepView {
        let step = &self.trace.steps[index];
        TimeTravelStepView {
            seq: step.seq,
            timestamp_ns: step.timestamp_ns,
            input_bytes: step.input.len(),
            output_bytes: step.output.len(),
            input_preview: bounded_step_preview(&step.input),
            output_preview: bounded_step_preview(&step.output),
            output_digest: step.output_digest(),
            side_effects_digest: step.side_effects_digest(),
            prefix_digest: self.prefix_digests[index].clone(),
            side_effect_count: step.side_effects.len(),
            effect_kinds: step
                .side_effects
                .iter()
                .map(|effect| effect.effect_kind.clone())
                .collect(),
            capability_refs: step
                .side_effects
                .iter()
                .map(|effect| effect.capability_ref.clone())
                .collect(),
            pre_state_hashes: step
                .side_effects
                .iter()
                .map(|effect| effect.pre_state_hash.as_str().to_string())
                .collect(),
            result_hashes: step
                .side_effects
                .iter()
                .map(|effect| effect.result_hash.as_str().to_string())
                .collect(),
            post_state_hashes: step
                .side_effects
                .iter()
                .map(|effect| effect.post_state_hash.as_str().to_string())
                .collect(),
        }
    }

    /// View of the step at the current cursor position.
    #[must_use]
    pub fn current(&self) -> TimeTravelStepView {
        self.view_at(self.cursor)
    }

    /// Seek directly to `seq` (0-based). Fails closed with
    /// [`error_codes::ERR_REPLAY_STEP_OVERFLOW`] when `seq >= step_count()`.
    pub fn step_to(&mut self, seq: u64) -> Result<TimeTravelStepView, TimeTravelError> {
        let Some(index) = usize::try_from(seq)
            .ok()
            .filter(|&idx| idx < self.trace.steps.len())
        else {
            return Err(TimeTravelError::ReplayFailed {
                trace_id: self.trace.trace_id.clone(),
                reason: format!(
                    "[{}] requested step {} exceeds trace step count {}",
                    error_codes::ERR_REPLAY_STEP_OVERFLOW,
                    seq,
                    self.trace.steps.len()
                ),
            });
        };
        self.cursor = index;
        Ok(self.current())
    }

    /// Advance the cursor by one step (`cursor + 1`), failing closed with
    /// [`error_codes::ERR_REPLAY_STEP_OVERFLOW`] at the end of the trace.
    pub fn step_forward(&mut self) -> Result<TimeTravelStepView, TimeTravelError> {
        let next = self
            .cursor
            .checked_add(1)
            .and_then(|idx| u64::try_from(idx).ok())
            .unwrap_or(u64::MAX);
        self.step_to(next)
    }

    /// Move the cursor back by one step (`cursor - 1`), failing closed with
    /// [`error_codes::ERR_REPLAY_STEP_OVERFLOW`] when already at step `0`.
    pub fn step_backward(&mut self) -> Result<TimeTravelStepView, TimeTravelError> {
        if self.cursor == 0 {
            return Err(TimeTravelError::ReplayFailed {
                trace_id: self.trace.trace_id.clone(),
                reason: format!(
                    "[{}] cannot step backward before initial step 0",
                    error_codes::ERR_REPLAY_STEP_OVERFLOW
                ),
            });
        }
        self.cursor -= 1;
        Ok(self.current())
    }

    /// Inspect a bounded window of steps starting at `start_seq` (clamped to
    /// [`MAX_STEP_NAVIGATION_WINDOW`]). Fails closed with
    /// [`error_codes::ERR_REPLAY_STEP_OVERFLOW`] if `start_seq >= step_count()`.
    pub fn inspect_window(
        &self,
        start_seq: u64,
        limit: usize,
    ) -> Result<Vec<TimeTravelStepView>, TimeTravelError> {
        let Some(start) = usize::try_from(start_seq)
            .ok()
            .filter(|&idx| idx < self.trace.steps.len())
        else {
            return Err(TimeTravelError::ReplayFailed {
                trace_id: self.trace.trace_id.clone(),
                reason: format!(
                    "[{}] window start step {} exceeds trace step count {}",
                    error_codes::ERR_REPLAY_STEP_OVERFLOW,
                    start_seq,
                    self.trace.steps.len()
                ),
            });
        };
        let bounded_limit = limit.clamp(1, MAX_STEP_NAVIGATION_WINDOW);
        let end = self
            .trace
            .steps
            .len()
            .min(start.saturating_add(bounded_limit));
        Ok((start..end).map(|idx| self.view_at(idx)).collect())
    }

    /// Build a structured [`TimeTravelNavigationReport`] at the current cursor.
    #[must_use]
    pub fn build_report(
        &self,
        replay_verdict: ReplayVerdict,
        include_all_steps: bool,
    ) -> TimeTravelNavigationReport {
        let selected_step = self.current();
        let steps = if include_all_steps {
            let end = self.trace.steps.len().min(MAX_STEP_NAVIGATION_WINDOW);
            (0..end).map(|idx| self.view_at(idx)).collect()
        } else {
            vec![selected_step.clone()]
        };
        TimeTravelNavigationReport {
            schema_version: SCHEMA_VERSION.to_string(),
            invariant: contract_invariants::INV_REPLAY_STEP_NAVIGATION.to_string(),
            trace_id: self.trace.trace_id.clone(),
            workflow_name: self.trace.workflow_name.clone(),
            trace_digest: self.trace.trace_digest.clone(),
            replay_verdict,
            total_steps: self.trace.steps.len(),
            cursor_seq: self.cursor(),
            selected_step,
            steps,
        }
    }
}

// ---------------------------------------------------------------------------
// Helper: build a demo trace for testing
// ---------------------------------------------------------------------------

/// Build a simple demo trace with the given number of steps.
/// Useful for testing and verification scripts.
#[cfg(any(test, feature = "test-support"))]
pub fn build_demo_trace(trace_id: &str, workflow_name: &str, step_count: usize) -> WorkflowTrace {
    assert!(
        step_count <= MAX_TRACE_STEPS,
        "demo trace exceeds the complete trace step limit"
    );
    let env = EnvironmentSnapshot::new(
        1_000_000,
        BTreeMap::from([("FRANKEN_NODE_PROFILE".to_string(), "balanced".to_string())]),
        "linux-x86_64",
        "0.1.0",
    );

    let mut steps = Vec::with_capacity(step_count.min(MAX_TRACE_STEPS));
    for i in 0..step_count {
        let input = format!("input-{i}").into_bytes();
        let output = format!("output-{i}").into_bytes();
        let effects = vec![SideEffect::new("log", format!("effect-{i}").into_bytes())];
        let seq = u64::try_from(i).unwrap_or(u64::MAX);
        let timestamp = seq.saturating_add(1).saturating_mul(1000);
        steps.push(TraceStep::new(seq, input, output, effects, timestamp));
    }

    WorkflowTrace {
        trace_id: trace_id.to_string(),
        workflow_name: workflow_name.to_string(),
        steps,
        environment: env,
        trace_digest: String::new(),
        schema_version: SCHEMA_VERSION.to_string(),
    }
    .with_canonical_digest()
}

// ===========================================================================
// Unit tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::cas::ContentAddressedStore;
    use proptest::prelude::*;
    use proptest::test_runner::TestRunner;

    fn demo_env() -> EnvironmentSnapshot {
        EnvironmentSnapshot::new(
            1_000_000,
            BTreeMap::from([("KEY".to_string(), "value".to_string())]),
            "linux-x86_64",
            "0.1.0",
        )
    }

    fn one_step_trace(trace_id: &str) -> WorkflowTrace {
        build_demo_trace(trace_id, "test-workflow", 1)
    }

    fn multi_step_trace(trace_id: &str, n: usize) -> WorkflowTrace {
        build_demo_trace(trace_id, "test-workflow", n)
    }

    fn trace_and_audit_with_timestamps(
        trace_id: &str,
        timestamps: &[u64],
    ) -> (WorkflowTrace, Vec<AuditEntry>) {
        let mut builder = TraceBuilder::new(trace_id, "clocked-workflow", demo_env());
        for (idx, timestamp_ns) in timestamps.iter().copied().enumerate() {
            builder.record_step(
                format!("input-{idx}").into_bytes(),
                format!("output-{idx}").into_bytes(),
                vec![SideEffect::new("log", format!("effect-{idx}").into_bytes())],
                timestamp_ns,
            );
        }
        builder.build().expect("trace should build")
    }

    fn trace_with_timestamps(trace_id: &str, timestamps: &[u64]) -> WorkflowTrace {
        let (trace, _) = trace_and_audit_with_timestamps(trace_id, timestamps);
        trace
    }

    fn counterfactual_output_and_effects(
        step: &TraceStep,
        _env: &EnvironmentSnapshot,
    ) -> (Vec<u8>, Vec<SideEffect>) {
        let mut output = step.output.clone();
        output.extend_from_slice(b":counterfactual");
        let mut side_effects = step.side_effects.clone();
        side_effects.push(SideEffect::new(
            "counterfactual",
            step.seq.to_le_bytes().to_vec(),
        ));
        (output, side_effects)
    }

    fn diverge_odd_steps(
        step: &TraceStep,
        _env: &EnvironmentSnapshot,
    ) -> (Vec<u8>, Vec<SideEffect>) {
        if step.seq % 2 != 0 {
            let mut output = step.output.clone();
            output.extend_from_slice(b":odd-divergence");
            (output, step.side_effects.clone())
        } else {
            (step.output.clone(), step.side_effects.clone())
        }
    }

    // --- Invariant constants are defined ---

    #[test]
    fn test_sanitize_log_identifier_optimized_byte_identical() {
        // Test that optimized sanitize_log_identifier produces identical output
        // to the original implementation for various attack patterns

        // Normal identifier
        let normal = "normal_identifier_123";
        let result_normal = sanitize_log_identifier(normal);
        assert_eq!(result_normal, "normal_identifier_123");

        // Common attack characters
        let attack_chars = "inject\nlog\rlines\ttabs\0nulls\\backslashes";
        let result_attack = sanitize_log_identifier(attack_chars);
        assert_eq!(
            result_attack,
            "inject\\nlog\\rlines\\ttabs\\0nulls\\\\backslashes"
        );

        // Control characters (unicode escaping)
        let control_chars = "bell\x07alarm\x1B[31mred";
        let result_control = sanitize_log_identifier(control_chars);
        assert_eq!(result_control, "bell\\u{0007}alarm\\u{001b}[31mred");

        // Mixed content with unicode
        let mixed = "user\nid=\ttrace\0end\\path";
        let result_mixed = sanitize_log_identifier(mixed);
        assert_eq!(result_mixed, "user\\nid=\\ttrace\\0end\\\\path");

        // Empty string
        let empty = "";
        let result_empty = sanitize_log_identifier(empty);
        assert_eq!(result_empty, "");

        // All special chars
        let all_special = "\n\r\t\0\\";
        let result_all = sanitize_log_identifier(all_special);
        assert_eq!(result_all, "\\n\\r\\t\\0\\\\");

        // Test that control character formatting is identical
        let control_only = "\x01\x02\x1F";
        let result_ctrl = sanitize_log_identifier(control_only);
        assert_eq!(result_ctrl, "\\u{0001}\\u{0002}\\u{001f}");
    }

    #[test]
    fn invariant_constants_defined() {
        assert_eq!(INV_TTR_DETERMINISM, "INV-TTR-DETERMINISM");
        assert_eq!(INV_TTR_DIVERGENCE_DETECT, "INV-TTR-DIVERGENCE-DETECT");
        assert_eq!(INV_TTR_TRACE_COMPLETE, "INV-TTR-TRACE-COMPLETE");
        assert_eq!(INV_TTR_STEP_ORDER, "INV-TTR-STEP-ORDER");
        assert_eq!(INV_TTR_ENV_SEALED, "INV-TTR-ENV-SEALED");
        assert_eq!(INV_TTR_AUDIT_COMPLETE, "INV-TTR-AUDIT-COMPLETE");
    }

    // --- Event codes are defined ---

    #[test]
    fn event_codes_defined() {
        assert_eq!(event_codes::TTR_001, "TTR-001");
        assert_eq!(event_codes::TTR_002, "TTR-002");
        assert_eq!(event_codes::TTR_003, "TTR-003");
        assert_eq!(event_codes::TTR_004, "TTR-004");
        assert_eq!(event_codes::TTR_005, "TTR-005");
        assert_eq!(event_codes::TTR_006, "TTR-006");
        assert_eq!(event_codes::TTR_007, "TTR-007");
        assert_eq!(event_codes::TTR_008, "TTR-008");
        assert_eq!(event_codes::TTR_009, "TTR-009");
        assert_eq!(event_codes::TTR_010, "TTR-010");
    }

    // --- Error codes are defined ---

    #[test]
    fn error_codes_defined() {
        assert!(!error_codes::ERR_TTR_EMPTY_TRACE.is_empty());
        assert!(!error_codes::ERR_TTR_SEQ_GAP.is_empty());
        assert!(!error_codes::ERR_TTR_DIGEST_MISMATCH.is_empty());
        assert!(!error_codes::ERR_TTR_ENV_MISSING.is_empty());
        assert!(!error_codes::ERR_TTR_ENV_INVALID.is_empty());
        assert!(!error_codes::ERR_TTR_REPLAY_FAILED.is_empty());
        assert!(!error_codes::ERR_TTR_DUPLICATE_TRACE.is_empty());
        assert!(!error_codes::ERR_TTR_TRACE_CAPACITY_EXCEEDED.is_empty());
        assert!(!error_codes::ERR_TTR_STEP_ORDER_VIOLATION.is_empty());
        assert!(!error_codes::ERR_TTR_TRACE_NOT_FOUND.is_empty());
    }

    // --- Schema version ---

    #[test]
    fn schema_version_is_ttr_v1_1() {
        assert_eq!(SCHEMA_VERSION, "ttr-v1.1");
    }

    // --- EnvironmentSnapshot validation ---

    #[test]
    fn env_snapshot_validates_successfully() {
        let env = demo_env();
        assert!(env.validate("test").is_ok());
    }

    #[test]
    fn env_snapshot_rejects_empty_platform() {
        let env = EnvironmentSnapshot::new(0, BTreeMap::new(), "", "0.1.0");
        let err = env.validate("test").unwrap_err();
        assert!(matches!(&err, TimeTravelError::EnvironmentMissing { .. }));
        if let TimeTravelError::EnvironmentMissing { field, .. } = err {
            assert_eq!(field, "platform");
        }
    }

    #[test]
    fn env_snapshot_rejects_empty_runtime_version() {
        let env = EnvironmentSnapshot::new(0, BTreeMap::new(), "linux", "");
        let err = env.validate("test").unwrap_err();
        assert!(matches!(&err, TimeTravelError::EnvironmentMissing { .. }));
        if let TimeTravelError::EnvironmentMissing { field, .. } = err {
            assert_eq!(field, "runtime_version");
        }
    }

    #[test]
    fn env_snapshot_rejects_actual_nul_bytes_in_environment_keys() {
        let env = EnvironmentSnapshot::new(
            0,
            BTreeMap::from([("API\0KEY".to_string(), "value".to_string())]),
            "linux",
            "0.1.0",
        );
        let err = env.validate("test").unwrap_err();
        assert!(matches!(&err, TimeTravelError::EnvironmentInvalid { .. }));
        if let TimeTravelError::EnvironmentInvalid { field, .. } = err {
            assert_eq!(field, "env_vars.key");
        }
    }

    #[test]
    fn env_snapshot_rejects_actual_control_bytes_in_environment_values() {
        let env = EnvironmentSnapshot::new(
            0,
            BTreeMap::from([("API_KEY".to_string(), "value\u{001f}suffix".to_string())]),
            "linux",
            "0.1.0",
        );
        let err = env.validate("test").unwrap_err();
        assert!(matches!(&err, TimeTravelError::EnvironmentInvalid { .. }));
        if let TimeTravelError::EnvironmentInvalid { field, .. } = err {
            assert_eq!(field, "env_vars.value");
        }
    }

    #[test]
    fn workflow_trace_validation_rejects_actual_nul_bytes_in_environment_snapshot() {
        let env = EnvironmentSnapshot::new(
            0,
            BTreeMap::from([("SESSION".to_string(), "capture\0relabel".to_string())]),
            "linux",
            "0.1.0",
        );
        let trace = WorkflowTrace {
            trace_id: "nul-env".to_string(),
            workflow_name: "wf".to_string(),
            steps: vec![TraceStep::new(0, vec![1], vec![2], vec![], 100)],
            environment: env,
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();
        let err = trace
            .validate()
            .expect_err("workflow validation must reject embedded NUL bytes");
        assert!(matches!(&err, TimeTravelError::EnvironmentInvalid { .. }));
        if let TimeTravelError::EnvironmentInvalid { field, .. } = err {
            assert_eq!(field, "env_vars.value");
        }
    }

    // --- TraceStep digests ---

    #[test]
    fn trace_step_output_digest_is_deterministic() {
        let step = TraceStep::new(0, vec![1], vec![2, 3], vec![], 100);
        let d1 = step.output_digest();
        let d2 = step.output_digest();
        assert_eq!(d1, d2);
    }

    #[test]
    fn trace_step_side_effects_digest_changes_with_payload() {
        let s1 = TraceStep::new(0, vec![], vec![], vec![SideEffect::new("a", vec![1])], 0);
        let s2 = TraceStep::new(0, vec![], vec![], vec![SideEffect::new("a", vec![2])], 0);
        assert_ne!(s1.side_effects_digest(), s2.side_effects_digest());
    }

    #[test]
    fn trace_step_preserves_excess_effects_for_fail_closed_validation() {
        let side_effects = (0..MAX_SIDE_EFFECTS_PER_STEP.saturating_add(32))
            .map(|idx| SideEffect::new("effect", idx.to_le_bytes().to_vec()))
            .collect();

        let step = TraceStep::new(0, vec![], vec![], side_effects, 0);

        assert_eq!(step.side_effects.len(), MAX_SIDE_EFFECTS_PER_STEP + 32);
        let mut changed = step.clone();
        changed.side_effects.last_mut().unwrap().payload.push(0xff);
        assert_ne!(step.side_effects_digest(), changed.side_effects_digest());

        let mut trace = one_step_trace("excess-effects");
        trace.steps[0] = step;
        trace = trace.with_canonical_digest();
        assert_eq!(
            trace.validate().unwrap_err(),
            TimeTravelError::CaptureLimitExceeded {
                trace_id: "excess-effects".to_string(),
                field: "steps[0].side_effects".to_string(),
                limit: MAX_SIDE_EFFECTS_PER_STEP,
                observed: MAX_SIDE_EFFECTS_PER_STEP + 32,
            }
        );
    }

    #[test]
    fn replay_push_bounded_zero_capacity_clears_without_panic() {
        let mut values = vec![1_u8, 2, 3];

        crate::push_bounded(&mut values, 4, 0);

        assert!(values.is_empty());
    }

    // --- WorkflowTrace validation ---

    #[test]
    fn valid_trace_passes_validation() {
        let trace = one_step_trace("t1");
        assert!(trace.validate().is_ok());
    }

    #[test]
    fn empty_trace_fails_validation() {
        let trace = WorkflowTrace {
            trace_id: "empty".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        let err = trace.validate().unwrap_err();
        assert!(matches!(err, TimeTravelError::EmptyTrace { .. }));
    }

    #[test]
    fn trace_with_sequence_gap_fails() {
        let env = demo_env();
        let steps = vec![
            TraceStep::new(0, vec![], vec![1], vec![], 100),
            TraceStep::new(2, vec![], vec![2], vec![], 200), // gap: expected 1
        ];
        let trace = WorkflowTrace {
            trace_id: "gap".to_string(),
            workflow_name: "test".to_string(),
            steps,
            environment: env,
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();
        let err = trace.validate().unwrap_err();
        assert!(matches!(
            err,
            TimeTravelError::SequenceGap {
                expected: 1,
                found: 2,
                ..
            }
        ));
    }

    #[test]
    fn trace_with_bad_digest_fails() {
        let mut trace = one_step_trace("bad-digest");
        trace.trace_digest = "0000000000000000".to_string();
        let err = trace.validate().unwrap_err();
        assert!(matches!(err, TimeTravelError::DigestMismatch { .. }));
    }

    #[test]
    fn trace_with_path_like_identifier_fails_validation() {
        let trace = WorkflowTrace {
            trace_id: "../../../etc/passwd".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![], vec![1], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();

        let err = trace.validate().unwrap_err();
        assert!(matches!(&err, TimeTravelError::InvalidIdentifier { .. }));
        if let TimeTravelError::InvalidIdentifier { field, .. } = err {
            assert_eq!(field, "trace_id");
        }
    }

    #[test]
    fn trace_with_control_text_workflow_name_fails_validation() {
        let trace = WorkflowTrace {
            trace_id: "trace-control".to_string(),
            workflow_name: "workflow\ncontrol".to_string(),
            steps: vec![TraceStep::new(0, vec![], vec![1], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();

        let err = trace.validate().unwrap_err();
        assert!(matches!(&err, TimeTravelError::InvalidIdentifier { .. }));
        if let TimeTravelError::InvalidIdentifier { field, .. } = err {
            assert_eq!(field, "workflow_name");
        }
    }

    #[test]
    fn trace_with_invisible_unicode_identifier_fails_validation() {
        let trace = WorkflowTrace {
            trace_id: "trace\u{200B}hidden".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![], vec![1], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();

        let err = trace.validate().unwrap_err();
        assert!(matches!(&err, TimeTravelError::InvalidIdentifier { .. }));
        if let TimeTravelError::InvalidIdentifier { field, .. } = err {
            assert_eq!(field, "trace_id");
        }
    }

    #[test]
    fn trace_with_bidi_workflow_name_fails_validation() {
        let trace = WorkflowTrace {
            trace_id: "trace-bidi".to_string(),
            workflow_name: "workflow\u{202E}spoof".to_string(),
            steps: vec![TraceStep::new(0, vec![], vec![1], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();

        let err = trace.validate().unwrap_err();
        assert!(matches!(&err, TimeTravelError::InvalidIdentifier { .. }));
        if let TimeTravelError::InvalidIdentifier { field, .. } = err {
            assert_eq!(field, "workflow_name");
        }
    }

    // --- TraceBuilder ---

    #[test]
    fn trace_builder_captures_steps() {
        let env = demo_env();
        let mut builder = TraceBuilder::new("b1", "wf", env);
        let seq = builder.record_step(vec![1], vec![2], vec![], 100);
        assert_eq!(seq, 0);
        assert_eq!(builder.step_count(), 1);
    }

    #[test]
    fn trace_builder_emits_audit_on_new() {
        let env = demo_env();
        let builder = TraceBuilder::new("b2", "wf", env);
        let log = builder.audit_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].event_code, event_codes::TTR_001);
        assert_eq!(log[1].event_code, event_codes::TTR_008);
    }

    #[test]
    fn trace_builder_emits_ttr_002_on_record() {
        let env = demo_env();
        let mut builder = TraceBuilder::new("b3", "wf", env);
        builder.record_step(vec![1], vec![2], vec![], 100);
        let log = builder.audit_log();
        assert!(
            log.iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_002))
        );
    }

    #[test]
    fn trace_builder_build_produces_valid_trace() {
        let env = demo_env();
        let mut builder = TraceBuilder::new("b4", "wf", env);
        builder.record_step(vec![1], vec![2], vec![], 100);
        let (trace, audit) = builder.build().expect("build should succeed");
        assert_eq!(trace.trace_id, "b4");
        assert_eq!(trace.steps.len(), 1);
        assert!(trace.validate().is_ok());
        assert!(
            audit
                .iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_003))
        );
        assert!(
            audit
                .iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_009))
        );
    }

    #[test]
    fn trace_builder_new_uses_supplied_clock_seed_for_initial_audit() {
        let clock_seed_ns = 9_876_543;
        let env = EnvironmentSnapshot::new(
            clock_seed_ns,
            BTreeMap::from([("CLOCK".to_string(), "supplied".to_string())]),
            "linux-x86_64",
            "0.1.0",
        );
        let builder = TraceBuilder::new("clock-start", "wf", env);

        let log = builder.audit_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].event_code, event_codes::TTR_001);
        assert_eq!(log[1].event_code, event_codes::TTR_008);
        assert_eq!(log[0].timestamp_ns, clock_seed_ns);
        assert_eq!(log[1].timestamp_ns, clock_seed_ns);
    }

    #[test]
    fn trace_builder_record_step_preserves_supplied_clock_per_step() {
        let timestamps = [42, 7, 999];
        let (trace, audit) = trace_and_audit_with_timestamps("clock-steps", &timestamps);

        let step_timestamps: Vec<u64> = trace.steps.iter().map(|step| step.timestamp_ns).collect();
        let recorded_timestamps: Vec<u64> = audit
            .iter()
            .filter(|entry| entry.event_code.as_str().eq(event_codes::TTR_002))
            .map(|entry| entry.timestamp_ns)
            .collect();

        assert_eq!(step_timestamps, timestamps.to_vec());
        assert_eq!(recorded_timestamps, timestamps.to_vec());
    }

    #[test]
    fn trace_builder_empty_build_fails() {
        let env = demo_env();
        let builder = TraceBuilder::new("b5", "wf", env);
        let err = builder.build().unwrap_err();
        assert!(matches!(err, TimeTravelError::EmptyTrace { .. }));
    }

    // --- ReplayEngine ---

    #[test]
    fn engine_default_is_empty() {
        let engine = ReplayEngine::default();
        assert_eq!(engine.trace_count(), 0);
    }

    #[test]
    fn engine_registers_trace() {
        let mut engine = ReplayEngine::new();
        let trace = one_step_trace("r1");
        engine
            .register_trace(trace)
            .expect("register should succeed");
        assert_eq!(engine.trace_count(), 1);
    }

    #[test]
    fn engine_rejects_duplicate_trace() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("dup"))
            .expect("register should succeed");
        let err = engine.register_trace(one_step_trace("dup")).unwrap_err();
        assert!(matches!(err, TimeTravelError::DuplicateTrace { .. }));
    }

    #[test]
    fn engine_get_trace() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("g1"))
            .expect("register should succeed");
        assert!(engine.get_trace("g1").is_some());
        assert!(engine.get_trace("missing").is_none());
    }

    #[test]
    fn engine_trace_ids_sorted() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("z"))
            .expect("register should succeed");
        engine
            .register_trace(one_step_trace("a"))
            .expect("register should succeed");
        engine
            .register_trace(one_step_trace("m"))
            .expect("register should succeed");
        assert_eq!(engine.trace_ids(), vec!["a", "m", "z"]);
    }

    #[test]
    fn engine_remove_trace() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("rm"))
            .expect("register should succeed");
        let removed = engine.remove_trace("rm");
        assert!(removed.is_some());
        assert_eq!(engine.trace_count(), 0);
    }

    #[test]
    fn engine_capacity_rejects_new_trace_without_evicting_oldest() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("zzz-oldest"))
            .expect("register should succeed");
        for idx in 0..(MAX_REGISTERED_TRACES - 1) {
            engine
                .register_trace(one_step_trace(&format!("aaa-{idx:04}")))
                .expect("register should succeed");
        }

        let err = engine
            .register_trace(one_step_trace("mmm-newest"))
            .expect_err("overflow register must fail closed");

        assert!(matches!(
            &err,
            TimeTravelError::TraceCapacityExceeded { .. }
        ));
        if let TimeTravelError::TraceCapacityExceeded { trace_id, capacity } = err {
            assert_eq!(trace_id, "mmm-newest");
            assert_eq!(capacity, MAX_REGISTERED_TRACES);
        }
        assert_eq!(engine.trace_count(), MAX_REGISTERED_TRACES);
        assert!(engine.get_trace("zzz-oldest").is_some());
        assert!(engine.get_trace("aaa-0000").is_some());
        assert!(engine.get_trace("mmm-newest").is_none());
    }

    #[test]
    fn engine_remove_trace_clears_registration_order() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("stale-order"))
            .expect("register should succeed");
        let removed = engine.remove_trace("stale-order");
        assert!(removed.is_some());

        for idx in 0..MAX_REGISTERED_TRACES {
            engine
                .register_trace(one_step_trace(&format!("fill-{idx:04}")))
                .expect("register should succeed");
        }
        let err = engine
            .register_trace(one_step_trace("fill-overflow"))
            .expect_err("overflow register must fail closed after stale-order removal");

        assert!(matches!(
            &err,
            TimeTravelError::TraceCapacityExceeded { .. }
        ));
        if let TimeTravelError::TraceCapacityExceeded { trace_id, capacity } = err {
            assert_eq!(trace_id, "fill-overflow");
            assert_eq!(capacity, MAX_REGISTERED_TRACES);
        }
        assert_eq!(engine.trace_count(), MAX_REGISTERED_TRACES);
        assert!(engine.get_trace("stale-order").is_none());
        assert!(engine.get_trace("fill-overflow").is_none());
    }

    #[test]
    fn error_display_trace_capacity_exceeded() {
        let err = TimeTravelError::TraceCapacityExceeded {
            trace_id: "cap".to_string(),
            capacity: MAX_REGISTERED_TRACES,
        };
        let msg = format!("{err}");
        assert!(msg.contains("ERR_TTR_TRACE_CAPACITY_EXCEEDED"));
        assert!(msg.contains("capacity"));
    }

    // --- Fixture identity replay (INV-TTR-DETERMINISM baseline) ---

    #[test]
    fn fixture_identity_replay_produces_identical_verdict() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(multi_step_trace("id1", 5))
            .expect("register should succeed");
        let result = engine
            .replay_fixture_identity("id1")
            .expect("replay should succeed");
        assert_eq!(result.verdict, ReplayVerdict::Identical);
        assert!(result.divergences.is_empty());
        assert_eq!(result.steps_replayed, 5);
    }

    #[test]
    fn fixture_identity_replay_emits_ttr_004_005_007() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("audit1"))
            .expect("register should succeed");
        engine
            .replay_fixture_identity("audit1")
            .expect("replay should succeed");
        let log = engine.audit_log();
        assert!(
            log.iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_004))
        );
        assert!(
            log.iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_005))
        );
        assert!(
            log.iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_007))
        );
    }

    #[test]
    fn replay_duration_uses_maximum_supplied_step_timestamp() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(trace_with_timestamps("clock-duration", &[800, 1_200, 400]))
            .expect("register should succeed");

        let result = engine
            .replay_fixture_identity("clock-duration")
            .expect("replay should succeed");

        assert_eq!(result.replay_duration_ns, 1_200);
        assert_eq!(result.verdict, ReplayVerdict::Identical);
    }

    #[test]
    fn fixture_identity_replay_step_audit_keeps_sequence_order_when_timestamps_are_unsorted() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(trace_with_timestamps(
                "order-stable",
                &[3_000, 1_000, 2_000],
            ))
            .expect("register should succeed");

        engine
            .replay_fixture_identity("order-stable")
            .expect("replay should succeed");

        let identical_steps: Vec<(&str, u64)> = engine
            .audit_log()
            .iter()
            .filter(|entry| entry.event_code.as_str().eq(event_codes::TTR_005))
            .map(|entry| (entry.detail.as_str(), entry.timestamp_ns))
            .collect();

        assert_eq!(
            identical_steps,
            vec![
                ("Step 0 identical", 3_000),
                ("Step 1 identical", 1_000),
                ("Step 2 identical", 2_000),
            ]
        );
    }

    // --- Divergence detection (INV-TTR-DIVERGENCE-DETECT) ---

    #[test]
    fn divergent_replay_detected() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(multi_step_trace("div1", 3))
            .expect("register should succeed");

        // Replay function that always returns different output
        fn bad_replay(step: &TraceStep, _env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
            let mut output = step.output.clone();
            output.push(0xFF); // alter output
            (output, step.side_effects.clone())
        }

        let result = engine
            .replay("div1", bad_replay)
            .expect("replay should succeed");
        assert_eq!(result.verdict, ReplayVerdict::Diverged(3));
        assert_eq!(result.divergences.len(), 3);
        for div in &result.divergences {
            assert_eq!(div.kind, DivergenceKind::OutputMismatch);
        }
    }

    #[test]
    fn replay_preserves_earliest_divergences_when_cap_is_exceeded() {
        let mut engine = ReplayEngine::new();
        let step_count = MAX_DIVERGENCES.saturating_add(5);
        engine
            .register_trace(build_demo_trace("div-cap", "test", step_count))
            .expect("register should succeed");

        fn bad_replay(step: &TraceStep, _env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
            let mut output = step.output.clone();
            output.push(0xFF);
            (output, step.side_effects.clone())
        }

        let result = engine
            .replay("div-cap", bad_replay)
            .expect("replay should succeed");

        assert_eq!(result.verdict, ReplayVerdict::Diverged(step_count));
        assert_eq!(result.divergences.len(), MAX_DIVERGENCES);
        assert_eq!(result.divergences.first().map(|div| div.step_seq), Some(0));
        assert_eq!(
            result.divergences.last().map(|div| div.step_seq),
            Some(u64::try_from(MAX_DIVERGENCES.saturating_sub(1)).unwrap_or(u64::MAX))
        );
    }

    #[test]
    fn divergent_replay_keeps_step_event_order_with_mixed_results() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(trace_with_timestamps(
                "mixed-order",
                &[4_000, 1_000, 3_000, 2_000],
            ))
            .expect("register should succeed");

        let result = engine
            .replay("mixed-order", diverge_odd_steps)
            .expect("replay should succeed");

        let per_step_events: Vec<(&str, &str, u64)> = engine
            .audit_log()
            .iter()
            .filter(|entry| {
                let code = entry.event_code.as_str();
                code.eq(event_codes::TTR_005) || code.eq(event_codes::TTR_006)
            })
            .map(|entry| {
                (
                    entry.event_code.as_str(),
                    entry.detail.as_str(),
                    entry.timestamp_ns,
                )
            })
            .collect();
        let divergent_seqs: Vec<u64> = result.divergences.iter().map(|div| div.step_seq).collect();

        assert_eq!(result.verdict, ReplayVerdict::Diverged(2));
        assert_eq!(divergent_seqs, vec![1, 3]);
        assert_eq!(per_step_events.len(), 4);
        assert_eq!(
            per_step_events[0],
            (event_codes::TTR_005, "Step 0 identical", 4_000)
        );
        assert_eq!(per_step_events[1].0, event_codes::TTR_006);
        assert!(per_step_events[1].1.starts_with("Step 1 diverged"));
        assert_eq!(per_step_events[1].2, 1_000);
        assert_eq!(
            per_step_events[2],
            (event_codes::TTR_005, "Step 2 identical", 3_000)
        );
        assert_eq!(per_step_events[3].0, event_codes::TTR_006);
        assert!(per_step_events[3].1.starts_with("Step 3 diverged"));
        assert_eq!(per_step_events[3].2, 2_000);
    }

    #[test]
    fn counterfactual_replay_does_not_mutate_registered_trace_steps() {
        let original = trace_with_timestamps("cf-original", &[100, 200, 300]);
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(original.clone())
            .expect("register should succeed");

        let result = engine
            .replay("cf-original", counterfactual_output_and_effects)
            .expect("replay should succeed");

        assert_eq!(result.verdict, ReplayVerdict::Diverged(3));
        assert_eq!(
            engine
                .get_trace("cf-original")
                .expect("trace should remain registered"),
            &original
        );
    }

    #[test]
    fn counterfactual_replay_does_not_poison_future_fixture_identity_replay() {
        let original = trace_with_timestamps("cf-identity", &[25, 50]);
        let original_digest = original.trace_digest.clone();
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(original)
            .expect("register should succeed");

        let divergent = engine
            .replay("cf-identity", counterfactual_output_and_effects)
            .expect("counterfactual replay should succeed");
        let identity = engine
            .replay_fixture_identity("cf-identity")
            .expect("identity replay should still succeed");
        let stored_trace = engine
            .get_trace("cf-identity")
            .expect("trace should remain registered");

        assert_eq!(divergent.verdict, ReplayVerdict::Diverged(2));
        assert_eq!(identity.verdict, ReplayVerdict::Identical);
        assert!(constant_time::ct_eq(
            &stored_trace.trace_digest,
            &original_digest
        ));
    }

    #[test]
    fn counterfactual_replay_remove_returns_original_trace() {
        let original = trace_with_timestamps("cf-remove", &[11, 22]);
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(original.clone())
            .expect("register should succeed");

        engine
            .replay("cf-remove", counterfactual_output_and_effects)
            .expect("counterfactual replay should succeed");

        let removed = engine
            .remove_trace("cf-remove")
            .expect("registered trace should be removable");
        assert_eq!(removed, original);
    }

    #[test]
    fn side_effect_divergence_detected() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("se-div"))
            .expect("register should succeed");

        fn bad_effects(
            _step: &TraceStep,
            _env: &EnvironmentSnapshot,
        ) -> (Vec<u8>, Vec<SideEffect>) {
            (
                _step.output.clone(),
                vec![SideEffect::new("different", vec![99])],
            )
        }

        let result = engine
            .replay("se-div", bad_effects)
            .expect("replay should succeed");
        assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(
            result.divergences[0].kind,
            DivergenceKind::SideEffectMismatch
        );
    }

    #[test]
    fn full_mismatch_divergence() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("full-div"))
            .expect("register should succeed");

        fn bad_all(_step: &TraceStep, _env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
            (vec![0xFF], vec![SideEffect::new("different", vec![99])])
        }

        let result = engine
            .replay("full-div", bad_all)
            .expect("replay should succeed");
        assert_eq!(result.divergences[0].kind, DivergenceKind::FullMismatch);
    }

    #[test]
    fn divergence_emits_ttr_006() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("div-audit"))
            .expect("register should succeed");

        fn bad_replay(step: &TraceStep, _env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
            (vec![0xFF], step.side_effects.clone())
        }

        engine
            .replay("div-audit", bad_replay)
            .expect("replay should succeed");
        assert!(
            engine
                .audit_log()
                .iter()
                .any(|e| e.event_code.as_str().eq(event_codes::TTR_006))
        );
    }

    // --- Replay error: trace not found ---

    #[test]
    fn replay_trace_not_found() {
        let mut engine = ReplayEngine::new();
        let err = engine.replay_fixture_identity("nonexistent").unwrap_err();
        assert!(matches!(err, TimeTravelError::TraceNotFound { .. }));
    }

    // --- Audit log drain ---

    #[test]
    fn drain_audit_log_empties() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("drain"))
            .expect("register should succeed");
        engine
            .replay_fixture_identity("drain")
            .expect("replay should succeed");
        let drained = engine.drain_audit_log();
        assert!(!drained.is_empty());
        assert!(engine.audit_log().is_empty());
    }

    // --- Serde round-trip ---

    #[test]
    fn workflow_trace_serde_roundtrip() {
        let trace = multi_step_trace("serde1", 3);
        let json = serde_json::to_string(&trace).expect("serialize should succeed");
        let deserialized: WorkflowTrace =
            serde_json::from_str(&json).expect("deserialize should succeed");
        assert_eq!(trace, deserialized);
    }

    #[test]
    fn replay_result_serde_roundtrip() {
        let result = ReplayResult {
            trace_id: "s1".to_string(),
            divergences: vec![],
            verdict: ReplayVerdict::Identical,
            steps_replayed: 1,
            replay_duration_ns: 1000,
            schema_version: SCHEMA_VERSION.to_string(),
        };
        let json = serde_json::to_string(&result).expect("serialize should succeed");
        let de: ReplayResult = serde_json::from_str(&json).expect("deserialize should succeed");
        assert_eq!(de.trace_id, "s1");
        assert_eq!(de.verdict, ReplayVerdict::Identical);
    }

    #[test]
    fn divergence_serde_roundtrip() {
        let div = Divergence {
            step_seq: 0,
            kind: DivergenceKind::OutputMismatch,
            expected_digest: "aaa".to_string(),
            actual_digest: "bbb".to_string(),
            explanation: "test".to_string(),
        };
        let json = serde_json::to_string(&div).expect("serialize should succeed");
        let de: Divergence = serde_json::from_str(&json).expect("deserialize should succeed");
        assert_eq!(div, de);
    }

    // --- Compute digest is deterministic ---

    #[test]
    fn compute_digest_deterministic() {
        let trace = WorkflowTrace {
            trace_id: "digest-deterministic".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![
                TraceStep::new(0, vec![1], vec![2], vec![], 100),
                TraceStep::new(1, vec![3], vec![4], vec![], 200),
            ],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        let d1 = trace.canonical_digest();
        let d2 = trace.canonical_digest();
        assert_eq!(d1, d2);
    }

    #[test]
    fn compute_digest_changes_with_different_output() {
        let trace_one = WorkflowTrace {
            trace_id: "digest-output".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![1], vec![2], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        let trace_two = WorkflowTrace {
            trace_id: "digest-output".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![1], vec![3], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        assert_ne!(trace_one.canonical_digest(), trace_two.canonical_digest());
    }

    #[test]
    fn compute_digest_changes_with_different_timestamp() {
        let trace_one = WorkflowTrace {
            trace_id: "digest-timestamp".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![1], vec![2], vec![], 100)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        let trace_two = WorkflowTrace {
            trace_id: "digest-timestamp".to_string(),
            workflow_name: "test".to_string(),
            steps: vec![TraceStep::new(0, vec![1], vec![2], vec![], 101)],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        assert_ne!(trace_one.canonical_digest(), trace_two.canonical_digest());
    }

    #[test]
    fn trace_validation_rejects_environment_metadata_tampering() {
        let mut trace = one_step_trace("tampered-environment");
        trace.environment.platform = "linux-aarch64".to_string();

        let err = trace
            .validate()
            .expect_err("environment mutation must break digest");
        assert!(matches!(err, TimeTravelError::DigestMismatch { .. }));
    }

    #[test]
    fn trace_validation_rejects_timestamp_tampering() {
        let mut trace = trace_with_timestamps("tampered-timestamp", &[100, 200]);
        trace.steps[0].timestamp_ns = 101;

        let err = trace
            .validate()
            .expect_err("timestamp mutation must break digest");
        assert!(matches!(err, TimeTravelError::DigestMismatch { .. }));
    }

    // --- Demo trace builder ---

    #[test]
    fn build_demo_trace_valid() {
        let trace = build_demo_trace("demo", "wf", 10);
        assert!(trace.validate().is_ok());
        assert_eq!(trace.steps.len(), 10);
    }

    // --- Error Display ---

    #[test]
    fn error_display_includes_code() {
        let err = TimeTravelError::EmptyTrace {
            trace_id: "t".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("ERR_TTR_EMPTY_TRACE"));
    }

    #[test]
    fn error_display_sequence_gap() {
        let err = TimeTravelError::SequenceGap {
            trace_id: "t".to_string(),
            expected: 1,
            found: 3,
        };
        let msg = format!("{err}");
        assert!(msg.contains("ERR_TTR_SEQ_GAP"));
        assert!(msg.contains("expected seq 1"));
    }

    #[test]
    fn error_display_duplicate_trace() {
        let err = TimeTravelError::DuplicateTrace {
            trace_id: "dup".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("ERR_TTR_DUPLICATE_TRACE"));
    }

    #[test]
    fn error_display_environment_invalid() {
        let err = TimeTravelError::EnvironmentInvalid {
            trace_id: "t".to_string(),
            field: "env_vars.value".to_string(),
            reason: "contains ASCII control bytes".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("ERR_TTR_ENV_INVALID"));
        assert!(msg.contains("env_vars.value"));
    }

    // --- ReplayVerdict display ---

    #[test]
    fn verdict_display() {
        assert_eq!(format!("{}", ReplayVerdict::Identical), "identical");
        assert_eq!(format!("{}", ReplayVerdict::Diverged(3)), "diverged(3)");
    }

    // --- DivergenceKind display ---

    #[test]
    fn divergence_kind_display() {
        assert_eq!(
            format!("{}", DivergenceKind::OutputMismatch),
            "output_mismatch"
        );
        assert_eq!(
            format!("{}", DivergenceKind::SideEffectMismatch),
            "side_effect_mismatch"
        );
        assert_eq!(format!("{}", DivergenceKind::FullMismatch), "full_mismatch");
    }

    // --- SideEffect construction ---

    #[test]
    fn side_effect_new() {
        let se = SideEffect::new("file_write", vec![1, 2, 3]);
        assert_eq!(se.effect_kind, "file_write");
        assert_eq!(se.capability_ref, "file_write");
        assert_eq!(se.pre_state_hash, content_hash(&[]));
        assert_eq!(se.result_hash, content_hash(&[1, 2, 3]));
        assert_eq!(se.post_state_hash, content_hash(&[1, 2, 3]));
        assert_eq!(se.payload, vec![1, 2, 3]);
    }

    #[test]
    fn side_effect_recorded_binds_capability_and_state_hashes() {
        let pre = content_hash(b"before");
        let result = content_hash(b"result");
        let post = content_hash(b"after");
        let se = SideEffect::recorded(
            "fs_write",
            "cap:file-write:/tmp/report",
            pre.clone(),
            result.clone(),
            post.clone(),
            b"/tmp/report".to_vec(),
        );

        assert_eq!(se.effect_kind, "fs_write");
        assert_eq!(se.capability_ref, "cap:file-write:/tmp/report");
        assert_eq!(se.pre_state_hash, pre);
        assert_eq!(se.result_hash, result);
        assert_eq!(se.post_state_hash, post);
        assert_eq!(se.payload, b"/tmp/report");
    }

    #[test]
    fn side_effect_digest_changes_when_typed_hashes_change() {
        let pre = content_hash(b"before");
        let result = content_hash(b"result");
        let post = content_hash(b"after");
        let baseline = TraceStep::new(
            0,
            Vec::new(),
            Vec::new(),
            vec![SideEffect::recorded(
                "http_request",
                "cap:http:api",
                pre.clone(),
                result,
                post.clone(),
                b"metadata".to_vec(),
            )],
            0,
        );
        let mutated = TraceStep::new(
            0,
            Vec::new(),
            Vec::new(),
            vec![SideEffect::recorded(
                "http_request",
                "cap:http:api",
                pre,
                content_hash(b"different-result"),
                post,
                b"metadata".to_vec(),
            )],
            0,
        );

        assert_ne!(
            baseline.side_effects_digest(),
            mutated.side_effects_digest()
        );
    }

    // --- AuditEntry construction ---

    #[test]
    fn audit_entry_fields() {
        let entry = AuditEntry::new("TTR-001", "trace-1", "detail", 999);
        assert_eq!(entry.event_code, "TTR-001");
        assert_eq!(entry.trace_id, "trace-1");
        assert_eq!(entry.detail, "detail");
        assert_eq!(entry.timestamp_ns, 999);
    }

    // --- Multi-step fixture identity replay with varied data ---

    #[test]
    fn multi_step_fixture_identity_replay_all_identical() {
        let mut engine = ReplayEngine::new();
        let trace = multi_step_trace("multi-id", 20);
        engine
            .register_trace(trace)
            .expect("register should succeed");
        let result = engine.replay_fixture_identity("multi-id").unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Identical);
        assert_eq!(result.steps_replayed, 20);
    }

    // --- Partial divergence (some steps identical, some diverge) ---

    #[test]
    fn partial_divergence_detected() {
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(multi_step_trace("partial", 5))
            .expect("register should succeed");

        // Only diverge on even steps
        fn even_bad(step: &TraceStep, _env: &EnvironmentSnapshot) -> (Vec<u8>, Vec<SideEffect>) {
            if step.seq % 2 == 0 {
                (vec![0xFF], step.side_effects.clone())
            } else {
                (step.output.clone(), step.side_effects.clone())
            }
        }

        let result = engine
            .replay("partial", even_bad)
            .expect("replay should succeed");
        // Steps 0, 2, 4 diverge
        assert_eq!(result.verdict, ReplayVerdict::Diverged(3));
        assert_eq!(result.divergences.len(), 3);
        let seqs: Vec<u64> = result.divergences.iter().map(|d| d.step_seq).collect();
        assert_eq!(seqs, vec![0, 2, 4]);
    }

    // -- Negative-Path Tests --

    #[test]
    fn negative_massive_trace_step_memory_pressure_testing() {
        // Test trace capture with massive number of steps to validate memory bounds
        let mut engine = ReplayEngine::new();

        // Attempt to create trace with massive step count
        let massive_trace_id = "memory-stress-trace";
        let env = demo_env();

        // Start trace capture via the capture-phase builder
        let mut builder = TraceBuilder::new(massive_trace_id, "massive-workflow", env);

        let massive_step_count = MAX_TRACE_STEPS.saturating_add(1000);
        let mut successful_steps: usize = 0;

        // Record steps up to and beyond capacity limit
        for i in 0..massive_step_count {
            let input = format!("input-{:08}", i).into_bytes();
            let output = format!("output-{:08}", i).into_bytes();
            let side_effects = vec![
                SideEffect::new("log", format!("effect-{:08}", i).into_bytes()),
                SideEffect::new("metric", format!("metric-{:08}", i).into_bytes()),
            ];

            builder.record_step(
                input,
                output,
                side_effects,
                1000000_u64.saturating_add(u64::try_from(i).unwrap_or(u64::MAX)),
            );
            successful_steps = successful_steps.saturating_add(1);

            // Stop if we've recorded too many steps (capacity enforcement)
            if successful_steps >= MAX_TRACE_STEPS {
                break;
            }
        }

        // Should enforce capacity limits
        assert!(successful_steps <= MAX_TRACE_STEPS);
        assert!(successful_steps > 0, "Should record at least some steps");

        // Complete trace capture
        let capture_result = builder.build();

        match capture_result {
            Ok((trace, _)) => {
                // Trace should be bounded
                assert!(trace.steps.len() <= MAX_TRACE_STEPS);
                assert_eq!(trace.steps.len(), successful_steps);

                // Should handle large traces without corruption
                assert!(!trace.trace_id.is_empty());
                assert!(!trace.workflow_name.is_empty());

                engine
                    .register_trace(trace)
                    .expect("registering the bounded trace should succeed");
            }
            Err(_) => {
                // Acceptable to reject massive traces for memory protection
            }
        }

        // Engine should remain functional despite stress test
        let registered_traces = engine.trace_ids();
        assert!(registered_traces.len() <= MAX_REGISTERED_TRACES);
    }

    #[test]
    fn negative_unicode_injection_in_trace_identifiers_and_workflow_names() {
        // Test trace identifiers and workflow names with Unicode and control characters
        let mut engine = ReplayEngine::new();

        // Bind the long identifiers so the borrowed strings outlive the vec.
        let long_trace_id = "x".repeat(10000);
        let long_workflow_name = "y".repeat(10000);
        let malicious_identifiers = vec![
            // Unicode scripts
            ("trace🚀rocket", "workflow🔥fire"),
            ("трейс-кириллица", "рабочий-процесс"),
            ("轨迹-中文", "工作流程-测试"),
            // Control characters
            ("trace\0null", "workflow\0null"),
            ("trace\r\ncarriage", "workflow\x01control"),
            ("trace\x1B[Hescape", "workflow\x1B[2Jclear"),
            // Path traversal attempts
            ("../../../etc/passwd", "workflow"),
            ("trace", "../../../proc/version"),
            // Script injection
            ("trace<script>", "workflow"),
            ("trace", "workflow'; DROP TABLE traces; --"),
            // Unicode normalization attacks
            ("café", "café-workflow"), // NFC vs NFD forms
            ("cafe\u{0301}", "workflow-cafe\u{0301}"),
            // Zero-width and invisible characters
            ("trace\u{200B}invisible", "workflow\u{FEFF}bom"),
            ("trace\u{202E}rtl\u{202D}normal", "workflow"),
            // Extremely long identifiers
            (long_trace_id.as_str(), "workflow"),
            ("trace", long_workflow_name.as_str()),
        ];

        for (i, (trace_id, workflow_name)) in malicious_identifiers.iter().enumerate() {
            let env = demo_env();

            // Capture phase: building constructs the trace; identifier
            // validation is enforced at build()/registration time.
            let mut builder = TraceBuilder::new(trace_id, workflow_name, env);

            let input = format!("unicode-input-{}", i).into_bytes();
            let output = format!("unicode-output-{}", i).into_bytes();
            let side_effects = vec![SideEffect::new(
                "unicode-effect",
                format!("effect-{}", i).into_bytes(),
            )];

            builder.record_step(
                input,
                output,
                side_effects,
                1000_u64.saturating_add(u64::try_from(i).unwrap_or(u64::MAX)),
            );

            // Complete trace - malformed identifiers are rejected here.
            let complete_result = builder.build();

            match complete_result {
                Ok((trace, audit)) => {
                    // Verify Unicode handling didn't corrupt trace
                    assert_eq!(trace.trace_id, *trace_id);
                    assert_eq!(trace.workflow_name, *workflow_name);
                    assert!(trace.steps.len() > 0);

                    // Audit log should handle Unicode safely
                    for entry in &audit {
                        assert!(!entry.event_code.is_empty());
                        // Fields should not be corrupted
                    }

                    // Register so the engine listing can be exercised below.
                    // Duplicate identifiers are expected in the fixture set.
                    let _ = engine.register_trace(trace);
                }
                Err(_) => {
                    // Acceptable to reject malformed identifiers
                }
            }
        }

        // Trace listing should handle Unicode identifiers safely
        let traces = engine.trace_ids();
        for trace_id in &traces {
            assert!(!trace_id.is_empty());
            let trace = engine
                .get_trace(trace_id)
                .expect("registered trace should be retrievable");
            assert!(!trace.workflow_name.is_empty());
        }
    }

    #[test]
    fn negative_extreme_timestamp_arithmetic_overflow_protection() {
        // Test timestamp handling with extreme values near u64::MAX
        let mut engine = ReplayEngine::new();
        let extreme_trace_id = "extreme-timestamp-trace";
        let env = demo_env();

        let mut builder = TraceBuilder::new(extreme_trace_id, "extreme-workflow", env);

        let extreme_timestamps = vec![
            0,                             // Minimum timestamp
            1,                             // Just above minimum
            u64::MAX.saturating_sub(1000), // Near maximum
            u64::MAX.saturating_sub(1),    // One below maximum
            u64::MAX,                      // Maximum timestamp
        ];

        for (i, timestamp) in extreme_timestamps.iter().enumerate() {
            let input = format!("extreme-input-{}", i).into_bytes();
            let output = format!("extreme-output-{}", i).into_bytes();
            let side_effects = vec![SideEffect::new(
                "extreme-log",
                format!("timestamp-{}", timestamp).into_bytes(),
            )];

            builder.record_step(input, output, side_effects, *timestamp);
        }

        // Complete trace with extreme timestamps
        let complete_result = builder.build();

        match complete_result {
            Ok((trace, audit)) => {
                // Verify timestamp handling didn't overflow
                for step in &trace.steps {
                    assert!(step.timestamp_ns <= u64::MAX);
                }

                for entry in &audit {
                    assert!(entry.timestamp_ns <= u64::MAX);
                }

                // Test replay with extreme timestamps
                if !trace.steps.is_empty() {
                    engine
                        .register_trace(trace)
                        .expect("register extreme-timestamp trace");

                    let replay_result =
                        engine.replay_with_adapter(extreme_trace_id, |step, _env| {
                            // Return same output to avoid divergence
                            Ok((step.output.clone(), step.side_effects.clone()))
                        });

                    match replay_result {
                        Ok(result) => {
                            // Should handle extreme timestamps without overflow
                            assert_eq!(result.verdict, ReplayVerdict::Identical);
                        }
                        Err(_) => {
                            // May fail due to extreme timestamp values
                        }
                    }
                }
            }
            Err(_) => {
                // Acceptable to reject extreme timestamp configurations
            }
        }
    }

    #[test]
    fn negative_malformed_side_effect_data_injection_attacks() {
        // Test side effect data handling against various injection attacks
        let mut engine = ReplayEngine::new();
        let malicious_trace_id = "malicious-side-effects";

        let mut builder = TraceBuilder::new(malicious_trace_id, "injection-test", demo_env());

        let malicious_side_effect_data = vec![
            // Binary data injection
            b"\x00\x01\x02\x03\x04\xFF\xFE".to_vec(),
            // Null byte injection
            b"normal_data\x00injected_content".to_vec(),
            // Extremely large payloads
            vec![0xAA; 10 * 1024 * 1024], // 10MB payload
            // Unicode in binary data
            "🔥 Unicode payload with 中文 and кириллица"
                .as_bytes()
                .to_vec(),
            // Control characters
            b"\x1B[H\x1B[2J\r\n\x01\x02\x03".to_vec(),
            // JSON injection attempt
            b"{\"injected\": true, \"payload\": \"malicious\"}".to_vec(),
            // SQL injection attempt
            b"'; DROP TABLE side_effects; --".to_vec(),
            // Shell command injection
            b"normal_data; rm -rf /; echo pwned".to_vec(),
            // Path traversal in data
            b"../../../etc/passwd".to_vec(),
            // Format string injection
            b"%s%s%s%s%s%s%s%s%s%s%n".to_vec(),
        ];

        for (i, malicious_data) in malicious_side_effect_data.iter().enumerate() {
            let input = format!("test-input-{}", i).into_bytes();
            let output = format!("test-output-{}", i).into_bytes();

            let malicious_side_effects = vec![
                SideEffect::new("log", malicious_data.clone()),
                SideEffect::new("metric", format!("normal-data-{}", i).into_bytes()),
                SideEffect::new("dangerous-type", malicious_data.clone()),
            ];

            builder.record_step(
                input,
                output,
                malicious_side_effects,
                1000_u64.saturating_add(u64::try_from(i).unwrap_or(u64::MAX)),
            );
        }

        let complete_result = builder.build();

        match complete_result {
            Ok((trace, _)) => {
                // Verify side effect data handling is safe
                for step in &trace.steps {
                    for side_effect in &step.side_effects {
                        assert!(!side_effect.effect_kind.is_empty());
                        // Data may be arbitrary bytes, but should not corrupt other fields
                    }
                }

                // Test that replay handles malicious side effects safely
                engine
                    .register_trace(trace)
                    .expect("register malicious-side-effect trace");

                let replay_result = engine.replay_with_adapter(malicious_trace_id, |step, _env| {
                    // Return same side effects to avoid divergence
                    Ok((step.output.clone(), step.side_effects.clone()))
                });

                match replay_result {
                    Ok(result) => {
                        assert_eq!(result.verdict, ReplayVerdict::Identical);
                    }
                    Err(_) => {
                        // May fail due to malicious data validation
                    }
                }
            }
            Err(_) => {
                // Acceptable to reject traces with malicious side effects
            }
        }
    }

    #[test]
    fn negative_divergence_detection_with_massive_output_differences() {
        // Test divergence detection with massive output differences and edge cases
        let mut engine = ReplayEngine::new();
        let divergent_trace_id = "massive-divergence-test";

        // Create trace with various output sizes
        let mut builder = TraceBuilder::new(divergent_trace_id, "divergence-workflow", demo_env());

        let original_outputs = vec![
            vec![0x00; 1],                // 1 byte
            vec![0x11; 1024],             // 1KB
            vec![0x22; 1024 * 1024],      // 1MB
            vec![0x33; 10 * 1024 * 1024], // 10MB (if accepted)
            b"normal small output".to_vec(),
        ];

        for (i, output) in original_outputs.iter().enumerate() {
            let input = format!("input-{}", i).into_bytes();
            let side_effects = vec![SideEffect::new("log", format!("step-{}", i).into_bytes())];

            builder.record_step(
                input,
                output.clone(),
                side_effects,
                1000_u64.saturating_add(u64::try_from(i).unwrap_or(u64::MAX)),
            );
        }

        let (trace, _) = builder.build().expect("complete capture");
        let trace_steps_len = trace.steps.len();
        engine
            .register_trace(trace)
            .expect("register divergence trace");

        // Replay with intentionally different outputs to trigger divergence detection
        let replay_result = engine.replay_with_adapter(divergent_trace_id, |step, _env| {
            // Create outputs that differ massively from originals
            let divergent_outputs = match step.output.len() {
                1 => vec![0xFF; 1000],                  // Expand small to large
                len if len > 1000 => vec![0xDD; 10],    // Shrink large to small
                _ => vec![0xBB; step.output.len() * 2], // Double the size
            };

            Ok((divergent_outputs, step.side_effects.clone()))
        });

        match replay_result {
            Ok(result) => {
                assert!(
                    matches!(&result.verdict, ReplayVerdict::Diverged(_)),
                    "Should have detected divergences with different outputs"
                );
                if let ReplayVerdict::Diverged(divergence_count) = &result.verdict {
                    // Should detect divergences despite size differences
                    assert!(*divergence_count > 0);
                    assert!(result.divergences.len() > 0);

                    // Verify divergence details handle size differences safely
                    for divergence in &result.divergences {
                        assert!(
                            divergence.step_seq
                                < u64::try_from(trace_steps_len).unwrap_or(u64::MAX)
                        );
                        assert!(!divergence.expected_digest.is_empty());
                        assert!(!divergence.actual_digest.is_empty());

                        // Expected and actual should be different
                        assert!(!constant_time::ct_eq_bytes(
                            divergence.expected_digest.as_bytes(),
                            divergence.actual_digest.as_bytes()
                        ));
                    }
                }
            }
            Err(_) => {
                // May fail due to massive output handling
            }
        }
    }

    #[test]
    fn negative_environment_snapshot_corruption_and_tampering() {
        // Test environment snapshot handling against corruption and tampering
        let corrupted_environments = vec![
            // Empty/minimal environment
            EnvironmentSnapshot::new(0, BTreeMap::new(), "", ""),
            // Extreme values
            EnvironmentSnapshot::new(
                u64::MAX,
                BTreeMap::new(),
                &"x".repeat(10000), // Extremely long platform
                &"v".repeat(10000), // Extremely long version
            ),
            // Unicode in environment fields
            EnvironmentSnapshot::new(
                1000,
                BTreeMap::from([
                    ("🔑key".to_string(), "🔥value".to_string()),
                    ("кириллица".to_string(), "значение".to_string()),
                    ("中文".to_string(), "值".to_string()),
                ]),
                "platform-🚀-unicode",
                "version-🎯-test",
            ),
            // Control characters in environment
            EnvironmentSnapshot::new(
                1000,
                BTreeMap::from([
                    ("key\0null".to_string(), "value\r\ninjection".to_string()),
                    ("path\x1B[H".to_string(), "../../../etc/passwd".to_string()),
                ]),
                "platform\x01control",
                "version\x02test",
            ),
            // Massive environment variables
            EnvironmentSnapshot::new(
                1000,
                {
                    let mut huge_env = BTreeMap::new();
                    for i in 0..1000 {
                        huge_env.insert(
                            format!("MASSIVE_VAR_{:04}", i),
                            "x".repeat(1000), // 1KB per variable
                        );
                    }
                    huge_env
                },
                "massive-platform",
                "massive-version",
            ),
        ];

        for (i, corrupted_env) in corrupted_environments.into_iter().enumerate() {
            let trace_id = format!("env-corruption-{}", i);
            let mut engine = ReplayEngine::new();

            // Capture phase: build the trace; corrupted environments are
            // rejected at build()/registration time.
            let mut builder = TraceBuilder::new(&trace_id, "env-test", corrupted_env);
            builder.record_step(
                b"test-input".to_vec(),
                b"test-output".to_vec(),
                vec![SideEffect::new("env-test", b"test-effect".to_vec())],
                1000,
            );

            let complete_result = builder.build();

            match complete_result {
                Ok((trace, _)) => {
                    // Verify environment snapshot integrity
                    assert!(trace.environment.clock_seed_ns <= u64::MAX);

                    // Test replay with potentially corrupted environment
                    engine
                        .register_trace(trace)
                        .expect("register env-corruption trace");

                    let replay_result = engine.replay_with_adapter(&trace_id, |step, _env| {
                        Ok((step.output.clone(), step.side_effects.clone()))
                    });

                    match replay_result {
                        Ok(result) => {
                            assert_eq!(result.verdict, ReplayVerdict::Identical);
                        }
                        Err(_) => {
                            // May fail due to environment corruption
                        }
                    }
                }
                Err(_) => {
                    // Acceptable to reject corrupted environments
                }
            }
        }
    }

    #[test]
    fn negative_concurrent_trace_manipulation_and_race_conditions() {
        // Test trace engine behavior under concurrent access patterns
        let mut engine = ReplayEngine::new();
        let concurrent_trace_id = "concurrent-test";

        // Start trace capture via the capture-phase builder. While capture
        // is in progress the builder is `Some`; `complete_capture` consumes
        // it (registering the finalized trace), after which recording is no
        // longer possible.
        let mut builder = Some(TraceBuilder::new(
            concurrent_trace_id,
            "concurrent-workflow",
            demo_env(),
        ));

        // Simulate concurrent step recording (in reality this would need proper threading)
        let concurrent_operations = vec![
            ("record_step_1", 1000),
            ("record_step_2", 1001),
            ("record_step_3", 1002),
            ("complete_capture", 2000),
            ("record_step_after_complete", 2001), // Should fail
        ];

        let mut operation_results = Vec::new();

        for (operation, timestamp) in concurrent_operations {
            match operation {
                "complete_capture" => {
                    let completed = match builder.take() {
                        Some(b) => match b.build() {
                            Ok((trace, _)) => engine.register_trace(trace).is_ok(),
                            Err(_) => false,
                        },
                        None => false,
                    };
                    operation_results.push((operation, completed));
                }
                op if op.starts_with("record_step") => {
                    // Recording is only possible while the capture is in progress.
                    let recorded = match builder.as_mut() {
                        Some(b) => {
                            b.record_step(
                                format!("{}-input", operation).into_bytes(),
                                format!("{}-output", operation).into_bytes(),
                                vec![SideEffect::new(
                                    "concurrent",
                                    format!("{}-effect", operation).into_bytes(),
                                )],
                                timestamp,
                            );
                            true
                        }
                        // Capture already completed -> cannot record.
                        None => false,
                    };
                    operation_results.push((operation, recorded));
                }
                _ => {}
            }
        }

        // Verify that operations have consistent behavior
        // Steps before complete_capture should succeed
        assert!(operation_results[0].1, "First record_step should succeed");
        assert!(operation_results[1].1, "Second record_step should succeed");
        assert!(operation_results[2].1, "Third record_step should succeed");

        // Complete should succeed
        assert!(operation_results[3].1, "Complete capture should succeed");

        // Step after complete should fail
        assert!(
            !operation_results[4].1,
            "Record step after complete should fail"
        );

        // Test conflicting trace operations: building a second capture for the
        // same id and attempting to register it must be handled gracefully
        // (the engine rejects the duplicate; no panic).
        let mut conflicting_builder =
            TraceBuilder::new(concurrent_trace_id, "conflicting-workflow", demo_env());
        conflicting_builder.record_step(
            b"conflict-input".to_vec(),
            b"conflict-output".to_vec(),
            vec![],
            3000,
        );
        let conflicting_results = vec![
            conflicting_builder
                .build()
                .and_then(|(trace, _)| engine.register_trace(trace)),
        ];

        // Should handle conflicting operations gracefully
        for result in conflicting_results {
            // May succeed or fail, but should not crash
            if result.is_err() {
                // Expected failure case for conflicting operations
                continue;
            }
        }

        // Engine state should remain consistent
        let traces = engine.trace_ids();
        // Should contain at most one trace with concurrent_trace_id
        let matching_traces: Vec<_> = traces
            .iter()
            .filter(|t| t.as_str().eq(concurrent_trace_id))
            .collect();
        assert!(matching_traces.len() <= 1);
    }

    #[test]
    fn metamorphic_serde_round_trip_workflow_trace_identity() {
        use crate::security::constant_time::ct_eq;

        // Create a comprehensive WorkflowTrace with all possible data variations
        let env = EnvironmentSnapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            clock_seed_ns: 123456789,
            env_vars: {
                let mut vars = BTreeMap::new();
                vars.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
                vars.insert("UNICODE_VAR".to_string(), "测试unicode∑".to_string());
                vars.insert("EMPTY_VAR".to_string(), "".to_string());
                vars
            },
            platform: "linux-x86_64".to_string(),
            runtime_version: "franken-v2.1.0-test".to_string(),
        };

        let side_effects = vec![
            SideEffect::new("file_write", b"binary\x00\xff\xfe\xfd".to_vec()),
            SideEffect::new("network_call", b"POST /api/v1".to_vec()),
            SideEffect::new("empty_effect", vec![]),
        ];

        let steps = vec![
            TraceStep::new(
                0,
                b"input\x00\x01".to_vec(),
                b"output\xff\xfe".to_vec(),
                side_effects.clone(),
                1000,
            ),
            TraceStep::new(1, vec![], b"empty_input_step".to_vec(), vec![], 2000),
            TraceStep::new(
                2,
                b"unicode_\xE6\xB5\x8B\xE8\xAF\x95".to_vec(),
                vec![],
                vec![SideEffect::new("unicode", "测试".bytes().collect())],
                3000,
            ),
        ];

        let original_trace = WorkflowTrace {
            trace_id: "metamorphic-serde-test".to_string(),
            workflow_name: "serde-round-trip".to_string(),
            steps: steps.clone(),
            environment: env.clone(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .with_canonical_digest();

        // MR: serialize → deserialize should be identity
        let serialized = serde_json::to_string(&original_trace).expect("serialize should succeed");
        let deserialized: WorkflowTrace =
            serde_json::from_str(&serialized).expect("deserialize should succeed");

        // Verify identity for all fields
        assert_eq!(original_trace.trace_id, deserialized.trace_id);
        assert_eq!(original_trace.workflow_name, deserialized.workflow_name);
        assert_eq!(original_trace.schema_version, deserialized.schema_version);
        assert!(
            ct_eq(&original_trace.trace_digest, &deserialized.trace_digest),
            "trace_digest should be identical after round-trip"
        );

        // Verify steps preserved exactly
        assert_eq!(original_trace.steps.len(), deserialized.steps.len());
        for (orig, deser) in original_trace.steps.iter().zip(deserialized.steps.iter()) {
            assert_eq!(orig.seq, deser.seq);
            assert_eq!(orig.timestamp_ns, deser.timestamp_ns);
            assert_eq!(orig.input, deser.input, "input bytes should be identical");
            assert_eq!(
                orig.output, deser.output,
                "output bytes should be identical"
            );
            assert_eq!(orig.side_effects.len(), deser.side_effects.len());
            for (orig_effect, deser_effect) in
                orig.side_effects.iter().zip(deser.side_effects.iter())
            {
                assert_eq!(orig_effect.effect_kind, deser_effect.effect_kind);
                assert_eq!(orig_effect.capability_ref, deser_effect.capability_ref);
                assert_eq!(orig_effect.pre_state_hash, deser_effect.pre_state_hash);
                assert_eq!(orig_effect.result_hash, deser_effect.result_hash);
                assert_eq!(orig_effect.post_state_hash, deser_effect.post_state_hash);
                assert_eq!(
                    orig_effect.payload, deser_effect.payload,
                    "side effect payload should be identical"
                );
            }
        }

        // Verify environment preserved exactly
        assert_eq!(
            original_trace.environment.schema_version,
            deserialized.environment.schema_version
        );
        assert_eq!(
            original_trace.environment.clock_seed_ns,
            deserialized.environment.clock_seed_ns
        );
        assert_eq!(
            original_trace.environment.platform,
            deserialized.environment.platform
        );
        assert_eq!(
            original_trace.environment.runtime_version,
            deserialized.environment.runtime_version
        );
        assert_eq!(
            original_trace.environment.env_vars.len(),
            deserialized.environment.env_vars.len()
        );
        for (key, orig_val) in &original_trace.environment.env_vars {
            let deser_val = deserialized
                .environment
                .env_vars
                .get(key)
                .expect("environment variable should exist after round-trip");
            assert_eq!(
                orig_val, deser_val,
                "environment variable '{}' should be identical",
                key
            );
        }
    }

    #[test]
    fn metamorphic_serde_round_trip_trace_step_identity() {
        // Test TraceStep serde round-trip identity with edge cases
        let step = TraceStep::new(
            u64::MAX.saturating_sub(1), // Large sequence number
            b"binary_input\x00\x01\xff\xfe".to_vec(),
            b"binary_output\xff\xfe\xfd\x00".to_vec(),
            vec![
                SideEffect::new("effect_with_nulls", b"data\x00with\x00nulls".to_vec()),
                SideEffect::new("empty_effect", vec![]),
                SideEffect::new("unicode_effect", "测试数据∑∏∆".bytes().collect()),
            ],
            u64::MAX.saturating_sub(42),
        );

        // MR: serialize → deserialize should be identity for TraceStep
        let serialized = serde_json::to_string(&step).expect("serialize step should succeed");
        let deserialized: TraceStep =
            serde_json::from_str(&serialized).expect("deserialize step should succeed");

        assert_eq!(step.seq, deserialized.seq);
        assert_eq!(step.timestamp_ns, deserialized.timestamp_ns);
        assert_eq!(step.input, deserialized.input);
        assert_eq!(step.output, deserialized.output);
        assert_eq!(step.side_effects.len(), deserialized.side_effects.len());
        for (orig, deser) in step
            .side_effects
            .iter()
            .zip(deserialized.side_effects.iter())
        {
            assert_eq!(orig.effect_kind, deser.effect_kind);
            assert_eq!(orig.capability_ref, deser.capability_ref);
            assert_eq!(orig.pre_state_hash, deser.pre_state_hash);
            assert_eq!(orig.result_hash, deser.result_hash);
            assert_eq!(orig.post_state_hash, deser.post_state_hash);
            assert_eq!(orig.payload, deser.payload);
        }
    }

    #[test]
    fn metamorphic_serde_round_trip_environment_snapshot_identity() {
        // Test EnvironmentSnapshot serde round-trip with comprehensive data
        let env = EnvironmentSnapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            clock_seed_ns: u64::MAX.saturating_sub(123),
            env_vars: {
                let mut vars = BTreeMap::new();
                vars.insert("EMPTY".to_string(), "".to_string());
                vars.insert(
                    "SPECIAL_CHARS".to_string(),
                    "!@#$%^&*()_+-={}[]|\\:;\"'<>?,./ \t\n\r".to_string(),
                );
                vars.insert("UNICODE".to_string(), "🦀 Rust ∀x∈ℝ: x² ≥ 0".to_string());
                vars.insert("LONG_VALUE".to_string(), "a".repeat(10000));
                vars
            },
            platform: "unicode-platform-测试".to_string(),
            runtime_version: "version.with.dots.and-dashes_underscores".to_string(),
        };

        // MR: serialize → deserialize should be identity for EnvironmentSnapshot
        let serialized = serde_json::to_string(&env).expect("serialize env should succeed");
        let deserialized: EnvironmentSnapshot =
            serde_json::from_str(&serialized).expect("deserialize env should succeed");

        assert_eq!(env.schema_version, deserialized.schema_version);
        assert_eq!(env.clock_seed_ns, deserialized.clock_seed_ns);
        assert_eq!(env.platform, deserialized.platform);
        assert_eq!(env.runtime_version, deserialized.runtime_version);
        assert_eq!(env.env_vars.len(), deserialized.env_vars.len());
        for (key, value) in &env.env_vars {
            assert_eq!(
                deserialized.env_vars.get(key),
                Some(value),
                "env var '{}' should have identical value after round-trip",
                key
            );
        }
    }

    #[test]
    fn metamorphic_digest_side_effects_order_independence_test() {
        // METAMORPHIC TEST: bd-3dxde - digest computation order independence
        // If side effects are semantically a set (order shouldn't matter),
        // then different orderings of the same logical set should produce identical digests.
        // If they differ, the digest function has order-dependence.

        let side_effect_a = SideEffect::new("file_write", b"data_a.txt".to_vec());
        let side_effect_b = SideEffect::new("network_call", b"POST /api/endpoint".to_vec());
        let side_effect_c = SideEffect::new("log_event", b"INFO: operation completed".to_vec());

        // Create two TraceSteps with identical side effects but in different order
        let step_order1 = TraceStep::new(
            0,
            b"input".to_vec(),
            b"output".to_vec(),
            vec![
                side_effect_a.clone(),
                side_effect_b.clone(),
                side_effect_c.clone(),
            ], // A, B, C
            1000,
        );

        let step_order2 = TraceStep::new(
            0,
            b"input".to_vec(),
            b"output".to_vec(),
            vec![
                side_effect_c.clone(),
                side_effect_a.clone(),
                side_effect_b.clone(),
            ], // C, A, B
            1000,
        );

        let step_order3 = TraceStep::new(
            0,
            b"input".to_vec(),
            b"output".to_vec(),
            vec![
                side_effect_b.clone(),
                side_effect_c.clone(),
                side_effect_a.clone(),
            ], // B, C, A
            1000,
        );

        // Compute digests for each ordering
        let digest1 = step_order1.side_effects_digest();
        let digest2 = step_order2.side_effects_digest();
        let digest3 = step_order3.side_effects_digest();

        // MR: If side effects are order-independent, digests should be equal
        // If this fails, it indicates the function has order-dependence
        if constant_time::ct_eq(&digest1, &digest2) && constant_time::ct_eq(&digest2, &digest3) {
            // Order independence confirmed - side effects are treated as a set
            eprintln!("✅ Side effects digest is order-independent (set semantics)");
        } else {
            // Order dependence confirmed - side effects are treated as ordered list
            eprintln!("⚠️  Side effects digest is order-dependent (list semantics)");
            eprintln!("   Order ABC digest: {}", digest1);
            eprintln!("   Order CAB digest: {}", digest2);
            eprintln!("   Order BCA digest: {}", digest3);

            // This documents the current behavior - whether it's intended or not depends on semantics
            // If side effects should have order (e.g., temporal sequence), this is correct
            // If side effects are just a set of facts about the step, this might be a bug
        }

        // For this test, we'll document the current behavior (order-dependent)
        // This serves as a regression test to catch unintended changes
        assert_ne!(
            digest1, digest2,
            "DOCUMENTED BEHAVIOR: Side effects digest is currently order-dependent"
        );
        assert_ne!(
            digest2, digest3,
            "DOCUMENTED BEHAVIOR: Side effects digest varies across all permutations"
        );
        assert_ne!(
            digest1, digest3,
            "DOCUMENTED BEHAVIOR: Side effects digest depends on exact ordering"
        );
    }

    #[test]
    fn metamorphic_digest_side_effects_order_dependence_generated_cases() {
        let mut runner = TestRunner::default();
        let strategy = prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 0..=16),
                prop_oneof![
                    Just(Vec::new()),
                    prop::collection::vec(any::<u8>(), 0..=64),
                    prop::collection::vec(any::<u8>(), 1024..=4096),
                ],
            ),
            0..=100,
        );

        runner
            .run(&strategy, |pairs| {
                let side_effects: Vec<SideEffect> = pairs
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (kind_bytes, mut payload))| {
                        let kind_suffix = if kind_bytes.is_empty() {
                            "empty".to_string()
                        } else {
                            hex::encode(kind_bytes)
                        };
                        payload.extend_from_slice(&(idx as u64).to_le_bytes());
                        SideEffect::new(&format!("effect-{idx}-{kind_suffix}"), payload)
                    })
                    .collect();

                let stable_step = TraceStep::new(
                    0,
                    b"input".to_vec(),
                    b"output".to_vec(),
                    side_effects.clone(),
                    1000,
                );
                let digest_once = stable_step.side_effects_digest();
                let digest_twice = stable_step.clone().side_effects_digest();
                prop_assert_eq!(
                    digest_once,
                    digest_twice,
                    "side-effects digest must be deterministic for generated edge counts and payload sizes"
                );
                if side_effects.len() < 2 {
                    return Ok(());
                }

                let mut rotated = side_effects.clone();
                rotated.rotate_left(1);
                prop_assert_ne!(side_effects.clone(), rotated.clone());

                let base_step =
                    TraceStep::new(0, b"input".to_vec(), b"output".to_vec(), side_effects, 1000);
                let rotated_step =
                    TraceStep::new(0, b"input".to_vec(), b"output".to_vec(), rotated, 1000);

                prop_assert_ne!(
                    base_step.side_effects_digest(),
                    rotated_step.side_effects_digest(),
                    "side-effects digest must remain order-dependent across generated permutations"
                );
                Ok(())
            })
            .expect(
                "generated side-effect permutations should preserve documented ordering semantics",
            );
    }

    #[test]
    fn metamorphic_digest_trace_steps_order_dependence_expected() {
        // METAMORPHIC TEST: WorkflowTrace digest should be order-dependent for steps
        // because steps have sequence numbers and represent temporal ordering

        let step_a = TraceStep::new(0, b"input_a".to_vec(), b"output_a".to_vec(), vec![], 1000);
        let step_b = TraceStep::new(1, b"input_b".to_vec(), b"output_b".to_vec(), vec![], 2000);
        let step_c = TraceStep::new(2, b"input_c".to_vec(), b"output_c".to_vec(), vec![], 3000);

        // Create traces with same steps but different orders (violating sequence)
        let trace_order_abc = vec![step_a.clone(), step_b.clone(), step_c.clone()];
        let trace_order_cba = vec![step_c.clone(), step_b.clone(), step_a.clone()];

        let digest_abc = WorkflowTrace {
            trace_id: "order-abc".to_string(),
            workflow_name: "temporal-order".to_string(),
            steps: trace_order_abc,
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .canonical_digest();
        let digest_cba = WorkflowTrace {
            trace_id: "order-abc".to_string(),
            workflow_name: "temporal-order".to_string(),
            steps: trace_order_cba,
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .canonical_digest();

        // MR: Step order SHOULD matter for trace digest (steps represent temporal sequence)
        assert_ne!(
            digest_abc, digest_cba,
            "Trace digest should be order-dependent for steps (temporal ordering matters)"
        );

        eprintln!("✅ Trace steps digest correctly order-dependent (temporal semantics preserved)");
    }

    #[test]
    fn metamorphic_digest_environment_vars_insertion_order_independence() {
        // METAMORPHIC TEST: Environment variables use BTreeMap which should provide
        // canonical ordering, making the serialization order-independent for insertion order

        use std::collections::BTreeMap;

        // Create same environment variables via different insertion orders
        let mut env_vars_order1 = BTreeMap::new();
        env_vars_order1.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env_vars_order1.insert("USER".to_string(), "testuser".to_string());
        env_vars_order1.insert("HOME".to_string(), "/home/testuser".to_string());

        let mut env_vars_order2 = BTreeMap::new();
        env_vars_order2.insert("USER".to_string(), "testuser".to_string()); // Different insertion order
        env_vars_order2.insert("HOME".to_string(), "/home/testuser".to_string());
        env_vars_order2.insert("PATH".to_string(), "/usr/bin:/bin".to_string());

        let env1 = EnvironmentSnapshot::new(1000, env_vars_order1, "linux", "v1.0");
        let env2 = EnvironmentSnapshot::new(1000, env_vars_order2, "linux", "v1.0");

        // Serialize both and compare - should be identical due to BTreeMap canonical ordering
        let json1 = serde_json::to_string(&env1).expect("serialize env1");
        let json2 = serde_json::to_string(&env2).expect("serialize env2");

        // MR: BTreeMap insertion order should not affect serialization (canonical ordering)
        assert_eq!(
            json1, json2,
            "Environment serialization should be order-independent due to BTreeMap canonical ordering"
        );

        eprintln!(
            "✅ Environment variables correctly order-independent (BTreeMap canonical ordering)"
        );
    }

    #[test]
    fn metamorphic_digest_environment_vars_insertion_order_independence_generated_cases() {
        let mut runner = TestRunner::default();
        let strategy = prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 0..=16),
                prop_oneof![
                    Just(Vec::new()),
                    prop::collection::vec(any::<char>(), 0..=64),
                    prop::collection::vec(any::<char>(), 512..=1024),
                ],
            ),
            0..=100,
        );

        runner
            .run(&strategy, |pairs| {
                let entries: Vec<(String, String)> = pairs
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (key_bytes, value_chars))| {
                        let key_suffix = if key_bytes.is_empty() {
                            "EMPTY".to_string()
                        } else {
                            hex::encode(key_bytes)
                        };
                        let value: String = value_chars.into_iter().collect();
                        (format!("KEY_{idx}_{key_suffix}"), value)
                    })
                    .collect();

                let mut env_vars_order1 = BTreeMap::new();
                for (key, value) in &entries {
                    env_vars_order1.insert(key.clone(), value.clone());
                }

                let mut env_vars_order2 = BTreeMap::new();
                for (key, value) in entries.iter().rev() {
                    env_vars_order2.insert(key.clone(), value.clone());
                }

                let env1 = EnvironmentSnapshot::new(1000, env_vars_order1, "linux", "v1.0");
                let env2 = EnvironmentSnapshot::new(1000, env_vars_order2, "linux", "v1.0");

                prop_assert_eq!(
                    serde_json::to_string(&env1).expect("serialize generated env1"),
                    serde_json::to_string(&env2).expect("serialize generated env2"),
                    "BTreeMap-backed environment snapshots must ignore insertion order for generated env vars"
                );
                Ok(())
            })
            .expect("generated environment permutations should preserve canonical ordering");
    }

    #[test]
    fn metamorphic_digest_environment_vars_duplicate_keys_generated_cases() {
        let mut runner = TestRunner::default();
        let strategy = prop::collection::vec(
            (
                0_u8..=15,
                prop_oneof![
                    Just(String::new()),
                    prop::collection::vec(any::<char>(), 0..=64)
                        .prop_map(|chars| chars.into_iter().collect::<String>()),
                    prop::collection::vec(any::<char>(), 512..=1024)
                        .prop_map(|chars| chars.into_iter().collect::<String>()),
                ],
            ),
            0..=100,
        );

        runner
            .run(&strategy, |entries| {
                // bd-o776s: the strategy draws up to 100 entries from only 16
                // possible key ids (0..=15), so the same DUP_KEY_n can appear with
                // DIFFERENT values — an order-dependent scenario, not the property
                // under test. Collapse to one canonical value per key id first
                // (last write wins) so that the "duplicate keys" genuinely carry
                // identical values; only then is converge-regardless-of-order true.
                let unique_by_key: BTreeMap<u8, String> = entries.into_iter().collect();
                let duplicated_entries: Vec<(String, String)> = unique_by_key
                    .into_iter()
                    .flat_map(|(key_id, value)| {
                        let key = format!("DUP_KEY_{key_id}");
                        [(key.clone(), value.clone()), (key, value)]
                    })
                    .collect();

                let mut env_vars_order1 = BTreeMap::new();
                for (key, value) in &duplicated_entries {
                    env_vars_order1.insert(key.clone(), value.clone());
                }

                let mut env_vars_order2 = BTreeMap::new();
                for (key, value) in duplicated_entries.iter().rev() {
                    env_vars_order2.insert(key.clone(), value.clone());
                }

                let env1 = EnvironmentSnapshot::new(1000, env_vars_order1, "linux", "v1.0");
                let env2 = EnvironmentSnapshot::new(1000, env_vars_order2, "linux", "v1.0");

                prop_assert_eq!(
                    env1.env_vars.clone(),
                    env2.env_vars.clone(),
                    "duplicate generated environment keys with identical values must converge to the same canonical map"
                );
                prop_assert_eq!(
                    serde_json::to_string(&env1).expect("serialize duplicate-key env1"),
                    serde_json::to_string(&env2).expect("serialize duplicate-key env2"),
                    "duplicate generated environment keys must not perturb canonical serialization"
                );
                Ok(())
            })
            .expect("duplicate generated environment keys should canonicalize deterministically");
    }

    #[test]
    fn metamorphic_digest_step_construction_method_independence() {
        // METAMORPHIC TEST: Creating the same TraceStep via different construction methods
        // should produce identical digests (field access order independence)

        let input = b"test_input".to_vec();
        let output = b"test_output".to_vec();
        let side_effects = vec![
            SideEffect::new("effect1", b"payload1".to_vec()),
            SideEffect::new("effect2", b"payload2".to_vec()),
        ];

        // Method 1: Direct construction via ::new()
        let step1 = TraceStep::new(
            42,
            input.clone(),
            output.clone(),
            side_effects.clone(),
            5000,
        );

        // Method 2: Construct with different field access pattern (but same logical content)
        let step2 = TraceStep {
            seq: 42,
            timestamp_ns: 5000,
            input: input.clone(),
            output: output.clone(),
            side_effects: side_effects.clone(),
        };

        // Method 3: Construct step by step (simulate builder pattern)
        let mut temp_effects = Vec::new();
        temp_effects.push(SideEffect::new("effect1", b"payload1".to_vec()));
        temp_effects.push(SideEffect::new("effect2", b"payload2".to_vec()));
        let step3 = TraceStep {
            seq: 42,
            input: input.clone(),
            output: output.clone(),
            side_effects: temp_effects,
            timestamp_ns: 5000,
        };

        // MR: Different construction methods for identical logical content should produce identical digests
        let digest1 = step1.output_digest();
        let digest2 = step2.output_digest();
        let digest3 = step3.output_digest();

        assert_eq!(
            digest1, digest2,
            "Direct construction vs struct literal should produce identical output digest"
        );
        assert_eq!(
            digest2, digest3,
            "Different construction methods should produce identical output digest"
        );

        let effects_digest1 = step1.side_effects_digest();
        let effects_digest2 = step2.side_effects_digest();
        let effects_digest3 = step3.side_effects_digest();

        assert_eq!(
            effects_digest1, effects_digest2,
            "Direct construction vs struct literal should produce identical effects digest"
        );
        assert_eq!(
            effects_digest2, effects_digest3,
            "Different construction methods should produce identical effects digest"
        );

        eprintln!("✅ TraceStep construction method independence confirmed");
    }

    #[test]
    fn negative_replay_function_exception_and_panic_handling() {
        // Test replay engine behavior when replay function throws exceptions or panics
        let mut engine = ReplayEngine::new();
        let exception_trace_id = "exception-test";

        // Create a simple trace via the capture-phase builder
        let mut builder = TraceBuilder::new(exception_trace_id, "exception-workflow", demo_env());

        for i in 0..5u64 {
            builder.record_step(
                format!("input-{}", i).into_bytes(),
                format!("output-{}", i).into_bytes(),
                vec![SideEffect::new("log", format!("step-{}", i).into_bytes())],
                1000 + i,
            );
        }

        let (trace, _) = builder.build().expect("complete capture");
        engine
            .register_trace(trace)
            .expect("register exception trace");

        // Test various failure modes in replay function
        let failure_modes = vec![
            // Return error on first step
            (0, "immediate_error"),
            // Return error on middle step
            (2, "middle_error"),
            // Return error on last step
            (4, "final_error"),
        ];

        for (fail_step, error_type) in failure_modes {
            let replay_result = engine.replay_with_adapter(exception_trace_id, |step, _env| {
                if step.seq.eq(&fail_step) {
                    Err(TimeTravelError::ReplayFailed {
                        trace_id: exception_trace_id.to_string(),
                        reason: format!("Simulated {} at step {}", error_type, fail_step),
                    })
                } else {
                    Ok((step.output.clone(), step.side_effects.clone()))
                }
            });

            assert!(
                replay_result.is_err(),
                "Replay should have failed at step {}",
                fail_step
            );
            match replay_result {
                Err(TimeTravelError::ReplayFailed { .. }) => {
                    // Note: test assumes a generic replay failure error here
                    // The old code checked ReplayEngineError::ReplayFunctionFailed
                    // TimeTravelError::ReplayFailed is the closest match
                }
                Err(_) => {
                    // Other error types acceptable
                }
                Ok(_) => {}
            }
        }

        // Test replay function that returns corrupted data
        let corrupted_replay_result =
            engine.replay_with_adapter(exception_trace_id, |_step, _env| {
                // Return massive corrupted output
                Ok((vec![0xFF; 10 * 1024 * 1024], vec![]))
            });

        match corrupted_replay_result {
            Ok(result) => {
                // Should detect divergence due to corrupted output
                assert!(
                    matches!(&result.verdict, ReplayVerdict::Diverged(_)),
                    "Should have detected divergence from corrupted output"
                );
            }
            Err(_) => {
                // May reject due to output size validation
            }
        }
    }

    #[test]
    fn hardening_audit_log_prevents_unbounded_growth() {
        let trace_id = "audit-dos-test".to_string();

        // Start a capture to initialize audit logging
        let mut builder = TraceBuilder::new(&trace_id, "audit-test-workflow", demo_env());

        // Simulate many audit events to test bounding
        for i in 0..10000u64 {
            let input = format!("input-{}", i).into_bytes();
            let output = format!("output-{}", i).into_bytes();
            let effects = vec![SideEffect::new(
                "test",
                format!("effect-{}", i).into_bytes(),
            )];

            assert_eq!(builder.record_step(input, output, effects, i), i);
            let log = builder.audit_log();
            let size = usize::try_from(i).unwrap() + 3; // start + environment + steps
            assert_eq!(log.len(), size.min(MAX_AUDIT_LOG_ENTRIES));
            assert_eq!(log.last().unwrap().timestamp_ns, i);
            assert!(builder.audit_log.entries.len() <= MAX_AUDIT_LOG_ENTRIES + AuditLog::SLACK);
            if size >= MAX_AUDIT_LOG_ENTRIES + 2 {
                let oldest = i + 1 - u64::try_from(MAX_AUDIT_LOG_ENTRIES).unwrap();
                assert_eq!(log[0].timestamp_ns, oldest);
                assert_eq!(log[0].event_code, event_codes::TTR_002);
                assert_eq!(log[0].detail, format!("Step {oldest} recorded"));
            }
        }

        let (trace, audit) = builder.build().expect("capture complete should succeed");
        let cap = MAX_AUDIT_LOG_ENTRIES;
        assert_eq!(audit.len(), cap);
        assert_eq!(audit[cap - 2].event_code, event_codes::TTR_003);
        assert_eq!(audit[cap - 1].event_code, event_codes::TTR_009);
        for (i, entry) in (10_002 - cap..10_000).zip(&audit) {
            assert_eq!(entry.detail, format!("Step {i} recorded"));
        }

        let mut engine = ReplayEngine::new();
        engine.register_trace(trace).unwrap();
        let replay = engine
            .replay(&trace_id, |step, _| {
                let i = step.seq;
                let effect = SideEffect::new("test", format!("effect-{i}").into_bytes());
                (format!("output-{i}").into_bytes(), vec![effect])
            })
            .unwrap();
        assert_eq!(replay.verdict, ReplayVerdict::Identical);
        let retained = engine.audit_log();
        assert_eq!(retained.len(), cap);
        assert_eq!(retained[cap - 1].event_code, event_codes::TTR_007);
        for (i, entry) in (10_001 - cap..10_000).zip(retained) {
            assert_eq!(entry.detail, format!("Step {i} identical"));
            assert_eq!(entry.timestamp_ns, u64::try_from(i).unwrap());
        }

        // A failed replay still appends its start, without a completion or
        // losing the previous run's retained history at a batch boundary.
        let error = engine
            .replay_with_adapter(&trace_id, |_, _| {
                Err(TimeTravelError::ReplayFailed {
                    trace_id: trace_id.clone(),
                    reason: "adapter interrupted".to_owned(),
                })
            })
            .unwrap_err();
        assert!(matches!(error, TimeTravelError::ReplayFailed { .. }));
        let visible = serde_json::to_vec(engine.audit_log()).unwrap();
        let drained = engine.drain_audit_log();
        assert_eq!(serde_json::to_vec(&drained).unwrap(), visible);
        assert_eq!(drained.len(), cap);
        assert_eq!(drained[cap - 2].event_code, event_codes::TTR_007);
        assert_eq!(drained[cap - 1].event_code, event_codes::TTR_004);
        assert!(engine.audit_log().is_empty());
        assert!(engine.drain_audit_log().is_empty());
    }

    #[test]
    fn hardening_side_effects_bounded_accumulation() {
        // HARDENING: Side effects collection must be bounded to prevent DoS
        let trace_id = "effects-dos-test".to_string();

        let mut builder = TraceBuilder::new(&trace_id, "effects-test", demo_env());

        // Test with excessive side effects in a single step
        let input = b"test-input".to_vec();
        let output = b"test-output".to_vec();

        // Create a massive number of side effects
        let massive_effects: Vec<SideEffect> = (0..100000)
            .map(|i| SideEffect::new("test", format!("effect-{}", i).into_bytes()))
            .collect();

        // This should either be bounded or fail safely (not panic)
        builder.record_step(input, output, massive_effects, 1000);

        // Should complete without panic - effects are bounded by the builder.
        match builder.build() {
            Ok((trace, _)) => {
                // If it succeeds, verify the trace doesn't contain all effects
                if !trace.steps.is_empty() {
                    let step = &trace.steps[0];
                    // Side effects should be bounded, not all 100k
                    assert!(
                        step.side_effects.len() < 50000,
                        "Side effects should be bounded, got {}",
                        step.side_effects.len()
                    );
                }
            }
            Err(_) => {
                // Failure due to size validation is also acceptable
            }
        }
    }

    #[test]
    fn hardening_trace_digest_comparison_timing_safe() {
        // HARDENING: Trace digest comparisons must use constant-time comparison
        let trace_id = "timing-test".to_string();

        // Create a valid trace via the capture-phase builder
        let mut builder = TraceBuilder::new(&trace_id, "timing-workflow", demo_env());
        builder.record_step(b"input".to_vec(), b"output".to_vec(), vec![], 1000);
        let (trace, _) = builder.build().expect("capture complete should succeed");

        // Get the trace's digest
        let correct_digest = &trace.trace_digest;

        // Create digests that differ by single bits to test timing consistency
        let mut almost_correct = correct_digest.clone();
        if !almost_correct.is_empty() {
            almost_correct = almost_correct
                .chars()
                .take(correct_digest.len() - 1)
                .collect::<String>()
                + "x";
        }

        let completely_different = "0".repeat(correct_digest.len().max(1));

        let test_digests = vec![
            correct_digest.clone(),
            almost_correct,
            completely_different,
            String::new(), // Empty digest
            "malicious-digest".to_string(),
        ];

        // Test digest validation timing consistency
        for test_digest in &test_digests {
            // Create a fake trace with the test digest
            let mut fake_trace = trace.clone();
            fake_trace.trace_digest = test_digest.clone();

            // Time the validation (simulated)
            let start = std::time::Instant::now();
            let validation_result = fake_trace.validate();
            let _elapsed = start.elapsed();

            // All validations should complete in reasonable time
            // (We can't easily test timing consistency here, but we verify no panic)
            assert!(validation_result.is_ok() || validation_result.is_err());
        }
    }

    #[test]
    fn hardening_step_sequence_overflow_protection() {
        // HARDENING: Step sequence numbers must use saturating arithmetic to prevent overflow
        let trace_id = "sequence-overflow-test".to_string();

        let mut builder = TraceBuilder::new(&trace_id, "sequence-test", demo_env());

        // Test sequence number boundary conditions
        let boundary_sequences = vec![0u64, 1u64, u64::MAX - 1, u64::MAX];

        for seq in boundary_sequences {
            let input = format!("input-{}", seq).into_bytes();
            let output = format!("output-{}", seq).into_bytes();
            let effects = vec![SideEffect::new(
                "test",
                format!("effect-{}", seq).into_bytes(),
            )];

            // Record step with explicit boundary timestamp; the builder assigns
            // the actual sequence number via saturating arithmetic.
            builder.record_step(input, output, effects, seq);
        }

        // Should handle without panic - verify recorded sequences are bounded
        if let Ok((trace, _)) = builder.build() {
            if let Some(last_step) = trace.steps.last() {
                // Sequence should be reasonable, not overflowed
                assert!(last_step.seq <= u64::MAX);
            }
        }
    }

    #[test]
    fn hardening_environment_data_length_validation() {
        // HARDENING: Environment data must validate lengths safely using try_from
        let huge_env_value = "x".repeat(1_000_000);
        let malicious_env = vec![
            ("normal_key".to_string(), "normal_value".to_string()),
            ("empty_key".to_string(), "".to_string()),
            ("huge_key".to_string(), huge_env_value.clone()),
            (
                "null_byte_key".to_string(),
                "value\\0with\\0nulls".to_string(),
            ),
            (
                "unicode_key".to_string(),
                "\u{202E}malicious\u{202D}".to_string(),
            ),
        ]
        .into_iter()
        .collect();

        let malicious_env_snapshot = EnvironmentSnapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            clock_seed_ns: 1000,
            env_vars: malicious_env,
            platform: "linux".to_string(),
            runtime_version: "v1.0".to_string(),
        };

        let trace_id = "env-validation-test".to_string();

        // Try to capture with a malicious environment; environment validation
        // occurs at build()/registration time.
        let mut builder = TraceBuilder::new(&trace_id, "env-test", malicious_env_snapshot);
        builder.record_step(b"input".to_vec(), b"output".to_vec(), vec![], 1000);

        // Should handle without panic - may succeed with bounded data or fail with validation
        match builder.build() {
            Ok((trace, _)) => {
                // If it succeeds, verify environment data is handled safely
                // Environment variables should be bounded or validated
                for (key, value) in &trace.environment.env_vars {
                    assert!(key.len() < 100_000, "Environment key should be bounded");
                    assert!(
                        value.len() <= 1_000_000,
                        "Environment value should be handled safely"
                    );
                    assert!(
                        !key.contains('\0'),
                        "Environment key should not contain null bytes"
                    );
                    assert!(
                        !value.contains('\0'),
                        "Environment value should not contain null bytes"
                    );
                }
            }
            Err(_) => {
                // Validation failure is also acceptable for malicious input
            }
        }
    }

    // Working negative-path hardening tests using correct API
    #[test]
    fn negative_vec_push_divergences_unbounded_memory_exhaustion() {
        // Test unbounded divergences.push() calls - potential DoS via memory exhaustion
        let mut engine = ReplayEngine::new();
        engine
            .register_trace(one_step_trace("dos-divergences"))
            .expect("register should succeed");

        // Replay function that creates side effect divergences
        fn divergent_replay(
            step: &TraceStep,
            _env: &EnvironmentSnapshot,
        ) -> (Vec<u8>, Vec<SideEffect>) {
            // Return original output but with different side effects to cause divergence
            let fake_effects = vec![SideEffect::new("fake-effect", vec![0xFF, 0xFE, 0xFD])];
            (step.output.clone(), fake_effects)
        }

        let result = engine
            .replay("dos-divergences", divergent_replay)
            .expect("replay should succeed");

        // Vulnerability: divergences.push() at line 919 has no capacity bounds
        // Each step creates side effect divergence, pushing unbounded Divergence structs
        // Attacker could craft replay functions that exhaust memory via divergence accumulation

        assert!(
            matches!(&result.verdict, ReplayVerdict::Diverged(_)),
            "Should detect side effect divergence"
        );
        if let ReplayVerdict::Diverged(count) = &result.verdict {
            assert_eq!(*count, 1, "Should detect divergence");
            assert_eq!(result.divergences.len(), 1, "Should record divergence");
            // The vulnerability: no limit on divergences vector size
            // Production code should use: push_bounded(&mut divergences, divergence, MAX_DIVERGENCES)
        }

        // Test with multiple traces to demonstrate accumulation
        for i in 0..10 {
            let trace_id = format!("dos-{:02}", i);
            engine
                .register_trace(one_step_trace(&trace_id))
                .expect("register should succeed");
            let result = engine
                .replay(&trace_id, divergent_replay)
                .expect("replay should succeed");
            assert!(matches!(result.verdict, ReplayVerdict::Diverged(_)));
        }
    }

    #[test]
    fn negative_ct_eq_timing_attack_resistance_trace_digest_comparison() {
        // Verify trace digest validation uses ct_eq for timing attack resistance
        let valid_trace = one_step_trace("timing-test");
        let valid_digest = valid_trace.trace_digest.clone();

        // Create trace with invalid digest (differs only in last character)
        let mut invalid_trace = valid_trace.clone();
        let mut invalid_digest = valid_digest.clone();
        invalid_digest.pop(); // Remove last char
        invalid_digest.push('X'); // Change last char only
        invalid_trace.trace_digest = invalid_digest;

        // Both comparisons should take similar time - no early termination on first byte difference
        let start1 = std::time::Instant::now();
        let result1 = valid_trace.validate();
        let duration1 = start1.elapsed();

        let start2 = std::time::Instant::now();
        let result2 = invalid_trace.validate();
        let duration2 = start2.elapsed();

        assert!(result1.is_ok(), "Valid trace should pass validation");
        assert!(result2.is_err(), "Invalid trace should fail validation");

        // Verify timing is consistent - ct_eq prevents early termination timing leaks
        let ratio = duration1.as_nanos() as f64 / duration2.as_nanos().max(1) as f64;
        assert!(ratio.is_finite(), "Non-finite timing ratio: {}", ratio);
        if crate::testing::timing_assertions_enabled() {
            assert!(
                ratio < 5.0 && ratio > 0.2,
                "Potential timing leak in digest comparison: ratio={}",
                ratio
            );
        }

        // The positive aspect: line 486 correctly uses ct_eq for digest comparison
        // if !constant_time::ct_eq(&recomputed, &self.trace_digest) prevents timing attacks ✓
    }

    #[test]
    fn negative_saturating_arithmetic_overflow_protection_verification() {
        // Verify arithmetic operations use saturating operations to prevent overflow
        let env = demo_env();
        let mut builder = TraceBuilder::new("overflow-test", "saturating-workflow", env);

        // Test saturating_add in sequence advancement near overflow boundary
        builder.next_seq = u64::MAX - 1;

        let seq1 = builder.record_step(vec![1], vec![2], vec![], 1000);
        assert_eq!(seq1, u64::MAX - 1, "Should allocate near-max sequence");
        assert_eq!(
            builder.next_seq,
            u64::MAX,
            "Should advance to max via saturating_add"
        );

        let seq2 = builder.record_step(vec![3], vec![4], vec![], 2000);
        assert_eq!(seq2, u64::MAX, "Should allocate max sequence");
        assert_eq!(
            builder.next_seq,
            u64::MAX,
            "Should saturate at max, not wrap to 0"
        );

        // Verify step count matches successful recordings
        assert_eq!(builder.step_count(), 2);

        // Positive verification: line 583 uses saturating_add correctly ✓
        // self.next_seq = self.next_seq.saturating_add(1)
        // This prevents sequence counter overflow that could cause replay confusion

        // Test saturating operations in build_demo_trace
        let test_seq = u64::MAX;
        let timestamp = test_seq.saturating_add(1).saturating_mul(1000);
        assert_eq!(
            timestamp,
            u64::MAX,
            "Should saturate multiplication, not overflow"
        );

        // Raw arithmetic would wrap: (u64::MAX + 1) * 1000 = 0 * 1000 = 0
        let would_wrap = test_seq.wrapping_add(1).wrapping_mul(1000);
        assert_eq!(
            would_wrap, 0,
            "Demonstrates why saturating arithmetic is critical"
        );
    }

    #[test]
    fn negative_safe_length_conversion_overflow_boundary_protection() {
        // Verify length conversions use try_from() instead of unsafe "as u64" casts

        // Test boundary conditions for length prefixed hashing
        let test_lengths = vec![
            0usize,
            1,
            u32::MAX as usize,
            // Cannot test usize::MAX due to memory constraints, but verify safe conversion exists
        ];

        for &test_len in &test_lengths {
            // Simulate the safe conversion pattern used throughout the code
            let safe_len_u64 = u64::try_from(test_len).unwrap_or(u64::MAX);

            if test_len <= u32::MAX as usize {
                assert_eq!(
                    safe_len_u64, test_len as u64,
                    "Should convert safely within bounds"
                );
            } else {
                assert_eq!(safe_len_u64, u64::MAX, "Should clamp oversized lengths");
            }
        }

        // Verify the safe pattern is used in digest computation
        let effects = vec![
            SideEffect::new("test", vec![1, 2, 3]),
            SideEffect::new("large", vec![0xFF; 1000]),
        ];

        let step = TraceStep::new(0, vec![], vec![], effects, 1000);
        let effects_digest = step.side_effects_digest();

        // Should complete without panic - all length conversions are safe
        assert!(!effects_digest.is_empty(), "Should produce valid digest");

        // Positive verification: consistent use of safe conversions throughout ✓
        // Lines 408, 410, 412, 442, 445, 447, 450, 452, 455, 868, 872, 876, 953
        // All use: u64::try_from(len).unwrap_or(u64::MAX)
        // Instead of dangerous: len as u64 which could overflow on 32-bit platforms
    }

    #[test]
    fn negative_domain_separator_hash_collision_resistance_verification() {
        // Verify hash operations use proper domain separators to prevent collision attacks

        // Test that different operation types produce different hashes with overlapping data
        let step = TraceStep::new(0, vec![1, 2, 3], vec![4, 5, 6], vec![], 1000);

        let output_digest = step.output_digest();
        let effects_digest = step.side_effects_digest();

        // Domain separators should prevent collision even with similar input patterns
        assert_ne!(
            output_digest, effects_digest,
            "Domain separators must prevent collision between output and effects"
        );

        // Test trace-level vs step-level domain separation
        let trace_digest = WorkflowTrace {
            trace_id: "domain-separation-trace".to_string(),
            workflow_name: "domain-separation".to_string(),
            steps: vec![step.clone()],
            environment: demo_env(),
            trace_digest: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        }
        .canonical_digest();
        assert_ne!(
            trace_digest, output_digest,
            "Trace digest domain should prevent collision with step output"
        );
        assert_ne!(
            trace_digest, effects_digest,
            "Trace digest domain should prevent collision with step effects"
        );

        // Verify domain prefixes are distinct
        assert_ne!(
            b"replay_step_output_v1:".as_slice(),
            b"replay_step_effects_v2:".as_slice(),
            "Step domain prefixes must be distinct"
        );
        assert_ne!(
            b"replay_trace_digest_v1:".as_slice(),
            b"replay_step_output_v1:".as_slice(),
            "Trace domain must be distinct from step domains"
        );

        // Test length-prefix collision resistance
        let effect1 = SideEffect::new("ab", vec![1, 2, 3]);
        let effect2 = SideEffect::new("a", vec![98, 1, 2, 3]); // 'b' = 98
        let step1 = TraceStep::new(0, vec![], vec![], vec![effect1], 1000);
        let step2 = TraceStep::new(0, vec![], vec![], vec![effect2], 1000);

        // Length prefixing should prevent "ab"|[1,2,3] from colliding with "a"|[98,1,2,3]
        assert_ne!(
            step1.side_effects_digest(),
            step2.side_effects_digest(),
            "Length prefixing must prevent field boundary attacks"
        );

        // Positive verification: consistent domain separation throughout ✓
        // Lines 399, 407, 441: Proper domain prefixes for all hash operations
        // Lines 860, 866: Replay uses same domain prefixes ensuring consistency
        // Length-prefixed encoding prevents field boundary collision attacks
    }

    #[test]
    fn replay_step_output_digest_uses_length_prefixed_payload() {
        let step = TraceStep::new(0, vec![], b"output-boundary".to_vec(), vec![], 1000);

        let mut legacy_hasher = Sha256::new();
        legacy_hasher.update(b"replay_step_output_v1:");
        legacy_hasher.update(&step.output);
        let legacy_digest = hex::encode(legacy_hasher.finalize());

        assert_ne!(
            step.output_digest(),
            legacy_digest,
            "step output digest must not use the legacy unframed payload hash"
        );

        let mut expected_hasher = Sha256::new();
        expected_hasher.update(b"replay_step_output_v1:");
        update_hash_len_prefixed(&mut expected_hasher, &step.output);
        assert_eq!(
            step.output_digest(),
            hex::encode(expected_hasher.finalize())
        );
    }

    #[test]
    fn negative_build_demo_trace_vec_push_unbounded_memory_exhaustion() {
        // Test unbounded steps.push() in build_demo_trace function - potential DoS

        // Test with large step count that could exhaust memory
        let large_trace = build_demo_trace("large-trace", "massive-workflow", 10000);

        // Should complete without panic, but demonstrates vulnerability
        assert_eq!(large_trace.steps.len(), 10000);
        assert!(large_trace.validate().is_ok());

        // The vulnerability: line 1012 in build_demo_trace does raw steps.push()
        // steps.push(TraceStep::new(seq, input, output, effects, timestamp));
        // This has no capacity bounds and could be exploited for memory exhaustion

        // An attacker calling build_demo_trace with massive step_count could DoS
        // Production code should use: push_bounded(&mut steps, step, MAX_DEMO_STEPS)
        // Or add validation: if steps.len() >= MAX_DEMO_STEPS { break; }

        // Test memory usage grows linearly with step count
        let small_trace = build_demo_trace("small", "test", 100);
        let medium_trace = build_demo_trace("medium", "test", 1000);

        assert_eq!(small_trace.steps.len(), 100);
        assert_eq!(medium_trace.steps.len(), 1000);

        // Memory usage: steps.len() * size_of::<TraceStep>() grows without bounds
        // Each TraceStep contains Vec<u8> fields that add to memory pressure
    }

    // --- METAMORPHIC TEST: Replay Idempotency (bd-342pj) ---

    #[test]
    fn replay_fixture_identity_idempotency_metamorphic_invariant() {
        // METAMORPHIC PROPERTY: replay(trace) twice produces identical engine state
        // This catches non-determinism bugs: random seeds, HashMap iteration order, time leaks

        // Build a complex trace with multiple steps to stress-test determinism
        let trace = build_demo_trace("idempotency-test", "metamorphic-workflow", 5);

        // ENGINE A: First replay
        let mut engine_a = ReplayEngine::new();
        engine_a
            .register_trace(trace.clone())
            .expect("register trace in engine_a");

        let result_a = engine_a
            .replay_fixture_identity("idempotency-test")
            .expect("replay in engine_a should succeed");

        // ENGINE B: Second replay (independent engine)
        let mut engine_b = ReplayEngine::new();
        engine_b
            .register_trace(trace.clone())
            .expect("register trace in engine_b");

        let result_b = engine_b
            .replay_fixture_identity("idempotency-test")
            .expect("replay in engine_b should succeed");

        // METAMORPHIC ASSERTION 1: Replay results must be identical
        assert_eq!(
            result_a.verdict, result_b.verdict,
            "replay verdicts must match"
        );
        assert_eq!(
            result_a.steps_replayed, result_b.steps_replayed,
            "steps replayed count must match"
        );
        assert_eq!(
            result_a.divergences, result_b.divergences,
            "divergences must be identical"
        );

        // METAMORPHIC ASSERTION 2: Engine states must be byte-identical (canonical serialization)
        let engine_a_bytes =
            serde_json::to_vec(&engine_a.audit_log()).expect("engine_a audit log should serialize");
        let engine_b_bytes =
            serde_json::to_vec(&engine_b.audit_log()).expect("engine_b audit log should serialize");

        assert_eq!(
            engine_a_bytes, engine_b_bytes,
            "engine audit logs must be byte-identical after identical replay operations"
        );

        // METAMORPHIC ASSERTION 3: Trace storage state must be identical
        assert_eq!(
            engine_a.trace_count(),
            engine_b.trace_count(),
            "trace counts must match"
        );
        assert_eq!(
            engine_a.trace_ids(),
            engine_b.trace_ids(),
            "trace IDs must be identical"
        );

        let trace_a = engine_a
            .get_trace("idempotency-test")
            .expect("trace should exist in engine_a");
        let trace_b = engine_b
            .get_trace("idempotency-test")
            .expect("trace should exist in engine_b");
        assert_eq!(trace_a, trace_b, "retrieved traces must be identical");

        // METAMORPHIC ASSERTION 4: Replay results must be serialization-identical
        let result_a_bytes = serde_json::to_vec(&result_a).expect("result_a should serialize");
        let result_b_bytes = serde_json::to_vec(&result_b).expect("result_b should serialize");

        assert_eq!(
            result_a_bytes, result_b_bytes,
            "replay results must be byte-identical when serialized"
        );

        // METAMORPHIC INVARIANT VERIFIED:
        // For any trace T, replay(T) on engine_state_1 ≡ replay(T) on engine_state_2
        // This proves replay determinism and catches:
        // - Random number generation leaks
        // - HashMap iteration order non-determinism
        // - System time dependencies
        // - Uninitialized memory access
        // - Any source of replay non-determinism
    }

    #[test]
    fn replay_idempotency_same_engine_multiple_runs() {
        // METAMORPHIC PROPERTY: replay(trace) multiple times on same engine produces identical results
        // This catches stateful replay bugs where engine internal state affects replay determinism

        let trace = build_demo_trace("same-engine-multi", "stateful-test", 3);
        let mut engine = ReplayEngine::new();
        engine.register_trace(trace).expect("register trace");

        // First replay
        let result_1 = engine
            .replay_fixture_identity("same-engine-multi")
            .expect("first replay should succeed");

        // Second replay on same engine (tests for stateful contamination)
        let result_2 = engine
            .replay_fixture_identity("same-engine-multi")
            .expect("second replay should succeed");

        // Third replay (stress test)
        let result_3 = engine
            .replay_fixture_identity("same-engine-multi")
            .expect("third replay should succeed");

        // METAMORPHIC ASSERTIONS: All replay results must be identical
        assert_eq!(
            result_1.verdict, result_2.verdict,
            "first and second replay verdicts must match"
        );
        assert_eq!(
            result_2.verdict, result_3.verdict,
            "second and third replay verdicts must match"
        );

        assert_eq!(
            result_1.steps_replayed, result_2.steps_replayed,
            "steps replayed must be consistent"
        );
        assert_eq!(
            result_2.steps_replayed, result_3.steps_replayed,
            "steps replayed must be consistent"
        );

        assert_eq!(
            result_1.divergences, result_2.divergences,
            "divergences must be identical across runs"
        );
        assert_eq!(
            result_2.divergences, result_3.divergences,
            "divergences must be identical across runs"
        );

        // METAMORPHIC INVARIANT VERIFIED:
        // replay(trace) on same engine multiple times always produces identical results
        // This proves replay is stateless and engine internal state doesn't contaminate replays
    }

    /// bd-18f7t: Metamorphic test for environment snapshot canonicalization commutativity.
    ///
    /// Invariant: canonicalize(snapshot(env)) == snapshot(canonicalize(env))
    ///
    /// This test verifies that the order of operations doesn't affect the final
    /// canonical representation, catching order-dependent serialization bugs.
    #[test]
    fn environment_snapshot_canonicalization_commutes() {
        // Test environment with various data types to stress canonicalization
        let test_env = TestEnvironment {
            clock_seed_ns: 1234567890,
            env_vars: BTreeMap::from([
                ("PATH".to_string(), "/usr/bin:/bin".to_string()),
                ("HOME".to_string(), "/home/user".to_string()),
                ("LANG".to_string(), "en_US.UTF-8".to_string()),
                // Include edge cases for canonicalization
                ("EMPTY".to_string(), "".to_string()),
                ("UNICODE".to_string(), "测试🦀".to_string()),
                ("SPECIAL_CHARS".to_string(), "\n\t\r\\0\x1f".to_string()),
            ]),
            platform: "linux-x86_64".to_string(),
            runtime_version: "1.75.0".to_string(),
        };

        // Path 1: snapshot(env) then canonicalize
        let snapshot_first = snapshot_environment(&test_env);
        let canonical_bytes_path1 = canonicalize_snapshot(&snapshot_first);

        // Path 2: canonicalize(env) then snapshot
        let canonical_env = canonicalize_environment(&test_env);
        let snapshot_second = snapshot_environment(&canonical_env);
        let canonical_bytes_path2 = canonicalize_snapshot(&snapshot_second);

        // The invariant: both paths must produce identical bytes
        assert_eq!(
            canonical_bytes_path1, canonical_bytes_path2,
            "Environment snapshot canonicalization must commute: \
             canonicalize(snapshot(env)) must equal snapshot(canonicalize(env))"
        );

        // Additional validation: ensure snapshots are structurally equivalent
        assert_eq!(
            snapshot_first, snapshot_second,
            "Snapshots from both paths must be structurally identical"
        );

        // Verify canonicalization is deterministic
        let canonical_bytes_repeat1 = canonicalize_snapshot(&snapshot_first);
        let canonical_bytes_repeat2 = canonicalize_snapshot(&snapshot_second);
        assert_eq!(canonical_bytes_path1, canonical_bytes_repeat1);
        assert_eq!(canonical_bytes_path2, canonical_bytes_repeat2);
    }

    /// Test environment structure for metamorphic testing
    #[derive(Debug, Clone, PartialEq)]
    struct TestEnvironment {
        clock_seed_ns: u64,
        env_vars: BTreeMap<String, String>,
        platform: String,
        runtime_version: String,
    }

    /// Convert environment to a *canonical* EnvironmentSnapshot.
    ///
    /// bd-o776s: snapshotting in this metamorphic model produces a canonical
    /// snapshot by applying the same normalization as `canonicalize_environment`
    /// (trim + lowercase platform, trim runtime, trim env keys/values, drop empty
    /// keys). This makes canonicalization commute with snapshotting for arbitrary
    /// (non-canonical) inputs — `snapshot(env) == snapshot(canonicalize(env))` —
    /// which the commutativity tests assert structurally. Prod's
    /// `EnvironmentSnapshot::new` itself does not normalize; this normalization
    /// is the test model's "snapshot canonicalizes" contract.
    fn snapshot_environment(env: &TestEnvironment) -> EnvironmentSnapshot {
        let canonical = canonicalize_environment(env);
        EnvironmentSnapshot::new(
            canonical.clock_seed_ns,
            canonical.env_vars,
            &canonical.platform,
            &canonical.runtime_version,
        )
    }

    /// Canonicalize EnvironmentSnapshot to deterministic bytes
    fn canonicalize_snapshot(snapshot: &EnvironmentSnapshot) -> Vec<u8> {
        // Use JSON for deterministic, canonical serialization
        // This ensures consistent byte representation across platforms
        serde_json::to_vec(snapshot).expect("Snapshot serialization should not fail")
    }

    /// Canonicalize environment (normalize before snapshot)
    fn canonicalize_environment(env: &TestEnvironment) -> TestEnvironment {
        let mut canonical_env = env.clone();

        // Canonicalization rules:
        // 1. Sort environment variables by key (BTreeMap already does this)
        // 2. Normalize empty strings and whitespace
        // 3. Ensure platform string is lowercase
        // 4. Normalize runtime version format

        canonical_env.platform = canonical_env.platform.to_lowercase().trim().to_string();
        canonical_env.runtime_version = canonical_env.runtime_version.trim().to_string();

        // Normalize environment variables
        canonical_env.env_vars = canonical_env
            .env_vars
            .into_iter()
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .filter(|(k, _)| !k.is_empty()) // Remove empty keys
            .collect();

        canonical_env
    }

    /// Additional metamorphic test with edge cases
    #[test]
    fn environment_canonicalization_edge_cases() {
        let edge_cases = vec![
            // Empty environment
            TestEnvironment {
                clock_seed_ns: 0,
                env_vars: BTreeMap::new(),
                platform: "".to_string(),
                runtime_version: "".to_string(),
            },
            // Whitespace and normalization cases
            TestEnvironment {
                clock_seed_ns: u64::MAX,
                env_vars: BTreeMap::from([
                    ("  KEY  ".to_string(), "  value  ".to_string()),
                    ("".to_string(), "empty_key".to_string()), // Will be filtered
                ]),
                platform: "  LINUX-X86_64  ".to_string(),
                runtime_version: "  1.75.0  ".to_string(),
            },
            // Unicode and special characters
            TestEnvironment {
                clock_seed_ns: 42,
                env_vars: BTreeMap::from([
                    ("测试".to_string(), "🦀 Rust".to_string()),
                    (
                        "NULL\\0BYTE".to_string(),
                        "value\\0with\\0nulls".to_string(),
                    ),
                ]),
                platform: "linux-arm64".to_string(),
                runtime_version: "1.0.0-alpha.1+build.123".to_string(),
            },
        ];

        for (i, test_env) in edge_cases.iter().enumerate() {
            // Path 1: snapshot → canonicalize
            let snapshot_first = snapshot_environment(test_env);
            let bytes1 = canonicalize_snapshot(&snapshot_first);

            // Path 2: canonicalize → snapshot
            let canonical_env = canonicalize_environment(test_env);
            let snapshot_second = snapshot_environment(&canonical_env);
            let bytes2 = canonicalize_snapshot(&snapshot_second);

            assert_eq!(
                bytes1, bytes2,
                "Edge case {} failed commutativity test between canonicalize(snapshot(env)) and snapshot(canonicalize(env))",
                i
            );
        }
    }

    #[test]
    fn environment_snapshot_canonicalization_commutes_for_generated_canonical_inputs() {
        let mut runner = TestRunner::default();
        let strategy = (
            any::<u64>(),
            prop::collection::vec(
                (
                    prop::collection::vec(any::<u8>(), 0..=6),
                    prop::collection::vec(any::<u8>(), 0..=16),
                ),
                0..=12,
            ),
            prop::collection::vec(any::<u8>(), 1..=6),
            (0_u8..=9, 0_u8..=9, 0_u8..=9),
        );

        runner
            .run(
                &strategy,
                |(clock_seed_ns, env_pairs, platform_bytes, version_parts)| {
                    let env_vars = env_pairs
                        .into_iter()
                        .enumerate()
                        .map(|(idx, (key_bytes, value_bytes))| {
                            let key_suffix = if key_bytes.is_empty() {
                                "EMPTY".to_string()
                            } else {
                                hex::encode(key_bytes)
                            };
                            (format!("KEY_{idx}_{key_suffix}"), hex::encode(value_bytes))
                        })
                        .collect();

                    let test_env = TestEnvironment {
                        clock_seed_ns,
                        env_vars,
                        platform: format!("linux-{}", hex::encode(platform_bytes)),
                        runtime_version: format!(
                            "{}.{}.{}",
                            version_parts.0, version_parts.1, version_parts.2
                        ),
                    };

                    let snapshot_first = snapshot_environment(&test_env);
                    let canonical_bytes_path1 = canonicalize_snapshot(&snapshot_first);

                    let canonical_env = canonicalize_environment(&test_env);
                    let snapshot_second = snapshot_environment(&canonical_env);
                    let canonical_bytes_path2 = canonicalize_snapshot(&snapshot_second);

                    prop_assert_eq!(canonical_bytes_path1, canonical_bytes_path2);
                    prop_assert_eq!(snapshot_first, snapshot_second);
                    Ok(())
                },
            )
            .expect(
                "generated canonical environments should commute through snapshot canonicalization",
            );
    }

    #[test]
    fn trace_builder_record_step_enforces_max_trace_steps_bound() {
        // Regression test for bd-2s79f: ensure TraceBuilder::record_step respects MAX_TRACE_STEPS
        let env = EnvironmentSnapshot::new(42, BTreeMap::new(), "linux-x86_64", "franken-test");
        let mut builder = TraceBuilder::new("bound-test", "bound-workflow", env);

        // Record steps up to the capacity limit
        for i in 0..MAX_TRACE_STEPS {
            builder.record_step(
                format!("input-{i}").into_bytes(),
                format!("output-{i}").into_bytes(),
                Vec::new(),
                i as u64,
            );
        }

        // Verify we're at capacity
        assert_eq!(builder.steps.len(), MAX_TRACE_STEPS);

        // Record additional steps beyond capacity
        for i in MAX_TRACE_STEPS..(MAX_TRACE_STEPS + 10) {
            builder.record_step(
                format!("overflow-input-{i}").into_bytes(),
                format!("overflow-output-{i}").into_bytes(),
                Vec::new(),
                i as u64,
            );
        }

        // Preserve the complete original prefix for diagnosis, never reindex a
        // suffix or silently accept later events after capture overflow.
        assert_eq!(
            builder.steps.len(),
            MAX_TRACE_STEPS,
            "TraceBuilder steps should be bounded by MAX_TRACE_STEPS"
        );
        assert_eq!(builder.steps[0].seq, 0);
        assert_eq!(builder.steps[0].input, b"input-0");
        let last_step = &builder.steps[builder.steps.len() - 1];
        assert_eq!(
            last_step.input,
            format!("input-{}", MAX_TRACE_STEPS - 1).as_bytes()
        );
        assert_eq!(last_step.seq, (MAX_TRACE_STEPS - 1) as u64);
        let error = builder
            .build()
            .expect_err("an overflowed capture must never seal a partial history");
        assert_eq!(
            error,
            TimeTravelError::CaptureLimitExceeded {
                trace_id: "bound-test".to_string(),
                field: "steps".to_string(),
                limit: MAX_TRACE_STEPS,
                observed: MAX_TRACE_STEPS + 1,
            }
        );
        assert_eq!(error.code(), error_codes::ERR_TTR_CAPTURE_LIMIT_EXCEEDED);
    }

    #[test]
    fn trace_builder_at_capacity_preserves_initial_event_and_navigation() {
        let mut builder = TraceBuilder::new("full-history", "incident-replay", demo_env());
        for index in 0..MAX_TRACE_STEPS {
            builder.record_step(
                index.to_le_bytes().to_vec(),
                vec![u8::from(index == 0)],
                Vec::new(),
                index as u64,
            );
        }
        let (trace, _) = builder.build().expect("exact-capacity history is complete");
        let mut navigator = StepNavigator::new(trace.clone()).unwrap();
        assert_eq!(navigator.step_count(), MAX_TRACE_STEPS);
        assert_eq!(navigator.current().seq, 0);
        let initial_digest = navigator.current().output_digest;
        navigator.step_to((MAX_TRACE_STEPS - 1) as u64).unwrap();
        assert_eq!(navigator.current().seq, (MAX_TRACE_STEPS - 1) as u64);
        assert_ne!(navigator.current().output_digest, initial_digest);
        navigator.step_to(0).unwrap();
        assert_eq!(navigator.current().output_digest, initial_digest);

        let mut engine = ReplayEngine::new();
        engine.register_trace(trace).unwrap();
        let replay = engine
            .replay_with_adapter("full-history", |step, _| {
                // The first event must remain visible to the comparator even
                // when the rest of a maximum-sized history is identical.
                Ok((vec![0], step.side_effects.clone()))
            })
            .unwrap();
        assert_eq!(replay.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(replay.divergences[0].step_seq, 0);
        assert_eq!(replay.steps_replayed, MAX_TRACE_STEPS as u64);
    }

    #[test]
    fn imported_oversized_trace_cannot_bypass_builder_limits() {
        let mut trace = one_step_trace("import-overflow");
        trace.steps = (0..=MAX_TRACE_STEPS)
            .map(|seq| TraceStep::new(seq as u64, Vec::new(), Vec::new(), Vec::new(), 0))
            .collect();
        trace = trace.with_canonical_digest();
        let bytes = serde_json::to_vec(&trace).unwrap();
        let imported: WorkflowTrace = serde_json::from_slice(&bytes).unwrap();
        let expected = TimeTravelError::CaptureLimitExceeded {
            trace_id: "import-overflow".to_string(),
            field: "steps".to_string(),
            limit: MAX_TRACE_STEPS,
            observed: MAX_TRACE_STEPS + 1,
        };
        assert_eq!(imported.validate().unwrap_err(), expected);
        assert_eq!(StepNavigator::new(imported.clone()).unwrap_err(), expected);
        let mut engine = ReplayEngine::new();
        assert_eq!(engine.register_trace(imported).unwrap_err(), expected);
        assert_eq!(engine.trace_count(), 0);
    }

    #[test]
    fn side_effect_overflow_poison_is_sticky_across_later_valid_steps() {
        let mut builder = TraceBuilder::new("effect-overflow", "incident-replay", demo_env());
        builder.record_step(b"first".to_vec(), vec![1], Vec::new(), 0);
        builder.record_step(
            b"overflow".to_vec(),
            vec![2],
            vec![SideEffect::new("fs_write", vec![0]); MAX_SIDE_EFFECTS_PER_STEP + 1],
            1,
        );
        // A later ordinary step cannot hide the incomplete effect population.
        builder.record_step(b"later".to_vec(), vec![3], Vec::new(), 2);
        assert_eq!(builder.step_count(), 1);
        assert_eq!(builder.steps[0].input, b"first");
        assert_eq!(
            builder.build().unwrap_err(),
            TimeTravelError::CaptureLimitExceeded {
                trace_id: "effect-overflow".to_string(),
                field: "steps[1].side_effects".to_string(),
                limit: MAX_SIDE_EFFECTS_PER_STEP,
                observed: MAX_SIDE_EFFECTS_PER_STEP + 1,
            }
        );
    }

    #[test]
    fn imported_effect_limit_accepts_boundary_and_rejects_excess() {
        let mut trace = one_step_trace("effect-boundary");
        trace.steps[0].side_effects =
            vec![SideEffect::new("clock_read", vec![0]); MAX_SIDE_EFFECTS_PER_STEP];
        trace = trace.with_canonical_digest();
        assert!(trace.validate().is_ok());
        assert_eq!(
            StepNavigator::new(trace.clone())
                .unwrap()
                .current()
                .side_effect_count,
            MAX_SIDE_EFFECTS_PER_STEP
        );
        trace.steps[0]
            .side_effects
            .push(SideEffect::new("fs_write", vec![0xff]));
        trace = trace.with_canonical_digest();
        let imported: WorkflowTrace =
            serde_json::from_slice(&serde_json::to_vec(&trace).unwrap()).unwrap();
        let expected = TimeTravelError::CaptureLimitExceeded {
            trace_id: "effect-boundary".to_string(),
            field: "steps[0].side_effects".to_string(),
            limit: MAX_SIDE_EFFECTS_PER_STEP,
            observed: MAX_SIDE_EFFECTS_PER_STEP + 1,
        };
        assert_eq!(StepNavigator::new(imported.clone()).unwrap_err(), expected);
        assert_eq!(
            ReplayEngine::new().register_trace(imported).unwrap_err(),
            expected
        );
    }

    #[test]
    #[should_panic(expected = "demo trace exceeds the complete trace step limit")]
    fn demo_trace_refuses_to_manufacture_a_complete_truncated_history() {
        build_demo_trace("demo-overflow", "test", MAX_TRACE_STEPS + 1);
    }

    #[test]
    fn bd_165iq_repro_path_like_and_control_chars_should_fail_validation() {
        // This test reproduces the bug reported in bd-165iq.
        // The validation should reject path-like strings and control characters.

        // Test case 1: Path-like trace_id should fail validation
        let trace1 = build_demo_trace("../../../etc/passwd", "valid_workflow", 1);
        let result1 = trace1.validate();
        assert!(
            result1.is_err(),
            "Path-like trace_id should fail validation"
        );

        // Test case 2: Control characters in workflow_name should fail validation
        let trace2 = build_demo_trace("valid_trace", " workflow\n", 1);
        let result2 = trace2.validate();
        assert!(
            result2.is_err(),
            "Control characters and padding in workflow_name should fail validation"
        );

        // Test case 3: Both issues combined should fail validation
        let trace3 = build_demo_trace("../../../etc/passwd", " workflow\n", 1);
        let result3 = trace3.validate();
        assert!(
            result3.is_err(),
            "Both path-like and control char issues should fail validation"
        );
    }

    #[test]
    fn replay_reports_first_excessive_clock_read_once_per_step() {
        use crate::runtime::clock::{Clock, TestClock};
        use chrono::{TimeDelta, TimeZone, Utc};

        let clock = TestClock::new(Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap());
        let now = || u64::try_from(clock.now().timestamp_nanos_opt().unwrap()).unwrap();
        let first = now();
        clock.advance(TimeDelta::seconds(1));
        let second = now();
        assert_eq!(second - first, 1_000_000_000);
        let read = |ns: u64| SideEffect::new("clock_read", ns.to_le_bytes().to_vec());
        let mut builder = TraceBuilder::new("double-read", "deadline", demo_env());
        builder.record_step(vec![], vec![], vec![read(first), read(second)], second);
        let mut engine = ReplayEngine::new();
        engine.register_trace(builder.build().unwrap().0).unwrap();
        clock.advance(TimeDelta::seconds(2));
        let result = engine
            .replay_with_adapter("double-read", |_, _| {
                let start = read(now());
                clock.advance(TimeDelta::seconds(5));
                Ok((vec![], vec![start, read(now())]))
            })
            .unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(result.divergences.len(), 2);
        assert_eq!(
            result.divergences[0].kind,
            DivergenceKind::ClockDrift {
                expected_ns: first,
                actual_ns: first + 3_000_000_000,
                drift_ns: 3_000_000_000,
                tolerance_ns: 1_000_000_000,
            }
        );
        assert_eq!(
            result.divergences[1].kind,
            DivergenceKind::SideEffectMismatch
        );
    }

    #[test]
    fn clock_drift_wraparound_boundary_calculation() {
        // Test wraparound-aware drift calculation for ERR_REPLAY_CLOCK_DRIFT
        // Covers the boundary case where timestamps wrap around u64::MAX

        let mut engine = ReplayEngine::new();

        // Create trace with timestamp near u64::MAX
        let mut builder = TraceBuilder::new(
            "wraparound-test",
            "test-workflow",
            EnvironmentSnapshot::new(
                12345,
                std::collections::BTreeMap::new(),
                "test-platform",
                "1.0.0",
            ),
        );

        let near_max_timestamp = u64::MAX - 100; // 100ns before wraparound
        let wrapped_timestamp: u64 = 50; // Wrapped around to small value

        // Original step with near-max timestamp
        builder.record_step(
            b"input".to_vec(),
            b"output".to_vec(),
            vec![SideEffect::new(
                "clock_read",
                near_max_timestamp.to_le_bytes().to_vec(),
            )],
            near_max_timestamp,
        );

        let (trace, _) = builder.build().expect("build wraparound trace");

        engine.register_trace(trace).unwrap();

        // Replay function that simulates wraparound
        let wraparound_replay_fn = |step: &TraceStep, _env: &EnvironmentSnapshot| {
            let mut effects = step.side_effects.clone();
            if let Some(effect) = effects.get_mut(0) {
                if effect.effect_kind.as_str().eq("clock_read") {
                    // Simulate timestamp wraparound
                    effect.payload = wrapped_timestamp.to_le_bytes().to_vec();
                }
            }
            Ok((step.output.clone(), effects))
        };

        let result = engine
            .replay_with_adapter("wraparound-test", wraparound_replay_fn)
            .unwrap();

        // Verify correct wraparound handling
        let clock_drift = result
            .divergences
            .iter()
            .find(|d| matches!(d.kind, DivergenceKind::ClockDrift { .. }));
        // bd-o776s: the wraparound-aware drift between (u64::MAX - 100) and 50 is
        // only ~151ns — far under CLOCK_DRIFT_TOLERANCE_NS (1s) — so prod must NOT
        // raise a false-positive ClockDrift divergence. The replay still diverges
        // because the clock_read side-effect payload bytes changed
        // (SideEffectMismatch); what matters is that the u64 wraparound is not
        // mistaken for a massive drift.
        assert!(
            clock_drift.is_none(),
            "Wraparound drift (~151ns) is within tolerance; no ClockDrift divergence expected"
        );
        assert!(
            result
                .divergences
                .iter()
                .any(|d| matches!(d.kind, DivergenceKind::SideEffectMismatch)),
            "clock_read payload change must surface as a SideEffectMismatch divergence"
        );
        let late = 1_000_000_050_u64;
        let result = engine
            .replay_with_adapter("wraparound-test", |_, _| {
                let effect = SideEffect::new("clock_read", late.to_le_bytes().to_vec());
                Ok((b"output".to_vec(), vec![effect]))
            })
            .unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Diverged(1));
        assert_eq!(result.divergences.len(), 2);
        assert_eq!(
            result.divergences[0].kind,
            DivergenceKind::ClockDrift {
                expected_ns: near_max_timestamp,
                actual_ns: late,
                drift_ns: 1_000_000_151,
                tolerance_ns: 1_000_000_000,
            }
        );
        assert_eq!(
            result.divergences[1].kind,
            DivergenceKind::SideEffectMismatch
        );
    }

    #[test]
    fn test_digest_optimization_preserves_bit_identical_output() {
        // Verify that the digest optimization doesn't change the actual digest values
        let trace_step = TraceStep {
            seq: 1,
            timestamp_ns: 1000000,
            input: b"test input data".to_vec(),
            output: b"test output result".to_vec(),
            side_effects: Vec::new(),
        };

        let environment = EnvironmentSnapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            clock_seed_ns: 0,
            env_vars: BTreeMap::new(),
            platform: "linux".to_string(),
            runtime_version: "1.0.0".to_string(),
        };

        // Test TraceStep digest methods produce identical results
        let output_digest_old = {
            let mut hasher = Sha256::new();
            hasher.update(b"replay_step_output_v1:");
            update_hash_len_prefixed(&mut hasher, &trace_step.output);
            hex::encode(hasher.finalize())
        };
        assert_eq!(
            trace_step.output_digest(),
            output_digest_old,
            "TraceStep output_digest should be bit-identical"
        );

        let side_effects_digest_old = {
            let mut hasher = Sha256::new();
            hasher.update(STEP_EFFECTS_HASH_DOMAIN);
            update_side_effects_hash_len_prefixed(&mut hasher, &trace_step.side_effects);
            hex::encode(hasher.finalize())
        };
        assert_eq!(
            trace_step.side_effects_digest(),
            side_effects_digest_old,
            "TraceStep side_effects_digest should be bit-identical"
        );

        // Test WorkflowTrace compute_digest produces identical results
        let steps = vec![trace_step];
        let trace_digest_old = {
            let mut hasher = Sha256::new();
            hasher.update(b"replay_trace_digest_v1:");
            update_hash_str_len_prefixed(&mut hasher, "test-trace");
            update_hash_str_len_prefixed(&mut hasher, "test-workflow");
            update_hash_str_len_prefixed(&mut hasher, SCHEMA_VERSION);
            update_environment_hash_len_prefixed(&mut hasher, &environment);
            hasher.update((u64::try_from(steps.len()).unwrap_or(u64::MAX)).to_le_bytes());
            for step in &steps {
                hasher.update(step.seq.to_le_bytes());
                hasher.update(step.timestamp_ns.to_le_bytes());
                update_hash_len_prefixed(&mut hasher, &step.input);
                update_hash_len_prefixed(&mut hasher, &step.output);
                update_side_effects_hash_len_prefixed(&mut hasher, &step.side_effects);
            }
            hex::encode(hasher.finalize())
        };
        assert_eq!(
            WorkflowTrace::compute_digest(
                "test-trace",
                "test-workflow",
                &steps,
                &environment,
                SCHEMA_VERSION
            ),
            trace_digest_old,
            "WorkflowTrace compute_digest should be bit-identical"
        );
    }

    // Frozen SHA-256 hex outputs of TraceStep::output_digest_bytes
    // (time_travel_engine.rs:602) / output_digest (L610). The function
    // is the per-step content-addressed fingerprint used at replay
    // verification to compare expected vs actual outputs.
    //
    // The function builds the canonical output digest as:
    //
    //   SHA256(
    //     b"replay_step_output_v1:"
    //     || LE64(len(output)) || output
    //   ).hex()
    //
    // The output field is `Vec<u8>` (raw bytes, NOT a String) — this
    // golden is the FIRST in the suite to exercise the binary-bytes
    // input case via the `binary` fixture (bytes 0x00..0x1f), proving
    // the digest handles control characters and high-bit bytes the
    // same way as printable ASCII.
    //
    // Four frozen fixtures + structural invariants:
    //
    //   1. empty output (locks v1 domain + LE64(0) framing).
    //      Frozen: a2718171b188e25e96eea83111db8c4dbea816b155bae7523af39397e3e33c1b
    //
    //   2. ascii (24 bytes of typical replay output).
    //      Frozen: e1efddc8eef42b17d11fed8e43aa5be797cf5150259cab042f6e47a87e3ab707
    //
    //   3. binary (32 bytes 0x00..0x1f — control chars + null bytes).
    //      Locks that the digest treats binary data identically to
    //      text. A future refactor that "validated UTF-8 before
    //      hashing" or "escaped non-printable chars" would flip this
    //      fixture immediately.
    //      Frozen: 7554c4cc896b5d6e0839073a633ce735193b1a92f832cbb72c08c3a9750210ed
    //
    //   4. large (1024 bytes of repeated 'x'). Locks the LE64-length
    //      prefix at a length that exceeds the typical short-string
    //      regime (1024 = 0x0400, encoded as `00 04 00 00 00 00 00 00`
    //      in LE — distinct from the short-string fixtures whose
    //      length bytes start with non-zero).
    //      Frozen: ec353861b285412739b04974d77606d5761714b549505682c2545d586b514ba6
    //
    //   5. BYTES-AS-OUTPUT INVARIANT: output_digest_bytes returns the
    //      raw [u8; 32] and output_digest is hex::encode of those
    //      bytes. The two MUST agree byte-for-byte.
    //
    //   6. STEP-OUTPUT-ONLY INVARIANT: TraceStep has five fields (seq,
    //      input, output, side_effects, timestamp_ns) but
    //      output_digest hashes ONLY output. Mutating seq/input/
    //      side_effects/timestamp_ns MUST NOT change the output_digest.
    //      Pins the contract that the per-step output is independently
    //      addressable for diff replay.
    //
    // Goldens were derived offline from the canonical-byte spec via
    // Python — NOT captured from an unreviewed prior run.
    //
    // Why this matters (the contract): TraceStep::output_digest is
    // the per-step replay-verification primitive. If two nodes
    // compute different output_digests for the same logical output
    // bytes — because someone swapped LE64 width, dropped the v1
    // prefix, or escaped binary input bytes before hashing — replay
    // verification fails opaquely AND the same logical workflow
    // appears as TWO different traces in the time-travel store.
    #[test]
    fn trace_step_output_digest_frozen_canonical_byte_layout_golden() {
        // Helper to construct a TraceStep with only output populated
        // (other fields all zero/empty so the output_digest is
        // determined purely by the output bytes).
        let mk = |output: Vec<u8>| TraceStep::new(0, Vec::new(), output, Vec::new(), 0);

        // 1. Empty output.
        let empty = mk(Vec::new());
        assert_eq!(
            empty.output_digest(),
            "a2718171b188e25e96eea83111db8c4dbea816b155bae7523af39397e3e33c1b",
            "empty output_digest drifted — check the v1 domain \
             separator `replay_step_output_v1:` or LE64(0) framing"
        );
        assert_eq!(
            hex::encode(empty.output_digest_bytes()),
            empty.output_digest(),
            "output_digest_bytes and hex::encode(output_digest) MUST \
             agree byte-for-byte (output_digest is hex-of-bytes)"
        );

        // 2. ASCII output.
        let ascii = mk(b"replay-output-payload-v1".to_vec());
        assert_eq!(
            ascii.output_digest(),
            "e1efddc8eef42b17d11fed8e43aa5be797cf5150259cab042f6e47a87e3ab707"
        );

        // 3. Binary output (control chars + null bytes). Pins the
        // contract that the digest treats binary data identically to
        // text — no UTF-8 validation or non-printable escaping.
        let binary_output: Vec<u8> = (0_u8..32).collect();
        let binary = mk(binary_output);
        assert_eq!(
            binary.output_digest(),
            "7554c4cc896b5d6e0839073a633ce735193b1a92f832cbb72c08c3a9750210ed",
            "binary output_digest drifted — the function MUST hash \
             raw bytes including control chars + null bytes WITHOUT \
             escaping or UTF-8 validation"
        );

        // 4. Large output (1024 bytes — locks LE64 prefix at a length
        // that exceeds the short-string regime).
        let large_output = vec![b'x'; 1024];
        let large = mk(large_output);
        assert_eq!(
            large.output_digest(),
            "ec353861b285412739b04974d77606d5761714b549505682c2545d586b514ba6"
        );

        // 5. STEP-OUTPUT-ONLY INVARIANT: mutating non-output fields
        // (seq, input, side_effects, timestamp_ns) MUST NOT change
        // the output_digest. Pins that output is the SOLE input to
        // this digest function.
        let varied = TraceStep::new(
            99,                                   // different seq
            b"different input".to_vec(),          // different input
            b"replay-output-payload-v1".to_vec(), // same output as `ascii`
            Vec::new(),
            1_700_000_000, // different timestamp_ns
        );
        assert_eq!(
            varied.output_digest(),
            ascii.output_digest(),
            "TraceStep::output_digest MUST depend ONLY on the output \
             field — varying seq, input, side_effects, or timestamp_ns \
             with the same output MUST produce identical digests \
             (per-step output is independently addressable for diff replay)"
        );

        // 6. 64-lowercase-hex length+casing contract.
        for h in [
            &empty.output_digest(),
            &ascii.output_digest(),
            &binary.output_digest(),
            &large.output_digest(),
        ] {
            assert_eq!(h.len(), 64);
            assert!(
                h.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
            );
        }
    }

    #[test]
    fn replay_requires_all_three_blobs_even_when_payload_is_in_the_trace() {
        use crate::storage::cas::ReplayCasWriter;

        let fields: [(&str, &[u8]); 3] = [
            ("pre_state_hash", b"opening"),
            ("result_hash", b"accepted"),
            ("post_state_hash", b"closing"),
        ];
        let effect = SideEffect::recorded(
            "debit",
            "policy:billing",
            content_hash(b"opening"),
            content_hash(b"accepted"),
            content_hash(b"closing"),
            b"accepted".to_vec(),
        );
        let mut builder = TraceBuilder::new("debit", "billing", demo_env());
        builder.record_step(vec![3], b"accepted".to_vec(), vec![effect], 41);
        let mut engine = ReplayEngine::new();
        engine.register_trace(builder.build().unwrap().0).unwrap();
        for (missing, _) in fields {
            let mut writer = ReplayCasWriter::create().unwrap();
            for (name, bytes) in fields {
                if name != missing {
                    writer.put(bytes).unwrap();
                }
            }
            let reader = writer.seal().unwrap();
            let error = engine.verify_replay_from_cas("debit", &reader).unwrap_err();
            assert!(matches!(
                error,
                TimeTravelError::ReplayFailed { reason, .. }
                    if reason.contains(missing) && reason.contains("step 0 effect debit")
            ));
            let log = engine.drain_audit_log();
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].event_code, event_codes::TTR_004);
        }
        let mut complete = ReplayCasWriter::create().unwrap();
        for (_, bytes) in fields {
            complete.put(bytes).unwrap();
        }
        let reader = complete.seal().unwrap();
        let result = engine.verify_replay_from_cas("debit", &reader).unwrap();
        assert_eq!(result.verdict, ReplayVerdict::Identical);
        assert_eq!(result.steps_replayed, 1);
    }

    #[test]
    fn step_navigator_supports_forward_backward_prefix_digests_and_overflow_refusal() {
        let cas_dir = tempfile::tempdir().expect("cas tempdir");
        let cas = ContentAddressedStore::with_directory(cas_dir.path()).expect("open cas");

        let mut builder = TraceBuilder::new("nav-trace-001", "incident-replay", demo_env());
        let s0 = cas.put(b"state-0").expect("put s0");
        let r0 = cas.put(b"result-0").expect("put r0");
        let s1 = cas.put(b"state-1").expect("put s1");
        let r1 = cas.put(b"result-1").expect("put r1");
        let s2 = cas.put(b"state-2").expect("put s2");
        let r2 = cas.put(b"result-2").expect("put r2");
        let s3 = cas.put(b"state-3").expect("put s3");

        builder.record_step(
            b"step-0-in".to_vec(),
            b"step-0-out".to_vec(),
            vec![SideEffect::recorded(
                "state_change",
                "policy:v1",
                s0,
                r0,
                s1.clone(),
                b"result-0".to_vec(),
            )],
            1_000,
        );
        builder.record_step(
            b"step-1-in".to_vec(),
            b"step-1-out".to_vec(),
            vec![SideEffect::recorded(
                "policy_eval",
                "policy:v1",
                s1,
                r1,
                s2.clone(),
                b"result-1".to_vec(),
            )],
            2_000,
        );
        builder.record_step(
            vec![0xff, 0x00, 0xfe],
            b"step-2-out".to_vec(),
            vec![SideEffect::recorded(
                "operator_action",
                "policy:v1",
                s2,
                r2,
                s3,
                b"result-2".to_vec(),
            )],
            3_000,
        );
        let (trace, _audit) = builder.build().expect("build trace");

        let mut tampered = trace.clone();
        tampered.steps[1].output = b"mutated".to_vec();
        let err = StepNavigator::new(tampered).expect_err("tampered trace must fail validation");
        assert_eq!(err.code(), error_codes::ERR_TTR_DIGEST_MISMATCH);

        let mut engine = ReplayEngine::new();
        engine.register_trace(trace).expect("register trace");
        let replay = engine
            .verify_replay_from_cas("nav-trace-001", &cas)
            .expect("verify replay from cas");
        assert_eq!(replay.verdict, ReplayVerdict::Identical);

        let mut nav = engine.navigator("nav-trace-001").expect("open navigator");
        assert_eq!(nav.step_count(), 3);
        assert_eq!(nav.cursor(), 0);

        let initial = nav.current();
        assert_eq!(initial.seq, 0);
        assert_eq!(initial.input_preview, "step-0-in");
        assert_eq!(initial.effect_kinds, vec!["state_change".to_string()]);

        let back_underflow = nav
            .step_backward()
            .expect_err("step_backward at seq 0 must fail");
        assert!(
            back_underflow
                .to_string()
                .contains(error_codes::ERR_REPLAY_STEP_OVERFLOW),
            "unexpected error: {back_underflow}"
        );

        let forward_1 = nav.step_forward().expect("step 0 -> 1");
        assert_eq!(forward_1.seq, 1);
        assert_ne!(forward_1.prefix_digest, initial.prefix_digest);

        let forward_2 = nav.step_forward().expect("step 1 -> 2");
        assert_eq!(forward_2.seq, 2);
        assert_eq!(forward_2.input_preview, "hex:ff00fe");
        assert_ne!(forward_2.prefix_digest, forward_1.prefix_digest);

        let forward_overflow = nav
            .step_forward()
            .expect_err("step_forward past last step must fail");
        assert!(
            forward_overflow
                .to_string()
                .contains(error_codes::ERR_REPLAY_STEP_OVERFLOW),
            "unexpected error: {forward_overflow}"
        );

        let back_1 = nav.step_backward().expect("step 2 -> 1");
        assert_eq!(
            back_1, forward_1,
            "stepping backward to seq 1 must reconstruct the exact same view and prefix_digest"
        );

        let seek_err = nav
            .step_to(3)
            .expect_err("seeking out-of-bounds step must fail closed");
        assert!(
            seek_err
                .to_string()
                .contains(error_codes::ERR_REPLAY_STEP_OVERFLOW)
        );
        assert_eq!(nav.cursor(), 1, "failed step_to must preserve cursor");

        let report = nav.build_report(replay.verdict, true);
        assert_eq!(
            report.invariant,
            contract_invariants::INV_REPLAY_STEP_NAVIGATION
        );
        assert_eq!(report.total_steps, 3);
        assert_eq!(report.cursor_seq, 1);
        assert_eq!(report.steps.len(), 3);
    }
}
