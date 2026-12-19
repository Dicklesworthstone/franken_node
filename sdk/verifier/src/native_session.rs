//! Independent verification of retained native supervisor observations.
//!
//! This format transports the original signed admission and outcome bytes. It
//! does not replay a guest, recover missing history, establish process liveness,
//! or turn a provider return marker into a committed host-effect receipt. The
//! caller supplies the product root independently of the exported evidence.
//! Callers expecting one particular run can additionally pin its session nonce
//! and admission commitment with [`NativeSessionExpectedIdentity`].

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Timelike as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::incident_bundle::decode_evidence_json_with_limit;
use crate::incident_bundle::native_capture::module_capsule;
pub use module_capsule::{
    MAX_SOURCE_GRAPH_REPORT_BYTES, SourceCapsuleSummary, SourceGraphCommitment,
};

#[path = "native_session_archive.rs"]
mod archive;
pub use archive::{
    MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES, MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES,
    MAX_NATIVE_SESSION_COLD_ARCHIVE_SESSIONS, NATIVE_SESSION_ARCHIVE_PROOF_SCHEMA,
    NATIVE_SESSION_COLD_ARCHIVE_SCHEMA, NATIVE_SESSION_COLD_ARCHIVE_V2_SCHEMA,
    NativeSessionColdArchiveError, VerifiedArchivedAdmission, VerifiedNativeSessionArchiveProof,
    VerifiedNativeSessionColdArchive, create_native_session_archive_proof,
    create_native_session_archive_proof_with_pins, verify_native_session_archive_proof,
    verify_native_session_cold_archive, verify_native_session_cold_archive_with_expected_admission,
    verify_native_session_cold_archive_with_expected_root,
};

pub const NATIVE_SESSION_FORENSICS_SCHEMA: &str = "franken-node/native-session-forensics/v1";
pub const NATIVE_SESSION_FORENSICS_V2_SCHEMA: &str = "franken-node/native-session-forensics/v2";
pub const NATIVE_SESSION_FORENSICS_V3_SCHEMA: &str = "franken-node/native-session-forensics/v3";
pub const MAX_NATIVE_SESSION_FORENSICS_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NATIVE_SESSION_FORENSICS_V2_BYTES: usize = 32 * 1024 * 1024;
/// A v3 export may retain a full bounded source capsule as well as the v2
/// supervisor evidence. Older schema versions retain their original bounds.
pub const MAX_NATIVE_SESSION_FORENSICS_V3_BYTES: usize = 96 * 1024 * 1024;
pub const MAX_NATIVE_SESSION_SOURCE_CAPSULE_BYTES: usize = 40 * 1024 * 1024 + 12;
const MAX_SOURCE_CAPSULE_BASE64_BYTES: usize =
    MAX_NATIVE_SESSION_SOURCE_CAPSULE_BYTES.div_ceil(3) * 4;
pub const NATIVE_SESSION_EFFECT_JOURNAL_SCHEMA: &str =
    "franken-node/native-effect-journal-record/v1";
pub const MAX_NATIVE_SESSION_EFFECT_JOURNAL_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES: usize = 4096;
/// A page never expands private request bodies or arbitrary recorded kind text.
pub const MAX_NATIVE_SESSION_TIMELINE_CALLS: usize = 32;
const MAX_ADMISSION_BYTES: usize = 4 * 1024 * 1024;
const MAX_WAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_OUTCOME_BYTES: usize = MAX_WAL_BYTES + 1024 * 1024;
const MAX_OUTCOME_PAYLOAD_BYTES: usize = MAX_OUTCOME_BYTES + 1024;
const MAX_PANIC_MESSAGE_BYTES: usize = 4096;
const MAX_WAL_EVENTS: usize = 2048;
const ADMISSION_RECEIPT_SCHEMA: &str = "franken-node/native-session-admission-receipt/v1";
const OUTCOME_RECEIPT_SCHEMA: &str = "franken-node/native-session-outcome-receipt/v1";
/// A v2 receipt signs the worker history together with the original admission
/// commitment and terminal observation. A v1 receipt has no such history.
pub const WORKER_OUTCOME_RECEIPT_SCHEMA: &str = "franken-node/native-session-outcome-receipt/v2";
const INTERRUPTION_SCHEMA: &str = "franken-node/native-effect-interruption-evidence/v1";
const ADMISSION_HASH_DOMAIN: &[u8] = b"franken-node/native-session-admission/v1\0";
const ADMISSION_SIGNATURE_DOMAIN: &[u8] = b"franken-node/native-session-admission-signature/v1\0";
const OUTCOME_SIGNATURE_DOMAIN: &[u8] = b"franken-node/native-session-outcome-signature/v1\0";
const JOURNAL_SIGNATURE_DOMAIN: &[u8] = b"franken-node/native-effect-journal-signature/v1\0";
const JOURNAL_RECORD_DOMAIN: &[u8] = b"franken-node/native-effect-journal-record/v1\0";

/// A particular native admission selected from the caller's trusted records.
///
/// A product root signs many runs. Its signature alone cannot establish that an
/// exported observation belongs to the run an auditor requested. Retain these
/// two values independently when admitting that run; never derive expectations
/// from the candidate bundle. The commitment is the raw 64-character lowercase
/// `admission_sha256` in the signed admission receipt, including the protocol's
/// domain and length framing, not a plain hash of the export or admission JSON.
///
/// Matching binds the original project, entrypoint, epoch, source commitment
/// and authority metadata covered by that admission. It does not prove that an
/// outcome is the latest, recover missing history, replay a guest, or certify
/// process cleanup or completion of external effects.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeSessionExpectedIdentity {
    pub session_nonce: String,
    pub admission_sha256: String,
}

impl fmt::Debug for NativeSessionExpectedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NativeSessionExpectedIdentity { fields: [redacted] }")
    }
}

impl NativeSessionExpectedIdentity {
    /// Reject malformed caller expectations before parsing candidate evidence.
    pub fn validate(&self) -> Result<(), NativeSessionForensicError> {
        if !nonce_valid(&self.session_nonce) || !digest_valid(&self.admission_sha256) {
            return Err(NativeSessionForensicError::ExpectedIdentityInvalid);
        }
        Ok(())
    }
}

/// Portable envelope, with an explicit `outcome: null` for an observation that
/// has no retained signed outcome. Absence is never inferred to mean success.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSessionForensicBundle {
    pub schema_version: String,
    pub admission_json: String,
    pub admission_receipt: NativeSessionForensicAdmissionReceipt,
    #[serde(deserialize_with = "required_option")]
    pub outcome: Option<NativeSessionForensicOutcome>,
    /// Present only in v2; original newline-delimited signed record bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "nonnull_option"
    )]
    pub journal_jsonl: Option<String>,
    /// Present only in v3. The exact bytes were committed by the original
    /// pre-entry admission; an outcome is not required for their inspection.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "nonnull_option"
    )]
    pub source_capsule_base64: Option<String>,
}

impl fmt::Debug for NativeSessionForensicBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeSessionForensicBundle")
            .field("schema_version", &self.schema_version)
            .field("admission_json", &"[redacted]")
            .field("admission_receipt", &self.admission_receipt)
            .field("outcome", &self.outcome)
            .field(
                "journal_jsonl",
                &self.journal_jsonl.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "source_capsule_base64",
                &self.source_capsule_base64.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSessionForensicAdmissionReceipt {
    pub schema_version: String,
    pub session_nonce: String,
    pub product_root_key_id: String,
    pub admission_sha256: String,
    pub signature_hex: String,
}

/// `payload_json` is the original outcome receipt's signing payload, without
/// the signature-domain prefix or length. Its spelling is authenticated intact.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSessionForensicOutcome {
    pub payload_json: String,
    pub signature_hex: String,
}

impl fmt::Debug for NativeSessionForensicOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeSessionForensicOutcome")
            .field("payload_json", &"[redacted]")
            .field("signature_hex", &self.signature_hex)
            .finish()
    }
}

fn serialize_security_epoch<S: serde::Serializer>(
    epoch: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(epoch)
}

/// One supervisor's observations of its direct worker, scoped by the signed
/// session nonce. PIDs are diagnostic labels and must never be used for control.
/// All offsets use the same monotonic clock starting at successful spawn.
/// A saturated offset is a lower bound. No history is inferred for descendants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeWorkerLifecycle {
    pub supervisor_pid: u32,
    pub worker_pid: u32,
    #[serde(deserialize_with = "required_option")]
    pub control_observed_ms: Option<u32>,
    /// The poll that detected a control change had already reaped the worker.
    pub reaped_before_control: bool,
    #[serde(deserialize_with = "required_option")]
    pub deadline_observed_ms: Option<u32>,
    #[serde(deserialize_with = "required_option")]
    pub cancel_sent_ms: Option<u32>,
    #[serde(deserialize_with = "required_option")]
    pub forced_cleanup_requested_ms: Option<u32>,
    #[serde(deserialize_with = "required_option")]
    pub reaped_ms: Option<u32>,
    #[serde(deserialize_with = "required_option")]
    pub containment_empty_ms: Option<u32>,
    /// Only a reconciled final response establishes the expected journal length.
    #[serde(deserialize_with = "required_option")]
    pub reconciled_provider_calls: Option<usize>,
    pub outcome_observed_ms: u32,
}

impl NativeWorkerLifecycle {
    /// Check the ordering of observations, without assuming that a cancellation
    /// was acknowledged or that a request for forced cleanup succeeded.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        let stop = self.control_observed_ms.or(self.deadline_observed_ms);
        let force = self.forced_cleanup_requested_ms;
        self.worker_pid != 0
            && self.supervisor_pid != 0
            && self.supervisor_pid != self.worker_pid
            && !(self.control_observed_ms.is_some() && self.deadline_observed_ms.is_some())
            && (!self.reaped_before_control
                || (self.control_observed_ms.is_some()
                    && self.reaped_ms == self.control_observed_ms
                    && self.cancel_sent_ms.is_none()
                    && force.is_none()))
            && self.cancel_sent_ms.is_none_or(|sent| {
                self.control_observed_ms.is_some_and(|start| start <= sent)
            })
            && self.deadline_observed_ms.is_none_or(|_| force.is_some())
            && self
                .reconciled_provider_calls
                .is_none_or(|n| self.reaped_ms.is_some() && n <= MAX_WAL_EVENTS / 2)
            && [stop, self.cancel_sent_ms, force, self.reaped_ms, self.containment_empty_ms]
                .into_iter()
                .flatten()
                .all(|time| time <= self.outcome_observed_ms)
            && force.is_none_or(|time| self.cancel_sent_ms.or(stop).is_none_or(|s| s <= time))
            // Namespace-empty and reap can occur in either order. Both must
            // follow any cancellation or forced cleanup request.
            && [self.reaped_ms, self.containment_empty_ms]
                .into_iter()
                .flatten()
                .all(|time| force.or(self.cancel_sent_ms).or(stop).is_none_or(|s| s <= time))
    }

    /// A final worker response can win a race with control, but it cannot
    /// establish normal completion after a deadline or forced cleanup.
    #[must_use]
    pub fn matches_final_response(&self, control_stopped: bool) -> bool {
        self.control_observed_ms.is_some() == control_stopped
            && self.deadline_observed_ms.is_none()
            && self.forced_cleanup_requested_ms.is_none()
    }

    /// Cross-check the separate interruption evidence against the poll result.
    #[must_use]
    pub fn matches_interruption(&self, terminal_state: &str) -> bool {
        self.control_observed_ms.is_some() == terminal_state.starts_with("control_")
            && self.deadline_observed_ms.is_some() == terminal_state.starts_with("timeout_")
            && self.reconciled_provider_calls.is_none()
    }
}

/// A bounded summary of authenticated statements. The private panic text, WAL
/// request commitments and dependency inventory are deliberately not repeated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedNativeSessionForensics {
    pub schema_version: &'static str,
    pub scope: &'static str,
    pub session_nonce: String,
    pub product_root_key_id: String,
    pub admission_sha256: String,
    pub project_root: String,
    pub entrypoint: String,
    /// Decimal JSON text preserves every authenticated u64 epoch in language
    /// clients. The original signed admission retains its integer encoding.
    #[serde(serialize_with = "serialize_security_epoch")]
    pub security_epoch: u64,
    pub admitted_at: String,
    pub observed_at: Option<String>,
    pub outcome_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_lifecycle: Option<NativeWorkerLifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_spawn_authority_granted: Option<bool>,
    pub process_observation: Option<&'static str>,
    pub effect_observation: Option<&'static str>,
    pub containment_empty_observed: Option<bool>,
    pub completed_provider_calls: Option<usize>,
    pub indeterminate_provider_calls: Option<usize>,
    pub final_ledger_effect_count: Option<usize>,
    pub failed_effect_count: Option<usize>,
    pub journal_complete: Option<bool>,
    pub durable_journal: Option<VerifiedNativeSessionEffectJournal>,
    /// Byte-integrity facts for the sources retained before worker launch.
    /// Presence does not establish execution or source-graph completeness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_capsule: Option<SourceCapsuleSummary>,
    /// Present only when the caller supplied a graph report and its complete
    /// commitment was recomputed against the authenticated pre-entry sources.
    /// This does not reconstruct resolver semantics or certify guest execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_report: Option<SourceGraphCommitment>,
    /// Explicitly requested provider-call metadata from the authenticated
    /// durable journal. This does not report external effect outcomes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline_page: Option<NativeSessionTimelinePage>,
    pub replay_certified: bool,
    pub quiescence_certified: bool,
    pub historical_completeness: bool,
}

impl VerifiedNativeSessionForensics {
    /// What prevents accounting for the direct worker and local provider
    /// obligations? An empty result says nothing about external commits,
    /// restart policy, or quiescence beyond this admission.
    #[must_use]
    pub fn worker_audit_gaps(&self) -> Vec<&'static str> {
        let mut gaps = Vec::new();
        if self.observed_at.is_none() {
            gaps.push("missing_signed_outcome");
        }
        if self.process_observation != Some("worker_reaped") {
            gaps.push("worker_reap_unproven");
        }
        match self.worker_lifecycle {
            None => gaps.push("missing_worker_history"),
            Some(worker) => {
                if worker.outcome_observed_ms == u32::MAX {
                    gaps.push("worker_clock_saturated");
                }
                if worker.reconciled_provider_calls.is_none() {
                    gaps.push("provider_count_unreconciled");
                }
            }
        }
        match self.process_spawn_authority_granted {
            Some(false) => {}
            Some(true) if self.containment_empty_observed == Some(true) => {}
            _ => gaps.push("descendant_cleanup_unproven"),
        }
        if !matches!(
            self.outcome_kind,
            "completed" | "execution_failed" | "control_stopped"
        ) || self.effect_observation != Some("final_ledger_observed")
            || self.failed_effect_count != Some(0)
        {
            gaps.push("terminal_effects_unproven");
        }
        if let Some(journal) = &self.durable_journal {
            if journal.trailing_partial_record {
                gaps.push("partial_provider_record");
            }
            if journal.indeterminate_provider_calls != 0 {
                gaps.push("outstanding_provider_calls");
            }
            if let Some(expected) = self
                .worker_lifecycle
                .and_then(|w| w.reconciled_provider_calls)
                && (journal.admitted_provider_calls != expected
                    || journal.returned_provider_calls != expected)
            {
                gaps.push("provider_history_length_mismatch");
            }
        } else {
            gaps.push("missing_provider_journal");
        }
        gaps
    }
}

/// Stable failures do not include private or attacker-controlled evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeSessionForensicError {
    ExpectedIdentityInvalid,
    ExpectedIdentityMismatch,
    InputTooLarge,
    JsonInvalid,
    SchemaUnsupported,
    IdentityInvalid,
    SignerUntrusted,
    AdmissionHashMismatch,
    SignatureMalformed,
    AdmissionSignatureInvalid,
    OutcomeSignatureInvalid,
    JournalSignatureInvalid,
    JournalInvalid,
    JournalMissing,
    TimelineSequenceOutOfRange,
    SourceCapsuleInvalid,
    SourceGraphMissing,
    SourceGraphInvalid,
    ObservationInvalid,
}

impl fmt::Display for NativeSessionForensicError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ExpectedIdentityInvalid => "expected native-session identity is invalid",
            Self::ExpectedIdentityMismatch => {
                "authenticated native-session evidence does not match the expected admission"
            }
            Self::InputTooLarge => "native-session forensic evidence exceeds its byte bound",
            Self::JsonInvalid => "native-session forensic evidence has invalid or ambiguous JSON",
            Self::SchemaUnsupported => "native-session forensic schema is unsupported",
            Self::IdentityInvalid => "native-session forensic identity or binding is invalid",
            Self::SignerUntrusted => {
                "native-session forensic signer is not the trusted product root"
            }
            Self::AdmissionHashMismatch => "native-session admission commitment does not match",
            Self::SignatureMalformed => "native-session forensic signature encoding is invalid",
            Self::AdmissionSignatureInvalid => "native-session admission signature is invalid",
            Self::OutcomeSignatureInvalid => "native-session outcome signature is invalid",
            Self::JournalSignatureInvalid => "native-session effect journal signature is invalid",
            Self::JournalInvalid => "native-session effect journal prefix is inconsistent",
            Self::JournalMissing => "native-session timeline requires a retained signed journal",
            Self::TimelineSequenceOutOfRange => {
                "native-session timeline sequence is outside the authenticated journal"
            }
            Self::SourceCapsuleInvalid => {
                "native-session sources do not match the authenticated admission"
            }
            Self::SourceGraphMissing => {
                "native-session graph verification requires authenticated retained sources"
            }
            Self::SourceGraphInvalid => {
                "native-session graph report does not match the authenticated sources"
            }
            Self::ObservationInvalid => "native-session supervisor observation is inconsistent",
        })
    }
}

impl std::error::Error for NativeSessionForensicError {}

/// Authenticated retained prefix of supported host-I/O provider crossings.
/// An admitted call may not have entered its provider; a return marker does
/// not certify its external effect. A prefix never establishes the newest
/// state, process cleanup, all process-spawn effects, or complete guest history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedNativeSessionEffectJournal {
    pub schema_version: &'static str,
    pub scope: &'static str,
    pub session_nonce: String,
    pub product_root_key_id: String,
    pub admission_sha256: String,
    pub record_count: usize,
    pub event_count: usize,
    pub admitted_provider_calls: usize,
    pub returned_provider_calls: usize,
    pub indeterminate_provider_calls: usize,
    pub head_record_sha256: String,
    pub trailing_partial_record: bool,
    pub replay_certified: bool,
    pub quiescence_certified: bool,
    pub historical_completeness: bool,
}

/// One page of the complete verified journal prefix. Display sequences are
/// one-based; each row also preserves the original zero-based provider sequence.
/// The head binds this page to the same retained prefix as its summary, not to
/// the latest state of a running worker or a complete execution history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeSessionTimelinePage {
    pub scope: &'static str,
    pub first_sequence: usize,
    pub next_sequence: Option<usize>,
    pub total_calls: usize,
    pub journal_head_sha256: String,
    pub events: Vec<NativeSessionTimelineCall>,
}

/// Authenticated provider-call metadata, without private arguments or results.
/// `provider_returned` means the supervisor observed a return marker. It does
/// not mean that the operation succeeded, committed, or was rolled back.
/// `interrupted_indeterminate` means no return marker is present in this prefix;
/// the provider might not even have started. Unknown effect kinds are withheld
/// while their exact UTF-8 SHA-256 commitment remains available for comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeSessionTimelineCall {
    pub sequence_number: usize,
    pub provider_sequence: u64,
    pub effect_kind: Option<&'static str>,
    pub effect_kind_sha256: String,
    pub request_hash: String,
    pub state: &'static str,
}

fn public_effect_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "fs_read" => Some("fs_read"),
        "fs_write" => Some("fs_write"),
        "fs_meta" => Some("fs_meta"),
        "network_send" => Some("network_send"),
        "network_recv" => Some("network_recv"),
        "network_request" => Some("network_request"),
        "random_read" => Some("random_read"),
        "env_read" => Some("env_read"),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectJournalRecord {
    payload_json: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectJournalPayload {
    schema_version: String,
    session_nonce: String,
    product_root_key_id: String,
    admission_sha256: String,
    event_index: u64,
    previous_record_sha256: String,
    event: EffectJournalEvent,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EffectJournalEvent {
    Header {
        scope: String,
        event_cap: usize,
        byte_cap: usize,
    },
    Admitted {
        sequence: u64,
        effect_kind: String,
        request_hash: String,
    },
    ProviderReturned {
        sequence: u64,
    },
}

/// Verify a bounded, root-signed JSONL prefix against an independently selected
/// session and admission commitment. The containing forensic verifier obtains
/// those bindings from the authenticated original admission receipt.
///
/// # Errors
/// Every newline-terminated record must verify. A final non-newline suffix is
/// reported as torn and ignored only after a valid signed header and all prior
/// records verify. An old valid prefix remains a prefix, never complete history.
pub fn verify_native_session_effect_journal(
    bytes: &[u8],
    trusted_root: &VerifyingKey,
    expected_nonce: &str,
    admission_sha256: &str,
) -> Result<VerifiedNativeSessionEffectJournal, NativeSessionForensicError> {
    verify_effect_journal_prefix(bytes, trusted_root, expected_nonce, admission_sha256)
        .map(|prefix| prefix.summary)
}

struct VerifiedEffectJournalPrefix {
    summary: VerifiedNativeSessionEffectJournal,
    entries: Vec<WalEntry>,
}

impl VerifiedEffectJournalPrefix {
    fn timeline_page(
        &self,
        first: std::num::NonZeroUsize,
    ) -> Result<NativeSessionTimelinePage, NativeSessionForensicError> {
        let first = first.get();
        let total = self.entries.len();
        if first > total.max(1) {
            return Err(NativeSessionForensicError::TimelineSequenceOutOfRange);
        }
        let start = first - 1;
        let end = (start + MAX_NATIVE_SESSION_TIMELINE_CALLS).min(total);
        let events = self.entries[start..end]
            .iter()
            .enumerate()
            .map(|(index, entry)| NativeSessionTimelineCall {
                sequence_number: start + index + 1,
                provider_sequence: entry.sequence,
                effect_kind: public_effect_kind(&entry.effect_kind),
                effect_kind_sha256: hex::encode(Sha256::digest(entry.effect_kind.as_bytes())),
                request_hash: entry.request_hash.clone(),
                state: match entry.state {
                    WalState::ProviderReturned => "provider_returned",
                    WalState::InterruptedIndeterminate => "interrupted_indeterminate",
                },
            })
            .collect();
        Ok(NativeSessionTimelinePage {
            scope: "authenticated_host_io_provider_calls",
            first_sequence: first,
            next_sequence: (end < total).then_some(end + 1),
            total_calls: total,
            journal_head_sha256: self.summary.head_record_sha256.clone(),
            events,
        })
    }
}

fn verify_effect_journal_prefix(
    bytes: &[u8],
    trusted_root: &VerifyingKey,
    expected_nonce: &str,
    admission_sha256: &str,
) -> Result<VerifiedEffectJournalPrefix, NativeSessionForensicError> {
    if bytes.len() > MAX_NATIVE_SESSION_EFFECT_JOURNAL_BYTES {
        return Err(NativeSessionForensicError::InputTooLarge);
    }
    if !nonce_valid(expected_nonce) || !digest_valid(admission_sha256) {
        return Err(NativeSessionForensicError::IdentityInvalid);
    }
    if trusted_root.is_weak() {
        return Err(NativeSessionForensicError::SignerUntrusted);
    }
    let root_id = format!("ed25519:{}", hex::encode(trusted_root.as_bytes()));
    let mut verified = VerifiedNativeSessionEffectJournal {
        schema_version: NATIVE_SESSION_EFFECT_JOURNAL_SCHEMA,
        scope: "host_io_provider_calls",
        session_nonce: expected_nonce.to_owned(),
        product_root_key_id: root_id,
        admission_sha256: admission_sha256.to_owned(),
        record_count: 0,
        event_count: 0,
        admitted_provider_calls: 0,
        returned_provider_calls: 0,
        indeterminate_provider_calls: 0,
        head_record_sha256: "0".repeat(64),
        trailing_partial_record: false,
        replay_certified: false,
        quiescence_certified: false,
        historical_completeness: false,
    };
    let mut pending = None;
    let mut entries = Vec::new();
    for fragment in bytes.split_inclusive(|byte| *byte == b'\n') {
        let terminated = fragment.last() == Some(&b'\n');
        let raw = if terminated {
            &fragment[..fragment.len() - 1]
        } else {
            fragment
        };
        if raw.len() > MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES {
            return Err(NativeSessionForensicError::InputTooLarge);
        }
        if !terminated {
            verified.trailing_partial_record = true;
            break;
        }
        if verified.record_count > MAX_WAL_EVENTS {
            return Err(NativeSessionForensicError::JournalInvalid);
        }
        let record: EffectJournalRecord =
            decode(raw, MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES)?;
        let payload: EffectJournalPayload = decode(
            record.payload_json.as_bytes(),
            MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES,
        )?;
        if payload.schema_version != NATIVE_SESSION_EFFECT_JOURNAL_SCHEMA {
            return Err(NativeSessionForensicError::SchemaUnsupported);
        }
        if payload.product_root_key_id != verified.product_root_key_id {
            return Err(NativeSessionForensicError::SignerUntrusted);
        }
        if payload.session_nonce != expected_nonce || payload.admission_sha256 != admission_sha256 {
            return Err(NativeSessionForensicError::IdentityInvalid);
        }
        trusted_root
            .verify_strict(
                &signing_bytes(JOURNAL_SIGNATURE_DOMAIN, record.payload_json.as_bytes()),
                &signature(&record.signature_hex)?,
            )
            .map_err(|_| NativeSessionForensicError::JournalSignatureInvalid)?;
        if payload.event_index != verified.record_count as u64
            || payload.previous_record_sha256 != verified.head_record_sha256
        {
            return Err(NativeSessionForensicError::JournalInvalid);
        }
        match payload.event {
            EffectJournalEvent::Header {
                scope,
                event_cap,
                byte_cap,
            } => {
                if verified.record_count != 0
                    || scope != "host_io_provider_calls"
                    || event_cap != MAX_WAL_EVENTS
                    || byte_cap != MAX_NATIVE_SESSION_EFFECT_JOURNAL_BYTES
                {
                    return Err(NativeSessionForensicError::JournalInvalid);
                }
            }
            EffectJournalEvent::Admitted {
                sequence,
                effect_kind,
                request_hash,
            } => {
                if verified.record_count == 0
                    || pending.is_some()
                    || sequence != verified.admitted_provider_calls as u64
                    || verified.admitted_provider_calls >= MAX_WAL_EVENTS / 2
                    || effect_kind.trim().is_empty()
                    || !prefixed_digest_valid(&request_hash)
                {
                    return Err(NativeSessionForensicError::JournalInvalid);
                }
                pending = Some(sequence);
                verified.admitted_provider_calls += 1;
                entries.push(WalEntry {
                    sequence,
                    effect_kind,
                    request_hash,
                    state: WalState::InterruptedIndeterminate,
                });
            }
            EffectJournalEvent::ProviderReturned { sequence } => {
                if verified.record_count == 0 || pending != Some(sequence) {
                    return Err(NativeSessionForensicError::JournalInvalid);
                }
                pending = None;
                verified.returned_provider_calls += 1;
                if let Some(entry) = entries.last_mut() {
                    entry.state = WalState::ProviderReturned;
                }
            }
        }
        verified.head_record_sha256 =
            hex::encode(Sha256::digest(signing_bytes(JOURNAL_RECORD_DOMAIN, raw)));
        verified.record_count += 1;
    }
    if verified.record_count == 0 {
        return Err(NativeSessionForensicError::JournalInvalid);
    }
    verified.event_count = verified.record_count - 1;
    verified.indeterminate_provider_calls = usize::from(pending.is_some());
    Ok(VerifiedEffectJournalPrefix {
        summary: verified,
        entries,
    })
}

fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn nonnull_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    session_nonce: String,
    product_root_key_id: String,
    identity_capture_path: String,
    security_epoch: u64,
    admitted_at: String,
    project_root: String,
    entrypoint: String,
    dependency_ids: Vec<String>,
    #[serde(deserialize_with = "required_option")]
    configured_node_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    fleet_zone_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    fleet_policy_sha256: Option<String>,
    #[serde(default)]
    process_spawn_authority_granted: Option<bool>,
    #[serde(default)]
    control_scopes: Option<Vec<ControlScope>>,
    #[serde(default, deserialize_with = "nonnull_option")]
    source_capsule: Option<SourceCapsuleBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceCapsuleBinding {
    capsule_digest: String,
    graph_input_hash: String,
    capsule_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlScope {
    project_root: String,
    admission_generation: u64,
    #[serde(default)]
    fleet_policy_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomePayload {
    schema_version: String,
    session_nonce: String,
    product_root_key_id: String,
    admission_sha256: String,
    outcome: Outcome,
    #[serde(default, deserialize_with = "nonnull_option")]
    worker_lifecycle: Option<NativeWorkerLifecycle>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    observed_at: String,
    kind: OutcomeKind,
    process: ProcessObservation,
    containment_empty_observed: bool,
    effects: EffectObservation,
    #[serde(default, deserialize_with = "nonnull_option")]
    panic_evidence: Option<PanicEvidence>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OutcomeKind {
    Completed,
    ExecutionFailed,
    ControlStopped,
    Interrupted,
    TelemetryFailed,
    Panicked,
    SupervisionIncomplete,
}

impl OutcomeKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::ExecutionFailed => "execution_failed",
            Self::ControlStopped => "control_stopped",
            Self::Interrupted => "interrupted",
            Self::TelemetryFailed => "telemetry_failed",
            Self::Panicked => "panicked",
            Self::SupervisionIncomplete => "supervision_incomplete",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProcessObservation {
    NotSpawned,
    WorkerReaped,
    Unproven,
}

impl ProcessObservation {
    const fn label(self) -> &'static str {
        match self {
            Self::NotSpawned => "not_spawned",
            Self::WorkerReaped => "worker_reaped",
            Self::Unproven => "unproven",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EffectObservation {
    NotStarted,
    NoAdmittedHostEffects,
    FinalLedgerObserved {
        effect_count: usize,
        allowed_count: usize,
        denied_count: usize,
        failed_count: usize,
        chain_head_hash: String,
        ledger_sha256: String,
    },
    Interrupted {
        evidence: InterruptionEvidence,
    },
    Unknown,
}

impl EffectObservation {
    const fn label(&self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::NoAdmittedHostEffects => "no_admitted_host_effects",
            Self::FinalLedgerObserved { .. } => "final_ledger_observed",
            Self::Interrupted { .. } => "interrupted",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanicEvidence {
    panic_message: String,
    panic_message_bytes: usize,
    panic_message_sha256: String,
    panic_message_truncated: bool,
    cleanup_successful: bool,
    host_effect_wal: Vec<WalEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterruptionEvidence {
    schema_version: String,
    session_nonce: String,
    terminal_state: String,
    replay_certified: bool,
    journal_complete: bool,
    journal_event_cap: usize,
    completed_effect_count: usize,
    interrupted_effect_count: usize,
    entries: Vec<WalEntry>,
    #[serde(default)]
    protocol_error: Option<String>,
    #[serde(default)]
    control_trigger: Option<ControlTrigger>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlTrigger {
    kind: ControlKind,
    detail: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlKind {
    SafeMode,
    ActivationInterrupted,
    ExecutionTrust,
    FleetPolicy,
    FleetPolicyChanged,
    FleetDrain,
    MonitorUnavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WalEntry {
    sequence: u64,
    effect_kind: String,
    request_hash: String,
    state: WalState,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum WalState {
    ProviderReturned,
    InterruptedIndeterminate,
}

fn decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, NativeSessionForensicError> {
    if bytes.len() > limit {
        return Err(NativeSessionForensicError::InputTooLarge);
    }
    let value = decode_evidence_json_with_limit(bytes, limit)
        .map_err(|_| NativeSessionForensicError::JsonInvalid)?;
    serde_json::from_value(value).map_err(|_| NativeSessionForensicError::JsonInvalid)
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest_valid(value: &str) -> bool {
    lowercase_hex(value, 64)
}

fn prefixed_digest_valid(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(digest_valid)
}

fn nonce_valid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && value.bytes().any(|byte| byte != b'0' && byte != b'-')
}

fn timestamp_valid(value: &str) -> bool {
    value.len() <= 35
        && DateTime::parse_from_rfc3339(value).is_ok_and(|time| time.nanosecond() < 1_000_000_000)
}

// Parse the producer's absolute path lexically. An offline verifier must not
// consult the original filesystem or interpret a Linux path as a Windows one.
pub(crate) fn absolute_path_parts(value: &str) -> Option<Vec<&str>> {
    if value.is_empty() || value.as_bytes().contains(&0) {
        return None;
    }
    let bytes = value.as_bytes();
    let windows = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');
    let unc = value.starts_with("\\\\");
    if !value.starts_with('/') && !windows && !unc {
        return None;
    }
    let mut parts = value
        .split(|ch| ch == '/' || ((windows || unc) && ch == '\\'))
        .collect::<Vec<_>>();
    // Root paths and a canonical trailing separator have the same ancestry.
    while parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.iter().any(|part| matches!(*part, "." | "..")) {
        return None;
    }
    Some(parts)
}

fn validate_admission(admission: &Admission) -> Result<(), NativeSessionForensicError> {
    let project = absolute_path_parts(&admission.project_root)
        .ok_or(NativeSessionForensicError::IdentityInvalid)?;
    let entry = absolute_path_parts(&admission.entrypoint)
        .ok_or(NativeSessionForensicError::IdentityInvalid)?;
    if !nonce_valid(&admission.session_nonce)
        || !admission
            .product_root_key_id
            .strip_prefix("ed25519:")
            .is_some_and(digest_valid)
        || absolute_path_parts(&admission.identity_capture_path).is_none()
        || !entry.starts_with(&project)
        || entry.len() <= project.len()
        || !timestamp_valid(&admission.admitted_at)
        || admission.fleet_zone_id.is_some() != admission.fleet_policy_sha256.is_some()
        || admission
            .fleet_policy_sha256
            .as_deref()
            .is_some_and(|value| !digest_valid(value))
    {
        return Err(NativeSessionForensicError::IdentityInvalid);
    }
    // These are authenticated metadata only, never grants or effect inputs.
    let _ = (&admission.dependency_ids, &admission.configured_node_id);
    if let Some(scopes) = &admission.control_scopes {
        if scopes.len() > 1 {
            return Err(NativeSessionForensicError::IdentityInvalid);
        }
        for scope in scopes {
            let path = absolute_path_parts(&scope.project_root)
                .ok_or(NativeSessionForensicError::IdentityInvalid)?;
            if path == project
                || scope.project_root.len() > 4096
                || path.len() > 128
                || scope
                    .fleet_policy_sha256
                    .as_deref()
                    .is_some_and(|value| !digest_valid(value))
            {
                return Err(NativeSessionForensicError::IdentityInvalid);
            }
            let _ = scope.admission_generation;
        }
    }
    if let Some(source) = &admission.source_capsule
        && (!prefixed_digest_valid(&source.capsule_digest)
            || !prefixed_digest_valid(&source.graph_input_hash)
            || !(12..=MAX_NATIVE_SESSION_SOURCE_CAPSULE_BYTES).contains(&source.capsule_bytes))
    {
        return Err(NativeSessionForensicError::SourceCapsuleInvalid);
    }
    Ok(())
}

fn verify_retained_sources(
    encoded: &str,
    binding: &SourceCapsuleBinding,
    admission: &Admission,
) -> Result<(SourceCapsuleSummary, Vec<u8>), NativeSessionForensicError> {
    let invalid = NativeSessionForensicError::SourceCapsuleInvalid;
    if encoded.len() > MAX_SOURCE_CAPSULE_BASE64_BYTES {
        return Err(NativeSessionForensicError::InputTooLarge);
    }
    if encoded.len() != binding.capsule_bytes.div_ceil(3) * 4 {
        return Err(invalid);
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| invalid)?;
    if bytes.len() != binding.capsule_bytes
        || STANDARD.encode(&bytes) != encoded
        || module_capsule::capsule_digest(&bytes) != binding.capsule_digest
    {
        return Err(invalid);
    }
    // Interpret the producer's path syntax lexically even when verification
    // runs on another OS. Neither the original project nor any source path is
    // opened, and the capsule's requested entry must be the admitted entry.
    let project = absolute_path_parts(&admission.project_root).ok_or(invalid)?;
    let entry = absolute_path_parts(&admission.entrypoint).ok_or(invalid)?;
    let relative_entry = entry.get(project.len()..).ok_or(invalid)?.join("/");
    let summary =
        module_capsule::inspect_admitted(&bytes, &binding.graph_input_hash, &relative_entry)
            .map_err(|_| invalid)?;
    Ok((summary, bytes))
}

fn signing_bytes(domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(domain.len() + 8 + bytes.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    preimage.extend_from_slice(bytes);
    preimage
}

fn signature(value: &str) -> Result<Signature, NativeSessionForensicError> {
    if !lowercase_hex(value, 128) {
        return Err(NativeSessionForensicError::SignatureMalformed);
    }
    let bytes = hex::decode(value).map_err(|_| NativeSessionForensicError::SignatureMalformed)?;
    Signature::from_slice(&bytes).map_err(|_| NativeSessionForensicError::SignatureMalformed)
}

fn validate_wal(entries: &[WalEntry]) -> Result<(usize, usize), NativeSessionForensicError> {
    let invalid = NativeSessionForensicError::ObservationInvalid;
    if entries.len() > MAX_WAL_EVENTS
        || serde_json::to_vec(entries).map_err(|_| invalid)?.len() > MAX_WAL_BYTES
    {
        return Err(invalid);
    }
    let mut completed = 0;
    let mut interrupted = 0;
    for (index, entry) in entries.iter().enumerate() {
        if entry.sequence != index as u64
            || entry.effect_kind.trim().is_empty()
            || !prefixed_digest_valid(&entry.request_hash)
        {
            return Err(invalid);
        }
        match entry.state {
            WalState::ProviderReturned => completed += 1,
            WalState::InterruptedIndeterminate => {
                if index + 1 != entries.len() {
                    return Err(invalid);
                }
                interrupted += 1;
            }
        }
    }
    if completed * 2 + interrupted > MAX_WAL_EVENTS {
        return Err(invalid);
    }
    Ok((completed, interrupted))
}

fn validate_outcome(
    admission: &Admission,
    outcome: &Outcome,
) -> Result<(), NativeSessionForensicError> {
    use EffectObservation as Effects;
    use OutcomeKind as Kind;
    use ProcessObservation as Process;
    let invalid = NativeSessionForensicError::ObservationInvalid;
    if !timestamp_valid(&outcome.observed_at) {
        return Err(invalid);
    }
    if outcome.process == Process::NotSpawned {
        if outcome.kind != Kind::SupervisionIncomplete
            || !matches!(outcome.effects, Effects::NotStarted)
            || outcome.containment_empty_observed
        {
            return Err(invalid);
        }
    } else if matches!(outcome.effects, Effects::NotStarted) {
        return Err(invalid);
    }
    if matches!(
        outcome.kind,
        Kind::Completed
            | Kind::ExecutionFailed
            | Kind::ControlStopped
            | Kind::TelemetryFailed
            | Kind::Panicked
    ) && outcome.process != Process::WorkerReaped
    {
        return Err(invalid);
    }
    if outcome.kind == Kind::ControlStopped
        && !matches!(outcome.effects, Effects::FinalLedgerObserved { .. })
    {
        return Err(invalid);
    }
    match &outcome.effects {
        Effects::NoAdmittedHostEffects => {
            if outcome.kind != Kind::Panicked
                || outcome.process != Process::WorkerReaped
                || admission.process_spawn_authority_granted != Some(false)
            {
                return Err(invalid);
            }
        }
        Effects::FinalLedgerObserved {
            effect_count,
            allowed_count,
            denied_count,
            failed_count,
            chain_head_hash,
            ledger_sha256,
        } => {
            if !matches!(
                outcome.kind,
                Kind::Completed | Kind::ExecutionFailed | Kind::ControlStopped
            ) || allowed_count
                .checked_add(*denied_count)
                .and_then(|count| count.checked_add(*failed_count))
                != Some(*effect_count)
                || !prefixed_digest_valid(chain_head_hash)
                || !digest_valid(ledger_sha256)
            {
                return Err(invalid);
            }
        }
        Effects::Interrupted { evidence } => {
            let (completed, interrupted) = validate_wal(&evidence.entries)?;
            if outcome.kind != Kind::Interrupted
                || evidence.schema_version != INTERRUPTION_SCHEMA
                || evidence.session_nonce != admission.session_nonce
                || evidence.replay_certified
                || evidence.journal_event_cap != MAX_WAL_EVENTS
                || evidence.completed_effect_count != completed
                || evidence.interrupted_effect_count != interrupted
                || evidence.journal_complete != evidence.protocol_error.is_none()
                || !matches!(
                    evidence.terminal_state.as_str(),
                    "timeout_indeterminate"
                        | "control_indeterminate"
                        | "worker_exit_indeterminate"
                        | "timeout_cleanup_unproven"
                        | "control_cleanup_unproven"
                        | "worker_exit_cleanup_unproven"
                )
                || (evidence.terminal_state.starts_with("worker_exit_")
                    && outcome.process != Process::WorkerReaped)
                || evidence.control_trigger.is_some()
                    != evidence.terminal_state.starts_with("control_")
            {
                return Err(invalid);
            }
            if let Some(trigger) = &evidence.control_trigger {
                let _ = (&trigger.kind, &trigger.detail);
            }
        }
        Effects::NotStarted | Effects::Unknown => {
            if outcome.kind == Kind::Interrupted {
                return Err(invalid);
            }
        }
    }
    if let Some(panic) = &outcome.panic_evidence {
        let (_, interrupted) = validate_wal(&panic.host_effect_wal)?;
        if outcome.kind != Kind::Panicked
            || panic.panic_message.len() > MAX_PANIC_MESSAGE_BYTES
            || panic.panic_message_bytes < panic.panic_message.len()
            || panic.panic_message_truncated
                != (panic.panic_message_bytes > panic.panic_message.len())
            || (panic.panic_message_truncated
                && panic.panic_message_bytes <= MAX_PANIC_MESSAGE_BYTES)
            || !digest_valid(&panic.panic_message_sha256)
            || (!panic.panic_message_truncated
                && panic.panic_message_sha256
                    != hex::encode(Sha256::digest(panic.panic_message.as_bytes())))
            || interrupted != 0
            || (matches!(outcome.effects, Effects::NoAdmittedHostEffects)
                && (!panic.cleanup_successful || !panic.host_effect_wal.is_empty()))
        {
            return Err(invalid);
        }
    }
    Ok(())
}

fn validate_worker_observation(
    worker: &NativeWorkerLifecycle,
    outcome: &Outcome,
) -> Result<(), NativeSessionForensicError> {
    let terminal_matches = match &outcome.effects {
        EffectObservation::Interrupted { evidence } => {
            worker.matches_interruption(&evidence.terminal_state)
        }
        _ if outcome.kind == OutcomeKind::SupervisionIncomplete => true,
        _ => worker.matches_final_response(outcome.kind == OutcomeKind::ControlStopped),
    };
    if !worker.is_consistent()
        || !terminal_matches
        || outcome.process == ProcessObservation::NotSpawned
        || worker.reaped_ms.is_some() != (outcome.process == ProcessObservation::WorkerReaped)
        || worker.containment_empty_ms.is_some() != outcome.containment_empty_observed
    {
        return Err(NativeSessionForensicError::ObservationInvalid);
    }
    Ok(())
}

fn validate_journal_outcome(
    journal: &[WalEntry],
    outcome: &Outcome,
) -> Result<(), NativeSessionForensicError> {
    let invalid = NativeSessionForensicError::JournalInvalid;
    if !journal.is_empty()
        && matches!(
            outcome.effects,
            EffectObservation::NotStarted | EffectObservation::NoAdmittedHostEffects
        )
    {
        return Err(invalid);
    }
    let (observed, complete) = match (&outcome.effects, &outcome.panic_evidence) {
        (_, Some(panic)) => (panic.host_effect_wal.as_slice(), true),
        (EffectObservation::Interrupted { evidence }, _) => {
            (evidence.entries.as_slice(), evidence.journal_complete)
        }
        _ => return Ok(()),
    };
    if complete && journal.len() > observed.len() {
        return Err(invalid);
    }
    for (durable, observed) in journal.iter().zip(observed) {
        if durable.sequence != observed.sequence
            || durable.effect_kind != observed.effect_kind
            || durable.request_hash != observed.request_hash
            || (complete
                && durable.state == WalState::ProviderReturned
                && observed.state != WalState::ProviderReturned)
        {
            return Err(invalid);
        }
    }
    // A failed response drain can seal an incomplete outcome while a journal
    // append finishes. Later authenticated entries/returns do not repair that
    // outcome or justify rejecting the independently valid retained prefix.
    Ok(())
}

/// Verify original admission/outcome signatures without consulting a product
/// workspace, executing a guest, or trusting an embedded key.
///
/// # Errors
/// Rejects ambiguous/oversized encodings, identity or signature mismatches and
/// impossible observations. A valid pending export remains a pending admission;
/// it does not prove that no later signed outcome exists elsewhere.
pub fn verify_native_session_forensics(
    input: &[u8],
    trusted_root: &VerifyingKey,
) -> Result<VerifiedNativeSessionForensics, NativeSessionForensicError> {
    inspect_native_session_forensics(input, trusted_root, None, None, None)
}

/// Authenticate all original supervisor evidence before inspecting an optional
/// page of its signed provider-call journal. Every record, including records
/// outside the requested page, must verify. Identity pins and a requested graph
/// witness retain the same checks as the summary-only APIs.
///
/// Pages contain at most [`MAX_NATIVE_SESSION_TIMELINE_CALLS`] calls. Cursor 1
/// accepts a signed header-only journal; missing journals are unavailable rather
/// than empty. A torn final record is never interpreted as an admitted call or
/// a return. Summary-only callers retain their existing serialized output.
///
/// # Errors
/// Returns any original forensic, identity or graph error before page selection.
/// A requested page without a journal returns [`NativeSessionForensicError::JournalMissing`];
/// an invalid cursor returns [`NativeSessionForensicError::TimelineSequenceOutOfRange`].
pub fn inspect_native_session_forensics(
    input: &[u8],
    trusted_root: &VerifyingKey,
    expected: Option<&NativeSessionExpectedIdentity>,
    graph_report_bytes: Option<&[u8]>,
    timeline_from: Option<std::num::NonZeroUsize>,
) -> Result<VerifiedNativeSessionForensics, NativeSessionForensicError> {
    if let Some(expected) = expected {
        expected.validate()?;
    }
    if graph_report_bytes
        .is_some_and(|report| report.is_empty() || report.len() > MAX_SOURCE_GRAPH_REPORT_BYTES)
    {
        return Err(NativeSessionForensicError::SourceGraphInvalid);
    }
    let bundle: NativeSessionForensicBundle = decode(input, MAX_NATIVE_SESSION_FORENSICS_V3_BYTES)?;
    let schema_version = match bundle.schema_version.as_str() {
        NATIVE_SESSION_FORENSICS_SCHEMA => {
            if input.len() > MAX_NATIVE_SESSION_FORENSICS_BYTES {
                return Err(NativeSessionForensicError::InputTooLarge);
            }
            if bundle.journal_jsonl.is_some() || bundle.source_capsule_base64.is_some() {
                return Err(NativeSessionForensicError::SchemaUnsupported);
            }
            NATIVE_SESSION_FORENSICS_SCHEMA
        }
        NATIVE_SESSION_FORENSICS_V2_SCHEMA
            if bundle.journal_jsonl.is_some() && bundle.source_capsule_base64.is_none() =>
        {
            if input.len() > MAX_NATIVE_SESSION_FORENSICS_V2_BYTES {
                return Err(NativeSessionForensicError::InputTooLarge);
            }
            NATIVE_SESSION_FORENSICS_V2_SCHEMA
        }
        NATIVE_SESSION_FORENSICS_V3_SCHEMA if bundle.source_capsule_base64.is_some() => {
            NATIVE_SESSION_FORENSICS_V3_SCHEMA
        }
        _ => return Err(NativeSessionForensicError::SchemaUnsupported),
    };
    let admission: Admission = decode(bundle.admission_json.as_bytes(), MAX_ADMISSION_BYTES)?;
    validate_admission(&admission)?;
    let receipt = &bundle.admission_receipt;
    if trusted_root.is_weak()
        || receipt.product_root_key_id
            != format!("ed25519:{}", hex::encode(trusted_root.as_bytes()))
    {
        return Err(NativeSessionForensicError::SignerUntrusted);
    }
    if receipt.schema_version != ADMISSION_RECEIPT_SCHEMA
        || receipt.session_nonce != admission.session_nonce
        || receipt.product_root_key_id != admission.product_root_key_id
        || !digest_valid(&receipt.admission_sha256)
    {
        return Err(NativeSessionForensicError::IdentityInvalid);
    }
    let admission_hash = hex::encode(Sha256::digest(signing_bytes(
        ADMISSION_HASH_DOMAIN,
        bundle.admission_json.as_bytes(),
    )));
    if receipt.admission_sha256 != admission_hash {
        return Err(NativeSessionForensicError::AdmissionHashMismatch);
    }
    #[derive(Serialize)]
    struct AdmissionPayload<'a> {
        schema_version: &'a str,
        session_nonce: &'a str,
        product_root_key_id: &'a str,
        admission_sha256: &'a str,
    }
    let payload = serde_json::to_vec(&AdmissionPayload {
        schema_version: &receipt.schema_version,
        session_nonce: &receipt.session_nonce,
        product_root_key_id: &receipt.product_root_key_id,
        admission_sha256: &receipt.admission_sha256,
    })
    .map_err(|_| NativeSessionForensicError::JsonInvalid)?;
    trusted_root
        .verify_strict(
            &signing_bytes(ADMISSION_SIGNATURE_DOMAIN, &payload),
            &signature(&receipt.signature_hex)?,
        )
        .map_err(|_| NativeSessionForensicError::AdmissionSignatureInvalid)?;

    let (source_capsule, retained_source_bytes) =
        match (&admission.source_capsule, &bundle.source_capsule_base64) {
            (Some(binding), Some(encoded)) => {
                let (summary, bytes) = verify_retained_sources(encoded, binding, &admission)?;
                // Reuse the same decoded bytes for an optional graph witness after
                // authenticating the entire observation and caller-selected run.
                // Byte-only callers release the source payload at this point.
                (Some(summary), graph_report_bytes.is_some().then_some(bytes))
            }
            (None, None) => (None, None),
            _ => return Err(NativeSessionForensicError::SourceCapsuleInvalid),
        };

    let durable_journal = bundle
        .journal_jsonl
        .as_deref()
        .map(|journal| {
            verify_effect_journal_prefix(
                journal.as_bytes(),
                trusted_root,
                &admission.session_nonce,
                &receipt.admission_sha256,
            )
        })
        .transpose()?;

    let mut verified = VerifiedNativeSessionForensics {
        schema_version,
        scope: "authenticated_supervisor_observations",
        session_nonce: admission.session_nonce.clone(),
        product_root_key_id: admission.product_root_key_id.clone(),
        admission_sha256: admission_hash,
        project_root: admission.project_root.clone(),
        entrypoint: admission.entrypoint.clone(),
        security_epoch: admission.security_epoch,
        admitted_at: admission.admitted_at.clone(),
        observed_at: None,
        outcome_kind: "pending",
        worker_lifecycle: None,
        process_spawn_authority_granted: admission.process_spawn_authority_granted,
        process_observation: None,
        effect_observation: None,
        containment_empty_observed: None,
        completed_provider_calls: None,
        indeterminate_provider_calls: None,
        final_ledger_effect_count: None,
        failed_effect_count: None,
        journal_complete: None,
        durable_journal: durable_journal
            .as_ref()
            .map(|prefix| prefix.summary.clone()),
        source_capsule,
        graph_report: None,
        timeline_page: None,
        replay_certified: false,
        quiescence_certified: false,
        historical_completeness: false,
    };
    if let Some(signed_outcome) = bundle.outcome {
        let payload: OutcomePayload = decode(
            signed_outcome.payload_json.as_bytes(),
            MAX_OUTCOME_PAYLOAD_BYTES,
        )?;
        let expected_schema = if payload.worker_lifecycle.is_some() {
            WORKER_OUTCOME_RECEIPT_SCHEMA
        } else {
            OUTCOME_RECEIPT_SCHEMA
        };
        if payload.schema_version != expected_schema
            || payload.session_nonce != admission.session_nonce
            || payload.product_root_key_id != admission.product_root_key_id
            || payload.admission_sha256 != verified.admission_sha256
        {
            return Err(NativeSessionForensicError::IdentityInvalid);
        }
        trusted_root
            .verify_strict(
                &signing_bytes(
                    OUTCOME_SIGNATURE_DOMAIN,
                    signed_outcome.payload_json.as_bytes(),
                ),
                &signature(&signed_outcome.signature_hex)?,
            )
            .map_err(|_| NativeSessionForensicError::OutcomeSignatureInvalid)?;
        validate_outcome(&admission, &payload.outcome)?;
        if let Some(worker) = payload.worker_lifecycle {
            validate_worker_observation(&worker, &payload.outcome)?;
            verified.worker_lifecycle = Some(worker);
        }
        if let Some(prefix) = &durable_journal {
            validate_journal_outcome(&prefix.entries, &payload.outcome)?;
        }
        let outcome = &payload.outcome;
        verified.observed_at = Some(outcome.observed_at.clone());
        verified.outcome_kind = outcome.kind.label();
        verified.process_observation = Some(outcome.process.label());
        verified.effect_observation = Some(outcome.effects.label());
        verified.containment_empty_observed = Some(outcome.containment_empty_observed);
        match &outcome.effects {
            EffectObservation::Interrupted { evidence } => {
                verified.completed_provider_calls = Some(evidence.completed_effect_count);
                verified.indeterminate_provider_calls = Some(evidence.interrupted_effect_count);
                verified.journal_complete = Some(evidence.journal_complete);
            }
            EffectObservation::FinalLedgerObserved {
                effect_count,
                failed_count,
                ..
            } => {
                verified.final_ledger_effect_count = Some(*effect_count);
                verified.failed_effect_count = Some(*failed_count);
            }
            EffectObservation::NoAdmittedHostEffects => {
                verified.completed_provider_calls = Some(0);
                verified.indeterminate_provider_calls = Some(0);
            }
            _ => {}
        }
        if let Some(panic) = &outcome.panic_evidence {
            verified.completed_provider_calls = Some(panic.host_effect_wal.len());
            verified.indeterminate_provider_calls = Some(0);
            verified.journal_complete = Some(true);
        }
    }
    if let Some(expected) = expected
        && (verified.session_nonce != expected.session_nonce
            || verified.admission_sha256 != expected.admission_sha256)
    {
        return Err(NativeSessionForensicError::ExpectedIdentityMismatch);
    }
    if let Some(report) = graph_report_bytes {
        let source_bytes = retained_source_bytes
            .as_deref()
            .ok_or(NativeSessionForensicError::SourceGraphMissing)?;
        verified.graph_report = Some(
            module_capsule::inspect_graph_report(source_bytes, report)
                .map_err(|_| NativeSessionForensicError::SourceGraphInvalid)?,
        );
    }
    if let Some(first) = timeline_from {
        verified.timeline_page = Some(
            durable_journal
                .as_ref()
                .ok_or(NativeSessionForensicError::JournalMissing)?
                .timeline_page(first)?,
        );
    }
    Ok(verified)
}

/// Authenticate retained supervisor evidence and bind it to a caller-selected
/// admission. All signatures, source bytes and journal/outcome consistency are
/// checked before reporting a mismatch. A matching pending or interrupted run
/// retains its original proof scope and cannot become a successful execution.
pub fn verify_native_session_forensics_with_expected_identity(
    input: &[u8],
    trusted_root: &VerifyingKey,
    expected: &NativeSessionExpectedIdentity,
) -> Result<VerifiedNativeSessionForensics, NativeSessionForensicError> {
    inspect_native_session_forensics(input, trusted_root, Some(expected), None, None)
}

/// Authenticate retained supervisor evidence and independently rehash a
/// separately supplied source-graph report against its v3 pre-entry capsule.
///
/// All original admission, journal and outcome checks still apply. Optional
/// caller-owned identity pins select the expected admission before the graph
/// report is interpreted. The capsule is decoded once, and neither input's
/// paths are opened. Pending and interrupted observations retain their original
/// proof scope; graph integrity cannot certify execution, resolver semantics,
/// process cleanup or complete history.
///
/// # Errors
/// Returns any forensic authentication or expected-identity error. An otherwise
/// valid v1/v2 observation without retained sources returns
/// [`NativeSessionForensicError::SourceGraphMissing`]. Empty, oversized,
/// malformed, ambiguous or mismatched reports return
/// [`NativeSessionForensicError::SourceGraphInvalid`], never byte-only success.
pub fn verify_native_session_forensics_with_graph_report(
    input: &[u8],
    trusted_root: &VerifyingKey,
    expected: Option<&NativeSessionExpectedIdentity>,
    graph_report_bytes: &[u8],
) -> Result<VerifiedNativeSessionForensics, NativeSessionForensicError> {
    inspect_native_session_forensics(
        input,
        trusted_root,
        expected,
        Some(graph_report_bytes),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::{Value, json};

    const NONCE: &str = "019a7f53-c180-7001-8001-000000000001";
    const SOURCE_GRAPH_REPORT: &[u8] =
        include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json");

    // Build producer-shaped signing bytes independently of the verifier's
    // signing helper; cross-repository producer tests exercise real receipts.
    fn sign(key: &SigningKey, domain: &[u8], payload: &str) -> String {
        let bytes = [
            domain,
            &(payload.len() as u64).to_be_bytes(),
            payload.as_bytes(),
        ]
        .concat();
        hex::encode(key.sign(&bytes).to_bytes())
    }

    fn issue_admission(bundle: &mut NativeSessionForensicBundle, key: &SigningKey) {
        let admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        let raw = bundle.admission_json.as_bytes();
        let digest = Sha256::digest(
            [
                b"franken-node/native-session-admission/v1\0".as_slice(),
                &(raw.len() as u64).to_be_bytes(),
                raw,
            ]
            .concat(),
        );
        let hash = hex::encode(digest);
        let root = format!("ed25519:{}", hex::encode(key.verifying_key().as_bytes()));
        let nonce = admission["session_nonce"].as_str().unwrap();
        let payload = format!(
            "{{\"schema_version\":\"franken-node/native-session-admission-receipt/v1\",\"session_nonce\":\"{nonce}\",\"product_root_key_id\":\"{root}\",\"admission_sha256\":\"{hash}\"}}"
        );
        bundle.admission_receipt = NativeSessionForensicAdmissionReceipt {
            schema_version: "franken-node/native-session-admission-receipt/v1".into(),
            session_nonce: nonce.into(),
            product_root_key_id: root,
            admission_sha256: hash,
            signature_hex: sign(
                key,
                b"franken-node/native-session-admission-signature/v1\0",
                &payload,
            ),
        };
    }

    fn issue_outcome(bundle: &mut NativeSessionForensicBundle, key: &SigningKey, outcome: Value) {
        let receipt = &bundle.admission_receipt;
        let payload = format!(
            "{{\"schema_version\":\"franken-node/native-session-outcome-receipt/v1\",\"session_nonce\":\"{}\",\"product_root_key_id\":\"{}\",\"admission_sha256\":\"{}\",\"outcome\":{outcome}}}",
            receipt.session_nonce, receipt.product_root_key_id, receipt.admission_sha256,
        );
        bundle.outcome = Some(NativeSessionForensicOutcome {
            signature_hex: sign(
                key,
                b"franken-node/native-session-outcome-signature/v1\0",
                &payload,
            ),
            payload_json: payload,
        });
    }

    fn pending_fixture() -> (SigningKey, NativeSessionForensicBundle) {
        let key = SigningKey::from_bytes(&[42; 32]);
        let mut bundle = NativeSessionForensicBundle {
            schema_version: NATIVE_SESSION_FORENSICS_SCHEMA.into(),
            admission_json: json!({
                "session_nonce": NONCE,
                "product_root_key_id": format!("ed25519:{}", hex::encode(key.verifying_key().as_bytes())),
                "identity_capture_path": "/evidence/captures/original.json",
                "security_epoch": 7,
                "admitted_at": "2026-11-14T12:00:00Z",
                "project_root": "/removed/project",
                "entrypoint": "/removed/project/main.js",
                "dependency_ids": ["private-dependency-name"],
                "configured_node_id": null,
                "fleet_zone_id": null,
                "fleet_policy_sha256": null,
                "process_spawn_authority_granted": false,
                "control_scopes": [],
            }).to_string(),
            admission_receipt: NativeSessionForensicAdmissionReceipt {
                schema_version: String::new(), session_nonce: String::new(),
                product_root_key_id: String::new(), admission_sha256: String::new(),
                signature_hex: String::new(),
            },
            outcome: None,
            journal_jsonl: None,
            source_capsule_base64: None,
        };
        issue_admission(&mut bundle, &key);
        (key, bundle)
    }

    fn wal(sequence: usize, state: &str) -> Value {
        json!({"sequence": sequence, "effect_kind": "http", "request_hash": format!("sha256:{}", "a".repeat(64)), "state": state})
    }

    fn interrupted() -> Value {
        json!({
            "observed_at": "2026-11-14T12:00:01Z", "kind": "interrupted", "process": "worker_reaped",
            "containment_empty_observed": false,
            "effects": {"kind": "interrupted", "evidence": {
                "schema_version": "franken-node/native-effect-interruption-evidence/v1",
                "session_nonce": NONCE, "terminal_state": "worker_exit_indeterminate", "replay_certified": false,
                "journal_complete": true, "journal_event_cap": 2048, "completed_effect_count": 1,
                "interrupted_effect_count": 1, "entries": [wal(0, "provider_returned"), wal(1, "interrupted_indeterminate")]
            }}
        })
    }

    fn panic_outcome(message: &str) -> Value {
        json!({
            "observed_at": "2026-11-14T12:00:01Z", "kind": "panicked", "process": "worker_reaped",
            "containment_empty_observed": false, "effects": {"kind": "unknown"},
            "panic_evidence": {"panic_message": message, "panic_message_bytes": message.len(),
                "panic_message_sha256": hex::encode(Sha256::digest(message.as_bytes())),
                "panic_message_truncated": false, "cleanup_successful": true,
                "host_effect_wal": [wal(0, "provider_returned")]}
        })
    }

    fn verify_bundle(
        bundle: &NativeSessionForensicBundle,
        key: &SigningKey,
    ) -> Result<VerifiedNativeSessionForensics, NativeSessionForensicError> {
        verify_native_session_forensics(&serde_json::to_vec(bundle).unwrap(), &key.verifying_key())
    }

    fn bind_retained_sources(
        bundle: &mut NativeSessionForensicBundle,
        key: &SigningKey,
        bytes: &[u8],
        graph_hash: &str,
    ) {
        // Independently reproduce the producer's capsule framing, which uses
        // a little-endian length unlike the admission signature framing.
        let digest = hex::encode(Sha256::digest(
            [
                b"franken-node/module-source-capsule/v1\0".as_slice(),
                &(bytes.len() as u64).to_le_bytes(),
                bytes,
            ]
            .concat(),
        ));
        let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        admission["source_capsule"] = json!({
            "capsule_digest": format!("sha256:{digest}"),
            "graph_input_hash": graph_hash,
            "capsule_bytes": bytes.len(),
        });
        bundle.admission_json = admission.to_string();
        issue_admission(bundle, key);
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V3_SCHEMA.into();
        bundle.source_capsule_base64 = Some(STANDARD.encode(bytes));
    }

    fn retained_source_fixture() -> (SigningKey, NativeSessionForensicBundle, Vec<u8>) {
        retained_source_fixture_vector(0)
    }

    fn retained_source_fixture_vector(
        vector: usize,
    ) -> (SigningKey, NativeSessionForensicBundle, Vec<u8>) {
        // Real production graph-builder output, not a second implementation
        // of graph capture inside the independent verifier's tests.
        let vectors: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/module_source_capsules.json"
        ))
        .unwrap();
        let sources = &vectors["vectors"][vector]["module_sources"];
        let bytes = STANDARD
            .decode(sources["capsule_base64"].as_str().unwrap())
            .unwrap();
        let (key, mut bundle) = pending_fixture();
        let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        admission["entrypoint"] = json!("/removed/project/app.mjs");
        bundle.admission_json = admission.to_string();
        bind_retained_sources(
            &mut bundle,
            &key,
            &bytes,
            sources["graph_input_hash"].as_str().unwrap(),
        );
        (key, bundle, bytes)
    }

    #[test]
    fn source_graph_verification_preserves_pending_and_interrupted_observations() {
        for interrupted_run in [false, true] {
            let (key, mut bundle, _) = retained_source_fixture_vector(2);
            let admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
            let binding = bundle.admission_receipt.admission_sha256.clone();
            let mut journal = journal_header(&key, &binding);
            append_journal_event(&mut journal, &key, &binding, journal_admission(0));
            append_journal_event(
                &mut journal,
                &key,
                &binding,
                json!({"kind":"provider_returned","sequence":0}),
            );
            append_journal_event(&mut journal, &key, &binding, journal_admission(1));
            bundle.journal_jsonl = Some(journal);
            if interrupted_run {
                issue_outcome(&mut bundle, &key, interrupted());
            }
            let expected = NativeSessionExpectedIdentity {
                session_nonce: NONCE.into(),
                admission_sha256: binding,
            };
            let bytes = serde_json::to_vec(&bundle).unwrap();
            let original = verify_bundle(&bundle, &key).unwrap();
            assert!(original.graph_report.is_none());
            assert!(
                serde_json::to_value(&original)
                    .unwrap()
                    .get("graph_report")
                    .is_none()
            );
            for identity in [None, Some(&expected)] {
                let mut verified = verify_native_session_forensics_with_graph_report(
                    &bytes,
                    &key.verifying_key(),
                    identity,
                    SOURCE_GRAPH_REPORT,
                )
                .unwrap();
                let summary = serde_json::to_string(&verified).unwrap();
                for private in [
                    "packages/workspace",
                    "node_modules",
                    "import 'workspace'",
                    "private-dependency-name",
                ] {
                    assert!(!summary.contains(private));
                    assert!(!format!("{verified:?}").contains(private));
                }
                let graph = verified.graph_report.take().unwrap();
                let source = verified.source_capsule.as_ref().unwrap();
                assert!(graph.graph_hash_recomputed);
                assert!(!graph.graph_semantics_reconstructed);
                assert_eq!(graph.graph_input_hash, source.graph_input_hash);
                assert_eq!(
                    graph.capsule_digest,
                    admission["source_capsule"]["capsule_digest"]
                        .as_str()
                        .unwrap(),
                );
                assert_eq!(graph.module_count, 3);
                assert_eq!(
                    graph.report_sha256,
                    hex::encode(Sha256::digest(SOURCE_GRAPH_REPORT))
                );
                assert!(!source.graph_hash_recomputed);
                // Graph evidence cannot replace or strengthen the retained
                // supervisor outcome, effect journal, or execution proof scope.
                assert_eq!(verified, original);
                assert_eq!(
                    verified.outcome_kind,
                    if interrupted_run {
                        "interrupted"
                    } else {
                        "pending"
                    }
                );
                assert_eq!(
                    verified
                        .durable_journal
                        .as_ref()
                        .unwrap()
                        .indeterminate_provider_calls,
                    1
                );
                assert!(
                    !verified.replay_certified
                        && !verified.quiescence_certified
                        && !verified.historical_completeness
                );
            }
        }
    }

    #[test]
    fn source_graph_requirement_refuses_missing_foreign_and_corrupted_sources() {
        let (key, pending) = pending_fixture();
        let mut journal = pending.clone();
        journal.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        journal.journal_jsonl = Some(journal_header(
            &key,
            &journal.admission_receipt.admission_sha256,
        ));
        for bundle in [pending, journal] {
            assert_eq!(
                verify_native_session_forensics_with_graph_report(
                    &serde_json::to_vec(&bundle).unwrap(),
                    &key.verifying_key(),
                    None,
                    SOURCE_GRAPH_REPORT,
                )
                .unwrap_err(),
                NativeSessionForensicError::SourceGraphMissing,
            );
        }
        let (_, foreign, _) = retained_source_fixture();
        assert_eq!(
            verify_native_session_forensics_with_graph_report(
                &serde_json::to_vec(&foreign).unwrap(),
                &key.verifying_key(),
                None,
                SOURCE_GRAPH_REPORT,
            )
            .unwrap_err(),
            NativeSessionForensicError::SourceGraphInvalid,
        );
        let (_, bundle, mut sources) = retained_source_fixture_vector(2);
        let mut corrupted = bundle.clone();
        *sources.last_mut().unwrap() ^= 1;
        corrupted.source_capsule_base64 = Some(STANDARD.encode(sources));
        let mut stripped = bundle.clone();
        stripped.source_capsule_base64 = None;
        let mut downgraded = stripped.clone();
        downgraded.schema_version = NATIVE_SESSION_FORENSICS_SCHEMA.into();
        for (candidate, error) in [
            (corrupted, NativeSessionForensicError::SourceCapsuleInvalid),
            (stripped, NativeSessionForensicError::SchemaUnsupported),
            (downgraded, NativeSessionForensicError::SourceCapsuleInvalid),
        ] {
            assert_eq!(
                verify_native_session_forensics_with_graph_report(
                    &serde_json::to_vec(&candidate).unwrap(),
                    &key.verifying_key(),
                    None,
                    SOURCE_GRAPH_REPORT,
                )
                .unwrap_err(),
                error,
            );
        }
    }

    #[test]
    fn source_graph_verification_rejects_ambiguous_modified_and_oversized_reports() {
        let (key, bundle, _) = retained_source_fixture_vector(2);
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let report: Value = serde_json::from_slice(SOURCE_GRAPH_REPORT).unwrap();
        let mut changed = report.clone();
        changed["modules"][0]["content_sha256"] = json!("0".repeat(64));
        let mut foreign = report.clone();
        foreign["graph_input_hash"] = json!(format!("sha256:{}", "0".repeat(64)));
        let mut execution = report.clone();
        execution["execution_performed"] = json!(true);
        let mut extra = report;
        extra["private-graph-marker"] = json!("private-graph-marker");
        let ambiguous = format!(
            "{{\"scope\":\"static-and-literal-module-requests\",{}",
            &std::str::from_utf8(SOURCE_GRAPH_REPORT).unwrap()[1..]
        );
        for witness in [
            Vec::new(),
            b"{".to_vec(),
            b"{}".to_vec(),
            ambiguous.into_bytes(),
            serde_json::to_vec(&changed).unwrap(),
            serde_json::to_vec(&foreign).unwrap(),
            serde_json::to_vec(&execution).unwrap(),
            serde_json::to_vec(&extra).unwrap(),
            vec![b' '; MAX_SOURCE_GRAPH_REPORT_BYTES + 1],
        ] {
            let error = verify_native_session_forensics_with_graph_report(
                &bytes,
                &key.verifying_key(),
                None,
                &witness,
            )
            .unwrap_err();
            assert_eq!(error, NativeSessionForensicError::SourceGraphInvalid);
            assert!(!error.to_string().contains("private-graph-marker"));
        }
    }

    #[test]
    fn source_graph_verification_preserves_authority_and_expected_admission() {
        let (key, mut bundle, _) = retained_source_fixture_vector(2);
        issue_outcome(&mut bundle, &key, interrupted());
        let expected = NativeSessionExpectedIdentity {
            session_nonce: NONCE.into(),
            admission_sha256: bundle.admission_receipt.admission_sha256.clone(),
        };
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let stranger = SigningKey::from_bytes(&[99; 32]);
        assert_eq!(
            verify_native_session_forensics_with_graph_report(
                &bytes,
                &stranger.verifying_key(),
                Some(&expected),
                SOURCE_GRAPH_REPORT,
            )
            .unwrap_err(),
            NativeSessionForensicError::SignerUntrusted,
        );
        let mut wrong_nonce = expected.clone();
        wrong_nonce.session_nonce = "019a7f53-c180-7001-8001-000000000002".into();
        let mut wrong_admission = expected.clone();
        wrong_admission.admission_sha256 = "0".repeat(64);
        let mut malformed = expected.clone();
        malformed.admission_sha256 = "bad".into();
        for (identity, error) in [
            (
                &wrong_nonce,
                NativeSessionForensicError::ExpectedIdentityMismatch,
            ),
            (
                &wrong_admission,
                NativeSessionForensicError::ExpectedIdentityMismatch,
            ),
            (
                &malformed,
                NativeSessionForensicError::ExpectedIdentityInvalid,
            ),
        ] {
            assert_eq!(
                verify_native_session_forensics_with_graph_report(
                    &bytes,
                    &key.verifying_key(),
                    Some(identity),
                    SOURCE_GRAPH_REPORT,
                )
                .unwrap_err(),
                error,
            );
        }
        let mut bad_admission = bundle.clone();
        bad_admission.admission_receipt.signature_hex = "00".repeat(64);
        let mut bad_outcome = bundle.clone();
        bad_outcome.outcome.as_mut().unwrap().signature_hex = "00".repeat(64);
        let mut bad_journal = bundle;
        let mut header: Value =
            serde_json::from_str(journal_header(&key, &expected.admission_sha256).trim_end())
                .unwrap();
        header["signature_hex"] = json!("00".repeat(64));
        bad_journal.journal_jsonl = Some(format!("{header}\n"));
        for (candidate, error) in [
            (
                bad_admission,
                NativeSessionForensicError::AdmissionSignatureInvalid,
            ),
            (
                bad_outcome,
                NativeSessionForensicError::OutcomeSignatureInvalid,
            ),
            (
                bad_journal,
                NativeSessionForensicError::JournalSignatureInvalid,
            ),
        ] {
            assert_eq!(
                verify_native_session_forensics_with_graph_report(
                    &serde_json::to_vec(&candidate).unwrap(),
                    &key.verifying_key(),
                    Some(&wrong_admission),
                    SOURCE_GRAPH_REPORT,
                )
                .unwrap_err(),
                error,
                "graph evidence and identity mismatch must not bypass original authentication",
            );
        }
    }

    #[test]
    fn v3_transport_uses_its_96_mib_bound_without_widening_incident_inputs() {
        let (key, bundle, _) = retained_source_fixture();
        let mut bytes = serde_json::to_vec(&bundle).unwrap();
        // Legal trailing whitespace exercises the actual outer decoder at the
        // transport boundary without constructing an enormous JSON object.
        bytes.resize(crate::incident_bundle::MAX_INCIDENT_BUNDLE_BYTES + 1, b' ');
        let verified = verify_native_session_forensics(&bytes, &key.verifying_key()).unwrap();
        assert_eq!(verified.schema_version, NATIVE_SESSION_FORENSICS_V3_SCHEMA);
        assert!(verified.source_capsule.is_some());
        assert!(matches!(
            crate::incident_bundle::decode_evidence_json(&bytes),
            Err(crate::incident_bundle::IncidentBundleError::TooLarge { .. }),
        ));
        bytes.resize(MAX_NATIVE_SESSION_FORENSICS_V3_BYTES + 1, b' ');
        assert_eq!(
            verify_native_session_forensics(&bytes, &key.verifying_key()).unwrap_err(),
            NativeSessionForensicError::InputTooLarge,
        );
    }

    #[test]
    fn expected_identity_accepts_all_forensic_schemas_without_upgrading_proof_scope() {
        let (key, pending) = pending_fixture();
        let mut journal = pending.clone();
        journal.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        journal.journal_jsonl = Some(journal_header(
            &key,
            &journal.admission_receipt.admission_sha256,
        ));
        let (_, sources, _) = retained_source_fixture();
        let mut interrupted_run = pending.clone();
        issue_outcome(&mut interrupted_run, &key, interrupted());

        for bundle in [pending, journal, sources, interrupted_run] {
            let expected = NativeSessionExpectedIdentity {
                session_nonce: bundle.admission_receipt.session_nonce.clone(),
                admission_sha256: bundle.admission_receipt.admission_sha256.clone(),
            };
            let bytes = serde_json::to_vec(&bundle).unwrap();
            let result = verify_native_session_forensics_with_expected_identity(
                &bytes,
                &key.verifying_key(),
                &expected,
            )
            .unwrap();
            assert_eq!(result, verify_bundle(&bundle, &key).unwrap());
            assert!(!result.replay_certified);
            assert!(!result.quiescence_certified);
            assert!(!result.historical_completeness);
            assert!(!format!("{expected:?}").contains(&expected.session_nonce));
            assert!(!format!("{expected:?}").contains(&expected.admission_sha256));
        }
    }

    #[test]
    fn expected_identity_rejects_other_genuine_admissions_under_the_same_root() {
        let (key, original) = pending_fixture();
        let expected = NativeSessionExpectedIdentity {
            session_nonce: original.admission_receipt.session_nonce.clone(),
            admission_sha256: original.admission_receipt.admission_sha256.clone(),
        };
        // All substitutions have genuine signatures. Even a reused nonce
        // cannot hide a different project, epoch, source or authority envelope.
        for (field, replacement) in [
            (
                "session_nonce",
                json!("019a7f53-c180-7001-8001-000000000099"),
            ),
            ("security_epoch", json!(8)),
            ("entrypoint", json!("/removed/project/other.js")),
            ("dependency_ids", json!(["another-dependency"])),
        ] {
            let mut candidate = original.clone();
            let mut admission: Value = serde_json::from_str(&candidate.admission_json).unwrap();
            admission[field] = replacement;
            candidate.admission_json = admission.to_string();
            issue_admission(&mut candidate, &key);
            assert!(verify_bundle(&candidate, &key).is_ok());
            assert_eq!(
                verify_native_session_forensics_with_expected_identity(
                    &serde_json::to_vec(&candidate).unwrap(),
                    &key.verifying_key(),
                    &expected,
                ),
                Err(NativeSessionForensicError::ExpectedIdentityMismatch),
                "{field}",
            );
        }
    }

    #[test]
    fn expected_identity_validates_pins_and_authenticates_before_matching() {
        let (key, mut bundle) = pending_fixture();
        let expected = NativeSessionExpectedIdentity {
            session_nonce: bundle.admission_receipt.session_nonce.clone(),
            admission_sha256: bundle.admission_receipt.admission_sha256.clone(),
        };
        for (nonce, digest) in [
            (String::new(), expected.admission_sha256.clone()),
            (
                "00000000-0000-0000-0000-000000000000".into(),
                expected.admission_sha256.clone(),
            ),
            (
                expected.session_nonce.to_uppercase(),
                expected.admission_sha256.clone(),
            ),
            (expected.session_nonce.clone(), "a".repeat(63)),
            (expected.session_nonce.clone(), "A".repeat(64)),
            (
                expected.session_nonce.clone(),
                format!("sha256:{}", expected.admission_sha256),
            ),
        ] {
            assert_eq!(
                verify_native_session_forensics_with_expected_identity(
                    b"unparsed candidate",
                    &key.verifying_key(),
                    &NativeSessionExpectedIdentity {
                        session_nonce: nonce,
                        admission_sha256: digest
                    },
                ),
                Err(NativeSessionForensicError::ExpectedIdentityInvalid),
            );
        }
        issue_outcome(&mut bundle, &key, interrupted());
        bundle.outcome.as_mut().unwrap().signature_hex = "0".repeat(128);
        let mismatched = NativeSessionExpectedIdentity {
            admission_sha256: "0".repeat(64),
            ..expected
        };
        assert_eq!(
            verify_native_session_forensics_with_expected_identity(
                &serde_json::to_vec(&bundle).unwrap(),
                &key.verifying_key(),
                &mismatched,
            ),
            Err(NativeSessionForensicError::OutcomeSignatureInvalid),
        );
    }

    #[test]
    fn retained_sources_verify_offline_before_any_outcome_without_execution_claims() {
        let (key, bundle, bytes) = retained_source_fixture();
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.schema_version, NATIVE_SESSION_FORENSICS_V3_SCHEMA);
        assert_eq!(verified.outcome_kind, "pending");
        assert!(verified.durable_journal.is_none());
        let source = verified.source_capsule.as_ref().unwrap();
        assert_eq!(source.capsule_bytes, bytes.len());
        assert!(source.file_count > 1);
        assert!(!source.graph_hash_recomputed);
        assert!(!verified.replay_certified);
        assert!(!verified.quiescence_certified);
        assert!(!verified.historical_completeness);
        let summary = serde_json::to_string(&verified).unwrap();
        assert!(!summary.contains("never execute"));
        assert!(!summary.contains("node_modules"));
        assert!(!format!("{bundle:?}").contains(bundle.source_capsule_base64.as_ref().unwrap()));
    }

    #[test]
    fn retained_sources_preserve_interrupted_effects_and_original_journal_bindings() {
        let (key, mut bundle, _) = retained_source_fixture();
        let binding = bundle.admission_receipt.admission_sha256.clone();
        let mut journal = journal_header(&key, &binding);
        append_journal_event(&mut journal, &key, &binding, journal_admission(0));
        append_journal_event(
            &mut journal,
            &key,
            &binding,
            json!({"kind":"provider_returned","sequence":0}),
        );
        append_journal_event(&mut journal, &key, &binding, journal_admission(1));
        bundle.journal_jsonl = Some(journal);
        issue_outcome(&mut bundle, &key, interrupted());
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.outcome_kind, "interrupted");
        assert_eq!(verified.indeterminate_provider_calls, Some(1));
        assert_eq!(
            verified
                .durable_journal
                .unwrap()
                .indeterminate_provider_calls,
            1
        );
        assert!(verified.source_capsule.is_some());
        assert!(!verified.replay_certified && !verified.quiescence_certified);

        // A fresh source admission cannot inherit a different admission's
        // otherwise correctly signed provider journal or outcome.
        let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        admission["security_epoch"] = json!(8);
        bundle.admission_json = admission.to_string();
        issue_admission(&mut bundle, &key);
        assert!(verify_bundle(&bundle, &key).is_err());
    }

    #[test]
    fn retained_sources_reject_resigned_wrong_statement_and_inner_byte_tampering() {
        let (key, bundle, bytes) = retained_source_fixture();
        for case in 0..6 {
            let mut changed = bundle.clone();
            let mut admission: Value = serde_json::from_str(&changed.admission_json).unwrap();
            match case {
                0 => {
                    admission["source_capsule"]["capsule_digest"] =
                        json!(format!("sha256:{}", "0".repeat(64)))
                }
                1 => {
                    admission["source_capsule"]["graph_input_hash"] =
                        json!(format!("sha256:{}", "0".repeat(64)))
                }
                2 => admission["source_capsule"]["capsule_bytes"] = json!(bytes.len() + 1),
                3 => admission["entrypoint"] = json!("/removed/project/another.mjs"),
                4 => {
                    admission.as_object_mut().unwrap().remove("source_capsule");
                }
                5 => {
                    admission["source_capsule"]["capsule_bytes"] =
                        json!(MAX_NATIVE_SESSION_SOURCE_CAPSULE_BYTES + 1)
                }
                _ => unreachable!(),
            }
            changed.admission_json = admission.to_string();
            issue_admission(&mut changed, &key);
            assert_eq!(
                verify_bundle(&changed, &key).unwrap_err(),
                NativeSessionForensicError::SourceCapsuleInvalid,
                "case {case}"
            );
        }
        let mut corrupted = bytes;
        *corrupted.last_mut().unwrap() ^= 1;
        let mut changed = bundle.clone();
        changed.source_capsule_base64 = Some(STANDARD.encode(&corrupted));
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::SourceCapsuleInvalid
        );

        // Even a correctly signed capsule digest cannot excuse file bytes
        // that disagree with the capsule's own recorded file commitments.
        let admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        bind_retained_sources(
            &mut changed,
            &key,
            &corrupted,
            admission["source_capsule"]["graph_input_hash"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::SourceCapsuleInvalid
        );
    }

    #[test]
    fn retained_sources_reject_stripping_downgrade_null_and_noncanonical_transport() {
        let (key, bundle, _) = retained_source_fixture();
        let mut stripped = bundle.clone();
        stripped.source_capsule_base64 = None;
        assert_eq!(
            verify_bundle(&stripped, &key).unwrap_err(),
            NativeSessionForensicError::SchemaUnsupported
        );
        stripped.schema_version = NATIVE_SESSION_FORENSICS_SCHEMA.into();
        assert_eq!(
            verify_bundle(&stripped, &key).unwrap_err(),
            NativeSessionForensicError::SourceCapsuleInvalid
        );
        stripped.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        stripped.journal_jsonl = Some(journal_header(
            &key,
            &stripped.admission_receipt.admission_sha256,
        ));
        assert_eq!(
            verify_bundle(&stripped, &key).unwrap_err(),
            NativeSessionForensicError::SourceCapsuleInvalid
        );

        for schema in [
            NATIVE_SESSION_FORENSICS_SCHEMA,
            NATIVE_SESSION_FORENSICS_V2_SCHEMA,
        ] {
            let mut old = bundle.clone();
            old.schema_version = schema.into();
            assert_eq!(
                verify_bundle(&old, &key).unwrap_err(),
                NativeSessionForensicError::SchemaUnsupported
            );
        }
        let mut changed = bundle.clone();
        changed.source_capsule_base64.as_mut().unwrap().push('\n');
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::SourceCapsuleInvalid
        );
        let mut explicit_null = serde_json::to_value(&bundle).unwrap();
        explicit_null["source_capsule_base64"] = Value::Null;
        assert_eq!(
            verify_native_session_forensics(
                &serde_json::to_vec(&explicit_null).unwrap(),
                &key.verifying_key()
            )
            .unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );
        for invalid_binding in [
            Value::Null,
            json!({"capsule_digest":"bad","graph_input_hash":"bad","capsule_bytes":12,"extra":true}),
        ] {
            let mut changed = bundle.clone();
            let mut admission: Value = serde_json::from_str(&changed.admission_json).unwrap();
            admission["source_capsule"] = invalid_binding;
            changed.admission_json = admission.to_string();
            issue_admission(&mut changed, &key);
            assert_eq!(
                verify_bundle(&changed, &key).unwrap_err(),
                NativeSessionForensicError::JsonInvalid
            );
        }
    }

    #[test]
    fn pending_admission_remains_pending_without_execution_or_history_claims() {
        let (key, bundle) = pending_fixture();
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.session_nonce, NONCE);
        assert_eq!(verified.outcome_kind, "pending");
        assert_eq!(verified.security_epoch, 7);
        assert!(verified.observed_at.is_none());
        assert!(verified.process_observation.is_none());
        assert_eq!(verified.completed_provider_calls, None);
        assert_eq!(verified.indeterminate_provider_calls, None);
        assert_eq!(verified.journal_complete, None);
        assert!(
            !verified.replay_certified
                && !verified.quiescence_certified
                && !verified.historical_completeness
        );
        let summary = serde_json::to_string(&verified).unwrap();
        assert!(!summary.contains("private-dependency-name"));
        assert!(!summary.contains("/evidence/captures"));
    }

    #[test]
    fn authenticated_epoch_summary_preserves_the_full_u64_range_as_decimal_text() {
        for (epoch, expected) in [
            (0_u64, "0"),
            (7_u64, "7"),
            (9_007_199_254_740_993, "9007199254740993"),
            (u64::MAX, "18446744073709551615"),
        ] {
            let (key, mut bundle) = pending_fixture();
            let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
            admission["security_epoch"] = json!(epoch);
            bundle.admission_json = admission.to_string();
            issue_admission(&mut bundle, &key);

            let verified = verify_bundle(&bundle, &key).unwrap();
            assert_eq!(verified.security_epoch, epoch);
            let facts = serde_json::to_value(&verified).unwrap();
            assert_eq!(facts["security_epoch"].as_str(), Some(expected));
            assert!(!verified.replay_certified);
            assert!(!verified.quiescence_certified);
        }
    }

    #[test]
    fn interruption_verifies_exact_observation_without_promoting_provider_returns() {
        let (key, mut bundle) = pending_fixture();
        issue_outcome(&mut bundle, &key, interrupted());
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.outcome_kind, "interrupted");
        assert_eq!(verified.completed_provider_calls, Some(1));
        assert_eq!(verified.indeterminate_provider_calls, Some(1));
        assert_eq!(verified.journal_complete, Some(true));
        assert_eq!(verified.final_ledger_effect_count, None);
        assert!(!verified.replay_certified && !verified.quiescence_certified);
        let mut incomplete = interrupted();
        incomplete["effects"]["evidence"]["journal_complete"] = json!(false);
        incomplete["effects"]["evidence"]["protocol_error"] = json!("private protocol detail");
        issue_outcome(&mut bundle, &key, incomplete);
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap().journal_complete,
            Some(false)
        );
    }

    #[test]
    fn signed_panic_preserves_commitments_without_disclosing_private_text() {
        let (key, mut bundle) = pending_fixture();
        issue_outcome(&mut bundle, &key, panic_outcome("private panic λ"));
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.outcome_kind, "panicked");
        assert_eq!(verified.completed_provider_calls, Some(1));
        assert_eq!(verified.indeterminate_provider_calls, Some(0));
        let summary = serde_json::to_string(&verified).unwrap();
        assert!(!summary.contains("private panic"));
        assert!(!summary.contains(&"a".repeat(64)));
        let debug = format!("{bundle:?}");
        assert!(!debug.contains("private panic") && !debug.contains("private-dependency-name"));
        let mut truncated = panic_outcome(&"x".repeat(4096));
        truncated["panic_evidence"]["panic_message_bytes"] = json!(5000);
        truncated["panic_evidence"]["panic_message_truncated"] = json!(true);
        truncated["panic_evidence"]["panic_message_sha256"] =
            json!(hex::encode(Sha256::digest("x".repeat(5000))));
        issue_outcome(&mut bundle, &key, truncated);
        assert!(verify_bundle(&bundle, &key).is_ok());
    }

    #[test]
    fn finalized_and_unspawned_observations_stay_supervisor_statements() {
        let (key, mut bundle) = pending_fixture();
        for kind in ["completed", "execution_failed", "control_stopped"] {
            let outcome = json!({"observed_at":"2026-11-14T12:00:01Z", "kind":kind, "process":"worker_reaped", "containment_empty_observed":true,
                "effects":{"kind":"final_ledger_observed", "effect_count":3,"allowed_count":1,"denied_count":1,"failed_count":1,
                "chain_head_hash":format!("sha256:{}", "b".repeat(64)), "ledger_sha256":"c".repeat(64)}});
            issue_outcome(&mut bundle, &key, outcome);
            let verified = verify_bundle(&bundle, &key).unwrap();
            assert_eq!(verified.final_ledger_effect_count, Some(3));
            assert_eq!(verified.failed_effect_count, Some(1));
            assert_eq!(verified.completed_provider_calls, None);
            assert_eq!(verified.indeterminate_provider_calls, None);
            assert_eq!(verified.journal_complete, None);
            assert!(!verified.quiescence_certified && !verified.replay_certified);
        }
        issue_outcome(
            &mut bundle,
            &key,
            json!({"observed_at":"2026-11-14T12:00:01Z", "kind":"supervision_incomplete", "process":"not_spawned", "containment_empty_observed":false,"effects":{"kind":"not_started"}}),
        );
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap().process_observation,
            Some("not_spawned")
        );
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.completed_provider_calls, None);
        assert_eq!(verified.indeterminate_provider_calls, None);
        assert_eq!(verified.journal_complete, None);
        issue_outcome(
            &mut bundle,
            &key,
            json!({"observed_at":"2026-11-14T12:00:01Z", "kind":"supervision_incomplete", "process":"unproven", "containment_empty_observed":false,"effects":{"kind":"unknown"}}),
        );
        let verified = serde_json::to_value(verify_bundle(&bundle, &key).unwrap()).unwrap();
        assert!(verified["completed_provider_calls"].is_null());
        assert!(verified["indeterminate_provider_calls"].is_null());
        assert!(verified["journal_complete"].is_null());
    }

    #[test]
    fn anchors_signatures_and_exact_raw_bytes_cannot_be_substituted() {
        let (key, mut bundle) = pending_fixture();
        issue_outcome(&mut bundle, &key, interrupted());
        let other = SigningKey::from_bytes(&[43; 32]);
        assert_eq!(
            verify_bundle(&bundle, &other).unwrap_err(),
            NativeSessionForensicError::SignerUntrusted
        );
        let mut changed = bundle.clone();
        changed.admission_json.push(' ');
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::AdmissionHashMismatch
        );
        let mut changed = bundle.clone();
        changed.outcome.as_mut().unwrap().payload_json.push(' ');
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::OutcomeSignatureInvalid
        );
        for target in [0, 1] {
            let mut changed = bundle.clone();
            if target == 0 {
                changed.admission_receipt.signature_hex = "00".repeat(64);
            } else {
                changed.outcome.as_mut().unwrap().signature_hex = "00".repeat(64);
            }
            assert!(verify_bundle(&changed, &key).is_err());
            if target == 0 {
                changed.admission_receipt.signature_hex = "invalid".into();
            } else {
                changed.outcome.as_mut().unwrap().signature_hex = "invalid".into();
            }
            assert_eq!(
                verify_bundle(&changed, &key).unwrap_err(),
                NativeSessionForensicError::SignatureMalformed
            );
        }
    }

    #[test]
    fn independently_signed_cross_session_and_admission_substitution_is_rejected() {
        let (key, mut bundle) = pending_fixture();
        issue_outcome(&mut bundle, &key, interrupted());
        let old_outcome = bundle.outcome.clone();
        let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        admission["session_nonce"] = json!("019a7f53-c180-7001-8001-000000000002");
        bundle.admission_json = admission.to_string();
        issue_admission(&mut bundle, &key);
        bundle.outcome = old_outcome;
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::IdentityInvalid
        );
    }

    #[test]
    fn signed_impossible_interruption_matrix_is_rejected() {
        let (key, mut bundle) = pending_fixture();
        for case in 0..17 {
            let mut outcome = interrupted();
            let evidence = &mut outcome["effects"]["evidence"];
            match case {
                0 => evidence["replay_certified"] = json!(true),
                1 => evidence["session_nonce"] = json!("019a7f53-c180-7001-8001-000000000002"),
                2 => evidence["journal_event_cap"] = json!(4096),
                3 => evidence["completed_effect_count"] = json!(0),
                4 => evidence["interrupted_effect_count"] = json!(0),
                5 => evidence["entries"][0]["sequence"] = json!(9),
                6 => evidence["entries"][0]["state"] = json!("interrupted_indeterminate"),
                7 => evidence["entries"][1]["request_hash"] = json!("sha256:bad"),
                8 => evidence["entries"][0]["effect_kind"] = json!("  "),
                9 => evidence["terminal_state"] = json!("completed"),
                10 => evidence["journal_complete"] = json!(false),
                11 => evidence["terminal_state"] = json!("control_indeterminate"),
                12 => evidence["control_trigger"] = json!({"kind":"fleet_drain","detail":"stop"}),
                13 => outcome["process"] = json!("unproven"),
                14 => outcome["kind"] = json!("completed"),
                15 => outcome["process"] = json!("not_spawned"),
                16 => outcome["effects"] = json!({"kind":"unknown"}),
                _ => unreachable!(),
            }
            issue_outcome(&mut bundle, &key, outcome);
            assert_eq!(
                verify_bundle(&bundle, &key).unwrap_err(),
                NativeSessionForensicError::ObservationInvalid,
                "case {case}"
            );
        }
    }

    #[test]
    fn signed_panic_and_terminal_state_contradictions_are_rejected() {
        let (key, mut bundle) = pending_fixture();
        for case in 0..9 {
            let mut outcome = panic_outcome("private");
            match case {
                0 => outcome["kind"] = json!("completed"),
                1 => outcome["process"] = json!("unproven"),
                2 => outcome["panic_evidence"]["panic_message_bytes"] = json!(0),
                3 => outcome["panic_evidence"]["panic_message_truncated"] = json!(true),
                4 => outcome["panic_evidence"]["panic_message_sha256"] = json!("f".repeat(64)),
                5 => {
                    outcome["panic_evidence"]["host_effect_wal"][0]["state"] =
                        json!("interrupted_indeterminate")
                }
                6 => outcome["effects"] = json!({"kind":"no_admitted_host_effects"}),
                7 => outcome["effects"] = json!({"kind":"not_started"}),
                8 => outcome["observed_at"] = json!("invalid"),
                _ => unreachable!(),
            }
            issue_outcome(&mut bundle, &key, outcome);
            assert_eq!(
                verify_bundle(&bundle, &key).unwrap_err(),
                NativeSessionForensicError::ObservationInvalid,
                "case {case}"
            );
        }
    }

    #[test]
    fn no_effects_panic_requires_explicit_absence_of_spawn_authority() {
        let (key, mut bundle) = pending_fixture();
        let mut outcome = panic_outcome("panic before any effect");
        outcome["effects"] = json!({"kind":"no_admitted_host_effects"});
        outcome["panic_evidence"]["host_effect_wal"] = json!([]);
        issue_outcome(&mut bundle, &key, outcome.clone());
        assert!(verify_bundle(&bundle, &key).is_ok());
        let mut admission: Value = serde_json::from_str(&bundle.admission_json).unwrap();
        admission
            .as_object_mut()
            .unwrap()
            .remove("process_spawn_authority_granted");
        bundle.admission_json = admission.to_string();
        issue_admission(&mut bundle, &key);
        issue_outcome(&mut bundle, &key, outcome);
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::ObservationInvalid
        );
    }

    #[test]
    fn duplicates_unknown_fields_null_panic_and_missing_outcome_are_rejected() {
        let (key, mut bundle) = pending_fixture();
        issue_outcome(&mut bundle, &key, interrupted());
        let encoded = serde_json::to_string(&bundle).unwrap();
        let duplicate = encoded.replacen('{', "{\"schema_version\":\"ignored\",", 1);
        assert_eq!(
            verify_native_session_forensics(duplicate.as_bytes(), &key.verifying_key())
                .unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );
        let mut outer = serde_json::to_value(&bundle).unwrap();
        outer.as_object_mut().unwrap().remove("outcome");
        assert_eq!(
            verify_native_session_forensics(
                &serde_json::to_vec(&outer).unwrap(),
                &key.verifying_key()
            )
            .unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );
        for case in 0..6 {
            let mut changed = bundle.clone();
            match case {
                0 => {
                    changed.admission_json =
                        changed
                            .admission_json
                            .replacen('{', "{\"session_nonce\":\"ignored\",", 1)
                }
                1 => {
                    changed.outcome.as_mut().unwrap().payload_json =
                        changed.outcome.as_ref().unwrap().payload_json.replacen(
                            "\"replay_certified\":false",
                            "\"replay_certified\":true,\"replay_certified\":false",
                            1,
                        )
                }
                2 => {
                    let mut out = interrupted();
                    out["panic_evidence"] = Value::Null;
                    issue_outcome(&mut changed, &key, out);
                }
                3 => {
                    let mut out = interrupted();
                    out["effects"]["evidence"]["extra"] = json!(true);
                    issue_outcome(&mut changed, &key, out);
                }
                4 => {
                    let mut out = interrupted();
                    out["effects"]["evidence"]["entries"][0]["extra"] = json!(true);
                    issue_outcome(&mut changed, &key, out);
                }
                5 => {
                    let mut outer = serde_json::to_value(&changed).unwrap();
                    outer["extra"] = json!(true);
                    assert_eq!(
                        verify_native_session_forensics(
                            &serde_json::to_vec(&outer).unwrap(),
                            &key.verifying_key()
                        )
                        .unwrap_err(),
                        NativeSessionForensicError::JsonInvalid
                    );
                    continue;
                }
                _ => unreachable!(),
            }
            assert_eq!(
                verify_bundle(&changed, &key).unwrap_err(),
                NativeSessionForensicError::JsonInvalid,
                "case {case}"
            );
        }
    }

    #[test]
    fn wal_event_budget_accepts_boundary_and_rejects_signed_overflow() {
        let (key, mut bundle) = pending_fixture();
        for (completed, interrupted_count, accepted) in [
            (1024, 0, true),
            (1023, 1, true),
            (1024, 1, false),
            (1025, 0, false),
        ] {
            let mut outcome = interrupted();
            let evidence = &mut outcome["effects"]["evidence"];
            let mut entries = (0..completed)
                .map(|i| wal(i, "provider_returned"))
                .collect::<Vec<_>>();
            if interrupted_count > 0 {
                entries.push(wal(completed, "interrupted_indeterminate"));
            }
            evidence["entries"] = json!(entries);
            evidence["completed_effect_count"] = json!(completed);
            evidence["interrupted_effect_count"] = json!(interrupted_count);
            issue_outcome(&mut bundle, &key, outcome);
            assert_eq!(
                verify_bundle(&bundle, &key).is_ok(),
                accepted,
                "{completed} completed, {interrupted_count} interrupted"
            );
        }
    }

    #[test]
    fn input_component_limits_truncation_and_trailing_data_fail_closed() {
        let (key, bundle) = pending_fixture();
        let root = key.verifying_key();
        let encoded = serde_json::to_vec(&bundle).unwrap();
        for bytes in [
            &encoded[..encoded.len() - 1],
            b"".as_slice(),
            b"{} {}".as_slice(),
        ] {
            assert_eq!(
                verify_native_session_forensics(bytes, &root).unwrap_err(),
                NativeSessionForensicError::JsonInvalid
            );
        }
        assert_eq!(
            verify_native_session_forensics(
                &vec![b' '; MAX_NATIVE_SESSION_FORENSICS_V3_BYTES + 1],
                &root
            )
            .unwrap_err(),
            NativeSessionForensicError::InputTooLarge
        );
        let mut changed = bundle.clone();
        changed.admission_json = " ".repeat(MAX_ADMISSION_BYTES + 1);
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::InputTooLarge
        );
        let mut changed = bundle;
        changed.outcome = Some(NativeSessionForensicOutcome {
            payload_json: " ".repeat(MAX_OUTCOME_PAYLOAD_BYTES + 1),
            signature_hex: "00".repeat(64),
        });
        assert_eq!(
            verify_bundle(&changed, &key).unwrap_err(),
            NativeSessionForensicError::InputTooLarge
        );
    }

    #[test]
    fn signed_bad_admission_identity_and_path_matrix_is_rejected() {
        let (key, bundle) = pending_fixture();
        for case in 0..7 {
            let mut changed = bundle.clone();
            let mut admission: Value = serde_json::from_str(&changed.admission_json).unwrap();
            match case {
                0 => admission["session_nonce"] = json!("00000000-0000-0000-0000-000000000000"),
                1 => admission["entrypoint"] = json!("/removed/project-other/main.js"),
                2 => admission["entrypoint"] = json!("/removed/project/../other.js"),
                3 => admission["identity_capture_path"] = json!("relative.json"),
                4 => admission["fleet_zone_id"] = json!("prod"),
                5 => {
                    admission["control_scopes"] =
                        json!([{"project_root":"/removed/project","admission_generation":1}])
                }
                6 => admission["admitted_at"] = json!("invalid"),
                _ => unreachable!(),
            }
            changed.admission_json = admission.to_string();
            issue_admission(&mut changed, &key);
            assert_eq!(
                verify_bundle(&changed, &key).unwrap_err(),
                NativeSessionForensicError::IdentityInvalid,
                "case {case}"
            );
        }
    }

    #[test]
    fn signed_additional_control_scope_respects_component_bound() {
        let (key, bundle) = pending_fixture();
        for (normal_components, accepted) in [(127, true), (128, false)] {
            let mut changed = bundle.clone();
            let mut admission: Value = serde_json::from_str(&changed.admission_json).unwrap();
            let scope_root = format!("/{}", vec!["scope"; normal_components].join("/"));
            admission["control_scopes"] =
                json!([{"project_root":scope_root,"admission_generation":1}]);
            changed.admission_json = admission.to_string();
            issue_admission(&mut changed, &key);
            assert_eq!(verify_bundle(&changed, &key).is_ok(), accepted);
        }
    }

    fn journal_line(key: &SigningKey, payload: &str) -> String {
        let signature = sign(
            key,
            b"franken-node/native-effect-journal-signature/v1\0",
            payload,
        );
        format!(
            "{{\"payload_json\":{},\"signature_hex\":\"{signature}\"}}",
            serde_json::to_string(payload).unwrap()
        )
    }

    fn journal_hash(line: &str) -> String {
        hex::encode(Sha256::digest(
            [
                b"franken-node/native-effect-journal-record/v1\0".as_slice(),
                &(line.len() as u64).to_be_bytes(),
                line.as_bytes(),
            ]
            .concat(),
        ))
    }

    fn append_journal_event(journal: &mut String, key: &SigningKey, binding: &str, event: Value) {
        let index = journal.lines().count();
        let previous = journal
            .lines()
            .last()
            .map(journal_hash)
            .unwrap_or_else(|| "0".repeat(64));
        let payload = json!({
            "schema_version":"franken-node/native-effect-journal-record/v1",
            "session_nonce":NONCE,
            "product_root_key_id":format!("ed25519:{}", hex::encode(key.verifying_key().as_bytes())),
            "admission_sha256":binding,
            "event_index":index,
            "previous_record_sha256":previous,
            "event":event,
        });
        journal.push_str(&journal_line(key, &payload.to_string()));
        journal.push('\n');
    }

    fn journal_header(key: &SigningKey, binding: &str) -> String {
        let mut journal = String::new();
        append_journal_event(
            &mut journal,
            key,
            binding,
            json!({
                "kind":"header", "scope":"host_io_provider_calls", "event_cap":2048, "byte_cap":4194304,
            }),
        );
        journal
    }

    fn journal_admission(sequence: usize) -> Value {
        json!({"kind":"admitted","sequence":sequence,"effect_kind":"http",
            "request_hash":format!("sha256:{}", "a".repeat(64))})
    }

    fn timeline_fixture(calls: usize) -> (SigningKey, NativeSessionForensicBundle) {
        let (key, mut bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        let mut journal = journal_header(&key, binding);
        for sequence in 0..calls {
            let kind = if sequence == 0 {
                "private/unknown-effect"
            } else {
                "fs_write"
            };
            append_journal_event(
                &mut journal,
                &key,
                binding,
                json!({
                    "kind": "admitted", "sequence": sequence, "effect_kind": kind,
                    "request_hash": format!(
                        "sha256:{}", hex::encode(Sha256::digest(sequence.to_string()))
                    ),
                }),
            );
            if sequence + 1 < calls {
                append_journal_event(
                    &mut journal,
                    &key,
                    binding,
                    json!({"kind": "provider_returned", "sequence": sequence}),
                );
            }
        }
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        bundle.journal_jsonl = Some(journal);
        (key, bundle)
    }

    #[test]
    fn signed_worker_history_requires_ordered_events_and_the_full_provider_tail() {
        let (key, mut bundle) = timeline_fixture(1);
        let pending = verify_bundle(&bundle, &key).unwrap();
        assert!(
            pending
                .worker_audit_gaps()
                .contains(&"missing_signed_outcome")
        );
        let tail = bundle.journal_jsonl.clone().unwrap();
        let binding = bundle.admission_receipt.admission_sha256.clone();
        append_journal_event(
            bundle.journal_jsonl.as_mut().unwrap(),
            &key,
            &binding,
            json!({"kind":"provider_returned", "sequence":0}),
        );
        issue_outcome(
            &mut bundle,
            &key,
            json!({
                "observed_at":"2026-11-14T12:00:01Z", "kind":"control_stopped",
                "process":"worker_reaped", "containment_empty_observed":false,
                "effects":{"kind":"final_ledger_observed","effect_count":1,"allowed_count":1,
                    "denied_count":0,"failed_count":0,"chain_head_hash":format!("sha256:{}", "b".repeat(64)),
                    "ledger_sha256":"c".repeat(64)}
            }),
        );
        let historical = verify_bundle(&bundle, &key).unwrap();
        assert!(
            historical
                .worker_audit_gaps()
                .contains(&"missing_worker_history")
        );
        let mut payload: Value =
            serde_json::from_str(&bundle.outcome.as_ref().unwrap().payload_json).unwrap();
        payload["schema_version"] = json!(WORKER_OUTCOME_RECEIPT_SCHEMA);
        payload["worker_lifecycle"] = json!({
            "supervisor_pid":31, "worker_pid":42, "control_observed_ms":10,
            "reaped_before_control":false, "deadline_observed_ms":null, "cancel_sent_ms":12,
            "forced_cleanup_requested_ms":null, "reaped_ms":17,
            "containment_empty_ms":null, "outcome_observed_ms":20,
            "reconciled_provider_calls":1
        });
        let signed = |value: &Value| {
            let payload_json = value.to_string();
            NativeSessionForensicOutcome {
                signature_hex: sign(&key, OUTCOME_SIGNATURE_DOMAIN, &payload_json),
                payload_json,
            }
        };
        bundle.outcome = Some(signed(&payload));
        let complete = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(complete.worker_lifecycle.unwrap().reaped_ms, Some(17));
        assert!(complete.worker_audit_gaps().is_empty());
        assert!(!complete.historical_completeness && !complete.quiescence_certified);

        let mut race = payload.clone();
        race["worker_lifecycle"]["reaped_before_control"] = json!(true);
        race["worker_lifecycle"]["reaped_ms"] = json!(10);
        race["worker_lifecycle"]["cancel_sent_ms"] = Value::Null;
        let mut raced = bundle.clone();
        raced.outcome = Some(signed(&race));
        let observed = verify_bundle(&raced, &key).unwrap();
        assert!(observed.worker_lifecycle.unwrap().reaped_before_control);
        assert!(observed.worker_audit_gaps().is_empty());

        let mut saturated = payload.clone();
        saturated["worker_lifecycle"]["outcome_observed_ms"] = json!(u32::MAX);
        let mut late = bundle.clone();
        late.outcome = Some(signed(&saturated));
        assert_eq!(
            verify_bundle(&late, &key).unwrap().worker_audit_gaps(),
            ["worker_clock_saturated"]
        );
        let mut missing = payload.clone();
        missing["worker_lifecycle"]
            .as_object_mut()
            .unwrap()
            .remove("reaped_ms");
        let mut incomplete = bundle.clone();
        incomplete.outcome = Some(signed(&missing));
        assert_eq!(
            verify_bundle(&incomplete, &key).unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );

        for (field, invalid) in [
            ("supervisor_pid", json!(42)),
            ("worker_pid", json!(0)),
            ("reaped_before_control", json!(true)),
            ("cancel_sent_ms", json!(8)),
            ("deadline_observed_ms", json!(11)),
            ("reaped_ms", Value::Null),
            ("reaped_ms", json!(11)),
            ("forced_cleanup_requested_ms", json!(18)),
            ("forced_cleanup_requested_ms", json!(15)),
            ("containment_empty_ms", json!(19)),
            ("outcome_observed_ms", json!(16)),
            ("reconciled_provider_calls", json!(1025)),
        ] {
            let mut changed = payload.clone();
            changed["worker_lifecycle"][field] = invalid;
            let mut bad = bundle.clone();
            bad.outcome = Some(signed(&changed));
            assert_eq!(
                verify_bundle(&bad, &key).unwrap_err(),
                NativeSessionForensicError::ObservationInvalid,
                "{field}"
            );
        }
        let mut bad = bundle.clone();
        let mut contradiction = payload.clone();
        contradiction["outcome"]["kind"] = json!("completed");
        bad.outcome = Some(signed(&contradiction));
        assert_eq!(
            verify_bundle(&bad, &key).unwrap_err(),
            NativeSessionForensicError::ObservationInvalid
        );
        let mut other = payload.clone();
        other["session_nonce"] = json!("019a7f53-c180-7001-8001-000000000002");
        bad.outcome = Some(signed(&other));
        assert_eq!(
            verify_bundle(&bad, &key).unwrap_err(),
            NativeSessionForensicError::IdentityInvalid
        );
        let mut bad = bundle.clone();
        let mut changed = payload.clone();
        changed["worker_lifecycle"]["worker_pid"] = json!(43);
        bad.outcome.as_mut().unwrap().payload_json = changed.to_string();
        assert_eq!(
            verify_bundle(&bad, &key).unwrap_err(),
            NativeSessionForensicError::OutcomeSignatureInvalid
        );

        // Even a valid, newline-aligned prefix cannot satisfy the signed count.
        for (journal, gap) in [
            (tail, "outstanding_provider_calls"),
            (
                journal_header(&key, &binding),
                "provider_history_length_mismatch",
            ),
            (
                format!("{}{{", bundle.journal_jsonl.as_ref().unwrap()),
                "partial_provider_record",
            ),
        ] {
            let mut partial = bundle.clone();
            partial.journal_jsonl = Some(journal);
            let verified = verify_bundle(&partial, &key).unwrap();
            assert!(verified.worker_audit_gaps().contains(&gap), "{gap}");
        }
    }

    #[test]
    fn forensic_timeline_pages_preserve_call_identity_and_indeterminate_tail() {
        let (key, bundle) = timeline_fixture(33);
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = NativeSessionExpectedIdentity {
            session_nonce: NONCE.into(),
            admission_sha256: bundle.admission_receipt.admission_sha256.clone(),
        };
        let baseline = verify_bundle(&bundle, &key).unwrap();
        assert!(
            serde_json::to_value(&baseline)
                .unwrap()
                .get("timeline_page")
                .is_none()
        );
        let mut verified = inspect_native_session_forensics(
            &bytes,
            &key.verifying_key(),
            Some(&expected),
            None,
            std::num::NonZeroUsize::new(1),
        )
        .unwrap();
        let page = verified.timeline_page.take().unwrap();
        assert_eq!(verified, baseline);
        assert_eq!(page.scope, "authenticated_host_io_provider_calls");
        assert_eq!(page.first_sequence, 1);
        assert_eq!(page.next_sequence, Some(33));
        assert_eq!(page.total_calls, 33);
        assert_eq!(page.events.len(), 32);
        assert_eq!(
            page.journal_head_sha256,
            baseline.durable_journal.unwrap().head_record_sha256
        );
        for (index, event) in page.events.iter().enumerate() {
            assert_eq!(event.sequence_number, index + 1);
            assert_eq!(event.provider_sequence, index as u64);
            assert_eq!(
                event.request_hash,
                format!("sha256:{}", hex::encode(Sha256::digest(index.to_string())))
            );
            assert_eq!(event.state, "provider_returned");
        }
        assert_eq!(page.events[0].effect_kind, None);
        assert_eq!(
            page.events[0].effect_kind_sha256,
            hex::encode(Sha256::digest(b"private/unknown-effect"))
        );
        assert_eq!(page.events[1].effect_kind, Some("fs_write"));
        assert!(!serde_json::to_string(&page).unwrap().contains("private"));
        let tail = inspect_native_session_forensics(
            &bytes,
            &key.verifying_key(),
            Some(&expected),
            None,
            std::num::NonZeroUsize::new(33),
        )
        .unwrap()
        .timeline_page
        .unwrap();
        assert_eq!(tail.events.len(), 1);
        assert_eq!(tail.events[0].sequence_number, 33);
        assert_eq!(tail.events[0].provider_sequence, 32);
        assert_eq!(tail.events[0].state, "interrupted_indeterminate");
        assert_eq!(tail.next_sequence, None);
        for cursor in [34, usize::MAX] {
            assert_eq!(
                inspect_native_session_forensics(
                    &bytes,
                    &key.verifying_key(),
                    Some(&expected),
                    None,
                    std::num::NonZeroUsize::new(cursor),
                )
                .unwrap_err(),
                NativeSessionForensicError::TimelineSequenceOutOfRange
            );
        }
    }

    #[test]
    fn forensic_timeline_authenticates_off_page_records_pins_and_outcomes() {
        let (key, bundle) = timeline_fixture(33);
        let inspect = |candidate: &NativeSessionForensicBundle| {
            inspect_native_session_forensics(
                &serde_json::to_vec(candidate).unwrap(),
                &key.verifying_key(),
                None,
                None,
                std::num::NonZeroUsize::new(1),
            )
        };
        let wrong = NativeSessionExpectedIdentity {
            session_nonce: NONCE.into(),
            admission_sha256: "b".repeat(64),
        };
        assert_eq!(
            inspect_native_session_forensics(
                &serde_json::to_vec(&bundle).unwrap(),
                &key.verifying_key(),
                Some(&wrong),
                None,
                std::num::NonZeroUsize::new(1),
            )
            .unwrap_err(),
            NativeSessionForensicError::ExpectedIdentityMismatch
        );

        // A signed row beyond the requested first page is still mandatory.
        let mut changed = bundle.clone();
        let journal = changed.journal_jsonl.as_mut().unwrap();
        let last = journal[..journal.len() - 1].rfind('\n').unwrap() + 1;
        let mut record: Value = serde_json::from_str(&journal[last..]).unwrap();
        record["signature_hex"] = json!("00".repeat(64));
        journal.replace_range(last.., &format!("{record}\n"));
        assert_eq!(
            inspect(&changed).unwrap_err(),
            NativeSessionForensicError::JournalSignatureInvalid
        );

        // The page cannot bypass either a contradictory or unauthentic outcome.
        let mut changed = bundle.clone();
        issue_outcome(
            &mut changed,
            &key,
            json!({
                "observed_at": "2026-11-14T12:00:01Z", "kind": "panicked",
                "process": "worker_reaped", "containment_empty_observed": false,
                "effects": {"kind": "no_admitted_host_effects"},
            }),
        );
        assert_eq!(
            inspect(&changed).unwrap_err(),
            NativeSessionForensicError::JournalInvalid
        );
        changed.outcome.as_mut().unwrap().signature_hex = "00".repeat(64);
        assert_eq!(
            inspect(&changed).unwrap_err(),
            NativeSessionForensicError::OutcomeSignatureInvalid
        );
    }

    #[test]
    fn forensic_timeline_distinguishes_missing_empty_and_torn_journals() {
        let (key, missing) = pending_fixture();
        let inspect = |candidate: &NativeSessionForensicBundle| {
            inspect_native_session_forensics(
                &serde_json::to_vec(candidate).unwrap(),
                &key.verifying_key(),
                None,
                None,
                std::num::NonZeroUsize::new(1),
            )
        };
        assert_eq!(
            inspect(&missing).unwrap_err(),
            NativeSessionForensicError::JournalMissing
        );
        let (_, empty) = timeline_fixture(0);
        let page = inspect(&empty).unwrap().timeline_page.unwrap();
        assert!(page.events.is_empty());
        assert_eq!(page.total_calls, 0);
        assert_eq!(page.next_sequence, None);

        let (_, mut torn) = timeline_fixture(1);
        let binding = torn.admission_receipt.admission_sha256.clone();
        let journal = torn.journal_jsonl.as_mut().unwrap();
        let head = journal_hash(journal.lines().last().unwrap());
        append_journal_event(
            journal,
            &key,
            &binding,
            json!({"kind": "provider_returned", "sequence": 0}),
        );
        journal.pop();
        let verified = inspect(&torn).unwrap();
        assert!(verified.durable_journal.unwrap().trailing_partial_record);
        let page = verified.timeline_page.unwrap();
        assert_eq!(page.journal_head_sha256, head);
        assert_eq!(page.events[0].state, "interrupted_indeterminate");
    }

    #[test]
    fn durable_journal_preserves_admission_without_claiming_provider_execution_or_completion() {
        let (key, mut bundle) = pending_fixture();
        let binding = bundle.admission_receipt.admission_sha256.clone();
        let mut journal = journal_header(&key, &binding);
        append_journal_event(&mut journal, &key, &binding, journal_admission(0));
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        bundle.journal_jsonl = Some(journal.clone());
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.schema_version, NATIVE_SESSION_FORENSICS_V2_SCHEMA);
        assert_eq!(verified.outcome_kind, "pending");
        assert_eq!(verified.process_observation, None);
        assert_eq!(verified.completed_provider_calls, None);
        assert_eq!(verified.indeterminate_provider_calls, None);
        let prefix = verified.durable_journal.unwrap();
        assert_eq!(prefix.record_count, 2);
        assert_eq!(prefix.admitted_provider_calls, 1);
        assert_eq!(prefix.returned_provider_calls, 0);
        assert_eq!(prefix.indeterminate_provider_calls, 1);
        assert!(!prefix.trailing_partial_record);
        assert!(
            !prefix.replay_certified
                && !prefix.quiescence_certified
                && !prefix.historical_completeness
        );
        assert_eq!(
            prefix.head_record_sha256,
            journal_hash(journal.lines().last().unwrap())
        );
        // Cancellation after durable admission but before the provider starts
        // has precisely this prefix: no return or zero-effects claim is added.
        assert_eq!(prefix.scope, "host_io_provider_calls");
        append_journal_event(
            &mut journal,
            &key,
            &binding,
            json!({"kind":"provider_returned","sequence":0}),
        );
        append_journal_event(&mut journal, &key, &binding, journal_admission(1));
        let prefix = verify_native_session_effect_journal(
            journal.as_bytes(),
            &key.verifying_key(),
            NONCE,
            &binding,
        )
        .unwrap();
        assert_eq!(prefix.event_count, 3);
        assert_eq!(prefix.returned_provider_calls, 1);
        assert_eq!(prefix.indeterminate_provider_calls, 1);
    }

    #[test]
    fn durable_journal_torn_tail_needs_verified_header_and_never_hides_complete_corruption() {
        let (key, bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        let header = journal_header(&key, binding);
        let mut complete = header.clone();
        append_journal_event(&mut complete, &key, binding, journal_admission(0));
        let suffix = &complete[header.len()..];
        // Exercise every byte boundary in a genuine signed admission record.
        for length in 1..suffix.len() {
            let mut torn = header.as_bytes().to_vec();
            torn.extend_from_slice(&suffix.as_bytes()[..length]);
            let verified =
                verify_native_session_effect_journal(&torn, &key.verifying_key(), NONCE, binding)
                    .unwrap();
            assert!(verified.trailing_partial_record, "tail length {length}");
            assert_eq!(verified.event_count, 0);
            assert_eq!(verified.admitted_provider_calls, 0);
        }
        for invalid in [
            b"".as_slice(),
            b"{partial".as_slice(),
            header.trim_end().as_bytes(),
        ] {
            assert!(
                verify_native_session_effect_journal(invalid, &key.verifying_key(), NONCE, binding)
                    .is_err()
            );
        }
        for suffix in [b"{partial\n".as_slice(), b"{}\n", b"\n", b"\xff\n"] {
            let mut invalid = header.as_bytes().to_vec();
            invalid.extend_from_slice(suffix);
            assert!(
                verify_native_session_effect_journal(
                    &invalid,
                    &key.verifying_key(),
                    NONCE,
                    binding
                )
                .is_err()
            );
        }
        let mut invalid_header: Value = serde_json::from_str(header.trim_end()).unwrap();
        invalid_header["signature_hex"] = json!("00".repeat(64));
        let invalid = format!("{invalid_header}\n{{partial");
        assert_eq!(
            verify_native_session_effect_journal(
                invalid.as_bytes(),
                &key.verifying_key(),
                NONCE,
                binding
            )
            .unwrap_err(),
            NativeSessionForensicError::JournalSignatureInvalid
        );
    }

    #[test]
    fn durable_journal_authenticates_every_record_binding_and_original_bytes() {
        let (key, bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        let mut journal = journal_header(&key, binding);
        append_journal_event(&mut journal, &key, binding, journal_admission(0));
        let root = key.verifying_key();
        assert!(
            verify_native_session_effect_journal(
                journal.as_bytes(),
                &SigningKey::from_bytes(&[43; 32]).verifying_key(),
                NONCE,
                binding
            )
            .is_err()
        );
        assert!(
            verify_native_session_effect_journal(
                journal.as_bytes(),
                &root,
                "019a7f53-c180-7001-8001-000000000002",
                binding
            )
            .is_err()
        );
        assert!(
            verify_native_session_effect_journal(journal.as_bytes(), &root, NONCE, &"b".repeat(64))
                .is_err()
        );
        let lines = journal.lines().collect::<Vec<_>>();
        let reordered = format!("{}\n{}\n", lines[1], lines[0]);
        let omitted = format!("{}\n", lines[1]);
        let duplicated = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[1]);
        // Altering only the outer envelope spelling changes the chained hash.
        let respelled = format!(" {}\n{}\n", lines[0], lines[1]);
        for invalid in [reordered, omitted, duplicated, respelled] {
            assert_eq!(
                verify_native_session_effect_journal(invalid.as_bytes(), &root, NONCE, binding)
                    .unwrap_err(),
                NativeSessionForensicError::JournalInvalid
            );
        }
        for (field, value) in [
            (
                "session_nonce",
                json!("019a7f53-c180-7001-8001-000000000002"),
            ),
            ("admission_sha256", json!("b".repeat(64))),
            ("event_index", json!(9)),
            ("previous_record_sha256", json!("f".repeat(64))),
        ] {
            let envelope: Value = serde_json::from_str(lines[1]).unwrap();
            let mut payload: Value =
                serde_json::from_str(envelope["payload_json"].as_str().unwrap()).unwrap();
            payload[field] = value;
            let invalid = format!(
                "{}\n{}\n",
                lines[0],
                journal_line(&key, &payload.to_string())
            );
            assert!(
                verify_native_session_effect_journal(invalid.as_bytes(), &root, NONCE, binding)
                    .is_err(),
                "signed {field}"
            );
        }
        let mut envelope: Value = serde_json::from_str(lines[1]).unwrap();
        envelope["payload_json"] =
            json!(format!("{} ", envelope["payload_json"].as_str().unwrap()));
        let tampered = format!("{}\n{envelope}\n", lines[0]);
        assert_eq!(
            verify_native_session_effect_journal(tampered.as_bytes(), &root, NONCE, binding)
                .unwrap_err(),
            NativeSessionForensicError::JournalSignatureInvalid
        );
    }

    #[test]
    fn durable_journal_rejects_signed_impossible_protocol_states() {
        let (key, bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        for case in 0..10 {
            let mut journal = journal_header(&key, binding);
            match case {
                0 => append_journal_event(
                    &mut journal,
                    &key,
                    binding,
                    json!({"kind":"provider_returned","sequence":0}),
                ),
                1 => append_journal_event(&mut journal, &key, binding, journal_admission(1)),
                2 => {
                    append_journal_event(&mut journal, &key, binding, journal_admission(0));
                    append_journal_event(&mut journal, &key, binding, journal_admission(1));
                }
                3 => {
                    append_journal_event(&mut journal, &key, binding, journal_admission(0));
                    append_journal_event(
                        &mut journal,
                        &key,
                        binding,
                        json!({"kind":"provider_returned","sequence":1}),
                    );
                }
                4 | 5 => {
                    let mut event = journal_admission(0);
                    event[if case == 4 {
                        "effect_kind"
                    } else {
                        "request_hash"
                    }] = json!("");
                    append_journal_event(&mut journal, &key, binding, event);
                }
                6 => append_journal_event(
                    &mut journal,
                    &key,
                    binding,
                    json!({"kind":"header","scope":"host_io_provider_calls","event_cap":2048,"byte_cap":4194304}),
                ),
                7..=9 => {
                    journal.clear();
                    let mut header = json!({"kind":"header","scope":"host_io_provider_calls","event_cap":2048,"byte_cap":4194304});
                    header[match case {
                        7 => "scope",
                        8 => "event_cap",
                        _ => "byte_cap",
                    }] = if case == 7 {
                        json!("all_guest_effects")
                    } else {
                        json!(4096)
                    };
                    append_journal_event(&mut journal, &key, binding, header);
                }
                _ => unreachable!(),
            }
            assert_eq!(
                verify_native_session_effect_journal(
                    journal.as_bytes(),
                    &key.verifying_key(),
                    NONCE,
                    binding
                )
                .unwrap_err(),
                NativeSessionForensicError::JournalInvalid,
                "case {case}"
            );
        }
    }

    #[test]
    fn durable_journal_rejects_duplicate_keys_unknown_fields_and_byte_caps() {
        let (key, bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        let header = journal_header(&key, binding);
        let envelope: Value = serde_json::from_str(header.trim_end()).unwrap();
        let payload = envelope["payload_json"].as_str().unwrap();
        for bad_payload in [
            payload.replacen('{', "{\"session_nonce\":\"ignored\",", 1),
            payload.replacen(
                "\"event_cap\":2048",
                "\"event_cap\":2048,\"event_\\u0063ap\":2048",
                1,
            ),
            payload.replacen('{', "{\"unknown\":true,", 1),
            payload.replacen("\"scope\":", "\"unknown\":true,\"scope\":", 1),
        ] {
            let bad = format!("{}\n", journal_line(&key, &bad_payload));
            assert_eq!(
                verify_native_session_effect_journal(
                    bad.as_bytes(),
                    &key.verifying_key(),
                    NONCE,
                    binding
                )
                .unwrap_err(),
                NativeSessionForensicError::JsonInvalid
            );
        }
        let duplicate_outer = header.replacen('{', "{\"signature_hex\":\"ignored\",", 1);
        assert_eq!(
            verify_native_session_effect_journal(
                duplicate_outer.as_bytes(),
                &key.verifying_key(),
                NONCE,
                binding
            )
            .unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );
        for bad in [
            vec![b' '; MAX_NATIVE_SESSION_EFFECT_JOURNAL_BYTES + 1],
            format!(
                "{header}{}",
                "x".repeat(MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES + 1)
            )
            .into_bytes(),
        ] {
            assert_eq!(
                verify_native_session_effect_journal(&bad, &key.verifying_key(), NONCE, binding)
                    .unwrap_err(),
                NativeSessionForensicError::InputTooLarge
            );
        }
    }

    #[test]
    fn forensic_versions_require_journal_attachment_and_keep_distinct_byte_limits() {
        let (key, mut bundle) = pending_fixture();
        let mut explicit_null = serde_json::to_value(&bundle).unwrap();
        explicit_null["journal_jsonl"] = Value::Null;
        assert_eq!(
            verify_native_session_forensics(
                &serde_json::to_vec(&explicit_null).unwrap(),
                &key.verifying_key()
            )
            .unwrap_err(),
            NativeSessionForensicError::JsonInvalid
        );
        let journal = journal_header(&key, &bundle.admission_receipt.admission_sha256);
        bundle.journal_jsonl = Some(journal);
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::SchemaUnsupported
        );
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        assert!(verify_bundle(&bundle, &key).is_ok());
        let mut v2 = serde_json::to_vec(&bundle).unwrap();
        v2.resize(MAX_NATIVE_SESSION_FORENSICS_BYTES + 1, b' ');
        assert!(verify_native_session_forensics(&v2, &key.verifying_key()).is_ok());
        v2.resize(MAX_NATIVE_SESSION_FORENSICS_V2_BYTES + 1, b' ');
        assert_eq!(
            verify_native_session_forensics(&v2, &key.verifying_key()).unwrap_err(),
            NativeSessionForensicError::InputTooLarge
        );
        bundle.journal_jsonl = None;
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::SchemaUnsupported
        );
        bundle.schema_version = NATIVE_SESSION_FORENSICS_SCHEMA.into();
        let mut v1 = serde_json::to_vec(&bundle).unwrap();
        v1.resize(MAX_NATIVE_SESSION_FORENSICS_BYTES + 1, b' ');
        assert_eq!(
            verify_native_session_forensics(&v1, &key.verifying_key()).unwrap_err(),
            NativeSessionForensicError::InputTooLarge
        );
    }

    #[test]
    fn durable_journal_accepts_record_and_event_boundaries_and_rejects_overflow() {
        let (key, bundle) = pending_fixture();
        let binding = &bundle.admission_receipt.admission_sha256;
        let header = journal_header(&key, binding);
        let line = header.trim_end_matches('\n');
        for (extra, accepted) in [(0, true), (1, false)] {
            let bounded = format!(
                "{}{line}\n",
                " ".repeat(MAX_NATIVE_SESSION_EFFECT_JOURNAL_RECORD_BYTES - line.len() + extra)
            );
            assert_eq!(
                verify_native_session_effect_journal(
                    bounded.as_bytes(),
                    &key.verifying_key(),
                    NONCE,
                    binding
                )
                .is_ok(),
                accepted
            );
        }
        let mut journal = header;
        for sequence in 0..1024 {
            append_journal_event(&mut journal, &key, binding, journal_admission(sequence));
            append_journal_event(
                &mut journal,
                &key,
                binding,
                json!({"kind":"provider_returned","sequence":sequence}),
            );
        }
        let verified = verify_native_session_effect_journal(
            journal.as_bytes(),
            &key.verifying_key(),
            NONCE,
            binding,
        )
        .unwrap();
        assert_eq!(verified.record_count, 2049);
        assert_eq!(verified.event_count, 2048);
        assert_eq!(verified.returned_provider_calls, 1024);
        append_journal_event(&mut journal, &key, binding, journal_admission(1024));
        assert_eq!(
            verify_native_session_effect_journal(
                journal.as_bytes(),
                &key.verifying_key(),
                NONCE,
                binding
            )
            .unwrap_err(),
            NativeSessionForensicError::JournalInvalid
        );
    }

    #[test]
    fn forensic_journal_rejects_contradictions_with_complete_signed_outcome_wal() {
        let (key, mut bundle) = pending_fixture();
        let binding = bundle.admission_receipt.admission_sha256.clone();
        let mut journal = journal_header(&key, &binding);
        append_journal_event(&mut journal, &key, &binding, journal_admission(0));
        append_journal_event(
            &mut journal,
            &key,
            &binding,
            json!({"kind":"provider_returned","sequence":0}),
        );
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        bundle.journal_jsonl = Some(journal.clone());
        issue_outcome(&mut bundle, &key, panic_outcome("private panic"));
        assert!(verify_bundle(&bundle, &key).is_ok());
        for case in 0..4 {
            let mut outcome = panic_outcome("private panic");
            match case {
                0 => {
                    outcome["panic_evidence"]["host_effect_wal"][0]["request_hash"] =
                        json!(format!("sha256:{}", "b".repeat(64)))
                }
                1 => outcome["panic_evidence"]["host_effect_wal"] = json!([]),
                2 => {
                    outcome["effects"] = json!({"kind":"no_admitted_host_effects"});
                    outcome["panic_evidence"]["host_effect_wal"] = json!([]);
                }
                3 => {
                    outcome = json!({"observed_at":"2026-11-14T12:00:01Z","kind":"supervision_incomplete","process":"not_spawned","containment_empty_observed":false,"effects":{"kind":"not_started"}})
                }
                _ => unreachable!(),
            }
            issue_outcome(&mut bundle, &key, outcome);
            assert_eq!(
                verify_bundle(&bundle, &key).unwrap_err(),
                NativeSessionForensicError::JournalInvalid,
                "case {case}"
            );
        }
        append_journal_event(&mut journal, &key, &binding, journal_admission(1));
        bundle.journal_jsonl = Some(journal.clone());
        issue_outcome(&mut bundle, &key, interrupted());
        assert!(verify_bundle(&bundle, &key).is_ok());
        let mut shorter = interrupted();
        shorter["effects"]["evidence"]["entries"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        shorter["effects"]["evidence"]["interrupted_effect_count"] = json!(0);
        issue_outcome(&mut bundle, &key, shorter);
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::JournalInvalid
        );
        append_journal_event(
            &mut journal,
            &key,
            &binding,
            json!({"kind":"provider_returned","sequence":1}),
        );
        bundle.journal_jsonl = Some(journal);
        issue_outcome(&mut bundle, &key, interrupted());
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::JournalInvalid
        );
    }

    #[test]
    fn forensic_journal_allows_later_prefix_after_incomplete_or_unknown_outcome() {
        let (key, mut bundle) = pending_fixture();
        let binding = bundle.admission_receipt.admission_sha256.clone();
        let mut journal = journal_header(&key, &binding);
        for sequence in 0..2 {
            append_journal_event(&mut journal, &key, &binding, journal_admission(sequence));
            append_journal_event(
                &mut journal,
                &key,
                &binding,
                json!({"kind":"provider_returned","sequence":sequence}),
            );
        }
        bundle.schema_version = NATIVE_SESSION_FORENSICS_V2_SCHEMA.into();
        bundle.journal_jsonl = Some(journal);
        let mut incomplete = interrupted();
        incomplete["effects"]["evidence"]["journal_complete"] = json!(false);
        incomplete["effects"]["evidence"]["protocol_error"] =
            json!("response drain ended before the journal append finished");
        issue_outcome(&mut bundle, &key, incomplete.clone());
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.indeterminate_provider_calls, Some(1));
        assert_eq!(verified.durable_journal.unwrap().returned_provider_calls, 2);
        let mut conflict = incomplete.clone();
        conflict["effects"]["evidence"]["entries"][0]["request_hash"] =
            json!(format!("sha256:{}", "b".repeat(64)));
        issue_outcome(&mut bundle, &key, conflict);
        assert_eq!(
            verify_bundle(&bundle, &key).unwrap_err(),
            NativeSessionForensicError::JournalInvalid
        );
        incomplete["effects"]["evidence"]["entries"] = json!([]);
        incomplete["effects"]["evidence"]["completed_effect_count"] = json!(0);
        incomplete["effects"]["evidence"]["interrupted_effect_count"] = json!(0);
        issue_outcome(&mut bundle, &key, incomplete);
        assert!(verify_bundle(&bundle, &key).is_ok());
        issue_outcome(
            &mut bundle,
            &key,
            json!({"observed_at":"2026-11-14T12:00:01Z","kind":"supervision_incomplete","process":"unproven","containment_empty_observed":false,"effects":{"kind":"unknown"}}),
        );
        let verified = verify_bundle(&bundle, &key).unwrap();
        assert_eq!(verified.completed_provider_calls, None);
        assert_eq!(verified.durable_journal.unwrap().returned_provider_calls, 2);
        assert!(!verified.replay_certified && !verified.quiescence_certified);
    }
}
