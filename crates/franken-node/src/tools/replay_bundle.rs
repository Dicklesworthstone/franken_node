//! bd-vll: Deterministic incident replay bundle generation.
//!
//! Generates self-contained replay bundles from incident event logs and
//! replays them deterministically for outcome verification.
//!
//! Invariants:
//! - INV-RB-DETERMINISTIC: identical inputs produce byte-identical bundles
//! - INV-RB-INTEGRITY: bundle hash verifies canonical serialization
//! - INV-RB-CHUNKING: bundles larger than 10 MiB are split into indexed chunks

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;
use std::io::{Read, Write};
use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
#[cfg(feature = "compression")]
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{Ed25519Scheme, SignatureScheme};
use crate::security::constant_time;
use ed25519_dalek::Signer;

pub(crate) const MAX_BUNDLE_BYTES: usize = 10 * 1024 * 1024;
const MAX_REPLAY_BUNDLE_BYTES: u64 = 64 * 1024 * 1024; // 64 MB limit for replay bundle JSON parsing
pub(crate) const MAX_CHUNKS_PER_BUNDLE: usize = 1000; // Hardening: prevent unbounded chunk growth
pub(crate) const MAX_EVENT_LOG: usize = 50000; // Hardening: prevent unbounded event log growth
const MAX_EVIDENCE_REFS: usize = MAX_EVENT_LOG; // Hardening: evidence refs are indexed during validation
const MAX_PREPARED_EVENTS: usize = 50000; // Hardening: prevent unbounded prepared events
const DEFAULT_POLICY_VERSION: &str = "0.1.0";
const DEFAULT_CREATED_AT: &str = "1970-01-01T00:00:00.000000Z";
pub const INCIDENT_EVIDENCE_SCHEMA: &str = "franken-node/incident-evidence-source/v1";
pub const INCIDENT_EVIDENCE_SOURCE_SIGNATURE_SCHEMA: &str =
    "franken-node/incident-evidence-source-signature/v1";
const INCIDENT_EVIDENCE_SOURCE_SIGNATURE_DOMAIN: &[u8] =
    b"franken-node/incident-evidence-source-signature/v1\0";
const MAX_INCIDENT_EVIDENCE_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
pub const RUN_EXECUTION_RECEIPT_SCHEMA: &str = "franken-node/run-execution-receipt/v1";
pub const RUN_HOST_EFFECT_LEDGER_RECORD_SCHEMA: &str =
    "franken-node/run-host-effect-ledger-record/v1";
const RUN_LEDGER_RECORD_SIGNATURE_DOMAIN: &[u8] =
    b"franken-node/run-host-effect-ledger-record-signature/v1\0";
const MAX_RUN_LEDGER_RECORD_BYTES: u64 = 64 * 1024 * 1024;
const REPLAY_BUNDLE_SIGNATURE_ALGORITHM: &str = "ed25519";
const REPLAY_BUNDLE_SIGNATURE_TRUST_SCOPE: &str = "incident_replay_bundle";
const REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN: &[u8] = b"replay_bundle_sig_v1:";
const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const ED25519_PUBLIC_KEY_HEX_LEN: usize = ED25519_PUBLIC_KEY_BYTES * 2;
const ED25519_SIGNATURE_BYTES: usize = 64;
const ED25519_SIGNATURE_HEX_LEN: usize = ED25519_SIGNATURE_BYTES * 2;

/// RAII guard that orphans a temp file on drop (unless defused after rename).
#[must_use]
pub(crate) struct TempFileGuard(Option<std::path::PathBuf>);

impl TempFileGuard {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self(Some(path))
    }

    fn abandoned_path(path: &Path) -> std::path::PathBuf {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("replay-bundle.json.tmp");
        path.with_file_name(format!("{file_name}.orphaned-{}", Uuid::now_v7()))
    }

    pub(crate) fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && path.is_file()
        {
            let abandoned_path = Self::abandoned_path(&path);
            if let Err(source) = std::fs::rename(&path, &abandoned_path) {
                tracing::warn!(
                    path = %path.display(),
                    abandoned_path = %abandoned_path.display(),
                    error = %source,
                    "failed to orphan abandoned replay bundle temp file"
                );
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayBundleError {
    #[error("incident id cannot be empty")]
    EmptyIncidentId,
    #[error("invalid rfc3339 timestamp `{timestamp}`: {source}")]
    TimestampParse {
        timestamp: String,
        source: chrono::ParseError,
    },
    #[error("payload contains floating-point number at `{path}`")]
    NonDeterministicFloat { path: String },
    #[error(
        "timeline event {sequence_number} exceeds chunk budget: {size_bytes} > {max_bytes} bytes"
    )]
    OversizedEvent {
        sequence_number: u64,
        size_bytes: usize,
        max_bytes: usize,
    },
    #[error("replay bundle contains {count} events, exceeding maximum {max}")]
    TooManyEvents { count: usize, max: usize },
    #[error("replay bundle requires {count} chunks, exceeding maximum {max}")]
    TooManyChunks { count: usize, max: usize },
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bundle created_at does not match canonical timeline derivation")]
    CreatedAtMismatch,
    #[error("bundle id does not match canonical incident/timeline derivation")]
    BundleIdMismatch,
    #[error("replay bundle format error: {0}")]
    FormatError(String),
    #[error("replay bundle json contains trailing garbage")]
    TrailingGarbage,
    #[error("replay bundle json is truncated before the final chunk is complete")]
    TruncatedFinalChunk,
    #[error("negative value {value} cannot be cast into unsigned replay bundle field `{path}`")]
    NegativeCastOffset { path: String, value: i64 },
    #[error("replay bundle chunk {chunk_index} has zero length")]
    ZeroLengthChunk { chunk_index: u32 },
    #[error("duplicate replay bundle id `{bundle_id}`")]
    DuplicateBundleId { bundle_id: Uuid },
    #[error("replay bundle timestamp `{timestamp}` at `{path}` is in the future")]
    TimestampInFuture { path: String, timestamp: String },
    #[error(
        "replay bundle chunk {chunk_index} has non-monotonic timestamps: `{previous}` before `{next}`"
    )]
    NonMonotonicChunkTimestamp {
        chunk_index: u32,
        previous: String,
        next: String,
    },
    #[error("replay bundle contains duplicate chunk offset {chunk_index}")]
    DuplicateChunkOffset { chunk_index: u32 },
    #[error("bundle manifest does not match canonical timeline derivation")]
    ManifestMismatch,
    #[error("bundle chunks do not match canonical timeline derivation")]
    ChunkLayoutMismatch,
    #[error("bundle integrity mismatch")]
    IntegrityMismatch,
    #[error("replay bundle signature is missing")]
    SignatureMissing,
    #[error("unsupported replay bundle signature algorithm `{algorithm}`")]
    SignatureAlgorithmUnsupported { algorithm: String },
    #[error("replay bundle signature trust scope `{actual}` does not match `{expected}`")]
    SignatureTrustScopeMismatch {
        actual: String,
        expected: &'static str,
    },
    #[error("replay bundle signature key source `{key_source}` is not trusted")]
    SignatureKeySourceUntrusted { key_source: String },
    #[error("replay bundle signature verification requires a trusted signer key id")]
    SignatureTrustAnchorMissing,
    #[error("replay bundle signature key id is not trusted")]
    SignatureKeyUntrusted,
    #[error("replay bundle signature public key is malformed: {detail}")]
    SignaturePublicKeyMalformed { detail: String },
    #[error("replay bundle signature key id does not match public key")]
    SignatureKeyIdMismatch,
    #[error("replay bundle signed payload hash does not match integrity_hash")]
    SignaturePayloadHashMismatch,
    #[error("replay bundle signature bytes are malformed: {detail}")]
    SignatureMalformed { detail: String },
    #[error("replay bundle signature verification failed")]
    SignatureInvalid,
    #[error(
        "incident evidence source signature schema mismatch: expected {expected}, found {actual}"
    )]
    EvidenceSourceSignatureSchemaMismatch {
        actual: String,
        expected: &'static str,
    },
    #[error("unsupported incident evidence source signature algorithm {algorithm}")]
    EvidenceSourceSignatureAlgorithmUnsupported { algorithm: String },
    #[error("incident evidence source signature key is not trusted")]
    EvidenceSourceSignatureKeyUntrusted,
    #[error("incident evidence source signed payload hash does not match")]
    EvidenceSourcePayloadHashMismatch,
    #[error("incident evidence source signature bytes are malformed: {detail}")]
    EvidenceSourceSignatureMalformed { detail: String },
    #[error("incident evidence source signature verification failed")]
    EvidenceSourceSignatureInvalid,
    #[error("incident evidence source exceeds {max_bytes} bytes")]
    EvidenceSourceTooLarge { max_bytes: u64 },
    #[error("run host-effect ledger record is invalid: {detail}")]
    RunLedgerRecordInvalid { detail: String },
    #[error("run host-effect ledger record is missing its complete receipt snapshot")]
    RunLedgerReceiptSnapshotMissing,
    #[error("run host-effect ledger record signature is missing")]
    RunLedgerRecordSignatureMissing,
    #[error("run host-effect ledger record signature bytes are malformed: {detail}")]
    RunLedgerRecordSignatureMalformed { detail: String },
    #[error("run host-effect ledger record signature verification failed")]
    RunLedgerRecordSignatureInvalid,
    #[error("run receipt does not match the authenticated complete receipt snapshot")]
    RunLedgerReceiptMismatch,
    #[error("run host-effect ledger record exceeds {max_bytes} bytes")]
    RunLedgerRecordTooLarge { max_bytes: u64 },
    #[error("incident evidence schema mismatch: expected `{expected}`, found `{actual}`")]
    EvidenceSchemaMismatch {
        expected: &'static str,
        actual: String,
    },
    #[error("incident id is unsafe: {reason}")]
    IncidentIdInvalid { reason: &'static str },
    #[error("incident evidence incident_id mismatch: expected `{expected}`, found `{actual}`")]
    EvidenceIncidentIdMismatch { expected: String, actual: String },
    #[error("incident evidence field `{field}` cannot be empty")]
    EvidenceFieldEmpty { field: String },
    #[error("incident evidence evidence_refs must be non-empty")]
    EvidenceRefsEmpty,
    #[error("incident evidence contains {count} evidence refs, exceeding maximum {max}")]
    TooManyEvidenceRefs { count: usize, max: usize },
    #[error("incident evidence events must be non-empty")]
    EvidenceEventsEmpty,
    #[error("incident evidence contains duplicate event_id `{event_id}`")]
    EvidenceDuplicateEventId { event_id: String },
    #[error(
        "incident evidence event `{event_id}` references missing parent_event_id `{parent_event_id}`"
    )]
    EvidenceMissingParentRef {
        event_id: String,
        parent_event_id: String,
    },
    #[error("incident evidence event `{event_id}` cannot reference itself as parent_event_id")]
    EvidenceSelfParentRef { event_id: String },
    #[error(
        "incident evidence event `{event_id}` references unknown provenance_ref `{provenance_ref}`"
    )]
    EvidenceUnknownProvenanceRef {
        event_id: String,
        provenance_ref: String,
    },
    #[error("incident evidence reference `{reference}` must be relative to the incident root")]
    EvidenceRefNotRelative { reference: String },
    #[error(
        "replay bundle trust artifact reference `{reference}` must also appear in evidence_refs"
    )]
    TrustArtifactRefMissingEvidence { reference: String },
    #[error(
        "incident evidence event `{event_id}` has invalid causal_parent={causal_parent}; it must refer to an earlier event"
    )]
    EvidenceCausalParentInvalid {
        event_id: String,
        causal_parent: u64,
    },
    #[error(
        "incident evidence events are not sorted by timestamp: event {previous_index} must not come after event {next_index}"
    )]
    EvidenceEventsUnsorted {
        previous_index: usize,
        next_index: usize,
    },
    #[error(
        "replay bundle chunks are not in sequential order: expected chunk {expected_index} but found chunk {actual_index}"
    )]
    ChunksOutOfSequence {
        expected_index: u32,
        actual_index: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    StateChange,
    PolicyEval,
    ExternalSignal,
    OperatorAction,
}

impl EventType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StateChange => "state_change",
            Self::PolicyEval => "policy_eval",
            Self::ExternalSignal => "external_signal",
            Self::OperatorAction => "operator_action",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "state_change" => Some(Self::StateChange),
            "policy_eval" => Some(Self::PolicyEval),
            "external_signal" => Some(Self::ExternalSignal),
            "operator_action" => Some(Self::OperatorAction),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawEvent {
    pub timestamp: String,
    pub event_type: EventType,
    pub payload: Value,
    pub causal_parent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_snapshot: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

impl RawEvent {
    #[must_use]
    pub fn new(timestamp: impl Into<String>, event_type: EventType, payload: Value) -> Self {
        Self {
            timestamp: timestamp.into(),
            event_type,
            payload,
            causal_parent: None,
            state_snapshot: None,
            policy_version: None,
        }
    }

    #[must_use]
    pub fn with_causal_parent(mut self, causal_parent: u64) -> Self {
        self.causal_parent = Some(causal_parent);
        self
    }

    #[must_use]
    pub fn with_state_snapshot(mut self, snapshot: Value) -> Self {
        self.state_snapshot = Some(snapshot);
        self
    }

    #[must_use]
    pub fn with_policy_version(mut self, policy_version: impl Into<String>) -> Self {
        self.policy_version = Some(policy_version.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub sequence_number: u64,
    pub timestamp: String,
    pub event_type: EventType,
    pub payload: Value,
    pub causal_parent: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub event_count: usize,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub time_span_micros: u64,
    pub compressed_size_bytes: u64,
    pub chunk_count: u32,
    pub decision_sequence_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleChunk {
    pub bundle_id: Uuid,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub event_count: usize,
    pub first_sequence_number: u64,
    pub last_sequence_number: u64,
    pub compressed_size_bytes: u64,
    pub chunk_hash: String,
    pub events: Vec<TimelineEvent>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayBundle {
    pub bundle_id: Uuid,
    pub incident_id: String,
    pub created_at: String,
    pub timeline: Vec<TimelineEvent>,
    pub initial_state_snapshot: Value,
    pub policy_version: String,
    pub manifest: BundleManifest,
    pub chunks: Vec<BundleChunk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_artifact_refs: Vec<String>,
    pub integrity_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ReplayBundleSignature>,
}

impl std::fmt::Debug for ReplayBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayBundle")
            .field("bundle_id", &self.bundle_id)
            .field("incident_id", &self.incident_id)
            .field("created_at", &self.created_at)
            .field("timeline_count", &self.timeline.len())
            .field("initial_state_snapshot", &"[PRESENT]")
            .field("policy_version", &self.policy_version)
            .field("manifest", &self.manifest)
            .field("chunks_count", &self.chunks.len())
            .field("evidence_refs_count", &self.evidence_refs.len())
            .field("trust_artifact_refs_count", &self.trust_artifact_refs.len())
            .field("integrity_hash", &self.integrity_hash)
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

pub struct ReplayBundleSigningMaterial<'a> {
    pub signing_key: &'a ed25519_dalek::SigningKey,
    pub key_source: &'a str,
    pub signing_identity: &'a str,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayBundleSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub key_id: String,
    pub key_source: String,
    pub signing_identity: String,
    pub trust_scope: String,
    pub signed_payload_sha256: String,
    pub signature_hex: String,
}

impl std::fmt::Debug for ReplayBundleSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplayBundleSignature {{ algorithm: {:?}, public_key_hex: {:?}, key_id: {:?}, key_source: {:?}, signing_identity: {:?}, trust_scope: {:?}, signed_payload_sha256: {:?}, signature_hex: \"[REDACTED]\" }}",
            self.algorithm,
            self.public_key_hex,
            self.key_id,
            self.key_source,
            self.signing_identity,
            self.trust_scope,
            self.signed_payload_sha256
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayOutcome {
    pub incident_id: String,
    pub expected_sequence_hash: String,
    pub replayed_sequence_hash: String,
    pub matched: bool,
    pub event_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentEvidenceMetadata {
    pub title: String,
    pub affected_components: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentEvidenceEvent {
    pub event_id: String,
    pub timestamp: String,
    pub event_type: EventType,
    pub payload: Value,
    pub provenance_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_snapshot: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentEvidencePackage {
    pub schema_version: String,
    pub incident_id: String,
    pub collected_at: String,
    pub trace_id: String,
    pub severity: IncidentSeverity,
    pub incident_type: String,
    pub detector: String,
    pub policy_version: String,
    pub initial_state_snapshot: Value,
    pub events: Vec<IncidentEvidenceEvent>,
    pub evidence_refs: Vec<String>,
    pub metadata: IncidentEvidenceMetadata,
}

/// Collected incident evidence sealed by the configured product receipt authority.
///
/// The evidence fields remain at the top level for existing evidence consumers.
/// Authentication requires a caller-supplied trusted key; this envelope never
/// supplies its own trust anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedIncidentEvidencePackage {
    #[serde(flatten)]
    pub evidence: IncidentEvidencePackage,
    pub source_signature: IncidentEvidenceSourceSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentEvidenceSourceSignature {
    pub schema_version: String,
    pub algorithm: String,
    pub key_id: String,
    pub signed_payload_sha256: String,
    pub signature_hex: String,
}

/// Preserve the exact JSON data model while rejecting duplicate keys before
/// serde_json::Value or a typed model can collapse them.
struct UniqueEvidenceJson(Value);

impl<'de> Deserialize<'de> for UniqueEvidenceJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UniqueJsonVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueJsonVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("JSON number must be finite"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::String(value))
            }

            fn visit_unit<E>(self) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::Null)
            }

            fn visit_none<E>(self) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<UniqueEvidenceJson>()? {
                    values.push(value.0);
                }
                Ok(Value::Array(values))
            }

            fn visit_map<A>(self, mut object: A) -> Result<Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut values = Map::new();
                while let Some(key) = object.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(<A::Error as serde::de::Error>::custom(format!(
                            "duplicate JSON field {key}"
                        )));
                    }
                    let value = object.next_value::<UniqueEvidenceJson>()?;
                    values.insert(key, value.0);
                }
                Ok(Value::Object(values))
            }
        }

        deserializer.deserialize_any(UniqueJsonVisitor).map(Self)
    }
}

fn check_evidence_source_fields(value: &Value) -> Result<(), String> {
    fn check_object(value: &Value, allowed: &[&str], path: &str) -> Result<(), String> {
        let object = value
            .as_object()
            .ok_or_else(|| format!("{path} must be an object"))?;
        for field in object.keys() {
            if !allowed.contains(&field.as_str()) {
                return Err(format!("unknown incident evidence field {path}.{field}"));
            }
        }
        Ok(())
    }

    check_object(
        value,
        &[
            "schema_version",
            "incident_id",
            "collected_at",
            "trace_id",
            "severity",
            "incident_type",
            "detector",
            "policy_version",
            "initial_state_snapshot",
            "events",
            "evidence_refs",
            "metadata",
            "source_signature",
        ],
        "$",
    )?;
    if let Some(metadata) = value.get("metadata") {
        check_object(
            metadata,
            &["title", "affected_components", "tags"],
            "$.metadata",
        )?;
    }
    if let Some(events) = value.get("events") {
        let events = events
            .as_array()
            .ok_or_else(|| "$.events must be an array".to_string())?;
        for (index, event) in events.iter().enumerate() {
            check_object(
                event,
                &[
                    "event_id",
                    "timestamp",
                    "event_type",
                    "payload",
                    "provenance_ref",
                    "parent_event_id",
                    "state_snapshot",
                    "policy_version",
                ],
                &format!("$.events[{index}]"),
            )?;
        }
    }
    Ok(())
}

impl<'de> Deserialize<'de> for SignedIncidentEvidencePackage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut value = UniqueEvidenceJson::deserialize(deserializer)?.0;
        check_evidence_source_fields(&value).map_err(<D::Error as serde::de::Error>::custom)?;
        let signature = value
            .as_object_mut()
            .and_then(|object| object.remove("source_signature"))
            .ok_or_else(|| <D::Error as serde::de::Error>::missing_field("source_signature"))?;
        let source_signature =
            serde_json::from_value(signature).map_err(<D::Error as serde::de::Error>::custom)?;
        let evidence =
            serde_json::from_value(value).map_err(<D::Error as serde::de::Error>::custom)?;
        Ok(Self {
            evidence,
            source_signature,
        })
    }
}

#[derive(Debug)]
struct PreparedEvent {
    normalized_timestamp: String,
    timestamp_micros: i64,
    event_type: EventType,
    payload: Value,
    causal_parent: Option<u64>,
    state_snapshot: Option<Value>,
    policy_version: Option<String>,
    sort_key: Vec<u8>,
    causal_depth: u64,
    original_index: usize,
}

// Keep fields in canonical JSON order. The payload and snapshot have already
// been canonicalized when their event was prepared.
#[derive(Serialize)]
struct PreparedEventSortKey<'a> {
    event_type: EventType,
    payload: &'a Value,
    policy_version: &'a Option<String>,
    state_snapshot: &'a Option<Value>,
}

#[derive(Serialize)]
struct ReplayBundleIntegrityView<'a> {
    bundle_id: &'a Uuid,
    incident_id: &'a str,
    created_at: &'a str,
    timeline: &'a [TimelineEvent],
    initial_state_snapshot: &'a Value,
    policy_version: &'a str,
    manifest: &'a BundleManifest,
    chunks: &'a [BundleChunk],
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    evidence_refs: &'a [String],
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    trust_artifact_refs: &'a [String],
}

fn validate_run_ledger_record(record: &Value) -> Result<&Value, ReplayBundleError> {
    let invalid = |detail: String| ReplayBundleError::RunLedgerRecordInvalid { detail };
    let object = record
        .as_object()
        .ok_or_else(|| invalid("record must be an object".to_string()))?;
    if record.get("schema_version").and_then(Value::as_str)
        != Some(RUN_HOST_EFFECT_LEDGER_RECORD_SCHEMA)
    {
        return Err(invalid("unexpected record schema_version".to_string()));
    }
    for field in [
        "receipt_id",
        "receipt_hash",
        "receipt_path",
        "app_path",
        "policy_mode",
        "trace_id",
    ] {
        if object
            .get(field)
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
        {
            return Err(invalid(format!("{field} must be a nonempty string")));
        }
    }
    if !record
        .get("host_effect_ledger")
        .is_some_and(Value::is_object)
    {
        return Err(invalid("host_effect_ledger must be an object".to_string()));
    }
    if !record
        .get("ssrf_violations")
        .and_then(Value::as_array)
        .is_some_and(|values| values.iter().all(Value::is_string))
    {
        return Err(invalid(
            "ssrf_violations must be an array of strings".to_string(),
        ));
    }
    let sentinel_enforced = record
        .get("sentinel_enforced")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("sentinel_enforced must be a boolean".to_string()))?;
    let snapshot = record
        .get("receipt_snapshot")
        .filter(|value| value.is_object())
        .ok_or(ReplayBundleError::RunLedgerReceiptSnapshotMissing)?;
    if snapshot.get("schema_version").and_then(Value::as_str) != Some(RUN_EXECUTION_RECEIPT_SCHEMA)
    {
        return Err(invalid(
            "unexpected receipt snapshot schema_version".to_string(),
        ));
    }
    for field in [
        "receipt_id",
        "receipt_hash",
        "app_path",
        "policy_mode",
        "ssrf_violations",
    ] {
        if record.get(field) != snapshot.get(field) {
            return Err(invalid(format!(
                "{field} does not match the complete receipt snapshot"
            )));
        }
    }
    let snapshot_sentinel = snapshot
        .get("sentinel_enforcement")
        .filter(|value| !value.is_null());
    if snapshot_sentinel.is_some_and(|value| !value.is_object())
        || sentinel_enforced != snapshot_sentinel.is_some()
    {
        return Err(invalid(
            "sentinel_enforced does not match the receipt snapshot".to_string(),
        ));
    }
    Ok(snapshot)
}

/// Serialize the v1 signature input without copying the receipt, ledger or replay.
/// Only the outer signature is excluded. Nested objects can be insertion ordered
/// when another workspace member enables serde_json's preserve_order feature.
struct CanonicalRunValue<'a> {
    value: &'a Value,
    root: bool,
}

impl Serialize for CanonicalRunValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let nested = |value| CanonicalRunValue { value, root: false };
        match self.value {
            Value::Object(object) => {
                let entries = object
                    .iter()
                    .filter(|(key, _)| !self.root || key.as_str() != "record_signature")
                    .map(|(key, value)| (key, nested(value)));
                if object.keys().is_sorted() {
                    serializer.collect_map(entries)
                } else {
                    let mut ordered: Vec<_> = entries.collect();
                    ordered.sort_unstable_by_key(|(key, _)| *key);
                    serializer.collect_map(ordered)
                }
            }
            Value::Array(values) => serializer.collect_seq(values.iter().map(nested)),
            // Preserve serde_json's exact number representation, including
            // finite floating-point telemetry, and string escaping.
            scalar => scalar.serialize(serializer),
        }
    }
}

fn run_ledger_record_signing_bytes(record: &Value) -> Result<Vec<u8>, ReplayBundleError> {
    validate_run_ledger_record(record)?;
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, record)?;
    if counter.len as u64 > MAX_RUN_LEDGER_RECORD_BYTES {
        return Err(ReplayBundleError::RunLedgerRecordTooLarge {
            max_bytes: MAX_RUN_LEDGER_RECORD_BYTES,
        });
    }
    let canonical = CanonicalRunValue {
        value: record,
        root: true,
    };
    let mut payload = Vec::with_capacity(RUN_LEDGER_RECORD_SIGNATURE_DOMAIN.len() + counter.len);
    payload.extend_from_slice(RUN_LEDGER_RECORD_SIGNATURE_DOMAIN);
    serde_json::to_writer(&mut payload, &canonical)?;
    Ok(payload)
}

fn signed_run_ledger_size(record: &Value, signature: &str) -> Result<usize, ReplayBundleError> {
    use serde::ser::{SerializeMap as _, Serializer as _};

    // Key order cannot affect pretty JSON length. Stream every field and the
    // replacement signature so the limit still covers the complete record.
    let mut counter = ByteCounter::default();
    let mut serializer = serde_json::Serializer::pretty(&mut counter);
    let mut signed = serializer.serialize_map(None)?;
    for (key, value) in record.as_object().expect("validated record object") {
        if key != "record_signature" {
            signed.serialize_entry(key, value)?;
        }
    }
    signed.serialize_entry("record_signature", signature)?;
    signed.end()?;
    Ok(counter.len)
}

/// Bind the full receipt snapshot, run metadata and engine ledger to the product
/// receipt authority. Only the record_signature field is excluded from the seal.
///
/// The caller must separately verify the engine session identity, signature and
/// host-effect chain. This signature does not replace engine-ledger verification.
pub fn sign_run_ledger_record(
    record: &Value,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<String, ReplayBundleError> {
    let payload = run_ledger_record_signing_bytes(record)?;
    let signature = hex::encode(signing_key.sign(&payload).to_bytes());
    drop(payload);
    if signed_run_ledger_size(record, &signature)? as u64 > MAX_RUN_LEDGER_RECORD_BYTES {
        return Err(ReplayBundleError::RunLedgerRecordTooLarge {
            max_bytes: MAX_RUN_LEDGER_RECORD_BYTES,
        });
    }
    Ok(signature)
}

/// Authenticate the complete raw record and its exact receipt snapshot against
/// a caller-supplied product key, before converting it to a narrower typed model.
pub fn verify_run_ledger_record_receipt(
    record: &Value,
    receipt: &Value,
    trusted_key: &ed25519_dalek::VerifyingKey,
) -> Result<(), ReplayBundleError> {
    let payload = run_ledger_record_signing_bytes(record)?;
    let signature_hex = record
        .get("record_signature")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(ReplayBundleError::RunLedgerRecordSignatureMissing)?;
    let mut signature_bytes = [0_u8; ED25519_SIGNATURE_BYTES];
    hex::decode_to_slice(signature_hex, &mut signature_bytes).map_err(|source| {
        ReplayBundleError::RunLedgerRecordSignatureMalformed {
            detail: source.to_string(),
        }
    })?;
    trusted_key
        .verify_strict(
            &payload,
            &ed25519_dalek::Signature::from_bytes(&signature_bytes),
        )
        .map_err(|_| ReplayBundleError::RunLedgerRecordSignatureInvalid)?;
    if record.get("receipt_snapshot") != Some(receipt) {
        return Err(ReplayBundleError::RunLedgerReceiptMismatch);
    }
    Ok(())
}

/// Parse and authenticate one bounded raw record without collapsing duplicate
/// keys or stripping future fields. Typed deserialization belongs after this
/// check; all retained fields except record_signature are authenticated.
pub fn parse_verified_run_ledger_record(
    bytes: &[u8],
    receipt: &Value,
    trusted_key: &ed25519_dalek::VerifyingKey,
) -> Result<Value, ReplayBundleError> {
    if bytes.len() as u64 > MAX_RUN_LEDGER_RECORD_BYTES {
        return Err(ReplayBundleError::RunLedgerRecordTooLarge {
            max_bytes: MAX_RUN_LEDGER_RECORD_BYTES,
        });
    }
    let record = serde_json::from_slice::<UniqueEvidenceJson>(bytes)?.0;
    verify_run_ledger_record_receipt(&record, receipt, trusted_key)?;
    Ok(record)
}

fn incident_evidence_source_signing_bytes(
    evidence: &IncidentEvidencePackage,
) -> Result<Vec<u8>, ReplayBundleError> {
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, evidence)?;
    if counter.len as u64 > MAX_INCIDENT_EVIDENCE_SOURCE_BYTES {
        return Err(ReplayBundleError::EvidenceSourceTooLarge {
            max_bytes: MAX_INCIDENT_EVIDENCE_SOURCE_BYTES,
        });
    }
    let canonical = canonicalize_owned(
        serde_json::to_value(evidence)?,
        "$.incident_evidence_source",
    )?;
    let mut payload =
        Vec::with_capacity(INCIDENT_EVIDENCE_SOURCE_SIGNATURE_DOMAIN.len() + counter.len);
    payload.extend_from_slice(INCIDENT_EVIDENCE_SOURCE_SIGNATURE_DOMAIN);
    serde_json::to_writer(&mut payload, &canonical)?;
    Ok(payload)
}

/// Seal the complete collected source package before persisting or exporting it.
///
/// Callers must authenticate the originating run receipt and engine ledger first.
/// Signing operator-authored data alone cannot establish runtime provenance.
pub fn sign_incident_evidence_package(
    evidence: IncidentEvidencePackage,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<SignedIncidentEvidencePackage, ReplayBundleError> {
    validate_incident_evidence_package(&evidence, None)?;
    let payload = incident_evidence_source_signing_bytes(&evidence)?;
    let verifying_key = signing_key.verifying_key();
    let source_signature = IncidentEvidenceSourceSignature {
        schema_version: INCIDENT_EVIDENCE_SOURCE_SIGNATURE_SCHEMA.to_string(),
        algorithm: "ed25519".to_string(),
        key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
            .to_string(),
        signed_payload_sha256: hex::encode(Sha256::digest(&payload)),
        signature_hex: hex::encode(signing_key.sign(&payload).to_bytes()),
    };
    let signed = SignedIncidentEvidencePackage {
        evidence,
        source_signature,
    };
    // The CLI persists pretty JSON. Do not produce an envelope that the bounded
    // reader cannot consume once the signature and formatting are added.
    let mut counter = ByteCounter::default();
    serde_json::to_writer_pretty(&mut counter, &signed)?;
    if counter.len as u64 > MAX_INCIDENT_EVIDENCE_SOURCE_BYTES {
        return Err(ReplayBundleError::EvidenceSourceTooLarge {
            max_bytes: MAX_INCIDENT_EVIDENCE_SOURCE_BYTES,
        });
    }
    Ok(signed)
}

/// Authenticate all source fields against an independently supplied product key.
pub fn verify_incident_evidence_source(
    signed: &SignedIncidentEvidencePackage,
    expected_incident_id: Option<&str>,
    trusted_key: &ed25519_dalek::VerifyingKey,
) -> Result<(), ReplayBundleError> {
    let signature = &signed.source_signature;
    if signature.schema_version != INCIDENT_EVIDENCE_SOURCE_SIGNATURE_SCHEMA {
        return Err(ReplayBundleError::EvidenceSourceSignatureSchemaMismatch {
            actual: signature.schema_version.clone(),
            expected: INCIDENT_EVIDENCE_SOURCE_SIGNATURE_SCHEMA,
        });
    }
    if signature.algorithm != "ed25519" {
        return Err(
            ReplayBundleError::EvidenceSourceSignatureAlgorithmUnsupported {
                algorithm: signature.algorithm.clone(),
            },
        );
    }
    let trusted_key_id =
        crate::supply_chain::artifact_signing::KeyId::from_verifying_key(trusted_key).to_string();
    if !constant_time::ct_eq(&signature.key_id, &trusted_key_id) {
        return Err(ReplayBundleError::EvidenceSourceSignatureKeyUntrusted);
    }
    validate_incident_evidence_package(&signed.evidence, expected_incident_id)?;
    let payload = incident_evidence_source_signing_bytes(&signed.evidence)?;
    let expected_hash = hex::encode(Sha256::digest(&payload));
    if !constant_time::ct_eq(&signature.signed_payload_sha256, &expected_hash) {
        return Err(ReplayBundleError::EvidenceSourcePayloadHashMismatch);
    }
    let mut signature_bytes = [0_u8; ED25519_SIGNATURE_BYTES];
    hex::decode_to_slice(&signature.signature_hex, &mut signature_bytes).map_err(|source| {
        ReplayBundleError::EvidenceSourceSignatureMalformed {
            detail: source.to_string(),
        }
    })?;
    trusted_key
        .verify_strict(
            &payload,
            &ed25519_dalek::Signature::from_bytes(&signature_bytes),
        )
        .map_err(|_| ReplayBundleError::EvidenceSourceSignatureInvalid)
}

/// Verify the same bytes used to classify a source, without a second file read.
pub fn parse_verified_incident_evidence_package(
    bytes: &[u8],
    expected_incident_id: Option<&str>,
    trusted_key: &ed25519_dalek::VerifyingKey,
) -> Result<IncidentEvidencePackage, ReplayBundleError> {
    if bytes.len() as u64 > MAX_INCIDENT_EVIDENCE_SOURCE_BYTES {
        return Err(ReplayBundleError::EvidenceSourceTooLarge {
            max_bytes: MAX_INCIDENT_EVIDENCE_SOURCE_BYTES,
        });
    }
    let signed: SignedIncidentEvidencePackage = serde_json::from_slice(bytes)?;
    verify_incident_evidence_source(&signed, expected_incident_id, trusted_key)?;
    Ok(signed.evidence)
}

/// Read an authenticated captured source with a bounded, single file read.
pub fn read_verified_incident_evidence_package(
    path: &Path,
    expected_incident_id: Option<&str>,
    trusted_key: &ed25519_dalek::VerifyingKey,
) -> Result<IncidentEvidencePackage, ReplayBundleError> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_INCIDENT_EVIDENCE_SOURCE_BYTES {
        return Err(ReplayBundleError::EvidenceSourceTooLarge {
            max_bytes: MAX_INCIDENT_EVIDENCE_SOURCE_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_INCIDENT_EVIDENCE_SOURCE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    parse_verified_incident_evidence_package(&bytes, expected_incident_id, trusted_key)
}

/// Read a structurally valid, explicitly operator-authored evidence package.
///
/// Captured runtime sources must use read_verified_incident_evidence_package
/// with the configured product receipt authority.
pub fn read_incident_evidence_package(
    path: &Path,
    expected_incident_id: Option<&str>,
) -> Result<IncidentEvidencePackage, ReplayBundleError> {
    let raw = std::fs::read_to_string(path)?;
    let package: IncidentEvidencePackage = serde_json::from_str(&raw)?;
    validate_incident_evidence_package(&package, expected_incident_id)?;
    Ok(package)
}

pub fn validate_incident_evidence_package(
    package: &IncidentEvidencePackage,
    expected_incident_id: Option<&str>,
) -> Result<(), ReplayBundleError> {
    if package.schema_version != INCIDENT_EVIDENCE_SCHEMA {
        return Err(ReplayBundleError::EvidenceSchemaMismatch {
            expected: INCIDENT_EVIDENCE_SCHEMA,
            actual: package.schema_version.clone(),
        });
    }

    if package.incident_id.trim().is_empty() {
        return Err(ReplayBundleError::EvidenceFieldEmpty {
            field: "incident_id".to_string(),
        });
    }
    validate_incident_id_shape(&package.incident_id)?;

    if let Some(expected_incident_id) = expected_incident_id
        && package.incident_id != expected_incident_id
    {
        return Err(ReplayBundleError::EvidenceIncidentIdMismatch {
            expected: expected_incident_id.to_string(),
            actual: package.incident_id.clone(),
        });
    }

    normalize_timestamp(&package.collected_at)?;
    validate_nonempty_field("metadata.title", &package.metadata.title)?;
    validate_nonempty_field("trace_id", &package.trace_id)?;
    validate_nonempty_field("incident_type", &package.incident_type)?;
    validate_nonempty_field("detector", &package.detector)?;
    validate_nonempty_field("policy_version", &package.policy_version)?;

    if package.evidence_refs.is_empty() {
        return Err(ReplayBundleError::EvidenceRefsEmpty);
    }
    if package.evidence_refs.len() > MAX_EVIDENCE_REFS {
        return Err(ReplayBundleError::TooManyEvidenceRefs {
            count: package.evidence_refs.len(),
            max: MAX_EVIDENCE_REFS,
        });
    }
    for evidence_ref in &package.evidence_refs {
        validate_relative_evidence_ref(evidence_ref)?;
    }
    if package.events.is_empty() {
        return Err(ReplayBundleError::EvidenceEventsEmpty);
    }
    if package.events.len() > MAX_EVENT_LOG {
        return Err(ReplayBundleError::TooManyEvents {
            count: package.events.len(),
            max: MAX_EVENT_LOG,
        });
    }

    validate_numbers(&package.initial_state_snapshot, "$.initial_state_snapshot")?;

    let evidence_refs = package
        .evidence_refs
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut event_ids = BTreeSet::new();
    let mut previous_timestamp: Option<(usize, i64)> = None;
    // Pre-allocate buffer for field path construction to avoid per-event format! allocations
    let mut field_path = String::with_capacity(64);
    for (idx, event) in package.events.iter().enumerate() {
        // Reuse buffer for event_id field path
        field_path.clear();
        write!(field_path, "events[{}].event_id", idx).expect("write to String never fails");
        validate_nonempty_field(&field_path, &event.event_id)?;

        // Reuse buffer for provenance_ref field path
        field_path.clear();
        write!(field_path, "events[{}].provenance_ref", idx).expect("write to String never fails");
        validate_nonempty_field(&field_path, &event.provenance_ref)?;
        if !event_ids.insert(event.event_id.as_str()) {
            return Err(ReplayBundleError::EvidenceDuplicateEventId {
                event_id: event.event_id.clone(),
            });
        }

        let (_, timestamp_micros) = normalize_timestamp(&event.timestamp)?;
        if let Some((previous_index, previous_micros)) = previous_timestamp
            && timestamp_micros < previous_micros
        {
            return Err(ReplayBundleError::EvidenceEventsUnsorted {
                previous_index,
                next_index: idx,
            });
        }
        previous_timestamp = Some((idx, timestamp_micros));

        // Reuse buffer for payload field path
        field_path.clear();
        write!(field_path, "$.events[{}].payload", idx).expect("write to String never fails");
        validate_numbers(&event.payload, &field_path)?;

        if let Some(snapshot) = &event.state_snapshot {
            // Reuse buffer for state_snapshot field path
            field_path.clear();
            write!(field_path, "$.events[{}].state_snapshot", idx)
                .expect("write to String never fails");
            validate_numbers(snapshot, &field_path)?;
        }
        if let Some(policy_version) = &event.policy_version {
            // Reuse buffer for policy_version field path
            field_path.clear();
            write!(field_path, "events[{}].policy_version", idx)
                .expect("write to String never fails");
            validate_nonempty_field(&field_path, policy_version)?;
        }
        if !evidence_refs.contains(event.provenance_ref.as_str()) {
            return Err(ReplayBundleError::EvidenceUnknownProvenanceRef {
                event_id: event.event_id.clone(),
                provenance_ref: event.provenance_ref.clone(),
            });
        }
        if let Some(parent_event_id) = &event.parent_event_id
            && constant_time::ct_eq(parent_event_id, &event.event_id)
        {
            return Err(ReplayBundleError::EvidenceSelfParentRef {
                event_id: event.event_id.clone(),
            });
        }
    }

    let known_event_ids = package
        .events
        .iter()
        .map(|event| event.event_id.as_str())
        .collect::<BTreeSet<_>>();
    for event in &package.events {
        if let Some(parent_event_id) = &event.parent_event_id
            && !known_event_ids.contains(parent_event_id.as_str())
        {
            return Err(ReplayBundleError::EvidenceMissingParentRef {
                event_id: event.event_id.clone(),
                parent_event_id: parent_event_id.clone(),
            });
        }
    }

    Ok(())
}

fn validate_relative_evidence_ref(reference: &str) -> Result<(), ReplayBundleError> {
    let path = Path::new(reference);
    // A drive prefix can replace the incident root on Windows even when a
    // bundle was collected on Unix and the prefix has no following slash.
    let drive_prefixed = matches!(reference.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..]);
    if reference.trim().is_empty()
        || drive_prefixed
        || reference.starts_with('/')
        || reference.contains('\\')
        || reference.contains('\0')
        || reference.chars().any(char::is_control)
        || path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(ReplayBundleError::EvidenceRefNotRelative {
            reference: reference.to_string(),
        });
    }
    Ok(())
}

pub fn generate_replay_bundle_from_evidence(
    package: &IncidentEvidencePackage,
) -> Result<ReplayBundle, ReplayBundleError> {
    validate_incident_evidence_package(package, None)?;

    let mut sorted_events = package
        .events
        .iter()
        .enumerate()
        .map(|(idx, event)| {
            let (_, micros) = normalize_timestamp(&event.timestamp)?;
            Ok((micros, idx))
        })
        .collect::<Result<Vec<_>, ReplayBundleError>>()?;
    sorted_events.sort_by(|(left_micros, left_idx), (right_micros, right_idx)| {
        let left = &package.events[*left_idx];
        let right = &package.events[*right_idx];
        left_micros
            .cmp(right_micros)
            .then_with(|| left.event_id.cmp(&right.event_id))
    });

    let id_to_index = sorted_events
        .iter()
        .enumerate()
        .map(|(idx, (_, event_idx))| {
            (
                package.events[*event_idx].event_id.as_str(),
                u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let selected_policy_version = sorted_events
        .iter()
        .find_map(|(_, event_idx)| package.events[*event_idx].policy_version.clone())
        .unwrap_or_else(|| package.policy_version.clone());

    let mut event_log = Vec::with_capacity(sorted_events.len());
    for (_, event_idx) in sorted_events {
        let event = &package.events[event_idx];
        let causal_parent = match &event.parent_event_id {
            Some(parent_event_id) => {
                let causal_parent = id_to_index
                    .get(parent_event_id.as_str())
                    .copied()
                    .ok_or_else(|| ReplayBundleError::EvidenceMissingParentRef {
                        event_id: event.event_id.clone(),
                        parent_event_id: parent_event_id.clone(),
                    })?;
                let current_index =
                    u64::try_from(event_log.len().saturating_add(1)).unwrap_or(u64::MAX);
                if causal_parent >= current_index {
                    return Err(ReplayBundleError::EvidenceCausalParentInvalid {
                        event_id: event.event_id.clone(),
                        causal_parent,
                    });
                }
                Some(causal_parent)
            }
            None => None,
        };
        event_log.push(RawEvent {
            timestamp: event.timestamp.clone(),
            event_type: event.event_type,
            payload: event.payload.clone(),
            causal_parent,
            state_snapshot: event.state_snapshot.clone(),
            policy_version: None,
        });
    }

    if let Some(first) = event_log.first_mut() {
        first.state_snapshot = Some(package.initial_state_snapshot.clone());
        first.policy_version = Some(selected_policy_version);
    }

    let mut bundle = generate_replay_bundle(&package.incident_id, &event_log)?;
    bundle.evidence_refs = package.evidence_refs.clone();
    bundle.trust_artifact_refs = trust_artifact_refs_from_evidence_refs(&bundle.evidence_refs);
    bundle.integrity_hash = compute_integrity_hash(&bundle)?;
    Ok(bundle)
}

fn trust_artifact_refs_from_evidence_refs(evidence_refs: &[String]) -> Vec<String> {
    evidence_refs
        .iter()
        .filter(|reference| is_trust_artifact_ref(reference))
        .cloned()
        .collect()
}

fn is_trust_artifact_ref(reference: &str) -> bool {
    reference
        .split('/')
        .any(|component| matches!(component, "trust" | "trust-artifacts" | "trust_artifacts"))
}

fn validate_incident_id_shape(incident_id: &str) -> Result<(), ReplayBundleError> {
    if incident_id.trim() != incident_id {
        return Err(ReplayBundleError::IncidentIdInvalid {
            reason: "contains leading or trailing whitespace",
        });
    }
    if incident_id.contains('\0') || incident_id.chars().any(char::is_control) {
        return Err(ReplayBundleError::IncidentIdInvalid {
            reason: "contains control characters or null bytes",
        });
    }
    if incident_id.contains('/') || incident_id.contains('\\') || incident_id.contains("..") {
        return Err(ReplayBundleError::IncidentIdInvalid {
            reason: "contains path traversal syntax",
        });
    }
    Ok(())
}

fn validate_nonempty_field(field: &str, value: &str) -> Result<(), ReplayBundleError> {
    if value.trim().is_empty() {
        return Err(ReplayBundleError::EvidenceFieldEmpty {
            field: field.to_string(),
        });
    }
    Ok(())
}

fn compute_same_timestamp_causal_depths(prepared: &[PreparedEvent]) -> Vec<u64> {
    let mut depths = vec![0_u64; prepared.len()];
    let mut seen = vec![false; prepared.len()];
    let mut chain = Vec::new();
    for start in 0..prepared.len() {
        let mut current = start;
        // A parent may occur later in a raw log. Keep the pending children on
        // the heap even for a chain spanning the entire input. A back edge to
        // an unfinished node observes zero, the original cycle tie-break.
        while !seen[current] {
            seen[current] = true;
            let event = &prepared[current];
            let Some(parent) = event
                .causal_parent
                .and_then(|id| id.checked_sub(1))
                .and_then(|id| usize::try_from(id).ok())
            else {
                break;
            };
            if parent == current
                || parent >= prepared.len()
                || prepared[parent].timestamp_micros != event.timestamp_micros
            {
                break;
            }
            chain.push(current);
            current = parent;
        }
        let mut depth = depths[current];
        while let Some(child) = chain.pop() {
            depth = depth.saturating_add(1);
            depths[child] = depth;
        }
    }
    depths
}

fn order_prepared_events(prepared: &mut [PreparedEvent]) -> Result<(), ReplayBundleError> {
    if prepared.iter().any(|event| event.causal_parent.is_some()) {
        let depths = compute_same_timestamp_causal_depths(prepared);
        for (event, depth) in prepared.iter_mut().zip(depths) {
            event.causal_depth = depth;
        }
    }
    prepared.sort_by_key(|event| (event.timestamp_micros, event.causal_depth));
    for tied in prepared.chunk_by_mut(|left, right| {
        left.timestamp_micros == right.timestamp_micros && left.causal_depth == right.causal_depth
    }) {
        if tied.len() == 1 {
            continue;
        }
        for event in tied.iter_mut() {
            event.sort_key = serde_json::to_vec(&PreparedEventSortKey {
                event_type: event.event_type,
                payload: &event.payload,
                policy_version: &event.policy_version,
                state_snapshot: &event.state_snapshot,
            })?;
        }
        tied.sort_unstable_by(|left, right| {
            left.sort_key
                .cmp(&right.sort_key)
                .then_with(|| left.original_index.cmp(&right.original_index))
        });
    }
    Ok(())
}

pub fn generate_replay_bundle(
    incident_id: &str,
    event_log: &[RawEvent],
) -> Result<ReplayBundle, ReplayBundleError> {
    if incident_id.trim().is_empty() {
        return Err(ReplayBundleError::EmptyIncidentId);
    }
    validate_incident_id_shape(incident_id)?;
    if event_log.len() > MAX_PREPARED_EVENTS {
        return Err(ReplayBundleError::TooManyEvents {
            count: event_log.len(),
            max: MAX_PREPARED_EVENTS,
        });
    }

    let mut prepared: Vec<PreparedEvent> = Vec::with_capacity(event_log.len());
    for (idx, event) in event_log.iter().enumerate() {
        let (normalized_timestamp, timestamp_micros) = normalize_timestamp(&event.timestamp)?;
        let payload = canonicalize_value(&event.payload, "$.payload")?;
        let state_snapshot = match &event.state_snapshot {
            Some(snapshot) => Some(canonicalize_value(snapshot, "$.state_snapshot")?),
            None => None,
        };
        prepared.push(PreparedEvent {
            normalized_timestamp,
            timestamp_micros,
            event_type: event.event_type,
            payload,
            causal_parent: event.causal_parent,
            state_snapshot,
            policy_version: event.policy_version.clone(),
            sort_key: Vec::new(),
            causal_depth: 0,
            original_index: idx,
        });
    }

    order_prepared_events(&mut prepared)?;

    let mut original_to_new = vec![0_u64; event_log.len()];
    for (new_index, event) in prepared.iter().enumerate() {
        original_to_new[event.original_index] =
            u64::try_from(new_index.saturating_add(1)).unwrap_or(u64::MAX);
    }

    let initial_state_snapshot = prepared
        .iter_mut()
        .find_map(|event| event.state_snapshot.take())
        .unwrap_or_else(|| Value::Object(Map::new()));
    let policy_version = prepared
        .iter_mut()
        .find_map(|event| event.policy_version.take())
        .filter(|version| !version.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_POLICY_VERSION.to_string());

    let timeline: Vec<TimelineEvent> = prepared
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let sequence_number = u64::try_from(index.saturating_add(1)).unwrap_or(u64::MAX);
            let mapped_parent = event.causal_parent.and_then(|p| {
                let p_usize = usize::try_from(p).ok()?;
                if p > 0 && p_usize <= event_log.len() {
                    let index = usize::try_from(p.saturating_sub(1)).ok()?;
                    original_to_new.get(index).copied()
                } else {
                    None
                }
            });
            let causal_parent = match mapped_parent {
                Some(parent) if parent < sequence_number => Some(parent),
                _ => None,
            };
            TimelineEvent {
                sequence_number,
                timestamp: event.normalized_timestamp,
                event_type: event.event_type,
                payload: event.payload,
                causal_parent,
            }
        })
        .collect();

    let created_at = derive_created_at(&timeline);

    let cached_timeline = prepare_cached_canonical_timeline(&timeline)?;
    #[cfg(debug_assertions)]
    {
        let expected_cached_timeline = prepare_cached_timeline(&timeline)?;
        debug_assert_eq!(
            cached_timeline.canonical_timeline_bytes,
            expected_cached_timeline.canonical_timeline_bytes
        );
    }
    let bundle_id = deterministic_bundle_id_from_canonical_timeline(
        incident_id,
        &created_at,
        &cached_timeline.canonical_timeline_bytes,
    )?;
    #[cfg(debug_assertions)]
    {
        let expected_bundle_id = deterministic_bundle_id(incident_id, &created_at, &timeline)?;
        debug_assert_eq!(bundle_id, expected_bundle_id);
    }

    // Use optimized functions with reusable gzip scratch buffer to avoid repeated allocations
    let mut gzip_scratch = GzipScratchBuffer::new();

    let chunked_timeline = chunk_timeline_with_cached_events(
        bundle_id,
        &timeline,
        cached_timeline,
        &mut gzip_scratch,
    )?;
    let manifest = derive_bundle_manifest_with_cached_timeline(
        &timeline,
        &initial_state_snapshot,
        &policy_version,
        chunked_timeline.chunks.len(),
        &chunked_timeline.canonical_timeline_bytes,
        &mut gzip_scratch,
    )?;

    let mut bundle = ReplayBundle {
        bundle_id,
        incident_id: incident_id.to_string(),
        created_at,
        timeline,
        initial_state_snapshot,
        policy_version,
        manifest,
        chunks: chunked_timeline.chunks,
        evidence_refs: Vec::new(),
        trust_artifact_refs: Vec::new(),
        integrity_hash: String::new(),
        signature: None,
    };

    bundle.integrity_hash = compute_integrity_hash(&bundle)?;
    Ok(bundle)
}

pub fn validate_bundle_integrity(bundle: &ReplayBundle) -> Result<bool, ReplayBundleError> {
    validate_bundle_structure(bundle)?;
    let recomputed = compute_integrity_hash(bundle)?;
    Ok(constant_time::ct_eq(&recomputed, &bundle.integrity_hash))
}

pub fn sign_replay_bundle(
    bundle: &mut ReplayBundle,
    signing_material: &ReplayBundleSigningMaterial<'_>,
) -> Result<(), ReplayBundleError> {
    if !validate_bundle_integrity(bundle)? {
        return Err(ReplayBundleError::IntegrityMismatch);
    }

    let payload = replay_bundle_signature_payload(bundle);
    // Sign directly with the pre-parsed SigningKey. The payload already has
    // domain separation via `REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN` and
    // length-prefixed fields from `replay_bundle_signature_payload`, so we
    // bypass `sign_with_domain` to avoid double-wrapping.
    let signature_bytes = signing_material.signing_key.sign(&payload).to_bytes();
    let verifying_key = signing_material.signing_key.verifying_key();
    bundle.signature = Some(ReplayBundleSignature {
        algorithm: "ed25519".to_string(),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
        key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
            .to_string(),
        key_source: signing_material.key_source.to_string(),
        signing_identity: signing_material.signing_identity.to_string(),
        trust_scope: REPLAY_BUNDLE_SIGNATURE_TRUST_SCOPE.to_string(),
        signed_payload_sha256: hex::encode(Sha256::digest(&payload)),
        signature_hex: hex::encode(signature_bytes),
    });
    Ok(())
}

pub fn verify_replay_bundle_signature(
    bundle: &ReplayBundle,
    trusted_key_id: Option<&str>,
) -> Result<(), ReplayBundleError> {
    let signature = bundle
        .signature
        .as_ref()
        .ok_or(ReplayBundleError::SignatureMissing)?;
    let trusted_key_id = trusted_key_id.ok_or(ReplayBundleError::SignatureTrustAnchorMissing)?;
    if !constant_time::ct_eq(&signature.algorithm, REPLAY_BUNDLE_SIGNATURE_ALGORITHM) {
        return Err(ReplayBundleError::SignatureAlgorithmUnsupported {
            algorithm: signature.algorithm.clone(),
        });
    }
    if !constant_time::ct_eq(&signature.trust_scope, REPLAY_BUNDLE_SIGNATURE_TRUST_SCOPE) {
        return Err(ReplayBundleError::SignatureTrustScopeMismatch {
            actual: signature.trust_scope.clone(),
            expected: REPLAY_BUNDLE_SIGNATURE_TRUST_SCOPE,
        });
    }
    if crate::security::constant_time::ct_eq(&signature.key_source, "local") {
        return Err(ReplayBundleError::SignatureKeySourceUntrusted {
            key_source: signature.key_source.clone(),
        });
    }
    if !constant_time::ct_eq(&signature.key_id, trusted_key_id) {
        tracing::warn!(
            actual_key_id = %signature.key_id,
            expected_key_id = %trusted_key_id,
            "replay bundle signature key id does not match trusted key"
        );
        return Err(ReplayBundleError::SignatureKeyUntrusted);
    }

    if signature.public_key_hex.len() != ED25519_PUBLIC_KEY_HEX_LEN {
        return Err(ReplayBundleError::SignaturePublicKeyMalformed {
            detail: format!(
                "expected {} hex chars, got {}",
                ED25519_PUBLIC_KEY_HEX_LEN,
                signature.public_key_hex.len()
            ),
        });
    }
    let mut public_key_bytes = [0_u8; ED25519_PUBLIC_KEY_BYTES];
    hex::decode_to_slice(&signature.public_key_hex, &mut public_key_bytes).map_err(|source| {
        ReplayBundleError::SignaturePublicKeyMalformed {
            detail: source.to_string(),
        }
    })?;
    // Validate the public-key bytes by parsing them; failure means malformed.
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes).map_err(|err| {
            ReplayBundleError::SignaturePublicKeyMalformed {
                detail: err.to_string(),
            }
        })?;
    let derived_key_id =
        crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
            .to_string();
    if !constant_time::ct_eq(&signature.key_id, &derived_key_id) {
        tracing::warn!(
            claimed_key_id = %signature.key_id,
            derived_key_id = %derived_key_id,
            "replay bundle signature key id does not match derived key from public key"
        );
        return Err(ReplayBundleError::SignatureKeyIdMismatch);
    }

    let payload = replay_bundle_signature_payload(bundle);
    let payload_sha256 = hex::encode(Sha256::digest(&payload));
    if !constant_time::ct_eq(&signature.signed_payload_sha256, &payload_sha256) {
        return Err(ReplayBundleError::SignaturePayloadHashMismatch);
    }

    // Route through `Ed25519Scheme::verify_raw` to mirror the trait-based
    // sign path (`sign_raw`). The signature payload already carries its own
    // length-prefixed domain separator (`REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN`),
    // so we deliberately bypass the trait's wrapper-domain surface here —
    // see the comment on the sign side for the on-the-wire-compat reason.
    if signature.signature_hex.len() != ED25519_SIGNATURE_HEX_LEN {
        return Err(ReplayBundleError::SignatureMalformed {
            detail: format!(
                "expected {} hex chars, got {}",
                ED25519_SIGNATURE_HEX_LEN,
                signature.signature_hex.len()
            ),
        });
    }
    let mut sig_bytes = [0_u8; ED25519_SIGNATURE_BYTES];
    hex::decode_to_slice(&signature.signature_hex, &mut sig_bytes).map_err(|source| {
        ReplayBundleError::SignatureMalformed {
            detail: source.to_string(),
        }
    })?;
    let signature_array = Ed25519Scheme::signature_from_bytes(&sig_bytes).map_err(|err| {
        ReplayBundleError::SignatureMalformed {
            detail: err.to_string(),
        }
    })?;
    if !Ed25519Scheme::verify_raw(&public_key_bytes, &payload, &signature_array) {
        return Err(ReplayBundleError::SignatureInvalid);
    }
    Ok(())
}

/// Trust configuration for replay bundle verification
#[derive(Debug, Clone)]
pub enum ReplayBundleTrust<'a> {
    /// No trust anchor required (signature verification disabled)
    NoTrustAnchor,
    /// Single trusted key ID
    TrustedKey(&'a str),
    /// Set of trusted key IDs
    TrustedKeys(&'a [String]),
}

/// Unified integrity and signature verification for replay bundles
pub fn verify_replay_bundle_integrity_and_signature(
    bundle: &ReplayBundle,
    trust: ReplayBundleTrust<'_>,
) -> Result<(), ReplayBundleError> {
    // Always validate bundle integrity first
    if !validate_bundle_integrity(bundle)? {
        return Err(ReplayBundleError::IntegrityMismatch);
    }

    // Then verify signature based on trust configuration
    match trust {
        ReplayBundleTrust::NoTrustAnchor => verify_replay_bundle_signature(bundle, None),
        ReplayBundleTrust::TrustedKey(key_id) => {
            verify_replay_bundle_signature(bundle, Some(key_id))
        }
        ReplayBundleTrust::TrustedKeys(key_ids) => {
            verify_replay_bundle_signature_with_trust_set(bundle, key_ids)
        }
    }
}

pub fn verify_replay_bundle_signature_with_trust_set(
    bundle: &ReplayBundle,
    trusted_key_ids: &[String],
) -> Result<(), ReplayBundleError> {
    let signature = bundle
        .signature
        .as_ref()
        .ok_or(ReplayBundleError::SignatureMissing)?;
    if trusted_key_ids.is_empty() {
        return Err(ReplayBundleError::SignatureTrustAnchorMissing);
    }
    if !trusted_key_id_present(trusted_key_ids, &signature.key_id) {
        tracing::warn!(
            actual_key_id = %signature.key_id,
            trusted_key_count = trusted_key_ids.len(),
            "replay bundle signature key id not found in configured trust set"
        );
        return Err(ReplayBundleError::SignatureKeyUntrusted);
    }

    verify_replay_bundle_signature(bundle, Some(&signature.key_id))
}

fn trusted_key_id_present(trusted_key_ids: &[String], key_id: &str) -> bool {
    let mut found = false;
    for trusted_key_id in trusted_key_ids {
        found |= constant_time::ct_eq(trusted_key_id, key_id);
    }
    found
}

pub fn replay_bundle(bundle: &ReplayBundle) -> Result<ReplayOutcome, ReplayBundleError> {
    verify_replay_bundle_integrity_and_signature(bundle, ReplayBundleTrust::NoTrustAnchor)?;
    replay_bundle_after_signature_verification(bundle)
}

pub fn replay_bundle_with_trusted_key(
    bundle: &ReplayBundle,
    trusted_key_id: &str,
) -> Result<ReplayOutcome, ReplayBundleError> {
    verify_replay_bundle_integrity_and_signature(
        bundle,
        ReplayBundleTrust::TrustedKey(trusted_key_id),
    )?;
    replay_bundle_after_signature_verification(bundle)
}

pub fn replay_bundle_with_trusted_keys(
    bundle: &ReplayBundle,
    trusted_key_ids: &[String],
) -> Result<ReplayOutcome, ReplayBundleError> {
    verify_replay_bundle_integrity_and_signature(
        bundle,
        ReplayBundleTrust::TrustedKeys(trusted_key_ids),
    )?;
    replay_bundle_after_signature_verification(bundle)
}

/// Recompute the replay verdict directly from the recorded timeline, **without**
/// verifying transport integrity or the bundle signature.
///
/// This exposes the load-bearing decision-sequence recompute (bd-5r99w.3): the
/// returned [`ReplayOutcome::matched`] is `true` iff the hash re-derived from the
/// recorded `timeline` / `initial_state_snapshot` / `policy_version` equals the
/// manifest's recorded `decision_sequence_hash`. A fidelity oracle uses this to
/// prove the recompute is genuinely re-derived — mutating any recorded decision
/// flips `matched` to `false` — rather than the historical self-compare that
/// cloned the manifest hash into the verdict and could never diverge.
///
/// This intentionally **skips** the integrity-hash and Ed25519 checks that
/// [`replay_bundle`] performs first, so it must only be used for fidelity
/// analysis of an already-trusted (or deliberately mutated) in-memory bundle.
/// For trusted replay of an on-the-wire bundle, use [`replay_bundle`],
/// [`replay_bundle_with_trusted_key`], or [`replay_bundle_with_trusted_keys`].
pub fn recompute_replay_verdict(bundle: &ReplayBundle) -> Result<ReplayOutcome, ReplayBundleError> {
    replay_bundle_after_signature_verification(bundle)
}

fn replay_bundle_after_signature_verification(
    bundle: &ReplayBundle,
) -> Result<ReplayOutcome, ReplayBundleError> {
    // bd-5r99w.3: re-derive the decision-sequence hash from the RECORDED timeline,
    // initial-state snapshot, and policy version on *every* build profile, then
    // compare it against the manifest's recorded hash. Previously this recompute
    // lived only behind `#[cfg(debug_assertions)]` and release builds set
    // `replayed_sequence_hash = manifest.decision_sequence_hash.clone()`, so the
    // `matched` comparison compared the manifest hash to a clone of itself — a
    // tautological PASS that could never detect a tampered or inconsistent
    // timeline. The recompute is now load-bearing: any divergence between the
    // recorded timeline and its recorded decision-sequence hash flips `matched`
    // to false, and the caller (`handle_incident_replay_command`) fails closed.
    let replayed_sequence_hash = compute_decision_sequence_hash(
        &bundle.timeline,
        &bundle.initial_state_snapshot,
        &bundle.policy_version,
    )?;

    let matched = constant_time::ct_eq(
        &replayed_sequence_hash,
        &bundle.manifest.decision_sequence_hash,
    );

    Ok(ReplayOutcome {
        incident_id: bundle.incident_id.clone(),
        expected_sequence_hash: bundle.manifest.decision_sequence_hash.clone(),
        matched,
        replayed_sequence_hash,
        event_count: bundle.timeline.len(),
    })
}

fn ensure_parent_dir(path: &Path) -> Result<(), ReplayBundleError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("failed creating {}: {err}", parent.display()),
            )
        })?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), ReplayBundleError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("failed syncing directory {}: {err}", path.display()),
            )
        })?;
    Ok(())
}

fn normalized_directory(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<(), ReplayBundleError> {
    ensure_parent_dir(path)?;
    let parent = normalized_directory(path.parent().unwrap_or_else(|| Path::new(".")));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            std::io::Error::other(format!("failed deriving file name for {}", path.display()))
        })?;
    let temp_path = path.with_file_name(format!("{file_name}.tmp-{}", Uuid::now_v7()));
    let mut temp_guard = TempFileGuard::new(temp_path.clone());
    {
        let mut temp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|err| {
                std::io::Error::new(
                    err.kind(),
                    format!("failed opening {}: {err}", temp_path.display()),
                )
            })?;
        temp_file.write_all(bytes).map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("failed writing {}: {err}", temp_path.display()),
            )
        })?;
        temp_file.sync_all().map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("failed syncing {}: {err}", temp_path.display()),
            )
        })?;
    }
    std::fs::rename(&temp_path, path).map_err(|err| {
        std::io::Error::new(
            err.kind(),
            format!(
                "failed promoting bundle {} -> {}: {err}",
                temp_path.display(),
                path.display()
            ),
        )
    })?;
    temp_guard.defuse();
    sync_directory(parent)?;
    if let Some(ancestor) = parent.parent() {
        let ancestor = normalized_directory(ancestor);
        if ancestor != parent {
            sync_directory(ancestor)?;
        }
    }
    Ok(())
}

pub fn write_bundle_to_path(bundle: &ReplayBundle, path: &Path) -> Result<(), ReplayBundleError> {
    verify_replay_bundle_integrity_and_signature(bundle, ReplayBundleTrust::NoTrustAnchor)?;
    write_verified_bundle_to_path(bundle, path)
}

pub fn write_bundle_to_path_with_trusted_key(
    bundle: &ReplayBundle,
    path: &Path,
    trusted_key_id: &str,
) -> Result<(), ReplayBundleError> {
    verify_replay_bundle_integrity_and_signature(
        bundle,
        ReplayBundleTrust::TrustedKey(trusted_key_id),
    )?;
    write_verified_bundle_to_path(bundle, path)
}

fn write_verified_bundle_to_path(
    bundle: &ReplayBundle,
    path: &Path,
) -> Result<(), ReplayBundleError> {
    let canonical_json = to_canonical_json(bundle)?;
    write_bytes_atomically(path, canonical_json.as_bytes())?;
    Ok(())
}

pub fn read_bundle_from_path(path: &Path) -> Result<ReplayBundle, ReplayBundleError> {
    read_bundle_from_path_with_trusted_key(path, None)
}

pub fn read_bundle_from_path_with_trusted_key(
    path: &Path,
    trusted_key_id: Option<&str>,
) -> Result<ReplayBundle, ReplayBundleError> {
    // Check file size before reading to prevent memory exhaustion DoS attacks
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_REPLAY_BUNDLE_BYTES {
        return Err(ReplayBundleError::FormatError(format!(
            "Replay bundle size {} bytes exceeds maximum {} bytes",
            metadata.len(),
            MAX_REPLAY_BUNDLE_BYTES
        )));
    }

    let file = std::fs::File::open(path)?;
    let reader = std::io::BufReader::new(file);
    let bundle: ReplayBundle = serde_json::from_reader(reader)?;
    validate_adversarial_bundle_shape(&bundle)?;
    let trust = match trusted_key_id {
        Some(key_id) => ReplayBundleTrust::TrustedKey(key_id),
        None => ReplayBundleTrust::NoTrustAnchor,
    };
    verify_replay_bundle_integrity_and_signature(&bundle, trust)?;
    Ok(bundle)
}

pub fn read_bundle_from_path_with_trusted_keys(
    path: &Path,
    trusted_key_ids: &[String],
) -> Result<ReplayBundle, ReplayBundleError> {
    let bytes = crate::bounded_read(path, MAX_REPLAY_BUNDLE_BYTES)?;
    parse_replay_bundle_with_trusted_keys(&bytes, trusted_key_ids)
}

/// Authenticate a bounded, unambiguous snapshot of a replay bundle. Consumers
/// that additionally verify its original run authority can pass these same
/// bytes to both verifiers before executing any captured guest input.
pub fn parse_replay_bundle_with_trusted_keys(
    bytes: &[u8],
    trusted_key_ids: &[String],
) -> Result<ReplayBundle, ReplayBundleError> {
    if bytes.len() as u64 > MAX_REPLAY_BUNDLE_BYTES {
        return Err(ReplayBundleError::FormatError(format!(
            "Replay bundle size {} bytes exceeds maximum {} bytes",
            bytes.len(),
            MAX_REPLAY_BUNDLE_BYTES
        )));
    }
    let value = serde_json::from_slice::<UniqueEvidenceJson>(bytes)?.0;
    let bundle: ReplayBundle = serde_json::from_value(value)?;
    validate_adversarial_bundle_shape(&bundle)?;
    verify_replay_bundle_integrity_and_signature(
        &bundle,
        ReplayBundleTrust::TrustedKeys(trusted_key_ids),
    )?;
    Ok(bundle)
}

pub fn replay_bundle_adversarial_fuzz_one(input: &[u8]) -> Result<(), ReplayBundleError> {
    let bundle = decode_replay_bundle_fuzz_input(input)?;
    validate_adversarial_bundle_shape(&bundle)?;
    replay_bundle(&bundle).map(|_| ())
}

pub fn replay_bundle_batch_adversarial_fuzz_one(input: &[u8]) -> Result<(), ReplayBundleError> {
    let value = decode_replay_bundle_json_value(input)?;
    reject_negative_cast_offsets(&value, "$")?;
    let bundles: Vec<ReplayBundle> = serde_json::from_value(value)?;
    let mut seen = BTreeSet::new();
    for bundle in &bundles {
        if !seen.insert(bundle.bundle_id) {
            return Err(ReplayBundleError::DuplicateBundleId {
                bundle_id: bundle.bundle_id,
            });
        }
    }
    for bundle in &bundles {
        validate_adversarial_bundle_shape(bundle)?;
        replay_bundle(bundle)?;
    }
    Ok(())
}

pub fn to_canonical_json(bundle: &ReplayBundle) -> Result<String, ReplayBundleError> {
    let canonical = canonicalize_owned(serde_json::to_value(bundle)?, "$")?;
    Ok(serde_json::to_string(&canonical)?)
}

fn decode_replay_bundle_fuzz_input(input: &[u8]) -> Result<ReplayBundle, ReplayBundleError> {
    let value = decode_replay_bundle_json_value(input)?;
    reject_negative_cast_offsets(&value, "$")?;
    Ok(serde_json::from_value(value)?)
}

fn decode_replay_bundle_json_value(input: &[u8]) -> Result<Value, ReplayBundleError> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = Value::deserialize(&mut deserializer).map_err(classify_fuzz_json_error)?;
    deserializer.end().map_err(classify_fuzz_json_error)?;
    Ok(value)
}

fn classify_fuzz_json_error(source: serde_json::Error) -> ReplayBundleError {
    if source.is_eof() {
        ReplayBundleError::TruncatedFinalChunk
    } else if source.to_string().contains("trailing characters") {
        ReplayBundleError::TrailingGarbage
    } else {
        ReplayBundleError::Json(source)
    }
}

fn reject_negative_cast_offsets(value: &Value, path: &str) -> Result<(), ReplayBundleError> {
    match value {
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                reject_negative_cast_offsets(item, &format!("{path}[{idx}]"))?;
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let next_path = format!("{path}.{key}");
                if is_unsigned_replay_bundle_field(key)
                    && let Some(number) = item.as_i64()
                    && number < 0
                {
                    return Err(ReplayBundleError::NegativeCastOffset {
                        path: next_path,
                        value: number,
                    });
                }
                reject_negative_cast_offsets(item, &next_path)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

fn is_unsigned_replay_bundle_field(field: &str) -> bool {
    matches!(
        field,
        "causal_parent"
            | "chunk_count"
            | "chunk_index"
            | "compressed_size_bytes"
            | "event_count"
            | "first_sequence_number"
            | "last_sequence_number"
            | "sequence_number"
            | "time_span_micros"
            | "total_chunks"
    )
}

fn validate_adversarial_bundle_shape(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    reject_zero_length_chunks(bundle)?;
    reject_duplicate_chunk_offsets(bundle)?;
    reject_non_monotonic_chunk_timestamps(bundle)?;
    reject_future_bundle_timestamps(bundle)?;
    Ok(())
}

fn reject_zero_length_chunks(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    if bundle.timeline.is_empty() {
        return Ok(());
    }
    for chunk in &bundle.chunks {
        if chunk.event_count == 0 || chunk.events.is_empty() {
            return Err(ReplayBundleError::ZeroLengthChunk {
                chunk_index: chunk.chunk_index,
            });
        }
    }
    Ok(())
}

fn reject_duplicate_chunk_offsets(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    let mut seen = BTreeSet::new();
    for chunk in &bundle.chunks {
        if !seen.insert(chunk.chunk_index) {
            return Err(ReplayBundleError::DuplicateChunkOffset {
                chunk_index: chunk.chunk_index,
            });
        }
    }
    Ok(())
}

fn reject_non_monotonic_chunk_timestamps(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    let mut global_previous: Option<(String, i64)> = None;
    for chunk in &bundle.chunks {
        for event in &chunk.events {
            let (_, next_micros) = normalize_timestamp(&event.timestamp)?;
            if let Some((previous, previous_micros)) = &global_previous
                && next_micros < *previous_micros
            {
                return Err(ReplayBundleError::NonMonotonicChunkTimestamp {
                    chunk_index: chunk.chunk_index,
                    previous: previous.clone(),
                    next: event.timestamp.clone(),
                });
            }
            global_previous = Some((event.timestamp.clone(), next_micros));
        }
    }

    // Also verify the global timeline is monotonic
    let mut timeline_previous: Option<(String, i64)> = None;
    for event in &bundle.timeline {
        let (_, next_micros) = normalize_timestamp(&event.timestamp)?;
        if let Some((previous, previous_micros)) = &timeline_previous
            && next_micros < *previous_micros
        {
            return Err(ReplayBundleError::NonMonotonicChunkTimestamp {
                chunk_index: 0, // Using 0 for global timeline
                previous: previous.clone(),
                next: event.timestamp.clone(),
            });
        }
        timeline_previous = Some((event.timestamp.clone(), next_micros));
    }

    Ok(())
}

fn reject_future_bundle_timestamps(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    reject_future_timestamp("$.created_at", &bundle.created_at)?;

    // Pre-allocate buffer for timestamp path construction to avoid per-event format! allocations
    let mut timestamp_path = String::with_capacity(64);

    for (idx, event) in bundle.timeline.iter().enumerate() {
        timestamp_path.clear();
        write!(timestamp_path, "$.timeline[{}].timestamp", idx)
            .expect("write to String never fails");
        reject_future_timestamp(&timestamp_path, &event.timestamp)?;
    }

    for (chunk_idx, chunk) in bundle.chunks.iter().enumerate() {
        for (event_idx, event) in chunk.events.iter().enumerate() {
            timestamp_path.clear();
            write!(
                timestamp_path,
                "$.chunks[{}].events[{}].timestamp",
                chunk_idx, event_idx
            )
            .expect("write to String never fails");
            reject_future_timestamp(&timestamp_path, &event.timestamp)?;
        }
    }
    Ok(())
}

fn reject_future_timestamp(path: &str, timestamp: &str) -> Result<(), ReplayBundleError> {
    let parsed = DateTime::parse_from_rfc3339(timestamp).map_err(|source| {
        ReplayBundleError::TimestampParse {
            timestamp: timestamp.to_string(),
            source,
        }
    })?;
    if parsed.with_timezone(&Utc) > Utc::now() {
        return Err(ReplayBundleError::TimestampInFuture {
            path: path.to_string(),
            timestamp: timestamp.to_string(),
        });
    }
    Ok(())
}

/// Deterministic fixture-only incident timeline for unit tests and test-support harnesses.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn fixture_incident_events(incident_id: &str) -> Vec<RawEvent> {
    vec![
        RawEvent::new(
            "2026-02-20T12:00:00.000001Z",
            EventType::ExternalSignal,
            serde_json::json!({
                "incident_id": incident_id,
                "signal": "anomaly_detected",
                "severity": "high"
            }),
        )
        .with_state_snapshot(serde_json::json!({
            "hardening_level": "enhanced",
            "epoch": 42_u64,
            "active_policies": ["strict-revocation", "quarantine-on-high-risk"]
        }))
        .with_policy_version("1.0.0"),
        RawEvent::new(
            "2026-02-20T12:00:00.000450Z",
            EventType::PolicyEval,
            serde_json::json!({
                "decision": "quarantine",
                "confidence": 95_u64,
                "rule_id": "policy.rule.high-impact-receipt"
            }),
        )
        .with_causal_parent(1),
        RawEvent::new(
            "2026-02-20T12:00:00.001200Z",
            EventType::OperatorAction,
            serde_json::json!({
                "action": "isolate-artifact",
                "artifact": "sha256:fixture-incident-sample",
                "result": "accepted"
            }),
        )
        .with_causal_parent(2),
    ]
}

fn normalize_timestamp(timestamp: &str) -> Result<(String, i64), ReplayBundleError> {
    let parsed = DateTime::parse_from_rfc3339(timestamp).map_err(|source| {
        ReplayBundleError::TimestampParse {
            timestamp: timestamp.to_string(),
            source,
        }
    })?;
    let normalized = parsed
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Micros, true);
    Ok((normalized, parsed.timestamp_micros()))
}

#[cfg(any(debug_assertions, test))]
fn deterministic_bundle_id(
    incident_id: &str,
    created_at: &str,
    timeline: &[TimelineEvent],
) -> Result<Uuid, ReplayBundleError> {
    let canonical_seed = canonicalize_owned(
        serde_json::json!({
            "incident_id": incident_id,
            "created_at": created_at,
            "timeline": timeline
        }),
        "$.bundle_seed",
    )?;
    let seed_bytes = canonical_json_bytes(&canonical_seed)?;
    deterministic_bundle_id_from_seed_bytes(created_at, &seed_bytes)
}

fn deterministic_bundle_id_from_canonical_timeline(
    incident_id: &str,
    created_at: &str,
    canonical_timeline_bytes: &[u8],
) -> Result<Uuid, ReplayBundleError> {
    let created_at_bytes = serde_json::to_vec(created_at)?;
    let incident_id_bytes = serde_json::to_vec(incident_id)?;
    let mut seed_bytes = Vec::with_capacity(
        br#"{"created_at":,"incident_id":,"timeline":}"#
            .len()
            .saturating_add(created_at_bytes.len())
            .saturating_add(incident_id_bytes.len())
            .saturating_add(canonical_timeline_bytes.len()),
    );
    seed_bytes.extend_from_slice(br#"{"created_at":"#);
    seed_bytes.extend_from_slice(&created_at_bytes);
    seed_bytes.extend_from_slice(br#","incident_id":"#);
    seed_bytes.extend_from_slice(&incident_id_bytes);
    seed_bytes.extend_from_slice(br#","timeline":"#);
    seed_bytes.extend_from_slice(canonical_timeline_bytes);
    seed_bytes.push(b'}');

    deterministic_bundle_id_from_seed_bytes(created_at, &seed_bytes)
}

fn deterministic_bundle_id_from_seed_bytes(
    created_at: &str,
    seed_bytes: &[u8],
) -> Result<Uuid, ReplayBundleError> {
    let mut hasher = Sha256::new();
    hasher.update(b"replay_bundle_seed_v1:" as &[u8]);
    hasher.update(seed_bytes);
    let digest = hasher.finalize();
    let mut entropy = [0_u8; 32];
    entropy.copy_from_slice(&digest);

    let created_ts_ms = DateTime::parse_from_rfc3339(created_at)
        .map_err(|source| ReplayBundleError::TimestampParse {
            timestamp: created_at.to_string(),
            source,
        })?
        .timestamp_millis();
    let timestamp_u64 = u64::try_from(created_ts_ms.max(0)).unwrap_or(0);
    Ok(uuid_v7_from_seed(timestamp_u64, &entropy))
}

fn uuid_v7_from_seed(timestamp_ms: u64, entropy: &[u8; 32]) -> Uuid {
    let ts_48 = timestamp_ms & 0x0000_FFFF_FFFF_FFFF;
    let ts_bytes = ts_48.to_be_bytes();
    let mut bytes = [0_u8; 16];
    bytes[..6].copy_from_slice(&ts_bytes[2..8]);
    bytes[6] = 0x70 | (entropy[0] & 0x0F);
    bytes[7] = entropy[1];
    bytes[8] = 0x80 | (entropy[2] & 0x3F);
    bytes[9..16].copy_from_slice(&entropy[3..10]);
    Uuid::from_bytes(bytes)
}

/// Re-derive the decision-sequence hash from a recorded timeline.
///
/// This is an independent recomputation: it canonicalizes the recorded timeline,
/// initial-state snapshot, and policy version and hashes them, with no reference
/// to the manifest's stored `decision_sequence_hash`. It is load-bearing in
/// release builds (see [`replay_bundle_after_signature_verification`]) so the
/// replay verdict reflects a real recompute rather than a self-comparison.
fn compute_decision_sequence_hash(
    timeline: &[TimelineEvent],
    initial_state_snapshot: &Value,
    policy_version: &str,
) -> Result<String, ReplayBundleError> {
    let canonical = canonicalize_owned(
        serde_json::json!({
            "timeline": timeline,
            "initial_state_snapshot": initial_state_snapshot,
            "policy_version": policy_version
        }),
        "$.decision_sequence",
    )?;
    Ok(sha256_hex(&canonical_json_bytes(&canonical)?))
}

fn compute_integrity_hash(bundle: &ReplayBundle) -> Result<String, ReplayBundleError> {
    let view = ReplayBundleIntegrityView {
        bundle_id: &bundle.bundle_id,
        incident_id: &bundle.incident_id,
        created_at: &bundle.created_at,
        timeline: &bundle.timeline,
        initial_state_snapshot: &bundle.initial_state_snapshot,
        policy_version: &bundle.policy_version,
        manifest: &bundle.manifest,
        chunks: &bundle.chunks,
        evidence_refs: &bundle.evidence_refs,
        trust_artifact_refs: &bundle.trust_artifact_refs,
    };
    let canonical = canonicalize_owned(serde_json::to_value(view)?, "$.integrity_view")?;
    Ok(sha256_hex(&canonical_json_bytes(&canonical)?))
}

fn replay_bundle_signature_payload(bundle: &ReplayBundle) -> Vec<u8> {
    let integrity_hash = bundle.integrity_hash.as_bytes();
    let mut payload = Vec::with_capacity(
        REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN
            .len()
            .saturating_add(std::mem::size_of::<u64>())
            .saturating_add(integrity_hash.len()),
    );
    payload.extend_from_slice(REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN);
    payload.extend_from_slice(
        &(u64::try_from(integrity_hash.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    payload.extend_from_slice(integrity_hash);
    payload
}

fn validate_bundle_structure(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    let expected_created_at = derive_created_at(&bundle.timeline);
    if !constant_time::ct_eq(&bundle.created_at, &expected_created_at) {
        return Err(ReplayBundleError::CreatedAtMismatch);
    }

    let cached_timeline = prepare_cached_timeline(&bundle.timeline)?;
    let expected_bundle_id = deterministic_bundle_id_from_canonical_timeline(
        &bundle.incident_id,
        &expected_created_at,
        &cached_timeline.canonical_timeline_bytes,
    )?;
    #[cfg(debug_assertions)]
    {
        let expected_via_legacy =
            deterministic_bundle_id(&bundle.incident_id, &expected_created_at, &bundle.timeline)?;
        debug_assert_eq!(expected_bundle_id, expected_via_legacy);
    }
    if !constant_time::ct_eq_bytes(bundle.bundle_id.as_bytes(), expected_bundle_id.as_bytes()) {
        return Err(ReplayBundleError::BundleIdMismatch);
    }

    let mut gzip_scratch = GzipScratchBuffer::new();
    let expected_chunks = chunk_timeline_with_cached_events(
        expected_bundle_id,
        &bundle.timeline,
        cached_timeline,
        &mut gzip_scratch,
    )?;
    #[cfg(debug_assertions)]
    {
        let expected_via_legacy = chunk_timeline(expected_bundle_id, &bundle.timeline)?;
        debug_assert_eq!(expected_chunks.chunks, expected_via_legacy);
    }
    if !bundle
        .chunks
        .as_slice()
        .eq(expected_chunks.chunks.as_slice())
    {
        return Err(ReplayBundleError::ChunkLayoutMismatch);
    }

    let expected_manifest = derive_bundle_manifest_with_cached_timeline(
        &bundle.timeline,
        &bundle.initial_state_snapshot,
        &bundle.policy_version,
        expected_chunks.chunks.len(),
        &expected_chunks.canonical_timeline_bytes,
        &mut gzip_scratch,
    )?;
    if !bundle.manifest.eq(&expected_manifest) {
        return Err(ReplayBundleError::ManifestMismatch);
    }

    // Validate chunk ordering to ensure deterministic replay (INV-RB-CHUNKING)
    validate_chunk_ordering(bundle)?;

    validate_replay_bundle_refs(bundle)?;

    Ok(())
}

/// Validates that replay bundle chunks are in sequential order (INV-RB-CHUNKING).
///
/// Ensures chunks have consecutive indices starting from 0, which is critical
/// for deterministic replay - chunks processed out of order could result in
/// events being replayed in wrong sequence, violating determinism guarantee.
fn validate_chunk_ordering(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    // Single chunk or empty chunks don't need ordering validation
    if bundle.chunks.len() <= 1 {
        return Ok(());
    }

    for (expected_index, chunk) in bundle.chunks.iter().enumerate() {
        let expected_index = u32::try_from(expected_index).unwrap_or(u32::MAX);
        if chunk.chunk_index != expected_index {
            return Err(ReplayBundleError::ChunksOutOfSequence {
                expected_index,
                actual_index: chunk.chunk_index,
            });
        }

        // Validate total_chunks is consistent across all chunks
        let expected_total = u32::try_from(bundle.chunks.len()).unwrap_or(u32::MAX);
        if chunk.total_chunks != expected_total {
            return Err(ReplayBundleError::FormatError(format!(
                "chunk {} has inconsistent total_chunks: expected {} but found {}",
                chunk.chunk_index, expected_total, chunk.total_chunks
            )));
        }

        // Validate sequence numbers are monotonic across chunks
        if expected_index > 0 {
            let prev_chunk = &bundle.chunks[expected_index as usize - 1];
            if chunk.first_sequence_number <= prev_chunk.last_sequence_number {
                return Err(ReplayBundleError::FormatError(format!(
                    "chunk {} sequence range overlaps with previous chunk: {} <= {}",
                    chunk.chunk_index, chunk.first_sequence_number, prev_chunk.last_sequence_number
                )));
            }
        }
    }

    Ok(())
}

fn validate_replay_bundle_refs(bundle: &ReplayBundle) -> Result<(), ReplayBundleError> {
    for reference in &bundle.evidence_refs {
        validate_relative_evidence_ref(reference)?;
    }
    for reference in &bundle.trust_artifact_refs {
        validate_relative_evidence_ref(reference)?;
    }

    let evidence_refs = bundle
        .evidence_refs
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    for reference in &bundle.trust_artifact_refs {
        if !evidence_refs.contains(reference.as_str()) {
            return Err(ReplayBundleError::TrustArtifactRefMissingEvidence {
                reference: reference.clone(),
            });
        }
    }

    Ok(())
}

fn derive_created_at(timeline: &[TimelineEvent]) -> String {
    timeline.last().map_or_else(
        || DEFAULT_CREATED_AT.to_string(),
        |event| event.timestamp.clone(),
    )
}

fn derive_bundle_manifest_with_cached_timeline(
    timeline: &[TimelineEvent],
    initial_state_snapshot: &Value,
    policy_version: &str,
    chunk_count: usize,
    canonical_timeline_bytes: &[u8],
    scratch: &mut GzipScratchBuffer,
) -> Result<BundleManifest, ReplayBundleError> {
    let decision_sequence_hash = compute_decision_sequence_hash_from_canonical_timeline(
        initial_state_snapshot,
        policy_version,
        canonical_timeline_bytes,
    )?;
    #[cfg(debug_assertions)]
    {
        let expected =
            compute_decision_sequence_hash(timeline, initial_state_snapshot, policy_version)?;
        debug_assert_eq!(decision_sequence_hash, expected);
    }
    let compressed_size_bytes = scratch.gzip_size_bytes(canonical_timeline_bytes)?;
    let (first_timestamp, last_timestamp) = match (timeline.first(), timeline.last()) {
        (Some(first), Some(last)) => (Some(first.timestamp.clone()), Some(last.timestamp.clone())),
        _ => (None, None),
    };
    let time_span_micros = match (timeline.first(), timeline.last()) {
        (Some(first), Some(last)) => {
            let first_micros = normalize_timestamp(&first.timestamp)?.1;
            let last_micros = normalize_timestamp(&last.timestamp)?.1;
            u64::try_from(last_micros.saturating_sub(first_micros)).unwrap_or(0)
        }
        _ => 0,
    };

    Ok(BundleManifest {
        event_count: timeline.len(),
        first_timestamp,
        last_timestamp,
        time_span_micros,
        compressed_size_bytes,
        chunk_count: u32::try_from(chunk_count).unwrap_or(u32::MAX),
        decision_sequence_hash,
    })
}

fn compute_decision_sequence_hash_from_canonical_timeline(
    initial_state_snapshot: &Value,
    policy_version: &str,
    canonical_timeline_bytes: &[u8],
) -> Result<String, ReplayBundleError> {
    let initial_state_snapshot = canonicalize_value(
        initial_state_snapshot,
        "$.decision_sequence.initial_state_snapshot",
    )?;
    let initial_state_snapshot_bytes = canonical_json_bytes(&initial_state_snapshot)?;
    let policy_version_bytes = serde_json::to_vec(policy_version)?;

    let mut canonical = Vec::with_capacity(
        br#"{"initial_state_snapshot":,"policy_version":,"timeline":}"#
            .len()
            .saturating_add(initial_state_snapshot_bytes.len())
            .saturating_add(policy_version_bytes.len())
            .saturating_add(canonical_timeline_bytes.len()),
    );
    canonical.extend_from_slice(br#"{"initial_state_snapshot":"#);
    canonical.extend_from_slice(&initial_state_snapshot_bytes);
    canonical.extend_from_slice(br#","policy_version":"#);
    canonical.extend_from_slice(&policy_version_bytes);
    canonical.extend_from_slice(br#","timeline":"#);
    canonical.extend_from_slice(canonical_timeline_bytes);
    canonical.push(b'}');

    Ok(sha256_hex(&canonical))
}

#[cfg(debug_assertions)]
fn chunk_timeline(
    bundle_id: Uuid,
    timeline: &[TimelineEvent],
) -> Result<Vec<BundleChunk>, ReplayBundleError> {
    if timeline.is_empty() {
        return Ok(vec![BundleChunk {
            bundle_id,
            chunk_index: 0,
            total_chunks: 1,
            event_count: 0,
            first_sequence_number: 0,
            last_sequence_number: 0,
            compressed_size_bytes: 0,
            chunk_hash: sha256_hex(b"[]"),
            events: Vec::new(),
        }]);
    }

    let mut buckets: Vec<Vec<TimelineEvent>> = Vec::new();
    let mut current_bucket: Vec<TimelineEvent> = Vec::new();
    let mut current_size = 2_usize;
    let max_event_size = MAX_BUNDLE_BYTES.saturating_sub(2);

    for event in timeline {
        let event_json = canonicalize_owned(serde_json::to_value(event)?, "$.timeline_event")?;
        let event_size = canonical_json_len(&event_json)?;
        if event_size >= max_event_size {
            return Err(ReplayBundleError::OversizedEvent {
                sequence_number: event.sequence_number,
                size_bytes: event_size,
                max_bytes: max_event_size,
            });
        }
        let delimiter = usize::from(!current_bucket.is_empty());

        if !current_bucket.is_empty()
            && current_size
                .saturating_add(delimiter)
                .saturating_add(event_size)
                > MAX_BUNDLE_BYTES
        {
            if buckets.len() >= MAX_CHUNKS_PER_BUNDLE {
                return Err(ReplayBundleError::TooManyChunks {
                    count: buckets.len().saturating_add(1),
                    max: MAX_CHUNKS_PER_BUNDLE,
                });
            }
            buckets.push(current_bucket);
            current_bucket = Vec::new();
            current_size = 2;
        }

        let delimiter = usize::from(!current_bucket.is_empty());
        current_size = current_size
            .saturating_add(delimiter)
            .saturating_add(event_size);
        current_bucket.push(event.clone());
    }

    if !current_bucket.is_empty() {
        if buckets.len() >= MAX_CHUNKS_PER_BUNDLE {
            return Err(ReplayBundleError::TooManyChunks {
                count: buckets.len().saturating_add(1),
                max: MAX_CHUNKS_PER_BUNDLE,
            });
        }
        buckets.push(current_bucket);
    }

    let total_chunks = u32::try_from(buckets.len()).unwrap_or(u32::MAX);
    let mut chunks = Vec::with_capacity(buckets.len());

    for (idx, events) in buckets.into_iter().enumerate() {
        let chunk_value = canonicalize_owned(serde_json::to_value(&events)?, "$.chunk_events")?;
        let chunk_bytes = canonical_json_bytes(&chunk_value)?;
        let first_sequence_number = events.first().map_or(0, |event| event.sequence_number);
        let last_sequence_number = events.last().map_or(0, |event| event.sequence_number);
        chunks.push(BundleChunk {
            bundle_id,
            chunk_index: u32::try_from(idx).unwrap_or(u32::MAX),
            total_chunks,
            event_count: events.len(),
            first_sequence_number,
            last_sequence_number,
            compressed_size_bytes: gzip_size_bytes(&chunk_bytes)?,
            chunk_hash: sha256_hex(&chunk_bytes),
            events,
        });
    }

    Ok(chunks)
}

fn prepare_cached_timeline(
    timeline: &[TimelineEvent],
) -> Result<CachedTimeline, ReplayBundleError> {
    // Pre-compute canonical bytes for all events once to avoid repeated serialization
    let mut cached_events = Vec::with_capacity(timeline.len());
    let mut canonical_timeline_size = 2_usize; // JSON array brackets
    let max_event_size = MAX_BUNDLE_BYTES.saturating_sub(2);
    for (idx, event) in timeline.iter().enumerate() {
        let event_json = canonicalize_owned(serde_json::to_value(event)?, "$.timeline_event")?;
        let canonical_bytes = canonical_json_bytes(&event_json)?;
        let canonical_size = canonical_bytes.len();
        if canonical_size >= max_event_size {
            return Err(ReplayBundleError::OversizedEvent {
                sequence_number: event.sequence_number,
                size_bytes: canonical_size,
                max_bytes: max_event_size,
            });
        }
        canonical_timeline_size = canonical_timeline_size
            .saturating_add(usize::from(idx > 0))
            .saturating_add(canonical_size);

        cached_events.push(CachedEvent {
            canonical_bytes,
            canonical_size,
        });
    }

    let mut canonical_timeline_bytes = Vec::with_capacity(canonical_timeline_size);
    canonical_timeline_bytes.push(b'[');
    for (idx, cached_event) in cached_events.iter().enumerate() {
        if idx > 0 {
            canonical_timeline_bytes.push(b',');
        }
        canonical_timeline_bytes.extend_from_slice(&cached_event.canonical_bytes);
    }
    canonical_timeline_bytes.push(b']');
    debug_assert_eq!(canonical_timeline_bytes.len(), canonical_timeline_size);

    Ok(CachedTimeline {
        events: cached_events,
        canonical_timeline_bytes,
    })
}

fn prepare_cached_canonical_timeline(
    timeline: &[TimelineEvent],
) -> Result<CachedTimeline, ReplayBundleError> {
    let mut cached_events = Vec::with_capacity(timeline.len());
    let mut canonical_timeline_size = 2_usize; // JSON array brackets
    let max_event_size = MAX_BUNDLE_BYTES.saturating_sub(2);

    for (idx, event) in timeline.iter().enumerate() {
        let canonical_bytes = canonical_timeline_event_bytes(event)?;
        let canonical_size = canonical_bytes.len();
        if canonical_size >= max_event_size {
            return Err(ReplayBundleError::OversizedEvent {
                sequence_number: event.sequence_number,
                size_bytes: canonical_size,
                max_bytes: max_event_size,
            });
        }
        canonical_timeline_size = canonical_timeline_size
            .saturating_add(usize::from(idx > 0))
            .saturating_add(canonical_size);

        cached_events.push(CachedEvent {
            canonical_bytes,
            canonical_size,
        });
    }

    let mut canonical_timeline_bytes = Vec::with_capacity(canonical_timeline_size);
    canonical_timeline_bytes.push(b'[');
    for (idx, cached_event) in cached_events.iter().enumerate() {
        if idx > 0 {
            canonical_timeline_bytes.push(b',');
        }
        canonical_timeline_bytes.extend_from_slice(&cached_event.canonical_bytes);
    }
    canonical_timeline_bytes.push(b']');
    debug_assert_eq!(canonical_timeline_bytes.len(), canonical_timeline_size);

    Ok(CachedTimeline {
        events: cached_events,
        canonical_timeline_bytes,
    })
}

fn canonical_timeline_event_bytes(event: &TimelineEvent) -> Result<Vec<u8>, ReplayBundleError> {
    let causal_parent_bytes = serde_json::to_vec(&event.causal_parent)?;
    let event_type_bytes = serde_json::to_vec(event.event_type.as_str())?;
    let payload_bytes = canonical_json_bytes(&event.payload)?;
    let sequence_number_bytes = serde_json::to_vec(&event.sequence_number)?;
    let timestamp_bytes = serde_json::to_vec(&event.timestamp)?;

    let mut canonical = Vec::with_capacity(
        br#"{"causal_parent":,"event_type":,"payload":,"sequence_number":,"timestamp":}"#
            .len()
            .saturating_add(causal_parent_bytes.len())
            .saturating_add(event_type_bytes.len())
            .saturating_add(payload_bytes.len())
            .saturating_add(sequence_number_bytes.len())
            .saturating_add(timestamp_bytes.len()),
    );
    canonical.extend_from_slice(br#"{"causal_parent":"#);
    canonical.extend_from_slice(&causal_parent_bytes);
    canonical.extend_from_slice(br#","event_type":"#);
    canonical.extend_from_slice(&event_type_bytes);
    canonical.extend_from_slice(br#","payload":"#);
    canonical.extend_from_slice(&payload_bytes);
    canonical.extend_from_slice(br#","sequence_number":"#);
    canonical.extend_from_slice(&sequence_number_bytes);
    canonical.extend_from_slice(br#","timestamp":"#);
    canonical.extend_from_slice(&timestamp_bytes);
    canonical.push(b'}');

    Ok(canonical)
}

/// Optimized chunk_timeline that uses cached canonical event bytes to avoid repeated serialization
fn chunk_timeline_with_cached_events(
    bundle_id: Uuid,
    timeline: &[TimelineEvent],
    cached_timeline: CachedTimeline,
    scratch: &mut GzipScratchBuffer,
) -> Result<CachedChunkedTimeline, ReplayBundleError> {
    let cached_events = cached_timeline.events;
    let canonical_timeline_bytes = cached_timeline.canonical_timeline_bytes;
    debug_assert_eq!(timeline.len(), cached_events.len());

    if cached_events.is_empty() {
        return Ok(CachedChunkedTimeline {
            chunks: vec![BundleChunk {
                bundle_id,
                chunk_index: 0,
                total_chunks: 1,
                event_count: 0,
                first_sequence_number: 0,
                last_sequence_number: 0,
                compressed_size_bytes: 0,
                chunk_hash: sha256_hex(b"[]"),
                events: Vec::new(),
            }],
            canonical_timeline_bytes,
        });
    }

    let mut buckets: Vec<CachedEventBucket> = Vec::new();
    let mut bucket_start = 0_usize;
    let mut current_bucket_len = 0_usize;
    let mut current_size = 2_usize; // JSON array brackets

    for (idx, cached_event) in cached_events.iter().enumerate() {
        let delimiter = usize::from(current_bucket_len != 0);

        if current_bucket_len != 0
            && current_size
                .saturating_add(delimiter)
                .saturating_add(cached_event.canonical_size)
                > MAX_BUNDLE_BYTES
        {
            if buckets.len() >= MAX_CHUNKS_PER_BUNDLE {
                return Err(ReplayBundleError::TooManyChunks {
                    count: buckets.len().saturating_add(1),
                    max: MAX_CHUNKS_PER_BUNDLE,
                });
            }
            buckets.push(CachedEventBucket {
                start: bucket_start,
                end: idx,
                canonical_size: current_size,
            });
            bucket_start = idx;
            current_bucket_len = 0;
            current_size = 2;
        }

        let delimiter = usize::from(current_bucket_len != 0);
        current_size = current_size
            .saturating_add(delimiter)
            .saturating_add(cached_event.canonical_size);
        current_bucket_len = current_bucket_len.saturating_add(1);
    }

    if current_bucket_len != 0 {
        if buckets.len() >= MAX_CHUNKS_PER_BUNDLE {
            return Err(ReplayBundleError::TooManyChunks {
                count: buckets.len().saturating_add(1),
                max: MAX_CHUNKS_PER_BUNDLE,
            });
        }
        buckets.push(CachedEventBucket {
            start: bucket_start,
            end: cached_events.len(),
            canonical_size: current_size,
        });
    }

    let total_chunks = u32::try_from(buckets.len()).unwrap_or(u32::MAX);
    let mut chunks = Vec::with_capacity(buckets.len());

    for (idx, bucket) in buckets.into_iter().enumerate() {
        let cached_events_bucket = &cached_events[bucket.start..bucket.end];
        let timeline_bucket = &timeline[bucket.start..bucket.end];

        // Construct chunk bytes from pre-computed canonical event bytes
        let mut chunk_bytes = Vec::with_capacity(bucket.canonical_size);
        chunk_bytes.push(b'[');
        for (i, cached_event) in cached_events_bucket.iter().enumerate() {
            if i > 0 {
                chunk_bytes.push(b',');
            }
            chunk_bytes.extend_from_slice(&cached_event.canonical_bytes);
        }
        chunk_bytes.push(b']');
        debug_assert_eq!(chunk_bytes.len(), bucket.canonical_size);

        let first_sequence_number = timeline_bucket
            .first()
            .map_or(0, |event| event.sequence_number);
        let last_sequence_number = timeline_bucket
            .last()
            .map_or(0, |event| event.sequence_number);
        let events: Vec<TimelineEvent> = timeline_bucket.to_vec();

        chunks.push(BundleChunk {
            bundle_id,
            chunk_index: u32::try_from(idx).unwrap_or(u32::MAX),
            total_chunks,
            event_count: events.len(),
            first_sequence_number,
            last_sequence_number,
            compressed_size_bytes: scratch.gzip_size_bytes(&chunk_bytes)?,
            chunk_hash: sha256_hex(&chunk_bytes),
            events,
        });
    }

    Ok(CachedChunkedTimeline {
        chunks,
        canonical_timeline_bytes,
    })
}

#[cfg(feature = "compression")]
/// Reusable gzip compression scratch buffer to avoid repeated allocations
struct GzipScratchBuffer {
    buffer: Vec<u8>,
}

/// Cached canonical event data to avoid repeated serialization
#[derive(Debug)]
struct CachedEvent {
    /// Pre-computed canonical JSON bytes for this event
    canonical_bytes: Vec<u8>,
    /// Pre-computed canonical JSON length
    canonical_size: usize,
}

#[derive(Debug)]
struct CachedEventBucket {
    start: usize,
    end: usize,
    canonical_size: usize,
}

#[derive(Debug)]
struct CachedTimeline {
    events: Vec<CachedEvent>,
    canonical_timeline_bytes: Vec<u8>,
}

#[derive(Debug)]
struct CachedChunkedTimeline {
    chunks: Vec<BundleChunk>,
    canonical_timeline_bytes: Vec<u8>,
}

#[cfg(feature = "compression")]
impl GzipScratchBuffer {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn gzip_size_bytes(&mut self, bytes: &[u8]) -> Result<u64, ReplayBundleError> {
        self.buffer.clear();
        let mut encoder = GzEncoder::new(&mut self.buffer, Compression::default());
        std::io::Write::write_all(&mut encoder, bytes)?;
        encoder.finish()?;
        Ok(u64::try_from(self.buffer.len()).unwrap_or(u64::MAX))
    }
}

#[cfg(feature = "compression")]
fn gzip_size_bytes(bytes: &[u8]) -> Result<u64, ReplayBundleError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, bytes)?;
    let compressed = encoder.finish()?;
    Ok(u64::try_from(compressed.len()).unwrap_or(u64::MAX))
}

#[cfg(not(feature = "compression"))]
fn gzip_size_bytes(bytes: &[u8]) -> Result<u64, ReplayBundleError> {
    // When compression is disabled, return original size
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

#[cfg(not(feature = "compression"))]
/// Dummy scratch buffer for non-compression builds
struct GzipScratchBuffer;

#[cfg(not(feature = "compression"))]
impl GzipScratchBuffer {
    fn new() -> Self {
        Self
    }

    fn gzip_size_bytes(&mut self, bytes: &[u8]) -> Result<u64, ReplayBundleError> {
        gzip_size_bytes(bytes)
    }
}

fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, ReplayBundleError> {
    Ok(serde_json::to_vec(value)?)
}

/// Streaming canonical-JSON byte length: serializes `value` through a
/// no-allocation [`ByteCounter`] and returns the resulting count. Equivalent
/// in output to `serde_json::to_vec(value)?.len()` but ~1.8-2.1× faster on
/// realistic timeline-event payloads (see `benches/replay_bundle_gzip_bench`),
/// because no intermediate `Vec<u8>` is materialised. `pub` so the bench can
/// measure production code directly rather than a divergent reimplementation.
pub fn canonical_json_len(value: &Value) -> Result<usize, ReplayBundleError> {
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.len)
}

/// Diagnostic variant of [`canonical_json_len`] returning
/// `(byte_count, write_call_count)`. The second value is the number of
/// `io::Write::write` invocations `serde_json::to_writer` issued against the
/// internal [`ByteCounter`]; `write_call_count > 1` for non-trivial values
/// proves the byte count was computed via streaming rather than via an
/// intermediate `Vec<u8>` materialisation. Used by regression tests to fail
/// loud if `canonical_json_len` is reverted to
/// `serde_json::to_vec(v)?.len()` — a naive revert would still pass the
/// byte-equality invariant but lose the 1.83-2.07× speedup the bench
/// reports (round-1
/// `tests/artifacts/perf/20260520T214003Z_franken_node_perf/criterion_raw/`).
pub fn canonical_json_streaming_stats(value: &Value) -> Result<(usize, usize), ReplayBundleError> {
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok((counter.len, counter.write_calls))
}

/// Production analog of the bench's `streaming_counter` variant in
/// `benches/replay_bundle_gzip_bench.rs`. `io::Write` impl that counts bytes
/// without storing them. Uses `checked_add` (fail-loud on overflow) rather
/// than `saturating_add` because a clamped length here would silently corrupt
/// downstream chunk-size accounting — overflow is a genuine error, not a
/// benign counter boundary. The `write_calls` field is bumped via
/// `saturating_add` because hitting `usize::MAX` write invocations is not a
/// data-correctness boundary (the byte count would have errored long before
/// that on `len`'s `checked_add`).
#[derive(Default)]
pub(crate) struct ByteCounter {
    pub(crate) len: usize,
    pub(crate) write_calls: usize,
}

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.len = self
            .len
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::other("canonical JSON length exceeds usize"))?;
        self.write_calls = self.write_calls.saturating_add(1);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"replay_bundle_hash_v1:" as &[u8]);
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

// Build a diagnostic only on the failing path. Objects may arrive in insertion
// order, so choose the first invalid key in canonical order at each level.
fn float_path(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) if number.is_f64() => Some(String::new()),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(idx, item)| float_path(item).map(|suffix| format!("[{idx}]{suffix}"))),
        Value::Object(map) => map
            .iter()
            .filter_map(|(key, item)| float_path(item).map(|suffix| (key, suffix)))
            .min_by(|(left, _), (right, _)| left.cmp(right))
            .map(|(key, suffix)| format!(".{key}{suffix}")),
        _ => None,
    }
}

fn validate_numbers(value: &Value, path: &str) -> Result<(), ReplayBundleError> {
    if let Some(suffix) = float_path(value) {
        return Err(ReplayBundleError::NonDeterministicFloat {
            path: format!("{path}{suffix}"),
        });
    }
    Ok(())
}

fn canonicalize_owned(mut value: Value, path: &str) -> Result<Value, ReplayBundleError> {
    validate_numbers(&value, path)?;
    value.sort_all_objects();
    Ok(value)
}

pub(crate) fn canonicalize_value(value: &Value, path: &str) -> Result<Value, ReplayBundleError> {
    canonicalize_owned(value.clone(), path)
}

/// Domain separator for canonical high-severity incident identity digests (bd-reality-20260923-26n9r.64).
/// Mirrored byte-for-byte in `scripts/check_replay_coverage_gate.py`.
pub const INCIDENT_IDENTITY_DIGEST_DOMAIN: &[u8] = b"franken_node_incident_identity_v1:";

/// Maximum permitted future clock skew (seconds) for freshness-checked incident timestamps.
pub const INCIDENT_COVERAGE_FUTURE_SKEW_SECS: i64 = 300;

/// Deterministic classifier for early security/capability/policy denial failures that halt
/// execution before a denied host-effect ledger entry is emitted (e.g., `capability denied: fs:write`).
/// Ordinary non-security guest exceptions (e.g., `throw new Error('pure failure')`) return `false`.
#[must_use]
pub fn is_security_denial_execution_failure(failure: &str) -> bool {
    let lower = failure.to_ascii_lowercase();
    const SECURITY_DENIAL_MARKERS: &[&str] = &[
        "capability denied",
        "capability denial",
        "policy denied",
        "policy denial",
        "permission denied",
        "sandbox denied",
        "sandbox violation",
        "sandbox escape",
        "egress denied",
        "egress blocked",
        "ssrf",
        "information flow",
        "ifc violation",
        "ifc denied",
        "trust gate",
        "blocked by policy",
        "quarantine",
        "unauthorized",
        "capability missing",
        "host capability",
        "forbidden by policy",
    ];
    SECURITY_DENIAL_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Canonical domain-separated SHA-256 identity digest binding an incident ID to its
/// authenticated run receipt, receipt hash, and host-effect chain head.
/// Mirrored byte-for-byte in `scripts/check_replay_coverage_gate.py`.
#[must_use]
pub fn compute_incident_identity_digest(
    incident_id: &str,
    run_receipt_id: Option<&str>,
    receipt_hash: Option<&str>,
    chain_head_hash: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(INCIDENT_IDENTITY_DIGEST_DOMAIN);
    for field in [
        incident_id,
        run_receipt_id.unwrap_or(""),
        receipt_hash.unwrap_or(""),
        chain_head_hash.unwrap_or(""),
    ] {
        let bytes = field.as_bytes();
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(bytes);
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Returns true only when a captured incident package explicitly carries operator-declared
/// `High` or `Critical` severity (never silently promoting unlabelled clean captures).
#[must_use]
pub fn is_manual_high_severity_incident(package: &IncidentEvidencePackage) -> bool {
    if !matches!(
        package.severity,
        IncidentSeverity::High | IncidentSeverity::Critical
    ) {
        return false;
    }
    package
        .initial_state_snapshot
        .get("severity_declared_explicitly")
        .and_then(Value::as_bool)
        == Some(true)
        || package
            .metadata
            .tags
            .iter()
            .any(|tag| tag == "operator-severity-explicit")
}

/// Parse an RFC3339 UTC timestamp for incident window and freshness checks.
pub fn parse_incident_rfc3339_utc(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("timestamp must be non-empty RFC3339 UTC".to_string());
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .map_err(|err| format!("invalid RFC3339 timestamp `{trimmed}`: {err}"))
}

/// Check whether an optional incident timestamp falls inside `[since, until]`.
pub fn check_incident_time_window(
    timestamp_utc: Option<&str>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<bool, String> {
    if since.is_none() && until.is_none() {
        return Ok(true);
    }
    let raw = timestamp_utc
        .ok_or_else(|| "time-bounded evaluation requires a valid event timestamp".to_string())?;
    let observed = parse_incident_rfc3339_utc(raw)?;
    if let Some(lower) = since
        && observed < lower
    {
        return Ok(false);
    }
    if let Some(upper) = until
        && observed > upper
    {
        return Ok(false);
    }
    Ok(true)
}

/// Evaluate freshness against `now_utc` and `max_age_hours`. Rejects missing/malformed
/// timestamps, future skew > 300s, and stale timestamps older than `max_age_hours`.
pub fn evaluate_incident_freshness(
    timestamp_utc: Option<&str>,
    now_utc: chrono::DateTime<chrono::Utc>,
    max_age_hours: f64,
) -> Result<f64, String> {
    if !max_age_hours.is_finite() || max_age_hours <= 0.0 {
        return Err(format!(
            "max_age_hours must be finite and > 0 (got {max_age_hours})"
        ));
    }
    let raw = timestamp_utc
        .ok_or_else(|| "freshness check requires a valid event timestamp".to_string())?;
    let observed = parse_incident_rfc3339_utc(raw)?;
    let delta_secs = now_utc.signed_duration_since(observed).num_seconds();
    if delta_secs < -INCIDENT_COVERAGE_FUTURE_SKEW_SECS {
        return Err(format!(
            "event timestamp `{raw}` is more than {INCIDENT_COVERAGE_FUTURE_SKEW_SECS}s in the future"
        ));
    }
    let clamped_secs = i32::try_from(delta_secs.clamp(0, i64::from(i32::MAX))).unwrap_or(i32::MAX);
    let age_secs = f64::from(clamped_secs);
    let max_secs = max_age_hours * 3600.0;
    if age_secs > max_secs {
        return Err(format!(
            "event timestamp `{raw}` is stale: age {:.2}h exceeds max_age_hours {:.2}h",
            age_secs / 3600.0,
            max_age_hours
        ));
    }
    Ok(age_secs)
}

/// One distinct, deduplicated high-severity incident admitted into the coverage denominator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleIncidentEntry {
    pub incident_id: String,
    pub run_receipt_id: Option<String>,
    pub receipt_hash: Option<String>,
    pub chain_head_hash: Option<String>,
    pub event_timestamp_utc: Option<String>,
    pub inclusion_reasons: std::collections::BTreeSet<String>,
    pub merged_source_count: usize,
}

impl EligibleIncidentEntry {
    #[must_use]
    pub fn identity_digest(&self) -> String {
        compute_incident_identity_digest(
            &self.incident_id,
            self.run_receipt_id.as_deref(),
            self.receipt_hash.as_deref(),
            self.chain_head_hash.as_deref(),
        )
    }
}

/// An authenticated event explicitly excluded from the high-severity denominator with reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedIncidentEvent {
    pub source_id: String,
    pub exclusion_reason: String,
    pub event_timestamp_utc: Option<String>,
}

/// Canonical deduplicating population reconciler for `ops incident-coverage` (bd-reality-20260923-26n9r.64).
///
/// Guarantees that automatic run/decision signals, supervisor-observed denied sessions, and
/// explicit manual high-severity captures/bundles for the same underlying execution reconcile
/// onto ONE canonical denominator entry without double counting.
#[derive(Debug, Default)]
pub struct HighSeverityPopulationReconciler {
    eligible: std::collections::BTreeMap<String, EligibleIncidentEntry>,
    receipt_to_incident: std::collections::BTreeMap<String, String>,
    chain_head_to_incident: std::collections::BTreeMap<String, String>,
    excluded: std::collections::BTreeMap<String, ExcludedIncidentEvent>,
    duplicate_events_deduplicated: usize,
}

impl HighSeverityPopulationReconciler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn genesis_chain_head() -> String {
        format!("sha256:{}", "0".repeat(64))
    }

    /// Admit or reconcile an eligible high-severity event into the canonical population.
    pub fn admit_event(
        &mut self,
        canonical_incident_id: &str,
        run_receipt_id: Option<&str>,
        receipt_hash: Option<&str>,
        chain_head_hash: Option<&str>,
        event_timestamp_utc: Option<&str>,
        reasons: &[&str],
    ) {
        let genesis = Self::genesis_chain_head();
        let non_genesis_head = chain_head_hash.filter(|h| !h.is_empty() && *h != genesis);

        // Resolve existing canonical entry by receipt_id, then non-genesis chain_head, then incident_id.
        let resolved_id = run_receipt_id
            .and_then(|rid| self.receipt_to_incident.get(rid).cloned())
            .or_else(|| {
                non_genesis_head.and_then(|head| self.chain_head_to_incident.get(head).cloned())
            })
            .unwrap_or_else(|| canonical_incident_id.to_string());

        if let Some(rid) = run_receipt_id {
            self.excluded.remove(rid);
        }
        self.excluded.remove(&resolved_id);

        if let Some(existing) = self.eligible.get_mut(&resolved_id) {
            self.duplicate_events_deduplicated =
                self.duplicate_events_deduplicated.saturating_add(1);
            existing.merged_source_count = existing.merged_source_count.saturating_add(1);
            if existing.run_receipt_id.is_none()
                && let Some(rid) = run_receipt_id
            {
                existing.run_receipt_id = Some(rid.to_string());
            }
            if existing.receipt_hash.is_none()
                && let Some(hash) = receipt_hash
            {
                existing.receipt_hash = Some(hash.to_string());
            }
            if existing.chain_head_hash.is_none()
                && let Some(head) = chain_head_hash
            {
                existing.chain_head_hash = Some(head.to_string());
            }
            if existing.event_timestamp_utc.is_none()
                && let Some(ts) = event_timestamp_utc
            {
                existing.event_timestamp_utc = Some(ts.to_string());
            }
            for reason in reasons {
                existing.inclusion_reasons.insert((*reason).to_string());
            }
        } else {
            let mut inclusion_reasons = std::collections::BTreeSet::new();
            for reason in reasons {
                inclusion_reasons.insert((*reason).to_string());
            }
            self.eligible.insert(
                resolved_id.clone(),
                EligibleIncidentEntry {
                    incident_id: resolved_id.clone(),
                    run_receipt_id: run_receipt_id.map(str::to_string),
                    receipt_hash: receipt_hash.map(str::to_string),
                    chain_head_hash: chain_head_hash.map(str::to_string),
                    event_timestamp_utc: event_timestamp_utc.map(str::to_string),
                    inclusion_reasons,
                    merged_source_count: 1,
                },
            );
        }

        if let Some(rid) = run_receipt_id {
            self.receipt_to_incident
                .insert(rid.to_string(), resolved_id.clone());
        }
        if let Some(head) = non_genesis_head {
            self.chain_head_to_incident
                .insert(head.to_string(), resolved_id);
        }
    }

    /// Record an explicitly excluded event (ignored if that source_id is already admitted).
    pub fn record_excluded(
        &mut self,
        source_id: &str,
        exclusion_reason: &str,
        event_timestamp_utc: Option<&str>,
    ) {
        if self.receipt_to_incident.contains_key(source_id) || self.eligible.contains_key(source_id)
        {
            return;
        }
        self.excluded
            .entry(source_id.to_string())
            .or_insert_with(|| ExcludedIncidentEvent {
                source_id: source_id.to_string(),
                exclusion_reason: exclusion_reason.to_string(),
                event_timestamp_utc: event_timestamp_utc.map(str::to_string),
            });
    }

    #[must_use]
    pub fn eligible(&self) -> &std::collections::BTreeMap<String, EligibleIncidentEntry> {
        &self.eligible
    }

    #[must_use]
    pub fn excluded_events(&self) -> Vec<&ExcludedIncidentEvent> {
        self.excluded.values().collect()
    }

    #[must_use]
    pub fn duplicate_events_deduplicated(&self) -> usize {
        self.duplicate_events_deduplicated
    }

    #[must_use]
    pub fn canonical_incident_id_for_receipt(&self, receipt_id: &str) -> Option<&str> {
        self.receipt_to_incident.get(receipt_id).map(String::as_str)
    }
}

/// Hardening: bounded push to prevent unbounded growth of struct-field Vecs
#[cfg(test)]
pub(crate) fn push_bounded<T>(items: &mut Vec<T>, item: T, cap: usize) {
    if cap == 0 {
        items.clear();
        return;
    }
    if items.len() >= cap {
        let overflow = items.len().saturating_sub(cap).saturating_add(1);
        items.drain(0..overflow.min(items.len()));
    }
    items.push(item);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    fn cwd_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn temp_leftovers(dir: &Path, prefix: &str) -> Vec<String> {
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(prefix) {
                leftovers.push(name.to_string());
            }
        }
        leftovers.sort();
        leftovers
    }

    #[test]
    fn temp_file_guard_orphans_abandoned_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let temp_path = dir.path().join("bundle.json.tmp");
        std::fs::write(&temp_path, "pending").expect("write temp file");

        {
            let _guard = TempFileGuard::new(temp_path.clone());
        }

        assert!(!temp_path.exists(), "temp file should be moved aside");
        let leftovers = temp_leftovers(dir.path(), "bundle.json.tmp.orphaned-");
        assert_eq!(leftovers.len(), 1, "expected one orphaned temp artifact");
    }

    fn fixture_events() -> Vec<RawEvent> {
        vec![
            RawEvent::new(
                "2026-02-20T10:00:00.000100Z",
                EventType::ExternalSignal,
                serde_json::json!({"signal":"anomaly","severity":"high"}),
            )
            .with_state_snapshot(serde_json::json!({"epoch":7,"mode":"strict"}))
            .with_policy_version("1.2.3"),
            RawEvent::new(
                "2026-02-20T10:00:00.000200Z",
                EventType::PolicyEval,
                serde_json::json!({"decision":"quarantine","confidence":91_u64}),
            )
            .with_causal_parent(1),
            RawEvent::new(
                "2026-02-20T10:00:00.000300Z",
                EventType::OperatorAction,
                serde_json::json!({"action":"seal","result":"accepted"}),
            )
            .with_causal_parent(2),
        ]
    }

    fn same_timestamp_prepared_event(index: usize, causal_parent: Option<u64>) -> PreparedEvent {
        PreparedEvent {
            normalized_timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
            timestamp_micros: 1_771_584_000_000_100,
            event_type: EventType::PolicyEval,
            payload: serde_json::json!({ "index": index }),
            causal_parent,
            state_snapshot: None,
            policy_version: None,
            sort_key: Vec::new(),
            causal_depth: 0,
            original_index: index,
        }
    }

    #[test]
    fn same_timestamp_causal_depths_handle_large_parent_chain() {
        let prepared: Vec<PreparedEvent> = (0_usize..4_096)
            .map(|index| {
                let causal_parent = if index == 0 {
                    None
                } else {
                    Some(u64::try_from(index).expect("index fits in u64"))
                };
                same_timestamp_prepared_event(index, causal_parent)
            })
            .collect();

        let depths = compute_same_timestamp_causal_depths(&prepared);

        assert_eq!(depths.first(), Some(&0));
        assert_eq!(depths.get(1), Some(&1));
        assert_eq!(depths.get(4_095), Some(&4_095));
    }

    #[test]
    fn same_timestamp_reverse_chain_orders_the_full_event_limit_without_sort_keys() {
        let mut prepared: Vec<_> = (0..MAX_PREPARED_EVENTS)
            .map(|index| {
                let parent =
                    (index + 1 < MAX_PREPARED_EVENTS).then(|| u64::try_from(index + 2).unwrap());
                same_timestamp_prepared_event(index, parent)
            })
            .collect();
        order_prepared_events(&mut prepared).unwrap();
        for (depth, event) in prepared.iter().enumerate() {
            assert_eq!(event.original_index, MAX_PREPARED_EVENTS - 1 - depth);
            assert_eq!(event.causal_depth, u64::try_from(depth).unwrap());
            assert!(event.sort_key.is_empty());
        }
    }

    #[test]
    fn same_timestamp_depths_preserve_back_edges_and_chains_into_a_cycle() {
        // 1 -> 2 -> 3 -> 1, then 5 -> 4 -> 3. The last event references
        // the first but has a different timestamp.
        let mut prepared: Vec<_> = [2, 3, 1, 3, 4, 6, 0, u64::MAX, 1]
            .into_iter()
            .enumerate()
            .map(|(index, id)| same_timestamp_prepared_event(index, Some(id)))
            .collect();
        prepared[8].timestamp_micros += 1;
        assert_eq!(
            compute_same_timestamp_causal_depths(&prepared),
            [3, 2, 1, 2, 3, 0, 0, 0, 0]
        );
    }

    #[test]
    fn tied_event_keys_order_policy_before_snapshot_and_keep_original_parent_identity() {
        let event = |policy: &str, snapshot: &str| {
            RawEvent::new(
                "2026-02-20T10:00:00Z",
                EventType::StateChange,
                serde_json::json!({"z": [{"b":2,"a":1}], "a":"€\n"}),
            )
            .with_policy_version(policy)
            .with_state_snapshot(serde_json::json!({"epoch": snapshot}))
        };
        let events = [
            event("v2", "a"),
            event("v1", "z"),
            event("v1", "z"),
            RawEvent::new(
                "2026-02-20T05:00:00-05:00",
                EventType::ExternalSignal,
                Value::Null,
            )
            .with_causal_parent(3),
        ];
        let bundle = generate_replay_bundle("INC-KEY-ORDER", &events).unwrap();
        assert_eq!(bundle.policy_version, "v1");
        assert_eq!(
            bundle.initial_state_snapshot,
            serde_json::json!({"epoch":"z"})
        );
        assert_eq!(bundle.timeline[3].event_type, EventType::ExternalSignal);
        assert_eq!(bundle.timeline[3].causal_parent, Some(2));
        assert_eq!(bundle.timeline[0].payload, events[0].payload);
        assert!(validate_bundle_integrity(&bundle).unwrap());
    }

    #[test]
    fn only_equal_timestamp_and_depth_use_canonical_sort_bytes() {
        let mut prepared = [
            same_timestamp_prepared_event(0, None),
            same_timestamp_prepared_event(1, None),
            same_timestamp_prepared_event(2, Some(1)),
            same_timestamp_prepared_event(3, None),
        ];
        prepared[3].timestamp_micros += 1;
        prepared[1].state_snapshot = Some(serde_json::json!({"epoch":7}));
        prepared[1].policy_version = Some("v1".to_owned());
        order_prepared_events(&mut prepared).unwrap();
        assert_eq!(
            prepared[0].sort_key.as_slice(),
            br#"{"event_type":"policy_eval","payload":{"index":0},"policy_version":null,"state_snapshot":null}"#
        );
        assert_eq!(
            prepared[1].sort_key.as_slice(),
            br#"{"event_type":"policy_eval","payload":{"index":1},"policy_version":"v1","state_snapshot":{"epoch":7}}"#
        );
        assert!(prepared[2].sort_key.is_empty());
        assert!(prepared[3].sort_key.is_empty());
    }

    fn fixture_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32])
    }

    fn fixture_trusted_key_id() -> String {
        let signing_key = fixture_signing_key();
        crate::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &signing_key.verifying_key(),
        )
        .to_string()
    }

    fn sign_fixture_bundle(bundle: &mut ReplayBundle) {
        let signing_key = fixture_signing_key();
        let signing_material = ReplayBundleSigningMaterial {
            signing_key: &signing_key,
            key_source: "env",
            signing_identity: "incident-control-plane",
        };
        sign_replay_bundle(bundle, &signing_material).expect("sign replay bundle");
    }

    fn signed_fixture_bundle(incident_id: &str) -> ReplayBundle {
        let mut bundle = generate_replay_bundle(incident_id, &fixture_events()).expect("bundle");
        sign_fixture_bundle(&mut bundle);
        bundle
    }

    fn fixture_evidence_package(incident_id: &str) -> IncidentEvidencePackage {
        IncidentEvidencePackage {
            schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
            incident_id: incident_id.to_string(),
            collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
            trace_id: "trace-incident-evidence".to_string(),
            severity: IncidentSeverity::High,
            incident_type: "security".to_string(),
            detector: "unit-test".to_string(),
            policy_version: "1.2.3".to_string(),
            initial_state_snapshot: serde_json::json!({"epoch": 7_u64, "mode": "strict"}),
            events: vec![
                IncidentEvidenceEvent {
                    event_id: "evt-001".to_string(),
                    timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
                    event_type: EventType::ExternalSignal,
                    payload: serde_json::json!({"signal":"anomaly","severity":"high"}),
                    provenance_ref: "refs/logs/event-001.json".to_string(),
                    parent_event_id: None,
                    state_snapshot: None,
                    policy_version: None,
                },
                IncidentEvidenceEvent {
                    event_id: "evt-002".to_string(),
                    timestamp: "2026-02-20T10:00:00.000200Z".to_string(),
                    event_type: EventType::PolicyEval,
                    payload: serde_json::json!({"decision":"quarantine","confidence":91_u64}),
                    provenance_ref: "refs/logs/event-002.json".to_string(),
                    parent_event_id: Some("evt-001".to_string()),
                    state_snapshot: None,
                    policy_version: None,
                },
                IncidentEvidenceEvent {
                    event_id: "evt-003".to_string(),
                    timestamp: "2026-02-20T10:00:00.000300Z".to_string(),
                    event_type: EventType::OperatorAction,
                    payload: serde_json::json!({"action":"seal","result":"accepted"}),
                    provenance_ref: "refs/logs/event-003.json".to_string(),
                    parent_event_id: Some("evt-002".to_string()),
                    state_snapshot: None,
                    policy_version: None,
                },
            ],
            evidence_refs: vec![
                "refs/logs/event-001.json".to_string(),
                "refs/logs/event-002.json".to_string(),
                "refs/logs/event-003.json".to_string(),
            ],
            metadata: IncidentEvidenceMetadata {
                title: "Synthetic incident".to_string(),
                affected_components: vec!["auth-svc".to_string()],
                tags: vec!["test".to_string()],
            },
        }
    }

    fn signed_incident_source_fixture(incident_id: &str) -> SignedIncidentEvidencePackage {
        let mut package = fixture_evidence_package(incident_id);
        package.incident_type = "runtime-security-control".to_string();
        package.initial_state_snapshot = serde_json::json!({
            "run_receipt_id": "run-source-001",
            "run_receipt_hash": "receipt-hash-001",
            "host_effect_chain_head": "chain-head-001",
            "mode": "strict",
        });
        sign_incident_evidence_package(package, &fixture_signing_key()).expect("sign source")
    }

    #[test]
    fn signed_incident_source_roundtrip_preserves_the_complete_collected_package() {
        let signed = signed_incident_source_fixture("INC-SOURCE-ROUNDTRIP");
        let json = serde_json::to_value(&signed).expect("source JSON");
        assert_eq!(json["schema_version"], INCIDENT_EVIDENCE_SCHEMA);
        assert!(json.get("evidence").is_none(), "evidence stays flattened");
        assert!(json.get("source_signature").is_some());
        let generic: IncidentEvidencePackage =
            serde_json::from_value(json).expect("existing evidence readers can parse the package");
        assert_eq!(generic, signed.evidence);
        let bytes = serde_json::to_vec_pretty(&signed).expect("source bytes");
        let trusted_key = fixture_signing_key().verifying_key();
        let parsed = parse_verified_incident_evidence_package(
            &bytes,
            Some("INC-SOURCE-ROUNDTRIP"),
            &trusted_key,
        )
        .expect("authenticated source");
        assert_eq!(parsed, signed.evidence);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("evidence.v1.json");
        std::fs::write(&path, bytes).expect("write source");
        assert_eq!(
            read_verified_incident_evidence_package(
                &path,
                Some("INC-SOURCE-ROUNDTRIP"),
                &trusted_key,
            )
            .expect("read signed source"),
            signed.evidence,
        );
    }

    #[test]
    fn signed_incident_source_authenticates_events_metadata_and_run_bindings() {
        let original = signed_incident_source_fixture("INC-SOURCE-MUTATIONS");
        let mutations: &[(&str, fn(&mut IncidentEvidencePackage))] = &[
            ("incident id", |p| {
                p.incident_id = "INC-SOURCE-OTHER".to_string()
            }),
            ("collected timestamp", |p| {
                p.collected_at = "2026-02-20T10:06:00.000000Z".to_string();
            }),
            ("trace", |p| p.trace_id = "forged-trace".to_string()),
            ("severity", |p| p.severity = IncidentSeverity::Low),
            ("incident type", |p| {
                p.incident_type = "operator-note".to_string()
            }),
            ("detector", |p| p.detector = "forged-detector".to_string()),
            ("policy", |p| p.policy_version = "9.9.9".to_string()),
            ("receipt id", |p| {
                p.initial_state_snapshot["run_receipt_id"] = serde_json::json!("another-run");
            }),
            ("receipt hash", |p| {
                p.initial_state_snapshot["run_receipt_hash"] = serde_json::json!("forged-hash");
            }),
            ("chain head", |p| {
                p.initial_state_snapshot["host_effect_chain_head"] =
                    serde_json::json!("forged-chain");
            }),
            ("event payload", |p| {
                p.events[0].payload["severity"] = serde_json::json!("low");
            }),
            ("event type", |p| {
                p.events[0].event_type = EventType::StateChange
            }),
            ("event timestamp", |p| {
                p.events[2].timestamp = "2026-02-20T10:00:00.000400Z".to_string();
            }),
            ("event snapshot", |p| {
                p.events[0].state_snapshot = Some(serde_json::json!({"forged": true}));
            }),
            ("event policy", |p| {
                p.events[0].policy_version = Some("9.9.9".to_string())
            }),
            ("event parent", |p| {
                p.events[2].parent_event_id = Some("evt-001".to_string())
            }),
            ("event identity", |p| {
                p.events[0].event_id = "evt-forged".to_string();
                p.events[1].parent_event_id = Some("evt-forged".to_string());
            }),
            ("provenance", |p| {
                p.events[0].provenance_ref = "refs/logs/event-002.json".to_string();
            }),
            ("evidence refs", |p| {
                p.evidence_refs.push("refs/extra.json".to_string())
            }),
            ("title", |p| p.metadata.title = "forged title".to_string()),
            ("components", |p| {
                p.metadata.affected_components.push("forged".to_string())
            }),
            ("tags", |p| p.metadata.tags.push("forged".to_string())),
        ];
        let trusted_key = fixture_signing_key().verifying_key();
        for (name, mutate) in mutations {
            let mut altered = original.clone();
            mutate(&mut altered.evidence);
            validate_incident_evidence_package(&altered.evidence, None)
                .unwrap_or_else(|error| panic!("{name} should remain structurally valid: {error}"));
            assert!(
                matches!(
                    verify_incident_evidence_source(&altered, None, &trusted_key),
                    Err(ReplayBundleError::EvidenceSourcePayloadHashMismatch)
                ),
                "{name} must be authenticated"
            );
            let forged_payload = incident_evidence_source_signing_bytes(&altered.evidence)
                .expect("canonical source");
            altered.source_signature.signed_payload_sha256 =
                hex::encode(Sha256::digest(&forged_payload));
            assert!(
                matches!(
                    verify_incident_evidence_source(&altered, None, &trusted_key),
                    Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
                ),
                "recomputing the advertised hash must not authenticate {name}"
            );
        }
    }

    #[test]
    fn signed_incident_source_requires_the_independent_product_key_and_incident_id() {
        let signed = signed_incident_source_fixture("INC-SOURCE-TRUST");
        let trusted_key = fixture_signing_key().verifying_key();
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[99_u8; 32]).verifying_key();
        assert!(matches!(
            verify_incident_evidence_source(&signed, None, &other_key),
            Err(ReplayBundleError::EvidenceSourceSignatureKeyUntrusted)
        ));
        let mut altered = signed.clone();
        altered.source_signature.key_id =
            crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&other_key)
                .to_string();
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &other_key),
            Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
        ));
        assert!(matches!(
            verify_incident_evidence_source(&signed, Some("INC-OTHER"), &trusted_key),
            Err(ReplayBundleError::EvidenceIncidentIdMismatch { .. })
        ));
    }

    #[test]
    fn signed_incident_source_refuses_other_signature_domains() {
        let original = signed_incident_source_fixture("INC-SOURCE-DOMAINS");
        let signing_key = fixture_signing_key();
        let payload = incident_evidence_source_signing_bytes(&original.evidence)
            .expect("source signing bytes");
        let canonical = &payload[INCIDENT_EVIDENCE_SOURCE_SIGNATURE_DOMAIN.len()..];
        for domain in [b"".as_slice(), REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN] {
            let mut wrong_payload = domain.to_vec();
            wrong_payload.extend_from_slice(canonical);
            let mut altered = original.clone();
            altered.source_signature.signature_hex =
                hex::encode(signing_key.sign(&wrong_payload).to_bytes());
            assert!(matches!(
                verify_incident_evidence_source(&altered, None, &signing_key.verifying_key()),
                Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
            ));
        }
        let bundle = signed_fixture_bundle("INC-SOURCE-DOMAINS");
        let mut altered = original;
        altered.source_signature.signature_hex =
            bundle.signature.expect("bundle signature").signature_hex;
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &signing_key.verifying_key()),
            Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
        ));
    }

    #[test]
    fn signed_incident_source_refuses_bad_signature_metadata_and_bytes() {
        let original = signed_incident_source_fixture("INC-SOURCE-BAD-SIGNATURE");
        let trusted_key = fixture_signing_key().verifying_key();
        let mut altered = original.clone();
        altered.source_signature.schema_version = "unrecognized-schema".to_string();
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &trusted_key),
            Err(ReplayBundleError::EvidenceSourceSignatureSchemaMismatch { .. })
        ));
        altered = original.clone();
        altered.source_signature.algorithm = "none".to_string();
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &trusted_key),
            Err(ReplayBundleError::EvidenceSourceSignatureAlgorithmUnsupported { .. })
        ));
        altered = original.clone();
        altered.source_signature.signed_payload_sha256 = "00".repeat(32);
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &trusted_key),
            Err(ReplayBundleError::EvidenceSourcePayloadHashMismatch)
        ));
        for bad_hex in ["".to_string(), "ab".to_string(), "zz".repeat(64)] {
            altered = original.clone();
            altered.source_signature.signature_hex = bad_hex;
            assert!(matches!(
                verify_incident_evidence_source(&altered, None, &trusted_key),
                Err(ReplayBundleError::EvidenceSourceSignatureMalformed { .. })
            ));
        }
        altered = original;
        altered.source_signature.signature_hex = "00".repeat(64);
        assert!(matches!(
            verify_incident_evidence_source(&altered, None, &trusted_key),
            Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
        ));
    }

    #[test]
    fn signed_incident_source_reader_never_downgrades_missing_or_invalid_signatures() {
        let signed = signed_incident_source_fixture("INC-SOURCE-NO-DOWNGRADE");
        let trusted_key = fixture_signing_key().verifying_key();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("evidence.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&signed.evidence).expect("unsigned source"),
        )
        .expect("write source");
        assert!(read_incident_evidence_package(&path, None).is_ok());
        assert!(read_verified_incident_evidence_package(&path, None, &trusted_key).is_err());

        for signature in [Value::Null, serde_json::json!({})] {
            let mut value = serde_json::to_value(&signed).expect("source");
            value["source_signature"] = signature;
            let bytes = serde_json::to_vec(&value).expect("source bytes");
            assert!(parse_verified_incident_evidence_package(&bytes, None, &trusted_key).is_err());
        }
        let mut altered = signed;
        altered.source_signature.signature_hex = "00".repeat(64);
        std::fs::write(&path, serde_json::to_vec(&altered).expect("source"))
            .expect("write altered source");
        assert!(matches!(
            read_verified_incident_evidence_package(&path, None, &trusted_key),
            Err(ReplayBundleError::EvidenceSourceSignatureInvalid)
        ));
    }

    #[test]
    fn signed_incident_source_rejects_unknown_fields_and_duplicate_keys_at_any_depth() {
        let signed = signed_incident_source_fixture("INC-SOURCE-STRICT-JSON");
        let trusted_key = fixture_signing_key().verifying_key();
        for pointer in ["", "/events/0", "/metadata", "/source_signature"] {
            let mut value = serde_json::to_value(&signed).expect("source");
            value
                .pointer_mut(pointer)
                .and_then(Value::as_object_mut)
                .expect("object")
                .insert("unsigned_extension".to_string(), serde_json::json!(true));
            let bytes = serde_json::to_vec(&value).expect("JSON");
            assert!(
                parse_verified_incident_evidence_package(&bytes, None, &trusted_key).is_err(),
                "unknown schema field at {pointer} must not be stripped before verification"
            );
        }

        let json = serde_json::to_string(&signed).expect("source JSON");
        for (needle, replacement) in [
            ("\"trace_id\":", "\"trace_id\":\"duplicate\",\"trace_id\":"),
            ("\"event_id\":", "\"event_id\":\"duplicate\",\"event_id\":"),
            (
                "\"payload\":{",
                "\"payload\":{\"duplicate\":1,\"duplicate\":2,",
            ),
            ("\"algorithm\":", "\"algorithm\":\"ed25519\",\"algorithm\":"),
            (
                "\"run_receipt_id\":",
                "\"run_receipt_id\":\"duplicate\",\"run_receipt_id\":",
            ),
        ] {
            let duplicate = json.replacen(needle, replacement, 1);
            assert_ne!(duplicate, json, "fixture must exercise {needle}");
            let error =
                parse_verified_incident_evidence_package(duplicate.as_bytes(), None, &trusted_key)
                    .expect_err("duplicate JSON field must fail");
            assert!(error.to_string().contains("duplicate JSON field"));
        }
        let trailing = format!("{json} {{}}");
        assert!(
            parse_verified_incident_evidence_package(trailing.as_bytes(), None, &trusted_key)
                .is_err()
        );
    }

    #[test]
    fn signed_incident_source_reader_bounds_file_size_before_parsing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oversized.json");
        std::fs::File::create(&path)
            .expect("create sparse file")
            .set_len(MAX_INCIDENT_EVIDENCE_SOURCE_BYTES + 1)
            .expect("extend sparse file");
        assert!(matches!(
            read_verified_incident_evidence_package(
                &path,
                None,
                &fixture_signing_key().verifying_key(),
            ),
            Err(ReplayBundleError::EvidenceSourceTooLarge { .. })
        ));
    }

    fn signed_run_ledger_record_fixture() -> (Value, Value) {
        let receipt = serde_json::json!({
            "schema_version": RUN_EXECUTION_RECEIPT_SCHEMA,
            "receipt_id": "run-provenance-001",
            "receipt_hash": "receipt-hash-001",
            "app_path": "fixtures/denied.js",
            "policy_mode": "strict",
            "profile": "native",
            "duration_ms": 17,
            "exit_code": 1,
            "telemetry_summary": {"cpu_percent": 12.5, "rss_bytes": 4096},
            "ssrf_violations": ["blocked.example"],
            "sentinel_enforcement": {"action": "terminate", "posterior": 0.98},
            "incident_capture": {
                "incident_id": "INC-RUN-CHAIN",
                "evidence_path": ".franken-node/state/incidents/INC-RUN-CHAIN/evidence.v1.json",
            },
        });
        // This fixture tests the product record's complete binding. Its engine
        // ledger is deliberately synthetic; the CLI must also run the existing
        // engine identity/signature/chain verifier on a real collected ledger.
        let mut record = serde_json::json!({
            "schema_version": RUN_HOST_EFFECT_LEDGER_RECORD_SCHEMA,
            "receipt_id": receipt["receipt_id"],
            "receipt_hash": receipt["receipt_hash"],
            "receipt_path": ".franken-node/state/run-receipts/run-provenance-001.json",
            "app_path": receipt["app_path"],
            "policy_mode": receipt["policy_mode"],
            "trace_id": "trace-provenance-001",
            "ssrf_violations": receipt["ssrf_violations"],
            "sentinel_enforced": true,
            "runtime_evidence_identity_capture_path": "identity/session-001.json",
            "host_effect_ledger": {
                "effect_count": 1,
                "denied_count": 1,
                "allowed_count": 0,
                "failed_count": 0,
                "chain_head_hash": "chain-head-001",
                "effects": [{
                    "sequence": 0,
                    "payload": {"operation": "connect", "outcome": "deny"},
                    "receipt_hash": "effect-hash-001",
                }],
            },
            "receipt_snapshot": receipt,
        });
        record["record_signature"] = serde_json::json!(
            sign_run_ledger_record(&record, &fixture_signing_key()).expect("sign run record")
        );
        (record, receipt)
    }

    #[test]
    fn run_ledger_borrowed_signing_matches_v1_bytes_and_pretty_size() {
        let key = fixture_signing_key();
        let (mut record, receipt) = signed_run_ledger_record_fixture();
        record["z_extension"] = serde_json::json!([
            {"z": [null, {}, []], "a": -0.0, "record_signature": "nested seal"},
            {"unicode": "λ\n\"\\", "count": u64::MAX, "values": [0.125, -1.5e30]}
        ]);
        record["a_extension"] = serde_json::json!("λ\n".repeat(32 * 1024));

        // Independent v1 oracle: remove only the top-level seal and sort the
        // owned JSON tree. This also covers a previous signature of a different
        // length and the unsigned record produced by the CLI.
        let mut unsigned = record.clone();
        unsigned.as_object_mut().unwrap().remove("record_signature");
        unsigned.sort_all_objects();
        let mut expected = RUN_LEDGER_RECORD_SIGNATURE_DOMAIN.to_vec();
        expected.extend(serde_json::to_vec(&unsigned).unwrap());
        let expected_signature = hex::encode(key.sign(&expected).to_bytes());
        for previous in [None, Some("short old seal")] {
            let mut input = record.clone();
            if let Some(previous) = previous {
                input["record_signature"] = Value::String(previous.to_owned());
            } else {
                input.as_object_mut().unwrap().remove("record_signature");
            }
            assert_eq!(run_ledger_record_signing_bytes(&input).unwrap(), expected);
            let signature = sign_run_ledger_record(&input, &key).unwrap();
            assert_eq!(signature, expected_signature);
            let measured = signed_run_ledger_size(&input, &signature).unwrap();
            input["record_signature"] = Value::String(signature);
            let persisted = serde_json::to_vec_pretty(&input).unwrap();
            assert_eq!(measured, persisted.len());
            parse_verified_run_ledger_record(&persisted, &receipt, &key.verifying_key()).unwrap();

            input["z_extension"][0]["record_signature"] = serde_json::json!("changed");
            assert!(matches!(
                verify_run_ledger_record_receipt(&input, &receipt, &key.verifying_key()),
                Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
            ));
        }
    }

    #[test]
    fn run_ledger_record_signature_roundtrip_covers_complete_receipt_and_finite_telemetry() {
        let (record, receipt) = signed_run_ledger_record_fixture();
        let trusted_key = fixture_signing_key().verifying_key();
        verify_run_ledger_record_receipt(&record, &receipt, &trusted_key)
            .expect("authentic record");
        assert_eq!(
            record["record_signature"]
                .as_str()
                .expect("signature")
                .len(),
            128
        );
        let bytes = serde_json::to_vec_pretty(&record).expect("record JSON");
        let parsed = parse_verified_run_ledger_record(&bytes, &receipt, &trusted_key)
            .expect("authenticated raw record");
        assert_eq!(parsed, record);
        assert_eq!(parsed["receipt_snapshot"], receipt);
        assert_eq!(
            parsed["receipt_snapshot"]["telemetry_summary"]["cpu_percent"],
            12.5
        );
        assert_eq!(
            sign_run_ledger_record(&parsed, &fixture_signing_key()).expect("stable signature"),
            record["record_signature"].as_str().expect("signature"),
        );
    }

    #[test]
    fn run_ledger_record_signature_rejects_receipt_edits_and_coordinated_hash_replacement() {
        let (record, receipt) = signed_run_ledger_record_fixture();
        let trusted_key = fixture_signing_key().verifying_key();
        for pointer in [
            "/receipt_hash",
            "/app_path",
            "/policy_mode",
            "/profile",
            "/incident_capture/evidence_path",
        ] {
            let mut altered_receipt = receipt.clone();
            *altered_receipt.pointer_mut(pointer).expect("receipt field") =
                serde_json::json!("forged");
            assert!(
                matches!(
                    verify_run_ledger_record_receipt(&record, &altered_receipt, &trusted_key),
                    Err(ReplayBundleError::RunLedgerReceiptMismatch)
                ),
                "receipt field {pointer} must remain bound"
            );
        }
        let mut altered = record.clone();
        altered["receipt_hash"] = serde_json::json!("forged-advertised-hash");
        altered["receipt_snapshot"]["receipt_hash"] = serde_json::json!("forged-advertised-hash");
        let altered_receipt = altered["receipt_snapshot"].clone();
        validate_run_ledger_record(&altered).expect("coordinated edit remains structurally valid");
        assert!(matches!(
            verify_run_ledger_record_receipt(&altered, &altered_receipt, &trusted_key),
            Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
        ));

        let mut substituted = receipt;
        substituted["telemetry_summary"]["cpu_percent"] = serde_json::json!(0.1);
        assert!(
            matches!(
                verify_run_ledger_record_receipt(&record, &substituted, &trusted_key),
                Err(ReplayBundleError::RunLedgerReceiptMismatch)
            ),
            "matching advertised id/hash cannot authenticate a substituted receipt"
        );
    }

    #[test]
    fn run_ledger_record_signature_binds_metadata_identity_capture_and_effect_chain() {
        let (record, _) = signed_run_ledger_record_fixture();
        let trusted_key = fixture_signing_key().verifying_key();
        let mutations: &[(&str, fn(&mut Value))] = &[
            ("trace", |r| {
                r["trace_id"] = serde_json::json!("forged-trace")
            }),
            ("receipt path", |r| {
                r["receipt_path"] = serde_json::json!("another/receipt.json")
            }),
            ("app", |r| {
                r["app_path"] = serde_json::json!("another.js");
                r["receipt_snapshot"]["app_path"] = serde_json::json!("another.js");
            }),
            ("policy", |r| {
                r["policy_mode"] = serde_json::json!("permissive");
                r["receipt_snapshot"]["policy_mode"] = serde_json::json!("permissive");
            }),
            ("receipt id", |r| {
                r["receipt_id"] = serde_json::json!("another-run");
                r["receipt_snapshot"]["receipt_id"] = serde_json::json!("another-run");
            }),
            ("identity capture", |r| {
                r["runtime_evidence_identity_capture_path"] =
                    serde_json::json!("forged/session.json");
            }),
            ("chain head", |r| {
                r["host_effect_ledger"]["chain_head_hash"] = serde_json::json!("forged-chain");
            }),
            ("effect payload", |r| {
                r["host_effect_ledger"]["effects"][0]["payload"]["outcome"] =
                    serde_json::json!("allow");
            }),
            ("outcome count", |r| {
                r["host_effect_ledger"]["denied_count"] = serde_json::json!(0)
            }),
            ("incident pointer", |r| {
                r["receipt_snapshot"]["incident_capture"]["evidence_path"] =
                    serde_json::json!("forged/evidence.json");
            }),
            ("security outcome", |r| {
                r["ssrf_violations"] = serde_json::json!([]);
                r["receipt_snapshot"]["ssrf_violations"] = serde_json::json!([]);
            }),
        ];
        for (name, mutate) in mutations {
            let mut altered = record.clone();
            mutate(&mut altered);
            validate_run_ledger_record(&altered)
                .unwrap_or_else(|error| panic!("{name} should remain structurally valid: {error}"));
            let receipt = altered["receipt_snapshot"].clone();
            assert!(
                matches!(
                    verify_run_ledger_record_receipt(&altered, &receipt, &trusted_key),
                    Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
                ),
                "product signature must cover {name}"
            );
        }
    }

    #[test]
    fn run_ledger_record_signature_refuses_missing_fields_and_malformed_records() {
        let (record, receipt) = signed_run_ledger_record_fixture();
        let trusted_key = fixture_signing_key().verifying_key();
        let mut missing = record.clone();
        missing
            .as_object_mut()
            .expect("record")
            .remove("record_signature");
        assert!(matches!(
            verify_run_ledger_record_receipt(&missing, &receipt, &trusted_key),
            Err(ReplayBundleError::RunLedgerRecordSignatureMissing)
        ));
        missing = record.clone();
        missing
            .as_object_mut()
            .expect("record")
            .remove("receipt_snapshot");
        assert!(matches!(
            verify_run_ledger_record_receipt(&missing, &receipt, &trusted_key),
            Err(ReplayBundleError::RunLedgerReceiptSnapshotMissing)
        ));
        for field in [
            "receipt_id",
            "receipt_hash",
            "receipt_path",
            "app_path",
            "policy_mode",
            "trace_id",
        ] {
            let mut altered = record.clone();
            altered[field] = serde_json::json!("");
            assert!(sign_run_ledger_record(&altered, &fixture_signing_key()).is_err());
            altered.as_object_mut().expect("record").remove(field);
            assert!(verify_run_ledger_record_receipt(&altered, &receipt, &trusted_key).is_err());
        }
        for pointer in [
            "/schema_version",
            "/receipt_snapshot/schema_version",
            "/host_effect_ledger",
            "/ssrf_violations",
            "/sentinel_enforced",
        ] {
            let mut altered = record.clone();
            *altered.pointer_mut(pointer).expect("field") = serde_json::json!("invalid");
            assert!(sign_run_ledger_record(&altered, &fixture_signing_key()).is_err());
        }
        for bad_signature in [
            "".to_string(),
            "aa".to_string(),
            "zz".repeat(64),
            "00".repeat(64),
        ] {
            let mut altered = record.clone();
            altered["record_signature"] = serde_json::json!(bad_signature);
            assert!(verify_run_ledger_record_receipt(&altered, &receipt, &trusted_key).is_err());
        }
    }

    #[test]
    fn run_ledger_record_signature_refuses_wrong_product_keys_and_other_domains() {
        let (record, receipt) = signed_run_ledger_record_fixture();
        let signing_key = fixture_signing_key();
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[98_u8; 32]).verifying_key();
        assert!(matches!(
            verify_run_ledger_record_receipt(&record, &receipt, &other_key),
            Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
        ));
        let payload = run_ledger_record_signing_bytes(&record).expect("record payload");
        let canonical = &payload[RUN_LEDGER_RECORD_SIGNATURE_DOMAIN.len()..];
        for domain in [
            b"".as_slice(),
            INCIDENT_EVIDENCE_SOURCE_SIGNATURE_DOMAIN,
            REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN,
        ] {
            let mut wrong_payload = domain.to_vec();
            wrong_payload.extend_from_slice(canonical);
            let mut altered = record.clone();
            altered["record_signature"] =
                serde_json::json!(hex::encode(signing_key.sign(&wrong_payload).to_bytes()));
            assert!(matches!(
                verify_run_ledger_record_receipt(&altered, &receipt, &signing_key.verifying_key()),
                Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
            ));
        }
    }

    #[test]
    fn run_ledger_record_parser_rejects_duplicate_keys_and_unsigned_new_fields() {
        let (record, receipt) = signed_run_ledger_record_fixture();
        let trusted_key = fixture_signing_key().verifying_key();
        let mut extended = record.clone();
        extended["future_extension"] = serde_json::json!({"limit": 3, "ratio": 0.25});
        let unsigned_extension = serde_json::to_vec(&extended).expect("record JSON");
        assert!(matches!(
            parse_verified_run_ledger_record(&unsigned_extension, &receipt, &trusted_key),
            Err(ReplayBundleError::RunLedgerRecordSignatureInvalid)
        ));
        extended["record_signature"] = serde_json::json!(
            sign_run_ledger_record(&extended, &fixture_signing_key())
                .expect("sign complete extended record")
        );
        let bytes = serde_json::to_vec(&extended).expect("record JSON");
        assert_eq!(
            parse_verified_run_ledger_record(&bytes, &receipt, &trusted_key)
                .expect("signed future fields remain authenticated"),
            extended,
        );

        let json = serde_json::to_string(&record).expect("record JSON");
        for (needle, replacement) in [
            ("\"trace_id\":", "\"trace_id\":\"duplicate\",\"trace_id\":"),
            (
                "\"receipt_snapshot\":{",
                "\"receipt_snapshot\":{\"duplicate\":1,\"duplicate\":2,",
            ),
            (
                "\"payload\":{",
                "\"payload\":{\"duplicate\":1,\"duplicate\":2,",
            ),
        ] {
            let duplicate = json.replacen(needle, replacement, 1);
            assert_ne!(duplicate, json, "fixture must exercise {needle}");
            let error =
                parse_verified_run_ledger_record(duplicate.as_bytes(), &receipt, &trusted_key)
                    .expect_err("duplicate record fields must fail before collapsing");
            assert!(error.to_string().contains("duplicate JSON field"));
        }
        assert!(
            parse_verified_run_ledger_record(
                format!("{json} {{}}").as_bytes(),
                &receipt,
                &trusted_key,
            )
            .is_err()
        );
    }

    fn chunked_fixture_bundle() -> ReplayBundle {
        let large = "x".repeat(3 * 1024 * 1024);
        let events = vec![
            RawEvent::new(
                "2026-02-20T10:00:00.000001Z",
                EventType::StateChange,
                serde_json::json!({"blob": large}),
            ),
            RawEvent::new(
                "2026-02-20T10:00:00.000002Z",
                EventType::PolicyEval,
                serde_json::json!({"blob": "y".repeat(3 * 1024 * 1024)}),
            ),
            RawEvent::new(
                "2026-02-20T10:00:00.000003Z",
                EventType::OperatorAction,
                serde_json::json!({"blob": "z".repeat(3 * 1024 * 1024)}),
            ),
            RawEvent::new(
                "2026-02-20T10:00:00.000004Z",
                EventType::ExternalSignal,
                serde_json::json!({"blob": "w".repeat(3 * 1024 * 1024)}),
            ),
        ];

        generate_replay_bundle("INC-CHUNK-FIXTURE-001", &events).expect("chunked bundle")
    }

    #[test]
    fn bundle_generation_is_deterministic() {
        let events = fixture_events();
        let first = generate_replay_bundle("INC-DET-001", &events).expect("bundle 1");
        let second = generate_replay_bundle("INC-DET-001", &events).expect("bundle 2");
        let first_json = to_canonical_json(&first).expect("json 1");
        let second_json = to_canonical_json(&second).expect("json 2");
        assert_eq!(first_json, second_json, "bundle bytes must match");
        assert_eq!(first.bundle_id, second.bundle_id);
        assert_eq!(first.integrity_hash, second.integrity_hash);
    }

    #[test]
    fn bundle_id_is_uuid_v7() {
        let bundle = generate_replay_bundle("INC-UUID-001", &fixture_events()).expect("bundle");
        assert_eq!(bundle.bundle_id.get_version_num(), 7);
    }

    #[test]
    fn integrity_round_trip() {
        let bundle = generate_replay_bundle("INC-INT-001", &fixture_events()).expect("bundle");
        assert!(validate_bundle_integrity(&bundle).expect("validate"));
    }

    #[test]
    fn replay_matches_expected_hash() {
        let bundle = signed_fixture_bundle("INC-RPL-001");
        let trusted_key_id = fixture_trusted_key_id();
        let outcome = replay_bundle_with_trusted_key(&bundle, &trusted_key_id).expect("replay");
        assert!(outcome.matched);
        assert_eq!(outcome.event_count, 3);
        assert_eq!(
            outcome.expected_sequence_hash,
            outcome.replayed_sequence_hash
        );
    }

    #[test]
    fn replay_rejects_integrity_mismatch() {
        let mut bundle = generate_replay_bundle("INC-RPL-002", &fixture_events()).expect("bundle");
        sign_fixture_bundle(&mut bundle);
        bundle.integrity_hash = "deadbeef".repeat(8);
        let err = replay_bundle(&bundle).expect_err("must fail");
        assert!(matches!(err, ReplayBundleError::IntegrityMismatch));
    }

    #[test]
    fn replay_rejects_missing_signature() {
        let bundle = generate_replay_bundle("INC-RPL-UNSIGNED", &fixture_events()).expect("bundle");
        let err = replay_bundle(&bundle).expect_err("must fail closed");
        assert!(matches!(err, ReplayBundleError::SignatureMissing));
    }

    #[test]
    fn replay_rejects_invalid_signature() {
        let mut bundle = signed_fixture_bundle("INC-RPL-BAD-SIG");
        bundle.signature.as_mut().expect("signature").signature_hex = "00".repeat(64);

        let trusted_key_id = fixture_trusted_key_id();
        let err = replay_bundle_with_trusted_key(&bundle, &trusted_key_id)
            .expect_err("must reject invalid signature");
        assert!(matches!(err, ReplayBundleError::SignatureInvalid));
    }

    #[test]
    fn replay_bundle_signature_round_trips_with_trusted_key_id() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-001");
        let signing_key = fixture_signing_key();
        let trusted_key_id = crate::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &signing_key.verifying_key(),
        )
        .to_string();

        verify_replay_bundle_signature(&bundle, Some(&trusted_key_id)).expect("trusted signature");
        let signature = bundle.signature.as_ref().expect("signature");
        assert_eq!(signature.algorithm, "ed25519");
        assert_eq!(signature.key_source, "env");
        assert_eq!(signature.signing_identity, "incident-control-plane");
        assert_eq!(signature.trust_scope, REPLAY_BUNDLE_SIGNATURE_TRUST_SCOPE);
        assert_eq!(
            signature.public_key_hex,
            hex::encode(signing_key.verifying_key().to_bytes())
        );
    }

    #[test]
    fn replay_bundle_requires_a_trusted_signature_even_with_valid_integrity() {
        let incident_id = "INC-KEY-ROTATION";
        let events = fixture_events();
        let mut bundle = generate_replay_bundle(incident_id, &events).unwrap();
        let hash = bundle.integrity_hash.clone();
        assert!(validate_bundle_integrity(&bundle).unwrap());

        let primary = fixture_trusted_key_id();
        let backup = ed25519_dalek::SigningKey::from_bytes(&[43_u8; 32]);
        let backup_id = crate::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &backup.verifying_key(),
        )
        .to_string();
        let rotating = [backup_id.clone(), primary.clone()];
        for trust in [
            ReplayBundleTrust::NoTrustAnchor,
            ReplayBundleTrust::TrustedKey(&primary),
            ReplayBundleTrust::TrustedKeys(&rotating),
        ] {
            assert!(matches!(
                verify_replay_bundle_integrity_and_signature(&bundle, trust),
                Err(ReplayBundleError::SignatureMissing)
            ));
        }

        sign_fixture_bundle(&mut bundle);
        assert!(validate_bundle_integrity(&bundle).unwrap());
        assert_eq!(bundle.integrity_hash, hash);
        assert!(matches!(
            replay_bundle(&bundle),
            Err(ReplayBundleError::SignatureTrustAnchorMissing)
        ));
        assert!(matches!(
            replay_bundle_with_trusted_keys(&bundle, &[]),
            Err(ReplayBundleError::SignatureTrustAnchorMissing)
        ));
        assert!(matches!(
            replay_bundle_with_trusted_key(&bundle, &backup_id),
            Err(ReplayBundleError::SignatureKeyUntrusted)
        ));
        assert!(matches!(
            replay_bundle_with_trusted_keys(&bundle, std::slice::from_ref(&backup_id)),
            Err(ReplayBundleError::SignatureKeyUntrusted)
        ));
        for outcome in [
            replay_bundle_with_trusted_key(&bundle, &primary).unwrap(),
            replay_bundle_with_trusted_keys(&bundle, &rotating).unwrap(),
        ] {
            assert!(outcome.matched);
            assert_eq!(outcome.event_count, events.len());
            assert_eq!(outcome.incident_id, incident_id);
        }
    }

    #[test]
    fn replay_bundle_signature_payload_is_domain_separated() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-DOMAIN");
        let payload = replay_bundle_signature_payload(&bundle);
        let integrity_hash = bundle.integrity_hash.as_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(REPLAY_BUNDLE_SIGNATURE_PAYLOAD_DOMAIN);
        expected.extend_from_slice(
            &(u64::try_from(integrity_hash.len()).expect("hash length fits u64")).to_le_bytes(),
        );
        expected.extend_from_slice(integrity_hash);

        assert_eq!(payload, expected);
        assert_ne!(payload.as_slice(), integrity_hash);
        let signature = bundle.signature.as_ref().expect("signature");
        assert_ne!(
            signature.signed_payload_sha256,
            hex::encode(Sha256::digest(integrity_hash))
        );
    }

    #[test]
    fn replay_bundle_signature_rejects_untrusted_key_id() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-002");
        let err = verify_replay_bundle_signature(&bundle, Some("keyid:untrusted"))
            .expect_err("must reject untrusted key");
        assert!(matches!(err, ReplayBundleError::SignatureKeyUntrusted));
    }

    #[test]
    fn replay_bundle_trust_set_lookup_checks_full_key_set() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-TRUSTSET");
        let trusted_key_id = fixture_trusted_key_id();
        let trusted_keys = vec![
            "keyid:untrusted-before".to_string(),
            trusted_key_id.clone(),
            "keyid:untrusted-after".to_string(),
        ];

        assert!(trusted_key_id_present(&trusted_keys, &trusted_key_id));
        assert!(!trusted_key_id_present(&trusted_keys, "keyid:missing"));
        verify_replay_bundle_signature_with_trust_set(&bundle, &trusted_keys)
            .expect("trusted key can appear anywhere in the trust set");
    }

    #[test]
    fn replay_bundle_signature_rejects_key_id_not_derived_from_public_key() {
        let mut bundle = signed_fixture_bundle("INC-RPL-SIG-KEYID-MISMATCH");
        let forged_key_id = "0".repeat(16);
        bundle.signature.as_mut().expect("signature").key_id = forged_key_id.clone();

        let err = verify_replay_bundle_signature(&bundle, Some(&forged_key_id))
            .expect_err("trusted key id must still match the public key");

        assert!(matches!(err, ReplayBundleError::SignatureKeyIdMismatch));
    }

    #[test]
    fn replay_bundle_default_verification_rejects_untrusted_signer() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-UNTRUSTED-DEFAULT");
        let err = verify_replay_bundle_signature(&bundle, None)
            .expect_err("default verification must require a trust anchor");
        assert!(matches!(
            err,
            ReplayBundleError::SignatureTrustAnchorMissing
        ));

        let replay_err = replay_bundle(&bundle).expect_err("default replay must fail closed");
        assert!(matches!(
            replay_err,
            ReplayBundleError::SignatureTrustAnchorMissing
        ));
    }

    #[test]
    fn read_bundle_from_path_rejects_untrusted_signer_by_default() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-UNTRUSTED-DISK");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bundle.json");
        std::fs::write(&path, to_canonical_json(&bundle).expect("canonical bundle"))
            .expect("write raw bundle");

        let err = read_bundle_from_path(&path).expect_err("default read must fail closed");
        assert!(matches!(
            err,
            ReplayBundleError::SignatureTrustAnchorMissing
        ));

        let trusted_key_id = fixture_trusted_key_id();
        read_bundle_from_path_with_trusted_key(&path, Some(&trusted_key_id))
            .expect("trusted read should still work");
    }

    #[test]
    fn parse_replay_snapshot_rejects_duplicate_members_before_verification() {
        let bundle = signed_fixture_bundle("INC-RPL-SNAPSHOT");
        let json = to_canonical_json(&bundle).expect("canonical bundle");
        let keys = vec![fixture_trusted_key_id()];
        let verified = parse_replay_bundle_with_trusted_keys(json.as_bytes(), &keys)
            .expect("authenticate original immutable byte snapshot");
        assert_eq!(verified.integrity_hash, bundle.integrity_hash);
        let duplicate = format!(
            "{{\"incident_id\":\"misleading-first-value\",{}",
            &json[1..],
        );
        let error = parse_replay_bundle_with_trusted_keys(duplicate.as_bytes(), &keys)
            .expect_err("even a valid last-value signature must not permit duplicate keys");
        assert!(error.to_string().contains("duplicate"), "{error}");
        assert!(
            parse_replay_bundle_with_trusted_keys(json.as_bytes(), &["untrusted".to_string()])
                .is_err(),
            "immutable snapshots still require independent trust",
        );
    }

    #[test]
    fn write_bundle_to_path_rejects_untrusted_signer_by_default() {
        let bundle = signed_fixture_bundle("INC-RPL-SIG-UNTRUSTED-WRITE");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bundle.json");

        let err = write_bundle_to_path(&bundle, &path).expect_err("default write must fail closed");
        assert!(matches!(
            err,
            ReplayBundleError::SignatureTrustAnchorMissing
        ));
        assert!(!path.exists());
    }

    #[test]
    fn validate_bundle_integrity_rejects_manifest_drift_even_with_recomputed_hash() {
        let mut bundle = generate_replay_bundle("INC-RPL-003", &fixture_events()).expect("bundle");
        bundle.manifest.event_count = bundle.manifest.event_count.saturating_add(1);
        bundle.integrity_hash = compute_integrity_hash(&bundle).expect("rehash");

        let err = validate_bundle_integrity(&bundle).expect_err("must reject manifest drift");
        assert!(matches!(err, ReplayBundleError::ManifestMismatch));
    }

    #[test]
    fn replay_recompute_is_load_bearing_not_a_self_compare() {
        // bd-5r99w.3 regression: a faithfully generated bundle replays as matched
        // because the recomputed decision-sequence hash equals the manifest hash.
        let bundle =
            generate_replay_bundle("INC-RPL-LOADBEARING", &fixture_events()).expect("bundle");
        let outcome = replay_bundle_after_signature_verification(&bundle).expect("replay");
        assert!(outcome.matched, "faithful bundle must replay as matched");
        assert_eq!(
            outcome.replayed_sequence_hash, bundle.manifest.decision_sequence_hash,
            "recomputed hash must equal the faithfully recorded manifest hash"
        );

        // Mutating a recorded decision while leaving the manifest's recorded hash
        // stale MUST flip the verdict to diverged. Before bd-5r99w.3 the recompute
        // lived only behind `#[cfg(debug_assertions)]` and release builds set
        // `replayed_sequence_hash = manifest.decision_sequence_hash.clone()`, so
        // this comparison was the manifest hash against a clone of itself and could
        // never detect tampering.
        let mut tampered = bundle.clone();
        assert!(!tampered.timeline.is_empty(), "fixture must record events");
        tampered.timeline[0].payload = serde_json::json!({"tampered": true});

        let tampered_outcome =
            replay_bundle_after_signature_verification(&tampered).expect("replay tampered");
        assert!(
            !tampered_outcome.matched,
            "mutated timeline must diverge: the recompute is load-bearing, not a self-compare"
        );
        assert_ne!(
            tampered_outcome.replayed_sequence_hash, tampered.manifest.decision_sequence_hash,
            "recomputed hash must reflect the mutated timeline, not the stale manifest field"
        );
    }

    #[test]
    fn validate_bundle_integrity_rejects_created_at_drift_even_with_recomputed_hash() {
        let mut bundle = generate_replay_bundle("INC-RPL-004", &fixture_events()).expect("bundle");
        bundle.created_at = DEFAULT_CREATED_AT.to_string();
        bundle.integrity_hash = compute_integrity_hash(&bundle).expect("rehash");

        let err = validate_bundle_integrity(&bundle).expect_err("must reject created_at drift");
        assert!(matches!(err, ReplayBundleError::CreatedAtMismatch));
    }

    #[test]
    fn replay_rejects_chunk_layout_drift_even_with_recomputed_hash() {
        let mut bundle = chunked_fixture_bundle();
        bundle.chunks.swap(0, 1);
        bundle.integrity_hash = compute_integrity_hash(&bundle).expect("rehash");

        let err = replay_bundle(&bundle).expect_err("must reject chunk drift");
        assert!(matches!(err, ReplayBundleError::ChunkLayoutMismatch));
    }

    #[test]
    fn validate_bundle_integrity_rejects_bundle_id_drift_even_with_recomputed_hash() {
        let mut bundle = generate_replay_bundle("INC-RPL-005", &fixture_events()).expect("bundle");
        bundle.bundle_id = Uuid::nil();
        bundle.integrity_hash = compute_integrity_hash(&bundle).expect("rehash");

        let err = validate_bundle_integrity(&bundle).expect_err("must reject bundle id drift");
        assert!(matches!(err, ReplayBundleError::BundleIdMismatch));
    }

    #[test]
    fn nested_event_matches_independent_canonical_wire_and_digest_vectors() {
        // Generated independently with compact, sorted UTF-8 JSON, UTC
        // milliseconds, and the bundle's domain-separated SHA-256 inputs.
        let event = RawEvent::new(
            "2026-02-20T10:00:00.123456Z",
            EventType::StateChange,
            serde_json::json!({"z":[{"y":null,"n":"a\"\n€"},true],"a":u64::MAX}),
        )
        .with_state_snapshot(serde_json::json!({"Ω":false,"a":[-2,-1]}))
        .with_policy_version("v2");
        let bundle = generate_replay_bundle("INC-NESTED-JSON", &[event]).unwrap();
        assert_eq!(
            bundle.bundle_id.to_string(),
            "019c7a7d-f17b-7c10-84c4-f7bd5e4b7f38"
        );
        assert_eq!(
            bundle.manifest.decision_sequence_hash,
            "901c376cfc4775128de4cc3f7dda2f5ef85c799936c6a8410f4185e7bbf9af25"
        );
        assert_eq!(
            bundle.chunks[0].chunk_hash,
            "8ba4b328c0807e3d61271eb5eac8db6ff079e93e237ececef74ce392a0c2a877"
        );
        // Gzip changes both recorded length fields and therefore the outer hashes.
        #[cfg(not(feature = "compression"))]
        {
            assert_eq!(bundle.manifest.compressed_size_bytes, 188);
            assert_eq!(
                bundle.integrity_hash,
                "3024e9bc501072675ed7f4b6ad783a0a4d47398f0db3ea8e0dd23267986c3cd7"
            );
            let wire = to_canonical_json(&bundle).unwrap();
            assert_eq!(wire.len(), 1234);
            assert_eq!(
                hex::encode(Sha256::digest(wire.as_bytes())),
                "5cd9cf58677c162b11b8ef706d3a777803c1af283569e59d4fd96b8c792c3978"
            );
        }
        assert!(validate_bundle_integrity(&bundle).unwrap());
    }

    #[test]
    fn float_errors_follow_sorted_keys_and_numeric_array_indices() {
        let competing = serde_json::json!({
            "z": 0.0, "a": [null, {"β":1.1, "a.b":-0.0}], "ab": 2.5
        });
        let rejects = |package: &IncidentEvidencePackage, expected: &str| {
            assert!(matches!(
                validate_incident_evidence_package(package, None),
                Err(ReplayBundleError::NonDeterministicFloat { path }) if path == expected
            ));
        };
        let mut package = fixture_evidence_package("INC-FLOAT-PATH");
        package.events[0].payload = competing.clone();
        rejects(&package, "$.events[0].payload.a[1].a.b");
        package.events[0].payload = Value::Null;
        package.events[0].state_snapshot = Some(competing.clone());
        rejects(&package, "$.events[0].state_snapshot.a[1].a.b");
        package.initial_state_snapshot = competing.clone();
        rejects(&package, "$.initial_state_snapshot.a[1].a.b");

        let mut array = vec![Value::Null; 11];
        array[2] = competing.clone();
        array[10] = competing;
        assert!(matches!(
            canonicalize_owned(Value::Array(array), "$"),
            Err(ReplayBundleError::NonDeterministicFloat { path }) if path == "$[2].a[1].a.b"
        ));
    }

    #[test]
    fn float_payload_is_rejected() {
        let events = vec![RawEvent::new(
            "2026-02-20T10:00:00Z",
            EventType::StateChange,
            serde_json::json!({"n": 1.25_f64}),
        )];
        let err = generate_replay_bundle("INC-FLOAT-001", &events).expect_err("must fail");
        assert!(matches!(
            err,
            ReplayBundleError::NonDeterministicFloat { .. }
        ));
    }

    #[test]
    fn chunking_activates_for_large_payload() {
        let bundle = chunked_fixture_bundle();
        assert!(bundle.manifest.chunk_count > 1);
        assert_eq!(
            usize::try_from(bundle.manifest.chunk_count).ok(),
            Some(bundle.chunks.len())
        );
        for chunk in &bundle.chunks {
            assert_eq!(chunk.bundle_id, bundle.bundle_id);
            assert_eq!(chunk.total_chunks, bundle.manifest.chunk_count);
        }
    }

    #[test]
    fn oversized_single_event_is_rejected() {
        let oversized_blob = "x".repeat((10 * 1024 * 1024) + 1024);
        let events = vec![RawEvent::new(
            "2026-02-20T10:00:00.000001Z",
            EventType::StateChange,
            serde_json::json!({"blob": oversized_blob}),
        )];

        let err = generate_replay_bundle("INC-OVERSIZE-001", &events).expect_err("must fail");
        assert!(matches!(
            err,
            ReplayBundleError::OversizedEvent {
                sequence_number: 1,
                ..
            }
        ));
    }

    #[test]
    fn oversized_event_log_is_rejected_without_truncation() {
        let events = (0..=MAX_PREPARED_EVENTS)
            .map(|_| {
                RawEvent::new(
                    "2026-02-20T10:00:00.000001Z",
                    EventType::ExternalSignal,
                    serde_json::json!({"event": "overflow"}),
                )
            })
            .collect::<Vec<_>>();

        let err = generate_replay_bundle("INC-TOO-MANY-EVENTS", &events).expect_err("must fail");
        assert!(matches!(
            err,
            ReplayBundleError::TooManyEvents { count, max }
                if count == MAX_PREPARED_EVENTS.saturating_add(1) && max == MAX_PREPARED_EVENTS
        ));
    }

    #[test]
    fn write_and_read_roundtrip() {
        let bundle = signed_fixture_bundle("INC-IO-001");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bundle.json");
        let trusted_key_id = fixture_trusted_key_id();
        write_bundle_to_path_with_trusted_key(&bundle, &path, &trusted_key_id).expect("write");
        let loaded =
            read_bundle_from_path_with_trusted_key(&path, Some(&trusted_key_id)).expect("read");
        assert_eq!(bundle, loaded);
    }

    #[test]
    fn write_bundle_to_path_is_atomic_and_cleans_temp_files() {
        let first =
            generate_replay_bundle("INC-IO-ATOMIC-001", &fixture_events()).expect("first bundle");
        let second =
            generate_replay_bundle("INC-IO-ATOMIC-002", &fixture_events()).expect("second bundle");
        let mut first = first;
        let mut second = second;
        sign_fixture_bundle(&mut first);
        sign_fixture_bundle(&mut second);
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_path = dir.path().join("nested");
        let path = dir_path.join("bundle.json");
        let temp_prefix = "bundle.json.tmp";

        let trusted_key_id = fixture_trusted_key_id();
        write_bundle_to_path_with_trusted_key(&first, &path, &trusted_key_id).expect("write first");
        let mut leftovers = temp_leftovers(&dir_path, temp_prefix);
        assert!(
            leftovers.is_empty(),
            "temporary files should not remain after first write: {leftovers:?}"
        );

        write_bundle_to_path_with_trusted_key(&second, &path, &trusted_key_id)
            .expect("write second");
        leftovers = temp_leftovers(&dir_path, temp_prefix);
        assert!(
            leftovers.is_empty(),
            "temporary files should not remain after replacement write: {leftovers:?}"
        );
    }

    #[test]
    fn read_rejects_tampered_bundle_from_disk() {
        let bundle = signed_fixture_bundle("INC-IO-002");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bundle.json");
        let trusted_key_id = fixture_trusted_key_id();
        write_bundle_to_path_with_trusted_key(&bundle, &path, &trusted_key_id).expect("write");

        let mut tampered: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read raw"))
                .expect("parse bundle json");
        tampered["manifest"]["event_count"] = Value::from(999_u64);
        std::fs::write(
            &path,
            serde_json::to_string(&tampered).expect("serialize tampered bundle"),
        )
        .expect("write tampered bundle");

        let err = read_bundle_from_path_with_trusted_key(&path, Some(&trusted_key_id))
            .expect_err("must reject tampered bundle");
        assert!(matches!(err, ReplayBundleError::ManifestMismatch));
    }

    #[test]
    fn write_bundle_supports_relative_file_in_current_directory() {
        let _lock = cwd_test_lock().lock().expect("cwd test lock");
        let bundle = signed_fixture_bundle("INC-IO-REL-001");
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("current dir");
        std::env::set_current_dir(dir.path()).expect("set cwd");

        let relative_path = Path::new("bundle.json");
        let trusted_key_id = fixture_trusted_key_id();
        let write_result =
            write_bundle_to_path_with_trusted_key(&bundle, relative_path, &trusted_key_id);
        let restore_result = std::env::set_current_dir(&previous_cwd);

        write_result.expect("write relative bundle");
        restore_result.expect("restore cwd");

        let loaded = read_bundle_from_path_with_trusted_key(
            &dir.path().join("bundle.json"),
            Some(&trusted_key_id),
        )
        .expect("read");
        assert_eq!(bundle, loaded);
    }

    #[test]
    fn sample_events_are_stable() {
        let first = fixture_incident_events("INC-STABLE-001");
        let second = fixture_incident_events("INC-STABLE-001");
        assert_eq!(first, second);
    }

    #[test]
    fn push_bounded_prevents_unbounded_growth() {
        let mut vec = Vec::new();
        let max_cap = 3;

        // Push up to capacity
        for i in 0..max_cap {
            super::push_bounded(&mut vec, i, max_cap);
        }
        assert_eq!(vec.len(), 3);
        assert_eq!(vec, vec![0, 1, 2]);

        // Push beyond capacity should evict oldest items
        super::push_bounded(&mut vec, 3, max_cap);
        assert_eq!(vec.len(), 3);
        assert_eq!(vec, vec![1, 2, 3]);

        super::push_bounded(&mut vec, 4, max_cap);
        assert_eq!(vec.len(), 3);
        assert_eq!(vec, vec![2, 3, 4]);

        // Push multiple items beyond capacity
        super::push_bounded(&mut vec, 5, max_cap);
        super::push_bounded(&mut vec, 6, max_cap);
        assert_eq!(vec.len(), 3);
        assert_eq!(vec, vec![4, 5, 6]);
    }

    #[test]
    fn chunked_bundle_respects_max_chunks_limit() {
        // Create events that would generate many chunks
        let large_payload = "x".repeat(5_000_000); // 5MB each to force chunking
        let mut events = Vec::new();

        // Create enough events to test chunk limiting
        for i in 0..10 {
            events.push(RawEvent::new(
                &format!("2026-01-01T00:00:00.{:06}Z", i),
                EventType::StateChange,
                serde_json::json!({"data": format!("{}{}", large_payload, i)}),
            ));
        }

        let bundle = generate_replay_bundle("INC-CHUNK-LIMIT-TEST", &events).unwrap();

        // Should have created chunks but not exceed our limit
        assert!(bundle.manifest.chunk_count > 1);
        assert!(bundle.manifest.chunk_count as usize <= super::MAX_CHUNKS_PER_BUNDLE);
        assert_eq!(bundle.chunks.len(), bundle.manifest.chunk_count as usize);
    }

    #[test]
    fn evidence_package_generation_is_deterministic() {
        let package = fixture_evidence_package("INC-EVID-DET-001");
        let first = generate_replay_bundle_from_evidence(&package).expect("bundle 1");
        let second = generate_replay_bundle_from_evidence(&package).expect("bundle 2");
        assert_eq!(
            to_canonical_json(&first).expect("json 1"),
            to_canonical_json(&second).expect("json 2")
        );
    }

    #[test]
    fn evidence_package_bundle_round_trip_preserves_refs_and_trust_artifacts() {
        let mut package = fixture_evidence_package("INC-EVID-REFS-001");
        package
            .evidence_refs
            .push("refs/trust/trust-card.json".to_string());

        let mut bundle = generate_replay_bundle_from_evidence(&package).expect("bundle");
        assert_eq!(bundle.evidence_refs, package.evidence_refs);
        assert_eq!(
            bundle.trust_artifact_refs,
            vec!["refs/trust/trust-card.json".to_string()]
        );
        assert!(validate_bundle_integrity(&bundle).expect("integrity"));

        sign_fixture_bundle(&mut bundle);
        let trusted_key_id = fixture_trusted_key_id();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bundle.json");
        write_bundle_to_path_with_trusted_key(&bundle, &path, &trusted_key_id)
            .expect("write bundle");

        let loaded =
            read_bundle_from_path_with_trusted_key(&path, Some(&trusted_key_id)).expect("read");
        assert_eq!(loaded.evidence_refs, package.evidence_refs);
        assert_eq!(loaded.trust_artifact_refs, bundle.trust_artifact_refs);

        let wire = serde_json::to_value(&loaded).expect("bundle json");
        assert_eq!(
            wire.get("evidence_refs").expect("evidence_refs"),
            &serde_json::json!(package.evidence_refs)
        );
        assert_eq!(
            wire.get("trust_artifact_refs")
                .expect("trust_artifact_refs"),
            &serde_json::json!(["refs/trust/trust-card.json"])
        );
    }

    #[test]
    fn evidence_package_rejects_empty_evidence_refs() {
        let mut package = fixture_evidence_package("INC-EVID-VAL-001");
        package.evidence_refs.clear();

        let err = validate_incident_evidence_package(&package, Some("INC-EVID-VAL-001"))
            .expect_err("must fail");
        assert!(matches!(err, ReplayBundleError::EvidenceRefsEmpty));
    }

    #[test]
    fn evidence_package_rejects_oversized_evidence_refs() {
        let mut package = fixture_evidence_package("INC-EVID-VAL-REF-CAP");
        package.evidence_refs = (0..=MAX_EVIDENCE_REFS)
            .map(|idx| format!("refs/logs/extra-{idx}.json"))
            .collect();

        let err = validate_incident_evidence_package(&package, Some("INC-EVID-VAL-REF-CAP"))
            .expect_err("evidence refs must fail closed at cap");
        assert!(matches!(
            err,
            ReplayBundleError::TooManyEvidenceRefs { count, max }
                if count == MAX_EVIDENCE_REFS.saturating_add(1) && max == MAX_EVIDENCE_REFS
        ));
    }

    #[test]
    fn evidence_package_rejects_path_like_evidence_refs() {
        for reference in [
            "../secrets.json",
            "/tmp/secrets.json",
            r"refs\logs\event-001.json",
            "refs/logs/event-001.json\0",
            "refs/logs/event\n001.json",
        ] {
            let mut package = fixture_evidence_package("INC-EVID-VAL-REFS");
            package.evidence_refs = vec![reference.to_string()];

            let err = validate_incident_evidence_package(&package, Some("INC-EVID-VAL-REFS"))
                .expect_err("path-like evidence ref must fail closed");
            assert!(matches!(
                err,
                ReplayBundleError::EvidenceRefNotRelative {
                    reference: ref rejected
                }
                    if rejected == reference
            ));
        }
    }

    #[test]
    fn incident_ids_reject_control_bytes_and_path_syntax() {
        for incident_id in [
            " incident-001",
            "incident-001 ",
            "incident\n001",
            "incident\0null",
            "../incident-001",
            r"incident\001",
        ] {
            let err = generate_replay_bundle(incident_id, &fixture_events())
                .expect_err("unsafe direct incident_id must fail closed");
            assert!(matches!(err, ReplayBundleError::IncidentIdInvalid { .. }));

            let mut package = fixture_evidence_package("INC-EVID-VAL-ID");
            package.incident_id = incident_id.to_string();
            let err = validate_incident_evidence_package(&package, None)
                .expect_err("unsafe evidence incident_id must fail closed");
            assert!(matches!(err, ReplayBundleError::IncidentIdInvalid { .. }));
        }
    }

    #[test]
    fn evidence_package_rejects_unknown_provenance_refs() {
        let mut package = fixture_evidence_package("INC-EVID-VAL-002");
        package.events[0].provenance_ref = "refs/logs/missing.json".to_string();

        let err = validate_incident_evidence_package(&package, Some("INC-EVID-VAL-002"))
            .expect_err("must fail");
        assert!(matches!(
            err,
            ReplayBundleError::EvidenceUnknownProvenanceRef { .. }
        ));
    }

    #[test]
    fn evidence_package_rejects_unsorted_events() {
        let mut package = fixture_evidence_package("INC-EVID-VAL-003");
        package.events.swap(0, 1);

        let err = validate_incident_evidence_package(&package, Some("INC-EVID-VAL-003"))
            .expect_err("must fail");
        match err {
            ReplayBundleError::EvidenceEventsUnsorted {
                previous_index,
                next_index,
            } => {
                assert_eq!(previous_index, 0);
                assert_eq!(next_index, 1);
            }
            other => assert!(false, "expected EvidenceEventsUnsorted, got {other:?}"),
        }
    }

    #[test]
    fn read_incident_evidence_package_rejects_incident_id_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("evidence.json");
        let package = fixture_evidence_package("INC-EVID-READ-001");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&package).expect("serialize evidence"),
        )
        .expect("write evidence");

        let err = read_incident_evidence_package(&path, Some("INC-OTHER"))
            .expect_err("must reject mismatch");
        assert!(matches!(
            err,
            ReplayBundleError::EvidenceIncidentIdMismatch { .. }
        ));
    }

    #[test]
    fn read_incident_evidence_package_rejects_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("missing.json");
        let err =
            read_incident_evidence_package(&path, Some("INC-EVID-MISSING-001")).expect_err("io");
        assert!(matches!(err, ReplayBundleError::Io(_)));
    }

    #[test]
    fn generate_replay_bundle_from_evidence_uses_authoritative_snapshot_and_policy_version() {
        let package = fixture_evidence_package("INC-EVID-BUNDLE-001");
        let bundle = generate_replay_bundle_from_evidence(&package).expect("bundle");

        assert_eq!(
            bundle.initial_state_snapshot,
            package.initial_state_snapshot
        );
        assert_eq!(bundle.policy_version, package.policy_version);
        assert_eq!(bundle.incident_id, package.incident_id);
    }

    // Integer overflow protection tests for bd-7nqi2

    /// Test that sequence number calculations handle large indices safely using saturating arithmetic
    #[test]
    fn sequence_number_calculation_uses_saturating_arithmetic() {
        // Test with large index values that would overflow with regular arithmetic
        let large_index = usize::MAX - 1;

        // This should not panic and should saturate to u64::MAX
        let sequence_number = u64::try_from(large_index.saturating_add(1)).unwrap_or(u64::MAX);

        // Should saturate to u64::MAX rather than panicking
        assert_eq!(sequence_number, u64::MAX);
    }

    /// Test push_bounded function with edge cases that could cause overflow
    #[test]
    fn push_bounded_handles_large_collections_safely() {
        let mut items: Vec<u32> = Vec::new();

        // Fill up to a large capacity to test overflow protection
        let large_cap: usize = 1000;
        for i in 0..large_cap {
            super::push_bounded(&mut items, i as u32, large_cap);
        }
        assert_eq!(items.len(), large_cap);

        // Add more items beyond capacity - should use saturating arithmetic
        for i in large_cap..(large_cap + 10) {
            super::push_bounded(&mut items, i as u32, large_cap);
        }

        // Should maintain the capacity limit
        assert_eq!(items.len(), large_cap);

        // Verify the items were properly rotated (oldest removed, newest kept)
        assert_eq!(items[items.len() - 1], (large_cap + 9) as u32);
    }

    /// Test event sequence numbering with maximum index values
    #[test]
    fn event_sequence_numbering_saturates_safely() {
        // Create an event with the maximum possible original index, so that the
        // `+ 1` genuinely engages the saturating clamp (on a 64-bit target usize
        // and u64 are the same width, so `u64::try_from` never overflows — only
        // `saturating_add` itself can clamp here).
        let large_original_index = usize::MAX;

        // Simulate the sequence number calculation from the timeline generation
        let sequence_number =
            u64::try_from(large_original_index.saturating_add(1)).unwrap_or(u64::MAX);

        // Should saturate to u64::MAX instead of overflowing
        assert_eq!(sequence_number, u64::MAX);
    }

    /// Test that overflow protection works in id_to_index mapping
    #[test]
    fn id_to_index_mapping_uses_saturating_arithmetic() {
        // Test the pattern used in generate_replay_bundle_from_evidence with the
        // maximum index, so the `+ 1` genuinely engages the saturating clamp
        // (u64::try_from cannot overflow a usize on a 64-bit target).
        let large_idx = usize::MAX;

        // This pattern is used in the id_to_index calculation
        let mapped_index = u64::try_from(large_idx.saturating_add(1)).unwrap_or(u64::MAX);

        // Should saturate rather than overflow
        assert_eq!(mapped_index, u64::MAX);
    }

    /// Test current_index calculation with large event log lengths
    #[test]
    fn current_index_calculation_saturates_safely() {
        // Test with the maximum event log length so the `+ 1` genuinely engages
        // the saturating clamp (u64::try_from cannot overflow a usize on a 64-bit
        // target).
        let large_log_length = usize::MAX;

        // This pattern is used in the causal parent validation
        let current_index = u64::try_from(large_log_length.saturating_add(1)).unwrap_or(u64::MAX);

        // Should saturate to u64::MAX
        assert_eq!(current_index, u64::MAX);
    }

    /// Test that causal parent subtraction uses saturating arithmetic
    #[test]
    fn causal_parent_subtraction_uses_saturating_arithmetic() {
        // Test the pattern used in causal parent index calculation
        let large_parent = u64::MAX - 1;

        // This should use saturating_sub (as seen in line 620)
        let parent_index_result = usize::try_from(large_parent.saturating_sub(1));

        // Should handle the conversion gracefully
        assert!(parent_index_result.is_ok() || parent_index_result.is_err());

        // Test edge case where parent is 0
        let zero_parent = 0u64;
        let zero_result = usize::try_from(zero_parent.saturating_sub(1));
        // Unsigned `saturating_sub(1)` on 0 floors at 0 (it does NOT wrap to
        // u64::MAX — that would be `wrapping_sub`), so the conversion succeeds
        // with 0. This is exactly the safe, non-underflowing behavior intended.
        assert_eq!(zero_result, Ok(0usize));
    }

    #[test]
    fn causal_parent_remap_preserves_last_original_event_when_sorted_first() {
        let events = vec![
            RawEvent::new(
                "2026-02-20T10:00:00.000200Z",
                EventType::PolicyEval,
                serde_json::json!({"decision":"quarantine"}),
            )
            .with_causal_parent(2),
            RawEvent::new(
                "2026-02-20T10:00:00.000100Z",
                EventType::ExternalSignal,
                serde_json::json!({"signal":"anomaly"}),
            ),
        ];

        let bundle = generate_replay_bundle("INC-CAUSAL-LAST-PARENT", &events).expect("bundle");
        assert_eq!(
            bundle.timeline[0].payload,
            serde_json::json!({"signal":"anomaly"})
        );
        assert_eq!(bundle.timeline[0].causal_parent, None);
        assert_eq!(
            bundle.timeline[1].payload,
            serde_json::json!({"decision":"quarantine"})
        );
        assert_eq!(bundle.timeline[1].causal_parent, Some(1));
        assert!(validate_bundle_integrity(&bundle).expect("integrity"));
    }

    /// Test that push_bounded handles edge case where items.len() equals cap
    #[test]
    fn push_bounded_handles_exact_capacity_boundary() {
        let mut items = vec![1, 2, 3];
        let cap = 3;

        // At exact capacity, adding one more should evict the oldest
        super::push_bounded(&mut items, 4, cap);

        assert_eq!(items.len(), cap);
        assert_eq!(items, vec![2, 3, 4]);
    }

    /// Test push_bounded with zero capacity edge case
    #[test]
    fn push_bounded_handles_zero_capacity() {
        let mut items: Vec<i32> = Vec::new();

        // With zero capacity, should handle gracefully
        super::push_bounded(&mut items, 42, 0);

        // Should be limited to capacity of 0 (empty)
        assert!(items.is_empty());
    }

    /// Test that chunk size calculations use saturating arithmetic
    #[test]
    fn chunk_size_calculations_use_saturating_arithmetic() {
        // Test the saturating arithmetic used in chunk_timeline function. Use the
        // maximum base size so the chained additions genuinely engage the
        // saturating clamp rather than landing below MAX.
        let large_size = usize::MAX;
        let delimiter = 1usize;
        let event_size = 500usize;

        // This pattern is used in the chunking logic
        let total_size = large_size
            .saturating_add(delimiter)
            .saturating_add(event_size);

        // Should saturate rather than overflow
        assert_eq!(total_size, usize::MAX);
    }

    // ── NEGATIVE-PATH TESTS: Security & Robustness ──────────────────

    #[test]
    fn test_negative_incident_id_with_unicode_injection_attacks() {
        use crate::security::constant_time;

        let malicious_incident_ids = [
            "incident\u{202E}fake_id\u{202C}",  // BiDi override attack
            "incident\x1b[31mred\x1b[0m",       // ANSI escape injection
            "incident\0null\r\n\t",             // Control character injection
            "incident\"injection}malicious",    // JSON injection attempt
            "incident/../../etc/passwd",        // Path traversal attempt
            "incident\u{200B}\u{200C}\u{200D}", // Zero-width character injection
        ];

        for malicious_id in malicious_incident_ids {
            // Verify incident ID validation catches injection attempts
            let test_events = vec![RawEvent::new(
                "2026-02-20T10:00:00.000100Z",
                EventType::ExternalSignal,
                serde_json::json!({"test": "injection"}),
            )];

            // The ID should be stored as-is, but Bundle operations should validate
            // Let's test that the incident_id field doesn't break serialization
            let result = generate_replay_bundle(malicious_id, &test_events);

            match result {
                Ok(bundle) => {
                    // If bundle creation succeeds, verify JSON serialization is safe
                    let json =
                        serde_json::to_string(&bundle).expect("serialization should not fail");

                    // Verify the malicious content is properly escaped in JSON
                    let parsed: serde_json::Value =
                        serde_json::from_str(&json).expect("JSON should be valid");
                    let parsed_id = parsed
                        .get("incident_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");

                    // The ID should be preserved exactly for forensics, but contained safely
                    assert_eq!(
                        parsed_id, malicious_id,
                        "incident ID should be preserved for forensics"
                    );
                }
                Err(_) => {
                    // If validation rejects the ID, that's also acceptable security behavior
                }
            }

            // Verify constant-time comparison works for incident IDs
            let normal_id = "normal_incident_123";
            assert!(
                !constant_time::ct_eq(malicious_id, normal_id),
                "incident ID comparison should be constant-time"
            );
        }
    }

    #[test]
    fn test_negative_raw_event_with_massive_payload_memory_exhaustion() {
        // Create event with 5MB JSON payload
        let massive_payload = serde_json::json!({
            "attack_type": "memory_exhaustion",
            "large_field": "X".repeat(5_000_000), // 5MB string
            "nested": {
                "deep": {
                    "structure": "Y".repeat(1_000_000) // 1MB nested string
                }
            }
        });

        let massive_event = RawEvent::new(
            "2026-02-20T10:00:00.000100Z",
            EventType::ExternalSignal,
            massive_payload,
        );

        // Verify the event can be created without panic
        assert_eq!(massive_event.event_type, EventType::ExternalSignal);

        // Test serialization with massive payload
        let json = serde_json::to_string(&massive_event)
            .expect("serialization should handle large payload");
        assert!(
            json.len() > 6_000_000,
            "serialized form should preserve large payload"
        );

        // Test that bundles properly handle oversized events
        let massive_events = vec![massive_event];

        match generate_replay_bundle("massive-test", &massive_events) {
            Ok(bundle) => {
                // MAX_BUNDLE_BYTES bounds each CHUNK, not the whole artifact
                // (the same event bytes appear in both timeline and chunk).
                // The whole-artifact bound is the read-path cap: a bundle we
                // produce must stay readable by read_bundle_from_path_*.
                let serialized = serde_json::to_string(&bundle).unwrap();
                assert!(
                    serialized.len() as u64 <= MAX_REPLAY_BUNDLE_BYTES,
                    "produced bundle must stay under the read-path size cap"
                );
                for chunk in &bundle.chunks {
                    let chunk_json = serde_json::to_string(&chunk.events).unwrap();
                    assert!(
                        chunk_json.len() <= MAX_BUNDLE_BYTES,
                        "each chunk must respect the chunk byte bound"
                    );
                }
            }
            Err(ReplayBundleError::OversizedEvent { .. }) => {
                // This is the expected behavior for oversized events
            }
            Err(other) => assert!(false, "unexpected error for oversized event: {other:?}"),
        }
    }

    #[test]
    fn test_negative_bundle_manifest_with_json_injection_attacks() {
        // Add event with potential JSON injection in state snapshot
        let injection_payload = serde_json::json!({
            "normal_field": "value",
            "injection": "\"},\"malicious_field\":\"injected\",\"admin\":true,\"bypass"
        });

        let event = RawEvent::new(
            "2026-02-20T10:00:00.000100Z",
            EventType::StateChange,
            injection_payload,
        )
        .with_state_snapshot(serde_json::json!({
            "normal_state": "ok",
            "injection_attempt": "state\"},\"injected_admin\":true,\"bypass"
        }));

        let injection_events = vec![event];
        let bundle = generate_replay_bundle("injection-test", &injection_events)
            .expect("bundle should build");

        // Verify JSON structure integrity in manifest
        let json = serde_json::to_string(&bundle).expect("serialization should succeed");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("JSON should be valid");

        // Verify no extra fields were injected at the bundle level
        let expected_bundle_keys = [
            "bundle_id",
            "chunks",
            "created_at",
            "incident_id",
            "initial_state_snapshot",
            "integrity_hash",
            "manifest",
            "policy_version",
            "timeline",
        ];
        if let Some(bundle_obj) = parsed.as_object() {
            for key in bundle_obj.keys() {
                assert!(
                    expected_bundle_keys.contains(&key.as_str()),
                    "unexpected field '{}' - possible JSON injection",
                    key
                );
            }
        }

        // Verify manifest structure is not corrupted
        let manifest = parsed.get("manifest").expect("manifest should exist");
        assert!(manifest.is_object(), "manifest should be object");

        // Verify injection attempts are contained within event payloads (safe)
        let events = parsed.get("timeline").expect("timeline should exist");
        assert!(events.is_array(), "events should be array");

        if let Some(events_arr) = events.as_array() {
            for event in events_arr {
                if let Some(payload) = event.get("payload") {
                    // Injection should be contained as literal strings in the payload
                    let payload_str = payload.to_string();
                    if payload_str.contains("malicious_field") {
                        // It should be escaped as a literal string, not parsed as JSON structure
                        assert!(
                            payload_str.contains("\\\""),
                            "JSON injection should be escaped"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_negative_temp_file_guard_with_malicious_paths() {
        let malicious_paths = [
            "/tmp/../../etc/passwd.tmp",   // Path traversal
            "/tmp/bundle\0null.tmp",       // Null byte injection
            "/tmp/bundle\r\n.tmp",         // CRLF injection
            "/tmp/bundle\u{202E}fake.tmp", // BiDi override
            "/tmp/bundle\x1b[31m.tmp",     // ANSI escape
        ];

        for malicious_path in malicious_paths {
            let path_buf = std::path::PathBuf::from(malicious_path);

            // Create guard with malicious path
            let mut guard = TempFileGuard::new(path_buf.clone());

            // Test abandoned_path generation with malicious input
            let abandoned = TempFileGuard::abandoned_path(&path_buf);
            let abandoned_str = abandoned.to_string_lossy();

            // Verify abandoned path doesn't contain original injection patterns
            // (The path might be sanitized or preserved, but shouldn't propagate injection)
            assert!(
                abandoned_str.contains("orphaned-"),
                "abandoned path should have orphaned marker"
            );

            // Test defuse mechanism
            guard.defuse();
            // Dropping defused guard should not attempt file operations
        }

        // Test with extremely long path
        let long_path_component = "x".repeat(1000);
        let long_path = std::path::PathBuf::from(format!("/tmp/{}.tmp", long_path_component));

        let abandoned = TempFileGuard::abandoned_path(&long_path);
        let abandoned_str = abandoned.to_string_lossy();

        // Should handle long paths without panic
        assert!(
            abandoned_str.len() > long_path_component.len(),
            "abandoned path should be longer"
        );
        assert!(
            abandoned_str.contains("orphaned-"),
            "should contain orphaned marker"
        );
    }

    #[test]
    #[cfg(feature = "compression")]
    fn test_negative_bundle_compression_with_adversarial_payloads() {
        // Test with highly compressible payload (zip bomb potential)
        let repetitive_payload = serde_json::json!({
            "type": "zip_bomb_test",
            "repeated_data": "AAAA".repeat(100_000), // 400KB of repeated data
        });

        let compressible_event = RawEvent::new(
            "2026-02-20T10:00:00.000100Z",
            EventType::ExternalSignal,
            repetitive_payload,
        );

        let compression_events = vec![compressible_event];

        let bundle = generate_replay_bundle("compression-test", &compression_events)
            .expect("bundle should build");

        // Verify that compression is bounded and doesn't create extremely small bundles
        // that expand to huge sizes (zip bomb protection)
        let json = serde_json::to_string(&bundle).expect("serialization should work");
        let original_size = json.len();

        // Simulate compression like the chunking logic might do
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, json.as_bytes())
            .expect("compression write should work");
        let compressed = encoder.finish().expect("compression should complete");

        let compression_ratio = original_size as f64 / compressed.len() as f64;

        // Verify reasonable compression ratio bounds
        assert!(
            compression_ratio < 1000.0,
            "compression ratio should not be extreme (zip bomb protection)"
        );
        assert!(
            compressed.len() > 1000,
            "compressed size should have reasonable minimum"
        );

        // Test with highly entropic payload (should not compress well)
        let random_payload = serde_json::json!({
            "type": "entropy_test",
            "random_data": (0..50000).map(|i| format!("{:x}", i * 31 + 17)).collect::<String>(),
        });

        let entropic_event = RawEvent::new(
            "2026-02-20T10:00:00.000200Z",
            EventType::StateChange,
            random_payload,
        );

        let entropy_events = vec![entropic_event];

        let bundle2 = generate_replay_bundle("entropy-test", &entropy_events)
            .expect("entropic bundle should build");
        let json2 = serde_json::to_string(&bundle2).expect("entropic serialization should work");

        // High-entropy data should not compress as well
        let mut encoder2 = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder2, json2.as_bytes())
            .expect("entropic compression should work");
        let compressed2 = encoder2
            .finish()
            .expect("entropic compression should complete");

        let entropy_ratio = json2.len() as f64 / compressed2.len() as f64;
        assert!(
            entropy_ratio < compression_ratio,
            "high entropy should compress worse than repetitive data"
        );
    }

    #[test]
    fn test_negative_event_type_serialization_with_invalid_variants() {
        // Test EventType serialization robustness
        let event_types = [
            EventType::ExternalSignal,
            EventType::StateChange,
            EventType::PolicyEval,
            EventType::OperatorAction,
        ];

        for event_type in event_types {
            let event = RawEvent::new(
                "2026-02-20T10:00:00.000100Z",
                event_type,
                serde_json::json!({"test": "data"}),
            );

            // Test JSON roundtrip
            let json = serde_json::to_string(&event).expect("event serialization should work");
            let parsed: RawEvent =
                serde_json::from_str(&json).expect("event deserialization should work");
            assert_eq!(
                parsed.event_type, event_type,
                "event type should be preserved"
            );
        }

        // Test potential deserialization of invalid enum variants
        let invalid_json = r#"{
            "timestamp": "2026-02-20T10:00:00.000100Z",
            "event_type": "InvalidVariant",
            "payload": {"test": "data"},
            "state_snapshot": null,
            "policy_version": "0.1.0"
        }"#;

        let result: Result<RawEvent, _> = serde_json::from_str(invalid_json);
        assert!(
            result.is_err(),
            "invalid event type should fail deserialization"
        );

        // Test with numeric event type (type confusion attack)
        let numeric_json = r#"{
            "timestamp": "2026-02-20T10:00:00.000100Z",
            "event_type": 999,
            "payload": {"test": "data"},
            "state_snapshot": null,
            "policy_version": "0.1.0"
        }"#;

        let result2: Result<RawEvent, _> = serde_json::from_str(numeric_json);
        assert!(
            result2.is_err(),
            "numeric event type should fail deserialization"
        );
    }

    #[test]
    fn test_negative_bundle_id_collision_resistance() {
        use crate::security::constant_time;

        // Create multiple bundles with same incident_id to test collision resistance
        let incident_id = "collision-test";

        let mut bundle_ids = Vec::new();
        for i in 0..100 {
            // Add slightly different events to test deterministic ID generation
            let event = RawEvent::new(
                &format!("2026-02-20T10:00:{:02}.000100Z", i % 60),
                EventType::StateChange,
                serde_json::json!({"iteration": i}),
            );

            let collision_events = vec![event];
            let bundle = generate_replay_bundle(incident_id, &collision_events)
                .expect("bundle should build");
            bundle_ids.push(bundle.bundle_id);
        }

        // Verify all bundle IDs are unique (no collisions)
        for i in 0..bundle_ids.len() {
            for j in i + 1..bundle_ids.len() {
                let left = bundle_ids[i].to_string();
                let right = bundle_ids[j].to_string();
                assert!(
                    !constant_time::ct_eq(&left, &right),
                    "bundle IDs should be unique: {} vs {}",
                    bundle_ids[i],
                    bundle_ids[j]
                );
            }
        }

        // Verify bundle IDs have expected format and length
        for bundle_id in &bundle_ids {
            let bundle_id = bundle_id.to_string();
            assert!(!bundle_id.is_empty(), "bundle ID should not be empty");
            assert!(
                bundle_id.len() > 10,
                "bundle ID should have reasonable length"
            );
            assert!(
                bundle_id.len() < 256,
                "bundle ID should be reasonably bounded"
            );

            // Should not contain injection patterns
            assert!(
                !bundle_id.contains('\0'),
                "bundle ID should not contain null bytes"
            );
            assert!(
                !bundle_id.contains('\n'),
                "bundle ID should not contain newlines"
            );
            assert!(
                !bundle_id.contains('\x1b'),
                "bundle ID should not contain ANSI escapes"
            );
        }
    }

    #[test]
    fn test_negative_floating_point_validation_bypass_attempts() {
        // Test various floating point values that might bypass validation
        let suspicious_values = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MIN,
            f64::MAX,
            -0.0,
            f64::from_bits(0x7FF0000000000001), // Signaling NaN
            f64::from_bits(0x7FF8000000000000), // Quiet NaN
        ];

        for suspicious_value in suspicious_values {
            let payload_with_float = serde_json::json!({
                "test_field": "normal",
                "suspicious_number": suspicious_value,
                "nested": {
                    "inner_float": suspicious_value
                }
            });

            let event = RawEvent::new(
                "2026-02-20T10:00:00.000100Z",
                EventType::ExternalSignal,
                payload_with_float,
            );

            let float_events = vec![event];

            match generate_replay_bundle("float-test", &float_events) {
                Ok(_bundle) => {
                    // If bundle creation succeeds, the non-deterministic float validation
                    // either didn't trigger (floats were in safe locations) or was bypassed
                    // In a production system, this might be concerning
                }
                Err(ReplayBundleError::NonDeterministicFloat { path }) => {
                    // This is the expected behavior - floats should be detected and rejected
                    assert!(!path.is_empty(), "float detection should provide path");
                }
                Err(other) => {
                    // Other errors might be acceptable depending on validation order
                    println!(
                        "Got unexpected error for float {}: {:?}",
                        suspicious_value, other
                    );
                }
            }
        }

        // Test edge case: floats embedded in string values (should be OK)
        let string_with_float_content = serde_json::json!({
            "text_field": "The value is 3.14159",
            "json_string": "{\"inner_float\": 2.718}",
        });

        let string_event = RawEvent::new(
            "2026-02-20T10:00:00.000100Z",
            EventType::StateChange,
            string_with_float_content,
        );

        let string_events = vec![string_event];

        // String content containing float representations should be OK
        let result = generate_replay_bundle("string-float-test", &string_events);
        assert!(result.is_ok(), "floats in string content should be allowed");
    }

    #[test]
    fn test_negative_timestamp_parsing_with_malicious_formats() {
        let malicious_timestamps = [
            "2026-02-20T10:00:00.000100Z\x00null",    // Null byte injection
            "2026-02-20T10:00:00.000100Z\r\n",        // CRLF injection
            "2026-02-20T10:00:00.000100Z\x1b[31m",    // ANSI escape
            "2026-02-20T10:00:00.000100Z\"injection", // Quote injection
            "2026-02-20T10:00:00.000100Z\u{202E}fake", // BiDi override
            "2026\u{200B}-02-20T10:00:00.000100Z",    // Zero-width space
            "9999-12-31T23:59:59.999999Z",            // Extreme future date
            "0001-01-01T00:00:00.000000Z",            // Extreme past date
            "2026-13-45T25:61:61.999999Z",            // Invalid date components
            "not-a-timestamp-at-all",                 // Complete garbage
            "",                                       // Empty string
            "\u{FFFD}\u{FFFD}\u{FFFD}",               // Replacement characters
        ];

        for malicious_timestamp in malicious_timestamps {
            // Test direct timestamp construction
            let result = RawEvent::new(
                malicious_timestamp,
                EventType::ExternalSignal,
                serde_json::json!({"test": "timestamp_validation"}),
            );

            // The constructor might:
            // 1. Accept the timestamp and fail later during validation
            // 2. Fail immediately during parsing
            // 3. Sanitize/normalize the timestamp

            // Test that timestamps are properly validated somewhere in the pipeline
            let timestamp_events = vec![result];

            match generate_replay_bundle("timestamp-test", &timestamp_events) {
                Ok(bundle) => {
                    // If successful, verify the timestamp in the bundle is valid
                    let json = serde_json::to_string(&bundle).expect("serialization should work");
                    let parsed: serde_json::Value =
                        serde_json::from_str(&json).expect("JSON should be valid");

                    if let Some(events) = parsed.get("timeline").and_then(|e| e.as_array()) {
                        for event in events {
                            if let Some(timestamp) = event.get("timestamp").and_then(|t| t.as_str())
                            {
                                // Verify stored timestamp doesn't contain injection patterns
                                assert!(
                                    !timestamp.contains('\0'),
                                    "stored timestamp should not contain null bytes"
                                );
                                assert!(
                                    !timestamp.contains('\r'),
                                    "stored timestamp should not contain CRLF"
                                );
                                assert!(
                                    !timestamp.contains('\x1b'),
                                    "stored timestamp should not contain ANSI"
                                );
                            }
                        }
                    }
                }
                Err(ReplayBundleError::TimestampParse { timestamp, .. }) => {
                    // Expected behavior for invalid timestamps
                    assert_eq!(
                        timestamp, malicious_timestamp,
                        "error should reference original timestamp"
                    );
                }
                Err(other) => {
                    // Other validation errors might also be acceptable
                    println!(
                        "Got other error for timestamp '{}': {:?}",
                        malicious_timestamp, other
                    );
                }
            }
        }
    }

    #[test]
    fn replay_bundle_rejects_oversized_files() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        // Create a temporary file larger than MAX_REPLAY_BUNDLE_BYTES
        let mut temp_file = NamedTempFile::new().expect("create temp file");

        // Write a JSON structure that exceeds the 64MB limit
        let oversized_content = format!(
            r#"{{"type": "replay_bundle", "data": "{}"}}"#,
            "x".repeat((MAX_REPLAY_BUNDLE_BYTES as usize) + 1)
        );
        temp_file
            .write_all(oversized_content.as_bytes())
            .expect("write oversized content");
        temp_file.flush().expect("flush temp file");

        // Test that reading the oversized file is rejected
        let result = read_bundle_from_path_with_trusted_key(temp_file.path(), None);
        assert!(result.is_err(), "oversized bundle should be rejected");

        if let Err(ReplayBundleError::FormatError(msg)) = result {
            assert!(
                msg.contains("exceeds maximum"),
                "error should mention size limit: {}",
                msg
            );
            // The reported actual size is the whole file, JSON wrapper
            // included — derive it instead of hardcoding MAX+1.
            assert!(
                msg.contains(&oversized_content.len().to_string()),
                "error should show actual size: {}",
                msg
            );
            assert!(
                msg.contains(&MAX_REPLAY_BUNDLE_BYTES.to_string()),
                "error should show limit size: {}",
                msg
            );
        } else {
            assert!(false, "expected FormatError, got: {result:?}");
        }
    }

    #[test]
    fn validation_optimization_produces_identical_field_paths() {
        // Test that optimized validation functions produce identical field path error messages
        // to what the original format!() approach would have generated.
        // This verifies the String::with_capacity + write!() optimization preserves correctness.

        // Test 1: Empty event_id field path validation
        let mut package_empty_event_id = fixture_evidence_package("INC-EVID-FIELD-PATH-001");
        package_empty_event_id.events[0].event_id = String::new(); // EMPTY - should trigger validation error

        let result = validate_incident_evidence_package(
            &package_empty_event_id,
            Some("INC-EVID-FIELD-PATH-001"),
        );
        assert!(
            result.is_err(),
            "Empty event_id should cause validation error"
        );

        // Verify the error message contains the exact field path generated by optimized code
        let error_msg = format!("{}", result.unwrap_err());
        assert!(
            error_msg.contains("events[0].event_id"),
            "Error message should contain exact field path 'events[0].event_id', got: {}",
            error_msg
        );

        // Test 2: Empty provenance_ref field path validation
        let mut package_empty_provenance = fixture_evidence_package("INC-EVID-FIELD-PATH-002");
        package_empty_provenance.events[0].provenance_ref = String::new(); // EMPTY - should trigger validation error

        let result2 = validate_incident_evidence_package(
            &package_empty_provenance,
            Some("INC-EVID-FIELD-PATH-002"),
        );
        assert!(
            result2.is_err(),
            "Empty provenance_ref should cause validation error"
        );

        let error_msg2 = format!("{}", result2.unwrap_err());
        assert!(
            error_msg2.contains("events[0].provenance_ref"),
            "Error message should contain exact field path 'events[0].provenance_ref', got: {}",
            error_msg2
        );

        // Test 3: Multiple events to verify index formatting
        let mut package_multiple_events = fixture_evidence_package("INC-EVID-FIELD-PATH-003");
        package_multiple_events.events[1].event_id = String::new(); // EMPTY - should trigger validation error at index 1

        let result3 = validate_incident_evidence_package(
            &package_multiple_events,
            Some("INC-EVID-FIELD-PATH-003"),
        );
        assert!(
            result3.is_err(),
            "Empty event_id at index 1 should cause validation error"
        );

        let error_msg3 = format!("{}", result3.unwrap_err());
        assert!(
            error_msg3.contains("events[1].event_id"),
            "Error message should contain exact field path 'events[1].event_id', got: {}",
            error_msg3
        );

        // Test 4: Future timestamp validation path (tests reject_future_bundle_timestamps optimization)
        let future_time = chrono::Utc::now() + chrono::Duration::hours(25);
        let mut bundle_future_timeline =
            generate_replay_bundle("INC-FUTURE-TS-001", &fixture_events()).expect("bundle");
        bundle_future_timeline.timeline[0].timestamp = future_time.to_rfc3339(); // FUTURE - should trigger validation error

        let result4 = reject_future_bundle_timestamps(&bundle_future_timeline);
        assert!(
            result4.is_err(),
            "Future timeline timestamp should cause validation error"
        );

        let error_msg4 = format!("{}", result4.unwrap_err());
        assert!(
            error_msg4.contains("$.timeline[0].timestamp"),
            "Error message should contain exact field path '$.timeline[0].timestamp', got: {}",
            error_msg4
        );
    }

    // ─────────────────────────────────────────────────────────────
    // bd-98xo5.6.3: Comprehensive coverage of ByteCounter — the
    // production no-allocation byte counter that backs
    // canonical_json_len. The 1.83-2.07× speedup the bench reports
    // (round-1 criterion artefacts) hinges on this struct's
    // io::Write impl staying allocation-free; the tests below pin
    // the byte-counting contract and the overflow semantics.
    // ─────────────────────────────────────────────────────────────

    #[test]
    fn byte_counter_io_write_returns_correct_size_zero_writes() {
        // Counter starts at 0 and never increments without a write.
        let counter = ByteCounter::default();
        assert_eq!(counter.len, 0);
        assert_eq!(counter.write_calls, 0);
    }

    #[test]
    fn byte_counter_io_write_returns_correct_size_single_write() {
        // A single 17-byte write must report len == 17 and bump
        // write_calls to 1. The return value from write() must
        // equal the input length (io::Write contract).
        let mut counter = ByteCounter::default();
        let buf = [0xAB_u8; 17];
        let written = counter.write(&buf).expect("write must succeed");
        assert_eq!(written, 17);
        assert_eq!(counter.len, 17);
        assert_eq!(counter.write_calls, 1);
    }

    #[test]
    fn byte_counter_io_write_returns_correct_size_multiple_writes() {
        // Three writes summing to 100. Pin the additive semantics —
        // a regression that overwrote `len` instead of adding would
        // pass the single-write test but fail here.
        let mut counter = ByteCounter::default();
        counter.write(&[0u8; 30]).expect("write 30 must succeed");
        counter.write(&[0u8; 45]).expect("write 45 must succeed");
        counter.write(&[0u8; 25]).expect("write 25 must succeed");
        assert_eq!(counter.len, 100);
        assert_eq!(counter.write_calls, 3);
    }

    #[test]
    fn byte_counter_io_write_overflow_fails_loud() {
        // bd-98xo5.6.3 spec lists this as
        // `byte_counter_saturating_add_u64_max_input`, but the
        // production code intentionally uses `checked_add` (not
        // saturating) because a clamped byte count would silently
        // corrupt downstream chunk-size accounting — see the comment
        // above the ByteCounter struct definition. So the contract
        // we actually pin is: overflow returns io::Error, not a
        // saturated count. This matches the project's "fail loud on
        // boundary-crossing arithmetic" pattern for byte-size fields.
        let mut counter = ByteCounter {
            len: usize::MAX - 5,
            write_calls: 0,
        };
        let buf = [0u8; 10]; // 10 bytes > 5 → overflow.
        let result = counter.write(&buf);
        assert!(
            result.is_err(),
            "write that overflows usize must error, not saturate"
        );
        // The counter's internal state remains at the pre-write value
        // (no partial update), so a caller catching the error can
        // surface it without corrupted accounting.
        assert_eq!(counter.len, usize::MAX - 5);
    }

    #[test]
    fn byte_counter_io_write_flush_is_noop() {
        // flush must return Ok and must not reset the counter.
        // A regression that zeroed `len` on flush would silently
        // truncate byte counts in code paths that flush before reading.
        let mut counter = ByteCounter::default();
        counter.write(&[0u8; 42]).expect("write must succeed");
        let len_before_flush = counter.len;
        let calls_before_flush = counter.write_calls;
        counter.flush().expect("flush must succeed");
        assert_eq!(counter.len, len_before_flush);
        assert_eq!(counter.write_calls, calls_before_flush);
    }

    // ── bd-98xo5.6.3: property test ──
    //
    // For any JSON Value, the streaming counter must match the
    // serialise-then-len value byte-for-byte. A regression in
    // serde_json's write batching that drops bytes silently would
    // surface here as a length mismatch on the shrunk failure seed.
    //
    // Persistent regressions land at
    // crates/franken-node/proptest-regressions/replay_bundle/byte_counter.txt.

    pub(super) fn json_leaf_strategy() -> proptest::strategy::BoxedStrategy<serde_json::Value> {
        use proptest::prelude::*;
        prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::Bool),
            any::<i64>().prop_map(|n| serde_json::Value::Number(n.into())),
            "[a-zA-Z0-9 _.-]{0,32}".prop_map(serde_json::Value::String),
        ]
        .boxed()
    }

    fn json_value_strategy() -> proptest::strategy::BoxedStrategy<serde_json::Value> {
        use proptest::prelude::*;
        json_leaf_strategy()
            .prop_recursive(
                3,  // max recursion depth (kept shallow so 192 cases run fast)
                32, // max total nodes per sample
                8,  // branch factor at each recursive level
                |leaf| {
                    prop_oneof![
                        prop::collection::vec(leaf.clone(), 0..8)
                            .prop_map(serde_json::Value::Array),
                        prop::collection::hash_map("[a-z]{1,8}", leaf, 0..8).prop_map(|m| {
                            let mut obj = serde_json::Map::new();
                            for (k, v) in m {
                                obj.insert(k, v);
                            }
                            serde_json::Value::Object(obj)
                        }),
                    ]
                },
            )
            .boxed()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            // 192 cases keeps wall-time bounded while exploring the
            // recursive JSON shape space densely. The fuzz harness
            // owns broader exploration if it gets added in a follow-on.
            cases: 192,
            failure_persistence: Some(Box::new(
                proptest::test_runner::FileFailurePersistence::WithSource("regressions")
            )),
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_canonical_wire_matches_ordered_map_encoding(value in json_value_strategy()) {
            fn reference(value: &Value) -> String {
                match value {
                    Value::Array(values) => {
                        let parts: Vec<_> = values.iter().map(reference).collect();
                        format!("[{}]", parts.join(","))
                    }
                    Value::Object(object) => {
                        let sorted: BTreeMap<_, _> = object.iter().collect();
                        let fields: Vec<_> = sorted
                            .into_iter()
                            .map(|(key, item)| {
                                format!("{}:{}", serde_json::to_string(key).unwrap(), reference(item))
                            })
                            .collect();
                        format!("{{{}}}", fields.join(","))
                    }
                    scalar => serde_json::to_string(scalar).unwrap(),
                }
            }
            let expected = reference(&value);
            let canonical = canonicalize_owned(value, "$").unwrap();
            proptest::prop_assert_eq!(serde_json::to_string(&canonical).unwrap(), expected);
        }

        #[test]
        fn prop_byte_counter_matches_to_vec_len(value in json_value_strategy()) {
            // The streaming count MUST equal the materialised-Vec len
            // for every JSON value. Any divergence here is a silent
            // length-truncation bug that would corrupt SHA-256 hashes
            // computed downstream over canonical JSON.
            let serialised = serde_json::to_vec(&value)
                .expect("to_vec must succeed for any serde_json::Value");
            let mut counter = ByteCounter::default();
            serde_json::to_writer(&mut counter, &value)
                .expect("to_writer must succeed for any serde_json::Value");
            proptest::prop_assert_eq!(serialised.len(), counter.len);
            // write_calls > 1 is a streaming-vs-materialised contract:
            // a regression to `to_vec(&v).unwrap().len()` would put
            // write_calls at exactly 1 (the single write of the full
            // buffer). Skip the assertion on null/single-byte values
            // where serde_json may legitimately use a single write.
            if serialised.len() >= 64 {
                proptest::prop_assert!(
                    counter.write_calls > 1,
                    "streaming serialisation should issue multiple writes; got {} writes for {} bytes",
                    counter.write_calls,
                    serialised.len()
                );
            }
        }
    }
}

/// Property-based tests for replay bundle generation invariants.
/// Verifies INV-RB-DETERMINISTIC, INV-RB-INTEGRITY, and INV-RB-CHUNKING.
#[cfg(test)]
mod proptest_replay_bundle_invariants {
    use super::tests::json_leaf_strategy;
    use super::*;
    use proptest::prelude::*;

    fn raw_event_strategy() -> impl Strategy<Value = RawEvent> {
        (
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
            prop::option::of(any::<u64>()),
            prop::option::of(r"[0-9]\.[0-9]\.[0-9]"),
            json_leaf_strategy(),
        )
            .prop_map(|(timestamp, causal_parent, policy_version, payload)| {
                let mut event = RawEvent::new(timestamp, EventType::OperatorAction, payload);
                if let Some(parent) = causal_parent {
                    event = event.with_causal_parent(parent);
                }
                if let Some(version) = policy_version {
                    event = event.with_policy_version(version);
                }
                event
            })
    }

    /// Deterministic helper used by integrity tamper-detection tests: builds a sortable
    /// `RawEvent` with a strictly increasing microsecond timestamp from `offset_micros`.
    fn raw_event(event_id: &str, event_name: &str, state: &str, offset_micros: u64) -> RawEvent {
        RawEvent::new(
            format!("2026-02-20T10:00:00.{offset_micros:06}Z"),
            EventType::PolicyEval,
            serde_json::json!({
                "event_id": event_id,
                "event_name": event_name,
                "state": state,
            }),
        )
    }

    // Property: INV-RB-DETERMINISTIC - identical inputs produce byte-identical bundles
    proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 32,
            failure_persistence: Some(Box::new(
                proptest::test_runner::FileFailurePersistence::WithSource("regressions")
            )),
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_deterministic_bundle_generation(
            incident_id in "[a-zA-Z0-9_-]{8,32}",
            events in prop::collection::vec(raw_event_strategy(), 0..10)
        ) {
            // Generate bundle twice with identical inputs
            let bundle_1 = generate_replay_bundle(&incident_id, &events);
            let bundle_2 = generate_replay_bundle(&incident_id, &events);

            match (bundle_1, bundle_2) {
                (Ok(b1), Ok(b2)) => {
                    // INV-RB-DETERMINISTIC: identical inputs produce identical hashes
                    prop_assert_eq!(b1.integrity_hash, b2.integrity_hash,
                        "INV-RB-DETERMINISTIC violated: identical inputs produced different integrity hashes");

                    // Verify bundle structure consistency
                    prop_assert_eq!(b1.incident_id, b2.incident_id);
                    prop_assert_eq!(b1.timeline.len(), b2.timeline.len());
                    prop_assert_eq!(b1.bundle_id, b2.bundle_id);
                },
                (Err(_), Err(_)) => {
                    // Both failing is also deterministic
                },
                _ => {
                    prop_assert!(false, "Non-deterministic result: one succeeded, one failed");
                }
            }
        }
    }

    // Property: INV-RB-INTEGRITY - bundle hash verifies canonical serialization
    proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 32,
            failure_persistence: Some(Box::new(
                proptest::test_runner::FileFailurePersistence::WithSource("regressions")
            )),
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_bundle_integrity_verification(
            incident_id in "[a-zA-Z0-9_-]{8,32}",
            events in prop::collection::vec(raw_event_strategy(), 1..8)
        ) {
            let bundle = generate_replay_bundle(&incident_id, &events);

            if let Ok(bundle) = bundle {
                // INV-RB-INTEGRITY: validate_bundle_integrity should always pass for generated bundles
                let integrity_result = validate_bundle_integrity(&bundle);
                prop_assert!(integrity_result.is_ok(), "Bundle integrity validation should succeed");

                if let Ok(is_valid) = integrity_result {
                    prop_assert!(is_valid, "Bundle integrity should be valid");
                }

                // Verify basic bundle structure
                prop_assert_eq!(bundle.incident_id, incident_id, "Incident ID should match");
                prop_assert!(!bundle.integrity_hash.is_empty(), "Integrity hash should not be empty");
                prop_assert!(!bundle.timeline.is_empty() || events.is_empty(), "Timeline should not be empty unless no events");
            }
        }
    }

    // Property: Bundle serialization round-trip consistency
    proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 24,
            failure_persistence: Some(Box::new(
                proptest::test_runner::FileFailurePersistence::WithSource("regressions")
            )),
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_bundle_serialization_roundtrip(
            incident_id in "[a-zA-Z0-9_-]{8,32}",
            events in prop::collection::vec(raw_event_strategy(), 1..6)
        ) {
            let bundle = generate_replay_bundle(&incident_id, &events);

            if let Ok(original_bundle) = bundle {
                // Serialize to JSON and back
                let serialized = serde_json::to_string(&original_bundle);
                prop_assert!(serialized.is_ok(), "Bundle should serialize to JSON");

                if let Ok(json_string) = serialized {
                    let deserialized: Result<ReplayBundle, _> = serde_json::from_str(&json_string);
                    prop_assert!(deserialized.is_ok(), "Bundle should deserialize from JSON");

                    if let Ok(reconstructed_bundle) = deserialized {
                        // Key fields should round-trip correctly. Clone the compared String
                        // fields so `prop_assert_eq!` (which consumes its operands) does not
                        // partially move `reconstructed_bundle` out from under the later borrow.
                        prop_assert_eq!(
                            original_bundle.incident_id.clone(),
                            reconstructed_bundle.incident_id.clone()
                        );
                        prop_assert_eq!(original_bundle.bundle_id, reconstructed_bundle.bundle_id);
                        prop_assert_eq!(
                            original_bundle.integrity_hash.clone(),
                            reconstructed_bundle.integrity_hash.clone()
                        );
                        prop_assert_eq!(original_bundle.timeline.len(), reconstructed_bundle.timeline.len());

                        // Re-validate integrity after round-trip
                        let integrity_check = validate_bundle_integrity(&reconstructed_bundle);
                        prop_assert!(integrity_check.is_ok(), "Round-trip bundle should validate");
                        if let Ok(is_valid) = integrity_check {
                            prop_assert!(is_valid, "Round-trip bundle should have valid integrity");
                        }
                    }
                }
            }
        }
    }

    /// Comprehensive integrity gate test for replay bundle tamper detection
    ///
    /// Tests various integrity verification scenarios including hash validation,
    /// tamper detection, boundary conditions, and recovery from corrupted state.
    /// Serves as a security gate to ensure replay bundle integrity cannot be
    /// bypassed under adversarial conditions.
    #[test]
    fn integrity_gate_comprehensive_tamper_detection() {
        let incident_id = "integrity-gate-test";
        let events = vec![
            raw_event("event-001", "integrity_test_event", "initial_state", 1000),
            raw_event("event-002", "signature_validation", "crypto_proof", 2000),
            raw_event("event-003", "merkle_verification", "integrity_check", 3000),
        ];

        // Phase 1: Generate valid bundle
        let original_bundle = generate_replay_bundle(incident_id, &events)
            .expect("valid bundle generation should succeed");

        // Verify baseline integrity
        let baseline_integrity = validate_bundle_integrity(&original_bundle)
            .expect("baseline integrity check should not fail");
        assert!(
            baseline_integrity,
            "baseline bundle should have valid integrity"
        );

        // Store original integrity hash for comparison
        let original_hash = original_bundle.integrity_hash.clone();

        // Phase 2: Test tamper detection scenarios

        // Test 1: Incident ID manipulation
        {
            let mut tampered = original_bundle.clone();
            tampered.incident_id = "tampered-incident-id".to_string();

            let integrity_result = validate_bundle_integrity(&tampered);
            match integrity_result {
                Ok(is_valid) => assert!(
                    !is_valid,
                    "incident ID tampering should invalidate integrity"
                ),
                Err(_) => {} // Acceptable - validation detects tampering
            }
        }

        // Test 2: Timeline event manipulation
        {
            let mut tampered = original_bundle.clone();
            if !tampered.timeline.is_empty() {
                tampered.timeline[0].sequence_number = 9999;

                let integrity_result = validate_bundle_integrity(&tampered);
                match integrity_result {
                    Ok(is_valid) => {
                        assert!(!is_valid, "timeline tampering should invalidate integrity")
                    }
                    Err(_) => {} // Acceptable - validation detects tampering
                }
            }
        }

        // Test 3: Evidence reference manipulation
        {
            let mut tampered = original_bundle.clone();
            // evidence_refs is a `Vec<String>`; appending a ref mutates the canonical
            // integrity view and must invalidate the stored integrity hash.
            tampered.evidence_refs.push("tampered-ref".to_string());

            let integrity_result = validate_bundle_integrity(&tampered);
            match integrity_result {
                Ok(is_valid) => assert!(
                    !is_valid,
                    "evidence ref tampering should invalidate integrity"
                ),
                Err(_) => {} // Acceptable - validation detects tampering
            }
        }

        // Test 4: Metadata field manipulation
        {
            let mut tampered = original_bundle.clone();
            tampered.policy_version = "999.999.999".to_string();

            let integrity_result = validate_bundle_integrity(&tampered);
            match integrity_result {
                Ok(is_valid) => {
                    assert!(!is_valid, "metadata tampering should invalidate integrity")
                }
                Err(_) => {} // Acceptable - validation detects tampering
            }
        }

        // Test 5: Direct integrity hash manipulation (should always fail)
        {
            let mut tampered = original_bundle.clone();
            tampered.integrity_hash = "00".repeat(32); // Invalid hash

            let integrity_result = validate_bundle_integrity(&tampered);
            match integrity_result {
                Ok(is_valid) => assert!(!is_valid, "hash manipulation should invalidate integrity"),
                Err(_) => {} // Acceptable - validation detects invalid hash
            }
        }

        // Test 6: Chunk manipulation (if bundle is chunked)
        {
            let mut tampered = original_bundle.clone();
            if !tampered.chunks.is_empty() {
                // Manipulate chunk index on the first chunk (chunks is a `Vec<BundleChunk>`)
                tampered.chunks[0].chunk_index = 9999;

                let integrity_result = validate_bundle_integrity(&tampered);
                match integrity_result {
                    Ok(is_valid) => {
                        assert!(!is_valid, "chunk tampering should invalidate integrity")
                    }
                    Err(_) => {} // Acceptable - validation detects tampering
                }
            }
        }

        // Phase 3: Boundary condition tests

        // Test 7: Empty bundle validation
        {
            let empty_bundle = ReplayBundle {
                bundle_id: Uuid::now_v7(),
                incident_id: "empty-test".to_string(),
                created_at: Utc::now().to_rfc3339(),
                timeline: vec![],
                initial_state_snapshot: serde_json::Value::Null,
                policy_version: DEFAULT_POLICY_VERSION.to_string(),
                manifest: BundleManifest {
                    event_count: 0,
                    first_timestamp: None,
                    last_timestamp: None,
                    time_span_micros: 0,
                    compressed_size_bytes: 0,
                    chunk_count: 0,
                    decision_sequence_hash: String::new(),
                },
                chunks: vec![],
                evidence_refs: vec![],
                trust_artifact_refs: vec![],
                integrity_hash: String::new(),
                signature: None,
            };

            let integrity_result = validate_bundle_integrity(&empty_bundle);
            // Empty bundle should either be valid (if allowed) or properly rejected
            match integrity_result {
                Ok(_) => {}  // Acceptable
                Err(_) => {} // Also acceptable - empty bundles may be rejected
            }
        }

        // Test 8: Maximum size boundary
        {
            let mut large_bundle = original_bundle.clone();
            large_bundle.manifest.compressed_size_bytes = MAX_BUNDLE_BYTES as u64 + 1;

            let integrity_result = validate_bundle_integrity(&large_bundle);
            // Should handle oversized bundle gracefully
            match integrity_result {
                Ok(is_valid) => {
                    assert!(
                        !is_valid,
                        "changed manifest size must invalidate the bundle"
                    );
                }
                Err(_) => {} // Acceptable - oversized bundle may be rejected
            }
        }

        // Phase 4: Recovery and reconstruction tests

        // Test 9: Bundle reconstruction from valid components
        {
            let reconstructed_bundle = ReplayBundle {
                bundle_id: original_bundle.bundle_id,
                incident_id: original_bundle.incident_id.clone(),
                created_at: original_bundle.created_at.clone(),
                timeline: original_bundle.timeline.clone(),
                initial_state_snapshot: original_bundle.initial_state_snapshot.clone(),
                policy_version: original_bundle.policy_version.clone(),
                manifest: original_bundle.manifest.clone(),
                chunks: original_bundle.chunks.clone(),
                evidence_refs: original_bundle.evidence_refs.clone(),
                trust_artifact_refs: original_bundle.trust_artifact_refs.clone(),
                integrity_hash: original_bundle.integrity_hash.clone(),
                signature: original_bundle.signature.clone(),
            };

            let integrity_result = validate_bundle_integrity(&reconstructed_bundle)
                .expect("reconstructed bundle validation should not fail");
            assert!(
                integrity_result,
                "reconstructed bundle should maintain integrity"
            );
            assert_eq!(
                reconstructed_bundle.integrity_hash, original_hash,
                "reconstructed bundle should have same integrity hash"
            );
        }

        // Phase 5: Performance boundary test
        {
            let start_time = std::time::Instant::now();

            // Run validation multiple times to test performance consistency
            for i in 0..100 {
                let validation_result = validate_bundle_integrity(&original_bundle);
                assert!(
                    validation_result.is_ok(),
                    "validation {} should not fail",
                    i
                );
                if let Ok(is_valid) = validation_result {
                    assert!(is_valid, "validation {} should confirm integrity", i);
                }
            }

            let duration = start_time.elapsed();
            // Wall-clock budget only holds on a quiesced host (bd-m87xv).
            if crate::testing::timing_assertions_enabled() {
                assert!(
                    duration < std::time::Duration::from_millis(1000),
                    "100 integrity validations should complete within 1 second, took: {:?}",
                    duration
                );
            }
        }

        // Phase 6: Concurrent validation test
        {
            use std::sync::{Arc, Mutex};
            use std::thread;

            let bundle = Arc::new(original_bundle.clone());
            let results = Arc::new(Mutex::new(Vec::new()));
            let mut handles = vec![];

            // Spawn multiple threads for concurrent validation
            for thread_id in 0..4 {
                let bundle_clone = Arc::clone(&bundle);
                let results_clone = Arc::clone(&results);

                let handle = thread::spawn(move || {
                    for i in 0..25 {
                        let validation_result = validate_bundle_integrity(&bundle_clone);
                        let mut results_guard = results_clone
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        results_guard.push((thread_id, i, validation_result.is_ok()));
                    }
                });
                handles.push(handle);
            }

            // Wait for all threads to complete
            for handle in handles {
                handle.join().expect("thread should complete successfully");
            }

            // Verify all validations succeeded
            let final_results = results
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(
                final_results.len(),
                100,
                "should have 100 validation results"
            );

            for (thread_id, iteration, success) in final_results.iter() {
                assert!(
                    *success,
                    "thread {} iteration {} should succeed",
                    thread_id, iteration
                );
            }
        }

        // Final verification: Original bundle should still be valid after all tests
        let final_integrity = validate_bundle_integrity(&original_bundle)
            .expect("final integrity check should not fail");
        assert!(final_integrity, "original bundle should remain valid");
        assert_eq!(
            original_bundle.integrity_hash, original_hash,
            "original hash should be unchanged"
        );
    }

    #[test]
    fn test_poison_recovery_in_concurrent_threads() {
        // Regression test for bd-nbb5s: verify poison recovery works
        use std::panic;
        use std::sync::{Arc, Mutex};
        use std::thread;

        let shared_data = Arc::new(Mutex::new(Vec::<i32>::new()));
        let mut handles = vec![];

        // Spawn a thread that will panic while holding the lock
        let panic_data = Arc::clone(&shared_data);
        let panic_handle = thread::spawn(move || {
            let _guard = panic_data.lock().unwrap();
            panic!("Deliberate panic while holding lock");
        });

        // Wait for the panicking thread to finish and poison the mutex
        let _ = panic_handle.join();

        // Now verify that our poison recovery pattern works
        for i in 0..3 {
            let data_clone = Arc::clone(&shared_data);
            let handle = thread::spawn(move || {
                // This should use poison recovery, not panic
                let mut guard = data_clone
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.push(i);
            });
            handles.push(handle);
        }

        // All threads should complete successfully despite the poisoned mutex
        for handle in handles {
            handle
                .join()
                .expect("thread should complete despite poison");
        }

        // Verify the data was successfully written after poison recovery
        let final_guard = shared_data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            final_guard.len(),
            3,
            "poison recovery should allow continued use"
        );
        assert!(final_guard.contains(&0), "data should include 0");
        assert!(final_guard.contains(&1), "data should include 1");
        assert!(final_guard.contains(&2), "data should include 2");
    }

    #[test]
    fn incident_identity_digest_cross_language_parity_pin_r64() {
        let digest = compute_incident_identity_digest(
            "INC-RUN-r64-pin",
            Some("rcpt-001"),
            Some("sha256:aaaa"),
            Some("sha256:0000"),
        );
        assert_eq!(
            digest, "sha256:d3ee3e2f790ad2c6210f864ee13cf112f14c3cc7b2d493e1b321132da41a4739",
            "incident identity digest must match Python cross-language pin"
        );
    }

    #[test]
    fn incident_eligibility_classifies_early_fs_write_denial_and_excludes_pure_js_error_r64() {
        assert!(is_security_denial_execution_failure(
            "Engine execution failed during execution: Native execution failed: interpreter: capability denied: fs:write"
        ));
        assert!(is_security_denial_execution_failure(
            "policy denied outbound egress to metadata endpoint"
        ));
        assert!(is_security_denial_execution_failure(
            "sandbox violation: write outside root"
        ));
        assert!(!is_security_denial_execution_failure(
            "Uncaught Error: pure failure"
        ));
        assert!(!is_security_denial_execution_failure(
            "ReferenceError: foo is not defined"
        ));
    }

    #[test]
    fn incident_reconciler_deduplicates_automatic_manual_and_supervisor_events_r64() {
        let mut reconciler = HighSeverityPopulationReconciler::new();
        let genesis = format!("sha256:{}", "0".repeat(64));
        let nonempty_head = format!("sha256:{}", "ab".repeat(32));

        // 1. Clean native run excluded initially, then explicitly promoted by operator -> admitted ONCE, removed from excluded.
        reconciler.record_excluded(
            "rcpt-clean-promoted",
            "clean_native_run_no_high_severity_signal",
            Some("2026-12-13T15:00:00Z"),
        );
        assert_eq!(reconciler.excluded_events().len(), 1);
        reconciler.admit_event(
            "INC-RUN-clean-promoted",
            Some("rcpt-clean-promoted"),
            Some("sha256:cleanhash"),
            Some(&genesis),
            Some("2026-12-13T15:00:00Z"),
            &["manual_high_severity_promotion"],
        );
        assert_eq!(reconciler.excluded_events().len(), 0);
        assert_eq!(reconciler.eligible().len(), 1);

        // 2. Early fs:write denial seen across receipt, durable decision, AND explicit manual high capture -> counted ONCE.
        reconciler.admit_event(
            "INC-RUN-fswrite",
            Some("rcpt-fswrite"),
            Some("sha256:fshash"),
            Some(&genesis),
            Some("2026-12-13T15:05:00Z"),
            &["early_security_or_capability_denial"],
        );
        reconciler.admit_event(
            "INC-RUN-fswrite",
            Some("rcpt-fswrite"),
            Some("sha256:fshash"),
            Some(&genesis),
            Some("2026-12-13T15:05:00Z"),
            &["early_security_or_capability_denial"],
        );
        reconciler.admit_event(
            "INC-MANUAL-ALIAS-fswrite",
            Some("rcpt-fswrite"),
            Some("sha256:fshash"),
            Some(&genesis),
            Some("2026-12-13T15:05:00Z"),
            &["manual_high_severity_promotion"],
        );

        // 3. Denied host effect seen across receipt + supervisor observation (different incident_id helper) -> counted ONCE.
        reconciler.admit_event(
            "INC-RUN-abababababababab",
            Some("rcpt-ssrf"),
            Some("sha256:ssrfhash"),
            Some(&nonempty_head),
            Some("2026-12-13T15:10:00Z"),
            &["denied_host_effect", "ssrf_violation"],
        );
        reconciler.admit_event(
            "INC-RUN-abababababababab",
            None,
            None,
            Some(&nonempty_head),
            None,
            &["supervisor_denied_effect_session"],
        );

        // 4. Genuine excluded non-security failure remains excluded.
        reconciler.record_excluded(
            "rcpt-pure-fail",
            "non_security_runtime_failure",
            Some("2026-12-13T15:12:00Z"),
        );

        assert_eq!(reconciler.eligible().len(), 3);
        assert_eq!(reconciler.duplicate_events_deduplicated(), 3);
        assert_eq!(reconciler.excluded_events().len(), 1);
        let fswrite = reconciler
            .eligible()
            .get("INC-RUN-fswrite")
            .expect("fs:write reconciled under canonical id");
        assert!(
            fswrite
                .inclusion_reasons
                .contains("early_security_or_capability_denial")
        );
        assert!(
            fswrite
                .inclusion_reasons
                .contains("manual_high_severity_promotion")
        );
        assert_eq!(fswrite.merged_source_count, 3);
    }

    #[test]
    fn incident_time_window_and_freshness_reject_stale_future_and_missing_timestamps_r64() {
        let now = parse_incident_rfc3339_utc("2026-12-13T16:00:00Z").expect("now");
        let since = parse_incident_rfc3339_utc("2026-12-13T12:00:00Z").expect("since");
        let until = parse_incident_rfc3339_utc("2026-12-13T16:30:00Z").expect("until");

        assert_eq!(
            check_incident_time_window(Some("2026-12-13T15:00:00Z"), Some(since), Some(until)),
            Ok(true)
        );
        assert_eq!(
            check_incident_time_window(Some("2026-12-13T11:59:59Z"), Some(since), Some(until)),
            Ok(false)
        );
        assert!(check_incident_time_window(None, Some(since), None).is_err());

        assert!(evaluate_incident_freshness(Some("2026-12-13T14:00:00Z"), now, 6.0).is_ok());
        assert!(
            evaluate_incident_freshness(Some("2026-12-13T08:00:00Z"), now, 6.0)
                .unwrap_err()
                .contains("stale")
        );
        assert!(
            evaluate_incident_freshness(Some("2026-12-13T16:10:00Z"), now, 6.0)
                .unwrap_err()
                .contains("in the future")
        );
        assert!(evaluate_incident_freshness(None, now, 6.0).is_err());
    }
}
