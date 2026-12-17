//! Signed decision receipts for high-impact policy/control actions (bd-21z).
//!
//! This module provides:
//! - Deterministic receipt payload hashing (`SHA-256`)
//! - Ed25519 detached signing/verification over canonical JSON
//! - Append-only hash-chain linkage for tamper evidence
//! - JSON + CBOR export/import and query filtering
//! - High-impact action receipt enforcement

use std::collections::{BTreeSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
// `SigningKey` and `VerifyingKey` remain as the public decision-receipt key
// types and for deterministic test fixtures. Signing and verification route
// through the crate crypto trait surface below.
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

use frankenengine_node::crypto::{
    ED25519_V1_CRYPTO_SUITE, ED25519_V1_SIGNATURE_VERSION, Ed25519Scheme,
    HybridCriticalAnchorSignature, HybridCriticalAnchorVerification, SignatureScheme,
    sign_hybrid_critical_anchor, validate_crypto_suite, verify_hybrid_critical_anchor,
};
use frankenengine_node::runtime::clock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::capacity_defaults::aliases::MAX_RECEIPT_CHAIN;
use crate::lock_utils;

/// Process-local receipt persistence lock.
///
/// Canonical lifecycle: receipt exports validate the target path and parent
/// directory first, then `write_bytes_atomically` acquires this lock before
/// creating the temp file, writing, syncing, and renaming it into place. The
/// lock is released by the guard drop on every return path; no caller may hold
/// another module's persist lock while acquiring it. If it is left held or
/// poisoned, subsequent receipt JSON/CBOR/Markdown writes in this process block
/// or fail before creating new receipt temp files.
static PERSIST_LOCK: Mutex<()> = Mutex::new(());

fn sync_directory(path: &Path) -> Result<(), ReceiptError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| ReceiptError::WriteFailed {
            path: path.display().to_string(),
            source,
            remediation_hint: "Check target directory permissions and filesystem consistency"
                .to_string(),
        })
}

fn normalized_directory(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

mod canonical_f64 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(value: &f64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(value.to_bits())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bits = u64::deserialize(deserializer)?;
        let value = f64::from_bits(bits);
        if value.is_finite() {
            Ok(value)
        } else {
            Err(de::Error::custom(
                "canonical f64 value must decode to a finite float",
            ))
        }
    }
}

pub type Ed25519PrivateKey = SigningKey;
pub type Ed25519PublicKey = VerifyingKey;
/// Canonical signature algorithm/version bound into every decision receipt payload.
pub const DECISION_RECEIPT_SIGNATURE_VERSION: &str = ED25519_V1_SIGNATURE_VERSION;
/// Canonical crypto-suite discriminator bound into every decision receipt payload.
pub const DECISION_RECEIPT_CRYPTO_SUITE: &str = ED25519_V1_CRYPTO_SUITE;
/// CBOR export envelope schema for decision receipt bundles.
pub const DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION: &str = "decision-receipt-cbor-v2";
/// Maximum age in seconds for receipt freshness validation (fail-closed).
/// Receipts older than this are rejected to prevent replay attacks via clock skew.
pub const MAX_RECEIPT_AGE_SECS: u64 = 3600; // 1 hour
const MAX_RECEIPT_ID_BYTES: usize = 128;
pub const MAX_RECEIPT_TEXT_FIELD_BYTES: usize = 4096;
const MAX_RECEIPT_REFS: usize = 256;
const MAX_RECEIPT_REF_BYTES: usize = 512;

/// High-impact decision classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approved,
    Denied,
    Escalated,
}

/// Unsigned receipt payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_id: String,
    pub action_name: String,
    pub actor_identity: String,
    pub timestamp: String,
    /// Signature algorithm/version committed into the canonical payload.
    pub signature_version: String,
    /// Versioned crypto-suite discriminator committed into the canonical payload.
    pub crypto_suite: String,
    /// Unique nonce for replay protection (prevents receipt reuse attacks).
    pub nonce: String,
    /// Audience binding to prevent cross-context receipt abuse.
    pub audience: String,
    pub input_hash: String,
    pub output_hash: String,
    pub decision: Decision,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
    pub policy_rule_chain: Vec<String>,
    #[serde(with = "canonical_f64")]
    pub confidence: f64,
    pub rollback_command: String,
    pub previous_receipt_hash: Option<String>,
}

/// Signed receipt with hash-chain evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedReceipt {
    #[serde(flatten)]
    pub receipt: Receipt,
    pub signer_key_id: String,
    pub chain_hash: String,
    pub signature: String,
}

/// Query filter for exporting receipt subsets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptQuery {
    pub action_name: Option<String>,
    pub from_timestamp: Option<String>,
    pub to_timestamp: Option<String>,
    pub limit: Option<usize>,
}

#[cfg(feature = "cbor-serialization")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ReceiptCborExportEnvelope<R = SignedReceipt> {
    schema_version: String,
    receipts: Vec<R>,
}

/// Replay protection tracker for used receipt nonces.
#[derive(Debug, Default)]
pub struct ReplayTracker {
    used_nonces: Mutex<VecDeque<String>>,
    max_tracked: usize,
}

impl ReplayTracker {
    /// Create a new replay tracker with default capacity.
    pub fn new() -> Self {
        Self {
            used_nonces: Mutex::new(VecDeque::new()),
            max_tracked: 10000, // Configurable capacity
        }
    }

    /// Create a replay tracker with custom capacity.
    pub fn with_capacity(max_tracked: usize) -> Self {
        Self {
            used_nonces: Mutex::new(VecDeque::new()),
            max_tracked,
        }
    }

    /// Check if nonce was already used and mark it as used.
    /// Returns Ok(()) if nonce is fresh, Err if replayed.
    pub fn check_and_mark(&self, nonce: &str) -> Result<(), ReceiptError> {
        if self.max_tracked == 0 {
            return Err(ReceiptError::Internal(
                "replay tracker capacity must be greater than zero".to_string(),
            ));
        }

        let mut used = lock_utils::safe_lock(&self.used_nonces).map_err(|e| {
            ReceiptError::Internal(format!("Failed to acquire replay tracker lock: {}", e))
        })?;

        if nonce_already_used(&used, nonce) {
            return Err(ReceiptError::ReplayAttack {
                nonce: nonce.to_string(),
            });
        }

        // Add new nonce to the back (most recent)
        used.push_back(nonce.to_string());

        // Bounded capacity: remove oldest nonces from front if over limit
        while used.len() > self.max_tracked {
            used.pop_front();
        }

        Ok(())
    }
}

fn nonce_already_used(used_nonces: &VecDeque<String>, nonce: &str) -> bool {
    let mut found = false;
    for used_nonce in used_nonces {
        found |= crate::security::constant_time::ct_eq(used_nonce, nonce);
    }
    found
}

/// Runtime registry for actions that require receipts.
#[derive(Debug, Clone, Default)]
pub struct HighImpactActionRegistry {
    actions: BTreeSet<String>,
}

/// Errors for receipt processing.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error("failed to serialize canonical JSON: {0}")]
    CanonicalJson(serde_json::Error),
    #[error("canonical JSON nesting depth exceeds the maximum of {limit}")]
    CanonicalJsonTooDeep { limit: usize },
    #[error("failed to encode receipts as JSON: {0}")]
    JsonEncode(serde_json::Error),
    #[error("failed to encode receipts as CBOR: {0}")]
    #[cfg(feature = "cbor-serialization")]
    CborEncode(String),
    #[error("failed to decode receipts from CBOR: {0}")]
    #[cfg(feature = "cbor-serialization")]
    CborDecode(String),
    #[error("unsupported decision receipt CBOR schema_version '{found}', expected '{expected}'")]
    #[cfg(feature = "cbor-serialization")]
    UnsupportedCborSchemaVersion {
        expected: &'static str,
        found: String,
    },
    #[error("failed to decode signature: {0}")]
    SignatureDecode(base64::DecodeError),
    #[error("invalid Ed25519 signature bytes")]
    SignatureBytes,
    #[error("failed to parse timestamp '{timestamp}': {source}")]
    TimestampParse {
        timestamp: String,
        source: chrono::ParseError,
    },
    #[error("receipt confidence must be finite and within [0.0, 1.0], got {value}")]
    InvalidConfidence { value: f64 },
    #[error("unsupported decision receipt signature_version '{found}', expected '{expected}'")]
    UnsupportedSignatureVersion {
        expected: &'static str,
        found: String,
    },
    #[error("unsupported decision receipt crypto_suite '{found}'")]
    UnsupportedCryptoSuite { found: String },
    #[error(
        "decision receipt crypto_suite '{crypto_suite}' expects signature_version '{expected}', got '{found}'"
    )]
    CryptoSuiteSignatureVersionMismatch {
        crypto_suite: String,
        expected: &'static str,
        found: String,
    },
    #[error("high-impact action '{action_name}' requires a signed receipt")]
    MissingHighImpactReceipt { action_name: String },
    #[error("hash-chain mismatch: expected {expected}, got {actual}")]
    HashChainMismatch { expected: String, actual: String },
    #[error(
        "decision receipt chain is full (limit {limit}), archive it before starting a new chain"
    )]
    ChainFull { limit: usize },
    #[error("timestamp not monotonic: current '{current}' is not after previous '{previous}'")]
    TimestampNotMonotonic { current: String, previous: String },
    #[error("receipt replay attack detected: nonce '{nonce}' already used")]
    ReplayAttack { nonce: String },
    #[error("audience binding mismatch: expected '{expected}', got '{actual}'")]
    AudienceMismatch { expected: String, actual: String },
    #[error(
        "stale receipt: timestamp '{timestamp}' is older than {max_age_secs} seconds (age: {age_secs}s)"
    )]
    StaleReceipt {
        timestamp: String,
        max_age_secs: u64,
        age_secs: u64,
    },
    /// Failed to write receipt file to filesystem.
    ///
    /// This error occurs during atomic receipt persistence operations including:
    /// - Temporary file creation/writing
    /// - Directory creation for receipt storage
    /// - Atomic rename to final path
    /// - Lock acquisition for concurrent write safety
    #[error("failed to write receipt to {path}: {source}. {remediation_hint}")]
    WriteFailed {
        /// Filesystem path where the write operation failed
        path: String,
        /// Underlying I/O error from the filesystem operation
        source: std::io::Error,
        /// Specific remediation guidance for operators
        remediation_hint: String,
    },
    #[error("unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },
    #[error("unsafe receipt field '{field}': {reason}")]
    UnsafeReceiptField {
        field: &'static str,
        reason: &'static str,
    },
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl Receipt {
    /// Construct a new receipt with canonical input/output hashes.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        action_name: &str,
        actor_identity: &str,
        audience: &str,
        input: &impl Serialize,
        output: &impl Serialize,
        decision: Decision,
        rationale: &str,
        evidence_refs: Vec<String>,
        policy_rule_chain: Vec<String>,
        confidence: f64,
        rollback_command: &str,
    ) -> Result<Self, ReceiptError> {
        validate_confidence(confidence)?;
        let receipt = Self {
            receipt_id: Uuid::now_v7().to_string(),
            action_name: action_name.to_string(),
            actor_identity: actor_identity.to_string(),
            timestamp: clock::wall_now().to_rfc3339(),
            signature_version: DECISION_RECEIPT_SIGNATURE_VERSION.to_string(),
            crypto_suite: DECISION_RECEIPT_CRYPTO_SUITE.to_string(),
            nonce: Uuid::now_v7().simple().to_string(),
            audience: audience.to_string(),
            input_hash: hash_canonical_json(input)?,
            output_hash: hash_canonical_json(output)?,
            decision,
            rationale: rationale.to_string(),
            evidence_refs,
            policy_rule_chain,
            confidence,
            rollback_command: rollback_command.to_string(),
            previous_receipt_hash: None,
        };
        validate_receipt_payload_fields(&receipt)?;
        Ok(receipt)
    }

    /// Attach previous hash link for append-only chain usage.
    pub fn with_previous_hash(mut self, previous_receipt_hash: Option<String>) -> Self {
        self.previous_receipt_hash = previous_receipt_hash;
        self
    }

    /// Validate timestamp monotonicity against previous receipt.
    ///
    /// Ensures this receipt's timestamp is strictly after the previous receipt's timestamp
    /// to prevent chronological manipulation attacks via backdating or clock skew.
    pub fn validate_timestamp_monotonicity(
        &self,
        previous_timestamp: &str,
    ) -> Result<(), ReceiptError> {
        use chrono::DateTime;

        // Parse both timestamps
        let prev_time = DateTime::parse_from_rfc3339(previous_timestamp).map_err(|source| {
            ReceiptError::TimestampParse {
                timestamp: previous_timestamp.to_string(),
                source,
            }
        })?;

        let current_time = DateTime::parse_from_rfc3339(&self.timestamp).map_err(|source| {
            ReceiptError::TimestampParse {
                timestamp: self.timestamp.clone(),
                source,
            }
        })?;

        // SECURITY: Require strict monotonic ordering to prevent chronological manipulation
        if current_time <= prev_time {
            return Err(ReceiptError::TimestampNotMonotonic {
                current: self.timestamp.clone(),
                previous: previous_timestamp.to_string(),
            });
        }

        Ok(())
    }

    /// Create a new receipt with timestamp monotonicity validation against previous receipt.
    ///
    /// This constructor ensures cryptographically committed temporal ordering by:
    /// 1. Requiring the new timestamp to be strictly after the previous receipt's timestamp
    /// 2. Setting up the hash chain linkage via previous_receipt_hash
    /// 3. Preventing chronological manipulation attacks
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_monotonic_timestamp(
        action_name: &str,
        actor_identity: &str,
        audience: &str,
        input: &impl Serialize,
        output: &impl Serialize,
        decision: Decision,
        rationale: &str,
        evidence_refs: Vec<String>,
        policy_rule_chain: Vec<String>,
        confidence: f64,
        rollback_command: &str,
        previous_receipt: Option<&Receipt>,
    ) -> Result<Self, ReceiptError> {
        let mut receipt = Self::new(
            action_name,
            actor_identity,
            audience,
            input,
            output,
            decision,
            rationale,
            evidence_refs,
            policy_rule_chain,
            confidence,
            rollback_command,
        )?;

        // SECURITY: If there's a previous receipt, validate monotonic timestamp ordering
        if let Some(prev_receipt) = previous_receipt {
            receipt.validate_timestamp_monotonicity(&prev_receipt.timestamp)?;

            // Compute hash of previous receipt for chain integrity
            let prev_hash = hash_canonical_json(prev_receipt)?;
            receipt.previous_receipt_hash = Some(prev_hash);
        }

        Ok(receipt)
    }
}

impl HighImpactActionRegistry {
    /// Registry with default high-impact action classes from the bead contract.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut registry = Self::default();
        for action in [
            "quarantine",
            "revocation",
            "policy_change",
            "deployment_promotion",
            "trust_level_transition",
        ] {
            registry.register(action);
        }
        registry
    }

    pub fn register(&mut self, action_name: &str) {
        self.actions.insert(action_name.to_string());
    }

    #[must_use]
    pub fn is_high_impact(&self, action_name: &str) -> bool {
        self.actions.contains(action_name)
    }
}

/// Enforce that high-impact actions produce signed receipts.
///
/// Verifies both that a receipt is present AND that its action_name matches
/// the action being enforced. Without the action_name check, a receipt for
/// any low-impact action could satisfy the gate for a high-impact action.
pub fn enforce_high_impact_receipt(
    action_name: &str,
    registry: &HighImpactActionRegistry,
    receipt: Option<&SignedReceipt>,
) -> Result<(), ReceiptError> {
    if registry.is_high_impact(action_name) {
        match receipt {
            None => {
                return Err(ReceiptError::MissingHighImpactReceipt {
                    action_name: action_name.to_string(),
                });
            }
            Some(signed) if signed.receipt.action_name != action_name => {
                return Err(ReceiptError::MissingHighImpactReceipt {
                    action_name: action_name.to_string(),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// Create a detached Ed25519 signature over canonical receipt JSON.
pub fn sign_receipt(
    receipt: &Receipt,
    signing_key: &Ed25519PrivateKey,
) -> Result<SignedReceipt, ReceiptError> {
    validate_receipt_payload_fields(receipt)?;
    validate_confidence(receipt.confidence)?;
    validate_signature_version(&receipt.signature_version)?;
    validate_crypto_suite_binding(&receipt.signature_version, &receipt.crypto_suite)?;
    let payload = canonical_json(receipt)?;

    // Use the raw trait path because the receipt's canonical JSON is already
    // the stable signed preimage for `ed25519-v1` receipts.
    let secret_key_bytes = signing_key.to_bytes();
    let signature_bytes =
        Ed25519Scheme::sign_raw(&secret_key_bytes, payload.as_bytes()).map_err(|source| {
            ReceiptError::Internal(format!("failed to sign decision receipt: {source}"))
        })?;
    let signature_b64 = BASE64_STANDARD.encode(signature_bytes);
    let chain_hash = compute_chain_hash(receipt.previous_receipt_hash.as_deref(), &payload);
    let signer_key_id = signing_key_id(&signing_key.verifying_key());

    Ok(SignedReceipt {
        receipt: receipt.clone(),
        signer_key_id,
        chain_hash,
        signature: signature_b64,
    })
}

/// Dual-sign the receipt chain hash as a critical durability anchor.
///
/// This leaves the canonical receipt payload and legacy Ed25519 receipt
/// signature untouched; the hybrid envelope is an additional anchor over the
/// hash-chain commitment that can remain durable if one algorithm family is
/// later distrusted.
pub fn sign_receipt_critical_anchor(
    signed: &SignedReceipt,
    signing_key: &Ed25519PrivateKey,
    hash_ots_secret_key: &[u8; 32],
) -> Result<HybridCriticalAnchorSignature, ReceiptError> {
    sign_hybrid_critical_anchor(
        signed.chain_hash.as_bytes(),
        &signing_key.to_bytes(),
        hash_ots_secret_key,
    )
    .map_err(|source| ReceiptError::Internal(format!("failed to sign receipt anchor: {source}")))
}

/// Verify a dual-signed critical anchor over the receipt chain hash.
pub fn verify_receipt_critical_anchor(
    signed: &SignedReceipt,
    public_key: &Ed25519PublicKey,
    anchor_signature: &HybridCriticalAnchorSignature,
) -> Result<HybridCriticalAnchorVerification, ReceiptError> {
    verify_hybrid_critical_anchor(
        signed.chain_hash.as_bytes(),
        public_key.as_bytes(),
        anchor_signature,
    )
    .map_err(|source| ReceiptError::Internal(format!("failed to verify receipt anchor: {source}")))
}

/// Verify signature and hash-chain material for a signed receipt.
pub fn verify_receipt(
    signed: &SignedReceipt,
    public_key: &Ed25519PublicKey,
) -> Result<bool, ReceiptError> {
    verify_receipt_with_replay_protection(signed, public_key, None)
}

/// Verify signature and hash-chain material for a signed receipt with optional replay protection.
pub fn verify_receipt_with_replay_protection(
    signed: &SignedReceipt,
    public_key: &Ed25519PublicKey,
    replay_tracker: Option<&ReplayTracker>,
) -> Result<bool, ReceiptError> {
    verify_receipt_with_audience(signed, public_key, replay_tracker, None)
}

/// Verify signature and hash-chain material with audience binding and replay protection.
pub fn verify_receipt_with_audience(
    signed: &SignedReceipt,
    public_key: &Ed25519PublicKey,
    replay_tracker: Option<&ReplayTracker>,
    expected_audience: Option<&str>,
) -> Result<bool, ReceiptError> {
    validate_receipt_payload_fields(&signed.receipt)?;
    validate_confidence(signed.receipt.confidence)?;
    validate_signature_version(&signed.receipt.signature_version)?;
    validate_crypto_suite_binding(
        &signed.receipt.signature_version,
        &signed.receipt.crypto_suite,
    )?;

    // Check timestamp freshness to prevent replay via clock skew (fail-closed)
    validate_timestamp_freshness(&signed.receipt.timestamp)?;

    // Check audience binding to prevent cross-context abuse (fail-closed)
    if let Some(expected_aud) = expected_audience
        && !crate::security::constant_time::ct_eq(&signed.receipt.audience, expected_aud)
    {
        return Err(ReceiptError::AudienceMismatch {
            expected: expected_aud.to_string(),
            actual: signed.receipt.audience.clone(),
        });
    }

    let expected_key_id = signing_key_id(public_key);
    if !crate::security::constant_time::ct_eq(&signed.signer_key_id, &expected_key_id) {
        return Ok(false);
    }

    let payload = canonical_json(&signed.receipt)?;
    let sig_bytes = BASE64_STANDARD
        .decode(&signed.signature)
        .map_err(ReceiptError::SignatureDecode)?;

    // Verify directly with the pre-parsed VerifyingKey to avoid re-parsing
    // overhead (~6µs Edwards point decompression per call).
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| ReceiptError::SignatureBytes)?;

    if public_key
        .verify_strict(payload.as_bytes(), &signature)
        .is_err()
    {
        return Ok(false);
    }

    let expected_chain_hash =
        compute_chain_hash(signed.receipt.previous_receipt_hash.as_deref(), &payload);
    if !crate::security::constant_time::ct_eq(&expected_chain_hash, &signed.chain_hash) {
        return Ok(false);
    }

    // SECURITY: State modification (replay tracking) must only occur after cryptographic verification
    // to prevent unauthenticated attackers from burning legitimate nonces or exhausting tracker capacity.
    if let Some(tracker) = replay_tracker {
        tracker.check_and_mark(&signed.receipt.nonce)?;
    }

    Ok(true)
}

/// Decision receipt v1 hashes the raw key after the domain separator.
/// Artifact signatures use a separate, length-prefixed key ID.
#[must_use]
pub fn signing_key_id(public_key: &Ed25519PublicKey) -> String {
    let hash = Sha256::digest(
        [
            b"artifact_signing_keyid_v1:" as &[u8],
            public_key.as_bytes(),
        ]
        .concat(),
    );
    hex::encode(&hash[..8])
}

/// Append and sign a receipt while preserving chain linkage.
///
/// A full chain stays intact and returns [`ReceiptError::ChainFull`]. Removing
/// its first record would leave the next signed record without its predecessor.
pub fn append_signed_receipt(
    chain: &mut Vec<SignedReceipt>,
    receipt: Receipt,
    signing_key: &Ed25519PrivateKey,
) -> Result<SignedReceipt, ReceiptError> {
    append_signed_receipt_bounded(chain, receipt, signing_key, MAX_RECEIPT_CHAIN)
}

fn append_signed_receipt_bounded(
    chain: &mut Vec<SignedReceipt>,
    receipt: Receipt,
    signing_key: &Ed25519PrivateKey,
    limit: usize,
) -> Result<SignedReceipt, ReceiptError> {
    if chain.len() >= limit {
        return Err(ReceiptError::ChainFull { limit });
    }
    let previous = chain.last().map(|r| r.chain_hash.clone());
    let signed = sign_receipt(&receipt.with_previous_hash(previous), signing_key)?;
    chain.push(signed.clone());
    Ok(signed)
}

/// Verify append-only hash-chain linkage and deterministic hash material.
pub fn verify_hash_chain(receipts: &[SignedReceipt]) -> Result<(), ReceiptError> {
    let mut expected_previous: Option<&str> = None;
    for signed in receipts {
        validate_receipt_payload_fields(&signed.receipt)?;
        validate_signature_version(&signed.receipt.signature_version)?;
        validate_crypto_suite_binding(
            &signed.receipt.signature_version,
            &signed.receipt.crypto_suite,
        )?;
        let prev_match = match (
            signed.receipt.previous_receipt_hash.as_deref(),
            expected_previous,
        ) {
            (Some(a), Some(b)) => crate::security::constant_time::ct_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !prev_match {
            return Err(ReceiptError::HashChainMismatch {
                expected: expected_previous.unwrap_or("<none>").to_owned(),
                actual: signed
                    .receipt
                    .previous_receipt_hash
                    .clone()
                    .unwrap_or_else(|| "<none>".to_string()),
            });
        }

        let payload = canonical_json(&signed.receipt)?;
        let expected_chain =
            compute_chain_hash(signed.receipt.previous_receipt_hash.as_deref(), &payload);
        if !crate::security::constant_time::ct_eq(&signed.chain_hash, &expected_chain) {
            return Err(ReceiptError::HashChainMismatch {
                expected: expected_chain,
                actual: signed.chain_hash.clone(),
            });
        }
        expected_previous = Some(&signed.chain_hash);
    }
    Ok(())
}

/// Filter receipts by action and time window.
#[must_use]
pub fn export_receipts(receipts: &[SignedReceipt], filter: &ReceiptQuery) -> Vec<SignedReceipt> {
    select_receipts(receipts, filter, SignedReceipt::clone)
}

// Serializers can borrow the matches. Only the public owned export needs
// copies of the signed payloads, and only up to the requested count.
fn select_receipts<'a, T>(
    receipts: &'a [SignedReceipt],
    filter: &ReceiptQuery,
    project: impl FnMut(&'a SignedReceipt) -> T,
) -> Vec<T> {
    let from = match filter
        .from_timestamp
        .as_deref()
        .map(parse_timestamp)
        .transpose()
    {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let to = match filter
        .to_timestamp
        .as_deref()
        .map(parse_timestamp)
        .transpose()
    {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };

    if from
        .as_ref()
        .zip(to.as_ref())
        .is_some_and(|(from_ts, to_ts)| from_ts > to_ts)
    {
        return Vec::new();
    }

    receipts
        .iter()
        .filter(|receipt| {
            if let Some(action_name) = filter.action_name.as_deref()
                && receipt.receipt.action_name != action_name
            {
                return false;
            }

            let timestamp = match parse_timestamp(&receipt.receipt.timestamp) {
                Ok(value) => value,
                Err(_) => return false,
            };

            if let Some(from_ts) = from.as_ref()
                && &timestamp < from_ts
            {
                return false;
            }
            if let Some(to_ts) = to.as_ref()
                && &timestamp > to_ts
            {
                return false;
            }
            true
        })
        .take(filter.limit.unwrap_or(usize::MAX))
        .map(project)
        .collect()
}

/// Export filtered receipts as JSON.
pub fn export_receipts_json(
    receipts: &[SignedReceipt],
    filter: &ReceiptQuery,
) -> Result<String, ReceiptError> {
    serde_json::to_string_pretty(&select_receipts(receipts, filter, |r| r))
        .map_err(ReceiptError::JsonEncode)
}

#[cfg(feature = "cbor-serialization")]
fn encode_cbor_to_vec(value: &impl Serialize) -> Result<Vec<u8>, ReceiptError> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes)
        .map_err(|source| ReceiptError::CborEncode(source.to_string()))?;
    Ok(bytes)
}

#[cfg(feature = "cbor-serialization")]
fn decode_cbor_from_slice<T>(bytes: &[u8]) -> Result<T, ReceiptError>
where
    T: serde::de::DeserializeOwned,
{
    ciborium::de::from_reader(bytes).map_err(|source| ReceiptError::CborDecode(source.to_string()))
}

/// Export filtered receipts as CBOR.
#[cfg(feature = "cbor-serialization")]
pub fn export_receipts_cbor(
    receipts: &[SignedReceipt],
    filter: &ReceiptQuery,
) -> Result<Vec<u8>, ReceiptError> {
    let envelope = ReceiptCborExportEnvelope {
        schema_version: DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION.to_string(),
        receipts: select_receipts(receipts, filter, |r| r),
    };
    encode_cbor_to_vec(&envelope)
}

/// Import receipts from CBOR.
#[cfg(feature = "cbor-serialization")]
pub fn import_receipts_cbor(bytes: &[u8]) -> Result<Vec<SignedReceipt>, ReceiptError> {
    let envelope: ReceiptCborExportEnvelope = decode_cbor_from_slice(bytes)?;
    if envelope.schema_version != DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedCborSchemaVersion {
            expected: DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION,
            found: envelope.schema_version,
        });
    }
    for signed in &envelope.receipts {
        validate_receipt_payload_fields(&signed.receipt)?;
        validate_confidence(signed.receipt.confidence)?;
    }
    Ok(envelope.receipts)
}

fn is_cbor_export(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "cbor")
}

/// Reject invalid output requests before a caller commits an operator action.
/// The writers still check their own paths at the time of export.
pub fn validate_receipt_export_paths(
    receipts: Option<&Path>,
    summary: Option<&Path>,
) -> Result<(), ReceiptError> {
    for path in [receipts, summary].into_iter().flatten() {
        validate_safe_path(path)?;
        let name = path.as_os_str().as_encoded_bytes();
        if path.file_name().is_none() || name.ends_with(b"/") || name.ends_with(b"/.") {
            return Err(ReceiptError::UnsafePath {
                path: path.display().to_string(),
                reason: "receipt destination must name a file".to_string(),
            });
        }
        // A lexical relative-path check alone allows an existing directory
        // symlink to redirect both writes outside the project. Allow missing
        // directories, which the atomic writer creates on demand.
        for component in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            match component.symlink_metadata() {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(meta) if component == path && meta.is_file() => {}
                Ok(meta) if component != path && meta.is_dir() => {}
                _ => {
                    return Err(ReceiptError::UnsafePath {
                        path: path.display().to_string(),
                        reason: "receipt path must use regular files and real directories".into(),
                    });
                }
            }
        }
    }
    if let (Some(receipts), Some(summary)) = (receipts, summary) {
        // Path comparison already ignores interior ./ and repeated separators.
        let receipts = receipts.strip_prefix(".").unwrap_or(receipts);
        let summary = summary.strip_prefix(".").unwrap_or(summary);
        if receipts.starts_with(summary) || summary.starts_with(receipts) {
            return Err(ReceiptError::UnsafePath {
                path: summary.display().to_string(),
                reason: "receipt and summary destinations overlap".to_string(),
            });
        }
    }
    #[cfg(not(feature = "cbor-serialization"))]
    if receipts.is_some_and(is_cbor_export) {
        return Err(ReceiptError::UnsupportedFormat(
            "CBOR export disabled (cbor-serialization feature not enabled)".to_string(),
        ));
    }
    Ok(())
}

/// Write filtered receipt export to file. `.cbor` writes binary CBOR; all other
/// suffixes write JSON.
pub fn export_receipts_to_path(
    receipts: &[SignedReceipt],
    filter: &ReceiptQuery,
    path: &Path,
) -> Result<(), ReceiptError> {
    validate_receipt_export_paths(Some(path), None)?;
    ensure_parent_dir(path)?;
    #[cfg(feature = "cbor-serialization")]
    if is_cbor_export(path) {
        let bytes = export_receipts_cbor(receipts, filter)?;
        return write_bytes_atomically(path, &bytes);
    }
    let json = export_receipts_json(receipts, filter)?;
    write_bytes_atomically(path, json.as_bytes())
}

/// Render a human-readable Markdown export.
#[must_use]
pub fn render_receipts_markdown(receipts: &[SignedReceipt]) -> String {
    let mut output = String::from(
        "# Signed Decision Receipts\n\n| Receipt ID | Action | Actor | Decision | Key ID | Timestamp |\n|---|---|---|---|---|---|\n",
    );
    for receipt in receipts {
        let decision = match receipt.receipt.decision {
            Decision::Approved => "approved",
            Decision::Denied => "denied",
            Decision::Escalated => "escalated",
        };
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            receipt.receipt.receipt_id,
            receipt.receipt.action_name,
            receipt.receipt.actor_identity,
            decision,
            receipt.signer_key_id,
            receipt.receipt.timestamp
        ));
    }
    output
}

pub fn write_receipts_markdown(
    receipts: &[SignedReceipt],
    path: &Path,
) -> Result<(), ReceiptError> {
    validate_receipt_export_paths(None, Some(path))?;
    ensure_parent_dir(path)?;
    let markdown = render_receipts_markdown(receipts);
    write_bytes_atomically(path, markdown.as_bytes())
}

fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<(), ReceiptError> {
    let _guard = PERSIST_LOCK.lock().map_err(|_| ReceiptError::WriteFailed {
        path: path.display().to_string(),
        source: std::io::Error::other("receipt persist lock poisoned"),
        remediation_hint: "Check for concurrent receipt operations or restart process".to_string(),
    })?;
    let parent = normalized_directory(path.parent().unwrap_or_else(|| Path::new(".")));
    let mut temp = TempFileGuard::new(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp.path())
            .map_err(|source| ReceiptError::WriteFailed {
                path: path.display().to_string(),
                source,
                remediation_hint: "Check directory permissions and available disk space"
                    .to_string(),
            })?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|source| ReceiptError::WriteFailed {
                path: path.display().to_string(),
                source,
                remediation_hint: "Check available disk space and filesystem integrity".to_string(),
            })?;
    }
    temp.persist(path)?;
    sync_directory(parent)?;
    if let Some(ancestor) = parent.parent() {
        let ancestor = normalized_directory(ancestor);
        if ancestor != parent {
            sync_directory(ancestor)?;
        }
    }
    Ok(())
}

struct TempFileGuard {
    path: PathBuf,
    persisted: bool,
}

impl TempFileGuard {
    fn new(target: &Path) -> Self {
        let file_name = target
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .filter(|name| !name.is_empty())
            .unwrap_or("receipt-export");
        let temp_name = format!(".{file_name}.{}.tmp", Uuid::now_v7());
        let temp_path = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(
                || PathBuf::from(&temp_name),
                |parent| parent.join(&temp_name),
            );

        Self {
            path: temp_path,
            persisted: false,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&mut self, target: &Path) -> Result<(), ReceiptError> {
        std::fs::rename(&self.path, target).map_err(|source| ReceiptError::WriteFailed {
            path: target.display().to_string(),
            source,
            remediation_hint: "Check target directory permissions and filesystem consistency"
                .to_string(),
        })?;
        self.persisted = true;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn fixture_signing_key(label: &[u8]) -> Ed25519PrivateKey {
    let mut hasher = Sha256::new();
    hasher.update(b"decision_receipt_test_fixture_key_v1:");
    hasher.update(u64::try_from(label.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(label);
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

/// Deterministic fixture signing key for tests and sample artifacts.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn demo_signing_key() -> Ed25519PrivateKey {
    fixture_signing_key(b"decision-receipt-demo-key-1")
}

/// Deterministic fixture verification key matching [`demo_signing_key`].
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn demo_public_key() -> Ed25519PublicKey {
    demo_signing_key().verifying_key()
}

fn parse_timestamp(timestamp: &str) -> Result<DateTime<Utc>, ReceiptError> {
    DateTime::parse_from_rfc3339(timestamp)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|source| ReceiptError::TimestampParse {
            timestamp: timestamp.to_string(),
            source,
        })
}

fn validate_confidence(confidence: f64) -> Result<(), ReceiptError> {
    if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
        return Err(ReceiptError::InvalidConfidence { value: confidence });
    }
    Ok(())
}

fn validate_receipt_payload_fields(receipt: &Receipt) -> Result<(), ReceiptError> {
    validate_receipt_id(&receipt.receipt_id)?;

    for (field, value) in [
        ("action_name", receipt.action_name.as_str()),
        ("actor_identity", receipt.actor_identity.as_str()),
        ("timestamp", receipt.timestamp.as_str()),
        ("signature_version", receipt.signature_version.as_str()),
        ("crypto_suite", receipt.crypto_suite.as_str()),
        ("nonce", receipt.nonce.as_str()),
        ("audience", receipt.audience.as_str()),
        ("input_hash", receipt.input_hash.as_str()),
        ("output_hash", receipt.output_hash.as_str()),
        ("rationale", receipt.rationale.as_str()),
        ("rollback_command", receipt.rollback_command.as_str()),
    ] {
        validate_receipt_text_field(field, value)?;
    }

    if let Some(previous_hash) = receipt.previous_receipt_hash.as_deref() {
        validate_receipt_text_field("previous_receipt_hash", previous_hash)?;
    }

    validate_receipt_ref_list("evidence_refs", &receipt.evidence_refs)?;
    validate_receipt_ref_list("policy_rule_chain", &receipt.policy_rule_chain)?;

    Ok(())
}

fn validate_receipt_id(value: &str) -> Result<(), ReceiptError> {
    validate_receipt_text_field("receipt_id", value)?;

    let trimmed = value.trim();
    if trimmed.is_empty() || value != trimmed {
        return Err(ReceiptError::UnsafeReceiptField {
            field: "receipt_id",
            reason: "is empty or contains leading/trailing whitespace",
        });
    }

    if value.len() > MAX_RECEIPT_ID_BYTES {
        return Err(ReceiptError::UnsafeReceiptField {
            field: "receipt_id",
            reason: "exceeds maximum receipt_id length",
        });
    }

    Ok(())
}

fn validate_receipt_text_field(field: &'static str, value: &str) -> Result<(), ReceiptError> {
    if value.chars().any(char::is_control) {
        return Err(ReceiptError::UnsafeReceiptField {
            field,
            reason: "contains control characters or null bytes",
        });
    }
    if value.len() > MAX_RECEIPT_TEXT_FIELD_BYTES {
        return Err(ReceiptError::UnsafeReceiptField {
            field,
            reason: "exceeds maximum text field length",
        });
    }
    Ok(())
}

fn validate_receipt_ref_list(field: &'static str, values: &[String]) -> Result<(), ReceiptError> {
    if values.len() > MAX_RECEIPT_REFS {
        return Err(ReceiptError::UnsafeReceiptField {
            field,
            reason: "exceeds maximum reference count",
        });
    }
    for value in values {
        validate_receipt_text_field(field, value)?;
        if value.len() > MAX_RECEIPT_REF_BYTES {
            return Err(ReceiptError::UnsafeReceiptField {
                field,
                reason: "exceeds maximum reference length",
            });
        }
    }
    Ok(())
}

fn validate_signature_version(signature_version: &str) -> Result<(), ReceiptError> {
    if crate::security::constant_time::ct_eq(signature_version, DECISION_RECEIPT_SIGNATURE_VERSION)
    {
        return Ok(());
    }

    Err(ReceiptError::UnsupportedSignatureVersion {
        expected: DECISION_RECEIPT_SIGNATURE_VERSION,
        found: signature_version.to_string(),
    })
}

fn validate_crypto_suite_binding(
    signature_version: &str,
    crypto_suite: &str,
) -> Result<(), ReceiptError> {
    let suite =
        validate_crypto_suite(crypto_suite).map_err(|_| ReceiptError::UnsupportedCryptoSuite {
            found: crypto_suite.to_string(),
        })?;
    if crate::security::constant_time::ct_eq(signature_version, suite.signature_version) {
        return Ok(());
    }

    Err(ReceiptError::CryptoSuiteSignatureVersionMismatch {
        crypto_suite: crypto_suite.to_string(),
        expected: suite.signature_version,
        found: signature_version.to_string(),
    })
}

fn validate_timestamp_freshness(timestamp: &str) -> Result<(), ReceiptError> {
    let receipt_time = parse_timestamp(timestamp)?;
    let now = clock::wall_now();

    // SECURITY: Fail-closed comparison - reject if age >= max allowed
    let age_secs = now.signed_duration_since(receipt_time).num_seconds();
    if age_secs < 0 {
        // Future timestamp - reject (clock skew or tampering)
        return Err(ReceiptError::StaleReceipt {
            timestamp: timestamp.to_string(),
            max_age_secs: MAX_RECEIPT_AGE_SECS,
            age_secs: age_secs.unsigned_abs(),
        });
    }

    let age_secs_u64 = age_secs as u64;
    if age_secs_u64 >= MAX_RECEIPT_AGE_SECS {
        return Err(ReceiptError::StaleReceipt {
            timestamp: timestamp.to_string(),
            max_age_secs: MAX_RECEIPT_AGE_SECS,
            age_secs: age_secs_u64,
        });
    }

    Ok(())
}

fn hash_canonical_json(value: &impl Serialize) -> Result<String, ReceiptError> {
    let canonical = canonical_json(value)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

fn canonical_json(value: &impl Serialize) -> Result<String, ReceiptError> {
    // bd-0u14n: bound nesting depth FAIL-CLOSED before the recursive serialization runs.
    // `serde_json::to_value` and `canonicalize_value` both descend once per nesting level with
    // no depth bound, so an adversarial deeply-nested (or self-referential-shaped) payload
    // would overflow the stack and abort the whole process (SIGABRT). The guard rejects such
    // input with a clean error first; once it passes, the payload is <= MAX_CANONICAL_JSON_DEPTH
    // deep and the bounded recursion below cannot overflow.
    ensure_canonical_json_depth(value)?;
    let serialized = serde_json::to_value(value).map_err(ReceiptError::CanonicalJson)?;
    let canonicalized = canonicalize_value(serialized);
    serde_json::to_string(&canonicalized).map_err(ReceiptError::CanonicalJson)
}

/// Maximum nesting depth permitted in canonical-JSON receipt payloads.
///
/// Receipt input/output payloads are shallow decision records; `128` mirrors serde_json's own
/// default deserialization recursion limit and sits far above any legitimate payload. Inputs
/// deeper than this are rejected fail-closed (bd-0u14n) rather than serialized, since the
/// recursive `to_value`/canonicalization would otherwise overflow the stack on adversarial
/// deeply-nested JSON.
const MAX_CANONICAL_JSON_DEPTH: usize = 128;

/// `serde_json` formatter that aborts serialization once nesting exceeds
/// [`MAX_CANONICAL_JSON_DEPTH`]. Because it returns an error at the limit, the driving
/// serialization recursion only descends `limit`-deep before unwinding — it cannot overflow
/// the stack the way an unbounded `to_value` over a 10k-deep input does.
struct DepthGuardFormatter {
    depth: usize,
    limit: usize,
}

impl DepthGuardFormatter {
    fn new(limit: usize) -> Self {
        Self { depth: 0, limit }
    }

    fn enter(&mut self) -> std::io::Result<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.limit {
            return Err(std::io::Error::other(
                "canonical JSON nesting depth exceeded",
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

impl serde_json::ser::Formatter for DepthGuardFormatter {
    fn begin_array<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.enter()?;
        writer.write_all(b"[")
    }

    fn end_array<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.leave();
        writer.write_all(b"]")
    }

    fn begin_object<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.enter()?;
        writer.write_all(b"{")
    }

    fn end_object<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.leave();
        writer.write_all(b"}")
    }
}

/// Reject input whose nesting depth exceeds [`MAX_CANONICAL_JSON_DEPTH`] before the recursive
/// canonicalization runs (bd-0u14n). Serializes through [`DepthGuardFormatter`] to a sink, so
/// the only error this pass can raise is the depth abort (mapped to a clean typed error);
/// genuine serialization failures are propagated faithfully.
fn ensure_canonical_json_depth(value: &impl Serialize) -> Result<(), ReceiptError> {
    let mut serializer = serde_json::Serializer::with_formatter(
        std::io::sink(),
        DepthGuardFormatter::new(MAX_CANONICAL_JSON_DEPTH),
    );
    value.serialize(&mut serializer).map_err(|err| {
        if err.is_io() {
            ReceiptError::CanonicalJsonTooDeep {
                limit: MAX_CANONICAL_JSON_DEPTH,
            }
        } else {
            ReceiptError::CanonicalJson(err)
        }
    })
}

fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let mut canonical_map = serde_json::Map::with_capacity(entries.len());
            for (key, nested) in entries {
                canonical_map.insert(key, canonicalize_value(nested));
            }
            Value::Object(canonical_map)
        }
        Value::Array(values) => Value::Array(values.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"decision_receipt_hash_v1:");
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn compute_chain_hash(previous_hash: Option<&str>, payload: &str) -> String {
    let prev = previous_hash.unwrap_or("GENESIS");
    let mut hasher = Sha256::new();
    hasher.update(b"decision_receipt_chain_v1:");
    hasher.update(u64::try_from(prev.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(prev.as_bytes());
    hasher.update(
        u64::try_from(payload.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

fn validate_safe_path(path: &Path) -> Result<(), ReceiptError> {
    let path_str = path.to_string_lossy();

    // Reject null bytes
    if path_str.contains('\0') {
        return Err(ReceiptError::UnsafePath {
            path: path_str.to_string(),
            reason: "contains null bytes".to_string(),
        });
    }

    if path_str.chars().any(char::is_control) {
        return Err(ReceiptError::UnsafePath {
            path: path_str.to_string(),
            reason: "contains control characters".to_string(),
        });
    }

    // Reject absolute paths (leading /)
    if path.is_absolute() {
        return Err(ReceiptError::UnsafePath {
            path: path_str.to_string(),
            reason: "absolute paths not allowed".to_string(),
        });
    }

    // Check each path component for traversal attempts
    for component in path.components() {
        let component_str = component.as_os_str().to_string_lossy();

        // Reject parent directory traversal
        if component_str == ".." {
            return Err(ReceiptError::UnsafePath {
                path: path_str.to_string(),
                reason: "path traversal with '..' not allowed".to_string(),
            });
        }

        // Reject backslashes on Unix (potential Windows-style traversal)
        if component_str.contains('\\') {
            return Err(ReceiptError::UnsafePath {
                path: path_str.to_string(),
                reason: "backslashes not allowed in path components".to_string(),
            });
        }
    }

    Ok(())
}

fn ensure_parent_dir(path: &Path) -> Result<(), ReceiptError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| ReceiptError::WriteFailed {
            path: path.display().to_string(),
            source,
            remediation_hint: "Check parent directory permissions and available inodes".to_string(),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_node::crypto::HybridCriticalAnchorTrustPolicy;
    use serde_json::json;
    use std::sync::{Mutex, OnceLock};

    fn cwd_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn make_receipt(action_name: &str, decision: Decision) -> Receipt {
        Receipt::new(
            action_name,
            "control-plane@prod",
            "franken-node-control-plane",
            &json!({"z": 1, "a": 2}),
            &json!({"result": "ok"}),
            decision,
            "policy gate evaluated",
            vec!["ledger-001".to_string()],
            vec!["rule-A".to_string(), "rule-B".to_string()],
            0.91,
            "franken-node trust release --incident INC-001",
        )
        .expect("receipt construction")
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let canonical = canonical_json(&json!({"b": 2, "a": 1})).expect("canonical JSON");
        assert_eq!(canonical, r#"{"a":1,"b":2}"#);
    }

    #[test]
    fn sign_receipt_records_signer_key_id() {
        let receipt = make_receipt("quarantine", Decision::Approved);
        let signing_key = demo_signing_key();
        let signed = sign_receipt(&receipt, &signing_key).expect("receipt should sign");
        assert_eq!(
            signed.signer_key_id,
            signing_key_id(&signing_key.verifying_key())
        );
    }

    #[test]
    fn receipt_new_sets_signature_version() {
        let receipt = make_receipt("quarantine", Decision::Approved);
        assert_eq!(
            receipt.signature_version,
            DECISION_RECEIPT_SIGNATURE_VERSION
        );
    }

    #[test]
    fn receipt_new_sets_crypto_suite() {
        let receipt = make_receipt("quarantine", Decision::Approved);
        assert_eq!(receipt.crypto_suite, DECISION_RECEIPT_CRYPTO_SUITE);
    }

    #[test]
    fn demo_signing_key_is_test_support_fixture_only() {
        let first = demo_signing_key();
        let second = demo_signing_key();

        assert_eq!(first.to_bytes(), second.to_bytes());
        assert_ne!(first.to_bytes(), [42_u8; 32]);
        assert_eq!(
            demo_public_key().as_bytes(),
            first.verifying_key().as_bytes()
        );
    }

    #[test]
    fn receipt_new_rejects_out_of_range_confidence() {
        let err = Receipt::new(
            "quarantine",
            "control-plane@prod",
            "franken-node-control-plane",
            &json!({"z": 1, "a": 2}),
            &json!({"result": "ok"}),
            Decision::Approved,
            "policy gate evaluated",
            vec!["ledger-001".to_string()],
            vec!["rule-A".to_string(), "rule-B".to_string()],
            1.5,
            "franken-node trust release --incident INC-001",
        )
        .expect_err("out-of-range confidence must fail");
        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value == 1.5));
    }

    #[test]
    fn receipt_new_rejects_nan_confidence() {
        let err = Receipt::new(
            "quarantine",
            "control-plane@prod",
            "franken-node-control-plane",
            &json!({"z": 1, "a": 2}),
            &json!({"result": "ok"}),
            Decision::Approved,
            "policy gate evaluated",
            vec!["ledger-001".to_string()],
            vec!["rule-A".to_string()],
            f64::NAN,
            "franken-node trust release --incident INC-001",
        )
        .expect_err("NaN confidence must fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value.is_nan()));
    }

    #[test]
    fn sign_receipt_rejects_negative_confidence() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.confidence = -0.01;

        let err = sign_receipt(&receipt, &key).expect_err("negative confidence must fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value == -0.01));
    }

    #[test]
    fn sign_receipt_rejects_infinite_confidence() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.confidence = f64::INFINITY;

        let err = sign_receipt(&receipt, &key).expect_err("infinite confidence must fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value.is_infinite()));
    }

    #[test]
    fn sign_receipt_rejects_above_one_confidence_after_mutation() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.confidence = 1.01;

        let err = sign_receipt(&receipt, &key).expect_err("confidence above one must fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value == 1.01));
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let receipt = make_receipt("quarantine", Decision::Approved);
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let verified = verify_receipt(&signed, &public_key).expect("verify");
        assert!(verified);
    }

    #[test]
    fn receipt_critical_anchor_hybrid_signature_roundtrips() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let hash_ots_secret_key = [53_u8; 32];
        let receipt = make_receipt("quarantine", Decision::Approved);
        let signed = sign_receipt(&receipt, &key).expect("sign");

        let anchor_signature =
            sign_receipt_critical_anchor(&signed, &key, &hash_ots_secret_key).expect("anchor sign");
        let verification = verify_receipt_critical_anchor(&signed, &public_key, &anchor_signature)
            .expect("anchor verify");

        assert!(verification.fully_verified());
        assert!(verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireBoth));
        assert!(verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireEd25519));
        assert!(verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireHashBased));
    }

    #[test]
    fn receipt_critical_anchor_hybrid_rejects_different_chain_hash() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let hash_ots_secret_key = [59_u8; 32];
        let receipt = make_receipt("quarantine", Decision::Approved);
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let anchor_signature =
            sign_receipt_critical_anchor(&signed, &key, &hash_ots_secret_key).expect("anchor sign");
        let mut different_anchor = signed.clone();
        different_anchor.chain_hash = format!("{}00", signed.chain_hash);

        let verification =
            verify_receipt_critical_anchor(&different_anchor, &public_key, &anchor_signature)
                .expect("anchor verify");

        assert!(!verification.ed25519_valid);
        assert!(!verification.hash_based_valid);
        assert!(!verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireBoth));
        assert!(!verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireEd25519));
        assert!(!verification.valid_under(HybridCriticalAnchorTrustPolicy::RequireHashBased));
    }

    #[test]
    fn verify_receipt_rejects_non_finite_confidence() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.receipt.confidence = f64::NAN;

        let err = verify_receipt(&signed, &public_key)
            .expect_err("non-finite confidence must fail verification");
        assert!(matches!(err, ReceiptError::InvalidConfidence { value } if value.is_nan()));
    }

    #[test]
    fn verify_receipt_rejects_unknown_signature_version() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.receipt.signature_version = "ed25519-v2".to_string();

        let err = verify_receipt(&signed, &public_key)
            .expect_err("unknown signature version must fail verification");

        assert!(matches!(
            err,
            ReceiptError::UnsupportedSignatureVersion { ref found, .. } if found == "ed25519-v2"
        ));
    }

    #[test]
    fn verify_receipt_rejects_unknown_crypto_suite() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.receipt.crypto_suite = "ed25519-v2".to_string();

        let err = verify_receipt(&signed, &public_key)
            .expect_err("unknown crypto suite must fail verification");

        assert!(matches!(
            err,
            ReceiptError::UnsupportedCryptoSuite { ref found } if found == "ed25519-v2"
        ));
    }

    #[test]
    fn unversioned_signed_receipt_json_fails_before_verification() {
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        let mut legacy_json = serde_json::to_value(&signed).expect("signed receipt to JSON");
        legacy_json
            .as_object_mut()
            .expect("signed receipt JSON object")
            .remove("signature_version");

        let err = serde_json::from_value::<SignedReceipt>(legacy_json)
            .expect_err("missing signature_version must fail deserialization");

        assert!(err.to_string().contains("signature_version"));
    }

    #[test]
    fn unsigned_crypto_suite_signed_receipt_json_fails_before_verification() {
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        let mut legacy_json = serde_json::to_value(&signed).expect("signed receipt to JSON");
        legacy_json
            .as_object_mut()
            .expect("signed receipt JSON object")
            .remove("crypto_suite");

        let err = serde_json::from_value::<SignedReceipt>(legacy_json)
            .expect_err("missing crypto_suite must fail deserialization");

        assert!(err.to_string().contains("crypto_suite"));
    }

    #[test]
    fn verify_receipt_rejects_wrong_signer_key_id() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.signer_key_id = "deadbeefdeadbeef".to_string();
        let verified = verify_receipt(&signed, &public_key).expect("verify");
        assert!(!verified);
    }

    #[test]
    fn verify_receipt_rejects_whitespace_signer_key_id() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.signer_key_id = format!(" {} ", signed.signer_key_id);

        let verified = verify_receipt(&signed, &public_key).expect("verify");

        assert!(!verified);
    }

    #[test]
    fn tamper_detection_fails_verification() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let receipt = make_receipt("revocation", Decision::Denied);
        let mut signed = sign_receipt(&receipt, &key).expect("sign");
        signed.receipt.rationale = "tampered".to_string();
        let verified = verify_receipt(&signed, &public_key).expect("verify");
        assert!(!verified);
    }

    #[test]
    fn verify_receipt_rejects_invalid_base64_signature() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.signature = "not base64!!!".to_string();

        let err = verify_receipt(&signed, &public_key)
            .expect_err("invalid base64 signature should error");

        assert!(matches!(err, ReceiptError::SignatureDecode(_)));
    }

    #[test]
    fn verify_receipt_rejects_wrong_signature_length() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.signature = BASE64_STANDARD.encode([0_u8; 31]);

        let err =
            verify_receipt(&signed, &public_key).expect_err("wrong signature length should error");

        assert!(matches!(err, ReceiptError::SignatureBytes));
    }

    #[test]
    fn verify_receipt_with_wrong_public_key_returns_false() {
        let key = demo_signing_key();
        let wrong_public_key = SigningKey::from_bytes(&[7_u8; 32]).verifying_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");

        let verified = verify_receipt(&signed, &wrong_public_key).expect("verify");

        assert!(!verified);
    }

    #[test]
    fn verify_receipt_rejects_tampered_chain_hash() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.chain_hash = "00".repeat(32);

        let verified = verify_receipt(&signed, &public_key).expect("verify");

        assert!(!verified);
    }

    #[test]
    fn verify_receipt_rejects_empty_signature_bytes() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.signature = BASE64_STANDARD.encode([]);

        let err =
            verify_receipt(&signed, &public_key).expect_err("empty signature bytes must fail");

        assert!(matches!(err, ReceiptError::SignatureBytes));
    }

    #[test]
    fn verify_receipt_rejects_action_name_tampering_after_signing() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let mut signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        signed.receipt.action_name = "revocation".to_string();

        let verified = verify_receipt(&signed, &public_key).expect("verify");

        assert!(!verified);
    }

    #[test]
    fn verify_receipt_rejects_previous_hash_tampering_after_signing() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();
        let receipt = make_receipt("quarantine", Decision::Approved)
            .with_previous_hash(Some("prior-link".to_string()));
        let mut signed = sign_receipt(&receipt, &key).expect("sign");
        signed.receipt.previous_receipt_hash = Some("other-link".to_string());

        let verified = verify_receipt(&signed, &public_key).expect("verify");

        assert!(!verified);
    }

    #[test]
    fn full_chain_refuses_append_without_orphaning_signed_records() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        let receipt = || make_receipt("quarantine", Decision::Approved);
        for _ in 0..2 {
            append_signed_receipt_bounded(&mut chain, receipt(), &key, 2).expect("space left");
        }
        let bytes = serde_json::to_vec(&chain).expect("encode full chain");
        for limit in [2, 1, 0] {
            let err = append_signed_receipt_bounded(&mut chain, receipt(), &key, limit)
                .expect_err("no more space");
            let ReceiptError::ChainFull { limit: actual } = err else {
                panic!("unexpected capacity error {err:?}");
            };
            assert_eq!(actual, limit);
            assert_eq!(
                serde_json::to_vec(&chain).expect("encode after refusal"),
                bytes
            );
            verify_hash_chain(&chain).expect("complete chain still verifies");
            assert!(chain.iter().all(|signed| {
                verify_receipt(signed, &key.verifying_key()).expect("unchanged signature")
            }));
        }
    }

    #[test]
    fn hash_chain_verification_detects_breaks() {
        let key = demo_signing_key();
        let mut chain = Vec::new();

        append_signed_receipt(
            &mut chain,
            make_receipt("quarantine", Decision::Approved),
            &key,
        )
        .expect("append #1");
        append_signed_receipt(
            &mut chain,
            make_receipt("deployment_promotion", Decision::Escalated),
            &key,
        )
        .expect("append #2");

        verify_hash_chain(&chain).expect("chain should be valid");

        chain[1].receipt.previous_receipt_hash = Some("broken-link".to_string());
        let err = verify_hash_chain(&chain).expect_err("chain should fail");
        assert!(matches!(err, ReceiptError::HashChainMismatch { .. }));
    }

    #[test]
    fn hash_chain_rejects_genesis_receipt_with_previous_hash() {
        let key = demo_signing_key();
        let receipt = make_receipt("quarantine", Decision::Approved)
            .with_previous_hash(Some("unexpected-previous".to_string()));
        let signed = sign_receipt(&receipt, &key).expect("sign");

        let err = verify_hash_chain(&[signed]).expect_err("genesis previous hash must fail");

        assert!(matches!(
            err,
            ReceiptError::HashChainMismatch { expected, actual }
                if expected == "<none>" && actual == "unexpected-previous"
        ));
    }

    #[test]
    fn hash_chain_rejects_out_of_order_receipts() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        append_signed_receipt(
            &mut chain,
            make_receipt("quarantine", Decision::Approved),
            &key,
        )
        .expect("append #1");
        append_signed_receipt(
            &mut chain,
            make_receipt("revocation", Decision::Denied),
            &key,
        )
        .expect("append #2");

        chain.swap(0, 1);
        let err = verify_hash_chain(&chain).expect_err("reordered chain must fail");

        assert!(matches!(err, ReceiptError::HashChainMismatch { .. }));
    }

    #[test]
    fn hash_chain_rejects_second_receipt_missing_previous_hash() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        append_signed_receipt(
            &mut chain,
            make_receipt("quarantine", Decision::Approved),
            &key,
        )
        .expect("append #1");
        append_signed_receipt(
            &mut chain,
            make_receipt("revocation", Decision::Denied),
            &key,
        )
        .expect("append #2");

        let expected_previous = chain[0].chain_hash.clone();
        chain[1].receipt.previous_receipt_hash = None;
        let err = verify_hash_chain(&chain).expect_err("missing second link must fail");

        assert!(matches!(
            err,
            ReceiptError::HashChainMismatch { expected, actual }
                if expected == expected_previous && actual == "<none>"
        ));
    }

    #[test]
    fn hash_chain_rejects_second_receipt_tampered_chain_hash() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        append_signed_receipt(
            &mut chain,
            make_receipt("quarantine", Decision::Approved),
            &key,
        )
        .expect("append #1");
        append_signed_receipt(
            &mut chain,
            make_receipt("revocation", Decision::Denied),
            &key,
        )
        .expect("append #2");

        chain[1].chain_hash = "ff".repeat(32);
        let err = verify_hash_chain(&chain).expect_err("tampered chain hash must fail");

        assert!(matches!(err, ReceiptError::HashChainMismatch { .. }));
    }

    #[cfg(feature = "cbor-serialization")]
    #[test]
    fn cbor_roundtrip_preserves_receipts() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        append_signed_receipt(
            &mut chain,
            make_receipt("policy_change", Decision::Approved),
            &key,
        )
        .expect("append");

        let filter = ReceiptQuery::default();
        let encoded = export_receipts_cbor(&chain, &filter).expect("encode CBOR");
        let decoded = import_receipts_cbor(&encoded).expect("decode CBOR");
        assert_eq!(decoded, chain);
    }

    #[test]
    #[cfg(feature = "cbor-serialization")]
    fn cbor_export_uses_versioned_envelope() {
        let key = demo_signing_key();
        let mut chain = Vec::new();
        append_signed_receipt(
            &mut chain,
            make_receipt("policy_change", Decision::Approved),
            &key,
        )
        .expect("append");

        let encoded = export_receipts_cbor(&chain, &ReceiptQuery::default()).expect("encode CBOR");
        let envelope: ReceiptCborExportEnvelope =
            decode_cbor_from_slice(&encoded).expect("decode envelope");

        assert_eq!(
            envelope.schema_version,
            DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION
        );
        assert_eq!(envelope.receipts, chain);
    }

    #[test]
    #[cfg(feature = "cbor-serialization")]
    fn import_receipts_cbor_rejects_wrong_envelope_schema_version() {
        let envelope: ReceiptCborExportEnvelope = ReceiptCborExportEnvelope {
            schema_version: "decision-receipt-cbor-v1".to_string(),
            receipts: Vec::new(),
        };
        let encoded = encode_cbor_to_vec(&envelope).expect("encode wrong schema");

        let err = import_receipts_cbor(&encoded).expect_err("wrong schema must fail");

        assert!(matches!(
            err,
            ReceiptError::UnsupportedCborSchemaVersion { ref found, .. }
                if found == "decision-receipt-cbor-v1"
        ));
    }

    #[test]
    #[cfg(feature = "cbor-serialization")]
    fn import_receipts_cbor_rejects_invalid_bytes() {
        let err = import_receipts_cbor(b"not-cbor").expect_err("invalid CBOR must fail");

        assert!(matches!(err, ReceiptError::CborDecode(_)));
    }

    #[test]
    #[cfg(feature = "cbor-serialization")]
    fn import_receipts_cbor_rejects_partially_shaped_receipt_list() {
        let encoded = encode_cbor_to_vec(&json!({
            "schema_version": DECISION_RECEIPT_CBOR_EXPORT_SCHEMA_VERSION,
            "receipts": [{
                "receipt_id": "receipt-1",
                "action_name": "quarantine"
            }]
        }))
        .expect("encode partial receipt");

        let err = import_receipts_cbor(&encoded).expect_err("partial receipt list must fail");

        assert!(matches!(err, ReceiptError::CborDecode(_)));
    }

    #[test]
    fn export_filter_supports_action_and_time_window() {
        let key = demo_signing_key();
        let mut first = make_receipt("quarantine", Decision::Approved);
        first.timestamp = "2026-02-20T10:00:00Z".to_string();
        let mut second = make_receipt("revocation", Decision::Denied);
        second.timestamp = "2026-02-20T11:00:00Z".to_string();

        let first = sign_receipt(&first, &key).expect("sign first");
        let second = sign_receipt(&second, &key).expect("sign second");
        let chain = vec![first.clone(), second];

        let filter = ReceiptQuery {
            action_name: Some("quarantine".to_string()),
            from_timestamp: Some("2026-02-20T09:30:00Z".to_string()),
            to_timestamp: Some("2026-02-20T10:30:00Z".to_string()),
            limit: Some(10),
        };
        let exported = export_receipts(&chain, &filter);
        assert_eq!(exported, vec![first]);
    }

    #[test]
    fn export_filter_excludes_receipts_with_invalid_timestamps() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.timestamp = "not-a-timestamp".to_string();
        let signed = sign_receipt(&receipt, &key).expect("sign");

        let exported = export_receipts(&[signed], &ReceiptQuery::default());

        assert!(exported.is_empty());
    }

    #[test]
    fn export_filter_action_name_is_exact_and_not_normalized() {
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        let chain = vec![signed];

        for action_name in [" quarantine", "quarantine ", "QUARANTINE"] {
            let exported = export_receipts(
                &chain,
                &ReceiptQuery {
                    action_name: Some(action_name.to_string()),
                    ..ReceiptQuery::default()
                },
            );

            assert!(exported.is_empty());
        }
    }

    #[test]
    fn export_filter_reversed_time_window_returns_empty() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.timestamp = "2026-02-20T10:00:00Z".to_string();
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let filter = ReceiptQuery {
            from_timestamp: Some("2026-02-20T11:00:00Z".to_string()),
            to_timestamp: Some("2026-02-20T09:00:00Z".to_string()),
            ..ReceiptQuery::default()
        };

        let exported = export_receipts(&[signed], &filter);

        assert!(exported.is_empty());
    }

    #[test]
    fn export_filter_invalid_from_timestamp_fails_closed() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.timestamp = "2026-02-20T10:00:00Z".to_string();
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let filter = ReceiptQuery {
            from_timestamp: Some("not-a-timestamp".to_string()),
            ..ReceiptQuery::default()
        };

        let exported = export_receipts(&[signed], &filter);

        assert!(exported.is_empty());
    }

    #[test]
    fn export_filter_invalid_to_timestamp_fails_closed() {
        let key = demo_signing_key();
        let mut receipt = make_receipt("quarantine", Decision::Approved);
        receipt.timestamp = "2026-02-20T10:00:00Z".to_string();
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let filter = ReceiptQuery {
            to_timestamp: Some("not-a-timestamp".to_string()),
            ..ReceiptQuery::default()
        };

        let exported = export_receipts(&[signed], &filter);

        assert!(exported.is_empty());
    }

    #[test]
    fn limited_exports_only_copy_the_first_valid_matches() {
        let key = demo_signing_key();
        let receipt = make_receipt("quarantine", Decision::Approved);
        let signed = sign_receipt(&receipt, &key).expect("sign");
        let mut rows = vec![signed; 6];
        rows[0].receipt.timestamp = "invalid".to_owned();
        rows[2].receipt.action_name = "policy_change".to_owned();
        for limit in [0, 1, 2, 4, usize::MAX] {
            let filter = ReceiptQuery {
                action_name: Some("quarantine".to_owned()),
                limit: Some(limit),
                ..ReceiptQuery::default()
            };
            let mut projected = 0;
            let selected = select_receipts(&rows, &filter, |r| {
                projected += 1;
                r
            });
            let expected = [1, 3, 4, 5];
            assert_eq!(projected, limit.min(expected.len()));
            assert_eq!(selected.len(), projected);
            for (record, index) in selected.iter().zip(expected) {
                assert!(std::ptr::eq(*record, &rows[index]));
            }
        }
    }

    #[test]
    fn export_filter_zero_limit_returns_empty() {
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        let filter = ReceiptQuery {
            limit: Some(0),
            ..ReceiptQuery::default()
        };

        let exported = export_receipts(&[signed], &filter);

        assert!(exported.is_empty());
    }

    #[test]
    #[cfg(feature = "cbor-serialization")]
    fn import_receipts_cbor_rejects_non_receipt_shape() {
        let encoded = encode_cbor_to_vec(&json!({"not": "a receipt list"})).expect("encode");

        let err = import_receipts_cbor(&encoded).expect_err("non-receipt CBOR shape must fail");

        assert!(matches!(err, ReceiptError::CborDecode(_)));
    }

    #[test]
    fn high_impact_registry_requires_receipt() {
        let registry = HighImpactActionRegistry::with_defaults();
        let err =
            enforce_high_impact_receipt("quarantine", &registry, None).expect_err("must fail");
        assert!(matches!(err, ReceiptError::MissingHighImpactReceipt { .. }));
        assert!(
            enforce_high_impact_receipt(
                "quarantine",
                &registry,
                Some(
                    &sign_receipt(
                        &make_receipt("quarantine", Decision::Approved),
                        &demo_signing_key(),
                    )
                    .expect("sign")
                )
            )
            .is_ok()
        );
    }

    #[test]
    fn high_impact_registry_rejects_receipt_for_different_action() {
        let registry = HighImpactActionRegistry::with_defaults();
        let signed = sign_receipt(
            &make_receipt("revocation", Decision::Approved),
            &demo_signing_key(),
        )
        .expect("sign");

        let err = enforce_high_impact_receipt("quarantine", &registry, Some(&signed))
            .expect_err("mismatched high-impact receipt must fail");

        assert!(matches!(
            err,
            ReceiptError::MissingHighImpactReceipt { action_name }
                if action_name == "quarantine"
        ));
    }

    #[test]
    fn push_bounded_zero_capacity_drops_item_without_panic() {
        let mut values = vec![1, 2, 3];

        crate::push_bounded(&mut values, 4, 0);

        assert!(values.is_empty());
    }

    #[test]
    fn verify_receipt_with_audience_rejects_cross_context_abuse() {
        let receipt = Receipt::new(
            "quarantine",
            "control-plane@prod",
            "franken-node-control-plane", // correct audience
            &json!({"action": "quarantine"}),
            &json!({"result": "approved"}),
            Decision::Approved,
            "policy gate evaluated",
            vec!["ledger-001".to_string()],
            vec!["rule-A".to_string()],
            0.95,
            "franken-node trust release --incident INC-001",
        )
        .expect("receipt construction");

        let signed = sign_receipt(&receipt, &demo_signing_key()).expect("sign receipt");

        // Correct audience should pass
        let result = verify_receipt_with_audience(
            &signed,
            &demo_public_key(),
            None,
            Some("franken-node-control-plane"),
        );
        assert!(result.is_ok() && result.unwrap());

        // Wrong audience should fail with AudienceMismatch error
        let err = verify_receipt_with_audience(
            &signed,
            &demo_public_key(),
            None,
            Some("different-context"),
        )
        .expect_err("cross-context receipt abuse must be rejected");

        assert!(matches!(
            err,
            ReceiptError::AudienceMismatch { expected, actual }
                if expected == "different-context" && actual == "franken-node-control-plane"
        ));

        // No expected audience (legacy mode) should pass
        let result = verify_receipt_with_audience(&signed, &demo_public_key(), None, None);
        assert!(result.is_ok() && result.unwrap());
    }

    #[test]
    fn markdown_render_contains_headers() {
        let key = demo_signing_key();
        let signed = sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).unwrap();
        let markdown = render_receipts_markdown(&[signed]);
        assert!(markdown.contains("Signed Decision Receipts"));
        assert!(
            markdown.contains("| Receipt ID | Action | Actor | Decision | Key ID | Timestamp |")
        );
    }

    #[test]
    fn export_receipts_to_path_creates_missing_parent_directories() {
        // Prod rejects absolute export paths (path-traversal hardening), so exercise
        // parent-dir creation with a relative nested path under a tempdir CWD.
        let _guard = cwd_test_lock().lock().expect("cwd lock");
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");

        std::env::set_current_dir(dir.path()).expect("set cwd");
        let export_result = export_receipts_to_path(
            &[signed],
            &ReceiptQuery::default(),
            Path::new("nested/receipts.json"),
        );
        let restore_result = std::env::set_current_dir(&previous_cwd);

        export_result.expect("export");
        restore_result.expect("restore cwd");

        let exported =
            std::fs::read_to_string(dir.path().join("nested/receipts.json")).expect("read");
        assert!(exported.contains("quarantine"));
    }

    #[test]
    fn write_receipts_markdown_creates_missing_parent_directories() {
        // Prod rejects absolute output paths (path-traversal hardening), so exercise
        // parent-dir creation with a relative nested path under a tempdir CWD.
        let _guard = cwd_test_lock().lock().expect("cwd lock");
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("revocation", Decision::Denied), &key).expect("sign");
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");

        std::env::set_current_dir(dir.path()).expect("set cwd");
        let write_result = write_receipts_markdown(&[signed], Path::new("nested/receipts.md"));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        write_result.expect("write markdown");
        restore_result.expect("restore cwd");

        let markdown =
            std::fs::read_to_string(dir.path().join("nested/receipts.md")).expect("read");
        assert!(markdown.contains("Signed Decision Receipts"));
        assert!(markdown.contains("revocation"));
    }

    #[test]
    fn write_receipts_markdown_supports_relative_output_in_current_directory() {
        let _guard = cwd_test_lock().lock().expect("cwd lock");
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("revocation", Decision::Denied), &key).expect("sign");
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");

        std::env::set_current_dir(dir.path()).expect("set cwd");
        let write_result = write_receipts_markdown(&[signed], Path::new("receipts.md"));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        write_result.expect("write relative markdown");
        restore_result.expect("restore cwd");
        let markdown = std::fs::read_to_string(dir.path().join("receipts.md")).expect("read");
        assert!(markdown.contains("Signed Decision Receipts"));
        assert!(markdown.contains("revocation"));
    }

    #[test]
    fn atomic_export_failure_leaves_no_partial_target_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_dir = dir.path().join("receipts.json");
        std::fs::create_dir(&target_dir).expect("create target directory");

        let err = write_bytes_atomically(&target_dir, b"partial export bytes")
            .expect_err("rename over a directory must fail");

        assert!(matches!(err, ReceiptError::WriteFailed { .. }));
        assert!(target_dir.is_dir());
        assert!(std::fs::read_to_string(&target_dir).is_err());
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read tempdir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("receipts.json")]);
    }

    /// Negative path: malformed receipt IDs fail closed before signing.
    #[test]
    fn receipt_with_empty_padded_or_oversized_id_rejected_before_signing() {
        let key = demo_signing_key();

        for bad_id in [
            String::new(),
            " receipt-id ".to_string(),
            "r".repeat(MAX_RECEIPT_ID_BYTES + 1),
        ] {
            let mut receipt = make_receipt("quarantine", Decision::Approved);
            receipt.receipt_id = bad_id;

            let err = sign_receipt(&receipt, &key)
                .expect_err("unsafe receipt_id must fail closed before signing");

            assert!(matches!(
                err,
                ReceiptError::UnsafeReceiptField {
                    field: "receipt_id",
                    ..
                }
            ));
        }
    }

    /// Negative path: unicode and special characters in action names
    #[test]
    fn unicode_action_name_preserved_through_signature_process() {
        let mut receipt = make_receipt("🔥quarantine🚫", Decision::Denied);
        receipt.actor_identity = "用户@🌍.example.com".to_string();
        receipt.rationale = "Policy violation: 漢字 and émoji mixed content".to_string();

        let key = demo_signing_key();
        let signed = sign_receipt(&receipt, &key).expect("unicode content should be signable");

        assert_eq!(signed.receipt.action_name, "🔥quarantine🚫");
        assert!(signed.receipt.rationale.contains("漢字"));

        // Verification should still work with unicode content
        let verified = verify_receipt(&signed, &key.verifying_key()).expect("verify");
        assert!(verified);
    }

    /// Negative path: extremely long string fields approaching memory limits
    #[test]
    fn extremely_long_rationale_field_rejected_before_signing() {
        let huge_rationale = "A".repeat(MAX_RECEIPT_TEXT_FIELD_BYTES.saturating_add(1));
        let mut receipt = make_receipt("quarantine", Decision::Escalated);
        receipt.rationale = huge_rationale;

        let key = demo_signing_key();
        let err =
            sign_receipt(&receipt, &key).expect_err("huge rationale must fail closed before hash");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "rationale",
                ..
            }
        ));
    }

    #[test]
    fn oversized_receipt_reference_vectors_rejected_before_signing() {
        let key = demo_signing_key();

        let mut too_many_refs = make_receipt("quarantine", Decision::Escalated);
        too_many_refs.evidence_refs = (0..=MAX_RECEIPT_REFS)
            .map(|idx| format!("ledger-{idx:04}"))
            .collect();
        let err = sign_receipt(&too_many_refs, &key)
            .expect_err("too many evidence refs must fail closed before signing");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "evidence_refs",
                ..
            }
        ));

        let mut oversized_ref = make_receipt("quarantine", Decision::Escalated);
        oversized_ref.policy_rule_chain = vec!["R".repeat(MAX_RECEIPT_REF_BYTES.saturating_add(1))];
        let err = sign_receipt(&oversized_ref, &key)
            .expect_err("oversized policy ref must fail closed before signing");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "policy_rule_chain",
                ..
            }
        ));
    }

    /// Negative path: null bytes embedded in string fields
    #[test]
    fn control_characters_in_receipt_fields_rejected_before_signing() {
        let key = demo_signing_key();

        let mut actor_receipt = make_receipt("quarantine", Decision::Approved);
        actor_receipt.actor_identity = "admin\0@example.com".to_string();
        let err = sign_receipt(&actor_receipt, &key)
            .expect_err("actor_identity NUL must fail closed before signing");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "actor_identity",
                ..
            }
        ));

        let mut rollback_receipt = make_receipt("quarantine", Decision::Approved);
        rollback_receipt.rollback_command = "franken-node\n --incident INC-001".to_string();
        let err = sign_receipt(&rollback_receipt, &key)
            .expect_err("rollback_command newline must fail closed before signing");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "rollback_command",
                ..
            }
        ));

        let mut evidence_receipt = make_receipt("quarantine", Decision::Approved);
        evidence_receipt.evidence_refs = vec!["EVD\0-001".to_string()];
        let err = sign_receipt(&evidence_receipt, &key)
            .expect_err("evidence_refs NUL must fail closed before signing");
        assert!(matches!(
            err,
            ReceiptError::UnsafeReceiptField {
                field: "evidence_refs",
                ..
            }
        ));
    }

    /// Negative path: malformed file path handling in export operations
    #[test]
    fn export_to_invalid_file_path_returns_write_error() {
        let key = demo_signing_key();
        let signed =
            sign_receipt(&make_receipt("quarantine", Decision::Approved), &key).expect("sign");

        // Attempt to write to invalid path (contains null byte on Unix systems)
        let invalid_path = std::path::Path::new("receipts\0.json");
        let err = export_receipts_to_path(&[signed], &ReceiptQuery::default(), invalid_path)
            .expect_err("invalid path should fail");

        assert!(matches!(err, ReceiptError::UnsafePath { .. }));
    }

    #[test]
    fn receipt_preflight_rejects_overlaps_and_directories_without_creating_outputs() {
        let json = Path::new("reports/decision.json");
        validate_receipt_export_paths(None, None).expect("disabled");
        validate_receipt_export_paths(Some(json), Some(Path::new("./reports/decision.md")))
            .expect("distinct siblings");
        for other in [
            "./reports//decision.json",
            "reports/./decision.json/log",
            "./reports",
            ".",
            "",
            "invalid/",
            "invalid/.",
        ] {
            let other = Path::new(other);
            for (first, second) in [(json, other), (other, json)] {
                assert!(matches!(
                    validate_receipt_export_paths(Some(first), Some(second)),
                    Err(ReceiptError::UnsafePath { .. })
                ));
            }
        }
    }

    #[test]
    fn receipt_preflight_matches_the_compiled_export_formats() {
        let path = Path::new("reports/decision.cbor");
        let result = validate_receipt_export_paths(Some(path), None);
        #[cfg(feature = "cbor-serialization")]
        result.expect("CBOR enabled");
        #[cfg(not(feature = "cbor-serialization"))]
        assert!(matches!(result, Err(ReceiptError::UnsupportedFormat(_))));
        validate_receipt_export_paths(None, Some(path)).expect("summary is always Markdown");
    }

    #[test]
    fn validate_safe_path_rejects_null_bytes() {
        let err = validate_safe_path(std::path::Path::new("file\0name.json"))
            .expect_err("null bytes should be rejected");

        assert!(
            matches!(err, ReceiptError::UnsafePath { reason, .. } if reason.contains("null bytes"))
        );
    }

    #[test]
    fn validate_safe_path_rejects_control_characters() {
        let err = validate_safe_path(std::path::Path::new("receipts\nshadow.json"))
            .expect_err("control characters should be rejected");

        assert!(
            matches!(err, ReceiptError::UnsafePath { reason, .. } if reason.contains("control characters"))
        );
    }

    #[test]
    fn validate_safe_path_rejects_absolute_paths() {
        let err = validate_safe_path(std::path::Path::new("/etc/passwd"))
            .expect_err("absolute paths should be rejected");

        assert!(
            matches!(err, ReceiptError::UnsafePath { reason, .. } if reason.contains("absolute paths"))
        );
    }

    #[test]
    fn validate_safe_path_rejects_parent_directory_traversal() {
        let err = validate_safe_path(std::path::Path::new("../../../etc/passwd"))
            .expect_err("parent directory traversal should be rejected");

        assert!(
            matches!(err, ReceiptError::UnsafePath { reason, .. } if reason.contains("path traversal"))
        );
    }

    #[test]
    fn validate_safe_path_rejects_backslashes() {
        let err = validate_safe_path(std::path::Path::new("directory\\filename.json"))
            .expect_err("backslashes should be rejected");

        assert!(
            matches!(err, ReceiptError::UnsafePath { reason, .. } if reason.contains("backslashes"))
        );
    }

    #[test]
    fn validate_safe_path_accepts_safe_relative_paths() {
        validate_safe_path(std::path::Path::new("receipts/export.json"))
            .expect("safe relative path should be accepted");

        validate_safe_path(std::path::Path::new("nested/directory/file.cbor"))
            .expect("nested safe path should be accepted");

        validate_safe_path(std::path::Path::new("simple.md"))
            .expect("simple filename should be accepted");
    }

    /// Negative path: hash chain computation with pathological inputs
    #[test]
    fn hash_chain_computation_handles_extremely_long_payload_without_overflow() {
        let huge_payload = "x".repeat(100_000_000); // 100MB payload
        let chain_hash = compute_chain_hash(Some("previous-hash"), &huge_payload);

        // Should not panic or overflow despite massive input
        assert_eq!(chain_hash.len(), 64); // SHA-256 hex output length
        assert!(chain_hash.chars().all(|c| c.is_ascii_hexdigit()));

        // Different huge payloads should produce different hashes
        let other_payload = "y".repeat(100_000_000);
        let other_hash = compute_chain_hash(Some("previous-hash"), &other_payload);
        assert_ne!(chain_hash, other_hash);
    }

    /// Negative path: confidence validation edge cases around floating-point precision
    #[test]
    fn confidence_validation_rejects_values_just_outside_bounds_due_to_precision() {
        // Slightly above 1.0 due to floating-point precision
        let just_over_one = 1.0 + f64::EPSILON * 2.0;
        let err = Receipt::new(
            "quarantine",
            "actor",
            "franken-node-control-plane",
            &json!({}),
            &json!({}),
            Decision::Approved,
            "rationale exceeding bounds",
            vec![],
            vec![],
            just_over_one,
            "rollback command",
        )
        .expect_err("just over 1.0 should fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { .. }));

        // Slightly below 0.0
        let just_under_zero = 0.0 - f64::EPSILON * 2.0;
        let err = Receipt::new(
            "quarantine",
            "actor",
            "franken-node-control-plane",
            &json!({}),
            &json!({}),
            Decision::Denied,
            "rationale below bounds check",
            vec![],
            vec![],
            just_under_zero,
            "rollback command",
        )
        .expect_err("just under 0.0 should fail");

        assert!(matches!(err, ReceiptError::InvalidConfidence { .. }));
    }

    /// Negative path: pathologically deep JSON must be rejected fail-closed, not overflow the
    /// stack and abort the process.
    ///
    /// bd-0u14n (fixed): canonical-JSON hashing now bounds nesting depth via
    /// `ensure_canonical_json_depth` (`MAX_CANONICAL_JSON_DEPTH`) BEFORE the recursive
    /// `serde_json::to_value` / `canonicalize_value` run, so adversarial deeply-nested input
    /// returns a clean `CanonicalJsonTooDeep` error instead of a SIGABRT stack overflow. The
    /// over-limit fixture is kept modestly deep on purpose: `serde_json::Value`'s own `Drop` is
    /// recursive, so a 10k-deep value would overflow merely on drop — 256 exceeds the 128-deep
    /// limit while staying safe to construct and drop.
    #[test]
    fn receipt_creation_with_pathologically_nested_json_is_rejected_not_aborted() {
        let shallow = json!({
            "data": "test",
            "nested": { "ok": true }
        });

        // A within-limit nesting hashes cleanly.
        let within_limit = (0..64).fold(json!({}), |acc, i| json!({ format!("level_{}", i): acc }));
        let receipt = Receipt::new(
            "test_action",
            "test_actor",
            "franken-node-control-plane",
            &within_limit,
            &shallow,
            Decision::Approved,
            "within-limit nested input must hash without error",
            vec!["test-evidence".to_string()],
            vec!["test-rule".to_string()],
            0.95,
            "test rollback command",
        )
        .expect("within-limit nested input should hash without error");
        assert!(!receipt.input_hash.is_empty());
        assert!(!receipt.output_hash.is_empty());
        assert_ne!(receipt.input_hash, receipt.output_hash);

        // A nesting deeper than MAX_CANONICAL_JSON_DEPTH is rejected fail-closed — no abort.
        let too_deep = (0..256).fold(json!({}), |acc, i| json!({ format!("level_{}", i): acc }));
        let err = Receipt::new(
            "test_action",
            "test_actor",
            "franken-node-control-plane",
            &too_deep,
            &shallow,
            Decision::Approved,
            "deeply nested input must be rejected, not crash the process",
            vec!["test-evidence".to_string()],
            vec!["test-rule".to_string()],
            0.95,
            "test rollback command",
        )
        .expect_err("over-limit nested input must be rejected fail-closed");
        assert!(matches!(err, ReceiptError::CanonicalJsonTooDeep { .. }));
    }

    /// Negative path: timestamp parsing edge cases with malformed formats
    #[test]
    fn export_filter_handles_malformed_timestamps_in_various_formats_gracefully() {
        let key = demo_signing_key();

        // Malformed-but-safe timestamps (wrong format, but no control characters):
        // these still sign, and the export filter excludes them because they cannot
        // be parsed as RFC3339 timestamps.
        let malformed_but_safe = vec![
            "",                          // Empty string
            "2026",                      // Year only
            "2026-13-45T25:70:90Z",      // Invalid date/time components
            "not-a-date-at-all",         // Non-date string
            "2026-02-20T10:00:00",       // Missing timezone
            "2026-02-20T10:00:00+25:00", // Invalid timezone offset
        ];

        for malformed_ts in malformed_but_safe {
            let mut receipt = make_receipt("test", Decision::Approved);
            receipt.timestamp = malformed_ts.to_string();
            let signed =
                sign_receipt(&receipt, &key).expect("should sign despite malformed timestamp");

            // Export filter should exclude receipts with unparseable timestamps
            let exported = export_receipts(&[signed], &ReceiptQuery::default());
            assert!(
                exported.is_empty(),
                "malformed timestamp '{}' should be excluded",
                malformed_ts
            );
        }

        // Control characters / null bytes in the timestamp are rejected at signing
        // time by receipt field validation (fail-closed against control-character
        // injection), so such a receipt never reaches the export filter.
        let mut control_char_receipt = make_receipt("test", Decision::Approved);
        control_char_receipt.timestamp = "\x00\x01\x02".to_string();
        let err = sign_receipt(&control_char_receipt, &key)
            .expect_err("control-character timestamp must be rejected at signing");
        assert!(
            matches!(
                err,
                ReceiptError::UnsafeReceiptField {
                    field: "timestamp",
                    ..
                }
            ),
            "control-character timestamp should fail field validation, got: {:?}",
            err
        );
    }

    /// Security test: timestamp freshness validation prevents stale receipt replay
    #[test]
    fn verify_receipt_rejects_stale_timestamps() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();

        // Create receipt with old timestamp (older than MAX_RECEIPT_AGE_SECS)
        let mut receipt = make_receipt("test", Decision::Approved);
        let stale_time =
            clock::wall_now() - chrono::Duration::seconds((MAX_RECEIPT_AGE_SECS + 1) as i64);
        receipt.timestamp = stale_time.to_rfc3339();

        let signed = sign_receipt(&receipt, &key).expect("should sign stale receipt");

        // Verification should reject stale receipt
        let err =
            verify_receipt(&signed, &public_key).expect_err("stale receipt should be rejected");

        match err {
            ReceiptError::StaleReceipt {
                timestamp,
                max_age_secs,
                age_secs,
            } => {
                assert_eq!(timestamp, receipt.timestamp);
                assert_eq!(max_age_secs, MAX_RECEIPT_AGE_SECS);
                assert!(age_secs >= MAX_RECEIPT_AGE_SECS);
            }
            other => panic!("expected StaleReceipt error, got: {:?}", other),
        }
    }

    /// Security test: timestamp freshness validation rejects future timestamps
    #[test]
    fn verify_receipt_rejects_future_timestamps() {
        let key = demo_signing_key();
        let public_key = key.verifying_key();

        // Create receipt with future timestamp
        let mut receipt = make_receipt("test", Decision::Approved);
        let future_time = clock::wall_now() + chrono::Duration::hours(1);
        receipt.timestamp = future_time.to_rfc3339();

        let signed = sign_receipt(&receipt, &key).expect("should sign future receipt");

        // Verification should reject future receipt
        let err =
            verify_receipt(&signed, &public_key).expect_err("future receipt should be rejected");

        match err {
            ReceiptError::StaleReceipt {
                timestamp,
                max_age_secs,
                age_secs: _,
            } => {
                assert_eq!(timestamp, receipt.timestamp);
                assert_eq!(max_age_secs, MAX_RECEIPT_AGE_SECS);
            }
            other => panic!("expected StaleReceipt error, got: {:?}", other),
        }
    }

    /// Test ReplayTracker proper chronological eviction (not lexicographic order)
    #[test]
    fn replay_tracker_evicts_oldest_nonces_chronologically() {
        let tracker = ReplayTracker::with_capacity(3);

        // Add nonces that would sort differently lexicographically vs chronologically
        assert!(tracker.check_and_mark("nonce_z").is_ok());
        assert!(tracker.check_and_mark("nonce_a").is_ok());
        assert!(tracker.check_and_mark("nonce_m").is_ok());

        // Adding 4th nonce evicts the chronologically-oldest ("nonce_z"), not the
        // lexicographically-first ("nonce_a"). Tracked set is now {nonce_a, nonce_m, nonce_new}.
        assert!(tracker.check_and_mark("nonce_new").is_ok());

        // "nonce_a" and "nonce_m" (newer than the evicted "nonce_z") are still tracked
        // and cause replay errors. Replay checks fail closed without mutating the tracked
        // set, so they do not themselves perturb FIFO eviction order.
        assert!(matches!(
            tracker.check_and_mark("nonce_a"),
            Err(ReceiptError::ReplayAttack { .. })
        ));
        assert!(matches!(
            tracker.check_and_mark("nonce_m"),
            Err(ReceiptError::ReplayAttack { .. })
        ));

        // "nonce_z" (chronologically oldest) was evicted, so it can be reused. This
        // re-add then evicts the next-oldest tracked nonce ("nonce_a") under FIFO.
        assert!(tracker.check_and_mark("nonce_z").is_ok());
    }

    /// Test ReplayTracker handles concurrent access without panicking
    #[test]
    fn replay_tracker_handles_concurrent_access() {
        use std::sync::Arc;
        use std::thread;

        let tracker = Arc::new(ReplayTracker::with_capacity(100));
        let handles: Vec<_> = (0..4)
            .map(|thread_id| {
                let tracker = Arc::clone(&tracker);
                thread::spawn(move || {
                    for i in 0..25 {
                        let nonce = format!("thread_{}_nonce_{}", thread_id, i);
                        // Should not panic even under contention
                        let _ = tracker.check_and_mark(&nonce);
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("Thread should not panic");
        }
    }

    /// Test ReplayTracker rejects duplicate nonces
    #[test]
    fn replay_tracker_rejects_duplicate_nonces() {
        let tracker = ReplayTracker::with_capacity(5);

        assert!(tracker.check_and_mark("unique_nonce").is_ok());

        // Second use should fail with replay attack error
        let err = tracker
            .check_and_mark("unique_nonce")
            .expect_err("duplicate nonce should be rejected");

        match err {
            ReceiptError::ReplayAttack { nonce } => {
                assert_eq!(nonce, "unique_nonce");
            }
            other => panic!("expected ReplayAttack error, got: {:?}", other),
        }
    }

    #[test]
    fn replay_tracker_nonce_lookup_scans_full_window() {
        let mut used = VecDeque::new();
        used.push_back("nonce-before".to_string());
        used.push_back("nonce-middle".to_string());
        used.push_back("nonce-after".to_string());

        assert!(nonce_already_used(&used, "nonce-middle"));
        assert!(nonce_already_used(&used, "nonce-after"));
        assert!(!nonce_already_used(&used, "nonce-missing"));
    }

    #[test]
    fn replay_tracker_zero_capacity_fails_closed() {
        let tracker = ReplayTracker::with_capacity(0);

        let err = tracker
            .check_and_mark("nonce-that-would-otherwise-evict-immediately")
            .expect_err("zero-capacity replay tracker must not accept nonces");

        assert!(matches!(err, ReceiptError::Internal(message) if message.contains("capacity")));
    }

    // Frozen SHA-256 hex over the canonical byte layout produced by
    // `compute_chain_hash` (decision_receipt.rs:1100). The function builds
    // the receipt-chain link hash as:
    //
    //   SHA256(
    //     b"decision_receipt_chain_v1:"
    //     || LE64(len(prev))    where prev = previous_hash.unwrap_or("GENESIS")
    //     || prev.as_bytes()
    //     || LE64(len(payload))
    //     || payload.as_bytes()
    //   )
    //
    // Any drift in: the v1 domain separator, the LE64 width on either length
    // prefix, the order of (prev, payload) fields, OR — critically — the
    // hardcoded "GENESIS" sentinel for None previous hashes flips these
    // hashes and fails the test. The "GENESIS" sentinel is a load-bearing
    // contract: changing it (to "" or "ROOT" or anything else) silently
    // disconnects every existing decision-receipt chain from its first link.
    //
    // Goldens were derived offline from the canonical-byte spec — NOT
    // captured from an unreviewed prior run — by reimplementing the function
    // in Python and hashing the resulting byte stream. Recompute all three
    // hashes together if the layout intentionally changes (a one-sided
    // update flags a real split between the None/Some previous-hash branches
    // or between empty/non-empty payload paths — that is a bug, not churn).
    #[test]
    fn compute_chain_hash_frozen_canonical_byte_layout_golden() {
        // Genesis empty fixture: previous_hash = None (locks the GENESIS
        // sentinel + LE64(len("GENESIS")) = LE64(7) framing) and payload =
        // "" (locks the empty-payload LE64(0) trailing framing).
        let genesis_empty = compute_chain_hash(None, "");
        assert_eq!(
            genesis_empty, "902bedd3d4525be8dfb1073ea69e27e8b8756b4f63f500b54f94370e1caac729",
            "genesis-empty chain hash drifted — check the v1 domain \
             separator, the GENESIS sentinel string, or the LE64(0) \
             empty-payload framing"
        );

        // Genesis populated fixture: previous_hash = None, payload = a
        // 31-byte JSON snippet. Locks the GENESIS branch + non-zero payload
        // length-prefix encoding.
        let genesis_populated = compute_chain_hash(None, "{\"decision\":\"admit\",\"epoch\":1}");
        assert_eq!(
            genesis_populated, "7364f9fc6b10bf99766966095ad5e0aaecd8d3f49ddd08e3a1af139b29264de8",
            "genesis-populated chain hash drifted — check payload \
             length-prefix encoding (LE64 vs BE64, or width drift)"
        );

        // Linked populated fixture: previous_hash = Some(64-char hex) —
        // exercises the Some(_) branch with a realistic-sized prev hash.
        // Locks the Some-prev framing across the previous_hash.unwrap_or(...)
        // call site, ensuring a future refactor that, say, length-prefixed
        // the OUTPUT of unwrap_or differently from the GENESIS literal would
        // surface here.
        let linked_populated = compute_chain_hash(
            Some("abc123def456abc123def456abc123def456abc123def456abc123def456abcd"),
            "{\"decision\":\"deny\",\"epoch\":2}",
        );
        assert_eq!(
            linked_populated, "0ed339fbd75f045ba7adc6329b98bb3398950996def8dd2ca29f6eb033eba518",
            "linked-populated chain hash drifted — check Some(prev) \
             branch framing or field ordering (prev MUST hash before payload)"
        );

        // Cross-fixture invariants: every hash is exactly 64 lowercase hex
        // chars; all three are distinct (no accidental field-order or
        // sentinel collision).
        for hash in [&genesis_empty, &genesis_populated, &linked_populated] {
            assert_eq!(hash.len(), 64);
            assert!(
                hash.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
            );
        }
        assert_ne!(genesis_empty, genesis_populated);
        assert_ne!(genesis_populated, linked_populated);
        assert_ne!(genesis_empty, linked_populated);

        // GENESIS-sentinel invariant: invoking with previous_hash = None
        // MUST produce the same hash as invoking with previous_hash =
        // Some("GENESIS"). This pins the unwrap_or("GENESIS") substitution
        // against a future refactor that, say, switches to a separate
        // "genesis branch" with a distinct domain-byte prefix — which would
        // silently break the chain at every node's first link.
        let explicit_genesis = compute_chain_hash(Some("GENESIS"), "");
        assert_eq!(
            explicit_genesis, genesis_empty,
            "None previous_hash MUST hash identically to Some(\"GENESIS\") — \
             the unwrap_or substitution is a load-bearing contract for the \
             first link in every receipt chain"
        );
    }
}
