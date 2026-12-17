//! bd-20uo: Proof-carrying repair artifacts for decode/reconstruction paths.
//!
//! Every repair operation emits a `RepairProof` containing fragment hashes,
//! algorithm identifier, output hash, and signed attestation. Downstream
//! trust decisions (quarantine promotion, durable claims) are evidence-based.
//!
//! # Modes
//!
//! - **Mandatory**: Missing proofs are hard errors preventing use of repaired objects.
//! - **Advisory**: Missing proofs are logged as warnings but operation proceeds.
//!
//! # Invariants
//!
//! - INV-REPAIR-PROOF-COMPLETE: Every repair output has a proof or an explicit rejection.
//! - INV-REPAIR-PROOF-BINDING: Proof binds input fragments to output via signed attestation.
//! - INV-REPAIR-PROOF-DETERMINISTIC: Same inputs produce identical proof structure.

use crate::push_bounded;
use crate::security::constant_time;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

pub const REPAIR_PROOF_EMITTED: &str = "REPAIR_PROOF_EMITTED";
pub const REPAIR_PROOF_VERIFIED: &str = "REPAIR_PROOF_VERIFIED";
pub const REPAIR_PROOF_MISSING: &str = "REPAIR_PROOF_MISSING";
pub const REPAIR_PROOF_INVALID: &str = "REPAIR_PROOF_INVALID";
pub const DEFAULT_MAX_AUDIT_LOG_ENTRIES: usize = 4_096;
const MAX_REGISTERED_ALGORITHMS: usize = 4096;
/// Maximum length for algorithm ID strings (bytes).
const MAX_ALGORITHM_ID_BYTES: usize = 256;
/// Maximum length for object ID strings (bytes).
const MAX_OBJECT_ID_BYTES: usize = 512;

#[cfg(test)]
#[test]
fn test_push_bounded() {
    let mut vec = vec![1, 2, 3];
    push_bounded(&mut vec, 4, 0);
    assert!(vec.is_empty(), "zero capacity should result in empty vec");

    let mut vec = vec![1, 2, 3];
    push_bounded(&mut vec, 99, 1);
    assert_eq!(vec, vec![99], "capacity 1 should keep only the new item");

    let mut vec: Vec<i32> = Vec::new();
    push_bounded(&mut vec, 42, 5);
    assert_eq!(vec, vec![42], "should add to empty vec normally");

    let mut vec = vec![1, 2, 3];
    push_bounded(&mut vec, 4, 3);
    assert_eq!(vec, vec![2, 3, 4], "should evict oldest when at capacity");

    let mut vec: Vec<i32> = (0..10).collect();
    push_bounded(&mut vec, 99, 3);
    assert_eq!(vec, vec![8, 9, 99], "should evict multiple oldest items");

    let mut vec = vec![1];
    push_bounded(&mut vec, 2, usize::MAX);
    assert_eq!(vec, vec![1, 2], "large capacity should not cause overflow");

    let mut vec: Vec<i32> = (0..1000).collect();
    push_bounded(&mut vec, 9999, 2);
    assert_eq!(vec, vec![999, 9999], "should keep last item plus new item");

    let mut vec: Vec<i32> = Vec::new();
    for i in 0..10 {
        push_bounded(&mut vec, i, 3);
    }
    assert_eq!(vec, vec![7, 8, 9], "should contain last 3 items");
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[test]
fn test_usize_to_u64() {
    assert_eq!(usize_to_u64(0), 0);
    assert_eq!(usize_to_u64(42), 42);
    assert_eq!(usize_to_u64(u32::MAX as usize), u64::from(u32::MAX));
    #[cfg(target_pointer_width = "32")]
    assert_eq!(usize_to_u64(usize::MAX), u64::from(u32::MAX));
    #[cfg(target_pointer_width = "64")]
    assert_eq!(usize_to_u64(usize::MAX), u64::MAX);
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(usize_to_u64(bytes.len()).to_le_bytes());
    hasher.update(bytes);
}

fn update_count(hasher: &mut Sha256, count: usize) {
    hasher.update(usize_to_u64(count).to_le_bytes());
}

fn update_field(hasher: &mut Sha256, field_domain: &'static [u8], bytes: &[u8]) {
    update_len_prefixed(hasher, field_domain);
    update_len_prefixed(hasher, bytes);
}

fn update_count_field(hasher: &mut Sha256, field_domain: &'static [u8], count: usize) {
    update_len_prefixed(hasher, field_domain);
    update_count(hasher, count);
}

fn update_u64_field(hasher: &mut Sha256, field_domain: &'static [u8], value: u64) {
    update_len_prefixed(hasher, field_domain);
    hasher.update(value.to_le_bytes());
}

#[cfg(test)]
#[test]
fn test_update_u64_field() {
    // Counts and timestamps both use LE64. Their wire field names are
    // responsible for separating the two domains in a v3 proof.
    const VECTORS: &[(&[u8], u64, &str)] = &[
        (
            b"",
            0,
            "374708fff7719dd5979ec875d56cd2286f6d3cf7ec317a3b25632aab28ec37bb",
        ),
        (
            b"field:timestamp_epoch_secs",
            98765,
            "f833f541013db03aea0312e323348c7596d627023a213de150d594852e124d20",
        ),
        (
            b"endian",
            0x0102_0304_0506_0708,
            "b385d4eac68c8ad841fb75fbc33a9fb4db18cf531b273cf0b15a3cdd6bf09ea5",
        ),
        (
            b"x\0y",
            u64::MAX,
            "7dd4468d7d5eb83cb99b564c8d1bed37a6479d480f6540a7ab175d6b4693c886",
        ),
        (
            &[b'L'; 8000],
            1 << 63,
            "4cb1a4923a79a3559671e4632e0c362f40ae8a116edcde470a8649395ba079cc",
        ),
    ];
    for &(domain, value, expected) in VECTORS {
        let mut hasher = Sha256::new();
        update_u64_field(&mut hasher, domain, value);
        assert_eq!(hex::encode(hasher.finalize()), expected);
    }
    let mut count = Sha256::new();
    update_count_field(&mut count, b"field:fragment_count", 98765);
    assert_eq!(
        hex::encode(count.finalize()),
        "ff3f5ed241e282a2fc38eaede43e7c59d11d30a4bcd33de31e989ec13c2c2c58"
    );
}

fn output_hash_hex(output_data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"proof_carrying_output_v1:");
    update_len_prefixed(&mut hasher, output_data);
    hex::encode(hasher.finalize())
}

// Inline negative-path tests
#[cfg(test)]
#[test]
fn test_output_hash_hex() {
    // Test: empty output data should produce consistent hash
    let empty_hash1 = output_hash_hex(&[]);
    let empty_hash2 = output_hash_hex(&Vec::new());
    assert_eq!(
        empty_hash1, empty_hash2,
        "empty data should hash consistently"
    );
    assert_eq!(empty_hash1.len(), 64, "hash should be 64 hex characters");

    // Test: single byte vs empty should differ
    let empty_hash = output_hash_hex(&[]);
    let single_hash = output_hash_hex(&[0]);
    assert_ne!(
        empty_hash, single_hash,
        "empty vs single byte should have different hashes"
    );

    // Test: identical data should produce identical hashes
    let data = vec![1, 2, 3, 4, 5];
    let hash1 = output_hash_hex(&data);
    let hash2 = output_hash_hex(&data.clone());
    assert_eq!(
        hash1, hash2,
        "identical data should produce identical hashes"
    );

    // Test: different data should produce different hashes
    let data1 = vec![1, 2, 3];
    let data2 = vec![1, 2, 4];
    assert_ne!(
        output_hash_hex(&data1),
        output_hash_hex(&data2),
        "different data should produce different hashes"
    );

    // Test: order sensitivity
    let ordered = vec![1, 2, 3];
    let mut reversed = ordered.clone();
    reversed.reverse();
    assert_ne!(
        output_hash_hex(&ordered),
        output_hash_hex(&reversed),
        "hash should be order-sensitive"
    );

    // Test: very large data should be handled
    let large_data = vec![0x42; 1_000_000];
    let large_hash = output_hash_hex(&large_data);
    assert_eq!(
        large_hash.len(),
        64,
        "large data should still produce 64-char hex hash"
    );
    assert!(
        large_hash.chars().all(|c| c.is_ascii_hexdigit()),
        "hash should be valid hex"
    );

    // Test: all zero data vs all one data
    let zeros = vec![0u8; 100];
    let ones = vec![1u8; 100];
    assert_ne!(
        output_hash_hex(&zeros),
        output_hash_hex(&ones),
        "zeros vs ones should have different hashes"
    );

    // Test: collision resistance (similar but different data)
    let data_a = b"abcdefghijklmnopqrstuvwxyz";
    let data_b = b"abcdefghijklmnopqrstuvwxyz1";
    assert_ne!(
        output_hash_hex(data_a),
        output_hash_hex(data_b),
        "similar data should have different hashes"
    );
}

// Canonical hash over the fixed receipt field list; one argument per field.
#[allow(clippy::too_many_arguments)]
fn payload_hash_hex(
    object_id: &str,
    input_fragment_hashes: &[String],
    algorithm_id: &AlgorithmId,
    output_hash: &str,
    signer_id: &str,
    fragment_count: usize,
    timestamp_epoch_secs: u64,
    trace_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"proof_carrying_payload_v3:");
    update_field(&mut hasher, b"field:object_id", object_id.as_bytes());
    update_count_field(
        &mut hasher,
        b"field:input_fragment_hashes_count",
        input_fragment_hashes.len(),
    );
    for hash in input_fragment_hashes {
        update_field(&mut hasher, b"field:input_fragment_hash", hash.as_bytes());
    }
    update_field(
        &mut hasher,
        b"field:algorithm_id",
        algorithm_id.as_str().as_bytes(),
    );
    update_field(&mut hasher, b"field:output_hash", output_hash.as_bytes());
    update_field(&mut hasher, b"field:signer_id", signer_id.as_bytes());
    update_count_field(&mut hasher, b"field:fragment_count", fragment_count);
    update_u64_field(
        &mut hasher,
        b"field:timestamp_epoch_secs",
        timestamp_epoch_secs,
    );
    update_field(&mut hasher, b"field:trace_id", trace_id.as_bytes());
    hex::encode(hasher.finalize())
}

fn signature_hex(signing_secret: &str, payload_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"proof_carrying_signature_v3:");
    update_field(
        &mut hasher,
        b"field:signing_secret",
        signing_secret.as_bytes(),
    );
    update_field(&mut hasher, b"field:payload_hash", payload_hash.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
#[test]
fn test_signature_hex() {
    // SHA-256 reference vectors computed with Python hashlib over the v3
    // length-delimited fields. The middle pair has identical joined bytes.
    let vectors = [
        (
            "",
            "",
            "aa527d164231c8ef9e55f27c682ec2b938c5933c9b916bd1bd37b38930d14b57",
        ),
        (
            "test_secret",
            "test_payload",
            "ffe4c7dd33feb07a0dcee88cd401d4d203b72a8ff96c3e45d5a52bb4ffc9cf40",
        ),
        (
            "pay",
            "load",
            "0fc28fc9b3678f6609306caa5331c463395259123cec15b83ba808433212bf9c",
        ),
        (
            "payl",
            "oad",
            "d6f2073d2f95a7699fdff954c53f048a47691929187ca67cd931fa3a954a0722",
        ),
        (
            "ab\0c",
            "π💡",
            "95417e17b32ce5cbfe312c222c8c70d17f9a6ebf8e4a7005b423aef38722361b",
        ),
    ];
    for (secret, payload, expected) in vectors {
        assert_eq!(signature_hex(secret, payload), expected);
        if !constant_time::ct_eq(secret, payload) {
            assert_ne!(signature_hex(payload, secret), expected);
        }
    }
    assert_eq!(
        signature_hex(&"S".repeat(1_000_000), &"P".repeat(1_000_000)),
        "870f3c679e00e6d8ce131abcf19319b74237c59861cd90fcf017fea2b92daf36"
    );
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Proof enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofMode {
    Mandatory,
    Advisory,
}

/// Registered reconstruction algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AlgorithmId(pub String);

impl AlgorithmId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    // Both registration and lookup accept caller-supplied IDs. Reject invalid
    // text before using it in diagnostics, even if it was never registered.
    fn validation_error(&self) -> Option<String> {
        if self.0.len() > MAX_ALGORITHM_ID_BYTES {
            Some(format!(
                "algorithm_id exceeds maximum length of {MAX_ALGORITHM_ID_BYTES} bytes"
            ))
        } else if self.0.chars().any(char::is_control) {
            Some("algorithm_id must not contain control characters".to_string())
        } else {
            None
        }
    }
}

// Inline negative-path tests
#[cfg(test)]
#[test]
fn test_algorithm_id_new() {
    // Test: empty algorithm ID should be allowed
    let empty_algo = AlgorithmId::new("");
    assert_eq!(
        empty_algo.as_str(),
        "",
        "empty algorithm ID should be preserved"
    );

    // Test: whitespace-only algorithm ID
    let whitespace_algo = AlgorithmId::new("   ");
    assert_eq!(
        whitespace_algo.as_str(),
        "   ",
        "whitespace algorithm ID should be preserved"
    );

    // Test: very long algorithm ID
    let long_id = "a".repeat(10000);
    let long_algo = AlgorithmId::new(&long_id);
    assert_eq!(
        long_algo.as_str().len(),
        10000,
        "long algorithm ID should be preserved"
    );

    // Test: algorithm ID with special characters
    let special_algo = AlgorithmId::new("algo!@#$%^&*()");
    assert_eq!(
        special_algo.as_str(),
        "algo!@#$%^&*()",
        "special characters should be preserved"
    );

    // Test: algorithm ID with Unicode
    let unicode_algo = AlgorithmId::new("算法_αλγόριθμος");
    assert_eq!(
        unicode_algo.as_str(),
        "算法_αλγόριθμος",
        "Unicode should be preserved"
    );

    // Test: algorithm ID with control characters
    let control_algo = AlgorithmId::new("algo\n\t\r");
    assert!(
        control_algo.as_str().contains('\n'),
        "control characters should be preserved"
    );

    // Test: algorithm ID with null bytes
    let null_algo = AlgorithmId::new("algo\0byte");
    assert!(
        null_algo.as_str().contains('\0'),
        "null bytes should be preserved"
    );

    // Test: algorithm ID from String vs &str should be equivalent
    let str_algo = AlgorithmId::new("test");
    let string_algo = AlgorithmId::new("test".to_string());
    assert_eq!(
        str_algo.as_str(),
        string_algo.as_str(),
        "String and &str inputs should be equivalent"
    );
}

impl std::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A fragment used in reconstruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fragment {
    pub fragment_id: String,
    pub data: Vec<u8>,
}

impl Fragment {
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"proof_carrying_fragment_v2:");
        update_field(
            &mut hasher,
            b"field:fragment_id",
            self.fragment_id.as_bytes(),
        );
        update_field(&mut hasher, b"field:fragment_data", &self.data);
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }
}

// Inline negative-path tests
#[cfg(test)]
#[test]
fn test_fragment_hash() {
    // Test: empty fragment ID should be handled consistently
    let empty_id_fragment = Fragment {
        fragment_id: String::new(),
        data: vec![1, 2, 3],
    };
    let hash = empty_id_fragment.hash();
    assert_eq!(hash.len(), 32, "hash should always be 32 bytes");

    // Test: empty data should be handled consistently
    let empty_data_fragment = Fragment {
        fragment_id: "test".to_string(),
        data: Vec::new(),
    };
    let hash = empty_data_fragment.hash();
    assert_eq!(
        hash.len(),
        32,
        "hash should always be 32 bytes for empty data"
    );

    // Test: identical fragments should produce identical hashes
    let frag1 = Fragment {
        fragment_id: "test".to_string(),
        data: vec![0xFF; 10],
    };
    let frag2 = Fragment {
        fragment_id: "test".to_string(),
        data: vec![0xFF; 10],
    };
    assert_eq!(
        frag1.hash(),
        frag2.hash(),
        "identical fragments should have identical hashes"
    );

    // Test: fragments differing only by ID should have different hashes
    let frag_a = Fragment {
        fragment_id: "a".to_string(),
        data: vec![1, 2, 3],
    };
    let frag_b = Fragment {
        fragment_id: "b".to_string(),
        data: vec![1, 2, 3],
    };
    assert_ne!(
        frag_a.hash(),
        frag_b.hash(),
        "fragments with different IDs should have different hashes"
    );

    // Test: fragments differing only by data should have different hashes
    let frag_data1 = Fragment {
        fragment_id: "same".to_string(),
        data: vec![1],
    };
    let frag_data2 = Fragment {
        fragment_id: "same".to_string(),
        data: vec![2],
    };
    assert_ne!(
        frag_data1.hash(),
        frag_data2.hash(),
        "fragments with different data should have different hashes"
    );

    // Test: very long fragment ID should be handled
    let long_id = "x".repeat(10000);
    let long_id_fragment = Fragment {
        fragment_id: long_id,
        data: vec![42],
    };
    let hash = long_id_fragment.hash();
    assert_eq!(
        hash.len(),
        32,
        "hash should be 32 bytes even for very long IDs"
    );

    // Test: large fragment data should be handled
    let large_fragment = Fragment {
        fragment_id: "large".to_string(),
        data: vec![0x42; 1_000_000],
    };
    let hash = large_fragment.hash();
    assert_eq!(
        hash.len(),
        32,
        "hash should be 32 bytes even for large data"
    );
}

/// Signed attestation binding fragments to output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub signer_id: String,
    pub signature: String,
    pub payload_hash: String,
}

/// Proof emitted during a repair/reconstruction operation.
///
/// INV-REPAIR-PROOF-BINDING: binds input_fragment_hashes to output_hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairProof {
    /// Relabelable display ID derived from the initial output. The signed
    /// identity is the object ID and the full hashes in the attestation.
    pub proof_id: String,
    pub object_id: String,
    pub input_fragment_hashes: Vec<String>,
    pub algorithm_id: AlgorithmId,
    pub output_hash: String,
    pub attestation: Attestation,
    pub fragment_count: usize,
    pub timestamp_epoch_secs: u64,
    pub trace_id: String,
}

/// Result of proof verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationResult {
    Valid,
    InvalidFragmentHash {
        index: usize,
        expected: String,
        actual: String,
    },
    UnknownAlgorithm {
        algorithm_id: AlgorithmId,
    },
    OutputHashMismatch {
        expected: String,
        actual: String,
    },
    InvalidSignature,
    MissingProof,
}

impl VerificationResult {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    pub fn event_code(&self) -> &'static str {
        match self {
            Self::Valid => REPAIR_PROOF_VERIFIED,
            Self::MissingProof => REPAIR_PROOF_MISSING,
            _ => REPAIR_PROOF_INVALID,
        }
    }
}

/// Audit event for proof operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofAuditEvent {
    pub event_code: String,
    pub object_id: String,
    pub fragment_count: usize,
    pub algorithm: String,
    pub proof_hash: String,
    pub mode: String,
    pub trace_id: String,
}

/// Errors from proof-carrying decode operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofCarryingDecodeError {
    MissingProofInMandatoryMode { object_id: String },
    InvalidProof { object_id: String, reason: String },
    ReconstructionFailed { object_id: String, reason: String },
    CapacityExceeded { resource: String, capacity: usize },
}

impl ProofCarryingDecodeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingProofInMandatoryMode { .. } => "PROOF_MISSING_MANDATORY",
            Self::InvalidProof { .. } => "PROOF_INVALID",
            Self::ReconstructionFailed { .. } => "RECONSTRUCTION_FAILED",
            Self::CapacityExceeded { .. } => "CAPACITY_EXCEEDED",
        }
    }
}

impl std::fmt::Display for ProofCarryingDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingProofInMandatoryMode { object_id } => {
                write!(f, "{}: object {object_id} has no repair proof", self.code())
            }
            Self::InvalidProof { object_id, reason } => {
                write!(f, "{}: object {object_id}: {reason}", self.code())
            }
            Self::ReconstructionFailed { object_id, reason } => {
                write!(f, "{}: object {object_id}: {reason}", self.code())
            }
            Self::CapacityExceeded { resource, capacity } => {
                write!(
                    f,
                    "{}: resource {} exceeded capacity {}",
                    self.code(),
                    resource,
                    capacity
                )
            }
        }
    }
}

impl std::error::Error for ProofCarryingDecodeError {}

/// Decode result containing reconstructed data and proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeResult {
    pub object_id: String,
    pub output_data: Vec<u8>,
    pub proof: Option<RepairProof>,
}

// ---------------------------------------------------------------------------
// ProofCarryingDecoder
// ---------------------------------------------------------------------------

/// Decoder that emits proof artifacts during reconstruction.
///
/// INV-REPAIR-PROOF-COMPLETE: every decode either emits a proof or errors.
#[derive(Debug, Clone)]
pub struct ProofCarryingDecoder {
    mode: ProofMode,
    signer_id: String,
    signing_secret: String,
    registered_algorithms: Vec<AlgorithmId>,
    audit_log: Vec<ProofAuditEvent>,
    max_audit_log_entries: usize,
}

impl ProofCarryingDecoder {
    pub fn new(mode: ProofMode, signer_id: &str, signing_secret: &str) -> Self {
        Self::with_audit_log_capacity(
            mode,
            signer_id,
            signing_secret,
            DEFAULT_MAX_AUDIT_LOG_ENTRIES,
        )
    }

    pub fn with_audit_log_capacity(
        mode: ProofMode,
        signer_id: &str,
        signing_secret: &str,
        max_audit_log_entries: usize,
    ) -> Self {
        Self {
            mode,
            signer_id: signer_id.to_string(),
            signing_secret: signing_secret.to_string(),
            registered_algorithms: vec![
                AlgorithmId::new("reed_solomon_8_4"),
                AlgorithmId::new("xor_parity_2"),
                AlgorithmId::new("simple_concat"),
            ],
            audit_log: Vec::new(),
            max_audit_log_entries: max_audit_log_entries.max(1),
        }
    }

    pub fn mode(&self) -> ProofMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: ProofMode) {
        self.mode = mode;
    }

    pub fn registered_algorithms(&self) -> &[AlgorithmId] {
        &self.registered_algorithms
    }

    pub fn register_algorithm(
        &mut self,
        algorithm_id: AlgorithmId,
    ) -> Result<(), ProofCarryingDecodeError> {
        if let Some(reason) = algorithm_id.validation_error() {
            return Err(ProofCarryingDecodeError::ReconstructionFailed {
                object_id: "algorithm_registration".to_string(),
                reason,
            });
        }
        if !self.registered_algorithms.contains(&algorithm_id) {
            if self.registered_algorithms.len() >= MAX_REGISTERED_ALGORITHMS {
                return Err(ProofCarryingDecodeError::CapacityExceeded {
                    resource: "registered_algorithms".to_string(),
                    capacity: MAX_REGISTERED_ALGORITHMS,
                });
            }
            self.registered_algorithms.push(algorithm_id);
        }
        Ok(())
    }

    pub fn audit_log(&self) -> &[ProofAuditEvent] {
        &self.audit_log
    }

    pub fn audit_log_capacity(&self) -> usize {
        self.max_audit_log_entries
    }

    fn push_audit_event(&mut self, event: ProofAuditEvent) {
        let cap = self.max_audit_log_entries;
        push_bounded(&mut self.audit_log, event, cap);
    }

    /// Decode/reconstruct an object from fragments.
    ///
    /// Emits REPAIR_PROOF_EMITTED on success.
    pub fn decode(
        &mut self,
        object_id: &str,
        fragments: &[Fragment],
        algorithm_id: &AlgorithmId,
        now_epoch_secs: u64,
        trace_id: &str,
    ) -> Result<DecodeResult, ProofCarryingDecodeError> {
        if object_id.len() > MAX_OBJECT_ID_BYTES {
            return Err(ProofCarryingDecodeError::ReconstructionFailed {
                object_id: "<invalid>".to_string(),
                reason: format!(
                    "object_id exceeds maximum length of {} bytes",
                    MAX_OBJECT_ID_BYTES
                ),
            });
        }
        if object_id.chars().any(char::is_control) {
            return Err(ProofCarryingDecodeError::ReconstructionFailed {
                object_id: "<invalid>".to_string(),
                reason: "object_id must not contain control characters".to_string(),
            });
        }

        if !self.registered_algorithms.contains(algorithm_id) {
            // A registry hit has already passed validation at registration.
            let invalid = algorithm_id.validation_error();
            let detail = invalid.as_deref().unwrap_or(algorithm_id.as_str());
            return Err(ProofCarryingDecodeError::ReconstructionFailed {
                object_id: object_id.to_string(),
                reason: format!("unregistered algorithm: {detail}"),
            });
        }

        if fragments.is_empty() {
            return Err(ProofCarryingDecodeError::ReconstructionFailed {
                object_id: object_id.to_string(),
                reason: "no fragments provided".to_string(),
            });
        }

        // The reconstruction here is ordered concatenation. Reserve the exact
        // byte count before copying, hashing, or emitting any audit event.
        let size_error = || ProofCarryingDecodeError::ReconstructionFailed {
            object_id: object_id.to_string(),
            reason: "cannot reserve reconstruction buffers".to_string(),
        };
        let output_len = fragments
            .iter()
            .try_fold(0usize, |len, fragment| len.checked_add(fragment.data.len()))
            .ok_or_else(size_error)?;
        let mut output_data = Vec::new();
        output_data
            .try_reserve_exact(output_len)
            .map_err(|_| size_error())?;
        let mut input_fragment_hashes = Vec::new();
        input_fragment_hashes
            .try_reserve_exact(fragments.len())
            .map_err(|_| size_error())?;
        for fragment in fragments {
            output_data.extend_from_slice(&fragment.data);
            input_fragment_hashes.push(hex::encode(fragment.hash()));
        }

        // Compute output hash
        let output_hash = output_hash_hex(&output_data);

        // Create attestation
        let payload_hash = payload_hash_hex(
            object_id,
            &input_fragment_hashes,
            algorithm_id,
            &output_hash,
            &self.signer_id,
            fragments.len(),
            now_epoch_secs,
            trace_id,
        );

        let signature = signature_hex(&self.signing_secret, &payload_hash);

        let proof_id = format!("rp-{}", &output_hash[..16]);

        let proof = RepairProof {
            proof_id,
            object_id: object_id.to_string(),
            input_fragment_hashes,
            algorithm_id: algorithm_id.clone(),
            output_hash: output_hash.clone(),
            attestation: Attestation {
                signer_id: self.signer_id.clone(),
                signature,
                payload_hash,
            },
            fragment_count: fragments.len(),
            timestamp_epoch_secs: now_epoch_secs,
            trace_id: trace_id.to_string(),
        };

        // [REPAIR_PROOF_EMITTED]
        self.push_audit_event(ProofAuditEvent {
            event_code: REPAIR_PROOF_EMITTED.to_string(),
            object_id: object_id.to_string(),
            fragment_count: fragments.len(),
            algorithm: algorithm_id.as_str().to_string(),
            proof_hash: output_hash,
            mode: format!("{:?}", self.mode),
            trace_id: trace_id.to_string(),
        });

        Ok(DecodeResult {
            object_id: object_id.to_string(),
            output_data,
            proof: Some(proof),
        })
    }
}

// ---------------------------------------------------------------------------
// ProofVerificationApi
// ---------------------------------------------------------------------------

/// Verification API for repair proofs.
pub struct ProofVerificationApi {
    signing_secret: String,
    registered_algorithms: Vec<AlgorithmId>,
}

impl ProofVerificationApi {
    pub fn new(signing_secret: &str, registered_algorithms: Vec<AlgorithmId>) -> Self {
        Self {
            signing_secret: signing_secret.to_string(),
            registered_algorithms,
        }
    }

    /// Verify a repair proof against stored fragment originals and recomputed output.
    pub fn verify(
        &self,
        proof: &RepairProof,
        original_fragment_hashes: &[String],
        recomputed_output_hash: &str,
    ) -> VerificationResult {
        // (a) Check input fragment hashes match stored originals
        if proof.input_fragment_hashes.len() != original_fragment_hashes.len() {
            return VerificationResult::InvalidFragmentHash {
                index: 0,
                expected: format!("count={}", original_fragment_hashes.len()),
                actual: format!("count={}", proof.input_fragment_hashes.len()),
            };
        }
        for (i, (proof_hash, original_hash)) in proof
            .input_fragment_hashes
            .iter()
            .zip(original_fragment_hashes.iter())
            .enumerate()
        {
            if !constant_time::ct_eq_bytes(proof_hash.as_bytes(), original_hash.as_bytes()) {
                return VerificationResult::InvalidFragmentHash {
                    index: i,
                    expected: original_hash.clone(),
                    actual: proof_hash.clone(),
                };
            }
        }

        // (b) Check algorithm is registered
        if !self.registered_algorithms.contains(&proof.algorithm_id) {
            return VerificationResult::UnknownAlgorithm {
                algorithm_id: proof.algorithm_id.clone(),
            };
        }

        // (c) Check output hash matches recomputed value
        if !constant_time::ct_eq_bytes(
            proof.output_hash.as_bytes(),
            recomputed_output_hash.as_bytes(),
        ) {
            return VerificationResult::OutputHashMismatch {
                expected: recomputed_output_hash.to_string(),
                actual: proof.output_hash.clone(),
            };
        }

        // (d) A valid signature over internally inconsistent metadata cannot
        // attest to the stored fragments. Decode also forbids zero fragments.
        if proof.fragment_count == 0 || proof.fragment_count != original_fragment_hashes.len() {
            return VerificationResult::InvalidSignature;
        }
        let expected_payload_hash = payload_hash_hex(
            &proof.object_id,
            &proof.input_fragment_hashes,
            &proof.algorithm_id,
            &proof.output_hash,
            &proof.attestation.signer_id,
            proof.fragment_count,
            proof.timestamp_epoch_secs,
            &proof.trace_id,
        );

        if !constant_time::ct_eq_bytes(
            proof.attestation.payload_hash.as_bytes(),
            expected_payload_hash.as_bytes(),
        ) {
            return VerificationResult::InvalidSignature;
        }

        let expected_signature = signature_hex(&self.signing_secret, &expected_payload_hash);

        if !constant_time::ct_eq_bytes(
            proof.attestation.signature.as_bytes(),
            expected_signature.as_bytes(),
        ) {
            return VerificationResult::InvalidSignature;
        }

        VerificationResult::Valid
    }

    /// Check whether a proof is present (for mandatory mode enforcement).
    pub fn check_proof_presence(
        &self,
        proof: Option<&RepairProof>,
        mode: ProofMode,
        object_id: &str,
    ) -> Result<(), ProofCarryingDecodeError> {
        match (proof, mode) {
            (None, ProofMode::Mandatory) => {
                Err(ProofCarryingDecodeError::MissingProofInMandatoryMode {
                    object_id: object_id.to_string(),
                })
            }
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_fragments() -> Vec<Fragment> {
        vec![
            Fragment {
                fragment_id: "frag-001".to_string(),
                data: vec![0xAA; 32],
            },
            Fragment {
                fragment_id: "frag-002".to_string(),
                data: vec![0xBB; 32],
            },
            Fragment {
                fragment_id: "frag-003".to_string(),
                data: vec![0xCC; 32],
            },
        ]
    }

    fn decoder() -> ProofCarryingDecoder {
        ProofCarryingDecoder::new(ProofMode::Mandatory, "test-signer", "test-secret")
    }

    fn verification_api() -> ProofVerificationApi {
        ProofVerificationApi::new(
            "test-secret",
            vec![
                AlgorithmId::new("reed_solomon_8_4"),
                AlgorithmId::new("xor_parity_2"),
                AlgorithmId::new("simple_concat"),
            ],
        )
    }

    fn original_hashes(fragments: &[Fragment]) -> Vec<String> {
        fragments
            .iter()
            .map(|fragment| hex::encode(fragment.hash()))
            .collect()
    }

    fn assert_digest_eq(left: &[u8], right: &[u8]) {
        assert!(constant_time::ct_eq_bytes(left, right));
    }

    fn assert_digest_ne(left: &[u8], right: &[u8]) {
        assert!(!constant_time::ct_eq_bytes(left, right));
    }

    fn assert_hash_eq(left: &str, right: &str) {
        assert_digest_eq(left.as_bytes(), right.as_bytes());
    }

    fn assert_hash_ne(left: &str, right: &str) {
        assert_digest_ne(left.as_bytes(), right.as_bytes());
    }

    fn decode_with(
        object_id: &str,
        fragments: &[Fragment],
        now_epoch_secs: u64,
        trace_id: &str,
    ) -> DecodeResult {
        decoder()
            .decode(
                object_id,
                fragments,
                &AlgorithmId::new("simple_concat"),
                now_epoch_secs,
                trace_id,
            )
            .expect("decode should succeed")
    }

    fn assert_proof_valid(proof: &RepairProof, fragments: &[Fragment], output_data: &[u8]) {
        let verification = verification_api().verify(
            proof,
            &original_hashes(fragments),
            &output_hash_hex(output_data),
        );
        assert_eq!(verification, VerificationResult::Valid);
    }

    // ── Fragment tests ──

    #[test]
    fn test_fragment_hash_deterministic() {
        let f = Fragment {
            fragment_id: "f-1".to_string(),
            data: vec![0x42; 16],
        };
        assert_digest_eq(&f.hash(), &f.hash());
    }

    #[test]
    fn test_fragment_hash_different_data() {
        let f1 = Fragment {
            fragment_id: "f-1".to_string(),
            data: vec![0x00; 16],
        };
        let f2 = Fragment {
            fragment_id: "f-2".to_string(),
            data: vec![0xFF; 16],
        };
        assert_digest_ne(&f1.hash(), &f2.hash());
    }

    #[test]
    fn mr_fragment_id_mutation_changes_fragment_hash_for_same_data() {
        let original = Fragment {
            fragment_id: "f-1".to_string(),
            data: vec![0x42; 16],
        };
        let transformed = Fragment {
            fragment_id: "f-2".to_string(),
            data: original.data.clone(),
        };

        assert_digest_ne(&original.hash(), &transformed.hash());
    }

    // ── AlgorithmId tests ──

    #[test]
    fn test_algorithm_id_display() {
        let id = AlgorithmId::new("reed_solomon_8_4");
        assert_eq!(id.to_string(), "reed_solomon_8_4");
        assert_eq!(id.as_str(), "reed_solomon_8_4");
    }

    #[test]
    fn with_audit_log_capacity_negative_path_regressions() {
        let long = "x".repeat(10_000);
        let inputs = test_fragments();
        let hashes = original_hashes(&inputs);
        let output = output_hash_hex(&[vec![0xaa; 32], vec![0xbb; 32], vec![0xcc; 32]].concat());
        let defaults = ["reed_solomon_8_4", "xor_parity_2", "simple_concat"].map(AlgorithmId::new);
        for (capacity, signer, key) in [
            (0, "", "secret"),
            (1, "test", ""),
            (2, "签名者_υπογράφων", "special!@#$%^&*()"),
            (usize::MAX, long.as_str(), "secret"),
        ] {
            let mut decoder = ProofCarryingDecoder::with_audit_log_capacity(
                ProofMode::Advisory,
                signer,
                key,
                capacity,
            );
            assert_eq!(decoder.audit_log_capacity(), capacity.max(1));
            assert!(decoder.audit_log().is_empty());
            assert_eq!(decoder.registered_algorithms(), defaults.as_slice());
            let api = ProofVerificationApi::new(key, defaults.to_vec());
            for (i, id) in defaults.iter().enumerate() {
                let proof = decoder
                    .decode("item", &inputs, id, i as u64, "read")
                    .unwrap()
                    .proof
                    .unwrap();
                assert_eq!(proof.attestation.signer_id, signer);
                assert_eq!(
                    api.verify(&proof, &hashes, &output),
                    VerificationResult::Valid
                );
            }
            let retained = capacity.clamp(1, defaults.len());
            assert_eq!(decoder.audit_log().len(), retained);
            for (event, id) in decoder
                .audit_log()
                .iter()
                .zip(&defaults[defaults.len() - retained..])
            {
                assert_eq!(event.algorithm, id.as_str());
            }
        }
    }

    #[test]
    fn register_algorithm_negative_path_regressions() {
        // Test: registering duplicate algorithm should be idempotent
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let initial_count = decoder.registered_algorithms().len();
        decoder
            .register_algorithm(AlgorithmId::new("reed_solomon_8_4"))
            .unwrap(); // Already exists
        assert_eq!(
            decoder.registered_algorithms().len(),
            initial_count,
            "duplicate registration should be ignored"
        );

        // Test: registering empty algorithm ID should be allowed
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let initial_count = decoder.registered_algorithms().len();
        decoder.register_algorithm(AlgorithmId::new("")).unwrap();
        assert_eq!(
            decoder.registered_algorithms().len(),
            initial_count + 1,
            "empty algorithm ID should be registerable"
        );

        // Test: registering many algorithms should respect capacity
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let initial_count = decoder.registered_algorithms().len();
        // Try to register up to the capacity
        for i in 0..(MAX_REGISTERED_ALGORITHMS - initial_count) {
            decoder
                .register_algorithm(AlgorithmId::new(format!("algo_{}", i)))
                .unwrap();
        }
        // Next one should fail
        let err = decoder
            .register_algorithm(AlgorithmId::new("algo_overflow"))
            .unwrap_err();
        assert!(
            matches!(err, ProofCarryingDecodeError::CapacityExceeded { .. }),
            "should return CapacityExceeded when full"
        );
        assert!(
            decoder.registered_algorithms().len() <= MAX_REGISTERED_ALGORITHMS,
            "should respect maximum capacity"
        );

        // Test: case sensitivity in algorithm registration
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        decoder
            .register_algorithm(AlgorithmId::new("CaseSensitive"))
            .unwrap();
        decoder
            .register_algorithm(AlgorithmId::new("casesensitive"))
            .unwrap();
        let case_sensitive_count = decoder
            .registered_algorithms()
            .iter()
            .filter(|alg| alg.as_str().to_lowercase() == "casesensitive")
            .count();
        assert_eq!(
            case_sensitive_count, 2,
            "case sensitivity should be preserved"
        );

        // Test: Unicode algorithm IDs should be supported
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let initial_count = decoder.registered_algorithms().len();
        decoder
            .register_algorithm(AlgorithmId::new("算法_αλγόριθμος"))
            .unwrap();
        assert_eq!(
            decoder.registered_algorithms().len(),
            initial_count + 1,
            "Unicode algorithm IDs should work"
        );

        // Test: very long algorithm ID should be rejected
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let long_id = "x".repeat(MAX_ALGORITHM_ID_BYTES + 1);
        let err = decoder
            .register_algorithm(AlgorithmId::new(&long_id))
            .unwrap_err();
        assert!(
            matches!(err, ProofCarryingDecodeError::ReconstructionFailed { .. }),
            "oversized algorithm ID should be rejected"
        );

        // Test: algorithm ID at max length should be accepted
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let initial_count = decoder.registered_algorithms().len();
        let at_limit_id = "y".repeat(MAX_ALGORITHM_ID_BYTES);
        decoder
            .register_algorithm(AlgorithmId::new(&at_limit_id))
            .unwrap();
        assert_eq!(
            decoder.registered_algorithms().len(),
            initial_count + 1,
            "algorithm ID at max length should work"
        );

        // Test: algorithm ID with control characters should be rejected
        let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "test", "secret");
        let err = decoder
            .register_algorithm(AlgorithmId::new("algo\r\nINJECT"))
            .unwrap_err();
        assert!(
            matches!(err, ProofCarryingDecodeError::ReconstructionFailed { .. }),
            "algorithm ID with control chars should be rejected"
        );
    }

    #[test]
    fn decode_negative_path_regressions() {
        let repeated = Fragment {
            fragment_id: "same".into(),
            data: vec![0x42; 1_000_000],
        };
        let fragments = vec![repeated; 10];
        let id = AlgorithmId::new("simple_concat");
        let object = "legit\u{202e}tnemalf\u{202d}.txt";
        let trace = "x".repeat(100_000);
        let mut decoder =
            ProofCarryingDecoder::with_audit_log_capacity(ProofMode::Advisory, "signer", "", 3);
        let result = decoder
            .decode(object, &fragments, &id, u64::MAX, &trace)
            .unwrap();
        assert_eq!(result.output_data.len(), 10_000_000);
        assert!(result.output_data.iter().all(|&b| b == 0x42));
        let proof = result.proof.unwrap();
        assert_eq!(proof.fragment_count, 10);
        assert_eq!(proof.object_id, object);
        assert_eq!(proof.trace_id, trace);
        assert_eq!(proof.timestamp_epoch_secs, u64::MAX);
        let hashes = vec![hex::encode(fragments[0].hash()); 10];
        assert_eq!(
            ProofVerificationApi::new("", vec![id.clone()]).verify(
                &proof,
                &hashes,
                &output_hash_hex(&result.output_data)
            ),
            VerificationResult::Valid
        );
        let one = [Fragment {
            fragment_id: "brackets".into(),
            data: br#"{"data":"</proof>"}"#.to_vec(),
        }];
        for i in 0..10 {
            let name = format!("object-{i}");
            let decoded = decoder.decode(&name, &one, &id, i, "line\nbreak").unwrap();
            let wire = serde_json::to_string(&decoded).unwrap();
            assert_eq!(
                serde_json::from_str::<DecodeResult>(&wire).unwrap(),
                decoded
            );
            assert!(decoder.decode("empty", &[], &id, i, "trace").is_err());
        }
        let retained: Vec<_> = decoder
            .audit_log()
            .iter()
            .map(|e| e.object_id.as_str())
            .collect();
        assert_eq!(retained, ["object-7", "object-8", "object-9"]);
    }

    // ── ProofCarryingDecoder tests ──

    #[test]
    fn test_decode_success() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        assert_eq!(result.object_id, "obj-001");
        assert!(!result.output_data.is_empty());
        assert!(result.proof.is_some());
    }

    #[test]
    fn test_decode_emits_proof() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");
        assert_eq!(proof.object_id, "obj-001");
        assert_eq!(proof.fragment_count, 3);
        assert_eq!(proof.input_fragment_hashes.len(), 3);
        assert!(!proof.output_hash.is_empty());
        assert!(!proof.attestation.signature.is_empty());
    }

    #[test]
    fn test_decode_audit_event() {
        let mut dec = decoder();
        let frags = test_fragments();
        dec.decode(
            "obj-001",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1000,
            "t-1",
        )
        .unwrap();
        assert_eq!(dec.audit_log().len(), 1);
        assert_eq!(dec.audit_log()[0].event_code, REPAIR_PROOF_EMITTED);
    }

    #[test]
    fn test_decode_unregistered_algorithm() {
        let mut dec = decoder();
        let frags = test_fragments();
        let err = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("unknown_algo"),
                1000,
                "t-1",
            )
            .unwrap_err();
        assert_eq!(err.code(), "RECONSTRUCTION_FAILED");
    }

    #[test]
    fn test_decode_empty_fragments() {
        let mut dec = decoder();
        let err = dec
            .decode(
                "obj-001",
                &[],
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap_err();
        assert_eq!(err.code(), "RECONSTRUCTION_FAILED");
    }

    #[test]
    fn test_decode_output_is_concatenation() {
        let mut dec = decoder();
        let frags = vec![
            Fragment {
                fragment_id: "a".into(),
                data: vec![1, 2, 3],
            },
            Fragment {
                fragment_id: "b".into(),
                data: vec![4, 5, 6],
            },
        ];
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        assert_eq!(result.output_data, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn test_decode_proof_id_format() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");
        assert!(proof.proof_id.starts_with("rp-"));
    }

    #[test]
    fn test_decode_timestamp_propagated() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                9999,
                "t-1",
            )
            .unwrap();
        assert_eq!(result.proof.unwrap().timestamp_epoch_secs, 9999);
    }

    #[test]
    fn test_decode_trace_id_propagated() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "trace-xyz",
            )
            .unwrap();
        assert_eq!(result.proof.unwrap().trace_id, "trace-xyz");
    }

    // ── ProofMode tests ──

    #[test]
    fn test_mode_mandatory() {
        let dec = ProofCarryingDecoder::new(ProofMode::Mandatory, "s", "k");
        assert_eq!(dec.mode(), ProofMode::Mandatory);
    }

    #[test]
    fn test_mode_advisory() {
        let dec = ProofCarryingDecoder::new(ProofMode::Advisory, "s", "k");
        assert_eq!(dec.mode(), ProofMode::Advisory);
    }

    #[test]
    fn test_decoder_default_audit_log_capacity() {
        let dec = decoder();
        assert_eq!(dec.audit_log_capacity(), DEFAULT_MAX_AUDIT_LOG_ENTRIES);
    }

    #[test]
    fn test_decoder_audit_log_capacity_clamps_to_one() {
        let mut dec = ProofCarryingDecoder::with_audit_log_capacity(
            ProofMode::Mandatory,
            "test-signer",
            "test-secret",
            0,
        );
        let frags = test_fragments();
        dec.decode(
            "obj-001",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1000,
            "t-1",
        )
        .unwrap();
        dec.decode(
            "obj-002",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1001,
            "t-2",
        )
        .unwrap();

        assert_eq!(dec.audit_log_capacity(), 1);
        assert_eq!(dec.audit_log().len(), 1);
        assert_eq!(dec.audit_log()[0].object_id, "obj-002");
    }

    #[test]
    fn test_mode_switch() {
        let mut dec = decoder();
        assert_eq!(dec.mode(), ProofMode::Mandatory);
        dec.set_mode(ProofMode::Advisory);
        assert_eq!(dec.mode(), ProofMode::Advisory);
    }

    // ── Register algorithm tests ──

    #[test]
    fn test_register_algorithm() {
        let mut dec = decoder();
        let initial = dec.registered_algorithms().len();
        dec.register_algorithm(AlgorithmId::new("custom_algo"))
            .expect("custom algorithm fits");
        assert_eq!(dec.registered_algorithms().len(), initial + 1);
    }

    #[test]
    fn test_register_duplicate_algorithm() {
        let mut dec = decoder();
        let initial = dec.registered_algorithms().len();
        dec.register_algorithm(AlgorithmId::new("simple_concat"))
            .expect("duplicate registration is idempotent");
        assert_eq!(dec.registered_algorithms().len(), initial);
    }

    // ── ProofVerificationApi tests ──

    #[test]
    fn test_verify_valid_proof() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");

        let api = verification_api();
        let original_hashes: Vec<String> = frags.iter().map(|f| hex::encode(f.hash())).collect();

        let recomputed = output_hash_hex(&result.output_data);

        let v = api.verify(&proof, &original_hashes, &recomputed);
        assert!(v.is_valid());
        assert_eq!(v.event_code(), REPAIR_PROOF_VERIFIED);
    }

    #[test]
    fn test_verify_tampered_fragment_hash() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");

        let api = verification_api();
        let mut original_hashes: Vec<String> =
            frags.iter().map(|f| hex::encode(f.hash())).collect();
        original_hashes[0] = "tampered_hash".to_string();

        let v = api.verify(&proof, &original_hashes, &proof.output_hash);
        assert!(!v.is_valid());
        assert_eq!(
            v,
            VerificationResult::InvalidFragmentHash {
                index: 0,
                expected: "tampered_hash".to_string(),
                actual: proof.input_fragment_hashes[0].clone(),
            }
        );
        assert_eq!(v.event_code(), REPAIR_PROOF_INVALID);
    }

    #[test]
    fn test_verify_wrong_algorithm() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let mut proof = result.proof.expect("proof should be present");
        proof.algorithm_id = AlgorithmId::new("nonexistent_algo");

        let api = verification_api();
        let original_hashes: Vec<String> = frags.iter().map(|f| hex::encode(f.hash())).collect();
        let v = api.verify(&proof, &original_hashes, &proof.output_hash);
        assert!(!v.is_valid());
    }

    #[test]
    fn test_verify_output_hash_mismatch() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");

        let api = verification_api();
        let original_hashes: Vec<String> = frags.iter().map(|f| hex::encode(f.hash())).collect();
        let v = api.verify(&proof, &original_hashes, "wrong_output_hash");
        assert!(!v.is_valid());
        assert_eq!(
            v,
            VerificationResult::OutputHashMismatch {
                expected: "wrong_output_hash".to_string(),
                actual: proof.output_hash.clone(),
            }
        );
    }

    #[test]
    fn test_verify_invalid_signature() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let mut proof = result.proof.expect("proof should be present");
        let mut tampered = proof.attestation.signature.clone();
        let replacement = if tampered.starts_with('a') { "b" } else { "a" };
        tampered.replace_range(0..1, replacement);
        proof.attestation.signature = tampered;

        let api = verification_api();
        let original_hashes: Vec<String> = frags.iter().map(|f| hex::encode(f.hash())).collect();

        let recomputed = output_hash_hex(&result.output_data);

        let v = api.verify(&proof, &original_hashes, &recomputed);
        assert!(!v.is_valid());
        assert_eq!(v.event_code(), REPAIR_PROOF_INVALID);
    }

    #[test]
    fn test_verify_invalid_payload_hash() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let mut proof = result.proof.expect("proof should be present");
        let mut tampered = proof.attestation.payload_hash.clone();
        let replacement = if tampered.starts_with('a') { "b" } else { "a" };
        tampered.replace_range(0..1, replacement);
        proof.attestation.payload_hash = tampered;

        let api = verification_api();
        let original_hashes: Vec<String> = frags.iter().map(|f| hex::encode(f.hash())).collect();

        let recomputed = output_hash_hex(&result.output_data);

        let v = api.verify(&proof, &original_hashes, &recomputed);
        assert!(!v.is_valid());
        assert_eq!(v.event_code(), REPAIR_PROOF_INVALID);
    }

    // ── Proof presence check tests ──

    #[test]
    fn test_presence_mandatory_with_proof() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let api = verification_api();
        let check =
            api.check_proof_presence(result.proof.as_ref(), ProofMode::Mandatory, "obj-001");
        assert!(check.is_ok());
    }

    #[test]
    fn test_presence_mandatory_without_proof() {
        let api = verification_api();
        let err = api
            .check_proof_presence(None, ProofMode::Mandatory, "obj-001")
            .unwrap_err();
        assert_eq!(err.code(), "PROOF_MISSING_MANDATORY");
    }

    #[test]
    fn test_presence_advisory_without_proof() {
        let api = verification_api();
        let check = api.check_proof_presence(None, ProofMode::Advisory, "obj-001");
        assert!(check.is_ok());
    }

    // ── VerificationResult tests ──

    #[test]
    fn test_verification_result_event_codes() {
        assert_eq!(
            VerificationResult::Valid.event_code(),
            REPAIR_PROOF_VERIFIED
        );
        assert_eq!(
            VerificationResult::MissingProof.event_code(),
            REPAIR_PROOF_MISSING
        );
        let inv = VerificationResult::InvalidSignature;
        assert_eq!(inv.event_code(), REPAIR_PROOF_INVALID);
    }

    // ── Serialization tests ──

    #[test]
    fn test_repair_proof_roundtrip() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let proof = result.proof.expect("proof should be present");
        let json = serde_json::to_string(&proof).unwrap();
        let parsed: RepairProof = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.object_id, proof.object_id);
        assert_hash_eq(&parsed.output_hash, &proof.output_hash);
    }

    #[test]
    fn test_decode_result_roundtrip() {
        let mut dec = decoder();
        let frags = test_fragments();
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let json = serde_json::to_string(&result).unwrap();
        let parsed: DecodeResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.object_id, "obj-001");
    }

    #[test]
    fn test_proof_mode_roundtrip() {
        let json = serde_json::to_string(&ProofMode::Mandatory).unwrap();
        let parsed: ProofMode = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ProofMode::Mandatory);
    }

    // ── Error display tests ──

    #[test]
    fn test_error_display_missing() {
        let err = ProofCarryingDecodeError::MissingProofInMandatoryMode {
            object_id: "obj-1".to_string(),
        };
        assert!(err.to_string().contains("PROOF_MISSING_MANDATORY"));
    }

    #[test]
    fn test_error_display_invalid() {
        let err = ProofCarryingDecodeError::InvalidProof {
            object_id: "obj-1".to_string(),
            reason: "bad hash".to_string(),
        };
        assert!(err.to_string().contains("PROOF_INVALID"));
    }

    #[test]
    fn test_error_display_reconstruction() {
        let err = ProofCarryingDecodeError::ReconstructionFailed {
            object_id: "obj-1".to_string(),
            reason: "no fragments".to_string(),
        };
        assert!(err.to_string().contains("RECONSTRUCTION_FAILED"));
    }

    // ── Determinism test (INV-REPAIR-PROOF-DETERMINISTIC) ──

    #[test]
    fn test_proof_deterministic() {
        let frags = test_fragments();
        let mut dec1 = decoder();
        let mut dec2 = decoder();
        let r1 = dec1
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let r2 = dec2
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        let p1 = r1.proof.unwrap();
        let p2 = r2.proof.unwrap();
        assert_hash_eq(&p1.output_hash, &p2.output_hash);
        assert_hash_eq(&p1.attestation.signature, &p2.attestation.signature);
    }

    // ── Metamorphic proof-binding tests ──

    #[test]
    fn mr_rechunking_same_bytes_preserves_output_hash_but_changes_proof_binding() {
        let left = vec![
            Fragment {
                fragment_id: "a".into(),
                data: vec![1, 2],
            },
            Fragment {
                fragment_id: "b".into(),
                data: vec![3, 4],
            },
        ];
        let right = vec![
            Fragment {
                fragment_id: "a".into(),
                data: vec![1],
            },
            Fragment {
                fragment_id: "b".into(),
                data: vec![2, 3, 4],
            },
        ];

        let left_result = decode_with("obj-rechunk", &left, 1000, "trace-a");
        let right_result = decode_with("obj-rechunk", &right, 1000, "trace-a");
        let left_proof = left_result.proof.as_ref().expect("proof should exist");
        let right_proof = right_result.proof.as_ref().expect("proof should exist");

        assert_eq!(left_result.output_data, right_result.output_data);
        assert_hash_eq(&left_proof.output_hash, &right_proof.output_hash);
        assert_ne!(
            left_proof.input_fragment_hashes,
            right_proof.input_fragment_hashes
        );
        assert_hash_ne(
            &left_proof.attestation.payload_hash,
            &right_proof.attestation.payload_hash,
        );
        assert_hash_ne(
            &left_proof.attestation.signature,
            &right_proof.attestation.signature,
        );
        assert_proof_valid(left_proof, &left, &left_result.output_data);
        assert_proof_valid(right_proof, &right, &right_result.output_data);
    }

    #[test]
    fn mr_appending_empty_fragment_preserves_output_hash_but_changes_proof_binding() {
        let base = vec![Fragment {
            fragment_id: "a".into(),
            data: vec![7, 8, 9],
        }];
        let mut with_empty = base.clone();
        with_empty.push(Fragment {
            fragment_id: "empty".into(),
            data: Vec::new(),
        });

        let base_result = decode_with("obj-empty", &base, 1000, "trace-a");
        let empty_result = decode_with("obj-empty", &with_empty, 1000, "trace-a");
        let base_proof = base_result.proof.as_ref().expect("proof should exist");
        let empty_proof = empty_result.proof.as_ref().expect("proof should exist");

        assert_eq!(base_result.output_data, empty_result.output_data);
        assert_hash_eq(&base_proof.output_hash, &empty_proof.output_hash);
        assert_eq!(base_proof.fragment_count + 1, empty_proof.fragment_count);
        assert_hash_ne(
            &base_proof.attestation.payload_hash,
            &empty_proof.attestation.payload_hash,
        );
        assert_proof_valid(base_proof, &base, &base_result.output_data);
        assert_proof_valid(empty_proof, &with_empty, &empty_result.output_data);
    }

    #[test]
    fn mr_fragment_order_changes_output_and_remains_self_consistent() {
        let original = vec![
            Fragment {
                fragment_id: "first".into(),
                data: vec![1, 2],
            },
            Fragment {
                fragment_id: "second".into(),
                data: vec![3],
            },
        ];
        let mut reordered = original.clone();
        reordered.reverse();

        let original_result = decode_with("obj-order", &original, 1000, "trace-a");
        let reordered_result = decode_with("obj-order", &reordered, 1000, "trace-a");
        let original_proof = original_result.proof.as_ref().expect("proof should exist");
        let reordered_proof = reordered_result.proof.as_ref().expect("proof should exist");

        assert_ne!(original_result.output_data, reordered_result.output_data);
        assert_hash_ne(&original_proof.output_hash, &reordered_proof.output_hash);
        assert_proof_valid(original_proof, &original, &original_result.output_data);
        assert_proof_valid(reordered_proof, &reordered, &reordered_result.output_data);
    }

    #[test]
    fn mr_trace_id_mutation_preserves_output_but_rekeys_attestation() {
        let fragments = test_fragments();

        let baseline = decode_with("obj-trace", &fragments, 1000, "trace-a");
        let transformed = decode_with("obj-trace", &fragments, 1000, "trace-b");
        let baseline_proof = baseline.proof.as_ref().expect("proof should exist");
        let transformed_proof = transformed.proof.as_ref().expect("proof should exist");

        assert_eq!(baseline.output_data, transformed.output_data);
        assert_hash_eq(&baseline_proof.output_hash, &transformed_proof.output_hash);
        assert_hash_ne(
            &baseline_proof.attestation.payload_hash,
            &transformed_proof.attestation.payload_hash,
        );
        assert_hash_ne(
            &baseline_proof.attestation.signature,
            &transformed_proof.attestation.signature,
        );
        assert_proof_valid(baseline_proof, &fragments, &baseline.output_data);
        assert_proof_valid(transformed_proof, &fragments, &transformed.output_data);
    }

    #[test]
    fn mr_timestamp_mutation_preserves_output_but_rekeys_attestation() {
        let fragments = test_fragments();

        let baseline = decode_with("obj-time", &fragments, 1000, "trace-a");
        let transformed = decode_with("obj-time", &fragments, 1001, "trace-a");
        let baseline_proof = baseline.proof.as_ref().expect("proof should exist");
        let transformed_proof = transformed.proof.as_ref().expect("proof should exist");

        assert_eq!(baseline.output_data, transformed.output_data);
        assert_hash_eq(&baseline_proof.output_hash, &transformed_proof.output_hash);
        assert_hash_ne(
            &baseline_proof.attestation.payload_hash,
            &transformed_proof.attestation.payload_hash,
        );
        assert_hash_ne(
            &baseline_proof.attestation.signature,
            &transformed_proof.attestation.signature,
        );
        assert_proof_valid(baseline_proof, &fragments, &baseline.output_data);
        assert_proof_valid(transformed_proof, &fragments, &transformed.output_data);
    }

    #[test]
    fn mr_object_id_mutation_preserves_output_but_rekeys_attestation() {
        let fragments = test_fragments();

        let baseline = decode_with("obj-a", &fragments, 1000, "trace-a");
        let transformed = decode_with("obj-b", &fragments, 1000, "trace-a");
        let baseline_proof = baseline.proof.as_ref().expect("proof should exist");
        let transformed_proof = transformed.proof.as_ref().expect("proof should exist");

        assert_eq!(baseline.output_data, transformed.output_data);
        assert_hash_eq(&baseline_proof.output_hash, &transformed_proof.output_hash);
        assert_hash_ne(
            &baseline_proof.attestation.payload_hash,
            &transformed_proof.attestation.payload_hash,
        );
        assert_hash_ne(
            &baseline_proof.attestation.signature,
            &transformed_proof.attestation.signature,
        );
        assert_proof_valid(baseline_proof, &fragments, &baseline.output_data);
        assert_proof_valid(transformed_proof, &fragments, &transformed.output_data);
    }

    #[test]
    fn mr_tampering_object_id_invalidates_bound_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-original", &fragments, 1000, "trace-a");
        let mut proof = result.proof.expect("proof should exist");
        proof.object_id = "obj-forged".into();

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn mr_tampering_fragment_count_invalidates_bound_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-count", &fragments, 1000, "trace-a");
        let mut proof = result.proof.expect("proof should exist");
        proof.fragment_count = proof.fragment_count.saturating_add(1);

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn mr_tampering_signer_id_invalidates_bound_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-signer", &fragments, 1000, "trace-a");
        let mut proof = result.proof.expect("proof should exist");
        proof.attestation.signer_id = "forged-signer".into();

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn mr_audit_log_capacity_preserves_latest_suffix_under_extra_decodes() {
        let mut dec = ProofCarryingDecoder::with_audit_log_capacity(
            ProofMode::Mandatory,
            "test-signer",
            "test-secret",
            3,
        );
        let fragments = test_fragments();

        for idx in 0..6 {
            dec.decode(
                &format!("obj-{idx}"),
                &fragments,
                &AlgorithmId::new("simple_concat"),
                1000 + idx,
                &format!("trace-{idx}"),
            )
            .expect("decode should succeed");
        }

        let retained: Vec<&str> = dec
            .audit_log()
            .iter()
            .map(|event| event.object_id.as_str())
            .collect();
        assert_eq!(retained, vec!["obj-3", "obj-4", "obj-5"]);
    }

    #[test]
    fn mr_push_bounded_zero_capacity_drops_existing_and_new_items() {
        let mut items = vec![1, 2, 3];

        push_bounded(&mut items, 4, 0);

        assert!(items.is_empty());
    }

    // ── Multiple decodes test ──

    #[test]
    fn test_multiple_decodes_audit_log() {
        let mut dec = decoder();
        let frags = test_fragments();
        dec.decode(
            "obj-001",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1000,
            "t-1",
        )
        .unwrap();
        dec.decode(
            "obj-002",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1001,
            "t-2",
        )
        .unwrap();
        assert_eq!(dec.audit_log().len(), 2);
    }

    #[test]
    fn test_audit_log_capacity_enforces_oldest_first_eviction() {
        let mut dec = ProofCarryingDecoder::with_audit_log_capacity(
            ProofMode::Mandatory,
            "test-signer",
            "test-secret",
            2,
        );
        let frags = test_fragments();
        dec.decode(
            "obj-001",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1000,
            "t-1",
        )
        .unwrap();
        dec.decode(
            "obj-002",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1001,
            "t-2",
        )
        .unwrap();
        dec.decode(
            "obj-003",
            &frags,
            &AlgorithmId::new("simple_concat"),
            1002,
            "t-3",
        )
        .unwrap();

        assert_eq!(dec.audit_log().len(), 2);
        let object_ids: Vec<&str> = dec
            .audit_log()
            .iter()
            .map(|event| event.object_id.as_str())
            .collect();
        assert_eq!(object_ids, vec!["obj-002", "obj-003"]);
    }

    // ── Single fragment test ──

    #[test]
    fn test_decode_single_fragment() {
        let mut dec = decoder();
        let frags = vec![Fragment {
            fragment_id: "single".into(),
            data: vec![0xFF; 8],
        }];
        let result = dec
            .decode(
                "obj-001",
                &frags,
                &AlgorithmId::new("simple_concat"),
                1000,
                "t-1",
            )
            .unwrap();
        assert_eq!(result.output_data, vec![0xFF; 8]);
        assert_eq!(result.proof.unwrap().fragment_count, 1);
    }

    #[test]
    fn negative_extra_fragment_digest_in_proof_is_rejected_by_count() {
        let fragments = test_fragments();
        let result = decode_with("obj-extra-digest", &fragments, 1000, "trace-extra");
        let mut proof = result.proof.expect("proof should exist");
        proof
            .input_fragment_hashes
            .push("forged-extra-digest".into());

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert!(matches!(
            verification,
            VerificationResult::InvalidFragmentHash {
                index: 0,
                expected,
                actual,
            } if expected == "count=3" && actual == "count=4"
        ));
    }

    #[test]
    fn negative_missing_fragment_digest_in_proof_is_rejected_by_count() {
        let fragments = test_fragments();
        let result = decode_with("obj-missing-digest", &fragments, 1000, "trace-missing");
        let mut proof = result.proof.expect("proof should exist");
        proof.input_fragment_hashes.pop();

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert!(matches!(
            verification,
            VerificationResult::InvalidFragmentHash {
                index: 0,
                expected,
                actual,
            } if expected == "count=3" && actual == "count=2"
        ));
    }

    #[test]
    fn negative_reordered_fragment_digests_are_rejected_before_signature() {
        let fragments = test_fragments();
        let result = decode_with("obj-reordered", &fragments, 1000, "trace-reordered");
        let mut proof = result.proof.expect("proof should exist");
        proof.input_fragment_hashes.swap(0, 1);

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert!(matches!(
            verification,
            VerificationResult::InvalidFragmentHash { index: 0, .. }
        ));
    }

    #[test]
    fn negative_registered_algorithm_swap_invalidates_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-algo-swap", &fragments, 1000, "trace-algo-swap");
        let mut proof = result.proof.expect("proof should exist");
        proof.algorithm_id = AlgorithmId::new("xor_parity_2");

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn negative_wrong_signing_secret_rejects_otherwise_valid_proof() {
        let fragments = test_fragments();
        let result = decode_with("obj-wrong-secret", &fragments, 1000, "trace-wrong-secret");
        let proof = result.proof.expect("proof should exist");
        let registered_algorithms = decoder().registered_algorithms().to_vec();
        let api = ProofVerificationApi::new("wrong-secret", registered_algorithms);

        let verification = api.verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn negative_unregistered_algorithm_decode_leaves_audit_empty() {
        let mut dec = decoder();
        let fragments = test_fragments();

        let err = dec
            .decode(
                "obj-unregistered",
                &fragments,
                &AlgorithmId::new("unknown_algo"),
                1000,
                "trace-unregistered",
            )
            .unwrap_err();

        assert_eq!(err.code(), "RECONSTRUCTION_FAILED");
        assert!(dec.audit_log().is_empty());
    }

    #[test]
    fn negative_empty_fragment_decode_leaves_audit_empty() {
        let mut dec = decoder();

        let err = dec
            .decode(
                "obj-empty-fragments",
                &[],
                &AlgorithmId::new("simple_concat"),
                1000,
                "trace-empty-fragments",
            )
            .unwrap_err();

        assert_eq!(err.code(), "RECONSTRUCTION_FAILED");
        assert!(dec.audit_log().is_empty());
    }

    #[test]
    fn negative_tampered_timestamp_invalidates_bound_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-forged-time", &fragments, 1000, "trace-forged-time");
        let mut proof = result.proof.expect("proof should exist");
        proof.timestamp_epoch_secs = proof.timestamp_epoch_secs.saturating_add(60);

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn negative_tampered_trace_id_invalidates_bound_attestation() {
        let fragments = test_fragments();
        let result = decode_with("obj-forged-trace", &fragments, 1000, "trace-original");
        let mut proof = result.proof.expect("proof should exist");
        proof.trace_id = "trace-forged".into();

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn negative_tampered_output_hash_is_rejected_before_signature_check() {
        let fragments = test_fragments();
        let result = decode_with("obj-forged-output", &fragments, 1000, "trace-output");
        let mut proof = result.proof.expect("proof should exist");
        proof.output_hash = output_hash_hex(b"forged-output");
        let recomputed = output_hash_hex(&result.output_data);

        let verification =
            verification_api().verify(&proof, &original_hashes(&fragments), &recomputed);

        assert_eq!(
            verification,
            VerificationResult::OutputHashMismatch {
                expected: recomputed,
                actual: proof.output_hash,
            }
        );
    }

    #[test]
    fn negative_tampered_proof_fragment_digest_reports_actual_digest() {
        let fragments = test_fragments();
        let result = decode_with("obj-forged-fragment", &fragments, 1000, "trace-fragment");
        let mut proof = result.proof.expect("proof should exist");
        let expected = original_hashes(&fragments);
        proof.input_fragment_hashes[1] = "forged-fragment-digest".into();

        let verification =
            verification_api().verify(&proof, &expected, &output_hash_hex(&result.output_data));

        assert_eq!(
            verification,
            VerificationResult::InvalidFragmentHash {
                index: 1,
                expected: expected[1].clone(),
                actual: "forged-fragment-digest".into(),
            }
        );
    }

    #[test]
    fn negative_verifier_registry_missing_algorithm_rejects_valid_proof() {
        let fragments = test_fragments();
        let result = decode_with("obj-registry-miss", &fragments, 1000, "trace-registry");
        let proof = result.proof.expect("proof should exist");
        let api = ProofVerificationApi::new("test-secret", vec![AlgorithmId::new("xor_parity_2")]);

        let verification = api.verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        assert_eq!(
            verification,
            VerificationResult::UnknownAlgorithm {
                algorithm_id: AlgorithmId::new("simple_concat"),
            }
        );
    }

    #[test]
    fn negative_mandatory_missing_proof_error_mentions_object_id() {
        let api = verification_api();
        let err = api
            .check_proof_presence(None, ProofMode::Mandatory, "obj-missing-proof")
            .unwrap_err();

        assert_eq!(err.code(), "PROOF_MISSING_MANDATORY");
        assert!(err.to_string().contains("obj-missing-proof"));
    }

    // =========================================================================
    // ADDITIONAL NEGATIVE-PATH EDGE CASE TESTS
    // =========================================================================

    #[test]
    fn negative_extremely_large_fragment_data_saturates_gracefully() {
        let mut dec = decoder();
        // Create a fragment with 10MB of data
        let large_fragment = Fragment {
            fragment_id: "massive-fragment".to_string(),
            data: vec![0xAA; 10_000_000], // 10MB
        };

        let result = dec.decode(
            "obj-massive",
            &[large_fragment],
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-massive",
        );

        // Should handle large data without panicking
        assert!(result.is_ok(), "Large fragment decode should succeed");
        let decode_result = result.unwrap();
        assert_eq!(decode_result.output_data.len(), 10_000_000);
        assert!(decode_result.proof.is_some());

        // Audit log should contain entry without crashing
        assert_eq!(dec.audit_log().len(), 1);
    }

    #[test]
    fn negative_fragment_with_null_bytes_in_id_handled_correctly() {
        let mut dec = decoder();
        let null_byte_fragment = Fragment {
            fragment_id: "frag\x00\x01\x02-with-nulls".to_string(),
            data: vec![0x42; 16],
        };

        let result = dec.decode(
            "obj-null-bytes",
            &[null_byte_fragment.clone()],
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-null-bytes",
        );

        assert!(result.is_ok());
        let proof = result.unwrap().proof.expect("proof should exist");

        // Fragment hash should be deterministic even with null bytes
        let expected_hash = hex::encode(null_byte_fragment.hash());
        assert_eq!(proof.input_fragment_hashes[0], expected_hash);
    }

    #[test]
    fn negative_object_id_with_unicode_and_special_chars_preserved() {
        let mut dec = decoder();
        let fragments = test_fragments();
        let unicode_object_id = "obj-🦀-ñoño-测试-עברית-🔒";

        let result = dec.decode(
            unicode_object_id,
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-unicode",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();
        assert_eq!(decode_result.object_id, unicode_object_id);
        let proof = decode_result.proof.expect("proof should exist");
        assert_eq!(proof.object_id, unicode_object_id);

        // Should verify correctly with unicode object ID
        assert_proof_valid(&proof, &fragments, &decode_result.output_data);
    }

    #[test]
    fn negative_timestamp_overflow_u64_max_handled_gracefully() {
        let mut dec = decoder();
        let fragments = test_fragments();

        let result = dec.decode(
            "obj-time-overflow",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            u64::MAX,
            "trace-time-overflow",
        );

        assert!(result.is_ok());
        let proof = result.unwrap().proof.expect("proof should exist");
        assert_eq!(proof.timestamp_epoch_secs, u64::MAX);

        // Should still generate valid signature with extreme timestamp
        assert!(!proof.attestation.signature.is_empty());
        assert!(!proof.attestation.payload_hash.is_empty());
    }

    #[test]
    fn negative_trace_id_with_control_characters_hashed_consistently() {
        let mut dec = decoder();
        let fragments = test_fragments();
        let control_trace_id = "trace\x07\x08\x0C\x1F-control-chars";

        let result = dec.decode(
            "obj-control",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            control_trace_id,
        );

        assert!(result.is_ok());
        let proof = result.unwrap().proof.expect("proof should exist");
        assert_eq!(proof.trace_id, control_trace_id);

        // Control characters should not break hash computation
        assert!(!proof.attestation.payload_hash.is_empty());
        assert!(
            proof
                .attestation
                .payload_hash
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
    }

    #[test]
    fn negative_algorithm_registration_exceeds_max_capacity_gracefully() {
        let mut dec = decoder();
        let initial_count = dec.registered_algorithms().len();

        for i in initial_count..MAX_REGISTERED_ALGORITHMS {
            dec.register_algorithm(AlgorithmId::new(format!("algo-{i}")))
                .expect("each free slot must be usable");
        }
        let full = dec.registered_algorithms().to_vec();
        assert_eq!(full.len(), MAX_REGISTERED_ALGORITHMS);
        for i in 0..10 {
            assert_eq!(
                dec.register_algorithm(AlgorithmId::new(format!("overflow-{i}"))),
                Err(ProofCarryingDecodeError::CapacityExceeded {
                    resource: "registered_algorithms".to_string(),
                    capacity: MAX_REGISTERED_ALGORITHMS,
                })
            );
        }
        dec.register_algorithm(full[initial_count].clone())
            .expect("re-registering an existing algorithm needs no free slot");
        assert_eq!(dec.registered_algorithms(), full);
    }

    #[test]
    fn negative_empty_algorithm_id_string_handled_correctly() {
        let mut dec = decoder();
        let fragments = test_fragments();

        // Register empty algorithm ID
        dec.register_algorithm(AlgorithmId::new(""))
            .expect("empty IDs are permitted when explicitly registered");

        let result = dec.decode(
            "obj-empty-algo",
            &fragments,
            &AlgorithmId::new(""),
            1000,
            "trace-empty-algo",
        );

        assert!(result.is_ok());
        let proof = result.unwrap().proof.expect("proof should exist");
        assert_eq!(proof.algorithm_id.as_str(), "");

        // Empty algorithm ID should still produce valid attestation
        assert!(!proof.attestation.signature.is_empty());
        assert!(!proof.attestation.payload_hash.is_empty());
    }

    #[test]
    fn negative_fragment_with_maximum_size_data_vector_handled() {
        let mut dec = decoder();
        // Create fragment with data that approaches system limits
        let huge_data_size = 50_000_000; // 50MB
        let huge_fragment = Fragment {
            fragment_id: "huge-data".to_string(),
            data: vec![0x55; huge_data_size],
        };

        let result = dec.decode(
            "obj-huge-data",
            &[huge_fragment.clone()],
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-huge-data",
        );

        // Should either succeed or fail gracefully (not panic)
        match result {
            Ok(decode_result) => {
                assert_eq!(decode_result.output_data.len(), huge_data_size);
                let proof = decode_result.proof.expect("proof should exist");
                assert_eq!(proof.fragment_count, 1);

                // Hash should be computed correctly even for huge data
                let expected_hash = hex::encode(huge_fragment.hash());
                assert_eq!(proof.input_fragment_hashes[0], expected_hash);
            }
            Err(err) => {
                // If it fails, should be a proper error, not a panic
                assert!(matches!(
                    err,
                    ProofCarryingDecodeError::ReconstructionFailed { .. }
                ));
            }
        }
    }

    #[test]
    fn negative_verification_with_malformed_hex_signature_rejects_gracefully() {
        let fragments = test_fragments();
        let result = decode_with("obj-malformed-hex", &fragments, 1000, "trace-malformed");
        let mut proof = result.proof.expect("proof should exist");

        // Insert non-hex characters in signature
        proof.attestation.signature = "ggggzzzz-not-hex-!!!".to_string();

        let verification = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        // Should reject as invalid signature (not panic on hex decode)
        assert_eq!(verification, VerificationResult::InvalidSignature);
    }

    #[test]
    fn negative_audit_log_with_extremely_long_object_ids_bounded_correctly() {
        let mut dec = ProofCarryingDecoder::with_audit_log_capacity(
            ProofMode::Mandatory,
            "test-signer",
            "test-secret",
            5,
        );
        let fragments = test_fragments();

        // Create objects with long IDs that are still within MAX_OBJECT_ID_BYTES (512);
        // prod fail-closes on over-length object IDs, so "long" here means "near the bound".
        for i in 0..3 {
            let long_id = format!("obj-{}-{}", "x".repeat(480), i);
            let result = dec.decode(
                &long_id,
                &fragments,
                &AlgorithmId::new("simple_concat"),
                1000 + i as u64,
                &format!("trace-{i}"),
            );
            assert!(result.is_ok());
        }

        // Audit log should handle long object IDs without issues
        assert_eq!(dec.audit_log().len(), 3);
        for entry in dec.audit_log() {
            assert!(entry.object_id.len() > 400);
            assert_eq!(entry.event_code, REPAIR_PROOF_EMITTED);
        }
    }

    #[test]
    fn negative_proof_id_generation_with_short_output_hash_handled() {
        let mut dec = decoder();
        // Create a scenario that might produce a very short hash (edge case)
        let tiny_fragment = Fragment {
            fragment_id: "".to_string(), // Empty ID
            data: Vec::new(),            // Empty data
        };

        let result = dec.decode(
            "", // Empty object ID
            &[tiny_fragment],
            &AlgorithmId::new("simple_concat"),
            0,  // Zero timestamp
            "", // Empty trace ID
        );

        assert!(result.is_ok());
        let proof = result.unwrap().proof.expect("proof should exist");

        // Proof ID should still be generated correctly even with empty inputs
        assert!(proof.proof_id.starts_with("rp-"));
        assert!(proof.proof_id.len() >= 3); // "rp-" + at least some chars

        // Should still have valid hashes despite empty inputs
        assert!(!proof.output_hash.is_empty());
        assert_eq!(proof.input_fragment_hashes.len(), 1);
    }

    // ---------------------------------------------------------------
    // Additional Negative-Path Tests
    // ---------------------------------------------------------------

    #[test]
    fn negative_decode_with_unregistered_algorithm_fails() {
        let mut dec = decoder();
        let fragments = vec![Fragment {
            fragment_id: "frag1".to_string(),
            data: b"data1".to_vec(),
        }];

        let result = dec.decode(
            "test-obj",
            &fragments,
            &AlgorithmId::new("unregistered_algorithm"),
            1000,
            "trace-1",
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            ProofCarryingDecodeError::ReconstructionFailed { object_id, reason } => {
                assert_eq!(object_id, "test-obj");
                assert!(reason.contains("unregistered algorithm"));
                assert!(reason.contains("unregistered_algorithm"));
            }
            other => panic!("expected ReconstructionFailed, got {other:?}"),
        }
    }

    #[test]
    fn negative_decode_with_empty_fragments_fails() {
        let mut dec = decoder();
        let empty_fragments: Vec<Fragment> = vec![];

        let result = dec.decode(
            "test-obj",
            &empty_fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-1",
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            ProofCarryingDecodeError::ReconstructionFailed { object_id, reason } => {
                assert_eq!(object_id, "test-obj");
                assert!(reason.contains("no fragments provided"));
            }
            other => panic!("expected ReconstructionFailed, got {other:?}"),
        }

        // Should not have emitted any audit events for failed decode
        assert!(dec.audit_log().is_empty());
    }

    #[test]
    fn negative_fragment_with_malformed_data_handles_gracefully() {
        let mut dec = decoder();

        // Create fragments with potentially problematic data
        let malformed_fragments = vec![
            Fragment {
                fragment_id: "null-bytes".into(),
                data: vec![0, 1, 2, 0, 3],
            },
            Fragment {
                fragment_id: "high-bytes".into(),
                data: vec![255, 254, 253, 252],
            },
            Fragment {
                fragment_id: "empty".into(),
                data: vec![],
            },
        ];

        let result = dec.decode(
            "malformed-test",
            &malformed_fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-malformed",
        );

        // Should handle malformed data without panicking
        assert!(result.is_ok());
        let decode_result = result.unwrap();

        // Verify reconstruction worked despite unusual byte values
        assert_eq!(
            decode_result.output_data,
            vec![0, 1, 2, 0, 3, 255, 254, 253, 252]
        );

        // Proof should be generated correctly
        let proof = decode_result.proof.expect("proof should exist");
        assert!(proof.proof_id.starts_with("rp-"));
        assert_eq!(proof.input_fragment_hashes.len(), 3);
    }

    #[test]
    fn negative_object_id_with_path_traversal_characters_sanitized() {
        let mut dec = decoder();
        let fragments = vec![Fragment {
            fragment_id: "frag1".to_string(),
            data: b"data".to_vec(),
        }];

        let malicious_object_id = "../../../etc/passwd";
        let result = dec.decode(
            malicious_object_id,
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-path-traversal",
        );

        assert!(result.is_ok());

        // Audit log should record the original object ID (not sanitized)
        assert_eq!(dec.audit_log().len(), 1);
        let entry = &dec.audit_log()[0];
        assert_eq!(entry.object_id, malicious_object_id);
        assert_eq!(entry.event_code, REPAIR_PROOF_EMITTED);
    }

    #[test]
    fn negative_extremely_large_fragment_data_handled() {
        let mut dec = decoder();

        // Create a very large fragment (1MB)
        let large_data = vec![42u8; 1_000_000];
        let large_fragment = Fragment {
            fragment_id: "large-frag".into(),
            data: large_data.clone(),
        };

        let result = dec.decode(
            "large-obj",
            &[large_fragment],
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-large",
        );

        // Should handle large data without memory issues
        assert!(result.is_ok());
        let decode_result = result.unwrap();

        // Verify large data was reconstructed correctly
        assert_eq!(decode_result.output_data.len(), 1_000_000);
        assert_eq!(decode_result.output_data, large_data);

        // Hash computation should work on large data
        let proof = decode_result.proof.expect("proof should exist");
        assert!(!proof.output_hash.is_empty());
        assert_eq!(proof.input_fragment_hashes.len(), 1);
    }

    #[test]
    fn negative_fragment_id_with_unicode_and_special_chars_preserved() {
        let mut dec = decoder();

        let unicode_fragments = vec![
            Fragment {
                fragment_id: "测试-fragment-🦀".into(),
                data: b"rust".to_vec(),
            },
            Fragment {
                fragment_id: "fragment with spaces".into(),
                data: b"space".to_vec(),
            },
            Fragment {
                fragment_id: "fragment\nwith\twhitespace".into(),
                data: b"whitespace".to_vec(),
            },
        ];

        let result = dec.decode(
            "unicode-test-🎯",
            &unicode_fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-unicode",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();

        // Data should be concatenated correctly regardless of fragment ID content
        assert_eq!(decode_result.output_data, b"rustspacewhitespace");

        // Proof should preserve fragment structure
        let proof = decode_result.proof.expect("proof should exist");
        assert_eq!(proof.input_fragment_hashes.len(), 3);

        // Fragment hashes should be deterministic regardless of ID content
        for hash in &proof.input_fragment_hashes {
            assert!(hash.len() >= 8); // Should be valid hex hashes
        }
    }

    #[test]
    fn negative_decode_with_zero_timestamp_handled() {
        let mut dec = decoder();
        let fragments = vec![Fragment {
            fragment_id: "frag1".to_string(),
            data: b"data".to_vec(),
        }];

        let result = dec.decode(
            "zero-time-obj",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            0, // Zero timestamp (Unix epoch)
            "trace-zero-time",
        );

        assert!(result.is_ok());

        // Should generate proof with zero timestamp
        let proof = result.unwrap().proof.expect("proof should exist");
        assert_eq!(proof.timestamp_epoch_secs, 0);

        // Audit log should record the zero-timestamp decode correctly. The audit event
        // no longer carries a timestamp field (it lives on the proof, asserted above),
        // so assert the entry binds to the expected operation instead.
        assert_eq!(dec.audit_log().len(), 1);
        let entry = &dec.audit_log()[0];
        assert_eq!(entry.object_id, "zero-time-obj");
        assert_eq!(entry.trace_id, "trace-zero-time");
    }

    #[test]
    fn negative_audit_log_capacity_overflow_drops_oldest_entries() {
        // Create decoder with very small audit log capacity
        let mut dec = ProofCarryingDecoder::with_audit_log_capacity(
            ProofMode::Mandatory,
            "test-signer",
            "test-secret",
            2,
        ); // Only 2 entries max
        dec.register_algorithm(AlgorithmId::new("simple_concat"))
            .expect("simple_concat registration should succeed");

        let fragments = vec![Fragment {
            fragment_id: "frag".to_string(),
            data: b"data".to_vec(),
        }];

        // Perform 5 decode operations (should overflow capacity)
        for i in 0..5 {
            let result = dec.decode(
                &format!("obj-{i}"),
                &fragments,
                &AlgorithmId::new("simple_concat"),
                1000 + i as u64,
                &format!("trace-{i}"),
            );
            assert!(result.is_ok());
        }

        // Audit log should be bounded to capacity
        assert_eq!(dec.audit_log().len(), 2);

        // Should contain the most recent entries (obj-3, obj-4)
        let object_ids: Vec<&str> = dec
            .audit_log()
            .iter()
            .map(|e| e.object_id.as_str())
            .collect();
        assert!(object_ids.contains(&"obj-3"));
        assert!(object_ids.contains(&"obj-4"));

        // Should not contain oldest entries
        assert!(!object_ids.contains(&"obj-0"));
        assert!(!object_ids.contains(&"obj-1"));
    }

    #[test]
    fn negative_proof_generation_with_identical_fragments_produces_valid_proof() {
        let mut dec = decoder();

        // Create multiple fragments with identical data
        let identical_fragments = vec![
            Fragment {
                fragment_id: "dup1".into(),
                data: b"same-data".to_vec(),
            },
            Fragment {
                fragment_id: "dup2".into(),
                data: b"same-data".to_vec(),
            },
            Fragment {
                fragment_id: "dup3".into(),
                data: b"same-data".to_vec(),
            },
        ];

        let result = dec.decode(
            "identical-frags",
            &identical_fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "trace-identical",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();

        // Should concatenate identical data
        assert_eq!(decode_result.output_data, b"same-datasame-datasame-data");

        // Proof should have separate hashes for each fragment despite identical data
        let proof = decode_result.proof.expect("proof should exist");
        assert_eq!(proof.input_fragment_hashes.len(), 3);

        // Fragment hashes bind the fragment_id as well as the data, so the three fragments
        // (identical data, distinct IDs dup1/dup2/dup3) produce three DISTINCT hashes.
        let unique_hashes: std::collections::HashSet<_> =
            proof.input_fragment_hashes.iter().collect();
        assert_eq!(unique_hashes.len(), proof.input_fragment_hashes.len());
    }

    #[test]
    fn test_decode_unicode_injection_fragment_id() {
        // Test BiDi override injection in fragment IDs
        let fragments = vec![
            Fragment {
                fragment_id: "safe\u{202e}evil\u{202c}fragment".to_string(),
                data: vec![0x42; 32],
            },
            Fragment {
                fragment_id: "normal\u{200b}\u{feff}hidden".to_string(),
                data: vec![0x43; 32],
            },
        ];

        let result = decoder().decode(
            "unicode-obj",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "unicode-trace",
        );

        // Should handle Unicode without corruption
        assert!(result.is_ok());
        let decode_result = result.unwrap();
        assert!(decode_result.proof.is_some());

        // Verify fragment IDs preserved in proof
        let proof = decode_result.proof.unwrap();
        assert_eq!(proof.fragment_count, 2);
        assert_eq!(proof.input_fragment_hashes.len(), 2);
    }

    #[test]
    fn test_decode_massive_fragment_memory_exhaustion() {
        // Test massive fragment data (50MB)
        let massive_fragment = Fragment {
            fragment_id: "massive".to_string(),
            data: vec![0xDD; 50 * 1024 * 1024],
        };

        let fragments = vec![massive_fragment];
        let result = decoder().decode(
            "massive-obj",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "massive-trace",
        );

        // Should handle large fragments without memory issues
        assert!(result.is_ok());
        let decode_result = result.unwrap();
        assert_eq!(decode_result.output_data.len(), 50 * 1024 * 1024);
        assert!(decode_result.proof.is_some());
    }

    #[test]
    fn test_verify_signature_corruption_timing_attack_resistance() {
        let fragments = test_fragments();
        let result = decode_with("timing-obj", &fragments, 1000, "timing-trace");
        let mut proof = result.proof.unwrap();

        // Create two corrupted signatures that differ by one bit
        let mut corrupted1 = proof.attestation.signature.clone().into_bytes();
        let mut corrupted2 = proof.attestation.signature.clone().into_bytes();

        if !corrupted1.is_empty() {
            corrupted1[0] ^= 0x01; // Flip first bit
            corrupted2[0] ^= 0x02; // Flip second bit
        }

        proof.attestation.signature = String::from_utf8_lossy(&corrupted1).into_owned();
        let verification1 = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        proof.attestation.signature = String::from_utf8_lossy(&corrupted2).into_owned();
        let verification2 = verification_api().verify(
            &proof,
            &original_hashes(&fragments),
            &output_hash_hex(&result.output_data),
        );

        // Both should fail consistently (no timing difference)
        assert!(!verification1.is_valid());
        assert!(!verification2.is_valid());
    }

    #[test]
    fn test_decode_epoch_arithmetic_overflow_boundaries() {
        let fragments = test_fragments();

        // Test near-overflow epoch values
        let result = decoder().decode(
            "overflow-obj",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            u64::MAX,
            "overflow-trace",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();
        let proof = decode_result.proof.unwrap();
        assert_eq!(proof.timestamp_epoch_secs, u64::MAX);
    }

    #[test]
    fn test_decode_algorithm_id_injection_resistance() {
        let fragments = test_fragments();

        // Test malicious algorithm IDs with special characters
        let malicious_algos = vec![
            AlgorithmId::new("../../../etc/passwd"),
            AlgorithmId::new("algo\x00hidden"),
            AlgorithmId::new("algo\nnewline"),
            AlgorithmId::new("algo\u{202e}reverse\u{202c}"),
            AlgorithmId::new(""), // Empty algorithm
        ];

        for algo in malicious_algos {
            let result =
                decoder().decode("injection-obj", &fragments, &algo, 1000, "injection-trace");

            // Should either succeed safely or fail gracefully
            if let Ok(decode_result) = result {
                let proof = decode_result.proof.unwrap();
                assert_eq!(proof.algorithm_id, algo);
            }
            // If it fails, that's also acceptable for malformed inputs
        }
    }

    #[test]
    fn test_verify_hash_collision_attempt() {
        let fragments = test_fragments();
        let result = decode_with("collision-obj", &fragments, 1000, "collision-trace");
        let proof = result.proof.unwrap();

        // Attempt to create hash collision by modifying fragments
        let mut modified_fragments = fragments.clone();
        modified_fragments[0].data[0] ^= 0xFF;

        // Create fake proof with same hashes but different fragments
        let mut collision_proof = proof.clone();
        collision_proof.input_fragment_hashes = original_hashes(&fragments);

        let verification = verification_api().verify(
            &collision_proof,
            &original_hashes(&modified_fragments),
            &output_hash_hex(&result.output_data),
        );

        // Should detect the mismatch and fail
        assert!(!verification.is_valid());
    }

    #[test]
    fn test_decode_fragment_count_overflow_edge() {
        // Test with maximum possible fragment count
        let fragments: Vec<Fragment> = (0..u32::MAX as usize)
            .take(1000) // Limit to reasonable size for testing
            .map(|i| Fragment {
                fragment_id: format!("frag-{}", i),
                data: vec![i as u8; 1],
            })
            .collect();

        let result = decoder().decode(
            "count-obj",
            &fragments,
            &AlgorithmId::new("simple_concat"),
            1000,
            "count-trace",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();
        let proof = decode_result.proof.unwrap();
        assert_eq!(proof.fragment_count, 1000);
        assert_eq!(proof.input_fragment_hashes.len(), 1000);
    }

    #[test]
    fn test_verification_api_malformed_proof_resilience() {
        let fragments = test_fragments();
        let api = verification_api();

        // Test with completely malformed proof structures
        let malformed_proofs = vec![
            RepairProof {
                proof_id: String::new(),
                object_id: String::new(),
                algorithm_id: AlgorithmId::new(""),
                fragment_count: 0,
                input_fragment_hashes: Vec::new(),
                output_hash: String::new(),
                timestamp_epoch_secs: 0,
                trace_id: String::new(),
                attestation: Attestation {
                    signer_id: String::new(),
                    payload_hash: String::new(),
                    signature: String::new(),
                },
            },
            RepairProof {
                proof_id: "malformed".to_string(),
                object_id: "malformed-obj".to_string(),
                algorithm_id: AlgorithmId::new("valid"),
                fragment_count: u32::MAX as usize,
                input_fragment_hashes: vec!["invalid-hash".to_string(); 5],
                output_hash: "\x00\x01\x02".to_string(), // Invalid hex
                timestamp_epoch_secs: u64::MAX,
                trace_id: "malformed-trace".to_string(),
                attestation: Attestation {
                    signer_id: "valid".to_string(),
                    payload_hash: "not-hex".to_string(),
                    signature: "f".repeat(1024 * 1024), // Massive (invalid) signature
                },
            },
        ];

        for proof in malformed_proofs {
            let verification = api.verify(
                &proof,
                &original_hashes(&fragments),
                &output_hash_hex(&vec![0x42; 32]),
            );

            // Should handle malformed proofs gracefully
            assert!(!verification.is_valid());
        }
    }

    #[test]
    fn test_audit_log_capacity_boundary_behavior() {
        let fragments = test_fragments();
        let mut decoder =
            ProofCarryingDecoder::new(ProofMode::Mandatory, "boundary-test", "test-secret");

        // Fill audit log to capacity
        for i in 0..DEFAULT_MAX_AUDIT_LOG_ENTRIES + 10 {
            let _ = decoder.decode(
                &format!("obj-{}", i),
                &fragments,
                &AlgorithmId::new("simple_concat"),
                1000 + i as u64,
                &format!("trace-{}", i),
            );
        }

        // Verify audit log respects capacity limits
        let audit_entries = decoder.audit_log();
        assert!(audit_entries.len() <= DEFAULT_MAX_AUDIT_LOG_ENTRIES);

        // Most recent entries should be preserved
        let last_entry = audit_entries.last().unwrap();
        assert!(
            last_entry
                .object_id
                .contains(&format!("{}", DEFAULT_MAX_AUDIT_LOG_ENTRIES + 9))
        );
    }

    #[test]
    fn negative_proof_carrying_comprehensive_unicode_injection_attack() {
        // Test comprehensive Unicode injection resistance across all proof fields
        let malicious_patterns = [
            "\u{202E}\u{202D}fake_algorithm\u{202C}", // Right-to-left override
            "obj\u{000A}\u{000D}injected\x00nulls",   // CRLF + null injection
            "\u{FEFF}bom\u{FFFE}reversed_bom",        // BOM injection
            "\u{200B}\u{200C}\u{200D}zero_width",     // Zero-width characters
            "控制字符\u{007F}\u{0001}\u{001F}",       // Control chars with Unicode
            "\u{FFFF}\u{FFFE}\u{FDD0}\u{FDD1}",       // Non-characters
            "🏴‍☠️💻\u{1F4A5}💥\u{1F52B}🔫",             // Emoji sequences
            "\u{0300}\u{0301}\u{0302}combining_marks", // Combining marks
        ];

        for (i, pattern) in malicious_patterns.iter().enumerate() {
            let fragments = vec![
                Fragment {
                    fragment_id: format!("unicode_test_{}", i),
                    data: pattern.as_bytes().to_vec(),
                },
                Fragment {
                    fragment_id: format!("normal_fragment_{}", i),
                    data: b"normal_data".to_vec(),
                },
            ];

            // Test with Unicode patterns in object ID
            let unicode_obj_id = format!("obj_{}{}_test", pattern, i);
            let result = decoder().decode(
                &unicode_obj_id,
                &fragments,
                &AlgorithmId::new("simple_concat"),
                1000 + i as u64,
                &format!("unicode_trace_{}", i),
            );

            // object_id fail-closes on control characters, so patterns carrying control chars
            // are correctly rejected; non-control Unicode object IDs are handled gracefully.
            if unicode_obj_id.chars().any(char::is_control) {
                assert!(result.is_err());
                continue;
            }

            // Should handle (non-control) Unicode gracefully without corruption
            assert!(result.is_ok());
            let decode_result = result.unwrap();
            let proof = decode_result.proof.unwrap();

            // Verify proof structure remains valid despite Unicode input
            assert!(!proof.algorithm_id.as_str().is_empty());
            assert_eq!(proof.fragment_count, 2);
            assert_eq!(proof.input_fragment_hashes.len(), 2);

            // Verify hashes are proper hex despite Unicode input
            for hash in &proof.input_fragment_hashes {
                assert!(hash.len() == 64);
                assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
            }
            assert!(proof.output_hash.len() == 64);
            assert!(proof.output_hash.chars().all(|c| c.is_ascii_hexdigit()));

            // Test verification with Unicode patterns
            let verification =
                verification_api().verify(&proof, &original_hashes(&fragments), &proof.output_hash);
            assert_eq!(verification, VerificationResult::Valid);
        }
    }

    #[test]
    fn negative_algorithm_registry_overflow_and_corruption_resistance() {
        // Test algorithm registry with massive registration attempts and corruption.
        // The decoder owns the algorithm registry in the current API.
        let mut registry =
            ProofCarryingDecoder::new(ProofMode::Mandatory, "registry-test", "registry-secret");

        // Fill registry to near capacity with valid algorithms
        for i in 0..MAX_REGISTERED_ALGORITHMS - 10 {
            let algo_id = AlgorithmId::new(&format!("stress_test_algorithm_{:06}", i));
            let _ = registry.register_algorithm(algo_id);
        }

        // Test overflow scenarios
        let overflow_patterns = [
            // Extremely long algorithm names
            "x".repeat(100_000),
            // Null byte injection attempts
            format!("algo\x00hidden_content_{}", 0),
            // Unicode overflow attempts
            "算法".repeat(50_000),
            // Binary data disguised as algorithm ID
            std::str::from_utf8(&vec![0xFF, 0xFE, 0xFD, 0xFC])
                .unwrap_or("fallback")
                .to_string(),
            // Control character injection
            format!("algo\r\n\t\x08\x1B[{}H", 999),
        ];

        for (i, pattern) in overflow_patterns.iter().enumerate() {
            let algo_id = AlgorithmId::new(pattern);
            let _ = registry.register_algorithm(algo_id.clone());

            // Registry should handle extreme patterns gracefully and stay bounded. The current
            // API validates registrations (rejecting oversized or control-char IDs rather than
            // storing attack payloads), so an extreme pattern may be rejected — also "graceful".
            assert!(registry.registered_algorithms().len() <= MAX_REGISTERED_ALGORITHMS);

            // Test decode with potentially corrupting algorithm ID
            let fragments = test_fragments();
            let result = decoder().decode(
                &format!("overflow_test_{}", i),
                &fragments,
                &algo_id,
                2000 + i as u64,
                &format!("overflow_trace_{}", i),
            );

            // Should handle without corruption or panic
            match result {
                Ok(decode_result) => {
                    if let Some(proof) = decode_result.proof {
                        // Proof structure should remain valid
                        assert!(!proof.algorithm_id.as_str().is_empty());
                        assert_eq!(proof.fragment_count, fragments.len());
                    }
                }
                Err(_) => {
                    // Errors are acceptable for extreme inputs
                }
            }
        }

        // Registry should maintain capacity limits
        assert!(registry.registered_algorithms().len() <= MAX_REGISTERED_ALGORITHMS);

        // Attempt registration beyond capacity
        for i in 0..100 {
            let overflow_algo = AlgorithmId::new(&format!("overflow_algo_{}", i));
            let _ = registry.register_algorithm(overflow_algo);
        }

        // Should not exceed maximum capacity
        assert!(registry.registered_algorithms().len() <= MAX_REGISTERED_ALGORITHMS);
    }

    #[test]
    fn negative_signature_verification_timing_attack_resistance() {
        // Check the verdict at each mutation position. Timing is measured separately.
        let fragments = test_fragments();
        // Python hashlib over the v1 length-framed output AA*32 || BB*32 || CC*32.
        let output = "34d79cd0371329661a0f6c719500ece5f0cdcfe9219520e3e85384733ab01f3a";

        // Generate multiple proofs with similar but different signatures
        let mut proofs = Vec::new();
        for i in 0..50 {
            let result = decode_with(
                &format!("timing_test_{}", i),
                &fragments,
                3000 + i,
                &format!("timing_trace_{}", i),
            );
            proofs.push(result.proof.unwrap());
        }

        // Create variations with single-bit differences in signatures
        let api = verification_api();
        let fragment_hashes = original_hashes(&fragments);

        for (i, proof) in proofs.iter().enumerate() {
            assert_eq!(
                api.verify(proof, &fragment_hashes, output),
                VerificationResult::Valid,
                "original proof {i}"
            );
            // Create near-miss signatures (single bit flips)
            assert_eq!(proof.attestation.signature.len(), 64);
            for bit_pos in 0..64 {
                let mut modified_proof = proof.clone();
                let byte_idx = bit_pos / 8;
                let bit_idx = bit_pos % 8;

                let mut sig_bytes = modified_proof.attestation.signature.into_bytes();
                sig_bytes[byte_idx] ^= 1 << bit_idx;
                modified_proof.attestation.signature =
                    String::from_utf8_lossy(&sig_bytes).into_owned();
                assert_eq!(
                    api.verify(&modified_proof, &fragment_hashes, output),
                    VerificationResult::InvalidSignature,
                    "proof {i}, bit {bit_pos}"
                );
            }

            // Test with completely wrong signatures of various lengths
            let wrong_signatures = [
                vec![],                                        // Empty signature
                vec![0x00; 32],                                // All zeros
                vec![0xFF; 32],                                // All ones
                vec![0xAA; 64],                                // Alternating pattern
                (0..256).map(|i| i as u8).collect::<Vec<_>>(), // Sequence pattern
            ];

            for wrong_sig in wrong_signatures {
                let mut wrong_proof = proof.clone();
                wrong_proof.attestation.signature =
                    String::from_utf8_lossy(&wrong_sig).into_owned();

                assert_eq!(
                    api.verify(&wrong_proof, &fragment_hashes, output),
                    VerificationResult::InvalidSignature,
                    "proof {i}, replacement of {} bytes",
                    wrong_sig.len()
                );
            }
        }
    }

    #[test]
    fn negative_fragment_hash_collision_and_preimage_resistance() {
        // Test with fragments designed to potentially cause hash collisions
        let collision_fragments = vec![
            // Identical data in different fragments
            Fragment {
                fragment_id: "collision_a".to_string(),
                data: vec![0x42; 1024],
            },
            Fragment {
                fragment_id: "collision_b".to_string(),
                data: vec![0x42; 1024], // Same data, different ID
            },
            // Length extension attack attempts
            Fragment {
                fragment_id: "length_ext_1".to_string(),
                data: b"original_message".to_vec(),
            },
            Fragment {
                fragment_id: "length_ext_2".to_string(),
                data: b"original_message\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            },
            // Birthday attack patterns
            Fragment {
                fragment_id: "birthday_1".to_string(),
                data: (0..128).map(|i| (i % 256) as u8).collect(),
            },
            Fragment {
                fragment_id: "birthday_2".to_string(),
                data: (0..128).map(|i| ((i + 128) % 256) as u8).collect(),
            },
        ];

        let result = decoder().decode(
            "collision_resistance_test",
            &collision_fragments,
            &AlgorithmId::new("simple_concat"),
            4000,
            "collision_trace",
        );

        assert!(result.is_ok());
        let decode_result = result.unwrap();
        let proof = decode_result.proof.unwrap();

        // All fragment hashes should be different despite similar data
        let mut unique_hashes = std::collections::HashSet::new();
        for hash in &proof.input_fragment_hashes {
            assert!(
                unique_hashes.insert(hash.clone()),
                "Hash collision detected: {} appears multiple times",
                hash
            );
            assert_eq!(hash.len(), 64);
            assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        }

        // Independent Python hashlib vectors for the v2 length-prefixed ID and data.
        let expected = [
            "3734c5f79f1f21b20e6c08e876819c72d6387695c363bf6e6301f27b0bee7cc2",
            "3bfdaa58b23a6fa7580c409bac5b71edb7cb7b51aa16851851fb36b0a1c910cd",
            "80842781d29e0f1bdd5f702497ee9d48f7e542bb67fcbb1f8a0920b4c0023671",
            "cc9a72a67acffb89eb0c89862d7bec529416cada576c1e26cf1a85453b2999ad",
            "d94a25cef674ccaab25bacb03b99d51246dfed8d7634e1466ab1688ad6ff5ba3",
            "e171b35febbb702222a734067eb3fa4a977dcc6841c3381935b94efb8bc4b9d7",
        ];
        assert_eq!(proof.input_fragment_hashes.len(), expected.len());
        for (i, fragment) in collision_fragments.iter().enumerate() {
            let individual_hash = hex::encode(fragment.hash());
            assert_hash_eq(&individual_hash, expected[i]);
            assert_hash_eq(&proof.input_fragment_hashes[i], expected[i]);
        }

        // Test preimage resistance by attempting to craft fragments for specific hashes
        let target_hashes = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "deadbeefcafebabe1234567890abcdef0011223344556677889900aabbccddee",
        ];

        for target in &target_hashes {
            // Try various data patterns that might produce the target hash
            let preimage_attempts = [
                target.as_bytes().to_vec(),
                hex::decode(target).unwrap_or_default(),
                target.chars().rev().collect::<String>().as_bytes().to_vec(),
                (0..64).map(|i| (i % 256) as u8).collect::<Vec<_>>(),
            ];

            for (j, data) in preimage_attempts.iter().enumerate() {
                let test_fragment = Fragment {
                    fragment_id: format!("preimage_test_{}_{}", target, j),
                    data: data.clone(),
                };

                let computed_hash = hex::encode(test_fragment.hash());

                // Extremely unlikely to match target (should be cryptographically impossible)
                assert_ne!(
                    computed_hash, *target,
                    "Potential preimage found for {}: fragment {:?}",
                    target, test_fragment
                );
            }
        }
    }

    #[test]
    fn negative_proof_serialization_deserialization_corruption_recovery() {
        // Test proof serialization/deserialization under various corruption scenarios
        let fragments = test_fragments();
        let decoded = decode_with("serialization_test", &fragments, 5000, "serial_trace");
        let original_proof = decoded.proof.unwrap();

        // Test JSON serialization corruption recovery
        let json_str = serde_json::to_string(&original_proof).unwrap();

        // Various corruption patterns to test recovery
        let corruption_patterns = [
            // Truncate JSON at different positions
            &json_str[..json_str.len() / 2],
            &json_str[..json_str.len() * 3 / 4],
            // Invalid JSON structure
            &json_str.replace("}", ""),
            &json_str.replace("\"", "'"),
            &json_str.replace(":", "="),
            // Unicode corruption
            &json_str.replace("algorithm_id", "算法_id"),
            // Null byte injection
            &format!("{}\x00{}", &json_str[..50], &json_str[50..]),
            // Binary data injection (raw control bytes — invalid unescaped inside JSON)
            &format!(
                "{}\u{0000}\u{0001}\u{0002}{}",
                &json_str[..100],
                &json_str[100..]
            ),
        ];

        for (i, corrupted_json) in corruption_patterns.iter().enumerate() {
            // Deserialization should fail gracefully
            let result: Result<RepairProof, _> = serde_json::from_str(corrupted_json);
            assert!(
                result.is_err(),
                "Corrupted JSON {} should not deserialize successfully",
                i
            );
        }

        // Start from valid JSON each time so one bad field cannot mask another.
        let pristine: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let replace_field = |field: &str, value: serde_json::Value| {
            let mut changed = pristine.clone();
            changed[field] = value;
            serde_json::from_str::<RepairProof>(&changed.to_string())
        };
        assert_eq!(
            serde_json::from_str::<RepairProof>(&json_str).unwrap(),
            original_proof
        );
        for (field, value) in [
            ("algorithm_id", serde_json::Value::Null),
            ("fragment_count", serde_json::json!("not_a_number")),
            ("timestamp_epoch_secs", serde_json::json!(-1)),
        ] {
            let error = replace_field(field, value).expect_err("invalid field type");
            assert!(error.is_data(), "unexpected error for {field}: {error}");
        }

        // fragment_count is usize. A representable but inconsistent count must
        // still fail verification, even when it passes deserialization.
        let result = replace_field("fragment_count", serde_json::json!(u64::MAX));
        if let Ok(limit) = usize::try_from(u64::MAX) {
            let changed = result.expect("u64::MAX fits this target's usize");
            assert_eq!(changed.fragment_count, limit);
            assert_eq!(
                verification_api().verify(
                    &changed,
                    &original_hashes(&fragments),
                    &output_hash_hex(&decoded.output_data),
                ),
                VerificationResult::InvalidSignature
            );
        } else {
            assert!(result.expect_err("count exceeds usize").is_data());
        }
        assert_proof_valid(&original_proof, &fragments, &decoded.output_data);
    }

    #[test]
    fn negative_concurrent_decode_operations_audit_trail_consistency() {
        // Interleave reads of the audit trail with a burst of distinct decodes.
        let mut decoder =
            ProofCarryingDecoder::new(ProofMode::Mandatory, "concurrent-test", "test-secret");

        // Prepare multiple fragment sets for concurrent operations
        let fragment_sets: Vec<Vec<Fragment>> = (0..20)
            .map(|i| {
                vec![
                    Fragment {
                        fragment_id: format!("concurrent_frag_1_{}", i),
                        data: format!("data_set_{}_part_1", i).as_bytes().to_vec(),
                    },
                    Fragment {
                        fragment_id: format!("concurrent_frag_2_{}", i),
                        data: format!("data_set_{}_part_2", i).as_bytes().to_vec(),
                    },
                ]
            })
            .collect();

        // Keep the original fragments until the whole batch has completed.
        let mut all_results = Vec::new();
        for (i, fragments) in fragment_sets.iter().enumerate() {
            let result = decoder.decode(
                &format!("concurrent_obj_{}", i),
                fragments,
                &AlgorithmId::new("simple_concat"),
                6000 + i as u64,
                &format!("concurrent_trace_{}", i),
            );

            all_results.push((i, result));

            // Interleave with audit log inspection to test consistency
            let audit_entries = decoder.audit_log();
            assert_eq!(audit_entries.len(), i + 1);

            // Audit log should maintain consistency during concurrent operations
            for entry in audit_entries {
                assert!(!entry.object_id.is_empty());
                assert!(!entry.event_code.is_empty());
                // proof_hash should be present (entry not corrupted). The audit event no
                // longer carries a timestamp field (it lives on the emitted proof).
                assert!(!entry.proof_hash.is_empty());
            }
        }

        let final_audit = decoder.audit_log();
        assert_eq!(final_audit.len(), fragment_sets.len());
        assert!(final_audit.len() <= DEFAULT_MAX_AUDIT_LOG_ENTRIES);
        let api = verification_api();
        for (i, result) in all_results {
            let decoded = result.expect("valid fragment pair");
            let proof = decoded.proof.expect("mandatory proof");
            let expected = format!("data_set_{i}_part_1data_set_{i}_part_2");
            assert_eq!(decoded.output_data, expected.as_bytes());
            let output_hash = output_hash_hex(expected.as_bytes());
            let hashes = original_hashes(&fragment_sets[i]);
            assert_eq!(proof.object_id, format!("concurrent_obj_{i}"));
            assert_eq!(proof.trace_id, format!("concurrent_trace_{i}"));
            assert_eq!(proof.timestamp_epoch_secs, 6000 + i as u64);
            assert_eq!(proof.fragment_count, 2);
            assert_eq!(proof.input_fragment_hashes.len(), 2);
            assert_eq!(
                api.verify(&proof, &hashes, &output_hash),
                VerificationResult::Valid
            );
            let neighbor = original_hashes(&fragment_sets[(i + 1) % fragment_sets.len()]);
            assert!(matches!(
                api.verify(&proof, &neighbor, &output_hash),
                VerificationResult::InvalidFragmentHash { index: 0, .. }
            ));

            let entry = &final_audit[i];
            assert_eq!(entry.event_code, REPAIR_PROOF_EMITTED);
            assert_eq!(entry.object_id, proof.object_id);
            assert_eq!(entry.trace_id, proof.trace_id);
            assert_eq!(entry.fragment_count, 2);
            assert_eq!(entry.algorithm, "simple_concat");
            assert_hash_eq(&entry.proof_hash, &output_hash);
        }
    }

    #[test]
    fn negative_memory_exhaustion_attack_mitigation_patterns() {
        // Test mitigation against various memory exhaustion attack patterns
        let mut decoder = ProofCarryingDecoder::new(
            ProofMode::Advisory, // Use advisory to see how much we can push
            "memory-stress",
            "stress-secret",
        );

        // Test 1: Massive fragment count attack
        let massive_fragments: Vec<Fragment> = (0..10_000)
            .map(|i| Fragment {
                fragment_id: format!("mem_attack_{:06}", i),
                data: vec![i as u8; 10], // Small individual size, large count
            })
            .collect();

        let result = decoder.decode(
            "massive_fragment_attack",
            &massive_fragments,
            &AlgorithmId::new("simple_concat"),
            7000,
            "massive_trace",
        );

        // Should handle gracefully (may succeed or fail, but shouldn't crash)
        match result {
            Ok(decode_result) => {
                if let Some(proof) = decode_result.proof {
                    assert_eq!(proof.fragment_count as usize, massive_fragments.len());
                    // Memory usage should be reasonable
                    assert!(proof.input_fragment_hashes.len() == massive_fragments.len());
                }
            }
            Err(_) => {
                // Acceptable to fail on extreme input
            }
        }

        // Test 2: Individual fragment size attack
        let giant_fragment = Fragment {
            fragment_id: "giant_fragment".to_string(),
            data: vec![0x42; 10_000_000], // 10MB fragment
        };

        let result = decoder.decode(
            "giant_fragment_attack",
            &[giant_fragment],
            &AlgorithmId::new("simple_concat"),
            7001,
            "giant_trace",
        );

        // Should handle large individual fragments
        match result {
            Ok(decode_result) => {
                assert!(decode_result.output_data.len() == 10_000_000);
                if let Some(proof) = decode_result.proof {
                    assert_eq!(proof.fragment_count, 1);
                }
            }
            Err(_) => {
                // May fail due to memory limits - acceptable
            }
        }

        // Test 3: Audit log memory exhaustion
        for i in 0..DEFAULT_MAX_AUDIT_LOG_ENTRIES * 2 {
            let small_fragment = Fragment {
                fragment_id: format!("audit_stress_{}", i),
                data: vec![(i % 256) as u8; 1],
            };

            let _ = decoder.decode(
                &format!("audit_obj_{}", i),
                &[small_fragment],
                &AlgorithmId::new("simple_concat"),
                8000 + i as u64,
                &format!("audit_trace_{}", i),
            );

            // Periodically check memory usage doesn't grow unbounded
            if i % 100 == 0 {
                let audit_entries = decoder.audit_log();
                assert!(
                    audit_entries.len() <= DEFAULT_MAX_AUDIT_LOG_ENTRIES,
                    "Audit log should not exceed maximum capacity"
                );
            }
        }

        // Test 4: String field length attacks
        let string_attacks = [
            "x".repeat(1_000_000),  // 1MB string
            "🚀".repeat(500_000),   // Unicode with multi-byte characters
            "\x00".repeat(100_000), // Null bytes
        ];

        for (i, attack_string) in string_attacks.iter().enumerate() {
            let attack_fragment = Fragment {
                fragment_id: attack_string.clone(),
                data: attack_string.as_bytes().to_vec(),
            };

            let result = decoder.decode(
                attack_string,
                &[attack_fragment],
                &AlgorithmId::new("simple_concat"),
                9000 + i as u64,
                attack_string,
            );

            // Should handle extreme string lengths gracefully
            match result {
                Ok(_) => {
                    // If it succeeds, verify we don't have memory leaks
                    assert!(decoder.audit_log().len() <= DEFAULT_MAX_AUDIT_LOG_ENTRIES);
                }
                Err(_) => {
                    // Acceptable to fail on extreme input
                }
            }
        }

        // Final memory consistency check
        let final_audit = decoder.audit_log();
        assert!(final_audit.len() <= DEFAULT_MAX_AUDIT_LOG_ENTRIES);

        // All remaining entries should be well-formed
        for entry in final_audit {
            assert!(!entry.event_code.is_empty());
            assert!(!entry.proof_hash.is_empty());
        }
    }

    #[test]
    fn decode_rejects_object_id_with_control_chars() {
        let mut decoder = decoder();
        let data = test_fragments();
        let id = AlgorithmId::new("simple_concat");
        let too_long = "é".repeat(MAX_OBJECT_ID_BYTES / 2 + 1);
        for bad in [
            "obj\nsecond",
            "obj\rcarriage_return",
            "obj\x1b[31mred_escape",
            "tab\there",
            "nul\0byte",
            too_long.as_str(),
        ] {
            let error = decoder.decode(bad, &data, &id, 1000, "trace").unwrap_err();
            let ProofCarryingDecodeError::ReconstructionFailed { object_id, reason } = error else {
                panic!("unexpected failure");
            };
            assert_eq!(object_id, "<invalid>");
            assert!(!reason.contains(bad));
            if bad.len() > MAX_OBJECT_ID_BYTES {
                assert!(reason.contains("maximum length"));
            } else {
                assert!(reason.contains("control characters"));
            }
            assert!(decoder.audit_log().is_empty());
        }
        let limit = "é".repeat(MAX_OBJECT_ID_BYTES / 2);
        let decoded = decoder.decode(&limit, &data, &id, 1000, "trace").unwrap();
        assert_eq!(decoded.proof.unwrap().object_id, limit);
        assert_eq!(decoder.audit_log().len(), 1);
    }

    #[test]
    fn mr_cross_algorithm_determinism_consistency() {
        let data = test_fragments();
        let mut decoder = decoder();
        for inputs in [&data[..1], &data[..]] {
            let expected: Vec<u8> = inputs.iter().flat_map(|f| f.data.iter().copied()).collect();
            let hashes = original_hashes(inputs);
            let digest = output_hash_hex(&expected);
            let mut signatures = std::collections::BTreeSet::new();
            for name in ["simple_concat", "xor_parity_2", "reed_solomon_8_4"] {
                let id = AlgorithmId::new(name);
                let first = decoder.decode("object", inputs, &id, 45, "trace").unwrap();
                assert_eq!(first.output_data, expected);
                for _ in 0..3 {
                    let again = decoder.decode("object", inputs, &id, 45, "trace").unwrap();
                    assert_eq!(again, first);
                }
                let mut proof = first.proof.unwrap();
                assert_eq!(proof.algorithm_id, id);
                assert_eq!(
                    verification_api().verify(&proof, &hashes, &digest),
                    VerificationResult::Valid
                );
                assert!(signatures.insert(proof.attestation.signature.clone()));
                proof.algorithm_id = AlgorithmId::new(if name == "simple_concat" {
                    "xor_parity_2"
                } else {
                    "simple_concat"
                });
                assert_eq!(
                    verification_api().verify(&proof, &hashes, &digest),
                    VerificationResult::InvalidSignature
                );
            }
        }
    }

    #[test]
    fn different_fragment_boundaries_and_duplicate_ids_bind_the_exact_inputs() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let digest = output_hash_hex(&bytes);
        let fragment = |data: &[u8]| Fragment {
            fragment_id: "duplicate".into(),
            data: data.to_vec(),
        };
        let single = [fragment(&bytes)];
        let reference = decode_with("binary", &single, u64::MAX, "trace")
            .proof
            .unwrap();
        let mut signatures = std::collections::BTreeSet::new();
        for cut in 0..=bytes.len() {
            let inputs = [fragment(&bytes[..cut]), fragment(&bytes[cut..])];
            let decoded = decode_with("binary", &inputs, u64::MAX, "trace");
            assert_eq!(decoded.output_data, bytes);
            let wire = serde_json::to_vec(&decoded).unwrap();
            let restored: DecodeResult = serde_json::from_slice(&wire).unwrap();
            assert_eq!(restored, decoded);
            let proof = restored.proof.unwrap();
            assert_eq!(proof.output_hash, digest);
            assert_eq!(proof.proof_id, reference.proof_id);
            assert_ne!(proof.attestation, reference.attestation);
            assert!(signatures.insert(proof.attestation.signature.clone()));
            let original = original_hashes(&inputs);
            assert_eq!(
                verification_api().verify(&proof, &original, &digest),
                VerificationResult::Valid
            );
            let mut rebound = reference.clone();
            rebound.input_fragment_hashes = original.clone();
            rebound.fragment_count = inputs.len();
            assert_eq!(
                verification_api().verify(&rebound, &original, &digest),
                VerificationResult::InvalidSignature
            );
        }
    }

    #[test]
    fn rejected_signatures_and_replayed_contexts_leave_valid_proofs_usable() {
        let data = test_fragments();
        let hashes = original_hashes(&data);
        let output = output_hash_hex(&[vec![0xaa; 32], vec![0xbb; 32], vec![0xcc; 32]].concat());
        let signed = decode_with("widget", &data, 45, "trace").proof.unwrap();
        let api = verification_api();
        let verify = |proof: &RepairProof| api.verify(proof, &hashes, &output);
        let signature = &signed.attestation.signature;
        for offset in 0..signature.len() {
            let mut changed = signed.clone();
            let nibble = u8::from_str_radix(&signature[offset..=offset], 16).unwrap();
            changed
                .attestation
                .signature
                .replace_range(offset..=offset, &format!("{:x}", nibble ^ 1));
            assert_eq!(verify(&changed), VerificationResult::InvalidSignature);
        }
        for malformed in [
            String::new(),
            signature[..63].to_string(),
            format!("{signature}0"),
            format!("{signature}\0"),
            format!("{signature}{signature}"),
            "x".repeat(4096),
        ] {
            let mut changed = signed.clone();
            changed.attestation.signature = malformed;
            assert_eq!(verify(&changed), VerificationResult::InvalidSignature);
        }
        for (object, epoch, trace) in [
            ("widget-alt", 45, "trace"),
            ("widget", u64::MAX, "trace"),
            ("widget", 45, "trace\0"),
        ] {
            let mut other = decode_with(object, &data, epoch, trace).proof.unwrap();
            assert_eq!(verify(&other), VerificationResult::Valid);
            other.attestation = signed.attestation.clone();
            assert_eq!(verify(&other), VerificationResult::InvalidSignature);
            assert_eq!(verify(&signed), VerificationResult::Valid);
        }
    }

    #[test]
    fn concurrent_verifiers_do_not_share_decisions_or_modify_the_audit_trail() {
        let data = test_fragments();
        let hashes = original_hashes(&data);
        let output = output_hash_hex(&[vec![0xaa; 32], vec![0xbb; 32], vec![0xcc; 32]].concat());
        let mut decoder = decoder();
        let proof = decoder
            .decode("item", &data, &AlgorithmId::new("simple_concat"), 1, "read")
            .unwrap()
            .proof
            .unwrap();
        let api = verification_api();
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for index in 0..4 {
                let (proof, api, hashes, output, start) = (&proof, &api, &hashes, &output, &start);
                scope.spawn(move || {
                    let mut modified = proof.clone();
                    modified.trace_id = format!("other-{index}");
                    start.wait();
                    for i in 0..32 {
                        let (input, expected) = if (index + i) % 2 == 0 {
                            (&modified, VerificationResult::InvalidSignature)
                        } else {
                            (proof, VerificationResult::Valid)
                        };
                        assert_eq!(api.verify(input, hashes, output), expected);
                    }
                });
            }
        });
        assert_eq!(decoder.audit_log().len(), 1);
        assert_eq!(decoder.audit_log()[0].proof_hash, output);
    }
}
