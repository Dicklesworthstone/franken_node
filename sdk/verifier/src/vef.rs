//! Independent verification of Ed25519 VEF receipt-window attestations.
//!
//! This verifies the proof service's signed input commitment and every receipt
//! hash's position in its Merkle tree. It does not evaluate policy predicates,
//! authenticate receipt preimages, prove guest execution, or establish freshness.
//! The caller supplies both the trusted signer and the expected input commitment;
//! neither authority is discovered from the submitted proof.
//!
//! The wire contract is defined by the product's vef/proof_service.rs. This
//! reader has no dependency on the product, engine, or proof-generation service.

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::incident_bundle::decode_evidence_json_with_limit;

pub const VEF_SERVICE_PROOF_INPUT_SCHEMA: &str = "franken-verifier/vef-service-proof-input/v1";
pub const MAX_VEF_SERVICE_PROOF_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_VEF_RECEIPTS: usize = 4096;
const SERVICE_SCHEMA: &str = "vef-proof-service-v1";
const BACKEND: &str = "ed25519_merkle_transparency_v1";
const BACKEND_VERSION: &str = "ed25519-merkle-transparency-v1";
const MAX_TEXT_BYTES: usize = 4096;
const MAX_METADATA_ENTRIES: usize = 128;
const MAX_POLICY_PREDICATES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VefServiceProofError {
    InputTooLarge,
    JsonInvalid,
    SchemaUnsupported,
    InputInvalid,
    ExpectedCommitmentInvalid,
    CommitmentMismatch,
    BackendUnsupported,
    SignerNotTrusted,
    MerkleInvalid,
    SignatureMalformed,
    SignatureInvalid,
}

impl VefServiceProofError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::JsonInvalid => "JSON_INVALID",
            Self::SchemaUnsupported => "VEF_SCHEMA_UNSUPPORTED",
            Self::InputInvalid => "VEF_INPUT_INVALID",
            Self::ExpectedCommitmentInvalid => "VEF_EXPECTED_COMMITMENT_INVALID",
            Self::CommitmentMismatch => "VEF_COMMITMENT_MISMATCH",
            Self::BackendUnsupported => "VEF_BACKEND_UNSUPPORTED",
            Self::SignerNotTrusted => "SIGNER_UNTRUSTED",
            Self::MerkleInvalid => "VEF_MERKLE_INVALID",
            Self::SignatureMalformed => "SIGNATURE_MALFORMED",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
        }
    }
}

impl fmt::Display for VefServiceProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never reflect untrusted evidence or private metadata into diagnostics.
        formatter.write_str(self.code())
    }
}

impl std::error::Error for VefServiceProofError {}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkloadTier {
    Critical,
    High,
    Standard,
    Background,
}

// Field order is part of the producer's canonical JSON commitment contract.
// Do not replace this with a serde_json::Value or alphabetically sorted object.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofInput {
    schema_version: String,
    job_id: String,
    window_id: String,
    tier: WorkloadTier,
    trace_id: String,
    receipt_start_index: u64,
    receipt_end_index: u64,
    checkpoint_id: Option<u64>,
    chain_head_hash: String,
    checkpoint_commitment_hash: Option<String>,
    policy_hash: String,
    policy_predicates: Vec<String>,
    receipt_hashes: Vec<String>,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofOutput {
    schema_version: String,
    proof_id: String,
    backend_id: String,
    backend_version: String,
    input_commitment_hash: String,
    proof_material: String,
    generated_at_millis: u64,
    verification_metadata: BTreeMap<String, String>,
    trace_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofTransport {
    schema_version: String,
    service_input: ProofInput,
    service_output: ProofOutput,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleStep {
    sibling_hash: String,
    is_left_sibling: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleInclusion {
    leaf_index: usize,
    leaf_hash: String,
    steps: Vec<MerkleStep>,
    root_hash: String,
}

/// Authenticated statements about one pinned receipt-hash window.
///
/// False scope fields are deliberate: an attestation signature is not proof
/// that the receipts describe real execution or satisfy the stated policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedVefServiceProof {
    pub input_commitment_hash: String,
    pub merkle_root: String,
    pub policy_hash: String,
    pub chain_head_hash: String,
    pub signer_public_key_hex: String,
    pub receipt_count: usize,
    pub receipt_start_index: u64,
    pub receipt_end_index: u64,
    pub generated_at_millis: u64,
    pub signature_verified: bool,
    pub receipt_inclusions_verified: bool,
    pub expected_input_matched: bool,
    pub policy_compliance_verified: bool,
    pub execution_verified: bool,
    pub freshness_verified: bool,
}

fn digest_valid(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn text_valid(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_TEXT_BYTES
}

/// Validate a commitment supplied by the verifier's caller.
///
/// # Errors
///
/// Returns an error unless the value is a canonical sha256: lowercase digest.
pub fn validate_expected_vef_commitment(value: &str) -> Result<(), VefServiceProofError> {
    if digest_valid(value) && value.bytes().all(|byte| !byte.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(VefServiceProofError::ExpectedCommitmentInvalid)
    }
}

fn validate_input(input: &ProofInput) -> Result<(), VefServiceProofError> {
    let count = input
        .receipt_end_index
        .checked_sub(input.receipt_start_index)
        .and_then(|span| span.checked_add(1))
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(VefServiceProofError::InputInvalid)?;
    if count == 0
        || count > MAX_VEF_RECEIPTS
        || input.receipt_hashes.len() != count
        || ![&input.job_id, &input.window_id, &input.trace_id]
            .into_iter()
            .all(|text| text_valid(text))
        || !digest_valid(&input.policy_hash)
        || !digest_valid(&input.chain_head_hash)
        || !input.receipt_hashes.iter().all(|hash| digest_valid(hash))
        || input
            .checkpoint_commitment_hash
            .as_ref()
            .is_some_and(|hash| !digest_valid(hash))
        || input.policy_predicates.len() > MAX_POLICY_PREDICATES
        || !input.policy_predicates.iter().all(|text| text_valid(text))
        || input.metadata.len() > MAX_METADATA_ENTRIES
        || !input
            .metadata
            .iter()
            .all(|(key, value)| text_valid(key) && value.len() <= MAX_TEXT_BYTES)
    {
        return Err(VefServiceProofError::InputInvalid);
    }
    Ok(())
}

fn input_commitment(input: &ProofInput) -> Result<String, VefServiceProofError> {
    let mut canonical = input.clone();
    canonical.policy_predicates.sort();
    canonical.policy_predicates.dedup();
    let bytes = serde_json::to_vec(&canonical).map_err(|_| VefServiceProofError::InputInvalid)?;
    Ok(hash_fields(b"proof_service_hash_v1:", &[&bytes]))
}

fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn leaf_hash(receipt: &str) -> String {
    hash_fields(b"vef_merkle_leaf_v1:", &[receipt.as_bytes()])
}

fn parent_hash(left: &str, right: &str) -> String {
    hash_fields(b"vef_merkle_node_v1:", &[left.as_bytes(), right.as_bytes()])
}

fn verify_merkle(
    receipts: &[String],
    root: &str,
    proofs: &[MerkleInclusion],
) -> Result<(), VefServiceProofError> {
    if !digest_valid(root) || proofs.len() != receipts.len() {
        return Err(VefServiceProofError::MerkleInvalid);
    }
    // Build each level once, then check the exact sibling and orientation at
    // every position. This also binds odd-leaf duplication and path depth.
    let mut levels = vec![
        receipts
            .iter()
            .map(|hash| leaf_hash(hash))
            .collect::<Vec<_>>(),
    ];
    while levels.last().is_some_and(|level| level.len() > 1) {
        let Some(level) = levels.last() else {
            return Err(VefServiceProofError::MerkleInvalid);
        };
        let next = level
            .chunks(2)
            .map(|pair| parent_hash(&pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        levels.push(next);
    }
    if levels
        .last()
        .and_then(|level| level.first())
        .map(String::as_str)
        != Some(root)
    {
        return Err(VefServiceProofError::MerkleInvalid);
    }
    for (index, proof) in proofs.iter().enumerate() {
        if proof.leaf_index != index
            || proof.leaf_hash != levels[0][index]
            || proof.root_hash != root
            || proof.steps.len() != levels.len() - 1
        {
            return Err(VefServiceProofError::MerkleInvalid);
        }
        let mut position = index;
        for (level, step) in levels.iter().zip(&proof.steps) {
            let is_right = position % 2 == 1;
            let sibling = if is_right {
                position - 1
            } else if position + 1 < level.len() {
                position + 1
            } else {
                position
            };
            if step.is_left_sibling != is_right || step.sibling_hash != level[sibling] {
                return Err(VefServiceProofError::MerkleInvalid);
            }
            position /= 2;
        }
    }
    Ok(())
}

/// Compute the commitment of an independently retained proof request.
///
/// Call this on the request you intended to submit, then retain the result as
/// the expected commitment for verification. Hashing an untrusted proof's own
/// embedded request does not establish that it is the request you intended.
///
/// # Errors
///
/// Rejects oversized, ambiguous, unsupported, or invalid proof input JSON.
pub fn vef_input_commitment(bytes: &[u8]) -> Result<String, VefServiceProofError> {
    if bytes.len() > MAX_VEF_SERVICE_PROOF_BYTES {
        return Err(VefServiceProofError::InputTooLarge);
    }
    let value = decode_evidence_json_with_limit(bytes, MAX_VEF_SERVICE_PROOF_BYTES)
        .map_err(|_| VefServiceProofError::JsonInvalid)?;
    let input: ProofInput =
        serde_json::from_value(value).map_err(|_| VefServiceProofError::JsonInvalid)?;
    if input.schema_version != SERVICE_SCHEMA {
        return Err(VefServiceProofError::SchemaUnsupported);
    }
    validate_input(&input)?;
    input_commitment(&input)
}

/// Independently authenticate a signed VEF proof-service input/output pair.
///
/// The JSON transport contains schema_version, service_input and service_output.
/// These last two fields are copied unchanged from a product VEF proof bundle.
/// The expected commitment must come from the caller's intended proof request,
/// not from the submitted output. Resource bounds and duplicate-member checks
/// apply both to the transport and its embedded Merkle proof JSON.
///
/// # Errors
///
/// Rejects unbounded/ambiguous input, unsupported hash-only backends, incorrect
/// commitments, inconsistent receipt ranges or paths, and untrusted signatures.
pub fn verify_vef_service_proof(
    bytes: &[u8],
    trusted_key: &VerifyingKey,
    expected_input_commitment: &str,
) -> Result<VerifiedVefServiceProof, VefServiceProofError> {
    validate_expected_vef_commitment(expected_input_commitment)?;
    if bytes.len() > MAX_VEF_SERVICE_PROOF_BYTES {
        return Err(VefServiceProofError::InputTooLarge);
    }
    let value = decode_evidence_json_with_limit(bytes, MAX_VEF_SERVICE_PROOF_BYTES)
        .map_err(|_| VefServiceProofError::JsonInvalid)?;
    let transport: ProofTransport =
        serde_json::from_value(value).map_err(|_| VefServiceProofError::JsonInvalid)?;
    let input = transport.service_input;
    let proof = transport.service_output;
    if transport.schema_version != VEF_SERVICE_PROOF_INPUT_SCHEMA
        || input.schema_version != SERVICE_SCHEMA
        || proof.schema_version != SERVICE_SCHEMA
    {
        return Err(VefServiceProofError::SchemaUnsupported);
    }
    if proof.backend_id != BACKEND || proof.backend_version != BACKEND_VERSION {
        return Err(VefServiceProofError::BackendUnsupported);
    }
    validate_input(&input)?;
    if !text_valid(&proof.proof_id)
        || proof.trace_id != input.trace_id
        || proof.verification_metadata.len() != 6
    {
        return Err(VefServiceProofError::InputInvalid);
    }
    let commitment = input_commitment(&input)?;
    if commitment != expected_input_commitment || proof.input_commitment_hash != commitment {
        return Err(VefServiceProofError::CommitmentMismatch);
    }
    let metadata = &proof.verification_metadata;
    let signer_hex = hex::encode(trusted_key.as_bytes());
    if metadata.get("signer_public_key_hex") != Some(&signer_hex) {
        return Err(VefServiceProofError::SignerNotTrusted);
    }
    if metadata.get("algorithm").map(String::as_str) != Some(BACKEND_VERSION)
        || metadata.get("proof_backend").map(String::as_str) != Some(BACKEND)
        || metadata.get("merkle_leaf_count") != Some(&input.receipt_hashes.len().to_string())
    {
        return Err(VefServiceProofError::InputInvalid);
    }
    let root = metadata
        .get("merkle_root")
        .ok_or(VefServiceProofError::MerkleInvalid)?;
    let paths = metadata
        .get("merkle_inclusion_proofs_json")
        .ok_or(VefServiceProofError::MerkleInvalid)?;
    let paths = decode_evidence_json_with_limit(paths.as_bytes(), MAX_VEF_SERVICE_PROOF_BYTES)
        .map_err(|_| VefServiceProofError::JsonInvalid)?;
    let inclusions: Vec<MerkleInclusion> =
        serde_json::from_value(paths).map_err(|_| VefServiceProofError::JsonInvalid)?;
    verify_merkle(&input.receipt_hashes, root, &inclusions)?;

    let signature_hex = proof
        .proof_material
        .strip_prefix("ed25519_sig:")
        .ok_or(VefServiceProofError::SignatureMalformed)?;
    let mut signature_bytes = [0_u8; 64];
    hex::decode_to_slice(signature_hex, &mut signature_bytes)
        .map_err(|_| VefServiceProofError::SignatureMalformed)?;
    let mut preimage = b"vef_ed25519_merkle_transparency_v1:".to_vec();
    for field in [
        SERVICE_SCHEMA,
        proof.proof_id.as_str(),
        commitment.as_str(),
        root.as_str(),
        input.policy_hash.as_str(),
        input.chain_head_hash.as_str(),
        input.trace_id.as_str(),
    ] {
        preimage.extend_from_slice(&(field.len() as u64).to_le_bytes());
        preimage.extend_from_slice(field.as_bytes());
    }
    preimage.extend_from_slice(&proof.generated_at_millis.to_le_bytes());
    trusted_key
        .verify_strict(&preimage, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| VefServiceProofError::SignatureInvalid)?;

    Ok(VerifiedVefServiceProof {
        input_commitment_hash: commitment,
        merkle_root: root.clone(),
        policy_hash: input.policy_hash,
        chain_head_hash: input.chain_head_hash,
        signer_public_key_hex: signer_hex,
        receipt_count: input.receipt_hashes.len(),
        receipt_start_index: input.receipt_start_index,
        receipt_end_index: input.receipt_end_index,
        generated_at_millis: proof.generated_at_millis,
        signature_verified: true,
        receipt_inclusions_verified: true,
        expected_input_matched: true,
        policy_compliance_verified: false,
        execution_verified: false,
        freshness_verified: false,
    })
}
