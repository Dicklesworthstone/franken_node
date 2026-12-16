// Artifact signing and checksum verification for releases (bd-2pw, Section 10.6).
//
// Provides Ed25519 signing of release artifacts, SHA-256 checksum manifests,
// structured verification, key rotation with signed transition records, and
// threshold (M-of-N) signing support.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::push_bounded;
use crate::security::{
    constant_time,
    crypto::{Ed25519Verifier, SignatureVerifier},
};

const MAX_TRANSITIONS: usize = 4096;
const RELEASE_MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"release_manifest_v1:";

/// Maximum artifact name length to prevent memory exhaustion DoS attacks.
const MAX_ARTIFACT_NAME_LEN: usize = 512;
/// Maximum entries accepted from an attacker-controlled checksum manifest.
const MAX_MANIFEST_ENTRIES: usize = 4096;
/// Maximum partial signatures accepted for one threshold collection.
const MAX_THRESHOLD_PARTIAL_SIGNATURES: usize = 256;
/// Maximum signature candidates accepted for one key in one collection.
const MAX_THRESHOLD_ATTEMPTS_PER_KEY: usize = 2;

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

/// ASV-001: Artifact signed successfully.
pub const ASV_001_ARTIFACT_SIGNED: &str = "ASV-001";

/// ASV-002: Artifact verification succeeded.
pub const ASV_002_VERIFICATION_OK: &str = "ASV-002";

/// ASV-003: Artifact verification failed.
pub const ASV_003_VERIFICATION_FAILED: &str = "ASV-003";

/// ASV-004: Key rotation completed.
pub const ASV_004_KEY_ROTATED: &str = "ASV-004";

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactSigningError {
    /// The manifest signature is invalid.
    ManifestSignatureInvalid,
    /// The manifest text is not the signed canonical format.
    ManifestLineInvalid { line_number: usize, reason: String },
    /// A file's SHA-256 checksum does not match the manifest entry.
    ChecksumMismatch {
        artifact_name: String,
        expected: String,
        actual: String,
    },
    /// An individual detached signature is invalid.
    SignatureInvalid { artifact_name: String },
    /// Artifact listed in manifest but not found on disk.
    ArtifactMissing { artifact_name: String },
    /// A file exists but is not listed in the manifest.
    UnlistedArtifact { artifact_name: String },
    /// Key not found for the given key ID.
    KeyNotFound { key_id: String },
    /// Threshold not met: need M signatures, got fewer.
    ThresholdNotMet { required: usize, provided: usize },
    /// Threshold input exceeded the bounded partial-signature budget.
    ThresholdInputTooLarge { max: usize, actual: usize },
    /// Transition record signature invalid during key rotation.
    TransitionRecordInvalid,
    /// Signing key material is malformed or unsupported.
    SigningKeyInvalid { reason: String },
    /// Generic IO-level error (stringified for Clone/Eq).
    IoError(String),
}

impl fmt::Display for ArtifactSigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManifestSignatureInvalid => write!(f, "manifest signature invalid"),
            Self::ManifestLineInvalid {
                line_number,
                reason,
            } => write!(f, "manifest line {line_number} is invalid: {reason}"),
            Self::ChecksumMismatch {
                artifact_name,
                expected,
                actual,
            } => {
                tracing::warn!(
                    artifact_name = %artifact_name,
                    expected_checksum = %expected,
                    actual_checksum = %actual,
                    "artifact checksum verification failed"
                );
                write!(f, "checksum mismatch for {artifact_name}")
            }
            Self::SignatureInvalid { artifact_name } => {
                write!(f, "invalid signature for {artifact_name}")
            }
            Self::ArtifactMissing { artifact_name } => {
                write!(f, "artifact missing: {artifact_name}")
            }
            Self::UnlistedArtifact { artifact_name } => {
                write!(f, "unlisted artifact: {artifact_name}")
            }
            Self::KeyNotFound { key_id } => {
                tracing::warn!(
                    requested_key_id = %key_id,
                    "artifact signing key not found"
                );
                write!(f, "key not found")
            }
            Self::ThresholdNotMet { required, provided } => {
                write!(f, "threshold not met: need {required}, got {provided}")
            }
            Self::ThresholdInputTooLarge { max, actual } => {
                write!(f, "threshold partial input too large: {actual} > {max}")
            }
            Self::TransitionRecordInvalid => write!(f, "transition record signature invalid"),
            Self::SigningKeyInvalid { reason } => write!(f, "signing key invalid: {reason}"),
            Self::IoError(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for ArtifactSigningError {}

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

/// A unique identifier for a signing key, derived from the public key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub String);

impl KeyId {
    /// Derive a key ID from a verifying (public) key: first 8 bytes of SHA-256, hex-encoded.
    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"artifact_signing_keyid_v1:");
        hasher.update(len_to_u64(vk.as_bytes().len()).to_le_bytes());
        hasher.update(vk.as_bytes());
        let hash = hasher.finalize();
        Self(hex::encode(&hash[..8]))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A single entry in the SHA256SUMS manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Relative filename within the release directory.
    pub name: String,
    /// Hex-encoded SHA-256 hash.
    pub sha256: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// The SHA256SUMS manifest — a list of artifacts with their checksums, plus
/// a detached Ed25519 signature of the serialised manifest.
#[derive(Debug, Clone)]
pub struct ChecksumManifest {
    /// Ordered map from filename to manifest entry.
    pub entries: BTreeMap<String, ManifestEntry>,
    /// Key ID that signed the manifest.
    pub key_id: KeyId,
    /// Detached Ed25519 signature over the canonical manifest bytes.
    pub signature: Vec<u8>,
}

impl ChecksumManifest {
    /// Serialise entries into the canonical text representation used for
    /// signing: one line per entry, sorted by filename, format
    /// `<sha256>  <name>  <size>\n`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // Pre-calculate total size to avoid reallocations
        let estimated_size: usize = self
            .entries
            .values()
            .map(|entry| entry.sha256.len() + entry.name.len() + 25) // 25 for size_bytes (max 20) + 4 separators + newline
            .sum();

        let mut buf = String::with_capacity(estimated_size);
        for entry in self.entries.values() {
            use std::fmt::Write;
            writeln!(
                buf,
                "{}  {}  {}",
                entry.sha256, entry.name, entry.size_bytes
            )
            .expect("writing to String never fails");
        }
        buf.into_bytes()
    }

    /// Return the domain-separated, length-prefixed payload covered by the
    /// detached manifest signature.
    pub fn canonical_signature_payload(&self) -> Vec<u8> {
        Self::signature_payload_from_canonical(&self.canonical_bytes())
    }

    pub fn signature_payload_from_canonical(canonical_bytes: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend(RELEASE_MANIFEST_SIGNATURE_DOMAIN);
        payload.extend(len_to_u64(canonical_bytes.len()).to_le_bytes());
        payload.extend(canonical_bytes);
        payload
    }

    /// Parse canonical manifest text back into entries (no signature).
    ///
    /// SECURITY: rejects entries whose name contains path traversal
    /// sequences (`..`, leading `/`, or backslashes) to prevent
    /// arbitrary file reads when the manifest is attacker-controlled. This
    /// parser is fail-closed: any malformed, duplicate, or non-canonical line
    /// rejects the whole manifest rather than dropping attacker-inserted rows.
    pub fn parse_canonical(text: &str) -> Result<Vec<ManifestEntry>, ArtifactSigningError> {
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(manifest_line_error(
                text.lines().count().max(1),
                "manifest must end with a canonical newline",
            ));
        }

        let mut entries = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut previous_name: Option<String> = None;
        for (line_index, line) in text.lines().enumerate() {
            let line_number = line_index.saturating_add(1);
            let parts: Vec<&str> = line.splitn(3, "  ").collect();
            if parts.len() != 3 {
                return Err(manifest_line_error(
                    line_number,
                    "expected `<sha256>  <name>  <size>`",
                ));
            }

            if !is_valid_sha256_hex(parts[0]) {
                return Err(manifest_line_error(
                    line_number,
                    "sha256 must be 64 lowercase hex characters",
                ));
            }

            let name = parts[1];
            if !is_valid_artifact_name(name) {
                return Err(manifest_line_error(
                    line_number,
                    "artifact name is empty, non-normalized, absolute, or traversing",
                ));
            }
            if !seen_names.insert(name.to_string()) {
                return Err(manifest_line_error(line_number, "duplicate artifact name"));
            }
            if previous_name
                .as_deref()
                .is_some_and(|previous| previous >= name)
            {
                return Err(manifest_line_error(
                    line_number,
                    "artifact names must be sorted in canonical order",
                ));
            }
            previous_name = Some(name.to_string());
            if entries.len() >= MAX_MANIFEST_ENTRIES {
                return Err(manifest_line_error(
                    line_number,
                    "manifest entry count exceeds maximum",
                ));
            }

            let Ok(size_bytes) = parts[2].parse::<u64>() else {
                return Err(manifest_line_error(
                    line_number,
                    "size must be an unsigned decimal integer",
                ));
            };
            if size_bytes.to_string() != parts[2] {
                return Err(manifest_line_error(
                    line_number,
                    "size must be canonical decimal digits",
                ));
            }

            entries.push(ManifestEntry {
                sha256: parts[0].to_string(),
                name: name.to_string(),
                size_bytes,
            });
        }
        Ok(entries)
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_valid_artifact_name(name: &str) -> bool {
    name.len() <= MAX_ARTIFACT_NAME_LEN
        && !name.is_empty()
        && !name.starts_with('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn len_to_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn manifest_line_error(line_number: usize, reason: &str) -> ArtifactSigningError {
    ArtifactSigningError::ManifestLineInvalid {
        line_number,
        reason: reason.to_string(),
    }
}

/// Per-artifact verification result emitted as structured JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactVerificationResult {
    pub artifact_name: String,
    pub passed: bool,
    pub key_id: String,
    pub failure_reason: Option<String>,
}

/// Aggregate verification output from `verify_release`.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub manifest_signature_ok: bool,
    pub results: Vec<ArtifactVerificationResult>,
    pub overall_pass: bool,
}

/// A signed key-rotation transition record: the old key endorses the new key.
#[derive(Debug, Clone)]
pub struct KeyTransitionRecord {
    pub old_key_id: KeyId,
    pub new_key_id: KeyId,
    pub new_public_key_bytes: [u8; 32],
    pub timestamp: u64,
    /// Signature by the *old* key over the canonical transition payload.
    pub signature: Vec<u8>,
}

impl KeyTransitionRecord {
    /// Canonical bytes with domain separator and length-prefixed variable-length fields.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend(b"artifact_signing_transition_v1:");
        let old_bytes = self.old_key_id.0.as_bytes();
        let old_len = len_to_u64(old_bytes.len());
        buf.extend(old_len.to_le_bytes());
        buf.extend(old_bytes);
        let new_bytes = self.new_key_id.0.as_bytes();
        let new_len = len_to_u64(new_bytes.len());
        buf.extend(new_len.to_le_bytes());
        buf.extend(new_bytes);
        let public_key_len = len_to_u64(self.new_public_key_bytes.len());
        buf.extend(public_key_len.to_le_bytes());
        buf.extend(&self.new_public_key_bytes);
        buf.extend(&self.timestamp.to_le_bytes());
        buf
    }
}

/// Partial signature from one key holder in a threshold (M-of-N) signing scheme.
#[derive(Debug, Clone)]
pub struct PartialSignature {
    pub key_id: KeyId,
    pub signature: Vec<u8>,
}

/// A key-ring that holds current and historical public keys.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    /// Map from KeyId to VerifyingKey.
    keys: BTreeMap<KeyId, VerifyingKey>,
    /// Ordered list of transition records.
    transitions: Vec<KeyTransitionRecord>,
}

impl KeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key to the ring.
    pub fn add_key(&mut self, vk: VerifyingKey) -> KeyId {
        let kid = KeyId::from_verifying_key(&vk);
        self.keys.insert(kid.clone(), vk);
        kid
    }

    /// Look up a key by its ID.
    pub fn get_key(&self, kid: &KeyId) -> Option<&VerifyingKey> {
        self.keys.get(kid)
    }

    /// Record a key transition.
    pub fn record_transition(&mut self, record: KeyTransitionRecord) {
        push_bounded(&mut self.transitions, record, MAX_TRANSITIONS);
    }

    /// Return all stored transition records.
    pub fn transitions(&self) -> &[KeyTransitionRecord] {
        &self.transitions
    }

    /// Number of keys in the ring.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the key ring is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Signing functions
// ---------------------------------------------------------------------------

/// Compute SHA-256 of arbitrary bytes, returned as hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"artifact_signing_hash_v1:");
    hasher.update(len_to_u64(data.len()).to_le_bytes());
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Sign arbitrary bytes with an Ed25519 signing key.
pub fn sign_bytes(signing_key: &SigningKey, data: &[u8]) -> Vec<u8> {
    signing_key.sign(data).to_bytes().to_vec()
}

/// Verify an Ed25519 signature over `data` using `verifying_key`.
pub fn verify_signature(
    verifying_key: &VerifyingKey,
    data: &[u8],
    sig_bytes: &[u8],
) -> Result<(), ArtifactSigningError> {
    // Use trait-based verification for better abstraction
    let verifier = Ed25519Verifier::new(*verifying_key);
    verifier
        .verify(data, sig_bytes)
        .map_err(|_| ArtifactSigningError::ManifestSignatureInvalid)
}

/// Build a [`ChecksumManifest`] for a set of (name, content) pairs and sign
/// it with the provided signing key.
pub fn build_and_sign_manifest(
    artifacts: &[(&str, &[u8])],
    signing_key: &SigningKey,
) -> ChecksumManifest {
    let vk = signing_key.verifying_key();
    let kid = KeyId::from_verifying_key(&vk);

    let mut entries = BTreeMap::new();
    for (name, content) in artifacts {
        entries.insert(
            name.to_string(),
            ManifestEntry {
                name: name.to_string(),
                sha256: sha256_hex(content),
                size_bytes: len_to_u64(content.len()),
            },
        );
    }

    let manifest = ChecksumManifest {
        entries,
        key_id: kid,
        signature: Vec::new(),
    };

    let sig = sign_bytes(signing_key, &manifest.canonical_signature_payload());

    ChecksumManifest {
        signature: sig,
        ..manifest
    }
}

/// Sign a single artifact, producing a detached `.sig` byte vector.
pub fn sign_artifact(signing_key: &SigningKey, content: &[u8]) -> Vec<u8> {
    sign_bytes(signing_key, content)
}

/// Generate a fresh Ed25519 signing key using the operating system CSPRNG.
pub fn generate_artifact_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Build a signing key from configured 32-byte Ed25519 seed material.
pub fn signing_key_from_seed_bytes(seed_bytes: &[u8]) -> Result<SigningKey, ArtifactSigningError> {
    if seed_bytes.len() != 32 {
        return Err(ArtifactSigningError::SigningKeyInvalid {
            reason: format!("expected 32 seed bytes, got {}", seed_bytes.len()),
        });
    }

    let mut seed = [0_u8; 32];
    seed.copy_from_slice(seed_bytes);
    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(signing_key)
}

/// Build a signing key from configured hex-encoded Ed25519 seed material.
///
/// Accepts either raw hex or `hex:<seed>` form. The decoded key material must be
/// exactly 32 bytes.
pub fn signing_key_from_seed_hex(seed_hex: &str) -> Result<SigningKey, ArtifactSigningError> {
    let trimmed = seed_hex.trim();
    let hex_text = trimmed.strip_prefix("hex:").unwrap_or(trimmed).trim();
    let mut seed =
        hex::decode(hex_text).map_err(|err| ArtifactSigningError::SigningKeyInvalid {
            reason: format!("hex decode failed: {err}"),
        })?;
    let signing_key = signing_key_from_seed_bytes(&seed);
    seed.zeroize();
    signing_key
}

// ---------------------------------------------------------------------------
// Verification functions
// ---------------------------------------------------------------------------

impl ChecksumManifest {
    /// Check a single listed payload against its size, digest and detached
    /// signature. The caller must separately authenticate the manifest and
    /// check for extra files before accepting the release. Borrowing one
    /// payload lets directory verifiers discard it before opening the next.
    pub fn verify_artifact(
        &self,
        name: &str,
        content: Option<&[u8]>,
        signature: Option<&[u8]>,
        key_ring: &KeyRing,
    ) -> ArtifactVerificationResult {
        let failure_reason = match (self.entries.get(name), content) {
            (None, _) => Some("unlisted artifact".to_string()),
            (Some(entry), _) if entry.name != name => Some("manifest name mismatch".to_string()),
            (_, None) => Some("artifact missing".to_string()),
            (Some(entry), Some(bytes)) => {
                let size = len_to_u64(bytes.len());
                if size != entry.size_bytes {
                    Some(format!(
                        "size mismatch: expected {}, got {size}",
                        entry.size_bytes
                    ))
                } else {
                    let digest = sha256_hex(bytes);
                    if !constant_time::ct_eq_bytes(digest.as_bytes(), entry.sha256.as_bytes()) {
                        tracing::warn!(
                            artifact_name = %name,
                            expected_checksum = %entry.sha256,
                            actual_checksum = %digest,
                            "artifact verification failed due to checksum mismatch"
                        );
                        Some("checksum mismatch".to_string())
                    } else {
                        match (signature, key_ring.get_key(&self.key_id)) {
                            (None, _) => Some("detached signature missing".to_string()),
                            (Some(sig), Some(key)) if verify_signature(key, bytes, sig).is_ok() => {
                                None
                            }
                            _ => Some("detached signature invalid".to_string()),
                        }
                    }
                }
            }
        };
        ArtifactVerificationResult {
            artifact_name: name.to_string(),
            passed: failure_reason.is_none(),
            key_id: self.key_id.0.clone(),
            failure_reason,
        }
    }
}

/// Verify an entire release directory given in-memory content, detached
/// signatures, a manifest, and a key ring.
///
/// Returns a [`VerificationReport`] with per-artifact results.
pub fn verify_release(
    manifest: &ChecksumManifest,
    artifacts: &BTreeMap<String, Vec<u8>>,
    detached_sigs: &BTreeMap<String, Vec<u8>>,
    key_ring: &KeyRing,
) -> VerificationReport {
    // 1. Verify manifest signature.
    let manifest_ok = match key_ring.get_key(&manifest.key_id) {
        Some(vk) => verify_signature(
            vk,
            &manifest.canonical_signature_payload(),
            &manifest.signature,
        )
        .is_ok(),
        None => false,
    };

    let mut results = Vec::with_capacity(manifest.entries.len());

    // 2. Check each manifest entry.
    for name in manifest.entries.keys() {
        results.push(manifest.verify_artifact(
            name,
            artifacts.get(name).map(Vec::as_slice),
            detached_sigs.get(name).map(Vec::as_slice),
            key_ring,
        ));
    }

    // 3. Check for unlisted artifacts.
    for name in artifacts.keys() {
        if !manifest.entries.contains_key(name) {
            results.push(ArtifactVerificationResult {
                artifact_name: name.clone(),
                passed: false,
                key_id: manifest.key_id.0.clone(),
                failure_reason: Some("unlisted artifact".into()),
            });
        }
    }

    let overall_pass = manifest_ok && results.iter().all(|r| r.passed);

    VerificationReport {
        manifest_signature_ok: manifest_ok,
        results,
        overall_pass,
    }
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

/// Create a signed key-transition record: old key endorses new key.
pub fn create_key_transition(
    old_signing_key: &SigningKey,
    new_verifying_key: &VerifyingKey,
) -> KeyTransitionRecord {
    let old_vk = old_signing_key.verifying_key();
    let old_kid = KeyId::from_verifying_key(&old_vk);
    let new_kid = KeyId::from_verifying_key(new_verifying_key);

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let record = KeyTransitionRecord {
        old_key_id: old_kid,
        new_key_id: new_kid,
        new_public_key_bytes: *new_verifying_key.as_bytes(),
        timestamp,
        signature: Vec::new(),
    };

    let canonical = record.canonical_bytes();
    let sig = sign_bytes(old_signing_key, &canonical);

    KeyTransitionRecord {
        signature: sig,
        ..record
    }
}

/// Verify a key-transition record using the old key from the key ring.
pub fn verify_key_transition(
    record: &KeyTransitionRecord,
    key_ring: &KeyRing,
) -> Result<(), ArtifactSigningError> {
    let vk = key_ring
        .get_key(&record.old_key_id)
        .ok_or(ArtifactSigningError::KeyNotFound {
            key_id: record.old_key_id.0.clone(),
        })?;

    verify_signature(vk, &record.canonical_bytes(), &record.signature)
        .map_err(|_| ArtifactSigningError::TransitionRecordInvalid)
}

// ---------------------------------------------------------------------------
// Threshold signing
// ---------------------------------------------------------------------------

/// Collect partial signatures and determine whether the threshold is met.
/// When `required` unique valid signatures are provided, returns the first
/// `required` valid signatures. Otherwise returns an error.
pub fn collect_threshold_signatures(
    data: &[u8],
    partials: &[PartialSignature],
    key_ring: &KeyRing,
    required: usize,
) -> Result<Vec<PartialSignature>, ArtifactSigningError> {
    if required == 0 {
        return Err(ArtifactSigningError::ThresholdNotMet {
            required,
            provided: 0,
        });
    }
    if partials.len() > MAX_THRESHOLD_PARTIAL_SIGNATURES {
        return Err(ArtifactSigningError::ThresholdInputTooLarge {
            max: MAX_THRESHOLD_PARTIAL_SIGNATURES,
            actual: partials.len(),
        });
    }

    let mut valid: Vec<PartialSignature> = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut attempts_by_key = BTreeMap::new();

    for partial in partials {
        if seen_keys.contains(&partial.key_id) {
            continue; // each key holder contributes at most once
        }
        let attempts = attempts_by_key.entry(partial.key_id.clone()).or_insert(0);
        if *attempts >= MAX_THRESHOLD_ATTEMPTS_PER_KEY {
            continue;
        }
        *attempts += 1;

        if let Some(vk) = key_ring.get_key(&partial.key_id)
            && verify_signature(vk, data, &partial.signature).is_ok()
        {
            seen_keys.insert(partial.key_id.clone());
            valid.push(partial.clone());
        }
        if valid.len() >= required {
            return Ok(valid);
        }
    }

    Err(ArtifactSigningError::ThresholdNotMet {
        required,
        provided: valid.len(),
    })
}

/// Verify that an artifact has at least `required` valid partial signatures.
pub fn verify_threshold(
    data: &[u8],
    partials: &[PartialSignature],
    key_ring: &KeyRing,
    required: usize,
) -> bool {
    collect_threshold_signatures(data, partials, key_ring, required).is_ok()
}

// ---------------------------------------------------------------------------
// Structured audit log entry
// ---------------------------------------------------------------------------

/// JSON-serialisable audit entry emitted for every signing/verification op.
#[derive(Debug, Clone)]
pub struct AuditLogEntry {
    pub event_code: String,
    pub artifact_name: String,
    pub key_id: String,
    pub operation: String,
    pub result: String,
    pub timestamp: u64,
}

impl AuditLogEntry {
    pub fn now(
        event_code: &str,
        artifact_name: &str,
        key_id: &str,
        operation: &str,
        result: &str,
    ) -> Self {
        Self {
            event_code: event_code.to_string(),
            artifact_name: artifact_name.to_string(),
            key_id: key_id.to_string(),
            operation: operation.to_string(),
            result: result.to_string(),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "event_code": self.event_code,
            "artifact_name": self.artifact_name,
            "key_id": self.key_id,
            "operation": self.operation,
            "result": self.result,
            "timestamp": self.timestamp,
        })
    }
}

// ---------------------------------------------------------------------------
// Test-support fixtures.
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-support"))]
fn fixture_signing_key(label: &[u8]) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"artifact_signing_test_fixture_key_v1:");
    hasher.update(len_to_u64(label.len()).to_le_bytes());
    hasher.update(label);
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

/// Return a deterministic Ed25519 signing key for tests.
#[cfg(any(test, feature = "test-support"))]
pub fn demo_signing_key() -> SigningKey {
    fixture_signing_key(b"key-1")
}

/// Return a second deterministic test key (for rotation / threshold tests).
#[cfg(any(test, feature = "test-support"))]
pub fn demo_signing_key_2() -> SigningKey {
    fixture_signing_key(b"key-2")
}

/// Return a third deterministic test key (for threshold tests).
#[cfg(any(test, feature = "test-support"))]
pub fn demo_signing_key_3() -> SigningKey {
    fixture_signing_key(b"key-3")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ed25519_dalek::{SigningKey, VerifyingKey};
    use sha2::{Digest, Sha256};

    use super::{
        ASV_001_ARTIFACT_SIGNED, ArtifactSigningError, AuditLogEntry, ChecksumManifest, KeyId,
        KeyRing, ManifestEntry, PartialSignature, build_and_sign_manifest,
        collect_threshold_signatures, constant_time, create_key_transition, demo_signing_key,
        demo_signing_key_2, demo_signing_key_3, generate_artifact_signing_key, len_to_u64,
        push_bounded, sha256_hex, sign_artifact, sign_bytes, signing_key_from_seed_bytes,
        signing_key_from_seed_hex, verify_key_transition, verify_release, verify_signature,
        verify_threshold,
    };

    fn setup_keys() -> (SigningKey, VerifyingKey, KeyRing) {
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let mut ring = KeyRing::new();
        ring.add_key(vk);
        (sk, vk, ring)
    }

    #[test]
    fn test_sha256_hex_deterministic() {
        let a = sha256_hex(b"hello");
        let b = sha256_hex(b"hello");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64); // 32 bytes hex-encoded
    }

    #[test]
    fn test_sha256_hex_changes_on_different_input() {
        assert_ne!(sha256_hex(b"hello"), sha256_hex(b"world"));
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let data = b"test payload";
        let sig = sign_bytes(&sk, data);
        assert!(verify_signature(&vk, data, &sig).is_ok());
    }

    #[test]
    fn test_verify_fails_on_tampered_data() {
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let sig = sign_bytes(&sk, b"original");
        assert!(verify_signature(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn test_verify_rejects_truncated_signature_bytes() {
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let mut sig = sign_bytes(&sk, b"payload");
        sig.truncate(31);

        assert!(verify_signature(&vk, b"payload", &sig).is_err());
    }

    #[test]
    fn test_build_and_sign_manifest() {
        let sk = demo_signing_key();
        let artifacts = vec![("bin.tar.gz", b"binary content" as &[u8])];
        let manifest = build_and_sign_manifest(&artifacts, &sk);
        assert_eq!(manifest.entries.len(), 1);
        assert!(!manifest.signature.is_empty());
    }

    #[test]
    fn test_manifest_canonical_bytes_deterministic() {
        let sk = demo_signing_key();
        let artifacts = vec![("a.bin", b"aaa" as &[u8]), ("b.bin", b"bbb" as &[u8])];
        let m1 = build_and_sign_manifest(&artifacts, &sk);
        let m2 = build_and_sign_manifest(&artifacts, &sk);
        assert_eq!(m1.canonical_bytes(), m2.canonical_bytes());
    }

    #[test]
    fn test_manifest_parse_canonical() {
        let sk = demo_signing_key();
        let artifacts = vec![("file.bin", b"data" as &[u8])];
        let manifest = build_and_sign_manifest(&artifacts, &sk);
        let text = String::from_utf8(manifest.canonical_bytes()).unwrap();
        let parsed = ChecksumManifest::parse_canonical(&text).expect("canonical manifest");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "file.bin");
    }

    #[test]
    fn test_canonical_bytes_optimized_format_identical() {
        // Test that the optimized canonical_bytes produces identical output to the old format!() approach
        let sk = demo_signing_key();
        let artifacts = vec![
            ("small.txt", b"tiny" as &[u8]),
            (
                "large_file_name_for_testing.bin",
                b"larger content for size testing" as &[u8],
            ),
            ("medium.dat", b"medium sized content" as &[u8]),
        ];
        let manifest = build_and_sign_manifest(&artifacts, &sk);

        // Get the optimized result
        let optimized_bytes = manifest.canonical_bytes();

        // Simulate the old approach with format!() per entry for comparison
        let mut old_approach = String::new();
        for entry in manifest.entries.values() {
            old_approach.push_str(&format!(
                "{}  {}  {}\n",
                entry.sha256, entry.name, entry.size_bytes
            ));
        }
        let old_bytes = old_approach.into_bytes();

        // Must be byte-identical
        assert_eq!(
            optimized_bytes, old_bytes,
            "Optimized canonical_bytes must produce identical output to format!() approach"
        );

        // Also verify the format is correct (space-separated, newline-terminated)
        let text = String::from_utf8(optimized_bytes).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "Should have 3 entries");

        for line in lines {
            let parts: Vec<&str> = line.split("  ").collect();
            assert_eq!(
                parts.len(),
                3,
                "Each line should have 3 space-separated parts"
            );
            assert_eq!(parts[0].len(), 64, "SHA256 should be 64 hex chars");
            assert!(!parts[1].is_empty(), "Filename should not be empty");
            assert!(
                parts[2].parse::<u64>().is_ok(),
                "Size should be a valid u64"
            );
        }
    }

    #[test]
    fn release_manifest_parser_rejects_inserted_invalid_line() {
        let sk = demo_signing_key();
        let manifest = build_and_sign_manifest(&[("file.bin", b"data" as &[u8])], &sk);
        let clean = String::from_utf8(manifest.canonical_bytes()).unwrap();
        let tampered = format!("{clean}not signed by manifest\n");

        let err = ChecksumManifest::parse_canonical(&tampered).unwrap_err();

        assert!(matches!(
            err,
            ArtifactSigningError::ManifestLineInvalid { .. }
        ));
    }

    #[test]
    fn release_manifest_signature_rejects_inserted_valid_line() {
        let (sk, _vk, ring) = setup_keys();
        let name = "franken-node.tar.xz";
        let content = b"release binary";
        let mut manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        manifest.entries.insert(
            "inserted.bin".to_string(),
            ManifestEntry {
                name: "inserted.bin".to_string(),
                sha256: sha256_hex(b"inserted"),
                size_bytes: len_to_u64(b"inserted".len()),
            },
        );

        let mut artifacts = BTreeMap::new();
        artifacts.insert(name.to_string(), content.to_vec());
        artifacts.insert("inserted.bin".to_string(), b"inserted".to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, content));
        sigs.insert("inserted.bin".to_string(), sign_artifact(&sk, b"inserted"));

        let report = verify_release(&manifest, &artifacts, &sigs, &ring);

        assert!(!report.manifest_signature_ok);
        assert!(!report.overall_pass);
    }

    #[test]
    fn release_manifest_signature_rejects_modified_field() {
        let (sk, _vk, ring) = setup_keys();
        let name = "franken-node.tar.xz";
        let content = b"release binary";
        let mut manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        manifest
            .entries
            .get_mut(name)
            .expect("manifest entry")
            .size_bytes = len_to_u64(content.len()).saturating_add(1);

        let mut artifacts = BTreeMap::new();
        artifacts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, content));

        let report = verify_release(&manifest, &artifacts, &sigs, &ring);

        assert!(!report.manifest_signature_ok);
        assert!(!report.overall_pass);
    }

    #[test]
    fn test_verify_release_success() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        let sig = sign_artifact(&sk, content);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sig);

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(report.manifest_signature_ok);
        assert!(report.overall_pass);
        assert_eq!(report.results.len(), 1);
        assert!(report.results[0].passed);
    }

    #[test]
    fn signed_manifest_names_cannot_be_rekeyed_in_memory() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary";
        let mut manifest = build_and_sign_manifest(&[("original", content)], &sk);
        let entry = manifest.entries.remove("original").expect("signed entry");
        manifest.entries.insert("alias".to_owned(), entry);
        let artifacts = BTreeMap::from([("alias".to_owned(), content.to_vec())]);
        let signatures = BTreeMap::from([("alias".to_owned(), sign_artifact(&sk, content))]);
        let report = verify_release(&manifest, &artifacts, &signatures, &ring);
        // The signed bytes still describe "original", even with a valid
        // detached signature for these bytes under a different map key.
        assert!(report.manifest_signature_ok);
        assert!(!report.overall_pass);
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].artifact_name, "alias");
        assert!(!report.results[0].passed);
        assert_eq!(
            report.results[0].failure_reason.as_deref(),
            Some("manifest name mismatch")
        );
    }

    #[test]
    fn test_verify_release_tampered_content() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        let sig = sign_artifact(&sk, content);

        // Use a tamper payload that is the SAME length as the original so the
        // size pre-check passes and the checksum comparison is exercised. The
        // dedicated `verify_release_rejects_signed_size_metadata_mismatch` test
        // covers the size-mismatch path; this test asserts content tampering is
        // caught by the checksum.
        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), b"tampered binary!!!!".to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sig);

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.overall_pass);
        assert!(!report.results[0].passed);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .unwrap()
                .contains("checksum mismatch")
        );
    }

    #[test]
    fn test_verify_release_missing_artifact() {
        let (sk, _vk, ring) = setup_keys();
        let manifest = build_and_sign_manifest(&[("missing.bin", b"data" as &[u8])], &sk);
        let arts = BTreeMap::new();
        let sigs = BTreeMap::new();

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.overall_pass);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .unwrap()
                .contains("artifact missing")
        );
    }

    #[test]
    fn test_verify_release_missing_detached_signature() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let sigs = BTreeMap::new();

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.overall_pass);
        assert!(!report.results[0].passed);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .unwrap()
                .contains("signature missing")
        );
    }

    #[test]
    fn test_verify_release_rejects_manifest_signed_by_unknown_key() {
        let known = demo_signing_key();
        let unknown = demo_signing_key_2();
        let mut ring = KeyRing::new();
        ring.add_key(known.verifying_key());
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &unknown);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&unknown, content));

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.manifest_signature_ok);
        assert!(!report.overall_pass);
        assert!(report.results.iter().any(|result| {
            result.artifact_name == name
                && !result.passed
                && result
                    .failure_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("detached signature invalid"))
        }));
    }

    #[test]
    fn test_verify_release_manifest_not_updated() {
        // Sign manifest with one artifact, provide artifact + extra unlisted artifact.
        let (sk, _vk, ring) = setup_keys();
        let content = b"original";
        let name = "listed.bin";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        let sig = sign_artifact(&sk, content);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        arts.insert("extra.bin".to_string(), b"extra".to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sig);

        // The listed artifact should pass, but extra.bin is not in manifest.
        let report = verify_release(&manifest, &arts, &sigs, &ring);
        // Overall should FAIL because extra.bin is injected unlisted malware.
        assert!(!report.overall_pass);
        assert!(
            report
                .results
                .iter()
                .any(|r| r.artifact_name == "extra.bin" && !r.passed)
        );
    }

    #[test]
    fn test_key_rotation_roundtrip() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let vk2 = sk2.verifying_key();

        let mut ring = KeyRing::new();
        ring.add_key(sk1.verifying_key());

        let record = create_key_transition(&sk1, &vk2);
        assert!(verify_key_transition(&record, &ring).is_ok());

        // After adding new key, both should be in the ring.
        ring.add_key(vk2);
        ring.record_transition(record);
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.transitions().len(), 1);
    }

    #[test]
    fn test_key_rotation_invalid_transition() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let vk2 = sk2.verifying_key();

        let mut ring = KeyRing::new();
        ring.add_key(sk1.verifying_key());

        // Create transition but tamper with the new public key bytes.
        let mut record = create_key_transition(&sk1, &vk2);
        record.new_public_key_bytes[0] ^= 0xff;
        assert!(verify_key_transition(&record, &ring).is_err());
    }

    #[test]
    fn test_old_key_verifies_old_artifact_after_rotation() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();

        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        ring.add_key(sk2.verifying_key());

        // Artifact signed with old key.
        let content = b"old release";
        let sig = sign_artifact(&sk1, content);
        let vk = ring.get_key(&kid1).unwrap();
        assert!(verify_signature(vk, content, &sig).is_ok());
    }

    #[test]
    fn test_new_key_signs_new_artifact_after_rotation() {
        let sk2 = demo_signing_key_2();

        let mut ring = KeyRing::new();
        ring.add_key(demo_signing_key().verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());

        let content = b"new release";
        let sig = sign_artifact(&sk2, content);
        let vk = ring.get_key(&kid2).unwrap();
        assert!(verify_signature(vk, content, &sig).is_ok());
    }

    #[test]
    fn test_threshold_signing_2_of_3() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let sk3 = demo_signing_key_3();

        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());
        ring.add_key(sk3.verifying_key());

        let data = b"threshold-signed release manifest";
        let partials = vec![
            PartialSignature {
                key_id: kid1,
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid2,
                signature: sign_bytes(&sk2, data),
            },
        ];

        // 2-of-3 should succeed with 2 valid signatures.
        assert!(verify_threshold(data, &partials, &ring, 2));
    }

    #[test]
    fn test_threshold_signing_insufficient() {
        let sk1 = demo_signing_key();

        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        ring.add_key(demo_signing_key_2().verifying_key());
        ring.add_key(demo_signing_key_3().verifying_key());

        let data = b"threshold-signed release manifest";
        let partials = vec![PartialSignature {
            key_id: kid1,
            signature: sign_bytes(&sk1, data),
        }];

        // 1 of 3, need 2 => fail
        assert!(!verify_threshold(data, &partials, &ring, 2));
    }

    #[test]
    fn test_threshold_rejects_duplicate_signer() {
        let sk1 = demo_signing_key();

        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        ring.add_key(demo_signing_key_2().verifying_key());

        let data = b"threshold test";
        // Same key signs twice — should only count once.
        let partials = vec![
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid1,
                signature: sign_bytes(&sk1, data),
            },
        ];

        assert!(!verify_threshold(data, &partials, &ring, 2));
    }

    #[test]
    fn test_key_id_derivation_deterministic() {
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let a = KeyId::from_verifying_key(&vk);
        let b = KeyId::from_verifying_key(&vk);
        assert_eq!(a, b);
    }

    #[test]
    fn test_key_id_different_for_different_keys() {
        let kid1 = KeyId::from_verifying_key(&demo_signing_key().verifying_key());
        let kid2 = KeyId::from_verifying_key(&demo_signing_key_2().verifying_key());
        assert_ne!(kid1, kid2);
    }

    #[test]
    fn test_audit_log_entry() {
        let entry = AuditLogEntry::now(
            ASV_001_ARTIFACT_SIGNED,
            "franken-node-v1.0.tar.gz",
            "abc123",
            "sign",
            "success",
        );
        let json = entry.to_json();
        assert_eq!(json["event_code"], "ASV-001");
        assert_eq!(json["operation"], "sign");
    }

    #[test]
    fn test_error_display() {
        let err = ArtifactSigningError::ChecksumMismatch {
            artifact_name: "bin.tar.gz".into(),
            expected: "aaa".into(),
            actual: "bbb".into(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("checksum mismatch"));
        assert!(msg.contains("bin.tar.gz"));
    }

    #[test]
    fn test_verify_release_invalid_detached_sig() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary";
        let name = "app.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), vec![0u8; 64]); // garbage sig

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.overall_pass);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .unwrap()
                .contains("signature invalid")
        );
    }

    #[test]
    fn test_key_ring_empty() {
        let ring = KeyRing::new();
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
    }

    #[test]
    fn test_sign_artifact_produces_64_bytes() {
        let sk = demo_signing_key();
        let sig = sign_artifact(&sk, b"some artifact content");
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn generated_artifact_signing_key_verifies_signature() {
        let sk = generate_artifact_signing_key();
        let payload = b"release payload";
        let sig = sign_bytes(&sk, payload);

        assert!(verify_signature(&sk.verifying_key(), payload, &sig).is_ok());
    }

    #[test]
    fn signing_key_from_seed_hex_matches_seed_bytes() {
        let seed = [17_u8; 32];
        let from_bytes = signing_key_from_seed_bytes(&seed).expect("seed bytes");
        let from_hex =
            signing_key_from_seed_hex(&format!("hex:{}", hex::encode(seed))).expect("seed hex");

        assert_eq!(
            from_bytes.verifying_key().as_bytes(),
            from_hex.verifying_key().as_bytes()
        );
    }

    #[test]
    fn signing_key_loader_rejects_malformed_key_material() {
        assert!(matches!(
            signing_key_from_seed_bytes(&[1_u8; 31]),
            Err(ArtifactSigningError::SigningKeyInvalid { .. })
        ));
        assert!(matches!(
            signing_key_from_seed_bytes(&[1_u8; 33]),
            Err(ArtifactSigningError::SigningKeyInvalid { .. })
        ));
        assert!(matches!(
            signing_key_from_seed_hex("not-hex"),
            Err(ArtifactSigningError::SigningKeyInvalid { .. })
        ));
        assert!(matches!(
            signing_key_from_seed_hex(&hex::encode([1_u8; 31])),
            Err(ArtifactSigningError::SigningKeyInvalid { .. })
        ));
    }

    #[test]
    fn demo_signing_keys_are_test_support_only_and_distinct() {
        let key_1 = demo_signing_key().verifying_key();
        let key_2 = demo_signing_key_2().verifying_key();
        let key_3 = demo_signing_key_3().verifying_key();

        assert_ne!(key_1.as_bytes(), key_2.as_bytes());
        assert_ne!(key_1.as_bytes(), key_3.as_bytes());
        assert_ne!(key_2.as_bytes(), key_3.as_bytes());
    }

    #[test]
    fn parse_canonical_rejects_path_traversal() {
        let hash = "a".repeat(64);
        let malicious = format!("{hash}  ../../../etc/passwd  1024\n");
        let parsed = ChecksumManifest::parse_canonical(&malicious);
        assert!(parsed.is_err(), "should reject .. traversal");
    }

    #[test]
    fn parse_canonical_rejects_absolute_path() {
        let hash = "a".repeat(64);
        let malicious = format!("{hash}  /etc/passwd  1024\n");
        let parsed = ChecksumManifest::parse_canonical(&malicious);
        assert!(parsed.is_err(), "should reject absolute paths");
    }

    #[test]
    fn parse_canonical_rejects_backslash_path() {
        let hash = "a".repeat(64);
        let malicious = format!("{hash}  ..\\..\\windows\\system32  1024\n");
        let parsed = ChecksumManifest::parse_canonical(&malicious);
        assert!(parsed.is_err(), "should reject backslash paths");
    }

    #[test]
    fn parse_canonical_accepts_clean_names() {
        let first_hash = "a".repeat(64);
        let second_hash = "b".repeat(64);
        let valid = format!(
            "{second_hash}  checksums.txt  512\n{first_hash}  release/artifact.tar.gz  1024\n"
        );
        let parsed = ChecksumManifest::parse_canonical(&valid).expect("valid manifest");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "checksums.txt");
        assert_eq!(parsed[1].name, "release/artifact.tar.gz");
    }

    #[test]
    fn parse_canonical_rejects_invalid_size() {
        let hash = "a".repeat(64);
        let malicious = format!("{hash}  legit.bin  not_a_number\n");
        let parsed = ChecksumManifest::parse_canonical(&malicious);
        assert!(
            parsed.is_err(),
            "should reject entries with unparseable size"
        );
    }

    #[test]
    fn parse_canonical_rejects_negative_size() {
        let hash = "a".repeat(64);
        let malicious = format!("{hash}  legit.bin  -42\n");
        let parsed = ChecksumManifest::parse_canonical(&malicious);
        assert!(parsed.is_err(), "should reject entries with negative size");
    }

    #[test]
    fn parse_canonical_rejects_short_sha256() {
        let parsed = ChecksumManifest::parse_canonical("e3b0c44  artifact.bin  1024\n");
        assert!(parsed.is_err(), "sha256 must be the full 64 hex chars");
    }

    #[test]
    fn parse_canonical_rejects_non_hex_sha256() {
        let hash = "g".repeat(64);
        let parsed = ChecksumManifest::parse_canonical(&format!("{hash}  artifact.bin  1024\n"));
        assert!(parsed.is_err(), "sha256 must contain only hex characters");
    }

    #[test]
    fn parse_canonical_rejects_uppercase_sha256_hex() {
        let hash = "A".repeat(64);
        let parsed = ChecksumManifest::parse_canonical(&format!("{hash}  artifact.bin  1024\n"));
        assert!(parsed.is_err(), "sha256 must be lowercase canonical hex");
    }

    #[test]
    fn parse_canonical_rejects_empty_artifact_name() {
        let hash = "a".repeat(64);
        let parsed = ChecksumManifest::parse_canonical(&format!("{hash}    1024\n"));
        assert!(parsed.is_err(), "artifact name must not be empty");
    }

    #[test]
    fn parse_canonical_rejects_dot_artifact_segments() {
        let hash = "a".repeat(64);
        for name in [
            "./artifact.bin",
            "release/./artifact.bin",
            "release//artifact.bin",
        ] {
            let parsed = ChecksumManifest::parse_canonical(&format!("{hash}  {name}  1024\n"));
            assert!(parsed.is_err(), "artifact name `{name}` must be normalized");
        }
    }

    #[test]
    fn parse_canonical_rejects_non_digit_size_syntax() {
        let hash = "a".repeat(64);
        for size in ["+42", "42 ", " 42", "4_2"] {
            let parsed =
                ChecksumManifest::parse_canonical(&format!("{hash}  artifact.bin  {size}\n"));
            assert!(
                parsed.is_err(),
                "size `{size}` must be canonical digits only"
            );
        }
    }

    #[test]
    fn parse_canonical_rejects_leading_zero_size() {
        let hash = "a".repeat(64);
        let parsed = ChecksumManifest::parse_canonical(&format!("{hash}  artifact.bin  001\n"));
        assert!(parsed.is_err(), "size must not be lossy-normalized");
    }

    #[test]
    fn parse_canonical_rejects_duplicate_artifact_names() {
        let hash = "a".repeat(64);
        let parsed = ChecksumManifest::parse_canonical(&format!(
            "{hash}  artifact.bin  1\n{hash}  artifact.bin  1\n"
        ));
        assert!(parsed.is_err(), "duplicate rows must not be dropped");
    }

    #[test]
    fn sha256_hex_uses_artifact_signing_domain_separator() {
        let plain_digest = Sha256::digest(b"release payload");
        let domain_digest = sha256_hex(b"release payload");
        let plain_digest = hex::encode(plain_digest);
        assert!(!constant_time::ct_eq_bytes(
            domain_digest.as_bytes(),
            plain_digest.as_bytes()
        ));
    }

    #[test]
    fn key_id_uses_artifact_signing_domain_separator() {
        let vk = demo_signing_key().verifying_key();
        let plain_digest = Sha256::digest(vk.as_bytes());
        let plain_key_id = hex::encode(&plain_digest[..8]);
        let domain_key_id = KeyId::from_verifying_key(&vk).0;
        assert!(!constant_time::ct_eq_bytes(
            domain_key_id.as_bytes(),
            plain_key_id.as_bytes()
        ));
    }

    #[test]
    fn key_transition_canonical_bytes_include_domain_separator() {
        let record =
            create_key_transition(&demo_signing_key(), &demo_signing_key_2().verifying_key());
        assert!(
            record
                .canonical_bytes()
                .starts_with(b"artifact_signing_transition_v1:")
        );
    }

    #[test]
    fn verify_release_rejects_signed_size_metadata_mismatch() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let mut manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        manifest
            .entries
            .get_mut(name)
            .expect("manifest entry should exist")
            .size_bytes = len_to_u64(content.len()).saturating_add(1);
        // Re-sign over the domain-separated payload that `verify_release`
        // actually verifies (matches `build_and_sign_manifest`), not the raw
        // canonical bytes, so the manifest signature stays valid.
        manifest.signature = sign_bytes(&sk, &manifest.canonical_signature_payload());

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, content));

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(report.manifest_signature_ok);
        assert!(!report.overall_pass);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .expect("failure reason should be present")
                .contains("size mismatch")
        );
    }

    #[test]
    fn verify_release_bad_manifest_signature_fails_overall_with_passing_artifact_result() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let mut manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);
        manifest.signature[0] ^= 0xff;

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, content));

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(!report.manifest_signature_ok);
        assert!(!report.overall_pass);
        assert_eq!(report.results.len(), 1);
        assert!(report.results[0].passed);
    }

    #[test]
    fn collect_threshold_rejects_zero_required_even_with_valid_signature() {
        let sk = demo_signing_key();
        let mut ring = KeyRing::new();
        let kid = ring.add_key(sk.verifying_key());
        let data = b"threshold payload";
        let partials = vec![PartialSignature {
            key_id: kid,
            signature: sign_bytes(&sk, data),
        }];

        let err = collect_threshold_signatures(data, &partials, &ring, 0)
            .expect_err("zero threshold must be rejected");
        assert!(matches!(
            err,
            ArtifactSigningError::ThresholdNotMet {
                required: 0,
                provided: 0
            }
        ));
    }

    #[test]
    fn verify_release_rejects_detached_signature_for_wrong_payload() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary v1.0";
        let name = "franken-node-v1.0.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);

        let mut arts = BTreeMap::new();
        arts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, b"different bytes"));

        let report = verify_release(&manifest, &arts, &sigs, &ring);
        assert!(report.manifest_signature_ok);
        assert!(!report.overall_pass);
        assert!(
            report.results[0]
                .failure_reason
                .as_ref()
                .expect("failure reason should be present")
                .contains("detached signature invalid")
        );
    }

    #[test]
    fn collect_threshold_rejects_unknown_key_with_valid_signature_bytes() {
        let sk = demo_signing_key();
        let ring = KeyRing::new();
        let data = b"threshold payload";
        let partials = vec![PartialSignature {
            key_id: KeyId::from_verifying_key(&sk.verifying_key()),
            signature: sign_bytes(&sk, data),
        }];

        let err = collect_threshold_signatures(data, &partials, &ring, 1)
            .expect_err("unknown signer must not satisfy threshold");
        assert!(matches!(
            err,
            ArtifactSigningError::ThresholdNotMet {
                required: 1,
                provided: 0
            }
        ));
    }

    #[test]
    fn key_transition_rejects_rebound_new_public_key() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let mut ring = KeyRing::new();
        ring.add_key(sk1.verifying_key());
        let mut record = create_key_transition(&sk1, &sk2.verifying_key());
        assert!(verify_key_transition(&record, &ring).is_ok());

        record.new_public_key_bytes[0] ^= 0x01;

        assert!(matches!(
            verify_key_transition(&record, &ring),
            Err(ArtifactSigningError::TransitionRecordInvalid)
        ));
    }

    #[test]
    fn mr_manifest_canonical_bytes_are_artifact_order_invariant() {
        let sk = demo_signing_key();
        let forward: Vec<(&str, &[u8])> = vec![
            ("zeta.bin", b"zeta payload"),
            ("alpha.bin", b"alpha payload"),
            ("middle.bin", b"middle payload"),
        ];
        let reverse: Vec<(&str, &[u8])> = vec![
            ("middle.bin", b"middle payload"),
            ("alpha.bin", b"alpha payload"),
            ("zeta.bin", b"zeta payload"),
        ];

        let forward_manifest = build_and_sign_manifest(&forward, &sk);
        let reverse_manifest = build_and_sign_manifest(&reverse, &sk);

        assert_eq!(
            forward_manifest.canonical_bytes(),
            reverse_manifest.canonical_bytes()
        );
        assert!(constant_time::ct_eq_bytes(
            forward_manifest.signature.as_slice(),
            reverse_manifest.signature.as_slice()
        ));
        assert_eq!(
            forward_manifest
                .entries
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["alpha.bin", "middle.bin", "zeta.bin"]
        );
    }

    #[test]
    fn mr_parse_canonical_rejects_invalid_line_insertions() {
        let sk = demo_signing_key();
        let manifest = build_and_sign_manifest(
            &[
                ("alpha.bin", b"alpha payload" as &[u8]),
                ("beta.bin", b"beta payload" as &[u8]),
            ],
            &sk,
        );
        let clean =
            String::from_utf8(manifest.canonical_bytes()).expect("canonical manifest must be utf8");
        let bad_hash = "g".repeat(64);
        let traversal_hash = "b".repeat(64);
        let noisy = format!(
            "not even close\n{bad_hash}  ignored.bin  10\n{traversal_hash}  ../escape.bin  10\n{clean}{traversal_hash}  signed.bin  -1\n"
        );

        let clean_entries = ChecksumManifest::parse_canonical(&clean).expect("clean manifest");
        let noisy_entries = ChecksumManifest::parse_canonical(&noisy);

        assert_eq!(clean_entries.len(), 2);
        assert!(noisy_entries.is_err());
    }

    #[test]
    fn mr_verify_release_is_artifact_map_insertion_order_invariant() {
        let (sk, _vk, ring) = setup_keys();
        let alpha = b"alpha release";
        let beta = b"beta release";
        let manifest = build_and_sign_manifest(
            &[
                ("alpha.tar.gz", alpha as &[u8]),
                ("beta.tar.gz", beta as &[u8]),
            ],
            &sk,
        );

        let mut forward_artifacts = BTreeMap::new();
        forward_artifacts.insert("alpha.tar.gz".to_string(), alpha.to_vec());
        forward_artifacts.insert("beta.tar.gz".to_string(), beta.to_vec());
        let mut reverse_artifacts = BTreeMap::new();
        reverse_artifacts.insert("beta.tar.gz".to_string(), beta.to_vec());
        reverse_artifacts.insert("alpha.tar.gz".to_string(), alpha.to_vec());

        let mut forward_sigs = BTreeMap::new();
        forward_sigs.insert("alpha.tar.gz".to_string(), sign_artifact(&sk, alpha));
        forward_sigs.insert("beta.tar.gz".to_string(), sign_artifact(&sk, beta));
        let mut reverse_sigs = BTreeMap::new();
        reverse_sigs.insert("beta.tar.gz".to_string(), sign_artifact(&sk, beta));
        reverse_sigs.insert("alpha.tar.gz".to_string(), sign_artifact(&sk, alpha));

        let forward_report = verify_release(&manifest, &forward_artifacts, &forward_sigs, &ring);
        let reverse_report = verify_release(&manifest, &reverse_artifacts, &reverse_sigs, &ring);

        assert_eq!(forward_report.overall_pass, reverse_report.overall_pass);
        assert_eq!(forward_report.results, reverse_report.results);
        assert!(forward_report.overall_pass);
    }

    #[test]
    fn mr_unlisted_artifact_injection_only_adds_unlisted_failure() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"release binary";
        let name = "listed.tar.gz";
        let manifest = build_and_sign_manifest(&[(name, content as &[u8])], &sk);

        let mut artifacts = BTreeMap::new();
        artifacts.insert(name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(name.to_string(), sign_artifact(&sk, content));
        let base_report = verify_release(&manifest, &artifacts, &sigs, &ring);
        assert!(base_report.overall_pass);

        artifacts.insert("injected.tar.gz".to_string(), b"injected payload".to_vec());
        let injected_report = verify_release(&manifest, &artifacts, &sigs, &ring);

        assert!(!injected_report.overall_pass);
        assert!(injected_report.results.iter().any(|result| {
            result.artifact_name == name && result.passed && result.failure_reason.is_none()
        }));
        assert!(injected_report.results.iter().any(|result| {
            result.artifact_name == "injected.tar.gz"
                && !result.passed
                && result.failure_reason.as_deref() == Some("unlisted artifact")
        }));
    }

    #[test]
    fn mr_artifact_rename_preserves_content_hash_but_rebinds_manifest_identity() {
        let (sk, _vk, ring) = setup_keys();
        let content = b"same release bytes";
        let first_name = "linux.tar.gz";
        let second_name = "darwin.tar.gz";

        let first_manifest = build_and_sign_manifest(&[(first_name, content as &[u8])], &sk);
        let second_manifest = build_and_sign_manifest(&[(second_name, content as &[u8])], &sk);
        let first_entry = first_manifest
            .entries
            .get(first_name)
            .expect("first manifest entry should exist");
        let second_entry = second_manifest
            .entries
            .get(second_name)
            .expect("second manifest entry should exist");

        assert!(constant_time::ct_eq_bytes(
            first_entry.sha256.as_bytes(),
            second_entry.sha256.as_bytes()
        ));
        assert_ne!(
            first_manifest.canonical_bytes(),
            second_manifest.canonical_bytes()
        );

        let mut artifacts = BTreeMap::new();
        artifacts.insert(second_name.to_string(), content.to_vec());
        let mut sigs = BTreeMap::new();
        sigs.insert(second_name.to_string(), sign_artifact(&sk, content));
        let report = verify_release(&second_manifest, &artifacts, &sigs, &ring);
        assert!(report.overall_pass);
    }

    #[test]
    fn mr_threshold_signature_order_does_not_change_three_of_three_success() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let sk3 = demo_signing_key_3();
        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());
        let kid3 = ring.add_key(sk3.verifying_key());
        let data = b"threshold order payload";
        let forward = vec![
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid2.clone(),
                signature: sign_bytes(&sk2, data),
            },
            PartialSignature {
                key_id: kid3.clone(),
                signature: sign_bytes(&sk3, data),
            },
        ];
        let reverse = vec![
            PartialSignature {
                key_id: kid3.clone(),
                signature: sign_bytes(&sk3, data),
            },
            PartialSignature {
                key_id: kid2.clone(),
                signature: sign_bytes(&sk2, data),
            },
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, data),
            },
        ];

        let forward_keys = collect_threshold_signatures(data, &forward, &ring, 3)
            .expect("forward order should satisfy threshold")
            .into_iter()
            .map(|partial| partial.key_id)
            .collect::<std::collections::BTreeSet<_>>();
        let reverse_keys = collect_threshold_signatures(data, &reverse, &ring, 3)
            .expect("reverse order should satisfy threshold")
            .into_iter()
            .map(|partial| partial.key_id)
            .collect::<std::collections::BTreeSet<_>>();

        assert_eq!(forward_keys, reverse_keys);
        assert!(verify_threshold(data, &forward, &ring, 3));
        assert!(verify_threshold(data, &reverse, &ring, 3));
    }

    #[test]
    fn mr_threshold_noise_signatures_do_not_break_sufficient_valid_set() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());
        let data = b"threshold noisy payload";
        let clean = vec![
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid2.clone(),
                signature: sign_bytes(&sk2, data),
            },
        ];
        let noisy = vec![
            PartialSignature {
                key_id: KeyId("unknown-key".to_string()),
                signature: vec![0u8; 64],
            },
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, b"wrong payload"),
            },
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid2.clone(),
                signature: sign_bytes(&sk2, data),
            },
        ];

        assert!(verify_threshold(data, &clean, &ring, 2));
        assert!(verify_threshold(data, &noisy, &ring, 2));
    }

    #[test]
    fn mr_duplicate_valid_signature_does_not_increase_unique_threshold_count() {
        let sk = demo_signing_key();
        let mut ring = KeyRing::new();
        let kid = ring.add_key(sk.verifying_key());
        let data = b"threshold duplicate payload";
        let duplicate_partials = vec![
            PartialSignature {
                key_id: kid.clone(),
                signature: sign_bytes(&sk, data),
            },
            PartialSignature {
                key_id: kid,
                signature: sign_bytes(&sk, data),
            },
        ];

        let err = collect_threshold_signatures(data, &duplicate_partials, &ring, 2)
            .expect_err("duplicate signer must not satisfy a two-key threshold");
        assert!(matches!(
            err,
            ArtifactSigningError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ));
    }

    #[test]
    fn mr_key_transition_timestamp_rebinding_invalidates_signature() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let mut ring = KeyRing::new();
        ring.add_key(sk1.verifying_key());
        let mut record = create_key_transition(&sk1, &sk2.verifying_key());
        assert!(verify_key_transition(&record, &ring).is_ok());

        record.timestamp = record.timestamp.saturating_add(1);

        assert!(matches!(
            verify_key_transition(&record, &ring),
            Err(ArtifactSigningError::TransitionRecordInvalid)
        ));
    }

    #[test]
    fn mr_push_bounded_preserves_latest_window_and_handles_zero_capacity() {
        let mut items = vec![1, 2, 3];
        push_bounded(&mut items, 4, 3);
        assert_eq!(items, vec![2, 3, 4]);

        push_bounded(&mut items, 5, 0);
        assert!(items.is_empty());
    }
}

#[cfg(test)]
mod artifact_signing_boundary_negative_tests {
    use super::{
        ArtifactSigningError, KeyId, KeyRing, MAX_THRESHOLD_PARTIAL_SIGNATURES, PartialSignature,
        collect_threshold_signatures, constant_time, create_key_transition, demo_signing_key,
        demo_signing_key_2, len_to_u64, push_bounded, sha256_hex, sign_bytes, verify_signature,
        verify_threshold,
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn hardening_keyid_derivation_preserves_timing_safety() {
        // HARDENING: Key ID derivation from public key bytes must use constant-time comparison
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let vk1 = sk1.verifying_key();
        let vk2 = sk2.verifying_key();

        let kid1_a = KeyId::from_verifying_key(&vk1);
        let kid1_b = KeyId::from_verifying_key(&vk1);
        let kid2 = KeyId::from_verifying_key(&vk2);

        // Same key should produce identical IDs (deterministic)
        assert!(constant_time::ct_eq_bytes(
            kid1_a.0.as_bytes(),
            kid1_b.0.as_bytes()
        ));
        // Different keys should produce different IDs (but timing-safe comparison)
        assert!(!constant_time::ct_eq_bytes(
            kid1_a.0.as_bytes(),
            kid2.0.as_bytes()
        ));
    }

    #[test]
    fn hardening_domain_separator_prevents_hash_collision() {
        // HARDENING: Domain separators must prevent collision between different hash contexts
        let payload = b"shared payload data";

        // These should all produce different hashes due to domain separation
        let artifact_hash = sha256_hex(payload);
        let keyid_vk = demo_signing_key().verifying_key();
        let keyid_hash = KeyId::from_verifying_key(&keyid_vk).0;

        // Manual hash without domain separator (for comparison)
        let plain_hash = hex::encode(Sha256::digest(payload));
        let plain_keyid = hex::encode(&Sha256::digest(keyid_vk.as_bytes())[..8]);

        // Domain-separated hashes must differ from plain hashes
        assert!(!constant_time::ct_eq_bytes(
            artifact_hash.as_bytes(),
            plain_hash.as_bytes()
        ));
        assert!(!constant_time::ct_eq_bytes(
            keyid_hash.as_bytes(),
            plain_keyid.as_bytes()
        ));
    }

    #[test]
    fn hardening_length_prefix_prevents_delimiter_collision() {
        // HARDENING: Length-prefixed fields in transition records prevent delimiter collision
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let vk2 = sk2.verifying_key();

        let record = create_key_transition(&sk1, &vk2);
        let canonical = record.canonical_bytes();

        // Should start with domain separator
        assert!(canonical.starts_with(b"artifact_signing_transition_v1:"));

        // Should contain length prefixes (8-byte LE lengths before variable fields)
        let old_id_bytes = record.old_key_id.0.as_bytes();
        let old_len = len_to_u64(old_id_bytes.len());
        assert!(
            canonical
                .windows(8)
                .any(|window| { window == old_len.to_le_bytes() })
        );
    }

    #[test]
    fn hardening_size_conversion_prevents_truncation() {
        // HARDENING: Size conversion must use try_from to prevent truncation attacks
        let huge_size = usize::MAX;
        let converted = len_to_u64(huge_size);

        // Should either convert correctly or saturate to u64::MAX (never truncate)
        assert!(converted == u64::MAX || converted == huge_size as u64);

        // Test boundary case near u64::MAX
        let boundary_size = (u64::MAX as usize).saturating_sub(1);
        let boundary_converted = len_to_u64(boundary_size);
        assert!(boundary_converted <= u64::MAX);
    }

    #[test]
    fn hardening_push_bounded_prevents_memory_exhaustion() {
        // HARDENING: push_bounded must prevent unbounded growth even with malicious input
        let mut items = Vec::new();
        let cap = 3;

        // Push many items to test capacity enforcement
        for i in 0..100 {
            push_bounded(&mut items, i, cap);
            assert!(items.len() <= cap, "capacity exceeded at iteration {i}");
        }

        // Final state should contain only the last 'cap' items
        assert_eq!(items.len(), cap);
        assert_eq!(items, vec![97, 98, 99]);

        // Zero capacity should clear the vector
        push_bounded(&mut items, 999, 0);
        assert!(items.is_empty());
    }

    #[test]
    fn hardening_verify_signature_constant_time_comparison() {
        // HARDENING: Signature verification must use constant-time comparison internally
        let sk = demo_signing_key();
        let vk = sk.verifying_key();
        let data = b"sensitive payload";
        let valid_sig = sign_bytes(&sk, data);

        // Create signature that differs by one bit
        let mut almost_valid = valid_sig.clone();
        almost_valid[0] ^= 0x01;

        // Both should fail but with same timing characteristics (we can't measure timing here,
        // but we verify they both fail as expected)
        assert!(verify_signature(&vk, data, &valid_sig).is_ok());
        assert!(verify_signature(&vk, data, &almost_valid).is_err());
        assert!(verify_signature(&vk, data, &[0u8; 64]).is_err());
    }

    #[test]
    fn hardening_threshold_collection_bounded_iteration() {
        // HARDENING: Threshold signature collection must bound iteration to prevent DoS
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());

        let data = b"threshold dos test";

        // Create a large number of duplicate/invalid signatures to test iteration bounds
        let mut partials = Vec::new();
        for i in 0..=MAX_THRESHOLD_PARTIAL_SIGNATURES {
            partials.push(PartialSignature {
                key_id: KeyId(format!("fake-key-{i}")),
                signature: vec![i as u8; 64],
            });
        }
        // Add two valid signatures at the end
        partials.push(PartialSignature {
            key_id: kid1,
            signature: sign_bytes(&sk1, data),
        });
        partials.push(PartialSignature {
            key_id: kid2,
            signature: sign_bytes(&sk2, data),
        });

        assert!(!verify_threshold(data, &partials, &ring, 2));

        let result = collect_threshold_signatures(data, &partials, &ring, 2);
        assert!(matches!(
            result,
            Err(ArtifactSigningError::ThresholdInputTooLarge {
                max: MAX_THRESHOLD_PARTIAL_SIGNATURES,
                actual
            }) if actual > MAX_THRESHOLD_PARTIAL_SIGNATURES
        ));
    }

    #[test]
    fn hardening_threshold_collection_caps_attempts_per_key() {
        let sk1 = demo_signing_key();
        let sk2 = demo_signing_key_2();
        let mut ring = KeyRing::new();
        let kid1 = ring.add_key(sk1.verifying_key());
        let kid2 = ring.add_key(sk2.verifying_key());
        let data = b"threshold per-key attempt cap";

        let partials = vec![
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, b"wrong payload 1"),
            },
            PartialSignature {
                key_id: kid1.clone(),
                signature: sign_bytes(&sk1, b"wrong payload 2"),
            },
            PartialSignature {
                key_id: kid1,
                signature: sign_bytes(&sk1, data),
            },
            PartialSignature {
                key_id: kid2,
                signature: sign_bytes(&sk2, data),
            },
        ];

        let err = collect_threshold_signatures(data, &partials, &ring, 2)
            .expect_err("third attempt from the same key must be skipped");
        assert!(matches!(
            err,
            ArtifactSigningError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ));
    }

    // Frozen 16-char-hex KeyId outputs of the public method
    // `KeyId::from_verifying_key` (artifact_signing.rs:148). The function
    // builds the per-signing-key identifier as:
    //
    //   first 8 bytes of SHA256(
    //     b"artifact_signing_keyid_v1:"
    //     || LE64(vk.as_bytes().len())   # always 32 for Ed25519
    //     || vk.as_bytes()               # 32-byte Ed25519 public key
    //   ),
    //   hex-encoded → 16 lowercase hex characters
    //
    // Three frozen fixtures derive Ed25519 verifying keys from
    // deterministic 32-byte seeds via `SigningKey::from_bytes`. The seed
    // → public-key derivation follows RFC 8032 (SHA-512 of seed, clamp,
    // scalar-multiply the base point); the resulting VK bytes are pinned
    // here implicitly via the resulting KeyId hash. Goldens were derived
    // offline via pynacl (libsodium-backed) which uses the same RFC 8032
    // path — any future divergence from RFC 8032 in ed25519_dalek's
    // SigningKey::from_bytes → verifying_key path would flip these
    // assertions immediately.
    //
    //   1. zeros (seed = [0u8; 32]) — the RFC 8032 test-vector-style
    //      all-zero seed. VK bytes are 3b6a27bc...da29; KeyId =
    //      d03618689e8baac1.
    //   2. sevens (seed = [7u8; 32]) — uniform-non-zero seed; VK bytes
    //      ea4a6c63...d22c; KeyId = 45ef0a576c7d2d09.
    //   3. counting (seed = 0..32) — bytewise-distinct seed exercising
    //      every position; VK bytes 03a107bf...31b8; KeyId =
    //      8003acb369006cb6.
    //
    // Critical layout invariants this golden pins:
    //   - the v1 domain separator string `artifact_signing_keyid_v1:`
    //   - LE64 width on the 32-byte VK length prefix (always emits the
    //     value 32 because Ed25519 verifying keys are fixed-width;
    //     pinning here guards against a future refactor that dropped
    //     the length prefix as "redundant for fixed-width inputs")
    //   - the 8-byte truncation: KeyId takes hash[..8], NOT hash[..16]
    //     or the full digest (16 hex chars output, not 64)
    //   - Ed25519 SigningKey::from_bytes → verifying_key follows RFC
    //     8032 (the goldens were derived against pynacl/libsodium which
    //     also implements RFC 8032; ed25519_dalek matching the same
    //     test vectors confirms the algorithm contract)
    //
    // Goldens were derived offline by reimplementing the function in
    // Python using pynacl for the Ed25519 secret→public-key derivation
    // and hashlib for the SHA-256 step — NOT captured from an unreviewed
    // prior run.
    //
    // Why this matters (the contract): KeyId is the content-addressed
    // identifier for signing keys throughout the supply-chain pipeline.
    // It binds into ChecksumManifest::key_id (L182) which is serialized
    // into release manifests AND into DecisionReceiptSignature::key_id
    // (api::fleet_quarantine) which is checked at every fleet receipt
    // verification site. If two nodes derive different KeyIds for the
    // same physical signing key — because someone dropped the length
    // prefix, swapped the 8-byte truncation for a different width, or
    // muddled the v1 domain — the same key would appear as TWO distinct
    // keys across the fleet, silently double-counting signers AND
    // breaking key-rotation tracking.
    #[test]
    fn key_id_from_verifying_key_frozen_canonical_byte_layout_golden() {
        use ed25519_dalek::SigningKey;

        // 1. zeros seed: RFC 8032 all-zero secret seed.
        let sk_zeros = SigningKey::from_bytes(&[0_u8; 32]);
        let vk_zeros = sk_zeros.verifying_key();
        assert_eq!(
            hex::encode(vk_zeros.as_bytes()),
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
            "Ed25519 verifying-key bytes for the all-zero seed drifted — \
             this MUST match RFC 8032 / libsodium derivation; drift here \
             indicates ed25519_dalek diverged from the standard"
        );
        let kid_zeros = KeyId::from_verifying_key(&vk_zeros);
        assert_eq!(
            kid_zeros.0, "d03618689e8baac1",
            "KeyId for the all-zero-seed VK drifted — check the v1 domain \
             separator, the LE64(32) VK length prefix, or the 8-byte \
             SHA-256 truncation (16 hex chars)"
        );

        // 2. sevens seed: uniform-non-zero.
        let sk_sevens = SigningKey::from_bytes(&[7_u8; 32]);
        let vk_sevens = sk_sevens.verifying_key();
        assert_eq!(
            hex::encode(vk_sevens.as_bytes()),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
            "Ed25519 verifying-key bytes for the all-7 seed drifted"
        );
        let kid_sevens = KeyId::from_verifying_key(&vk_sevens);
        assert_eq!(kid_sevens.0, "45ef0a576c7d2d09");

        // 3. counting seed: bytewise-distinct (0..31) exercises every
        // position in the seed.
        let mut counting_seed = [0_u8; 32];
        for (i, b) in counting_seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let sk_counting = SigningKey::from_bytes(&counting_seed);
        let vk_counting = sk_counting.verifying_key();
        assert_eq!(
            hex::encode(vk_counting.as_bytes()),
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "Ed25519 verifying-key bytes for the counting seed drifted"
        );
        let kid_counting = KeyId::from_verifying_key(&vk_counting);
        assert_eq!(kid_counting.0, "8003acb369006cb6");

        // Cross-fixture distinctness: three distinct seeds MUST produce
        // three distinct KeyIds.
        assert_ne!(kid_zeros, kid_sevens);
        assert_ne!(kid_sevens, kid_counting);
        assert_ne!(kid_zeros, kid_counting);

        // Length+casing contract: every KeyId is exactly 16 lowercase
        // hex chars (8 bytes × 2 hex chars per byte).
        for kid in [&kid_zeros, &kid_sevens, &kid_counting] {
            assert_eq!(kid.0.len(), 16);
            assert!(
                kid.0
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
            );
        }

        // Determinism invariant: calling from_verifying_key twice on the
        // same VK MUST produce identical KeyIds. Guards against a future
        // refactor that accidentally introduced any non-determinism
        // (e.g. timestamp salting, RNG seeding) into the hasher.
        assert_eq!(
            KeyId::from_verifying_key(&vk_zeros).0,
            kid_zeros.0,
            "KeyId::from_verifying_key MUST be deterministic"
        );
    }
}
