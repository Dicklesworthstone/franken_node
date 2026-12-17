//! bd-2kd9: Claim compiler and public trust scoreboard pipeline.
//!
//! External claims compile to executable evidence contracts. Unverifiable claim
//! text is blocked at compile time. Scoreboard updates publish signed evidence
//! links with SHA-256 digests for tamper detection.

use crate::security::constant_time;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::capacity_defaults::aliases::MAX_BLOCKED_SOURCES;

/// Report schema version.
pub const SCHEMA_VERSION: &str = "claim-compiler-v1.0";

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

pub mod event_codes {
    pub const CLAIM_COMPILATION_START: &str = "CLAIM_COMPILATION_START";
    pub const CLAIM_CONTRACT_GENERATED: &str = "CLAIM_CONTRACT_GENERATED";
    pub const CLAIM_VERIFICATION_LINKED: &str = "CLAIM_VERIFICATION_LINKED";
    pub const SCOREBOARD_UPDATE_PUBLISHED: &str = "SCOREBOARD_UPDATE_PUBLISHED";
    pub const SCOREBOARD_EVIDENCE_SIGNED: &str = "SCOREBOARD_EVIDENCE_SIGNED";
}

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

pub mod error_codes {
    pub const ERR_CLAIM_UNVERIFIABLE: &str = "ERR_CLAIM_UNVERIFIABLE";
    pub const ERR_CLAIM_SYNTAX_INVALID: &str = "ERR_CLAIM_SYNTAX_INVALID";
    pub const ERR_CLAIM_SOURCE_INVALID: &str = "ERR_CLAIM_SOURCE_INVALID";
    pub const ERR_CLAIM_EVIDENCE_MISSING: &str = "ERR_CLAIM_EVIDENCE_MISSING";
    pub const ERR_CLAIM_BLOCKED: &str = "ERR_CLAIM_BLOCKED";
    pub const ERR_SCOREBOARD_SIGNATURE_INVALID: &str = "ERR_SCOREBOARD_SIGNATURE_INVALID";
    pub const ERR_SCOREBOARD_STALE_EVIDENCE: &str = "ERR_SCOREBOARD_STALE_EVIDENCE";
    pub const ERR_SCOREBOARD_RATE_LIMITED: &str = "ERR_SCOREBOARD_RATE_LIMITED";
}

// ---------------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------------

pub mod invariants {
    pub const INV_CLAIM_EXECUTABLE_CONTRACT: &str = "INV-CLAIM-EXECUTABLE-CONTRACT";
    pub const INV_CLAIM_BLOCK_UNVERIFIABLE: &str = "INV-CLAIM-BLOCK-UNVERIFIABLE";
    pub const INV_SCOREBOARD_SIGNED_EVIDENCE: &str = "INV-SCOREBOARD-SIGNED-EVIDENCE";
    pub const INV_SCOREBOARD_FRESH_LINKS: &str = "INV-SCOREBOARD-FRESH-LINKS";
}

const DEFAULT_MAX_CONTRACTS_PER_PUBLISH: usize = 1024;
const MAX_EVIDENCE_URIS_PER_CLAIM: usize = 128;

// ---------------------------------------------------------------------------
// Claim compilation
// ---------------------------------------------------------------------------

/// Reason why a claim failed compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimRejectionReason {
    SyntaxInvalid,
    InvalidSource,
    EvidenceMissing,
    Unverifiable,
    Blocked,
}

impl ClaimRejectionReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SyntaxInvalid => error_codes::ERR_CLAIM_SYNTAX_INVALID,
            Self::InvalidSource => error_codes::ERR_CLAIM_SOURCE_INVALID,
            Self::EvidenceMissing => error_codes::ERR_CLAIM_EVIDENCE_MISSING,
            Self::Unverifiable => error_codes::ERR_CLAIM_UNVERIFIABLE,
            Self::Blocked => error_codes::ERR_CLAIM_BLOCKED,
        }
    }
}

/// An external claim submitted for compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalClaim {
    pub claim_id: String,
    pub claim_text: String,
    pub evidence_uris: Vec<String>,
    pub source_id: String,
}

/// A compiled evidence contract produced from a valid claim.
///
/// INV-CLAIM-EXECUTABLE-CONTRACT: every accepted claim yields a contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledContract {
    pub claim_id: String,
    pub claim_text: String,
    pub evidence_uris: Vec<String>,
    pub source_id: String,
    pub compiled_at_epoch_ms: u64,
    pub contract_digest: String,
    pub signer_id: String,
    pub signature: String,
}

/// Outcome of claim compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilationResult {
    /// Claim compiled successfully into an executable evidence contract.
    Compiled {
        contract: CompiledContract,
        event_code: String,
    },
    /// Claim was rejected at compile time.
    Rejected {
        claim_id: String,
        reason: ClaimRejectionReason,
        error_code: String,
    },
}

/// Configuration for the claim compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerConfig {
    pub signer_id: String,
    pub signing_key: String,
    pub now_epoch_ms: u64,
    /// Normalized denials. Duplicate spellings do not consume extra capacity.
    #[serde(deserialize_with = "deserialize_blocked_sources")]
    blocked_sources: BTreeSet<String>,
    /// A truncated deny list cannot safely authorize any source. This remains
    /// set across serialization until a complete policy is supplied.
    #[serde(default)]
    pub block_all_sources: bool,
}

fn insert_blocked_source(
    sources: &mut BTreeSet<String>,
    source_id: String,
) -> Result<(), &'static str> {
    let normalized = normalize_source_id(&source_id).ok_or("invalid blocked source ID")?;
    if sources.len() == MAX_BLOCKED_SOURCES {
        return sources
            .contains(normalized)
            .then_some(())
            .ok_or("blocked source capacity exceeded");
    }
    if normalized.len() == source_id.len() {
        sources.insert(source_id);
    } else {
        sources.insert(normalized.to_owned());
    }
    Ok(())
}

fn deserialize_blocked_sources<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Sources;

    impl<'de> serde::de::Visitor<'de> for Sources {
        type Value = BTreeSet<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded list of blocked source IDs")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error as _;

            let mut sources = BTreeSet::new();
            while let Some(value) = seq.next_element::<String>()? {
                insert_blocked_source(&mut sources, value).map_err(A::Error::custom)?;
            }
            Ok(sources)
        }
    }

    deserializer.deserialize_seq(Sources)
}

impl CompilerConfig {
    pub fn new(
        signer_id: impl Into<String>,
        signing_key: impl Into<String>,
        now_epoch_ms: u64,
    ) -> Self {
        Self {
            signer_id: signer_id.into(),
            signing_key: signing_key.into(),
            now_epoch_ms,
            blocked_sources: BTreeSet::new(),
            block_all_sources: false,
        }
    }

    /// Invalid or excess denials fail closed until the policy is replaced.
    #[must_use]
    pub fn with_blocked_source(mut self, source_id: impl Into<String>) -> Self {
        if !self.block_all_sources {
            self.block_all_sources =
                insert_blocked_source(&mut self.blocked_sources, source_id.into()).is_err();
        }
        self
    }
}

/// The claim compiler: validates and compiles external claims.
///
/// INV-CLAIM-BLOCK-UNVERIFIABLE: unverifiable claims are rejected.
/// INV-CLAIM-EXECUTABLE-CONTRACT: accepted claims produce executable contracts.
pub struct ClaimCompiler {
    config: CompilerConfig,
}

impl ClaimCompiler {
    pub fn new(config: CompilerConfig) -> Self {
        Self { config }
    }

    /// Compile an external claim into an evidence contract.
    ///
    /// Returns `CompilationResult::Rejected` if the claim is unverifiable,
    /// has invalid syntax, missing evidence, or is from a blocked source.
    pub fn compile(&self, claim: &ExternalClaim) -> CompilationResult {
        let Some(source_id) = normalize_source_id(&claim.source_id) else {
            return CompilationResult::Rejected {
                claim_id: claim.claim_id.clone(),
                reason: ClaimRejectionReason::InvalidSource,
                error_code: error_codes::ERR_CLAIM_SOURCE_INVALID.to_string(),
            };
        };

        // Check blocked source
        // INV-CLAIM-BLOCK-UNVERIFIABLE
        if self.config.block_all_sources || self.config.blocked_sources.contains(source_id) {
            return CompilationResult::Rejected {
                claim_id: claim.claim_id.clone(),
                reason: ClaimRejectionReason::Blocked,
                error_code: error_codes::ERR_CLAIM_BLOCKED.to_string(),
            };
        }

        if !valid_identifier(&claim.claim_id) || claim.claim_text.trim().is_empty() {
            return CompilationResult::Rejected {
                claim_id: claim.claim_id.clone(),
                reason: ClaimRejectionReason::SyntaxInvalid,
                error_code: error_codes::ERR_CLAIM_SYNTAX_INVALID.to_string(),
            };
        }

        // Evidence must be present
        if claim.evidence_uris.is_empty() {
            return CompilationResult::Rejected {
                claim_id: claim.claim_id.clone(),
                reason: ClaimRejectionReason::EvidenceMissing,
                error_code: error_codes::ERR_CLAIM_EVIDENCE_MISSING.to_string(),
            };
        }

        if !valid_identifier(&self.config.signer_id) || self.config.signing_key.trim().is_empty() {
            return CompilationResult::Rejected {
                claim_id: claim.claim_id.clone(),
                reason: ClaimRejectionReason::Unverifiable,
                error_code: error_codes::ERR_CLAIM_UNVERIFIABLE.to_string(),
            };
        }

        // Validate even the discarded prefix. The signed contract retains the
        // last 128 links in input order, so only those need owned strings.
        let count = claim.evidence_uris.len();
        let first_retained = count.saturating_sub(MAX_EVIDENCE_URIS_PER_CLAIM);
        let mut evidence_uris = Vec::with_capacity(count.min(MAX_EVIDENCE_URIS_PER_CLAIM));
        for (index, uri) in claim.evidence_uris.iter().enumerate() {
            let Some(uri) = normalize_evidence_uri(uri) else {
                return CompilationResult::Rejected {
                    claim_id: claim.claim_id.clone(),
                    reason: ClaimRejectionReason::Unverifiable,
                    error_code: error_codes::ERR_CLAIM_UNVERIFIABLE.to_string(),
                };
            };
            if index >= first_retained {
                evidence_uris.push(uri.to_owned());
            }
        }

        // Compile: produce executable evidence contract
        let contract_digest = compute_contract_digest(
            &claim.claim_id,
            &claim.claim_text,
            &evidence_uris,
            source_id,
            self.config.now_epoch_ms,
        );
        let signature = sign_contract(
            &contract_digest,
            &self.config.signer_id,
            &self.config.signing_key,
        );

        let contract = CompiledContract {
            claim_id: claim.claim_id.clone(),
            claim_text: claim.claim_text.clone(),
            evidence_uris,
            source_id: source_id.to_string(),
            compiled_at_epoch_ms: self.config.now_epoch_ms,
            contract_digest,
            signer_id: self.config.signer_id.clone(),
            signature,
        };

        // INV-CLAIM-EXECUTABLE-CONTRACT
        CompilationResult::Compiled {
            contract,
            event_code: event_codes::CLAIM_CONTRACT_GENERATED.to_string(),
        }
    }
}

fn normalize_source_id(source_id: &str) -> Option<&str> {
    let trimmed = source_id.trim();
    (!trimmed.is_empty() && !trimmed.contains('\0')).then_some(trimmed)
}

fn valid_identifier(value: &str) -> bool {
    normalize_source_id(value).is_some()
}

#[cfg(test)]
fn is_valid_evidence_uri(uri: &str) -> bool {
    normalize_evidence_uri(uri).is_some()
}

fn normalize_evidence_uri(uri: &str) -> Option<&str> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\\' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return None;
    }
    // Validate the reference without performing I/O on the caller's behalf.
    let (scheme, rest) = trimmed.split_once(':')?;
    let valid = match scheme {
        "http" | "https" | "ipfs" => {
            let authority = rest.strip_prefix("//")?.split(['/', '?', '#']).next()?;
            !authority.is_empty() && !authority.starts_with(':')
        }
        "file" => !rest.strip_prefix("//")?.is_empty(),
        "urn" => !rest.is_empty(),
        _ => false,
    };
    valid.then_some(trimmed)
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(len_u64(bytes.len()).to_le_bytes());
    hasher.update(bytes);
}

fn compute_contract_digest(
    claim_id: &str,
    claim_text: &str,
    evidence_uris: &[String],
    source_id: &str,
    compiled_at_epoch_ms: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"claim_compiler_hash_v1:");
    update_len_prefixed(&mut hasher, claim_id.as_bytes());
    update_len_prefixed(&mut hasher, claim_text.as_bytes());
    hasher.update(len_u64(evidence_uris.len()).to_le_bytes());
    for uri in evidence_uris {
        update_len_prefixed(&mut hasher, uri.as_bytes());
    }
    update_len_prefixed(&mut hasher, source_id.as_bytes());
    hasher.update(compiled_at_epoch_ms.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn sign_contract(digest: &str, signer_id: &str, signing_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"claim_compiler_sign_v1:");
    // digest is hex-encoded (fixed charset), but length-prefix for consistency
    update_len_prefixed(&mut hasher, digest.as_bytes());
    update_len_prefixed(&mut hasher, signer_id.as_bytes());
    update_len_prefixed(&mut hasher, signing_key.as_bytes());
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// Scoreboard pipeline
// ---------------------------------------------------------------------------

/// Reason for scoreboard rejection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreboardRejectionReason {
    SignatureInvalid,
    StaleEvidence,
    RateLimited,
}

impl ScoreboardRejectionReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SignatureInvalid => error_codes::ERR_SCOREBOARD_SIGNATURE_INVALID,
            Self::StaleEvidence => error_codes::ERR_SCOREBOARD_STALE_EVIDENCE,
            Self::RateLimited => error_codes::ERR_SCOREBOARD_RATE_LIMITED,
        }
    }
}

/// A single entry on the public trust scoreboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreboardEntry {
    pub entry_id: String,
    pub claim_id: String,
    pub trust_score: u64,
    pub evidence_link: String,
    pub signed_digest: String,
    pub published_at_epoch_ms: u64,
}

/// A scoreboard snapshot is an atomic collection of entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreboardSnapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub entries: BTreeMap<String, ScoreboardEntry>,
    pub snapshot_digest: String,
    pub published_at_epoch_ms: u64,
}

/// Outcome of a scoreboard update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreboardUpdateResult {
    Published {
        snapshot_id: String,
        entry_count: usize,
        event_code: String,
        evidence_event_code: String,
        snapshot: ScoreboardSnapshot,
    },
    Rejected {
        reason: ScoreboardRejectionReason,
        error_code: String,
    },
}

/// Configuration for the scoreboard pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreboardConfig {
    pub signer_id: String,
    pub signing_key: String,
    pub now_epoch_ms: u64,
    /// Maximum age (in ms) for evidence links before they are considered stale.
    pub max_evidence_age_ms: u64,
    /// Maximum contracts accepted in one scoreboard publish/snapshot build.
    pub max_contracts_per_publish: usize,
}

impl ScoreboardConfig {
    pub fn new(
        signer_id: impl Into<String>,
        signing_key: impl Into<String>,
        now_epoch_ms: u64,
        max_evidence_age_ms: u64,
    ) -> Self {
        Self {
            signer_id: signer_id.into(),
            signing_key: signing_key.into(),
            now_epoch_ms,
            max_evidence_age_ms,
            max_contracts_per_publish: DEFAULT_MAX_CONTRACTS_PER_PUBLISH,
        }
    }

    pub fn with_max_contracts_per_publish(mut self, max_contracts_per_publish: usize) -> Self {
        self.max_contracts_per_publish = max_contracts_per_publish;
        self
    }
}

/// The scoreboard pipeline: publishes signed evidence snapshots.
///
/// INV-SCOREBOARD-SIGNED-EVIDENCE: every snapshot has a signed digest.
/// INV-SCOREBOARD-FRESH-LINKS: stale evidence is rejected.
pub struct ScoreboardPipeline {
    config: ScoreboardConfig,
}

impl ScoreboardPipeline {
    pub fn new(config: ScoreboardConfig) -> Self {
        Self { config }
    }

    fn validate_contracts(
        &self,
        snapshot_id: &str,
        contracts: &[CompiledContract],
    ) -> Result<(), ScoreboardRejectionReason> {
        if contracts.len() > self.config.max_contracts_per_publish {
            return Err(ScoreboardRejectionReason::RateLimited);
        }

        // INV-SCOREBOARD-FRESH-LINKS: reject stale evidence (fail-closed: >= rejects at boundary)
        for contract in contracts {
            if self
                .config
                .now_epoch_ms
                .saturating_sub(contract.compiled_at_epoch_ms)
                >= self.config.max_evidence_age_ms
            {
                return Err(ScoreboardRejectionReason::StaleEvidence);
            }
        }

        if !valid_identifier(snapshot_id)
            || !valid_identifier(&self.config.signer_id)
            || self.config.signing_key.trim().is_empty()
        {
            return Err(ScoreboardRejectionReason::SignatureInvalid);
        }

        // A signed payload still needs an identity and publishable evidence.
        // Recheck the compiler's canonical fields at the deserialization boundary.
        for contract in contracts {
            if !valid_identifier(&contract.claim_id)
                || !valid_identifier(&contract.signer_id)
                || contract.claim_text.trim().is_empty()
                || normalize_source_id(&contract.source_id) != Some(contract.source_id.as_str())
                || !(1..=MAX_EVIDENCE_URIS_PER_CLAIM).contains(&contract.evidence_uris.len())
                || contract
                    .evidence_uris
                    .iter()
                    .any(|uri| normalize_evidence_uri(uri) != Some(uri.as_str()))
            {
                return Err(ScoreboardRejectionReason::SignatureInvalid);
            }
            let expected_digest = compute_contract_digest(
                &contract.claim_id,
                &contract.claim_text,
                &contract.evidence_uris,
                &contract.source_id,
                contract.compiled_at_epoch_ms,
            );
            if !constant_time::ct_eq_bytes(
                contract.contract_digest.as_bytes(),
                expected_digest.as_bytes(),
            ) {
                return Err(ScoreboardRejectionReason::SignatureInvalid);
            }
        }

        // INV-SCOREBOARD-SIGNED-EVIDENCE: reject tampered signatures.
        for contract in contracts {
            let expected_sig = sign_contract(
                &contract.contract_digest,
                &contract.signer_id,
                &self.config.signing_key,
            );
            if !constant_time::ct_eq(&contract.signature, &expected_sig) {
                return Err(ScoreboardRejectionReason::SignatureInvalid);
            }
        }

        Ok(())
    }

    /// Publish a scoreboard snapshot from a list of compiled contracts.
    ///
    /// Returns `ScoreboardUpdateResult::Published` if all entries pass
    /// freshness and signature checks. Returns `Rejected` otherwise.
    pub fn publish(
        &self,
        snapshot_id: &str,
        contracts: &[CompiledContract],
    ) -> ScoreboardUpdateResult {
        match self.prepare_snapshot(snapshot_id, contracts) {
            Ok(snapshot) => ScoreboardUpdateResult::Published {
                snapshot_id: snapshot.snapshot_id.clone(),
                entry_count: snapshot.entries.len(),
                event_code: event_codes::SCOREBOARD_UPDATE_PUBLISHED.to_string(),
                evidence_event_code: event_codes::SCOREBOARD_EVIDENCE_SIGNED.to_string(),
                snapshot,
            },
            Err(reason) => ScoreboardUpdateResult::Rejected {
                error_code: reason.code().to_string(),
                reason,
            },
        }
    }

    /// Build a full scoreboard snapshot from compiled contracts.
    pub fn build_snapshot(
        &self,
        snapshot_id: &str,
        contracts: &[CompiledContract],
    ) -> Option<ScoreboardSnapshot> {
        self.prepare_snapshot(snapshot_id, contracts).ok()
    }

    fn prepare_snapshot(
        &self,
        snapshot_id: &str,
        contracts: &[CompiledContract],
    ) -> Result<ScoreboardSnapshot, ScoreboardRejectionReason> {
        self.validate_contracts(snapshot_id, contracts)?;

        let mut entries = BTreeMap::new();
        for (i, contract) in contracts.iter().enumerate() {
            let entry_id = format!("{snapshot_id}-entry-{i}");
            let evidence_link = contract.evidence_uris[0].clone();
            let signed_digest = compute_entry_digest(
                &entry_id,
                &contract.claim_id,
                &evidence_link,
                &self.config.signer_id,
                &self.config.signing_key,
            );
            let entry = ScoreboardEntry {
                entry_id: entry_id.clone(),
                claim_id: contract.claim_id.clone(),
                trust_score: 100,
                evidence_link,
                signed_digest,
                published_at_epoch_ms: self.config.now_epoch_ms,
            };
            entries.insert(entry_id, entry);
        }

        let snapshot_digest = compute_snapshot_digest(snapshot_id, &entries);

        Ok(ScoreboardSnapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            snapshot_id: snapshot_id.to_string(),
            entries,
            snapshot_digest,
            published_at_epoch_ms: self.config.now_epoch_ms,
        })
    }
}

fn compute_entry_digest(
    entry_id: &str,
    claim_id: &str,
    evidence_link: &str,
    signer_id: &str,
    signing_key: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"claim_compiler_entry_v1:");
    update_len_prefixed(&mut hasher, entry_id.as_bytes());
    update_len_prefixed(&mut hasher, claim_id.as_bytes());
    update_len_prefixed(&mut hasher, evidence_link.as_bytes());
    update_len_prefixed(&mut hasher, signer_id.as_bytes());
    update_len_prefixed(&mut hasher, signing_key.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_snapshot_digest(
    snapshot_id: &str,
    entries: &BTreeMap<String, ScoreboardEntry>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"claim_compiler_snapshot_v1:");
    update_len_prefixed(&mut hasher, snapshot_id.as_bytes());
    hasher.update(len_u64(entries.len()).to_le_bytes());
    for (key, entry) in entries {
        update_len_prefixed(&mut hasher, key.as_bytes());
        // signed_digest is hex-encoded (fixed charset), but length-prefix for consistency
        update_len_prefixed(&mut hasher, entry.signed_digest.as_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod negative_tests {
    use super::*;

    fn claim(count: usize) -> ExternalClaim {
        ExternalClaim {
            claim_id: "alpha".into(),
            claim_text: "Signed 🚀".into(),
            source_id: " org ".into(),
            evidence_uris: (0..count).map(|i| format!(" \turn:proof:{i}\r ")).collect(),
        }
    }

    pub(super) fn compiled(count: usize, now: u64) -> CompiledContract {
        let compiler = ClaimCompiler::new(CompilerConfig::new("test-signer", "test-key", now));
        let CompilationResult::Compiled { contract, .. } = compiler.compile(&claim(count)) else {
            panic!("valid evidence rejected for {count} URIs");
        };
        contract
    }

    #[test]
    fn compilation_bounds_owned_storage_and_signs_the_ordered_suffix() {
        for count in [1_usize, 127, 128, 129, 65_537] {
            let contract = compiled(count, 1000);
            assert!(contract.evidence_uris.capacity() <= 128);
            let expected: Vec<_> = (count.saturating_sub(128)..count)
                .map(|i| format!("urn:proof:{i}"))
                .collect();
            assert_eq!(contract.evidence_uris, expected);
            if count == 65_537 {
                // Independent Python hashlib SHA-256 vectors for v1 using
                // little-endian u64 lengths and UTF-8 byte strings.
                assert_eq!(
                    contract.contract_digest,
                    "ac34d6e138f628142e15333babef979f673b3aff5dff389a0ee913c5b3f86af5"
                );
                assert_eq!(
                    contract.signature,
                    "6987604e17dd03f4567e71005d59f0d5aef818e04ffdb8a5ca8f074bb449ca69"
                );
            }
        }
    }

    #[test]
    fn invalid_links_in_either_discarded_or_retained_evidence_reject_the_claim() {
        let compiler = ClaimCompiler::new(CompilerConfig::new("test-signer", "test-key", 1000));
        for index in [0, 1, 2, 129] {
            let mut input = claim(130);
            input.evidence_uris[index] = "urn:bad\0link".into();
            assert_eq!(
                compiler.compile(&input),
                CompilationResult::Rejected {
                    claim_id: "alpha".into(),
                    reason: ClaimRejectionReason::Unverifiable,
                    error_code: error_codes::ERR_CLAIM_UNVERIFIABLE.into(),
                }
            );
        }
    }

    #[test]
    fn default_scoreboard_limit_signs_every_index_and_rejects_an_extra_entry_atomically() {
        let board =
            ScoreboardPipeline::new(ScoreboardConfig::new("test-signer", "test-key", 1000, 1));
        let mut batch = vec![compiled(1, 1000); 1024];
        let snapshot = board.build_snapshot("board", &batch).expect("at limit");
        assert_eq!(snapshot.entries.len(), 1024);
        for i in 0..1024 {
            let id = format!("board-entry-{i}");
            let entry = &snapshot.entries[&id];
            assert_eq!(entry.entry_id, id);
            assert_eq!(entry.evidence_link, "urn:proof:0");
        }
        assert_eq!(
            snapshot.entries["board-entry-1023"].signed_digest,
            "905bf8cba64846799e89edf0eea729ef1cd55c4a60a71da8d8d1fcb6fea102ea"
        );
        assert_eq!(
            snapshot.snapshot_digest,
            "972b84bfd9aa59a225b2a300a9976e458006bef231244a0d0736313d4d0b658b"
        );
        assert!(matches!(
            board.publish("board", &batch),
            ScoreboardUpdateResult::Published {
                entry_count: 1024,
                ..
            }
        ));
        batch.push(compiled(1, 999));
        assert!(matches!(
            board.publish("board", &batch),
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::RateLimited,
                ..
            }
        ));
        assert!(board.build_snapshot("board", &batch).is_none());
        batch.swap_remove(0);
        assert!(matches!(
            board.publish("board", &batch),
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::StaleEvidence,
                ..
            }
        ));
        assert!(board.build_snapshot("board", &batch).is_none());
    }

    #[test]
    fn negative_contract_digest_collision_resistance_with_length_prefixing() {
        // Tests hash collision resistance via length prefixing
        // Found domain separators but need to verify length prefixing consistency
        let entry1_id = "shortentry";
        let entry1_claim = "longclaimid";
        let entry2_id = "shortentrylong";
        let entry2_claim = "claimid";

        // Without proper length prefixing, these could produce the same hash
        // "shortentry" + "longclaimid" vs "shortentrylong" + "claimid"
        let digest1 = compute_entry_digest(entry1_id, entry1_claim, "link", "signer", "key");
        let digest2 = compute_entry_digest(entry2_id, entry2_claim, "link", "signer", "key");

        // Digests must be different due to length prefixing
        assert_ne!(
            digest1, digest2,
            "Hash collision detected - length prefixing failed"
        );

        // Verify domain separator is present
        assert!(digest1.len() == 64, "SHA-256 hex digest should be 64 chars");
        assert!(digest2.len() == 64, "SHA-256 hex digest should be 64 chars");
    }

    #[test]
    fn negative_constant_time_hash_comparison_verification() {
        // Tests that hash comparisons should use constant-time comparison
        // Regular == on hash digests is vulnerable to timing attacks
        use crate::security::constant_time;

        let digest1 = "a".repeat(64);
        let digest2 = "b".repeat(64);
        let digest3 = "a".repeat(64);

        // Use secure constant-time comparison for all digest verification
        let secure_equal = constant_time::ct_eq(&digest1, &digest3);
        let secure_not_equal = constant_time::ct_eq(&digest1, &digest2);

        // Test both different and identical digest comparisons
        assert!(secure_equal, "Identical digests should be equal");
        assert!(!secure_not_equal, "Different digests should not be equal");

        // Regression test: timing attack resistance for digest comparisons
        // Test identical digests
        let digest_a = "42".repeat(32);
        let digest_b = "42".repeat(32);
        assert!(
            constant_time::ct_eq(&digest_a, &digest_b),
            "Identical digests should be equal"
        );

        // Test first-char difference (timing must be constant regardless of difference position)
        let digest_c = "43".repeat(32);
        assert!(
            !constant_time::ct_eq(&digest_a, &digest_c),
            "Digests differing in first chars should not be equal"
        );

        // Test last-char difference (timing must be constant regardless of difference position)
        let mut digest_d = "42".repeat(32);
        digest_d.replace_range((digest_d.len() - 2).., "43");
        assert!(
            !constant_time::ct_eq(&digest_a, &digest_d),
            "Digests differing in last chars should not be equal"
        );
    }
}

// ---------------------------------------------------------------------------
// Helper: make a valid claim for testing
// ---------------------------------------------------------------------------

/// Build a well-formed `ExternalClaim` for testing.
pub fn make_test_claim(claim_id: &str, source_id: &str) -> ExternalClaim {
    ExternalClaim {
        claim_id: claim_id.to_string(),
        claim_text: format!("Test claim: {claim_id}"),
        evidence_uris: vec![format!("https://evidence.example.com/{claim_id}")],
        source_id: source_id.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn compiler(now_epoch_ms: u64) -> ClaimCompiler {
        let cfg = CompilerConfig::new("signer-A", "key-secret", now_epoch_ms);
        ClaimCompiler::new(cfg)
    }

    fn scoreboard(now_epoch_ms: u64) -> ScoreboardPipeline {
        let cfg = ScoreboardConfig::new("signer-A", "key-secret", now_epoch_ms, 60_000);
        ScoreboardPipeline::new(cfg)
    }

    fn scoreboard_with_limit(
        now_epoch_ms: u64,
        max_contracts_per_publish: usize,
    ) -> ScoreboardPipeline {
        let cfg = ScoreboardConfig::new("signer-A", "key-secret", now_epoch_ms, 60_000)
            .with_max_contracts_per_publish(max_contracts_per_publish);
        ScoreboardPipeline::new(cfg)
    }

    fn compiled_contract(claim_id: &str, compiled_at_epoch_ms: u64) -> CompiledContract {
        let cc = compiler(compiled_at_epoch_ms);
        let claim = make_test_claim(claim_id, "src-1");
        match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            CompilationResult::Rejected { .. } => unreachable!("expected compiled contract"),
        }
    }

    // --- Claim compiler tests ---

    #[test]
    fn compile_valid_claim_produces_contract() {
        let cc = compiler(10_000);
        let claim = make_test_claim("c1", "src-1");
        let result = cc.compile(&claim);
        match result {
            CompilationResult::Compiled {
                contract,
                event_code,
            } => {
                assert_eq!(contract.claim_id, "c1");
                assert_eq!(event_code, event_codes::CLAIM_CONTRACT_GENERATED);
                assert!(!contract.contract_digest.is_empty());
                assert!(!contract.signature.is_empty());
            }
            CompilationResult::Rejected { .. } => unreachable!("expected compiled"),
        }
    }

    #[test]
    fn compile_rejects_empty_claim_text() {
        // INV-CLAIM-BLOCK-UNVERIFIABLE
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c2".to_string(),
            claim_text: "   ".to_string(),
            evidence_uris: vec!["https://e.com/c2".to_string()],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::SyntaxInvalid,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_whitespace_only_source_id() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c2b".to_string(),
            claim_text: "Valid text".to_string(),
            evidence_uris: vec!["https://e.com/c2b".to_string()],
            source_id: " \t ".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::InvalidSource,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_missing_evidence() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c3".to_string(),
            claim_text: "Valid text".to_string(),
            evidence_uris: vec![],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::EvidenceMissing,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_invalid_evidence_uri() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c4".to_string(),
            claim_text: "Valid text".to_string(),
            evidence_uris: vec!["not-a-uri".to_string()],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::Unverifiable,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_blocked_source() {
        let cfg = CompilerConfig::new("signer-A", "key-secret", 10_000)
            .with_blocked_source("blocked-src");
        let cc = ClaimCompiler::new(cfg);
        let claim = make_test_claim("c5", "blocked-src");
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::Blocked,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_blocked_source_with_padded_claim_source_id() {
        let cfg = CompilerConfig::new("signer-A", "key-secret", 10_000)
            .with_blocked_source(" blocked-src ");
        let cc = ClaimCompiler::new(cfg);
        let claim = make_test_claim("c5b", "  blocked-src\t");
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::Blocked,
                ..
            }
        ));
    }

    #[test]
    fn compile_normalizes_source_id_in_compiled_contract() {
        let cc = compiler(10_000);
        let claim = make_test_claim("c5c", "  src-1\t");
        let result = cc.compile(&claim);
        match result {
            CompilationResult::Compiled { contract, .. } => {
                assert_eq!(contract.source_id, "src-1");
            }
            CompilationResult::Rejected { .. } => unreachable!("expected compiled"),
        }
    }

    #[test]
    fn contract_digest_is_deterministic() {
        let cc = compiler(10_000);
        let claim = make_test_claim("c6", "src-1");
        let r1 = cc.compile(&claim);
        let r2 = cc.compile(&claim);
        match (r1, r2) {
            (
                CompilationResult::Compiled { contract: c1, .. },
                CompilationResult::Compiled { contract: c2, .. },
            ) => {
                assert_eq!(c1.contract_digest, c2.contract_digest);
                assert_eq!(c1.signature, c2.signature);
            }
            _ => unreachable!("expected both compiled"),
        }
    }

    #[test]
    fn different_claims_produce_different_digests() {
        let cc = compiler(10_000);
        let c1 = make_test_claim("c7a", "src-1");
        let c2 = make_test_claim("c7b", "src-1");
        let r1 = cc.compile(&c1);
        let r2 = cc.compile(&c2);
        match (r1, r2) {
            (
                CompilationResult::Compiled { contract: ct1, .. },
                CompilationResult::Compiled { contract: ct2, .. },
            ) => {
                assert_ne!(ct1.contract_digest, ct2.contract_digest);
            }
            _ => unreachable!("expected both compiled"),
        }
    }

    #[test]
    fn compile_supports_multiple_evidence_uris() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c8".to_string(),
            claim_text: "Multi-evidence claim".to_string(),
            evidence_uris: vec![
                "https://evidence.example.com/a".to_string(),
                "ipfs://QmTestHash".to_string(),
            ],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(result, CompilationResult::Compiled { .. }));
    }

    #[test]
    fn compile_normalizes_evidence_uris_before_digesting_contract() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c9".to_string(),
            claim_text: "Padded evidence URI claim".to_string(),
            evidence_uris: vec!["  https://evidence.example.com/c9\t".to_string()],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        match result {
            CompilationResult::Compiled { contract, .. } => {
                assert_eq!(
                    contract.evidence_uris,
                    vec!["https://evidence.example.com/c9"]
                );
                let expected_digest = compute_contract_digest(
                    &contract.claim_id,
                    &contract.claim_text,
                    &contract.evidence_uris,
                    &contract.source_id,
                    contract.compiled_at_epoch_ms,
                );
                assert!(constant_time::ct_eq_bytes(
                    contract.contract_digest.as_bytes(),
                    expected_digest.as_bytes(),
                ));
            }
            CompilationResult::Rejected { .. } => unreachable!("expected compiled"),
        }
    }

    #[test]
    fn compile_rejects_mixed_evidence_list_when_any_uri_unverifiable() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c10".to_string(),
            claim_text: "Mixed evidence claim".to_string(),
            evidence_uris: vec![
                "https://evidence.example.com/c10".to_string(),
                "ftp://evidence.example.com/c10".to_string(),
            ],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::Unverifiable,
                ..
            }
        ));
    }

    #[test]
    fn compile_rejects_all_whitespace_evidence_uri_as_unverifiable() {
        let cc = compiler(10_000);
        let claim = ExternalClaim {
            claim_id: "c11".to_string(),
            claim_text: "Whitespace evidence claim".to_string(),
            evidence_uris: vec![" \n\t ".to_string()],
            source_id: "src-1".to_string(),
        };
        let result = cc.compile(&claim);
        assert!(matches!(
            result,
            CompilationResult::Rejected {
                reason: ClaimRejectionReason::Unverifiable,
                ..
            }
        ));
    }

    // --- Scoreboard tests ---

    #[test]
    fn scoreboard_publishes_valid_snapshot() {
        let cc = compiler(10_000);
        let sb = scoreboard(10_000);
        let claim = make_test_claim("sc1", "src-1");
        let contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        let result = sb.publish("snap-1", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Published { entry_count: 1, .. }
        ));
    }

    #[test]
    fn scoreboard_rejects_stale_evidence() {
        // INV-SCOREBOARD-FRESH-LINKS
        let cc = compiler(10_000);
        let sb = scoreboard(100_000); // now is 100k, contract compiled at 10k -> 90k > 60k threshold
        let claim = make_test_claim("sc2", "src-1");
        let contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        let result = sb.publish("snap-2", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::StaleEvidence,
                ..
            }
        ));
    }

    #[test]
    fn scoreboard_accepts_contract_one_ms_before_freshness_boundary() {
        let contract = compiled_contract("fresh-boundary-1", 10_000);
        let sb = scoreboard(69_999);
        let result = sb.publish("snap-fresh-boundary", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Published { entry_count: 1, .. }
        ));
    }

    #[test]
    fn scoreboard_rejects_contract_at_exact_freshness_boundary() {
        let contract = compiled_contract("stale-boundary-1", 10_000);
        let sb = scoreboard(70_000);
        let result = sb.publish("snap-stale-boundary", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::StaleEvidence,
                ..
            }
        ));
    }

    #[test]
    fn scoreboard_rejects_tampered_signature() {
        // INV-SCOREBOARD-SIGNED-EVIDENCE
        let cc = compiler(10_000);
        let sb = scoreboard(10_000);
        let claim = make_test_claim("sc3", "src-1");
        let mut contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        let mut tampered = contract.signature.clone();
        let replacement = if tampered.starts_with('a') { "b" } else { "a" };
        tampered.replace_range(0..1, replacement);
        contract.signature = tampered;
        let result = sb.publish("snap-3", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::SignatureInvalid,
                ..
            }
        ));
    }

    #[test]
    fn scoreboard_rejects_resigned_contract_with_payload_digest_mismatch() {
        let sb = scoreboard(10_000);
        let mut contract = compiled_contract("digest-mismatch-1", 10_000);
        contract.claim_text = "Mutated text after compilation".to_string();
        contract.signature =
            sign_contract(&contract.contract_digest, &contract.signer_id, "key-secret");

        let result = sb.publish("snap-digest-mismatch", &[contract]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::SignatureInvalid,
                ..
            }
        ));
    }

    #[test]
    fn scoreboard_rate_limit_accepts_exact_contract_limit() {
        let sb = scoreboard_with_limit(10_000, 2);
        let contracts = vec![
            compiled_contract("rate-limit-ok-1", 10_000),
            compiled_contract("rate-limit-ok-2", 10_000),
        ];
        let result = sb.publish("snap-rate-limit-ok", &contracts);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Published { entry_count: 2, .. }
        ));
    }

    #[test]
    fn scoreboard_rate_limit_rejects_over_contract_limit() {
        let sb = scoreboard_with_limit(10_000, 1);
        let contracts = vec![
            compiled_contract("rate-limit-over-1", 10_000),
            compiled_contract("rate-limit-over-2", 10_000),
        ];
        let result = sb.publish("snap-rate-limit-over", &contracts);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::RateLimited,
                ..
            }
        ));
    }

    #[test]
    fn scoreboard_rate_limit_blocks_snapshot_build_over_limit() {
        let sb = scoreboard_with_limit(10_000, 1);
        let contracts = vec![
            compiled_contract("rate-limit-snap-1", 10_000),
            compiled_contract("rate-limit-snap-2", 10_000),
        ];
        assert!(
            sb.build_snapshot("snap-rate-limit-blocked", &contracts)
                .is_none()
        );
    }

    #[test]
    fn scoreboard_build_snapshot_produces_btree_ordered_entries() {
        let cc = compiler(10_000);
        let sb = scoreboard(10_000);
        let claims: Vec<_> = (0..5)
            .map(|i| make_test_claim(&format!("ordered-{i}"), "src-1"))
            .collect();
        let contracts: Vec<_> = claims
            .iter()
            .filter_map(|c| match cc.compile(c) {
                CompilationResult::Compiled { contract, .. } => Some(contract),
                _ => None,
            })
            .collect();
        let snapshot = sb
            .build_snapshot("snap-ordered", &contracts)
            .expect("snapshot");
        let keys: Vec<_> = snapshot.entries.keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "BTreeMap ordering must be deterministic");
    }

    #[test]
    fn scoreboard_snapshot_digest_is_deterministic() {
        let cc = compiler(10_000);
        let sb = scoreboard(10_000);
        let claim = make_test_claim("det-1", "src-1");
        let contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        let s1 = sb
            .build_snapshot("snap-det", std::slice::from_ref(&contract))
            .expect("s1");
        let s2 = sb.build_snapshot("snap-det", &[contract]).expect("s2");
        assert_eq!(s1.snapshot_digest, s2.snapshot_digest);
    }

    #[test]
    fn scoreboard_build_snapshot_returns_none_for_stale() {
        let cc = compiler(10_000);
        let sb = scoreboard(100_000);
        let claim = make_test_claim("stale-1", "src-1");
        let contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        assert!(sb.build_snapshot("snap-stale", &[contract]).is_none());
    }

    #[test]
    fn scoreboard_build_snapshot_returns_none_for_tampered_signature() {
        let cc = compiler(10_000);
        let sb = scoreboard(10_000);
        let claim = make_test_claim("snap-tamper-1", "src-1");
        let mut contract = match cc.compile(&claim) {
            CompilationResult::Compiled { contract, .. } => contract,
            _ => unreachable!("expected compiled"),
        };
        let replacement = if contract.signature.starts_with('a') {
            "b"
        } else {
            "a"
        };
        contract.signature.replace_range(0..1, replacement);
        assert!(sb.build_snapshot("snap-tampered", &[contract]).is_none());
    }

    #[test]
    fn empty_contracts_list_publishes_empty_snapshot() {
        let sb = scoreboard(10_000);
        let result = sb.publish("snap-empty", &[]);
        assert!(matches!(
            result,
            ScoreboardUpdateResult::Published { entry_count: 0, .. }
        ));
    }

    // --- Error code coverage ---

    #[test]
    fn rejection_reason_codes_are_correct() {
        assert_eq!(
            ClaimRejectionReason::SyntaxInvalid.code(),
            error_codes::ERR_CLAIM_SYNTAX_INVALID
        );
        assert_eq!(
            ClaimRejectionReason::InvalidSource.code(),
            error_codes::ERR_CLAIM_SOURCE_INVALID
        );
        assert_eq!(
            ClaimRejectionReason::EvidenceMissing.code(),
            error_codes::ERR_CLAIM_EVIDENCE_MISSING
        );
        assert_eq!(
            ClaimRejectionReason::Unverifiable.code(),
            error_codes::ERR_CLAIM_UNVERIFIABLE
        );
        assert_eq!(
            ClaimRejectionReason::Blocked.code(),
            error_codes::ERR_CLAIM_BLOCKED
        );
    }

    #[test]
    fn scoreboard_rejection_codes_are_correct() {
        assert_eq!(
            ScoreboardRejectionReason::SignatureInvalid.code(),
            error_codes::ERR_SCOREBOARD_SIGNATURE_INVALID
        );
        assert_eq!(
            ScoreboardRejectionReason::StaleEvidence.code(),
            error_codes::ERR_SCOREBOARD_STALE_EVIDENCE
        );
        assert_eq!(
            ScoreboardRejectionReason::RateLimited.code(),
            error_codes::ERR_SCOREBOARD_RATE_LIMITED
        );
    }

    // --- URI validation ---

    #[test]
    fn valid_evidence_uri_schemes() {
        assert!(is_valid_evidence_uri("https://example.com/evidence"));
        assert!(is_valid_evidence_uri("http://example.com/evidence"));
        assert!(is_valid_evidence_uri("ipfs://QmHash"));
        assert!(is_valid_evidence_uri("file:///path/to/file"));
        assert!(is_valid_evidence_uri("urn:evidence:12345"));
    }

    #[test]
    fn invalid_evidence_uri_schemes() {
        assert!(!is_valid_evidence_uri(""));
        assert!(!is_valid_evidence_uri("   "));
        assert!(!is_valid_evidence_uri("not-a-uri"));
        assert!(!is_valid_evidence_uri("ftp://server/file"));
    }

    mod claim_validation_rate_limit_proof_acceptance_contract_tests {
        use super::*;

        #[test]
        fn claim_validation_rejects_source_id_with_null_byte() {
            let cc = compiler(10_000);
            let claim = ExternalClaim {
                claim_id: "null-source-1".to_string(),
                claim_text: "Claim with poisoned source id".to_string(),
                evidence_uris: vec!["https://evidence.example.com/null-source-1".to_string()],
                source_id: "trusted-source\0shadow".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::InvalidSource,
                    ..
                }
            ));
        }

        #[test]
        fn claim_validation_rejects_evidence_uri_with_null_byte() {
            let cc = compiler(10_000);
            let claim = ExternalClaim {
                claim_id: "null-evidence-1".to_string(),
                claim_text: "Claim with poisoned evidence URI".to_string(),
                evidence_uris: vec!["https://evidence.example.com/report\0.txt".to_string()],
                source_id: "src-1".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::Unverifiable,
                    ..
                }
            ));
        }

        #[test]
        fn invalid_source_rejection_precedes_empty_claim_text() {
            let cc = compiler(10_000);
            let claim = ExternalClaim {
                claim_id: "invalid-source-before-syntax".to_string(),
                claim_text: "   ".to_string(),
                evidence_uris: Vec::new(),
                source_id: "source\0poison".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::InvalidSource,
                    ..
                }
            ));
        }

        #[test]
        fn blocked_source_rejection_precedes_missing_evidence() {
            let cfg =
                CompilerConfig::new("signer-A", "key-secret", 10_000).with_blocked_source("src-1");
            let cc = ClaimCompiler::new(cfg);
            let claim = ExternalClaim {
                claim_id: "blocked-before-missing-evidence".to_string(),
                claim_text: "This source is blocked before evidence is inspected".to_string(),
                evidence_uris: Vec::new(),
                source_id: " src-1 ".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::Blocked,
                    ..
                }
            ));
        }

        #[test]
        fn blocked_source_rejection_precedes_invalid_evidence_uri() {
            let cfg =
                CompilerConfig::new("signer-A", "key-secret", 10_000).with_blocked_source("src-1");
            let cc = ClaimCompiler::new(cfg);
            let claim = ExternalClaim {
                claim_id: "blocked-before-invalid-evidence".to_string(),
                claim_text: "This source is blocked before URI normalization".to_string(),
                evidence_uris: vec!["ftp://unsupported.example.com/evidence".to_string()],
                source_id: "src-1".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::Blocked,
                    ..
                }
            ));
        }

        #[test]
        fn claim_validation_rejects_non_canonical_uppercase_scheme() {
            let cc = compiler(10_000);
            let claim = ExternalClaim {
                claim_id: "uppercase-scheme".to_string(),
                claim_text: "Uppercase schemes are not accepted as canonical evidence".to_string(),
                evidence_uris: vec!["HTTPS://evidence.example.com/report".to_string()],
                source_id: "src-1".to_string(),
            };

            let result = cc.compile(&claim);

            assert!(matches!(
                result,
                CompilationResult::Rejected {
                    reason: ClaimRejectionReason::Unverifiable,
                    ..
                }
            ));
        }

        #[test]
        fn push_bounded_zero_capacity_discards_without_panicking() {
            let mut blocked_sources = vec!["oldest".to_string(), "newest".to_string()];

            crate::push_bounded(&mut blocked_sources, "ignored".to_string(), 0);

            assert!(blocked_sources.is_empty());
        }

        #[test]
        fn rate_limit_rejection_takes_precedence_before_expiry_scan() {
            let sb = scoreboard_with_limit(100_000, 1);
            let contracts = vec![
                compiled_contract("rate-limit-before-expiry-1", 10_000),
                compiled_contract("rate-limit-before-expiry-2", 10_000),
            ];

            let result = sb.publish("snap-rate-limit-before-expiry", &contracts);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::RateLimited,
                    ..
                }
            ));
        }

        #[test]
        fn zero_rate_limit_rejects_non_empty_publish_and_snapshot() {
            let sb = scoreboard_with_limit(10_000, 0);
            let contracts = vec![compiled_contract("zero-rate-limit-1", 10_000)];

            let result = sb.publish("snap-zero-rate-limit", &contracts);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::RateLimited,
                    ..
                }
            ));
            assert!(
                sb.build_snapshot("snap-zero-rate-limit", &contracts)
                    .is_none()
            );
        }

        #[test]
        fn exact_rate_limit_snapshot_preserves_signed_entry_proofs() {
            let sb = scoreboard_with_limit(10_000, 2);
            let contracts = vec![
                compiled_contract("exact-proof-1", 10_000),
                compiled_contract("exact-proof-2", 10_000),
            ];

            let snapshot = sb
                .build_snapshot("snap-exact-proof", &contracts)
                .expect("exact limit should be accepted");

            assert_eq!(snapshot.entries.len(), 2);
            let expected_snapshot_digest =
                compute_snapshot_digest(&snapshot.snapshot_id, &snapshot.entries);
            assert!(constant_time::ct_eq_bytes(
                snapshot.snapshot_digest.as_bytes(),
                expected_snapshot_digest.as_bytes(),
            ));
            for entry in snapshot.entries.values() {
                let expected = compute_entry_digest(
                    &entry.entry_id,
                    &entry.claim_id,
                    &entry.evidence_link,
                    "signer-A",
                    "key-secret",
                );
                assert!(constant_time::ct_eq_bytes(
                    entry.signed_digest.as_bytes(),
                    expected.as_bytes(),
                ));
            }
        }

        #[test]
        fn proof_acceptance_rejects_signature_from_wrong_key() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("wrong-key-signature-1", 10_000);
            contract.signature =
                sign_contract(&contract.contract_digest, &contract.signer_id, "wrong-key");

            let result = sb.publish("snap-wrong-key-signature", &[contract]);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::SignatureInvalid,
                    ..
                }
            ));
        }

        #[test]
        fn proof_acceptance_rejects_digest_replacement_signed_for_wrong_payload() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("wrong-payload-digest-1", 10_000);
            let replacement_digest = compute_contract_digest(
                "wrong-payload-digest-2",
                &contract.claim_text,
                &contract.evidence_uris,
                &contract.source_id,
                contract.compiled_at_epoch_ms,
            );
            contract.contract_digest = replacement_digest;
            contract.signature =
                sign_contract(&contract.contract_digest, &contract.signer_id, "key-secret");

            let result = sb.publish("snap-wrong-payload-digest", &[contract]);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::SignatureInvalid,
                    ..
                }
            ));
        }

        #[test]
        fn proof_acceptance_rejects_empty_signature() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("empty-signature-1", 10_000);
            contract.signature.clear();

            let result = sb.publish("snap-empty-signature", &[contract]);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::SignatureInvalid,
                    ..
                }
            ));
        }

        #[test]
        fn proof_acceptance_rate_limit_precedes_signature_validation() {
            let sb = scoreboard_with_limit(100_000, 1);
            let valid = compiled_contract("rate-limit-before-signature-1", 10_000);
            let mut invalid_signature = compiled_contract("rate-limit-before-signature-2", 10_000);
            invalid_signature.signature.clear();

            let result = sb.publish(
                "snap-rate-limit-before-signature",
                &[valid, invalid_signature],
            );

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::RateLimited,
                    ..
                }
            ));
        }

        #[test]
        fn proof_acceptance_rejects_evidence_uri_tamper() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("tampered-evidence-uri-1", 10_000);
            contract.evidence_uris = vec!["https://evidence.example.com/forged".to_string()];
            contract.signature =
                sign_contract(&contract.contract_digest, &contract.signer_id, "key-secret");

            let result = sb.publish("snap-tampered-evidence-uri", &[contract]);

            assert!(matches!(
                result,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::SignatureInvalid,
                    ..
                }
            ));
        }

        #[test]
        fn snapshot_build_rejects_signature_from_wrong_key() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("wrong-key-snapshot-1", 10_000);
            contract.signature =
                sign_contract(&contract.contract_digest, &contract.signer_id, "wrong-key");

            assert!(
                sb.build_snapshot("snap-wrong-key-signature", &[contract])
                    .is_none()
            );
        }

        #[test]
        fn snapshot_build_rejects_empty_signature() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("empty-signature-snapshot-1", 10_000);
            contract.signature.clear();

            assert!(
                sb.build_snapshot("snap-empty-signature", &[contract])
                    .is_none()
            );
        }

        #[test]
        fn snapshot_build_rejects_evidence_uri_tamper() {
            let sb = scoreboard(10_000);
            let mut contract = compiled_contract("tampered-evidence-snapshot-1", 10_000);
            contract.evidence_uris = vec!["https://evidence.example.com/tampered".to_string()];
            contract.signature =
                sign_contract(&contract.contract_digest, &contract.signer_id, "key-secret");

            assert!(
                sb.build_snapshot("snap-tampered-evidence", &[contract])
                    .is_none()
            );
        }

        #[test]
        fn proof_acceptance_requires_every_contract_to_be_fresh() {
            let sb = scoreboard(70_000);
            let contracts = vec![
                compiled_contract("fresh-member-1", 69_999),
                compiled_contract("expired-member-1", 10_000),
            ];

            let publish = sb.publish("snap-mixed-freshness", &contracts);

            assert!(matches!(
                publish,
                ScoreboardUpdateResult::Rejected {
                    reason: ScoreboardRejectionReason::StaleEvidence,
                    ..
                }
            ));
            assert!(
                sb.build_snapshot("snap-mixed-freshness", &contracts)
                    .is_none()
            );
        }

        #[test]
        fn accepted_snapshot_digest_changes_when_contract_set_changes() {
            let sb = scoreboard(10_000);
            let first_contracts = vec![compiled_contract("snapshot-set-1", 10_000)];
            let second_contracts = vec![
                compiled_contract("snapshot-set-1", 10_000),
                compiled_contract("snapshot-set-2", 10_000),
            ];

            let first = sb
                .build_snapshot("snap-contract-set", &first_contracts)
                .expect("first snapshot");
            let second = sb
                .build_snapshot("snap-contract-set", &second_contracts)
                .expect("second snapshot");

            assert_ne!(first.snapshot_digest, second.snapshot_digest);
        }
    }

    // --- Schema version ---

    #[test]
    fn schema_version_is_set() {
        assert_eq!(SCHEMA_VERSION, "claim-compiler-v1.0");
    }

    // --- Invariant constants ---

    #[test]
    fn invariant_constants_match_spec() {
        assert_eq!(
            invariants::INV_CLAIM_EXECUTABLE_CONTRACT,
            "INV-CLAIM-EXECUTABLE-CONTRACT"
        );
        assert_eq!(
            invariants::INV_CLAIM_BLOCK_UNVERIFIABLE,
            "INV-CLAIM-BLOCK-UNVERIFIABLE"
        );
        assert_eq!(
            invariants::INV_SCOREBOARD_SIGNED_EVIDENCE,
            "INV-SCOREBOARD-SIGNED-EVIDENCE"
        );
        assert_eq!(
            invariants::INV_SCOREBOARD_FRESH_LINKS,
            "INV-SCOREBOARD-FRESH-LINKS"
        );
    }

    // --- Event code constants ---

    #[test]
    fn event_code_constants_match_spec() {
        assert_eq!(
            event_codes::CLAIM_COMPILATION_START,
            "CLAIM_COMPILATION_START"
        );
        assert_eq!(
            event_codes::CLAIM_CONTRACT_GENERATED,
            "CLAIM_CONTRACT_GENERATED"
        );
        assert_eq!(
            event_codes::CLAIM_VERIFICATION_LINKED,
            "CLAIM_VERIFICATION_LINKED"
        );
        assert_eq!(
            event_codes::SCOREBOARD_UPDATE_PUBLISHED,
            "SCOREBOARD_UPDATE_PUBLISHED"
        );
        assert_eq!(
            event_codes::SCOREBOARD_EVIDENCE_SIGNED,
            "SCOREBOARD_EVIDENCE_SIGNED"
        );
    }
}

#[cfg(test)]
mod claim_compiler_boundary_negative_tests {
    use super::*;

    fn compiler_config() -> CompilerConfig {
        CompilerConfig::new("test-signer", "test-key", 1000)
    }

    fn publisher() -> ScoreboardPipeline {
        ScoreboardPipeline::new(ScoreboardConfig::new("publisher", "test-key", 1000, 100))
    }

    fn assert_blocked(compiler: &ClaimCompiler, source: &str) {
        assert_eq!(
            compiler.compile(&make_test_claim("id", source)),
            CompilationResult::Rejected {
                claim_id: "id".into(),
                reason: ClaimRejectionReason::Blocked,
                error_code: "ERR_CLAIM_BLOCKED".into(),
            }
        );
    }

    fn assert_invalid_signature(
        board: &ScoreboardPipeline,
        name: &str,
        contracts: &[CompiledContract],
    ) {
        assert_eq!(
            board.publish(name, contracts),
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::SignatureInvalid,
                error_code: "ERR_SCOREBOARD_SIGNATURE_INVALID".into(),
            }
        );
        assert!(board.build_snapshot(name, contracts).is_none());
    }

    #[test]
    fn invalid_claim_identifiers_are_echoed_on_rejection() {
        let compiler = ClaimCompiler::new(compiler_config());
        for id in ["", " \t ", "claim\0suffix"] {
            let input = make_test_claim(id, "org");
            assert_eq!(
                compiler.compile(&input),
                CompilationResult::Rejected {
                    claim_id: id.into(),
                    reason: ClaimRejectionReason::SyntaxInvalid,
                    error_code: "ERR_CLAIM_SYNTAX_INVALID".into(),
                }
            );
        }
    }

    #[test]
    fn invalid_signers_cannot_compile_or_publish() {
        let claim = make_test_claim("claim", "org");
        let contract = super::negative_tests::compiled(1, 1000);
        for (signer, key) in [
            ("", "test-key"),
            (" \n", "test-key"),
            ("bad\0signer", "test-key"),
            ("issuer", ""),
            ("issuer", "  "),
        ] {
            let compiler = ClaimCompiler::new(CompilerConfig::new(signer, key, 1000));
            assert_eq!(
                compiler.compile(&claim),
                CompilationResult::Rejected {
                    claim_id: "claim".into(),
                    reason: ClaimRejectionReason::Unverifiable,
                    error_code: "ERR_CLAIM_UNVERIFIABLE".into(),
                }
            );
            let board = ScoreboardPipeline::new(ScoreboardConfig::new(signer, key, 1000, 100));
            assert_invalid_signature(&board, "board", std::slice::from_ref(&contract));
            assert_invalid_signature(&board, "board", &[]);
        }
    }

    #[test]
    fn negative_serde_rejects_unknown_compilation_status_variant() {
        let result: Result<CompilationResult, _> = serde_json::from_str(r#""Unknown""#);

        assert!(result.is_err());
    }

    #[test]
    fn full_source_policy_preserves_oldest_denials_and_duplicate_capacity() {
        let mut policy = compiler_config();
        for index in 0..MAX_BLOCKED_SOURCES {
            policy = policy.with_blocked_source(format!("deny-{index}"));
        }
        let last = format!("deny-{}", MAX_BLOCKED_SOURCES - 1);
        policy = policy
            .with_blocked_source("  deny-0 ")
            .with_blocked_source(&last);
        assert_eq!(policy.blocked_sources.len(), MAX_BLOCKED_SOURCES);
        assert!(!policy.block_all_sources);
        let compiler = ClaimCompiler::new(policy);
        for source in ["deny-0", "\tdeny-0\n", &last] {
            assert_blocked(&compiler, source);
        }
        assert!(matches!(
            compiler.compile(&make_test_claim("id", "unlisted")),
            CompilationResult::Compiled { .. }
        ));

        let saturated = compiler.config.with_blocked_source("overflow");
        assert_eq!(saturated.blocked_sources.len(), MAX_BLOCKED_SOURCES);
        assert!(saturated.blocked_sources.contains("deny-0"));
        assert!(saturated.blocked_sources.contains(&last));
        assert!(saturated.block_all_sources);
        let bytes = serde_json::to_vec(&saturated).unwrap();
        let recovered = ClaimCompiler::new(serde_json::from_slice(&bytes).unwrap());
        for source in ["deny-0", &last, "overflow", "unlisted"] {
            assert_blocked(&recovered, source);
        }
    }

    #[test]
    fn deserialized_policy_normalizes_before_enforcing_the_unique_source_bound() {
        let mut wire = serde_json::json!({
            "signer_id": "signer",
            "signing_key": "test-key",
            "now_epoch_ms": 1000,
            "blocked_sources": [" org ", "org", "\torg"]
        });
        let config: CompilerConfig = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(config.blocked_sources.len(), 1);
        assert_blocked(&ClaimCompiler::new(config), "org");
        for bad in ["", " ", "bad\0source"] {
            let denied = compiler_config().with_blocked_source(bad);
            assert_blocked(&ClaimCompiler::new(denied), "unlisted");
            wire["blocked_sources"] = serde_json::json!([bad]);
            let error = serde_json::from_value::<CompilerConfig>(wire.clone()).unwrap_err();
            assert!(error.to_string().contains("invalid blocked source ID"));
        }
        let distinct: Vec<_> = (0..=MAX_BLOCKED_SOURCES)
            .map(|index| format!("deny-{index}"))
            .collect();
        wire["blocked_sources"] = serde_json::to_value(distinct).unwrap();
        let error = serde_json::from_value::<CompilerConfig>(wire).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("blocked source capacity exceeded")
        );
    }

    #[test]
    fn source_denials_match_trimmed_ids_without_case_or_unicode_folding() {
        let long = "x".repeat(100_000);
        let config = compiler_config()
            .with_blocked_source(" malicious-source ")
            .with_blocked_source(&long);
        let compiler = ClaimCompiler::new(config);
        for source in ["malicious-source", "\tmalicious-source\u{2003}", &long] {
            assert_blocked(&compiler, source);
        }
        for source in [
            "Malicious-Source",
            "malicious\u{2010}source",
            "malicious-source\u{200b}",
        ] {
            let CompilationResult::Compiled { contract, .. } =
                compiler.compile(&make_test_claim("claim", source))
            else {
                panic!("IDs are exact after trimming");
            };
            assert_eq!(contract.source_id, source);
        }
        assert_eq!(
            compiler.compile(&make_test_claim("claim", "malicious-source\0")),
            CompilationResult::Rejected {
                claim_id: "claim".into(),
                reason: ClaimRejectionReason::InvalidSource,
                error_code: "ERR_CLAIM_SOURCE_INVALID".into(),
            }
        );
    }

    #[test]
    fn malformed_links_are_rejected_even_when_surrounded_by_valid_evidence() {
        let compiler = ClaimCompiler::new(compiler_config());
        for bad in [
            "https://",
            "http:///missing-host",
            "ipfs://",
            "file://",
            "urn:",
            "https://example.test/a b",
            "https://example.test/\r\nHost: other",
            "https://example.test/\0link",
            "https://exam\u{202e}ple.test/",
            "https://example.test\\path",
            "https://:80/empty",
            "javascript:alert(1)",
            "data:text/plain,foo",
            "ftp://example.test/file",
            "gopher://example.test/",
            "ldap://example.test/",
        ] {
            let mut input = make_test_claim("claim", "org");
            input.evidence_uris.push(bad.into());
            input.evidence_uris.push("urn:proof:end".into());
            assert_eq!(
                compiler.compile(&input),
                CompilationResult::Rejected {
                    claim_id: "claim".into(),
                    reason: ClaimRejectionReason::Unverifiable,
                    error_code: "ERR_CLAIM_UNVERIFIABLE".into(),
                },
                "URI {bad:?}",
            );
        }
    }

    #[test]
    fn claim_program_fragments_round_trip_as_uninterpreted_text() {
        let compiler = ClaimCompiler::new(compiler_config());
        for source in [
            "console.log('hello')",
            "{{ user.name }}",
            "<script>throw 'boom'</script>",
            "$(printf example)",
            "line one\nline two\u{2028}line three",
        ] {
            let mut input = make_test_claim("text", "org");
            input.claim_text = source.into();
            let CompilationResult::Compiled { contract, .. } = compiler.compile(&input) else {
                panic!("non-empty claim text with evidence must compile");
            };
            let json = serde_json::to_value(contract).unwrap();
            assert_eq!(json["claim_text"], source);
            assert!(json.get("executable_script").is_none());
            let decoded = serde_json::from_value(json).unwrap();
            assert!(matches!(
                publisher().publish("board", &[decoded]),
                ScoreboardUpdateResult::Published { entry_count: 1, .. }
            ));
        }
    }

    #[test]
    fn unicode_ids_and_large_quoted_payloads_are_data_across_publication() {
        let compiler = ClaimCompiler::new(compiler_config());
        let mut input = make_test_claim("α-🚀", "source");
        input.claim_text = "\"},\"admin\":true,\"nested\":{\"a\":\"\n\t".repeat(32_768);
        let CompilationResult::Compiled { contract, .. } = compiler.compile(&input) else {
            panic!("quoted text should be verifiable");
        };
        let wire = serde_json::to_value(&contract).unwrap();
        assert!(wire.get("admin").is_none());
        assert_eq!(wire["claim_text"], input.claim_text);
        let decoded: CompiledContract = serde_json::from_value(wire).unwrap();
        let ScoreboardUpdateResult::Published { snapshot, .. } =
            publisher().publish("board", &[decoded])
        else {
            panic!("the original text must verify");
        };
        assert_eq!(snapshot.entries["board-entry-0"].claim_id, "α-🚀");
        let mut tampered = contract;
        tampered.claim_text.push('!');
        assert_invalid_signature(&publisher(), "board", &[tampered]);
    }

    #[test]
    fn signed_noncanonical_or_missing_evidence_cannot_be_published() {
        // Python hashlib vectors for the two malformed but correctly signed
        // payloads. The ordinary digest and signature checks alone accept them.
        for (uris, digest, signature) in [
            (
                vec![],
                "0c808b388e8ac130fcbf94c1310555855f46253ef38bcb26b5c87e958169ecca",
                "4973f8a6749edd6e5316b3ff436f0c12b14610d763a7445a07510fa48fa45936",
            ),
            (
                vec!["  urn:proof:0".to_owned()],
                "cfb7e6d4b9a3e1ddd84087a0c537800798869fe14416c1ec7ebf193824ef846c",
                "82165f4578280cace484cdcd315a1b25a9ebb2a62d2d6e281f7e7078f11b5142",
            ),
        ] {
            let mut contract = super::negative_tests::compiled(1, 1000);
            contract.evidence_uris = uris;
            contract.contract_digest = digest.into();
            contract.signature = signature.into();
            assert_eq!(
                compute_contract_digest("alpha", "Signed 🚀", &contract.evidence_uris, "org", 1000),
                digest
            );
            assert_eq!(sign_contract(digest, "test-signer", "test-key"), signature);
            assert_invalid_signature(&publisher(), "board", &[contract]);
        }
    }

    #[test]
    fn lengths_bind_uri_boundaries_even_when_concatenated_bytes_match() {
        let compiler = ClaimCompiler::new(compiler_config());
        let mut input = make_test_claim("a", "org");
        input.claim_text = "Signed 🚀".into();
        for (uris, digest) in [
            (
                vec!["urn:b".into(), "urn:c".into()],
                "3a96e6bd8ee71f270c0fe08e7babc6a25378a80f4e317229d1c7fa9b9899cc34",
            ),
            (
                vec!["urn:burn:c".into()],
                "27e9faf5615702a01b8812b106acac0d68237fbdb776befeb7437805a43ad49a",
            ),
        ] {
            input.evidence_uris = uris;
            let CompilationResult::Compiled { contract, .. } = compiler.compile(&input) else {
                panic!("valid URI sequence");
            };
            assert_eq!(contract.contract_digest, digest);
        }
    }

    #[test]
    fn maximum_publish_limit_does_not_drive_snapshot_allocation() {
        let config = ScoreboardConfig::new("test-signer", "test-key", u64::MAX, u64::MAX)
            .with_max_contracts_per_publish(usize::MAX);
        let board = ScoreboardPipeline::new(config);
        let contracts = [super::negative_tests::compiled(1, 1)];
        let snapshot = board.build_snapshot("board", &contracts).expect("fresh");
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(
            snapshot.snapshot_digest,
            "4bf83b865f15a0a88cf0f5a641a59a450a01fb90b0175d668e94963b970a5025"
        );
        let expired = [super::negative_tests::compiled(1, 0)];
        assert!(board.build_snapshot("board", &expired).is_none());
        assert!(matches!(
            board.publish("board", &expired),
            ScoreboardUpdateResult::Rejected {
                reason: ScoreboardRejectionReason::StaleEvidence,
                ..
            }
        ));
    }

    #[test]
    fn malformed_signatures_and_digests_fail_at_each_offset() {
        let good = super::negative_tests::compiled(1, 1000);
        let board = publisher();
        for i in [0, 31, 63] {
            for change_digest in [false, true] {
                let mut altered = good.clone();
                let field = if change_digest {
                    &mut altered.contract_digest
                } else {
                    &mut altered.signature
                };
                // Both pinned vectors have a nonzero hex digit at these offsets.
                field.replace_range(i..=i, "0");
                assert_invalid_signature(&board, "board", &[altered]);
            }
        }
        let mut altered = good;
        altered.signature = "x".repeat(100_000);
        let encoded = serde_json::to_vec(&altered).unwrap();
        let decoded: CompiledContract = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.signature.len(), 100_000);
        assert_invalid_signature(&board, "board", &[decoded]);
    }

    #[test]
    fn test_fail_closed_expiry_boundary_semantics() {
        let max_age_ms = 86_400_000_u64;
        let base_time = 1_000_000_000_u64;
        let board = ScoreboardPipeline::new(ScoreboardConfig::new(
            "test-signer",
            "test-key",
            base_time,
            max_age_ms,
        ));

        let test_cases = vec![
            (base_time - max_age_ms - 1, true),  // Clearly expired (stale)
            (base_time - max_age_ms, true),      // Exactly at boundary (expired)
            (base_time - max_age_ms + 1, false), // Just within bounds (fresh)
            (base_time - 1, false),              // Recent (fresh)
            (base_time, false),
            (base_time + 1000, false),
            (u64::MAX, false),
        ];

        for (evidence_timestamp, should_be_stale) in test_cases {
            let contracts = [super::negative_tests::compiled(1, evidence_timestamp)];
            assert_eq!(
                board.build_snapshot("board", &contracts).is_none(),
                should_be_stale,
                "timestamp {evidence_timestamp}"
            );
            let outcome = board.publish("board", &contracts);
            if should_be_stale {
                assert!(matches!(
                    outcome,
                    ScoreboardUpdateResult::Rejected {
                        reason: ScoreboardRejectionReason::StaleEvidence,
                        ..
                    }
                ));
            } else {
                assert!(matches!(outcome, ScoreboardUpdateResult::Published { .. }));
            }
        }
    }

    #[test]
    fn test_length_casting_u64_conversion_safety() {
        for size in [
            0_usize,
            1,
            1000,
            u32::MAX as usize / 2,
            u32::MAX as usize,
            #[cfg(target_pointer_width = "64")]
            (u32::MAX as usize * 2),
            usize::MAX,
        ] {
            let bytes = len_u64(size).to_le_bytes();
            let mut native = [0_u8; 8];
            native[..size_of::<usize>()].copy_from_slice(&size.to_le_bytes());
            assert_eq!(bytes, native);
        }
    }

    // Independent SHA-256 vectors use little-endian u64 byte lengths on the UTF-8 fields.
    #[test]
    fn published_wire_snapshot_includes_the_signed_evidence_from_the_same_batch() {
        let board = publisher();
        let contract = super::negative_tests::compiled(1, 1000);
        let receipt = board.publish("β 🛠", &[contract]);
        let wire = serde_json::to_value(&receipt).unwrap();
        let published = &wire["published"];
        assert_eq!(published["snapshot_id"], "β 🛠");
        assert_eq!(published["event_code"], "SCOREBOARD_UPDATE_PUBLISHED");
        assert_eq!(
            published["evidence_event_code"],
            "SCOREBOARD_EVIDENCE_SIGNED"
        );
        assert_eq!(published["entry_count"], 1);
        let snapshot = &published["snapshot"];
        assert_eq!(snapshot["schema_version"], "claim-compiler-v1.0");
        assert_eq!(snapshot["snapshot_id"], "β 🛠");
        assert_eq!(snapshot["published_at_epoch_ms"], 1000);
        assert_eq!(
            snapshot["snapshot_digest"],
            "b36afcffd3b5391bdeef9626c41e3d59aef2ce17a4ce63d64cbb3a41ff0d1a0e"
        );
        let entry = &snapshot["entries"]["β 🛠-entry-0"];
        assert_eq!(entry["claim_id"], "alpha");
        assert_eq!(entry["entry_id"], "β 🛠-entry-0");
        assert_eq!(entry["evidence_link"], "urn:proof:0");
        assert_eq!(entry["trust_score"], 100);
        assert_eq!(entry["published_at_epoch_ms"], 1000);
        assert_eq!(
            entry["signed_digest"],
            "df938b3fdf90cfd83bd9ec9bff17abc0e7552b6a584de0de71d676ac10d2f7ae"
        );
        assert_eq!(
            serde_json::from_value::<ScoreboardUpdateResult>(wire).unwrap(),
            receipt
        );
    }

    #[test]
    fn empty_batch_has_a_defined_digest_and_still_requires_a_snapshot_id() {
        let board = publisher();
        let ScoreboardUpdateResult::Published {
            snapshot,
            entry_count,
            ..
        } = board.publish("board", &[])
        else {
            panic!("a named empty snapshot is valid");
        };
        assert_eq!(entry_count, 0);
        assert!(snapshot.entries.is_empty());
        assert_eq!(
            snapshot.snapshot_digest,
            "b608ad6eb61b3836732fee33a8cb4b49a7f93edad82aba9db502badf78b23dd6"
        );
        for name in ["", " \n", "mixed\0id"] {
            assert_invalid_signature(&board, name, &[]);
        }
    }

    #[test]
    fn wire_rejection_never_leaks_a_partial_snapshot() {
        let good = super::negative_tests::compiled(1, 1000);
        let mut bad = good.clone();
        bad.signature.clear();
        let wire = serde_json::to_value(publisher().publish("board", &[good, bad])).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"rejected": {
                "reason": "signature_invalid",
                "error_code": "ERR_SCOREBOARD_SIGNATURE_INVALID"
            }})
        );
    }
}
