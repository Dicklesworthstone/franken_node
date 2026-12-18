//! Authenticate publisher-approved source bytes without the product or engine.
//!
//! The publisher signs the exact registration manifest bytes using Ed25519.
//! Its initial-version content hash binds the raw FNSGCAP1 artifact. The existing
//! independent capsule reader then checks framing, canonical metadata, paths,
//! and every retained file digest. It never extracts files or evaluates code.
//!
//! Source-only success authenticates publisher statements and byte integrity.
//! The optional trust-policy path also authenticates revocation and provenance
//! evidence against independent authorities and an explicit freshness policy.
//! Neither establishes registry admission, source-graph completeness, execution,
//! enforcement, or that the supplied revocation list is the newest available.
//! Capsule-only verification authenticates the graph commitment without rehashing
//! its preimage. The optional graph-report APIs independently rehash that witness
//! and bind its observations to the capsule; parser/resolver semantics are still
//! not reconstructed.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, SecondsFormat, Timelike, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

use crate::incident_bundle::{decode_evidence_json, native_capture::module_capsule};
pub use module_capsule::{
    MAX_SOURCE_GRAPH_REPORT_BYTES, SourceCapsuleSummary, SourceGraphCommitment,
};

/// Raw manifest and raw artifact bounds match installed registry admission.
pub const MAX_PUBLISHER_SOURCE_BYTES: usize = 5 * 1024 * 1024;
const MAX_ENCODED_BYTES: usize = MAX_PUBLISHER_SOURCE_BYTES.div_ceil(3) * 4;
/// Bound the entire transport before parsing either base64 field. The small
/// allowance accommodates the fixed schema and object syntax, not other fields.
pub const MAX_PUBLISHER_SOURCE_INPUT_BYTES: usize = 2 * MAX_ENCODED_BYTES + 256;
pub const PUBLISHER_SOURCE_INPUT_SCHEMA: &str = "franken-verifier/publisher-source-input/v1";
pub const PUBLISHER_SOURCE_TRUST_INPUT_SCHEMA: &str =
    "franken-verifier/publisher-source-trust-input/v1";
pub const REGISTRATION_SCHEMA_V1: &str = "franken-node/extension-registration-manifest/v1";
pub const REGISTRATION_SCHEMA_V2: &str = "franken-node/extension-registration-manifest/v2";
pub const RUNTIME_AUTHORITY_SCHEMA: &str = "franken-node/artifact-runtime-authority/v1";
pub const PUBLISHER_REVOCATION_LIST_SCHEMA: &str = "franken-node/publisher-revocation-list/v1";
pub const PUBLISHER_PROVENANCE_CHAIN_SCHEMA: &str = "franken-node/publisher-provenance-chain/v1";
const PUBLISHER_REVOCATION_DOMAIN: &[u8] = b"franken-node/publisher-revocation-list/v1:";
const PUBLISHER_PROVENANCE_DOMAIN: &[u8] = b"franken-node/publisher-provenance-chain/v1:";
const MAX_REVOCATION_LIST_BYTES: usize = 512 * 1024;
const MAX_PROVENANCE_CHAIN_BYTES: usize = 512 * 1024;
const MAX_REVOCATION_ENTRIES: usize = 1024;
const MAX_PROVENANCE_LINKS: usize = 256;
/// Bound exact signed source bytes plus two bounded trust documents before
/// parsing transport JSON. The allowance covers fixed schema/signature fields.
pub const MAX_PUBLISHER_SOURCE_TRUST_INPUT_BYTES: usize = 2 * MAX_ENCODED_BYTES
    + MAX_REVOCATION_LIST_BYTES.div_ceil(3) * 4
    + MAX_PROVENANCE_CHAIN_BYTES.div_ceil(3) * 4
    + 1024;

const CAPABILITIES: &[&str] = &[
    "builtin",
    "console",
    "env_read",
    "fs_read",
    "fs_write",
    "heap_allocate",
    "module_load",
    "network_egress",
    "process_spawn",
    "random_read",
    "timer",
    "vm_dispatch",
];

/// Static error categories deliberately omit untrusted paths, source bytes,
/// field values, and parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherSourceError {
    InputTooLarge,
    InputJsonInvalid,
    InputInvalid,
    ManifestInvalid,
    UnsupportedSchema,
    SignatureInvalid,
    ArtifactHashMismatch,
    RuntimeAuthorityInvalid,
    CapsuleInvalid,
    GraphReportInvalid,
    RevocationSignatureInvalid,
    RevocationListInvalid,
    RevocationFreshnessPolicyInvalid,
    RevocationListNotYetValid,
    RevocationListStale,
    PublisherRevoked,
    ProvenanceSignatureInvalid,
    ProvenanceChainInvalid,
}

impl std::fmt::Display for PublisherSourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InputTooLarge => "publisher source input exceeds its byte bound",
            Self::InputJsonInvalid => "publisher source transport is not unambiguous JSON",
            Self::InputInvalid => "invalid publisher source transport",
            Self::ManifestInvalid => "invalid signed publisher registration manifest",
            Self::UnsupportedSchema => "unsupported publisher registration schema or authority",
            Self::SignatureInvalid => "publisher signature does not verify under the trusted key",
            Self::ArtifactHashMismatch => "source artifact differs from the signed content hash",
            Self::RuntimeAuthorityInvalid => "invalid signed publisher runtime authority",
            Self::CapsuleInvalid => "invalid publisher source capsule",
            Self::GraphReportInvalid => {
                "source graph report does not match the authenticated capsule commitment"
            }
            Self::RevocationSignatureInvalid => {
                "revocation list signature does not verify under the trusted revocation authority"
            }
            Self::RevocationListInvalid => "invalid signed publisher revocation list",
            Self::RevocationFreshnessPolicyInvalid => {
                "publisher revocation freshness window must be greater than zero"
            }
            Self::RevocationListNotYetValid => {
                "publisher revocation list was issued after the trusted evaluation time"
            }
            Self::RevocationListStale => {
                "publisher revocation list is outside the trusted freshness window"
            }
            Self::PublisherRevoked => {
                "publisher, signing key, or package version is revoked by the signed revocation list"
            }
            Self::ProvenanceSignatureInvalid => {
                "provenance chain signature does not verify under the trusted provenance authority"
            }
            Self::ProvenanceChainInvalid => {
                "provenance chain is malformed or does not bind the verified manifest and artifact"
            }
        })
    }
}

impl std::error::Error for PublisherSourceError {}

type Result<T> = std::result::Result<T, PublisherSourceError>;

/// Errors specific to explicitly pinned release verification. Existing source
/// errors remain unchanged for callers that exhaustively match their variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherSourceIdentityError {
    ExpectedIdentityInvalid,
    ExpectedIdentityMismatch,
    Source(PublisherSourceError),
}

impl std::fmt::Display for PublisherSourceIdentityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExpectedIdentityInvalid => formatter
                .write_str("expected publisher identity requires canonical SHA-256 commitments"),
            Self::ExpectedIdentityMismatch => formatter
                .write_str("authenticated publisher source does not match the expected identity"),
            Self::Source(error) => std::fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for PublisherSourceIdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PublisherSourceError> for PublisherSourceIdentityError {
    fn from(error: PublisherSourceError) -> Self {
        Self::Source(error)
    }
}

type IdentityResult<T> = std::result::Result<T, PublisherSourceIdentityError>;

fn serialize_decimal<T: std::fmt::Display, S: Serializer>(
    value: &T,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

/// Authenticated ceilings, never capability grants or an enforcement verdict.
/// Numeric limits remain integers in Rust and serialize as decimal strings so
/// language consumers preserve the entire u64 range without floating-point loss.
/// The original signed manifest encodes these same limits as JSON integers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublisherRuntimeAuthority {
    pub schema_version: String,
    pub policy_revision: String,
    pub allowed_capabilities: Vec<String>,
    pub allow_process_shape: bool,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_instructions: u64,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_registers: u32,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_call_depth: u32,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_heap_objects: u32,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_total_memory_bytes: u64,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_console_entries: u32,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_parse_source_bytes: u64,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_parse_tokens: u64,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_parse_recursion_depth: u64,
    /// Authenticated restrictions on provider effects. No scope grants a
    /// capability or proves that a producer enforced it during an execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_io: Option<PublisherHostIoAuthority>,
}

/// Portable publisher host restrictions. Quotas serialize as decimal strings
/// so CLI, JavaScript and Python consumers preserve the entire u64 range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublisherHostIoAuthority {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_ports: Option<BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_keys: Option<BTreeSet<String>>,
    /// Per-native-run guest provider invocation ceilings. `process_spawn`
    /// includes process control calls as well as launches; supervisor-owned
    /// cleanup remains available after exhaustion. These authenticated limits
    /// neither grant process authority nor establish runtime enforcement.
    #[serde(serialize_with = "serialize_host_quotas")]
    pub max_calls_per_epoch: BTreeMap<String, u64>,
}

fn serialize_host_quotas<S: Serializer>(
    limits: &BTreeMap<String, u64>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(limits.len()))?;
    for (capability, limit) in limits {
        map.serialize_entry(capability, &limit.to_string())?;
    }
    map.end()
}

/// Source-free claims authenticated under the caller's publisher anchor.
/// Manifest and artifact hashes use plain SHA-256 with a sha256: prefix; the
/// capsule digest uses the separate FNSGCAP1 domain and length framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedPublisherSource {
    pub registration_schema: String,
    pub package_name: String,
    pub publisher_id: String,
    pub version: String,
    pub manifest_sha256: String,
    pub artifact_sha256: String,
    pub capsule_digest: String,
    /// Product artifact-signing key ID; authenticated identity remains the
    /// complete independently supplied public key, not this shortened label.
    pub signer_key_id: String,
    pub signer_public_key_hex: String,
    pub runtime_authority: Option<PublisherRuntimeAuthority>,
    pub capsule: SourceCapsuleSummary,
    /// Present only when an independent report witness was supplied and checked.
    /// This authenticates its hash preimage, not parser/resolver correctness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_report: Option<SourceGraphCommitment>,
}

/// Release identity selected from the caller's trusted configuration, never
/// inferred from the candidate evidence. Every commitment is `sha256:` followed
/// by exactly 64 lowercase hexadecimal digits.
///
/// The required manifest pin binds its exact signed bytes, including release
/// version and runtime authority. Supplemental pins can additionally require
/// the raw source-capsule hash and the publisher's recorded graph commitment.
/// Matching the latter does not reconstruct the graph or certify execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherSourceExpectedIdentity {
    pub manifest_sha256: String,
    /// Raw SHA-256 of source-capsule bytes, not the transport hash or the
    /// domain-separated `capsule_digest`.
    pub source_artifact_sha256: Option<String>,
    /// Authenticated graph commitment. Capsule-only inspection does not recompute it.
    pub graph_input_hash: Option<String>,
}

impl PublisherSourceExpectedIdentity {
    /// Reject malformed caller policy before parsing any candidate evidence.
    pub fn validate(&self) -> IdentityResult<()> {
        for expected in [
            Some(self.manifest_sha256.as_str()),
            self.source_artifact_sha256.as_deref(),
            self.graph_input_hash.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !expected.strip_prefix("sha256:").is_some_and(valid_digest) {
                return Err(PublisherSourceIdentityError::ExpectedIdentityInvalid);
            }
        }
        Ok(())
    }

    fn require_match(&self, source: &VerifiedPublisherSource) -> IdentityResult<()> {
        for (expected, actual) in [
            (
                Some(self.manifest_sha256.as_str()),
                source.manifest_sha256.as_str(),
            ),
            (
                self.source_artifact_sha256.as_deref(),
                source.artifact_sha256.as_str(),
            ),
            (
                self.graph_input_hash.as_deref(),
                source.capsule.graph_input_hash.as_str(),
            ),
        ] {
            if expected
                .is_some_and(|expected| !bool::from(expected.as_bytes().ct_eq(actual.as_bytes())))
            {
                return Err(PublisherSourceIdentityError::ExpectedIdentityMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputEnvelope {
    schema_version: String,
    manifest_base64: String,
    capsule_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustInputEnvelope {
    schema_version: String,
    manifest_base64: String,
    capsule_base64: String,
    revocation_list_base64: String,
    revocation_signature_hex: String,
    provenance: Option<ProvenanceInputEnvelope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceInputEnvelope {
    chain_base64: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedManifest {
    schema_version: String,
    name: String,
    publisher_id: String,
    initial_version: VersionEntry,
    tags: Vec<String>,
    runtime_authority: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionEntry {
    version: String,
    parent_version: Option<String>,
    content_hash: String,
    registered_at: String,
    compatible_with: Vec<String>,
}

fn text_is_bounded(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn version_components(value: &str) -> Option<[u64; 3]> {
    if value.is_empty() || value.len() > 128 {
        return None;
    }
    let mut parts = value.split('.');
    let mut version = [0_u64; 3];
    for component in &mut version {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 20 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *component = part.parse().ok()?;
    }
    parts.next().is_none().then_some(version)
}

fn package_version_identity(value: &str) -> Option<(&str, [u64; 3])> {
    if !text_is_bounded(value, 385) {
        return None;
    }
    // Scoped package names may contain '@'; only the last separator marks
    // the version. Preserve the signed spelling while comparing its numeric
    // identity so leading zeroes cannot bypass revocation.
    let (package, version) = value.rsplit_once('@')?;
    if !text_is_bounded(package, 256) {
        return None;
    }
    Some((package, version_components(version)?))
}

fn valid_version(value: &str) -> bool {
    version_components(value).is_some()
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Independent mirror of the published exact endpoint normalization contract.
/// This is a syntax check and never resolves DNS or opens a socket.
fn canonical_host_port(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 256
        || !value.is_ascii()
        || value.bytes().any(|byte| {
            byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(byte, b'*' | b'?' | b'#' | b'@' | b'/')
        })
    {
        return false;
    }
    let (host, port) = if let Some(after_bracket) = value.strip_prefix('[') {
        let Some((host, rest)) = after_bracket.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let Some(port) = rest.strip_prefix(':') else {
            return false;
        };
        (format!("[{}]", host.to_ascii_lowercase()), port)
    } else {
        let Some((host, port)) = value.rsplit_once(':') else {
            return false;
        };
        if host.is_empty() || host.contains(':') {
            return false;
        }
        (host.to_ascii_lowercase(), port)
    };
    port.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .is_some_and(|port| value == format!("{host}:{port}"))
}

fn parse_host_authority(
    value: &Value,
    capabilities: &[String],
    max_instructions: u64,
) -> Result<PublisherHostIoAuthority> {
    use PublisherSourceError::RuntimeAuthorityInvalid as Invalid;
    const HOST_CAPABILITIES: &[&str] = &[
        "fs_read",
        "fs_write",
        "network_egress",
        "random_read",
        "env_read",
        "process_spawn",
    ];
    let fields = value.as_object().ok_or(Invalid)?;
    if fields
        .keys()
        .any(|key| !["host_ports", "env_keys", "max_calls_per_epoch"].contains(&key.as_str()))
    {
        return Err(Invalid);
    }
    let declares = |capability: &str| capabilities.iter().any(|value| value == capability);
    let scope = |name: &str| -> Result<Option<BTreeSet<String>>> {
        fields
            .get(name)
            .filter(|value| !value.is_null())
            .map(|value| {
                let values: BTreeSet<_> = value
                    .as_array()
                    .ok_or(Invalid)?
                    .iter()
                    .map(|value| value.as_str().map(str::to_owned).ok_or(Invalid))
                    .collect::<Result<_>>()?;
                if values.len() > 128 {
                    return Err(Invalid);
                }
                Ok(values)
            })
            .transpose()
    };
    let host_ports = scope("host_ports")?;
    if host_ports.as_ref().is_some_and(|hosts| {
        !declares("network_egress") || hosts.iter().any(|host| !canonical_host_port(host))
    }) {
        return Err(Invalid);
    }
    let env_keys = scope("env_keys")?;
    if env_keys.as_ref().is_some_and(|keys| {
        !declares("env_read")
            || keys.iter().any(|key| {
                key.is_empty()
                    || key.len() > 128
                    || !key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
    }) {
        return Err(Invalid);
    }
    let mut max_calls_per_epoch = BTreeMap::new();
    if let Some(quotas) = fields.get("max_calls_per_epoch") {
        for (capability, value) in quotas.as_object().ok_or(Invalid)? {
            let limit = value.as_u64().ok_or(Invalid)?;
            if !HOST_CAPABILITIES.contains(&capability.as_str())
                || !declares(capability)
                || limit > max_instructions
            {
                return Err(Invalid);
            }
            max_calls_per_epoch.insert(capability.clone(), limit);
        }
    }
    Ok(PublisherHostIoAuthority {
        host_ports,
        env_keys,
        max_calls_per_epoch,
    })
}

fn parse_authority(value: &Value) -> Result<PublisherRuntimeAuthority> {
    use PublisherSourceError::RuntimeAuthorityInvalid as Invalid;
    const FIELDS: &[&str] = &[
        "schema_version",
        "policy_revision",
        "allowed_capabilities",
        "allow_process_shape",
        "max_instructions",
        "max_registers",
        "max_call_depth",
        "max_heap_objects",
        "max_total_memory_bytes",
        "max_console_entries",
        "max_parse_source_bytes",
        "max_parse_tokens",
        "max_parse_recursion_depth",
    ];
    let fields = value.as_object().ok_or(Invalid)?;
    if FIELDS.iter().any(|key| !fields.contains_key(*key))
        || fields
            .keys()
            .any(|key| !FIELDS.contains(&key.as_str()) && key != "host_io")
    {
        return Err(Invalid);
    }
    let string = |field: &str| fields[field].as_str().ok_or(Invalid).map(str::to_owned);
    let integer = |field: &str| fields[field].as_u64().ok_or(Invalid);
    let narrow =
        |field: &str| -> Result<u32> { u32::try_from(integer(field)?).map_err(|_| Invalid) };
    let allowed_capabilities: Vec<String> = fields["allowed_capabilities"]
        .as_array()
        .filter(|capabilities| capabilities.len() <= CAPABILITIES.len())
        .ok_or(Invalid)?
        .iter()
        .map(|capability| capability.as_str().map(str::to_owned).ok_or(Invalid))
        .collect::<Result<_>>()?;
    let unique: std::collections::BTreeSet<_> =
        allowed_capabilities.iter().map(String::as_str).collect();
    if unique.len() != allowed_capabilities.len()
        || unique
            .iter()
            .any(|capability| !CAPABILITIES.contains(capability))
        || ["console", "heap_allocate", "vm_dispatch"]
            .iter()
            .any(|capability| !unique.contains(capability))
    {
        return Err(Invalid);
    }
    let max_instructions = integer("max_instructions")?;
    let host_io = fields
        .get("host_io")
        .filter(|value| !value.is_null())
        .map(|value| parse_host_authority(value, &allowed_capabilities, max_instructions))
        .transpose()?;
    let authority = PublisherRuntimeAuthority {
        schema_version: string("schema_version")?,
        policy_revision: string("policy_revision")?,
        allowed_capabilities,
        allow_process_shape: fields["allow_process_shape"].as_bool().ok_or(Invalid)?,
        max_instructions,
        max_registers: narrow("max_registers")?,
        max_call_depth: narrow("max_call_depth")?,
        max_heap_objects: narrow("max_heap_objects")?,
        max_total_memory_bytes: integer("max_total_memory_bytes")?,
        max_console_entries: narrow("max_console_entries")?,
        max_parse_source_bytes: integer("max_parse_source_bytes")?,
        max_parse_tokens: integer("max_parse_tokens")?,
        max_parse_recursion_depth: integer("max_parse_recursion_depth")?,
        host_io,
    };
    // Match the published native authority envelope, not a consumer's defaults.
    if authority.schema_version != RUNTIME_AUTHORITY_SCHEMA
        || !text_is_bounded(&authority.policy_revision, 128)
        || authority.max_instructions == 0
        || !(1..=65_536).contains(&authority.max_registers)
        || !(1..=10_000).contains(&authority.max_call_depth)
        || authority.max_heap_objects == 0
        || authority.max_total_memory_bytes == 0
        || authority.max_console_entries == 0
        || !(1..=2_097_152).contains(&authority.max_parse_source_bytes)
        || !(1..=131_072).contains(&authority.max_parse_tokens)
        || !(1..=384).contains(&authority.max_parse_recursion_depth)
    {
        return Err(Invalid);
    }
    Ok(authority)
}

fn parse_manifest(bytes: &[u8]) -> Result<(SignedManifest, Option<PublisherRuntimeAuthority>)> {
    use PublisherSourceError::{ManifestInvalid, UnsupportedSchema};
    let value = decode_evidence_json(bytes).map_err(|_| ManifestInvalid)?;
    let object = value.as_object().ok_or(ManifestInvalid)?;
    let schema = object
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or(ManifestInvalid)?;
    match schema {
        REGISTRATION_SCHEMA_V1 if !object.contains_key("runtime_authority") => {}
        REGISTRATION_SCHEMA_V2
            if object
                .get("runtime_authority")
                .is_some_and(Value::is_object) => {}
        _ => return Err(UnsupportedSchema),
    }
    // An absent optional value and a recorded null are not the same wire
    // statement. The canonical version object always records parent_version.
    if !object
        .get("initial_version")
        .and_then(Value::as_object)
        .is_some_and(|version| version.contains_key("parent_version"))
    {
        return Err(ManifestInvalid);
    }
    let manifest: SignedManifest = serde_json::from_value(value).map_err(|_| ManifestInvalid)?;
    let version = &manifest.initial_version;
    if !text_is_bounded(&manifest.name, 256)
        || !text_is_bounded(&manifest.publisher_id, 256)
        || !valid_version(&version.version)
        || version
            .parent_version
            .as_ref()
            .is_some_and(|parent| !valid_version(parent))
        || !valid_digest(&version.content_hash)
        || !text_is_bounded(&version.registered_at, 64)
        || version.compatible_with.len() > 32
        || version
            .compatible_with
            .iter()
            .any(|marker| !text_is_bounded(marker, 128))
        || manifest.tags.len() > 32
        || manifest.tags.iter().any(|tag| !text_is_bounded(tag, 128))
    {
        return Err(ManifestInvalid);
    }
    let authority = manifest
        .runtime_authority
        .as_ref()
        .map(parse_authority)
        .transpose()?;
    Ok((manifest, authority))
}

/// Verify exact publisher-signed bytes and the complete retained capsule frame.
///
/// The caller supplies its independently trusted public key. An embedded key,
/// local registry envelope, or artifact self-hash cannot establish that trust.
/// A v1 statement must omit runtime_authority; v2 requires its complete object.
/// A signature over another byte encoding is not accepted, even if it parses
/// to the same JSON values.
///
/// # Errors
///
/// Rejects oversized input, invalid signatures, ambiguous or unsupported signed
/// statements, invalid authority, altered artifacts, and malformed capsules.
/// Returned errors never include source or untrusted parser diagnostics.
pub fn verify_publisher_source(
    manifest_bytes: &[u8],
    signature: &[u8; 64],
    capsule_bytes: &[u8],
    trusted_publisher: &VerifyingKey,
) -> Result<VerifiedPublisherSource> {
    if manifest_bytes.len() > MAX_PUBLISHER_SOURCE_BYTES
        || capsule_bytes.len() > MAX_PUBLISHER_SOURCE_BYTES
    {
        return Err(PublisherSourceError::InputTooLarge);
    }
    trusted_publisher
        .verify_strict(manifest_bytes, &Signature::from_bytes(signature))
        .map_err(|_| PublisherSourceError::SignatureInvalid)?;
    let (manifest, runtime_authority) = parse_manifest(manifest_bytes)?;
    let artifact_digest = hex::encode(Sha256::digest(capsule_bytes));
    if !bool::from(
        manifest
            .initial_version
            .content_hash
            .as_bytes()
            .ct_eq(artifact_digest.as_bytes()),
    ) {
        return Err(PublisherSourceError::ArtifactHashMismatch);
    }
    let capsule = module_capsule::inspect_authenticated(capsule_bytes)
        .map_err(|_| PublisherSourceError::CapsuleInvalid)?;
    let mut key_id = Sha256::new();
    key_id.update(b"artifact_signing_keyid_v1:");
    key_id.update(32_u64.to_le_bytes());
    key_id.update(trusted_publisher.as_bytes());
    Ok(VerifiedPublisherSource {
        registration_schema: manifest.schema_version,
        package_name: manifest.name,
        publisher_id: manifest.publisher_id,
        version: manifest.initial_version.version,
        manifest_sha256: format!("sha256:{}", hex::encode(Sha256::digest(manifest_bytes))),
        artifact_sha256: format!("sha256:{artifact_digest}"),
        capsule_digest: module_capsule::capsule_digest(capsule_bytes),
        signer_key_id: hex::encode(&key_id.finalize()[..8]),
        signer_public_key_hex: hex::encode(trusted_publisher.as_bytes()),
        runtime_authority,
        capsule,
        graph_report: None,
    })
}

/// Authenticate publisher source and independently rehash its v2/v3 graph report.
/// The witness is the graph object emitted by the product, without a CLI outer
/// envelope. Its input hash, options, modules and observations must match the
/// authenticated capsule. No graph semantics or runtime execution are inferred.
pub fn verify_publisher_source_with_graph_report(
    manifest_bytes: &[u8],
    signature: &[u8; 64],
    capsule_bytes: &[u8],
    trusted_publisher: &VerifyingKey,
    graph_report_bytes: &[u8],
) -> Result<VerifiedPublisherSource> {
    if graph_report_bytes.len() > MAX_SOURCE_GRAPH_REPORT_BYTES {
        return Err(PublisherSourceError::InputTooLarge);
    }
    let mut source =
        verify_publisher_source(manifest_bytes, signature, capsule_bytes, trusted_publisher)?;
    source.graph_report = Some(
        module_capsule::inspect_graph_report(capsule_bytes, graph_report_bytes)
            .map_err(|_| PublisherSourceError::GraphReportInvalid)?,
    );
    Ok(source)
}

fn attach_graph_report(
    source: &mut VerifiedPublisherSource,
    verified_transport: &[u8],
    graph_report_bytes: &[u8],
) -> Result<()> {
    // The whole transport has already passed its format-specific verifier.
    // Decode this retained component rather than reopening any source path.
    let value = decode_evidence_json(verified_transport)
        .map_err(|_| PublisherSourceError::InputJsonInvalid)?;
    let encoded = value
        .get("capsule_base64")
        .and_then(Value::as_str)
        .ok_or(PublisherSourceError::InputInvalid)?;
    let capsule_bytes = decode_component(encoded, MAX_PUBLISHER_SOURCE_BYTES)?;
    source.graph_report = Some(
        module_capsule::inspect_graph_report(&capsule_bytes, graph_report_bytes)
            .map_err(|_| PublisherSourceError::GraphReportInvalid)?,
    );
    Ok(())
}

/// Authenticate source bytes and require the exact caller-selected release.
/// Invalid expected identities fail before candidate parsing; a valid signature
/// over another release is rejected after ordinary source authentication.
pub fn verify_publisher_source_with_expected_identity(
    manifest_bytes: &[u8],
    signature: &[u8; 64],
    capsule_bytes: &[u8],
    trusted_publisher: &VerifyingKey,
    expected: &PublisherSourceExpectedIdentity,
) -> IdentityResult<VerifiedPublisherSource> {
    expected.validate()?;
    let source =
        verify_publisher_source(manifest_bytes, signature, capsule_bytes, trusted_publisher)?;
    expected.require_match(&source)?;
    Ok(source)
}

fn decode_component(encoded: &str, maximum: usize) -> Result<Vec<u8>> {
    if encoded.len() > maximum.div_ceil(3) * 4 {
        return Err(PublisherSourceError::InputTooLarge);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| PublisherSourceError::InputInvalid)?;
    if bytes.len() > maximum {
        return Err(PublisherSourceError::InputTooLarge);
    }
    if STANDARD.encode(&bytes) != encoded {
        return Err(PublisherSourceError::InputInvalid);
    }
    Ok(bytes)
}

/// Decode the bounded publisher-source transport and authenticate its contents.
/// Base64 is canonical and carries the publisher's exact signed bytes; neither
/// JSON input nor signature bytes are regenerated from parsed statements.
///
/// # Errors
///
/// Returns InputJsonInvalid for malformed or duplicate transport JSON,
/// InputInvalid for unsupported transport fields/schema or base64, and the
/// underlying verification error for a rejected publisher statement or capsule.
pub fn verify_publisher_source_input(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
) -> Result<VerifiedPublisherSource> {
    if input_bytes.len() > MAX_PUBLISHER_SOURCE_INPUT_BYTES {
        return Err(PublisherSourceError::InputTooLarge);
    }
    let value =
        decode_evidence_json(input_bytes).map_err(|_| PublisherSourceError::InputJsonInvalid)?;
    let envelope: InputEnvelope =
        serde_json::from_value(value).map_err(|_| PublisherSourceError::InputInvalid)?;
    if envelope.schema_version != PUBLISHER_SOURCE_INPUT_SCHEMA {
        return Err(PublisherSourceError::InputInvalid);
    }
    let manifest_bytes = decode_component(&envelope.manifest_base64, MAX_PUBLISHER_SOURCE_BYTES)?;
    let capsule_bytes = decode_component(&envelope.capsule_base64, MAX_PUBLISHER_SOURCE_BYTES)?;
    verify_publisher_source(
        &manifest_bytes,
        signature,
        &capsule_bytes,
        trusted_publisher,
    )
}

/// Authenticate a portable source transport under an explicit release pin.
pub fn verify_publisher_source_input_with_expected_identity(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
    expected: &PublisherSourceExpectedIdentity,
) -> IdentityResult<VerifiedPublisherSource> {
    expected.validate()?;
    let source = verify_publisher_source_input(input_bytes, signature, trusted_publisher)?;
    expected.require_match(&source)?;
    Ok(source)
}

/// Authenticate a portable source transport and verify a separate graph witness.
/// Optional expected identities come from caller policy, never from the witness.
pub fn verify_publisher_source_input_with_graph_report(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
    graph_report_bytes: &[u8],
    expected: Option<&PublisherSourceExpectedIdentity>,
) -> IdentityResult<VerifiedPublisherSource> {
    if let Some(expected) = expected {
        expected.validate()?;
    }
    if graph_report_bytes.len() > MAX_SOURCE_GRAPH_REPORT_BYTES {
        return Err(PublisherSourceError::InputTooLarge.into());
    }
    let mut source = verify_publisher_source_input(input_bytes, signature, trusted_publisher)?;
    if let Some(expected) = expected {
        expected.require_match(&source)?;
    }
    attach_graph_report(&mut source, input_bytes, graph_report_bytes)?;
    Ok(source)
}

/// Offline Ed25519-authenticated revocation list for publisher source verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherRevocationList {
    pub schema_version: String,
    /// Non-leap RFC3339 with a four-digit year and at most nine fractional digits.
    pub issued_at: String,
    pub revoked_publisher_ids: Vec<String>,
    pub revoked_signer_key_ids: Vec<String>,
    /// Entries formatted as `<package_name>@<version>`.
    pub revoked_package_versions: Vec<String>,
}

/// Single link in a hash-linked publisher version provenance chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherProvenanceLink {
    pub version: String,
    pub parent_version: Option<String>,
    pub content_hash: String,
    pub manifest_sha256: String,
    pub previous_link_sha256: Option<String>,
}

/// Offline Ed25519-authenticated provenance lineage for a publisher package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherProvenanceChain {
    pub schema_version: String,
    pub package_name: String,
    pub publisher_id: String,
    pub links: Vec<PublisherProvenanceLink>,
}

/// Independently anchored trust inputs for offline revocation + provenance verification.
/// The caller supplies the evaluation time and maximum age from its own policy,
/// never from the untrusted artifact. Historical verification can use a retained
/// trusted time; this verifier does not read a wall clock or fetch a newer list.
pub struct PublisherTrustPolicy<'a> {
    pub revocation_authority: &'a VerifyingKey,
    pub revocation_list_bytes: &'a [u8],
    pub revocation_signature: &'a [u8; 64],
    pub evaluation_time: DateTime<Utc>,
    /// Nonzero exclusive validity window: age equal to this limit is stale.
    pub max_revocation_age_secs: u64,
    pub provenance: Option<(&'a VerifyingKey, &'a [u8], &'a [u8; 64])>,
}

/// Caller-selected authorities and freshness policy for a trust transport.
/// These inputs must come from the verifier's policy, not from the candidate.
/// Supplying a provenance authority requires a signed provenance document;
/// omitting the authority requires the transport to omit provenance entirely.
pub struct PublisherTrustAnchors<'a> {
    pub revocation_authority: &'a VerifyingKey,
    pub provenance_authority: Option<&'a VerifyingKey>,
    pub evaluation_time: DateTime<Utc>,
    /// Nonzero exclusive validity window: age equal to this limit is stale.
    pub max_revocation_age_secs: u64,
}

/// Authenticated publisher source combined with verified revocation and optional provenance facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedPublisherSourceWithTrust {
    pub source: VerifiedPublisherSource,
    pub revocation_list_sha256: String,
    pub revocation_authority_public_key_hex: String,
    pub revocation_issued_at: String,
    pub revocation_evaluated_at: String,
    #[serde(serialize_with = "serialize_decimal")]
    pub max_revocation_age_secs: u64,
    pub provenance_chain_sha256: Option<String>,
    pub provenance_authority_public_key_hex: Option<String>,
    pub provenance_link_count: Option<usize>,
}

fn decode_signature(encoded: &str) -> Result<[u8; 64]> {
    if encoded.len() != 128
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PublisherSourceError::InputInvalid);
    }
    let mut signature = [0_u8; 64];
    hex::decode_to_slice(encoded, &mut signature)
        .map_err(|_| PublisherSourceError::InputInvalid)?;
    Ok(signature)
}

/// Authenticate a bounded transport carrying publisher source, signed
/// revocations, and optional signed provenance under independent caller policy.
///
/// Base64 preserves the exact signed document bytes. The transport cannot
/// provide authority keys, an evaluation time, or a freshness window. Provenance
/// evidence and its caller-supplied authority must either both be present or
/// both be absent; an explicit null provenance field is rejected.
///
/// # Errors
///
/// Returns InputTooLarge for oversized transport/components, InputJsonInvalid
/// for malformed or duplicate transport JSON, and InputInvalid for unsupported
/// schema/fields, noncanonical encoding, or incomplete provenance inputs. Other
/// errors come from publisher-source or trust-policy verification.
pub fn verify_publisher_source_trust_input(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
    anchors: &PublisherTrustAnchors<'_>,
) -> Result<VerifiedPublisherSourceWithTrust> {
    if input_bytes.len() > MAX_PUBLISHER_SOURCE_TRUST_INPUT_BYTES {
        return Err(PublisherSourceError::InputTooLarge);
    }
    let value =
        decode_evidence_json(input_bytes).map_err(|_| PublisherSourceError::InputJsonInvalid)?;
    if value
        .get("provenance")
        .is_some_and(|value| !value.is_object())
    {
        return Err(PublisherSourceError::InputInvalid);
    }
    let envelope: TrustInputEnvelope =
        serde_json::from_value(value).map_err(|_| PublisherSourceError::InputInvalid)?;
    if envelope.schema_version != PUBLISHER_SOURCE_TRUST_INPUT_SCHEMA
        || envelope.provenance.is_some() != anchors.provenance_authority.is_some()
    {
        return Err(PublisherSourceError::InputInvalid);
    }
    let manifest_bytes = decode_component(&envelope.manifest_base64, MAX_PUBLISHER_SOURCE_BYTES)?;
    let capsule_bytes = decode_component(&envelope.capsule_base64, MAX_PUBLISHER_SOURCE_BYTES)?;
    let revocation_bytes =
        decode_component(&envelope.revocation_list_base64, MAX_REVOCATION_LIST_BYTES)?;
    let revocation_signature = decode_signature(&envelope.revocation_signature_hex)?;
    let provenance = envelope
        .provenance
        .as_ref()
        .map(|provenance| -> Result<_> {
            Ok((
                decode_component(&provenance.chain_base64, MAX_PROVENANCE_CHAIN_BYTES)?,
                decode_signature(&provenance.signature_hex)?,
            ))
        })
        .transpose()?;
    let provenance = match (anchors.provenance_authority, provenance.as_ref()) {
        (Some(authority), Some((bytes, signature))) => {
            Some((authority, bytes.as_slice(), signature))
        }
        (None, None) => None,
        _ => return Err(PublisherSourceError::InputInvalid),
    };
    verify_publisher_source_with_trust_policy(
        &manifest_bytes,
        signature,
        &capsule_bytes,
        trusted_publisher,
        &PublisherTrustPolicy {
            revocation_authority: anchors.revocation_authority,
            revocation_list_bytes: &revocation_bytes,
            revocation_signature: &revocation_signature,
            evaluation_time: anchors.evaluation_time,
            max_revocation_age_secs: anchors.max_revocation_age_secs,
            provenance,
        },
    )
}

/// Require the expected release as well as independently anchored revocation
/// and provenance evidence. A fresh revocation list cannot substitute a release.
pub fn verify_publisher_source_trust_input_with_expected_identity(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
    anchors: &PublisherTrustAnchors<'_>,
    expected: &PublisherSourceExpectedIdentity,
) -> IdentityResult<VerifiedPublisherSourceWithTrust> {
    expected.validate()?;
    let verified =
        verify_publisher_source_trust_input(input_bytes, signature, trusted_publisher, anchors)?;
    expected.require_match(&verified.source)?;
    Ok(verified)
}

/// Verify independent revocation/provenance policy, optional release identity,
/// and a separate graph commitment witness. A graph report cannot replace a
/// publisher signature, fresh revocation evidence or an independently held pin.
pub fn verify_publisher_source_trust_input_with_graph_report(
    input_bytes: &[u8],
    signature: &[u8; 64],
    trusted_publisher: &VerifyingKey,
    anchors: &PublisherTrustAnchors<'_>,
    graph_report_bytes: &[u8],
    expected: Option<&PublisherSourceExpectedIdentity>,
) -> IdentityResult<VerifiedPublisherSourceWithTrust> {
    if let Some(expected) = expected {
        expected.validate()?;
    }
    if graph_report_bytes.len() > MAX_SOURCE_GRAPH_REPORT_BYTES {
        return Err(PublisherSourceError::InputTooLarge.into());
    }
    let mut verified =
        verify_publisher_source_trust_input(input_bytes, signature, trusted_publisher, anchors)?;
    if let Some(expected) = expected {
        expected.require_match(&verified.source)?;
    }
    attach_graph_report(&mut verified.source, input_bytes, graph_report_bytes)?;
    Ok(verified)
}

/// Compute the domain-separated signing payload for a [`PublisherRevocationList`].
#[must_use]
pub fn revocation_list_signing_payload(raw_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(PUBLISHER_REVOCATION_DOMAIN.len() + 8 + raw_bytes.len());
    payload.extend_from_slice(PUBLISHER_REVOCATION_DOMAIN);
    payload.extend_from_slice(&(raw_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(raw_bytes);
    payload
}

/// Compute the domain-separated signing payload for a [`PublisherProvenanceChain`].
#[must_use]
pub fn provenance_chain_signing_payload(raw_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(PUBLISHER_PROVENANCE_DOMAIN.len() + 8 + raw_bytes.len());
    payload.extend_from_slice(PUBLISHER_PROVENANCE_DOMAIN);
    payload.extend_from_slice(&(raw_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(raw_bytes);
    payload
}

/// Compute the canonical SHA-256 link digest (`sha256:<hex>`) for a [`PublisherProvenanceLink`].
#[must_use]
pub fn provenance_link_digest(link: &PublisherProvenanceLink) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"franken-node/publisher-provenance-link/v1:");
    hasher.update((link.version.len() as u64).to_le_bytes());
    hasher.update(link.version.as_bytes());
    match &link.parent_version {
        Some(parent) => {
            hasher.update([1_u8]);
            hasher.update((parent.len() as u64).to_le_bytes());
            hasher.update(parent.as_bytes());
        }
        None => hasher.update([0_u8]),
    }
    hasher.update((link.content_hash.len() as u64).to_le_bytes());
    hasher.update(link.content_hash.as_bytes());
    hasher.update((link.manifest_sha256.len() as u64).to_le_bytes());
    hasher.update(link.manifest_sha256.as_bytes());
    match &link.previous_link_sha256 {
        Some(prev) => {
            hasher.update([1_u8]);
            hasher.update((prev.len() as u64).to_le_bytes());
            hasher.update(prev.as_bytes());
        }
        None => hasher.update([0_u8]),
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn revocation_issued_at(text: &str) -> Result<DateTime<Utc>> {
    let invalid = PublisherSourceError::RevocationListInvalid;
    let bytes = text.as_bytes();
    if !(20..=35).contains(&bytes.len())
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid);
    }
    let zone_start = if matches!(bytes.last(), Some(b'Z' | b'z')) {
        bytes.len() - 1
    } else {
        bytes.len() - 6
    };
    // Chrono accepts additional fractional digits by truncating them. Reject
    // those signed claims instead of rounding a future or stale boundary.
    if zone_start != 19
        && (!(21..=29).contains(&zone_start)
            || bytes[19] != b'.'
            || !bytes[20..zone_start].iter().all(u8::is_ascii_digit))
    {
        return Err(invalid);
    }
    let parsed = DateTime::parse_from_rfc3339(text).map_err(|_| invalid)?;
    if parsed.nanosecond() >= 1_000_000_000 {
        return Err(invalid);
    }
    Ok(parsed.with_timezone(&Utc))
}

/// Verify publisher-signed source bytes together with a signed revocation list
/// and optional hash-linked, strictly increasing numeric-version lineage.
///
/// Revocation issuance must be non-leap RFC3339 with a four-digit year and at
/// most nine fractional digits, no later than the caller's evaluation time,
/// and younger than its nonzero maximum age. This establishes freshness relative
/// to those explicit inputs, not that the supplied list is the newest published
/// list or that the artifact is authorized to execute.
pub fn verify_publisher_source_with_trust_policy(
    manifest_bytes: &[u8],
    signature: &[u8; 64],
    capsule_bytes: &[u8],
    trusted_publisher: &VerifyingKey,
    policy: &PublisherTrustPolicy<'_>,
) -> Result<VerifiedPublisherSourceWithTrust> {
    if policy.max_revocation_age_secs == 0 {
        return Err(PublisherSourceError::RevocationFreshnessPolicyInvalid);
    }
    if policy.revocation_list_bytes.len() > MAX_REVOCATION_LIST_BYTES {
        return Err(PublisherSourceError::InputTooLarge);
    }
    let revocation_payload = revocation_list_signing_payload(policy.revocation_list_bytes);
    policy
        .revocation_authority
        .verify_strict(
            &revocation_payload,
            &Signature::from_bytes(policy.revocation_signature),
        )
        .map_err(|_| PublisherSourceError::RevocationSignatureInvalid)?;

    let revocation_value = decode_evidence_json(policy.revocation_list_bytes)
        .map_err(|_| PublisherSourceError::RevocationListInvalid)?;
    let revocation_list: PublisherRevocationList = serde_json::from_value(revocation_value)
        .map_err(|_| PublisherSourceError::RevocationListInvalid)?;
    if revocation_list.schema_version != PUBLISHER_REVOCATION_LIST_SCHEMA
        || !text_is_bounded(&revocation_list.issued_at, 64)
        || revocation_list.revoked_publisher_ids.len() > MAX_REVOCATION_ENTRIES
        || revocation_list.revoked_signer_key_ids.len() > MAX_REVOCATION_ENTRIES
        || revocation_list.revoked_package_versions.len() > MAX_REVOCATION_ENTRIES
        || revocation_list
            .revoked_publisher_ids
            .iter()
            .any(|id| !text_is_bounded(id, 256))
        || revocation_list.revoked_signer_key_ids.iter().any(|id| {
            id.len() != 16
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        || revocation_list
            .revoked_package_versions
            .iter()
            .any(|entry| package_version_identity(entry).is_none())
    {
        return Err(PublisherSourceError::RevocationListInvalid);
    }
    let issued_at = revocation_issued_at(&revocation_list.issued_at)?;
    let age = policy
        .evaluation_time
        .signed_duration_since(issued_at)
        .to_std()
        .map_err(|_| PublisherSourceError::RevocationListNotYetValid)?;
    if age >= std::time::Duration::from_secs(policy.max_revocation_age_secs) {
        return Err(PublisherSourceError::RevocationListStale);
    }

    let source =
        verify_publisher_source(manifest_bytes, signature, capsule_bytes, trusted_publisher)?;
    let (parsed_manifest, _) = parse_manifest(manifest_bytes)?;
    let source_version =
        version_components(&source.version).ok_or(PublisherSourceError::ManifestInvalid)?;
    if revocation_list
        .revoked_publisher_ids
        .iter()
        .any(|id| bool::from(id.as_bytes().ct_eq(source.publisher_id.as_bytes())))
        || revocation_list
            .revoked_signer_key_ids
            .iter()
            .any(|id| bool::from(id.as_bytes().ct_eq(source.signer_key_id.as_bytes())))
        || revocation_list
            .revoked_package_versions
            .iter()
            .any(|entry| {
                package_version_identity(entry).is_some_and(|(package, version)| {
                    bool::from(package.as_bytes().ct_eq(source.package_name.as_bytes()))
                        && version == source_version
                })
            })
    {
        return Err(PublisherSourceError::PublisherRevoked);
    }

    let (provenance_chain_sha256, provenance_authority_public_key_hex, provenance_link_count) =
        if let Some((prov_authority, prov_bytes, prov_sig)) = policy.provenance {
            if prov_bytes.len() > MAX_PROVENANCE_CHAIN_BYTES {
                return Err(PublisherSourceError::InputTooLarge);
            }
            let prov_payload = provenance_chain_signing_payload(prov_bytes);
            prov_authority
                .verify_strict(&prov_payload, &Signature::from_bytes(prov_sig))
                .map_err(|_| PublisherSourceError::ProvenanceSignatureInvalid)?;
            let prov_value = decode_evidence_json(prov_bytes)
                .map_err(|_| PublisherSourceError::ProvenanceChainInvalid)?;
            let chain: PublisherProvenanceChain = serde_json::from_value(prov_value)
                .map_err(|_| PublisherSourceError::ProvenanceChainInvalid)?;
            if chain.schema_version != PUBLISHER_PROVENANCE_CHAIN_SCHEMA
                || chain.package_name != source.package_name
                || chain.publisher_id != source.publisher_id
                || chain.links.is_empty()
                || chain.links.len() > MAX_PROVENANCE_LINKS
            {
                return Err(PublisherSourceError::ProvenanceChainInvalid);
            }
            let mut prev_version: Option<&str> = None;
            let mut prev_components = None;
            let mut prev_digest: Option<String> = None;
            for (idx, link) in chain.links.iter().enumerate() {
                let components = version_components(&link.version)
                    .ok_or(PublisherSourceError::ProvenanceChainInvalid)?;
                if prev_components.is_some_and(|previous| components <= previous)
                    || !valid_digest(&link.content_hash)
                    || !link
                        .manifest_sha256
                        .strip_prefix("sha256:")
                        .is_some_and(valid_digest)
                {
                    return Err(PublisherSourceError::ProvenanceChainInvalid);
                }
                if idx == 0 {
                    if link.parent_version.is_some() || link.previous_link_sha256.is_some() {
                        return Err(PublisherSourceError::ProvenanceChainInvalid);
                    }
                } else if link.parent_version.as_deref() != prev_version
                    || link.previous_link_sha256.as_deref() != prev_digest.as_deref()
                {
                    return Err(PublisherSourceError::ProvenanceChainInvalid);
                }
                prev_version = Some(&link.version);
                prev_components = Some(components);
                prev_digest = Some(provenance_link_digest(link));
            }
            let tip = chain
                .links
                .last()
                .ok_or(PublisherSourceError::ProvenanceChainInvalid)?;
            if tip.version != source.version
                || tip.parent_version != parsed_manifest.initial_version.parent_version
                || !bool::from(
                    tip.content_hash
                        .as_bytes()
                        .ct_eq(parsed_manifest.initial_version.content_hash.as_bytes()),
                )
                || !bool::from(
                    tip.manifest_sha256
                        .as_bytes()
                        .ct_eq(source.manifest_sha256.as_bytes()),
                )
            {
                return Err(PublisherSourceError::ProvenanceChainInvalid);
            }
            (
                Some(format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(prov_bytes))
                )),
                Some(hex::encode(prov_authority.as_bytes())),
                Some(chain.links.len()),
            )
        } else {
            (None, None, None)
        };

    Ok(VerifiedPublisherSourceWithTrust {
        source,
        revocation_list_sha256: format!(
            "sha256:{}",
            hex::encode(Sha256::digest(policy.revocation_list_bytes))
        ),
        revocation_authority_public_key_hex: hex::encode(policy.revocation_authority.as_bytes()),
        revocation_issued_at: revocation_list.issued_at,
        revocation_evaluated_at: policy
            .evaluation_time
            .to_rfc3339_opts(SecondsFormat::AutoSi, true),
        max_revocation_age_secs: policy.max_revocation_age_secs,
        provenance_chain_sha256,
        provenance_authority_public_key_hex,
        provenance_link_count,
    })
}

/// Authenticate source and trust-policy evidence, then require the caller's
/// exact release identity. Signature, revocation and provenance checks retain
/// their existing meaning; an identity match never grants execution authority.
pub fn verify_publisher_source_with_trust_policy_and_expected_identity(
    manifest_bytes: &[u8],
    signature: &[u8; 64],
    capsule_bytes: &[u8],
    trusted_publisher: &VerifyingKey,
    policy: &PublisherTrustPolicy<'_>,
    expected: &PublisherSourceExpectedIdentity,
) -> IdentityResult<VerifiedPublisherSourceWithTrust> {
    expected.validate()?;
    let verified = verify_publisher_source_with_trust_policy(
        manifest_bytes,
        signature,
        capsule_bytes,
        trusted_publisher,
        policy,
    )?;
    expected.require_match(&verified.source)?;
    Ok(verified)
}

/// Offline verification of a single-subject SLSA v1 statement. The operator
/// must independently assess the platform as hosted and pin its key. A DSSE
/// signature by itself says nothing about the builder's isolation controls.
pub mod hosted_build {
    use super::{Signature, VerifyingKey, decode_evidence_json, valid_digest};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use subtle::ConstantTimeEq;

    pub const MAX_POLICY_BYTES: usize = 64 * 1024;
    pub const MAX_ENVELOPE_BYTES: usize = 512 * 1024;
    const CONTENT_TYPE: &str = "application/vnd.in-toto+json";

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        schema_version: String,
        publisher_public_key_hex: String,
        package_name: String,
        version: String,
        builder_public_key_hex: String,
        builder_id: String,
        build_type: String,
        invocation_id: String,
        source_repository_url: String,
        vcs_commit_sha: String,
        input_sha256: String,
        external_parameters: BTreeMap<String, String>,
    }

    /// Supply these fields from a verified publisher manifest and the digest
    /// recomputed over the package. This check grants no execution authority.
    pub struct PublishedPackage<'a> {
        pub publisher_public_key_hex: &'a str,
        pub name: &'a str,
        pub version: &'a str,
        pub file_name: &'a str,
        pub sha256: &'a str,
        pub source_repository_url: &'a str,
        pub vcs_commit_sha: &'a str,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct VerifiedHostedBuild {
        pub policy_sha256: String,
        pub statement_sha256: String,
        pub builder_key_sha256: String,
        pub invocation_id_sha256: String,
        pub input_sha256: String,
        pub package_sha256: String,
    }

    /// The signed subject is private until it matches the caller's package.
    pub struct HostedBuild {
        policy: Policy,
        file_name: String,
        verified: VerifiedHostedBuild,
    }

    fn decode(value: &Value) -> Result<Vec<u8>, &'static str> {
        let text = value.as_str().ok_or("INVALID_DSSE_ENCODING")?;
        [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(text).ok())
            .ok_or("INVALID_DSSE_ENCODING")
    }

    fn key(text: &str) -> Result<VerifyingKey, &'static str> {
        let mut bytes = [0; 32];
        if !valid_digest(text) || hex::decode_to_slice(text, &mut bytes).is_err() {
            return Err("INVALID_BUILD_POLICY_KEY");
        }
        VerifyingKey::from_bytes(&bytes)
            .ok()
            .filter(|key| !key.is_weak())
            .ok_or("INVALID_BUILD_POLICY_KEY")
    }

    fn single(value: &Value) -> Result<&Value, &'static str> {
        match value.as_array().map(Vec::as_slice) {
            Some([item]) => Ok(item),
            _ => Err("AMBIGUOUS_BUILD_EVIDENCE"),
        }
    }

    fn matches_pin(value: &Value, expected: &str) -> bool {
        value
            .as_str()
            .is_some_and(|text| bool::from(text.as_bytes().ct_eq(expected.as_bytes())))
    }

    impl HostedBuild {
        /// Authenticate the exact DSSE bytes once, before interpreting any
        /// statement fields. The optional keyid hint never selects a key.
        pub fn authenticate(policy: &[u8], envelope: &[u8]) -> Result<Self, &'static str> {
            if policy.len() > MAX_POLICY_BYTES || envelope.len() > MAX_ENVELOPE_BYTES {
                return Err("BUILD_EVIDENCE_TOO_LARGE");
            }
            let policy_sha256 = hex::encode(Sha256::digest(policy));
            let policy: Policy = serde_json::from_value(
                decode_evidence_json(policy).map_err(|_| "INVALID_BUILD_POLICY")?,
            )
            .map_err(|_| "INVALID_BUILD_POLICY")?;
            if policy.schema_version != "franken-node/hosted-build-policy/v1"
                || !valid_digest(&policy.input_sha256)
                || !matches!(policy.vcs_commit_sha.len(), 40 | 64)
                || !policy
                    .vcs_commit_sha
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || [
                    &policy.builder_id,
                    &policy.invocation_id,
                    &policy.build_type,
                    &policy.package_name,
                    &policy.version,
                    &policy.source_repository_url,
                ]
                .iter()
                .any(|s| {
                    s.trim().is_empty() || s.trim() != s.as_str() || s.chars().any(char::is_control)
                })
            {
                return Err("INVALID_BUILD_POLICY");
            }
            let builder = key(&policy.builder_public_key_hex)?;
            if builder == key(&policy.publisher_public_key_hex)? {
                return Err("BUILDER_IS_PUBLISHER");
            }
            let envelope = decode_evidence_json(envelope).map_err(|_| "INVALID_DSSE_ENVELOPE")?;
            if envelope["payloadType"] != CONTENT_TYPE {
                return Err("INVALID_DSSE_PAYLOAD_TYPE");
            }
            let payload = decode(&envelope["payload"])?;
            let bytes = decode(&single(&envelope["signatures"])?["sig"])?;
            let signature =
                Signature::from_slice(&bytes).map_err(|_| "INVALID_BUILDER_SIGNATURE")?;
            let mut pae = format!(
                "DSSEv1 {} {CONTENT_TYPE} {} ",
                CONTENT_TYPE.len(),
                payload.len()
            )
            .into_bytes();
            pae.extend_from_slice(&payload);
            builder
                .verify_strict(&pae, &signature)
                .map_err(|_| "INVALID_BUILDER_SIGNATURE")?;

            let statement =
                decode_evidence_json(&payload).map_err(|_| "INVALID_BUILD_STATEMENT")?;
            if statement["_type"] != "https://in-toto.io/Statement/v1"
                || statement["predicateType"] != "https://slsa.dev/provenance/v1"
            {
                return Err("INVALID_BUILD_STATEMENT");
            }
            let predicate = &statement["predicate"];
            let run = &predicate["runDetails"];
            let definition = &predicate["buildDefinition"];
            if run["builder"]["id"] != policy.builder_id
                || run["metadata"]["invocationId"] != policy.invocation_id
                || definition["buildType"] != policy.build_type
                || definition["externalParameters"] != serde_json::json!(policy.external_parameters)
            {
                return Err("BUILD_POLICY_MISMATCH");
            }
            let source = single(&definition["resolvedDependencies"])?;
            if !matches_pin(&source["uri"], &policy.source_repository_url)
                || !matches_pin(&source["digest"]["gitCommit"], &policy.vcs_commit_sha)
                || !matches_pin(&source["digest"]["sha256"], &policy.input_sha256)
            {
                return Err("BUILD_INPUT_MISMATCH");
            }
            let subject = single(&statement["subject"])?;
            let file_name = subject["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("INVALID_BUILD_SUBJECT")?;
            let package_sha256 = subject["digest"]["sha256"]
                .as_str()
                .filter(|s| valid_digest(s))
                .ok_or("INVALID_BUILD_SUBJECT")?;
            let verified = VerifiedHostedBuild {
                policy_sha256,
                statement_sha256: hex::encode(Sha256::digest(&payload)),
                builder_key_sha256: hex::encode(Sha256::digest(builder.as_bytes())),
                invocation_id_sha256: hex::encode(Sha256::digest(policy.invocation_id.as_bytes())),
                input_sha256: policy.input_sha256.clone(),
                package_sha256: package_sha256.to_owned(),
            };
            Ok(Self {
                policy,
                file_name: file_name.to_owned(),
                verified,
            })
        }

        /// Only a match against the original publisher, source and exact
        /// artifact can satisfy the caller's hosted minimum.
        pub fn verify_package(
            &self,
            package: PublishedPackage<'_>,
        ) -> Result<VerifiedHostedBuild, &'static str> {
            if package.publisher_public_key_hex != self.policy.publisher_public_key_hex
                || package.name != self.policy.package_name
                || package.version != self.policy.version
                || package.file_name != self.file_name
                || !bool::from(
                    package
                        .sha256
                        .as_bytes()
                        .ct_eq(self.verified.package_sha256.as_bytes()),
                )
                || package.source_repository_url != self.policy.source_repository_url
                || package.vcs_commit_sha != self.policy.vcs_commit_sha
            {
                return Err("BUILD_PACKAGE_MISMATCH");
            }
            Ok(self.verified.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    #[test]
    fn hosted_build_checks_external_dsse_vector_and_all_operator_pins() {
        use hosted_build::{HostedBuild, MAX_ENVELOPE_BYTES, PublishedPackage};

        // Generated separately with Python cryptography Ed25519 over DSSEv1
        // (28 type bytes, 630 payload bytes). No signing key is needed here.
        let payload = concat!(
            r#"{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","#,
            r#""subject":[{"name":"plugin.tgz","digest":{"sha256":"bc4a71180870f7945155fbb02f4b0a2e3faa2a62d6d31b7039013055ed19869a"}}],"#,
            r#""predicate":{"buildDefinition":{"buildType":"https://build.example/tar","externalParameters":{"target":"linux"},"#,
            r#""resolvedDependencies":[{"uri":"https://example.test/a","digest":{"gitCommit":"abababababababababababababababababababab","#,
            r#""sha256":"c96c6d5be8d08a12e7b5cdc1b207fa6b2430974c86803d8891675e76fd992c20"}}]},"#,
            r#""runDetails":{"builder":{"id":"https://build.example/builder"},"metadata":{"invocationId":"build-42"}}}}"#
        );
        let publisher = "d6cd8c4cb30ae32a667fc9aa9dd6ba77138aa9ce52a29ff35642e9491e8ecf7c";
        let policy = json!({
            "schema_version": "franken-node/hosted-build-policy/v1",
            "builder_public_key_hex": "7fec1da89922c914938fc86d789767d9d0f96749f5a34cf412ca8a1eb5d8c012",
            "publisher_public_key_hex": publisher,
            "package_name": "plugin", "version": "1.0.0",
            "source_repository_url": "https://example.test/a",
            "vcs_commit_sha": "ab".repeat(20),
            "input_sha256": hex::encode(Sha256::digest(b"input")),
            "invocation_id": "build-42", "builder_id": "https://build.example/builder",
            "build_type": "https://build.example/tar", "external_parameters": {"target": "linux"}
        });
        let envelope = json!({
            "payloadType": "application/vnd.in-toto+json", "payload": STANDARD.encode(payload),
            "signatures": [{
                "keyid": "untrusted-hint",
                "sig": "BxnUFYioO-6x6qyygm1RkZIk8-CSNJyh7NoHTwP6SIqqL1vQuGMOpOfm9pIl3qw_iupumqzNadbcgDG56Z6bBQ=="
            }]
        });
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let pins = serde_json::to_vec(&policy).unwrap();
        let proof = HostedBuild::authenticate(&pins, &bytes).unwrap();
        let digest = hex::encode(Sha256::digest(b"package"));
        let revision = "ab".repeat(20);
        let package = || PublishedPackage {
            publisher_public_key_hex: publisher,
            name: "plugin",
            version: "1.0.0",
            file_name: "plugin.tgz",
            sha256: &digest,
            source_repository_url: "https://example.test/a",
            vcs_commit_sha: &revision,
        };
        assert_eq!(
            proof.verify_package(package()).unwrap().statement_sha256,
            "dc0ed843f0e6bcea451f2741bc09f107a9fee0b6cb69a9ea4964eb689814ec3a"
        );
        for field in [
            "publisher_public_key_hex",
            "name",
            "version",
            "file_name",
            "sha256",
            "source_repository_url",
            "vcs_commit_sha",
        ] {
            let mut other = package();
            match field {
                "publisher_public_key_hex" => other.publisher_public_key_hex = "other",
                "name" => other.name = "other",
                "version" => other.version = "1.0.1",
                "file_name" => other.file_name = "other.tgz",
                "sha256" => other.sha256 = "wrong",
                "source_repository_url" => other.source_repository_url = "other",
                _ => other.vcs_commit_sha = "other",
            }
            assert!(proof.verify_package(other).is_err(), "{field}");
        }
        for (field, replacement) in [
            ("builder_public_key_hex", json!(publisher)),
            ("builder_id", json!("https://other.example")),
            ("invocation_id", json!("build-41")),
            ("build_type", json!("https://build.example/other")),
            (
                "external_parameters",
                json!({"target": "linux", "extra": "1"}),
            ),
            ("source_repository_url", json!("https://example.test/b")),
            ("vcs_commit_sha", json!("cd".repeat(20))),
            ("input_sha256", json!("12".repeat(32))),
        ] {
            let mut changed = policy.clone();
            changed[field] = replacement;
            assert!(
                HostedBuild::authenticate(&serde_json::to_vec(&changed).unwrap(), &bytes).is_err()
            );
        }
        let duplicate = policy
            .to_string()
            .replacen('{', r#"{"builder_id":"other","#, 1);
        assert!(HostedBuild::authenticate(duplicate.as_bytes(), &bytes).is_err());
        let mut tampered = envelope;
        tampered["payload"] = json!(STANDARD.encode(format!("{payload} ")));
        assert!(HostedBuild::authenticate(&pins, &serde_json::to_vec(&tampered).unwrap()).is_err());
        assert!(HostedBuild::authenticate(&pins, &vec![0; MAX_ENVELOPE_BYTES + 1]).is_err());
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x5b; 32])
    }

    fn evaluation_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-11T00:30:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn producer_vectors() -> Vec<Value> {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/module_source_capsules.json"
        ))
        .unwrap();
        assert_eq!(fixture["execution_performed"], false);
        fixture["vectors"].as_array().unwrap().clone()
    }

    fn capsule() -> Vec<u8> {
        STANDARD
            .decode(
                producer_vectors()[0]["module_sources"]["capsule_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap()
    }

    fn authority() -> Value {
        json!({
            "schema_version": RUNTIME_AUTHORITY_SCHEMA,
            "policy_revision": "publisher-policy-1",
            "allowed_capabilities": ["builtin", "console", "heap_allocate", "module_load", "vm_dispatch"],
            "allow_process_shape": false,
            "max_instructions": u64::MAX,
            "max_registers": 65_536,
            "max_call_depth": 10_000,
            "max_heap_objects": u32::MAX,
            "max_total_memory_bytes": u64::MAX,
            "max_console_entries": u32::MAX,
            "max_parse_source_bytes": 2_097_152,
            "max_parse_tokens": 131_072,
            "max_parse_recursion_depth": 384,
        })
    }

    fn manifest(bytes: &[u8], with_authority: bool) -> Value {
        let mut value = json!({
            "schema_version": REGISTRATION_SCHEMA_V1,
            "name": "publisher-package",
            "publisher_id": "publisher-1",
            "initial_version": {
                "version": "1.2.3",
                "parent_version": null,
                "content_hash": hex::encode(Sha256::digest(bytes)),
                "registered_at": "2026-11-10T00:00:00Z",
                "compatible_with": [],
            },
            "tags": ["source-capsule"],
        });
        if with_authority {
            value["schema_version"] = json!(REGISTRATION_SCHEMA_V2);
            value["runtime_authority"] = authority();
        }
        value
    }

    fn verify_signed(raw: &[u8], capsule: &[u8]) -> Result<VerifiedPublisherSource> {
        verify_publisher_source(
            raw,
            &key().sign(raw).to_bytes(),
            capsule,
            &key().verifying_key(),
        )
    }

    fn verify_value(value: &Value, capsule: &[u8]) -> Result<VerifiedPublisherSource> {
        verify_signed(&serde_json::to_vec(value).unwrap(), capsule)
    }

    fn transport(manifest: &[u8], capsule: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema_version": PUBLISHER_SOURCE_INPUT_SCHEMA,
            "manifest_base64": STANDARD.encode(manifest),
            "capsule_base64": STANDARD.encode(capsule),
        }))
        .unwrap()
    }

    fn trust_transport() -> (Value, [u8; 64]) {
        let capsule_bytes = capsule();
        let manifest_bytes = serde_json::to_vec(&manifest(&capsule_bytes, true)).unwrap();
        let publisher_signature = key().sign(&manifest_bytes).to_bytes();
        let revocations = serde_json::to_vec(&PublisherRevocationList {
            schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
            issued_at: "2026-11-11T00:00:00Z".into(),
            revoked_publisher_ids: vec![],
            revoked_signer_key_ids: vec![],
            revoked_package_versions: vec![],
        })
        .unwrap();
        let provenance = serde_json::to_vec(&PublisherProvenanceChain {
            schema_version: PUBLISHER_PROVENANCE_CHAIN_SCHEMA.into(),
            package_name: "publisher-package".into(),
            publisher_id: "publisher-1".into(),
            links: vec![PublisherProvenanceLink {
                version: "1.2.3".into(),
                parent_version: None,
                content_hash: hex::encode(Sha256::digest(&capsule_bytes)),
                manifest_sha256: format!("sha256:{}", hex::encode(Sha256::digest(&manifest_bytes))),
                previous_link_sha256: None,
            }],
        })
        .unwrap();
        let revocation_signer = SigningKey::from_bytes(&[0x71; 32]);
        let provenance_signer = SigningKey::from_bytes(&[0x72; 32]);
        (
            json!({
                "schema_version": PUBLISHER_SOURCE_TRUST_INPUT_SCHEMA,
                "manifest_base64": STANDARD.encode(&manifest_bytes),
                "capsule_base64": STANDARD.encode(&capsule_bytes),
                "revocation_list_base64": STANDARD.encode(&revocations),
                "revocation_signature_hex": hex::encode(revocation_signer.sign(&revocation_list_signing_payload(&revocations)).to_bytes()),
                "provenance": {
                    "chain_base64": STANDARD.encode(&provenance),
                    "signature_hex": hex::encode(provenance_signer.sign(&provenance_chain_signing_payload(&provenance)).to_bytes()),
                },
            }),
            publisher_signature,
        )
    }

    fn verify_trust_transport(
        value: &Value,
        signature: &[u8; 64],
        with_provenance: bool,
    ) -> Result<VerifiedPublisherSourceWithTrust> {
        let revocation_authority = SigningKey::from_bytes(&[0x71; 32]).verifying_key();
        let provenance_authority = SigningKey::from_bytes(&[0x72; 32]).verifying_key();
        verify_publisher_source_trust_input(
            &serde_json::to_vec(value).unwrap(),
            signature,
            &key().verifying_key(),
            &PublisherTrustAnchors {
                revocation_authority: &revocation_authority,
                provenance_authority: with_provenance.then_some(&provenance_authority),
                evaluation_time: evaluation_time(),
                max_revocation_age_secs: 3600,
            },
        )
    }

    fn header(bytes: &[u8]) -> (&str, &[u8]) {
        let end = 12 + u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        (std::str::from_utf8(&bytes[12..end]).unwrap(), &bytes[end..])
    }

    fn frame(metadata: &str, payload: &[u8]) -> Vec<u8> {
        let mut bytes = b"FNSGCAP1".to_vec();
        bytes.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
        bytes.extend_from_slice(metadata.as_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    fn expected_release(
        manifest_bytes: &[u8],
        capsule_bytes: &[u8],
    ) -> PublisherSourceExpectedIdentity {
        let metadata: Value = serde_json::from_str(header(capsule_bytes).0).unwrap();
        PublisherSourceExpectedIdentity {
            manifest_sha256: format!("sha256:{}", hex::encode(Sha256::digest(manifest_bytes))),
            source_artifact_sha256: Some(format!(
                "sha256:{}",
                hex::encode(Sha256::digest(capsule_bytes))
            )),
            graph_input_hash: Some(metadata["graph_hash"].as_str().unwrap().into()),
        }
    }

    fn graph_witness_source() -> (Vec<u8>, Vec<u8>, [u8; 64]) {
        let capsule_bytes = STANDARD
            .decode(
                producer_vectors()[2]["module_sources"]["capsule_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let manifest_bytes = serde_json::to_vec(&manifest(&capsule_bytes, true)).unwrap();
        let signature = key().sign(&manifest_bytes).to_bytes();
        (capsule_bytes, manifest_bytes, signature)
    }

    const GRAPH_WITNESS: &[u8] =
        include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json");

    #[test]
    fn graph_witness_api_authenticates_and_pins_the_complete_source_commitment() {
        let (capsule_bytes, manifest_bytes, signature) = graph_witness_source();
        let expected = expected_release(&manifest_bytes, &capsule_bytes);
        let verified = verify_publisher_source_with_graph_report(
            &manifest_bytes,
            &signature,
            &capsule_bytes,
            &key().verifying_key(),
            GRAPH_WITNESS,
        )
        .unwrap();
        let commitment = verified.graph_report.as_ref().unwrap();
        assert!(commitment.graph_hash_recomputed);
        assert!(!commitment.graph_semantics_reconstructed);
        assert!(!verified.capsule.graph_hash_recomputed);
        assert_eq!(
            commitment.graph_input_hash,
            verified.capsule.graph_input_hash
        );
        assert_eq!(commitment.capsule_digest, verified.capsule_digest);
        assert_eq!(commitment.module_count, 3);
        assert_eq!(
            verify_publisher_source_input_with_graph_report(
                &transport(&manifest_bytes, &capsule_bytes),
                &signature,
                &key().verifying_key(),
                GRAPH_WITNESS,
                Some(&expected),
            )
            .unwrap(),
            verified,
        );
        let capsule_only = verify_signed(&manifest_bytes, &capsule_bytes).unwrap();
        assert!(capsule_only.graph_report.is_none());
        assert!(
            serde_json::to_value(&capsule_only)
                .unwrap()
                .get("graph_report")
                .is_none()
        );

        let mut wrong_release = expected;
        wrong_release.manifest_sha256 = format!("sha256:{}", "0".repeat(64));
        assert_eq!(
            verify_publisher_source_input_with_graph_report(
                &transport(&manifest_bytes, &capsule_bytes),
                &signature,
                &key().verifying_key(),
                GRAPH_WITNESS,
                Some(&wrong_release),
            ),
            Err(PublisherSourceIdentityError::ExpectedIdentityMismatch),
        );
        assert_eq!(
            verify_publisher_source_with_graph_report(
                &manifest_bytes,
                &[0_u8; 64],
                &capsule_bytes,
                &key().verifying_key(),
                GRAPH_WITNESS,
            ),
            Err(PublisherSourceError::SignatureInvalid),
        );
        assert_eq!(
            verify_publisher_source_with_graph_report(
                &manifest_bytes,
                &signature,
                &capsule_bytes,
                &key().verifying_key(),
                b"{}",
            ),
            Err(PublisherSourceError::GraphReportInvalid),
        );
    }

    #[test]
    fn graph_witness_trust_api_preserves_revocation_provenance_and_identity_policy() {
        let (capsule_bytes, manifest_bytes, signature) = graph_witness_source();
        let (mut packet, _) = trust_transport();
        packet["manifest_base64"] = json!(STANDARD.encode(&manifest_bytes));
        packet["capsule_base64"] = json!(STANDARD.encode(&capsule_bytes));
        let revocation_signer = SigningKey::from_bytes(&[0x71; 32]);
        let revocation_authority = revocation_signer.verifying_key();
        let provenance_authority = SigningKey::from_bytes(&[0x72; 32]).verifying_key();
        let mut anchors = PublisherTrustAnchors {
            revocation_authority: &revocation_authority,
            provenance_authority: Some(&provenance_authority),
            evaluation_time: evaluation_time(),
            max_revocation_age_secs: 3600,
        };
        let expected = expected_release(&manifest_bytes, &capsule_bytes);
        // The old valid provenance statement binds a different source release.
        assert_eq!(
            verify_publisher_source_trust_input_with_graph_report(
                &serde_json::to_vec(&packet).unwrap(),
                &signature,
                &key().verifying_key(),
                &anchors,
                GRAPH_WITNESS,
                Some(&expected),
            ),
            Err(PublisherSourceIdentityError::Source(
                PublisherSourceError::ProvenanceChainInvalid,
            )),
        );
        packet.as_object_mut().unwrap().remove("provenance");
        anchors.provenance_authority = None;
        let verified = verify_publisher_source_trust_input_with_graph_report(
            &serde_json::to_vec(&packet).unwrap(),
            &signature,
            &key().verifying_key(),
            &anchors,
            GRAPH_WITNESS,
            Some(&expected),
        )
        .unwrap();
        assert!(verified.source.graph_report.unwrap().graph_hash_recomputed);
        assert!(verified.provenance_chain_sha256.is_none());

        let revocations = serde_json::to_vec(&PublisherRevocationList {
            schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
            issued_at: "2026-11-11T00:00:00Z".into(),
            revoked_publisher_ids: vec!["publisher-1".into()],
            revoked_signer_key_ids: vec![],
            revoked_package_versions: vec![],
        })
        .unwrap();
        packet["revocation_list_base64"] = json!(STANDARD.encode(&revocations));
        packet["revocation_signature_hex"] = json!(hex::encode(
            revocation_signer
                .sign(&revocation_list_signing_payload(&revocations))
                .to_bytes(),
        ));
        assert_eq!(
            verify_publisher_source_trust_input_with_graph_report(
                &serde_json::to_vec(&packet).unwrap(),
                &signature,
                &key().verifying_key(),
                &anchors,
                GRAPH_WITNESS,
                Some(&expected),
            ),
            Err(PublisherSourceIdentityError::Source(
                PublisherSourceError::PublisherRevoked
            )),
        );
    }

    #[test]
    fn expected_identity_authenticates_exact_release_without_reconstructing_graph() {
        let capsule_bytes = capsule();
        for with_authority in [false, true] {
            let raw = serde_json::to_vec(&manifest(&capsule_bytes, with_authority)).unwrap();
            let signature = key().sign(&raw).to_bytes();
            let expected = expected_release(&raw, &capsule_bytes);
            let verified = verify_publisher_source_with_expected_identity(
                &raw,
                &signature,
                &capsule_bytes,
                &key().verifying_key(),
                &expected,
            )
            .unwrap();
            assert_eq!(verified, verify_signed(&raw, &capsule_bytes).unwrap());
            assert!(!verified.capsule.graph_hash_recomputed);
            assert_eq!(
                verify_publisher_source_input_with_expected_identity(
                    &transport(&raw, &capsule_bytes),
                    &signature,
                    &key().verifying_key(),
                    &expected,
                )
                .unwrap(),
                verified
            );
            let manifest_only = PublisherSourceExpectedIdentity {
                source_artifact_sha256: None,
                graph_input_hash: None,
                ..expected
            };
            assert!(
                verify_publisher_source_with_expected_identity(
                    &raw,
                    &signature,
                    &capsule_bytes,
                    &key().verifying_key(),
                    &manifest_only,
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn expected_identity_refuses_validly_signed_version_authority_and_exact_byte_substitutions() {
        let capsule_bytes = capsule();
        let approved = manifest(&capsule_bytes, true);
        let approved_bytes = serde_json::to_vec(&approved).unwrap();
        let expected = expected_release(&approved_bytes, &capsule_bytes);
        let mut other_version = approved.clone();
        other_version["initial_version"]["version"] = json!("9.8.7");
        let mut other_authority = approved.clone();
        other_authority["runtime_authority"]["policy_revision"] = json!("another-approved-policy");
        for raw in [
            serde_json::to_vec(&other_version).unwrap(),
            serde_json::to_vec(&other_authority).unwrap(),
            serde_json::to_vec_pretty(&approved).unwrap(),
        ] {
            assert!(verify_signed(&raw, &capsule_bytes).is_ok());
            assert_eq!(
                verify_publisher_source_with_expected_identity(
                    &raw,
                    &key().sign(&raw).to_bytes(),
                    &capsule_bytes,
                    &key().verifying_key(),
                    &expected,
                ),
                Err(PublisherSourceIdentityError::ExpectedIdentityMismatch)
            );
        }
        for field in 0..3 {
            let mut mismatch = expected.clone();
            let wrong = format!("sha256:{}", "0".repeat(64));
            match field {
                0 => mismatch.manifest_sha256 = wrong,
                1 => mismatch.source_artifact_sha256 = Some(wrong),
                _ => mismatch.graph_input_hash = Some(wrong),
            }
            assert_eq!(
                verify_publisher_source_input_with_expected_identity(
                    &transport(&approved_bytes, &capsule_bytes),
                    &key().sign(&approved_bytes).to_bytes(),
                    &key().verifying_key(),
                    &mismatch,
                ),
                Err(PublisherSourceIdentityError::ExpectedIdentityMismatch)
            );
        }
        assert_eq!(
            verify_publisher_source_with_expected_identity(
                &approved_bytes,
                &[0; 64],
                &capsule_bytes,
                &key().verifying_key(),
                &expected,
            ),
            Err(PublisherSourceIdentityError::Source(
                PublisherSourceError::SignatureInvalid
            ))
        );
    }

    #[test]
    fn expected_identity_malformed_pins_fail_before_candidate_input() {
        let valid = format!("sha256:{}", "a".repeat(64));
        for invalid in [
            String::new(),
            "a".repeat(64),
            format!("sha256:{}", "A".repeat(64)),
            format!("{valid}\n"),
            format!(" {valid}"),
            format!("{valid}0"),
        ] {
            for field in 0..3 {
                let mut expected = PublisherSourceExpectedIdentity {
                    manifest_sha256: valid.clone(),
                    source_artifact_sha256: None,
                    graph_input_hash: None,
                };
                match field {
                    0 => expected.manifest_sha256 = invalid.clone(),
                    1 => expected.source_artifact_sha256 = Some(invalid.clone()),
                    _ => expected.graph_input_hash = Some(invalid.clone()),
                }
                assert_eq!(
                    verify_publisher_source_input_with_expected_identity(
                        b"not JSON",
                        &[0; 64],
                        &key().verifying_key(),
                        &expected,
                    ),
                    Err(PublisherSourceIdentityError::ExpectedIdentityInvalid)
                );
            }
        }
    }

    #[test]
    fn expected_identity_applies_to_fresh_trust_policy_and_portable_transport() {
        let (mut envelope, _) = trust_transport();
        envelope.as_object_mut().unwrap().remove("provenance");
        let capsule_bytes = STANDARD
            .decode(envelope["capsule_base64"].as_str().unwrap())
            .unwrap();
        let approved_raw = STANDARD
            .decode(envelope["manifest_base64"].as_str().unwrap())
            .unwrap();
        let expected = expected_release(&approved_raw, &capsule_bytes);
        let revocation_bytes = STANDARD
            .decode(envelope["revocation_list_base64"].as_str().unwrap())
            .unwrap();
        let revocation_signature =
            decode_signature(envelope["revocation_signature_hex"].as_str().unwrap()).unwrap();
        let revocation_authority = SigningKey::from_bytes(&[0x71; 32]).verifying_key();
        let anchors = PublisherTrustAnchors {
            revocation_authority: &revocation_authority,
            provenance_authority: None,
            evaluation_time: evaluation_time(),
            max_revocation_age_secs: 3600,
        };
        let policy = PublisherTrustPolicy {
            revocation_authority: &revocation_authority,
            revocation_list_bytes: &revocation_bytes,
            revocation_signature: &revocation_signature,
            evaluation_time: evaluation_time(),
            max_revocation_age_secs: 3600,
            provenance: None,
        };
        for substitute in [false, true] {
            let mut candidate: Value = serde_json::from_slice(&approved_raw).unwrap();
            if substitute {
                candidate["initial_version"]["version"] = json!("9.8.7");
            }
            let raw = serde_json::to_vec(&candidate).unwrap();
            let signature = key().sign(&raw).to_bytes();
            envelope["manifest_base64"] = json!(STANDARD.encode(&raw));
            let transport = serde_json::to_vec(&envelope).unwrap();
            assert!(
                verify_publisher_source_trust_input(
                    &transport,
                    &signature,
                    &key().verifying_key(),
                    &anchors
                )
                .is_ok()
            );
            let from_transport = verify_publisher_source_trust_input_with_expected_identity(
                &transport,
                &signature,
                &key().verifying_key(),
                &anchors,
                &expected,
            );
            let from_parts = verify_publisher_source_with_trust_policy_and_expected_identity(
                &raw,
                &signature,
                &capsule_bytes,
                &key().verifying_key(),
                &policy,
                &expected,
            );
            if substitute {
                assert_eq!(
                    from_transport,
                    Err(PublisherSourceIdentityError::ExpectedIdentityMismatch)
                );
                assert_eq!(
                    from_parts,
                    Err(PublisherSourceIdentityError::ExpectedIdentityMismatch)
                );
            } else {
                assert_eq!(from_transport.unwrap(), from_parts.unwrap());
            }
        }
    }

    #[test]
    fn authenticates_real_source_capsules_and_preserves_full_width_authority() {
        let vectors = producer_vectors();
        assert_eq!(vectors.len(), 3);
        for vector in vectors {
            let sources = &vector["module_sources"];
            let capsule = STANDARD
                .decode(sources["capsule_base64"].as_str().unwrap())
                .unwrap();
            for with_authority in [false, true] {
                let raw = serde_json::to_vec(&manifest(&capsule, with_authority)).unwrap();
                let verified = verify_signed(&raw, &capsule).unwrap();
                assert_eq!(verified.package_name, "publisher-package");
                assert_eq!(verified.publisher_id, "publisher-1");
                assert_eq!(verified.version, "1.2.3");
                assert_eq!(
                    verified.artifact_sha256,
                    format!("sha256:{}", hex::encode(Sha256::digest(&capsule)))
                );
                assert_eq!(
                    verified.manifest_sha256,
                    format!("sha256:{}", hex::encode(Sha256::digest(&raw)))
                );
                assert_eq!(verified.capsule_digest, sources["capsule_digest"]);
                assert_eq!(
                    verified.capsule.graph_input_hash,
                    sources["graph_input_hash"]
                );
                assert!(!verified.capsule.graph_hash_recomputed);
                let summary = &verified.capsule;
                assert_eq!(summary.capsule_bytes, capsule.len());
                assert_eq!(summary.payload_bytes, header(&capsule).1.len());
                assert_eq!(
                    summary.input_count,
                    summary.file_count
                        + summary.metadata_file_count
                        + summary.directory_count
                        + summary.missing_count
                        + summary.symlink_count
                );
                let serialized = serde_json::to_value(&verified).unwrap();
                if with_authority {
                    let signed = verified.runtime_authority.as_ref().unwrap();
                    assert_eq!(signed.max_instructions, u64::MAX);
                    assert_eq!(signed.max_heap_objects, u32::MAX);
                    assert_eq!(
                        serialized["runtime_authority"]["max_total_memory_bytes"],
                        "18446744073709551615"
                    );
                    assert_eq!(
                        serialized["runtime_authority"]["max_instructions"],
                        "18446744073709551615"
                    );
                    assert_eq!(
                        serialized["runtime_authority"]["max_heap_objects"],
                        "4294967295"
                    );
                    for field in [
                        "max_registers",
                        "max_call_depth",
                        "max_console_entries",
                        "max_parse_source_bytes",
                        "max_parse_tokens",
                        "max_parse_recursion_depth",
                    ] {
                        assert!(
                            serialized["runtime_authority"][field].is_string(),
                            "{field}"
                        );
                    }
                } else {
                    assert!(verified.runtime_authority.is_none());
                    assert_eq!(serialized["runtime_authority"], Value::Null);
                }
                let input = transport(&raw, &capsule);
                assert_eq!(
                    verify_publisher_source_input(
                        &input,
                        &key().sign(&raw).to_bytes(),
                        &key().verifying_key()
                    )
                    .unwrap(),
                    verified
                );
            }
        }
    }

    #[test]
    fn exact_signed_encoding_and_external_anchor_are_authoritative() {
        let capsule = capsule();
        let value = manifest(&capsule, false);
        let compact = serde_json::to_vec(&value).unwrap();
        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        let original = verify_signed(&compact, &capsule).unwrap();
        let reformatted = verify_signed(&pretty, &capsule).unwrap();
        assert_ne!(original.manifest_sha256, reformatted.manifest_sha256);
        assert_eq!(original.artifact_sha256, reformatted.artifact_sha256);
        let signature = key().sign(&compact).to_bytes();
        assert_eq!(
            verify_publisher_source(&pretty, &signature, &capsule, &key().verifying_key()),
            Err(PublisherSourceError::SignatureInvalid)
        );
        assert_eq!(
            verify_publisher_source(
                &compact,
                &signature,
                &capsule,
                &SigningKey::from_bytes(&[0x6c; 32]).verifying_key()
            ),
            Err(PublisherSourceError::SignatureInvalid)
        );
        assert_eq!(
            verify_publisher_source(&compact, &[0; 64], &capsule, &key().verifying_key()),
            Err(PublisherSourceError::SignatureInvalid)
        );
        let mut altered = capsule.clone();
        altered.push(0);
        assert_eq!(
            verify_signed(&compact, &altered),
            Err(PublisherSourceError::ArtifactHashMismatch)
        );
    }

    #[test]
    fn publisher_host_authority_is_authenticated_and_preserves_exact_quota_integers() {
        let capsule = capsule();
        let mut value = manifest(&capsule, true);
        value["runtime_authority"]["allowed_capabilities"] = json!([
            "builtin",
            "console",
            "env_read",
            "fs_read",
            "heap_allocate",
            "module_load",
            "network_egress",
            "vm_dispatch"
        ]);
        value["runtime_authority"]["host_io"] = json!({
            "host_ports":["[2001:db8::1]:443", "api.example.test:443"],
            "env_keys":["PUBLIC_NAME"],
            "max_calls_per_epoch":{"env_read":1, "fs_read":0, "network_egress":u64::MAX}
        });
        let verified = verify_value(&value, &capsule).unwrap();
        let host = verified
            .runtime_authority
            .as_ref()
            .unwrap()
            .host_io
            .as_ref()
            .unwrap();
        assert_eq!(host.max_calls_per_epoch["network_egress"], u64::MAX);
        assert_eq!(host.max_calls_per_epoch["fs_read"], 0);
        assert_eq!(
            host.env_keys.as_ref().unwrap(),
            &BTreeSet::from(["PUBLIC_NAME".into()])
        );
        let json = serde_json::to_value(&verified).unwrap();
        assert_eq!(
            json["runtime_authority"]["host_io"]["max_calls_per_epoch"]["network_egress"],
            "18446744073709551615"
        );

        let original = serde_json::to_vec(&value).unwrap();
        let signature = key().sign(&original).to_bytes();
        value["runtime_authority"]["host_io"]["env_keys"] = json!(["PRIVATE_NAME"]);
        assert_eq!(
            verify_publisher_source(
                &serde_json::to_vec(&value).unwrap(),
                &signature,
                &capsule,
                &key().verifying_key(),
            ),
            Err(PublisherSourceError::SignatureInvalid)
        );

        value["runtime_authority"]["host_io"] = json!({"host_ports":[], "env_keys":[]});
        let verified = verify_value(&value, &capsule).unwrap();
        let host = verified.runtime_authority.unwrap().host_io.unwrap();
        assert_eq!(host.host_ports, Some(BTreeSet::new()));
        assert_eq!(host.env_keys, Some(BTreeSet::new()));
        let historical = verify_value(&manifest(&capsule, true), &capsule).unwrap();
        assert!(
            historical
                .runtime_authority
                .as_ref()
                .unwrap()
                .host_io
                .is_none()
        );
        assert!(
            serde_json::to_value(historical).unwrap()["runtime_authority"]
                .get("host_io")
                .is_none()
        );
    }

    #[test]
    fn publisher_host_authority_rejects_unbounded_or_undeclared_signed_restrictions() {
        let capsule = capsule();
        let mut value = manifest(&capsule, true);
        value["runtime_authority"]["allowed_capabilities"] = json!([
            "builtin",
            "console",
            "env_read",
            "heap_allocate",
            "network_egress",
            "vm_dispatch"
        ]);
        value["runtime_authority"]["max_instructions"] = json!(100);
        for host_io in [
            json!(false),
            json!({"unknown":true}),
            json!({"host_ports":["https://api.example.test:443/"]}),
            json!({"host_ports":["API.example.test:443"]}),
            json!({"host_ports":["*.example.test:443"]}),
            json!({"host_ports":["api.example.test:0"]}),
            json!({"host_ports":["api.example.test:0443"]}),
            json!({"host_ports":["[fe80::1%eth0]:443"]}),
            json!({"host_ports":["api.example.test:443/path"]}),
            json!({"env_keys":["PRIVATE=VALUE"]}),
            json!({"env_keys":["WITH SPACE"]}),
            json!({"env_keys":[""]}),
            json!({"env_keys":["x".repeat(129)]}),
            json!({"max_calls_per_epoch":{"env_read":101}}),
            json!({"max_calls_per_epoch":{"env_read":-1}}),
            json!({"max_calls_per_epoch":{"env_read":"1"}}),
            json!({"max_calls_per_epoch":{"process_spawn":1}}),
            json!({"max_calls_per_epoch":{"fs_read":1}}),
            json!({"max_calls_per_epoch":null}),
            json!({"env_keys":(0..129).map(|index| format!("KEY_{index}")).collect::<Vec<_>>()}),
        ] {
            value["runtime_authority"]["host_io"] = host_io;
            assert_eq!(
                verify_value(&value, &capsule),
                Err(PublisherSourceError::RuntimeAuthorityInvalid)
            );
        }
        for host_io in [json!({"host_ports":[]}), json!({"env_keys":[]})] {
            let mut undeclared = manifest(&capsule, true);
            undeclared["runtime_authority"]["host_io"] = host_io;
            assert_eq!(
                verify_value(&undeclared, &capsule),
                Err(PublisherSourceError::RuntimeAuthorityInvalid)
            );
        }
        value["runtime_authority"]["host_io"] = json!({"max_calls_per_epoch":{"env_read":1}});
        let raw = serde_json::to_string(&value).unwrap();
        for duplicate in [
            "\"env_read\":1,\"env_read\":1",
            "\"env_read\":0,\"env_read\":1",
        ] {
            let duplicated = raw.replacen("\"env_read\":1", duplicate, 1);
            assert_eq!(
                verify_signed(duplicated.as_bytes(), &capsule),
                Err(PublisherSourceError::ManifestInvalid)
            );
        }
    }

    #[test]
    fn publisher_process_quota_is_signed_bounded_and_requires_declared_authority() {
        let capsule = capsule();
        let mut value = manifest(&capsule, true);
        value["runtime_authority"]["allowed_capabilities"] = json!([
            "console",
            "env_read",
            "fs_read",
            "fs_write",
            "heap_allocate",
            "network_egress",
            "process_spawn",
            "random_read",
            "vm_dispatch"
        ]);
        value["runtime_authority"]["host_io"] = json!({
            "max_calls_per_epoch": {
                "env_read": 1,
                "fs_read": 1,
                "fs_write": 1,
                "network_egress": 1,
                "process_spawn": u64::MAX,
                "random_read": 1
            }
        });
        let verified = verify_value(&value, &capsule).unwrap();
        let serialized = serde_json::to_value(verified).unwrap();
        assert_eq!(
            serialized["runtime_authority"]["host_io"]["max_calls_per_epoch"]["process_spawn"],
            "18446744073709551615"
        );

        value["runtime_authority"]["host_io"]["max_calls_per_epoch"]["process_spawn"] = json!(0);
        let original = serde_json::to_vec(&value).unwrap();
        let signature = key().sign(&original).to_bytes();
        assert_eq!(
            verify_value(&value, &capsule)
                .unwrap()
                .runtime_authority
                .unwrap()
                .host_io
                .unwrap()
                .max_calls_per_epoch["process_spawn"],
            0
        );
        value["runtime_authority"]["host_io"]["max_calls_per_epoch"]["process_spawn"] = json!(1);
        assert_eq!(
            verify_publisher_source(
                &serde_json::to_vec(&value).unwrap(),
                &signature,
                &capsule,
                &key().verifying_key(),
            ),
            Err(PublisherSourceError::SignatureInvalid)
        );

        value["runtime_authority"]["max_instructions"] = json!(1);
        for invalid_limit in [json!(2), json!(-1), json!("1"), json!(1.0), json!(null)] {
            value["runtime_authority"]["host_io"]["max_calls_per_epoch"]["process_spawn"] =
                invalid_limit;
            assert_eq!(
                verify_value(&value, &capsule),
                Err(PublisherSourceError::RuntimeAuthorityInvalid)
            );
        }
        value["runtime_authority"]["host_io"]["max_calls_per_epoch"]["process_spawn"] = json!(1);
        value["runtime_authority"]["allowed_capabilities"]
            .as_array_mut()
            .unwrap()
            .retain(|capability| capability != "process_spawn");
        assert_eq!(
            verify_value(&value, &capsule),
            Err(PublisherSourceError::RuntimeAuthorityInvalid)
        );
    }

    #[test]
    fn signed_schema_unknown_fields_and_ambiguous_members_are_rejected() {
        let capsule = capsule();
        let valid = manifest(&capsule, false);
        for (field, replacement) in [
            ("schema_version", json!("unsupported")),
            ("runtime_authority", Value::Null),
            ("runtime_authority", authority()),
        ] {
            let mut changed = valid.clone();
            changed[field] = replacement;
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::UnsupportedSchema)
            );
        }
        for replacement in [Value::Null, json!(false), json!("authority")] {
            let mut changed = manifest(&capsule, true);
            changed["runtime_authority"] = replacement;
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::UnsupportedSchema)
            );
        }
        let mut missing_authority = manifest(&capsule, true);
        missing_authority
            .as_object_mut()
            .unwrap()
            .remove("runtime_authority");
        assert_eq!(
            verify_value(&missing_authority, &capsule),
            Err(PublisherSourceError::UnsupportedSchema)
        );
        for pointer in ["", "/initial_version"] {
            let mut changed = valid.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "PRIVATE-UNRECOGNIZED-FIELD".into(),
                    json!("PRIVATE-SOURCE-SENTINEL"),
                );
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::ManifestInvalid)
            );
        }
        let raw = serde_json::to_string(&valid).unwrap();
        let duplicate = format!(
            "{},\"\\u006eame\":\"PRIVATE-SOURCE-SENTINEL\"}}",
            &raw[..raw.len() - 1]
        );
        assert_eq!(
            verify_signed(duplicate.as_bytes(), &capsule),
            Err(PublisherSourceError::ManifestInvalid)
        );
        let mut missing_parent = valid.clone();
        missing_parent["initial_version"]
            .as_object_mut()
            .unwrap()
            .remove("parent_version");
        assert_eq!(
            verify_value(&missing_parent, &capsule),
            Err(PublisherSourceError::ManifestInvalid)
        );
        for (pointer, replacement) in [
            ("/name", json!("")),
            ("/publisher_id", json!("publisher\n")),
            ("/initial_version/version", json!("1.2")),
            (
                "/initial_version/version",
                json!("18446744073709551616.0.0"),
            ),
            ("/initial_version/content_hash", json!("F".repeat(64))),
            ("/initial_version/registered_at", json!("")),
            ("/tags", json!(["a".repeat(129)])),
        ] {
            let mut changed = valid.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::ManifestInvalid),
                "{pointer}"
            );
        }
    }

    #[test]
    fn every_authority_ceiling_and_capability_constraint_is_enforced() {
        let capsule = capsule();
        let valid = manifest(&capsule, true);
        let fields: Vec<_> = valid["runtime_authority"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for field in fields {
            let mut changed = valid.clone();
            changed["runtime_authority"]
                .as_object_mut()
                .unwrap()
                .remove(&field);
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::RuntimeAuthorityInvalid),
                "{field}"
            );
        }
        for field in [
            "max_instructions",
            "max_registers",
            "max_call_depth",
            "max_heap_objects",
            "max_total_memory_bytes",
            "max_console_entries",
            "max_parse_source_bytes",
            "max_parse_tokens",
            "max_parse_recursion_depth",
        ] {
            for replacement in [json!(0), json!(-1), json!(1.5), json!("1")] {
                let mut changed = valid.clone();
                changed["runtime_authority"][field] = replacement;
                assert_eq!(
                    verify_value(&changed, &capsule),
                    Err(PublisherSourceError::RuntimeAuthorityInvalid),
                    "{field}"
                );
            }
        }
        for (field, replacement) in [
            ("max_registers", json!(65_537)),
            ("max_call_depth", json!(10_001)),
            ("max_heap_objects", json!(u64::from(u32::MAX) + 1)),
            ("max_console_entries", json!(u64::from(u32::MAX) + 1)),
            ("max_parse_source_bytes", json!(2_097_153)),
            ("max_parse_tokens", json!(131_073)),
            ("max_parse_recursion_depth", json!(385)),
            ("schema_version", json!("unsupported")),
            ("policy_revision", json!("revision\n")),
            ("policy_revision", json!("x".repeat(129))),
            ("allow_process_shape", json!("false")),
            (
                "allowed_capabilities",
                json!(["console", "heap_allocate", "vm_dispatch", "unknown"]),
            ),
            (
                "allowed_capabilities",
                json!(["console", "heap_allocate", "vm_dispatch", "console"]),
            ),
            ("allowed_capabilities", json!(["console", "vm_dispatch"])),
            ("unknown_authority", json!("PRIVATE-SOURCE-SENTINEL")),
        ] {
            let mut changed = valid.clone();
            changed["runtime_authority"][field] = replacement;
            assert_eq!(
                verify_value(&changed, &capsule),
                Err(PublisherSourceError::RuntimeAuthorityInvalid),
                "{field}"
            );
        }
        let raw = serde_json::to_string(&valid).unwrap();
        let overflow = raw.replacen("18446744073709551615", "18446744073709551616", 1);
        assert_eq!(
            verify_signed(overflow.as_bytes(), &capsule),
            Err(PublisherSourceError::RuntimeAuthorityInvalid)
        );
        let duplicate = raw.replacen(
            "\"max_instructions\":",
            "\"max_instructions\":1,\"max_instructions\":",
            1,
        );
        assert_eq!(
            verify_signed(duplicate.as_bytes(), &capsule),
            Err(PublisherSourceError::ManifestInvalid)
        );
    }

    #[test]
    fn correctly_signed_artifact_hash_cannot_mask_invalid_capsule_bytes() {
        let original = capsule();
        let mut cases = Vec::new();
        let mut invalid_magic = original.clone();
        invalid_magic[0] = b'X';
        cases.push(invalid_magic);
        let mut header_overflow = original.clone();
        header_overflow[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push(header_overflow);
        let mut damaged_source = original.clone();
        *damaged_source.last_mut().unwrap() ^= 1;
        cases.push(damaged_source);
        cases.push(original[..original.len() - 1].to_vec());
        let mut unclaimed = original.clone();
        unclaimed.extend_from_slice(b"PRIVATE-SOURCE-SENTINEL");
        cases.push(unclaimed);
        let (metadata, payload) = header(&original);
        cases.push(frame(&format!("{metadata}\n"), payload));
        cases.push(frame(
            &metadata.replacen("\"kind\":\"file\"", "\"kind\":\"file_metadata\"", 1),
            payload,
        ));
        for bytes in cases {
            let error = verify_value(&manifest(&bytes, true), &bytes).unwrap_err();
            assert_eq!(error, PublisherSourceError::CapsuleInvalid);
            assert!(!format!("{error:?}: {error}").contains("PRIVATE-SOURCE-SENTINEL"));
        }
    }

    #[test]
    fn metadata_is_existence_only_and_graph_hash_is_not_rederived() {
        let original = capsule();
        let (metadata, payload) = header(&original);
        let parsed: Value = serde_json::from_str(metadata).unwrap();
        let old_graph = parsed["graph_hash"].as_str().unwrap();
        let new_graph = format!("sha256:{}", "f".repeat(64));
        let metadata = metadata.replace(old_graph, &new_graph);
        // Synthetic wire probe around real captured file payloads. This does
        // not claim a genuine producer graph or successful graph reconstruction.
        let original_root = r#""inputs":[{"path":"","content":{"kind":"directory"}}"#;
        let added_probe = r#""inputs":[{"path":"","content":{"kind":"directory"}},{"path":"0-PRIVATE-SOURCE-PROBE","content":{"kind":"file_metadata"}}"#;
        assert_eq!(metadata.matches(original_root).count(), 1);
        let metadata = metadata.replacen(original_root, added_probe, 1);
        let bytes = frame(&metadata, payload);
        let verified = verify_value(&manifest(&bytes, false), &bytes).unwrap();
        assert_eq!(verified.capsule.metadata_file_count, 1);
        assert_eq!(verified.capsule.graph_input_hash, new_graph);
        assert!(!verified.capsule.graph_hash_recomputed);
        assert_eq!(verified.capsule.payload_bytes, payload.len());
        let output = serde_json::to_string(&verified).unwrap();
        assert!(!output.contains("PRIVATE-SOURCE-PROBE"));
        assert!(!output.contains("app.mjs"));
        for field in [
            r#","bytes":0"#,
            r#","sha256":"unused""#,
            r#","target":"private""#,
        ] {
            let invalid = metadata.replacen(
                r#"{"kind":"file_metadata"}"#,
                &format!(r#"{{"kind":"file_metadata"{field}}}"#),
                1,
            );
            let bytes = frame(&invalid, payload);
            assert_eq!(
                verify_value(&manifest(&bytes, false), &bytes),
                Err(PublisherSourceError::CapsuleInvalid)
            );
        }
    }

    #[test]
    fn transport_rejects_duplicates_unknown_fields_and_noncanonical_base64() {
        let capsule = capsule();
        let raw = serde_json::to_vec(&manifest(&capsule, false)).unwrap();
        let input = transport(&raw, &capsule);
        let signature = key().sign(&raw).to_bytes();
        let check =
            |bytes: &[u8]| verify_publisher_source_input(bytes, &signature, &key().verifying_key());
        let text = std::str::from_utf8(&input).unwrap();
        let duplicate = format!(
            "{},\"\\u0063apsule_base64\":\"ignored\"}}",
            &text[..text.len() - 1]
        );
        assert_eq!(
            check(duplicate.as_bytes()),
            Err(PublisherSourceError::InputJsonInvalid)
        );
        for (field, replacement) in [
            ("schema_version", json!("unsupported")),
            ("unsigned_claim", json!("PRIVATE-SOURCE-SENTINEL")),
            ("manifest_base64", json!("not base64")),
            (
                "capsule_base64",
                json!(format!("{}\n", STANDARD.encode(&capsule))),
            ),
        ] {
            let mut value: Value = serde_json::from_slice(&input).unwrap();
            value[field] = replacement;
            assert_eq!(
                check(&serde_json::to_vec(&value).unwrap()),
                Err(PublisherSourceError::InputInvalid),
                "{field}"
            );
        }
        let mut missing: Value = serde_json::from_slice(&input).unwrap();
        missing.as_object_mut().unwrap().remove("manifest_base64");
        assert_eq!(
            check(&serde_json::to_vec(&missing).unwrap()),
            Err(PublisherSourceError::InputInvalid)
        );
        assert_eq!(check(b"{"), Err(PublisherSourceError::InputJsonInvalid));
        assert_eq!(check(&[0xff]), Err(PublisherSourceError::InputJsonInvalid));
    }

    #[test]
    fn raw_and_encoded_bounds_are_checked_before_untrusted_work() {
        let large = vec![b'X'; MAX_PUBLISHER_SOURCE_BYTES + 1];
        assert_eq!(
            verify_publisher_source(&large, &[0; 64], &[], &key().verifying_key()),
            Err(PublisherSourceError::InputTooLarge)
        );
        assert_eq!(
            verify_publisher_source(&[], &[0; 64], &large, &key().verifying_key()),
            Err(PublisherSourceError::InputTooLarge)
        );
        assert_eq!(
            decode_component(
                &"A".repeat(MAX_ENCODED_BYTES + 1),
                MAX_PUBLISHER_SOURCE_BYTES,
            ),
            Err(PublisherSourceError::InputTooLarge)
        );
        assert_eq!(
            decode_component(&STANDARD.encode(&large), MAX_PUBLISHER_SOURCE_BYTES),
            Err(PublisherSourceError::InputTooLarge)
        );
        let input = vec![b' '; MAX_PUBLISHER_SOURCE_INPUT_BYTES + 1];
        assert_eq!(
            verify_publisher_source_input(&input, &[0; 64], &key().verifying_key()),
            Err(PublisherSourceError::InputTooLarge)
        );
    }

    #[test]
    fn trust_policy_enforces_signed_revocation_lists_and_hash_linked_provenance() {
        let rev_signer = SigningKey::from_bytes(&[0x71; 32]);
        let prov_signer = SigningKey::from_bytes(&[0x72; 32]);
        let capsule_bytes = capsule();
        let v1_manifest = manifest(&capsule_bytes, false);
        let v1_raw = serde_json::to_vec(&v1_manifest).unwrap();
        let v1_manifest_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&v1_raw)));

        let mut v2_manifest = manifest(&capsule_bytes, true);
        v2_manifest["initial_version"]["version"] = json!("1.2.4");
        v2_manifest["initial_version"]["parent_version"] = json!("1.2.3");
        let v2_raw = serde_json::to_vec(&v2_manifest).unwrap();
        let v2_sig = key().sign(&v2_raw).to_bytes();
        let v2_manifest_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&v2_raw)));
        let content_hash = hex::encode(Sha256::digest(&capsule_bytes));

        let clean_revocations = PublisherRevocationList {
            schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
            issued_at: "2026-11-11T00:00:00Z".into(),
            revoked_publisher_ids: vec!["other-publisher".into()],
            revoked_signer_key_ids: vec!["0000000000000000".into()],
            revoked_package_versions: vec!["publisher-package@0.0.1".into()],
        };
        let rev_raw = serde_json::to_vec(&clean_revocations).unwrap();
        let rev_sig = rev_signer
            .sign(&revocation_list_signing_payload(&rev_raw))
            .to_bytes();

        let genesis_link = PublisherProvenanceLink {
            version: "1.2.3".into(),
            parent_version: None,
            content_hash: content_hash.clone(),
            manifest_sha256: v1_manifest_sha256,
            previous_link_sha256: None,
        };
        let tip_link = PublisherProvenanceLink {
            version: "1.2.4".into(),
            parent_version: Some("1.2.3".into()),
            content_hash,
            manifest_sha256: v2_manifest_sha256,
            previous_link_sha256: Some(provenance_link_digest(&genesis_link)),
        };
        let chain = PublisherProvenanceChain {
            schema_version: PUBLISHER_PROVENANCE_CHAIN_SCHEMA.into(),
            package_name: "publisher-package".into(),
            publisher_id: "publisher-1".into(),
            links: vec![genesis_link, tip_link],
        };
        let prov_raw = serde_json::to_vec(&chain).unwrap();
        let prov_sig = prov_signer
            .sign(&provenance_chain_signing_payload(&prov_raw))
            .to_bytes();

        let verified = verify_publisher_source_with_trust_policy(
            &v2_raw,
            &v2_sig,
            &capsule_bytes,
            &key().verifying_key(),
            &PublisherTrustPolicy {
                revocation_authority: &rev_signer.verifying_key(),
                revocation_list_bytes: &rev_raw,
                revocation_signature: &rev_sig,
                evaluation_time: evaluation_time(),
                max_revocation_age_secs: 3600,
                provenance: Some((&prov_signer.verifying_key(), &prov_raw, &prov_sig)),
            },
        )
        .unwrap();
        assert_eq!(verified.provenance_link_count, Some(2));
        let signer_key_id = verified.source.signer_key_id.clone();

        // Wrong revocation authority must be rejected.
        assert_eq!(
            verify_publisher_source_with_trust_policy(
                &v2_raw,
                &v2_sig,
                &capsule_bytes,
                &key().verifying_key(),
                &PublisherTrustPolicy {
                    revocation_authority: &prov_signer.verifying_key(),
                    revocation_list_bytes: &rev_raw,
                    revocation_signature: &rev_sig,
                    evaluation_time: evaluation_time(),
                    max_revocation_age_secs: 3600,
                    provenance: None,
                },
            ),
            Err(PublisherSourceError::RevocationSignatureInvalid)
        );

        // Revoking publisher_id, signer_key_id, or package@version must each fail closed.
        for revoked in [
            PublisherRevocationList {
                revoked_publisher_ids: vec!["publisher-1".into()],
                ..clean_revocations.clone()
            },
            PublisherRevocationList {
                revoked_signer_key_ids: vec![signer_key_id],
                ..clean_revocations.clone()
            },
            PublisherRevocationList {
                revoked_package_versions: vec!["publisher-package@1.2.4".into()],
                ..clean_revocations.clone()
            },
        ] {
            let bytes = serde_json::to_vec(&revoked).unwrap();
            let sig = rev_signer
                .sign(&revocation_list_signing_payload(&bytes))
                .to_bytes();
            assert_eq!(
                verify_publisher_source_with_trust_policy(
                    &v2_raw,
                    &v2_sig,
                    &capsule_bytes,
                    &key().verifying_key(),
                    &PublisherTrustPolicy {
                        revocation_authority: &rev_signer.verifying_key(),
                        revocation_list_bytes: &bytes,
                        revocation_signature: &sig,
                        evaluation_time: evaluation_time(),
                        max_revocation_age_secs: 3600,
                        provenance: None,
                    },
                ),
                Err(PublisherSourceError::PublisherRevoked)
            );
        }

        // Broken previous_link_sha256 in provenance chain must fail closed.
        let mut broken_chain = chain;
        broken_chain.links[1].previous_link_sha256 = Some(format!("sha256:{}", "0".repeat(64)));
        let broken_bytes = serde_json::to_vec(&broken_chain).unwrap();
        let broken_sig = prov_signer
            .sign(&provenance_chain_signing_payload(&broken_bytes))
            .to_bytes();
        assert_eq!(
            verify_publisher_source_with_trust_policy(
                &v2_raw,
                &v2_sig,
                &capsule_bytes,
                &key().verifying_key(),
                &PublisherTrustPolicy {
                    revocation_authority: &rev_signer.verifying_key(),
                    revocation_list_bytes: &rev_raw,
                    revocation_signature: &rev_sig,
                    evaluation_time: evaluation_time(),
                    max_revocation_age_secs: 3600,
                    provenance: Some((&prov_signer.verifying_key(), &broken_bytes, &broken_sig)),
                },
            ),
            Err(PublisherSourceError::ProvenanceChainInvalid)
        );
    }

    #[test]
    fn trust_policy_revokes_numeric_version_aliases_and_scoped_packages() {
        let revocation_signer = SigningKey::from_bytes(&[0x71; 32]);
        let capsule_bytes = capsule();
        for package in ["publisher-package", "@audit/publisher-package"] {
            for (version, revoked_version) in [
                ("1.2.3", "01.02.03"),
                ("01.02.03", "1.2.3"),
                ("1.2.3", "1.2.3"),
                ("18446744073709551615.0.1", "18446744073709551615.00.01"),
            ] {
                let mut source_manifest = manifest(&capsule_bytes, true);
                source_manifest["name"] = json!(package);
                source_manifest["initial_version"]["version"] = json!(version);
                let manifest_raw = serde_json::to_vec(&source_manifest).unwrap();
                let manifest_signature = key().sign(&manifest_raw).to_bytes();
                let verify_entry = |entry: &str| {
                    let revocations = PublisherRevocationList {
                        schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
                        issued_at: "2026-11-11T00:00:00Z".into(),
                        revoked_publisher_ids: vec![],
                        revoked_signer_key_ids: vec![],
                        revoked_package_versions: vec![entry.into()],
                    };
                    let revocation_raw = serde_json::to_vec(&revocations).unwrap();
                    let revocation_signature = revocation_signer
                        .sign(&revocation_list_signing_payload(&revocation_raw))
                        .to_bytes();
                    verify_publisher_source_with_trust_policy(
                        &manifest_raw,
                        &manifest_signature,
                        &capsule_bytes,
                        &key().verifying_key(),
                        &PublisherTrustPolicy {
                            revocation_authority: &revocation_signer.verifying_key(),
                            revocation_list_bytes: &revocation_raw,
                            revocation_signature: &revocation_signature,
                            evaluation_time: evaluation_time(),
                            max_revocation_age_secs: 3600,
                            provenance: None,
                        },
                    )
                };
                assert_eq!(
                    verify_entry(&format!("{package}@{revoked_version}")),
                    Err(PublisherSourceError::PublisherRevoked),
                    "numeric identity must match: {package}@{version} vs {revoked_version}",
                );
                assert!(verify_entry("other-package@1.2.3").is_ok());
                assert!(verify_entry(&format!("{package}@1.2.4")).is_ok());
                for invalid in [
                    "missing-version",
                    "@1.2.3",
                    "package@",
                    "package@1.2",
                    "package@1.2.3.4",
                    "package@+1.2.3",
                    "package@18446744073709551616.0.0",
                ] {
                    assert_eq!(
                        verify_entry(invalid),
                        Err(PublisherSourceError::RevocationListInvalid)
                    );
                }
            }
        }
    }

    #[test]
    fn trust_policy_checks_revocation_freshness_at_exact_caller_boundaries() {
        let rev_signer = SigningKey::from_bytes(&[0x71; 32]);
        let capsule_bytes = capsule();
        let manifest_raw = serde_json::to_vec(&manifest(&capsule_bytes, true)).unwrap();
        let manifest_sig = key().sign(&manifest_raw).to_bytes();
        let verify_at = |issued_at: &str, at: DateTime<Utc>, maximum_age: u64| {
            let revocations = PublisherRevocationList {
                schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
                issued_at: issued_at.into(),
                revoked_publisher_ids: vec![],
                revoked_signer_key_ids: vec![],
                revoked_package_versions: vec![],
            };
            let raw = serde_json::to_vec(&revocations).unwrap();
            let signature = rev_signer
                .sign(&revocation_list_signing_payload(&raw))
                .to_bytes();
            verify_publisher_source_with_trust_policy(
                &manifest_raw,
                &manifest_sig,
                &capsule_bytes,
                &key().verifying_key(),
                &PublisherTrustPolicy {
                    revocation_authority: &rev_signer.verifying_key(),
                    revocation_list_bytes: &raw,
                    revocation_signature: &signature,
                    evaluation_time: at,
                    max_revocation_age_secs: maximum_age,
                    provenance: None,
                },
            )
        };

        // Each list has a genuine signature from the independently trusted
        // revocation authority. Authenticity alone cannot make its time valid.
        for (issued_at, expected) in [
            ("trusted-time", PublisherSourceError::RevocationListInvalid),
            (
                "2026-02-30T00:00:00Z",
                PublisherSourceError::RevocationListInvalid,
            ),
            (
                "2026-11-11T00:30:00.000000001Z",
                PublisherSourceError::RevocationListNotYetValid,
            ),
            (
                "2100-01-01T00:00:00Z",
                PublisherSourceError::RevocationListNotYetValid,
            ),
            (
                "2026-11-10T23:30:00Z",
                PublisherSourceError::RevocationListStale,
            ),
            (
                "2026-11-10T23:29:59.999999999Z",
                PublisherSourceError::RevocationListStale,
            ),
            (
                "2000-01-01T00:00:00Z",
                PublisherSourceError::RevocationListStale,
            ),
        ] {
            assert_eq!(
                verify_at(issued_at, evaluation_time(), 3600),
                Err(expected),
                "issued_at={issued_at}"
            );
        }
        for issued_at in [
            "2026-11-11T00:30:00Z",
            "2026-11-11T01:30:00+01:00",
            "2026-11-10T23:30:00.000000001Z",
        ] {
            let verified = verify_at(issued_at, evaluation_time(), 3600).unwrap();
            assert_eq!(verified.revocation_issued_at, issued_at);
            assert_eq!(verified.revocation_evaluated_at, "2026-11-11T00:30:00Z");
            assert_eq!(verified.max_revocation_age_secs, 3600);
            assert_eq!(verified.provenance_link_count, None);
            assert_eq!(
                serde_json::to_value(verified).unwrap()["max_revocation_age_secs"],
                "3600"
            );
        }
        assert_eq!(
            verify_at("2026-11-11T00:30:00Z", evaluation_time(), 0),
            Err(PublisherSourceError::RevocationFreshnessPolicyInvalid)
        );

        // Historical verification uses the supplied time, not the host clock;
        // an operator-selected large window never wraps a signed time interval.
        let historical_time = DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        verify_at("2000-01-01T00:00:00Z", historical_time, 1).unwrap();
        let wide = verify_at("1900-01-01T00:00:00Z", evaluation_time(), u64::MAX).unwrap();
        assert_eq!(
            serde_json::to_value(wide).unwrap()["max_revocation_age_secs"],
            u64::MAX.to_string()
        );
    }

    #[test]
    fn trust_policy_rejects_signed_nonmonotonic_provenance_versions() {
        let rev_signer = SigningKey::from_bytes(&[0x71; 32]);
        let prov_signer = SigningKey::from_bytes(&[0x72; 32]);
        let capsule_bytes = capsule();
        let revocations = PublisherRevocationList {
            schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
            issued_at: "2026-11-11T00:00:00Z".into(),
            revoked_publisher_ids: vec![],
            revoked_signer_key_ids: vec![],
            revoked_package_versions: vec![],
        };
        let rev_raw = serde_json::to_vec(&revocations).unwrap();
        let rev_sig = rev_signer
            .sign(&revocation_list_signing_payload(&rev_raw))
            .to_bytes();

        for (versions, accepted) in [
            (vec!["1.2.3"], true),
            (vec!["1.2.9", "1.2.10"], true),
            (vec!["1.9.99", "2.0.0"], true),
            (
                vec!["18446744073709551615.0.0", "18446744073709551615.0.1"],
                true,
            ),
            (vec!["1.2.3", "1.2.3"], false),
            (vec!["1.2.3", "01.2.3"], false),
            (vec!["2.0.0", "1.9.99"], false),
            (vec!["1.0.0", "2.0.0", "1.0.1"], false),
            (vec!["1.0.0", "2.0.0", "1.0.0"], false),
        ] {
            let mut links: Vec<PublisherProvenanceLink> = Vec::new();
            let mut tip_raw = Vec::new();
            for version in &versions {
                let parent_version = links.last().map(|link| link.version.clone());
                let previous_link_sha256 = links.last().map(provenance_link_digest);
                let mut registration = manifest(&capsule_bytes, true);
                registration["initial_version"]["version"] = json!(version);
                registration["initial_version"]["parent_version"] = json!(parent_version);
                tip_raw = serde_json::to_vec(&registration).unwrap();
                links.push(PublisherProvenanceLink {
                    version: (*version).into(),
                    parent_version,
                    content_hash: hex::encode(Sha256::digest(&capsule_bytes)),
                    manifest_sha256: format!("sha256:{}", hex::encode(Sha256::digest(&tip_raw))),
                    previous_link_sha256,
                });
            }
            let chain = PublisherProvenanceChain {
                schema_version: PUBLISHER_PROVENANCE_CHAIN_SCHEMA.into(),
                package_name: "publisher-package".into(),
                publisher_id: "publisher-1".into(),
                links,
            };
            let prov_raw = serde_json::to_vec(&chain).unwrap();
            let prov_sig = prov_signer
                .sign(&provenance_chain_signing_payload(&prov_raw))
                .to_bytes();
            let result = verify_publisher_source_with_trust_policy(
                &tip_raw,
                &key().sign(&tip_raw).to_bytes(),
                &capsule_bytes,
                &key().verifying_key(),
                &PublisherTrustPolicy {
                    revocation_authority: &rev_signer.verifying_key(),
                    revocation_list_bytes: &rev_raw,
                    revocation_signature: &rev_sig,
                    evaluation_time: evaluation_time(),
                    max_revocation_age_secs: 3600,
                    provenance: Some((&prov_signer.verifying_key(), &prov_raw, &prov_sig)),
                },
            );
            if accepted {
                assert_eq!(
                    result.unwrap().provenance_link_count,
                    Some(versions.len()),
                    "versions={versions:?}"
                );
            } else {
                assert_eq!(
                    result,
                    Err(PublisherSourceError::ProvenanceChainInvalid),
                    "versions={versions:?}"
                );
            }
        }
    }

    #[test]
    fn trust_input_authenticates_exact_bytes_under_independent_anchors() {
        let (value, signature) = trust_transport();
        let verified = verify_trust_transport(&value, &signature, true).unwrap();
        assert_eq!(verified.source.package_name, "publisher-package");
        assert_eq!(verified.provenance_link_count, Some(1));
        assert_eq!(verified.revocation_issued_at, "2026-11-11T00:00:00Z");
        assert_eq!(verified.revocation_evaluated_at, "2026-11-11T00:30:00Z");
        assert_eq!(verified.max_revocation_age_secs, 3600);

        let mut no_provenance = value.clone();
        no_provenance.as_object_mut().unwrap().remove("provenance");
        let verified = verify_trust_transport(&no_provenance, &signature, false).unwrap();
        assert_eq!(verified.provenance_link_count, None);
        assert_eq!(verified.provenance_chain_sha256, None);
        assert_eq!(verified.provenance_authority_public_key_hex, None);
        assert_eq!(
            verify_trust_transport(&no_provenance, &signature, true),
            Err(PublisherSourceError::InputInvalid)
        );
        assert_eq!(
            verify_trust_transport(&value, &signature, false),
            Err(PublisherSourceError::InputInvalid)
        );

        let trusted_revocation = SigningKey::from_bytes(&[0x71; 32]).verifying_key();
        let trusted_provenance = SigningKey::from_bytes(&[0x72; 32]).verifying_key();
        let foreign = SigningKey::from_bytes(&[0x73; 32]).verifying_key();
        for (publisher, revocation, provenance, expected) in [
            (
                foreign,
                trusted_revocation,
                trusted_provenance,
                PublisherSourceError::SignatureInvalid,
            ),
            (
                key().verifying_key(),
                foreign,
                trusted_provenance,
                PublisherSourceError::RevocationSignatureInvalid,
            ),
            (
                key().verifying_key(),
                trusted_revocation,
                foreign,
                PublisherSourceError::ProvenanceSignatureInvalid,
            ),
        ] {
            assert_eq!(
                verify_publisher_source_trust_input(
                    &serde_json::to_vec(&value).unwrap(),
                    &signature,
                    &publisher,
                    &PublisherTrustAnchors {
                        revocation_authority: &revocation,
                        provenance_authority: Some(&provenance),
                        evaluation_time: evaluation_time(),
                        max_revocation_age_secs: 3600,
                    },
                ),
                Err(expected)
            );
        }
        // Semantically identical JSON is still different signed evidence.
        for (pointer, expected) in [
            ("/manifest_base64", PublisherSourceError::SignatureInvalid),
            (
                "/revocation_list_base64",
                PublisherSourceError::RevocationSignatureInvalid,
            ),
            (
                "/provenance/chain_base64",
                PublisherSourceError::ProvenanceSignatureInvalid,
            ),
        ] {
            let mut modified = value.clone();
            let mut bytes = STANDARD
                .decode(modified.pointer(pointer).unwrap().as_str().unwrap())
                .unwrap();
            bytes.push(b'\n');
            *modified.pointer_mut(pointer).unwrap() = json!(STANDARD.encode(bytes));
            assert_eq!(
                verify_trust_transport(&modified, &signature, true),
                Err(expected),
                "pointer={pointer}"
            );
        }
    }

    #[test]
    fn trust_input_rejects_ambiguous_policy_injection_and_incomplete_evidence() {
        let (original, signature) = trust_transport();
        for field in [
            "evaluation_time",
            "max_revocation_age_secs",
            "revocation_authority",
            "provenance_authority",
            "trusted_publisher",
        ] {
            let mut value = original.clone();
            value[field] = json!("attacker-chosen");
            assert_eq!(
                verify_trust_transport(&value, &signature, true),
                Err(PublisherSourceError::InputInvalid),
                "field={field}"
            );
        }
        for pointer in [
            "/schema_version",
            "/manifest_base64",
            "/capsule_base64",
            "/revocation_list_base64",
            "/revocation_signature_hex",
            "/provenance/chain_base64",
            "/provenance/signature_hex",
        ] {
            for malformed in [Value::Null, json!("AA")] {
                let mut value = original.clone();
                *value.pointer_mut(pointer).unwrap() = malformed;
                assert_eq!(
                    verify_trust_transport(&value, &signature, true),
                    Err(PublisherSourceError::InputInvalid),
                    "pointer={pointer}"
                );
            }
        }
        let mut null_provenance = original.clone();
        null_provenance["provenance"] = Value::Null;
        assert_eq!(
            verify_trust_transport(&null_provenance, &signature, false),
            Err(PublisherSourceError::InputInvalid)
        );
        let mut nested_unknown = original.clone();
        nested_unknown["provenance"]["trusted_key"] = json!("attacker-chosen");
        assert_eq!(
            verify_trust_transport(&nested_unknown, &signature, true),
            Err(PublisherSourceError::InputInvalid)
        );

        let mut duplicate = serde_json::to_string(&original).unwrap();
        duplicate.pop();
        duplicate.push_str(",\"revocation_list_base64\":\"\"}");
        let revocation_authority = SigningKey::from_bytes(&[0x71; 32]).verifying_key();
        let provenance_authority = SigningKey::from_bytes(&[0x72; 32]).verifying_key();
        let anchors = PublisherTrustAnchors {
            revocation_authority: &revocation_authority,
            provenance_authority: Some(&provenance_authority),
            evaluation_time: evaluation_time(),
            max_revocation_age_secs: 3600,
        };
        assert_eq!(
            verify_publisher_source_trust_input(
                duplicate.as_bytes(),
                &signature,
                &key().verifying_key(),
                &anchors,
            ),
            Err(PublisherSourceError::InputJsonInvalid)
        );
        let oversized = vec![b' '; MAX_PUBLISHER_SOURCE_TRUST_INPUT_BYTES + 1];
        assert_eq!(
            verify_publisher_source_trust_input(
                &oversized,
                &signature,
                &key().verifying_key(),
                &anchors,
            ),
            Err(PublisherSourceError::InputTooLarge)
        );
        for (pointer, maximum) in [
            ("/revocation_list_base64", MAX_REVOCATION_LIST_BYTES),
            ("/provenance/chain_base64", MAX_PROVENANCE_CHAIN_BYTES),
        ] {
            let mut value = original.clone();
            *value.pointer_mut(pointer).unwrap() = json!(STANDARD.encode(vec![b' '; maximum + 1]));
            assert_eq!(
                verify_trust_transport(&value, &signature, true),
                Err(PublisherSourceError::InputTooLarge)
            );
        }
    }

    #[test]
    fn trust_input_does_not_bypass_signed_revocations_or_freshness() {
        let (original, signature) = trust_transport();
        for (issued_at, revoked_publisher_ids, expected) in [
            (
                "2026-11-11T00:00:00Z",
                vec!["publisher-1"],
                PublisherSourceError::PublisherRevoked,
            ),
            (
                "2026-11-10T23:30:00Z",
                vec![],
                PublisherSourceError::RevocationListStale,
            ),
            (
                "2026-11-11T00:30:00.000000001Z",
                vec![],
                PublisherSourceError::RevocationListNotYetValid,
            ),
        ] {
            let raw = serde_json::to_vec(&PublisherRevocationList {
                schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
                issued_at: issued_at.into(),
                revoked_publisher_ids: revoked_publisher_ids
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                revoked_signer_key_ids: vec![],
                revoked_package_versions: vec![],
            })
            .unwrap();
            let mut value = original.clone();
            value["revocation_list_base64"] = json!(STANDARD.encode(&raw));
            assert_eq!(
                verify_trust_transport(&value, &signature, true),
                Err(PublisherSourceError::RevocationSignatureInvalid)
            );
            value["revocation_signature_hex"] = json!(hex::encode(
                SigningKey::from_bytes(&[0x71; 32])
                    .sign(&revocation_list_signing_payload(&raw))
                    .to_bytes()
            ));
            assert_eq!(
                verify_trust_transport(&value, &signature, true),
                Err(expected)
            );
        }
    }

    #[test]
    fn trust_input_rejects_signed_issue_times_that_cannot_preserve_nanoseconds() {
        let (original, signature) = trust_transport();
        for (issued_at, accepted) in [
            ("2026-11-11T00:30:00.0000000001Z", false),
            ("2026-11-11T00:00:00.0000000000Z", false),
            ("2026-11-11T00:00:60Z", false),
            ("2026-11-11T01:00:00.0000000000+01:00", false),
            ("2026-11-11 00:00:00Z", false),
            ("2026-11-11T00:00:00.000000000Z", true),
            ("2026-11-11T00:30:00.000000000Z", true),
            ("2026-11-10T23:30:00.000000001Z", true),
            ("2026-11-11T01:30:00.000000000+01:00", true),
            ("2026-11-11t00:00:00.1z", true),
        ] {
            let raw = serde_json::to_vec(&PublisherRevocationList {
                schema_version: PUBLISHER_REVOCATION_LIST_SCHEMA.into(),
                issued_at: issued_at.into(),
                revoked_publisher_ids: vec![],
                revoked_signer_key_ids: vec![],
                revoked_package_versions: vec![],
            })
            .unwrap();
            let mut value = original.clone();
            value["revocation_list_base64"] = json!(STANDARD.encode(&raw));
            value["revocation_signature_hex"] = json!(hex::encode(
                SigningKey::from_bytes(&[0x71; 32])
                    .sign(&revocation_list_signing_payload(&raw))
                    .to_bytes()
            ));
            let result = verify_trust_transport(&value, &signature, true);
            if accepted {
                assert_eq!(result.unwrap().revocation_issued_at, issued_at);
            } else {
                assert_eq!(
                    result,
                    Err(PublisherSourceError::RevocationListInvalid),
                    "issued_at={issued_at}"
                );
            }
        }
    }
}
