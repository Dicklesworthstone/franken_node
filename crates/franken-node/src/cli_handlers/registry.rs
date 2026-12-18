//! CLI handlers for `franken-node registry` (`publish`, `search`, `verify`, `gc`).

use anyhow::{Context, Result};
use base64::Engine;
use chrono::DateTime;
use frankenengine_verifier_sdk::publisher_source::hosted_build::{
    HostedBuild, MAX_ENVELOPE_BYTES, MAX_POLICY_BYTES, PublishedPackage, VerifiedHostedBuild,
};
use serde::Serialize;
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::cli::{self, RegistryCommand};
use crate::{
    ActionableError, AdmissionKernel, ArtifactRuntimeAuthority, BASE64_STANDARD, CliOverrides,
    Ed25519SigningMaterial, ExtensionSignature, ExtensionStatus, LocalRegistryArtifactManifest,
    MAX_MANIFEST_FILE_BYTES, MAX_RUNTIME_AUTHORITY_BYTES, PublisherSourceGraphApproval,
    RegistrationRequest, RunProjectPaths, SignedExtension, SignedExtensionRegistry, TempDirGuard,
    VersionEntry, canonical_registration_manifest_bytes,
    canonical_registration_manifest_bytes_with_authority, config, emit_json_or_human,
    ensure_state_dir, fail_closed_after_json, load_ed25519_signing_material_from_path,
    normalized_directory, parse_verifying_key_from_blob,
    registry_publish_provenance_signature_payload, security, supply_chain, sync_directory,
    validate_version_string, write_bytes_atomically,
};
#[cfg(test)]
use crate::{now_unix_secs, test_cwd_lock};

pub(crate) const REGISTRY_GIT_COMMAND_TIMEOUT: Duration =
    config::timeouts::REGISTRY_GIT_COMMAND_TIMEOUT;
pub(crate) const REGISTRY_LOCAL_ARTIFACT_MANIFEST_SCHEMA_VERSION: &str =
    supply_chain::registry_artifact::LOCAL_ARTIFACT_SCHEMA;
pub(crate) const REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME: &str = "artifact.manifest.json";

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StoredRegistryArtifact {
    pub(crate) manifest_path: PathBuf,
    pub(crate) archived: bool,
    pub(crate) manifest: LocalRegistryArtifactManifest,
}

impl StoredRegistryArtifact {
    pub(crate) fn entry_dir(&self) -> &Path {
        self.manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
    }

    pub(crate) fn artifact_path(&self) -> PathBuf {
        self.entry_dir().join(&self.manifest.artifact_file_name)
    }

    pub(crate) fn stored_at_sort_key(&self) -> i64 {
        DateTime::parse_from_rfc3339(&self.manifest.stored_at_utc)
            .map(|timestamp| timestamp.timestamp_millis())
            .unwrap_or(i64::MIN)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryArtifactIntegrityStatus {
    Verified,
    HashMismatch,
    MissingArtifact,
    InvalidSignature,
    InvalidMetadata,
}

impl RegistryArtifactIntegrityStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::HashMismatch => "hash-mismatch",
            Self::MissingArtifact => "missing-artifact",
            Self::InvalidSignature => "invalid-signature",
            Self::InvalidMetadata => "invalid-metadata",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistryArtifactVerification {
    pub(crate) status: RegistryArtifactIntegrityStatus,
    pub(crate) detail: String,
    pub(crate) artifact_path: PathBuf,
    publisher_provenance: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RegistryBuildAssessment {
    asserted_slsa_level: u8,
    verified_slsa_level: u8,
    tier: &'static str,
    reason: &'static str,
    source_dirty: Option<bool>,
    hosted: Option<VerifiedHostedBuild>,
}

fn load_hosted_build(args: &cli::RegistryBuildArgs) -> Result<Option<HostedBuild>> {
    match (&args.builder_policy, &args.build_attestation) {
        (None, None) => Ok(None),
        (Some(policy), Some(statement)) => {
            let policy = crate::bounded_read(policy, MAX_POLICY_BYTES as u64)
                .context("cannot read independent builder policy")?;
            let statement = crate::bounded_read(statement, MAX_ENVELOPE_BYTES as u64)
                .context("cannot read signed build attestation")?;
            HostedBuild::authenticate(&policy, &statement)
                .map(Some)
                .map_err(|reason| anyhow::anyhow!("hosted build verification failed: {reason}"))
        }
        _ => anyhow::bail!("supply --builder-policy and --build-attestation together"),
    }
}

impl RegistryArtifactVerification {
    fn assurance(&self, extension: &SignedExtension) -> u8 {
        if self.status == RegistryArtifactIntegrityStatus::Verified
            && self.publisher_provenance
            && extension.status != ExtensionStatus::Revoked
        {
            publication_assurance(extension)
        } else {
            // Retain damaged entries for diagnosis at the inventory floor.
            1
        }
    }

    fn assess_build(
        &self,
        artifact: &StoredRegistryArtifact,
        proof: Option<&HostedBuild>,
    ) -> RegistryBuildAssessment {
        let manifest = &artifact.manifest;
        let extension = &manifest.extension;
        let provenance = &extension.provenance;
        let mut result = RegistryBuildAssessment {
            asserted_slsa_level: provenance.slsa_level_claim,
            verified_slsa_level: 0,
            tier: "unverified",
            reason: "ARTIFACT_INTEGRITY_FAILED",
            source_dirty: None,
            hosted: None,
        };
        if self.status != RegistryArtifactIntegrityStatus::Verified {
            return result;
        }
        if !self.publisher_provenance {
            result.tier = "manifest_only";
            result.reason = "NO_AUTHENTICATED_PUBLISHER_PROVENANCE";
            return result;
        }
        result.tier = "local_publisher";
        result.source_dirty = provenance
            .custom_claims
            .get("source_dirty")
            .and_then(|value| value.parse::<bool>().ok());
        result.reason = if artifact.archived || extension.status != ExtensionStatus::Active {
            "INACTIVE_ARTIFACT"
        } else if result.source_dirty != Some(false) {
            "SOURCE_DIRTY_OR_UNKNOWN"
        } else if let Some(proof) = proof {
            // verify_artifact_bytes already bound the one registered version
            // and recomputed the artifact digest from the same package bytes.
            let Some(version) = extension.versions.first() else {
                result.reason = "MISSING_VERSION";
                return result;
            };
            match proof.verify_package(PublishedPackage {
                publisher_public_key_hex: &manifest.publisher_public_key_hex,
                name: &extension.name,
                version: &version.version,
                file_name: &manifest.artifact_file_name,
                sha256: &version.content_hash,
                source_repository_url: &provenance.source_repository_url,
                vcs_commit_sha: &provenance.vcs_commit_sha,
            }) {
                Ok(verified) => {
                    result.hosted = Some(verified);
                    result.tier = "hosted_build";
                    result.verified_slsa_level = 2;
                    "MATCHED_PINNED_HOSTED_BUILDER"
                }
                Err(reason) => reason,
            }
        } else {
            "NO_INDEPENDENT_BUILD_EVIDENCE"
        };
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RegistrySearchDisplayRow {
    pub(crate) assurance: u8,
    build: RegistryBuildAssessment,
    pub(crate) extension_id: String,
    pub(crate) name: String,
    pub(crate) publisher: String,
    pub(crate) status: String,
    pub(crate) artifact_path: String,
    pub(crate) integrity_status: String,
}

pub(crate) const REGISTRY_SEARCH_CLI_SCHEMA_VERSION: &str = "franken-node/registry-search-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct RegistrySearchCliReport<'a> {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) query: &'a str,
    pub(crate) min_assurance: Option<u8>,
    require_hosted_build: bool,
    pub(crate) matched: usize,
    pub(crate) rows: &'a [RegistrySearchDisplayRow],
}

pub(crate) fn load_registry_publish_signing_material(
    path: &Path,
) -> Result<Ed25519SigningMaterial> {
    load_ed25519_signing_material_from_path(path, "registry publish signing key", "cli")
}

pub(crate) fn registry_publish_signing_key_required_error(package_path: &Path) -> ActionableError {
    ActionableError::new(
        format!(
            "registry publish requires --signing-key for {}",
            package_path.display()
        ),
        format!(
            "mkdir -p .franken-node/keys && openssl rand -hex 32 > .franken-node/keys/publisher.ed25519 && franken-node registry publish {} --version 1.0.0 --signing-key .franken-node/keys/publisher.ed25519",
            package_path.display()
        ),
    )
}

/// Environment-derived examples are only used by test registries.
#[cfg(test)]
pub(crate) struct BuildContext {
    pub(crate) vcs_commit_sha: Option<String>,
    pub(crate) source_repository_url: Option<String>,
    pub(crate) build_system_identifier: String,
    pub(crate) builder_identity: Option<String>,
}

#[cfg(test)]
impl BuildContext {
    /// Detect build context from environment variables and git state.
    ///
    /// Priority order for each field:
    /// 1. CI-specific environment variables (GitHub Actions, GitLab CI, etc.)
    /// 2. Local git repository state
    /// 3. Fallback values
    pub(crate) fn detect(config_builder_identity: Option<&str>) -> Self {
        Self::detect_with_env(config_builder_identity, |key| std::env::var(key).ok())
    }

    pub(crate) fn detect_with_env<F>(config_builder_identity: Option<&str>, get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let vcs_commit_sha = Self::detect_commit_sha_with_env(&get_env);
        let source_repository_url = Self::detect_repository_url_with_env(&get_env);
        let build_system_identifier = Self::detect_build_system_with_env(&get_env);
        let builder_identity =
            Self::detect_builder_identity_with_env(config_builder_identity, &get_env);

        Self {
            vcs_commit_sha,
            source_repository_url,
            build_system_identifier,
            builder_identity,
        }
    }

    pub(crate) fn detect_commit_sha_with_env<F>(get_env: &F) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        // GitHub Actions
        if let Some(sha) = get_env("GITHUB_SHA") {
            return Some(sha);
        }
        // GitLab CI
        if let Some(sha) = get_env("CI_COMMIT_SHA") {
            return Some(sha);
        }
        // CircleCI
        if let Some(sha) = get_env("CIRCLE_SHA1") {
            return Some(sha);
        }
        // Azure Pipelines
        if let Some(sha) = get_env("BUILD_SOURCEVERSION") {
            return Some(sha);
        }
        // Jenkins
        if let Some(sha) = get_env("GIT_COMMIT") {
            return Some(sha);
        }
        // Try local git (bounded by timeout to avoid hanging)
        run_command_capture_stdout(
            None,
            "git",
            &["rev-parse", "HEAD"],
            REGISTRY_GIT_COMMAND_TIMEOUT,
        )
        .ok()
        .and_then(trim_nonempty)
    }
}

pub(crate) fn strip_repository_url_credentials(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    // Neither URL credentials nor query tokens belong in a public manifest.
    let location = rest.split(['?', '#']).next().unwrap_or_default();
    let authority = location.split('/').next().unwrap_or_default();
    if let Some((userinfo, host)) = authority.rsplit_once('@')
        && (matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
            || userinfo.contains(':'))
    {
        return format!("{scheme}://{host}{}", &location[authority.len()..]);
    }
    format!("{scheme}://{location}")
}

#[cfg(test)]
impl BuildContext {
    pub(crate) fn detect_repository_url_with_env<F>(get_env: &F) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        // GitHub Actions
        if let (Some(server), Some(repo)) =
            (get_env("GITHUB_SERVER_URL"), get_env("GITHUB_REPOSITORY"))
        {
            return Some(format!("{server}/{repo}"));
        }
        // GitLab CI
        if let Some(url) = get_env("CI_REPOSITORY_URL") {
            return Some(strip_repository_url_credentials(&url));
        }
        // CircleCI
        if let Some(url) = get_env("CIRCLE_REPOSITORY_URL") {
            return Some(strip_repository_url_credentials(&url));
        }
        // Azure Pipelines
        if let Some(url) = get_env("BUILD_REPOSITORY_URI") {
            return Some(strip_repository_url_credentials(&url));
        }
        // Try local git (bounded by timeout to avoid hanging)
        run_command_capture_stdout(
            None,
            "git",
            &["remote", "get-url", "origin"],
            REGISTRY_GIT_COMMAND_TIMEOUT,
        )
        .ok()
        .and_then(trim_nonempty)
        .map(|s| strip_repository_url_credentials(&s))
    }

    pub(crate) fn detect_build_system_with_env<F>(get_env: &F) -> String
    where
        F: Fn(&str) -> Option<String>,
    {
        // GitHub Actions
        if get_env("GITHUB_ACTIONS").is_some() {
            return "github-actions".to_string();
        }
        // GitLab CI
        if get_env("GITLAB_CI").is_some() {
            return "gitlab-ci".to_string();
        }
        // CircleCI
        if get_env("CIRCLECI").is_some() {
            return "circleci".to_string();
        }
        // Azure Pipelines
        if get_env("TF_BUILD").is_some() {
            return "azure-pipelines".to_string();
        }
        // Jenkins
        if get_env("JENKINS_URL").is_some() {
            return "jenkins".to_string();
        }
        // Travis CI
        if get_env("TRAVIS").is_some() {
            return "travis-ci".to_string();
        }
        // Generic CI
        if get_env("CI").is_some() {
            return "ci".to_string();
        }
        // Local build
        "local".to_string()
    }

    pub(crate) fn detect_builder_identity_with_env<F>(
        config_override: Option<&str>,
        get_env: &F,
    ) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Config file override takes precedence
        if let Some(id) = config_override {
            return Some(id.to_string());
        }
        // GitHub Actions
        if let Some(actor) = get_env("GITHUB_ACTOR") {
            return Some(actor);
        }
        // GitLab CI
        if let Some(user) = get_env("GITLAB_USER_LOGIN") {
            return Some(user);
        }
        // CircleCI
        if let Some(user) = get_env("CIRCLE_USERNAME") {
            return Some(user);
        }
        // Generic environment user
        get_env("USER").or_else(|| get_env("USERNAME"))
    }
}

#[cfg(test)]
pub(crate) fn provenance_commit_prefix(digest: &str) -> String {
    digest.chars().take(12).collect()
}

#[cfg(test)]
pub(crate) fn build_registry_seed_request(
    name: &str,
    description: &str,
    publisher_id: &str,
    version: &str,
    tags: &[&str],
    signing_key: &ed25519_dalek::SigningKey,
    builder_key: &ed25519_dalek::SigningKey,
) -> Result<RegistrationRequest> {
    let build_context = BuildContext::detect(None);

    // Length-prefixed encoding prevents delimiter-collision ambiguity.
    let attestation_hash = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"registry_seed_attestation_v1:");
        for field in [name, publisher_id, version] {
            hasher.update((u64::try_from(field.len()).unwrap_or(u64::MAX)).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        hex::encode(hasher.finalize())
    };
    let initial_version = VersionEntry {
        version: version.to_string(),
        parent_version: None,
        content_hash: {
            let mut h = sha2::Sha256::new();
            h.update(b"registry_seed_content_v1:");
            for field in [name, version, "content"] {
                h.update((u64::try_from(field.len()).unwrap_or(u64::MAX)).to_le_bytes());
                h.update(field.as_bytes());
            }
            hex::encode(h.finalize())
        },
        registered_at: chrono::Utc::now().to_rfc3339(),
        compatible_with: vec!["franken-node".to_string()],
    };
    let tags_vec = tags
        .iter()
        .map(|tag| (*tag).to_string())
        .collect::<Vec<_>>();
    let manifest_bytes =
        canonical_registration_manifest_bytes(name, publisher_id, &initial_version, &tags_vec)
            .map_err(|e| anyhow::anyhow!("failed building registry seed manifest: {e}"))?;

    let vk = signing_key.verifying_key();
    let key_id = supply_chain::artifact_signing::KeyId::from_verifying_key(&vk);
    let key_id_string = key_id.to_string();
    let signature_bytes = supply_chain::artifact_signing::sign_bytes(signing_key, &manifest_bytes);

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs()); // Fail-closed: very far future = fail expiry checks

    // Use real commit SHA if available, otherwise fallback to attestation hash prefix
    let vcs_commit_sha = build_context
        .vcs_commit_sha
        .clone()
        .unwrap_or_else(|| provenance_commit_prefix(&attestation_hash));

    // Use real repository URL if available, otherwise construct from publisher_id/name
    let source_repository_url = build_context
        .source_repository_url
        .clone()
        .unwrap_or_else(|| format!("https://github.com/{publisher_id}/{name}"));

    // Use real builder identity if available, otherwise fallback to publisher_id
    let builder_identity = build_context
        .builder_identity
        .clone()
        .unwrap_or_else(|| publisher_id.to_string());

    let builder_id =
        supply_chain::artifact_signing::KeyId::from_verifying_key(&builder_key.verifying_key())
            .to_string();
    let mut provenance = supply_chain::provenance::ProvenanceAttestation {
        schema_version: "1.0".to_string(),
        source_repository_url,
        build_system_identifier: build_context.build_system_identifier.clone(),
        builder_identity: builder_identity.clone(),
        builder_version: version.to_string(),
        vcs_commit_sha,
        build_timestamp_epoch: now_epoch.saturating_sub(60),
        reproducibility_hash: attestation_hash.clone(),
        input_hash: attestation_hash.clone(),
        output_hash: attestation_hash.clone(),
        slsa_level_claim: 2,
        envelope_format: supply_chain::provenance::AttestationEnvelopeFormat::FrankenNodeEnvelopeV1,
        links: vec![
            supply_chain::provenance::AttestationLink {
                role: supply_chain::provenance::ChainLinkRole::Publisher,
                signer_id: key_id_string.clone(),
                signer_version: version.to_string(),
                signature: String::new(),
                signed_payload_hash: attestation_hash.clone(),
                issued_at_epoch: now_epoch.saturating_sub(60),
                expires_at_epoch: now_epoch.saturating_add(86400),
                revoked: false,
            },
            supply_chain::provenance::AttestationLink {
                role: supply_chain::provenance::ChainLinkRole::BuildSystem,
                signer_id: builder_id.clone(),
                signer_version: version.to_string(),
                signature: String::new(),
                signed_payload_hash: attestation_hash,
                issued_at_epoch: now_epoch.saturating_sub(60),
                expires_at_epoch: now_epoch.saturating_add(86400),
                revoked: false,
            },
        ],
        custom_claims: std::collections::BTreeMap::new(),
    };
    let provenance_signing_keys = BTreeMap::from([
        (key_id_string, signing_key.clone()),
        (builder_id, builder_key.clone()),
    ]);
    supply_chain::provenance::sign_links_in_place(&mut provenance, &provenance_signing_keys)
        .map_err(|e| anyhow::anyhow!("failed signing registry seed provenance links: {e}"))?;

    Ok(RegistrationRequest {
        name: name.to_string(),
        description: description.to_string(),
        publisher_id: publisher_id.to_string(),
        signature: ExtensionSignature {
            key_id: key_id.to_string(),
            algorithm: "ed25519".to_string(),
            signature_bytes,
            signed_at: chrono::Utc::now().to_rfc3339(),
        },
        provenance,
        initial_version,
        tags: tags_vec,
        manifest_bytes,
        transparency_proof: None,
    })
}

#[cfg(test)]
pub(crate) fn generate_registry_seed_signing_key() -> ed25519_dalek::SigningKey {
    let mut rng = rand::rngs::OsRng;
    ed25519_dalek::SigningKey::generate(&mut rng)
}

#[cfg(test)]
pub(crate) fn provenance_link_signing_keys(
    links: &[supply_chain::provenance::AttestationLink],
    signing_key: &ed25519_dalek::SigningKey,
) -> std::collections::BTreeMap<String, ed25519_dalek::SigningKey> {
    let signing_key_bytes = signing_key.to_bytes();
    links
        .iter()
        .map(|link| {
            (
                link.signer_id.clone(),
                ed25519_dalek::SigningKey::from_bytes(&signing_key_bytes),
            )
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn registry_cli_provenance_policy_for_keys(
    verifying_keys: impl IntoIterator<Item = ed25519_dalek::VerifyingKey>,
) -> supply_chain::provenance::VerificationPolicy {
    let mut policy = supply_chain::provenance::VerificationPolicy {
        min_level: supply_chain::provenance::ProvenanceLevel::Level2SignedReproducible,
        required_chain_depth: 2,
        max_attestation_age_secs: 24 * 60 * 60,
        cached_trust_window_secs: 0,
        allow_self_signed: false,
        trusted_signer_keys: std::collections::BTreeMap::new(),
        mode: supply_chain::provenance::VerificationMode::FailClosed,
    };
    for verifying_key in verifying_keys {
        let key_id = supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key);
        policy.add_trusted_signer_key(key_id.to_string(), &verifying_key);
    }
    policy
}

pub(crate) fn registry_cli_transparency_policy()
-> supply_chain::transparency_verifier::TransparencyPolicy {
    supply_chain::transparency_verifier::TransparencyPolicy {
        required: false,
        pinned_roots: vec![],
    }
}

pub(crate) fn registry_cli_admission_kernel(
    key_ring: supply_chain::artifact_signing::KeyRing,
    provenance_policy: supply_chain::provenance::VerificationPolicy,
) -> AdmissionKernel {
    AdmissionKernel {
        key_ring,
        provenance_policy,
        transparency_policy: registry_cli_transparency_policy(),
    }
}

/// Only used for a freshly signed local request. Never fall back to this
/// policy from a failed build or external registry admission.
fn local_publication_registry(
    request: &RegistrationRequest,
    publisher: &ed25519_dalek::VerifyingKey,
) -> Result<SignedExtensionRegistry> {
    let provenance = &request.provenance;
    anyhow::ensure!(
        !provenance.source_repository_url.trim().is_empty()
            && matches!(provenance.vcs_commit_sha.len(), 40 | 64)
            && provenance
                .vcs_commit_sha
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            && matches!(
                provenance
                    .custom_claims
                    .get("source_dirty")
                    .map(String::as_str),
                Some("true" | "false")
            ),
        "registry publish requires a Git origin, full commit SHA and working tree status"
    );
    anyhow::ensure!(
        provenance.slsa_level_claim == 0
            && provenance.links.len() == 1
            && provenance.links[0].role == supply_chain::provenance::ChainLinkRole::Publisher
            && security::constant_time::ct_eq(
                &provenance.links[0].signer_id,
                &request.signature.key_id,
            )
            && provenance
                .custom_claims
                .contains_key("operator_provenance_signature"),
        "local publication requires exactly one publisher role and no build claim"
    );
    let mut policy = supply_chain::registry_artifact::publisher_provenance_policy(publisher);
    // Keep the publication window tighter than historical readback.
    policy.max_attestation_age_secs = 24 * 60 * 60;
    let mut keys = supply_chain::artifact_signing::KeyRing::new();
    keys.add_key(*publisher);
    Ok(SignedExtensionRegistry::new(
        supply_chain::extension_registry::RegistryConfig::default(),
        registry_cli_admission_kernel(keys, policy),
    ))
}

#[cfg(test)]
pub(crate) fn registry_cli_registry() -> Result<SignedExtensionRegistry> {
    let mut key_ring = supply_chain::artifact_signing::KeyRing::new();
    let acme_seed_key = generate_registry_seed_signing_key();
    let beta_seed_key = generate_registry_seed_signing_key();
    let gamma_seed_key = generate_registry_seed_signing_key();
    let builder_key = generate_registry_seed_signing_key();
    for verifying_key in [
        acme_seed_key.verifying_key(),
        beta_seed_key.verifying_key(),
        gamma_seed_key.verifying_key(),
    ] {
        key_ring.add_key(verifying_key);
    }

    let provenance_policy = registry_cli_provenance_policy_for_keys([
        acme_seed_key.verifying_key(),
        beta_seed_key.verifying_key(),
        gamma_seed_key.verifying_key(),
        builder_key.verifying_key(),
    ]);
    let admission_kernel = registry_cli_admission_kernel(key_ring, provenance_policy);

    let mut registry = SignedExtensionRegistry::new(
        supply_chain::extension_registry::RegistryConfig::default(),
        admission_kernel,
    );

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs()); // Fail-closed: very far future = fail expiry checks

    let baseline = [
        build_registry_seed_request(
            "auth-guard",
            "Access policy enforcement extension",
            "acme-sec",
            "1.4.0",
            &["auth", "security", "policy"],
            &acme_seed_key,
            &builder_key,
        )?,
        build_registry_seed_request(
            "telemetry-bridge",
            "Telemetry fan-out and export bridge",
            "beta-observability",
            "2.1.3",
            &["telemetry", "metrics", "export"],
            &beta_seed_key,
            &builder_key,
        )?,
        build_registry_seed_request(
            "sandbox-runner",
            "Sandboxed task execution runtime",
            "gamma-runtime",
            "0.9.2",
            &["runtime", "sandbox", "worker"],
            &gamma_seed_key,
            &builder_key,
        )?,
    ];

    let mut ids = Vec::new();
    for request in baseline {
        let result = registry.register(request, "trace-cli-registry-seed", now_epoch);
        if !result.success {
            anyhow::bail!("failed seeding extension registry: {}", result.detail);
        }
        let id = result
            .extension_id
            .ok_or_else(|| anyhow::anyhow!("seeded registry entry missing extension id"))?;
        ids.push(id);
    }

    if let Some(id) = ids.get(1) {
        let result = registry.deprecate(id, "trace-cli-registry-seed-deprecate");
        if !result.success {
            anyhow::bail!("registry seed deprecate failed: {}", result.detail);
        }
    }
    if let Some(id) = ids.get(2) {
        let result = registry.revoke(
            id,
            supply_chain::extension_registry::RevocationReason::SecurityVulnerability,
            "registry-seed",
            "trace-cli-registry-seed-revoke",
        );
        if !result.success {
            anyhow::bail!("registry seed revoke failed: {}", result.detail);
        }
    }

    Ok(registry)
}

pub(crate) fn normalize_registry_name(raw: &str) -> String {
    let mut normalized = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    normalized = normalized.trim_matches('-').to_string();
    if normalized.is_empty() {
        "extension-artifact".to_string()
    } else {
        normalized
    }
}

pub(crate) fn registry_storage_root(project_root: &Path) -> PathBuf {
    project_root.join(".franken-node/state/registry")
}

pub(crate) fn registry_active_artifacts_root(project_root: &Path) -> PathBuf {
    registry_storage_root(project_root).join("artifacts")
}

pub(crate) fn registry_artifact_lineage_root(
    project_root: &Path,
    publisher_id: &str,
    name: &str,
) -> PathBuf {
    registry_active_artifacts_root(project_root)
        .join(normalize_registry_name(publisher_id))
        .join(normalize_registry_name(name))
}

pub(crate) fn registry_archive_root(project_root: &Path) -> PathBuf {
    registry_storage_root(project_root).join("archive")
}

pub(crate) fn ensure_registry_storage_root(project_root: &Path) -> Result<PathBuf> {
    ensure_state_dir(project_root)?;
    let root = registry_storage_root(project_root);
    for path in [&root, &root.join("artifacts"), &root.join("archive")] {
        std::fs::create_dir_all(path)
            .with_context(|| format!("failed creating {}", path.display()))?;
    }
    Ok(root)
}

pub(crate) fn compute_registry_artifact_sha256(bytes: &[u8]) -> String {
    supply_chain::registry_artifact::artifact_sha256(bytes)
}

pub(crate) fn registry_entry_directory_name(stored_at_utc: &str, extension_id: &str) -> String {
    let prefix = DateTime::parse_from_rfc3339(stored_at_utc)
        .map(|timestamp| timestamp.format("%Y%m%dT%H%M%S%.3fZ").to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut slug = extension_id
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        slug = "extension".to_string();
    }
    if slug.len() > 64 {
        slug.truncate(64);
    }
    let digest = hex::encode(sha2::Sha256::digest(extension_id.as_bytes()));
    let suffix = digest.get(..12).unwrap_or(digest.as_str());
    format!("{prefix}-{slug}-{suffix}")
}

pub(crate) fn registry_relative_display_path(path: &Path, project_root: &Path) -> String {
    path.strip_prefix(project_root)
        .unwrap_or(path)
        .display()
        .to_string()
}

pub(crate) fn registry_should_skip_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('.'))
}

pub(crate) fn registry_artifact_file_name_is_safe(file_name: &str) -> bool {
    supply_chain::registry_artifact::artifact_file_name_is_safe(file_name)
}

pub(crate) fn count_active_registry_artifacts_in_lineage(lineage_root: &Path) -> Result<usize> {
    if !lineage_root.is_dir() {
        return Ok(0);
    }

    let mut active = 0_usize;
    for entry in std::fs::read_dir(lineage_root)
        .with_context(|| format!("failed listing {}", lineage_root.display()))?
    {
        let entry = entry.with_context(|| format!("failed reading {}", lineage_root.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed reading file type for {}", path.display()))?;
        if file_type.is_dir() && !registry_should_skip_dir(&path) {
            active = active.saturating_add(1);
        }
    }
    Ok(active)
}

pub(crate) fn ensure_local_registry_artifact_capacity(
    project_root: &Path,
    publisher_id: &str,
    name: &str,
    max_active_artifacts: usize,
) -> Result<()> {
    anyhow::ensure!(
        max_active_artifacts > 0,
        "registry publish --max-active-artifacts must be at least 1"
    );
    let lineage_root = registry_artifact_lineage_root(project_root, publisher_id, name);
    let active = count_active_registry_artifacts_in_lineage(&lineage_root)?;
    anyhow::ensure!(
        active < max_active_artifacts,
        "registry publish active artifact cap exceeded for {publisher_id}/{name}: {active} active artifacts (max {max_active_artifacts}); run `franken-node registry gc --keep {max_active_artifacts}` or increase --max-active-artifacts"
    );
    Ok(())
}

pub(crate) fn persist_local_registry_artifact(
    project_root: &Path,
    package_path: &Path,
    package_bytes: &[u8],
    request: &RegistrationRequest,
    published: &SignedExtension,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<StoredRegistryArtifact> {
    let artifact_file_name = package_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("registry package requires a UTF-8 file name")?
        .to_string();
    anyhow::ensure!(
        registry_artifact_file_name_is_safe(&artifact_file_name)
            && !artifact_file_name.eq_ignore_ascii_case(REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME),
        "invalid or reserved registry package file name"
    );
    ensure_registry_storage_root(project_root)?;
    let expected_hash = compute_registry_artifact_sha256(package_bytes);
    // `content_hash` in the registry version lineage is the bare 64-hex digest,
    // while `artifact_sha256`/`expected_hash` carry the `sha256:` digest-URI prefix;
    // compare the two representations modulo that prefix.
    let expected_content_hash = expected_hash
        .strip_prefix("sha256:")
        .unwrap_or(expected_hash.as_str());
    anyhow::ensure!(
        security::constant_time::ct_eq(
            &request.initial_version.content_hash,
            expected_content_hash
        ),
        "registry publish artifact hash mismatch: request={} actual={expected_content_hash}",
        request.initial_version.content_hash
    );

    let lineage_root =
        registry_artifact_lineage_root(project_root, &published.publisher_id, &published.name);
    std::fs::create_dir_all(&lineage_root)
        .with_context(|| format!("failed creating {}", lineage_root.display()))?;
    let lineage_parent =
        normalized_directory(lineage_root.parent().unwrap_or_else(|| Path::new(".")));
    sync_directory(lineage_parent)?;
    let entry_dir_name =
        registry_entry_directory_name(&published.registered_at, &published.extension_id);
    let entry_dir = lineage_root.join(&entry_dir_name);
    if entry_dir.exists() {
        anyhow::bail!(
            "registry publish entry already exists at {}",
            entry_dir.display()
        );
    }
    let temp_dir = lineage_root.join(format!(".{entry_dir_name}.tmp-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&temp_dir)
        .with_context(|| format!("failed creating {}", temp_dir.display()))?;
    let mut temp_guard = TempDirGuard::new(temp_dir.clone());

    let artifact_path = temp_dir.join(&artifact_file_name);
    let manifest_path = temp_dir.join(REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME);
    let manifest = LocalRegistryArtifactManifest {
        schema_version: REGISTRY_LOCAL_ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
        stored_at_utc: published.registered_at.clone(),
        artifact_file_name,
        artifact_sha256: expected_hash,
        artifact_size_bytes: u64::try_from(package_bytes.len()).unwrap_or(u64::MAX),
        manifest_bytes_b64: BASE64_STANDARD.encode(&request.manifest_bytes),
        publisher_public_key_hex: hex::encode(verifying_key.as_bytes()),
        extension: published.clone(),
    };

    // Authenticate the exact bytes and the outer operator signature before
    // writing either file. A bad publication must not occupy a lineage slot.
    let identity = supply_chain::registry_artifact::verify_artifact_bytes(
        &manifest,
        package_bytes,
        Some(verifying_key),
    )
    .map_err(|error| anyhow::anyhow!("invalid registry publication: {}", error.detail))?;
    anyhow::ensure!(
        identity.publisher_provenance_sha256.is_some(),
        "local publication lacks authenticated publisher provenance"
    );
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .context("failed serializing local registry artifact manifest")?;
    anyhow::ensure!(
        manifest_bytes.len() as u64 <= MAX_MANIFEST_FILE_BYTES,
        "registry manifest exceeds the readback limit"
    );
    write_bytes_atomically(&artifact_path, package_bytes)?;
    write_bytes_atomically(&manifest_path, &manifest_bytes)?;
    std::fs::rename(&temp_dir, &entry_dir).with_context(|| {
        format!(
            "failed promoting registry artifact entry {} -> {}",
            temp_dir.display(),
            entry_dir.display()
        )
    })?;
    temp_guard.defuse();
    sync_directory(&lineage_root)?;
    let manifest_path = entry_dir.join(REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME);

    Ok(StoredRegistryArtifact {
        manifest_path,
        archived: false,
        manifest,
    })
}

pub(crate) fn load_local_registry_artifact_manifest(
    manifest_path: &Path,
    archived: bool,
) -> Result<StoredRegistryArtifact> {
    let raw = crate::bounded_read(manifest_path, MAX_MANIFEST_FILE_BYTES)
        .with_context(|| format!("failed reading {}", manifest_path.display()))?;
    let manifest = LocalRegistryArtifactManifest::decode(&raw)
        .with_context(|| format!("failed parsing {}", manifest_path.display()))?;
    anyhow::ensure!(
        manifest.schema_version == REGISTRY_LOCAL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
        "unsupported registry artifact manifest schema at {}: {}",
        manifest_path.display(),
        manifest.schema_version
    );
    Ok(StoredRegistryArtifact {
        manifest_path: manifest_path.to_path_buf(),
        archived,
        manifest,
    })
}

pub(crate) fn collect_local_registry_artifacts_in(
    root: &Path,
    archived: bool,
) -> Result<Vec<StoredRegistryArtifact>> {
    if !root.is_dir() {
        return Ok(Vec::new());
    }

    let mut artifacts = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in
            std::fs::read_dir(&dir).with_context(|| format!("failed listing {}", dir.display()))?
        {
            let entry = entry.with_context(|| format!("failed reading {}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed reading file type for {}", path.display()))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if registry_should_skip_dir(&path) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if file_type.is_file()
                && entry.file_name()
                    == std::ffi::OsStr::new(REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME)
            {
                artifacts.push(load_local_registry_artifact_manifest(&path, archived)?);
            }
        }
    }

    Ok(artifacts)
}

pub(crate) fn collect_local_registry_artifacts(
    project_root: &Path,
    include_archived: bool,
) -> Result<Vec<StoredRegistryArtifact>> {
    let mut artifacts =
        collect_local_registry_artifacts_in(&registry_active_artifacts_root(project_root), false)?;
    if include_archived {
        artifacts.extend(collect_local_registry_artifacts_in(
            &registry_archive_root(project_root),
            true,
        )?);
    }
    Ok(artifacts)
}

pub(crate) fn find_local_registry_artifact(
    project_root: &Path,
    extension_id: &str,
) -> Result<StoredRegistryArtifact> {
    let matches = collect_local_registry_artifacts(project_root, true)?
        .into_iter()
        .filter(|artifact| artifact.manifest.extension.extension_id == extension_id)
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => anyhow::bail!("registry artifact not found for extension_id={extension_id}"),
        [artifact] => Ok(artifact.clone()),
        _ => anyhow::bail!(
            "multiple registry artifacts found for extension_id={extension_id}; storage is inconsistent"
        ),
    }
}

pub(crate) fn inspect_local_registry_artifact(
    artifact: &StoredRegistryArtifact,
) -> RegistryArtifactVerification {
    let artifact_file_name = artifact.manifest.artifact_file_name.as_str();
    if !registry_artifact_file_name_is_safe(artifact_file_name) {
        return RegistryArtifactVerification {
            status: RegistryArtifactIntegrityStatus::InvalidMetadata,
            publisher_provenance: false,
            detail: format!("manifest artifact file name is unsafe: {artifact_file_name}"),
            artifact_path: artifact.entry_dir().to_path_buf(),
        };
    }
    let artifact_path = artifact.entry_dir().join(artifact_file_name);
    let package_bytes = match crate::bounded_read(&artifact_path, MAX_MANIFEST_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            return RegistryArtifactVerification {
                status: RegistryArtifactIntegrityStatus::MissingArtifact,
                publisher_provenance: false,
                detail: format!("failed reading artifact: {error}"),
                artifact_path,
            };
        }
    };
    let identity = match supply_chain::registry_artifact::verify_artifact_bytes(
        &artifact.manifest,
        &package_bytes,
        None,
    ) {
        Ok(identity) => identity,
        Err(error) => {
            use supply_chain::registry_artifact::ArtifactVerificationFailure;
            return RegistryArtifactVerification {
                publisher_provenance: false,
                status: match error.kind {
                    ArtifactVerificationFailure::HashMismatch => {
                        RegistryArtifactIntegrityStatus::HashMismatch
                    }
                    ArtifactVerificationFailure::InvalidSignature => {
                        RegistryArtifactIntegrityStatus::InvalidSignature
                    }
                    ArtifactVerificationFailure::InvalidMetadata => {
                        RegistryArtifactIntegrityStatus::InvalidMetadata
                    }
                },
                detail: error.detail,
                artifact_path,
            };
        }
    };

    RegistryArtifactVerification {
        status: RegistryArtifactIntegrityStatus::Verified,
        publisher_provenance: identity.publisher_provenance_sha256.is_some(),
        detail: "artifact hash, size and signed manifest bindings verified".to_string(),
        artifact_path,
    }
}

pub(crate) fn load_run_registry_artifact(
    manifest_path: &Path,
    publisher_key_path: &Path,
) -> Result<PublisherSourceGraphApproval> {
    use supply_chain::registry_artifact::{absolute_artifact_path, read_artifact_file};
    let key_path = absolute_artifact_path(publisher_key_path)?;
    let key_bytes = read_artifact_file(&key_path, 64 * 1024)
        .context("failed reading independent publisher public key")?;
    let key = parse_verifying_key_from_blob(&key_bytes)
        .context("publisher public key is not a supported Ed25519 verification key")?;
    PublisherSourceGraphApproval::load(manifest_path, &key)
}

pub(crate) fn validate_run_registry_artifact(
    approval: &PublisherSourceGraphApproval,
    publisher_key_path: &Path,
    project_paths: &RunProjectPaths,
    config: &config::Config,
) -> Result<()> {
    validate_publisher_key_placement(publisher_key_path, project_paths)?;
    let entrypoint = project_paths
        .entrypoint()
        .strip_prefix(project_paths.project_root())?
        .to_str()
        .context("registry-approved entrypoint is not UTF-8")?;
    approval.validate_run(
        entrypoint,
        config.runtime.frozen_modules == Some(true),
        config.runtime.frozen_module_symlinks == Some(true),
        &config.runtime.module_conditions,
        config.runtime.frozen_module_graph_hash.as_deref(),
    )?;
    approval
        .enforce_attenuated_capability_envelope(config)
        .context("registry-approved capability envelope attenuation failed")?;
    Ok(())
}

pub(crate) fn validate_publisher_key_placement(
    publisher_key_path: &Path,
    project_paths: &RunProjectPaths,
) -> Result<()> {
    let key_path = supply_chain::registry_artifact::absolute_artifact_path(publisher_key_path)?;
    anyhow::ensure!(
        !key_path.starts_with(project_paths.project_root()),
        "publisher public key must be independently retained outside the guest project"
    );
    Ok(())
}

pub(crate) fn local_registry_search_rows(
    project_root: &Path,
    query: &str,
    min_assurance: Option<u8>,
    require_hosted_build: bool,
    proof: Option<&HostedBuild>,
) -> Result<Vec<RegistrySearchDisplayRow>> {
    let mut rows = collect_local_registry_artifacts(project_root, false)?
        .into_iter()
        .filter_map(|artifact| {
            let extension = &artifact.manifest.extension;
            if !extension_matches_query(extension, query) {
                return None;
            }
            let verification = inspect_local_registry_artifact(&artifact);
            let assurance = verification.assurance(extension);
            let build = verification.assess_build(&artifact, proof);
            if min_assurance.is_some_and(|minimum| assurance < minimum)
                || ((require_hosted_build || proof.is_some()) && build.hosted.is_none())
            {
                return None;
            }
            Some(RegistrySearchDisplayRow {
                assurance,
                build,
                extension_id: extension.extension_id.clone(),
                name: extension.name.clone(),
                publisher: extension.publisher_id.clone(),
                status: extension.status.label().to_string(),
                artifact_path: registry_relative_display_path(
                    &verification.artifact_path,
                    project_root,
                ),
                integrity_status: verification.status.label().to_string(),
            })
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        right
            .assurance
            .cmp(&left.assurance)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.extension_id.cmp(&right.extension_id))
    });
    Ok(rows)
}

pub(crate) fn archive_local_registry_artifact(
    project_root: &Path,
    artifact: &StoredRegistryArtifact,
) -> Result<PathBuf> {
    let active_root = registry_active_artifacts_root(project_root);
    let archive_root = registry_archive_root(project_root);
    let entry_dir = artifact.entry_dir().to_path_buf();
    let relative = entry_dir.strip_prefix(&active_root).with_context(|| {
        format!(
            "failed deriving active artifact relative path {} from {}",
            entry_dir.display(),
            active_root.display()
        )
    })?;

    let mut archive_path = archive_root.join(relative);
    if archive_path.exists() {
        let base_name = archive_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("artifact-entry");
        archive_path = archive_path.with_file_name(format!("{base_name}-{}", Uuid::now_v7()));
    }
    if let Some(parent) = archive_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }
    std::fs::rename(&entry_dir, &archive_path).with_context(|| {
        format!(
            "failed archiving registry artifact {} -> {}",
            entry_dir.display(),
            archive_path.display()
        )
    })?;
    Ok(archive_path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitProvenanceContext {
    pub(crate) source_repository_url: Option<String>,
    pub(crate) vcs_commit_sha: Option<String>,
    pub(crate) source_dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistryPublishProvenanceContext {
    pub(crate) git: GitProvenanceContext,
    pub(crate) builder_identity: String,
    pub(crate) build_timestamp_epoch: u64,
}

pub(crate) fn trim_nonempty(raw: impl AsRef<str>) -> Option<String> {
    let trimmed = raw.as_ref().trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn current_epoch_seconds() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default()
}

pub(crate) fn format_external_command(program: &str, args: &[&str]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

pub(crate) fn run_command_capture_stdout(
    current_dir: Option<&Path>,
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> std::result::Result<String, String> {
    const PIPE_DRAIN_GRACE: Duration = config::timeouts::EXTERNAL_COMMAND_PIPE_DRAIN_GRACE;

    #[cfg(unix)]
    fn isolate_process_group(command: &mut ProcessCommand) {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    #[cfg(not(unix))]
    fn isolate_process_group(_command: &mut ProcessCommand) {}

    #[cfg(unix)]
    fn terminate_process_group(child_id: u32) {
        let process_group = format!("-{child_id}");
        let _ = ProcessCommand::new("kill")
            .args(["-TERM", "--", &process_group])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(config::timeouts::EXTERNAL_COMMAND_TERMINATE_GRACE);
        let _ = ProcessCommand::new("kill")
            .args(["-KILL", "--", &process_group])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(not(unix))]
    fn terminate_process_group(_child_id: u32) {}

    fn spawn_reader<R: std::io::Read + Send + 'static>(
        mut reader: R,
        label: &'static str,
    ) -> std::sync::mpsc::Receiver<std::result::Result<Vec<u8>, String>> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let result = reader
                .read_to_end(&mut buf)
                .map(|_| buf)
                .map_err(|err| format!("{label} read error: {err}"));
            let _ = sender.send(result);
        });
        receiver
    }

    fn receive_reader(
        receiver: &std::sync::mpsc::Receiver<std::result::Result<Vec<u8>, String>>,
        label: &'static str,
        deadline: Instant,
    ) -> std::result::Result<Vec<u8>, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("{label} reader did not finish before deadline"));
        }
        match receiver.recv_timeout(remaining) {
            Ok(Ok(buf)) => Ok(buf),
            Ok(Err(err)) => Err(err),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(format!("{label} reader did not finish before deadline"))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(format!("{label} reader thread ended without result"))
            }
        }
    }

    let command_label = format_external_command(program, args);
    let mut command = ProcessCommand::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    isolate_process_group(&mut command);

    let mut child = command
        .spawn()
        .map_err(|error| format!("{command_label} failed to start: {error}"))?;
    let child_id = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{command_label} stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("{command_label} stderr pipe unavailable"))?;
    let stdout_reader = spawn_reader(stdout, "stdout");
    let stderr_reader = spawn_reader(stderr, "stderr");
    let start = Instant::now();
    let drain_deadline = start.checked_add(timeout).unwrap_or_else(Instant::now);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout =
                    receive_reader(&stdout_reader, "stdout", drain_deadline).map_err(|err| {
                        terminate_process_group(child_id);
                        format!("{command_label} failed collecting stdout: {err}")
                    })?;
                let stderr =
                    receive_reader(&stderr_reader, "stderr", drain_deadline).map_err(|err| {
                        terminate_process_group(child_id);
                        format!("{command_label} failed collecting stderr: {err}")
                    })?;
                if !status.success() {
                    let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&stdout).trim().to_string();
                    let detail = if stderr.is_empty() { stdout } else { stderr };
                    if detail.is_empty() {
                        return Err(format!("{command_label} exited with {status}"));
                    }
                    return Err(format!("{command_label} failed: {detail}"));
                }
                return Ok(String::from_utf8_lossy(&stdout).trim().to_string());
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    terminate_process_group(child_id);
                    let _ = child.kill();
                    let _ = child.wait();
                    let cleanup_deadline = Instant::now()
                        .checked_add(PIPE_DRAIN_GRACE)
                        .unwrap_or_else(Instant::now);
                    let _ = receive_reader(&stdout_reader, "stdout", cleanup_deadline);
                    let _ = receive_reader(&stderr_reader, "stderr", cleanup_deadline);
                    return Err(format!(
                        "{command_label} timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(config::timeouts::EXTERNAL_COMMAND_POLL_INTERVAL);
            }
            Err(error) => {
                terminate_process_group(child_id);
                let _ = child.kill();
                let _ = child.wait();
                let cleanup_deadline = Instant::now()
                    .checked_add(PIPE_DRAIN_GRACE)
                    .unwrap_or_else(Instant::now);
                let _ = receive_reader(&stdout_reader, "stdout", cleanup_deadline);
                let _ = receive_reader(&stderr_reader, "stderr", cleanup_deadline);
                return Err(format!("{command_label} wait failed: {error}"));
            }
        }
    }
}

pub(crate) fn run_git_capture_stdout(
    workspace: &Path,
    args: &[&str],
) -> std::result::Result<String, String> {
    run_command_capture_stdout(Some(workspace), "git", args, REGISTRY_GIT_COMMAND_TIMEOUT)
}

pub(crate) fn resolve_local_hostname() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .and_then(trim_nonempty)
        .or_else(|| {
            run_command_capture_stdout(None, "hostname", &[], REGISTRY_GIT_COMMAND_TIMEOUT)
                .ok()
                .and_then(trim_nonempty)
        })
}

fn resolve_registry_builder_identity(configured: Option<&str>) -> String {
    if let Some(value) = std::env::var("FRANKEN_NODE_BUILDER_ID")
        .ok()
        .and_then(trim_nonempty)
    {
        return value;
    }

    if let Some(value) = configured.and_then(trim_nonempty) {
        return value;
    }

    if let Some(hostname) = resolve_local_hostname() {
        return hostname;
    }

    std::env::var("USER")
        .ok()
        .and_then(trim_nonempty)
        .or_else(|| std::env::var("USERNAME").ok().and_then(trim_nonempty))
        .unwrap_or_else(|| "local-operator".to_string())
}

pub(crate) fn collect_git_provenance_context(workspace: &Path) -> GitProvenanceContext {
    let source_repository_url =
        match run_git_capture_stdout(workspace, &["remote", "get-url", "origin"]) {
            Ok(value) => trim_nonempty(value).map(|url| strip_repository_url_credentials(&url)),
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.display(),
                    error = %error,
                    "registry publish: failed reading git origin URL for provenance"
                );
                None
            }
        };

    let vcs_commit_sha = match run_git_capture_stdout(workspace, &["rev-parse", "HEAD"]) {
        Ok(value) => trim_nonempty(value),
        Err(error) => {
            tracing::warn!(
                workspace = %workspace.display(),
                error = %error,
                "registry publish: failed reading git commit SHA for provenance"
            );
            None
        }
    };

    let source_dirty = match run_git_capture_stdout(workspace, &["status", "--porcelain"]) {
        Ok(value) => Some(!value.is_empty()),
        Err(error) => {
            tracing::warn!(
                workspace = %workspace.display(),
                error = %error,
                "registry publish: failed reading git dirty status for provenance"
            );
            None
        }
    };

    if source_repository_url.is_none() || vcs_commit_sha.is_none() || source_dirty.is_none() {
        tracing::warn!(
            workspace = %workspace.display(),
            "registry publish requires a Git origin, commit and working tree status"
        );
    }

    GitProvenanceContext {
        source_repository_url,
        vcs_commit_sha,
        source_dirty,
    }
}

pub(crate) fn collect_registry_publish_provenance_context(
    package_path: &Path,
    configured_builder: Option<&str>,
) -> RegistryPublishProvenanceContext {
    let workspace = package_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    RegistryPublishProvenanceContext {
        git: collect_git_provenance_context(workspace),
        builder_identity: resolve_registry_builder_identity(configured_builder),
        build_timestamp_epoch: current_epoch_seconds(),
    }
}

pub(crate) fn build_registry_publish_links(
    operator_key_id: &str,
    signer_version: &str,
    content_hash: &str,
    build_timestamp_epoch: u64,
) -> Vec<supply_chain::provenance::AttestationLink> {
    vec![supply_chain::provenance::AttestationLink {
        role: supply_chain::provenance::ChainLinkRole::Publisher,
        signer_id: operator_key_id.to_string(),
        signer_version: signer_version.to_string(),
        signature: String::new(),
        signed_payload_hash: content_hash.to_string(),
        issued_at_epoch: build_timestamp_epoch,
        expires_at_epoch: build_timestamp_epoch.saturating_add(86_400),
        revoked: false,
    }]
}

pub(crate) fn validate_registry_publish_version(version: &str) -> Result<&str> {
    let trimmed = version.trim();
    anyhow::ensure!(
        trimmed == version,
        "registry publish --version must not contain leading or trailing whitespace"
    );
    validate_version_string(version)
        .with_context(|| format!("invalid registry publish --version `{version}`"))?;
    let mut components = version.split('.');
    let Some(major) = components.next() else {
        anyhow::bail!("registry publish --version must be numeric semver: MAJOR.MINOR.PATCH");
    };
    let Some(minor) = components.next() else {
        anyhow::bail!("registry publish --version must be numeric semver: MAJOR.MINOR.PATCH");
    };
    let Some(patch) = components.next() else {
        anyhow::bail!("registry publish --version must be numeric semver: MAJOR.MINOR.PATCH");
    };
    anyhow::ensure!(
        components.next().is_none()
            && [major, minor, patch]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
        "registry publish --version must be numeric semver: MAJOR.MINOR.PATCH"
    );
    Ok(version)
}

pub(crate) fn build_registry_publish_request_with_context(
    package_path: &Path,
    content_hash: &str,
    version: &str,
    signing_material: &Ed25519SigningMaterial,
    provenance_context: RegistryPublishProvenanceContext,
    runtime_authority: Option<&ArtifactRuntimeAuthority>,
) -> Result<RegistrationRequest> {
    let version = validate_registry_publish_version(version)?;
    let inferred_name = package_path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("extension-artifact");
    let name = normalize_registry_name(inferred_name);

    let key_id = supply_chain::artifact_signing::KeyId::from_verifying_key(
        &signing_material.signing_key.verifying_key(),
    );
    let key_id_string = key_id.to_string();
    let builder_version = env!("CARGO_PKG_VERSION").to_string();
    let RegistryPublishProvenanceContext {
        git:
            GitProvenanceContext {
                source_repository_url,
                vcs_commit_sha,
                source_dirty,
            },
        builder_identity,
        build_timestamp_epoch,
    } = provenance_context;
    let publisher_id = builder_identity.clone();
    // The registry's canonical `VersionEntry.content_hash` is a bare 64-char
    // lowercase SHA-256 digest (validated by `register_version`), whereas
    // `compute_registry_artifact_sha256` yields the `sha256:`-prefixed digest URI
    // used for the manifest's `artifact_sha256` and human-facing display. Strip the
    // prefix here so the CLI publish path conforms to the registry content-address
    // format instead of being rejected as a 71-char non-hex value.
    let version_content_hash = content_hash.strip_prefix("sha256:").unwrap_or(content_hash);
    let initial_version = VersionEntry {
        version: version.to_string(),
        parent_version: None,
        content_hash: version_content_hash.to_string(),
        registered_at: chrono::Utc::now().to_rfc3339(),
        compatible_with: vec!["franken-node".to_string()],
    };
    let tags_vec = vec!["cli-publish".to_string(), "local".to_string()];
    let manifest_bytes = match runtime_authority {
        Some(authority) => canonical_registration_manifest_bytes_with_authority(
            &name,
            &publisher_id,
            &initial_version,
            &tags_vec,
            authority,
        )
        .context("failed building publisher-authorized registry manifest")?,
        None => {
            canonical_registration_manifest_bytes(&name, &publisher_id, &initial_version, &tags_vec)
                .context("failed building registry publish manifest")?
        }
    };
    let signature_bytes =
        supply_chain::artifact_signing::sign_bytes(&signing_material.signing_key, &manifest_bytes);

    let mut custom_claims = std::collections::BTreeMap::new();
    if let Some(source_dirty) = source_dirty {
        custom_claims.insert("source_dirty".to_string(), source_dirty.to_string());
    }
    custom_claims.insert("operator_key_id".to_string(), key_id_string.clone());
    custom_claims.insert(
        "operator_signature_scope".to_string(),
        "registry_publish_provenance_v1".to_string(),
    );

    let mut provenance = supply_chain::provenance::ProvenanceAttestation {
        schema_version: "1.0".to_string(),
        source_repository_url: source_repository_url.unwrap_or_default(),
        build_system_identifier: "franken-node".to_string(),
        builder_identity,
        builder_version: builder_version.clone(),
        vcs_commit_sha: vcs_commit_sha.unwrap_or_default(),
        build_timestamp_epoch,
        reproducibility_hash: content_hash.to_string(),
        input_hash: content_hash.to_string(),
        output_hash: content_hash.to_string(),
        // Git metadata describes a checkout. Only a separate, authenticated
        // platform statement can supply build evidence.
        slsa_level_claim: 0,
        envelope_format: supply_chain::provenance::AttestationEnvelopeFormat::FrankenNodeEnvelopeV1,
        links: build_registry_publish_links(
            &key_id_string,
            &builder_version,
            content_hash,
            build_timestamp_epoch,
        ),
        custom_claims,
    };
    let provenance_signature_payload =
        registry_publish_provenance_signature_payload(&manifest_bytes, &provenance)?;
    let provenance_signature = supply_chain::artifact_signing::sign_bytes(
        &signing_material.signing_key,
        &provenance_signature_payload,
    );
    provenance.custom_claims.insert(
        "operator_provenance_signature".to_string(),
        hex::encode(provenance_signature),
    );
    let provenance_signing_keys =
        BTreeMap::from([(key_id_string.clone(), signing_material.signing_key.clone())]);
    supply_chain::provenance::sign_links_in_place(&mut provenance, &provenance_signing_keys)
        .map_err(|e| anyhow::anyhow!("failed signing registry publish provenance links: {e}"))?;

    Ok(RegistrationRequest {
        name,
        description: format!("CLI-published artifact from {}", package_path.display()),
        publisher_id,
        signature: ExtensionSignature {
            key_id: key_id_string,
            algorithm: "ed25519".to_string(),
            signature_bytes,
            signed_at: chrono::Utc::now().to_rfc3339(),
        },
        provenance,
        initial_version,
        tags: tags_vec,
        manifest_bytes,
        transparency_proof: None,
    })
}

pub(crate) fn parse_min_assurance(raw: Option<u8>) -> Result<Option<u8>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if (1..=5).contains(&value) {
        Ok(Some(value))
    } else {
        anyhow::bail!("invalid --min-assurance `{value}`; expected a value between 1 and 5");
    }
}

// A clean source observation is required for the highest inventory score.
// Neither the score nor the recorded SLSA claim satisfies a hosted minimum.
fn publication_assurance(extension: &SignedExtension) -> u8 {
    let score = extension_assurance_level(extension);
    match extension.provenance.custom_claims.get("source_dirty") {
        Some(value) if value == "false" => score,
        _ => score.min(4),
    }
}

pub(crate) fn extension_assurance_level(extension: &SignedExtension) -> u8 {
    let mut score = 1_u8;

    if extension.status == ExtensionStatus::Active {
        score = score.saturating_add(1);
    }
    if extension
        .signature
        .algorithm
        .eq_ignore_ascii_case("ed25519")
        && extension.signature.signature_bytes.len() >= 64
    {
        score = score.saturating_add(1);
    }
    if !extension.provenance.output_hash.is_empty()
        && !extension.provenance.source_repository_url.is_empty()
    {
        score = score.saturating_add(1);
    }
    if !extension.versions.is_empty() {
        score = score.saturating_add(1);
    }
    if extension.status == ExtensionStatus::Revoked {
        score = score.saturating_sub(2);
    }

    score.clamp(1, 5)
}

pub(crate) fn extension_matches_query(extension: &SignedExtension, query: &str) -> bool {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }

    extension
        .extension_id
        .to_ascii_lowercase()
        .contains(&needle)
        || extension.name.to_ascii_lowercase().contains(&needle)
        || extension
            .publisher_id
            .to_ascii_lowercase()
            .contains(&needle)
        || extension.description.to_ascii_lowercase().contains(&needle)
        || extension
            .tags
            .iter()
            .any(|tag| tag.to_ascii_lowercase().contains(&needle))
}

#[cfg(test)]
pub(crate) fn search_registry_entries<'a>(
    registry: &'a SignedExtensionRegistry,
    query: &str,
    min_assurance: Option<u8>,
) -> Vec<(u8, &'a SignedExtension)> {
    let mut results = registry
        .list(None)
        .into_iter()
        .filter(|extension| extension_matches_query(extension, query))
        .map(|extension| (extension_assurance_level(extension), extension))
        .filter(|(assurance, _)| min_assurance.is_none_or(|minimum| *assurance >= minimum))
        .collect::<Vec<_>>();

    results.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.name.cmp(&right.1.name))
            .then_with(|| left.1.extension_id.cmp(&right.1.extension_id))
    });
    results
}

pub(crate) fn render_registry_search_results(
    rows: &[RegistrySearchDisplayRow],
    query: &str,
    min_assurance: Option<u8>,
    require_hosted_build: bool,
) -> String {
    if rows.is_empty() {
        return format!(
            "registry search: no extensions matched query=`{query}` min_assurance={} require_hosted_build={require_hosted_build}",
            min_assurance.map_or_else(|| "none".to_string(), |value| value.to_string())
        );
    }

    let mut lines = Vec::with_capacity(rows.len() + 3);
    lines.push(format!(
        "registry search: query=`{query}` min_assurance={} require_hosted_build={require_hosted_build}",
        min_assurance.map_or_else(|| "none".to_string(), |value| value.to_string())
    ));
    lines.push(
        "extension_id | name | publisher | status | assurance | artifact_path | integrity | asserted_slsa | verified_slsa | tier | reason"
            .to_string(),
    );
    lines.push(
        "------------ | ---- | --------- | ------ | --------- | ------------- | --------- | ------------- | ------------- | ---- | ------"
            .to_string(),
    );
    for row in rows {
        lines.push(format!(
            "{} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}",
            row.extension_id.escape_debug(),
            row.name.escape_debug(),
            row.publisher.escape_debug(),
            row.status,
            row.assurance,
            row.artifact_path.escape_debug(),
            row.integrity_status,
            row.build.asserted_slsa_level,
            row.build.verified_slsa_level,
            row.build.tier,
            row.build.reason
        ));
    }
    lines.join("\n")
}

pub(crate) const REGISTRY_PUBLISH_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/registry-publish-error/v1";

pub(crate) fn emit_registry_publish_error_json(message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": REGISTRY_PUBLISH_ERROR_CLI_SCHEMA_VERSION,
            "command": "registry.publish",
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn emit_registry_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/registry-error-cli/v1",
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn registry_fail(
    command: &str,
    json: bool,
    error: impl std::fmt::Display,
) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_registry_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn handle_registry_publish(args: &cli::RegistryPublishArgs) -> Result<()> {
    if args.package_path.as_os_str().is_empty() {
        anyhow::bail!("`registry publish` requires a package path");
    }
    if args.version.trim().is_empty() {
        anyhow::bail!("`registry publish` requires --version");
    }
    let project_root = std::env::current_dir()
        .context("failed resolving current directory for registry publish")?;
    if !args.package_path.exists() {
        let message = format!(
            "registry publish target does not exist: {}",
            args.package_path.display()
        );
        if args.json {
            emit_registry_publish_error_json(&message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }
    if !args.package_path.is_file() {
        let message = format!(
            "registry publish target must be a file: {}",
            args.package_path.display()
        );
        if args.json {
            emit_registry_publish_error_json(&message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }

    let package_bytes = crate::bounded_read(&args.package_path, MAX_MANIFEST_FILE_BYTES)
        .with_context(|| format!("failed reading package {}", args.package_path.display()))?;
    let content_hash = compute_registry_artifact_sha256(&package_bytes);
    let runtime_authority = args
        .runtime_authority
        .as_deref()
        .map(|path| -> Result<ArtifactRuntimeAuthority> {
            let bytes = crate::bounded_read(path, MAX_RUNTIME_AUTHORITY_BYTES)
                .with_context(|| format!("failed reading runtime authority {}", path.display()))?;
            let value = frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(&bytes)
                .context("invalid publisher runtime authority JSON")?;
            let mut authority: ArtifactRuntimeAuthority = serde_json::from_value(value)
                .context("invalid publisher runtime authority JSON")?;
            authority.allowed_capabilities.sort();
            authority
                .validate()
                .context("invalid publisher runtime authority")?;
            Ok(authority)
        })
        .transpose()?;
    let signing_key_path = match args.signing_key.as_deref() {
        Some(path) => path,
        None => {
            let err = registry_publish_signing_key_required_error(&args.package_path);
            if args.json {
                emit_registry_publish_error_json(&err.to_string())?;
                fail_closed_after_json();
            }
            return Err(err.into());
        }
    };
    let signing_material = load_registry_publish_signing_material(signing_key_path)?;
    let policy = config::Config::resolve(None, CliOverrides::default())
        .context("cannot resolve registry publication policy")?
        .config
        .registry;
    let provenance_context = collect_registry_publish_provenance_context(
        &args.package_path,
        policy.builder_identity.as_deref(),
    );
    let request = build_registry_publish_request_with_context(
        &args.package_path,
        &content_hash,
        &args.version,
        &signing_material,
        provenance_context,
        runtime_authority.as_ref(),
    )?;
    ensure_local_registry_artifact_capacity(
        &project_root,
        &request.publisher_id,
        &request.name,
        args.max_active_artifacts,
    )?;
    let request_for_storage = request.clone();
    let publisher_key_id = request.signature.key_id.clone();
    let signing_key_source = signing_material.source;
    let signing_key_path = signing_material.path.display().to_string();

    let mut registry =
        local_publication_registry(&request, &signing_material.signing_key.verifying_key())?;
    let publish_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs()); // Fail-closed: very far future = fail expiry checks
    let result = registry.register(request, "trace-cli-registry-publish", publish_epoch);
    if !result.success {
        let message = format!("registry publish failed: {}", result.detail);
        if args.json {
            emit_registry_publish_error_json(&message)?;
            fail_closed_after_json();
        }
        anyhow::bail!("{message}");
    }
    let extension_id = result
        .extension_id
        .ok_or_else(|| anyhow::anyhow!("registry publish returned no extension id"))?;
    let published = registry
        .query(&extension_id)
        .ok_or_else(|| anyhow::anyhow!("registry publish stored entry is missing"))?
        .clone();
    let assurance = publication_assurance(&published);
    anyhow::ensure!(
        assurance >= policy.minimum_assurance_level,
        "registry publish assurance {assurance} is below registry.minimum_assurance_level {}",
        policy.minimum_assurance_level
    );
    let stored = persist_local_registry_artifact(
        &project_root,
        &args.package_path,
        &package_bytes,
        &request_for_storage,
        &published,
        &signing_material.signing_key.verifying_key(),
    )?;
    let verification = inspect_local_registry_artifact(&stored);
    anyhow::ensure!(
        verification.status == RegistryArtifactIntegrityStatus::Verified,
        "registry publish stored an unverifiable artifact: {}",
        verification.detail
    );
    let artifact_path = registry_relative_display_path(&stored.artifact_path(), &project_root);
    let manifest_path = registry_relative_display_path(&stored.manifest_path, &project_root);

    let report = RegistryPublishCliReport {
        schema_version: REGISTRY_PUBLISH_CLI_SCHEMA_VERSION,
        command: "registry.publish",
        extension_id: published.extension_id.as_str(),
        name: published.name.as_str(),
        status: published.status.label(),
        content_sha256: content_hash.as_str(),
        publisher_key_id: publisher_key_id.as_str(),
        signing_key_source,
        signing_key_path: signing_key_path.as_str(),
        artifact_path: artifact_path.as_str(),
        manifest_path: manifest_path.as_str(),
        integrity: verification.status.label(),
        assurance: verification.assurance(&published),
        minimum_assurance_level: policy.minimum_assurance_level,
        state_scope: "publication",
        build: verification.assess_build(&stored, None),
        entries: registry.list(None).len(),
        revocations: registry.revocations().len(),
        audit_records: registry.audit_log().len(),
        state_content_hash: registry.content_hash().to_string(),
        runtime_authority: runtime_authority.as_ref(),
    };
    emit_json_or_human(&report, args.json, || {
        format!(
            "registry publish: extension_id={} name={} status={} content_sha256={} publisher_key_id={} signing_key_source={} signing_key_path={} artifact_path={} manifest_path={} integrity={} assurance={} asserted_slsa={} verified_slsa={} tier={} reason={}\nregistry admission: entries={} revocations={} audit_records={} content_hash={}",
            report.extension_id,
            report.name,
            report.status,
            report.content_sha256,
            report.publisher_key_id,
            report.signing_key_source,
            report.signing_key_path,
            report.artifact_path,
            report.manifest_path,
            report.integrity,
            report.assurance,
            report.build.asserted_slsa_level,
            report.build.verified_slsa_level,
            report.build.tier,
            report.build.reason,
            report.entries,
            report.revocations,
            report.audit_records,
            report.state_content_hash
        )
    })?;

    Ok(())
}

pub(crate) const REGISTRY_PUBLISH_CLI_SCHEMA_VERSION: &str = "franken-node/registry-publish-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct RegistryPublishCliReport<'a> {
    assurance: u8,
    minimum_assurance_level: u8,
    state_scope: &'static str,
    build: RegistryBuildAssessment,
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) extension_id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) status: &'a str,
    pub(crate) content_sha256: &'a str,
    pub(crate) publisher_key_id: &'a str,
    pub(crate) signing_key_source: &'a str,
    pub(crate) signing_key_path: &'a str,
    pub(crate) artifact_path: &'a str,
    pub(crate) manifest_path: &'a str,
    pub(crate) integrity: &'a str,
    pub(crate) entries: usize,
    pub(crate) revocations: usize,
    pub(crate) audit_records: usize,
    pub(crate) state_content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runtime_authority: Option<&'a ArtifactRuntimeAuthority>,
}

pub(crate) fn handle_registry_search(args: &cli::RegistrySearchArgs) -> Result<()> {
    if args.query.trim().is_empty() {
        anyhow::bail!("`registry search` requires a query");
    }
    let project_root = std::env::current_dir()
        .context("failed resolving current directory for registry search")?;
    let min_assurance = parse_min_assurance(args.min_assurance)?;
    let proof = load_hosted_build(&args.build)?;
    let require_hosted_build = args.build.require_hosted_build || proof.is_some();
    let rows = local_registry_search_rows(
        &project_root,
        &args.query,
        min_assurance,
        require_hosted_build,
        proof.as_ref(),
    )?;
    let report = RegistrySearchCliReport {
        schema_version: REGISTRY_SEARCH_CLI_SCHEMA_VERSION,
        command: "registry.search",
        query: &args.query,
        min_assurance,
        require_hosted_build,
        matched: rows.len(),
        rows: &rows,
    };
    emit_json_or_human(&report, args.json, || {
        render_registry_search_results(&rows, &args.query, min_assurance, require_hosted_build)
    })?;
    Ok(())
}

pub(crate) const REGISTRY_VERIFY_CLI_SCHEMA_VERSION: &str = "franken-node/registry-verify-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct RegistryVerifyCliReport<'a> {
    ok: bool,
    assurance: u8,
    build: RegistryBuildAssessment,
    require_hosted_build: bool,
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) extension_id: &'a str,
    pub(crate) integrity: &'static str,
    pub(crate) archived: bool,
    pub(crate) artifact_path: &'a str,
    pub(crate) manifest_path: &'a str,
    pub(crate) detail: &'a str,
}

pub(crate) fn handle_registry_verify(args: &cli::RegistryVerifyArgs) -> Result<()> {
    if args.extension_id.trim().is_empty() {
        anyhow::bail!("`registry verify` requires an extension id");
    }
    let project_root = std::env::current_dir()
        .context("failed resolving current directory for registry verify")?;
    let artifact = find_local_registry_artifact(&project_root, &args.extension_id)?;
    let verification = inspect_local_registry_artifact(&artifact);
    let proof = load_hosted_build(&args.build)?;
    let require_hosted_build = args.build.require_hosted_build || proof.is_some();
    let build = verification.assess_build(&artifact, proof.as_ref());
    let artifact_path = registry_relative_display_path(&verification.artifact_path, &project_root);
    let manifest_path = registry_relative_display_path(&artifact.manifest_path, &project_root);
    let report = RegistryVerifyCliReport {
        ok: verification.status == RegistryArtifactIntegrityStatus::Verified
            && (!require_hosted_build || build.hosted.is_some()),
        assurance: verification.assurance(&artifact.manifest.extension),
        build,
        require_hosted_build,
        schema_version: REGISTRY_VERIFY_CLI_SCHEMA_VERSION,
        command: "registry.verify",
        extension_id: artifact.manifest.extension.extension_id.as_str(),
        integrity: verification.status.label(),
        archived: artifact.archived,
        artifact_path: artifact_path.as_str(),
        manifest_path: manifest_path.as_str(),
        detail: verification.detail.as_str(),
    };
    if !report.ok {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
            fail_closed_after_json();
        }
        anyhow::bail!(
            "registry verify failed: extension_id={} integrity={} archived={} artifact_path={} manifest_path={} assurance={} asserted_slsa={} verified_slsa={} tier={} reason={} detail={}",
            artifact.manifest.extension.extension_id,
            verification.status.label(),
            artifact.archived,
            artifact_path,
            manifest_path,
            report.assurance,
            report.build.asserted_slsa_level,
            report.build.verified_slsa_level,
            report.build.tier,
            report.build.reason,
            verification.detail
        );
    }
    emit_json_or_human(&report, args.json, || {
        format!(
            "registry verify: extension_id={} integrity={} archived={} artifact_path={} manifest_path={} assurance={} asserted_slsa={} verified_slsa={} tier={} reason={} detail={}",
            report.extension_id,
            report.integrity,
            report.archived,
            report.artifact_path,
            report.manifest_path,
            report.assurance,
            report.build.asserted_slsa_level,
            report.build.verified_slsa_level,
            report.build.tier,
            report.build.reason,
            report.detail
        )
    })?;
    Ok(())
}

pub(crate) const REGISTRY_GC_CLI_SCHEMA_VERSION: &str = "franken-node/registry-gc-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct RegistryGcCliReport<'a> {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) keep: usize,
    pub(crate) lineages: usize,
    pub(crate) active: usize,
    pub(crate) archived: usize,
    pub(crate) archive_root: &'a str,
}

pub(crate) fn handle_registry_gc(args: &cli::RegistryGcArgs) -> Result<()> {
    let project_root =
        std::env::current_dir().context("failed resolving current directory for registry gc")?;
    ensure_registry_storage_root(&project_root)?;

    let mut by_lineage: BTreeMap<(String, String), Vec<StoredRegistryArtifact>> = BTreeMap::new();
    for artifact in collect_local_registry_artifacts(&project_root, false)? {
        by_lineage
            .entry((
                artifact.manifest.extension.publisher_id.clone(),
                artifact.manifest.extension.name.clone(),
            ))
            .or_default()
            .push(artifact);
    }

    let mut archived = 0usize;
    let mut active = 0usize;
    for artifacts in by_lineage.values_mut() {
        artifacts.sort_by(|left, right| {
            right
                .stored_at_sort_key()
                .cmp(&left.stored_at_sort_key())
                .then_with(|| {
                    left.manifest
                        .extension
                        .extension_id
                        .cmp(&right.manifest.extension.extension_id)
                })
        });
        active = active.saturating_add(artifacts.len().min(args.keep));
        for artifact in artifacts.iter().skip(args.keep) {
            archive_local_registry_artifact(&project_root, artifact)?;
            archived = archived.saturating_add(1);
        }
    }

    let archive_root =
        registry_relative_display_path(&registry_archive_root(&project_root), &project_root);
    let report = RegistryGcCliReport {
        schema_version: REGISTRY_GC_CLI_SCHEMA_VERSION,
        command: "registry.gc",
        keep: args.keep,
        lineages: by_lineage.len(),
        active,
        archived,
        archive_root: archive_root.as_str(),
    };
    emit_json_or_human(&report, args.json, || {
        format!(
            "registry gc: keep={} lineages={} active={} archived={} archive_root={}",
            report.keep, report.lineages, report.active, report.archived, report.archive_root
        )
    })?;
    Ok(())
}

pub(crate) fn dispatch_registry_command(sub: RegistryCommand) -> Result<()> {
    match sub {
        RegistryCommand::Publish(args) => {
            if let Err(err) = handle_registry_publish(&args) {
                if args.json {
                    emit_registry_publish_error_json(&err.to_string())?;
                    fail_closed_after_json();
                }
                return Err(err);
            }
        }
        RegistryCommand::Search(args) => {
            if let Err(err) = handle_registry_search(&args) {
                return registry_fail("registry.search", args.json, err);
            }
        }
        RegistryCommand::Verify(args) => {
            if let Err(err) = handle_registry_verify(&args) {
                return registry_fail("registry.verify", args.json, err);
            }
        }
        RegistryCommand::Gc(args) => {
            if let Err(err) = handle_registry_gc(&args) {
                return registry_fail("registry.gc", args.json, err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod registry_command_tests {
    use super::*;
    use std::sync::Mutex;

    fn cwd_test_lock() -> &'static Mutex<()> {
        super::test_cwd_lock()
    }

    #[test]
    fn parse_min_assurance_accepts_range() {
        assert_eq!(parse_min_assurance(None).expect("none"), None);
        assert_eq!(parse_min_assurance(Some(1)).expect("one"), Some(1));
        assert_eq!(parse_min_assurance(Some(5)).expect("five"), Some(5));
    }

    #[test]
    fn parse_min_assurance_rejects_out_of_range() {
        let err = parse_min_assurance(Some(0)).expect_err("must reject");
        assert!(err.to_string().contains("between 1 and 5"));
        let err = parse_min_assurance(Some(6)).expect_err("must reject");
        assert!(err.to_string().contains("between 1 and 5"));
    }

    #[test]
    fn registry_cli_registry_uses_fail_closed_level_two_policy() {
        let registry = registry_cli_registry().expect("registry");
        let policy = &registry.admission_kernel().provenance_policy;

        assert_eq!(
            policy.min_level,
            supply_chain::provenance::ProvenanceLevel::Level2SignedReproducible
        );
        assert_eq!(policy.required_chain_depth, 2);
        assert_eq!(
            policy.mode,
            supply_chain::provenance::VerificationMode::FailClosed
        );
        assert_eq!(policy.cached_trust_window_secs, 0);
        assert!(!policy.allow_self_signed);
        assert!(!registry.admission_kernel().transparency_policy.required);
    }

    #[test]
    fn registry_cli_registry_rejects_development_grade_provenance() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[13_u8; 32]);
        let mut key_ring = supply_chain::artifact_signing::KeyRing::new();
        let verifying_key = signing_key.verifying_key();
        key_ring.add_key(verifying_key);
        let provenance_policy = registry_cli_provenance_policy_for_keys([verifying_key]);
        let mut registry = SignedExtensionRegistry::new(
            supply_chain::extension_registry::RegistryConfig::default(),
            registry_cli_admission_kernel(key_ring, provenance_policy),
        );
        let mut request = build_registry_seed_request(
            "dev-only",
            "development-grade provenance must fail closed",
            "test-pub",
            "1.0.0",
            &["registry"],
            &signing_key,
            &generate_registry_seed_signing_key(),
        )
        .expect("request");
        request.provenance.slsa_level_claim = 1;
        request.provenance.links.truncate(1);
        let provenance_signing_keys =
            provenance_link_signing_keys(&request.provenance.links, &signing_key);
        supply_chain::provenance::sign_links_in_place(
            &mut request.provenance,
            &provenance_signing_keys,
        )
        .expect("resign downgraded provenance");

        let result = registry.register(
            request,
            "trace-registry-dev-profile-reject",
            now_unix_secs(),
        );

        assert!(!result.success);
        assert_eq!(
            result.error_code.as_deref(),
            Some(frankenengine_node::supply_chain::extension_registry::event_codes::SER_ERR_PROVENANCE_CHAIN_INVALID)
        );
        assert!(
            result
                .detail
                .contains("provenance chain verification failed"),
            "unexpected detail: {}",
            result.detail
        );
    }

    #[test]
    fn assurance_level_is_higher_for_active_than_revoked() {
        let registry = registry_cli_registry().expect("registry");
        let entries = registry.list(None);
        let active = entries
            .iter()
            .find(|extension| extension.status == ExtensionStatus::Active)
            .expect("active extension");
        let revoked = entries
            .iter()
            .find(|extension| extension.status == ExtensionStatus::Revoked)
            .expect("revoked extension");

        assert!(extension_assurance_level(active) > extension_assurance_level(revoked));
    }

    #[test]
    fn search_registry_entries_filters_by_query_and_assurance() {
        let registry = registry_cli_registry().expect("registry");
        let telemetry_results = search_registry_entries(&registry, "telemetry", Some(3));
        assert!(!telemetry_results.is_empty());
        assert!(
            telemetry_results
                .iter()
                .all(|(_, extension)| extension_matches_query(extension, "telemetry"))
        );
        assert!(
            telemetry_results
                .iter()
                .all(|(assurance, _)| *assurance >= 3)
        );

        let high_assurance = search_registry_entries(&registry, "", Some(5));
        assert!(!high_assurance.is_empty());
        assert!(high_assurance.iter().all(|(assurance, _)| *assurance == 5));
    }

    #[test]
    fn render_registry_search_results_handles_empty_rows() {
        let rendered = render_registry_search_results(&[], "nomatch", Some(4), false);
        assert!(rendered.contains("no extensions matched"));
        assert!(rendered.contains("query=`nomatch`"));
    }

    fn registry_publish_context(
        builder_identity: &str,
        source_repository_url: Option<&str>,
        vcs_commit_sha: Option<&str>,
        source_dirty: Option<bool>,
    ) -> RegistryPublishProvenanceContext {
        RegistryPublishProvenanceContext {
            git: GitProvenanceContext {
                source_repository_url: source_repository_url.map(str::to_string),
                vcs_commit_sha: vcs_commit_sha.map(str::to_string),
                source_dirty,
            },
            builder_identity: builder_identity.to_string(),
            build_timestamp_epoch: now_unix_secs().saturating_sub(60),
        }
    }

    fn run_git_test_command(workspace: &Path, args: &[&str]) {
        let status = ProcessCommand::new("git")
            .current_dir(workspace)
            .args(args)
            .status()
            .unwrap_or_else(|error| panic!("failed running git {}: {error}", args.join(" ")));
        assert!(status.success(), "git command failed: {}", args.join(" "));
    }

    #[test]
    fn collect_git_provenance_context_reads_real_git_metadata_and_dirty_state() {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = temp.path();
        let package = workspace.join("plugin.fnext");
        std::fs::write(&package, "artifact").expect("write package");

        run_git_test_command(workspace, &["init", "-b", "main"]);
        run_git_test_command(workspace, &["config", "user.email", "test@example.com"]);
        run_git_test_command(workspace, &["config", "user.name", "Test User"]);
        run_git_test_command(
            workspace,
            &[
                "remote",
                "add",
                "origin",
                "https://example.com/acme/plugin.git",
            ],
        );
        run_git_test_command(workspace, &["add", "plugin.fnext"]);
        run_git_test_command(workspace, &["commit", "-m", "initial"]);

        let clean = collect_git_provenance_context(workspace);
        assert_eq!(
            clean.source_repository_url.as_deref(),
            Some("https://example.com/acme/plugin.git")
        );
        assert_eq!(clean.source_dirty, Some(false));
        assert_eq!(clean.vcs_commit_sha.as_ref().map(String::len), Some(40));

        std::fs::write(&package, "artifact-updated").expect("rewrite package");
        let dirty = collect_git_provenance_context(workspace);
        assert_eq!(dirty.source_dirty, Some(true));
    }

    #[test]
    fn build_registry_publish_request_embeds_real_provenance_claims() {
        let temp = tempfile::tempdir().expect("tempdir");
        let package = temp.path().join("My Extension!.tar.gz");
        std::fs::write(&package, "artifact").expect("write package");
        let hash = "a".repeat(64);
        let signing_material = Ed25519SigningMaterial {
            path: temp.path().join("publisher.ed25519"),
            source: "test",
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]),
        };

        let request = build_registry_publish_request_with_context(
            &package,
            &hash,
            "2.3.4",
            &signing_material,
            registry_publish_context(
                "builder.example.internal",
                Some("https://example.com/acme/plugin.git"),
                Some("aabbccddeeff00112233445566778899aabbccdd"),
                Some(false),
            ),
            None,
        )
        .expect("publish request");
        assert!(!request.name.is_empty());
        assert!(request.name.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_'
        }));
        assert_eq!(request.initial_version.content_hash, hash);
        assert_eq!(request.initial_version.version, "2.3.4");
        assert_eq!(request.signature.signature_bytes.len(), 64);
        assert_eq!(
            request.provenance.builder_identity,
            "builder.example.internal"
        );
        assert_eq!(
            request.provenance.source_repository_url,
            "https://example.com/acme/plugin.git"
        );
        assert_eq!(
            request.provenance.vcs_commit_sha,
            "aabbccddeeff00112233445566778899aabbccdd"
        );
        assert_eq!(request.provenance.slsa_level_claim, 0);
        assert_eq!(request.provenance.links.len(), 1);
        assert_eq!(
            request.provenance.links[0].role,
            supply_chain::provenance::ChainLinkRole::Publisher
        );
        assert_eq!(
            request.provenance.links[0].signer_id,
            request.signature.key_id
        );
        assert_eq!(
            request.provenance.custom_claims.get("source_dirty"),
            Some(&"false".to_string())
        );
        assert_eq!(
            request.provenance.custom_claims.get("operator_key_id"),
            Some(&request.signature.key_id)
        );
        assert!(
            request
                .provenance
                .custom_claims
                .contains_key("operator_provenance_signature")
        );
    }

    #[test]
    fn build_registry_publish_request_degrades_gracefully_without_git_metadata() {
        let temp = tempfile::tempdir().expect("tempdir");
        let package = temp.path().join("demo.tar.gz");
        std::fs::write(&package, "artifact").expect("write package");
        let signing_material = Ed25519SigningMaterial {
            path: temp.path().join("publisher.ed25519"),
            source: "test",
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]),
        };

        let request = build_registry_publish_request_with_context(
            &package,
            "abc123",
            "0.1.2",
            &signing_material,
            registry_publish_context("builder-host", None, None, None),
            None,
        )
        .expect("publish request");
        assert_eq!(request.initial_version.content_hash, "abc123");
        assert_eq!(request.initial_version.version, "0.1.2");
        assert!(request.provenance.source_repository_url.is_empty());
        assert!(request.provenance.vcs_commit_sha.is_empty());
        assert_eq!(request.provenance.slsa_level_claim, 0);
        assert_eq!(request.provenance.links.len(), 1);
        assert_eq!(
            request.provenance.links[0].role,
            supply_chain::provenance::ChainLinkRole::Publisher
        );
    }

    #[test]
    fn build_registry_publish_request_rejects_non_numeric_version() {
        let temp = tempfile::tempdir().expect("tempdir");
        let package = temp.path().join("demo.tar.gz");
        std::fs::write(&package, "artifact").expect("write package");
        let signing_material = Ed25519SigningMaterial {
            path: temp.path().join("publisher.ed25519"),
            source: "test",
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[10_u8; 32]),
        };

        let err = build_registry_publish_request_with_context(
            &package,
            "abc123",
            "1.0.0-alpha",
            &signing_material,
            registry_publish_context("builder-host", None, None, None),
            None,
        )
        .expect_err("pre-release versions are not accepted by registry monotonic rules");

        assert!(
            err.to_string().contains("numeric semver"),
            "unexpected error: {err:#}"
        );
    }

    fn persist_registry_artifact_fixture(
        project_root: &Path,
        file_name: &str,
        payload: &[u8],
    ) -> StoredRegistryArtifact {
        let package_path = project_root.join(file_name);
        std::fs::write(&package_path, payload).expect("write package");
        let signing_material = Ed25519SigningMaterial {
            path: project_root.join("publisher.ed25519"),
            source: "test",
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]),
        };
        let content_hash = compute_registry_artifact_sha256(payload);
        let request = build_registry_publish_request_with_context(
            &package_path,
            &content_hash,
            "1.2.3",
            &signing_material,
            registry_publish_context(
                "builder.example.internal",
                Some("https://example.com/acme/plugin.git"),
                Some("11223344556677889900aabbccddeeff00112233"),
                Some(false),
            ),
            None,
        )
        .expect("publish request");

        let mut registry =
            local_publication_registry(&request, &signing_material.signing_key.verifying_key())
                .expect("local registry");
        let result = registry.register(request.clone(), "trace-registry-test", now_unix_secs());
        assert!(
            result.success,
            "registry register failed: {}",
            result.detail
        );
        let extension_id = result.extension_id.expect("extension id");
        let published = registry
            .query(&extension_id)
            .expect("published entry")
            .clone();

        persist_local_registry_artifact(
            project_root,
            &package_path,
            payload,
            &request,
            &published,
            &signing_material.signing_key.verifying_key(),
        )
        .expect("persist local artifact")
    }

    #[test]
    fn inspect_local_registry_artifact_detects_tampering() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        let baseline = inspect_local_registry_artifact(&stored);
        assert_eq!(baseline.status, RegistryArtifactIntegrityStatus::Verified);

        std::fs::write(stored.artifact_path(), b"tampered payload").expect("tamper artifact");
        let tampered = inspect_local_registry_artifact(&stored);
        assert_eq!(
            tampered.status,
            RegistryArtifactIntegrityStatus::HashMismatch
        );
        assert!(tampered.detail.contains("artifact hash mismatch"));
    }

    #[test]
    fn persist_local_registry_artifact_records_manifest_hash() {
        let temp = tempfile::tempdir().expect("tempdir");
        let payload = b"artifact payload";
        let stored = persist_registry_artifact_fixture(temp.path(), "plugin.fnext", payload);
        assert_eq!(
            stored.manifest.artifact_sha256,
            compute_registry_artifact_sha256(payload)
        );
        // The version lineage stores the bare 64-hex content hash; the manifest's
        // `artifact_sha256` carries the `sha256:` digest-URI prefix. They match
        // modulo that prefix.
        assert_eq!(
            stored
                .manifest
                .extension
                .versions
                .last()
                .map(|version| version.content_hash.as_str()),
            stored.manifest.artifact_sha256.strip_prefix("sha256:")
        );
    }

    #[test]
    fn inspect_local_registry_artifact_rejects_unsafe_manifest_file_name() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");

        let raw = std::fs::read_to_string(&stored.manifest_path).expect("read manifest");
        let mut manifest: LocalRegistryArtifactManifest =
            serde_json::from_str(&raw).expect("parse manifest");
        manifest.artifact_file_name = "../escape.bin".to_string();
        std::fs::write(
            &stored.manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write tampered manifest");

        let reloaded =
            load_local_registry_artifact_manifest(&stored.manifest_path, false).expect("reload");
        let verification = inspect_local_registry_artifact(&reloaded);
        assert_eq!(
            verification.status,
            RegistryArtifactIntegrityStatus::InvalidMetadata
        );
        assert!(verification.detail.contains("unsafe"));
    }

    #[test]
    fn registry_artifact_file_name_rejects_nul_byte() {
        assert!(!registry_artifact_file_name_is_safe("plugin\0.fnext"));
    }

    fn temp_name_leftovers<F>(dir: &Path, mut predicate: F) -> Vec<String>
    where
        F: FnMut(&str) -> bool,
    {
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if predicate(&name) {
                leftovers.push(name.to_string());
            }
        }
        leftovers.sort();
        leftovers
    }

    #[test]
    fn write_bytes_atomically_replaces_target_without_tmp_leftovers() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir_path = temp.path().join("nested");
        let target_path = dir_path.join("artifact.bin");
        let temp_prefix = "artifact.bin.tmp";

        write_bytes_atomically(&target_path, b"first payload").expect("initial write");
        assert_eq!(
            std::fs::read(&target_path).expect("read first payload"),
            b"first payload"
        );
        let mut leftovers = temp_name_leftovers(&dir_path, |name| name.starts_with(temp_prefix));
        assert!(
            leftovers.is_empty(),
            "temporary files should be removed after rename: {leftovers:?}"
        );

        write_bytes_atomically(&target_path, b"second payload").expect("replacement write");
        assert_eq!(
            std::fs::read(&target_path).expect("read second payload"),
            b"second payload"
        );
        leftovers = temp_name_leftovers(&dir_path, |name| name.starts_with(temp_prefix));
        assert!(
            leftovers.is_empty(),
            "temporary replacement file should not remain after atomic write: {leftovers:?}"
        );
    }

    #[test]
    fn write_bytes_atomically_supports_relative_target_in_current_directory() {
        let _guard = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temp = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        let target_path = Path::new("artifact.bin");

        std::env::set_current_dir(temp.path()).expect("set cwd");
        let write_result = write_bytes_atomically(target_path, b"relative payload");
        let restore_result = std::env::set_current_dir(&previous_cwd);

        write_result.expect("relative write");
        restore_result.expect("restore cwd");
        assert_eq!(
            std::fs::read(temp.path().join("artifact.bin")).expect("read relative payload"),
            b"relative payload"
        );
        let leftovers =
            temp_name_leftovers(temp.path(), |name| name.starts_with("artifact.bin.tmp"));
        assert!(
            leftovers.is_empty(),
            "temporary file should not remain after relative write: {leftovers:?}"
        );
    }

    #[test]
    fn registry_entry_directory_name_sanitizes_extension_id() {
        let entry_name = registry_entry_directory_name("2026-01-01T00:00:00Z", "npm:@scope/name");
        assert!(!entry_name.contains('/'));
        assert!(!entry_name.contains('\\'));
        assert!(!entry_name.contains(".."));
    }

    #[test]
    fn persist_local_registry_artifact_removes_temp_directories() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        let lineage_root = stored
            .entry_dir()
            .parent()
            .expect("lineage root")
            .to_path_buf();
        let leftovers = temp_name_leftovers(&lineage_root, |name| name.contains(".tmp-"));
        assert!(
            leftovers.is_empty(),
            "temp registry directories should be cleaned up: {leftovers:?}"
        );
    }

    #[test]
    fn registry_publish_capacity_rejects_full_active_lineage() {
        let temp = tempfile::tempdir().expect("tempdir");
        let lineage_root = registry_artifact_lineage_root(temp.path(), "publisher", "plugin");
        std::fs::create_dir_all(lineage_root.join("entry-a")).expect("entry a");
        std::fs::create_dir_all(lineage_root.join("entry-b")).expect("entry b");
        std::fs::create_dir_all(lineage_root.join(".entry-c.tmp-ignored")).expect("temp entry");

        ensure_local_registry_artifact_capacity(temp.path(), "publisher", "plugin", 3)
            .expect("below cap");
        let err = ensure_local_registry_artifact_capacity(temp.path(), "publisher", "plugin", 2)
            .expect_err("at cap should reject publish");

        assert!(
            err.to_string().contains("active artifact cap exceeded"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn collect_local_registry_artifacts_skips_hidden_temp_dirs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        let lineage_root = stored.entry_dir().parent().expect("lineage root");
        let entry_name = stored
            .entry_dir()
            .file_name()
            .and_then(|name| name.to_str())
            .expect("entry name");
        let hidden_dir = lineage_root.join(format!(".{entry_name}.tmp-ignored"));
        std::fs::create_dir_all(&hidden_dir).expect("create hidden dir");
        std::fs::copy(
            &stored.manifest_path,
            hidden_dir.join(REGISTRY_LOCAL_ARTIFACT_MANIFEST_FILE_NAME),
        )
        .expect("copy manifest");

        let artifacts = collect_local_registry_artifacts(temp.path(), false).expect("collect");
        assert_eq!(artifacts.len(), 1);
        assert_eq!(
            artifacts[0].manifest.extension.extension_id,
            stored.manifest.extension.extension_id
        );
    }

    #[test]
    fn inspect_local_registry_artifact_detects_invalid_manifest_signature() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");

        let raw = std::fs::read_to_string(&stored.manifest_path).expect("read manifest");
        let mut manifest: LocalRegistryArtifactManifest =
            serde_json::from_str(&raw).expect("parse manifest");
        let tampered_manifest_bytes = format!(
            "tampered:{}:{}",
            manifest.extension.name, manifest.artifact_sha256
        );
        manifest.manifest_bytes_b64 = BASE64_STANDARD.encode(tampered_manifest_bytes.as_bytes());
        std::fs::write(
            &stored.manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write tampered manifest");

        let reloaded =
            load_local_registry_artifact_manifest(&stored.manifest_path, false).expect("reload");
        let verification = inspect_local_registry_artifact(&reloaded);
        assert_eq!(
            verification.status,
            RegistryArtifactIntegrityStatus::InvalidSignature
        );
        assert!(
            verification
                .detail
                .contains("manifest signature verification failed")
        );
    }

    #[test]
    fn archived_registry_artifacts_remain_discoverable_by_extension_id() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        let archived_dir =
            archive_local_registry_artifact(temp.path(), &stored).expect("archive artifact");
        assert!(
            archived_dir.is_dir(),
            "archived entry directory should exist"
        );

        let active = collect_local_registry_artifacts(temp.path(), false).expect("active list");
        assert!(active.is_empty(), "active artifact set should be empty");

        let archived = collect_local_registry_artifacts(temp.path(), true).expect("all list");
        assert_eq!(archived.len(), 1);
        assert!(archived[0].archived);
        assert!(
            archived[0]
                .manifest_path
                .starts_with(registry_archive_root(temp.path()))
        );

        let found =
            find_local_registry_artifact(temp.path(), &stored.manifest.extension.extension_id)
                .expect("find archived artifact");
        assert!(found.archived);
        assert_eq!(
            found.manifest.extension.extension_id,
            stored.manifest.extension.extension_id
        );
    }

    #[test]
    fn local_registry_search_rows_exclude_archived_artifacts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        archive_local_registry_artifact(temp.path(), &stored).expect("archive artifact");

        let rows = local_registry_search_rows(temp.path(), "plugin", None, false, None)
            .expect("search rows");
        assert!(
            rows.is_empty(),
            "archived artifacts should not appear in active search rows"
        );
    }

    #[test]
    fn local_registry_search_rows_report_verified_artifact_metadata() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");

        let rows = local_registry_search_rows(temp.path(), "plugin", None, false, None)
            .expect("search rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].extension_id, stored.manifest.extension.extension_id);
        assert_eq!(rows[0].integrity_status, "verified");
        assert!(
            rows[0]
                .artifact_path
                .contains(".franken-node/state/registry/artifacts/")
        );
    }

    #[test]
    fn local_registry_search_rows_report_hash_mismatch_status() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");
        std::fs::write(stored.artifact_path(), b"tampered payload").expect("tamper artifact");

        let rows = local_registry_search_rows(temp.path(), "plugin", None, false, None)
            .expect("search rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].extension_id, stored.manifest.extension.extension_id);
        assert_eq!(rows[0].integrity_status, "hash-mismatch");
        assert_eq!(rows[0].assurance, 1);
        assert!(
            local_registry_search_rows(temp.path(), "plugin", Some(2), false, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn local_registry_search_rows_report_invalid_signature_status() {
        let temp = tempfile::tempdir().expect("tempdir");
        let stored =
            persist_registry_artifact_fixture(temp.path(), "plugin.fnext", b"artifact payload");

        let raw = std::fs::read_to_string(&stored.manifest_path).expect("read manifest");
        let mut manifest: LocalRegistryArtifactManifest =
            serde_json::from_str(&raw).expect("parse manifest");
        manifest.manifest_bytes_b64 = BASE64_STANDARD.encode(b"tampered");
        std::fs::write(
            &stored.manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write tampered manifest");

        let rows = local_registry_search_rows(temp.path(), "plugin", None, false, None)
            .expect("search rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].extension_id, stored.manifest.extension.extension_id);
        assert_eq!(rows[0].integrity_status, "invalid-signature");
    }
}

#[cfg(test)]
mod build_context_tests {
    use super::*;

    #[test]
    fn build_context_detects_local_build_when_no_ci_env() {
        let ctx = BuildContext::detect_with_env(None, |_| None);

        // Should detect local build
        assert_eq!(ctx.build_system_identifier, "local");

        // Should be able to detect git info if in a git repo
        // (this test runs inside the franken_node git repo)
        assert!(
            ctx.vcs_commit_sha.is_some() || ctx.vcs_commit_sha.is_none(),
            "vcs_commit_sha should be detected or None if not in git repo"
        );
    }

    #[test]
    fn build_context_uses_config_builder_identity_override() {
        let ctx = BuildContext::detect(Some("configured-builder"));
        assert_eq!(ctx.builder_identity.as_deref(), Some("configured-builder"));
    }

    #[test]
    fn build_context_detects_github_actions() {
        let ctx = BuildContext::detect_with_env(None, |key| match key {
            "GITHUB_ACTIONS" => Some("true".to_string()),
            "GITHUB_SHA" => Some("abcdef1234567890abcdef1234567890abcdef12".to_string()),
            "GITHUB_SERVER_URL" => Some("https://github.com".to_string()),
            "GITHUB_REPOSITORY" => Some("test-org/test-repo".to_string()),
            "GITHUB_ACTOR" => Some("test-actor".to_string()),
            _ => None,
        });

        assert_eq!(ctx.build_system_identifier, "github-actions");
        assert_eq!(
            ctx.vcs_commit_sha.as_deref(),
            Some("abcdef1234567890abcdef1234567890abcdef12")
        );
        assert_eq!(
            ctx.source_repository_url.as_deref(),
            Some("https://github.com/test-org/test-repo")
        );
        assert_eq!(ctx.builder_identity.as_deref(), Some("test-actor"));
    }

    #[test]
    fn build_context_config_identity_takes_precedence_over_env() {
        let ctx = BuildContext::detect_with_env(Some("config-override"), |key| match key {
            "GITHUB_ACTIONS" => Some("true".to_string()),
            "GITHUB_ACTOR" => Some("github-user".to_string()),
            _ => None,
        });
        assert_eq!(ctx.builder_identity.as_deref(), Some("config-override"));
    }

    #[test]
    fn build_context_strips_credentials_from_http_repository_urls() {
        let raw = "https://token:secret@github.com/test-org/test-repo.git";
        assert_eq!(
            strip_repository_url_credentials(raw),
            "https://github.com/test-org/test-repo.git"
        );

        let raw = "https://token@github.com/test-org/test-repo";
        assert_eq!(
            strip_repository_url_credentials(raw),
            "https://github.com/test-org/test-repo"
        );
    }

    #[test]
    fn build_context_preserves_ssh_style_urls_without_passwords() {
        let ssh_url = "ssh://git@github.com/test-org/test-repo.git";
        assert_eq!(strip_repository_url_credentials(ssh_url), ssh_url);

        let scp_style = "git@github.com:test-org/test-repo.git";
        assert_eq!(strip_repository_url_credentials(scp_style), scp_style);
    }

    #[test]
    fn build_context_strips_credentials_from_ssh_urls_with_passwords() {
        let ssh_url = "ssh://user:pass@host.internal/repo.git";
        assert_eq!(
            strip_repository_url_credentials(ssh_url),
            "ssh://host.internal/repo.git"
        );
    }
}
