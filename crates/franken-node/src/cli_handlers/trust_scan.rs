//! CLI handlers and helpers for `franken-node trust scan` and trust-card registry resolution.

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(test)]
use frankenengine_node::supply_chain::trust_card::{TrustCardListFilter, TrustCardMutation};
use frankenengine_node::{
    config::{self, CliOverrides, Profile},
    security::remote_cap::{CapabilityGate, RemoteCap, RemoteCapError, RemoteOperation},
    supply_chain::{
        self,
        certification::{EvidenceType, VerifiedEvidenceRef},
        trust_card::{
            BehavioralProfile, CapabilityDeclaration, CapabilityRisk, CertificationLevel,
            DependencyTrustStatus, ExtensionIdentity, ProvenanceSummary, PublisherIdentity,
            ReputationTrend, RevocationStatus, RiskAssessment, RiskLevel, SnapshotSourceContext,
            TrustCard, TrustCardInput, TrustCardRegistry,
        },
        vulnerability_audit::{
            AuditPackageInput, AuditPlan, PackageAuditPlan, PackageAuditReport, VersionAuditResult,
            VersionAuditStatus,
        },
    },
};
use serde::Deserialize;
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
#[cfg(feature = "http-client")]
use std::time::Duration;
use std::time::Instant;

use crate::{
    MAX_MANIFEST_FILE_BYTES, RunPackageDependency, TRUST_SCAN_DEFAULT_TOKEN_RELATIVE_PATH,
    TRUST_SCAN_DEPS_DEV_BASE_URL, TRUST_SCAN_NPM_REGISTRY_BASE_URL, TRUST_SCAN_OSV_MAX_PAGES,
    TRUST_SCAN_OSV_MAX_REPORT_BYTES, TRUST_SCAN_OSV_MAX_RESPONSE_BYTES,
    TRUST_SCAN_OSV_MAX_VULNERABILITIES, TRUST_SCAN_OSV_QUERY_TIMEOUT, TRUST_SCAN_OSV_QUERY_URL,
    TRUST_SCAN_OSV_TOTAL_TIMEOUT, TRUST_SCAN_REMOTECAP_TOKEN_ENV, TrustCardCliRegistryState,
    TrustScanAuditMetadata, TrustScanDeepMetadata, TrustScanItem, TrustScanItemStatus,
    TrustScanLockfileMetadata, TrustScanReport, ensure_state_dir, load_remotecap_cli_state_from,
    now_unix_secs, read_remotecap_token, remotecap_cli_capability_gate_at,
    remotecap_cli_replay_store_path, remotecap_cli_state_path, resolve_remotecap_signing_key_for,
};
#[cfg(feature = "http-client")]
use crate::{TRUST_SCAN_HTTP_DEFAULT_TIMEOUT, TRUST_SCAN_HTTP_TIMEOUT_MS_ENV};
#[cfg(test)]
use crate::{
    TrustSyncAuditRefreshReport, refresh_trust_sync_audit_with,
    trust_sync_card_needs_network_refresh, trust_sync_frontier_block_reason,
};

pub(crate) fn trust_card_cli_registry(now_secs: u64) -> Result<TrustCardCliRegistryState> {
    // Same config-resolution chain as `trust scan`: project-local config
    // first, then standard discovery (cwd/XDG), then for_profile defaults.
    // The unified chain means `trust list` inside a project that was scanned
    // (but not init'd) still finds the parent operator's signing key and
    // reads the registry that scan wrote — matching the README's mental
    // model that the operator works from one directory and may scan/list
    // multiple sub-projects.
    let cwd = std::env::current_dir().context("failed resolving cwd for trust registry")?;
    let config = trust_registry_config_for_project(&cwd).map_err(|err| {
        anyhow::anyhow!(
            "failed resolving configuration for trust registry: {err}\n\
             hint: run `franken-node init --profile balanced --out-dir .` in this directory \
             to bootstrap a config and trust-card registry, then retry the command."
        )
    })?;

    // The trust-card registry lives next to the config that *resolved*. Use
    // the cwd as the project root: this is where the operator expects the
    // registry to be, and matches `trust scan`'s behavior on the same path.
    let path = supply_chain::trust_card_registry_store::registry_snapshot_path(&cwd);
    // A takeover marker or retained high-water state also counts as authority;
    // the loader decides whether it is complete and authentic.
    let registry_store_path = supply_chain::trust_card_registry_store::durable_store_path(&path);
    if !supply_chain::trust_card_registry_store::authority_state_present(&path) {
        anyhow::bail!(
            "authoritative trust-card registry not initialized at {}; bootstrap or import trust state before using trust commands (run `franken-node init --out-dir .` here, or invoke trust commands from the project root that owns the registry)",
            registry_store_path.display()
        );
    }
    let cache_ttl = trust_registry_cache_ttl(&config.trust);
    let registry = TrustCardRegistry::load_authoritative_state_from_config(
        &path,
        &config.trust,
        now_secs,
        SnapshotSourceContext::TrustedFile,
    )
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    Ok(TrustCardCliRegistryState {
        path,
        registry,
        cache_ttl_secs: cache_ttl,
        trust_config: config.trust,
    })
}

pub(crate) fn persist_trust_card_cli_registry(state: &TrustCardCliRegistryState) -> Result<()> {
    state
        .registry
        .persist_authoritative_state(&state.path)
        .map_err(|err| anyhow::anyhow!(err.to_string()))
}

pub(crate) fn project_local_root_from_source_path(
    source_path: Option<&Path>,
    authoritative_surface: &str,
) -> Result<PathBuf> {
    let source_path = source_path.ok_or_else(|| {
        anyhow::anyhow!(
            "authoritative {authoritative_surface} requires a project-local `franken_node.toml`; no local config was discovered"
        )
    })?;
    if source_path.file_name().and_then(|name| name.to_str()) != Some("franken_node.toml") {
        anyhow::bail!(
            "authoritative {authoritative_surface} requires a project-local `franken_node.toml`; discovered non-project config source `{}`",
            source_path.display()
        );
    }
    let root = source_path.parent().map(Path::to_path_buf).ok_or_else(|| {
        anyhow::anyhow!(
            "could not resolve project root from {authoritative_surface} config source `{}`",
            source_path.display()
        )
    })?;
    if root.is_absolute() {
        return Ok(root);
    }

    std::env::current_dir()
        .with_context(|| {
            format!("failed resolving current working directory for {authoritative_surface}")
        })
        .map(|cwd| cwd.join(root))
}

pub(crate) fn trust_registry_cache_ttl(trust: &config::TrustConfig) -> u64 {
    trust
        .card_cache_ttl_secs
        .unwrap_or(config::timeouts::TRUST_CARD_CACHE_TTL_SECS)
}

pub(crate) fn trust_registry_config_for_project(project_root: &Path) -> Result<config::Config> {
    // Four-step resolution chain so `trust scan ./somewhere-else` (and the
    // sibling `trust list` flow) honor the operator's local configuration
    // the same way the rest of the binary does:
    //
    //   1. `<project_root>/franken_node.toml` — the *target* project may carry
    //      its own franken-node config (typical when scanning a project that
    //      adopted franken-node).
    //   2. Walk up the parent chain from `project_root` looking for
    //      `franken_node.toml`. This is the path that lets a user run
    //      `cd app && franken-node trust list` from a subdirectory of an
    //      init'd workspace and still find the operator's signing key in the
    //      workspace root. Stops at the filesystem root.
    //   3. Standard discovery (`Config::resolve` with `None`): cwd, XDG, etc.
    //      Covers the case where the operator's config lives under XDG instead
    //      of in the project tree.
    //   4. `Config::for_profile(Balanced)` — last-resort default; only
    //      acceptable when no config is reachable AND the caller is willing to
    //      run with a default trust registry (which itself fails closed on
    //      operations that require a configured signing key, surfacing a clear
    //      error instead of a silent fallback).
    let config_path = project_root.join("franken_node.toml");
    if config_path.is_file() {
        return Ok(
            config::Config::resolve(Some(&config_path), CliOverrides::default())
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
                .config,
        );
    }

    // Walk up from `project_root` toward `/`.
    let mut current = project_root.to_path_buf();
    while let Some(parent) = current.parent().map(Path::to_path_buf) {
        let candidate = parent.join("franken_node.toml");
        if candidate.is_file() {
            return Ok(
                config::Config::resolve(Some(&candidate), CliOverrides::default())
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?
                    .config,
            );
        }
        if parent == current {
            break;
        }
        current = parent;
    }

    if let Ok(resolved) = config::Config::resolve(None, CliOverrides::default()) {
        return Ok(resolved.config);
    }

    Ok(config::Config::for_profile(Profile::Balanced))
}

pub(crate) fn dependency_extension_id(dependency_name: &str) -> String {
    if dependency_name.starts_with("npm:") {
        dependency_name.to_string()
    } else {
        format!("npm:{dependency_name}")
    }
}

pub(crate) fn read_package_manifest_object(
    project_root: &Path,
    context: &str,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>> {
    let package_json_path = project_root.join("package.json");
    let raw = match supply_chain::module_resolution_graph::read_project_metadata(
        project_root,
        Path::new("package.json"),
        MAX_MANIFEST_FILE_BYTES,
    ) {
        Ok(raw) => raw,
        Err(supply_chain::module_resolution_graph::ModuleResolutionGraphError::Io {
            source,
            ..
        }) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading manifest for {context}")),
    };
    let manifest =
        serde_json::from_str::<serde_json::Value>(raw.strip_prefix('\u{feff}').unwrap_or(&raw))
            .with_context(|| {
                format!(
                    "invalid dependency manifest JSON while evaluating {context}: {}",
                    package_json_path.display()
                )
            })?;
    let object = manifest.as_object().cloned().ok_or_else(|| {
        anyhow::anyhow!(
            "dependency manifest must be a JSON object: {}",
            package_json_path.display()
        )
    })?;

    Ok(Some(object))
}

pub(crate) fn collect_package_dependencies(
    project_root: &Path,
    sections: &[&str],
    context: &str,
) -> Result<
    Option<(
        Vec<RunPackageDependency>,
        supply_chain::trust_card::CapturedDependencyTrust,
    )>,
> {
    use supply_chain::module_resolution_graph::{
        DependencyKind, ModuleResolutionGraphError, dependency_topology,
    };
    let topology = match dependency_topology::build(project_root) {
        Ok(topology) => topology,
        Err(ModuleResolutionGraphError::MissingRootManifest { .. }) => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("capturing dependencies for {context}"));
        }
    };
    let mut dependencies: BTreeMap<String, RunPackageDependency> = BTreeMap::new();
    let mut record = |dependency: &dependency_topology::TrustDependency| {
        let entry = dependencies
            .entry(dependency.package_name.clone())
            .or_insert_with(|| {
                let section = match dependency.dependency_kind {
                    Some(DependencyKind::Production) => "dependencies",
                    Some(DependencyKind::Development) => "devDependencies",
                    Some(DependencyKind::Peer) => "peerDependencies",
                    Some(DependencyKind::Optional) => "optionalDependencies",
                    None => "requires",
                };
                let mut source = if dependency.importer == "." {
                    section.to_owned()
                } else {
                    format!("{}/package.json#{section}", dependency.importer)
                };
                if dependency.dependency_name != dependency.package_name {
                    source.push_str(&format!(" (installed as {})", dependency.dependency_name));
                }
                RunPackageDependency {
                    extension_id: dependency_extension_id(&dependency.package_name),
                    dependency_name: dependency.package_name.clone(),
                    version_requirement: dependency.requested_range.clone(),
                    section: source,
                    lockfile_metadata: TrustScanLockfileMetadata::default(),
                }
            });
        let metadata = &mut entry.lockfile_metadata;
        // Carry pins from this exact capture and selected installation.
        // A name-only lockfile read can pick an unrelated version.
        metadata.has_lockfile_pin |=
            dependency.pinned_version.is_some() || dependency.integrity.is_some();
        if let Some(version) = &dependency.pinned_version {
            metadata.resolved_versions.insert(version.clone());
        } else {
            metadata.has_unresolved_version = true;
        }
        if let Some(integrity) = dependency
            .integrity
            .as_deref()
            .and_then(normalize_integrity_hash)
            && !metadata.integrity_hashes.contains(&integrity)
        {
            metadata.integrity_hashes.push(integrity);
        }
    };
    let runtime_capture = if sections.contains(&"devDependencies") {
        // `trust scan` inventories the captured workspace as well as the root;
        // `run` follows only the selected authority's executable dependency tree.
        let capture = supply_chain::trust_card::CapturedDependencyTrust::from_topology(&topology)?;
        let roots = std::iter::once(".").chain(
            topology
                .nodes()
                .iter()
                .filter(|node| {
                    node.source == dependency_topology::PackageSource::Manifest
                        && node.location != "."
                })
                .map(|node| node.location.as_str()),
        );
        for root in roots {
            for dependency in topology.trust_dependencies(root, true)? {
                record(&dependency);
            }
        }
        capture
    } else {
        supply_chain::trust_card::CapturedDependencyTrust::from_topology_and_visit(
            &topology, record,
        )?
    };

    Ok(Some((
        dependencies.into_values().collect(),
        runtime_capture,
    )))
}

pub(crate) fn collect_run_package_dependencies(
    project_root: &Path,
) -> Result<
    Option<(
        Vec<RunPackageDependency>,
        supply_chain::trust_card::CapturedDependencyTrust,
    )>,
> {
    collect_package_dependencies(
        project_root,
        &["dependencies", "optionalDependencies", "peerDependencies"],
        "run trust preflight",
    )
}

pub(crate) fn collect_trust_scan_dependencies(
    project_root: &Path,
) -> Result<(
    Vec<RunPackageDependency>,
    supply_chain::trust_card::CapturedDependencyTrust,
)> {
    collect_package_dependencies(
        project_root,
        &[
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ],
        "trust scan",
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "package.json not found at project path {}; trust scan requires an npm project root",
            project_root.display()
        )
    })
}

#[cfg(feature = "http-client")]
pub(crate) fn trust_scan_user_agent() -> String {
    format!("franken-node/{}", env!("CARGO_PKG_VERSION"))
}

/// Validate that a package name is safe for URL construction.
/// npm package names have strict format requirements that we can enforce.
pub(crate) fn validate_package_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name.len() > 214 {
        anyhow::bail!(
            "Package name length must be 1-214 characters, got {}",
            name.len()
        );
    }

    // A scope introduces exactly one separator. Validate both components
    // under the same conservative policy as an unscoped package; callers
    // still percent-encode the whole name into a single URL path component.
    let scoped = name.starts_with('@');
    let components: Vec<_> = name.strip_prefix('@').unwrap_or(name).split('/').collect();
    if components.len() != if scoped { 2 } else { 1 } {
        anyhow::bail!("Package name must be unscoped or have the form '@scope/name'");
    }
    for component in components {
        if component.is_empty() || component.starts_with('.') || component.starts_with('_') {
            anyhow::bail!(
                "Package name components must be nonempty and cannot start with '.' or '_'"
            );
        }
        for ch in component.chars() {
            if !ch.is_ascii_lowercase()
                && !ch.is_ascii_digit()
                && ch != '-'
                && ch != '.'
                && ch != '_'
            {
                anyhow::bail!("Package name contains invalid character: '{}'", ch);
            }
        }
        if component.contains("..") {
            anyhow::bail!("Package name cannot contain '..'");
        }
    }

    Ok(())
}

/// Validate that a version string is safe for URL construction.
pub(crate) fn validate_version_string(version: &str) -> anyhow::Result<()> {
    if version.is_empty() || version.len() > 50 {
        anyhow::bail!(
            "Version length must be 1-50 characters, got {}",
            version.len()
        );
    }

    // Only allow characters commonly used in semantic versions
    // This is stricter than npm spec but safer for URL construction
    for ch in version.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-' && ch != '+' {
            anyhow::bail!("Version contains invalid character: '{}'", ch);
        }
    }

    // Additional safety checks
    if version.contains("..") || version.contains("//") {
        anyhow::bail!("Version cannot contain '..' or '//'");
    }

    Ok(())
}

/// Validate that the constructed URL points to a trusted domain.
pub(crate) fn validate_trust_scan_url(url: &str) -> anyhow::Result<()> {
    // Allowlist of trusted domains for trust scanning
    const TRUSTED_DOMAINS: &[&str] = &["api.deps.dev", "registry.npmjs.org"];

    // Length sanity check (prevents excessively long URLs)
    if url.len() > 2048 {
        anyhow::bail!("URL too long: {} characters", url.len());
    }

    #[cfg(not(feature = "http-client"))]
    {
        validate_trust_scan_url_without_http_client(url, TRUSTED_DOMAINS)
    }

    #[cfg(feature = "http-client")]
    {
        // Parse URL to validate structure
        let parsed_url =
            url::Url::parse(url).with_context(|| format!("Invalid URL format: {}", url))?;

        // Ensure HTTPS only
        if parsed_url.scheme() != "https" {
            anyhow::bail!(
                "Only HTTPS URLs allowed, got scheme: {}",
                parsed_url.scheme()
            );
        }

        // Check domain allowlist
        let host = parsed_url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL missing host: {}", url))?;

        if !TRUSTED_DOMAINS.contains(&host) {
            anyhow::bail!(
                "Untrusted domain '{}', allowed domains: {:?}",
                host,
                TRUSTED_DOMAINS
            );
        }

        // Ensure no credentials in URL
        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            anyhow::bail!("URL cannot contain credentials");
        }

        Ok(())
    }
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn validate_trust_scan_url_without_http_client(
    url: &str,
    trusted_domains: &[&str],
) -> anyhow::Result<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        anyhow::bail!("Only HTTPS URLs allowed");
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        anyhow::bail!("URL missing host: {}", url);
    }
    if authority.contains('@') {
        anyhow::bail!("URL cannot contain credentials");
    }

    let host = authority.split_once(':').map_or(authority, |(host, port)| {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            ""
        } else {
            host
        }
    });
    if host.is_empty() {
        anyhow::bail!("Invalid URL authority: {}", authority);
    }

    if !trusted_domains.contains(&host) {
        anyhow::bail!(
            "Untrusted domain '{}', allowed domains: {:?}",
            host,
            trusted_domains
        );
    }

    Ok(())
}

pub(crate) fn percent_encode_path_component(raw: &str) -> String {
    let mut encoded = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte))
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

pub(crate) fn trust_scan_registry_state(
    project_root: &Path,
    trust_config: &config::TrustConfig,
    now_secs: u64,
) -> Result<TrustCardCliRegistryState> {
    ensure_state_dir(project_root)?;
    let path = supply_chain::trust_card_registry_store::registry_snapshot_path(project_root);
    let registry = if supply_chain::trust_card_registry_store::authority_state_present(&path) {
        TrustCardRegistry::load_authoritative_state_from_config(
            &path,
            trust_config,
            now_secs,
            SnapshotSourceContext::TrustedFile,
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?
    } else {
        let fresh = TrustCardRegistry::from_config(trust_config)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        fresh
            .persist_authoritative_state(&path)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        // Reload from disk so the in-memory registry's `last_snapshot_hash`
        // reflects the snapshot we just persisted. Without this reload,
        // `advance_snapshot_sequence_for_mutation` on the freshly-created
        // registry sees `last_snapshot_hash = None`, sets
        // `previous_snapshot_hash = None` on the next mutation, and the
        // subsequent persist fails the chain check with
        // "snapshot chain rejected: epoch 1 does not extend high-water epoch 0".
        TrustCardRegistry::load_authoritative_state_from_config(
            &path,
            trust_config,
            now_secs,
            SnapshotSourceContext::TrustedFile,
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?
    };

    Ok(TrustCardCliRegistryState {
        path,
        registry,
        cache_ttl_secs: trust_registry_cache_ttl(trust_config),
        trust_config: trust_config.clone(),
    })
}

pub(crate) fn normalize_integrity_hash(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?.trim();
    let (algorithm, encoded) = token.split_once('-')?;
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    Some(format!("{algorithm}:{}", hex::encode(decoded)))
}

pub(crate) fn parse_trust_scan_npm_metadata(
    payload: &serde_json::Value,
    dependency_name: &str,
    preferred_version: Option<&str>,
) -> Result<TrustScanDeepMetadata> {
    anyhow::ensure!(
        payload.is_object(),
        "npm registry metadata for {dependency_name} must be an object"
    );
    anyhow::ensure!(
        payload.get("name").and_then(serde_json::Value::as_str) == Some(dependency_name),
        "npm registry metadata package name does not match requested package {dependency_name}"
    );
    let versions = payload
        .get("versions")
        .and_then(serde_json::Value::as_object);
    let selected_version = match preferred_version {
        Some(version) => Some(version),
        None => payload
            .get("dist-tags")
            .and_then(serde_json::Value::as_object)
            .and_then(|tags| tags.get("latest"))
            .and_then(serde_json::Value::as_str),
    }
    .ok_or_else(|| {
        anyhow::anyhow!("npm registry metadata for {dependency_name} has no selected version")
    })?;
    validate_version_string(selected_version).with_context(|| {
        format!("invalid selected npm registry version for {dependency_name}: {selected_version}")
    })?;
    let selected_payload = versions
        .and_then(|versions| versions.get(selected_version))
        .filter(|version_payload| version_payload.is_object())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "npm registry metadata for {dependency_name} does not contain selected version {selected_version}; refusing to use another version's provenance"
            )
        })?;
    for (field, expected) in [("name", dependency_name), ("version", selected_version)] {
        if let Some(value) = selected_payload.get(field) {
            anyhow::ensure!(
                value.as_str() == Some(expected),
                "npm registry metadata for {dependency_name}@{selected_version} has a contradictory {field} field"
            );
        }
    }
    let resolved_version = Some(selected_version.to_owned());
    let version_payload = Some(selected_payload);

    let maintainer = version_payload
        .and_then(|version| {
            version
                .get("maintainers")
                .and_then(serde_json::Value::as_array)
                .and_then(|maintainers| maintainers.first())
        })
        .or_else(|| {
            payload
                .get("maintainers")
                .and_then(serde_json::Value::as_array)
                .and_then(|maintainers| maintainers.first())
        });

    let author_name = version_payload
        .and_then(|version| version.get("author"))
        .or_else(|| payload.get("author"))
        .and_then(|author| match author {
            serde_json::Value::String(value) => Some(value.to_string()),
            serde_json::Value::Object(map) => map
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string),
            _ => None,
        });

    let (publisher_id, publisher_display_name) = maintainer
        .and_then(serde_json::Value::as_object)
        .and_then(|maintainer| {
            maintainer
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(|name| {
                    (
                        format!("npm-maintainer:{name}"),
                        maintainer
                            .get("email")
                            .and_then(serde_json::Value::as_str)
                            .map_or_else(|| name.to_string(), |email| format!("{name} <{email}>")),
                    )
                })
        })
        .or_else(|| author_name.map(|name| (format!("npm-author:{name}"), name)))
        .unwrap_or_else(|| {
            let publisher = default_trust_scan_publisher(dependency_name);
            (publisher.publisher_id, publisher.display_name)
        });

    let published_at = resolved_version.as_deref().and_then(|version| {
        payload
            .get("time")
            .and_then(serde_json::Value::as_object)
            .and_then(|times| times.get(version))
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
    });

    let mut registry_integrity_hashes = Vec::new();
    if let Some(dist) = version_payload
        .and_then(|version| version.get("dist"))
        .and_then(serde_json::Value::as_object)
    {
        if let Some(integrity_hash) = dist
            .get("integrity")
            .and_then(serde_json::Value::as_str)
            .and_then(normalize_integrity_hash)
        {
            registry_integrity_hashes.push(integrity_hash);
        } else if let Some(shasum) = dist.get("shasum").and_then(serde_json::Value::as_str) {
            registry_integrity_hashes.push(format!("sha1:{shasum}"));
        }
    }

    let release_window = resolved_version
        .as_deref()
        .map(|version| supply_chain::release_history::release_window(payload, version))
        .unwrap_or_default();
    Ok(TrustScanDeepMetadata {
        publisher_id: Some(publisher_id),
        publisher_display_name: Some(publisher_display_name),
        published_at,
        dependent_count: None,
        resolved_version,
        registry_integrity_hashes,
        registry_signals: supply_chain::npm_registry_signals::parse_registry_signals(payload),
        release_window,
    })
}

/// Score the releases leading up to the resolved version and, when a finding
/// reaches the profile's risk threshold, record it on the card with
/// `mark_camouflage_suspected` (bd-reality-20260923-26n9r.15 deliverable 3).
/// Re-scanning the same window does not re-mark the card.
pub(crate) fn apply_release_history_camouflage(
    registry: &mut supply_chain::trust_card::TrustCardRegistry,
    extension_id: &str,
    window: &[supply_chain::release_history::ReleaseCapabilities],
    profile: Profile,
    card: &supply_chain::trust_card::TrustCard,
    now_secs: u64,
    warnings: &mut Vec<String>,
) -> Result<Option<supply_chain::trust_card::TrustCard>> {
    use supply_chain::release_history::{assess_release_window, risk_bump_severity};
    let Some(assessment) = assess_release_window(window.to_vec())
        .map_err(|error| anyhow::anyhow!("release-history assessment failed: {error}"))?
    else {
        return Ok(None);
    };
    if assessment.hints.is_empty() {
        return Ok(None);
    }
    let version = window.last().map_or("", |release| release.version.as_str());
    let summary = format!(
        "{extension_id}@{version}: release-history drift ({}) max_severity={:.2}",
        assessment.changes.join("; "),
        assessment.max_severity
    );
    let threshold = risk_bump_severity(profile);
    let hints: Vec<_> = assessment
        .hints
        .iter()
        .filter(|hint| hint.severity >= threshold)
        .cloned()
        .collect();
    if hints.is_empty() {
        warnings.push(format!(
            "{summary}; below the {profile} risk threshold {threshold:.2}"
        ));
        return Ok(None);
    }
    let already_marked = hints.iter().all(|hint| {
        card.camouflage_hints.iter().any(|record| {
            record.kind == hint.kind.as_str()
                && record.sample_indices == hint.sample_indices
                && (record.severity - hint.severity).abs() < 1e-9
        })
    });
    if already_marked {
        return Ok(None);
    }
    let digest = sha2::Sha256::digest(serde_json::to_vec(window)?);
    let marked = registry
        .mark_camouflage_suspected(
            extension_id,
            &hints,
            vec![VerifiedEvidenceRef {
                evidence_id: format!("npm-release-history:{extension_id}@{version}"),
                evidence_type: EvidenceType::ReputationSignal,
                verified_at_epoch: now_secs,
                verification_receipt_hash: format!("sha256:{}", hex::encode(digest)),
            }],
            now_secs,
            "trace-cli-trust-scan-release-history",
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    warnings.push(format!(
        "{summary}; risk raised to {:?} (the {profile} threshold is {threshold:.2})",
        marked.user_facing_risk_assessment.level
    ));
    Ok(Some(marked))
}

pub(crate) fn fetch_trust_scan_dependent_count(
    dependency_name: &str,
    resolved_version: &str,
    remote_cap: &mut TrustScanRemoteCapContext,
) -> Result<u64> {
    // Validate inputs before URL construction to prevent SSRF
    validate_package_name(dependency_name)
        .with_context(|| format!("Invalid package name: {}", dependency_name))?;
    validate_version_string(resolved_version)
        .with_context(|| format!("Invalid version: {}", resolved_version))?;

    let package_name = percent_encode_path_component(dependency_name);
    let version = percent_encode_path_component(resolved_version);
    let url = format!(
        "{TRUST_SCAN_DEPS_DEV_BASE_URL}/systems/npm/packages/{package_name}/versions/{version}:dependents"
    );

    // Additional URL validation as defense-in-depth
    validate_trust_scan_url(&url)
        .with_context(|| format!("Constructed URL failed validation: {}", url))?;

    remote_cap.authorize_egress(&url)?;
    let body = trust_scan_http_get_body(
        &url,
        &format!("dependents query failed for {dependency_name}"),
        &format!("failed reading dependents response for {dependency_name}"),
    )?;
    let payload = serde_json::from_str::<serde_json::Value>(&body).with_context(|| {
        format!("invalid deps.dev JSON while scanning dependents for {dependency_name}")
    })?;
    parse_deps_dev_dependent_count(&payload)
}

pub(crate) fn parse_deps_dev_dependent_count(payload: &serde_json::Value) -> Result<u64> {
    payload
        .get("dependentCount")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("deps.dev response did not include dependentCount"))
}

#[derive(Debug)]
pub(crate) struct TrustScanRemoteCapContext {
    pub(crate) cap: Option<RemoteCap>,
    pub(crate) gate: CapabilityGate,
    pub(crate) state_path: PathBuf,
    pub(crate) trace_id: String,
}

impl TrustScanRemoteCapContext {
    pub(crate) fn for_project(
        project_root: &Path,
        verifying_key: ed25519_dalek::VerifyingKey,
        cap: Option<RemoteCap>,
    ) -> Result<Self> {
        // Pin every authority path to the project selected by the command.
        // A scan may run from a different cwd or outlive a cwd change.
        let project_root = project_root
            .canonicalize()
            .context("failed resolving trust scan capability authority project")?;
        let gate = match cap.as_ref() {
            Some(cap) => remotecap_cli_capability_gate_at(
                verifying_key,
                cap,
                &project_root.join(remotecap_cli_replay_store_path()),
            )?,
            None => CapabilityGate::with_ed25519_verifying_key(verifying_key),
        };
        let context = Self {
            cap,
            gate,
            state_path: project_root.join(remotecap_cli_state_path()),
            trace_id: "trace-cli-trust-scan-remotecap".to_string(),
        };
        context.require_current_revocation_authority()?;
        Ok(context)
    }

    pub(crate) fn require_current_revocation_authority(&self) -> Result<()> {
        if let Some(cap) = self.cap.as_ref() {
            let state = load_remotecap_cli_state_from(&self.state_path)
                .map_err(|_| RemoteCapError::AuthorityStateUnavailable)?;
            if state.revoked_token_ids.contains(cap.token_id()) {
                return Err(RemoteCapError::Revoked {
                    token_id: cap.token_id().to_string(),
                }
                .into());
            }
        }
        Ok(())
    }

    pub(crate) fn authorize_egress(&mut self, endpoint: &str) -> Result<()> {
        self.authorize_egress_with_clock(endpoint, now_unix_secs)
    }

    #[cfg(test)]
    pub(crate) fn authorize_egress_at(
        &mut self,
        endpoint: &str,
        now_epoch_secs: u64,
    ) -> Result<()> {
        self.authorize_egress_with_clock(endpoint, || now_epoch_secs)
    }

    pub(crate) fn authorize_egress_with_clock(
        &mut self,
        endpoint: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<()> {
        // Each npm, deps.dev, or OSV page request needs current authority.
        // Neither a successful earlier request nor the scan's start timestamp
        // permits egress after a concurrent revocation or token expiry.
        self.require_current_revocation_authority()?;
        // Loading the durable authority can wait for a concurrent writer.
        // Sample time afterwards so that wait cannot extend a token's TTL.
        let now_epoch_secs = clock();
        self.gate
            .authorize_network(
                self.cap.as_ref(),
                RemoteOperation::NetworkEgress,
                endpoint,
                now_epoch_secs,
                &self.trace_id,
            )
            .map_err(anyhow::Error::new)
    }
}

pub(crate) fn trust_scan_remote_cap_context(
    project_root: &Path,
    now_epoch_secs: u64,
) -> Result<TrustScanRemoteCapContext> {
    let (token_path, default_token) = match std::env::var_os(TRUST_SCAN_REMOTECAP_TOKEN_ENV) {
        Some(path) if !path.as_os_str().is_empty() => (Some(PathBuf::from(path)), false),
        Some(_) => {
            anyhow::bail!("{TRUST_SCAN_REMOTECAP_TOKEN_ENV} is empty");
        }
        // The token `init` issued, when present (bd-reality-20260923-26n9r.11).
        None => {
            let path = project_root.join(TRUST_SCAN_DEFAULT_TOKEN_RELATIVE_PATH);
            (path.is_file().then_some(path), true)
        }
    };
    let cap = match token_path {
        Some(token_path) => {
            let cap = read_remotecap_token(&token_path)?;
            if default_token && now_epoch_secs >= cap.expires_at_epoch_secs() {
                anyhow::bail!(
                    "the default trust-scan RemoteCap token {} expired at epoch {}; re-run `franken-node init` to renew it",
                    token_path.display(),
                    cap.expires_at_epoch_secs()
                );
            }
            Some(cap)
        }
        None => None,
    };
    let verifying_key = resolve_remotecap_signing_key_for(project_root)?.verifying_key();
    TrustScanRemoteCapContext::for_project(project_root, verifying_key, cap)
}

pub(crate) fn is_remote_cap_denial(err: &anyhow::Error) -> bool {
    err.downcast_ref::<RemoteCapError>().is_some()
}

pub(crate) fn fetch_trust_scan_npm_metadata(
    dependency_name: &str,
    preferred_version: Option<&str>,
    remote_cap: &mut TrustScanRemoteCapContext,
) -> Result<TrustScanDeepMetadata> {
    // Validate inputs before URL construction to prevent SSRF
    validate_package_name(dependency_name)
        .with_context(|| format!("Invalid package name: {}", dependency_name))?;

    let package_name = percent_encode_path_component(dependency_name);
    let url = format!("{TRUST_SCAN_NPM_REGISTRY_BASE_URL}/{package_name}");

    // Additional URL validation as defense-in-depth
    validate_trust_scan_url(&url)
        .with_context(|| format!("Constructed URL failed validation: {}", url))?;

    remote_cap.authorize_egress(&url)?;
    let body = trust_scan_http_get_body(
        &url,
        &format!("npm registry query failed for {dependency_name}"),
        &format!("failed reading npm registry response for {dependency_name}"),
    )?;
    let payload = serde_json::from_str::<serde_json::Value>(&body)
        .with_context(|| format!("invalid npm registry JSON for {dependency_name}"))?;
    let mut metadata = parse_trust_scan_npm_metadata(&payload, dependency_name, preferred_version)?;
    if let Some(resolved_version) = metadata.resolved_version.clone() {
        metadata.dependent_count = Some(fetch_trust_scan_dependent_count(
            dependency_name,
            &resolved_version,
            remote_cap,
        )?);
    }
    Ok(metadata)
}

pub(crate) fn parse_osv_query_page(body: &str) -> Result<(Vec<String>, Option<String>)> {
    #[derive(Deserialize)]
    struct Vulnerability {
        id: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct QueryPage {
        #[serde(default)]
        vulns: Vec<Vulnerability>,
        #[serde(default)]
        next_page_token: String,
    }

    // Serde's derived struct visitor also accepts a positional sequence. Check
    // object shapes first, then decode the original JSON so duplicate fields
    // cannot disappear through a Value round trip.
    let shape: serde_json::Value =
        serde_json::from_str(body).context("invalid OSV JSON response")?;
    anyhow::ensure!(shape.is_object(), "OSV response must be an object");
    if let Some(records) = shape.get("vulns").and_then(serde_json::Value::as_array) {
        anyhow::ensure!(
            records.iter().all(serde_json::Value::is_object),
            "OSV vulnerability records must be objects"
        );
    }
    drop(shape);

    // Duplicate response fields, malformed records and error envelopes must
    // never become an empty successful scan.
    // OSV permits an empty object, or a token-only page, when no results are
    // available in this page. Only a terminal page completes the query.
    let page: QueryPage = serde_json::from_str(body).context("invalid OSV JSON response")?;
    anyhow::ensure!(
        page.vulns.len() <= TRUST_SCAN_OSV_MAX_VULNERABILITIES,
        "OSV vulnerability inventory exceeds the complete-query limit"
    );
    anyhow::ensure!(
        page.next_page_token.len() <= 4096
            && !page.next_page_token.chars().any(char::is_whitespace)
            && !page.next_page_token.chars().any(char::is_control),
        "OSV response contains an invalid continuation token"
    );
    let mut ids = Vec::with_capacity(page.vulns.len());
    for vulnerability in page.vulns {
        anyhow::ensure!(
            !vulnerability.id.is_empty()
                && vulnerability.id.len() <= 256
                && !vulnerability.id.chars().any(char::is_whitespace)
                && !vulnerability.id.chars().any(char::is_control),
            "OSV response contains an invalid vulnerability id"
        );
        ids.push(vulnerability.id);
    }
    ids.sort();
    ids.dedup();
    let continuation = (!page.next_page_token.is_empty()).then_some(page.next_page_token);
    Ok((ids, continuation))
}

pub(crate) fn fetch_trust_scan_audit_metadata_with_remote_cap(
    dependency_name: &str,
    resolved_version: Option<&str>,
    remote_cap: &mut TrustScanRemoteCapContext,
) -> Result<TrustScanAuditMetadata> {
    fetch_trust_scan_audit_metadata_before_deadline(
        dependency_name,
        resolved_version,
        remote_cap,
        Instant::now() + TRUST_SCAN_OSV_QUERY_TIMEOUT,
    )
}

pub(crate) fn fetch_trust_scan_audit_metadata_before_deadline(
    dependency_name: &str,
    resolved_version: Option<&str>,
    remote_cap: &mut TrustScanRemoteCapContext,
    scan_deadline: Instant,
) -> Result<TrustScanAuditMetadata> {
    let mut body = serde_json::json!({
        "package": {
            "name": dependency_name,
            "ecosystem": "npm",
        }
    });
    if let Some(version) = resolved_version {
        body["version"] = serde_json::Value::String(version.to_string());
    }

    let query_config = trust_scan_osv_query_config();
    let deadline = scan_deadline.min(Instant::now() + TRUST_SCAN_OSV_QUERY_TIMEOUT);
    let mut vulnerability_ids = BTreeSet::new();
    let mut continuation_tokens = BTreeSet::new();
    let mut response_bytes = 0_usize;
    // https://google.github.io/osv.dev/post-v1-query/#pagination
    // Every continuation uses the same authorized endpoint and package/version
    // request. No partial inventory is returned if any page fails or a bound
    // is exhausted, so existing signed risk remains intact on failed refresh.
    for _ in 0..TRUST_SCAN_OSV_MAX_PAGES {
        anyhow::ensure!(Instant::now() < deadline, "OSV query deadline exceeded");
        remote_cap.authorize_egress(&query_config.url)?;
        let payload = trust_scan_http_post_json_body(
            &query_config.url,
            body.to_string(),
            deadline,
            &format!("OSV query failed for {dependency_name}"),
            &format!("failed reading OSV response for {dependency_name}"),
        )?;
        response_bytes = response_bytes.saturating_add(payload.len());
        anyhow::ensure!(
            response_bytes <= TRUST_SCAN_OSV_MAX_RESPONSE_BYTES,
            "OSV response bytes exceed the complete-query limit"
        );
        let (page_ids, continuation) = parse_osv_query_page(&payload).map_err(|error| {
            anyhow::anyhow!("invalid OSV JSON for {dependency_name}: {error:#}")
        })?;
        vulnerability_ids.extend(page_ids);
        anyhow::ensure!(
            vulnerability_ids.len() <= TRUST_SCAN_OSV_MAX_VULNERABILITIES,
            "OSV vulnerability inventory exceeds the complete-query limit"
        );
        anyhow::ensure!(Instant::now() < deadline, "OSV query deadline exceeded");
        match continuation {
            None => {
                return Ok(TrustScanAuditMetadata {
                    vulnerability_ids: vulnerability_ids.into_iter().collect(),
                    risk_lowering_authenticated: query_config.risk_lowering_authenticated,
                });
            }
            Some(token) => {
                anyhow::ensure!(
                    continuation_tokens.insert(token.clone()),
                    "OSV pagination repeated a continuation token"
                );
                body["page_token"] = serde_json::Value::String(token);
            }
        }
    }
    anyhow::bail!("OSV pagination exceeds the complete-query page limit")
}

pub(crate) fn audit_trust_scan_package(
    plan: &PackageAuditPlan,
    remote_cap: &mut TrustScanRemoteCapContext,
    deadline: Instant,
    warnings: &mut Vec<String>,
) -> Result<PackageAuditReport> {
    let mut results = Vec::new();
    for version in &plan.versions {
        if Instant::now() >= deadline {
            break;
        }
        match fetch_trust_scan_audit_metadata_before_deadline(
            &plan.package_name,
            Some(version),
            remote_cap,
            deadline,
        ) {
            Ok(metadata) => results.push(VersionAuditResult::Completed {
                version: version.clone(),
                vulnerability_ids: metadata.vulnerability_ids,
                risk_lowering_authenticated: metadata.risk_lowering_authenticated,
            }),
            Err(err) if is_remote_cap_denial(&err) => {
                return Err(err.context(format!(
                    "RemoteCap denied trust scan audit metadata for {}@{version}",
                    plan.package_name
                )));
            }
            Err(err) => {
                // Transport diagnostics can contain arbitrary server text.
                // Keep report storage bounded without dropping other versions'
                // successfully completed vulnerability inventories.
                let error = err.to_string().chars().take(1_024).collect::<String>();
                warnings.push(format!(
                    "OSV audit unavailable for {}@{version}: {error}",
                    plan.package_name
                ));
                results.push(VersionAuditResult::Failed {
                    version: version.clone(),
                    error,
                });
            }
        }
    }
    let report = plan.summarize(results)?;
    if !report.coverage_complete {
        let completed = report
            .versions
            .iter()
            .filter(|version| {
                matches!(
                    version.status,
                    VersionAuditStatus::Clean | VersionAuditStatus::Vulnerable
                )
            })
            .count();
        warnings.push(format!(
            "{}: partial OSV coverage ({completed}/{} exact versions checked, unresolved={}); known findings retained and vulnerability clearance unavailable",
            plan.package_name,
            plan.versions.len(),
            report.has_unresolved_version
        ));
        if report
            .versions
            .iter()
            .any(|version| version.status == VersionAuditStatus::NotQueried)
        {
            warnings.push(format!(
                "{}: remaining exact versions were not queried because the scan audit deadline was exhausted",
                plan.package_name
            ));
        }
    }
    Ok(report)
}

pub(crate) fn fetch_trust_scan_audit_metadata(
    dependency_name: &str,
    resolved_version: Option<&str>,
) -> Result<TrustScanAuditMetadata> {
    // `trust sync` works on the registry under the current directory.
    let mut remote_cap = trust_scan_remote_cap_context(Path::new("."), now_unix_secs())?;
    fetch_trust_scan_audit_metadata_with_remote_cap(
        dependency_name,
        resolved_version,
        &mut remote_cap,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustScanOsvQueryConfig {
    pub(crate) url: String,
    pub(crate) risk_lowering_authenticated: bool,
}

pub(crate) fn trust_scan_osv_query_config() -> TrustScanOsvQueryConfig {
    let configured_url = std::env::var("FRANKEN_NODE_OSV_QUERY_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let url = configured_url.unwrap_or_else(|| TRUST_SCAN_OSV_QUERY_URL.to_string());
    TrustScanOsvQueryConfig {
        risk_lowering_authenticated: url == TRUST_SCAN_OSV_QUERY_URL,
        url,
    }
}

#[cfg(feature = "http-client")]
pub(crate) fn trust_scan_http_timeout() -> Duration {
    std::env::var(TRUST_SCAN_HTTP_TIMEOUT_MS_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|millis| *millis > 0)
        .map(Duration::from_millis)
        .unwrap_or(TRUST_SCAN_HTTP_DEFAULT_TIMEOUT)
}

#[cfg(feature = "http-client")]
pub(crate) fn trust_scan_http_agent(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        // Redirects would send another request without checking the new
        // destination, current revocations, expiry, or single-use authority.
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(config)
}

#[cfg(feature = "http-client")]
pub(crate) fn trust_scan_http_get_body(
    url: &str,
    request_error: &str,
    read_error: &str,
) -> Result<String> {
    let agent = trust_scan_http_agent(trust_scan_http_timeout());
    let mut response = agent
        .get(url)
        .header("User-Agent", &trust_scan_user_agent())
        .call()
        .map_err(|err| anyhow::anyhow!("{request_error}: {err}"))?;
    if response.status().is_redirection() {
        return Err(RemoteCapError::RedirectNotAuthorized.into());
    }
    response
        .body_mut()
        .read_to_string()
        .map_err(|err| anyhow::anyhow!("{read_error}: {err}"))
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn trust_scan_http_get_body(
    url: &str,
    _request_error: &str,
    _read_error: &str,
) -> Result<String> {
    anyhow::bail!("trust-scan HTTP fetch requires the `http-client` feature; cannot query {url}")
}

#[cfg(feature = "http-client")]
pub(crate) fn trust_scan_http_post_json_body(
    url: &str,
    body: String,
    deadline: Instant,
    request_error: &str,
    read_error: &str,
) -> Result<String> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .context("OSV query deadline exceeded")?;
    let agent = trust_scan_http_agent(trust_scan_http_timeout().min(remaining));
    let mut response = agent
        .post(url)
        .header("User-Agent", &trust_scan_user_agent())
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|err| anyhow::anyhow!("{request_error}: {err}"))?;
    if response.status().is_redirection() {
        return Err(RemoteCapError::RedirectNotAuthorized.into());
    }
    response
        .body_mut()
        .read_to_string()
        .map_err(|err| anyhow::anyhow!("{read_error}: {err}"))
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn trust_scan_http_post_json_body(
    url: &str,
    _body: String,
    _deadline: Instant,
    _request_error: &str,
    _read_error: &str,
) -> Result<String> {
    anyhow::bail!("trust-scan HTTP fetch requires the `http-client` feature; cannot query {url}")
}

pub(crate) fn default_trust_scan_publisher(dependency_name: &str) -> PublisherIdentity {
    if let Some(scope) = dependency_name
        .strip_prefix('@')
        .and_then(|name| name.split('/').next())
    {
        return PublisherIdentity {
            publisher_id: format!("npm-scope:{scope}"),
            display_name: format!("@{scope}"),
        };
    }

    PublisherIdentity {
        publisher_id: format!("npm-package:{dependency_name}"),
        display_name: dependency_name.to_string(),
    }
}

pub(crate) fn build_trust_scan_evidence_ref(
    dependency: &RunPackageDependency,
    version: &str,
    artifact_hashes: &[String],
    now_secs: u64,
) -> VerifiedEvidenceRef {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"trust_scan_manifest_admission_v1:");
    hasher.update((u64::try_from(dependency.extension_id.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(dependency.extension_id.as_bytes());
    hasher.update((u64::try_from(version.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(version.as_bytes());
    for artifact_hash in artifact_hashes {
        hasher.update((u64::try_from(artifact_hash.len()).unwrap_or(u64::MAX)).to_le_bytes());
        hasher.update(artifact_hash.as_bytes());
    }

    VerifiedEvidenceRef {
        evidence_id: format!("manifest-admission:{}@{version}", dependency.extension_id),
        evidence_type: EvidenceType::ManifestAdmission,
        verified_at_epoch: now_secs,
        verification_receipt_hash: format!("sha256:{}", hex::encode(hasher.finalize())),
    }
}

pub(crate) fn build_trust_scan_card_input(
    dependency: &RunPackageDependency,
    lockfile_metadata: Option<&TrustScanLockfileMetadata>,
    deep_metadata: &TrustScanDeepMetadata,
    audit_metadata: &TrustScanAuditMetadata,
    now_secs: u64,
) -> TrustCardInput {
    let timestamp = chrono::DateTime::from_timestamp(now_secs as i64, 0)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let ambiguous_versions =
        lockfile_metadata.is_some_and(TrustScanLockfileMetadata::ambiguous_versions);
    let version = if ambiguous_versions {
        "multiple-or-unresolved".to_owned()
    } else {
        lockfile_metadata
            .and_then(TrustScanLockfileMetadata::resolved_version)
            .map(str::to_owned)
            .or_else(|| deep_metadata.resolved_version.clone())
            .unwrap_or_else(|| dependency.version_requirement.clone())
    };

    let publisher = if let (Some(publisher_id), Some(display_name)) = (
        deep_metadata.publisher_id.clone(),
        deep_metadata.publisher_display_name.clone(),
    ) {
        PublisherIdentity {
            publisher_id,
            display_name,
        }
    } else {
        default_trust_scan_publisher(&dependency.dependency_name)
    };

    let mut artifact_hashes = BTreeSet::new();
    if let Some(lockfile_metadata) = lockfile_metadata {
        artifact_hashes.extend(lockfile_metadata.integrity_hashes.iter().cloned());
    }
    artifact_hashes.extend(deep_metadata.registry_integrity_hashes.iter().cloned());
    let artifact_hashes = artifact_hashes.into_iter().collect::<Vec<_>>();

    let vulnerability_count = audit_metadata.vulnerability_ids.len();
    let typosquat = supply_chain::typosquat::detect_typosquat(&dependency.dependency_name);
    // Registry recency and DGIS maintainer fragility (from `--deep` npm
    // metadata; empty signals, and so no findings, without it).
    let registry_findings = supply_chain::npm_registry_signals::assess_registry_signals(
        &deep_metadata.registry_signals,
        now_secs,
    );
    let new_package = registry_findings.new_package_age_days.is_some();
    let risk_level = if vulnerability_count >= 3 {
        RiskLevel::Critical
    } else if vulnerability_count > 0 || typosquat.is_some() {
        // A name built to be mistaken for a popular package is a high-risk
        // signal before any behaviour is observed (README scenario).
        RiskLevel::High
    } else if artifact_hashes.is_empty() || new_package || ambiguous_versions {
        // A brand-new package has no track record: never Low.
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    let mut reputation_score_basis_points = match risk_level {
        RiskLevel::Low => 620_u16,
        RiskLevel::Medium => 440_u16,
        RiskLevel::High => 220_u16,
        RiskLevel::Critical => 80_u16,
    };
    if let Some(dependent_count) = deep_metadata.dependent_count {
        let popularity_bonus = ((dependent_count / 50).min(220)) as u16;
        reputation_score_basis_points =
            reputation_score_basis_points.saturating_add(popularity_bonus);
    }
    if !artifact_hashes.is_empty() {
        reputation_score_basis_points = reputation_score_basis_points.saturating_add(30).min(950);
    }
    let vulnerability_penalty = (vulnerability_count.min(5) as u16).saturating_mul(90);
    reputation_score_basis_points =
        reputation_score_basis_points.saturating_sub(vulnerability_penalty);

    let reputation_trend = if vulnerability_count > 0 {
        ReputationTrend::Declining
    } else if deep_metadata.dependent_count.unwrap_or(0) > 500 {
        ReputationTrend::Improving
    } else {
        ReputationTrend::Stable
    };

    let mut summary_bits = vec![format!(
        "Seeded from {} requirement `{}`",
        dependency.section, dependency.version_requirement
    )];
    if ambiguous_versions {
        summary_bits.push(
            "Multiple or unresolved captured versions; no single-version vulnerability clearance"
                .to_owned(),
        );
    }
    if let Some(published_at) = &deep_metadata.published_at {
        summary_bits.push(format!("published_at={published_at}"));
    }
    if let Some(dependent_count) = deep_metadata.dependent_count {
        summary_bits.push(format!("dependents={dependent_count}"));
    }
    if !audit_metadata.vulnerability_ids.is_empty() {
        summary_bits.push(format!(
            "osv_vulns={}",
            audit_metadata.vulnerability_ids.join(",")
        ));
    }
    if let Some(finding) = &typosquat {
        reputation_score_basis_points = reputation_score_basis_points.saturating_sub(200);
        summary_bits.push(finding.describe());
    }
    if new_package {
        reputation_score_basis_points = reputation_score_basis_points.saturating_sub(150);
    }
    // Fragility lowers reputation (bus factor, abandonment) but is not a
    // malice signal, so it does not change the risk level.
    let fragility_penalty = (registry_findings.fragility.total * 200.0)
        .round()
        .clamp(0.0, 200.0);
    reputation_score_basis_points =
        reputation_score_basis_points.saturating_sub(fragility_penalty as u16);
    summary_bits.extend(registry_findings.describe());

    TrustCardInput {
        extension: ExtensionIdentity {
            extension_id: dependency.extension_id.clone(),
            version: version.clone(),
        },
        publisher,
        certification_level: CertificationLevel::Unknown,
        capability_declarations: vec![CapabilityDeclaration {
            name: format!("manifest.{}", dependency.section),
            description: format!(
                "Dependency discovered from package.json {} entry",
                dependency.section
            ),
            risk: CapabilityRisk::Low,
        }],
        behavioral_profile: BehavioralProfile {
            network_access: false,
            filesystem_access: false,
            subprocess_access: false,
            profile_summary:
                "Baseline dependency inventory only; behavioral telemetry not collected yet"
                    .to_string(),
        },
        revocation_status: RevocationStatus::Active,
        provenance_summary: ProvenanceSummary {
            attestation_level: if artifact_hashes.is_empty() {
                "manifest_scan".to_string()
            } else {
                "manifest_lockfile_scan".to_string()
            },
            source_uri: format!("pkg:npm/{}", dependency.dependency_name),
            artifact_hashes: artifact_hashes.clone(),
            verified_at: timestamp.clone(),
        },
        reputation_score_basis_points,
        reputation_trend,
        active_quarantine: false,
        dependency_trust_summary: vec![DependencyTrustStatus {
            dependency_id: dependency.dependency_name.clone(),
            trust_level: format!("seeded_from_{}", dependency.section),
        }],
        last_verified_timestamp: timestamp.clone(),
        user_facing_risk_assessment: RiskAssessment {
            level: risk_level,
            summary: summary_bits.join("; "),
        },
        evidence_refs: vec![build_trust_scan_evidence_ref(
            dependency,
            &version,
            &artifact_hashes,
            now_secs,
        )],
    }
}

/// Why a rescan leaves an existing card as is, or `None` to refresh it.
/// Without explicit artifact refresh, require fetched evidence for the same
/// version and an authenticated OSV answer for risk lowering. Explicit refresh
/// records current captured inventory and preserves the previous risk floor.
pub(crate) fn trust_scan_refresh_refusal(
    existing: &TrustCard,
    input: &TrustCardInput,
    fetched_evidence: bool,
    lowering_authenticated: bool,
    explicit_refresh: bool,
) -> Option<String> {
    if !fetched_evidence && !explicit_refresh {
        return Some("no deep or audit evidence was fetched".to_string());
    }
    if existing.extension.version != input.extension.version && !explicit_refresh {
        return Some(format!(
            "card is for version {} but the project resolves {}; run `franken-node trust scan --refresh` to record the captured artifact explicitly",
            existing.extension.version, input.extension.version
        ));
    }
    let (from, to) = (
        existing.user_facing_risk_assessment.level,
        input.user_facing_risk_assessment.level,
    );
    if to < from && !lowering_authenticated && !explicit_refresh {
        return Some(format!(
            "the new evidence would lower risk from {from:?} to {to:?}, which needs an --audit answer from the default OSV endpoint"
        ));
    }
    None
}

pub(crate) fn retain_trust_scan_risk_floor(input: &mut TrustCardInput, retained: &TrustCard) {
    if input.user_facing_risk_assessment.level < retained.user_facing_risk_assessment.level {
        input.user_facing_risk_assessment = retained.user_facing_risk_assessment.clone();
    }
    input.reputation_score_basis_points = input
        .reputation_score_basis_points
        .min(retained.reputation_score_basis_points);
    input.reputation_trend = input.reputation_trend.max(retained.reputation_trend);
}

pub(crate) fn build_trust_scan_item(
    dependency: &RunPackageDependency,
    card: &TrustCard,
    status: TrustScanItemStatus,
    vulnerability_count: usize,
    dependent_count: Option<u64>,
    audit_coverage: Option<PackageAuditReport>,
) -> TrustScanItem {
    TrustScanItem {
        dependency_name: dependency.dependency_name.clone(),
        section: dependency.section.clone(),
        extension_id: dependency.extension_id.clone(),
        extension_version: card.extension.version.clone(),
        status,
        publisher_id: card.publisher.publisher_id.clone(),
        risk_level: format!("{:?}", card.user_facing_risk_assessment.level).to_ascii_lowercase(),
        integrity_hash_count: card.provenance_summary.artifact_hashes.len(),
        vulnerability_count,
        dependent_count,
        audit_coverage,
    }
}

pub(crate) fn render_trust_scan_human(report: &TrustScanReport) -> String {
    let mut lines = vec![format!(
        "trust scan completed: project={} scanned={} created={} refreshed={} skipped_existing={} lockfile_entries={} deep={} audit={} refresh={} warnings={}",
        report.project_root,
        report.scanned_dependencies,
        report.created_cards,
        report.refreshed_cards,
        report.skipped_existing,
        report.lockfile_entries,
        report.deep,
        report.audit,
        report.refresh,
        report.warnings.len()
    )];
    for item in &report.items {
        lines.push(format!(
            "  {} {}@{} section={} publisher={} risk={} vulns={} dependents={} integrity_hashes={}",
            match item.status {
                TrustScanItemStatus::Created => "created",
                TrustScanItemStatus::Refreshed => "refreshed",
                TrustScanItemStatus::SkippedExisting => "skipped",
            },
            item.extension_id,
            item.extension_version,
            item.section,
            item.publisher_id,
            item.risk_level,
            item.vulnerability_count,
            item.dependent_count
                .map_or_else(|| "<unknown>".to_string(), |count| count.to_string()),
            item.integrity_hash_count
        ));
        if let Some(coverage) = &item.audit_coverage {
            let completed = coverage
                .versions
                .iter()
                .filter(|version| {
                    matches!(
                        version.status,
                        VersionAuditStatus::Clean | VersionAuditStatus::Vulnerable
                    )
                })
                .count();
            lines.push(format!(
                "    audit_coverage={} checked={completed}/{} unresolved={} authenticated_clean={}",
                if coverage.coverage_complete {
                    "complete"
                } else {
                    "partial"
                },
                coverage.versions.len(),
                coverage.has_unresolved_version,
                coverage.complete_clean_authenticated
            ));
            for version in &coverage.versions {
                lines.push(format!(
                    "      {}@{}: {}{}",
                    item.dependency_name,
                    version.version,
                    match version.status {
                        VersionAuditStatus::Clean => "clean",
                        VersionAuditStatus::Vulnerable => "vulnerable",
                        VersionAuditStatus::Failed => "failed",
                        VersionAuditStatus::NotQueried => "not queried",
                    },
                    if version.vulnerability_ids.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", version.vulnerability_ids.join(", "))
                    }
                ));
            }
        }
    }
    for warning in &report.warnings {
        lines.push(format!("  warning: {warning}"));
    }
    lines.join("\n")
}

pub(crate) fn load_offline_trust_scan_npm_metadata(
    offline_dir: &Path,
    dependency_name: &str,
    preferred_version: Option<&str>,
) -> Result<TrustScanDeepMetadata> {
    const MAX_OFFLINE_PACKUMENT_BYTES: u64 = 16 * 1024 * 1024;

    validate_package_name(dependency_name)
        .with_context(|| format!("Invalid package name: {dependency_name}"))?;
    let file_stem = if dependency_name.starts_with('@') {
        dependency_name.replacen('/', "__", 1)
    } else {
        dependency_name.to_string()
    };
    let fixture_path = offline_dir.join(format!("{file_stem}.json"));
    let canonical_file = fixture_path.canonicalize().with_context(|| {
        format!(
            "offline npm packument fixture missing for {dependency_name} at {}",
            fixture_path.display()
        )
    })?;
    anyhow::ensure!(
        canonical_file.starts_with(offline_dir),
        "offline npm packument fixture {} escapes {}",
        canonical_file.display(),
        offline_dir.display()
    );
    let raw_bytes =
        crate::bounded_read(&canonical_file, MAX_OFFLINE_PACKUMENT_BYTES).map_err(|err| {
            anyhow::anyhow!(
                "failed reading offline packument {}: {err}",
                canonical_file.display()
            )
        })?;
    let payload = serde_json::from_slice::<serde_json::Value>(&raw_bytes).with_context(|| {
        format!(
            "invalid offline npm registry JSON for {dependency_name} in {}",
            canonical_file.display()
        )
    })?;
    let mut metadata = parse_trust_scan_npm_metadata(&payload, dependency_name, preferred_version)?;
    metadata.dependent_count = payload
        .get("_hermetic_dependent_count")
        .and_then(serde_json::Value::as_u64);
    Ok(metadata)
}

pub(crate) fn run_trust_scan(
    project_root: &Path,
    deep: bool,
    audit: bool,
    refresh: bool,
) -> Result<TrustScanReport> {
    run_trust_scan_with_offline_registry(project_root, deep, audit, refresh, None)
}

pub(crate) fn run_trust_scan_with_offline_registry(
    project_root: &Path,
    deep: bool,
    audit: bool,
    refresh: bool,
    offline_registry_dir: Option<&Path>,
) -> Result<TrustScanReport> {
    if offline_registry_dir.is_some() && !deep {
        anyhow::bail!("--offline-registry-dir requires --deep");
    }
    let canonical_offline_dir = match offline_registry_dir {
        Some(dir) => {
            let resolved = dir.canonicalize().with_context(|| {
                format!("failed resolving --offline-registry-dir {}", dir.display())
            })?;
            anyhow::ensure!(
                resolved.is_dir(),
                "--offline-registry-dir {} is not a directory",
                resolved.display()
            );
            Some(resolved)
        }
        None => None,
    };
    let project_root = project_root.canonicalize().with_context(|| {
        format!(
            "failed resolving trust scan project {}",
            project_root.display()
        )
    })?;
    let (dependencies, captured_metadata) = collect_trust_scan_dependencies(&project_root)?;
    // Plan against the captured installations before issuing any request.
    // Manifest ranges and a registry-selected latest release cannot stand in
    // for unresolved local placements, including when --deep is also enabled.
    let audit_plan = audit
        .then(|| {
            AuditPlan::build(dependencies.iter().map(|dependency| AuditPackageInput {
                package_name: dependency.dependency_name.clone(),
                resolved_versions: dependency.lockfile_metadata.resolved_versions.clone(),
                has_unresolved_version: dependency.lockfile_metadata.has_unresolved_version,
            }))
        })
        .transpose()?;
    let now_secs = now_unix_secs();
    let config = trust_registry_config_for_project(&project_root)?;
    let mut state = trust_scan_registry_state(&project_root, &config.trust, now_secs)?;
    let mut warnings = Vec::new();
    let mut items = Vec::new();
    let mut created_cards = 0usize;
    let mut refreshed_cards = 0usize;
    let mut skipped_existing = 0usize;
    let mut remote_cap_context = if (deep && canonical_offline_dir.is_none()) || audit {
        Some(trust_scan_remote_cap_context(&project_root, now_secs)?)
    } else {
        None
    };
    let mut audit_reports = BTreeMap::new();
    if let Some(plan) = &audit_plan {
        let deadline = Instant::now() + TRUST_SCAN_OSV_TOTAL_TIMEOUT;
        let mut report_bytes = 0_usize;
        let remote_cap = remote_cap_context
            .as_mut()
            .expect("trust scan RemoteCap context initialized for audit scan");
        for package in plan.packages.values() {
            let report = audit_trust_scan_package(package, remote_cap, deadline, &mut warnings)?;
            report_bytes = report_bytes.saturating_add(serde_json::to_vec(&report)?.len());
            anyhow::ensure!(
                report_bytes <= TRUST_SCAN_OSV_MAX_REPORT_BYTES,
                "OSV scan reports exceed the bounded output limit; no card updates were committed"
            );
            audit_reports.insert(package.package_name.clone(), report);
        }
    }

    for dependency in &dependencies {
        let lockfile_entry = Some(&dependency.lockfile_metadata);
        let ambiguous_versions = dependency.lockfile_metadata.ambiguous_versions();
        if ambiguous_versions {
            warnings.push(format!(
                "{}: multiple or unresolved captured versions; card covers package identity, single-version deep metadata is unavailable, and OSV audit checks each captured exact version",
                dependency.extension_id
            ));
        }
        let existing = state
            .registry
            .read(&dependency.extension_id, now_secs, "trace-cli-trust-scan")
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        // A plain rescan has no new evidence for an existing card.
        if let Some(existing) = &existing
            && !deep
            && !audit
            && !refresh
        {
            skipped_existing = skipped_existing.saturating_add(1);
            items.push(build_trust_scan_item(
                dependency,
                existing,
                TrustScanItemStatus::SkippedExisting,
                0,
                None,
                None,
            ));
            continue;
        }

        let mut deep_metadata = TrustScanDeepMetadata::default();
        let mut deep_fetched = false;
        if deep && !ambiguous_versions {
            if let Some(offline_dir) = canonical_offline_dir.as_deref() {
                match load_offline_trust_scan_npm_metadata(
                    offline_dir,
                    &dependency.dependency_name,
                    lockfile_entry.and_then(TrustScanLockfileMetadata::resolved_version),
                ) {
                    Ok(metadata) => {
                        deep_metadata = metadata;
                        deep_fetched = true;
                    }
                    Err(err) => warnings.push(format!(
                        "offline deep metadata unavailable for {}: {err}",
                        dependency.dependency_name
                    )),
                }
            } else {
                let remote_cap = remote_cap_context
                    .as_mut()
                    .expect("trust scan RemoteCap context initialized for deep scan");
                match fetch_trust_scan_npm_metadata(
                    &dependency.dependency_name,
                    lockfile_entry.and_then(TrustScanLockfileMetadata::resolved_version),
                    remote_cap,
                ) {
                    Ok(metadata) => {
                        deep_metadata = metadata;
                        deep_fetched = true;
                    }
                    Err(err) if is_remote_cap_denial(&err) => {
                        return Err(err.context(format!(
                            "RemoteCap denied trust scan deep metadata for {}",
                            dependency.dependency_name
                        )));
                    }
                    Err(err) => warnings.push(format!(
                        "deep metadata unavailable for {}: {err}",
                        dependency.dependency_name
                    )),
                }
            }
        }

        let audit_coverage = audit_reports.remove(&dependency.dependency_name);
        let audit_fetched = audit_coverage.as_ref().is_some_and(|report| {
            report.versions.iter().any(|version| {
                matches!(
                    version.status,
                    VersionAuditStatus::Clean | VersionAuditStatus::Vulnerable
                )
            })
        });
        let audit_metadata =
            audit_coverage
                .as_ref()
                .map_or_else(TrustScanAuditMetadata::default, |report| {
                    TrustScanAuditMetadata {
                        vulnerability_ids: report.vulnerability_ids.clone(),
                        risk_lowering_authenticated: report.complete_clean_authenticated,
                    }
                });
        let audit_scope =
            audit_coverage
                .as_ref()
                .map(|report| supply_chain::trust_card::OsvRiskEvidenceScope {
                    versions: report
                        .versions
                        .iter()
                        .map(|version| version.version.clone())
                        .collect(),
                    unresolved: report.has_unresolved_version,
                    vulnerability_ids: report.vulnerability_ids.iter().cloned().collect(),
                });

        let typosquat_warning =
            supply_chain::typosquat::detect_typosquat(&dependency.dependency_name)
                .map(|finding| format!("{}: {}", dependency.extension_id, finding.describe()));
        // Always record independent scan risk before applying a scoped OSV
        // overlay. A generic combined assessment cannot safely attribute or
        // later clear findings from several installed versions.
        let empty_audit = TrustScanAuditMetadata::default();
        let mut input = build_trust_scan_card_input(
            dependency,
            lockfile_entry,
            &deep_metadata,
            &empty_audit,
            now_secs,
        );
        let mut findings_applied = false;
        let mut apply_deep_history = deep_fetched;
        let (card, status) = if let Some(mut existing) = existing {
            let independent = build_trust_scan_card_input(
                dependency,
                lockfile_entry,
                &deep_metadata,
                &empty_audit,
                now_secs,
            );
            let retained_risk = existing
                .osv_risk_baseline
                .as_ref()
                .map_or(existing.user_facing_risk_assessment.level, |baseline| {
                    baseline.risk_assessment.level
                });
            let same_artifact = !ambiguous_versions
                && dependency.lockfile_metadata.resolved_version()
                    == Some(existing.extension.version.as_str())
                && existing.matches_scan_artifact(&input);
            let authenticated_osv_clearance = audit_fetched
                && audit_metadata.vulnerability_ids.is_empty()
                && audit_metadata.risk_lowering_authenticated
                && same_artifact;
            let audit_only_same_artifact = !deep
                && !refresh
                && audit_fetched
                && same_artifact
                && independent.user_facing_risk_assessment.level <= retained_risk;
            let apply_fresh_findings = !refresh && !audit_metadata.vulnerability_ids.is_empty();
            if audit_only_same_artifact || apply_fresh_findings {
                // A package-level finding can raise an older card's risk, but
                // release-history observations belong to the captured artifact.
                // Retaining the old identity must not attach the new version's
                // behavioral evidence to it.
                apply_deep_history &= same_artifact;
                if apply_fresh_findings && (deep || !same_artifact) {
                    warnings.push(format!(
                        "{}: OSV findings applied for the captured version set; existing artifact identity and independent assessment retained (use --refresh for explicit artifact repair)",
                        dependency.extension_id
                    ));
                }
                let outcome = state
                    .registry
                    .refresh_osv_risk_with_scope(
                        &dependency.extension_id,
                        audit_scope
                            .as_ref()
                            .expect("fetched audit has captured version scope"),
                        authenticated_osv_clearance,
                        now_secs,
                        "trace-cli-trust-scan-osv",
                    )
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                match outcome {
                    supply_chain::trust_card::OsvRiskRefreshOutcome::Updated(card) => {
                        findings_applied = apply_fresh_findings;
                        refreshed_cards = refreshed_cards.saturating_add(1);
                        (*card, TrustScanItemStatus::Refreshed)
                    }
                    supply_chain::trust_card::OsvRiskRefreshOutcome::ClearanceRefused => {
                        warnings.push(format!(
                            "{}: existing card not refreshed: OSV clearance needs complete authenticated exact-version evidence",
                            dependency.extension_id
                        ));
                        skipped_existing = skipped_existing.saturating_add(1);
                        items.push(build_trust_scan_item(
                            dependency,
                            &existing,
                            TrustScanItemStatus::SkippedExisting,
                            audit_metadata.vulnerability_ids.len(),
                            deep_metadata.dependent_count,
                            audit_coverage,
                        ));
                        continue;
                    }
                }
            } else {
                let active_osv_overlay = existing.osv_risk_baseline.is_some();
                // Equal aggregate severity does not authorize removing an
                // OSV contribution or its reputation penalty. Explicit
                // artifact repair instead retains those as aggregate floors.
                if active_osv_overlay && !refresh && !authenticated_osv_clearance {
                    warnings.push(format!(
                        "{}: existing card not refreshed: active OSV evidence needs a complete authenticated clean answer for the same captured artifact before combined reassessment; use --refresh for explicit artifact repair",
                        dependency.extension_id
                    ));
                    skipped_existing = skipped_existing.saturating_add(1);
                    items.push(build_trust_scan_item(
                        dependency,
                        &existing,
                        TrustScanItemStatus::SkippedExisting,
                        audit_metadata.vulnerability_ids.len(),
                        deep_metadata.dependent_count,
                        audit_coverage,
                    ));
                    continue;
                }
                let cleared_osv_overlay = active_osv_overlay && authenticated_osv_clearance;
                if cleared_osv_overlay {
                    existing = match state
                        .registry
                        .refresh_osv_risk_with_scope(
                            &dependency.extension_id,
                            audit_scope
                                .as_ref()
                                .expect("authenticated audit has captured version scope"),
                            true,
                            now_secs,
                            "trace-cli-trust-scan-osv",
                        )
                        .map_err(|err| anyhow::anyhow!(err.to_string()))?
                    {
                        supply_chain::trust_card::OsvRiskRefreshOutcome::Updated(card) => *card,
                        supply_chain::trust_card::OsvRiskRefreshOutcome::ClearanceRefused => {
                            warnings.push(format!(
                                "{}: existing OSV findings cover a wider or unresolved version set; single-artifact clearance refused",
                                dependency.extension_id
                            ));
                            skipped_existing = skipped_existing.saturating_add(1);
                            items.push(build_trust_scan_item(
                                dependency,
                                &existing,
                                TrustScanItemStatus::SkippedExisting,
                                audit_metadata.vulnerability_ids.len(),
                                deep_metadata.dependent_count,
                                audit_coverage,
                            ));
                            continue;
                        }
                    };
                    // Source-specific clearance restores independent risk.
                    // A combined scan cannot immediately erase that retained
                    // source or improve its reputation under OSV authority.
                    retain_trust_scan_risk_floor(&mut input, &existing);
                }
                if let Some(reason) = trust_scan_refresh_refusal(
                    &existing,
                    &input,
                    deep_fetched || audit_fetched,
                    authenticated_osv_clearance,
                    refresh,
                ) {
                    if cleared_osv_overlay {
                        anyhow::bail!(
                            "scan reassessment after OSV clearance refused: {reason}; no card updates were committed"
                        );
                    }
                    warnings.push(format!(
                        "{}: existing card not refreshed: {reason}",
                        dependency.extension_id
                    ));
                    skipped_existing = skipped_existing.saturating_add(1);
                    items.push(build_trust_scan_item(
                        dependency,
                        &existing,
                        TrustScanItemStatus::SkippedExisting,
                        audit_metadata.vulnerability_ids.len(),
                        deep_metadata.dependent_count,
                        audit_coverage,
                    ));
                    continue;
                }
                let card = state
                    .registry
                    .refresh_from_scan(input, refresh, now_secs, "trace-cli-trust-scan")
                    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
                refreshed_cards = refreshed_cards.saturating_add(1);
                (card, TrustScanItemStatus::Refreshed)
            }
        } else {
            let card = state
                .registry
                .create(input, now_secs, "trace-cli-trust-scan")
                .map_err(|err| anyhow::anyhow!(err.to_string()))?;
            created_cards = created_cards.saturating_add(1);
            (card, TrustScanItemStatus::Created)
        };
        let card = if !findings_applied && !audit_metadata.vulnerability_ids.is_empty() {
            match state
                .registry
                .refresh_osv_risk_with_scope(
                    &dependency.extension_id,
                    audit_scope
                        .as_ref()
                        .expect("nonempty audit has captured version scope"),
                    false,
                    now_secs,
                    "trace-cli-trust-scan-osv",
                )
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
            {
                supply_chain::trust_card::OsvRiskRefreshOutcome::Updated(card) => *card,
                supply_chain::trust_card::OsvRiskRefreshOutcome::ClearanceRefused => {
                    anyhow::bail!("nonempty OSV findings unexpectedly requested clearance")
                }
            }
        } else {
            card
        };
        let card = if apply_deep_history {
            apply_release_history_camouflage(
                &mut state.registry,
                &dependency.extension_id,
                &deep_metadata.release_window,
                config.profile,
                &card,
                now_secs,
                &mut warnings,
            )?
            .unwrap_or(card)
        } else {
            card
        };
        warnings.extend(typosquat_warning);
        items.push(build_trust_scan_item(
            dependency,
            &card,
            status,
            audit_metadata.vulnerability_ids.len(),
            deep_metadata.dependent_count,
            audit_coverage,
        ));
    }

    if audit || created_cards > 0 || refreshed_cards > 0 || !state.path.is_file() {
        captured_metadata.verify_project(&project_root).context(
            "project dependency metadata changed while scanning; captured coverage is stale and no card updates were committed",
        )?;
    }
    if created_cards > 0 || refreshed_cards > 0 || !state.path.is_file() {
        persist_trust_card_cli_registry(&state)?;
    }

    Ok(TrustScanReport {
        schema_version: frankenengine_node::schema_versions::TRUST_SCAN_CLI.to_string(),
        command: "trust_scan".to_string(),
        project_root: project_root.display().to_string(),
        registry_path: state.path.display().to_string(),
        scanned_dependencies: dependencies.len(),
        created_cards,
        refreshed_cards,
        skipped_existing,
        lockfile_entries: dependencies
            .iter()
            .filter(|dependency| dependency.lockfile_metadata.has_lockfile_pin)
            .count(),
        deep,
        audit,
        refresh,
        metadata_source: if !deep {
            None
        } else if canonical_offline_dir.is_some() {
            Some("hermetic_fixture".to_string())
        } else {
            Some("live_registry".to_string())
        },
        warnings,
        items,
    })
}

#[cfg(test)]
mod trust_scan_tests {
    use super::*;

    #[test]
    fn runtime_capture_keeps_both_pins_and_excludes_dev_inventory() -> anyhow::Result<()> {
        let project = tempfile::tempdir()?;
        let manifest = serde_json::json!({
            "name": "parser-tools",
            "dependencies": {"parser": "npm:acorn@8.14.1", "espree": "9.6.1"},
            "devDependencies": {"typescript": "5.8.3"}
        });
        std::fs::write(
            project.path().join("package.json"),
            serde_json::to_vec(&manifest)?,
        )?;
        let lockfile = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": manifest,
                "node_modules/parser": {"name": "acorn", "version": "8.14.1"},
                "node_modules/espree": {"version": "9.6.1", "dependencies": {"acorn": "^8.9.0"}},
                "node_modules/espree/node_modules/acorn": {"version": "8.10.0"},
                "node_modules/typescript": {"version": "5.8.3", "dev": true}
            }
        });
        std::fs::write(
            project.path().join("package-lock.json"),
            serde_json::to_vec(&lockfile)?,
        )?;
        let (runtime, capture) = collect_run_package_dependencies(project.path())?.unwrap();
        let (inventory, scan_capture) = collect_trust_scan_dependencies(project.path())?;
        assert_eq!(runtime.len(), 2);
        assert_eq!(inventory.len(), 3);
        assert!(
            inventory
                .iter()
                .any(|entry| entry.dependency_name == "typescript")
        );
        assert!(!capture.packages.contains_key("npm:typescript"));
        assert!(!capture.packages.contains_key("npm:parser"));
        assert_eq!(capture.packages["npm:acorn"].len(), 2);
        assert_eq!(runtime[0].extension_id, "npm:acorn");
        assert_eq!(runtime[0].section, "dependencies (installed as parser)");
        assert!(runtime[0].lockfile_metadata.ambiguous_versions());
        assert_eq!(
            runtime[0].lockfile_metadata.resolved_versions,
            std::collections::BTreeSet::from(["8.10.0".to_owned(), "8.14.1".to_owned()])
        );
        assert_eq!(capture, scan_capture);
        Ok(())
    }

    #[test]
    fn normalize_integrity_hash_decodes_base64_payload() {
        assert_eq!(
            normalize_integrity_hash("sha512-AQIDBA=="),
            Some("sha512:01020304".to_string())
        );
    }

    #[test]
    fn parse_trust_scan_npm_metadata_prefers_requested_version() {
        let payload = serde_json::json!({
            "name": "example",
            "dist-tags": {"latest": "2.0.0"},
            "maintainers": [{"name": "maintainer", "email": "maintainer@example.com"}],
            "time": {
                "1.5.0": "2026-01-01T00:00:00Z",
                "2.0.0": "2026-02-01T00:00:00Z"
            },
            "versions": {
                "1.5.0": {
                    "dist": {"integrity": "sha512-AQIDBA=="}
                },
                "2.0.0": {
                    "dist": {"integrity": "sha512-BQYHCA=="}
                }
            }
        });

        let metadata = parse_trust_scan_npm_metadata(&payload, "example", Some("1.5.0"))
            .expect("matching captured release");
        assert_eq!(metadata.resolved_version.as_deref(), Some("1.5.0"));
        assert_eq!(
            metadata.published_at.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            metadata.registry_integrity_hashes,
            vec!["sha512:01020304".to_string()]
        );
        assert_eq!(
            metadata.publisher_id.as_deref(),
            Some("npm-maintainer:maintainer")
        );
        for malformed in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("invalid")),
        ] {
            let mut missing_preferred = payload.clone();
            let versions = missing_preferred["versions"].as_object_mut().unwrap();
            versions.remove("1.5.0");
            if let Some(malformed) = malformed {
                versions.insert("1.5.0".to_owned(), malformed);
            }
            assert!(
                parse_trust_scan_npm_metadata(&missing_preferred, "example", Some("1.5.0"))
                    .is_err(),
                "a missing or malformed pinned release must not borrow latest provenance"
            );
        }
    }

    #[test]
    fn parse_trust_scan_npm_metadata_binds_scoped_package_and_version_identity() {
        let package = "@acme/runtime";
        let payload = serde_json::json!({
            "name": package,
            "dist-tags": {"latest": "1.5.0"},
            "versions": {
                "1.5.0": {"name": package, "version": "1.5.0"}
            }
        });
        assert!(parse_trust_scan_npm_metadata(&payload, package, Some("1.5.0")).is_ok());
        for wrong_name in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(123)),
            Some(serde_json::json!("@other/runtime")),
        ] {
            let mut mismatched = payload.clone();
            mismatched.as_object_mut().unwrap().remove("name");
            if let Some(wrong_name) = wrong_name {
                mismatched["name"] = wrong_name;
            }
            assert!(parse_trust_scan_npm_metadata(&mismatched, package, Some("1.5.0")).is_err());
        }
        for (field, wrong_value) in [
            ("name", serde_json::Value::Null),
            ("name", serde_json::json!(123)),
            ("name", serde_json::json!("@other/runtime")),
            ("version", serde_json::Value::Null),
            ("version", serde_json::json!(123)),
            ("version", serde_json::json!("2.0.0")),
        ] {
            let mut mismatched = payload.clone();
            mismatched["versions"]["1.5.0"][field] = wrong_value;
            assert!(
                parse_trust_scan_npm_metadata(&mismatched, package, Some("1.5.0")).is_err(),
                "contradictory selected-release {field} must not provide provenance"
            );
        }
        // npm packuments and the existing offline fixtures may omit repeated
        // identity fields from a version object; the map key remains binding.
        let mut without_repeated_identity = payload;
        without_repeated_identity["versions"]["1.5.0"] = serde_json::json!({});
        assert!(
            parse_trust_scan_npm_metadata(&without_repeated_identity, package, Some("1.5.0"))
                .is_ok()
        );
    }

    #[test]
    fn parse_trust_scan_npm_metadata_requires_an_available_selected_release() {
        let payload = serde_json::json!({
            "name": "@acme/runtime",
            "dist-tags": {"latest": "1.5.0"},
            "versions": {"1.5.0": {}}
        });
        let latest = parse_trust_scan_npm_metadata(&payload, "@acme/runtime", None)
            .expect("latest resolves to a real version object");
        assert_eq!(latest.resolved_version.as_deref(), Some("1.5.0"));
        for malformed in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("invalid")),
        ] {
            let mut missing_latest = payload.clone();
            missing_latest["versions"]
                .as_object_mut()
                .unwrap()
                .remove("1.5.0");
            if let Some(malformed) = malformed {
                missing_latest["versions"]["1.5.0"] = malformed;
            }
            assert!(parse_trust_scan_npm_metadata(&missing_latest, "@acme/runtime", None).is_err());
        }
        for invalid_version in ["^1.5.0", "1.5.0/../../other", ""] {
            let mut invalid = payload.clone();
            invalid["dist-tags"]["latest"] = serde_json::json!(invalid_version);
            invalid["versions"][invalid_version] = serde_json::json!({});
            assert!(parse_trust_scan_npm_metadata(&invalid, "@acme/runtime", None).is_err());
            assert!(
                parse_trust_scan_npm_metadata(&invalid, "@acme/runtime", Some(invalid_version))
                    .is_err()
            );
        }
    }

    #[test]
    fn offline_trust_scan_metadata_binds_colliding_scoped_filenames() {
        let directory = tempfile::tempdir().expect("offline packument directory");
        let offline_dir = directory.path().canonicalize().unwrap();
        let package = "@a__b/c";
        let colliding_package = "@a/b__c";
        assert_eq!(
            package.replacen('/', "__", 1),
            colliding_package.replacen('/', "__", 1)
        );
        std::fs::write(
            offline_dir.join("@a__b__c.json"),
            serde_json::to_vec(&serde_json::json!({
                "name": package,
                "maintainers": [{"name": "correct-publisher"}],
                "_hermetic_dependent_count": 42,
                "versions": {"1.0.0": {"name": package, "version": "1.0.0"}}
            }))
            .unwrap(),
        )
        .unwrap();
        let metadata = load_offline_trust_scan_npm_metadata(&offline_dir, package, Some("1.0.0"))
            .expect("metadata belongs to the requested package");
        assert_eq!(
            metadata.publisher_id.as_deref(),
            Some("npm-maintainer:correct-publisher")
        );
        assert_eq!(metadata.dependent_count, Some(42));
        let rejected =
            load_offline_trust_scan_npm_metadata(&offline_dir, colliding_package, Some("1.0.0"))
                .expect_err("the same filename must not confer another scope's metadata");
        assert!(rejected.to_string().contains("package name does not match"));
    }

    #[test]
    fn parse_deps_dev_dependent_count_reads_count() {
        let payload = serde_json::json!({
            "dependentCount": 1234,
            "directDependentCount": 1200,
            "indirectDependentCount": 34
        });
        assert_eq!(
            parse_deps_dev_dependent_count(&payload).expect("dependent count"),
            1234
        );
    }

    #[test]
    fn parse_osv_vulnerability_ids_deduplicates_values() {
        let payload = serde_json::json!({
            "vulns": [
                {"id": "OSV-2"},
                {"id": "OSV-1"},
                {"id": "OSV-2"}
            ]
        });
        assert_eq!(
            parse_osv_query_page(&payload.to_string())
                .expect("valid OSV query page")
                .0,
            vec!["OSV-1".to_string(), "OSV-2".to_string()]
        );
    }

    #[test]
    fn trust_sync_card_needs_network_refresh_honors_ttl_and_force() {
        let registry =
            supply_chain::trust_card::fixture_registry(1_000).expect("fixture trust registry");
        let card = registry
            .snapshot()
            .expect("snapshot")
            .cards_by_extension
            .get("npm:@acme/auth-guard")
            .and_then(|history| history.last())
            .cloned()
            .expect("fixture card");
        let verified_secs = chrono::DateTime::parse_from_rfc3339(&card.last_verified_timestamp)
            .expect("parse timestamp")
            .timestamp() as u64;

        assert!(!trust_sync_card_needs_network_refresh(
            &card,
            verified_secs.saturating_add(30),
            60,
            false
        ));
        assert!(trust_sync_card_needs_network_refresh(
            &card,
            verified_secs.saturating_add(61),
            60,
            false
        ));
        assert!(trust_sync_card_needs_network_refresh(
            &card,
            verified_secs.saturating_add(30),
            60,
            true
        ));
    }

    #[test]
    fn trust_sync_frontier_admission_requires_force_and_every_coverage_gate() {
        let complete = TrustSyncAuditRefreshReport {
            refreshed_count: 2,
            vulnerabilities_found: 1,
            ..TrustSyncAuditRefreshReport::default()
        };
        assert!(trust_sync_frontier_block_reason(true, &complete).is_none());
        assert!(
            trust_sync_frontier_block_reason(false, &complete)
                .unwrap()
                .contains("forced network refresh")
        );
        for (report, reason) in [
            (
                TrustSyncAuditRefreshReport {
                    network_errors: 1,
                    ..complete.clone()
                },
                "network or refresh error",
            ),
            (
                TrustSyncAuditRefreshReport {
                    risk_lowering_rejections: 1,
                    ..complete.clone()
                },
                "clearance rejection",
            ),
            (
                TrustSyncAuditRefreshReport {
                    incomplete_version_scopes: 1,
                    ..complete.clone()
                },
                "incomplete version scope",
            ),
        ] {
            assert!(
                trust_sync_frontier_block_reason(true, &report)
                    .unwrap()
                    .contains(reason)
            );
        }
    }

    #[test]
    fn trust_sync_positive_narrow_queries_and_refused_clean_queries_cannot_advance_frontier() {
        use supply_chain::trust_card::{OsvRiskEvidenceScope, OsvRiskRefreshOutcome};

        let now_secs = 2_000;
        let mut registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture trust registry");
        let scope = OsvRiskEvidenceScope {
            versions: BTreeSet::from(["1.4.2".to_owned(), "2.0.0".to_owned()]),
            unresolved: false,
            vulnerability_ids: BTreeSet::from(["OSV-WIDER-SCOPE".to_owned()]),
        };
        assert!(matches!(
            registry
                .refresh_osv_risk_with_scope(
                    "npm:@acme/auth-guard",
                    &scope,
                    false,
                    now_secs,
                    "wide-scope"
                )
                .unwrap(),
            OsvRiskRefreshOutcome::Updated(_)
        ));
        let directory = tempfile::tempdir().unwrap();
        let mut state = TrustCardCliRegistryState {
            path: directory.path().join("scoped-trust-sync.json"),
            registry,
            cache_ttl_secs: 60,
            trust_config: config::Config::for_profile(Profile::Balanced).trust,
        };
        let positive =
            refresh_trust_sync_audit_with(&mut state, now_secs + 120, true, |name, version| {
                if name == "@acme/auth-guard" {
                    assert_eq!(version, Some("1.4.2"));
                }
                Ok(TrustScanAuditMetadata {
                    vulnerability_ids: if name == "@acme/auth-guard" {
                        vec!["OSV-NARROW-QUERY".to_owned()]
                    } else {
                        Vec::new()
                    },
                    risk_lowering_authenticated: true,
                })
            });
        assert_eq!(positive.network_errors, 0);
        assert_eq!(positive.risk_lowering_rejections, 0);
        assert_eq!(positive.incomplete_version_scopes, 1);
        assert_eq!(positive.vulnerabilities_found, 1);
        assert!(positive.refreshed_count > 0);
        assert!(
            trust_sync_frontier_block_reason(true, &positive)
                .unwrap()
                .contains("incomplete version scope")
        );
        assert!(
            positive
                .warnings
                .iter()
                .any(|warning| warning.contains("single-version OSV refresh does not cover"))
        );
        let retained = state
            .registry
            .read("npm:@acme/auth-guard", now_secs + 120, "read-positive")
            .unwrap()
            .unwrap();
        assert_eq!(
            retained
                .osv_risk_baseline
                .as_ref()
                .unwrap()
                .evidence_scope
                .as_ref()
                .unwrap()
                .vulnerability_ids,
            BTreeSet::from(["OSV-WIDER-SCOPE".to_owned(), "OSV-NARROW-QUERY".to_owned()])
        );
        let clean = refresh_trust_sync_audit_with(&mut state, now_secs + 240, true, |_, _| {
            Ok(TrustScanAuditMetadata {
                vulnerability_ids: Vec::new(),
                risk_lowering_authenticated: true,
            })
        });
        assert_eq!(clean.network_errors, 0);
        assert_eq!(clean.risk_lowering_rejections, 1);
        assert_eq!(clean.incomplete_version_scopes, 1);
        let reason = trust_sync_frontier_block_reason(true, &clean).unwrap();
        assert!(reason.contains("clearance rejection"));
        assert!(reason.contains("incomplete version scope"));
        assert_eq!(
            state
                .registry
                .read("npm:@acme/auth-guard", now_secs + 240, "read-refused")
                .unwrap()
                .unwrap()
                .card_hash,
            retained.card_hash
        );
    }

    #[test]
    fn trust_sync_nonexact_card_queries_cannot_certify_complete_version_coverage() {
        let dependency = RunPackageDependency {
            extension_id: "npm:frontier-unresolved".to_owned(),
            dependency_name: "frontier-unresolved".to_owned(),
            version_requirement: "^1.0.0".to_owned(),
            section: "dependencies".to_owned(),
            lockfile_metadata: TrustScanLockfileMetadata::default(),
        };
        let input = build_trust_scan_card_input(
            &dependency,
            None,
            &TrustScanDeepMetadata::default(),
            &TrustScanAuditMetadata::default(),
            1_000,
        );
        let mut registry = TrustCardRegistry::default();
        registry.create(input, 1_000, "unresolved-input").unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut state = TrustCardCliRegistryState {
            path: directory.path().join("unresolved-trust-sync.json"),
            registry,
            cache_ttl_secs: 60,
            trust_config: config::Config::for_profile(Profile::Balanced).trust,
        };
        let cached = refresh_trust_sync_audit_with(&mut state, 1_001, false, |_, _| {
            panic!("fresh cached cards do not make an OSV query")
        });
        assert_eq!(cached.incomplete_version_scopes, 0);
        assert!(trust_sync_frontier_block_reason(false, &cached).is_some());

        let queried = refresh_trust_sync_audit_with(&mut state, 1_002, true, |_, version| {
            assert_eq!(version, Some("^1.0.0"));
            Ok(TrustScanAuditMetadata {
                vulnerability_ids: Vec::new(),
                risk_lowering_authenticated: true,
            })
        });
        assert_eq!(queried.refreshed_count, 1);
        assert_eq!(queried.network_errors, 0);
        assert_eq!(queried.risk_lowering_rejections, 0);
        assert_eq!(queried.incomplete_version_scopes, 1);
        assert!(
            trust_sync_frontier_block_reason(true, &queried)
                .unwrap()
                .contains("incomplete version scope")
        );
    }

    #[test]
    fn refresh_trust_sync_audit_with_updates_vulnerable_cards_and_records_warnings() {
        let now_secs = 2_000;
        let registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture trust registry");
        let path = tempfile::tempdir()
            .expect("tempdir")
            .path()
            .join("trust-sync.json");
        let mut state = TrustCardCliRegistryState {
            path,
            registry,
            cache_ttl_secs: 60,
            trust_config: config::Config::for_profile(Profile::Balanced).trust,
        };

        let report =
            refresh_trust_sync_audit_with(&mut state, now_secs + 120, true, |name, _| match name {
                "@acme/auth-guard" => Ok(TrustScanAuditMetadata {
                    vulnerability_ids: vec!["OSV-2026-0001".to_string()],
                    risk_lowering_authenticated: false,
                }),
                "@beta/telemetry-bridge" => Err(anyhow::anyhow!("simulated network failure")),
                other => Err(anyhow::anyhow!("unexpected package {other}")),
            });

        assert_eq!(report.refreshed_count, 1);
        assert_eq!(report.vulnerabilities_found, 1);
        assert_eq!(report.network_errors, 1);
        assert_eq!(report.warnings.len(), 1);

        let cards = state
            .registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-test-trust-sync-refresh",
                now_secs + 120,
            )
            .expect("list cards");
        let auth_guard = cards
            .iter()
            .find(|card| card.extension.extension_id == "npm:@acme/auth-guard")
            .expect("auth guard card");
        assert_eq!(
            auth_guard.user_facing_risk_assessment.level,
            RiskLevel::High
        );
        assert!(
            auth_guard
                .user_facing_risk_assessment
                .summary
                .contains("OSV-2026-0001")
        );
    }

    #[test]
    fn refresh_trust_sync_audit_with_clears_stale_osv_risk_when_refresh_is_clean() {
        let now_secs = 2_000;
        let registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture trust registry");
        let path = tempfile::tempdir()
            .expect("tempdir")
            .path()
            .join("trust-sync-clean.json");
        let mut state = TrustCardCliRegistryState {
            path,
            registry,
            cache_ttl_secs: 60,
            trust_config: config::Config::for_profile(Profile::Balanced).trust,
        };
        let initial = state
            .registry
            .read("npm:@acme/auth-guard", now_secs, "initial-baseline")
            .unwrap()
            .unwrap();

        let first_report =
            refresh_trust_sync_audit_with(&mut state, now_secs + 120, true, |name, _| match name {
                "@acme/auth-guard" => Ok(TrustScanAuditMetadata {
                    vulnerability_ids: vec!["OSV-2026-0001".to_string()],
                    risk_lowering_authenticated: false,
                }),
                "@beta/telemetry-bridge" => Err(anyhow::anyhow!("simulated network failure")),
                other => Err(anyhow::anyhow!("unexpected package {other}")),
            });
        assert_eq!(first_report.vulnerabilities_found, 1);

        let second_report =
            refresh_trust_sync_audit_with(&mut state, now_secs + 240, true, |name, _| match name {
                "@acme/auth-guard" => Ok(TrustScanAuditMetadata {
                    vulnerability_ids: Vec::new(),
                    risk_lowering_authenticated: true,
                }),
                "@beta/telemetry-bridge" => Err(anyhow::anyhow!("simulated network failure")),
                other => Err(anyhow::anyhow!("unexpected package {other}")),
            });
        assert_eq!(second_report.vulnerabilities_found, 0);

        let cards = state
            .registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-test-trust-sync-clean-refresh",
                now_secs + 240,
            )
            .expect("list cards");
        let auth_guard = cards
            .iter()
            .find(|card| card.extension.extension_id == "npm:@acme/auth-guard")
            .expect("auth guard card");
        assert_eq!(auth_guard.user_facing_risk_assessment.level, RiskLevel::Low);
        assert_eq!(
            auth_guard.user_facing_risk_assessment,
            initial.user_facing_risk_assessment
        );
    }

    #[test]
    fn combined_scan_after_osv_clearance_retains_independent_risk_and_reputation() {
        use supply_chain::trust_card::OsvRiskRefreshOutcome;

        let mut registry = supply_chain::trust_card::fixture_registry(1_000).unwrap();
        let extension = "npm:@acme/auth-guard";
        registry
            .update(
                extension,
                TrustCardMutation {
                    certification_level: None,
                    revocation_status: None,
                    active_quarantine: None,
                    reputation_score_basis_points: Some(400),
                    reputation_trend: Some(ReputationTrend::Declining),
                    user_facing_risk_assessment: Some(RiskAssessment {
                        level: RiskLevel::High,
                        summary: "independent publisher finding".to_owned(),
                    }),
                    last_verified_timestamp: None,
                    evidence_refs: None,
                },
                1_001,
                "independent-high",
            )
            .unwrap();
        registry
            .refresh_osv_risk(
                extension,
                &["OSV-1".to_owned(), "OSV-2".to_owned(), "OSV-3".to_owned()],
                false,
                1_002,
                "vulnerable",
            )
            .unwrap();
        let restored = match registry
            .refresh_osv_risk(extension, &[], true, 1_003, "authenticated-clean")
            .unwrap()
        {
            OsvRiskRefreshOutcome::Updated(card) => card,
            OsvRiskRefreshOutcome::ClearanceRefused => panic!("exact-version clearance"),
        };
        let mut input = TrustCardInput {
            extension: restored.extension.clone(),
            publisher: restored.publisher.clone(),
            certification_level: restored.certification_level,
            capability_declarations: restored.capability_declarations.clone(),
            behavioral_profile: restored.behavioral_profile.clone(),
            revocation_status: restored.revocation_status.clone(),
            provenance_summary: restored.provenance_summary.clone(),
            reputation_score_basis_points: 950,
            reputation_trend: ReputationTrend::Improving,
            active_quarantine: restored.active_quarantine,
            dependency_trust_summary: restored.dependency_trust_summary.clone(),
            last_verified_timestamp: restored.last_verified_timestamp.clone(),
            user_facing_risk_assessment: RiskAssessment {
                level: RiskLevel::Low,
                summary: "fresh metadata has no additional findings".to_owned(),
            },
            evidence_refs: restored
                .derivation_evidence
                .as_ref()
                .unwrap()
                .evidence_refs
                .clone(),
        };
        retain_trust_scan_risk_floor(&mut input, &restored);
        let scanned = registry
            .refresh_from_scan(input, false, 1_004, "combined-scan")
            .unwrap();
        assert_eq!(scanned.user_facing_risk_assessment.level, RiskLevel::High);
        assert_eq!(
            scanned.user_facing_risk_assessment,
            restored.user_facing_risk_assessment
        );
        assert_eq!(scanned.reputation_score_basis_points, 400);
        assert_eq!(scanned.reputation_trend, ReputationTrend::Declining);
    }

    #[test]
    fn refresh_trust_sync_audit_with_rejects_unauthenticated_risk_lowering() {
        let now_secs = 2_000;
        let registry =
            supply_chain::trust_card::fixture_registry(now_secs).expect("fixture trust registry");
        let path = tempfile::tempdir()
            .expect("tempdir")
            .path()
            .join("trust-sync-unauth-clean.json");
        let mut state = TrustCardCliRegistryState {
            path,
            registry,
            cache_ttl_secs: 60,
            trust_config: config::Config::for_profile(Profile::Balanced).trust,
        };

        let first_report =
            refresh_trust_sync_audit_with(&mut state, now_secs + 120, true, |name, _| match name {
                "@acme/auth-guard" => Ok(TrustScanAuditMetadata {
                    vulnerability_ids: vec!["OSV-2026-0001".to_string()],
                    risk_lowering_authenticated: false,
                }),
                "@beta/telemetry-bridge" => Err(anyhow::anyhow!("simulated network failure")),
                other => Err(anyhow::anyhow!("unexpected package {other}")),
            });
        assert_eq!(first_report.vulnerabilities_found, 1);

        let second_report =
            refresh_trust_sync_audit_with(&mut state, now_secs + 240, true, |name, _| match name {
                "@acme/auth-guard" => Ok(TrustScanAuditMetadata {
                    vulnerability_ids: Vec::new(),
                    risk_lowering_authenticated: false,
                }),
                "@beta/telemetry-bridge" => Err(anyhow::anyhow!("simulated network failure")),
                other => Err(anyhow::anyhow!("unexpected package {other}")),
            });
        assert_eq!(second_report.refreshed_count, 0);
        assert_eq!(second_report.risk_lowering_rejections, 1);
        assert!(
            second_report
                .warnings
                .iter()
                .any(|warning| warning.contains("authenticated") && warning.contains("clear"))
        );

        let cards = state
            .registry
            .list(
                &TrustCardListFilter::empty(),
                "trace-test-trust-sync-unauth-clean-refresh",
                now_secs + 240,
            )
            .expect("list cards");
        let auth_guard = cards
            .iter()
            .find(|card| card.extension.extension_id == "npm:@acme/auth-guard")
            .expect("auth guard card");
        assert_eq!(
            auth_guard.user_facing_risk_assessment.level,
            RiskLevel::High
        );
        assert!(
            auth_guard
                .user_facing_risk_assessment
                .summary
                .contains("OSV-2026-0001")
        );
    }
}
