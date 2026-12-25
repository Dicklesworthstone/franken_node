#![allow(clippy::doc_markdown)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use crate::push_bounded;
use crate::security::impossible_default::CapabilityToken;

pub mod timeouts;

/// Default number of configuration merge decisions to track.
/// Prevents memory exhaustion from adversarial config override patterns.
pub const DEFAULT_MAX_MERGE_DECISIONS: usize = 100;
const MIN_REGISTRY_SIGNING_KEY_BYTES: usize = 32;

/// Largest operator-configurable source size for one native JavaScript module.
pub const MAX_PARSE_SOURCE_BYTES: u64 = 2_097_152;
/// Largest operator-configurable token budget for one native JavaScript module.
pub const MAX_PARSE_TOKENS: u64 = 131_072;
/// Largest operator-configurable register window for one native call frame.
/// Keeps per-frame allocation bounded independently of the guest heap ceiling.
pub const MAX_NATIVE_REGISTERS: u32 = 65_536;
/// Largest supported native call depth, matching the engine configuration cap.
pub const MAX_NATIVE_CALL_DEPTH: usize = 10_000;

/// Maximum allowed config file size to prevent DoS via parser bombs.
/// 1MB should be more than sufficient for any reasonable configuration.
const MAX_CONFIG_FILE_BYTES: u64 = 1 << 20; // 1 MiB

const fn default_max_merge_decisions() -> usize {
    DEFAULT_MAX_MERGE_DECISIONS
}

/// Top-level configuration for franken_node.
///
/// Loaded from `franken_node.toml` in the project root or a user-specified path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Runtime profile: strict, balanced, or legacy-risky.
    pub profile: Profile,

    /// Compatibility behavior settings.
    pub compatibility: CompatibilityConfig,

    /// Migration tooling settings.
    pub migration: MigrationConfig,

    /// Trust and security policy settings.
    pub trust: TrustConfig,

    /// Incident replay settings.
    pub replay: ReplayConfig,

    /// Extension registry settings.
    pub registry: RegistryConfig,

    /// Fleet control settings.
    pub fleet: FleetConfig,

    /// Observability and metrics settings.
    pub observability: ObservabilityConfig,

    /// Remote execution and idempotency settings.
    pub remote: RemoteConfig,

    /// Security behavior settings that tune fail-safe windows.
    pub security: SecurityConfig,

    /// Optional external franken_engine binary resolution settings.
    pub engine: EngineConfig,

    /// Runtime lane + bulkhead settings for product scheduling.
    pub runtime: RuntimeConfig,

    /// Algorithmic and statistical threshold constants.
    pub thresholds: ThresholdsConfig,

    /// Category shift benchmark gate configuration.
    pub benchmark: BenchmarkConfig,

    /// Verifier SDK behavior settings.
    pub verifier: VerifierConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self::for_profile(Profile::Balanced)
    }
}

impl Config {
    /// Create a configuration for a specific profile with appropriate defaults.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{Config, Profile};
    ///
    /// let config = Config::for_profile(Profile::Strict);
    /// assert_eq!(config.profile, Profile::Strict);
    /// assert!(config.registry.require_signatures);
    /// ```
    #[must_use]
    pub fn for_profile(profile: Profile) -> Self {
        match profile {
            Profile::Strict => Self {
                profile,
                compatibility: CompatibilityConfig {
                    mode: CompatibilityMode::Strict,
                    emit_divergence_receipts: true,
                    default_receipt_ttl_secs: timeouts::COMPAT_DEFAULT_RECEIPT_TTL_SECS,
                    gate_ttl_secs: None,
                },
                migration: MigrationConfig {
                    autofix: false,
                    require_lockstep_validation: true,
                    verification_threshold: None,
                    confidence_level: None,
                    determinism_rate: None,
                },
                trust: TrustConfig {
                    risky_requires_fresh_revocation: true,
                    dangerous_requires_fresh_revocation: true,
                    quarantine_on_high_risk: true,
                    card_cache_ttl_secs: None,
                    freshness_window_secs: None,
                    min_trust_score: None,
                    decay_factor: None,
                    registry_signing_key: None,
                    reputation_tier_thresholds: None,
                    test_coverage_threshold_pct: None,
                },
                replay: ReplayConfig {
                    persist_high_severity: true,
                    bundle_version: "v1".to_string(),
                    max_replay_capsule_freshness_secs: timeouts::REPLAY_CAPSULE_FRESHNESS_SECS,
                    capsule_freshness_secs: None,
                    max_submissions_per_window: None,
                },
                registry: RegistryConfig {
                    require_signatures: true,
                    require_provenance: true,
                    minimum_assurance_level: 4,
                    builder_identity: None,
                },
                fleet: FleetConfig {
                    state_dir: None,
                    node_id: None,
                    poll_interval_seconds: None,
                    convergence_timeout_seconds: timeouts::FLEET_STRICT_CONVERGENCE_TIMEOUT_SECS,
                    barrier_timeout_ms: None,
                    allow_degraded_file_transport: false,
                    control_plane_url: None,
                    control_plane_token_path: None,
                },
                observability: ObservabilityConfig {
                    namespace: "franken_node".to_string(),
                    emit_structured_audit_events: true,
                    max_receipts: None,
                },
                remote: RemoteConfig {
                    idempotency_ttl_secs: timeouts::REMOTE_IDEMPOTENCY_TTL_SECS,
                },
                security: SecurityConfig {
                    max_degraded_duration_secs: timeouts::SECURITY_MAX_DEGRADED_DURATION_SECS,
                    max_merge_decisions: DEFAULT_MAX_MERGE_DECISIONS,
                    decision_receipt_signing_key_path: None,
                    authorized_api_keys: std::collections::BTreeSet::new(),
                    network_policy: NetworkPolicyConfig::default(),
                    child_process_spawn: None,
                    ifc: IfcConfig::default(),
                },
                engine: EngineConfig::default(),
                runtime: RuntimeConfig::strict_defaults(),
                thresholds: ThresholdsConfig::default(),
                benchmark: BenchmarkConfig::default(),
                verifier: VerifierConfig {
                    max_claims_per_request: default_max_claims_per_request(),
                    max_capsule_count: default_max_capsule_count(),
                    max_chain_depth: default_max_chain_depth(),
                },
            },
            Profile::Balanced => Self {
                profile,
                compatibility: CompatibilityConfig {
                    mode: CompatibilityMode::Balanced,
                    emit_divergence_receipts: true,
                    default_receipt_ttl_secs: timeouts::COMPAT_DEFAULT_RECEIPT_TTL_SECS,
                    gate_ttl_secs: None,
                },
                migration: MigrationConfig {
                    autofix: true,
                    require_lockstep_validation: true,
                    verification_threshold: None,
                    confidence_level: None,
                    determinism_rate: None,
                },
                trust: TrustConfig {
                    risky_requires_fresh_revocation: true,
                    dangerous_requires_fresh_revocation: true,
                    quarantine_on_high_risk: true,
                    card_cache_ttl_secs: None,
                    freshness_window_secs: None,
                    min_trust_score: None,
                    decay_factor: None,
                    registry_signing_key: None,
                    reputation_tier_thresholds: None,
                    test_coverage_threshold_pct: None,
                },
                replay: ReplayConfig {
                    persist_high_severity: true,
                    bundle_version: "v1".to_string(),
                    max_replay_capsule_freshness_secs: timeouts::REPLAY_CAPSULE_FRESHNESS_SECS,
                    capsule_freshness_secs: None,
                    max_submissions_per_window: None,
                },
                registry: RegistryConfig {
                    require_signatures: true,
                    require_provenance: true,
                    minimum_assurance_level: 3,
                    builder_identity: None,
                },
                fleet: FleetConfig {
                    state_dir: None,
                    node_id: None,
                    poll_interval_seconds: None,
                    convergence_timeout_seconds: timeouts::FLEET_BALANCED_CONVERGENCE_TIMEOUT_SECS,
                    barrier_timeout_ms: None,
                    allow_degraded_file_transport: false,
                    control_plane_url: None,
                    control_plane_token_path: None,
                },
                observability: ObservabilityConfig {
                    namespace: "franken_node".to_string(),
                    emit_structured_audit_events: true,
                    max_receipts: None,
                },
                remote: RemoteConfig {
                    idempotency_ttl_secs: timeouts::REMOTE_IDEMPOTENCY_TTL_SECS,
                },
                security: SecurityConfig {
                    max_degraded_duration_secs: timeouts::SECURITY_MAX_DEGRADED_DURATION_SECS,
                    max_merge_decisions: DEFAULT_MAX_MERGE_DECISIONS,
                    decision_receipt_signing_key_path: None,
                    authorized_api_keys: std::collections::BTreeSet::new(),
                    network_policy: NetworkPolicyConfig::default(),
                    child_process_spawn: None,
                    ifc: IfcConfig::default(),
                },
                engine: EngineConfig::default(),
                runtime: RuntimeConfig::balanced_defaults(),
                thresholds: ThresholdsConfig::default(),
                benchmark: BenchmarkConfig::default(),
                verifier: VerifierConfig {
                    max_claims_per_request: default_max_claims_per_request(),
                    max_capsule_count: default_max_capsule_count(),
                    max_chain_depth: default_max_chain_depth(),
                },
            },
            Profile::LegacyRisky => Self {
                profile,
                compatibility: CompatibilityConfig {
                    mode: CompatibilityMode::LegacyRisky,
                    emit_divergence_receipts: false,
                    default_receipt_ttl_secs: timeouts::COMPAT_DEFAULT_RECEIPT_TTL_SECS,
                    gate_ttl_secs: None,
                },
                migration: MigrationConfig {
                    autofix: true,
                    require_lockstep_validation: false,
                    verification_threshold: None,
                    confidence_level: None,
                    determinism_rate: None,
                },
                trust: TrustConfig {
                    risky_requires_fresh_revocation: false,
                    dangerous_requires_fresh_revocation: true,
                    quarantine_on_high_risk: false,
                    card_cache_ttl_secs: None,
                    freshness_window_secs: None,
                    min_trust_score: None,
                    decay_factor: None,
                    registry_signing_key: None,
                    reputation_tier_thresholds: None,
                    test_coverage_threshold_pct: None,
                },
                replay: ReplayConfig {
                    persist_high_severity: true,
                    bundle_version: "v1".to_string(),
                    max_replay_capsule_freshness_secs: timeouts::REPLAY_CAPSULE_FRESHNESS_SECS,
                    capsule_freshness_secs: None,
                    max_submissions_per_window: None,
                },
                registry: RegistryConfig {
                    require_signatures: false,
                    require_provenance: false,
                    minimum_assurance_level: 1,
                    builder_identity: None,
                },
                fleet: FleetConfig {
                    state_dir: None,
                    node_id: None,
                    poll_interval_seconds: None,
                    convergence_timeout_seconds: timeouts::FLEET_LEGACY_CONVERGENCE_TIMEOUT_SECS,
                    barrier_timeout_ms: None,
                    allow_degraded_file_transport: true,
                    control_plane_url: None,
                    control_plane_token_path: None,
                },
                observability: ObservabilityConfig {
                    namespace: "franken_node".to_string(),
                    emit_structured_audit_events: false,
                    max_receipts: None,
                },
                remote: RemoteConfig {
                    idempotency_ttl_secs: timeouts::REMOTE_IDEMPOTENCY_TTL_SECS,
                },
                security: SecurityConfig {
                    max_degraded_duration_secs: timeouts::SECURITY_MAX_DEGRADED_DURATION_SECS,
                    max_merge_decisions: DEFAULT_MAX_MERGE_DECISIONS,
                    decision_receipt_signing_key_path: None,
                    authorized_api_keys: std::collections::BTreeSet::new(),
                    network_policy: NetworkPolicyConfig::default(),
                    child_process_spawn: None,
                    ifc: IfcConfig::default(),
                },
                engine: EngineConfig::default(),
                runtime: RuntimeConfig::legacy_defaults(),
                thresholds: ThresholdsConfig::default(),
                benchmark: BenchmarkConfig::default(),
                verifier: VerifierConfig {
                    max_claims_per_request: default_max_claims_per_request(),
                    max_capsule_count: default_max_capsule_count(),
                    max_chain_depth: default_max_chain_depth(),
                },
            },
        }
    }

    /// Load configuration from a TOML file without CLI/env merge layers.
    ///
    /// This method is useful for fixtures and static snapshots.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{Config, Profile};
    ///
    /// let path = std::env::temp_dir()
    ///     .join(format!("franken-node-load-example-{}.toml", std::process::id()));
    /// let source = Config::for_profile(Profile::LegacyRisky);
    /// std::fs::write(&path, source.to_toml().expect("serialize config"))
    ///     .expect("write config");
    ///
    /// let loaded = Config::load(&path).expect("load config");
    /// assert_eq!(loaded.profile, Profile::LegacyRisky);
    ///
    /// let _ = std::fs::remove_file(path);
    /// ```
    #[allow(dead_code)]
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = read_config_content(path)?;
        let parsed: Self =
            toml::from_str(&content).map_err(|e| ConfigError::ParseFailed(path.into(), e))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Discover and load configuration from well-known locations.
    ///
    /// Search order:
    /// 1. Explicit path (if provided)
    /// 2. `./franken_node.toml` (project root)
    /// 3. `~/.config/franken-node/config.toml` (user)
    ///
    /// Returns the default balanced profile if no config file is found.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{Config, Profile};
    ///
    /// let path = std::env::temp_dir()
    ///     .join(format!("franken-node-discover-example-{}.toml", std::process::id()));
    /// let source = Config::for_profile(Profile::Strict);
    /// std::fs::write(&path, source.to_toml().expect("serialize config"))
    ///     .expect("write config");
    ///
    /// let discovered = Config::discover(Some(&path)).expect("discover config");
    /// assert_eq!(discovered.profile, Profile::Strict);
    ///
    /// let _ = std::fs::remove_file(path);
    /// ```
    #[allow(dead_code)]
    pub fn discover(explicit_path: Option<&Path>) -> Result<Self, ConfigError> {
        if let Some(path) = explicit_path {
            return Self::load(path);
        }

        for candidate in default_candidates() {
            if candidate.exists() {
                return Self::load(&candidate);
            }
        }

        Ok(Self::default())
    }

    /// Resolve configuration with deterministic precedence:
    ///
    /// `CLI > env > profile-block > file-base > defaults`
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{CliOverrides, Config, Profile};
    ///
    /// let path = std::env::temp_dir()
    ///     .join(format!("franken-node-resolve-example-{}.toml", std::process::id()));
    /// std::fs::write(
    ///     &path,
    ///     Config::for_profile(Profile::Balanced)
    ///         .to_toml()
    ///         .expect("serialize config"),
    /// )
    /// .expect("write config");
    ///
    /// let resolved = Config::resolve(
    ///     Some(&path),
    ///     CliOverrides {
    ///         profile: Some(Profile::Strict),
    ///     },
    /// )
    /// .expect("resolve config");
    /// assert_eq!(resolved.selected_profile, Profile::Strict);
    ///
    /// let _ = std::fs::remove_file(path);
    /// ```
    pub fn resolve(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
    ) -> Result<ResolvedConfig, ConfigError> {
        Self::resolve_with_env(explicit_path, cli_overrides, &|key| std::env::var(key).ok())
    }

    /// Resolve an admitted configuration from exactly the bytes its SHA-256
    /// commitment covers. Deployment children use this at the authoritative
    /// load boundary, so replacing the path after admission cannot substitute
    /// a different policy. File and selected profile-block settings still use
    /// the normal merge pipeline; ambient environment and CLI overrides are
    /// deliberately excluded from this committed configuration.
    pub fn resolve_pinned(
        path: &Path,
        expected_sha256: &str,
    ) -> Result<ResolvedConfig, ConfigError> {
        let content = read_config_content(path)?;
        Self::resolve_pinned_content(path, &content, expected_sha256)
    }

    fn resolve_pinned_content(
        path: &Path,
        content: &str,
        expected_sha256: &str,
    ) -> Result<ResolvedConfig, ConfigError> {
        let expected = expected_sha256.strip_prefix("sha256:").filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        let Some(expected) = expected else {
            return Err(ConfigError::ValidationFailed(
                "admitted config commitment must be sha256:<64 lowercase hex digits>".to_string(),
            ));
        };
        let observed = hex::encode(Sha256::digest(content.as_bytes()));
        if observed != expected {
            return Err(ConfigError::ValidationFailed(
                "release config changed after admission".to_string(),
            ));
        }
        // Parse the buffer just hashed, never reopen the path between the
        // commitment check and policy construction.
        let document = ConfigDocument::parse(path, content)?;
        let resolved = Self::resolve_document(
            Some(path.to_path_buf()),
            &document,
            CliOverrides::default(),
            &|_| None,
        )?;
        resolved.config.validate()?;
        Ok(resolved)
    }

    /// Resolve configuration using an injected environment lookup.
    ///
    /// This keeps precedence tests deterministic without mutating process-global
    /// environment variables.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{CliOverrides, Config, Profile};
    ///
    /// let resolved = Config::resolve_with_env(None, CliOverrides::default(), &|key| {
    ///     (key == "FRANKEN_NODE_PROFILE").then(|| "strict".to_string())
    /// })
    /// .expect("resolve config");
    ///
    /// assert_eq!(resolved.selected_profile, Profile::Strict);
    /// assert_eq!(resolved.config.profile, Profile::Strict);
    /// ```
    pub fn resolve_with_env(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ResolvedConfig, ConfigError> {
        let resolved =
            Self::resolve_without_validation_with_env(explicit_path, cli_overrides, env_lookup)?;
        resolved.config.validate()?;
        Ok(resolved)
    }

    /// Resolve configuration through the file/profile/env merge pipeline WITHOUT
    /// running [`Config::validate`]. Callers that intend to subsequently mutate
    /// the resolved config (for example, [`Config::resolve_with_bootstrap_env`]
    /// synthesizing first-run security defaults during `franken-node init`) use
    /// this entry point and are responsible for invoking `validate()` themselves
    /// once the config is in its final shape.
    pub fn resolve_without_validation_with_env(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ResolvedConfig, ConfigError> {
        Self::resolve_from_file(explicit_path, cli_overrides, env_lookup, None)
    }

    fn resolve_from_file(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
        reader: Option<&mut RunConfigReader>,
    ) -> Result<ResolvedConfig, ConfigError> {
        let source_path = if let Some(path) = explicit_path {
            Some(path.to_path_buf())
        } else {
            default_candidates().into_iter().find(|path| path.exists())
        };

        let owned;
        let document = match (source_path.as_deref(), reader) {
            (Some(path), Some(reader)) => reader.read(path)?,
            (path, _) => {
                owned = path
                    .map(ConfigDocument::load)
                    .transpose()?
                    .unwrap_or_default();
                &owned
            }
        };

        Self::resolve_document(source_path, document, cli_overrides, env_lookup)
    }

    fn resolve_document(
        source_path: Option<PathBuf>,
        document: &ConfigDocument,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ResolvedConfig, ConfigError> {
        let mut decisions = vec![MergeDecision::new(
            MergeStage::Default,
            "profile",
            Profile::Balanced.to_string(),
        )];

        let mut selected_profile = Profile::Balanced;
        if let Some(profile) = document.profile {
            selected_profile = profile;
            push_bounded(
                &mut decisions,
                MergeDecision::new(MergeStage::File, "profile", profile.to_string()),
                DEFAULT_MAX_MERGE_DECISIONS,
            );
        }

        if let Some(raw_profile) = env_lookup("FRANKEN_NODE_PROFILE") {
            let parsed =
                raw_profile
                    .parse::<Profile>()
                    .map_err(|_| ConfigError::EnvParseFailed {
                        key: "FRANKEN_NODE_PROFILE".to_string(),
                        value: raw_profile.clone(),
                        reason: "expected strict, balanced, or legacy-risky".to_string(),
                    })?;
            selected_profile = parsed;
            push_bounded(
                &mut decisions,
                MergeDecision::new(MergeStage::Env, "profile", parsed.to_string()),
                DEFAULT_MAX_MERGE_DECISIONS,
            );
        }

        if let Some(profile) = cli_overrides.profile {
            selected_profile = profile;
            push_bounded(
                &mut decisions,
                MergeDecision::new(MergeStage::Cli, "profile", profile.to_string()),
                DEFAULT_MAX_MERGE_DECISIONS,
            );
        }

        let mut config = Self::for_profile(selected_profile);

        config.apply_overrides(&document.base, MergeStage::File, &mut decisions);

        if let Some(profile_block) = document.profile_block(selected_profile) {
            config.apply_overrides(profile_block, MergeStage::Profile, &mut decisions);
        }
        config.apply_env_overrides(env_lookup, &mut decisions)?;

        Ok(ResolvedConfig {
            config,
            selected_profile,
            source_path,
            decisions,
        })
    }

    /// Resolve configuration for first-run bootstrap flows (specifically
    /// `franken-node init`).
    ///
    /// Behaves identically to [`Config::resolve`] except that two specific
    /// fail-closed security boundaries — `trust.registry_signing_key` and
    /// `security.authorized_api_keys` — are auto-populated with freshly
    /// generated values when (and only when) they are absent from the merged
    /// configuration. The returned [`BootstrapSynthesis`] records exactly what
    /// was synthesized so the init report can surface it to the operator (the
    /// generated registry signing key appears in plain text inside the written
    /// `franken_node.toml`; the operator must protect that file like a private
    /// key).
    ///
    /// All other validation failures bubble up unchanged: synthesis fires only
    /// for the missing-required-defaults case, never as a catch-all "validation
    /// off" switch.
    pub fn resolve_with_bootstrap(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
    ) -> Result<(ResolvedConfig, BootstrapSynthesis), ConfigError> {
        Self::resolve_with_bootstrap_env(explicit_path, cli_overrides, &|key| {
            std::env::var(key).ok()
        })
    }

    /// Environment-injectable variant of [`Config::resolve_with_bootstrap`].
    pub fn resolve_with_bootstrap_env(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<(ResolvedConfig, BootstrapSynthesis), ConfigError> {
        let mut resolved =
            Self::resolve_without_validation_with_env(explicit_path, cli_overrides, env_lookup)?;
        let synthesis = resolved.config.synthesize_init_security_defaults();
        resolved.config.validate()?;
        Ok((resolved, synthesis))
    }

    /// Validate only the `[fleet]` settings consumed by file-transport CLI
    /// surfaces (`fleet status` / `reconcile` / `release` / `agent`).
    ///
    /// These commands never load the trust-card registry or its HMAC key, so
    /// the global fail-closed boundaries (`trust.registry_signing_key`,
    /// `security.authorized_api_keys`) must not gate them; see
    /// [`Config::resolve_for_fleet`].
    pub fn validate_fleet(&self) -> Result<(), ConfigError> {
        if self.fleet.convergence_timeout_seconds == 0 {
            return Err(ConfigError::ValidationFailed(
                "fleet.convergence_timeout_seconds must be > 0".to_string(),
            ));
        }
        if let Some(state_dir) = &self.fleet.state_dir
            && state_dir.as_os_str().is_empty()
        {
            return Err(ConfigError::ValidationFailed(
                "fleet.state_dir must be non-empty when configured".to_string(),
            ));
        }
        if let Some(node_id) = &self.fleet.node_id {
            crate::control_plane::fleet_transport::validate_node_id(node_id).map_err(|err| {
                ConfigError::ValidationFailed(format!("fleet.node_id is invalid: {err}"))
            })?;
        }
        if let Some(poll_interval_seconds) = self.fleet.poll_interval_seconds
            && poll_interval_seconds == 0
        {
            return Err(ConfigError::ValidationFailed(
                "fleet.poll_interval_seconds must be > 0".to_string(),
            ));
        }
        Ok(())
    }

    /// Resolve configuration for file-transport fleet CLI surfaces.
    ///
    /// Fleet transport commands consume only `[fleet]` settings; they never
    /// touch the trust-card registry or its HMAC key. Running full
    /// [`Config::validate`] there aborts every `fleet` command in a workspace
    /// that has not yet run `franken-node init`, with a misleading
    /// `trust.registry_signing_key must be configured` error for an unrelated
    /// boundary (bd-ph79w). This resolver applies only [`Config::validate_fleet`]
    /// and leaves the global fail-closed boundaries to the surfaces that
    /// actually consume them.
    pub fn resolve_for_fleet(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
    ) -> Result<ResolvedConfig, ConfigError> {
        Self::resolve_for_fleet_env(explicit_path, cli_overrides, &|key| std::env::var(key).ok())
    }

    /// Environment-injectable variant of [`Config::resolve_for_fleet`].
    pub fn resolve_for_fleet_env(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ResolvedConfig, ConfigError> {
        let resolved =
            Self::resolve_without_validation_with_env(explicit_path, cli_overrides, env_lookup)?;
        resolved.config.validate_fleet()?;
        Ok(resolved)
    }

    /// Resolve migration policy without requiring unrelated registry or API
    /// credentials before a project can be assessed. This uses the ordinary
    /// file/profile/environment precedence and validates every migration
    /// threshold. It does not authorize guest execution: each measured native
    /// process still resolves and enforces its own runtime configuration.
    pub fn resolve_for_migration(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
    ) -> Result<ResolvedConfig, ConfigError> {
        Self::resolve_for_migration_env(explicit_path, cli_overrides, &|key| {
            std::env::var(key).ok()
        })
    }

    /// Environment-injectable variant of [`Config::resolve_for_migration`].
    pub fn resolve_for_migration_env(
        explicit_path: Option<&Path>,
        cli_overrides: CliOverrides,
        env_lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ResolvedConfig, ConfigError> {
        let resolved =
            Self::resolve_without_validation_with_env(explicit_path, cli_overrides, env_lookup)?;
        resolved.config.validate_migration()?;
        Ok(resolved)
    }

    fn validate_migration(&self) -> Result<(), ConfigError> {
        validate_opt_score(
            "migration.verification_threshold",
            self.migration.verification_threshold,
        )?;
        validate_opt_score(
            "migration.confidence_level",
            self.migration.confidence_level,
        )?;
        validate_opt_score(
            "migration.determinism_rate",
            self.migration.determinism_rate,
        )
    }

    /// Synthesize fresh fail-closed security defaults for first-run bootstrap.
    ///
    /// - If `trust.registry_signing_key` is absent, generate a fresh 32-byte
    ///   random key (the minimum length [`validate_registry_signing_key`]
    ///   accepts) and store it base64-encoded.
    /// - If `security.authorized_api_keys` is empty, generate a single fresh
    ///   API key (a 32-character lowercase hex string derived from 16 random
    ///   bytes) and insert it.
    ///
    /// Returns a [`BootstrapSynthesis`] describing exactly what was synthesized.
    /// Idempotent on an already-configured `Config`: calling it on a config
    /// that already has both fields populated is a no-op.
    pub fn synthesize_init_security_defaults(&mut self) -> BootstrapSynthesis {
        use rand::RngCore;

        let mut synthesis = BootstrapSynthesis::default();
        let mut rng = rand::thread_rng();

        if self.trust.registry_signing_key.is_none() {
            let mut key_bytes = [0u8; MIN_REGISTRY_SIGNING_KEY_BYTES];
            rng.fill_bytes(&mut key_bytes);
            let encoded = base64::engine::general_purpose::STANDARD.encode(key_bytes);
            self.trust.registry_signing_key = Some(encoded);
            synthesis.registry_signing_key_generated = true;
        }

        if self.security.authorized_api_keys.is_empty() {
            let mut id_bytes = [0u8; 16];
            rng.fill_bytes(&mut id_bytes);
            let api_key = format!("fnode-bootstrap-{}", hex::encode(id_bytes));
            self.security.authorized_api_keys.insert(api_key.clone());
            synthesis.authorized_api_keys_generated.push(api_key);
        }

        synthesis
    }

    /// Serialize this configuration to TOML.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{Config, Profile};
    ///
    /// let toml = Config::for_profile(Profile::Strict)
    ///     .to_toml()
    ///     .expect("serialize config");
    /// assert!(toml.contains("profile = \"strict\""));
    /// ```
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(ConfigError::SerializeFailed)
    }

    /// Return the signed subject required for a child-process-spawn opt-in.
    ///
    /// The token subject and signature are blanked before serialization so the
    /// subject does not recursively depend on itself. The rest of the opt-in
    /// block remains in the digest, including the backend, binary path, token
    /// identity, TTL, and justification. The verifier trust root lives outside
    /// project configuration in the operator-owned keyring.
    pub fn child_process_spawn_policy_subject(&self) -> Result<String, ConfigError> {
        let mut policy = self.clone();
        if let Some(opt_in) = policy.security.child_process_spawn.as_mut() {
            opt_in.token.subject.clear();
            opt_in.token.signature.clear();
        }
        let canonical_policy = policy.to_toml()?;
        let mut hasher = Sha256::new();
        hasher.update(b"franken-node/process-spawn-policy/v1\0");
        hasher.update(canonical_policy.as_bytes());
        Ok(format!(
            "franken-node/process-spawn/v1:{}",
            hex::encode(hasher.finalize())
        ))
    }

    /// Build an idempotency dedupe store from the resolved remote settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::Config;
    ///
    /// let config = Config::default();
    /// let store = config.idempotency_dedupe_store();
    /// let _ = store;
    /// ```
    #[cfg(feature = "remote-ops")]
    #[must_use]
    pub fn idempotency_dedupe_store(
        &self,
    ) -> crate::remote::idempotency_store::IdempotencyDedupeStore {
        crate::remote::idempotency_store::IdempotencyDedupeStore::from_remote_config(&self.remote)
    }

    /// Build a degraded-mode policy seeded from the resolved security settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::Config;
    ///
    /// let policy = Config::default().degraded_mode_policy("maintenance");
    /// assert_eq!(policy.mode_name, "maintenance");
    /// ```
    #[must_use]
    pub fn degraded_mode_policy(
        &self,
        mode_name: impl Into<String>,
    ) -> crate::security::degraded_mode_policy::DegradedModePolicy {
        crate::security::degraded_mode_policy::DegradedModePolicy::with_security_defaults(
            mode_name,
            &self.security,
        )
    }

    /// Build a compatibility gate evaluator from the resolved compatibility settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::Config;
    /// use frankenengine_node::policy::compat_gates::ShimRegistry;
    ///
    /// let evaluator = Config::default().compat_gate_evaluator(ShimRegistry::new());
    /// let _ = evaluator;
    /// ```
    #[cfg(feature = "control-plane")]
    #[must_use]
    pub fn compat_gate_evaluator(
        &self,
        registry: crate::policy::compat_gates::ShimRegistry,
    ) -> crate::policy::compat_gates::CompatGateEvaluator {
        crate::policy::compat_gates::CompatGateEvaluator::from_compatibility_config(
            registry,
            &self.compatibility,
        )
    }

    /// Build a compatibility gate engine from the resolved compatibility settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::Config;
    ///
    /// let engine = Config::default().compatibility_gate_engine(vec![7; 32]);
    /// assert!(engine.divergence_receipts.is_empty());
    /// ```
    #[cfg(feature = "control-plane")]
    #[must_use]
    pub fn compatibility_gate_engine(
        &self,
        signing_key: Vec<u8>,
    ) -> crate::policy::compatibility_gate::GateEngine {
        crate::policy::compatibility_gate::GateEngine::from_compatibility_config(
            signing_key,
            &self.compatibility,
        )
    }

    /// Build a verifier economy registry from the resolved replay settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::Config;
    ///
    /// let registry = Config::default().verifier_economy_registry();
    /// let _ = registry;
    /// ```
    #[cfg(feature = "verifier-tools")]
    #[must_use]
    pub fn verifier_economy_registry(&self) -> crate::verifier_economy::VerifierEconomyRegistry {
        crate::verifier_economy::VerifierEconomyRegistry::from_replay_config(&self.replay)
    }

    fn apply_overrides(
        &mut self,
        overrides: &ConfigOverrides,
        stage: MergeStage,
        decisions: &mut Vec<MergeDecision>,
    ) {
        #[allow(non_snake_case)]
        let mut MAX_MERGE_DECISIONS = self.security.max_merge_decisions;

        if let Some(section) = &overrides.security
            && let Some(value) = section.max_merge_decisions
        {
            self.security.max_merge_decisions = value;
            MAX_MERGE_DECISIONS = value;
            push_bounded(
                decisions,
                MergeDecision::new(stage.clone(), "security.max_merge_decisions", value),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(section) = &overrides.compatibility {
            if let Some(value) = section.mode {
                self.compatibility.mode = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "compatibility.mode", value.to_string()),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.emit_divergence_receipts {
                self.compatibility.emit_divergence_receipts = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "compatibility.emit_divergence_receipts",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.default_receipt_ttl_secs {
                self.compatibility.default_receipt_ttl_secs = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "compatibility.default_receipt_ttl_secs",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.gate_ttl_secs {
                self.compatibility.gate_ttl_secs = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "compatibility.gate_ttl_secs", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.migration {
            if let Some(value) = section.autofix {
                self.migration.autofix = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "migration.autofix", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.require_lockstep_validation {
                self.migration.require_lockstep_validation = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "migration.require_lockstep_validation",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.verification_threshold {
                self.migration.verification_threshold = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "migration.verification_threshold", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.confidence_level {
                self.migration.confidence_level = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "migration.confidence_level", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.determinism_rate {
                self.migration.determinism_rate = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "migration.determinism_rate", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.trust {
            if let Some(value) = section.risky_requires_fresh_revocation {
                self.trust.risky_requires_fresh_revocation = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "trust.risky_requires_fresh_revocation",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.dangerous_requires_fresh_revocation {
                self.trust.dangerous_requires_fresh_revocation = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "trust.dangerous_requires_fresh_revocation",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.quarantine_on_high_risk {
                self.trust.quarantine_on_high_risk = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.quarantine_on_high_risk", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.card_cache_ttl_secs {
                self.trust.card_cache_ttl_secs = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.card_cache_ttl_secs", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.freshness_window_secs {
                self.trust.freshness_window_secs = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.freshness_window_secs", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.min_trust_score {
                self.trust.min_trust_score = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.min_trust_score", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.decay_factor {
                self.trust.decay_factor = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.decay_factor", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.registry_signing_key {
                self.trust.registry_signing_key = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "trust.registry_signing_key", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.replay {
            if let Some(value) = section.persist_high_severity {
                self.replay.persist_high_severity = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "replay.persist_high_severity", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.bundle_version {
                self.replay.bundle_version = value.clone();
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "replay.bundle_version", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_replay_capsule_freshness_secs {
                self.replay.max_replay_capsule_freshness_secs = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "replay.max_replay_capsule_freshness_secs",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.capsule_freshness_secs {
                self.replay.capsule_freshness_secs = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "replay.capsule_freshness_secs", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.registry {
            if let Some(value) = section.require_signatures {
                self.registry.require_signatures = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "registry.require_signatures", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.require_provenance {
                self.registry.require_provenance = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "registry.require_provenance", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.minimum_assurance_level {
                self.registry.minimum_assurance_level = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "registry.minimum_assurance_level", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.builder_identity {
                self.registry.builder_identity = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "registry.builder_identity", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.fleet {
            if let Some(value) = &section.state_dir {
                self.fleet.state_dir = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.state_dir", value.display()),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.node_id {
                self.fleet.node_id = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.node_id", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.poll_interval_seconds {
                self.fleet.poll_interval_seconds = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.poll_interval_seconds", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.convergence_timeout_seconds {
                self.fleet.convergence_timeout_seconds = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.convergence_timeout_seconds", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.barrier_timeout_ms {
                self.fleet.barrier_timeout_ms = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.barrier_timeout_ms", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.allow_degraded_file_transport {
                self.fleet.allow_degraded_file_transport = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.allow_degraded_file_transport", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.control_plane_url {
                self.fleet.control_plane_url = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "fleet.control_plane_url", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.control_plane_token_path {
                self.fleet.control_plane_token_path = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "fleet.control_plane_token_path",
                        value.display(),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.observability {
            if let Some(value) = &section.namespace {
                self.observability.namespace = value.clone();
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "observability.namespace", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.emit_structured_audit_events {
                self.observability.emit_structured_audit_events = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "observability.emit_structured_audit_events",
                        value,
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_receipts {
                self.observability.max_receipts = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "observability.max_receipts", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.remote
            && let Some(value) = section.idempotency_ttl_secs
        {
            self.remote.idempotency_ttl_secs = value;
            push_bounded(
                decisions,
                MergeDecision::new(stage.clone(), "remote.idempotency_ttl_secs", value),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(section) = &overrides.security
            && let Some(value) = section.max_degraded_duration_secs
        {
            self.security.max_degraded_duration_secs = value;
            push_bounded(
                decisions,
                MergeDecision::new(stage.clone(), "security.max_degraded_duration_secs", value),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(section) = &overrides.security
            && let Some(value) = &section.decision_receipt_signing_key_path
        {
            self.security.decision_receipt_signing_key_path = Some(value.clone());
            push_bounded(
                decisions,
                MergeDecision::new(
                    stage.clone(),
                    "security.decision_receipt_signing_key_path",
                    value.display(),
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(section) = &overrides.security
            && let Some(value) = &section.authorized_api_keys
        {
            self.security.authorized_api_keys = value.clone();
            push_bounded(
                decisions,
                MergeDecision::new(
                    stage.clone(),
                    "security.authorized_api_keys",
                    format!("[{} keys configured]", value.len()),
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(section) = &overrides.security
            && let Some(value) = &section.network_policy
        {
            self.security.network_policy = value.clone();
            push_bounded(
                decisions,
                MergeDecision::new(
                    stage.clone(),
                    "security.network_policy",
                    format!(
                        "ssrf_enforcement={:?} allowlist_len={}",
                        value.ssrf_enforcement,
                        value.allowlist.len()
                    ),
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(section) = &overrides.security
            && let Some(value) = &section.child_process_spawn
        {
            self.security.child_process_spawn = Some(value.clone());
            push_bounded(
                decisions,
                MergeDecision::new(
                    stage.clone(),
                    "security.child_process_spawn",
                    format!(
                        "token_id={} backend={:?} binary_path={}",
                        value.token.token_id,
                        value.backend,
                        value.binary_path.display()
                    ),
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(section) = &overrides.security
            && let Some(value) = &section.ifc
        {
            self.security.ifc = value.clone();
            push_bounded(
                decisions,
                MergeDecision::new(
                    stage.clone(),
                    "security.ifc",
                    format!("declassify_rules={}", value.declassify.len()),
                ),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(section) = &overrides.engine
            && let Some(value) = &section.binary_path
        {
            self.engine.binary_path = Some(value.clone());
            push_bounded(
                decisions,
                MergeDecision::new(stage.clone(), "engine.binary_path", value.display()),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(section) = &overrides.runtime {
            if let Some(value) = section.preferred {
                self.runtime.preferred = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.preferred", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.remote_max_in_flight {
                self.runtime.remote_max_in_flight = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.remote_max_in_flight", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.bulkhead_retry_after_ms {
                self.runtime.bulkhead_retry_after_ms = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.bulkhead_retry_after_ms", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(lanes) = &section.lanes {
                for (lane_name, lane_overrides) in lanes {
                    if let Some(target) = self.runtime.lanes.get_mut(lane_name) {
                        if let Some(value) = lane_overrides.max_concurrent {
                            target.max_concurrent = value;
                            push_bounded(
                                decisions,
                                MergeDecision::new(
                                    stage.clone(),
                                    format!("runtime.lanes.{lane_name}.max_concurrent").as_str(),
                                    value,
                                ),
                                MAX_MERGE_DECISIONS,
                            );
                        }
                        if let Some(value) = lane_overrides.priority_weight {
                            target.priority_weight = value;
                            push_bounded(
                                decisions,
                                MergeDecision::new(
                                    stage.clone(),
                                    format!("runtime.lanes.{lane_name}.priority_weight").as_str(),
                                    value,
                                ),
                                MAX_MERGE_DECISIONS,
                            );
                        }
                        if let Some(value) = lane_overrides.queue_limit {
                            target.queue_limit = value;
                            push_bounded(
                                decisions,
                                MergeDecision::new(
                                    stage.clone(),
                                    format!("runtime.lanes.{lane_name}.queue_limit").as_str(),
                                    value,
                                ),
                                MAX_MERGE_DECISIONS,
                            );
                        }
                        if let Some(value) = lane_overrides.enqueue_timeout_ms {
                            target.enqueue_timeout_ms = value;
                            push_bounded(
                                decisions,
                                MergeDecision::new(
                                    stage.clone(),
                                    format!("runtime.lanes.{lane_name}.enqueue_timeout_ms")
                                        .as_str(),
                                    value,
                                ),
                                MAX_MERGE_DECISIONS,
                            );
                        }
                        if let Some(value) = lane_overrides.overflow_policy {
                            target.overflow_policy = value;
                            push_bounded(
                                decisions,
                                MergeDecision::new(
                                    stage.clone(),
                                    format!("runtime.lanes.{lane_name}.overflow_policy").as_str(),
                                    value.to_string(),
                                ),
                                MAX_MERGE_DECISIONS,
                            );
                        }
                    }
                }
            }
            if let Some(value) = section.drain_timeout_ms {
                self.runtime.drain_timeout_ms = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.drain_timeout_ms", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.allow_process_shape {
                self.runtime.allow_process_shape = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.allow_process_shape", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.capture_replay {
                self.runtime.capture_replay = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.capture_replay", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.frozen_modules {
                self.runtime.frozen_modules = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.frozen_modules", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.frozen_module_symlinks {
                self.runtime.frozen_module_symlinks = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.frozen_module_symlinks", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.frozen_module_graph_hash {
                self.runtime.frozen_module_graph_hash = Some(value.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.frozen_module_graph_hash", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.module_conditions {
                self.runtime.module_conditions.clone_from(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "runtime.module_conditions",
                        serde_json::to_string(value).expect("condition strings serialize"),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.environment_allowlist {
                self.runtime.environment_allowlist.clone_from(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "runtime.environment_allowlist",
                        value.iter().cloned().collect::<Vec<_>>().join(","),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.filesystem_write_roots {
                self.runtime.filesystem_write_roots.clone_from(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "runtime.filesystem_write_roots",
                        serde_json::to_string(value).expect("write-root strings serialize"),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = &section.filesystem_write_files {
                self.runtime.filesystem_write_files.clone_from(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        stage.clone(),
                        "runtime.filesystem_write_files",
                        serde_json::to_string(value).expect("output file names serialize"),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_instructions {
                self.runtime.max_instructions = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_instructions", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_registers {
                self.runtime.max_registers = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_registers", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_call_depth {
                self.runtime.max_call_depth = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_call_depth", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_heap_objects {
                self.runtime.max_heap_objects = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_heap_objects", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_total_memory_bytes {
                self.runtime.max_total_memory_bytes = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_total_memory_bytes", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_console_entries {
                self.runtime.max_console_entries = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_console_entries", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_parse_source_bytes {
                self.runtime.max_parse_source_bytes = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_parse_source_bytes", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_parse_tokens {
                self.runtime.max_parse_tokens = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.max_parse_tokens", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.wall_clock_mode {
                self.runtime.wall_clock_mode = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.wall_clock_mode", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.clock_epoch_ms {
                self.runtime.clock_epoch_ms = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "runtime.clock_epoch_ms", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.thresholds {
            if let Some(value) = section.max_failure_rate {
                self.thresholds.max_failure_rate = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "thresholds.max_failure_rate", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.min_quality_score {
                self.thresholds.min_quality_score = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "thresholds.min_quality_score", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_variance_pct {
                self.thresholds.max_variance_pct = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "thresholds.max_variance_pct", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.regression_threshold_pct {
                self.thresholds.regression_threshold_pct = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "thresholds.regression_threshold_pct", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.min_resilience_score {
                self.thresholds.min_resilience_score = Some(value);
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "thresholds.min_resilience_score", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.benchmark {
            if let Some(value) = &section.summary_path {
                self.benchmark.summary_path = value.clone();
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "benchmark.summary_path", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.min_aggregate_score {
                self.benchmark.min_aggregate_score = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "benchmark.min_aggregate_score", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_latency_ms {
                self.benchmark.max_latency_ms = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "benchmark.max_latency_ms", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.min_throughput_ops {
                self.benchmark.min_throughput_ops = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "benchmark.min_throughput_ops", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(section) = &overrides.verifier {
            if let Some(value) = section.max_claims_per_request {
                self.verifier.max_claims_per_request = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "verifier.max_claims_per_request", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_capsule_count {
                self.verifier.max_capsule_count = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "verifier.max_capsule_count", value),
                    MAX_MERGE_DECISIONS,
                );
            }
            if let Some(value) = section.max_chain_depth {
                self.verifier.max_chain_depth = value;
                push_bounded(
                    decisions,
                    MergeDecision::new(stage.clone(), "verifier.max_chain_depth", value),
                    MAX_MERGE_DECISIONS,
                );
            }
        }
    }

    fn apply_env_overrides(
        &mut self,
        env_lookup: &impl Fn(&str) -> Option<String>,
        decisions: &mut Vec<MergeDecision>,
    ) -> Result<(), ConfigError> {
        #[allow(non_snake_case)]
        let mut MAX_MERGE_DECISIONS = self.security.max_merge_decisions;

        if let Some(raw) = env_lookup("FRANKEN_NODE_SECURITY_MAX_MERGE_DECISIONS") {
            let parsed = parse_env_usize("FRANKEN_NODE_SECURITY_MAX_MERGE_DECISIONS", &raw)?;
            self.security.max_merge_decisions = parsed;
            MAX_MERGE_DECISIONS = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "security.max_merge_decisions", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        apply_env_field_bool(
            "FRANKEN_NODE_COMPATIBILITY_EMIT_DIVERGENCE_RECEIPTS",
            env_lookup,
            &mut self.compatibility.emit_divergence_receipts,
            "compatibility.emit_divergence_receipts",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;

        if let Some(raw) = env_lookup("FRANKEN_NODE_COMPATIBILITY_MODE") {
            let parsed =
                raw.parse::<CompatibilityMode>()
                    .map_err(|_| ConfigError::EnvParseFailed {
                        key: "FRANKEN_NODE_COMPATIBILITY_MODE".to_string(),
                        value: raw.clone(),
                        reason: "expected strict, balanced, or legacy-risky".to_string(),
                    })?;
            self.compatibility.mode = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "compatibility.mode", parsed.to_string()),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_COMPATIBILITY_DEFAULT_RECEIPT_TTL_SECS") {
            let parsed =
                parse_env_u64("FRANKEN_NODE_COMPATIBILITY_DEFAULT_RECEIPT_TTL_SECS", &raw)?;
            self.compatibility.default_receipt_ttl_secs = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(
                    MergeStage::Env,
                    "compatibility.default_receipt_ttl_secs",
                    parsed,
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_COMPATIBILITY_GATE_TTL_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_COMPATIBILITY_GATE_TTL_SECS", &raw)?;
            self.compatibility.gate_ttl_secs = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "compatibility.gate_ttl_secs", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        apply_env_field_bool(
            "FRANKEN_NODE_MIGRATION_AUTOFIX",
            env_lookup,
            &mut self.migration.autofix,
            "migration.autofix",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_bool(
            "FRANKEN_NODE_MIGRATION_REQUIRE_LOCKSTEP_VALIDATION",
            env_lookup,
            &mut self.migration.require_lockstep_validation,
            "migration.require_lockstep_validation",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_MIGRATION_VERIFICATION_THRESHOLD",
            env_lookup,
            &mut self.migration.verification_threshold,
            "migration.verification_threshold",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_MIGRATION_CONFIDENCE_LEVEL",
            env_lookup,
            &mut self.migration.confidence_level,
            "migration.confidence_level",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_MIGRATION_DETERMINISM_RATE",
            env_lookup,
            &mut self.migration.determinism_rate,
            "migration.determinism_rate",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;

        apply_env_field_bool(
            "FRANKEN_NODE_TRUST_RISKY_REQUIRES_FRESH_REVOCATION",
            env_lookup,
            &mut self.trust.risky_requires_fresh_revocation,
            "trust.risky_requires_fresh_revocation",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_bool(
            "FRANKEN_NODE_TRUST_DANGEROUS_REQUIRES_FRESH_REVOCATION",
            env_lookup,
            &mut self.trust.dangerous_requires_fresh_revocation,
            "trust.dangerous_requires_fresh_revocation",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_bool(
            "FRANKEN_NODE_TRUST_QUARANTINE_ON_HIGH_RISK",
            env_lookup,
            &mut self.trust.quarantine_on_high_risk,
            "trust.quarantine_on_high_risk",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        if let Some(raw) = env_lookup("FRANKEN_NODE_TRUST_CARD_CACHE_TTL_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_TRUST_CARD_CACHE_TTL_SECS", &raw)?;
            self.trust.card_cache_ttl_secs = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "trust.card_cache_ttl_secs", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_TRUST_FRESHNESS_WINDOW_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_TRUST_FRESHNESS_WINDOW_SECS", &raw)?;
            self.trust.freshness_window_secs = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "trust.freshness_window_secs", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        apply_env_field_opt_f64(
            "FRANKEN_NODE_TRUST_MIN_TRUST_SCORE",
            env_lookup,
            &mut self.trust.min_trust_score,
            "trust.min_trust_score",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_TRUST_DECAY_FACTOR",
            env_lookup,
            &mut self.trust.decay_factor,
            "trust.decay_factor",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        if let Some(value) = env_lookup("FRANKEN_NODE_TRUST_REGISTRY_SIGNING_KEY") {
            self.trust.registry_signing_key = Some(value.clone());
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "trust.registry_signing_key", value),
                MAX_MERGE_DECISIONS,
            );
        }

        apply_env_field_bool(
            "FRANKEN_NODE_REPLAY_PERSIST_HIGH_SEVERITY",
            env_lookup,
            &mut self.replay.persist_high_severity,
            "replay.persist_high_severity",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        if let Some(value) = env_lookup("FRANKEN_NODE_REPLAY_BUNDLE_VERSION") {
            self.replay.bundle_version = value.clone();
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "replay.bundle_version", value),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_REPLAY_MAX_REPLAY_CAPSULE_FRESHNESS_SECS") {
            let parsed = parse_env_u64(
                "FRANKEN_NODE_REPLAY_MAX_REPLAY_CAPSULE_FRESHNESS_SECS",
                &raw,
            )?;
            self.replay.max_replay_capsule_freshness_secs = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(
                    MergeStage::Env,
                    "replay.max_replay_capsule_freshness_secs",
                    parsed,
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_REPLAY_CAPSULE_FRESHNESS_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_REPLAY_CAPSULE_FRESHNESS_SECS", &raw)?;
            self.replay.capsule_freshness_secs = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "replay.capsule_freshness_secs", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        apply_env_field_bool(
            "FRANKEN_NODE_REGISTRY_REQUIRE_SIGNATURES",
            env_lookup,
            &mut self.registry.require_signatures,
            "registry.require_signatures",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_bool(
            "FRANKEN_NODE_REGISTRY_REQUIRE_PROVENANCE",
            env_lookup,
            &mut self.registry.require_provenance,
            "registry.require_provenance",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;

        if let Some(raw) = env_lookup("FRANKEN_NODE_REGISTRY_MINIMUM_ASSURANCE_LEVEL") {
            let parsed = parse_env_u8("FRANKEN_NODE_REGISTRY_MINIMUM_ASSURANCE_LEVEL", &raw)?;
            self.registry.minimum_assurance_level = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "registry.minimum_assurance_level", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(value) = env_lookup("FRANKEN_NODE_BUILDER_ID") {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_BUILDER_ID".to_string(),
                    value,
                    reason: "value must be non-empty when set".to_string(),
                });
            }
            self.registry.builder_identity = Some(trimmed.to_string());
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "registry.builder_identity", trimmed),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_STATE_DIR") {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_FLEET_STATE_DIR".to_string(),
                    value: raw,
                    reason: "path must not be empty".to_string(),
                });
            }
            let parsed = PathBuf::from(trimmed);
            self.fleet.state_dir = Some(parsed.clone());
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.state_dir", parsed.display()),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_NODE_ID") {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_FLEET_NODE_ID".to_string(),
                    value: raw,
                    reason: "node id must not be empty".to_string(),
                });
            }
            self.fleet.node_id = Some(trimmed.to_string());
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.node_id", trimmed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_POLL_INTERVAL_SECONDS") {
            let parsed = parse_env_u64("FRANKEN_NODE_FLEET_POLL_INTERVAL_SECONDS", &raw)?;
            self.fleet.poll_interval_seconds = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.poll_interval_seconds", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS") {
            let parsed = parse_env_u64("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", &raw)?;
            self.fleet.convergence_timeout_seconds = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.convergence_timeout_seconds", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_BARRIER_TIMEOUT_MS") {
            let parsed = parse_env_u64("FRANKEN_NODE_FLEET_BARRIER_TIMEOUT_MS", &raw)?;
            self.fleet.barrier_timeout_ms = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.barrier_timeout_ms", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL") {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_FLEET_CONTROL_PLANE_URL".to_string(),
                    value: raw,
                    reason: "control-plane URL must not be empty".to_string(),
                });
            }
            self.fleet.control_plane_url = Some(trimmed.to_string());
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "fleet.control_plane_url", trimmed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH") {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH".to_string(),
                    value: raw,
                    reason: "token path must not be empty".to_string(),
                });
            }
            let parsed = PathBuf::from(trimmed);
            self.fleet.control_plane_token_path = Some(parsed.clone());
            push_bounded(
                decisions,
                MergeDecision::new(
                    MergeStage::Env,
                    "fleet.control_plane_token_path",
                    parsed.display(),
                ),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(value) = env_lookup("FRANKEN_NODE_OBSERVABILITY_NAMESPACE") {
            self.observability.namespace = value.clone();
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "observability.namespace", value),
                MAX_MERGE_DECISIONS,
            );
        }
        apply_env_field_bool(
            "FRANKEN_NODE_OBSERVABILITY_EMIT_STRUCTURED_AUDIT_EVENTS",
            env_lookup,
            &mut self.observability.emit_structured_audit_events,
            "observability.emit_structured_audit_events",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        if let Some(raw) = env_lookup("FRANKEN_NODE_OBSERVABILITY_MAX_RECEIPTS") {
            let parsed = parse_env_usize("FRANKEN_NODE_OBSERVABILITY_MAX_RECEIPTS", &raw)?;
            self.observability.max_receipts = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "observability.max_receipts", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_REMOTE_IDEMPOTENCY_TTL_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_REMOTE_IDEMPOTENCY_TTL_SECS", &raw)?;
            self.remote.idempotency_ttl_secs = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "remote.idempotency_ttl_secs", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_SECURITY_MAX_DEGRADED_DURATION_SECS") {
            let parsed = parse_env_u64("FRANKEN_NODE_SECURITY_MAX_DEGRADED_DURATION_SECS", &raw)?;
            self.security.max_degraded_duration_secs = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(
                    MergeStage::Env,
                    "security.max_degraded_duration_secs",
                    parsed,
                ),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(value) = env_lookup("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                let path = PathBuf::from(trimmed);
                self.security.decision_receipt_signing_key_path = Some(path.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(
                        MergeStage::Env,
                        "security.decision_receipt_signing_key_path",
                        path.display(),
                    ),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(value) = env_lookup("FRANKEN_NODE_ENGINE_BINARY_PATH") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                let path = PathBuf::from(trimmed);
                self.engine.binary_path = Some(path.clone());
                push_bounded(
                    decisions,
                    MergeDecision::new(MergeStage::Env, "engine.binary_path", path.display()),
                    MAX_MERGE_DECISIONS,
                );
            }
        }

        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_REMOTE_MAX_IN_FLIGHT") {
            let parsed = parse_env_usize("FRANKEN_NODE_RUNTIME_REMOTE_MAX_IN_FLIGHT", &raw)?;
            self.runtime.remote_max_in_flight = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.remote_max_in_flight", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_BULKHEAD_RETRY_AFTER_MS") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_BULKHEAD_RETRY_AFTER_MS", &raw)?;
            self.runtime.bulkhead_retry_after_ms = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.bulkhead_retry_after_ms", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_PREFERRED") {
            let parsed =
                raw.parse::<PreferredRuntime>()
                    .map_err(|_| ConfigError::EnvParseFailed {
                        key: "FRANKEN_NODE_RUNTIME_PREFERRED".to_string(),
                        value: raw.clone(),
                        reason: "expected auto, node, bun, or franken-engine".to_string(),
                    })?;
            self.runtime.preferred = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.preferred", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_DRAIN_TIMEOUT_MS") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_DRAIN_TIMEOUT_MS", &raw)?;
            self.runtime.drain_timeout_ms = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.drain_timeout_ms", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE") {
            let parsed = parse_env_bool("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE", &raw)?;
            self.runtime.allow_process_shape = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.allow_process_shape", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_FROZEN_MODULES") {
            let parsed = parse_env_bool("FRANKEN_NODE_RUNTIME_FROZEN_MODULES", &raw)?;
            self.runtime.frozen_modules = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.frozen_modules", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY") {
            let parsed = parse_env_bool("FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY", &raw)?;
            self.runtime.capture_replay = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.capture_replay", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_FROZEN_MODULE_SYMLINKS") {
            let parsed = parse_env_bool("FRANKEN_NODE_RUNTIME_FROZEN_MODULE_SYMLINKS", &raw)?;
            self.runtime.frozen_module_symlinks = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.frozen_module_symlinks", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS") {
            let parsed: Vec<String> =
                serde_json::from_str(&raw).map_err(|_| ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS".to_string(),
                    value: raw.clone(),
                    reason: "expected a JSON array of package condition strings".to_string(),
                })?;
            self.runtime.module_conditions = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.module_conditions", raw),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS", &raw)?;
            self.runtime.max_instructions = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_instructions", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_REGISTERS") {
            let parsed = parse_env_u32("FRANKEN_NODE_RUNTIME_MAX_REGISTERS", &raw)?;
            self.runtime.max_registers = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_registers", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH") {
            let parsed = parse_env_usize("FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH", &raw)?;
            self.runtime.max_call_depth = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_call_depth", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS") {
            let parsed = parse_env_u32("FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS", &raw)?;
            self.runtime.max_heap_objects = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_heap_objects", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES", &raw)?;
            self.runtime.max_total_memory_bytes = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_total_memory_bytes", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES") {
            let parsed = parse_env_usize("FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES", &raw)?;
            self.runtime.max_console_entries = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_console_entries", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES", &raw)?;
            self.runtime.max_parse_source_bytes = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_parse_source_bytes", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS") {
            let parsed = parse_env_u64("FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS", &raw)?;
            self.runtime.max_parse_tokens = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.max_parse_tokens", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE") {
            let parsed = raw
                .trim()
                .parse::<RuntimeWallClockMode>()
                .map_err(|reason| ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE".to_string(),
                    value: raw.clone(),
                    reason,
                })?;
            self.runtime.wall_clock_mode = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.wall_clock_mode", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_RUNTIME_CLOCK_EPOCH_MS") {
            let parsed = parse_env_i64("FRANKEN_NODE_RUNTIME_CLOCK_EPOCH_MS", &raw)?;
            self.runtime.clock_epoch_ms = Some(parsed);
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "runtime.clock_epoch_ms", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        apply_env_field_opt_f64(
            "FRANKEN_NODE_THRESHOLDS_MAX_FAILURE_RATE",
            env_lookup,
            &mut self.thresholds.max_failure_rate,
            "thresholds.max_failure_rate",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_THRESHOLDS_MIN_QUALITY_SCORE",
            env_lookup,
            &mut self.thresholds.min_quality_score,
            "thresholds.min_quality_score",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_THRESHOLDS_MAX_VARIANCE_PCT",
            env_lookup,
            &mut self.thresholds.max_variance_pct,
            "thresholds.max_variance_pct",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_THRESHOLDS_REGRESSION_THRESHOLD_PCT",
            env_lookup,
            &mut self.thresholds.regression_threshold_pct,
            "thresholds.regression_threshold_pct",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;
        apply_env_field_opt_f64(
            "FRANKEN_NODE_THRESHOLDS_MIN_RESILIENCE_SCORE",
            env_lookup,
            &mut self.thresholds.min_resilience_score,
            "thresholds.min_resilience_score",
            decisions,
            MAX_MERGE_DECISIONS,
        )?;

        if let Some(value) = env_lookup("FRANKEN_NODE_BENCHMARK_SUMMARY_PATH") {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EnvParseFailed {
                    key: "FRANKEN_NODE_BENCHMARK_SUMMARY_PATH".to_string(),
                    value,
                    reason: "path must not be empty".to_string(),
                });
            }
            self.benchmark.summary_path = trimmed.to_string();
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "benchmark.summary_path", trimmed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_BENCHMARK_MIN_AGGREGATE_SCORE") {
            let parsed = parse_env_u32("FRANKEN_NODE_BENCHMARK_MIN_AGGREGATE_SCORE", &raw)?;
            self.benchmark.min_aggregate_score = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "benchmark.min_aggregate_score", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_BENCHMARK_MAX_LATENCY_MS") {
            let parsed = parse_env_f64("FRANKEN_NODE_BENCHMARK_MAX_LATENCY_MS", &raw)?;
            self.benchmark.max_latency_ms = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "benchmark.max_latency_ms", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_BENCHMARK_MIN_THROUGHPUT_OPS") {
            let parsed = parse_env_u64("FRANKEN_NODE_BENCHMARK_MIN_THROUGHPUT_OPS", &raw)?;
            self.benchmark.min_throughput_ops = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "benchmark.min_throughput_ops", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        if let Some(raw) = env_lookup("FRANKEN_NODE_VERIFIER_MAX_CLAIMS_PER_REQUEST") {
            let parsed = parse_env_usize("FRANKEN_NODE_VERIFIER_MAX_CLAIMS_PER_REQUEST", &raw)?;
            self.verifier.max_claims_per_request = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "verifier.max_claims_per_request", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_VERIFIER_MAX_CAPSULE_COUNT") {
            let parsed = parse_env_usize("FRANKEN_NODE_VERIFIER_MAX_CAPSULE_COUNT", &raw)?;
            self.verifier.max_capsule_count = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "verifier.max_capsule_count", parsed),
                MAX_MERGE_DECISIONS,
            );
        }
        if let Some(raw) = env_lookup("FRANKEN_NODE_VERIFIER_MAX_CHAIN_DEPTH") {
            let parsed = parse_env_usize("FRANKEN_NODE_VERIFIER_MAX_CHAIN_DEPTH", &raw)?;
            self.verifier.max_chain_depth = parsed;
            push_bounded(
                decisions,
                MergeDecision::new(MergeStage::Env, "verifier.max_chain_depth", parsed),
                MAX_MERGE_DECISIONS,
            );
        }

        Ok(())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=5).contains(&self.registry.minimum_assurance_level) {
            return Err(ConfigError::ValidationFailed(
                "registry.minimum_assurance_level must be within [1,5]".to_string(),
            ));
        }
        if let Some(builder_identity) = &self.registry.builder_identity
            && builder_identity.trim().is_empty()
        {
            return Err(ConfigError::ValidationFailed(
                "registry.builder_identity must be non-empty when configured".to_string(),
            ));
        }
        self.validate_fleet()?;
        if self.replay.bundle_version.trim().is_empty() {
            return Err(ConfigError::ValidationFailed(
                "replay.bundle_version must be non-empty".to_string(),
            ));
        }
        if self.compatibility.default_receipt_ttl_secs == 0 {
            return Err(ConfigError::ValidationFailed(
                "compatibility.default_receipt_ttl_secs must be > 0".to_string(),
            ));
        }
        if self.replay.max_replay_capsule_freshness_secs == 0 {
            return Err(ConfigError::ValidationFailed(
                "replay.max_replay_capsule_freshness_secs must be > 0".to_string(),
            ));
        }
        if self.observability.namespace.trim().is_empty() {
            return Err(ConfigError::ValidationFailed(
                "observability.namespace must be non-empty".to_string(),
            ));
        }
        if self.observability.max_receipts == Some(0) {
            return Err(ConfigError::ValidationFailed(
                "observability.max_receipts must be > 0 when configured".to_string(),
            ));
        }
        if self.remote.idempotency_ttl_secs == 0 {
            return Err(ConfigError::ValidationFailed(
                "remote.idempotency_ttl_secs must be > 0".to_string(),
            ));
        }
        if self.security.max_degraded_duration_secs == 0 {
            return Err(ConfigError::ValidationFailed(
                "security.max_degraded_duration_secs must be > 0".to_string(),
            ));
        }
        if self.security.max_merge_decisions == 0 {
            return Err(ConfigError::ValidationFailed(
                "security.max_merge_decisions must be > 0".to_string(),
            ));
        }
        if let Some(binary_path) = &self.engine.binary_path
            && binary_path.as_os_str().to_string_lossy().trim().is_empty()
        {
            return Err(ConfigError::ValidationFailed(
                "engine.binary_path must be non-empty when configured".to_string(),
            ));
        }
        if let Some(process_spawn) = &self.security.child_process_spawn {
            validate_absolute_process_path(
                "security.child_process_spawn.binary_path",
                &process_spawn.binary_path,
                true,
            )?;
            validate_child_process_execution_policy(&process_spawn.execution_policy)?;
        }
        self.security.ifc.validate_shape()?;
        if self.runtime.remote_max_in_flight == 0 {
            return Err(ConfigError::ValidationFailed(
                "runtime.remote_max_in_flight must be > 0".to_string(),
            ));
        }
        if self.runtime.bulkhead_retry_after_ms == 0 {
            return Err(ConfigError::ValidationFailed(
                "runtime.bulkhead_retry_after_ms must be > 0".to_string(),
            ));
        }
        self.runtime.validate_execution_budget()?;
        self.runtime.validate_parse_budget()?;
        self.runtime.validate_environment_allowlist()?;
        self.runtime.validate_filesystem_write_roots()?;
        self.runtime.validate_frozen_module_graph_hash()?;
        self.runtime.validate_module_conditions()?;
        self.validate_migration()?;
        validate_opt_score("trust.min_trust_score", self.trust.min_trust_score)?;
        validate_opt_score("trust.decay_factor", self.trust.decay_factor)?;
        validate_opt_pct(
            "trust.test_coverage_threshold_pct",
            self.trust.test_coverage_threshold_pct,
        )?;
        if let Some(thresholds) = &self.trust.reputation_tier_thresholds {
            validate_reputation_thresholds(thresholds)?;
        }
        match &self.trust.registry_signing_key {
            Some(registry_signing_key) => {
                validate_registry_signing_key(registry_signing_key)?;
            }
            None => {
                return Err(ConfigError::ValidationFailed(
                    "trust.registry_signing_key must be configured (fail-closed security boundary)"
                        .to_string(),
                ));
            }
        }
        validate_opt_score(
            "thresholds.max_failure_rate",
            self.thresholds.max_failure_rate,
        )?;
        validate_opt_score(
            "thresholds.min_quality_score",
            self.thresholds.min_quality_score,
        )?;
        validate_opt_pct(
            "thresholds.max_variance_pct",
            self.thresholds.max_variance_pct,
        )?;
        validate_opt_pct(
            "thresholds.regression_threshold_pct",
            self.thresholds.regression_threshold_pct,
        )?;
        validate_opt_score(
            "thresholds.min_resilience_score",
            self.thresholds.min_resilience_score,
        )?;
        validate_benchmark_config(&self.benchmark)?;
        validate_verifier_config(&self.verifier)?;
        for (lane_name, lane_cfg) in &self.runtime.lanes {
            if lane_cfg.max_concurrent == 0 {
                return Err(ConfigError::ValidationFailed(format!(
                    "runtime.lanes.{lane_name}.max_concurrent must be > 0"
                )));
            }
            if lane_cfg.priority_weight == 0 {
                return Err(ConfigError::ValidationFailed(format!(
                    "runtime.lanes.{lane_name}.priority_weight must be > 0"
                )));
            }
            if lane_cfg.queue_limit == 0 {
                return Err(ConfigError::ValidationFailed(format!(
                    "runtime.lanes.{lane_name}.queue_limit must be > 0"
                )));
            }
            if lane_cfg.enqueue_timeout_ms == 0 {
                return Err(ConfigError::ValidationFailed(format!(
                    "runtime.lanes.{lane_name}.enqueue_timeout_ms must be > 0"
                )));
            }
        }
        // SECURITY: Validate that authorized_api_keys is explicitly configured
        if self.security.authorized_api_keys.is_empty() {
            return Err(ConfigError::ValidationFailed(
                "security.authorized_api_keys must be explicitly configured (fail-closed security boundary)".to_string(),
            ));
        }
        Ok(())
    }
}

fn default_candidates() -> Vec<PathBuf> {
    let mut candidates = vec![PathBuf::from("franken_node.toml")];
    if let Some(config_path) = dirs_next().map(|d| d.join("config.toml")) {
        candidates.push(config_path);
    }
    candidates
}

fn dirs_next() -> Option<PathBuf> {
    dirs_path().map(|d| d.join("franken-node"))
}

fn dirs_path() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| {
                let mut p = PathBuf::from(home);
                p.push(".config");
                p
            })
        })
}

fn apply_env_field_bool(
    key: &str,
    env_lookup: &impl Fn(&str) -> Option<String>,
    slot: &mut bool,
    field: &str,
    decisions: &mut Vec<MergeDecision>,
    merge_decision_cap: usize,
) -> Result<(), ConfigError> {
    if let Some(raw) = env_lookup(key) {
        let parsed = parse_env_bool(key, &raw)?;
        *slot = parsed;
        push_bounded(
            decisions,
            MergeDecision::new(MergeStage::Env, field, parsed),
            merge_decision_cap,
        );
    }
    Ok(())
}

fn parse_env_bool(key: &str, raw: &str) -> Result<bool, ConfigError> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected boolean (true/false/1/0/yes/no/on/off)".to_string(),
        }),
    }
}

fn parse_env_u8(key: &str, raw: &str) -> Result<u8, ConfigError> {
    raw.trim()
        .parse::<u8>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected unsigned integer".to_string(),
        })
}

fn parse_env_u64(key: &str, raw: &str) -> Result<u64, ConfigError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected unsigned integer".to_string(),
        })
}

fn parse_env_i64(key: &str, raw: &str) -> Result<i64, ConfigError> {
    raw.trim()
        .parse::<i64>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected signed 64-bit integer".to_string(),
        })
}

fn parse_env_u32(key: &str, raw: &str) -> Result<u32, ConfigError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected unsigned integer".to_string(),
        })
}

fn parse_env_usize(key: &str, raw: &str) -> Result<usize, ConfigError> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected unsigned integer".to_string(),
        })
}

fn parse_env_f64(key: &str, raw: &str) -> Result<f64, ConfigError> {
    let parsed = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected floating-point number".to_string(),
        })?;
    if !parsed.is_finite() {
        return Err(ConfigError::EnvParseFailed {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "value must be finite (not NaN or Inf)".to_string(),
        });
    }
    Ok(parsed)
}

fn apply_env_field_opt_f64(
    key: &str,
    env_lookup: &impl Fn(&str) -> Option<String>,
    slot: &mut Option<f64>,
    field: &str,
    decisions: &mut Vec<MergeDecision>,
    merge_decision_cap: usize,
) -> Result<(), ConfigError> {
    if let Some(raw) = env_lookup(key) {
        let parsed = parse_env_f64(key, &raw)?;
        *slot = Some(parsed);
        push_bounded(
            decisions,
            MergeDecision::new(MergeStage::Env, field, parsed),
            merge_decision_cap,
        );
    }
    Ok(())
}

fn validate_absolute_process_path(
    field: &str,
    path: &Path,
    require_file_name: bool,
) -> Result<(), ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must be absolute"
        )));
    }
    let path_text = path
        .to_str()
        .ok_or_else(|| ConfigError::ValidationFailed(format!("{field} must be valid UTF-8")))?;
    if path_text.contains('\0') {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    let contains_lexical_dot_component = path_text
        .split(std::path::is_separator)
        .any(|component| matches!(component, "." | ".."));
    if contains_lexical_dot_component
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must not contain `.` or `..` components"
        )));
    }
    if require_file_name && path.file_name().is_none() {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must identify an executable file"
        )));
    }
    Ok(())
}

fn is_forbidden_process_env_key(key: &str) -> bool {
    key.starts_with("LD_")
        || key.starts_with("DYLD_")
        || matches!(
            key,
            "BASH_ENV"
                | "ENV"
                | "SHELLOPTS"
                | "IFS"
                | "CDPATH"
                | "GLOBIGNORE"
                | "PS4"
                | "GCONV_PATH"
                | "LOCPATH"
                | "NLSPATH"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "PYTHONHOME"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "RUBYLIB"
                | "RUBYOPT"
                | "PERL5LIB"
                | "PERL5OPT"
                | "CLASSPATH"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "JDK_JAVA_OPTIONS"
        )
}

fn validate_child_process_resource_limits(
    field: &str,
    limits: &ChildProcessResourceLimits,
) -> Result<(), ConfigError> {
    let named_limits = [
        ("max_children", limits.max_children),
        (
            "max_executable_path_bytes",
            limits.max_executable_path_bytes,
        ),
        ("max_executable_bytes", limits.max_executable_bytes),
        ("max_argv_count", limits.max_argv_count),
        ("max_argv_bytes", limits.max_argv_bytes),
        ("max_env_count", limits.max_env_count),
        ("max_env_bytes", limits.max_env_bytes),
        ("max_cwd_bytes", limits.max_cwd_bytes),
        ("max_prelaunch_bytes", limits.max_prelaunch_bytes),
        ("max_request_bytes", limits.max_request_bytes),
        ("max_stdin_bytes", limits.max_stdin_bytes),
        ("max_output_bytes", limits.max_output_bytes),
        ("max_runtime_millis", limits.max_runtime_millis),
    ];
    for (name, value) in named_limits {
        if value == 0 {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.limits.{name} must be greater than zero"
            )));
        }
        if u128::from(value) > usize::MAX as u128 {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.limits.{name} exceeds this host's addressable range"
            )));
        }
    }

    if limits.max_argv_count > limits.max_argv_bytes {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.limits.max_argv_count must not exceed max_argv_bytes"
        )));
    }
    if limits.max_env_count > limits.max_env_bytes {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.limits.max_env_count must not exceed max_env_bytes"
        )));
    }
    for (name, value) in [
        (
            "max_executable_path_bytes",
            limits.max_executable_path_bytes,
        ),
        ("max_argv_bytes", limits.max_argv_bytes),
        ("max_env_bytes", limits.max_env_bytes),
        ("max_cwd_bytes", limits.max_cwd_bytes),
    ] {
        if value > limits.max_prelaunch_bytes {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.limits.{name} must not exceed max_prelaunch_bytes"
            )));
        }
    }
    if limits.max_prelaunch_bytes > limits.max_request_bytes
        || limits.max_stdin_bytes > limits.max_request_bytes
    {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.limits max_prelaunch_bytes and max_stdin_bytes must not exceed max_request_bytes"
        )));
    }

    let argv_metadata_bytes = u128::from(limits.max_argv_count)
        * u128::from(u64::try_from(std::mem::size_of::<String>()).unwrap_or(u64::MAX));
    let env_metadata_bytes = u128::from(limits.max_env_count)
        * u128::from(u64::try_from(std::mem::size_of::<(String, String)>()).unwrap_or(u64::MAX));
    let per_child_bytes = u128::from(limits.max_request_bytes)
        + argv_metadata_bytes
        + env_metadata_bytes
        + u128::from(limits.max_output_bytes) * 2;
    if per_child_bytes > usize::MAX as u128 {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.limits per-child aggregate byte ceiling exceeds this host's addressable range"
        )));
    }
    let aggregate_bytes = per_child_bytes
        .checked_mul(u128::from(limits.max_children))
        .ok_or_else(|| {
            ConfigError::ValidationFailed(format!(
                "{field}.limits aggregate child-process byte ceiling overflows"
            ))
        })?;
    if aggregate_bytes > usize::MAX as u128 {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.limits aggregate child-process byte ceiling exceeds this host's addressable range"
        )));
    }
    Ok(())
}

fn validate_child_process_execution_policy(
    policy: &ChildProcessExecutionPolicy,
) -> Result<(), ConfigError> {
    let field = "security.child_process_spawn.execution_policy";
    validate_absolute_process_path(
        &format!("{field}.jailed_cwd_root"),
        &policy.jailed_cwd_root,
        false,
    )?;
    if policy.allowed_executables.is_empty() {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.allowed_executables must contain at least one signed executable"
        )));
    }
    let mut executable_identities = BTreeMap::<&Path, (&str, &str, bool)>::new();
    for (alias, executable) in &policy.allowed_executables {
        let alias_is_valid = !alias.is_empty()
            && alias != "."
            && alias != ".."
            && !alias.contains('/')
            && !alias.contains('\\')
            && !alias.contains('\0')
            && alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if !alias_is_valid {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.allowed_executables contains invalid alias {alias:?}"
            )));
        }
        validate_absolute_process_path(
            &format!("{field}.allowed_executables.{alias}.path"),
            &executable.path,
            true,
        )?;
        if executable.sha256.len() != 64
            || !executable
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.allowed_executables.{alias}.sha256 must be 64 lowercase hexadecimal characters"
            )));
        }
        if let Some((previous_alias, previous_digest, previous_trusted_system)) =
            executable_identities.insert(
                &executable.path,
                (alias, &executable.sha256, executable.trusted_system),
            )
        {
            if !bool::from(
                previous_digest
                    .as_bytes()
                    .ct_eq(executable.sha256.as_bytes()),
            ) {
                return Err(ConfigError::ValidationFailed(format!(
                    "{field}.allowed_executables aliases {previous_alias:?} and {alias:?} map to the same path with different SHA-256 digests"
                )));
            }
            if previous_trusted_system != executable.trusted_system {
                return Err(ConfigError::ValidationFailed(format!(
                    "{field}.allowed_executables aliases {previous_alias:?} and {alias:?} map to the same path with conflicting trusted_system grants"
                )));
            }
        }
    }
    match (policy.allow_shell, policy.shell_executable_alias.as_deref()) {
        (true, Some(alias)) if policy.allowed_executables.contains_key(alias) => {}
        (true, Some(alias)) => {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.shell_executable_alias {alias:?} is not an allowed executable alias"
            )));
        }
        (true, None) => {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.allow_shell requires shell_executable_alias"
            )));
        }
        (false, Some(_)) => {
            return Err(ConfigError::ValidationFailed(format!(
                "{field}.shell_executable_alias requires allow_shell=true"
            )));
        }
        (false, None) => {}
    }
    for key in policy
        .allowed_env_keys
        .iter()
        .chain(policy.fixed_env.keys())
    {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(ConfigError::ValidationFailed(format!(
                "{field} contains invalid environment key {key:?}"
            )));
        }
        if is_forbidden_process_env_key(key) {
            return Err(ConfigError::ValidationFailed(format!(
                "{field} contains forbidden environment injection key {key:?}"
            )));
        }
    }
    if let Some(overlap) = policy
        .allowed_env_keys
        .iter()
        .find(|key| policy.fixed_env.contains_key(*key))
    {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} environment key {overlap:?} cannot be both caller-supplied and fixed"
        )));
    }
    if policy.fixed_env.values().any(|value| value.contains('\0')) {
        return Err(ConfigError::ValidationFailed(format!(
            "{field}.fixed_env values must not contain NUL bytes"
        )));
    }
    validate_child_process_resource_limits(field, &policy.limits)?;
    Ok(())
}

fn validate_opt_score(field: &str, value: Option<f64>) -> Result<(), ConfigError> {
    if let Some(v) = value
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must be a finite value within [0.0, 1.0], got {v}"
        )));
    }
    Ok(())
}

/// Validate an optional percentage is finite and within [0.0, 100.0].
fn validate_opt_pct(field: &str, value: Option<f64>) -> Result<(), ConfigError> {
    if let Some(v) = value
        && (!v.is_finite() || !(0.0..=100.0).contains(&v))
    {
        return Err(ConfigError::ValidationFailed(format!(
            "{field} must be a finite value within [0.0, 100.0], got {v}"
        )));
    }
    Ok(())
}

fn validate_reputation_thresholds(thresholds: &ReputationThresholds) -> Result<(), ConfigError> {
    for (field, value) in [
        (
            "trust.reputation_tier_thresholds.provisional",
            thresholds.provisional,
        ),
        (
            "trust.reputation_tier_thresholds.established",
            thresholds.established,
        ),
        (
            "trust.reputation_tier_thresholds.trusted",
            thresholds.trusted,
        ),
    ] {
        validate_opt_pct(field, Some(value))?;
    }

    if !(thresholds.provisional < thresholds.established
        && thresholds.established < thresholds.trusted)
    {
        return Err(ConfigError::ValidationFailed(
            "trust.reputation_tier_thresholds must satisfy provisional < established < trusted"
                .to_string(),
        ));
    }

    Ok(())
}

fn validate_benchmark_config(config: &BenchmarkConfig) -> Result<(), ConfigError> {
    let summary_path = config.summary_path.trim();
    if summary_path.is_empty() || summary_path.contains('\0') {
        return Err(ConfigError::ValidationFailed(
            "benchmark.summary_path must be non-empty and must not contain NUL".to_string(),
        ));
    }
    if !config.max_latency_ms.is_finite() || config.max_latency_ms <= 0.0 {
        return Err(ConfigError::ValidationFailed(
            "benchmark.max_latency_ms must be a finite positive value".to_string(),
        ));
    }
    if config.min_throughput_ops == 0 {
        return Err(ConfigError::ValidationFailed(
            "benchmark.min_throughput_ops must be > 0".to_string(),
        ));
    }
    Ok(())
}

fn validate_verifier_config(config: &VerifierConfig) -> Result<(), ConfigError> {
    if config.max_claims_per_request == 0 {
        return Err(ConfigError::ValidationFailed(
            "verifier.max_claims_per_request must be > 0".to_string(),
        ));
    }
    if config.max_capsule_count == 0 {
        return Err(ConfigError::ValidationFailed(
            "verifier.max_capsule_count must be > 0".to_string(),
        ));
    }
    if config.max_chain_depth == 0 {
        return Err(ConfigError::ValidationFailed(
            "verifier.max_chain_depth must be > 0".to_string(),
        ));
    }
    Ok(())
}

fn validate_registry_signing_key(encoded: &str) -> Result<(), ConfigError> {
    if encoded.trim() != encoded || encoded.is_empty() {
        return Err(ConfigError::ValidationFailed(
            "trust.registry_signing_key must be non-empty base64 without surrounding whitespace"
                .to_string(),
        ));
    }

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|err| {
            ConfigError::ValidationFailed(format!(
                "trust.registry_signing_key must be valid base64: {err}"
            ))
        })?;

    if decoded.len() < MIN_REGISTRY_SIGNING_KEY_BYTES {
        return Err(ConfigError::ValidationFailed(format!(
            "trust.registry_signing_key must decode to at least {MIN_REGISTRY_SIGNING_KEY_BYTES} bytes"
        )));
    }

    Ok(())
}

// -- Resolution Model --

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub profile: Option<Profile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResolvedConfig {
    pub config: Config,
    pub selected_profile: Profile,
    pub source_path: Option<PathBuf>,
    pub decisions: Vec<MergeDecision>,
}

/// Records which fail-closed security defaults were synthesized by
/// [`Config::resolve_with_bootstrap`] during first-run init.
///
/// Synthesis is reported in plain text via the init report so an operator
/// can see exactly what was auto-generated and protect the resulting
/// configuration file accordingly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapSynthesis {
    /// `true` if `trust.registry_signing_key` was absent and a fresh 32-byte
    /// key was synthesized.
    pub registry_signing_key_generated: bool,
    /// API keys synthesized into `security.authorized_api_keys` because the
    /// configured set was empty. Entries are returned verbatim (they appear in
    /// the written config TOML, so they are not secret to the operator who can
    /// read that file).
    pub authorized_api_keys_generated: Vec<String>,
}

impl BootstrapSynthesis {
    /// True when no defaults were synthesized.
    pub fn is_empty(&self) -> bool {
        !self.registry_signing_key_generated && self.authorized_api_keys_generated.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeDecision {
    pub stage: MergeStage,
    pub field: String,
    pub value: String,
}

impl MergeDecision {
    fn new(stage: MergeStage, field: &str, value: impl ToString) -> Self {
        Self {
            stage,
            field: field.to_string(),
            value: value.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MergeStage {
    Default,
    Profile,
    File,
    Env,
    Cli,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigDocument {
    pub profile: Option<Profile>,
    pub profiles: BTreeMap<String, ConfigOverrides>,
    #[serde(flatten)]
    pub base: ConfigOverrides,
}

impl ConfigDocument {
    fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(path, &read_config_content(path)?)
    }

    fn parse(path: &Path, content: &str) -> Result<Self, ConfigError> {
        toml::from_str(content).map_err(|e| ConfigError::ParseFailed(path.into(), e))
    }

    fn profile_block(&self, profile: Profile) -> Option<&ConfigOverrides> {
        let target = profile.to_string();
        self.profiles
            .iter()
            .find(|(raw, _)| normalize_profile_key(raw) == target)
            .map(|(_, overrides)| overrides)
    }
}

/// One supervisor's two configuration reads. Only the parsed TOML is reusable.
/// The receipt lookup consumes the reader and selects its own profile, environment
/// and signing key. Never serialize this into the native worker request.
#[derive(Default)]
pub struct RunConfigReader {
    previous: Option<Box<ParsedRunConfig>>,
}

struct ParsedRunConfig {
    content: Zeroizing<String>,
    document: ConfigDocument,
}

impl Drop for ParsedRunConfig {
    fn drop(&mut self) {
        // The extra lifetime of the parse includes unselected profile blocks.
        let document = &mut self.document;
        for block in std::iter::once(&mut document.base).chain(document.profiles.values_mut()) {
            if let Some(trust) = &mut block.trust {
                trust.registry_signing_key.zeroize();
            }
            if let Some(keys) = block
                .security
                .as_mut()
                .and_then(|s| s.authorized_api_keys.take())
            {
                for mut key in keys {
                    key.zeroize();
                }
            }
        }
    }
}

impl RunConfigReader {
    fn read(&mut self, path: &Path) -> Result<&ConfigDocument, ConfigError> {
        let content = Zeroizing::new(read_config_content(path)?);
        let parsed = match self.previous.take() {
            Some(previous) if bool::from(previous.content.as_bytes().ct_eq(content.as_bytes())) => {
                previous
            }
            _ => {
                let document = ConfigDocument::parse(path, &content)?;
                Box::new(ParsedRunConfig { content, document })
            }
        };
        Ok(&self.previous.insert(parsed).document)
    }

    /// Validate the default configuration for an ordinary launch. Explicit and
    /// deployment-pinned files use their existing separate resolution paths.
    pub fn resolve_run(&mut self, overrides: CliOverrides) -> Result<ResolvedConfig, ConfigError> {
        let resolved =
            Config::resolve_from_file(None, overrides, &|key| std::env::var(key).ok(), Some(self))?;
        resolved.config.validate()?;
        Ok(resolved)
    }

    /// Repeat discovery and the bounded file read, even for an unchanged path.
    /// Receipt export deliberately does not require full runtime validation.
    pub fn resolve_receipt(mut self) -> Result<ResolvedConfig, ConfigError> {
        Config::resolve_from_file(
            None,
            CliOverrides::default(),
            &|key| std::env::var(key).ok(),
            self.previous.is_some().then_some(&mut self),
        )
    }
}

fn read_config_content(path: &Path) -> Result<String, ConfigError> {
    let observed = std::fs::metadata(path).map_err(|e| ConfigError::ReadFailed(path.into(), e))?;
    if !observed.is_file() {
        return Err(ConfigError::ReadFailed(
            path.into(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Config must be a regular file",
            ),
        ));
    }
    // Config paths may intentionally be symlinks, but a substituted FIFO must
    // never block before the opened descriptor's type can be checked.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| ConfigError::ReadFailed(path.into(), e.into()))?,
        )
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| ConfigError::ReadFailed(path.into(), e))?;
    let metadata = file
        .metadata()
        .map_err(|e| ConfigError::ReadFailed(path.into(), e))?;
    if !metadata.is_file() {
        return Err(ConfigError::ReadFailed(
            path.into(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Config must be a regular file",
            ),
        ));
    }
    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::ReadFailed(
            path.into(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Config file too large: {} bytes (limit: {} bytes)",
                    metadata.len(),
                    MAX_CONFIG_FILE_BYTES
                ),
            ),
        ));
    }
    let mut content = String::with_capacity(crate::bounded_read_capacity(metadata.len()));
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut content)
        .map_err(|e| ConfigError::ReadFailed(path.into(), e))?;
    if content.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::ReadFailed(
            path.into(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Config file too large: limit is 1048576 bytes",
            ),
        ));
    }
    Ok(content)
}

/// Normalize profile key for case-insensitive matching.
///
/// Applies standard normalization rules:
/// - Trims leading/trailing whitespace
/// - Converts to lowercase ASCII
/// - Replaces underscores with hyphens
///
/// # Input forms accepted
///
/// - Case variations: "strict", "STRICT", "Strict"
/// - Underscore variations: "legacy_risky", "legacy-risky"
/// - Whitespace variations: " strict ", "balanced "
///
/// # Invalid profiles
///
/// Unknown profile names after normalization will be rejected by
/// [`Profile::from_str`] with a hard error listing valid options.
/// No silent fallback is applied.
fn normalize_profile_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "-")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigOverrides {
    pub compatibility: Option<CompatibilityOverrides>,
    pub migration: Option<MigrationOverrides>,
    pub trust: Option<TrustOverrides>,
    pub replay: Option<ReplayOverrides>,
    pub registry: Option<RegistryOverrides>,
    pub fleet: Option<FleetOverrides>,
    pub observability: Option<ObservabilityOverrides>,
    pub remote: Option<RemoteOverrides>,
    pub security: Option<SecurityOverrides>,
    pub engine: Option<EngineOverrides>,
    pub runtime: Option<RuntimeOverrides>,
    pub thresholds: Option<ThresholdsOverrides>,
    pub benchmark: Option<BenchmarkOverrides>,
    pub verifier: Option<VerifierOverrides>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CompatibilityOverrides {
    pub mode: Option<CompatibilityMode>,
    pub emit_divergence_receipts: Option<bool>,
    pub default_receipt_ttl_secs: Option<u64>,
    pub gate_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MigrationOverrides {
    pub autofix: Option<bool>,
    pub require_lockstep_validation: Option<bool>,
    pub verification_threshold: Option<f64>,
    pub confidence_level: Option<f64>,
    pub determinism_rate: Option<f64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrustOverrides {
    pub risky_requires_fresh_revocation: Option<bool>,
    pub dangerous_requires_fresh_revocation: Option<bool>,
    pub quarantine_on_high_risk: Option<bool>,
    pub card_cache_ttl_secs: Option<u64>,
    pub freshness_window_secs: Option<u64>,
    pub min_trust_score: Option<f64>,
    pub decay_factor: Option<f64>,
    pub registry_signing_key: Option<String>,
}

impl std::fmt::Debug for TrustOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustOverrides")
            .field(
                "risky_requires_fresh_revocation",
                &self.risky_requires_fresh_revocation,
            )
            .field(
                "dangerous_requires_fresh_revocation",
                &self.dangerous_requires_fresh_revocation,
            )
            .field("quarantine_on_high_risk", &self.quarantine_on_high_risk)
            .field("card_cache_ttl_secs", &self.card_cache_ttl_secs)
            .field("freshness_window_secs", &self.freshness_window_secs)
            .field("min_trust_score", &self.min_trust_score)
            .field("decay_factor", &self.decay_factor)
            .field("registry_signing_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ReplayOverrides {
    pub persist_high_severity: Option<bool>,
    pub bundle_version: Option<String>,
    pub max_replay_capsule_freshness_secs: Option<u64>,
    pub capsule_freshness_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RegistryOverrides {
    pub require_signatures: Option<bool>,
    pub require_provenance: Option<bool>,
    pub minimum_assurance_level: Option<u8>,
    pub builder_identity: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FleetOverrides {
    pub state_dir: Option<PathBuf>,
    pub node_id: Option<String>,
    pub poll_interval_seconds: Option<u64>,
    pub convergence_timeout_seconds: Option<u64>,
    pub barrier_timeout_ms: Option<u64>,
    pub allow_degraded_file_transport: Option<bool>,
    pub control_plane_url: Option<String>,
    pub control_plane_token_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ObservabilityOverrides {
    pub namespace: Option<String>,
    pub emit_structured_audit_events: Option<bool>,
    pub max_receipts: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RemoteOverrides {
    pub idempotency_ttl_secs: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SecurityOverrides {
    pub max_degraded_duration_secs: Option<u64>,
    pub max_merge_decisions: Option<usize>,
    pub decision_receipt_signing_key_path: Option<PathBuf>,
    pub authorized_api_keys: Option<BTreeSet<String>>,
    /// Optional override for the security network egress policy. Required so
    /// the TOML written by `franken-node init` (which serializes the full
    /// [`SecurityConfig`] including `[security.network_policy]`) round-trips
    /// cleanly through this loader. Without this field, every config file
    /// emitted by `init` fails to re-load with `unknown field network_policy`.
    pub network_policy: Option<NetworkPolicyConfig>,
    pub child_process_spawn: Option<ChildProcessSpawnConfig>,
    pub ifc: Option<IfcConfig>,
}

impl std::fmt::Debug for SecurityOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityOverrides")
            .field(
                "max_degraded_duration_secs",
                &self.max_degraded_duration_secs,
            )
            .field("max_merge_decisions", &self.max_merge_decisions)
            .field(
                "decision_receipt_signing_key_path",
                &self.decision_receipt_signing_key_path,
            )
            .field("authorized_api_keys", &"[REDACTED]")
            .field("network_policy", &self.network_policy)
            .field("child_process_spawn", &self.child_process_spawn)
            .field("ifc", &self.ifc)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EngineOverrides {
    pub binary_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RuntimeOverrides {
    pub preferred: Option<PreferredRuntime>,
    pub remote_max_in_flight: Option<usize>,
    pub bulkhead_retry_after_ms: Option<u64>,
    pub lanes: Option<BTreeMap<String, RuntimeLaneOverrides>>,
    pub drain_timeout_ms: Option<u64>,
    pub allow_process_shape: Option<bool>,
    pub capture_replay: Option<bool>,
    pub frozen_modules: Option<bool>,
    pub frozen_module_symlinks: Option<bool>,
    pub frozen_module_graph_hash: Option<String>,
    pub module_conditions: Option<Vec<String>>,
    pub environment_allowlist: Option<BTreeSet<String>>,
    pub filesystem_write_roots: Option<BTreeSet<String>>,
    pub filesystem_write_files: Option<BTreeSet<String>>,
    pub max_instructions: Option<u64>,
    pub max_registers: Option<u32>,
    pub max_call_depth: Option<usize>,
    pub max_heap_objects: Option<u32>,
    pub max_total_memory_bytes: Option<u64>,
    pub max_console_entries: Option<usize>,
    pub max_parse_source_bytes: Option<u64>,
    pub max_parse_tokens: Option<u64>,
    pub wall_clock_mode: Option<RuntimeWallClockMode>,
    pub clock_epoch_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RuntimeLaneOverrides {
    pub max_concurrent: Option<usize>,
    pub priority_weight: Option<u32>,
    pub queue_limit: Option<usize>,
    pub enqueue_timeout_ms: Option<u64>,
    pub overflow_policy: Option<LaneOverflowPolicy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ThresholdsOverrides {
    pub max_failure_rate: Option<f64>,
    pub min_quality_score: Option<f64>,
    pub max_variance_pct: Option<f64>,
    pub regression_threshold_pct: Option<f64>,
    pub min_resilience_score: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BenchmarkOverrides {
    pub summary_path: Option<String>,
    pub min_aggregate_score: Option<u32>,
    pub max_latency_ms: Option<f64>,
    pub min_throughput_ops: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VerifierOverrides {
    pub max_claims_per_request: Option<usize>,
    pub max_capsule_count: Option<usize>,
    pub max_chain_depth: Option<usize>,
}

// -- Profile --
//
// Runtime policy profiles: strict, balanced, legacy-risky.
// These control runtime behavior and security policy strictness.
//
// NOTE: These are SEPARATE from packaging profiles (local/dev/enterprise)
// defined in packaging/profiles.toml, which control build/release metadata.
// Two distinct namespaces:
//   - Runtime CLI: --profile strict|balanced|legacy-risky
//   - Packaging:   local|dev|enterprise (build-time only)

/// Runtime security and compatibility profile for franken_node behavior.
///
/// Controls the overall security posture, compatibility level, and performance
/// characteristics of the runtime. Higher security profiles provide stronger
/// protections but may impact compatibility with legacy JavaScript/Node.js code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Strict security profile with maximum protection and minimal compatibility.
    ///
    /// **Security:** All security features enabled, fail-closed on violations.
    /// **Compatibility:** Limited to modern, well-behaved JavaScript only.
    /// **Performance:** May be slower due to additional security checks.
    /// **Use when:** High-security environments, no legacy code dependencies.
    Strict,

    /// Balanced profile providing good security with reasonable compatibility.
    ///
    /// **Security:** Most security features enabled with some flexibility.
    /// **Compatibility:** Supports common JavaScript patterns and some legacy code.
    /// **Performance:** Good balance between security overhead and execution speed.
    /// **Use when:** Production environments with mixed modern/legacy code.
    Balanced,

    /// Legacy-compatible profile prioritizing compatibility over security.
    ///
    /// **Security:** Reduced security checks to allow legacy JavaScript patterns.
    /// **Compatibility:** Maximum compatibility with old Node.js/JavaScript code.
    /// **Performance:** Fastest execution but with security trade-offs.
    /// **Use when:** Migration scenarios, development, or non-security-critical environments.
    LegacyRisky,
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => write!(f, "strict"),
            Self::Balanced => write!(f, "balanced"),
            Self::LegacyRisky => write!(f, "legacy-risky"),
        }
    }
}

impl std::str::FromStr for Profile {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // bd-83lv0: Explicit allowlist to prevent profile manipulation attacks
        const VALID_PROFILES: &[&str] = &["strict", "balanced", "legacy-risky"];
        const PACKAGING_PROFILES: &[&str] = &["local", "dev", "enterprise"];

        let normalized = normalize_profile_key(s);
        match normalized.as_str() {
            "strict" => Ok(Self::Strict),
            "balanced" => Ok(Self::Balanced),
            "legacy-risky" => Ok(Self::LegacyRisky),
            _ => {
                // bd-2zped: Detect packaging profile confusion and provide helpful error
                if PACKAGING_PROFILES.contains(&normalized.as_str()) {
                    Err(ConfigError::InvalidProfile(format!(
                        "Invalid runtime profile '{}'. This appears to be a packaging profile name. \
                        Runtime profiles (--profile) control security/compatibility behavior and must be one of: {}. \
                        Packaging profiles ({}) are used during build/release and are defined in packaging/profiles.toml.",
                        s,
                        VALID_PROFILES.join(", "),
                        PACKAGING_PROFILES.join(", ")
                    )))
                } else {
                    // bd-83lv0: Hard error with explicit allowlist - no silent fallback
                    Err(ConfigError::InvalidProfile(format!(
                        "Invalid runtime profile '{}'. Must be one of: {}. No fallback will be applied.",
                        s,
                        VALID_PROFILES.join(", ")
                    )))
                }
            }
        }
    }
}

// -- Compatibility --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatibilityConfig {
    /// API compatibility mode for migration and runtime dispatch.
    pub mode: CompatibilityMode,
    /// Divergence receipts are always recorded in production profiles.
    pub emit_divergence_receipts: bool,
    /// TTL for signed compatibility receipts (seconds).
    pub default_receipt_ttl_secs: u64,
    /// Optional override for compat-gate TTL (seconds).
    /// When `None`, consumers use `timeouts::COMPAT_DEFAULT_RECEIPT_TTL_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_ttl_secs: Option<u64>,
}

/// API compatibility mode controlling migration behavior and runtime dispatch.
///
/// Determines how strictly franken_node enforces compatibility with existing
/// Node.js/JavaScript APIs during migration and execution. More strict modes
/// provide better correctness but may break legacy code patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompatibilityMode {
    /// Strict API compatibility with comprehensive validation and fail-fast behavior.
    ///
    /// **Compatibility level:** Highest correctness, strict spec compliance.
    /// **Performance trade-offs:** Slower due to extensive validation overhead.
    /// **Migration implications:** May break legacy code that relies on loose semantics.
    /// Best for new projects or when correctness is paramount.
    Strict,

    /// Balanced compatibility providing good correctness with practical flexibility.
    ///
    /// **Compatibility level:** Good spec compliance with common-case tolerance.
    /// **Performance trade-offs:** Moderate validation overhead, good throughput.
    /// **Migration implications:** Handles most legacy patterns while catching real bugs.
    /// Recommended for most migration scenarios.
    Balanced,

    /// Legacy-first compatibility prioritizing migration success over strict correctness.
    ///
    /// **Compatibility level:** Maximum tolerance for non-standard JavaScript patterns.
    /// **Performance trade-offs:** Fastest execution with minimal validation.
    /// **Migration implications:** Allows questionable legacy code to continue working.
    /// Use during initial migration phases or with heavily legacy codebases.
    LegacyRisky,
}

impl std::fmt::Display for CompatibilityMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => write!(f, "strict"),
            Self::Balanced => write!(f, "balanced"),
            Self::LegacyRisky => write!(f, "legacy-risky"),
        }
    }
}

impl std::str::FromStr for CompatibilityMode {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match normalize_profile_key(s).as_str() {
            "strict" => Ok(Self::Strict),
            "balanced" => Ok(Self::Balanced),
            "legacy-risky" => Ok(Self::LegacyRisky),
            _ => Err(ConfigError::InvalidCompatibilityMode(s.to_string())),
        }
    }
}

// -- Migration --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MigrationConfig {
    /// Enable automatic rewrite suggestions.
    pub autofix: bool,
    /// Require Node/Bun/native agreement over captured project tests and
    /// workspace effects for runtime migration validation. Explicit static-only
    /// assessment never satisfies this requirement or certifies a release.
    pub require_lockstep_validation: bool,
    /// Optional verification threshold for migration validation.
    /// When `None`, consumers use the default (0.95).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_threshold: Option<f64>,
    /// Optional confidence level for statistical checks.
    /// When `None`, consumers use the default (0.95).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_level: Option<f64>,
    /// Optional determinism rate for replay validation.
    /// When `None`, consumers use the default (0.99).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub determinism_rate: Option<f64>,
}

// -- Trust --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReputationThresholds {
    /// Minimum score for trusted reputation tier.
    pub trusted: f64,
    /// Minimum score for established reputation tier.
    pub established: f64,
    /// Minimum score for provisional reputation tier.
    pub provisional: f64,
}

impl Default for ReputationThresholds {
    fn default() -> Self {
        Self {
            trusted: 80.0,
            established: 50.0,
            provisional: 20.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrustConfig {
    /// Risky actions require fresh revocation checks.
    pub risky_requires_fresh_revocation: bool,
    /// Dangerous actions always require fresh revocation checks.
    pub dangerous_requires_fresh_revocation: bool,
    /// Automatically quarantine high-risk extensions.
    pub quarantine_on_high_risk: bool,
    /// Optional override for trust-card cache TTL (seconds).
    /// When `None`, consumers use `timeouts::TRUST_CARD_CACHE_TTL_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_cache_ttl_secs: Option<u64>,
    /// Optional override for trust freshness window (seconds).
    /// When `None`, consumers use `timeouts::TRUST_FRESHNESS_WINDOW_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_window_secs: Option<u64>,
    /// Optional minimum trust score threshold.
    /// When `None`, consumers use the default (0.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trust_score: Option<f64>,
    /// Optional trust score decay factor.
    /// When `None`, consumers use the default (0.95).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decay_factor: Option<f64>,
    /// Optional trust-card registry signing key (base64-encoded HMAC key).
    /// Validated runtime configurations must set this fail-closed trust boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_signing_key: Option<String>,
    /// Optional reputation tier thresholds (trusted, established, provisional).
    /// When `None`, consumers use defaults (80.0, 50.0, 20.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation_tier_thresholds: Option<ReputationThresholds>,
    /// Optional test coverage percentage threshold for certification.
    /// When `None`, consumers use the default (80.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_coverage_threshold_pct: Option<f64>,
}

// -- Replay --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayConfig {
    /// Persist high-severity replay artifacts.
    pub persist_high_severity: bool,
    /// Deterministic bundle export format version.
    pub bundle_version: String,
    /// Maximum permitted replay capsule freshness window (seconds).
    pub max_replay_capsule_freshness_secs: u64,
    /// Optional override for capsule freshness check (seconds).
    /// When `None`, consumers use `timeouts::REPLAY_CAPSULE_FRESHNESS_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_freshness_secs: Option<u64>,
    /// Maximum submissions per verifier per window for anti-gaming rate limiting.
    /// When `None`, consumers use the default of 100 submissions per window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_submissions_per_window: Option<u32>,
}

// -- Registry --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryConfig {
    /// Enforce signature and provenance gates.
    pub require_signatures: bool,
    /// Require provenance metadata.
    pub require_provenance: bool,
    /// Minimum assurance level (1-5).
    pub minimum_assurance_level: u8,
    /// Optional stable builder identity for CLI-published provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_identity: Option<String>,
}

// -- Fleet --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetConfig {
    /// Optional override for the persisted fleet shared-state directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    /// Optional stable node identifier for fleet agent mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Optional default poll interval for fleet agent mode (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_seconds: Option<u64>,
    /// Fleet convergence timeout for quarantine/release operations (seconds).
    pub convergence_timeout_seconds: u64,
    /// Optional override for fleet barrier timeout (milliseconds).
    /// When `None`, consumers use `timeouts::FLEET_BARRIER_TIMEOUT_MS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_timeout_ms: Option<u64>,
    /// Allow degraded file-transport mode when asupersync-transport is not available.
    #[serde(default)]
    pub allow_degraded_file_transport: bool,
    /// Base URL of a live fleet coordinator (`franken-node fleet serve`). When
    /// set, fleet commands and `trust quarantine` use the coordinator's HTTP
    /// API instead of the local durable store. Plaintext `http://` is accepted
    /// only for loopback hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_url: Option<String>,
    /// File holding the coordinator's bearer token (required with
    /// `control_plane_url`; `fleet serve` writes it with `--generate-token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_token_path: Option<PathBuf>,
}

// -- Observability --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservabilityConfig {
    /// Stable metrics namespace for automation.
    pub namespace: String,
    /// Emit structured audit events.
    pub emit_structured_audit_events: bool,
    /// Optional cap on active on-disk receipts before older entries are archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_receipts: Option<usize>,
}

// -- Remote --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteConfig {
    /// Default TTL for remote idempotency entries (seconds).
    pub idempotency_ttl_secs: u64,
}

// -- Security --

/// Containment backend accepted for explicit child-process spawning.
///
/// Bubblewrap is intentionally the only current variant. Unknown backend names
/// fail TOML deserialization instead of silently falling back to an uncontained
/// execution path.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ChildProcessSpawnBackend {
    #[default]
    Bubblewrap,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One exact executable identity authorized by the signed process policy.
/// The alias is the key in `allowed_executables`; ambient `PATH` lookup is
/// never part of process dispatch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChildProcessExecutablePolicy {
    pub path: PathBuf,
    /// Lowercase SHA-256 of the executable bytes.
    pub sha256: String,
    /// Explicit opt-in to execute a root-owned, non-writable system inode
    /// directly via its held descriptor so multicall system utilities (e.g.
    /// Ubuntu 26.04 uutils coreutils) retain their real `/proc/self/exe`
    /// basename while still verifying root ancestry and exact SHA-256 on every
    /// launch. Defaults to `false` (sealed immutable memfd snapshot).
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted_system: bool,
}

/// Signed resource ceilings for every provider instance and child operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChildProcessResourceLimits {
    pub max_children: u64,
    pub max_executable_path_bytes: u64,
    pub max_executable_bytes: u64,
    pub max_argv_count: u64,
    pub max_argv_bytes: u64,
    pub max_env_count: u64,
    pub max_env_bytes: u64,
    pub max_cwd_bytes: u64,
    pub max_prelaunch_bytes: u64,
    pub max_request_bytes: u64,
    pub max_stdin_bytes: u64,
    pub max_output_bytes: u64,
    pub max_runtime_millis: u64,
}

impl Default for ChildProcessResourceLimits {
    fn default() -> Self {
        Self {
            max_children: 4,
            max_executable_path_bytes: 4 * 1024,
            max_executable_bytes: 128 * 1024 * 1024,
            max_argv_count: 128,
            max_argv_bytes: 64 * 1024,
            max_env_count: 128,
            max_env_bytes: 64 * 1024,
            max_cwd_bytes: 4 * 1024,
            max_prelaunch_bytes: 128 * 1024,
            max_request_bytes: 16 * 1024 * 1024,
            max_stdin_bytes: 1024 * 1024,
            max_output_bytes: 4 * 1024 * 1024,
            max_runtime_millis: 30_000,
        }
    }
}

/// Operator-owned process policy committed into the capability-token subject.
/// Every bare command resolves through this map to one exact absolute path and
/// digest; environment, cwd, shell, and resource authority are explicit too.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChildProcessExecutionPolicy {
    #[serde(default)]
    pub allowed_executables: BTreeMap<String, ChildProcessExecutablePolicy>,
    pub jailed_cwd_root: PathBuf,
    #[serde(default)]
    pub allow_shell: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_executable_alias: Option<String>,
    #[serde(default)]
    pub allowed_env_keys: BTreeSet<String>,
    #[serde(default)]
    pub fixed_env: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: ChildProcessResourceLimits,
}

impl std::fmt::Debug for ChildProcessExecutionPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildProcessExecutionPolicy")
            .field("allowed_executables", &self.allowed_executables)
            .field("jailed_cwd_root", &self.jailed_cwd_root)
            .field("allow_shell", &self.allow_shell)
            .field("shell_executable_alias", &self.shell_executable_alias)
            .field("allowed_env_keys", &self.allowed_env_keys)
            .field("fixed_env_keys", &self.fixed_env.keys().collect::<Vec<_>>())
            .field("limits", &self.limits)
            .finish()
    }
}

/// Explicit, signed opt-in for the impossible-by-default process-spawn
/// capability.
///
/// Merely configuring this block does not grant the capability. The runtime
/// verifies the token against the resolved policy subject and the external
/// operator trust anchor, then proves backend readiness before any execution
/// path may consume the resulting admission proof.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChildProcessSpawnConfig {
    pub token: CapabilityToken,
    #[serde(default)]
    pub backend: ChildProcessSpawnBackend,
    /// Absolute path to the operator-managed Bubblewrap executable.
    pub binary_path: PathBuf,
    /// Exact command/environment/cwd/resource policy covered by the token.
    pub execution_policy: ChildProcessExecutionPolicy,
}

impl std::fmt::Debug for ChildProcessSpawnConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildProcessSpawnConfig")
            .field("token_id", &self.token.token_id)
            .field("capability", &self.token.capability)
            .field("backend", &self.backend)
            .field("binary_path", &self.binary_path)
            .field("execution_policy", &self.execution_policy)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityConfig {
    /// Maximum time the system may remain in degraded mode before suspension.
    pub max_degraded_duration_secs: u64,

    /// Maximum number of configuration merge decisions retained in diagnostics.
    #[serde(default = "default_max_merge_decisions")]
    pub max_merge_decisions: usize,

    /// Optional Ed25519 private signing key path for live decision-receipt export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_receipt_signing_key_path: Option<PathBuf>,

    /// List of authorized API keys for control-plane access.
    #[serde(default)]
    pub authorized_api_keys: std::collections::BTreeSet<String>,

    /// Network egress policy enforcement mode.
    #[serde(default)]
    pub network_policy: NetworkPolicyConfig,

    /// Signed, policy-bound opt-in for child-process spawning. No runtime
    /// profile supplies this value by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_process_spawn: Option<ChildProcessSpawnConfig>,

    /// Operator-signed information-flow declassification rules (`[security.ifc]`).
    #[serde(default, skip_serializing_if = "IfcConfig::is_empty")]
    pub ifc: IfcConfig,
}

impl std::fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityConfig")
            .field(
                "max_degraded_duration_secs",
                &self.max_degraded_duration_secs,
            )
            .field("max_merge_decisions", &self.max_merge_decisions)
            .field(
                "decision_receipt_signing_key_path",
                &self.decision_receipt_signing_key_path,
            )
            .field("authorized_api_keys", &"[REDACTED]")
            .field("network_policy", &self.network_policy)
            .field("child_process_spawn", &self.child_process_spawn)
            .field("ifc", &self.ifc)
            .finish()
    }
}

/// Domain-separation prefix for operator-signed `[security.ifc.declassify]` rules.
pub const IFC_DECLASSIFY_RULE_DOMAIN: &[u8] = b"franken-node:ifc-declassify-rule:v1:";

/// Maximum lifetime (`30` days) for an operator-signed IFC declassification rule.
pub const MAX_IFC_DECLASSIFY_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Maximum number of IFC declassification rules permitted per configuration.
pub const MAX_IFC_DECLASSIFY_RULES: usize = 64;

/// Information-flow control configuration (`[security.ifc]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct IfcConfig {
    /// Operator-signed sink declassification rules (`[[security.ifc.declassify]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declassify: Vec<IfcDeclassifyRuleConfig>,
}

impl IfcConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.declassify.is_empty()
    }

    /// Validate syntactic, bound, and label invariants independent of runtime clock/keys.
    pub fn validate_shape(&self) -> Result<(), ConfigError> {
        if self.declassify.len() > MAX_IFC_DECLASSIFY_RULES {
            return Err(ConfigError::ValidationFailed(format!(
                "security.ifc.declassify exceeds maximum rule count ({MAX_IFC_DECLASSIFY_RULES})"
            )));
        }
        for (idx, rule) in self.declassify.iter().enumerate() {
            rule.validate_shape().map_err(|reason| {
                ConfigError::ValidationFailed(format!("security.ifc.declassify[{idx}]: {reason}"))
            })?;
        }
        Ok(())
    }
}

/// Canonical signing payload for [`IfcDeclassifyRuleConfig`].
#[derive(Serialize)]
struct IfcDeclassifySigningPayload<'a> {
    sink: &'a str,
    labels: &'a BTreeSet<String>,
    actor: &'a str,
    purpose: &'a str,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

/// Operator-signed sink declassification rule (`[[security.ifc.declassify]]`,
/// `bd-reality-20260923-26n9r.13`).
///
/// Unauthenticated configuration text never grants declassification authority:
/// every rule must carry a strict Ed25519 signature verified against the
/// project's operator receipt trust anchor before guest execution begins.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IfcDeclassifyRuleConfig {
    /// Exact target network sink (`host:port` or `http(s)://host[:port]`, no wildcards).
    pub sink: String,
    /// Secret labels authorized to cross this sink (`secret_file`, `secret_environment`).
    pub labels: BTreeSet<String>,
    /// Operator identity recorded in emitted [`DeclassificationReceipt`](crate::security::lineage_tracker::DeclassificationReceipt)s.
    pub actor: String,
    /// Audited operational purpose recorded in emitted [`DeclassificationReceipt`](crate::security::lineage_tracker::DeclassificationReceipt)s.
    pub purpose: String,
    /// Issuance timestamp in Unix epoch milliseconds.
    pub issued_at_ms: u64,
    /// Expiration timestamp in Unix epoch milliseconds (`> issued_at_ms`).
    pub expires_at_ms: u64,
    /// Lowercase 64-hex Ed25519 public key of the signing operator.
    pub signer_public_key_hex: String,
    /// Lowercase 128-hex Ed25519 signature over the canonical domain-separated rule payload.
    pub signature_hex: String,
}

impl IfcDeclassifyRuleConfig {
    /// Normalize an exact network sink (`host:port`, `[ipv6]:port`, or `http(s)://host[:port][/]`)
    /// to lowercase `host:port`, rejecting wildcards, userinfo, non-root paths, and invalid ports.
    pub fn normalize_network_sink(raw: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("sink must not be empty".to_string());
        }
        if trimmed.contains('*')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
            || trimmed.chars().any(char::is_control)
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(format!(
                "sink `{trimmed}` must be an exact host:port or http(s) origin without wildcards or userinfo"
            ));
        }

        let (authority, default_port) = if let Some(rest) = trimmed.strip_prefix("https://") {
            let authority = rest.strip_suffix('/').unwrap_or(rest);
            if authority.contains('/') {
                return Err(format!(
                    "sink `{trimmed}` must not include a URL path beyond `/`"
                ));
            }
            (authority, Some(443_u16))
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            let authority = rest.strip_suffix('/').unwrap_or(rest);
            if authority.contains('/') {
                return Err(format!(
                    "sink `{trimmed}` must not include a URL path beyond `/`"
                ));
            }
            (authority, Some(80_u16))
        } else if trimmed.contains("://") || trimmed.contains('/') {
            return Err(format!(
                "sink `{trimmed}` uses an unsupported scheme or path; expected host:port or http(s)://host[:port]"
            ));
        } else {
            (trimmed, None)
        };

        let (host_part, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let (ipv6_host, rest) = after_bracket
                .split_once(']')
                .ok_or_else(|| format!("sink `{trimmed}` has unclosed IPv6 bracket"))?;
            if ipv6_host.is_empty() || ipv6_host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("sink `{trimmed}` has invalid IPv6 literal"));
            }
            let port = if let Some(port_str) = rest.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| format!("sink `{trimmed}` has invalid TCP port"))?
            } else if rest.is_empty() {
                default_port
                    .ok_or_else(|| format!("sink `{trimmed}` must include an explicit :port"))?
            } else {
                return Err(format!(
                    "sink `{trimmed}` has trailing characters after IPv6 literal"
                ));
            };
            (format!("[{}]", ipv6_host.to_ascii_lowercase()), port)
        } else if let Some((host, port_str)) = authority.rsplit_once(':') {
            if host.is_empty() || host.contains(':') {
                return Err(format!(
                    "sink `{trimmed}` has invalid host (wrap IPv6 literals in brackets)"
                ));
            }
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("sink `{trimmed}` has invalid TCP port"))?;
            (host.to_ascii_lowercase(), port)
        } else {
            let port = default_port
                .ok_or_else(|| format!("sink `{trimmed}` must include an explicit :port"))?;
            if authority.is_empty() {
                return Err(format!("sink `{trimmed}` has empty host"));
            }
            (authority.to_ascii_lowercase(), port)
        };

        Ok(format!("{host_part}:{port}"))
    }

    pub fn canonical_signing_bytes(
        normalized_sink: &str,
        labels: &BTreeSet<String>,
        actor: &str,
        purpose: &str,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Vec<u8>, String> {
        let payload = IfcDeclassifySigningPayload {
            sink: normalized_sink,
            labels,
            actor,
            purpose,
            issued_at_ms,
            expires_at_ms,
        };
        let json_bytes = serde_json::to_vec(&payload)
            .map_err(|err| format!("failed serializing IFC declassification payload: {err}"))?;
        let mut message = Vec::with_capacity(IFC_DECLASSIFY_RULE_DOMAIN.len() + json_bytes.len());
        message.extend_from_slice(IFC_DECLASSIFY_RULE_DOMAIN);
        message.extend_from_slice(&json_bytes);
        Ok(message)
    }

    pub fn canonicalize_ifc_label(raw: &str) -> Result<String, String> {
        use crate::security::lineage_tracker::{SECRET_ENVIRONMENT_LABEL, SECRET_FILE_LABEL};

        match raw.trim() {
            "secret_file" | SECRET_FILE_LABEL => Ok(SECRET_FILE_LABEL.to_string()),
            "secret_environment" | SECRET_ENVIRONMENT_LABEL => {
                Ok(SECRET_ENVIRONMENT_LABEL.to_string())
            }
            other => Err(format!(
                "unsupported IFC label `{other}`; expected `secret_file` (`{SECRET_FILE_LABEL}`) or `secret_environment` (`{SECRET_ENVIRONMENT_LABEL}`)"
            )),
        }
    }

    /// Construct and Ed25519-sign a canonical [`IfcDeclassifyRuleConfig`].
    pub fn sign(
        sink: &str,
        labels: BTreeSet<String>,
        actor: &str,
        purpose: &str,
        issued_at_ms: u64,
        expires_at_ms: u64,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, String> {
        use ed25519_dalek::Signer as _;

        let normalized_sink = Self::normalize_network_sink(sink)?;
        let labels = labels
            .iter()
            .map(|label| Self::canonicalize_ifc_label(label))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let actor = actor.trim().to_string();
        let purpose = purpose.trim().to_string();
        let message = Self::canonical_signing_bytes(
            &normalized_sink,
            &labels,
            &actor,
            &purpose,
            issued_at_ms,
            expires_at_ms,
        )?;
        let signature = signing_key.sign(&message);
        let rule = Self {
            sink: normalized_sink,
            labels,
            actor,
            purpose,
            issued_at_ms,
            expires_at_ms,
            signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(signature.to_bytes()),
        };
        rule.validate_shape()?;
        Ok(rule)
    }

    pub fn validate_shape(&self) -> Result<String, String> {
        use crate::security::lineage_tracker::{SECRET_ENVIRONMENT_LABEL, SECRET_FILE_LABEL};

        let normalized_sink = Self::normalize_network_sink(&self.sink)?;
        if self.labels.is_empty() {
            return Err("labels must contain at least one secret label".to_string());
        }
        for label in &self.labels {
            if label != SECRET_FILE_LABEL && label != SECRET_ENVIRONMENT_LABEL {
                return Err(format!(
                    "unsupported IFC label `{label}`; expected `{SECRET_FILE_LABEL}` or `{SECRET_ENVIRONMENT_LABEL}`"
                ));
            }
        }
        if self.actor.trim().is_empty() || self.actor.chars().any(char::is_control) {
            return Err("actor must be non-empty without control characters".to_string());
        }
        if self.purpose.trim().is_empty() || self.purpose.chars().any(char::is_control) {
            return Err("purpose must be non-empty without control characters".to_string());
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err("expires_at_ms must be greater than issued_at_ms".to_string());
        }
        let ttl_ms = self.expires_at_ms.saturating_sub(self.issued_at_ms);
        if ttl_ms > MAX_IFC_DECLASSIFY_TTL_MS {
            return Err(format!(
                "rule TTL {ttl_ms}ms exceeds maximum {MAX_IFC_DECLASSIFY_TTL_MS}ms"
            ));
        }
        if self.signer_public_key_hex.len() != 64
            || !self
                .signer_public_key_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("signer_public_key_hex must be 64 lowercase hex characters".to_string());
        }
        if self.signature_hex.len() != 128
            || !self
                .signature_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("signature_hex must be 128 lowercase hex characters".to_string());
        }
        Ok(normalized_sink)
    }

    /// Authenticate this rule against the project's trusted operator Ed25519 verifying key
    /// and current Unix timestamp (`current_time_ms`), returning the normalized `host:port` sink.
    pub fn verify_against_verifying_key(
        &self,
        trusted_verifying_key: &ed25519_dalek::VerifyingKey,
        current_time_ms: u64,
    ) -> Result<String, String> {
        let normalized_sink = self.validate_shape()?;
        let expected_pk_hex = hex::encode(trusted_verifying_key.to_bytes());
        if !bool::from(
            self.signer_public_key_hex
                .as_bytes()
                .ct_eq(expected_pk_hex.as_bytes()),
        ) {
            return Err(format!(
                "signer_public_key_hex `{}` does not match project operator trust anchor `{expected_pk_hex}`",
                self.signer_public_key_hex
            ));
        }
        if self.issued_at_ms > current_time_ms {
            return Err(format!(
                "declassification rule issued_at_ms ({}) is in the future (now={current_time_ms})",
                self.issued_at_ms
            ));
        }
        if current_time_ms >= self.expires_at_ms {
            return Err(format!(
                "declassification rule expired at {} (now={current_time_ms})",
                self.expires_at_ms
            ));
        }
        let sig_bytes: [u8; 64] = hex::decode(&self.signature_hex)
            .map_err(|_| "signature_hex is not valid hex".to_string())?
            .try_into()
            .map_err(|_| "signature_hex must decode to 64 bytes".to_string())?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        let message = Self::canonical_signing_bytes(
            &normalized_sink,
            &self.labels,
            self.actor.trim(),
            self.purpose.trim(),
            self.issued_at_ms,
            self.expires_at_ms,
        )?;
        trusted_verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| {
                "Ed25519 signature verification failed for IFC declassification rule".to_string()
            })?;
        Ok(normalized_sink)
    }
}

/// SSRF enforcement mode for network policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SsrfEnforcementMode {
    /// No SSRF protection - all requests allowed.
    None,
    /// Monitor mode - violations are logged but requests proceed.
    Monitor,
    /// Block mode - violations terminate the runtime process.
    #[default]
    Block,
}

/// Network egress policy configuration for spawned runtime processes.
///
/// Unknown keys are rejected: a mistyped security switch (e.g. a `mode = ...`
/// line) must fail loudly instead of being silently ignored
/// (bd-reality-20260923-26n9r.17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyConfig {
    /// SSRF enforcement mode: none, monitor, or block.
    #[serde(default)]
    pub ssrf_enforcement: SsrfEnforcementMode,

    /// Whether to enforce SSRF protection (block private/internal IPs).
    /// Deprecated: use ssrf_enforcement instead.
    #[serde(default = "default_true")]
    pub ssrf_protection_enabled: bool,

    /// Whether to block cloud metadata endpoints (169.254.169.254, etc.).
    #[serde(default = "default_true")]
    pub block_cloud_metadata: bool,

    /// Explicit allowlist of hosts that bypass SSRF checks.
    #[serde(default)]
    pub allowlist: Vec<NetworkAllowlistEntry>,

    /// Whether to log blocked requests (always true in strict mode).
    #[serde(default = "default_true")]
    pub audit_blocked_requests: bool,

    /// bd-3894s slice (5): optional path to a PEM bundle of additional TLS
    /// trust anchors for guest `https` egress (private CAs, test anchors).
    /// The anchors are ADDED to the built-in webpki (Mozilla) roots — they
    /// never replace them. Fail-closed: if the file is missing or unparseable
    /// the run proceeds WITHOUT the extra anchors (https to hosts signed by
    /// them fails certificate verification); it never silently disables TLS
    /// verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_extra_roots_pem_path: Option<String>,
}

/// An entry in the network allowlist.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkAllowlistEntry {
    /// Host pattern (exact match or *.example.com wildcard).
    pub host: String,
    /// Optional port restriction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Reason for the allowlist entry (for audit trail).
    pub reason: String,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkPolicyConfig {
    fn default() -> Self {
        Self {
            ssrf_enforcement: SsrfEnforcementMode::Block, // Fail-closed: block by default
            ssrf_protection_enabled: true,
            block_cloud_metadata: true,
            allowlist: Vec::new(),
            audit_blocked_requests: true,
            tls_extra_roots_pem_path: None,
        }
    }
}

// -- Engine --

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineConfig {
    /// Optional path or command name for the franken_engine binary.
    pub binary_path: Option<PathBuf>,
}

// -- Runtime --

/// JavaScript runtime preference for execution dispatch.
///
/// Controls which runtime is selected for executing JavaScript code.
/// Auto-detection is performed when `Auto` is selected.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PreferredRuntime {
    /// Auto-detect runtime based on availability and compatibility.
    ///
    /// Selection criteria (in priority order):
    /// 1. FrankenEngine if available and compatible
    /// 2. Node.js if available in PATH
    /// 3. Bun if available in PATH
    /// 4. Fallback error if none available
    ///
    /// Auto-detection fires on first execution and caches the result
    /// for the session duration.
    #[default]
    Auto,

    /// Force Node.js runtime.
    ///
    /// Requires Node.js to be available in PATH. Execution will fail
    /// if Node.js is not found or incompatible version detected.
    Node,

    /// Force Bun runtime.
    ///
    /// Requires Bun to be available in PATH. Execution will fail
    /// if Bun is not found or incompatible version detected.
    Bun,

    /// Force FrankenEngine runtime.
    ///
    /// Uses the sibling franken_engine crate for execution. This is
    /// the preferred option for trust-native execution with full
    /// security policy enforcement and replay capabilities.
    FrankenEngine,
}

impl PreferredRuntime {
    /// Return true when runtime selection should be auto-detected.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::PreferredRuntime;
    ///
    /// assert!(PreferredRuntime::Auto.is_auto());
    /// assert!(!PreferredRuntime::Node.is_auto());
    /// ```
    #[must_use]
    pub const fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }
}

impl std::fmt::Display for PreferredRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Node => write!(f, "node"),
            Self::Bun => write!(f, "bun"),
            Self::FrankenEngine => write!(f, "franken-engine"),
        }
    }
}

impl std::str::FromStr for PreferredRuntime {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match normalize_profile_key(s).as_str() {
            "auto" => Ok(Self::Auto),
            "node" => Ok(Self::Node),
            "bun" => Ok(Self::Bun),
            "franken-engine" | "frankenengine" => Ok(Self::FrankenEngine),
            _ => Err(ConfigError::InvalidPreferredRuntime(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Preferred run runtime: auto, node, bun, or franken-engine.
    pub preferred: PreferredRuntime,
    /// Global max in-flight network-bound operations across all lanes.
    pub remote_max_in_flight: usize,
    /// Retry hint for callers when the global bulkhead is saturated.
    pub bulkhead_retry_after_ms: u64,
    /// Per-lane scheduler settings keyed by lane name.
    pub lanes: BTreeMap<String, RuntimeLaneConfig>,
    /// Optional override for graceful drain timeout (milliseconds).
    /// When `None`, consumers use `timeouts::RUNTIME_DRAIN_TIMEOUT_MS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_timeout_ms: Option<u64>,
    /// Allowlisted process reads in the entrypoint and loaded source modules.
    /// The disconnected guest stdin also requires timer authority. This grants
    /// no host input, environment values, filesystem, network or child processes.
    /// `None` denies reads under strict and balanced and allows them under
    /// legacy-risky. Native replay retains the grant and supplied arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_process_shape: Option<bool>,
    /// Opt into bounded native replay capture for every run using this
    /// configuration, including supervised deployment runs. Retains source,
    /// supplied arguments and raw host-I/O results, which may contain secrets.
    /// Omission or false leaves capture disabled unless explicitly requested
    /// with `run --capture-replay` or the dispatcher builder. Capture defaults
    /// to frozen modules; explicit `frozen_modules = false` keeps entry-only
    /// capture. This grants no capabilities or broader replay equivalence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_replay: Option<bool>,
    /// Capture supported literal import/require routes and source bytes before
    /// native execution. Supported CommonJS builtin loads remain subject to
    /// runtime policy. Unknown routes, unsupported builtin forms and computed
    /// loads are refused. This does not grant authority or retain replay data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_modules: Option<bool>,
    /// CLI-selected global ECMAScript Script entry. Travel with the native
    /// worker request so the supervisor and worker capture the same goal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub script_entry: bool,
    /// Opt into relative symlinks contained within the admitted project while
    /// capturing frozen modules, including npm/Bun workspace links. Every path
    /// component is resolved through the descriptor-relative bounded reader;
    /// absolute links, escapes and cycles remain errors. Requires frozen modules.
    /// Omitted or false values retain the default rejection of all symlinks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_module_symlinks: Option<bool>,
    /// Independently retained source-graph commitment required by native frozen
    /// execution. The pin authenticates selection only to its operator-supplied
    /// value; it grants no capabilities and is not publisher provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_module_graph_hash: Option<String>,
    /// Additional package exports/imports conditions for native module loading.
    /// Each request keeps its normal node+import or node+require conditions.
    /// Package document order still determines branch precedence. These names
    /// select source only; they grant no filesystem or runtime capabilities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_conditions: Vec<String>,
    /// Exact host environment variable names that native `run` may expose
    /// through named `process.env.NAME` / `process.env["NAME"]` reads.
    /// Values are snapshotted once inside the authenticated worker, never
    /// inherited implicitly, and the engine labels every returned value Secret.
    /// Raw `process.env` possession, enumeration, mutation, and dynamic-name
    /// access remain denied by lowering.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub environment_allowlist: BTreeSet<String>,
    /// Explicit filesystem write authority for existing project-relative output
    /// directories. A nonempty set grants `fs_write` and confines every guest
    /// mutation to these subtrees, including under `legacy-risky`. Directory
    /// roots must be real, nonsymlink directories at native admission; operator
    /// state, VCS metadata, package-manager controls, and escaped aliases remain
    /// protected. Empty preserves the profile's existing authority. This does
    /// not authorize subprocess filesystem access or weaken publisher ceilings.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub filesystem_write_roots: BTreeSet<String>,
    /// Exact project-relative data outputs. Each parent must exist at admission.
    /// These grant content writes only, without granting a whole directory.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub filesystem_write_files: BTreeSet<String>,
    /// Instruction budget for one `run` of guest code in the native engine,
    /// replacing the profile's default (strict 200M, balanced 1B,
    /// legacy-risky 5B). The wall-clock timeout still applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instructions: Option<u64>,
    /// Registers per call frame for both native execution lanes. Replaces
    /// their profile defaults; valid range is `1..=MAX_NATIVE_REGISTERS`.
    /// This does not grant capabilities or change parser and heap budgets.
    /// Register backing storage has a separate engine slot cap and is not
    /// included in `max_total_memory_bytes` heap accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_registers: Option<u32>,
    /// Maximum guest call depth on both native lanes. Replaces the profile
    /// default; valid range is `1..=MAX_NATIVE_CALL_DEPTH`. Native stack and
    /// other independent engine resource limits continue to apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_call_depth: Option<usize>,
    /// Heap-object allocation ceiling for both native execution lanes. This
    /// counts total allocations until engine live-object reclamation exists;
    /// it is not a live-object count. `None` preserves each lane's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_heap_objects: Option<u32>,
    /// Estimated engine memory ceiling in bytes for both native execution
    /// lanes, excluding console text. This is engine accounting, not a bound
    /// on process RSS. `None` preserves each lane's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_memory_bytes: Option<u64>,
    /// Maximum retained console entries for both native execution lanes.
    /// Exceeding this limit fails the run while preserving earlier output.
    /// Must be positive; the engine's separate console-byte cap still applies.
    /// `None` preserves each lane's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_console_entries: Option<usize>,
    /// Source-byte budget for each entry, required, or imported module in the
    /// native engine. Replaces the profile default; valid range is
    /// `1..=MAX_PARSE_SOURCE_BYTES`. Token and recursion budgets still apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_parse_source_bytes: Option<u64>,
    /// Token budget for each entry, required, or imported module in the native
    /// engine. Replaces the profile default; valid range is
    /// `1..=MAX_PARSE_TOKENS`. Source-byte and recursion budgets still apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_parse_tokens: Option<u64>,
    /// Starting wall-clock source for native execution (`virtual` or `real`).
    /// `None` preserves deterministic `virtual` mode (`1767225600000` epoch,
    /// advancing monotonically across timers and guest instructions). `real`
    /// seeds the starting epoch from host wall-clock time and records that
    /// seed in run decisions and replay captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock_mode: Option<RuntimeWallClockMode>,
    /// Explicit starting virtual wall-clock epoch in Unix milliseconds.
    /// Cannot be combined with `wall_clock_mode = "real"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_epoch_ms: Option<i64>,
}

/// Guest wall-clock seeding mode for native execution (`bd-reality-20260923-26n9r.5`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeWallClockMode {
    #[default]
    Virtual,
    Real,
}

impl std::fmt::Display for RuntimeWallClockMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Virtual => f.write_str("virtual"),
            Self::Real => f.write_str("real"),
        }
    }
}

impl std::str::FromStr for RuntimeWallClockMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "virtual" => Ok(Self::Virtual),
            "real" => Ok(Self::Real),
            other => Err(format!(
                "expected 'virtual' or 'real' for wall_clock_mode, got {other:?}"
            )),
        }
    }
}

/// Effective native parser limits shared by execution and its receipts.
///
/// All three independent limits apply separately to each entry, required, or
/// imported module. Source length is measured in bytes, not Unicode characters.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeParseBudget {
    pub max_source_bytes: u64,
    pub max_token_count: u64,
    pub max_recursion_depth: u64,
}

/// Validate the bounded portable syntax of explicitly granted output roots.
/// The native provider separately admits actual directory identities and checks
/// every mutation, alias, descriptor, and transfer against those identities.
pub fn validate_filesystem_write_roots_shape(roots: &BTreeSet<String>) -> Result<(), String> {
    const MAX_ROOTS: usize = 64;
    const MAX_ROOT_BYTES: usize = 4096;
    const MAX_COMPONENTS: usize = 64;
    const PROTECTED_NAMES: &[&str] = &[
        ".git",
        ".hg",
        ".svn",
        ".beads",
        ".franken-node",
        "node_modules",
        "franken_node.toml",
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "pnpm-lock.yaml",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        "pnpm-workspace.yaml",
    ];
    if roots.len() > MAX_ROOTS {
        return Err(format!(
            "runtime.filesystem_write_roots must contain at most {MAX_ROOTS} directories"
        ));
    }
    for root in roots {
        let invalid = root.is_empty()
            || root.len() > MAX_ROOT_BYTES
            || root.contains(['\\', ':'])
            || root.chars().any(char::is_control)
            || root.split('/').count() > MAX_COMPONENTS
            || root.split('/').any(|component| {
                component.is_empty()
                    || matches!(component, "." | "..")
                    || component.ends_with(['.', ' '])
                    || PROTECTED_NAMES
                        .iter()
                        .any(|reserved| component.eq_ignore_ascii_case(reserved))
            });
        if invalid {
            return Err(
                "runtime.filesystem_write_roots requires bounded, normalized project-relative output directories outside operator, VCS, and package-manager control paths".to_owned(),
            );
        }
    }
    Ok(())
}

/// Validate the complete scope at both configuration and provider admission.
/// A file cannot also denote a subtree or sit beneath a writable directory.
pub fn validate_filesystem_write_scope(
    roots: &BTreeSet<String>,
    files: &BTreeSet<String>,
) -> Result<(), String> {
    validate_filesystem_write_roots_shape(roots)?;
    if roots.len().saturating_add(files.len()) > 64 {
        return Err("runtime.filesystem_write_files and roots allow 64 grants in total".into());
    }
    validate_filesystem_write_roots_shape(files).map_err(|_| {
        "runtime.filesystem_write_files requires normalized project-relative output names outside control paths"
            .to_owned()
    })?;
    for file in files {
        let path = Path::new(file);
        if file.split('/').any(|part| part.starts_with('.'))
            || roots
                .iter()
                .any(|root| path.starts_with(root) || Path::new(root).starts_with(path))
            || files
                .iter()
                .any(|other| other != file && path.starts_with(other))
        {
            return Err(
                "runtime.filesystem_write_files requires non-hidden files disjoint from directory grants and other output paths".into(),
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_module_condition_names(conditions: &[String]) -> Result<(), ConfigError> {
    if conditions.len() > 62
        || conditions.iter().any(|condition| {
            condition.is_empty() || condition.len() > 128 || condition.chars().any(char::is_control)
        })
    {
        return Err(ConfigError::ValidationFailed(
            "runtime.module_conditions (FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS) requires at most 62 nonempty strings of at most 128 bytes without control characters"
                .to_string(),
        ));
    }
    Ok(())
}

impl RuntimeConfig {
    /// Validate the shared product/engine envelope for additive conditions.
    /// Reserve two slots for the request's built-in node and import/require
    /// conditions. Names are exact and never trimmed or silently discarded.
    pub fn validate_module_conditions(&self) -> Result<(), ConfigError> {
        validate_module_condition_names(&self.module_conditions)
    }

    /// Validate before capture, including for directly constructed library configs.
    /// Enabling frozen execution is checked after CLI overrides are applied.
    pub fn validate_frozen_module_graph_hash(&self) -> Result<(), ConfigError> {
        if let Some(hash) = &self.frozen_module_graph_hash
            && !hash.strip_prefix("sha256:").is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(ConfigError::ValidationFailed(
                "runtime.frozen_module_graph_hash must be sha256: followed by 64 lowercase hexadecimal digits"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Resolve the narrow process-metadata grant without changing any other
    /// profile permission. Explicit false also tightens legacy-risky.
    #[must_use]
    pub fn allows_process_shape(&self, profile: Profile) -> bool {
        self.allow_process_shape
            .unwrap_or(profile == Profile::LegacyRisky)
    }

    /// Validate the explicit environment-name grant before native admission.
    ///
    /// Product-internal worker/authentication namespaces are never guest
    /// environment inputs, even when an operator tries to allowlist them.
    pub fn validate_environment_allowlist(&self) -> Result<(), ConfigError> {
        const MAX_ENTRIES: usize = 4096;
        const MAX_NAME_BYTES: usize = 4096;
        if self.environment_allowlist.len() > MAX_ENTRIES {
            return Err(ConfigError::ValidationFailed(format!(
                "runtime.environment_allowlist must contain at most {MAX_ENTRIES} names"
            )));
        }
        for name in &self.environment_allowlist {
            if name.is_empty()
                || name.len() > MAX_NAME_BYTES
                || name.contains('\0')
                || name.contains('=')
                || name.starts_with("FRANKEN_NODE_INTERNAL_")
            {
                return Err(ConfigError::ValidationFailed(
                    "runtime.environment_allowlist contains an invalid or reserved name".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Validate portable directory spellings before native admission resolves
    /// them against the selected project. Filesystem identity and containment
    /// remain checks at the host-I/O boundary, not assumptions from this text.
    pub fn validate_filesystem_write_roots(&self) -> Result<(), ConfigError> {
        validate_filesystem_write_scope(&self.filesystem_write_roots, &self.filesystem_write_files)
            .map_err(ConfigError::ValidationFailed)
    }

    #[must_use]
    pub fn has_scoped_filesystem_writes(&self) -> bool {
        !self.filesystem_write_roots.is_empty() || !self.filesystem_write_files.is_empty()
    }

    /// Effective per-lane instruction ceiling, shared by native execution and
    /// fleet-policy intersection so a fleet restriction cannot raise a tighter
    /// implicit profile budget when profile defaults change.
    #[must_use]
    pub fn effective_instruction_budget(&self, profile: Profile) -> u64 {
        self.max_instructions.unwrap_or(match profile {
            Profile::Strict => 200_000_000,
            Profile::Balanced => 1_000_000_000,
            Profile::LegacyRisky => 5_000_000_000,
        })
    }

    /// Reject invalid explicit native execution budgets before admission.
    ///
    /// Both configuration resolution and native dispatch invoke this check so
    /// direct Rust callers cannot bypass it by assigning public config fields.
    /// Console capacity zero is refused because the engine interprets it as
    /// discarding output, which would violate the product's output contract.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ValidationFailed`] naming the config field and
    /// environment variable when an explicit budget is zero or exceeds its
    /// supported register-window or call-depth cap.
    pub fn validate_execution_budget(&self) -> Result<(), ConfigError> {
        for (is_zero, field, env_key) in [
            (
                self.max_instructions == Some(0),
                "runtime.max_instructions",
                "FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS",
            ),
            (
                self.max_heap_objects == Some(0),
                "runtime.max_heap_objects",
                "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS",
            ),
            (
                self.max_total_memory_bytes == Some(0),
                "runtime.max_total_memory_bytes",
                "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES",
            ),
            (
                self.max_console_entries == Some(0),
                "runtime.max_console_entries",
                "FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES",
            ),
        ] {
            if is_zero {
                return Err(ConfigError::ValidationFailed(format!(
                    "{field} must be > 0 ({env_key})"
                )));
            }
        }
        if let Some(value) = self.max_registers
            && !(1..=MAX_NATIVE_REGISTERS).contains(&value)
        {
            return Err(ConfigError::ValidationFailed(format!(
                "runtime.max_registers must be in 1..={MAX_NATIVE_REGISTERS} \
                 (FRANKEN_NODE_RUNTIME_MAX_REGISTERS); got {value}"
            )));
        }
        if let Some(value) = self.max_call_depth
            && !(1..=MAX_NATIVE_CALL_DEPTH).contains(&value)
        {
            return Err(ConfigError::ValidationFailed(format!(
                "runtime.max_call_depth must be in 1..={MAX_NATIVE_CALL_DEPTH} \
                 (FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH); got {value}"
            )));
        }
        if self.wall_clock_mode == Some(RuntimeWallClockMode::Real) && self.clock_epoch_ms.is_some()
        {
            return Err(ConfigError::ValidationFailed(
                "runtime.clock_epoch_ms cannot be combined with runtime.wall_clock_mode = \"real\" \
                 (FRANKEN_NODE_RUNTIME_CLOCK_EPOCH_MS / FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Return the effective native wall-clock mode (`virtual` by default).
    #[must_use]
    pub fn effective_wall_clock_mode(&self) -> RuntimeWallClockMode {
        self.wall_clock_mode.unwrap_or_default()
    }

    /// Reject invalid explicit parser limits before native engine admission.
    ///
    /// The resolver calls this after applying configuration precedence. Native
    /// dispatch must also call it for configurations constructed directly by
    /// Rust callers, since public fields can bypass the resolver.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ValidationFailed`] naming the config field,
    /// environment variable, and accepted range if a limit is zero or exceeds
    /// the absolute product cap.
    pub fn validate_parse_budget(&self) -> Result<(), ConfigError> {
        if let Some(value) = self.max_parse_source_bytes
            && !(1..=MAX_PARSE_SOURCE_BYTES).contains(&value)
        {
            return Err(ConfigError::ValidationFailed(format!(
                "runtime.max_parse_source_bytes must be in 1..={MAX_PARSE_SOURCE_BYTES} \
                 (FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES); got {value}"
            )));
        }
        if let Some(value) = self.max_parse_tokens
            && !(1..=MAX_PARSE_TOKENS).contains(&value)
        {
            return Err(ConfigError::ValidationFailed(format!(
                "runtime.max_parse_tokens must be in 1..={MAX_PARSE_TOKENS} \
                 (FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS); got {value}"
            )));
        }
        Ok(())
    }

    /// Resolve the native parser budget for a runtime policy profile.
    ///
    /// Explicit source-byte and token overrides replace only their respective
    /// limits. Recursion depth remains governed by the profile. Configuration
    /// loading validates overrides against the absolute caps; callers that
    /// construct configs directly must call [`Self::validate_parse_budget`]
    /// before admission. This method never silently clamps an invalid value.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{Profile, RuntimeConfig};
    ///
    /// let mut config = RuntimeConfig::balanced_defaults();
    /// config.max_parse_tokens = Some(131_072);
    /// let budget = config.effective_parse_budget(Profile::Balanced);
    /// assert_eq!(budget.max_source_bytes, 1_048_576);
    /// assert_eq!(budget.max_token_count, 131_072);
    /// assert_eq!(budget.max_recursion_depth, 256);
    /// ```
    #[must_use]
    pub fn effective_parse_budget(&self, profile: Profile) -> RuntimeParseBudget {
        let (max_source_bytes, max_token_count, max_recursion_depth) = match profile {
            Profile::Strict => (256_000, 32_768, 128),
            Profile::Balanced => (1_048_576, 65_536, 256),
            Profile::LegacyRisky => (2_097_152, 131_072, 384),
        };
        RuntimeParseBudget {
            max_source_bytes: self.max_parse_source_bytes.unwrap_or(max_source_bytes),
            max_token_count: self.max_parse_tokens.unwrap_or(max_token_count),
            max_recursion_depth,
        }
    }

    /// Return strict runtime lane and bulkhead defaults.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{LaneOverflowPolicy, RuntimeConfig};
    ///
    /// let config = RuntimeConfig::strict_defaults();
    /// assert_eq!(config.remote_max_in_flight, 32);
    /// assert_eq!(
    ///     config.lanes["cancel"].overflow_policy,
    ///     LaneOverflowPolicy::Reject
    /// );
    /// ```
    #[must_use]
    pub fn strict_defaults() -> Self {
        Self {
            preferred: PreferredRuntime::Auto,
            remote_max_in_flight: 32,
            bulkhead_retry_after_ms: 100,
            lanes: default_runtime_lanes(
                RuntimeLaneConfig::new(8, 100, 16, 25, LaneOverflowPolicy::Reject),
                RuntimeLaneConfig::new(12, 80, 24, 50, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(16, 60, 32, 75, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(4, 20, 32, 100, LaneOverflowPolicy::ShedOldest),
            ),
            drain_timeout_ms: None,
            allow_process_shape: None,
            capture_replay: None,
            frozen_modules: None,
            script_entry: false,
            frozen_module_symlinks: None,
            frozen_module_graph_hash: None,
            module_conditions: Vec::new(),
            environment_allowlist: BTreeSet::new(),
            filesystem_write_roots: BTreeSet::new(),
            filesystem_write_files: BTreeSet::new(),
            max_instructions: None,
            max_registers: None,
            max_call_depth: None,
            max_heap_objects: None,
            max_total_memory_bytes: None,
            max_console_entries: None,
            max_parse_source_bytes: None,
            max_parse_tokens: None,
            wall_clock_mode: None,
            clock_epoch_ms: None,
        }
    }

    /// Return balanced runtime lane and bulkhead defaults.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::RuntimeConfig;
    ///
    /// let config = RuntimeConfig::balanced_defaults();
    /// assert_eq!(config.remote_max_in_flight, 50);
    /// assert!(config.lanes.contains_key("realtime"));
    /// ```
    #[must_use]
    pub fn balanced_defaults() -> Self {
        Self {
            preferred: PreferredRuntime::Auto,
            remote_max_in_flight: 50,
            bulkhead_retry_after_ms: 50,
            lanes: default_runtime_lanes(
                RuntimeLaneConfig::new(12, 100, 24, 25, LaneOverflowPolicy::Reject),
                RuntimeLaneConfig::new(16, 80, 32, 50, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(24, 60, 48, 75, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(8, 20, 64, 100, LaneOverflowPolicy::ShedOldest),
            ),
            drain_timeout_ms: None,
            allow_process_shape: None,
            capture_replay: None,
            frozen_modules: None,
            script_entry: false,
            frozen_module_symlinks: None,
            frozen_module_graph_hash: None,
            module_conditions: Vec::new(),
            environment_allowlist: BTreeSet::new(),
            filesystem_write_roots: BTreeSet::new(),
            filesystem_write_files: BTreeSet::new(),
            max_instructions: None,
            max_registers: None,
            max_call_depth: None,
            max_heap_objects: None,
            max_total_memory_bytes: None,
            max_console_entries: None,
            max_parse_source_bytes: None,
            max_parse_tokens: None,
            wall_clock_mode: None,
            clock_epoch_ms: None,
        }
    }

    /// Return legacy-compatible runtime lane and bulkhead defaults.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::RuntimeConfig;
    ///
    /// let config = RuntimeConfig::legacy_defaults();
    /// assert_eq!(config.remote_max_in_flight, 100);
    /// assert_eq!(config.bulkhead_retry_after_ms, 20);
    /// ```
    #[must_use]
    pub fn legacy_defaults() -> Self {
        Self {
            preferred: PreferredRuntime::Auto,
            remote_max_in_flight: 100,
            bulkhead_retry_after_ms: 20,
            lanes: default_runtime_lanes(
                RuntimeLaneConfig::new(20, 80, 48, 25, LaneOverflowPolicy::Reject),
                RuntimeLaneConfig::new(28, 60, 64, 50, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(40, 40, 96, 75, LaneOverflowPolicy::EnqueueWithTimeout),
                RuntimeLaneConfig::new(16, 20, 128, 100, LaneOverflowPolicy::ShedOldest),
            ),
            drain_timeout_ms: None,
            allow_process_shape: None,
            capture_replay: None,
            frozen_modules: None,
            script_entry: false,
            frozen_module_symlinks: None,
            frozen_module_graph_hash: None,
            module_conditions: Vec::new(),
            environment_allowlist: BTreeSet::new(),
            filesystem_write_roots: BTreeSet::new(),
            filesystem_write_files: BTreeSet::new(),
            max_instructions: None,
            max_registers: None,
            max_call_depth: None,
            max_heap_objects: None,
            max_total_memory_bytes: None,
            max_console_entries: None,
            max_parse_source_bytes: None,
            max_parse_tokens: None,
            wall_clock_mode: None,
            clock_epoch_ms: None,
        }
    }
}

fn default_runtime_lanes(
    cancel: RuntimeLaneConfig,
    timed: RuntimeLaneConfig,
    realtime: RuntimeLaneConfig,
    background: RuntimeLaneConfig,
) -> BTreeMap<String, RuntimeLaneConfig> {
    let mut lanes = BTreeMap::new();
    lanes.insert("cancel".to_string(), cancel);
    lanes.insert("timed".to_string(), timed);
    lanes.insert("realtime".to_string(), realtime);
    lanes.insert("background".to_string(), background);
    lanes
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeLaneConfig {
    /// Maximum number of concurrent tasks that can execute in this lane.
    ///
    /// Controls the parallelism level for the lane. Higher values allow more
    /// concurrent execution but consume more resources. Typical range: 4-16.
    /// Default varies by lane type (e.g., 8 for high-priority, 4 for background).
    pub max_concurrent: usize,

    /// Priority weight for scheduler lane ordering.
    ///
    /// Higher values get scheduled before lower values when multiple lanes have
    /// pending tasks. Used for proportional scheduling algorithms.
    /// Typical range: 20-100, where 100 = highest priority, 20 = background.
    pub priority_weight: u32,

    /// Maximum number of tasks that can be queued in this lane.
    ///
    /// When this limit is reached, the overflow_policy determines behavior.
    /// Higher values provide more buffering but consume more memory.
    /// Typical range: 16-32 depending on lane priority and expected load.
    pub queue_limit: usize,

    /// Timeout in milliseconds for enqueue operations when using EnqueueWithTimeout policy.
    ///
    /// Maximum time to wait when trying to enqueue a task in a full lane.
    /// Only applies when overflow_policy is EnqueueWithTimeout.
    /// Typical range: 25-100ms, with lower values for high-priority lanes.
    pub enqueue_timeout_ms: u64,

    /// Policy for handling queue overflow when queue_limit is exceeded.
    ///
    /// - Reject: Immediately reject new tasks when queue is full
    /// - EnqueueWithTimeout: Wait up to enqueue_timeout_ms for space
    /// - ShedOldest: Remove oldest queued task to make room for new one
    pub overflow_policy: LaneOverflowPolicy,
}

impl RuntimeLaneConfig {
    /// Create a runtime lane configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::{LaneOverflowPolicy, RuntimeLaneConfig};
    ///
    /// let lane = RuntimeLaneConfig::new(
    ///     8,
    ///     100,
    ///     32,
    ///     25,
    ///     LaneOverflowPolicy::EnqueueWithTimeout,
    /// );
    ///
    /// assert_eq!(lane.max_concurrent, 8);
    /// assert_eq!(lane.overflow_policy, LaneOverflowPolicy::EnqueueWithTimeout);
    /// ```
    #[must_use]
    pub fn new(
        max_concurrent: usize,
        priority_weight: u32,
        queue_limit: usize,
        enqueue_timeout_ms: u64,
        overflow_policy: LaneOverflowPolicy,
    ) -> Self {
        Self {
            max_concurrent,
            priority_weight,
            queue_limit,
            enqueue_timeout_ms,
            overflow_policy,
        }
    }
}

/// Policy for handling task queue overflow when a lane reaches its queue_limit.
///
/// Different policies provide trade-offs between throughput, latency, and
/// resource usage when the task scheduler becomes overloaded.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LaneOverflowPolicy {
    /// Immediately reject new tasks when the queue is full.
    ///
    /// **Behavior:** New tasks fail immediately with an error.
    /// **Performance:** Fastest policy with no blocking or memory growth.
    /// **Use cases:** High-priority lanes where latency is critical,
    /// systems with external retry logic, or when backpressure is preferred.
    Reject,

    /// Wait up to enqueue_timeout_ms for space in the queue before rejecting.
    ///
    /// **Behavior:** Block new tasks briefly, hoping space becomes available.
    /// **Performance:** Moderate latency impact, may improve throughput.
    /// **Use cases:** Medium-priority lanes with bursty workloads,
    /// when brief delays are acceptable to avoid dropping tasks.
    EnqueueWithTimeout,

    /// Remove the oldest queued task to make room for the new one.
    ///
    /// **Behavior:** Always accepts new tasks by evicting old ones.
    /// **Performance:** Constant memory usage but may waste work on evicted tasks.
    /// **Use cases:** Background lanes, telemetry, or when newer tasks
    /// are more valuable than older ones (time-sensitive data).
    ShedOldest,
}

impl std::fmt::Display for LaneOverflowPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reject => write!(f, "reject"),
            Self::EnqueueWithTimeout => write!(f, "enqueue-with-timeout"),
            Self::ShedOldest => write!(f, "shed-oldest"),
        }
    }
}

// -- Thresholds --

const DEFAULT_THRESHOLD_MAX_FAILURE_RATE: f64 = 0.05;
const DEFAULT_THRESHOLD_MIN_QUALITY_SCORE: f64 = 0.8;
const DEFAULT_THRESHOLD_MAX_VARIANCE_PCT: f64 = 5.0;
const DEFAULT_THRESHOLD_REGRESSION_THRESHOLD_PCT: f64 = 10.0;
const DEFAULT_THRESHOLD_MIN_RESILIENCE_SCORE: f64 = 0.7;

/// Algorithmic and statistical threshold constants that don't fit in a
/// specific section. All fields are optional; when `None` consumers fall
/// back to their compile-time defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ThresholdsConfig {
    /// Maximum tolerated failed-attempt ratio before a gate, rollout, or
    /// quality check should report unhealthy behavior.
    ///
    /// **Valid range:** finite value in `[0.0, 1.0]`, where `0.0` means no
    /// failures are tolerated and `1.0` means every attempt may fail before
    /// this threshold alone rejects the sample.
    ///
    /// **Default:** when `None`, consumers use
    /// `DEFAULT_THRESHOLD_MAX_FAILURE_RATE` (`0.05`, or 5% failures).
    ///
    /// **Tuning impact:** lower values make canary, migration, and
    /// verifier-style gates stricter and surface reliability regressions
    /// sooner. Higher values reduce false positives for noisy experiments but
    /// can mask real instability.
    ///
    /// **Use cases:** set near `0.0` for strict release validation or
    /// security-sensitive proof checks; relax toward `0.10` for exploratory
    /// benchmarks, load tests, or temporary degraded-mode telemetry.
    ///
    /// **Relationships:** this is an upper bound and should move opposite to
    /// `min_quality_score` and `min_resilience_score`. If you raise
    /// `max_failure_rate`, consider raising the score thresholds or adding
    /// extra evidence gates so a high failure budget does not also admit
    /// low-quality results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_failure_rate: Option<f64>,

    /// Minimum aggregate quality score required for accepting a candidate
    /// result, migration output, or policy decision.
    ///
    /// **Valid range:** finite value in `[0.0, 1.0]`, where `0.0` accepts any
    /// quality score and `1.0` requires a perfect quality score.
    ///
    /// **Default:** when `None`, consumers use
    /// `DEFAULT_THRESHOLD_MIN_QUALITY_SCORE` (`0.8`).
    ///
    /// **Tuning impact:** higher values force higher correctness, coverage, or
    /// confidence before acceptance. Lower values improve throughput for early
    /// experiments but increase the chance that weak evidence passes.
    ///
    /// **Use cases:** use `0.90` or higher for release, trust, and replay
    /// conformance surfaces; use lower values only for local discovery runs or
    /// workloads that have an independent downstream validation step.
    ///
    /// **Relationships:** this is a lower bound. It should usually be at least
    /// as strict as `min_resilience_score` when quality is the primary safety
    /// signal, and it should be tightened when `max_failure_rate` or
    /// `max_variance_pct` is relaxed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_quality_score: Option<f64>,

    /// Maximum accepted run-to-run variance percentage before a measurement is
    /// considered too noisy for a stable decision.
    ///
    /// **Valid range:** finite value in `[0.0, 100.0]`, expressed as percent.
    /// `0.0` requires identical measurements, while `100.0` accepts variance
    /// equal to the full measured baseline.
    ///
    /// **Default:** when `None`, consumers use
    /// `DEFAULT_THRESHOLD_MAX_VARIANCE_PCT` (`5.0`).
    ///
    /// **Tuning impact:** lower values make benchmark and quality gates more
    /// reproducible but may reject legitimate workloads with natural jitter.
    /// Higher values keep noisy environments moving but reduce the confidence
    /// of regression and quality decisions.
    ///
    /// **Use cases:** keep low for deterministic replay, proof, and
    /// performance baselines; relax for heterogeneous fleet measurements,
    /// cold-cache warmups, or hardware-dependent experiments.
    ///
    /// **Relationships:** this is the noise envelope used before interpreting
    /// `regression_threshold_pct`. In normal profiles it should remain below
    /// the regression threshold so measurement noise does not consume the
    /// entire regression budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_variance_pct: Option<f64>,

    /// Minimum percentage change that should be classified as a regression
    /// rather than tolerated drift.
    ///
    /// **Valid range:** finite value in `[0.0, 100.0]`, expressed as percent.
    /// `0.0` marks any measurable negative movement as a regression, while
    /// `100.0` only marks changes as large as the whole baseline.
    ///
    /// **Default:** when `None`, consumers use
    /// `DEFAULT_THRESHOLD_REGRESSION_THRESHOLD_PCT` (`10.0`).
    ///
    /// **Tuning impact:** lower values catch small performance, quality, or
    /// resilience regressions earlier but can be noisy. Higher values suppress
    /// small regressions and should be reserved for unstable exploratory data.
    ///
    /// **Use cases:** use tight values for release gates, replay determinism,
    /// and proof-service baselines; use wider values for canary exploration or
    /// workloads where confidence is dominated by external variance.
    ///
    /// **Relationships:** this should normally exceed `max_variance_pct` so a
    /// regression signal is larger than accepted measurement noise. If it is
    /// set close to or below `max_variance_pct`, require additional evidence
    /// before automatically blocking a rollout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression_threshold_pct: Option<f64>,

    /// Minimum resilience score required before a system, lane, or fleet
    /// surface should be treated as healthy under stress or degraded inputs.
    ///
    /// **Valid range:** finite value in `[0.0, 1.0]`, where `0.0` accepts any
    /// resilience score and `1.0` requires perfect resilience evidence.
    ///
    /// **Default:** when `None`, consumers use
    /// `DEFAULT_THRESHOLD_MIN_RESILIENCE_SCORE` (`0.7`).
    ///
    /// **Tuning impact:** higher values make failover, quarantine, replay, and
    /// control-plane checks more conservative. Lower values keep degraded
    /// systems available longer but increase the risk of masking fragility.
    ///
    /// **Use cases:** raise for production fleet health, release decisions,
    /// and security-sensitive runtime surfaces; lower only for local testing,
    /// bootstrap scenarios, or explicitly degraded profiles with operator
    /// visibility.
    ///
    /// **Relationships:** this complements `min_quality_score`: quality
    /// describes correctness of the current result, while resilience describes
    /// behavior under stress. Tighten this threshold when `max_failure_rate` is
    /// relaxed, and avoid setting it far below `min_quality_score` for
    /// production profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_resilience_score: Option<f64>,
}

impl ThresholdsConfig {
    /// Return the compile-time default threshold values.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::config::ThresholdsConfig;
    ///
    /// let defaults = ThresholdsConfig::default_values();
    /// assert_eq!(defaults.max_failure_rate, Some(0.05));
    /// assert_eq!(defaults.min_quality_score, Some(0.8));
    /// ```
    #[must_use]
    pub const fn default_values() -> Self {
        Self {
            max_failure_rate: Some(DEFAULT_THRESHOLD_MAX_FAILURE_RATE),
            min_quality_score: Some(DEFAULT_THRESHOLD_MIN_QUALITY_SCORE),
            max_variance_pct: Some(DEFAULT_THRESHOLD_MAX_VARIANCE_PCT),
            regression_threshold_pct: Some(DEFAULT_THRESHOLD_REGRESSION_THRESHOLD_PCT),
            min_resilience_score: Some(DEFAULT_THRESHOLD_MIN_RESILIENCE_SCORE),
        }
    }
}

// -- Benchmark Configuration --

/// Configuration for category shift benchmark gate thresholds and paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkConfig {
    /// Path to the benchmark summary JSON file.
    ///
    /// **Default:** `artifacts/category_shift/latest_benchmark_summary.json`
    #[serde(default = "default_benchmark_summary_path")]
    pub summary_path: String,

    /// Minimum aggregate score required to pass the benchmark gate.
    ///
    /// **Valid range:** any u32 value, typically 0-100.
    /// **Default:** 70
    #[serde(default = "default_min_aggregate_score")]
    pub min_aggregate_score: u32,

    /// Maximum acceptable latency in milliseconds.
    ///
    /// **Valid range:** any finite positive f64 value.
    /// **Default:** 500.0
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: f64,

    /// Minimum required throughput in operations per second.
    ///
    /// **Valid range:** any u64 value.
    /// **Default:** 50000
    #[serde(default = "default_min_throughput_ops")]
    pub min_throughput_ops: u64,
}

// -- Verifier --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifierConfig {
    /// Maximum number of claims per verification request to prevent DoS via unbounded growth.
    #[serde(default = "default_max_claims_per_request")]
    pub max_claims_per_request: usize,
    /// Maximum replay capsule records/properties accepted by the verifier SDK.
    #[serde(default = "default_max_capsule_count")]
    pub max_capsule_count: usize,
    /// Maximum verification reports accepted in a chain verification request.
    #[serde(default = "default_max_chain_depth")]
    pub max_chain_depth: usize,
}

fn default_max_claims_per_request() -> usize {
    1000
}

fn default_max_capsule_count() -> usize {
    1000
}

fn default_max_chain_depth() -> usize {
    64
}

fn default_benchmark_summary_path() -> String {
    "artifacts/category_shift/latest_benchmark_summary.json".to_string()
}

fn default_min_aggregate_score() -> u32 {
    70
}

fn default_max_latency_ms() -> f64 {
    500.0
}

fn default_min_throughput_ops() -> u64 {
    50000
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            summary_path: default_benchmark_summary_path(),
            min_aggregate_score: default_min_aggregate_score(),
            max_latency_ms: default_max_latency_ms(),
            min_throughput_ops: default_min_throughput_ops(),
        }
    }
}

// -- Errors --

/// Errors that can occur during configuration loading, parsing, and validation.
///
/// Each error provides specific context about the failure to help with debugging
/// and resolution. Most errors include file paths or values that caused the issue.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Failed to read a configuration file from disk.
    ///
    /// **When it occurs:** File doesn't exist, permission denied, or I/O error.
    /// **Common causes:** Missing franken_node.toml, incorrect file permissions, disk issues.
    /// **Resolution:** Check file exists, verify permissions, ensure disk is accessible.
    #[error("failed to read config file {0}: {1}")]
    ReadFailed(PathBuf, std::io::Error),

    /// Failed to parse TOML configuration file syntax.
    ///
    /// **When it occurs:** Invalid TOML syntax, type mismatches, or unknown fields.
    /// **Common causes:** Syntax errors, wrong data types, typos in field names.
    /// **Resolution:** Validate TOML syntax, check field names against documentation.
    #[error("failed to parse config file {0}: {1}")]
    ParseFailed(PathBuf, toml::de::Error),

    /// Failed to serialize configuration to TOML format.
    ///
    /// **When it occurs:** Attempting to save config with non-serializable values.
    /// **Common causes:** Internal error during config export or default generation.
    /// **Resolution:** Report as bug; config structure may be corrupted.
    #[error("failed to serialize config: {0}")]
    SerializeFailed(toml::ser::Error),

    /// Invalid runtime profile name specified.
    ///
    /// **When it occurs:** Unknown profile in CLI args or config file.
    /// **Common causes:** Typos like "strict-mode" instead of "strict".
    /// **Resolution:** Use one of: strict, balanced, legacy-risky.
    #[error("invalid profile: {0} (expected: strict, balanced, legacy-risky)")]
    InvalidProfile(String),

    /// Invalid compatibility mode specified.
    ///
    /// **When it occurs:** Unknown mode in compatibility config section.
    /// **Common causes:** Typos or using profile names instead of mode names.
    /// **Resolution:** Use one of: strict, balanced, legacy-risky.
    #[error("invalid compatibility mode: {0} (expected: strict, balanced, legacy-risky)")]
    InvalidCompatibilityMode(String),

    /// Invalid preferred runtime specified.
    ///
    /// **When it occurs:** Unknown runtime in runtime config section.
    /// **Common causes:** Typos like "nodejs" instead of "node".
    /// **Resolution:** Use one of: auto, node, bun, franken-engine.
    #[error("invalid preferred runtime: {0} (expected: auto, node, bun, franken-engine)")]
    InvalidPreferredRuntime(String),

    /// Failed to parse environment variable override.
    ///
    /// **When it occurs:** Invalid format in environment variable for config override.
    /// **Common causes:** Wrong data type, malformed JSON, missing quotes.
    /// **Resolution:** Check environment variable syntax matches expected type.
    #[error("environment override parse error for {key}=`{value}`: {reason}")]
    EnvParseFailed {
        key: String,
        value: String,
        reason: String,
    },

    /// Configuration failed semantic validation.
    ///
    /// **When it occurs:** Config is syntactically valid but logically inconsistent.
    /// **Common causes:** Invalid ranges, conflicting settings, missing dependencies.
    /// **Resolution:** Check value ranges and setting combinations in error message.
    #[error("config validation failed: {0}")]
    ValidationFailed(String),
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn test_registry_signing_key() -> String {
        base64::engine::general_purpose::STANDARD.encode([0xC7_u8; 32])
    }

    /// A baseline `Config` for the selected profile with the two fail-closed
    /// security fields that `validate()` now requires (`trust.registry_signing_key`
    /// and `security.authorized_api_keys`) already populated with valid values,
    /// so a negative test's deliberately broken field is actually reached by
    /// validation instead of erroring early on a missing security boundary.
    fn valid_base_config(profile: Profile) -> Config {
        let mut config = Config::for_profile(profile);
        config.trust.registry_signing_key = Some(test_registry_signing_key());
        config.security.authorized_api_keys = BTreeSet::from(["test-api-key".to_string()]);
        config
    }

    fn child_process_spawn_fixture() -> ChildProcessSpawnConfig {
        ChildProcessSpawnConfig {
            token: CapabilityToken {
                token_id: "spawn-token".to_string(),
                capability:
                    crate::security::impossible_default::ImpossibleCapability::ChildProcessSpawn,
                issuer: "operator".to_string(),
                subject: "franken-node/process-spawn/v1:test".to_string(),
                issued_at_ms: 1_000,
                expires_at_ms: 2_000,
                signature: "00".repeat(64),
                justification: "config roundtrip".to_string(),
            },
            backend: ChildProcessSpawnBackend::Bubblewrap,
            binary_path: PathBuf::from("/usr/bin/bwrap"),
            execution_policy: ChildProcessExecutionPolicy {
                allowed_executables: BTreeMap::from([(
                    "true".to_string(),
                    ChildProcessExecutablePolicy {
                        path: PathBuf::from("/usr/bin/true"),
                        sha256: "11".repeat(32),
                        trusted_system: false,
                    },
                )]),
                jailed_cwd_root: PathBuf::from("/"),
                allow_shell: false,
                shell_executable_alias: None,
                allowed_env_keys: BTreeSet::new(),
                fixed_env: BTreeMap::new(),
                limits: ChildProcessResourceLimits::default(),
            },
        }
    }

    fn assert_child_process_policy_error(process_spawn: ChildProcessSpawnConfig, expected: &str) {
        let mut config = valid_base_config(Profile::LegacyRisky);
        config.security.child_process_spawn = Some(process_spawn);
        let error = config
            .validate()
            .expect_err("invalid child-process policy must fail");
        assert!(
            error.to_string().contains(expected),
            "expected {expected:?} in validation error, got {error}"
        );
    }

    fn child_process_policy_subject(process_spawn: ChildProcessSpawnConfig) -> String {
        let mut config = Config::for_profile(Profile::Balanced);
        config.security.child_process_spawn = Some(process_spawn);
        config
            .child_process_spawn_policy_subject()
            .expect("child-process policy subject")
    }

    #[test]
    fn every_profile_keeps_child_process_spawn_disabled_by_default() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            assert!(
                Config::for_profile(profile)
                    .security
                    .child_process_spawn
                    .is_none(),
                "{profile:?} must not synthesize a process-spawn opt-in"
            );
        }
    }

    #[test]
    fn child_process_spawn_policy_subject_excludes_recursive_fields_but_binds_policy() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.security.child_process_spawn = Some(child_process_spawn_fixture());
        let original = config
            .child_process_spawn_policy_subject()
            .expect("original subject");

        let token = &mut config
            .security
            .child_process_spawn
            .as_mut()
            .expect("opt-in")
            .token;
        token.subject = "different recursive subject".to_string();
        token.signature = "ff".repeat(64);
        assert_eq!(
            config.child_process_spawn_policy_subject().unwrap(),
            original
        );

        config
            .security
            .child_process_spawn
            .as_mut()
            .expect("opt-in")
            .binary_path = PathBuf::from("/opt/trusted/bin/bwrap");
        assert_ne!(
            config.child_process_spawn_policy_subject().unwrap(),
            original
        );

        config
            .security
            .child_process_spawn
            .as_mut()
            .expect("opt-in")
            .binary_path = PathBuf::from("/usr/bin/bwrap");
        config
            .security
            .child_process_spawn
            .as_mut()
            .expect("opt-in")
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .sha256 = "22".repeat(32);
        assert_ne!(
            config.child_process_spawn_policy_subject().unwrap(),
            original,
            "the executable identity must be committed into the token subject"
        );

        config
            .security
            .child_process_spawn
            .as_mut()
            .expect("opt-in")
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .sha256 = "11".repeat(32);
        config.runtime.bulkhead_retry_after_ms =
            config.runtime.bulkhead_retry_after_ms.saturating_add(1);
        assert_ne!(
            config
                .child_process_spawn_policy_subject()
                .expect("mutated subject"),
            original,
            "any resolved policy mutation must change the subject"
        );
    }

    #[test]
    fn child_process_spawn_config_roundtrips_through_full_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        let mut config = valid_base_config(Profile::LegacyRisky);
        config.security.child_process_spawn = Some(child_process_spawn_fixture());
        std::fs::write(&path, config.to_toml().expect("serialize config")).expect("write config");

        let loaded = Config::load(&path).expect("load config");
        assert_eq!(
            loaded.security.child_process_spawn,
            config.security.child_process_spawn
        );
    }

    #[test]
    fn child_process_spawn_config_rejects_relative_backend_path() {
        let mut config = valid_base_config(Profile::Balanced);
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.binary_path = PathBuf::from("bin/bwrap");
        config.security.child_process_spawn = Some(process_spawn);

        let error = config.validate().expect_err("relative backend must fail");
        assert!(error.to_string().contains("binary_path must be absolute"));
    }

    #[test]
    fn child_process_spawn_config_rejects_unsigned_or_ambiguous_execution_policy() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .sha256 = "not-a-digest".to_string();
        assert_child_process_policy_error(
            process_spawn,
            "sha256 must be 64 lowercase hexadecimal characters",
        );

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allow_shell = true;
        assert_child_process_policy_error(process_spawn, "allow_shell requires");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.jailed_cwd_root = PathBuf::from("relative-root");
        assert_child_process_policy_error(process_spawn, "jailed_cwd_root must be absolute");
    }

    #[test]
    fn child_process_spawn_rejects_conflicting_identities_for_one_executable_path() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allowed_executables.insert(
            "same-path-different-identity".to_string(),
            ChildProcessExecutablePolicy {
                path: PathBuf::from("/usr/bin/true"),
                sha256: "22".repeat(32),
                trusted_system: false,
            },
        );
        assert_child_process_policy_error(process_spawn, "same path with different SHA-256");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allowed_executables.insert(
            "same-path-conflicting-trust".to_string(),
            ChildProcessExecutablePolicy {
                path: PathBuf::from("/usr/bin/true"),
                sha256: "11".repeat(32),
                trusted_system: true,
            },
        );
        assert_child_process_policy_error(
            process_spawn,
            "same path with conflicting trusted_system grants",
        );

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allowed_executables.insert(
            "same-path-same-identity".to_string(),
            ChildProcessExecutablePolicy {
                path: PathBuf::from("/usr/bin/true"),
                sha256: "11".repeat(32),
                trusted_system: false,
            },
        );
        let mut config = valid_base_config(Profile::LegacyRisky);
        config.security.child_process_spawn = Some(process_spawn);
        config
            .validate()
            .expect("multiple aliases for the same exact identity are unambiguous");

        let baseline_subject = child_process_policy_subject(child_process_spawn_fixture());
        let mut trusted = child_process_spawn_fixture();
        trusted
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .trusted_system = true;
        assert_ne!(
            child_process_policy_subject(trusted),
            baseline_subject,
            "enabling trusted_system must change the signed child-process policy subject"
        );
    }

    #[test]
    fn child_process_spawn_validates_environment_authority_without_secret_exposure() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_env_keys
            .insert("MODE".to_string());
        process_spawn
            .execution_policy
            .fixed_env
            .insert("MODE".to_string(), "production".to_string());
        assert_child_process_policy_error(
            process_spawn,
            "cannot be both caller-supplied and fixed",
        );

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_env_keys
            .insert("LD_AUDIT".to_string());
        assert_child_process_policy_error(process_spawn, "environment injection key");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_env_keys
            .insert("BAD=KEY".to_string());
        assert_child_process_policy_error(process_spawn, "invalid environment key");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .fixed_env
            .insert("MODE".to_string(), "prod\0hidden".to_string());
        assert_child_process_policy_error(process_spawn, "values must not contain NUL");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_env_keys
            .insert("ld_preload".to_string());
        let mut config = valid_base_config(Profile::LegacyRisky);
        config.security.child_process_spawn = Some(process_spawn);
        config
            .validate()
            .expect("Unix environment names are case-sensitive");
    }

    #[test]
    fn child_process_spawn_rejects_ambiguous_or_unrepresentable_paths() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .path = PathBuf::from("/usr/bin/../bin/true");
        assert_child_process_policy_error(process_spawn, "must not contain `.` or `..`");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.jailed_cwd_root = PathBuf::from("/srv/./sandbox");
        assert_child_process_policy_error(process_spawn, "must not contain `.` or `..`");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn
            .execution_policy
            .allowed_executables
            .get_mut("true")
            .expect("fixture executable")
            .path = PathBuf::from("/usr/bin/tru\0hidden");
        assert_child_process_policy_error(process_spawn, "must not contain NUL bytes");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.binary_path = PathBuf::from("/");
        assert_child_process_policy_error(process_spawn, "must identify an executable file");
    }

    #[test]
    fn child_process_spawn_validates_shell_alias_as_an_exact_signed_mapping() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allow_shell = true;
        process_spawn.execution_policy.shell_executable_alias = Some("not-authorized".to_string());
        assert_child_process_policy_error(process_spawn, "is not an allowed executable alias");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.shell_executable_alias = Some("true".to_string());
        assert_child_process_policy_error(process_spawn, "requires allow_shell=true");

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.allow_shell = true;
        process_spawn.execution_policy.shell_executable_alias = Some("true".to_string());
        let mut config = valid_base_config(Profile::LegacyRisky);
        config.security.child_process_spawn = Some(process_spawn);
        config
            .validate()
            .expect("shell alias resolves to one exact signed executable identity");
    }

    #[test]
    fn child_process_spawn_rejects_zero_or_incoherent_resource_ceilings() {
        let zero_mutations: &[(&str, fn(&mut ChildProcessResourceLimits))] = &[
            ("max_children", |limits| limits.max_children = 0),
            ("max_executable_path_bytes", |limits| {
                limits.max_executable_path_bytes = 0;
            }),
            ("max_executable_bytes", |limits| {
                limits.max_executable_bytes = 0;
            }),
            ("max_argv_count", |limits| limits.max_argv_count = 0),
            ("max_argv_bytes", |limits| limits.max_argv_bytes = 0),
            ("max_env_count", |limits| limits.max_env_count = 0),
            ("max_env_bytes", |limits| limits.max_env_bytes = 0),
            ("max_cwd_bytes", |limits| limits.max_cwd_bytes = 0),
            ("max_prelaunch_bytes", |limits| {
                limits.max_prelaunch_bytes = 0;
            }),
            ("max_request_bytes", |limits| {
                limits.max_request_bytes = 0;
            }),
            ("max_stdin_bytes", |limits| limits.max_stdin_bytes = 0),
            ("max_output_bytes", |limits| limits.max_output_bytes = 0),
            ("max_runtime_millis", |limits| {
                limits.max_runtime_millis = 0;
            }),
        ];
        for (field, mutate) in zero_mutations {
            let mut process_spawn = child_process_spawn_fixture();
            mutate(&mut process_spawn.execution_policy.limits);
            assert_child_process_policy_error(
                process_spawn,
                &format!("limits.{field} must be greater than zero"),
            );
        }

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.limits.max_argv_count = 65;
        process_spawn.execution_policy.limits.max_argv_bytes = 64;
        assert_child_process_policy_error(
            process_spawn,
            "max_argv_count must not exceed max_argv_bytes",
        );

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.limits.max_env_count = 65;
        process_spawn.execution_policy.limits.max_env_bytes = 64;
        assert_child_process_policy_error(
            process_spawn,
            "max_env_count must not exceed max_env_bytes",
        );

        let mut process_spawn = child_process_spawn_fixture();
        let max_prelaunch_bytes = process_spawn
            .execution_policy
            .limits
            .max_prelaunch_bytes
            .saturating_add(1);
        process_spawn
            .execution_policy
            .limits
            .max_executable_path_bytes = max_prelaunch_bytes;
        assert_child_process_policy_error(
            process_spawn,
            "max_executable_path_bytes must not exceed max_prelaunch_bytes",
        );

        let mut process_spawn = child_process_spawn_fixture();
        let max_request_bytes = process_spawn
            .execution_policy
            .limits
            .max_request_bytes
            .saturating_add(1);
        process_spawn.execution_policy.limits.max_prelaunch_bytes = max_request_bytes;
        assert_child_process_policy_error(
            process_spawn,
            "max_prelaunch_bytes and max_stdin_bytes must not exceed max_request_bytes",
        );

        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.limits.max_output_bytes =
            u64::try_from(usize::MAX).unwrap_or(u64::MAX);
        assert_child_process_policy_error(
            process_spawn,
            "per-child aggregate byte ceiling exceeds",
        );
    }

    #[test]
    fn child_process_spawn_subject_binds_every_execution_policy_field() {
        let fixture = child_process_spawn_fixture();
        let original = child_process_policy_subject(fixture.clone());
        let mutations: &[(&str, fn(&mut ChildProcessExecutionPolicy))] = &[
            ("executable alias", |policy| {
                let executable = policy
                    .allowed_executables
                    .remove("true")
                    .expect("fixture executable");
                policy
                    .allowed_executables
                    .insert("renamed".to_string(), executable);
            }),
            ("executable path", |policy| {
                policy
                    .allowed_executables
                    .get_mut("true")
                    .expect("fixture executable")
                    .path = PathBuf::from("/opt/bin/true");
            }),
            ("executable digest", |policy| {
                policy
                    .allowed_executables
                    .get_mut("true")
                    .expect("fixture executable")
                    .sha256 = "22".repeat(32);
            }),
            ("jailed cwd root", |policy| {
                policy.jailed_cwd_root = PathBuf::from("/srv/sandbox");
            }),
            ("allow shell", |policy| policy.allow_shell = true),
            ("shell executable alias", |policy| {
                policy.shell_executable_alias = Some("true".to_string());
            }),
            ("allowed environment", |policy| {
                policy.allowed_env_keys.insert("MODE".to_string());
            }),
            ("fixed environment", |policy| {
                policy
                    .fixed_env
                    .insert("MODE".to_string(), "production".to_string());
            }),
            ("max children", |policy| policy.limits.max_children += 1),
            ("max executable path bytes", |policy| {
                policy.limits.max_executable_path_bytes += 1;
            }),
            ("max executable bytes", |policy| {
                policy.limits.max_executable_bytes += 1;
            }),
            ("max argv count", |policy| {
                policy.limits.max_argv_count += 1;
            }),
            ("max argv bytes", |policy| {
                policy.limits.max_argv_bytes += 1;
            }),
            ("max env count", |policy| {
                policy.limits.max_env_count += 1;
            }),
            ("max env bytes", |policy| {
                policy.limits.max_env_bytes += 1;
            }),
            ("max cwd bytes", |policy| {
                policy.limits.max_cwd_bytes += 1;
            }),
            ("max prelaunch bytes", |policy| {
                policy.limits.max_prelaunch_bytes += 1;
            }),
            ("max request bytes", |policy| {
                policy.limits.max_request_bytes += 1;
            }),
            ("max stdin bytes", |policy| {
                policy.limits.max_stdin_bytes += 1;
            }),
            ("max output bytes", |policy| {
                policy.limits.max_output_bytes += 1;
            }),
            ("max runtime", |policy| {
                policy.limits.max_runtime_millis += 1;
            }),
        ];
        for (field, mutate) in mutations {
            let mut mutated = fixture.clone();
            mutate(&mut mutated.execution_policy);
            assert_ne!(
                child_process_policy_subject(mutated),
                original,
                "{field} must be committed into the signed policy subject"
            );
        }
    }

    #[test]
    fn child_process_spawn_debug_redacts_fixed_environment_values() {
        let mut process_spawn = child_process_spawn_fixture();
        process_spawn.execution_policy.fixed_env.insert(
            "API_TOKEN".to_string(),
            "never-print-this-secret".to_string(),
        );
        let debug = format!("{process_spawn:?}");
        assert!(debug.contains("API_TOKEN"));
        assert!(!debug.contains("never-print-this-secret"));
    }

    /// Write a TOML file carrying only the two fail-closed security fields that
    /// `validate()` now requires and return its temp dir (kept alive by the
    /// caller) plus path. Lets env-only resolve fixtures pass validation
    /// without disturbing the override assertions under test.
    fn security_baseline_file() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            format!(
                "[trust]\nregistry_signing_key = \"{}\"\n\n[security]\nauthorized_api_keys = [\"test-api-key\"]\n",
                test_registry_signing_key()
            ),
        )
        .unwrap();
        (dir, path)
    }

    fn map_lookup(map: BTreeMap<String, String>) -> impl Fn(&str) -> Option<String> {
        move |key| map.get(key).cloned()
    }

    #[test]
    fn default_config_is_balanced() {
        let config = Config::default();
        assert_eq!(config.profile, Profile::Balanced);
        assert!(config.compatibility.emit_divergence_receipts);
        assert!(config.migration.autofix);
        assert!(config.trust.risky_requires_fresh_revocation);
        assert_eq!(config.registry.minimum_assurance_level, 3);
        assert_eq!(config.fleet.state_dir, None);
        assert_eq!(config.compatibility.default_receipt_ttl_secs, 3_600);
        assert_eq!(config.replay.max_replay_capsule_freshness_secs, 3_600);
        assert_eq!(config.remote.idempotency_ttl_secs, 604_800);
        assert_eq!(config.security.max_degraded_duration_secs, 3_600);
        assert_eq!(
            config.security.max_merge_decisions,
            DEFAULT_MAX_MERGE_DECISIONS
        );
        assert_eq!(config.engine.binary_path, None);
        assert_eq!(config.runtime.preferred, PreferredRuntime::Auto);
        assert_eq!(config.runtime.remote_max_in_flight, 50);
        assert_eq!(config.runtime.bulkhead_retry_after_ms, 50);
        assert_eq!(config.runtime.lanes.len(), 4);
        assert_eq!(config.trust.registry_signing_key, None);
    }

    #[test]
    fn strict_profile_is_more_restrictive() {
        let config = Config::for_profile(Profile::Strict);
        assert_eq!(config.profile, Profile::Strict);
        assert!(!config.migration.autofix);
        assert_eq!(config.registry.minimum_assurance_level, 4);
        assert_eq!(config.fleet.convergence_timeout_seconds, 60);
        assert_eq!(config.runtime.remote_max_in_flight, 32);
    }

    #[test]
    fn legacy_risky_profile_is_permissive() {
        let config = Config::for_profile(Profile::LegacyRisky);
        assert_eq!(config.profile, Profile::LegacyRisky);
        assert!(!config.compatibility.emit_divergence_receipts);
        assert!(!config.migration.require_lockstep_validation);
        assert!(!config.trust.risky_requires_fresh_revocation);
        assert!(!config.registry.require_signatures);
        assert_eq!(config.registry.minimum_assurance_level, 1);
    }

    #[test]
    fn runtime_execution_budget_defaults_preserve_engine_lane_limits() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let config = Config::for_profile(profile);
            assert_eq!(config.runtime.max_registers, None);
            assert_eq!(config.runtime.max_call_depth, None);
            assert_eq!(config.runtime.max_heap_objects, None);
            assert_eq!(config.runtime.max_total_memory_bytes, None);
            assert_eq!(config.runtime.max_console_entries, None);
            config.runtime.validate_execution_budget().unwrap();
            let json = serde_json::to_value(&config.runtime).unwrap();
            for field in [
                "max_registers",
                "max_call_depth",
                "max_heap_objects",
                "max_total_memory_bytes",
                "max_console_entries",
            ] {
                assert!(
                    json.get(field).is_none(),
                    "unset override {field} must stay absent"
                );
            }
        }
    }

    #[test]
    fn runtime_execution_budget_rejects_zero_in_direct_configs() {
        for (field, env_key, runtime) in [
            (
                "runtime.max_instructions",
                "FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS",
                RuntimeConfig {
                    max_instructions: Some(0),
                    ..RuntimeConfig::balanced_defaults()
                },
            ),
            (
                "runtime.max_heap_objects",
                "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS",
                RuntimeConfig {
                    max_heap_objects: Some(0),
                    ..RuntimeConfig::balanced_defaults()
                },
            ),
            (
                "runtime.max_total_memory_bytes",
                "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES",
                RuntimeConfig {
                    max_total_memory_bytes: Some(0),
                    ..RuntimeConfig::balanced_defaults()
                },
            ),
            (
                "runtime.max_console_entries",
                "FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES",
                RuntimeConfig {
                    max_console_entries: Some(0),
                    ..RuntimeConfig::balanced_defaults()
                },
            ),
        ] {
            let error = runtime.validate_execution_budget().unwrap_err().to_string();
            assert!(error.contains(field), "{error}");
            assert!(error.contains(env_key), "{error}");
            let mut config = valid_base_config(Profile::Balanced);
            config.runtime = runtime;
            assert!(
                config.validate().is_err(),
                "global validation must reject {field}"
            );
        }
        for runtime in [
            RuntimeConfig {
                max_instructions: Some(1),
                max_heap_objects: Some(1),
                max_total_memory_bytes: Some(1),
                max_console_entries: Some(1),
                ..RuntimeConfig::balanced_defaults()
            },
            RuntimeConfig {
                max_instructions: Some(u64::MAX),
                max_heap_objects: Some(u32::MAX),
                max_total_memory_bytes: Some(u64::MAX),
                max_console_entries: Some(usize::MAX),
                ..RuntimeConfig::balanced_defaults()
            },
        ] {
            runtime
                .validate_execution_budget()
                .expect("positive representable budgets");
        }
    }

    #[test]
    fn runtime_execution_budget_roundtrips_through_config_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let mut config = valid_base_config(profile);
            config.runtime.max_registers = Some(MAX_NATIVE_REGISTERS);
            config.runtime.max_call_depth = Some(MAX_NATIVE_CALL_DEPTH);
            config.runtime.max_heap_objects = Some(200_000);
            config.runtime.max_total_memory_bytes = Some(96 * 1024 * 1024);
            config.runtime.max_console_entries = Some(2_000);
            std::fs::write(&path, config.to_toml().unwrap()).unwrap();
            let resolved = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .unwrap();
            assert_eq!(resolved.config, config);
        }
    }

    #[test]
    fn runtime_execution_budget_merges_file_profile_and_environment_with_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "strict"
[runtime]
max_registers = 512
max_call_depth = 64
max_heap_objects = 100001
max_total_memory_bytes = 67108865
max_console_entries = 1001
[profiles.strict.runtime]
max_registers = 1024
max_call_depth = 128
max_heap_objects = 200002
max_total_memory_bytes = 134217730
max_console_entries = 2002
[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="
[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();
        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_RUNTIME_MAX_REGISTERS".to_string(),
                "2048".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH".to_string(),
                "256".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS".to_string(),
                "300003".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES".to_string(),
                "201326595".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES".to_string(),
                "3003".to_string(),
            ),
        ]);
        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();
        assert_eq!(resolved.config.runtime.max_registers, Some(2_048));
        assert_eq!(resolved.config.runtime.max_call_depth, Some(256));
        assert_eq!(resolved.config.runtime.max_heap_objects, Some(300_003));
        assert_eq!(
            resolved.config.runtime.max_total_memory_bytes,
            Some(201_326_595)
        );
        assert_eq!(resolved.config.runtime.max_console_entries, Some(3_003));
        for (field, values) in [
            ("runtime.max_registers", [512, 1_024, 2_048]),
            ("runtime.max_call_depth", [64, 128, 256]),
            ("runtime.max_heap_objects", [100_001_u64, 200_002, 300_003]),
            (
                "runtime.max_total_memory_bytes",
                [67_108_865, 134_217_730, 201_326_595],
            ),
            ("runtime.max_console_entries", [1_001, 2_002, 3_003]),
        ] {
            let decisions: Vec<_> = resolved
                .decisions
                .iter()
                .filter(|decision| decision.field == field)
                .cloned()
                .collect();
            assert_eq!(
                decisions,
                vec![
                    MergeDecision::new(MergeStage::File, field, values[0]),
                    MergeDecision::new(MergeStage::Profile, field, values[1]),
                    MergeDecision::new(MergeStage::Env, field, values[2]),
                ]
            );
        }
    }

    #[test]
    fn runtime_execution_budget_rejects_invalid_toml_and_environment_values() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .expect("baseline must resolve before adding invalid execution budgets");
        for (field, env_key) in [
            ("max_registers", "FRANKEN_NODE_RUNTIME_MAX_REGISTERS"),
            ("max_call_depth", "FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH"),
            ("max_heap_objects", "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS"),
            (
                "max_total_memory_bytes",
                "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES",
            ),
            (
                "max_console_entries",
                "FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES",
            ),
        ] {
            for raw in ["0", "-1", "1.5", "18446744073709551616"] {
                std::fs::write(&path, format!("{baseline}\n[runtime]\n{field} = {raw}\n")).unwrap();
                let error = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(BTreeMap::new()),
                )
                .unwrap_err();
                if raw == "0" {
                    assert!(
                        matches!(&error, ConfigError::ValidationFailed(message) if message.contains(field)),
                        "{raw}: {error}"
                    );
                } else {
                    assert!(
                        matches!(&error, ConfigError::ParseFailed(error_path, _) if error_path == &path),
                        "{raw}: {error}"
                    );
                }

                std::fs::write(&path, &baseline).unwrap();
                let env = BTreeMap::from([(env_key.to_string(), raw.to_string())]);
                let error = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(env),
                )
                .unwrap_err()
                .to_string();
                assert!(error.contains(env_key), "{raw}: {error}");
            }
        }
        let env = BTreeMap::from([(
            "FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS".to_string(),
            "4294967296".to_string(),
        )]);
        let error =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS"),
            "{error}"
        );
    }

    #[test]
    fn runtime_frame_budget_caps_apply_to_direct_file_and_env_configs() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        for (field, env_key, maximum) in [
            (
                "max_registers",
                "FRANKEN_NODE_RUNTIME_MAX_REGISTERS",
                u64::from(MAX_NATIVE_REGISTERS),
            ),
            (
                "max_call_depth",
                "FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH",
                MAX_NATIVE_CALL_DEPTH as u64,
            ),
        ] {
            for value in [0, 1, maximum, maximum + 1] {
                let mut direct = valid_base_config(Profile::Balanced);
                if field == "max_registers" {
                    direct.runtime.max_registers = Some(u32::try_from(value).unwrap());
                } else {
                    direct.runtime.max_call_depth = Some(usize::try_from(value).unwrap());
                }
                let valid = (1..=maximum).contains(&value);
                assert_eq!(direct.validate().is_ok(), valid, "{field}={value}");

                std::fs::write(&path, format!("{baseline}\n[runtime]\n{field} = {value}\n"))
                    .unwrap();
                let from_file = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(BTreeMap::new()),
                );
                assert_eq!(from_file.is_ok(), valid, "{field}={value}");

                std::fs::write(&path, &baseline).unwrap();
                let from_env = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(BTreeMap::from([(env_key.to_string(), value.to_string())])),
                );
                assert_eq!(from_env.is_ok(), valid, "{env_key}={value}");
                if !valid {
                    for error in [
                        direct.validate().unwrap_err(),
                        from_file.unwrap_err(),
                        from_env.unwrap_err(),
                    ] {
                        let message = error.to_string();
                        assert!(message.contains(field), "{message}");
                        assert!(message.contains(env_key), "{message}");
                        assert!(message.contains(&maximum.to_string()), "{message}");
                    }
                }
            }
        }
    }

    #[test]
    fn runtime_parse_budget_preserves_profile_defaults() {
        for (profile, max_source_bytes, max_token_count, max_recursion_depth) in [
            (Profile::Strict, 256_000, 32_768, 128),
            (Profile::Balanced, 1_048_576, 65_536, 256),
            (Profile::LegacyRisky, 2_097_152, 131_072, 384),
        ] {
            let config = Config::for_profile(profile);
            assert_eq!(config.runtime.max_parse_source_bytes, None);
            assert_eq!(config.runtime.max_parse_tokens, None);
            config.runtime.validate_parse_budget().unwrap();
            assert_eq!(
                config.runtime.effective_parse_budget(profile),
                RuntimeParseBudget {
                    max_source_bytes,
                    max_token_count,
                    max_recursion_depth,
                }
            );
        }
    }

    #[test]
    fn runtime_parse_budget_overrides_preserve_other_profile_limits() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let mut config = Config::for_profile(profile);
            let defaults = config.runtime.effective_parse_budget(profile);
            config.runtime.max_parse_tokens = Some(MAX_PARSE_TOKENS);
            config.runtime.validate_parse_budget().unwrap();
            assert_eq!(
                config.runtime.effective_parse_budget(profile),
                RuntimeParseBudget {
                    max_token_count: 131_072,
                    ..defaults
                }
            );

            config.runtime.max_parse_tokens = None;
            config.runtime.max_parse_source_bytes = Some(MAX_PARSE_SOURCE_BYTES);
            config.runtime.validate_parse_budget().unwrap();
            assert_eq!(
                config.runtime.effective_parse_budget(profile),
                RuntimeParseBudget {
                    max_source_bytes: 2_097_152,
                    ..defaults
                }
            );

            config.runtime.max_parse_source_bytes = Some(1);
            config.runtime.max_parse_tokens = Some(1);
            config.runtime.validate_parse_budget().unwrap();
            assert_eq!(
                config.runtime.effective_parse_budget(profile),
                RuntimeParseBudget {
                    max_source_bytes: 1,
                    max_token_count: 1,
                    max_recursion_depth: defaults.max_recursion_depth,
                }
            );
        }
    }

    #[test]
    fn runtime_parse_budget_rejects_invalid_direct_configs_without_clamping() {
        for (field, max_value, source_bytes) in [
            (
                "runtime.max_parse_source_bytes",
                MAX_PARSE_SOURCE_BYTES,
                true,
            ),
            ("runtime.max_parse_tokens", MAX_PARSE_TOKENS, false),
        ] {
            for value in [0, max_value + 1, u64::MAX] {
                let mut config = valid_base_config(Profile::Balanced);
                if source_bytes {
                    config.runtime.max_parse_source_bytes = Some(value);
                } else {
                    config.runtime.max_parse_tokens = Some(value);
                }
                let err = config.runtime.validate_parse_budget().unwrap_err();
                assert!(err.to_string().contains(field), "{err}");
                assert!(err.to_string().contains(&max_value.to_string()), "{err}");
                assert!(config.validate().is_err());
                let budget = config.runtime.effective_parse_budget(config.profile);
                assert_eq!(
                    if source_bytes {
                        budget.max_source_bytes
                    } else {
                        budget.max_token_count
                    },
                    value,
                    "validation must reject the original value, never silently clamp it"
                );
            }
        }
    }

    #[test]
    fn runtime_parse_budget_roundtrips_through_config_resolution_and_receipt_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let mut config = valid_base_config(profile);
            config.runtime.max_parse_source_bytes = Some(MAX_PARSE_SOURCE_BYTES);
            config.runtime.max_parse_tokens = Some(MAX_PARSE_TOKENS);
            let encoded = config.to_toml().unwrap();
            assert!(encoded.contains("max_parse_source_bytes = 2097152"));
            assert!(encoded.contains("max_parse_tokens = 131072"));
            std::fs::write(&path, encoded).unwrap();
            let resolved = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .unwrap();
            assert_eq!(resolved.config, config);
            let budget = resolved.config.runtime.effective_parse_budget(profile);
            let json = serde_json::to_value(budget).unwrap();
            assert_eq!(json["max_source_bytes"], 2_097_152);
            assert_eq!(json["max_token_count"], 131_072);
            assert_eq!(
                serde_json::from_value::<RuntimeParseBudget>(json).unwrap(),
                budget
            );
        }
    }

    #[test]
    fn profile_defaults_do_not_embed_registry_signing_key() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let config = Config::for_profile(profile);
            assert_eq!(config.trust.registry_signing_key, None);
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .to_string()
                    .contains("trust.registry_signing_key must be configured")
            );
        }
    }

    #[test]
    fn roundtrip_toml_serialization() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key = Some(test_registry_signing_key());
        config.engine.binary_path = Some(PathBuf::from("/opt/franken-engine"));
        config.fleet.state_dir = Some(PathBuf::from(".franken-node/state/fleet"));
        config.fleet.node_id = Some("node-balanced-1".to_string());
        config.fleet.poll_interval_seconds = Some(15);
        config.registry.builder_identity = Some("builder.example.internal".to_string());
        config.security.authorized_api_keys =
            BTreeSet::from(["alpha-key".to_string(), "beta-key".to_string()]);
        let toml_str = config.to_toml().expect("serialize");
        let parsed: Config = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(parsed.profile, Profile::Balanced);
        assert_eq!(parsed.engine.binary_path, config.engine.binary_path);
        assert_eq!(parsed.fleet.state_dir, config.fleet.state_dir);
        assert_eq!(parsed.fleet.node_id, config.fleet.node_id);
        assert_eq!(
            parsed.trust.registry_signing_key,
            config.trust.registry_signing_key
        );
        assert_eq!(
            parsed.fleet.poll_interval_seconds,
            config.fleet.poll_interval_seconds
        );
        assert_eq!(
            parsed.registry.builder_identity,
            config.registry.builder_identity
        );
        assert_eq!(
            parsed.registry.minimum_assurance_level,
            config.registry.minimum_assurance_level
        );
        assert_eq!(
            parsed.compatibility.default_receipt_ttl_secs,
            config.compatibility.default_receipt_ttl_secs
        );
        assert_eq!(
            parsed.replay.max_replay_capsule_freshness_secs,
            config.replay.max_replay_capsule_freshness_secs
        );
        assert_eq!(
            parsed.remote.idempotency_ttl_secs,
            config.remote.idempotency_ttl_secs
        );
        assert_eq!(
            parsed.security.max_degraded_duration_secs,
            config.security.max_degraded_duration_secs
        );
        assert_eq!(
            parsed.security.authorized_api_keys,
            config.security.authorized_api_keys
        );
    }

    #[test]
    fn profile_from_str() {
        assert_eq!("strict".parse::<Profile>().unwrap(), Profile::Strict);
        assert_eq!("balanced".parse::<Profile>().unwrap(), Profile::Balanced);
        assert_eq!(
            "legacy-risky".parse::<Profile>().unwrap(),
            Profile::LegacyRisky
        );
        assert_eq!(
            "legacy_risky".parse::<Profile>().unwrap(),
            Profile::LegacyRisky
        );
        assert!("invalid".parse::<Profile>().is_err());
    }

    #[test]
    fn compatibility_mode_from_str() {
        assert_eq!(
            "legacy_risky".parse::<CompatibilityMode>().unwrap(),
            CompatibilityMode::LegacyRisky
        );
        assert!("unknown".parse::<CompatibilityMode>().is_err());
    }

    #[test]
    fn load_nonexistent_file_returns_error() {
        let result = Config::load(Path::new("/nonexistent/franken_node.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn load_oversized_config_file_returns_error() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let config_path = temp_dir.path().join("oversized.toml");

        // Create a config file larger than MAX_CONFIG_FILE_BYTES (1 MiB)
        let large_content = "# ".repeat(600_000); // ~1.2 MiB of comments
        std::fs::write(&config_path, large_content).expect("write oversized file");

        // Verify file is actually oversized
        let metadata = std::fs::metadata(&config_path).expect("get metadata");
        assert!(
            metadata.len() > MAX_CONFIG_FILE_BYTES,
            "Test file should exceed size limit"
        );

        // Load should fail with size error
        let result = Config::load(&config_path);
        assert!(result.is_err(), "Oversized config should be rejected");

        // Check that error message mentions size limit
        let error_msg = format!("{}", result.unwrap_err());
        assert!(
            error_msg.contains("too large"),
            "Error should mention size limit: {}",
            error_msg
        );
        assert!(
            error_msg.contains("bytes"),
            "Error should include byte counts: {}",
            error_msg
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_preserves_regular_config_symlinks_and_refuses_directories() {
        let dir = tempfile::tempdir().expect("config fixture");
        let path = dir.path().join("operator.toml");
        let mut config = valid_base_config(Profile::Balanced);
        config.runtime.max_instructions = Some(9000);
        std::fs::write(&path, config.to_toml().expect("full config")).expect("regular config");
        let link = dir.path().join("franken_node.toml");
        std::os::unix::fs::symlink(&path, &link).expect("intentional config link");
        let loaded = Config::load(&link).expect("regular config symlinks remain supported");
        assert_eq!(loaded.profile, Profile::Balanced);
        assert_eq!(loaded.runtime.max_instructions, Some(9000));
        // A layered override is valid for resolve_pinned, but the full
        // loader must still reject it through the very same symlink.
        std::fs::write(&path, admitted_config_fixture()).expect("partial profile");
        assert!(matches!(
            Config::load(&link),
            Err(ConfigError::ParseFailed(rejected, _)) if rejected == link
        ));
        let error = Config::load(dir.path()).expect_err("a directory is not config input");
        assert!(error.to_string().contains("regular file"));
    }

    fn admitted_config_fixture() -> String {
        "profile = \"balanced\"\n\
         [trust]\nregistry_signing_key = \"x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c=\"\n\
         [security]\nauthorized_api_keys = [\"test-api-key\"]\n\
         [runtime]\nmax_instructions = 9000\n\
         [profiles.balanced.runtime]\nmax_instructions = 7000\n"
            .to_string()
    }

    #[test]
    fn run_config_reuses_only_the_parse_and_reapplies_precedence() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("franken_node.toml");
        let content = format!(
            "{}\n[profiles.strict.security]\ndecision_receipt_signing_key_path = 'strict.key'\n",
            admitted_config_fixture()
        );
        std::fs::write(&path, content)?;
        let mut reader = RunConfigReader::default();
        let launch = Config::resolve_from_file(
            Some(&path),
            CliOverrides {
                profile: Some(Profile::Strict),
            },
            &|_| None,
            Some(&mut reader),
        )?;
        launch.config.validate()?;
        assert_eq!(launch.selected_profile, Profile::Strict);
        let launch_path = launch.config.security.decision_receipt_signing_key_path;
        assert_eq!(launch_path.as_deref(), Some(Path::new("strict.key")));
        let original = reader.previous.as_ref().map(|p| p.content.as_ptr());
        assert!(original.is_some());
        let receipt = Config::resolve_from_file(
            Some(&path),
            CliOverrides::default(),
            &|_| None,
            Some(&mut reader),
        )?;
        // The freshly read buffer and the retained one coexist at comparison.
        // Keeping the original allocation exercises the reuse branch.
        assert_eq!(
            original,
            reader.previous.as_ref().map(|p| p.content.as_ptr())
        );
        assert_eq!(receipt.selected_profile, Profile::Balanced);
        assert_eq!(receipt.config.runtime.max_instructions, Some(7000));
        assert_eq!(
            receipt.config.security.decision_receipt_signing_key_path,
            None
        );

        let env = |key: &str| match key {
            "FRANKEN_NODE_PROFILE" => Some("strict".to_string()),
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH" => {
                Some("env.key".to_string())
            }
            _ => None,
        };
        let changed = Config::resolve_from_file(
            Some(&path),
            CliOverrides::default(),
            &env,
            Some(&mut reader),
        )?;
        assert_eq!(changed.selected_profile, Profile::Strict);
        let changed_path = changed.config.security.decision_receipt_signing_key_path;
        assert_eq!(changed_path.as_deref(), Some(Path::new("env.key")));
        assert!(changed.decisions.iter().any(|d| {
            d.field == "security.decision_receipt_signing_key_path" && d.stage == MergeStage::Env
        }));
        Ok(())
    }

    #[test]
    fn run_config_reopens_files_and_refuses_stale_fallback() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.toml");
        let second = directory.path().join("second.toml");
        let mut reader = RunConfigReader::default();
        let mut resolve = |path: &Path| {
            Config::resolve_from_file(
                Some(path),
                CliOverrides::default(),
                &|_| None,
                Some(&mut reader),
            )
        };
        std::fs::write(&first, admitted_config_fixture())?;
        assert_eq!(resolve(&first)?.config.runtime.max_instructions, Some(7000));
        std::fs::write(&first, admitted_config_fixture().replace("7000", "8000"))?;
        assert_eq!(resolve(&first)?.config.runtime.max_instructions, Some(8000));
        assert!(matches!(resolve(&second), Err(ConfigError::ReadFailed(..))));
        std::fs::copy(&first, &second)?;
        assert_eq!(
            resolve(&second)?.source_path.as_deref(),
            Some(second.as_path())
        );
        std::fs::write(&second, "[security")?;
        assert!(matches!(
            resolve(&second),
            Err(ConfigError::ParseFailed(ref path, _)) if path == &second
        ));
        std::fs::write(&second, "#".repeat(MAX_CONFIG_FILE_BYTES as usize + 1))?;
        assert!(matches!(resolve(&second), Err(ConfigError::ReadFailed(..))));
        assert!(matches!(
            resolve(directory.path()),
            Err(ConfigError::ReadFailed(..))
        ));
        Ok(())
    }

    #[test]
    fn pinned_config_resolves_the_admitted_profile_block() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("franken_node.toml");
        let content = admitted_config_fixture();
        let commitment = format!("sha256:{}", hex::encode(Sha256::digest(content.as_bytes())));
        std::fs::write(&path, &content).unwrap();

        let resolved = Config::resolve_pinned(&path, &commitment).unwrap();
        assert_eq!(resolved.selected_profile, Profile::Balanced);
        assert_eq!(resolved.config.runtime.max_instructions, Some(7000));
        assert_eq!(resolved.source_path.as_deref(), Some(path.as_path()));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.stage == MergeStage::Profile && decision.field == "runtime.max_instructions"
        }));
        assert!(
            resolved
                .decisions
                .iter()
                .all(|decision| !matches!(decision.stage, MergeStage::Env | MergeStage::Cli))
        );
    }

    #[test]
    fn pinned_config_never_reopens_a_replaced_path_after_hashing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("franken_node.toml");
        let content = admitted_config_fixture();
        let commitment = format!("sha256:{}", hex::encode(Sha256::digest(content.as_bytes())));
        std::fs::write(&path, &content).unwrap();
        let admitted_bytes = read_config_content(&path).unwrap();
        // A deterministic handoff barrier: replace the path after the one
        // bounded read, before the committed buffer is parsed and resolved.
        std::fs::write(&path, "this is not a TOML policy").unwrap();
        let resolved = Config::resolve_pinned_content(&path, &admitted_bytes, &commitment).unwrap();
        assert_eq!(resolved.config.runtime.max_instructions, Some(7000));
        let error = Config::resolve_pinned(&path, &commitment).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("release config changed after admission")
        );
    }

    #[test]
    fn pinned_config_rejects_missing_malformed_and_unvalidated_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("franken_node.toml");
        let content = admitted_config_fixture();
        std::fs::write(&path, &content).unwrap();
        for commitment in [
            "".to_string(),
            "sha256:abcd".to_string(),
            format!("sha256:{}", "A".repeat(64)),
        ] {
            assert!(
                Config::resolve_pinned(&path, &commitment)
                    .unwrap_err()
                    .to_string()
                    .contains("commitment must be")
            );
        }
        let invalid = "profile = \"balanced\"\n";
        std::fs::write(&path, invalid).unwrap();
        let commitment = format!("sha256:{}", hex::encode(Sha256::digest(invalid.as_bytes())));
        assert!(
            Config::resolve_pinned(&path, &commitment).is_err(),
            "a matching commitment must never skip normal security validation"
        );
        assert!(
            Config::resolve_pinned(&directory.path().join("missing.toml"), &commitment).is_err()
        );
        std::fs::write(&path, "#".repeat(MAX_CONFIG_FILE_BYTES as usize + 1)).unwrap();
        assert!(Config::resolve_pinned(&path, &commitment).is_err());
    }

    #[test]
    fn resolve_precedence_cli_over_env_over_file_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            "profile = \"legacy-risky\"\n\
             [trust]\nregistry_signing_key = \"x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c=\"\n\
             [security]\nauthorized_api_keys = [\"test-api-key\"]\n",
        )
        .unwrap();

        let env = BTreeMap::from([("FRANKEN_NODE_PROFILE".to_string(), "strict".to_string())]);

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides {
                profile: Some(Profile::Balanced),
            },
            &map_lookup(env),
        )
        .unwrap();

        assert_eq!(resolved.selected_profile, Profile::Balanced);
        assert_eq!(resolved.config.profile, Profile::Balanced);
    }

    #[test]
    fn resolve_applies_profile_block_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "balanced"

[profiles.strict.migration]
autofix = false

[profiles.strict.registry]
minimum_assurance_level = 5

[migration]
require_lockstep_validation = true

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([
            ("FRANKEN_NODE_PROFILE".to_string(), "strict".to_string()),
            (
                "FRANKEN_NODE_MIGRATION_AUTOFIX".to_string(),
                "true".to_string(),
            ),
        ]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(resolved.config.profile, Profile::Strict);
        assert!(resolved.config.migration.autofix);
        assert!(resolved.config.migration.require_lockstep_validation);
        assert_eq!(resolved.config.registry.minimum_assurance_level, 5);
    }

    #[test]
    fn profile_parsing_rejects_invalid_values_with_no_fallback() {
        // bd-83lv0: Test that invalid profile values are hard-rejected with no silent fallback
        let invalid_profiles = [
            "invalid",
            "INVALID",
            "garbage",
            "",
            " ",
            "strictt",
            "balancced",
            "legacy",
            "risky",
            // NOTE(bd-o776s): `Profile` parsing now trims surrounding whitespace,
            // so "strict " / " balanced" legitimately parse to valid profiles and
            // are no longer "invalid". Genuinely-invalid values remain below.
            "strict-risky",
            "null",
            "undefined",
            "default",
            "auto",
            "999",
            "true",
            "false",
            "../../../etc/passwd",
            "<script>alert(1)</script>",
            "\0",
            "\n\r",
        ];

        for invalid in invalid_profiles {
            let result = invalid.parse::<Profile>();
            assert!(
                result.is_err(),
                "Profile '{}' should be rejected but was accepted: {:?}",
                invalid,
                result
            );

            if let Err(err) = result {
                let err_msg = err.to_string();
                assert!(
                    err_msg.contains("Invalid runtime profile") && err_msg.contains("No fallback"),
                    "Error message for '{}' should mention 'Invalid runtime profile' and 'No fallback': {}",
                    invalid,
                    err_msg
                );
            }
        }

        // Verify valid profiles still work
        let valid_profiles = [
            ("strict", Profile::Strict),
            ("balanced", Profile::Balanced),
            ("legacy-risky", Profile::LegacyRisky),
            ("STRICT", Profile::Strict), // Case normalization
            ("Balanced", Profile::Balanced),
            ("Legacy_Risky", Profile::LegacyRisky), // Underscore normalization
        ];

        for (input, expected) in valid_profiles {
            let result = input.parse::<Profile>();
            assert_eq!(
                result.unwrap(),
                expected,
                "Valid profile '{}' should parse to {:?}",
                input,
                expected
            );
        }
    }

    #[test]
    fn resolve_applies_trust_score_and_threshold_file_profile_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "balanced"

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="
min_trust_score = 0.61
decay_factor = 0.91

[thresholds]
max_failure_rate = 0.04
min_quality_score = 0.82

[profiles.strict.trust]
min_trust_score = 0.72
decay_factor = 0.88

[profiles.strict.thresholds]
max_failure_rate = 0.02
min_resilience_score = 0.77

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([("FRANKEN_NODE_PROFILE".to_string(), "strict".to_string())]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(resolved.config.profile, Profile::Strict);
        assert_eq!(resolved.config.trust.min_trust_score, Some(0.72));
        assert_eq!(resolved.config.trust.decay_factor, Some(0.88));
        assert_eq!(resolved.config.thresholds.max_failure_rate, Some(0.02));
        assert_eq!(resolved.config.thresholds.min_quality_score, Some(0.82));
        assert_eq!(resolved.config.thresholds.min_resilience_score, Some(0.77));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "trust.min_trust_score" && decision.stage == MergeStage::Profile
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "thresholds.max_failure_rate" && decision.stage == MergeStage::Profile
        }));
    }

    #[test]
    fn resolve_applies_benchmark_file_profile_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "balanced"

[benchmark]
summary_path = "artifacts/category_shift/file_summary.json"
min_aggregate_score = 72
max_latency_ms = 450.0
min_throughput_ops = 80000

[profiles.strict.benchmark]
summary_path = "artifacts/category_shift/profile_summary.json"
min_aggregate_score = 88
min_throughput_ops = 120000

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([
            ("FRANKEN_NODE_PROFILE".to_string(), "strict".to_string()),
            (
                "FRANKEN_NODE_BENCHMARK_MAX_LATENCY_MS".to_string(),
                "175.5".to_string(),
            ),
        ]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(resolved.config.profile, Profile::Strict);
        assert_eq!(
            resolved.config.benchmark.summary_path,
            "artifacts/category_shift/profile_summary.json"
        );
        assert_eq!(resolved.config.benchmark.min_aggregate_score, 88);
        assert_eq!(resolved.config.benchmark.max_latency_ms, 175.5);
        assert_eq!(resolved.config.benchmark.min_throughput_ops, 120000);
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "benchmark.summary_path" && decision.stage == MergeStage::File
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "benchmark.summary_path" && decision.stage == MergeStage::Profile
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "benchmark.max_latency_ms" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_benchmark_env_overrides() {
        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_BENCHMARK_SUMMARY_PATH".to_string(),
                "artifacts/category_shift/env_summary.json".to_string(),
            ),
            (
                "FRANKEN_NODE_BENCHMARK_MIN_AGGREGATE_SCORE".to_string(),
                "91".to_string(),
            ),
            (
                "FRANKEN_NODE_BENCHMARK_MAX_LATENCY_MS".to_string(),
                "95.25".to_string(),
            ),
            (
                "FRANKEN_NODE_BENCHMARK_MIN_THROUGHPUT_OPS".to_string(),
                "250000".to_string(),
            ),
        ]);

        let (_security_dir, security_path) = security_baseline_file();
        let resolved = Config::resolve_with_env(
            Some(&security_path),
            CliOverrides::default(),
            &map_lookup(env),
        )
        .unwrap();

        assert_eq!(
            resolved.config.benchmark.summary_path,
            "artifacts/category_shift/env_summary.json"
        );
        assert_eq!(resolved.config.benchmark.min_aggregate_score, 91);
        assert_eq!(resolved.config.benchmark.max_latency_ms, 95.25);
        assert_eq!(resolved.config.benchmark.min_throughput_ops, 250000);
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "benchmark.min_throughput_ops" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_verifier_file_profile_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "balanced"

[verifier]
max_claims_per_request = 101
max_capsule_count = 202
max_chain_depth = 33

[profiles.strict.verifier]
max_capsule_count = 303
max_chain_depth = 44

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([
            ("FRANKEN_NODE_PROFILE".to_string(), "strict".to_string()),
            (
                "FRANKEN_NODE_VERIFIER_MAX_CLAIMS_PER_REQUEST".to_string(),
                "404".to_string(),
            ),
        ]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(resolved.config.profile, Profile::Strict);
        assert_eq!(resolved.config.verifier.max_claims_per_request, 404);
        assert_eq!(resolved.config.verifier.max_capsule_count, 303);
        assert_eq!(resolved.config.verifier.max_chain_depth, 44);
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "verifier.max_capsule_count" && decision.stage == MergeStage::Profile
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "verifier.max_claims_per_request" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_rejects_invalid_env_bool() {
        let env = BTreeMap::from([(
            "FRANKEN_NODE_MIGRATION_AUTOFIX".to_string(),
            "not-a-bool".to_string(),
        )]);

        let err =
            Config::resolve_with_env(None, CliOverrides::default(), &map_lookup(env)).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("FRANKEN_NODE_MIGRATION_AUTOFIX"));
    }

    #[test]
    fn resolve_records_merge_decisions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "strict"
[trust]
quarantine_on_high_risk = false
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();

        assert!(
            resolved
                .decisions
                .iter()
                .any(|d| d.field == "profile" && d.stage == MergeStage::File)
        );
        assert!(resolved.decisions.iter().any(|d| {
            d.field == "trust.quarantine_on_high_risk" && d.stage == MergeStage::File
        }));
    }

    #[test]
    fn resolve_applies_runtime_lane_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[runtime]
preferred = "bun"
remote_max_in_flight = 77
bulkhead_retry_after_ms = 33

[runtime.lanes.cancel]
max_concurrent = 9
priority_weight = 111
queue_limit = 22
enqueue_timeout_ms = 44
overflow_policy = "reject"

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();

        assert_eq!(resolved.config.runtime.preferred, PreferredRuntime::Bun);
        assert_eq!(resolved.config.runtime.remote_max_in_flight, 77);
        assert_eq!(resolved.config.runtime.bulkhead_retry_after_ms, 33);
        let cancel = resolved.config.runtime.lanes.get("cancel").unwrap();
        assert_eq!(cancel.max_concurrent, 9);
        assert_eq!(cancel.priority_weight, 111);
        assert_eq!(cancel.queue_limit, 22);
        assert_eq!(cancel.enqueue_timeout_ms, 44);
        assert_eq!(cancel.overflow_policy, LaneOverflowPolicy::Reject);
    }

    #[test]
    fn resolve_honors_configured_merge_decision_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[security]
max_merge_decisions = 2
authorized_api_keys = ["test-api-key"]

[runtime]
preferred = "bun"
remote_max_in_flight = 77
bulkhead_retry_after_ms = 33

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="
"#,
        )
        .unwrap();

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();

        assert_eq!(resolved.config.security.max_merge_decisions, 2);
        assert_eq!(resolved.decisions.len(), 2);
        let retained_fields: Vec<&str> = resolved
            .decisions
            .iter()
            .map(|decision| decision.field.as_str())
            .collect();
        assert_eq!(
            retained_fields,
            vec![
                "runtime.remote_max_in_flight",
                "runtime.bulkhead_retry_after_ms"
            ]
        );
    }

    #[test]
    fn process_shape_permission_preserves_defaults_and_allows_explicit_tightening() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let mut config = Config::for_profile(profile);
            assert_eq!(config.runtime.allow_process_shape, None);
            assert_eq!(
                config.runtime.allows_process_shape(profile),
                profile == Profile::LegacyRisky,
            );
            let historical = serde_json::to_value(&config.runtime).expect("runtime JSON");
            assert!(historical.get("allow_process_shape").is_none());
            let decoded: RuntimeConfig = serde_json::from_value(historical).expect("old runtime");
            assert_eq!(decoded.allow_process_shape, None);

            for allowed in [false, true] {
                config.runtime.allow_process_shape = Some(allowed);
                assert_eq!(config.runtime.allows_process_shape(profile), allowed);
                let decoded: RuntimeConfig = serde_json::from_str(
                    &serde_json::to_string(&config.runtime).expect("serialize runtime"),
                )
                .expect("deserialize runtime");
                assert_eq!(decoded.allow_process_shape, Some(allowed));
                assert_eq!(decoded.allows_process_shape(profile), allowed);
            }
        }
    }

    #[test]
    fn module_conditions_preserve_defaults_and_config_profile_environment_precedence() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let runtime = Config::for_profile(profile).runtime;
            assert!(runtime.module_conditions.is_empty());
            let encoded = serde_json::to_value(&runtime).unwrap();
            assert!(encoded.get("module_conditions").is_none());
            let decoded: RuntimeConfig = serde_json::from_value(encoded).unwrap();
            assert!(decoded.module_conditions.is_empty());
        }
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nmodule_conditions = ['base']\n\
                 [profiles.balanced.runtime]\nmodule_conditions = ['development']\n"
            ),
        )
        .unwrap();
        let profile =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &|_| None).unwrap();
        assert_eq!(profile.config.runtime.module_conditions, ["development"]);
        for (raw, expected) in [
            (
                r#"["react-server","custom,condition"]"#,
                vec!["react-server", "custom,condition"],
            ),
            ("[]", Vec::new()),
        ] {
            let resolved = Config::resolve_with_env(Some(&path), CliOverrides::default(), &|key| {
                (key == "FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS").then(|| raw.into())
            })
            .unwrap();
            assert_eq!(resolved.config.runtime.module_conditions, expected);
            assert!(resolved.decisions.iter().any(|decision| {
                decision.field == "runtime.module_conditions" && decision.stage == MergeStage::Env
            }));
            let worker: Config =
                serde_json::from_slice(&serde_json::to_vec(&resolved.config).unwrap()).unwrap();
            assert_eq!(worker.runtime.module_conditions, expected);
        }
    }

    #[test]
    fn module_conditions_refuse_invalid_names_and_unbounded_input() {
        let mut runtime = RuntimeConfig::balanced_defaults();
        for names in [
            vec![String::new()],
            vec!["bad\ncondition".into()],
            vec!["x".repeat(129)],
            vec!["condition".into(); 63],
        ] {
            runtime.module_conditions = names;
            let error = runtime
                .validate_module_conditions()
                .unwrap_err()
                .to_string();
            assert!(error.contains("runtime.module_conditions"));
        }
        runtime.module_conditions = vec!["x".repeat(128); 62];
        runtime.validate_module_conditions().unwrap();
        let (_dir, path) = security_baseline_file();
        for raw in [
            "development",
            r#"{"condition":"development"}"#,
            "[1]",
            r#"[""]"#,
        ] {
            let resolved = Config::resolve_with_env(Some(&path), CliOverrides::default(), &|key| {
                (key == "FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS").then(|| raw.into())
            });
            assert!(resolved.is_err(), "{raw}");
        }
    }

    #[test]
    fn frozen_module_graph_hash_preserves_defaults_and_profile_selection() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let runtime = Config::for_profile(profile).runtime;
            assert_eq!(runtime.frozen_module_graph_hash, None);
            let encoded = serde_json::to_value(&runtime).unwrap();
            assert!(encoded.get("frozen_module_graph_hash").is_none());
            let decoded: RuntimeConfig = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded.frozen_module_graph_hash, None);
        }
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        let base_pin = format!("sha256:{}", "1".repeat(64));
        let profile_pin = format!("sha256:{}", "2".repeat(64));
        std::fs::write(&path, format!(
            "{baseline}\n[runtime]\nfrozen_modules = true\nfrozen_module_graph_hash = '{base_pin}'\n\
             [profiles.balanced.runtime]\nfrozen_module_graph_hash = '{profile_pin}'\n",
        )).unwrap();
        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(
            resolved.config.runtime.frozen_module_graph_hash.as_deref(),
            Some(profile_pin.as_str())
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "runtime.frozen_module_graph_hash"
                && decision.stage == MergeStage::Profile
        }));
        let decoded: Config =
            serde_json::from_slice(&serde_json::to_vec(&resolved.config).unwrap()).unwrap();
        assert_eq!(
            decoded.runtime.frozen_module_graph_hash.as_deref(),
            Some(profile_pin.as_str())
        );
    }

    #[test]
    fn frozen_module_graph_hash_rejects_noncanonical_or_unbounded_pins() {
        let mut runtime = Config::default().runtime;
        for hash in [
            String::new(),
            "0".repeat(64),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(65)),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
            format!("sha256:{}\n", "a".repeat(64)),
            "sha256:".repeat(10_000),
        ] {
            runtime.frozen_module_graph_hash = Some(hash);
            assert!(runtime.validate_frozen_module_graph_hash().is_err());
        }
        runtime.frozen_module_graph_hash = Some(format!("sha256:{}", "a0".repeat(32)));
        runtime.validate_frozen_module_graph_hash().unwrap();
    }

    #[test]
    fn replay_capture_preserves_default_privacy_and_historical_configuration() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let config = Config::for_profile(profile);
            assert_eq!(config.runtime.capture_replay, None);
            let serialized = serde_json::to_value(&config.runtime).unwrap();
            assert!(serialized.get("capture_replay").is_none());
            let historical: RuntimeConfig = serde_json::from_value(serialized).unwrap();
            assert_eq!(historical, config.runtime);
        }

        let mut config = valid_base_config(Profile::Balanced);
        config.runtime.capture_replay = Some(true);
        let source = config.to_toml().unwrap();
        let parsed: Config = toml::from_str(&source).unwrap();
        assert_eq!(parsed, config);
        config.runtime.capture_replay = Some(false);
        let parsed: Config = toml::from_str(&config.to_toml().unwrap()).unwrap();
        assert_eq!(parsed.runtime.capture_replay, Some(false));
    }

    #[test]
    fn replay_capture_merges_file_profile_and_explicit_environment_selection() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\ncapture_replay = false\n\
                 [profiles.balanced.runtime]\ncapture_replay = true\n",
            ),
        )
        .unwrap();
        let profile = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(profile.config.runtime.capture_replay, Some(true));
        assert!(profile.decisions.iter().any(|decision| {
            decision.field == "runtime.capture_replay" && decision.stage == MergeStage::File
        }));
        assert!(profile.decisions.iter().any(|decision| {
            decision.field == "runtime.capture_replay" && decision.stage == MergeStage::Profile
        }));
        for (value, expected) in [("false", false), ("true", true)] {
            let resolved = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::from([(
                    "FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY".into(),
                    value.into(),
                )])),
            )
            .unwrap();
            assert_eq!(resolved.config.runtime.capture_replay, Some(expected));
            assert!(resolved.decisions.iter().any(|decision| {
                decision.field == "runtime.capture_replay" && decision.stage == MergeStage::Env
            }));
            assert_eq!(
                resolved.config.runtime.frozen_modules, None,
                "source defaults are resolved at execution admission, after CLI overrides"
            );
        }
        assert!(
            Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::from([(
                    "FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY".into(),
                    "sometimes".into(),
                )])),
            )
            .unwrap_err()
            .to_string()
            .contains("FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY")
        );
        std::fs::write(
            &path,
            format!("{baseline}\n[runtime]\ncapture_replay = 'true'\n"),
        )
        .unwrap();
        assert!(
            Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .is_err(),
            "a string must not silently select sensitive replay capture"
        );
    }

    #[test]
    fn admitted_config_and_process_authority_bind_persistent_replay_selection() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        let source = format!("{baseline}\n[runtime]\ncapture_replay = true\n");
        let commitment = format!("sha256:{}", hex::encode(Sha256::digest(source.as_bytes())));
        let admitted = Config::resolve_pinned_content(&path, &source, &commitment).unwrap();
        assert_eq!(admitted.config.runtime.capture_replay, Some(true));
        let replacement = format!("{baseline}\n[runtime]\ncapture_replay = false\n");
        assert!(Config::resolve_pinned_content(&path, &replacement, &commitment).is_err());

        let mut config = Config::for_profile(Profile::Balanced);
        config.security.child_process_spawn = Some(child_process_spawn_fixture());
        let subject = config.child_process_spawn_policy_subject().unwrap();
        config.runtime.capture_replay = Some(true);
        assert_ne!(
            config.child_process_spawn_policy_subject().unwrap(),
            subject
        );
    }

    #[test]
    fn frozen_module_symlinks_preserve_defaults_and_merge_explicit_policy() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let config = Config::for_profile(profile);
            assert_eq!(config.runtime.frozen_module_symlinks, None);
            let serialized = serde_json::to_value(&config.runtime).unwrap();
            assert!(serialized.get("frozen_module_symlinks").is_none());
            let historical: RuntimeConfig = serde_json::from_value(serialized).unwrap();
            assert_eq!(historical.frozen_module_symlinks, None);
        }

        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nfrozen_modules = true\nfrozen_module_symlinks = false\n\
             [profiles.balanced.runtime]\nfrozen_module_symlinks = true\n",
            ),
        )
        .unwrap();
        let profile = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(profile.config.runtime.frozen_module_symlinks, Some(true));
        assert!(profile.decisions.iter().any(|decision| {
            decision.field == "runtime.frozen_module_symlinks"
                && decision.stage == MergeStage::Profile
        }));
        let tightened = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::from([(
                "FRANKEN_NODE_RUNTIME_FROZEN_MODULE_SYMLINKS".into(),
                "false".into(),
            )])),
        )
        .unwrap();
        assert_eq!(tightened.config.runtime.frozen_module_symlinks, Some(false));
        assert!(tightened.decisions.iter().any(|decision| {
            decision.field == "runtime.frozen_module_symlinks" && decision.stage == MergeStage::Env
        }));
        let decoded: Config =
            serde_json::from_str(&serde_json::to_string(&tightened.config).unwrap()).unwrap();
        assert_eq!(decoded.runtime.frozen_module_symlinks, Some(false));
        assert!(
            Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::from([(
                    "FRANKEN_NODE_RUNTIME_FROZEN_MODULE_SYMLINKS".into(),
                    "outside".into()
                ),])),
            )
            .is_err()
        );
    }

    #[test]
    fn environment_allowlist_merges_by_profile_and_rejects_internal_names() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).expect("baseline config");
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nenvironment_allowlist = [\"BASE_ENV\"]\n\
                 [profiles.balanced.runtime]\nenvironment_allowlist = [\"NODE_ENV\", \"CI\"]\n",
            ),
        )
        .expect("write environment policy");
        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .expect("resolve environment policy");
        assert_eq!(
            resolved.config.runtime.environment_allowlist,
            BTreeSet::from(["CI".to_string(), "NODE_ENV".to_string()])
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "runtime.environment_allowlist"
                && decision.stage == MergeStage::Profile
                && decision.value == "CI,NODE_ENV"
        }));

        let mut invalid = resolved.config;
        invalid.runtime.environment_allowlist =
            BTreeSet::from(["FRANKEN_NODE_INTERNAL_CORPUS_AUTH_NONCE".to_string()]);
        let error = invalid
            .validate()
            .expect_err("private worker names are reserved");
        assert!(
            error.to_string().contains("runtime.environment_allowlist"),
            "{error}"
        );
    }

    #[test]
    fn filesystem_write_files_replace_by_profile_and_remain_bounded() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        for selected in [vec!["result.json", "sub/file"], vec![]] {
            std::fs::write(
                &path,
                format!(
                    "{baseline}\n[runtime]\nfilesystem_write_files = [\"old.txt\"]\n\
                     [profiles.balanced.runtime]\nfilesystem_write_files = {selected:?}\n"
                ),
            )
            .unwrap();
            let resolved = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .unwrap();
            assert!(resolved.decisions.iter().any(|d| {
                d.field == "runtime.filesystem_write_files" && d.stage == MergeStage::Profile
            }));
            let restored: Config = toml::from_str(&resolved.config.to_toml().unwrap()).unwrap();
            assert_eq!(
                restored.runtime.filesystem_write_files,
                selected.into_iter().map(str::to_owned).collect()
            );
        }
        let mut runtime = Config::for_profile(Profile::Balanced).runtime;
        runtime.filesystem_write_roots.insert("out".into());
        for bad in [
            "",
            ".",
            ".env",
            "out",
            "out/x",
            "a/.git/x",
            "a/.npmrc",
            "a/../b",
            "/data",
            "pkg/Package.JSON",
            "node_modules/x",
            "file:stream",
            "a//b",
            "trailing.",
        ] {
            runtime.filesystem_write_files = BTreeSet::from([bad.into()]);
            assert!(runtime.validate_filesystem_write_roots().is_err(), "{bad}");
        }
        runtime.filesystem_write_files = BTreeSet::from(["a".into(), "a/b".into()]);
        assert!(runtime.validate_filesystem_write_roots().is_err());
        runtime.filesystem_write_files = (0..63).map(|i| format!("file{i}")).collect();
        runtime.validate_filesystem_write_roots().unwrap();
        runtime.filesystem_write_files.insert("extra".into());
        assert!(runtime.validate_filesystem_write_roots().is_err());
    }

    #[test]
    fn filesystem_write_roots_merge_by_profile_and_roundtrip_without_default_grants() {
        for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
            let config = Config::for_profile(profile);
            assert!(config.runtime.filesystem_write_roots.is_empty());
            assert!(!config.runtime.has_scoped_filesystem_writes());
            assert!(!config.to_toml().unwrap().contains("filesystem_write_files"));
            assert!(!config.to_toml().unwrap().contains("filesystem_write_roots"));
        }
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).expect("baseline config");
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nfilesystem_write_roots = [\"cache\"]\n\
                 [profiles.balanced.runtime]\nfilesystem_write_roots = [\"out\", \"reports/daily\"]\n",
            ),
        )
        .expect("write output-directory policy");
        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .expect("resolve output-directory policy");
        let expected = BTreeSet::from(["out".to_string(), "reports/daily".to_string()]);
        assert_eq!(resolved.config.runtime.filesystem_write_roots, expected);
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "runtime.filesystem_write_roots"
                && decision.stage == MergeStage::Profile
                && decision.value == "[\"out\",\"reports/daily\"]"
        }));
        let roundtrip: Config =
            serde_json::from_str(&serde_json::to_string(&resolved.config).unwrap()).unwrap();
        assert_eq!(roundtrip.runtime.filesystem_write_roots, expected);
        let toml_roundtrip: Config = toml::from_str(&resolved.config.to_toml().unwrap()).unwrap();
        assert_eq!(toml_roundtrip.runtime.filesystem_write_roots, expected);

        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nfilesystem_write_roots = [\"out\"]\n\
                 [profiles.balanced.runtime]\nfilesystem_write_roots = []\n",
            ),
        )
        .expect("write cleared profile override");
        let cleared = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .expect("resolve explicit empty override");
        assert!(cleared.config.runtime.filesystem_write_roots.is_empty());
    }

    #[test]
    fn filesystem_write_roots_reject_escapes_controls_and_unbounded_configuration() {
        let mut config = valid_base_config(Profile::Balanced);
        let invalid_roots = [
            "",
            ".",
            "..",
            "/out",
            "out/",
            "out//nested",
            "./out",
            "out/../src",
            "out/./nested",
            "out\\nested",
            "C:out",
            "out\0name",
            "out\nname",
            "out.",
            "out ",
            ".git",
            "out/.GIT/hooks",
            "out/.hg",
            "out/.svn",
            "out/.beads",
            "out/.franken-node",
            "out/node_modules/.bin",
            "out/franken_node.toml",
            "out/package.json",
            "out/package-lock.json",
            "out/npm-shrinkwrap.json",
            "out/yarn.lock",
            "out/bun.lock",
            "out/bun.lockb",
            "out/pnpm-lock.yaml",
            "out/.npmrc",
            "out/.yarnrc",
            "out/.yarnrc.yml",
            "out/pnpm-workspace.yaml",
        ];
        for root in invalid_roots {
            config.runtime.filesystem_write_roots = BTreeSet::from([root.to_string()]);
            let error = config.validate().expect_err("invalid write root rejected");
            assert!(
                error.to_string().contains("runtime.filesystem_write_roots"),
                "root {root:?}: {error}"
            );
        }
        for root in ["x".repeat(4097), vec!["x"; 65].join("/")] {
            config.runtime.filesystem_write_roots = BTreeSet::from([root]);
            assert!(config.runtime.validate_filesystem_write_roots().is_err());
        }
        config.runtime.filesystem_write_roots = (0..64).map(|i| format!("out{i}")).collect();
        config.validate().expect("bounded write-root population");
        config
            .runtime
            .filesystem_write_roots
            .insert("overflow".to_string());
        assert!(config.runtime.validate_filesystem_write_roots().is_err());
        config.runtime.filesystem_write_roots = BTreeSet::from([
            "output".to_string(),
            "nested/reports".to_string(),
            "package.json-reports".to_string(),
            vec!["x"; 64].join("/"),
        ]);
        config
            .validate()
            .expect("normalized output-directory names");
    }

    #[test]
    fn process_shape_permission_resolves_profile_and_environment_with_provenance() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).expect("baseline config");
        for (base_value, profile_value) in [(true, false), (false, true)] {
            std::fs::write(
                &path,
                format!(
                    "{baseline}\n[runtime]\nallow_process_shape = {base_value}\n\
                     [profiles.balanced.runtime]\nallow_process_shape = {profile_value}\n",
                ),
            )
            .expect("write permission config");
            let from_profile = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .expect("profile permission");
            assert_eq!(
                from_profile.config.runtime.allow_process_shape,
                Some(profile_value),
            );
            assert!(from_profile.decisions.iter().any(|decision| {
                decision.field == "runtime.allow_process_shape"
                    && decision.stage == MergeStage::Profile
            }));

            let from_env = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::from([(
                    "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE".to_string(),
                    base_value.to_string(),
                )])),
            )
            .expect("environment permission");
            assert_eq!(
                from_env.config.runtime.allow_process_shape,
                Some(base_value)
            );
            assert_eq!(
                from_env
                    .config
                    .runtime
                    .allows_process_shape(Profile::Balanced),
                base_value,
            );
            assert!(from_env.decisions.iter().any(|decision| {
                decision.field == "runtime.allow_process_shape" && decision.stage == MergeStage::Env
            }));
        }
    }

    #[test]
    fn process_shape_permission_rejects_malformed_configuration() {
        let (_dir, path) = security_baseline_file();
        for raw in ["", "truthy", "2", "false; true"] {
            let error = Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::from([(
                    "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE".to_string(),
                    raw.to_string(),
                )])),
            )
            .expect_err("permission needs a boolean")
            .to_string();
            assert!(
                error.contains("FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE"),
                "{error}"
            );
        }
        let baseline = std::fs::read_to_string(&path).expect("baseline config");
        std::fs::write(
            &path,
            format!("{baseline}\n[runtime]\nallow_process_shape = \"true\"\n"),
        )
        .expect("write invalid type");
        assert!(
            Config::resolve_with_env(
                Some(&path),
                CliOverrides::default(),
                &map_lookup(BTreeMap::new()),
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_applies_runtime_env_overrides() {
        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_RUNTIME_PREFERRED".to_string(),
                "node".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_REMOTE_MAX_IN_FLIGHT".to_string(),
                "66".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_BULKHEAD_RETRY_AFTER_MS".to_string(),
                "17".to_string(),
            ),
        ]);

        let (_security_dir, security_path) = security_baseline_file();
        let resolved = Config::resolve_with_env(
            Some(&security_path),
            CliOverrides::default(),
            &map_lookup(env),
        )
        .unwrap();

        assert_eq!(resolved.config.runtime.preferred, PreferredRuntime::Node);
        assert_eq!(resolved.config.runtime.remote_max_in_flight, 66);
        assert_eq!(resolved.config.runtime.bulkhead_retry_after_ms, 17);
    }

    #[test]
    fn runtime_parse_budget_resolves_file_profile_and_env_precedence_with_provenance() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!(
                "{baseline}\n[runtime]\nmax_parse_source_bytes = 500000\nmax_parse_tokens = 70000\n\
                 [profiles.balanced.runtime]\nmax_parse_source_bytes = 750000\nmax_parse_tokens = 90000\n"
            ),
        )
        .unwrap();

        let profile_resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(
            profile_resolved
                .config
                .runtime
                .effective_parse_budget(Profile::Balanced),
            RuntimeParseBudget {
                max_source_bytes: 750_000,
                max_token_count: 90_000,
                max_recursion_depth: 256,
            }
        );

        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES".to_string(),
                "1048576".to_string(),
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS".to_string(),
                "131072".to_string(),
            ),
        ]);
        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();
        assert_eq!(resolved.config.profile, Profile::Balanced);
        assert_eq!(
            resolved
                .config
                .runtime
                .effective_parse_budget(Profile::Balanced),
            RuntimeParseBudget {
                max_source_bytes: 1_048_576,
                max_token_count: 131_072,
                max_recursion_depth: 256,
            }
        );
        for (field, values) in [
            (
                "runtime.max_parse_source_bytes",
                [500_000, 750_000, 1_048_576],
            ),
            ("runtime.max_parse_tokens", [70_000, 90_000, 131_072]),
        ] {
            let decisions: Vec<_> = resolved
                .decisions
                .iter()
                .filter(|decision| decision.field == field)
                .cloned()
                .collect();
            assert_eq!(
                decisions,
                vec![
                    MergeDecision::new(MergeStage::File, field, values[0]),
                    MergeDecision::new(MergeStage::Profile, field, values[1]),
                    MergeDecision::new(MergeStage::Env, field, values[2]),
                ]
            );
        }
    }

    #[test]
    fn runtime_parse_budget_rejects_invalid_toml_values() {
        let (_dir, path) = security_baseline_file();
        let baseline = std::fs::read_to_string(&path).unwrap();
        for (field, maximum) in [
            ("max_parse_source_bytes", MAX_PARSE_SOURCE_BYTES),
            ("max_parse_tokens", MAX_PARSE_TOKENS),
        ] {
            for value in ["0".to_string(), (maximum + 1).to_string()] {
                std::fs::write(&path, format!("{baseline}\n[runtime]\n{field} = {value}\n"))
                    .unwrap();
                let err = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(BTreeMap::new()),
                )
                .unwrap_err();
                assert!(matches!(err, ConfigError::ValidationFailed(_)), "{err}");
                assert!(
                    err.to_string().contains(&format!("runtime.{field}")),
                    "{err}"
                );
                assert!(err.to_string().contains(&maximum.to_string()), "{err}");
            }
            for value in ["-1", "1.5", "\"large\"", "true"] {
                std::fs::write(&path, format!("{baseline}\n[runtime]\n{field} = {value}\n"))
                    .unwrap();
                let err = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(BTreeMap::new()),
                )
                .unwrap_err();
                assert!(matches!(err, ConfigError::ParseFailed(..)), "{err}");
            }
        }
    }

    #[test]
    fn runtime_parse_budget_rejects_invalid_env_values() {
        let (_dir, path) = security_baseline_file();
        for (env_key, field, maximum) in [
            (
                "FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES",
                "runtime.max_parse_source_bytes",
                MAX_PARSE_SOURCE_BYTES,
            ),
            (
                "FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS",
                "runtime.max_parse_tokens",
                MAX_PARSE_TOKENS,
            ),
        ] {
            for value in ["0".to_string(), (maximum + 1).to_string()] {
                let env = BTreeMap::from([(env_key.to_string(), value)]);
                let err = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(env),
                )
                .unwrap_err();
                assert!(matches!(err, ConfigError::ValidationFailed(_)), "{err}");
                assert!(err.to_string().contains(field), "{err}");
                assert!(err.to_string().contains(env_key), "{err}");
            }
            for value in ["", "-1", "1.5", "large", "18446744073709551616"] {
                let env = BTreeMap::from([(env_key.to_string(), value.to_string())]);
                let err = Config::resolve_with_env(
                    Some(&path),
                    CliOverrides::default(),
                    &map_lookup(env),
                )
                .unwrap_err();
                assert!(
                    matches!(&err, ConfigError::EnvParseFailed { key, .. } if key == env_key),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn resolve_applies_trust_score_env_overrides() {
        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_TRUST_MIN_TRUST_SCORE".to_string(),
                "0.66".to_string(),
            ),
            (
                "FRANKEN_NODE_TRUST_DECAY_FACTOR".to_string(),
                "0.93".to_string(),
            ),
        ]);

        let (_security_dir, security_path) = security_baseline_file();
        let resolved = Config::resolve_with_env(
            Some(&security_path),
            CliOverrides::default(),
            &map_lookup(env),
        )
        .unwrap();

        assert_eq!(resolved.config.trust.min_trust_score, Some(0.66));
        assert_eq!(resolved.config.trust.decay_factor, Some(0.93));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "trust.min_trust_score" && decision.stage == MergeStage::Env
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "trust.decay_factor" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_accepts_explicit_registry_signing_key_file_override() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        let key = test_registry_signing_key();
        std::fs::write(
            &path,
            format!(
                r#"
[trust]
registry_signing_key = "{key}"

[security]
authorized_api_keys = ["test-api-key"]
"#
            ),
        )
        .unwrap();

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();

        assert_eq!(resolved.config.trust.registry_signing_key, Some(key));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "trust.registry_signing_key" && decision.stage == MergeStage::File
        }));
    }

    #[test]
    fn resolve_accepts_explicit_registry_signing_key_env_override() {
        let key = test_registry_signing_key();
        let env = BTreeMap::from([(
            "FRANKEN_NODE_TRUST_REGISTRY_SIGNING_KEY".to_string(),
            key.clone(),
        )]);

        let (_security_dir, security_path) = security_baseline_file();
        let resolved = Config::resolve_with_env(
            Some(&security_path),
            CliOverrides::default(),
            &map_lookup(env),
        )
        .unwrap();

        assert_eq!(resolved.config.trust.registry_signing_key, Some(key));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "trust.registry_signing_key" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_timeout_and_ttl_file_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[compatibility]
default_receipt_ttl_secs = 7200

[replay]
max_replay_capsule_freshness_secs = 5400

[remote]
idempotency_ttl_secs = 86400

[security]
max_degraded_duration_secs = 900
authorized_api_keys = ["test-api-key"]

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="
"#,
        )
        .unwrap();

        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_REPLAY_MAX_REPLAY_CAPSULE_FRESHNESS_SECS".to_string(),
                "600".to_string(),
            ),
            (
                "FRANKEN_NODE_REMOTE_IDEMPOTENCY_TTL_SECS".to_string(),
                "43200".to_string(),
            ),
        ]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(resolved.config.compatibility.default_receipt_ttl_secs, 7200);
        assert_eq!(
            resolved.config.replay.max_replay_capsule_freshness_secs,
            600
        );
        assert_eq!(resolved.config.remote.idempotency_ttl_secs, 43_200);
        assert_eq!(resolved.config.security.max_degraded_duration_secs, 900);
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "remote.idempotency_ttl_secs" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_accepts_serialized_security_authorized_api_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key = Some(test_registry_signing_key());
        config.security.authorized_api_keys =
            BTreeSet::from(["alpha-key".to_string(), "beta-key".to_string()]);
        std::fs::write(&path, config.to_toml().unwrap()).unwrap();

        let resolved = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap();

        assert_eq!(
            resolved.config.security.authorized_api_keys,
            config.security.authorized_api_keys
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "security.authorized_api_keys" && decision.stage == MergeStage::File
        }));
    }

    #[test]
    fn resolve_applies_engine_file_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[engine]
binary_path = "/opt/from-file/franken-engine"

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([(
            "FRANKEN_NODE_ENGINE_BINARY_PATH".to_string(),
            "/opt/from-env/franken-engine".to_string(),
        )]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(
            resolved.config.engine.binary_path,
            Some(PathBuf::from("/opt/from-env/franken-engine"))
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "engine.binary_path" && decision.stage == MergeStage::File
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "engine.binary_path" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_fleet_state_dir_file_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[fleet]
state_dir = "from-file/fleet"

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([(
            "FRANKEN_NODE_FLEET_STATE_DIR".to_string(),
            "/tmp/from-env/fleet".to_string(),
        )]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(
            resolved.config.fleet.state_dir,
            Some(PathBuf::from("/tmp/from-env/fleet"))
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "fleet.state_dir" && decision.stage == MergeStage::File
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "fleet.state_dir" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_fleet_agent_file_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[fleet]
node_id = "node-from-file"
poll_interval_seconds = 12

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([
            (
                "FRANKEN_NODE_FLEET_NODE_ID".to_string(),
                "node-from-env".to_string(),
            ),
            (
                "FRANKEN_NODE_FLEET_POLL_INTERVAL_SECONDS".to_string(),
                "30".to_string(),
            ),
        ]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(
            resolved.config.fleet.node_id,
            Some("node-from-env".to_string())
        );
        assert_eq!(resolved.config.fleet.poll_interval_seconds, Some(30));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "fleet.node_id" && decision.stage == MergeStage::File
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "fleet.node_id" && decision.stage == MergeStage::Env
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "fleet.poll_interval_seconds" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn resolve_applies_registry_builder_identity_file_and_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[registry]
builder_identity = "builder-from-file"

[trust]
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]
"#,
        )
        .unwrap();

        let env = BTreeMap::from([(
            "FRANKEN_NODE_BUILDER_ID".to_string(),
            "builder-from-env".to_string(),
        )]);

        let resolved =
            Config::resolve_with_env(Some(&path), CliOverrides::default(), &map_lookup(env))
                .unwrap();

        assert_eq!(
            resolved.config.registry.builder_identity.as_deref(),
            Some("builder-from-env")
        );
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "registry.builder_identity" && decision.stage == MergeStage::File
        }));
        assert!(resolved.decisions.iter().any(|decision| {
            decision.field == "registry.builder_identity" && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn migration_policy_resolution_does_not_require_service_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        for (profile, required) in [
            ("strict", true),
            ("balanced", true),
            ("legacy-risky", false),
        ] {
            std::fs::write(&path, format!("profile = \"{profile}\"\n")).unwrap();
            let resolved =
                Config::resolve_for_migration_env(Some(&path), CliOverrides::default(), &|_| None)
                    .unwrap();
            assert_eq!(
                resolved.config.migration.require_lockstep_validation,
                required
            );
            assert!(resolved.config.security.authorized_api_keys.is_empty());
            // Resolving an assessment policy must not weaken the execution
            // boundary that still requires credentials where they are used.
            assert!(
                Config::resolve_with_env(Some(&path), CliOverrides::default(), &|_| None).is_err()
            );
        }
    }

    #[test]
    fn migration_policy_resolution_preserves_profile_and_environment_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
profile = "strict"
[migration]
require_lockstep_validation = false
[profiles.strict.migration]
require_lockstep_validation = true
"#,
        )
        .unwrap();
        let from_file =
            Config::resolve_for_migration_env(Some(&path), CliOverrides::default(), &|_| None)
                .unwrap();
        assert!(from_file.config.migration.require_lockstep_validation);
        let from_env =
            Config::resolve_for_migration_env(Some(&path), CliOverrides::default(), &|key| {
                (key == "FRANKEN_NODE_MIGRATION_REQUIRE_LOCKSTEP_VALIDATION")
                    .then(|| "false".to_string())
            })
            .unwrap();
        assert!(!from_env.config.migration.require_lockstep_validation);
        assert!(from_env.decisions.iter().any(|decision| {
            decision.field == "migration.require_lockstep_validation"
                && decision.stage == MergeStage::Env
        }));
    }

    #[test]
    fn migration_policy_resolution_rejects_invalid_selected_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        for field in [
            "verification_threshold",
            "confidence_level",
            "determinism_rate",
        ] {
            std::fs::write(&path, format!("[migration]\n{field} = 1.1\n")).unwrap();
            let error =
                Config::resolve_for_migration_env(Some(&path), CliOverrides::default(), &|_| None)
                    .unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
        }
        std::fs::write(&path, "").unwrap();
        assert!(
            Config::resolve_for_migration_env(Some(&path), CliOverrides::default(), &|key| (key
                == "FRANKEN_NODE_MIGRATION_REQUIRE_LOCKSTEP_VALIDATION")
                .then(|| "perhaps".to_string()),)
            .is_err()
        );
    }

    #[test]
    fn validation_rejects_assurance_level_out_of_range() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[registry]
minimum_assurance_level = 9
"#,
        )
        .unwrap();

        let err = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("minimum_assurance_level"));
    }

    #[test]
    fn validation_rejects_empty_engine_binary_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[engine]
binary_path = ""
"#,
        )
        .unwrap();

        let err = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("engine.binary_path"));
    }

    #[test]
    fn validation_rejects_empty_registry_builder_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[registry]
builder_identity = "   "
"#,
        )
        .unwrap();

        let err = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("registry.builder_identity"));
    }

    #[test]
    fn validation_rejects_zero_timeout_ttl_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[remote]
idempotency_ttl_secs = 0
"#,
        )
        .unwrap();

        let err = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("remote.idempotency_ttl_secs"));
    }

    #[test]
    fn validation_rejects_empty_fleet_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("franken_node.toml");
        std::fs::write(
            &path,
            r#"
[fleet]
state_dir = ""
"#,
        )
        .unwrap();

        let err = Config::resolve_with_env(
            Some(&path),
            CliOverrides::default(),
            &map_lookup(BTreeMap::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("fleet.state_dir"));
    }

    #[test]
    fn parse_env_bool_rejects_blank_string() {
        let err = parse_env_bool("FRANKEN_NODE_TEST_BOOL", "   ").unwrap_err();

        assert!(matches!(
            err,
            ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_TEST_BOOL"
        ));
    }

    #[test]
    fn parse_env_u8_rejects_overflowing_value() {
        let err = parse_env_u8("FRANKEN_NODE_ASSURANCE", "256").unwrap_err();

        assert!(matches!(
            err,
            ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_ASSURANCE"
        ));
    }

    #[test]
    fn parse_env_u64_rejects_negative_value() {
        let err = parse_env_u64("FRANKEN_NODE_TIMEOUT", "-1").unwrap_err();

        assert!(matches!(
            err,
            ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_TIMEOUT"
        ));
    }

    #[test]
    fn parse_env_f64_rejects_nan_and_infinity() {
        for raw in ["NaN", "inf", "-inf"] {
            let err = parse_env_f64("FRANKEN_NODE_SCORE", raw).unwrap_err();
            assert!(
                err.to_string().contains("value must be finite"),
                "{raw} should be rejected as non-finite"
            );
        }
    }

    #[test]
    fn parse_env_bool_rejects_numeric_and_decorated_values() {
        for raw in ["2", "truthy", "true,false", "on/off"] {
            let err = parse_env_bool("FRANKEN_NODE_TEST_BOOL", raw).unwrap_err();
            assert!(matches!(
                err,
                ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_TEST_BOOL"
            ));
        }
    }

    #[test]
    fn parse_env_u8_rejects_fractional_and_nonnumeric_values() {
        for raw in ["1.0", "ten", "0xff"] {
            let err = parse_env_u8("FRANKEN_NODE_ASSURANCE", raw).unwrap_err();
            assert!(matches!(
                err,
                ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_ASSURANCE"
            ));
        }
    }

    #[test]
    fn parse_env_usize_rejects_negative_fractional_and_unit_suffixed_values() {
        for raw in ["-1", "1.5", "100ms"] {
            let err = parse_env_usize("FRANKEN_NODE_LIMIT", raw).unwrap_err();
            assert!(matches!(
                err,
                ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_LIMIT"
            ));
        }
    }

    #[test]
    fn parse_env_f64_rejects_empty_hex_and_unit_suffixed_values() {
        for raw in ["", "0x1", "0.5s"] {
            let err = parse_env_f64("FRANKEN_NODE_SCORE", raw).unwrap_err();
            assert!(matches!(
                err,
                ConfigError::EnvParseFailed { ref key, .. } if key == "FRANKEN_NODE_SCORE"
            ));
        }
    }

    #[test]
    fn profile_parser_rejects_path_like_and_decorated_values() {
        for raw in [
            "../strict",
            "strict/balanced",
            "strict:balanced",
            "balanced\0",
        ] {
            assert!(
                raw.parse::<Profile>().is_err(),
                "decorated profile unexpectedly parsed: {raw:?}"
            );
        }
    }

    #[test]
    fn compatibility_mode_parser_rejects_decorated_values() {
        for raw in [
            "mode=strict",
            "balanced#default",
            "legacy-risky/latest",
            "strict\0",
        ] {
            assert!(
                raw.parse::<CompatibilityMode>().is_err(),
                "decorated compatibility mode unexpectedly parsed: {raw:?}"
            );
        }
    }

    #[test]
    fn preferred_runtime_parser_rejects_path_like_and_tagged_values() {
        for raw in ["node/bun", "franken-engine:latest", "auto#default", "bun\0"] {
            assert!(
                raw.parse::<PreferredRuntime>().is_err(),
                "decorated runtime unexpectedly parsed: {raw:?}"
            );
        }
    }

    #[test]
    fn validation_rejects_zero_fleet_convergence_timeout() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.fleet.convergence_timeout_seconds = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("fleet.convergence_timeout_seconds")
        );
    }

    #[test]
    fn validation_rejects_zero_runtime_bulkhead_retry_after() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.runtime.bulkhead_retry_after_ms = 0;

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("runtime.bulkhead_retry_after_ms"));
    }

    #[test]
    fn validation_rejects_zero_runtime_lane_enqueue_timeout() {
        let mut config = valid_base_config(Profile::Balanced);
        let lane = config
            .runtime
            .lanes
            .get_mut("background")
            .expect("background lane exists");
        lane.enqueue_timeout_ms = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("runtime.lanes.background.enqueue_timeout_ms")
        );
    }

    #[test]
    fn validation_rejects_invalid_benchmark_config() {
        let mut empty_path = valid_base_config(Profile::Balanced);
        empty_path.benchmark.summary_path = "   ".to_string();
        assert!(
            empty_path
                .validate()
                .unwrap_err()
                .to_string()
                .contains("benchmark.summary_path")
        );

        let mut nul_path = valid_base_config(Profile::Balanced);
        nul_path.benchmark.summary_path = "artifacts/category_shift\0summary.json".to_string();
        assert!(
            nul_path
                .validate()
                .unwrap_err()
                .to_string()
                .contains("benchmark.summary_path")
        );

        let mut non_finite_latency = valid_base_config(Profile::Balanced);
        non_finite_latency.benchmark.max_latency_ms = f64::NAN;
        assert!(
            non_finite_latency
                .validate()
                .unwrap_err()
                .to_string()
                .contains("benchmark.max_latency_ms")
        );

        let mut zero_latency = valid_base_config(Profile::Balanced);
        zero_latency.benchmark.max_latency_ms = 0.0;
        assert!(
            zero_latency
                .validate()
                .unwrap_err()
                .to_string()
                .contains("benchmark.max_latency_ms")
        );

        let mut zero_throughput = valid_base_config(Profile::Balanced);
        zero_throughput.benchmark.min_throughput_ops = 0;
        assert!(
            zero_throughput
                .validate()
                .unwrap_err()
                .to_string()
                .contains("benchmark.min_throughput_ops")
        );
    }

    #[test]
    fn validation_rejects_invalid_verifier_config() {
        let mut zero_claims = valid_base_config(Profile::Balanced);
        zero_claims.verifier.max_claims_per_request = 0;
        assert!(
            zero_claims
                .validate()
                .unwrap_err()
                .to_string()
                .contains("verifier.max_claims_per_request")
        );

        let mut zero_capsules = valid_base_config(Profile::Balanced);
        zero_capsules.verifier.max_capsule_count = 0;
        assert!(
            zero_capsules
                .validate()
                .unwrap_err()
                .to_string()
                .contains("verifier.max_capsule_count")
        );

        let mut zero_chain = valid_base_config(Profile::Balanced);
        zero_chain.verifier.max_chain_depth = 0;
        assert!(
            zero_chain
                .validate()
                .unwrap_err()
                .to_string()
                .contains("verifier.max_chain_depth")
        );
    }

    #[test]
    fn validate_score_and_percentage_reject_out_of_range_values() {
        assert!(validate_opt_score("trust.min_trust_score", Some(-0.01)).is_err());
        assert!(validate_opt_score("trust.min_trust_score", Some(1.01)).is_err());
        assert!(validate_opt_pct("thresholds.max_variance_pct", Some(-0.01)).is_err());
        assert!(validate_opt_pct("thresholds.max_variance_pct", Some(100.01)).is_err());
    }

    #[test]
    fn validation_rejects_invalid_trust_threshold_overrides() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.test_coverage_threshold_pct = Some(f64::NAN);
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("trust.test_coverage_threshold_pct")
        );

        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.reputation_tier_thresholds = Some(ReputationThresholds {
            trusted: 50.0,
            established: 80.0,
            provisional: 20.0,
        });
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("trust.reputation_tier_thresholds")
        );
    }

    #[test]
    fn validation_rejects_invalid_registry_signing_key() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key = Some("not-base64".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("trust.registry_signing_key")
        );

        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key =
            Some(base64::engine::general_purpose::STANDARD.encode([0_u8; 16]));
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("trust.registry_signing_key")
        );
    }

    #[test]
    fn validation_rejects_missing_registry_signing_key() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.registry_signing_key = None;
        assert!(config.validate().unwrap_err().to_string().contains(
            "trust.registry_signing_key must be configured (fail-closed security boundary)"
        ));
    }

    #[test]
    fn validation_accepts_valid_trust_threshold_and_key_overrides() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.trust.test_coverage_threshold_pct = Some(85.0);
        config.trust.reputation_tier_thresholds = Some(ReputationThresholds {
            trusted: 90.0,
            established: 60.0,
            provisional: 30.0,
        });
        config.trust.registry_signing_key =
            Some(base64::engine::general_purpose::STANDARD.encode([7_u8; 32]));
        config.security.authorized_api_keys = BTreeSet::from(["test-api-key".to_string()]);

        config.validate().expect("valid trust overrides");
    }

    #[test]
    fn validation_rejects_empty_observability_namespace() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.observability.namespace = "   ".to_string();

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("observability.namespace"));
    }

    #[test]
    fn validation_rejects_zero_runtime_bulkhead_capacity() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.runtime.remote_max_in_flight = 0;

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("runtime.remote_max_in_flight"));
    }

    #[test]
    fn validation_rejects_zero_verifier_claim_cap() {
        let mut config = valid_base_config(Profile::Balanced);
        config.verifier.max_claims_per_request = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("verifier.max_claims_per_request must be > 0")
        );
    }

    #[test]
    fn validation_rejects_zero_runtime_lane_limits() {
        let mut config = valid_base_config(Profile::Balanced);
        let lane = config
            .runtime
            .lanes
            .get_mut("cancel")
            .expect("cancel lane exists");
        lane.queue_limit = 0;

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("runtime.lanes.cancel.queue_limit"));
    }

    #[test]
    fn validation_rejects_zero_compatibility_receipt_ttl() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.compatibility.default_receipt_ttl_secs = 0;

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("default_receipt_ttl_secs"));
    }

    #[test]
    fn validation_rejects_zero_replay_capsule_freshness() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.replay.max_replay_capsule_freshness_secs = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("max_replay_capsule_freshness_secs")
        );
    }

    #[test]
    fn validation_rejects_blank_replay_bundle_version() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.replay.bundle_version = "\t ".to_string();

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("replay.bundle_version"));
    }

    #[test]
    fn validation_rejects_zero_observability_receipt_cap() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.observability.max_receipts = Some(0);

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("observability.max_receipts"));
    }

    #[test]
    fn validation_rejects_zero_security_degraded_duration() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.security.max_degraded_duration_secs = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("security.max_degraded_duration_secs")
        );
    }

    #[test]
    fn validation_rejects_invalid_fleet_node_id() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.fleet.node_id = Some("../node".to_string());

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("fleet.node_id"));
    }

    #[test]
    fn validation_rejects_zero_fleet_poll_interval() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.fleet.poll_interval_seconds = Some(0);

        let err = config.validate().unwrap_err();

        assert!(err.to_string().contains("fleet.poll_interval_seconds"));
    }

    #[test]
    fn validation_rejects_zero_runtime_lane_max_concurrent() {
        let mut config = valid_base_config(Profile::Balanced);
        let lane = config
            .runtime
            .lanes
            .get_mut("timed")
            .expect("timed lane exists");
        lane.max_concurrent = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("runtime.lanes.timed.max_concurrent")
        );
    }

    #[test]
    fn validation_rejects_zero_runtime_lane_priority_weight() {
        let mut config = valid_base_config(Profile::Balanced);
        let lane = config
            .runtime
            .lanes
            .get_mut("realtime")
            .expect("realtime lane exists");
        lane.priority_weight = 0;

        let err = config.validate().unwrap_err();

        assert!(
            err.to_string()
                .contains("runtime.lanes.realtime.priority_weight")
        );
    }

    #[test]
    fn lane_overflow_policy_deserialize_rejects_snake_case_variant() {
        let raw = r#"
max_concurrent = 1
priority_weight = 1
queue_limit = 1
enqueue_timeout_ms = 1
overflow_policy = "enqueue_with_timeout"
"#;

        let result: Result<RuntimeLaneConfig, _> = toml::from_str(raw);

        assert!(result.is_err(), "overflow policy must use kebab-case");
    }

    #[test]
    fn network_allowlist_entry_deserialize_rejects_missing_reason() {
        let raw = r#"
host = "metadata.internal"
"#;

        let result: Result<NetworkAllowlistEntry, _> = toml::from_str(raw);

        assert!(
            result.is_err(),
            "allowlist entries must carry audit reasons"
        );
    }

    #[test]
    fn network_allowlist_entry_deserialize_rejects_port_overflow() {
        let raw = r#"
host = "metadata.internal"
port = 70000
reason = "test fixture"
"#;

        let result: Result<NetworkAllowlistEntry, _> = toml::from_str(raw);

        assert!(result.is_err(), "allowlist ports must fit in u16");
    }

    #[test]
    fn network_policy_deserialize_rejects_unknown_ssrf_enforcement() {
        let raw = r#"
ssrf_enforcement = "audit"
"#;

        let result: Result<NetworkPolicyConfig, _> = toml::from_str(raw);

        assert!(result.is_err(), "unknown SSRF enforcement mode must fail");
    }

    #[test]
    fn security_config_deserialize_rejects_scalar_api_keys() {
        let raw = r#"
max_degraded_duration_secs = 3600
authorized_api_keys = "single-key"
"#;

        let result: Result<SecurityConfig, _> = toml::from_str(raw);

        assert!(result.is_err(), "authorized API keys must be a string set");
    }

    #[test]
    fn runtime_config_deserialize_rejects_lanes_array() {
        let raw = r#"
preferred = "auto"
remote_max_in_flight = 8
bulkhead_retry_after_ms = 50
lanes = []
"#;

        let result: Result<RuntimeConfig, _> = toml::from_str(raw);

        assert!(result.is_err(), "runtime lanes must be a table map");
    }

    #[test]
    fn runtime_lane_config_deserialize_rejects_negative_queue_limit() {
        let raw = r#"
max_concurrent = 1
priority_weight = 1
queue_limit = -1
enqueue_timeout_ms = 1
overflow_policy = "reject"
"#;

        let result: Result<RuntimeLaneConfig, _> = toml::from_str(raw);

        assert!(
            result.is_err(),
            "queue_limit must not accept negative values"
        );
    }

    #[test]
    fn thresholds_config_deserialize_rejects_string_quality_score() {
        let raw = r#"
min_quality_score = "0.8"
"#;

        let result: Result<ThresholdsConfig, _> = toml::from_str(raw);

        assert!(result.is_err(), "thresholds must remain numeric");
    }

    #[test]
    fn thresholds_config_default_values_centralize_documented_thresholds() {
        assert_eq!(
            ThresholdsConfig::default_values(),
            ThresholdsConfig {
                max_failure_rate: Some(DEFAULT_THRESHOLD_MAX_FAILURE_RATE),
                min_quality_score: Some(DEFAULT_THRESHOLD_MIN_QUALITY_SCORE),
                max_variance_pct: Some(DEFAULT_THRESHOLD_MAX_VARIANCE_PCT),
                regression_threshold_pct: Some(DEFAULT_THRESHOLD_REGRESSION_THRESHOLD_PCT),
                min_resilience_score: Some(DEFAULT_THRESHOLD_MIN_RESILIENCE_SCORE),
            }
        );
        assert_eq!(
            ThresholdsConfig::default(),
            ThresholdsConfig {
                max_failure_rate: None,
                min_quality_score: None,
                max_variance_pct: None,
                regression_threshold_pct: None,
                min_resilience_score: None,
            }
        );
    }

    #[test]
    fn config_degraded_mode_policy_factory_applies_security_ttl() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.security.max_degraded_duration_secs = 91;

        let policy = config.degraded_mode_policy("trust-input-stale");

        assert_eq!(policy.max_degraded_duration_secs, 91);
    }

    #[cfg(all(
        feature = "remote-ops",
        feature = "control-plane",
        feature = "verifier-tools"
    ))]
    #[test]
    fn config_component_factories_apply_remote_compatibility_and_replay_ttls() {
        let mut config = Config::for_profile(Profile::Balanced);
        config.remote.idempotency_ttl_secs = 777;
        let store = config.idempotency_dedupe_store();
        assert_eq!(store.ttl_secs(), 777);
        config.compatibility.default_receipt_ttl_secs = 123;
        config.replay.max_replay_capsule_freshness_secs = 321;

        let mut evaluator =
            config.compat_gate_evaluator(crate::policy::compat_gates::ShimRegistry::new());
        let receipt = evaluator
            .set_mode(
                "project-config-factory",
                crate::policy::compat_gates::CompatibilityMode::Balanced,
                "admin",
                "factory wired ttl",
                true,
            )
            .unwrap();
        let activated_at = chrono::DateTime::parse_from_rfc3339(&receipt.activated_at).unwrap();
        let expires_at = chrono::DateTime::parse_from_rfc3339(&receipt.expires_at).unwrap();
        assert_eq!(
            expires_at.signed_duration_since(activated_at).num_seconds(),
            123
        );

        let mut engine = config.compatibility_gate_engine(b"test-key-v1".to_vec());
        engine.set_scope_mode(
            "tenant-config-factory",
            crate::policy::compatibility_gate::CompatMode::Balanced,
        );
        let scope_mode = engine.query_mode("tenant-config-factory").unwrap();
        let activated_at = chrono::DateTime::parse_from_rfc3339(&scope_mode.activated_at).unwrap();
        let expires_at = chrono::DateTime::parse_from_rfc3339(&scope_mode.expires_at).unwrap();
        assert_eq!(
            expires_at.signed_duration_since(activated_at).num_seconds(),
            123
        );

        let registry = config.verifier_economy_registry();
        assert_eq!(registry.replay_capsule_freshness_secs(), 321);
    }

    #[test]
    fn security_config_default_ssrf_enforcement_is_block() {
        // Test that deserializing without explicit mode produces Block mode (fail-closed)
        let raw = r#"
max_degraded_duration_secs = 3600
max_merge_decisions = 100
authorized_api_keys = ["test-key"]
"#;
        let config: SecurityConfig = toml::from_str(raw).expect("parse security config");
        assert_eq!(
            config.network_policy.ssrf_enforcement,
            SsrfEnforcementMode::Block
        );
        assert!(config.network_policy.ssrf_protection_enabled);
        assert!(config.network_policy.block_cloud_metadata);
    }

    #[test]
    fn security_config_default_requires_explicit_api_keys() {
        // Test that deserializing without authorized_api_keys fails validation
        let raw = r#"
max_degraded_duration_secs = 3600
max_merge_decisions = 100
"#;
        let config: SecurityConfig = toml::from_str(raw).expect("parse security config");
        assert!(config.authorized_api_keys.is_empty());

        // Full config validation should catch this and error. A valid signing
        // key is set so validation advances past the registry_signing_key
        // fail-closed boundary to the authorized_api_keys boundary under test,
        // while authorized_api_keys is deliberately left empty.
        let mut full_config = Config::for_profile(Profile::Balanced);
        full_config.trust.registry_signing_key = Some(test_registry_signing_key());
        let validation_result = full_config.validate();
        assert!(validation_result.is_err());
        assert!(
            validation_result
                .unwrap_err()
                .to_string()
                .contains("authorized_api_keys")
        );
    }

    #[test]
    fn ifc_declassify_rule_signs_roundtrips_and_rejects_tamper_or_wrong_anchor() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
        let rule = IfcDeclassifyRuleConfig::sign(
            "https://Vault.Internal.Corp:8443/",
            BTreeSet::from(["secret_file".to_string()]),
            "secops@acme.corp",
            "kms-envelope-unwrap",
            10_000,
            70_000,
            &signing_key,
        )
        .expect("sign valid rule");
        assert_eq!(rule.sink, "vault.internal.corp:8443");
        assert_eq!(
            rule.verify_against_verifying_key(&signing_key.verifying_key(), 25_000)
                .expect("verify valid rule"),
            "vault.internal.corp:8443"
        );
        assert!(
            rule.verify_against_verifying_key(&wrong_key.verifying_key(), 25_000)
                .is_err(),
            "wrong operator trust anchor must fail closed"
        );
        assert!(
            rule.verify_against_verifying_key(&signing_key.verifying_key(), 70_000)
                .is_err(),
            "expired rule must fail closed"
        );

        let mut tampered = rule.clone();
        tampered.sink = "evil.example:8443".to_string();
        assert!(
            tampered
                .verify_against_verifying_key(&signing_key.verifying_key(), 25_000)
                .is_err(),
            "sink mutation without re-signing must fail closed"
        );

        let mut config = valid_base_config(Profile::Balanced);
        let baseline_toml = config.to_toml().expect("baseline toml");
        assert!(
            !baseline_toml.contains("[security.ifc"),
            "empty ifc config must elide TOML section for snapshot stability"
        );
        config.security.ifc.declassify.push(rule.clone());
        let encoded = config.to_toml().expect("serialize with ifc rule");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        std::fs::write(&path, &encoded).expect("write ifc config");
        let reloaded = Config::load(&path).expect("reload ifc rule");
        assert_eq!(reloaded.security.ifc.declassify, vec![rule]);
    }
}
