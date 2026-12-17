//! CLI handlers for `franken-node init` (archetype detection, config
//! generation, state directory bootstrap, key provisioning, and structured
//! telemetry).

use anyhow::{Context, Result};
use frankenengine_node::cli;
use frankenengine_node::config::{self, CliOverrides};
use frankenengine_node::ops::{self, engine_dispatcher::RunProjectPaths};
use frankenengine_node::runtime;
use frankenengine_node::security::remote_cap::{
    CapabilityGate, CapabilityProvider, RemoteOperation, RemoteScope,
};
use frankenengine_node::supply_chain::{
    self,
    trust_card::{SnapshotSourceContext, TrustCardRegistry},
};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::sync_directory;
#[cfg(test)]
use crate::try_parse_cli_from;
use crate::{
    MAX_SIGNING_KEY_BYTES, PROFILE_EXAMPLES_TEMPLATE, REMOTECAP_SIGNING_KEY_RELATIVE_PATH,
    RUN_EXECUTION_RECEIPT_DEFAULT_MAX_RECEIPTS, RunExecutionTelemetrySummary,
    TRUST_SCAN_DEFAULT_TOKEN_RELATIVE_PATH, TRUST_SCAN_DEFAULT_TOKEN_TTL_SECS,
    TRUST_SCAN_DEPS_DEV_BASE_URL, TRUST_SCAN_NPM_REGISTRY_BASE_URL, TRUST_SCAN_OSV_QUERY_URL,
    TrustScanReport, fail_closed_after_json, load_remotecap_cli_state_from, normalized_directory,
    now_unix_secs, parse_profile_override, parse_signing_key_from_blob, read_remotecap_token,
    remotecap_cli_state_path, resolve_remotecap_signing_key_for, run_trust_scan,
    write_bytes_atomically,
};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InitFileActionKind {
    Created,
    Overwritten,
    BackedUpAndOverwritten,
    DirectoryCreated,
    SkippedExisting,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InitFileAction {
    pub(crate) path: String,
    pub(crate) action: InitFileActionKind,
    pub(crate) backup_path: Option<String>,
}

pub(crate) const INIT_CLI_SCHEMA_VERSION: &str = "franken-node/init-cli/v1";
pub(crate) const INIT_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/init-error-cli/v1";

pub(crate) fn emit_init_error_json(message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": INIT_ERROR_CLI_SCHEMA_VERSION,
            "command": "init",
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct DetectedProjectArchetype {
    pub(crate) archetype_id: &'static str,
    pub(crate) slug: &'static str,
    pub(crate) label: &'static str,
    pub(crate) detected_signals: Vec<String>,
    pub(crate) detected_entrypoint: Option<String>,
    pub(crate) recommended_run_command: Option<String>,
}

pub(crate) const MAX_ARCHETYPE_MANIFEST_BYTES: u64 = 256 * 1024;

pub(crate) fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

pub(crate) fn read_bounded_project_manifest(path: &Path) -> Option<serde_json::Value> {
    use std::io::Read as _;

    if !is_regular_non_symlink(path) {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?,
        )
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_ARCHETYPE_MANIFEST_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_ARCHETYPE_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_ARCHETYPE_MANIFEST_BYTES {
        return None;
    }
    serde_json::from_slice(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes))
        .ok()
        .filter(serde_json::Value::is_object)
}

pub(crate) fn manifest_has_dependency(
    manifest: &serde_json::Value,
    dep_name: &str,
) -> Option<&'static str> {
    ["dependencies", "devDependencies", "peerDependencies"]
        .into_iter()
        .find(|&section| {
            manifest
                .get(section)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|deps| deps.contains_key(dep_name))
        })
}

pub(crate) fn manifest_has_workspaces(manifest: &serde_json::Value) -> bool {
    match manifest.get("workspaces") {
        Some(serde_json::Value::Array(items)) => !items.is_empty(),
        Some(serde_json::Value::Object(map)) => map
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| !items.is_empty()),
        _ => false,
    }
}

pub(crate) fn manifest_bin_command(manifest: &serde_json::Value) -> Option<&str> {
    match manifest.get("bin") {
        Some(serde_json::Value::String(path)) if !path.is_empty() => manifest
            .get("name")?
            .as_str()?
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty()),
        Some(serde_json::Value::Object(map)) if map.len() == 1 => map
            .iter()
            .next()
            .filter(|(_, path)| path.as_str().is_some_and(|path| !path.is_empty()))
            .map(|(name, _)| name.as_str()),
        _ => None,
    }
}

pub(crate) struct DetectedProjectEntrypoint {
    pub(crate) source: String,
    pub(crate) target: String,
    pub(crate) package_bin: Option<String>,
}

/// Use the CLI's portable separator without interpreting literal Unix
/// backslashes as separators. Absolute paths and traversal are not content
/// arguments; a recommendation is relative to the directory invoking init.
pub(crate) fn onboarding_relative_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => {
                let name = name.to_str()?;
                if name.contains('\\') || name.chars().any(char::is_control) {
                    return None;
                }
                parts.push(name);
            }
            _ => return None,
        }
    }
    Some(if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    })
}

/// Discovery is advisory, but a suggested command must select a real contained
/// source through the same resolver as `run`. It does not certify execution or
/// grant any authority. Keep directory/main and named-bin selection intact so
/// the later run revalidates the package manifest instead of bypassing it.
pub(crate) fn resolve_project_entrypoint(
    root: &Path,
    target: &str,
    package_bin: Option<&str>,
) -> Option<DetectedProjectEntrypoint> {
    let root = root.canonicalize().ok()?;
    let paths =
        RunProjectPaths::resolve_for_run(Path::new(target), &root, None, None, package_bin).ok()?;
    let relative = paths.entrypoint().strip_prefix(&root).ok()?;
    let source = onboarding_relative_path(relative)?;
    if relative.components().any(|component| {
        matches!(component, std::path::Component::Normal(name)
                if matches!(name.to_str(), Some(".git" | ".beads")))
    }) || [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|extension| source.ends_with(extension))
        || !matches!(
            relative
                .extension()
                .and_then(|extension| extension.to_str()),
            None | Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts")
        )
    {
        return None;
    }
    Some(DetectedProjectEntrypoint {
        source,
        target: target.to_owned(),
        package_bin: package_bin.map(str::to_owned),
    })
}

pub(crate) fn detect_project_entrypoint(
    root: &Path,
    manifest: Option<&serde_json::Value>,
) -> Option<DetectedProjectEntrypoint> {
    if let Some(pkg) = manifest {
        if pkg.get("main").is_some() {
            return resolve_project_entrypoint(root, ".", None);
        }
        if pkg.get("bin").is_some() {
            // Several executable commands are an operator choice, not a
            // lexicographic ordering. Do not substitute a heuristic main.
            return resolve_project_entrypoint(root, ".", Some(manifest_bin_command(pkg)?));
        }
    }
    for candidate in [
        "index.js",
        "index.mjs",
        "index.cjs",
        "index.ts",
        "index.mts",
        "index.cts",
        "src/index.js",
        "src/index.mjs",
        "src/index.cjs",
        "src/index.ts",
        "src/index.mts",
        "src/index.cts",
        "server.js",
        "server.mjs",
        "server.cjs",
        "server.ts",
        "server.mts",
        "server.cts",
    ] {
        match std::fs::symlink_metadata(root.join(candidate)) {
            Ok(metadata) if metadata.is_file() || metadata.is_symlink() => {
                return resolve_project_entrypoint(root, candidate, None);
            }
            // An existing unsafe candidate must not silently select a
            // different program. Resolution also rejects escaping symlinks.
            Ok(_) => return None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

pub(crate) fn onboarding_shell_word(word: &str) -> String {
    // The documented Windows shell is PowerShell. Its single quotes escape
    // by doubling; POSIX shells require closing and reopening the literal.
    let punctuation: &[u8] = if cfg!(windows) {
        b"_+=:./-"
    } else {
        b"@%_+=:,./-"
    };
    if !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
    {
        word.to_owned()
    } else if cfg!(windows) {
        format!("'{}'", word.replace('\'', "''"))
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}

pub(crate) fn recommended_project_run_command(
    root: &Path,
    entry: &DetectedProjectEntrypoint,
    profile: &str,
) -> Option<String> {
    let target = onboarding_relative_path(&root.join(&entry.target))?;
    // Embedded double quotes require a Windows native-argument contract beyond
    // this renderer. Never print an unverified bin spelling.
    if cfg!(windows)
        && entry
            .package_bin
            .as_ref()
            .is_some_and(|name| name.contains('"'))
    {
        return None;
    }
    let target = if target.starts_with('-') {
        format!("./{target}")
    } else {
        target
    };
    let mut command = format!(
        "franken-node run {} --policy {}",
        onboarding_shell_word(&target),
        onboarding_shell_word(profile)
    );
    if let Some(name) = &entry.package_bin {
        command.push_str(&format!(" --package-bin={}", onboarding_shell_word(name)));
    }
    Some(command)
}

pub(crate) fn detect_project_archetype(root: &Path, profile: &str) -> DetectedProjectArchetype {
    let package_json_path = root.join("package.json");
    let package_metadata = std::fs::symlink_metadata(&package_json_path);
    let has_package_json = package_metadata
        .as_ref()
        .is_ok_and(|metadata| metadata.is_file() && !metadata.is_symlink());
    let has_package_input = !matches!(&package_metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    let manifest = if has_package_json {
        read_bounded_project_manifest(&package_json_path)
    } else {
        None
    };
    let entry = if has_package_input && manifest.is_none() {
        None
    } else {
        detect_project_entrypoint(root, manifest.as_ref())
    };
    let recommended_run_command = entry
        .as_ref()
        .and_then(|entry| recommended_project_run_command(root, entry, profile));
    let detected_entrypoint = entry.map(|entry| entry.source);

    let mut monorepo_signals = Vec::new();
    for marker in ["turbo.json", "nx.json", "pnpm-workspace.yaml"] {
        if is_regular_non_symlink(&root.join(marker)) {
            monorepo_signals.push(format!("marker:{marker}"));
        }
    }
    if manifest.as_ref().is_some_and(manifest_has_workspaces) {
        monorepo_signals.push("package.json:workspaces".to_string());
    }
    if !monorepo_signals.is_empty() {
        return DetectedProjectArchetype {
            archetype_id: "A-4",
            slug: "monorepo",
            label: "Monorepo",
            detected_signals: monorepo_signals,
            detected_entrypoint,
            recommended_run_command,
        };
    }

    let mut serverless_signals = Vec::new();
    for marker in [
        "serverless.yml",
        "serverless.yaml",
        "serverless.ts",
        "serverless.js",
        "vercel.json",
    ] {
        if is_regular_non_symlink(&root.join(marker)) {
            serverless_signals.push(format!("marker:{marker}"));
        }
    }
    if !serverless_signals.is_empty() {
        return DetectedProjectArchetype {
            archetype_id: "A-5",
            slug: "serverless",
            label: "Serverless",
            detected_signals: serverless_signals,
            detected_entrypoint,
            recommended_run_command,
        };
    }

    if let Some(pkg) = manifest.as_ref() {
        if let Some(section) = manifest_has_dependency(pkg, "express") {
            return DetectedProjectArchetype {
                archetype_id: "A-1",
                slug: "express_api",
                label: "Express API",
                detected_signals: vec![format!("package.json:{section}.express")],
                detected_entrypoint,
                recommended_run_command,
            };
        }

        let mut react_signals = Vec::new();
        if let Some(section) = manifest_has_dependency(pkg, "react-scripts") {
            react_signals.push(format!("package.json:{section}.react-scripts"));
        }
        if let Some(section) = manifest_has_dependency(pkg, "vite") {
            react_signals.push(format!("package.json:{section}.vite"));
        }
        if let Some(section) = manifest_has_dependency(pkg, "react") {
            react_signals.push(format!("package.json:{section}.react"));
        }
        let has_vite_config = [
            "vite.config.ts",
            "vite.config.js",
            "vite.config.mts",
            "vite.config.mjs",
            "vite.config.cjs",
        ]
        .into_iter()
        .find(|marker| is_regular_non_symlink(&root.join(marker)));
        if let Some(marker) = has_vite_config {
            react_signals.push(format!("marker:{marker}"));
        }
        let has_react_spa = manifest_has_dependency(pkg, "react-scripts").is_some()
            || manifest_has_dependency(pkg, "vite").is_some()
            || (manifest_has_dependency(pkg, "react").is_some()
                && (has_vite_config.is_some() || is_regular_non_symlink(&root.join("index.html"))));
        if has_react_spa {
            return DetectedProjectArchetype {
                archetype_id: "A-2",
                slug: "react_spa",
                label: "React SPA",
                detected_signals: react_signals,
                detected_entrypoint,
                recommended_run_command,
            };
        }

        if pkg.get("bin").is_some_and(|bin| match bin {
            serde_json::Value::String(path) => !path.is_empty(),
            serde_json::Value::Object(commands) => !commands.is_empty(),
            _ => false,
        }) {
            return DetectedProjectArchetype {
                archetype_id: "A-3",
                slug: "cli_tool",
                label: "CLI Tool",
                detected_signals: vec!["package.json:bin".to_string()],
                detected_entrypoint,
                recommended_run_command,
            };
        }

        return DetectedProjectArchetype {
            archetype_id: "A-0",
            slug: "generic_node",
            label: "Generic Node.js",
            detected_signals: vec!["marker:package.json".to_string()],
            detected_entrypoint,
            recommended_run_command,
        };
    }

    let mut fallback_signals = Vec::new();
    if has_package_json {
        fallback_signals.push("marker:package.json:unreadable_or_invalid_json".to_string());
    }
    DetectedProjectArchetype {
        archetype_id: "NONE",
        slug: "unclassified",
        label: "Unclassified",
        detected_signals: fallback_signals,
        detected_entrypoint,
        recommended_run_command,
    }
}

pub(crate) fn fmp_recovery_suggestion_for_init_error(message: &str) -> &'static str {
    if message.contains("already contains generated files")
        || message.contains("refusing to overwrite")
    {
        "Re-run with `--overwrite` or `--backup-existing` to update existing config files."
    } else if message.contains("mutually exclusive") {
        "Pass only one of `--overwrite` or `--backup-existing`."
    } else if message.contains("`init --scan` requires state bootstrapping") {
        "Remove `--no-state` when running `franken-node init --scan`."
    } else if message.contains("regular file") || message.contains("symlink") {
        "Replace special files or symlinks at target config paths with regular files before running `franken-node init`."
    } else {
        "Check directory permissions and configuration flags, then re-run `franken-node init --profile balanced`."
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FmpPathwayTelemetryLine {
    // Standard structured-log fields for existing JSONL consumers.
    pub(crate) timestamp: String,
    pub(crate) level: &'static str,
    pub(crate) event_code: &'static str,
    pub(crate) message: String,
    pub(crate) trace_id: String,
    pub(crate) span_id: String,
    pub(crate) surface: &'static str,
    // bd-34d5 FMP-001..004 contract fields.
    pub(crate) code: &'static str,
    pub(crate) step: &'static str,
    pub(crate) archetype: String,
    pub(crate) elapsed_ms: u64,
    pub(crate) timestamp_utc: String,
    pub(crate) metadata: serde_json::Value,
}

pub(crate) fn emit_init_fmp_failure_telemetry(
    trace_id: &str,
    archetype: &str,
    elapsed_ms: u64,
    message: &str,
) {
    let now = chrono::Utc::now().to_rfc3339();
    let recovery = fmp_recovery_suggestion_for_init_error(message);
    let event = FmpPathwayTelemetryLine {
        timestamp: now.clone(),
        level: "error",
        event_code: "FMP-004",
        message: format!("onboarding pathway step init failed: {message}"),
        trace_id: trace_id.to_string(),
        span_id: "fmp-init".to_string(),
        surface: "CLI-INIT",
        code: "FMP-004",
        step: "init",
        archetype: archetype.to_string(),
        elapsed_ms,
        timestamp_utc: now,
        metadata: serde_json::json!({
            "error": message,
            "recovery": recovery,
        }),
    };
    if let Ok(encoded) = serde_json::to_string(&event) {
        eprintln!("{encoded}");
    }
}

pub(crate) fn init_fail_with_telemetry(
    json: bool,
    structured_logs_jsonl: bool,
    trace_id: &str,
    archetype: &str,
    elapsed_ms: u64,
    error: impl std::fmt::Display,
) -> Result<()> {
    let message = format!("{error:#}");
    if structured_logs_jsonl {
        emit_init_fmp_failure_telemetry(trace_id, archetype, elapsed_ms, &message);
    }
    if json {
        emit_init_error_json(&message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InitReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: String,
    pub(crate) trace_id: String,
    pub(crate) generated_at_utc: String,
    pub(crate) selected_profile: String,
    pub(crate) source_path: Option<String>,
    pub(crate) wrote_to_stdout: bool,
    pub(crate) stdout_config_toml: Option<String>,
    pub(crate) file_actions: Vec<InitFileAction>,
    pub(crate) trust_scan: Option<TrustScanReport>,
    pub(crate) merge_decision_count: usize,
    pub(crate) merge_decisions: Vec<config::MergeDecision>,
    /// Records any fail-closed security defaults synthesized during first-run
    /// bootstrap (registry signing key, authorized API keys). Empty when the
    /// caller-supplied config already satisfied both boundaries.
    pub(crate) bootstrap_synthesis: config::BootstrapSynthesis,
    /// Deterministic project archetype detected from workspace marker files
    /// (`bd-34d5`: A-1 Express API, A-2 React SPA, A-3 CLI Tool, A-4 Monorepo,
    /// A-5 Serverless, plus Generic Node.js / Unclassified fallbacks).
    pub(crate) project_archetype: DetectedProjectArchetype,
}

pub(crate) fn validate_init_flags(overwrite: bool, backup_existing: bool) -> Result<()> {
    if overwrite && backup_existing {
        anyhow::bail!("--overwrite and --backup-existing are mutually exclusive");
    }
    Ok(())
}

pub(crate) fn build_backup_path(path: &Path, timestamp_suffix: &str) -> PathBuf {
    let mut index = 0usize;
    loop {
        let candidate = if index == 0 {
            PathBuf::from(format!("{}.bak.{timestamp_suffix}", path.display()))
        } else {
            PathBuf::from(format!("{}.bak.{timestamp_suffix}.{index}", path.display()))
        };
        if !candidate.exists() {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

/// Refuse special files before opening them, then validate the opened object
/// again. NONBLOCK and NOFOLLOW close the FIFO/symlink substitution window
/// between inspecting a backup source and opening it.
pub(crate) fn open_init_backup_source(path: &Path) -> Result<Option<std::fs::File>> {
    let observed = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed inspecting init backup source {}", path.display())
            });
        }
    };
    anyhow::ensure!(
        observed.is_file(),
        "init backup source must be a regular file: {}",
        path.display()
    );
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path)?;
    let opened = file.metadata()?;
    anyhow::ensure!(
        opened.is_file(),
        "init backup source must be a regular file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            observed.dev() == opened.dev() && observed.ino() == opened.ino(),
            "init backup source changed while opening {}",
            path.display()
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        anyhow::ensure!(
            opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "init backup source must be a regular file without a reparse point: {}",
            path.display()
        );
    }
    Ok(Some(file))
}

/// Stage sensitive contents privately and sync them before atomic publication.
pub(crate) fn write_private_file(
    path: &Path,
    mut source: impl std::io::Read,
    overwrite: bool,
) -> Result<()> {
    let parent = normalized_directory(path.parent().unwrap_or_else(|| Path::new(".")));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed staging private file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed protecting private file for {}", path.display()))?;
    }
    std::io::copy(&mut source, temporary.as_file_mut())
        .with_context(|| format!("failed staging private contents for {}", path.display()))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(|| format!("failed syncing private contents for {}", path.display()))?;
    let publication = if overwrite {
        temporary.persist(path)
    } else {
        temporary.persist_noclobber(path)
    };
    publication.with_context(|| format!("failed publishing private file {}", path.display()))?;
    #[cfg(unix)]
    sync_directory(parent)?;
    Ok(())
}

pub(crate) fn apply_init_write_policy(
    path: &Path,
    content: &str,
    overwrite: bool,
    backup_existing: bool,
    timestamp_suffix: &str,
) -> Result<InitFileAction> {
    if path.symlink_metadata().is_ok() {
        if backup_existing {
            let backup_path = build_backup_path(path, timestamp_suffix);
            let original = open_init_backup_source(path)?
                .with_context(|| format!("init backup source disappeared: {}", path.display()))?;
            write_private_file(&backup_path, original, false).with_context(|| {
                format!(
                    "failed creating backup {} from {}",
                    backup_path.display(),
                    path.display()
                )
            })?;
            write_private_file(path, content.as_bytes(), true)
                .with_context(|| format!("failed writing {}", path.display()))?;
            return Ok(InitFileAction {
                path: path.display().to_string(),
                action: InitFileActionKind::BackedUpAndOverwritten,
                backup_path: Some(backup_path.display().to_string()),
            });
        }
        if overwrite {
            write_private_file(path, content.as_bytes(), true)
                .with_context(|| format!("failed writing {}", path.display()))?;
            return Ok(InitFileAction {
                path: path.display().to_string(),
                action: InitFileActionKind::Overwritten,
                backup_path: None,
            });
        }
        anyhow::bail!(
            "refusing to overwrite existing file {} without --overwrite or --backup-existing",
            path.display()
        );
    }

    write_private_file(path, content.as_bytes(), false)
        .with_context(|| format!("failed writing {}", path.display()))?;
    Ok(InitFileAction {
        path: path.display().to_string(),
        action: InitFileActionKind::Created,
        backup_path: None,
    })
}

pub(crate) fn init_target_paths(out_dir: &Path) -> (PathBuf, PathBuf) {
    (
        out_dir.join("franken_node.toml"),
        out_dir.join("franken_node.profile_examples.toml"),
    )
}

pub(crate) fn build_init_report(
    trace_id: &str,
    resolved: &config::ResolvedConfig,
    file_actions: Vec<InitFileAction>,
    trust_scan: Option<TrustScanReport>,
    stdout_config_toml: Option<String>,
    bootstrap_synthesis: config::BootstrapSynthesis,
    project_archetype: DetectedProjectArchetype,
) -> InitReport {
    InitReport {
        schema_version: INIT_CLI_SCHEMA_VERSION,
        command: "init".to_string(),
        trace_id: trace_id.to_string(),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        selected_profile: resolved.selected_profile.to_string(),
        source_path: resolved
            .source_path
            .as_ref()
            .map(|path| path.display().to_string()),
        wrote_to_stdout: stdout_config_toml.is_some(),
        stdout_config_toml,
        file_actions,
        trust_scan,
        merge_decision_count: resolved.decisions.len(),
        merge_decisions: resolved.decisions.clone(),
        bootstrap_synthesis,
        project_archetype,
    }
}

pub(crate) fn render_init_report_human(report: &InitReport, verbose: bool) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "franken-node init: profile={} trace_id={}",
        report.selected_profile, report.trace_id
    ));
    lines.push(format!(
        "project_archetype={} ({}) id={} signals={}",
        report.project_archetype.slug,
        report.project_archetype.label,
        report.project_archetype.archetype_id,
        if report.project_archetype.detected_signals.is_empty() {
            "<none>".to_string()
        } else {
            report.project_archetype.detected_signals.join(",")
        }
    ));
    if let Some(cmd) = &report.project_archetype.recommended_run_command {
        lines.push(format!("recommended_next_step={cmd}"));
    }
    lines.push(format!(
        "source={}",
        report
            .source_path
            .clone()
            .unwrap_or_else(|| "<defaults>".to_string())
    ));
    lines.push(format!("wrote_to_stdout={}", report.wrote_to_stdout));
    if let Some(config_toml) = &report.stdout_config_toml {
        lines.push(format!("stdout_config_toml_bytes={}", config_toml.len()));
    }
    if report.file_actions.is_empty() {
        lines.push("file_actions=<none>".to_string());
    } else {
        lines.push("file_actions:".to_string());
        for action in &report.file_actions {
            lines.push(format!(
                "  action={:?} path={} backup={}",
                action.action,
                action.path,
                action
                    .backup_path
                    .clone()
                    .unwrap_or_else(|| "<none>".to_string())
            ));
        }
    }

    if let Some(trust_scan) = &report.trust_scan {
        lines.push(format!(
            "trust_scan: project={} created={} skipped_existing={} warnings={} deep={} audit={}",
            trust_scan.project_root,
            trust_scan.created_cards,
            trust_scan.skipped_existing,
            trust_scan.warnings.len(),
            trust_scan.deep,
            trust_scan.audit
        ));
        if verbose {
            for item in &trust_scan.items {
                lines.push(format!(
                    "  trust_scan_item status={:?} extension={} version={} publisher={} risk={} vulns={} dependents={} integrity_hashes={}",
                    item.status,
                    item.extension_id,
                    item.extension_version,
                    item.publisher_id,
                    item.risk_level,
                    item.vulnerability_count,
                    item.dependent_count
                        .map_or_else(|| "<unknown>".to_string(), |count| count.to_string()),
                    item.integrity_hash_count
                ));
            }
            for warning in &trust_scan.warnings {
                lines.push(format!("  trust_scan_warning {warning}"));
            }
        }
    }

    if !report.bootstrap_synthesis.is_empty() {
        lines.push(format!(
            "bootstrap_synthesis: registry_signing_key_generated={} authorized_api_keys_generated={}",
            report.bootstrap_synthesis.registry_signing_key_generated,
            report.bootstrap_synthesis.authorized_api_keys_generated.len()
        ));
        if report.bootstrap_synthesis.registry_signing_key_generated {
            lines.push(
                "  NOTE: a fresh trust.registry_signing_key was generated; protect the written franken_node.toml like a private key."
                    .to_string(),
            );
        }
    }

    if verbose {
        lines.push(format!(
            "generated_at={} merge_decision_count={}",
            report.generated_at_utc, report.merge_decision_count
        ));
        for decision in &report.merge_decisions {
            lines.push(format!(
                "  merge_decision stage={:?} field={} value={}",
                decision.stage, decision.field, decision.value
            ));
        }
    }
    lines.join("\n")
}

// ── State directory bootstrap ─────────────────────────────────────────

/// Subdirectories to create under the `.franken-node/` root during init.
pub(crate) const STATE_BOOTSTRAP_SUBDIRS: &[&str] = &[
    "state",
    "state/incidents",
    "state/execution-receipts",
    "state/registry",
    "state/registry/artifacts",
    "state/registry/archive",
    "state/fleet",
    "state/migrations",
    "keys",
];

/// Contents for .franken-node/.gitignore — exclude sensitive and transient state.
pub(crate) const STATE_GITIGNORE_CONTENTS: &str = "\
# franken-node state — managed automatically
# Exclude signing keys, bearer tokens and transient execution receipts from
# version control.
keys/
remotecap/trust-scan-token.json
state/execution-receipts/
";

/// Bootstrap the `.franken-node/` state directory structure.
///
/// Creates all required subdirectories, an empty trust-card registry, and a
/// `.gitignore` that excludes sensitive material. The operation is idempotent:
/// existing directories and files are skipped without error.
pub(crate) fn bootstrap_state_directory(
    root: &Path,
    profile_name: &str,
    trust_config: &config::TrustConfig,
) -> Result<Vec<InitFileAction>> {
    let mut actions = Vec::new();
    let dot_dir = root.join(".franken-node");

    // Create each subdirectory.
    for subdir in STATE_BOOTSTRAP_SUBDIRS {
        let dir_path = dot_dir.join(subdir);
        if dir_path.is_dir() {
            actions.push(InitFileAction {
                path: dir_path.display().to_string(),
                action: InitFileActionKind::SkippedExisting,
                backup_path: None,
            });
        } else {
            std::fs::create_dir_all(&dir_path).with_context(|| {
                format!("failed creating state directory {}", dir_path.display())
            })?;
            // Restrict keys/ directory permissions on Unix.
            #[cfg(unix)]
            if *subdir == "keys" {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700))
                    .with_context(|| {
                        format!("failed setting permissions on {}", dir_path.display())
                    })?;
            }
            actions.push(InitFileAction {
                path: dir_path.display().to_string(),
                action: InitFileActionKind::DirectoryCreated,
                backup_path: None,
            });
        }
    }

    // Write .gitignore (idempotent — skip if already present).
    let gitignore_path = dot_dir.join(".gitignore");
    if gitignore_path.is_file() {
        actions.push(InitFileAction {
            path: gitignore_path.display().to_string(),
            action: InitFileActionKind::SkippedExisting,
            backup_path: None,
        });
    } else {
        std::fs::write(&gitignore_path, STATE_GITIGNORE_CONTENTS)
            .with_context(|| format!("failed writing {}", gitignore_path.display()))?;
        actions.push(InitFileAction {
            path: gitignore_path.display().to_string(),
            action: InitFileActionKind::Created,
            backup_path: None,
        });
    }

    // Write empty trust-card registry (idempotent — skip if already present).
    //
    // The registry must be HMAC-signed with the operator's configured
    // `trust.registry_signing_key`, NOT the in-crate `DEFAULT_REGISTRY_KEY`
    // placeholder that `TrustCardRegistry::default()` uses. Subsequent loads
    // by `trust list` / `trust card` / etc. go through `from_config` which
    // resolves the same operator key; a mismatch surfaces as
    // "trust-card registry high-water signature mismatch" and breaks every
    // post-init command. `init` is the bootstrap surface, so the operator key
    // is guaranteed to be present here (synthesized by the bootstrap-aware
    // config resolver when absent).
    let registry_path = dot_dir.join("state/trust-card-registry.v1.json");
    // A retained takeover marker also means this project has trust authority.
    // Validate existing state before reporting success: init must not replace
    // a lost registry with an empty authority that forgets prior revocations.
    let registry_store_path =
        supply_chain::trust_card_registry_store::durable_store_path(&registry_path);
    if supply_chain::trust_card_registry_store::authority_state_present(&registry_path) {
        TrustCardRegistry::load_authoritative_state_from_config(
            &registry_path,
            trust_config,
            now_unix_secs(),
            SnapshotSourceContext::TrustedFile,
        )
        .map_err(|err| anyhow::anyhow!("failed loading existing trust-card authority: {err}"))?;
        actions.push(InitFileAction {
            path: registry_store_path.display().to_string(),
            action: InitFileActionKind::SkippedExisting,
            backup_path: None,
        });
    } else {
        let empty_registry = supply_chain::trust_card::TrustCardRegistry::from_config(trust_config)
            .map_err(|err| {
                anyhow::anyhow!("failed creating trust-card registry from config: {err}")
            })?;
        empty_registry
            .persist_authoritative_state(&registry_path)
            .map_err(|err| anyhow::anyhow!("failed writing empty trust-card registry: {err}"))?;
        actions.push(InitFileAction {
            path: registry_store_path.display().to_string(),
            action: InitFileActionKind::Created,
            backup_path: None,
        });
    }

    tracing::info!(
        root = %root.display(),
        profile = profile_name,
        dirs_created = actions.iter().filter(|a| matches!(a.action, InitFileActionKind::DirectoryCreated)).count(),
        files_created = actions.iter().filter(|a| matches!(a.action, InitFileActionKind::Created)).count(),
        skipped = actions.iter().filter(|a| matches!(a.action, InitFileActionKind::SkippedExisting)).count(),
        "state directory bootstrap complete"
    );

    Ok(actions)
}

/// Write 32 fresh random bytes, hex-encoded, to a new owner-only (0600) file.
/// Refuses to overwrite an existing file.
pub(crate) fn create_private_random_key_file(path: &Path) -> Result<()> {
    use rand::RngCore as _;
    use std::io::Write as _;
    let mut key_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key_bytes);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("failed creating {}", path.display()))?;
    file.write_all(hex::encode(key_bytes).as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed writing {}", path.display()))
}

/// Provision the default receipt signing key that
/// `resolve_receipt_signing_key_path` falls back to, so decision receipts,
/// incident bundles and close-condition receipts are signed after `init`
/// (bd-reality-20260923-26n9r.11). Skipped when a key path is configured or
/// supplied through the environment; an existing key is kept.
pub(crate) fn provision_receipt_signing_key(
    root: &Path,
    configured_path: Option<&Path>,
) -> Result<Vec<InitFileAction>> {
    if configured_path.is_some()
        || std::env::var_os("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH").is_some()
    {
        return Ok(Vec::new());
    }
    let mut actions = Vec::new();
    let key_path = root.join(".franken-node/keys/receipt-signing.key");
    let action = if key_path.exists() {
        InitFileActionKind::SkippedExisting
    } else {
        create_private_random_key_file(&key_path)?;
        InitFileActionKind::Created
    };
    actions.push(InitFileAction {
        path: key_path.display().to_string(),
        action,
        backup_path: None,
    });

    // The matching public key, so receipts, incident bundles and the
    // evidence ledger can be verified (`verify transparency-log
    // --public-key`, `incident replay --trusted-public-key`).
    let public_key_path = root.join(".franken-node/keys/receipt-signing.pub");
    if public_key_path.exists() {
        actions.push(InitFileAction {
            path: public_key_path.display().to_string(),
            action: InitFileActionKind::SkippedExisting,
            backup_path: None,
        });
    } else if let Some(signing_key) = crate::bounded_read(&key_path, MAX_SIGNING_KEY_BYTES)
        .ok()
        .and_then(|raw| parse_signing_key_from_blob(&raw))
    {
        std::fs::write(
            &public_key_path,
            format!("{}\n", hex::encode(signing_key.verifying_key().to_bytes())),
        )
        .with_context(|| format!("failed writing {}", public_key_path.display()))?;
        actions.push(InitFileAction {
            path: public_key_path.display().to_string(),
            action: InitFileActionKind::Created,
            backup_path: None,
        });
    }
    Ok(actions)
}

/// Provision the RemoteCap signing key and the default trust-scan egress
/// token under `root` (bd-reality-20260923-26n9r.11).
///
/// Without a token, `trust scan --deep/--audit` and `trust sync` are denied
/// egress, and `trust sync --force` is the only way to record the revocation
/// frontier that `remotecap issue` requires, so a fresh project could never
/// obtain one. `init` therefore issues it directly, with a fixed scope: network
/// egress to the three public metadata endpoints trust scanning reads. With
/// `FRANKEN_NODE_REMOTECAP_KEY` set, no key file is written and the token is
/// signed with that key. Keep a current matching grant or an explicit
/// revocation. A key change must not leave the project with a stale signature.
pub(crate) fn provision_trust_scan_remotecap(
    root: &Path,
    now_secs: u64,
) -> Result<Vec<InitFileAction>> {
    let mut actions = Vec::new();
    let key_path = root.join(REMOTECAP_SIGNING_KEY_RELATIVE_PATH);
    if key_path.exists() {
        actions.push(InitFileAction {
            path: key_path.display().to_string(),
            action: InitFileActionKind::SkippedExisting,
            backup_path: None,
        });
    } else if std::env::var_os("FRANKEN_NODE_REMOTECAP_KEY").is_none() {
        create_private_random_key_file(&key_path)?;
        actions.push(InitFileAction {
            path: key_path.display().to_string(),
            action: InitFileActionKind::Created,
            backup_path: None,
        });
    }

    let signing_key = resolve_remotecap_signing_key_for(root)?;
    let scope = RemoteScope::new(
        vec![RemoteOperation::NetworkEgress],
        vec![
            TRUST_SCAN_NPM_REGISTRY_BASE_URL.to_string(),
            TRUST_SCAN_DEPS_DEV_BASE_URL.to_string(),
            TRUST_SCAN_OSV_QUERY_URL.to_string(),
        ],
    );
    let token_path = root.join(TRUST_SCAN_DEFAULT_TOKEN_RELATIVE_PATH);
    let replaced = token_path.try_exists()?;
    if replaced {
        let current = read_remotecap_token(&token_path)?;
        let state = load_remotecap_cli_state_from(&root.join(remotecap_cli_state_path()))?;
        let revoked = state.revoked_token_ids.contains(current.token_id());
        let mut gate = CapabilityGate::with_ed25519_verifying_key(signing_key.verifying_key());
        if revoked
            || (current.issuer_identity() == "franken-node-init"
                && current.scope() == &scope
                && !current.is_single_use()
                && gate
                    .recheck_network(
                        Some(&current),
                        RemoteOperation::NetworkEgress,
                        TRUST_SCAN_NPM_REGISTRY_BASE_URL,
                        now_secs,
                        "trace-init-trust-scan-recheck",
                    )
                    .is_ok())
        {
            actions.push(InitFileAction {
                path: token_path.display().to_string(),
                action: InitFileActionKind::SkippedExisting,
                backup_path: None,
            });
            return Ok(actions);
        }
    }

    let provider = CapabilityProvider::with_ed25519_signing_key(signing_key);
    let (cap, _) = provider
        .issue(
            "franken-node-init",
            scope,
            now_secs,
            TRUST_SCAN_DEFAULT_TOKEN_TTL_SECS,
            true,
            false,
            "trace-init-trust-scan-remotecap",
        )
        .map_err(|err| anyhow::anyhow!("failed issuing the default trust-scan token: {err}"))?;
    write_bytes_atomically(
        &token_path,
        &serde_json::to_vec_pretty(&serde_json::json!({ "token": cap }))?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed restricting {}", token_path.display()))?;
    }
    actions.push(InitFileAction {
        path: token_path.display().to_string(),
        action: if replaced {
            InitFileActionKind::Overwritten
        } else {
            InitFileActionKind::Created
        },
        backup_path: None,
    });
    Ok(actions)
}

/// Ensure the `.franken-node/state/` subtree exists.  Called by commands that
/// need state storage but may run before `init`.  Creates on demand and emits a
/// warning suggesting `franken-node init`.
pub(crate) fn ensure_state_dir(project_root: &Path) -> Result<PathBuf> {
    let state_dir = project_root.join(".franken-node/state");
    if !state_dir.is_dir() {
        std::fs::create_dir_all(&state_dir)
            .with_context(|| format!("failed creating state directory {}", state_dir.display()))?;
        tracing::warn!(
            state_dir = %state_dir.display(),
            "state directory created on demand; consider running `franken-node init` to bootstrap the full directory structure"
        );
    }
    Ok(state_dir)
}

pub(crate) fn configured_run_receipt_limit(config: &config::Config) -> usize {
    config
        .observability
        .max_receipts
        .unwrap_or(RUN_EXECUTION_RECEIPT_DEFAULT_MAX_RECEIPTS)
}

pub(crate) fn summarize_run_telemetry(
    report: Option<&ops::telemetry_bridge::TelemetryRuntimeReport>,
) -> Option<RunExecutionTelemetrySummary> {
    report.map(|report| RunExecutionTelemetrySummary {
        final_state: Some(format!("{:?}", report.final_state).to_ascii_lowercase()),
        accepted_total: report.accepted_total,
        persisted_total: report.persisted_total,
        shed_total: report.shed_total,
        dropped_total: report.dropped_total,
        retry_total: report.retry_total,
        drain_completed: report.drain_completed,
        drain_duration_ms: report.drain_duration_ms,
        recent_event_codes: report
            .recent_events
            .iter()
            .map(|event| event.code.clone())
            .collect(),
    })
}

pub(crate) fn value_contains_ssrf_signal(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => {
            let normalized = text.to_ascii_lowercase();
            normalized.contains("ssrf")
                || normalized.contains("server-side request forgery")
                || normalized.contains("server side request forgery")
        }
        serde_json::Value::Array(items) => items.iter().any(value_contains_ssrf_signal),
        serde_json::Value::Object(map) => map.iter().any(|(key, item)| {
            value_contains_ssrf_signal(&serde_json::Value::String(key.clone()))
                || value_contains_ssrf_signal(item)
        }),
        _ => false,
    }
}

/// SSRF-policy refusals committed to the run's signed host-effect ledger. The
/// native engine path records network effects there and emits no telemetry
/// events, so reading telemetry alone left the auto-quarantine trigger dead
/// for every engine run. Operational gate refusals (DNS failure, deadline,
/// missing TLS pinning) are not violations and are not counted.
pub(crate) fn extract_ledger_ssrf_violations(
    ledger: Option<&ops::engine_dispatcher::HostEffectLedger>,
) -> impl Iterator<Item = String> + '_ {
    ledger
        .into_iter()
        .flat_map(|ledger| ledger.entries.iter())
        .filter_map(|entry| match &entry.receipt.policy_outcome {
            runtime::effect_receipt::PolicyOutcome::Denied { reason }
                if reason.contains(ops::ssrf_gated_host_io::SSRF_EGRESS_POLICY_BLOCK_MARKER) =>
            {
                Some(reason.clone())
            }
            _ => None,
        })
}

pub(crate) fn extract_ssrf_violations(
    dispatch: &ops::engine_dispatcher::RunDispatchReport,
) -> Vec<String> {
    let mut violations = dispatch
        .telemetry
        .iter()
        .flat_map(|report| report.telemetry_events.iter())
        .filter_map(|event| {
            let payload = &event.payload;
            let event_type_matches = matches!(
                event.event_type.as_str(),
                "network_request" | "policy_check" | "error"
            );
            let blocked = payload
                .get("blocked")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || payload
                    .get("decision")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|decision| {
                        matches!(
                            decision.to_ascii_lowercase().as_str(),
                            "deny" | "denied" | "blocked"
                        )
                    })
                || payload
                    .get("verdict")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|verdict| {
                        matches!(
                            verdict.to_ascii_lowercase().as_str(),
                            "deny" | "denied" | "blocked"
                        )
                    });
            let has_ssrf_signal = value_contains_ssrf_signal(payload);

            if !event_type_matches || !has_ssrf_signal || !blocked {
                return None;
            }

            Some(
                payload
                    .get("detail")
                    .or_else(|| payload.get("message"))
                    .or_else(|| payload.get("reason"))
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(
                        || format!("{} reported an ssrf policy violation", event.event_type),
                        std::string::ToString::to_string,
                    ),
            )
        })
        .chain(extract_ledger_ssrf_violations(
            dispatch.host_effect_ledger.as_ref(),
        ))
        .collect::<Vec<_>>();
    violations.sort();
    violations.dedup();
    violations
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InitStructuredLogLine {
    pub(crate) timestamp: String,
    pub(crate) level: &'static str,
    pub(crate) event_code: String,
    pub(crate) message: String,
    pub(crate) trace_id: String,
    pub(crate) span_id: String,
    pub(crate) surface: &'static str,
}

pub(crate) fn init_structured_log_line(
    report: &InitReport,
    event_code: &str,
    message: &str,
    span_name: &str,
) -> InitStructuredLogLine {
    InitStructuredLogLine {
        timestamp: report.generated_at_utc.clone(),
        level: "info",
        event_code: event_code.to_string(),
        message: message.to_string(),
        trace_id: report.trace_id.clone(),
        span_id: format!("init-{}", span_name),
        surface: "CLI-INIT",
    }
}

pub(crate) fn render_init_structured_logs_jsonl(
    report: &InitReport,
    elapsed_ms: u64,
) -> Result<String> {
    let mut lines = String::new();

    // Event: init started
    let init_line =
        init_structured_log_line(report, "INIT-001", "init command started", "bootstrap");
    lines.push_str(&serde_json::to_string(&init_line)?);
    lines.push('\n');

    // Event: trust scan (if performed)
    if let Some(trust_scan) = &report.trust_scan {
        let scan_line = init_structured_log_line(
            report,
            "INIT-002",
            &format!(
                "trust scan completed: created {} cards",
                trust_scan.created_cards
            ),
            "scan",
        );
        lines.push_str(&serde_json::to_string(&scan_line)?);
        lines.push('\n');
    }

    // Event: init completed
    let complete_line = init_structured_log_line(
        report,
        "INIT-003",
        &format!(
            "init completed: {} file actions, profile={}",
            report.file_actions.len(),
            report.selected_profile
        ),
        "complete",
    );
    lines.push_str(&serde_json::to_string(&complete_line)?);
    lines.push('\n');

    // Event: bd-34d5 pathway step_completed telemetry
    let fmp_line = FmpPathwayTelemetryLine {
        timestamp: report.generated_at_utc.clone(),
        level: "info",
        event_code: "FMP-002",
        message: format!(
            "onboarding pathway step init completed: archetype={} profile={}",
            report.project_archetype.slug, report.selected_profile
        ),
        trace_id: report.trace_id.clone(),
        span_id: "fmp-init".to_string(),
        surface: "CLI-INIT",
        code: "FMP-002",
        step: "init",
        archetype: report.project_archetype.slug.to_string(),
        elapsed_ms,
        timestamp_utc: report.generated_at_utc.clone(),
        metadata: serde_json::json!({
            "archetype_id": report.project_archetype.archetype_id,
            "archetype_label": report.project_archetype.label,
            "detected_signals": report.project_archetype.detected_signals,
            "detected_entrypoint": report.project_archetype.detected_entrypoint,
            "recommended_run_command": report.project_archetype.recommended_run_command,
            "profile": report.selected_profile,
            "file_actions": report.file_actions.len(),
        }),
    };
    lines.push_str(&serde_json::to_string(&fmp_line)?);
    lines.push('\n');

    Ok(lines)
}

pub(crate) fn dispatch_init_command(args: cli::InitArgs) -> Result<()> {
    let init_started = std::time::Instant::now();
    let json = args.json;
    let structured_logs_jsonl_early = args.structured_logs_jsonl;
    let trace_id_early = args.trace_id.clone();
    let fail_init = |archetype: &str, err: String| {
        let elapsed_ms = u64::try_from(init_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        init_fail_with_telemetry(
            json,
            structured_logs_jsonl_early,
            &trace_id_early,
            archetype,
            elapsed_ms,
            err,
        )
    };
    if let Err(err) = args.validate_paths() {
        return fail_init("unclassified", format!("{err:#}"));
    }
    let cli::InitArgs {
        profile,
        config,
        out_dir,
        overwrite,
        backup_existing,
        scan,
        json: _,
        structured_logs_jsonl,
        trace_id,
        state_dir,
        no_state,
    } = args;

    let bootstrap_root = state_dir
        .as_deref()
        .or(out_dir.as_deref())
        .unwrap_or_else(|| Path::new("."));
    let mut project_archetype =
        detect_project_archetype(bootstrap_root, profile.as_deref().unwrap_or("balanced"));

    if let Err(err) = validate_init_flags(overwrite, backup_existing) {
        return fail_init(project_archetype.slug, format!("{err:#}"));
    }
    if scan && no_state {
        return fail_init(
            project_archetype.slug,
            "`init --scan` requires state bootstrapping; remove `--no-state`".to_string(),
        );
    }
    let profile_override = match parse_profile_override(profile.as_deref()) {
        Ok(profile) => profile,
        Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
    };
    // `init` is the bootstrap surface: it must succeed even when the
    // operator has no existing config (the very purpose of the command
    // is to CREATE one). The bootstrap-aware resolver synthesizes the
    // two fail-closed security defaults (`trust.registry_signing_key`
    // and `security.authorized_api_keys`) on first run if absent and
    // surfaces what was synthesized via the returned
    // `BootstrapSynthesis`. Every subsequent command continues to use
    // the strict `Config::resolve` path with no behavior change.
    let (resolved, bootstrap_synthesis) = match config::Config::resolve_with_bootstrap(
        config.as_deref(),
        CliOverrides {
            profile: profile_override,
        },
    ) {
        Ok(resolved) => resolved,
        Err(err) => {
            return fail_init(
                project_archetype.slug,
                format!("failed resolving configuration for init: {err}"),
            );
        }
    };
    let config_toml = match resolved.config.to_toml() {
        Ok(toml) => toml,
        Err(err) => {
            return fail_init(
                project_archetype.slug,
                format!("failed serializing resolved config: {err}"),
            );
        }
    };

    let mut wrote_to_stdout = false;
    let mut stdout_config_toml: Option<String> = None;
    let mut file_actions = Vec::new();
    let resolved_profile_str = resolved.selected_profile.to_string();
    project_archetype = detect_project_archetype(bootstrap_root, &resolved_profile_str);
    // The config lands where the state does. State bootstrap signs the
    // trust-card registry with the (possibly just synthesized) registry
    // key, so a config that is only printed leaves a workspace no later
    // command can open and puts the signing key in terminal scrollback.
    // Print-only stays for `--no-state`, which creates no keyed state.
    let config_out_dir = out_dir
        .clone()
        .or_else(|| (!no_state).then(|| bootstrap_root.to_path_buf()));

    if let Some(ref out_dir) = config_out_dir {
        if let Err(err) = std::fs::create_dir_all(out_dir)
            .with_context(|| format!("failed creating init output dir {}", out_dir.display()))
        {
            return fail_init(project_archetype.slug, format!("{err:#}"));
        }
        let (config_path, profile_path) = init_target_paths(out_dir);

        if !overwrite && !backup_existing {
            let existing = [&config_path, &profile_path]
                .into_iter()
                .filter(|path| path.symlink_metadata().is_ok())
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>();
            if !existing.is_empty() {
                return fail_init(
                    project_archetype.slug,
                    format!(
                        "init target already contains generated files: {} (use --overwrite or --backup-existing)",
                        existing.join(", ")
                    ),
                );
            }
        }

        // Validate every backup source before publishing either file.
        // Each write opens and checks its source again, so replacing a
        // validated path cannot turn the later copy into a FIFO read.
        if backup_existing {
            for path in [&config_path, &profile_path] {
                if let Err(err) = open_init_backup_source(path) {
                    return fail_init(project_archetype.slug, format!("{err:#}"));
                }
            }
        }

        let backup_suffix = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        match apply_init_write_policy(
            &config_path,
            &config_toml,
            overwrite,
            backup_existing,
            &backup_suffix,
        ) {
            Ok(action) => file_actions.push(action),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
        match apply_init_write_policy(
            &profile_path,
            PROFILE_EXAMPLES_TEMPLATE,
            overwrite,
            backup_existing,
            &backup_suffix,
        ) {
            Ok(action) => file_actions.push(action),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
    } else {
        wrote_to_stdout = true;
        stdout_config_toml = Some(config_toml.clone());
    }

    // Bootstrap .franken-node/ state directory structure unless --no-state.
    if !no_state {
        match bootstrap_state_directory(
            bootstrap_root,
            &resolved_profile_str,
            &resolved.config.trust,
        ) {
            Ok(state_actions) => file_actions.extend(state_actions),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
        match provision_trust_scan_remotecap(bootstrap_root, now_unix_secs()) {
            Ok(remotecap_actions) => file_actions.extend(remotecap_actions),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
        match provision_receipt_signing_key(
            bootstrap_root,
            resolved
                .config
                .security
                .decision_receipt_signing_key_path
                .as_deref(),
        ) {
            Ok(receipt_key_action) => file_actions.extend(receipt_key_action),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
    }
    let trust_scan = if scan {
        match run_trust_scan(bootstrap_root, false, false, false) {
            Ok(report) => Some(report),
            Err(err) => return fail_init(project_archetype.slug, format!("{err:#}")),
        }
    } else {
        None
    };

    let report = build_init_report(
        &trace_id,
        &resolved,
        file_actions,
        trust_scan,
        stdout_config_toml.clone(),
        bootstrap_synthesis,
        project_archetype,
    );

    let init_elapsed_ms = u64::try_from(init_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if structured_logs_jsonl
        && let Err(err) = render_init_structured_logs_jsonl(&report, init_elapsed_ms)
            .map(|logs| eprint!("{logs}"))
    {
        return fail_init(report.project_archetype.slug, format!("{err:#}"));
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if wrote_to_stdout {
        if let Some(config) = stdout_config_toml {
            println!("{config}");
        }
        eprintln!("{}", render_init_report_human(&report, false));
    } else {
        eprintln!("{}", render_init_report_human(&report, false));
    }
    Ok(())
}

#[cfg(test)]
mod init_tests {
    use super::*;

    fn seed_onboarding_project(root: &Path, manifest: &serde_json::Value, files: &[&str]) {
        std::fs::write(root.join("package.json"), manifest.to_string()).unwrap();
        for name in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "console.log('ready');\n").unwrap();
        }
    }

    #[test]
    fn onboarding_discovers_supported_commonjs_and_typescript_entries() {
        for name in [
            "index.cjs",
            "index.ts",
            "index.mts",
            "index.cts",
            "src/index.cjs",
            "src/index.ts",
            "src/index.mts",
            "src/index.cts",
            "server.ts",
        ] {
            let root = tempfile::tempdir().unwrap();
            let manifest = serde_json::json!({"name": "typed-project"});
            seed_onboarding_project(root.path(), &manifest, &[name]);
            let entry = detect_project_entrypoint(root.path(), Some(&manifest)).unwrap();
            assert_eq!(entry.source, name);
            assert_eq!(entry.target, name);
            assert!(entry.package_bin.is_none());
        }
    }

    #[test]
    fn onboarding_main_uses_runtime_resolution_and_preserves_filename_whitespace() {
        for (main, files, expected) in [
            (
                "lib/start",
                vec!["lib/start.js", "index.js"],
                "lib/start.js",
            ),
            (
                " lib/entry .cts",
                vec![" lib/entry .cts"],
                " lib/entry .cts",
            ),
            ("missing", vec!["index.js", "server.js"], "index.js"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let manifest = serde_json::json!({"main": main});
            seed_onboarding_project(root.path(), &manifest, &files);
            let entry = detect_project_entrypoint(root.path(), Some(&manifest)).unwrap();
            assert_eq!(entry.source, expected);
            assert_eq!(entry.target, ".", "retain directory/main resolution");
            assert!(entry.package_bin.is_none());
        }
    }

    #[test]
    fn onboarding_preserves_unambiguous_named_bins_without_inventing_a_choice() {
        for (manifest, expected_name) in [
            (
                serde_json::json!({"name":"@scope/cli", "bin":" bin/tool .cts"}),
                "cli",
            ),
            (
                serde_json::json!({"bin":{"--command's name":" bin/tool .cts"}}),
                "--command's name",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            seed_onboarding_project(root.path(), &manifest, &[" bin/tool .cts"]);
            let entry = detect_project_entrypoint(root.path(), Some(&manifest)).unwrap();
            assert_eq!(entry.source, " bin/tool .cts");
            assert_eq!(entry.target, ".");
            assert_eq!(entry.package_bin.as_deref(), Some(expected_name));
        }
        for manifest in [
            serde_json::json!({"bin":{"a":"bin/cli.js", "b":"bin/cli.js"}}),
            serde_json::json!({"bin":"bin/cli.js"}),
            serde_json::json!({"bin":{"cli":"missing.js"}}),
            serde_json::json!({"bin":{"../cli":"bin/cli.js"}}),
        ] {
            let root = tempfile::tempdir().unwrap();
            seed_onboarding_project(root.path(), &manifest, &["bin/cli.js", "index.js"]);
            assert!(detect_project_entrypoint(root.path(), Some(&manifest)).is_none());
            assert_eq!(
                detect_project_archetype(root.path(), "balanced").slug,
                "cli_tool"
            );
        }
    }

    #[test]
    fn onboarding_never_recommends_missing_escaping_or_nonexecutable_declared_entries() {
        for main in [
            "missing.js",
            "../outside.js",
            "/outside.js",
            "types.d.ts",
            "types.d.mts",
            "types.d.cts",
            "data.json",
            "addon.node",
            "view.tsx",
            ".franken-node/key.js",
        ] {
            let root = tempfile::tempdir().unwrap();
            let manifest = serde_json::json!({"main":main});
            seed_onboarding_project(
                root.path(),
                &manifest,
                &[
                    "server.js",
                    "types.d.ts",
                    "types.d.mts",
                    "types.d.cts",
                    "data.json",
                    "addon.node",
                    "view.tsx",
                    ".franken-node/key.js",
                ],
            );
            let report = detect_project_archetype(root.path(), "balanced");
            assert!(report.detected_entrypoint.is_none(), "{main}");
            assert!(report.recommended_run_command.is_none(), "{main}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn onboarding_does_not_bypass_escaping_symlinks_or_invalid_package_metadata() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("index.js"), "console.log('outside');").unwrap();
        for directory_link in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let main = if directory_link {
                "lib/index.js"
            } else {
                "index.js"
            };
            let manifest = serde_json::json!({"main": main});
            seed_onboarding_project(root.path(), &manifest, &["server.js"]);
            if directory_link {
                std::os::unix::fs::symlink(outside.path(), root.path().join("lib")).unwrap();
            } else {
                std::os::unix::fs::symlink(
                    outside.path().join("index.js"),
                    root.path().join("index.js"),
                )
                .unwrap();
            }
            assert!(
                detect_project_archetype(root.path(), "balanced")
                    .recommended_run_command
                    .is_none()
            );
        }
        for manifest in ["{ invalid JSON", "null", "[]", "\"not-a-package\""] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("package.json"), manifest).unwrap();
            // Explicit CommonJS extensions need no package-type lookup in
            // the runtime resolver, so discovery must validate this itself.
            std::fs::write(root.path().join("index.cjs"), "console.log('ready');").unwrap();
            assert!(
                detect_project_archetype(root.path(), "balanced")
                    .recommended_run_command
                    .is_none(),
                "{manifest}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn onboarding_command_preserves_shell_arguments_and_leading_dashes() {
        let entry = DetectedProjectEntrypoint {
            source: "index.cts".into(),
            target: ".".into(),
            package_bin: Some("--tool's $(printf injected); name".into()),
        };
        let command = recommended_project_run_command(
            Path::new("-project's $(printf injected); directory"),
            &entry,
            "strict",
        )
        .unwrap();
        // Let the real shell parse the recommendation as argv without running
        // a guest. Substitution or command injection changes this exact vector.
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("set -- {command}; printf '%s\\0' \"$@\"")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let arguments: Vec<_> = output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|word| !word.is_empty())
            .map(|word| std::str::from_utf8(word).unwrap())
            .collect();
        assert_eq!(
            arguments,
            [
                "franken-node",
                "run",
                "./-project's $(printf injected); directory",
                "--policy",
                "strict",
                "--package-bin=--tool's $(printf injected); name",
            ]
        );
        let parsed = <cli::Cli as clap::Parser>::try_parse_from(arguments).unwrap();
        let cli::Command::Run(args) = parsed.command else {
            panic!("run command")
        };
        assert_eq!(args.package_bin.as_deref(), entry.package_bin.as_deref());
        assert_eq!(args.policy.as_deref(), Some("strict"));
    }

    #[test]
    fn migration_fast_path_matches_full_cli_for_each_subcommand() {
        let cases: &[&[&str]] = &[
            &["audit", "project", "--format", "json"],
            &["audit", "--json"],
            &[
                "rewrite",
                "project",
                "--apply",
                "--emit-rollback",
                "rollback.json",
            ],
            &["validate", "project", "--static-only", "--format", "json"],
            &["rollback", "project", "--transaction", "txn-1", "--apply"],
            &["autopilot", "project", "--execute", "--apply"],
            &["rollout", "project", "--action", "status"],
            &["kit-plan", "--archetype", "express"],
            &["scan-sources", "--json"],
        ];
        for tail in cases {
            let argv = ["franken-node", "migrate"]
                .into_iter()
                .chain(tail.iter().copied())
                .collect::<Vec<_>>();
            // Exercise the narrow parser directly so a fallback on every
            // request cannot silently remove the startup optimization.
            let crate::MigrationOnlyCli::Migrate(narrow) =
                <crate::MigrationOnlyCli as clap::Parser>::try_parse_from(argv.iter().copied())
                    .unwrap();
            let fast = try_parse_cli_from(argv.iter().copied()).unwrap();
            let full = <cli::Cli as clap::Parser>::try_parse_from(argv.iter().copied()).unwrap();
            assert_eq!(format!("{fast:?}"), format!("{full:?}"), "argv={argv:?}");
            let cli::Command::Migrate(expected) = full.command else {
                panic!("unexpected command for {argv:?}");
            };
            assert_eq!(
                format!("{narrow:?}"),
                format!("{expected:?}"),
                "argv={argv:?}"
            );
        }
    }

    #[test]
    fn try_parse_cli_from_run_fast_path_matches_full_cli_parser() {
        let valid_cases: &[&[&str]] = &[
            &["franken-node", "run", "hello.js"],
            &[
                "franken-node",
                "run",
                "--console-only",
                "--policy",
                "balanced",
                "hello.js",
            ],
            &[
                "franken-node",
                "run",
                "--frozen-modules",
                "--frozen-module-symlinks=false",
                "-C",
                "custom-cond",
                "--policy",
                "strict",
                "app.mjs",
                "--",
                "--flag",
                "value",
            ],
            &["franken-node", "run"],
            &["franken-node", "init", "--profile", "balanced"],
        ];
        for argv in valid_cases {
            let fast = try_parse_cli_from(*argv).expect("fast path should succeed");
            let full = <cli::Cli as clap::Parser>::try_parse_from(*argv)
                .expect("full parser should succeed");
            assert_eq!(format!("{fast:?}"), format!("{full:?}"), "argv={argv:?}");
        }

        let fallback_error_cases: &[&[&str]] = &[
            &["franken-node", "run", "--help"],
            &["franken-node", "run", "--version"],
            &["franken-node", "run", "--json", "--console-only", "app.js"],
            &["franken-node", "run", "--unknown-flag", "app.js"],
            &["franken-node", "migrate"],
            &["franken-node", "migrate", "--help"],
            &["franken-node", "migrate", "audit", "--version"],
            &["franken-node", "migrate", "rewrite", "--verify"],
            &["franken-node", "migrate", "rollback", "--apply"],
            &["franken-node", "migrate", "validate", "--unknown", "--json"],
            &["franken-node", "migrate", "rollout", "--ramp-pct", "101"],
            &["franken-node", "migrate", "rewrit"],
            &["franken-node", "--version"],
        ];
        for argv in fallback_error_cases {
            let fast = try_parse_cli_from(*argv).expect_err("fast path should fall back to error");
            let full = <cli::Cli as clap::Parser>::try_parse_from(*argv)
                .expect_err("full parser should error");
            assert_eq!(fast.kind(), full.kind(), "argv={argv:?}");
            assert_eq!(fast.to_string(), full.to_string(), "argv={argv:?}");
        }
    }

    #[test]
    fn init_flags_are_mutually_exclusive() {
        assert!(validate_init_flags(false, false).is_ok());
        assert!(validate_init_flags(true, false).is_ok());
        assert!(validate_init_flags(false, true).is_ok());
        assert!(validate_init_flags(true, true).is_err());
    }

    #[test]
    fn write_policy_creates_new_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        let action = apply_init_write_policy(&path, "profile = \"balanced\"\n", false, false, "t0")
            .expect("create file");
        assert_eq!(action.action, InitFileActionKind::Created);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read should succeed"),
            "profile = \"balanced\"\n"
        );
    }

    #[test]
    fn write_policy_rejects_existing_without_explicit_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        std::fs::write(&path, "old").expect("seed");
        let err =
            apply_init_write_policy(&path, "new", false, false, "t0").expect_err("should fail");
        assert!(
            err.to_string()
                .contains("without --overwrite or --backup-existing")
        );
    }

    #[test]
    fn write_policy_overwrites_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        std::fs::write(&path, "old").expect("seed");
        let action = apply_init_write_policy(&path, "new", true, false, "t0").expect("overwrite");
        assert_eq!(action.action, InitFileActionKind::Overwritten);
        assert!(action.backup_path.is_none());
        assert_eq!(
            std::fs::read_to_string(&path).expect("read should succeed"),
            "new"
        );
    }

    #[test]
    fn write_policy_backups_then_overwrites() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        std::fs::write(&path, "old").expect("seed");
        let action =
            apply_init_write_policy(&path, "new", false, true, "t0").expect("backup overwrite");
        assert_eq!(action.action, InitFileActionKind::BackedUpAndOverwritten);
        let backup_path = action.backup_path.expect("backup path");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read should succeed"),
            "new"
        );
        assert_eq!(
            std::fs::read_to_string(backup_path).expect("read should succeed"),
            "old"
        );
    }

    #[test]
    fn write_policy_rejects_directory_backup_source_without_publication() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("franken_node.toml");
        std::fs::create_dir(&path).expect("directory at backup source");
        let error = apply_init_write_policy(&path, "new", false, true, "t0")
            .expect_err("a directory is not a backup source");
        assert!(error.to_string().contains("regular file"));
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_policy_rejects_symlink_backup_source_without_publication() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("operator-config.toml");
        std::fs::write(&target, "operator contents").expect("backup target");
        let path = dir.path().join("franken_node.toml");
        std::os::unix::fs::symlink(&target, &path).expect("linked backup source");
        let error = apply_init_write_policy(&path, "new", false, true, "t0")
            .expect_err("backup must not follow a symlink");
        assert!(error.to_string().contains("regular file"));
        assert!(path.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(
            std::fs::read_to_string(target).unwrap(),
            "operator contents"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

// ── State directory bootstrap tests ───────────────────────────────────

#[cfg(test)]
mod state_bootstrap_tests {
    use super::*;
    use tempfile::TempDir;

    /// Build a [`config::TrustConfig`] suitable for tests: starts from the
    /// requested profile defaults and synthesizes the fail-closed security
    /// boundaries (registry signing key, authorized API keys) the same way
    /// `franken-node init` does at runtime. Without this, `TrustConfig` from a
    /// raw profile build lacks `registry_signing_key`, and the call to
    /// `TrustCardRegistry::from_config` inside `bootstrap_state_directory`
    /// fails fail-closed.
    fn test_trust_config(profile: config::Profile) -> config::TrustConfig {
        let mut cfg = config::Config::for_profile(profile);
        cfg.synthesize_init_security_defaults();
        cfg.trust
    }

    #[test]
    fn bootstrap_creates_all_directories() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        let actions = bootstrap_state_directory(
            root,
            "balanced",
            &test_trust_config(config::Profile::Balanced),
        )
        .expect("bootstrap");

        for subdir in STATE_BOOTSTRAP_SUBDIRS {
            let dir_path = root.join(".franken-node").join(subdir);
            assert!(
                dir_path.is_dir(),
                "expected directory to exist: {}",
                dir_path.display()
            );
        }

        let created_count = actions
            .iter()
            .filter(|a| matches!(a.action, InitFileActionKind::DirectoryCreated))
            .count();
        assert!(
            created_count >= STATE_BOOTSTRAP_SUBDIRS.len(),
            "expected at least {} DirectoryCreated actions, got {created_count}",
            STATE_BOOTSTRAP_SUBDIRS.len()
        );
    }

    #[test]
    fn bootstrap_creates_empty_trust_registry() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        bootstrap_state_directory(root, "strict", &test_trust_config(config::Profile::Strict))
            .expect("bootstrap");

        let registry_store_path = root.join(".franken-node/state/trust-card-registry.v1.db");
        assert!(
            registry_store_path.is_file(),
            "durable trust-card registry store should exist: {}",
            registry_store_path.display()
        );

        let store = supply_chain::trust_card_registry_store::TrustCardRegistryStore::open(
            &root.join(".franken-node/state/trust-card-registry.v1.json"),
        )
        .expect("open durable registry store");
        let (snapshot_raw, high_water_raw) = store
            .load_state()
            .expect("load durable rows")
            .expect("bootstrapped registry should hold a snapshot row");
        let snapshot: serde_json::Value =
            serde_json::from_str(&snapshot_raw).expect("parse registry JSON");
        assert_eq!(
            snapshot["schema_version"],
            "franken-node/trust-card-registry-state/v1"
        );
        let cards = snapshot["cards_by_extension"]
            .as_object()
            .expect("cards_by_extension should be an object");
        assert!(cards.is_empty(), "registry should start empty");
        assert!(
            high_water_raw.is_some(),
            "bootstrap must record the signed high-water marker"
        );
    }

    #[test]
    fn bootstrap_creates_gitignore() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        bootstrap_state_directory(
            root,
            "balanced",
            &test_trust_config(config::Profile::Balanced),
        )
        .expect("bootstrap");

        let gitignore_path = root.join(".franken-node/.gitignore");
        assert!(gitignore_path.is_file(), ".gitignore should exist");

        let contents = std::fs::read_to_string(&gitignore_path).expect("read .gitignore");
        assert!(
            contents.contains("keys/"),
            ".gitignore should exclude keys/"
        );
        assert!(
            contents.contains("execution-receipts/"),
            ".gitignore should exclude execution-receipts/"
        );
    }

    #[test]
    fn bootstrap_is_idempotent() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let trust = test_trust_config(config::Profile::Balanced);

        let first_actions =
            bootstrap_state_directory(root, "balanced", &trust).expect("first bootstrap");
        let first_created = first_actions
            .iter()
            .filter(|a| {
                matches!(
                    a.action,
                    InitFileActionKind::DirectoryCreated | InitFileActionKind::Created
                )
            })
            .count();
        assert!(first_created > 0, "first run should create items");

        let second_actions =
            bootstrap_state_directory(root, "balanced", &trust).expect("second bootstrap");
        let second_created = second_actions
            .iter()
            .filter(|a| {
                matches!(
                    a.action,
                    InitFileActionKind::DirectoryCreated | InitFileActionKind::Created
                )
            })
            .count();
        assert_eq!(
            second_created, 0,
            "second run should create nothing (idempotent)"
        );

        let skipped = second_actions
            .iter()
            .filter(|a| matches!(a.action, InitFileActionKind::SkippedExisting))
            .count();
        assert!(skipped > 0, "second run should skip existing items");
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_sets_keys_dir_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        bootstrap_state_directory(root, "strict", &test_trust_config(config::Profile::Strict))
            .expect("bootstrap");

        let keys_dir = root.join(".franken-node/keys");
        let mode = keys_dir.metadata().expect("metadata").permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "keys/ should have 0700 permissions, got {:#o}",
            mode & 0o777
        );
    }

    #[test]
    fn ensure_state_dir_creates_on_demand() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        assert!(!root.join(".franken-node/state").is_dir());

        let result = ensure_state_dir(root);
        assert!(result.is_ok());
        assert!(root.join(".franken-node/state").is_dir());
    }
}
