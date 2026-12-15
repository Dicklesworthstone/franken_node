use super::module_resolution_graph::{ModuleResolutionGraphError, dependency_topology};
use crate::migration::module_specifiers::{parse_module, static_literal};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tree_sitter::Node;

const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_PACKAGE_JSON_BYTES: u64 = 512 * 1024;
const MAX_REGISTRY_BYTES: u64 = 4 * 1024 * 1024;

pub const PROJECT_SCANNER_GATE: &str = "project_scanner_verification";
pub const PROJECT_SCANNER_SECTION: &str = "10.3";
pub const PROJECT_SCANNER_SCHEMA_ID: &str = "franken_node/migration/scan_report/v1";

#[derive(Debug)]
pub enum ProjectScanError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    DependencyTopology(ModuleResolutionGraphError),
    InvalidTimestamp,
}

impl fmt::Display for ProjectScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProjectScanError::Io { path, source } => {
                write!(f, "failed reading {}: {source}", path.display())
            }
            ProjectScanError::Json { path, source } => {
                write!(f, "failed parsing JSON from {}: {source}", path.display())
            }
            ProjectScanError::DependencyTopology(source) => {
                write!(f, "invalid dependency topology: {source}")
            }
            ProjectScanError::InvalidTimestamp => write!(f, "scan timestamp must not be blank"),
        }
    }
}

impl std::error::Error for ProjectScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProjectScanError::Io { source, .. } => Some(source),
            ProjectScanError::Json { source, .. } => Some(source),
            ProjectScanError::DependencyTopology(source) => Some(source),
            ProjectScanError::InvalidTimestamp => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MigrationReadiness {
    Ready,
    Partial,
    NotReady,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RiskDistribution {
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
}

impl RiskDistribution {
    pub fn increment(&mut self, risk_level: RiskLevel) {
        match risk_level {
            RiskLevel::Low => self.low = self.low.saturating_add(1),
            RiskLevel::Medium => self.medium = self.medium.saturating_add(1),
            RiskLevel::High => self.high = self.high.saturating_add(1),
            RiskLevel::Critical => self.critical = self.critical.saturating_add(1),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_apis_detected: u64,
    pub risk_distribution: RiskDistribution,
    pub migration_readiness: MigrationReadiness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiUsage {
    pub api_family: String,
    pub api_name: String,
    pub source_file: String,
    pub line_number: Option<u64>,
    /// Half-open UTF-8 byte offsets, including the argument list for calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<std::ops::Range<usize>>,
    pub band: Option<String>,
    pub impl_status: Option<String>,
    pub risk_level: RiskLevel,
}

impl ApiUsage {
    /// Only map operations with a known native grant. Absence of a mapping
    /// is not evidence that the operation will be admitted.
    #[must_use]
    pub fn required_capability(&self) -> Option<&'static str> {
        match (self.api_family.as_str(), self.api_name.as_str()) {
            ("fs", "readFile" | "readFileSync") => Some("fs_read"),
            ("fs", "writeFile" | "writeFileSync") => Some("fs_write"),
            ("process", "env") => Some("env_read"),
            ("child_process", "spawn" | "exec") => Some("process_spawn"),
            ("crypto", "randomBytes") => Some("random_read"),
            ("http", "request") => Some("network_egress"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyRisk {
    pub name: String,
    pub version: Option<String>,
    pub has_native_addon: bool,
    pub risk_level: RiskLevel,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub category: String,
    pub message: String,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectScanReport {
    pub project: String,
    pub scan_timestamp: String,
    pub summary: ScanSummary,
    pub api_usage: Vec<ApiUsage>,
    pub dependencies: Vec<DependencyRisk>,
    pub recommendations: Vec<Recommendation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectScannerVerification {
    pub gate: String,
    pub section: String,
    pub verdict: String,
    pub timestamp: String,
    pub checks: Vec<VerificationCheck>,
    pub summary: VerificationSummary,
    pub sample_report: ProjectScanReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub id: String,
    pub status: String,
    pub details: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSummary {
    pub total_checks: u64,
    pub passing_checks: u64,
    pub failing_checks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub band: Option<String>,
    pub shim_type: Option<String>,
    pub oracle_status: Option<String>,
    pub implementation_scope: Option<String>,
}

pub type CompatibilityRegistry = BTreeMap<(String, String), RegistryEntry>;

pub fn default_registry_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("docs")
        .join("COMPATIBILITY_REGISTRY.json")
}

pub fn load_default_registry() -> Result<CompatibilityRegistry, ProjectScanError> {
    parse_registry(
        Path::new("docs/COMPATIBILITY_REGISTRY.json"),
        include_str!("../../../../docs/COMPATIBILITY_REGISTRY.json"),
    )
}

pub fn load_registry(path: impl AsRef<Path>) -> Result<CompatibilityRegistry, ProjectScanError> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(CompatibilityRegistry::new());
    }

    let text = crate::bounded_read_to_string(path, MAX_REGISTRY_BYTES).map_err(|source| {
        ProjectScanError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;
    parse_registry(path, &text)
}

fn parse_registry(path: &Path, text: &str) -> Result<CompatibilityRegistry, ProjectScanError> {
    let value: Value = serde_json::from_str(text).map_err(|source| ProjectScanError::Json {
        path: path.to_path_buf(),
        source,
    })?;

    let mut registry = CompatibilityRegistry::new();
    if let Some(behaviors) = value.get("behaviors").and_then(Value::as_array) {
        for entry in behaviors {
            let Some(family) = entry.get("api_family").and_then(Value::as_str) else {
                continue;
            };
            let Some(name) = entry.get("api_name").and_then(Value::as_str) else {
                continue;
            };
            registry.insert(
                (family.to_string(), name.to_string()),
                RegistryEntry {
                    band: entry
                        .get("band")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    shim_type: entry
                        .get("shim_type")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    oracle_status: entry
                        .get("oracle_status")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    implementation_scope: entry
                        .get("implementation_scope")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                },
            );
        }
    }

    Ok(registry)
}

pub fn classify_risk(band: Option<&str>, impl_status: Option<&str>, is_unsafe: bool) -> RiskLevel {
    if is_unsafe {
        return RiskLevel::Critical;
    }

    match (band, impl_status) {
        (Some("core"), Some("native" | "polyfill" | "bridge")) => RiskLevel::Low,
        (Some("core"), _) => RiskLevel::Medium,
        (Some("high-value"), Some("native" | "polyfill" | "bridge")) => RiskLevel::Low,
        (Some("high-value"), _) => RiskLevel::High,
        (Some("edge"), _) => RiskLevel::Medium,
        _ => RiskLevel::Medium,
    }
}

pub fn compute_readiness(risk_distribution: &RiskDistribution) -> MigrationReadiness {
    if risk_distribution.critical > 0 {
        MigrationReadiness::NotReady
    } else if risk_distribution.high > 0 {
        MigrationReadiness::Partial
    } else {
        MigrationReadiness::Ready
    }
}

pub fn scan_project(project_dir: impl AsRef<Path>) -> Result<ProjectScanReport, ProjectScanError> {
    let timestamp = Utc::now().to_rfc3339();
    scan_project_at(project_dir, timestamp)
}

pub fn scan_project_at(
    project_dir: impl AsRef<Path>,
    scan_timestamp: impl Into<String>,
) -> Result<ProjectScanReport, ProjectScanError> {
    let registry = load_default_registry()?;
    scan_project_with_registry_at(project_dir, &registry, scan_timestamp)
}

pub fn scan_project_with_registry_at(
    project_dir: impl AsRef<Path>,
    registry: &CompatibilityRegistry,
    scan_timestamp: impl Into<String>,
) -> Result<ProjectScanReport, ProjectScanError> {
    let project_dir = project_dir.as_ref();
    let scan_timestamp = scan_timestamp.into();
    if scan_timestamp.trim().is_empty() {
        return Err(ProjectScanError::InvalidTimestamp);
    }

    let mut api_usage = Vec::new();
    for source_file in collect_source_files(project_dir)? {
        api_usage.extend(scan_file(&source_file, registry)?);
    }
    api_usage.sort_by(|left, right| {
        (
            &left.source_file,
            &left.api_family,
            &left.api_name,
            left.line_number,
        )
            .cmp(&(
                &right.source_file,
                &right.api_family,
                &right.api_name,
                right.line_number,
            ))
    });

    let dependencies = scan_dependencies(project_dir)?;
    let mut risk_distribution = RiskDistribution::default();
    for api in &api_usage {
        risk_distribution.increment(api.risk_level);
    }
    for dependency in &dependencies {
        if dependency.risk_level == RiskLevel::Critical {
            risk_distribution.increment(RiskLevel::Critical);
        }
    }

    let recommendations = recommendations_for(&risk_distribution);
    let migration_readiness = compute_readiness(&risk_distribution);

    Ok(ProjectScanReport {
        project: project_dir.to_string_lossy().into_owned(),
        scan_timestamp,
        summary: ScanSummary {
            total_apis_detected: usize_to_u64(
                api_usage
                    .iter()
                    .filter(|api| api.api_family != "unresolved")
                    .count(),
            ),
            risk_distribution,
            migration_readiness,
        },
        api_usage,
        dependencies,
        recommendations,
    })
}

pub fn scan_file(
    filepath: impl AsRef<Path>,
    registry: &CompatibilityRegistry,
) -> Result<Vec<ApiUsage>, ProjectScanError> {
    let filepath = filepath.as_ref();
    let text =
        crate::bounded_read_to_string(filepath, MAX_SOURCE_FILE_BYTES).map_err(|source| {
            ProjectScanError::Io {
                path: filepath.to_path_buf(),
                source,
            }
        })?;
    Ok(scan_text(filepath, &text, registry))
}

pub fn scan_text(
    source_file: impl AsRef<Path>,
    text: &str,
    registry: &CompatibilityRegistry,
) -> Vec<ApiUsage> {
    let path = source_file.as_ref();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut results = Vec::new();
    let mut record = |family: &str, name: &str, site: Option<Node<'_>>| {
        let entry = registry.get(&(family.to_owned(), name.to_owned()));
        let mut band = entry.and_then(|e| e.band.clone());
        let impl_status = entry.and_then(|e| e.shim_type.clone());
        let is_policy_unsafe = band.as_deref() == Some("unsafe")
            || entry.and_then(|e| e.implementation_scope.as_deref())
                == Some("policy_diverged_unsafe");
        let effective_impl_status = if matches!(
            entry.and_then(|e| e.oracle_status.as_deref()),
            Some("pending")
        ) || matches!(
            entry.and_then(|e| e.implementation_scope.as_deref()),
            Some("actual_stub")
        ) {
            None
        } else {
            impl_status.as_deref()
        };
        let risk_level = match family {
            "unsafe" => {
                band = Some("unsafe".to_owned());
                RiskLevel::Critical
            }
            "unresolved" => RiskLevel::High,
            _ => classify_risk(band.as_deref(), effective_impl_status, is_policy_unsafe),
        };
        results.push(ApiUsage {
            api_family: family.to_owned(),
            api_name: name.to_owned(),
            source_file: path.to_string_lossy().into_owned(),
            line_number: site.map(|n| usize_to_u64(n.start_position().row + 1)),
            byte_range: site.map(|n| n.byte_range()),
            band,
            impl_status,
            risk_level,
        });
    };
    match parse_module(text, path, deadline) {
        Ok(tree) => {
            if !scan_operations(text, tree.root_node(), deadline, &mut record) {
                record("unresolved", "analysis_limit", None);
            }
        }
        Err(_) => record("unresolved", "syntax", None),
    }
    // Destructuring property reads are discovered in the binding pass. Keep
    // their public order tied to source locations, never parser node addresses.
    results.sort_by_key(|usage| {
        usage
            .byte_range
            .as_ref()
            .map_or((usize::MAX, usize::MAX), |span| (span.start, span.end))
    });
    results
}

pub fn scan_dependencies(
    project_dir: impl AsRef<Path>,
) -> Result<Vec<DependencyRisk>, ProjectScanError> {
    let project_dir = project_dir.as_ref();
    // Preserve manifest-only scans for package managers outside the native
    // topology reader. A present npm/Bun authority must parse successfully.
    for name in [
        "npm-shrinkwrap.json",
        "package-lock.json",
        "bun.lock",
        "bun.lockb",
    ] {
        let path = project_dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return locked_dependencies(project_dir),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(ProjectScanError::Io { path, source }),
        }
    }

    let path = project_dir.join("package.json");
    let text = match crate::bounded_read_to_string(&path, MAX_PACKAGE_JSON_BYTES) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ProjectScanError::Io { path, source }),
    };
    let package: Value =
        serde_json::from_str(&text).map_err(|source| ProjectScanError::Json { path, source })?;
    let mut versions = BTreeMap::new();
    for section in [
        "peerDependencies",
        "dependencies",
        "devDependencies",
        "optionalDependencies",
    ] {
        collect_dependencies(package.get(section), &mut versions);
    }
    let mut packages = BTreeSet::new();
    for (name, version) in versions {
        let actual =
            dependency_topology::requested_package_name(&name, version.as_deref().unwrap_or(""))
                .map_err(dependency_error)?;
        packages.insert((actual.to_owned(), version));
    }
    Ok(packages
        .into_iter()
        .map(|(name, version)| dependency_risk(name, version))
        .collect())
}

fn locked_dependencies(project_dir: &Path) -> Result<Vec<DependencyRisk>, ProjectScanError> {
    let topology = dependency_topology::build(project_dir).map_err(dependency_error)?;
    let requirements = topology
        .trust_dependencies(".", true)
        .map_err(dependency_error)?;
    // Count a shared package/version once when several importers reach it.
    let mut packages = BTreeSet::new();
    for requirement in requirements {
        let version = requirement
            .pinned_version
            .or(requirement.override_request)
            .unwrap_or(requirement.requested_range);
        packages.insert((requirement.package_name, version));
    }

    Ok(packages
        .into_iter()
        .map(|(name, version)| dependency_risk(name, Some(version)))
        .collect())
}

fn dependency_risk(name: String, version: Option<String>) -> DependencyRisk {
    let has_native_addon = is_native_addon_package(&name);
    DependencyRisk {
        name,
        version,
        has_native_addon,
        risk_level: if has_native_addon {
            RiskLevel::Critical
        } else {
            RiskLevel::Low
        },
        notes: has_native_addon.then(|| "Native addon - requires port or replacement".to_string()),
    }
}

fn dependency_error(error: ModuleResolutionGraphError) -> ProjectScanError {
    match error {
        ModuleResolutionGraphError::Io { path, source } => ProjectScanError::Io { path, source },
        ModuleResolutionGraphError::Json { path, source } => {
            ProjectScanError::Json { path, source }
        }
        other => ProjectScanError::DependencyTopology(other),
    }
}

pub fn verification_report_at(
    project_dir: impl AsRef<Path>,
    timestamp: impl Into<String>,
) -> Result<ProjectScannerVerification, ProjectScanError> {
    let timestamp = timestamp.into();
    let registry = load_default_registry()?;
    let sample_report =
        scan_project_with_registry_at(project_dir.as_ref(), &registry, timestamp.clone())?;

    let mut checks = Vec::new();
    checks.push(check_bool(
        "SCANNER-RUST-EXISTS",
        true,
        [("module".to_string(), Value::Bool(true))],
    ));
    checks.push(check_bool(
        "SCANNER-REGISTRY",
        !registry.is_empty(),
        [(
            "registry_entries".to_string(),
            Value::from(usize_to_u64(registry.len())),
        )],
    ));
    checks.push(check_bool(
        "SCANNER-DETECTS-APIS",
        sample_report.summary.total_apis_detected > 0,
        [(
            "apis_detected".to_string(),
            Value::from(sample_report.summary.total_apis_detected),
        )],
    ));
    checks.push(check_bool(
        "SCANNER-DETECTS-DEPS",
        !sample_report.dependencies.is_empty(),
        [(
            "deps_detected".to_string(),
            Value::from(usize_to_u64(sample_report.dependencies.len())),
        )],
    ));
    checks.push(check_bool(
        "SCANNER-READINESS",
        matches!(
            sample_report.summary.migration_readiness,
            MigrationReadiness::Ready | MigrationReadiness::Partial | MigrationReadiness::NotReady
        ),
        [(
            "migration_readiness".to_string(),
            Value::String(format!("{:?}", sample_report.summary.migration_readiness)),
        )],
    ));

    let failing_checks = usize_to_u64(checks.iter().filter(|check| check.status == "FAIL").count());
    let total_checks = usize_to_u64(checks.len());
    let passing_checks = total_checks.saturating_sub(failing_checks);

    Ok(ProjectScannerVerification {
        gate: PROJECT_SCANNER_GATE.to_string(),
        section: PROJECT_SCANNER_SECTION.to_string(),
        verdict: if failing_checks == 0 { "PASS" } else { "FAIL" }.to_string(),
        timestamp,
        checks,
        summary: VerificationSummary {
            total_checks,
            passing_checks,
            failing_checks,
        },
        sample_report,
    })
}

pub fn to_json_value(report: &ProjectScanReport) -> Result<Value, serde_json::Error> {
    serde_json::to_value(report)
}

fn collect_source_files(project_dir: &Path) -> Result<Vec<PathBuf>, ProjectScanError> {
    let mut files = Vec::new();
    collect_source_files_inner(project_dir, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_source_files_inner(
    directory: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), ProjectScanError> {
    let entries = std::fs::read_dir(directory).map_err(|source| ProjectScanError::Io {
        path: directory.to_path_buf(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| ProjectScanError::Io {
            path: directory.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| ProjectScanError::Io {
            path: path.clone(),
            source,
        })?;

        if file_type.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("node_modules") {
                continue;
            }
            collect_source_files_inner(&path, files)?;
        } else if file_type.is_file() && is_javascript_source(&path) {
            files.push(path);
        }
    }

    Ok(())
}

fn is_javascript_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx")
    )
}

fn collect_dependencies(value: Option<&Value>, versions: &mut BTreeMap<String, Option<String>>) {
    let Some(dependencies) = value.and_then(Value::as_object) else {
        return;
    };
    for (name, version) in dependencies {
        let version = version
            .as_str()
            .map(ToString::to_string)
            .or_else(|| Some(version.to_string()));
        versions.insert(name.clone(), version);
    }
}

fn recommendations_for(risk_distribution: &RiskDistribution) -> Vec<Recommendation> {
    let mut recommendations = Vec::new();
    if risk_distribution.critical > 0 {
        recommendations.push(Recommendation {
            category: "blocking".to_string(),
            message: format!(
                "{} critical risk items found - address before migration",
                risk_distribution.critical
            ),
            severity: "error".to_string(),
        });
    }
    if risk_distribution.high > 0 {
        recommendations.push(Recommendation {
            category: "high-risk".to_string(),
            message: format!(
                "{} high-risk API usages - verify compatibility before migration",
                risk_distribution.high
            ),
            severity: "warning".to_string(),
        });
    }
    recommendations
}

fn check_bool<I>(id: &str, passed: bool, details: I) -> VerificationCheck
where
    I: IntoIterator<Item = (String, Value)>,
{
    VerificationCheck {
        id: id.to_string(),
        status: if passed { "PASS" } else { "FAIL" }.to_string(),
        details: details.into_iter().collect(),
    }
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

// Resolve initializers at the declaration site, never in the caller's scope.
#[derive(Clone)]
enum Binding<'tree> {
    Local,
    Import(Node<'tree>, Option<Node<'tree>>),
    Alias(Option<Node<'tree>>, Vec<Projection<'tree>>),
}

#[derive(Clone, Copy)]
enum Projection<'tree> {
    Property(Node<'tree>),
    Element,
    Rest,
    Default(Node<'tree>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Local,
    Module(&'static str),
    Operation(&'static str, &'static str),
    Dynamic,
    DynamicBuiltin,
}

impl Target {
    fn has_builtin_provenance(self) -> bool {
        matches!(
            self,
            Self::Module(_) | Self::Operation(_, _) | Self::DynamicBuiltin
        )
    }
}

fn builtin(name: &str) -> Target {
    match name.strip_prefix("node:").unwrap_or(name) {
        "fs" | "fs/promises" => Target::Module("fs"),
        "path" => Target::Module("path"),
        "http" => Target::Module("http"),
        "process" => Target::Module("process"),
        "crypto" => Target::Module("crypto"),
        "child_process" => Target::Module("child_process"),
        "vm" => Target::Module("vm"),
        _ => Target::Local,
    }
}

fn member(base: Target, name: &str) -> Target {
    match (base, name) {
        (Target::Module("fs"), "promises") => Target::Module("fs"),
        (Target::Module("vm"), "runInNewContext") => {
            Target::Operation("unsafe", "vm.runInNewContext")
        }
        (Target::Module("process"), "binding") => Target::Operation("unsafe", "process.binding"),
        (Target::Module(module), name) => {
            let operations: &[&'static str] = match module {
                "fs" => &["readFile", "readFileSync", "writeFile", "writeFileSync"],
                "path" => &["join", "resolve"],
                "process" => &["env", "argv", "exit"],
                "http" => &["createServer", "request"],
                "crypto" => &["createHash", "randomBytes"],
                "child_process" => &["exec", "spawn"],
                _ => &[],
            };
            operations
                .iter()
                .find(|op| **op == name)
                .map_or(Target::DynamicBuiltin, |op| Target::Operation(module, op))
        }
        (Target::Dynamic, _) => Target::Dynamic,
        (Target::DynamicBuiltin, _) => Target::DynamicBuiltin,
        _ => Target::Local,
    }
}

fn is_native_addon_package(name: &str) -> bool {
    matches!(
        name,
        "bcrypt"
            | "sharp"
            | "canvas"
            | "better-sqlite3"
            | "node-gyp"
            | "node-pre-gyp"
            | "nan"
            | "node-addon-api"
            | "ffi-napi"
            | "ref-napi"
            | "leveldown"
            | "sodium-native"
            | "argon2"
    )
}

struct Bindings<'source, 'tree> {
    source: &'source str,
    deadline: Instant,
    declarations: BTreeMap<(usize, &'source str), Binding<'tree>>,
    reassigned: BTreeSet<(usize, &'source str)>,
    incomplete: bool,
}

impl<'source, 'tree> Bindings<'source, 'tree> {
    fn text(&self, n: Node<'tree>) -> &'source str {
        &self.source[n.byte_range()]
    }

    fn bind(&mut self, scope: usize, name: Node<'tree>, value: Binding<'tree>) {
        if self.declarations.len() >= 65_536 {
            self.incomplete = true;
            return;
        }
        let name = self.text(name);
        // Repeated var declarations can change an existing binding. Preserve
        // its origin and report uncertainty instead of erasing earlier uses.
        if self.declarations.contains_key(&(scope, name)) {
            self.reassigned.insert((scope, name));
            return;
        }
        self.declarations.insert((scope, name), value);
    }

    fn declare(&mut self, n: Node<'tree>, scope: usize, function: usize) {
        let field = |key| n.child_by_field_name(key);
        match n.kind() {
            "import_clause" => {
                let Some(src) = n.parent().and_then(|p| p.child_by_field_name("source")) else {
                    return;
                };
                let mut cursor = n.walk();
                for child in n.named_children(&mut cursor) {
                    match child.kind() {
                        "identifier" => self.bind(scope, child, Binding::Import(src, None)),
                        "namespace_import" => {
                            if let Some(name) = child.named_child(0) {
                                self.bind(scope, name, Binding::Import(src, None));
                            }
                        }
                        "named_imports" => {
                            let mut imports = child.walk();
                            for spec in child.named_children(&mut imports) {
                                if let Some(name) = spec.child_by_field_name("name") {
                                    let local = spec.child_by_field_name("alias").unwrap_or(name);
                                    self.bind(scope, local, Binding::Import(src, Some(name)));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "variable_declarator" => {
                let Some(name) = field("name") else { return };
                let scope = if n
                    .parent()
                    .is_some_and(|p| p.kind() == "variable_declaration")
                {
                    function
                } else {
                    scope
                };
                self.bind_pattern(scope, name, field("value"));
            }
            "for_in_statement" => {
                if let (Some(kind), Some(pattern)) = (field("kind"), field("left")) {
                    let scope = if self.text(kind) == "var" {
                        function
                    } else {
                        n.id()
                    };
                    if field("operator").is_some_and(|op| self.text(op) == "of") {
                        self.bind_projected_pattern(
                            scope,
                            pattern,
                            field("right"),
                            &mut vec![Projection::Element],
                            0,
                        );
                    } else {
                        self.bind_pattern(scope, pattern, None);
                    }
                }
            }
            "function_declaration" | "generator_function_declaration" | "class_declaration" => {
                if let Some(name) = field("name") {
                    self.bind(scope, name, Binding::Local);
                }
            }
            "formal_parameters" => {
                let mut cursor = n.walk();
                for param in n.named_children(&mut cursor) {
                    self.bind_pattern(scope, param, None);
                }
            }
            "catch_clause" | "arrow_function" => {
                if let Some(param) = field("parameter") {
                    self.bind_pattern(n.id(), param, None);
                }
            }
            _ => {}
        }
    }

    fn bind_pattern(&mut self, scope: usize, name: Node<'tree>, value: Option<Node<'tree>>) {
        self.bind_projected_pattern(scope, name, value, &mut Vec::new(), 0);
    }

    fn bind_projected_pattern(
        &mut self,
        scope: usize,
        pattern: Node<'tree>,
        value: Option<Node<'tree>>,
        projections: &mut Vec<Projection<'tree>>,
        depth: usize,
    ) {
        if depth >= 24 {
            self.incomplete = true;
            return;
        }
        let base = projections.len();
        match pattern.kind() {
            "identifier" | "undefined" | "shorthand_property_identifier_pattern" => {
                let binding = if value.is_none() && projections.is_empty() {
                    Binding::Local
                } else {
                    Binding::Alias(value, projections.clone())
                };
                self.bind(scope, pattern, binding);
            }
            "object_pattern" | "array_pattern" => {
                let mut cursor = pattern.walk();
                for child in pattern.named_children(&mut cursor) {
                    match child.kind() {
                        "shorthand_property_identifier_pattern" => {
                            projections.push(Projection::Property(child));
                        }
                        "object_assignment_pattern" => {
                            if let Some(left) = child.child_by_field_name("left") {
                                projections.push(Projection::Property(left));
                            }
                        }
                        "comment" => continue,
                        "rest_pattern" => {}
                        _ if pattern.kind() == "array_pattern" => {
                            projections.push(Projection::Element);
                        }
                        _ => {}
                    }
                    self.bind_projected_pattern(scope, child, value, projections, depth + 1);
                    projections.truncate(base);
                }
            }
            "pair_pattern" => {
                if let (Some(key), Some(local)) = (
                    pattern.child_by_field_name("key"),
                    pattern.child_by_field_name("value"),
                ) {
                    projections.push(Projection::Property(key));
                    self.bind_projected_pattern(scope, local, value, projections, depth + 1);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(default) = pattern.child_by_field_name("right") {
                    projections.push(Projection::Default(default));
                }
                if let Some(left) = pattern.child_by_field_name("left") {
                    self.bind_projected_pattern(scope, left, value, projections, depth + 1);
                }
            }
            "rest_pattern" => {
                projections.push(Projection::Rest);
                if let Some(name) = pattern.named_child(0) {
                    self.bind_projected_pattern(scope, name, value, projections, depth + 1);
                }
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(default) = pattern.child_by_field_name("value") {
                    projections.push(Projection::Default(default));
                }
                if let Some(name) = pattern.child_by_field_name("pattern") {
                    self.bind_projected_pattern(scope, name, value, projections, depth + 1);
                }
            }
            "this" | "comment" => {}
            _ => self.incomplete = true,
        }
        projections.truncate(base);
    }

    fn key(&self, mut n: Node<'tree>) -> (usize, &'source str) {
        let name = self.text(n);
        while let Some(parent) = n.parent() {
            if self.declarations.contains_key(&(parent.id(), name)) {
                return (parent.id(), name);
            }
            n = parent;
        }
        (n.id(), name)
    }

    // This is a lexical analysis. Neither source order nor the nearest
    // preceding assignment proves which value reaches a call in a closure.
    fn mark_written(&mut self, pattern: Node<'tree>) {
        match pattern.kind() {
            "identifier" | "undefined" | "shorthand_property_identifier_pattern" => {
                self.reassigned.insert(self.key(pattern));
            }
            "pair_pattern" => {
                if let Some(value) = pattern.child_by_field_name("value") {
                    self.mark_written(value);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = pattern.child_by_field_name("left") {
                    self.mark_written(left);
                }
            }
            "object_pattern" | "array_pattern" | "rest_pattern" | "parenthesized_expression" => {
                let mut cursor = pattern.walk();
                for child in pattern.named_children(&mut cursor) {
                    self.mark_written(child);
                }
            }
            // A property assignment does not rebind the object.
            _ => {}
        }
    }

    fn loader(&self, n: Node<'tree>) -> bool {
        n.child_by_field_name("function").is_some_and(|f| {
            if f.kind() != "identifier" || self.text(f) != "require" {
                return f.kind() == "import";
            }
            let key = self.key(f);
            !self.declarations.contains_key(&key) && !self.reassigned.contains(&key)
        })
    }

    fn property(&self, base: Target, key: Node<'tree>) -> Target {
        if key.kind() == "computed_property_name" {
            let mut cursor = key.walk();
            let name = key
                .named_children(&mut cursor)
                .find(|child| child.kind() != "comment")
                .and_then(|child| static_literal(self.source, child));
            member(base, name.as_deref().unwrap_or(""))
        } else if matches!(key.kind(), "string" | "template_string") {
            member(
                base,
                static_literal(self.source, key).as_deref().unwrap_or(""),
            )
        } else {
            member(base, self.text(key))
        }
    }

    fn project(&self, target: Target, projection: Projection<'tree>, depth: usize) -> Target {
        match projection {
            Projection::Property(key) => self.property(target, key),
            Projection::Element | Projection::Rest => match target {
                Target::Local | Target::Dynamic => target,
                _ => Target::DynamicBuiltin,
            },
            Projection::Default(default) => {
                let fallback = self.resolve(default, depth + 1);
                if target == fallback {
                    target
                } else if target.has_builtin_provenance() || fallback.has_builtin_provenance() {
                    Target::DynamicBuiltin
                } else {
                    Target::Dynamic
                }
            }
        }
    }

    fn resolve_binding(&self, binding: &Binding<'tree>, depth: usize) -> Target {
        match binding {
            Binding::Local => Target::Local,
            Binding::Import(src, key) => {
                let module = static_literal(self.source, *src);
                let base = builtin(module.as_deref().unwrap_or(""));
                key.map_or(base, |key| self.property(base, key))
            }
            Binding::Alias(value, projections) => {
                let mut target =
                    value.map_or(Target::Local, |value| self.resolve(value, depth + 1));
                for &projection in projections {
                    target = self.project(target, projection, depth);
                }
                target
            }
        }
    }

    fn resolve(&self, n: Node<'tree>, depth: usize) -> Target {
        if depth >= 24 || Instant::now() >= self.deadline {
            return Target::Dynamic;
        }
        let nested = |child| self.resolve(child, depth + 1);
        match n.kind() {
            "identifier" | "undefined" | "shorthand_property_identifier" => {
                let binding = self.key(n);
                let target = match self.declarations.get(&binding) {
                    Some(value) => self.resolve_binding(value, depth),
                    None => match self.text(n) {
                        "eval" => Target::Operation("unsafe", "eval"),
                        "Function" => Target::Operation("unsafe", "Function"),
                        other => builtin(other),
                    },
                };
                if self.reassigned.contains(&binding)
                    && !matches!(target, Target::Operation("unsafe", _))
                {
                    if target.has_builtin_provenance() {
                        Target::DynamicBuiltin
                    } else {
                        Target::Dynamic
                    }
                } else {
                    target
                }
            }
            "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "await_expression" => n.named_child(0).map_or(Target::Local, nested),
            "call_expression" if self.loader(n) => {
                let name = n
                    .child_by_field_name("arguments")
                    .and_then(|args| args.named_child(0))
                    .and_then(|arg| static_literal(self.source, arg));
                name.as_deref().map_or(Target::Dynamic, builtin)
            }
            "member_expression" | "subscript_expression" => {
                let Some(object) = n.child_by_field_name("object") else {
                    return Target::Local;
                };
                let base = nested(object);
                if let Some(key) = n.child_by_field_name("property") {
                    self.property(base, key)
                } else if let Some(key) = n.child_by_field_name("index") {
                    let property = static_literal(self.source, key);
                    member(base, property.as_deref().unwrap_or(""))
                } else {
                    Target::Local
                }
            }
            "array" | "object" => {
                let mut unresolved = false;
                let mut cursor = n.walk();
                for item in n.named_children(&mut cursor) {
                    let value = match item.kind() {
                        "pair" => item.child_by_field_name("value"),
                        "spread_element" => item.named_child(0),
                        "comment" => None,
                        _ => Some(item),
                    };
                    if let Some(value) = value {
                        let target = nested(value);
                        if target.has_builtin_provenance() {
                            return Target::DynamicBuiltin;
                        }
                        unresolved |= matches!(target, Target::Dynamic);
                    }
                }
                if unresolved {
                    Target::Dynamic
                } else {
                    Target::Local
                }
            }
            _ => Target::Local,
        }
    }
}

fn scan_operations(
    source: &str,
    root: Node<'_>,
    deadline: Instant,
    record: &mut impl FnMut(&str, &str, Option<Node<'_>>),
) -> bool {
    let mut bindings = Bindings {
        source,
        deadline,
        declarations: BTreeMap::new(),
        reassigned: BTreeSet::new(),
        incomplete: false,
    };
    // Collect declarations before resolving calls. Later declarations in a
    // block can shadow imports even at earlier sites in that same block.
    let mut stack = vec![(root, root.id(), root.id(), 0)];
    let mut sites = Vec::new();
    let mut writes = Vec::new();
    while let Some((n, scope, function, depth)) = stack.pop() {
        if depth > 128
            || sites.len() >= 65_536
            || writes.len() >= 65_536
            || Instant::now() >= deadline
        {
            return false;
        }
        bindings.declare(n, scope, function);
        if (matches!(
            n.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) || (n.kind() == "for_in_statement" && n.child_by_field_name("kind").is_none()))
            && let Some(left) = n.child_by_field_name("left")
        {
            writes.push(left);
        }
        let (scope, function) = match n.kind() {
            "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "generator_function"
            | "generator_function_declaration"
            | "method_definition" => (n.id(), n.id()),
            "statement_block" | "catch_clause" | "for_statement" | "for_in_statement" => {
                (n.id(), function)
            }
            "call_expression" | "new_expression" | "member_expression" | "subscript_expression" => {
                sites.push(n);
                (scope, function)
            }
            _ => (scope, function),
        };
        let mut cursor = n.walk();
        let offset = stack.len();
        stack.extend(
            n.named_children(&mut cursor)
                .map(|child| (child, scope, function, depth + 1)),
        );
        stack[offset..].reverse();
    }
    for left in writes {
        if Instant::now() >= deadline {
            return false;
        }
        bindings.mark_written(left);
    }
    // Destructuring itself reads these properties, even if the resulting
    // alias is unused, nested, defaulted, or subsequently reassigned.
    let mut property_reads = BTreeSet::new();
    for binding in bindings.declarations.values() {
        if Instant::now() >= deadline {
            return false;
        }
        if let Binding::Alias(value, projections) = binding {
            let mut target = value.map_or(Target::Local, |value| bindings.resolve(value, 0));
            for &projection in projections {
                let before = target;
                target = bindings.project(target, projection, 0);
                if let Projection::Property(key) = projection
                    && matches!(before, Target::Module("process"))
                    && let Target::Operation("process", name @ ("env" | "argv")) = target
                    && property_reads.insert((key.start_byte(), key.end_byte(), name))
                {
                    record("process", name, Some(key));
                }
            }
        }
    }
    for site in sites {
        if Instant::now() >= deadline {
            return false;
        }
        if matches!(site.kind(), "member_expression" | "subscript_expression") {
            // These are property reads. Method references do not imply calls.
            if let Target::Operation("process", name @ ("env" | "argv")) = bindings.resolve(site, 0)
            {
                record("process", name, Some(site));
            } else if matches!(bindings.resolve(site, 0), Target::DynamicBuiltin) {
                let counted_by_parent = site.parent().is_some_and(|parent| {
                    (matches!(parent.kind(), "member_expression" | "subscript_expression")
                        && parent.child_by_field_name("object") == Some(site))
                        || parent.kind() == "arguments"
                        || (matches!(parent.kind(), "call_expression" | "new_expression")
                            && (parent.child_by_field_name("function") == Some(site)
                                || parent.child_by_field_name("constructor") == Some(site)))
                });
                if !counted_by_parent {
                    record("unresolved", "builtin_property", Some(site));
                }
            }
            continue;
        }
        if let Some(args) = site.child_by_field_name("arguments") {
            // Passing a built-in as a value does not prove a call. It can
            // still be invoked through a parameter we cannot resolve here.
            let mut cursor = args.walk();
            for arg in args.named_children(&mut cursor) {
                if Instant::now() >= deadline {
                    return false;
                }
                match bindings.resolve(arg, 0) {
                    Target::Operation("process", "env" | "argv")
                    | Target::Local
                    | Target::Dynamic => {}
                    Target::Module(_) | Target::Operation(_, _) | Target::DynamicBuiltin => {
                        record("unresolved", "builtin_argument", Some(arg));
                    }
                }
            }
        }
        if bindings.loader(site) {
            if matches!(
                bindings.resolve(site, 0),
                Target::Dynamic | Target::DynamicBuiltin
            ) {
                record("unresolved", "dynamic_module", Some(site));
            }
            continue;
        }
        if let Some(callee) = site
            .child_by_field_name("function")
            .or_else(|| site.child_by_field_name("constructor"))
        {
            match bindings.resolve(callee, 0) {
                Target::Operation("process", "env" | "argv") | Target::Local => {}
                Target::Operation(module, name) => record(module, name, Some(site)),
                Target::Dynamic | Target::DynamicBuiltin | Target::Module(_) => {
                    record("unresolved", "builtin_call", Some(site))
                }
            }
        }
    }
    !bindings.incomplete && Instant::now() < deadline
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn registry() -> CompatibilityRegistry {
        BTreeMap::from([
            (
                ("fs".to_string(), "readFile".to_string()),
                RegistryEntry {
                    band: Some("core".to_string()),
                    shim_type: Some("stub".to_string()),
                    oracle_status: Some("pending".to_string()),
                    implementation_scope: Some("actual_stub".to_string()),
                },
            ),
            (
                ("fs".to_string(), "readFileSync".to_string()),
                RegistryEntry {
                    band: Some("core".to_string()),
                    shim_type: Some("native".to_string()),
                    oracle_status: Some("validated".to_string()),
                    implementation_scope: Some("measured_subset".to_string()),
                },
            ),
            (
                ("path".to_string(), "join".to_string()),
                RegistryEntry {
                    band: Some("core".to_string()),
                    shim_type: Some("stub".to_string()),
                    oracle_status: Some("pending".to_string()),
                    implementation_scope: Some("actual_stub".to_string()),
                },
            ),
            (
                ("http".to_string(), "createServer".to_string()),
                RegistryEntry {
                    band: Some("high-value".to_string()),
                    shim_type: Some("stub".to_string()),
                    oracle_status: Some("pending".to_string()),
                    implementation_scope: Some("actual_stub".to_string()),
                },
            ),
        ])
    }

    #[test]
    fn risk_classifier_matches_python_contract() {
        assert_eq!(
            classify_risk(Some("core"), Some("native"), false),
            RiskLevel::Low
        );
        assert_eq!(
            classify_risk(Some("core"), Some("stub"), false),
            RiskLevel::Medium
        );
        assert_eq!(
            classify_risk(Some("high-value"), Some("stub"), false),
            RiskLevel::High
        );
        assert_eq!(classify_risk(None, None, true), RiskLevel::Critical);
        assert_eq!(classify_risk(None, None, false), RiskLevel::Medium);
    }

    #[test]
    fn scan_text_detects_apis_and_unsafe_usage() {
        let text = "const fs = require('fs');\n\
            const path = require('path');\n\
            fs.readFile('async.json', () => {});\n\
            const data = fs.readFileSync('config.json', 'utf8');\n\
            const full = path.join(__dirname, 'data');\n\
            eval('alert(1)');\n";

        let results = scan_text("fixture.js", text, &registry());
        let names: BTreeSet<_> = results
            .iter()
            .map(|usage| (usage.api_family.as_str(), usage.api_name.as_str()))
            .collect();

        assert!(names.contains(&("fs", "readFile")));
        assert!(names.contains(&("fs", "readFileSync")));
        assert!(names.contains(&("path", "join")));
        assert!(names.contains(&("unsafe", "eval")));
        assert!(
            results
                .iter()
                .any(|usage| usage.risk_level == RiskLevel::Critical)
        );
    }

    #[test]
    fn exact_call_sites_follow_imports_and_lexical_shadowing() {
        let source = r#"
            import { writeFileSync as save } from 'node:fs';
            import * as files from 'fs';
            const { readFile: read } = require('node:fs');
            // http.createServer()
            const label = "fs.readFileSync()";
            function shadow(save: Function) { save(); }
            { const files = fake; files.writeFileSync(); }
            save('a', 'b'); save('c', 'd');
            files.readFileSync('x');
            read('input', () => {});
            require('node:fs')['writeFile']('x', 'y');
            files[key]();
        "#;
        let usages = scan_text("entry.ts", source, &registry());
        let names: Vec<_> = usages.iter().map(|u| u.api_name.as_str()).collect();
        assert_eq!(
            names,
            [
                "writeFileSync",
                "writeFileSync",
                "readFileSync",
                "readFile",
                "writeFile",
                "builtin_call"
            ]
        );
        assert_eq!(
            &source[usages[0].byte_range.clone().unwrap()],
            "save('a', 'b')"
        );
        assert_eq!(usages[5].risk_level, RiskLevel::High);
        for ext in ["js", "cjs", "mjs", "jsx", "ts", "tsx", "mts", "cts"] {
            let file = format!("entry.{ext}");
            assert!(scan_text(&file, "// eval(1)\n'http.createServer()';", &registry()).is_empty());
            let invalid = scan_text(&file, "const x = (", &registry());
            assert_eq!(invalid[0].api_family, "unresolved");
        }
    }

    #[test]
    fn mutable_aliases_and_builtin_arguments_are_not_proven_calls() {
        for statement in [
            "let f = fs.readFileSync; f = fs.writeFileSync; f();",
            "let f; function pick() { f = fs.writeFileSync; } pick(); f();",
            "let f; ({writeFileSync:f} = fs); f();",
            "let f; [f] = [fs.writeFileSync]; f();",
            "let f; f ||= fs.writeFileSync; f();",
            "function invoke(f) { f(); } invoke(fs.writeFileSync);",
        ] {
            let source = format!("const fs = require('node:fs'); {statement}");
            let calls = scan_text("entry.cjs", &source, &registry());
            assert_eq!(calls.len(), 1, "{source}");
            assert_eq!(calls[0].api_family, "unresolved", "{source}");
            let span = calls[0].byte_range.clone().unwrap();
            let expected = if statement.starts_with("function") {
                "fs.writeFileSync"
            } else {
                "f()"
            };
            assert_eq!(&source[span], expected);
        }
        let calls = scan_text(
            "entry.cjs",
            "const fs = require('fs'); let f = fs.readFileSync;
             { let f; f = fs.writeFileSync; } f('input');
             let i = 0; i = 1; console.log(i);
             let execute = eval; execute('1'); execute = local;",
            &registry(),
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].api_name, "readFileSync");
        assert_eq!(calls[1].risk_level, RiskLevel::Critical);
    }

    #[test]
    fn nested_module_destructuring_preserves_exact_operations_and_spans() {
        let source = r#"
            const { promises: { writeFile: save, readFile: read } } = require('node:fs');
            import * as files from 'fs';
            const { 'promises': { 'writeFile': second } } = files;
            const { ['promises']: { [`writeFile`]: computed } } = files;
            const { readFileSync: undefined } = files;
            save('marker', 'ok'); read('input'); second('other', 'ok');
            computed('computed', 'ok'); undefined('input');
        "#;
        let usages = scan_text("entry.ts", source, &registry());
        assert_eq!(usages.len(), 5, "{usages:?}");
        for (usage, (name, capability, call)) in usages.iter().zip([
            ("writeFile", "fs_write", "save('marker', 'ok')"),
            ("readFile", "fs_read", "read('input')"),
            ("writeFile", "fs_write", "second('other', 'ok')"),
            ("writeFile", "fs_write", "computed('computed', 'ok')"),
            ("readFileSync", "fs_read", "undefined('input')"),
        ]) {
            assert_eq!(usage.api_family, "fs");
            assert_eq!(usage.api_name, name);
            assert_eq!(usage.required_capability(), Some(capability));
            assert_eq!(&source[usage.byte_range.clone().unwrap()], call);
        }
    }

    #[test]
    fn recursive_parameter_and_local_patterns_shadow_builtin_names() {
        let source = r#"
            const fs = require('fs');
            const { writeFileSync: save } = fs;
            function nested({ io: { fs }, save }) { fs.writeFileSync(); save(); }
            function arrays([fs, save], ...process) { fs.writeFileSync(); save(); process.exit(); }
            function defaults({ fs = local }, { io: { save = local } }) { fs.writeFileSync(); save(); }
            function typed({ io: { fs } }: { io: { fs: any } }, ...save: any[]) { fs.writeFileSync(); save(); }
            const arrow = ([fs], ...process) => { fs.writeFileSync(); process.exit(); };
            { const [fs] = [local]; const { ...process } = {}; fs.writeFileSync(); process.exit(); }
            for (const [fs] of locals) { fs.writeFileSync(); }
            for (const process in locals) { process.exit(); }
            save('outer', 'ok');
        "#;
        let usages = scan_text("entry.ts", source, &registry());
        assert_eq!(usages.len(), 1, "{usages:?}");
        assert_eq!(usages[0].api_name, "writeFileSync");
        assert_eq!(
            &source[usages[0].byte_range.clone().unwrap()],
            "save('outer', 'ok')"
        );
    }

    #[test]
    fn uncertain_destructuring_retains_builtin_provenance() {
        for (binding, call) in [
            (
                "const { promises: { writeFile: save = local } } = fs;",
                "save('marker', 'ok')",
            ),
            ("const [save] = [fs.writeFileSync];", "save('marker', 'ok')"),
            (
                "const { ...files } = fs;",
                "files.writeFileSync('marker', 'ok')",
            ),
            (
                "const { save } = { save: fs.writeFileSync };",
                "save('marker', 'ok')",
            ),
            (
                "const { save = fs.writeFileSync } = {};",
                "save('marker', 'ok')",
            ),
            (
                "const original = fs.writeFileSync; const { original: save } = { original };",
                "save('marker', 'ok')",
            ),
            (
                "let api = {}; api = fs; const { api: alias } = { api };",
                "alias.writeFileSync('marker', 'ok')",
            ),
            ("const { [key]: save } = fs;", "save('marker', 'ok')"),
            (
                "for (const save of [fs.writeFileSync])",
                "save('marker', 'ok')",
            ),
        ] {
            let source = format!("const fs = require('node:fs'); {binding} {call};");
            let usages = scan_text("entry.cjs", &source, &registry());
            assert_eq!(usages.len(), 1, "{source}: {usages:?}");
            assert_eq!(usages[0].api_family, "unresolved", "{source}");
            assert_eq!(usages[0].api_name, "builtin_call", "{source}");
            assert_eq!(usages[0].risk_level, RiskLevel::High);
            assert_eq!(&source[usages[0].byte_range.clone().unwrap()], call);
        }
    }

    #[test]
    fn destructuring_and_loop_writes_invalidate_exact_aliases() {
        for statement in [
            "let save = fs.readFileSync; ({ save } = { save: fs.writeFileSync }); save('input');",
            "let save = fs.readFileSync; [save] = [fs.writeFileSync]; save('input');",
            "let save = fs.readFileSync; for (save of locals) {} save('input');",
            "var save = fs.readFileSync; save('input'); for (var save in {}) {}",
        ] {
            let source = format!("const fs = require('node:fs'); {statement}");
            let usages = scan_text("entry.cjs", &source, &registry());
            assert_eq!(usages.len(), 1, "{source}: {usages:?}");
            assert_eq!(usages[0].api_family, "unresolved", "{source}");
            assert_eq!(usages[0].api_name, "builtin_call");
            assert_eq!(
                &source[usages[0].byte_range.clone().unwrap()],
                "save('input')"
            );
        }
    }

    #[test]
    fn destructuring_records_process_data_reads_and_uncertain_properties() {
        for source in [
            "const { env } = process; env.HOME;",
            "const { env: { HOME, PATH } } = process; console.log(HOME, PATH);",
            "let { env } = process; env = {};",
        ] {
            let usages = scan_text("entry.cjs", source, &registry());
            assert_eq!(usages.len(), 1, "{source}: {usages:?}");
            assert_eq!(usages[0].api_family, "process");
            assert_eq!(usages[0].api_name, "env");
            assert_eq!(usages[0].required_capability(), Some("env_read"));
            assert_eq!(&source[usages[0].byte_range.clone().unwrap()], "env");
        }
        let source = "const { env = {} } = process; env.HOME;";
        let usages = scan_text("entry.cjs", source, &registry());
        assert_eq!(usages.len(), 2, "{usages:?}");
        assert_eq!(usages[0].api_name, "env");
        assert_eq!(usages[1].api_name, "builtin_property");
        assert_eq!(&source[usages[1].byte_range.clone().unwrap()], "env.HOME");

        for source in [
            "const { ...runtime } = process; runtime.env.HOME;",
            "const { process: runtime } = { process }; runtime.env.HOME;",
        ] {
            let usages = scan_text("entry.cjs", source, &registry());
            assert_eq!(usages.len(), 1, "{source}: {usages:?}");
            assert_eq!(usages[0].api_family, "unresolved");
            assert_eq!(usages[0].api_name, "builtin_property");
            assert_eq!(usages[0].risk_level, RiskLevel::High);
            assert_eq!(
                &source[usages[0].byte_range.clone().unwrap()],
                "runtime.env.HOME"
            );
        }
        assert!(
            scan_text(
                "entry.cjs",
                "let i = 0; i = 1; console.log(i); let local = {}; local = {}; local.value;",
                &registry(),
            )
            .is_empty()
        );
    }

    #[test]
    fn destructuring_and_call_findings_follow_source_order() {
        let source = "fs.readFileSync('first'); const {env: first}=process; \
                      fs.writeFileSync('out', 'data'); const {env: second}=process;";
        let usages = scan_text("entry.cjs", source, &registry());
        let names: Vec<_> = usages.iter().map(|usage| usage.api_name.as_str()).collect();
        assert_eq!(names, ["readFileSync", "env", "writeFileSync", "env"]);
        assert!(usages.windows(2).all(|pair| {
            pair[0].byte_range.as_ref().unwrap().start < pair[1].byte_range.as_ref().unwrap().start
        }));
    }

    #[test]
    fn scan_project_is_deterministic_for_fixed_timestamp() {
        let tmp = tempdir().expect("tempdir");
        let project = tmp.path();
        std::fs::write(
            project.join("server.js"),
            "const http = require('http');\nhttp.createServer(() => {}).listen(3000);\n",
        )
        .expect("write server");
        std::fs::write(
            project.join("package.json"),
            r#"{"dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"^29.0.0"}}"#,
        )
        .expect("write package");

        let first = scan_project_with_registry_at(project, &registry(), "2026-05-13T00:00:00Z")
            .expect("first scan");
        let second = scan_project_with_registry_at(project, &registry(), "2026-05-13T00:00:00Z")
            .expect("second scan");

        assert_eq!(first, second);
        assert_eq!(first.summary.total_apis_detected, 1);
        assert_eq!(
            first.summary.migration_readiness,
            MigrationReadiness::Partial
        );
    }

    #[test]
    fn native_addon_dependency_is_critical_and_not_ready() {
        let tmp = tempdir().expect("tempdir");
        let project = tmp.path();
        std::fs::write(
            project.join("package.json"),
            r#"{"dependencies":{"sharp":"^0.32.0","express":"^4.18.0"}}"#,
        )
        .expect("write package");

        let report = scan_project_with_registry_at(project, &registry(), "2026-05-13T00:00:00Z")
            .expect("scan");
        let sharp = report
            .dependencies
            .iter()
            .find(|dependency| dependency.name == "sharp")
            .expect("sharp dependency");

        assert!(sharp.has_native_addon);
        assert_eq!(sharp.risk_level, RiskLevel::Critical);
        assert_eq!(
            report.summary.migration_readiness,
            MigrationReadiness::NotReady
        );
        assert_eq!(report.summary.risk_distribution.critical, 1);
    }

    #[test]
    fn node_modules_are_skipped() {
        let tmp = tempdir().expect("tempdir");
        let project = tmp.path();
        let node_modules = project.join("node_modules");
        std::fs::create_dir(&node_modules).expect("create node_modules");
        std::fs::write(
            node_modules.join("ignored.js"),
            "const env = process.env.NODE_ENV;\n",
        )
        .expect("write ignored file");
        std::fs::write(project.join("index.js"), "const argv = process.argv;\n")
            .expect("write source");

        let report = scan_project_with_registry_at(project, &registry(), "2026-05-13T00:00:00Z")
            .expect("scan");

        assert_eq!(report.summary.total_apis_detected, 1);
        assert_eq!(report.api_usage[0].api_name, "argv");
    }

    #[test]
    fn malformed_package_json_fails_closed() {
        let tmp = tempdir().expect("tempdir");
        let project = tmp.path();
        std::fs::write(project.join("package.json"), "{not-json").expect("write package");

        let error = scan_project_with_registry_at(project, &registry(), "2026-05-13T00:00:00Z")
            .expect_err("malformed package must fail");

        assert!(matches!(error, ProjectScanError::Json { .. }));
    }
}
