//! Native checked-rewrite admission over captured dependency metadata.
//!
//! Inventories every recorded installation location, not just root dependency
//! names. No npm invocation, registry access, lifecycle execution or live
//! node_modules traversal in metadata-only mode. Supported registry version
//! ranges must match the nearest recorded pin; opaque requests require review.
//! npm v1/v2/v3 and Bun v1/v2 hoisted registry/workspace inputs share the graph
//! and installed-tree checks. This is NOT installed-content authentication,
//! a complete package solver, or runtime compatibility proof.
//!
//! Format reference: https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/

use crate::supply_chain::module_resolution_graph::WorkspaceSelectionMode;
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{Mode, OFlags, open, openat};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

#[path = "dependency_workspaces.rs"]
mod workspaces;

#[path = "dependency_graph_admission.rs"]
mod graph;

#[path = "dependency_installed.rs"]
mod installed;

#[path = "dependency_declarations.rs"]
mod declaration_selection;

#[path = "dependency_bun_lock.rs"]
mod bun;

#[path = "dependency_omissions.rs"]
mod omissions;

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_LOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
const MAX_PACKAGES: usize = 50_000;
const MAX_FINDINGS: usize = 1_000;
const MAX_JSON_NODES: usize = 1_000_000;
const MAX_DEPTH: usize = 64;
const SECTIONS: &[&str] = &[
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];
const SCOPE: &str = "captured npm metadata and supported registry version ranges only; not installed-content authentication, complete npm override resolution or runtime compatibility proof";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataInput {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyFinding {
    pub code: String,
    pub source: String,
    pub package: String,
    pub installed_as: String,
    pub package_path: Option<String>,
    pub version: Option<String>,
    pub detail: String,
}

/// Original metadata risks retained after the complete staged installation
/// proves this optional npm pin absent. This is neither an installed-package
/// exemption nor evidence that an earlier package-manager invocation was safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedOptionalDependency {
    pub package_path: String,
    /// First missing component, checked without following any parent link.
    pub absent_path: String,
    pub findings: Vec<DependencyFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyAdmission {
    pub schema_version: String,
    pub scope: String,
    pub packages_scanned: usize,
    pub manifests_scanned: usize,
    /// Completed inspection of the private staged installation, not approval
    /// or authentication against registry artifacts. Findings still block use.
    #[serde(default)]
    pub installation_checked: bool,
    /// Installation positions inspected, including workspace links and Bun
    /// registry aliases. Shared physical manifests are counted once by
    /// `manifests_scanned`, even when multiple positions select them.
    #[serde(default)]
    pub installed_packages_scanned: usize,
    pub inputs: Vec<MetadataInput>,
    pub findings: Vec<DependencyFinding>,
    /// Only native/install-script findings on exact optional npm v2/v3 pins
    /// can be resolved by repeated physical absence checks. Every original
    /// finding remains here; remaining findings still block checked execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_optional_dependencies: Vec<OmittedOptionalDependency>,
}

impl DependencyAdmission {
    pub fn requires_review(&self) -> bool {
        !self.findings.is_empty()
    }

    fn finding(&mut self, finding: DependencyFinding) -> Result<()> {
        ensure!(
            self.findings.len() < MAX_FINDINGS,
            "dependency review inventory exceeds its complete-report limit"
        );
        self.findings.push(finding);
        Ok(())
    }
}

fn time_remaining(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "dependency inventory deadline exceeded"
    );
    Ok(())
}

fn bounded_text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    let text = value
        .as_str()
        .with_context(|| format!("{field} must be a string"))?;
    ensure!(
        !text.trim().is_empty()
            && text.trim() == text
            && text.len() <= 4096
            && !text.chars().any(char::is_control),
        "invalid or oversized {field}"
    );
    Ok(text)
}

fn name(text: &str) -> Result<&str> {
    let parts: Vec<_> = text.split('/').collect();
    let expected = if text.starts_with('@') { 2 } else { 1 };
    ensure!(
        !text.is_empty()
            && text.len() <= 4096
            && parts.len() == expected
            && parts
                .iter()
                .all(|part| !part.is_empty() && *part != "." && *part != "..")
            && !text.contains(['\\', ':'])
            && !text.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            && (expected == 1 || parts[0].len() > 1)
            && !text.strip_prefix('@').unwrap_or(text).contains('@'),
        "invalid dependency package name"
    );
    Ok(text)
}

fn relative(text: &str) -> Result<&str> {
    ensure!(
        !text.is_empty()
            && text.len() <= 4096
            && !text.contains(['\\', ':'])
            && !text.chars().any(char::is_control)
            && text
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".." | ".git")),
        "dependency metadata path must be canonical and project-relative"
    );
    Ok(text)
}

fn flag(record: &Map<String, Value>, key: &str) -> Result<bool> {
    match record.get(key) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => bail!("invalid dependency {key} flag"),
    }
}

fn native_addon(package: &str) -> bool {
    matches!(
        package,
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

/// npm aliases may omit a version. That means unspecified, not a guessed pin.
fn alias<'a>(
    installed_as: &'a str,
    version: Option<&'a str>,
) -> Result<(&'a str, Option<&'a str>)> {
    let Some(target) = version.and_then(|version| version.strip_prefix("npm:")) else {
        return Ok((name(installed_as)?, version));
    };
    match target.rfind('@').filter(|index| *index > 0) {
        Some(index) => {
            let requested = &target[index + 1..];
            ensure!(!requested.is_empty(), "empty npm alias request");
            Ok((name(&target[..index])?, Some(requested)))
        }
        None => Ok((name(target)?, None)),
    }
}

fn identity(metadata: &Metadata) -> (u64, u64, u64, u32, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mode(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

struct Capture {
    root: File,
    deadline: Instant,
    bytes: usize,
    inputs: BTreeMap<String, MetadataInput>,
}

impl Capture {
    fn new(root: &Path, deadline: Instant) -> Result<Self> {
        time_remaining(deadline)?;
        let fd = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            root: File::from(fd),
            deadline,
            bytes: 0,
            inputs: BTreeMap::new(),
        })
    }

    /// Resolve each parent through held directory descriptors. A nested
    /// symlink cannot redirect metadata reads outside the captured tree.
    fn read(&mut self, path: &str, limit: usize) -> Result<Option<Value>> {
        time_remaining(self.deadline)?;
        relative(path)?;
        ensure!(
            !self.inputs.contains_key(path),
            "duplicate dependency metadata capture"
        );
        let mut directory = self.root.try_clone()?;
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
                let fd = match openat(&directory, part, flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(rustix::io::Errno::NOENT) => return Ok(None),
                    Err(error) => {
                        return Err(error).with_context(|| format!("cannot capture {path}"));
                    }
                };
                let mut file = File::from(fd);
                let before = file.metadata()?;
                ensure!(
                    before.is_file() && before.len() <= limit as u64,
                    "{path}: expected a bounded regular metadata file"
                );
                let mut bytes = Vec::new();
                let mut buffer = [0_u8; 64 * 1024];
                loop {
                    time_remaining(self.deadline)?;
                    let remaining = (limit + 1 - bytes.len()).min(buffer.len());
                    let count = file.read(&mut buffer[..remaining])?;
                    if count == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buffer[..count]);
                    ensure!(bytes.len() <= limit, "{path}: metadata byte limit exceeded");
                }
                let reopened = File::from(openat(&directory, part, flags, Mode::empty())?);
                ensure!(
                    identity(&before) == identity(&file.metadata()?)
                        && identity(&before) == identity(&reopened.metadata()?)
                        && bytes.len() as u64 == before.len(),
                    "{path}: metadata changed during capture"
                );
                self.bytes = self
                    .bytes
                    .checked_add(bytes.len())
                    .context("metadata byte count overflow")?;
                ensure!(
                    self.bytes <= MAX_METADATA_BYTES,
                    "dependency metadata exceeds aggregate byte limit"
                );
                // Bun's JSONC allowance is local to named text lock inputs.
                // npm manifests/locks remain strict, recursively unique JSON.
                let value = if path.rsplit('/').next() == Some("bun.lock") {
                    bun::parse(&bytes, self.deadline)
                } else {
                    parse_unique(&bytes, self.deadline)
                }
                .with_context(|| format!("invalid dependency JSON in {path}"))?;
                ensure!(
                    value.is_object(),
                    "{path}: dependency metadata must be an object"
                );
                self.inputs.insert(
                    path.into(),
                    MetadataInput {
                        path: path.into(),
                        bytes: bytes.len(),
                        sha256: hex::encode(Sha256::digest(&bytes)),
                    },
                );
                return Ok(Some(value));
            }
            directory = File::from(openat(
                &directory,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
        }
        bail!("empty dependency metadata path")
    }

    fn refuse_unsupported_dependency_authorities(&mut self, directory: &str) -> Result<()> {
        use crate::supply_chain::module_resolution_graph::UNSUPPORTED_DEPENDENCY_AUTHORITY_FILES;
        for name in UNSUPPORTED_DEPENDENCY_AUTHORITY_FILES {
            let path = if directory.is_empty() {
                (*name).to_owned()
            } else {
                format!("{directory}/{name}")
            };
            // Match the binary-lock guard: absence alone is admissible, and
            // unsupported bytes are never allocated or decoded.
            let absent = self
                .read(&path, 0)
                .with_context(|| format!("unsupported dependency authority: {path}"))?
                .is_none();
            ensure!(absent, "unsupported dependency authority: {path}");
        }
        Ok(())
    }

    fn refuse_binary_bun_lock(&mut self, path: &str) -> Result<()> {
        // Reuse the descriptor-relative, no-follow capture with a zero-byte
        // budget. Any present input (even empty, linked or nonregular) fails;
        // absence is the only successful result. No binary bytes are parsed.
        let absent = self.read(path, 0).with_context(|| format!(
            "{path}: binary Bun lockfiles are unsupported; convert to a reviewed bun.lock before checked execution"
        ))?.is_none();
        ensure!(absent, "unsupported binary Bun lockfile: {path}");
        Ok(())
    }
}

struct JsonBudget {
    nodes: usize,
    deadline: Instant,
}
struct JsonSeed<'a> {
    budget: &'a mut JsonBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Value, D::Error> {
        self.budget.nodes += 1;
        if self.budget.nodes > MAX_JSON_NODES
            || self.depth > MAX_DEPTH
            || Instant::now() >= self.budget.deadline
        {
            return Err(de::Error::custom(
                "dependency JSON resource budget exceeded",
            ));
        }
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonSeed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> std::result::Result<(), fmt::Error> {
        f.write_str("bounded JSON with unique object members")
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite dependency number"))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(value.into())
    }
    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Value, E> {
        Ok(value.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = input.next_element_seed(JsonSeed {
            budget: &mut *self.budget,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate dependency JSON member"));
            }
            let value = input.next_value_seed(JsonSeed {
                budget: &mut *self.budget,
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

pub(crate) fn parse_unique(bytes: &[u8], deadline: Instant) -> Result<Value> {
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let mut budget = JsonBudget { nodes: 0, deadline };
    let value = JsonSeed {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(&mut input)?;
    input.end()?;
    Ok(value)
}

#[derive(Debug)]
struct LockedPackage {
    name: String,
    installed_as: String,
    version: Option<String>,
    path: String,
    install: bool,
    linked: bool,
    unresolved: bool,
}

fn descriptor(
    record: &Map<String, Value>,
    installed_as: &str,
    path: &str,
) -> Result<LockedPackage> {
    let version = record
        .get("version")
        .map(|value| bounded_text(value, "locked version"))
        .transpose()?;
    let actual = record
        .get("name")
        .map(|value| bounded_text(value, "package name"))
        .transpose()?
        .unwrap_or(installed_as);
    let (actual, version) = alias(name(actual)?, version)?;
    // Validate flags without omitting dev/optional packages from the inventory.
    for key in [
        "dev",
        "optional",
        "devOptional",
        "inBundle",
        "bundled",
        "peer",
    ] {
        flag(record, key)?;
    }
    Ok(LockedPackage {
        name: actual.into(),
        installed_as: installed_as.into(),
        version: version.map(str::to_owned),
        path: path.into(),
        install: flag(record, "hasInstallScript")?,
        linked: false,
        unresolved: version.is_none(),
    })
}

fn modern(lock: &Value, deadline: Instant) -> Result<BTreeMap<String, LockedPackage>> {
    let packages = lock
        .get("packages")
        .and_then(Value::as_object)
        .context("modern npm lockfile requires a packages object")?;
    ensure!(
        packages.len() <= MAX_PACKAGES + 1,
        "dependency package count exceeds limit"
    );
    let mut result = BTreeMap::new();
    for (location, value) in packages {
        time_remaining(deadline)?;
        let record = value
            .as_object()
            .context("invalid npm package descriptor")?;
        if location.is_empty() {
            continue;
        }
        relative(location)?;
        let parts: Vec<_> = location.split('/').collect();
        let Some(index) = parts.iter().rposition(|part| *part == "node_modules") else {
            continue;
        };
        let installed_as = parts[index + 1..].join("/");
        name(&installed_as)?;
        let mut package = if flag(record, "link")? {
            let target = relative(bounded_text(
                record.get("resolved").context("link target missing")?,
                "link target",
            )?)?;
            match packages.get(target) {
                Some(Value::Object(target)) => {
                    ensure!(
                        !flag(target, "link")?,
                        "linked npm descriptor must not name another link"
                    );
                    descriptor(target, &installed_as, location)?
                }
                None => descriptor(&Map::new(), &installed_as, location)?,
                _ => bail!("invalid linked npm descriptor"),
            }
        } else {
            descriptor(record, &installed_as, location)?
        };
        package.linked = flag(record, "link")?;
        result.insert(location.clone(), package);
    }
    Ok(result)
}

fn legacy(lock: &Value, deadline: Instant) -> Result<BTreeMap<String, LockedPackage>> {
    let empty = Map::new();
    let root = match lock.get("dependencies") {
        None => &empty,
        Some(value) => value
            .as_object()
            .context("legacy dependencies must be an object")?,
    };
    let mut pending = vec![(String::new(), root, 0_usize)];
    let mut result = BTreeMap::new();
    while let Some((parent, children, depth)) = pending.pop() {
        time_remaining(deadline)?;
        ensure!(
            depth <= MAX_DEPTH,
            "legacy npm dependency nesting exceeds limit"
        );
        for (installed_as, value) in children {
            time_remaining(deadline)?;
            name(installed_as)?;
            let record = value.as_object().context("invalid legacy npm descriptor")?;
            let path = if parent.is_empty() {
                format!("node_modules/{installed_as}")
            } else {
                format!("{parent}/node_modules/{installed_as}")
            };
            relative(&path)?;
            ensure!(
                result.len() < MAX_PACKAGES,
                "dependency package count exceeds limit"
            );
            result.insert(path.clone(), descriptor(record, installed_as, &path)?);
            if let Some(nested) = record.get("dependencies") {
                let nested = nested
                    .as_object()
                    .context("nested legacy dependencies must be an object")?;
                if !nested.is_empty() {
                    pending.push((path, nested, depth + 1));
                }
            }
        }
    }
    Ok(result)
}

fn package_findings(
    report: &mut DependencyAdmission,
    packages: &BTreeMap<String, LockedPackage>,
    source: &str,
    workspace_links: &std::collections::BTreeSet<String>,
) -> Result<()> {
    for package in packages.values() {
        let mut add = |code: &str, detail: &str| {
            report.finding(DependencyFinding {
                code: code.into(),
                source: source.into(),
                package: package.name.clone(),
                installed_as: package.installed_as.clone(),
                package_path: Some(package.path.clone()),
                version: package.version.clone(),
                detail: detail.into(),
            })
        };
        if native_addon(&package.name) || native_addon(&package.installed_as) {
            add(
                "native_addon",
                "Known native-addon/build dependency requires explicit migration review",
            )?;
        }
        if package.install {
            add(
                "install_script",
                "Lockfile records install lifecycle code; review before checked execution",
            )?;
        }
        if package.unresolved {
            add(
                "unresolved_package",
                "Recorded installation has no complete version/target metadata",
            )?;
        }
        if package.linked && !workspace_links.contains(&package.path) {
            add(
                "local_link",
                "Local package link needs captured manifest assessment before checked execution",
            )?;
        }
    }
    Ok(())
}

/// Stop at the first recorded installation, even if its identity is wrong.
/// A workspace-private shadow must never be rescued by a matching hoisted pin.
fn nearest_package<'a>(
    packages: &'a BTreeMap<String, LockedPackage>,
    source: &str,
    installed_as: &str,
) -> Option<&'a LockedPackage> {
    let mut directory = source.strip_suffix("/package.json").unwrap_or("");
    loop {
        // Node skips an ancestor named node_modules instead of appending a
        // second node_modules component. Such a fictitious installation must
        // not shadow the real hoisted package during metadata admission.
        if directory.rsplit('/').next() != Some("node_modules") {
            let path = if directory.is_empty() {
                format!("node_modules/{installed_as}")
            } else {
                format!("{directory}/node_modules/{installed_as}")
            };
            if let Some(package) = packages.get(&path) {
                return Some(package);
            }
        }
        if directory.is_empty() {
            return None;
        }
        directory = directory.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
}

struct DeclarationAuthority<'a> {
    overrides: &'a declaration_selection::Overrides,
    bun_workspace_links: Option<&'a BTreeSet<String>>,
    file_links: &'a BTreeMap<String, String>,
    local_directories: &'a BTreeSet<String>,
}

fn declarations(
    report: &mut DependencyAdmission,
    manifest: &Value,
    packages: &BTreeMap<String, LockedPackage>,
    source: &str,
    count: &mut usize,
    deadline: Instant,
    authority: &DeclarationAuthority<'_>,
) -> Result<()> {
    let consumer = source.strip_suffix("/package.json").unwrap_or("");
    for edge in declaration_selection::select(
        manifest,
        !authority.local_directories.contains(consumer),
        deadline,
        count,
        MAX_PACKAGES,
    )? {
        let request = authority
            .overrides
            .apply_from(consumer, edge.installed_as, edge.request)?;
        let (declared_name, requirement) = if request == edge.request {
            (edge.package, edge.requirement)
        } else {
            alias(edge.installed_as, Some(request))?
        };
        let selected = nearest_package(packages, source, edge.installed_as);
        // Optionality belongs to the selected edge, not to the package name.
        // Present installations still need exact identity and range checks.
        if selected.is_none() && edge.optional {
            continue;
        }
        // Unsupported directory spellings retain the ordinary opaque-request
        // review finding. They never supply a path or a local-link grant.
        let file_target = crate::supply_chain::module_resolution_graph::npm_file_dependency_target(
            consumer, request,
        )
        .ok()
        .flatten();
        let bound_file = file_target.as_ref().is_some_and(|target| {
            selected.is_some_and(|package| {
                package.linked && authority.file_links.get(&package.path) == Some(target)
            })
        });
        // For a file: link npm installs under the declaration key, while
        // the independently bound target manifest owns the package identity.
        let actual = selected
            .filter(|_| bound_file)
            .map_or(declared_name, |package| package.name.as_str());
        // The prefix is authority, not just a range abbreviation. It cannot
        // select a registry namesake, arbitrary link, or unselected workspace.
        // npm paths keep their existing opaque-protocol refusal semantics.
        let workspace_range = authority
            .bun_workspace_links
            .and_then(|_| request.strip_prefix("workspace:"));
        let overridden_link =
            request != edge.request && selected.is_some_and(|package| package.linked);
        let represented = selected.is_some_and(|package| {
            package.name == actual
                && !package.unresolved
                && !overridden_link
                && if file_target.is_some() {
                    bound_file
                } else if workspace_range.is_some() {
                    package.linked
                        && authority
                            .bun_workspace_links
                            .is_some_and(|links| links.contains(&package.path))
                } else {
                    // Opaque requests cannot substitute a same-named local workspace.
                    !package.linked || !edge.request.contains([':', '/', '\\'])
                }
        });
        let native =
            native_addon(edge.package) || native_addon(actual) || native_addon(edge.installed_as);
        let locked_version = selected.and_then(|package| package.version.as_deref());
        let requirement = match workspace_range {
            // These shorthands select the bound local version, including
            // prereleases. They are NOT registry wildcards that omit prereleases.
            Some("*" | "^" | "~") => locked_version,
            Some(range) => Some(range),
            None if bound_file => locked_version,
            None => requirement,
        };
        let version_issue = if represented {
            if workspace_range == Some("") {
                Some((
                    "unverifiable_dependency_version",
                    "workspace: requires an explicit shorthand or supported version range",
                ))
            } else {
                graph::version_review(requirement, locked_version)
            }
        } else {
            None
        };
        let unresolved = if overridden_link {
            (
                "unsupported_npm_override_context",
                "A root registry override cannot certify replacement of a captured local workspace link; explicit review is required",
            )
        } else if workspace_range.is_some() {
            (
                "unresolved_workspace_dependency",
                "workspace: request requires the nearest installation to be an independently selected and manifest-bound workspace link",
            )
        } else {
            (
                "unresolved_declaration",
                "Declaration has no matching complete nearest lockfile identity; version satisfaction is not established",
            )
        };
        // Native-code risk and metadata validity are independent. Retain both
        // findings when applicable: proving an optional package absent cannot
        // resolve a stale version, opaque request or wrong dependency identity.
        let mut add = |code: &str, detail: &str| {
            report.finding(DependencyFinding {
                code: code.into(),
                source: format!("{source}#{}", edge.section),
                package: actual.into(),
                installed_as: edge.installed_as.into(),
                package_path: selected.map(|package| package.path.clone()),
                version: Some(request.into()),
                detail: detail.into(),
            })
        };
        if native {
            add(
                "native_addon",
                "Declared native-addon/build dependency requires explicit migration review",
            )?;
        }
        if !represented || version_issue.is_some() {
            let (code, detail) = version_issue.unwrap_or(unresolved);
            add(code, detail)?;
        }
    }
    Ok(())
}

/// Assess captured metadata without opening installed dependency contents.
/// A clean metadata report alone is not permission to execute an installation;
/// checked execution must use [`inspect_for_execution`] on its private capture.
pub fn inspect(project: &Path, deadline: Instant) -> Result<DependencyAdmission> {
    inspect_with_installation(project, deadline, false)
}

/// Inspect metadata AND the actual private staged installation before either
/// comparison runtime starts. This is not a reusable approval of a mutable
/// source tree, a sandbox, or registry-content authentication.
pub fn inspect_for_execution(project: &Path, deadline: Instant) -> Result<DependencyAdmission> {
    inspect_with_installation(project, deadline, true)
}

/// The topology and native migration gate share one override interpretation.
/// Original rules, including inactive and unused entries, remain separate from
/// resolved replacements so canonical topology evidence binds both decisions.
/// Construction accepts only already-captured metadata and never reopens paths.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CapturedRootOverrides {
    source: &'static str,
    raw_rules: BTreeMap<String, Value>,
    effective: declaration_selection::Overrides,
}

impl CapturedRootOverrides {
    pub(crate) fn replacement_from(
        &self,
        consumer: &str,
        installed_as: &str,
        request: &str,
    ) -> Result<Option<&str>> {
        self.effective
            .replacement_from(consumer, installed_as, request)
    }

    pub(crate) fn validate_selected_pin(
        &self,
        consumer: &str,
        installed_as: &str,
        request: &str,
        selected_name: Option<&str>,
        selected_version: Option<&str>,
        linked: bool,
    ) -> Result<()> {
        let Some(replacement) = self.replacement_from(consumer, installed_as, request)? else {
            return Ok(());
        };
        ensure!(
            !linked || replacement == request,
            "root registry override cannot replace a captured workspace link"
        );
        let expected = alias(installed_as, Some(replacement))?;
        let actual = alias(
            selected_name.context("overridden pin has no package identity")?,
            selected_version,
        )?;
        ensure!(
            expected.0 == actual.0,
            "root override selects {:?}, but the captured pin names {:?}",
            expected.0,
            actual.0
        );
        if let Some((code, detail)) = graph::version_review(expected.1, actual.1) {
            bail!("overridden captured pin: {code}: {detail}");
        }
        Ok(())
    }
}

/// Reuse root precedence, $references, EOVERRIDE and exclusion-context review
/// for metadata-only trust queries. This does not inspect installed contents.
pub(crate) fn capture_topology_overrides(
    manifests: &BTreeMap<String, Value>,
    lock: Option<&Value>,
    bun: bool,
    deadline: Instant,
) -> Result<Option<CapturedRootOverrides>> {
    time_remaining(deadline)?;
    let root = manifests
        .get("")
        .context("override authority requires a captured root manifest")?;
    let mut report = DependencyAdmission {
        schema_version: "franken-node/native-dependency-admission/v1".into(),
        scope: SCOPE.into(),
        packages_scanned: 0,
        manifests_scanned: manifests.len(),
        inputs: Vec::new(),
        findings: Vec::new(),
        installation_checked: false,
        installed_packages_scanned: 0,
        omitted_optional_dependencies: Vec::new(),
    };
    let mut effective = if bun {
        declaration_selection::Overrides::capture_bun(
            root.as_object()
                .context("Bun root manifest must be an object")?,
            lock.and_then(Value::as_object)
                .context("Bun override authority requires its captured lock")?,
            deadline,
        )?
    } else {
        declaration_selection::Overrides::capture(root, &mut report, deadline)?
    };
    if let Some(finding) = report.findings.first() {
        bail!(
            "captured root overrides require review: {}: {}",
            finding.code,
            finding.detail
        );
    }
    // No active replacements means no context exclusions to prove. Retain raw
    // no-op rules in the hash below without repeating a complete lock walk.
    if !effective.is_empty() {
        for (directory, manifest) in manifests {
            time_remaining(deadline)?;
            if !directory.is_empty() {
                effective.review_workspace(manifest, directory, &mut report)?;
            }
        }
        if let Some(lock) = lock {
            let mut count = 0_usize;
            if let Some(packages) = lock.get("packages") {
                let packages = packages
                    .as_object()
                    .context("override lock packages must be an object")?;
                ensure!(
                    packages.len() <= MAX_PACKAGES + 1,
                    "override context package count exceeds limit"
                );
                for (path, record) in packages {
                    time_remaining(deadline)?;
                    if !path.is_empty() {
                        effective.review_context(
                            record
                                .as_object()
                                .context("invalid override package context")?,
                            "captured-lockfile",
                            Some(path),
                            &mut report,
                        )?;
                    }
                }
            } else {
                let mut pending = vec![(lock, 0_usize)];
                while let Some((parent, depth)) = pending.pop() {
                    time_remaining(deadline)?;
                    ensure!(
                        depth <= MAX_DEPTH,
                        "legacy override context nesting exceeds limit"
                    );
                    if let Some(children) = parent.get("dependencies") {
                        for record in children
                            .as_object()
                            .context("legacy override dependencies must be an object")?
                            .values()
                        {
                            time_remaining(deadline)?;
                            count += 1;
                            ensure!(
                                count <= MAX_PACKAGES,
                                "override context package count exceeds limit"
                            );
                            effective.review_context(
                                record
                                    .as_object()
                                    .context("invalid legacy override context")?,
                                "captured-lockfile",
                                None,
                                &mut report,
                            )?;
                            pending.push((record, depth + 1));
                        }
                    }
                }
            }
        }
    }
    if let Some(finding) = report.findings.first() {
        bail!(
            "captured root overrides require review: {}: {}",
            finding.code,
            finding.detail
        );
    }
    if effective.has_contextual_rules() {
        let packages = match lock {
            None => BTreeMap::new(),
            Some(lock) => match lock.get("lockfileVersion").and_then(Value::as_u64) {
                Some(1) => legacy(lock, deadline)?,
                Some(2 | 3) => modern(lock, deadline)?,
                _ => bail!("unsupported npm override lockfileVersion"),
            },
        };
        effective.bind_contexts(manifests, lock, &packages, deadline)?;
    }
    let (source, raw) = if bun && root.get("overrides").is_none() {
        ("package.json#resolutions", root.get("resolutions"))
    } else {
        ("package.json#overrides", root.get("overrides"))
    };
    let mut raw_rules = BTreeMap::new();
    if let Some(raw) = raw {
        for (key, value) in raw
            .as_object()
            .context("root override rules must be an object")?
        {
            time_remaining(deadline)?;
            raw_rules.insert(key.clone(), value.clone());
        }
    }
    time_remaining(deadline)?;
    Ok((!raw_rules.is_empty()).then_some(CapturedRootOverrides {
        source,
        raw_rules,
        effective,
    }))
}

/// Project a captured Bun lock into the shared installation graph used by
/// runtime trust admission. The caller owns the bounded, descriptor-relative
/// capture of these manifests; this function never reopens the project.
/// Bind every raw workspace declaration before expanding catalog references,
/// so a stale lock cannot redirect aliases or hide a dependency from trust.
pub(crate) fn project_bun_lock_for_topology(
    bytes: &[u8],
    manifests: &mut BTreeMap<String, Value>,
    deadline: Instant,
) -> Result<Value> {
    for manifest in manifests.values_mut() {
        bun::expand_optional_peers(manifest, deadline)?;
    }
    let root = manifests
        .get("")
        .context("Bun topology requires a captured root manifest")?;
    let (lock, catalogs) = bun::project_lock(bun::parse(bytes, deadline)?, root, deadline)?;
    let records = lock
        .get("packages")
        .and_then(Value::as_object)
        .context("Bun projected installation records missing")?;
    let workspace_count = records
        .keys()
        .filter(|path| !path.split('/').any(|part| part == "node_modules"))
        .count();
    ensure!(
        workspace_count == manifests.len(),
        "Bun lock workspaces differ from the captured project selection"
    );
    for (path, manifest) in manifests.iter() {
        time_remaining(deadline)?;
        let recorded = records
            .get(path)
            .context("Bun lock is missing a captured workspace manifest")?;
        if !path.is_empty() {
            ensure!(
                manifest.get("workspaces").is_none(),
                "nested Bun workspace configuration requires separate assessment"
            );
            ensure!(
                manifest.get("name") == recorded.get("name")
                    && manifest.get("version") == recorded.get("version"),
                "Bun workspace identity differs from its captured manifest"
            );
        }
        ensure!(
            workspaces::dependency_metadata_matches(manifest, recorded),
            "Bun workspace dependencies differ from their captured manifest"
        );
    }
    catalogs.expand(manifests, deadline)?;
    Ok(lock)
}

fn inspect_with_installation(
    project: &Path,
    deadline: Instant,
    check_installation: bool,
) -> Result<DependencyAdmission> {
    let mut capture = Capture::new(project, deadline)?;
    let mut manifest = capture
        .read("package.json", MAX_MANIFEST_BYTES)?
        .context("dependency admission requires package.json")?;
    capture.refuse_binary_bun_lock("bun.lockb")?;
    capture.refuse_unsupported_dependency_authorities("")?;
    // Match the documented npm <=11 authority contract used by the runtime
    // topology: shrinkwrap wins, and the ignored package-lock is not parsed,
    // inventoried or merged. Only absence permits fallback; malformed,
    // unreadable or unsupported selected metadata still fails closed.
    let (npm_source, npm_lock) = match capture.read("npm-shrinkwrap.json", MAX_LOCK_BYTES)? {
        Some(lock) => ("npm-shrinkwrap.json", Some(lock)),
        None => (
            "package-lock.json",
            capture.read("package-lock.json", MAX_LOCK_BYTES)?,
        ),
    };
    let bun_lock = capture.read("bun.lock", MAX_LOCK_BYTES)?;
    ensure!(
        bun_lock.is_none() || npm_lock.is_none(),
        "Bun and npm lockfiles are both present; select one dependency authority before checked execution"
    );
    let (source, lock, catalogs) = if let Some(bun_lock) = bun_lock {
        bun::expand_optional_peers(&mut manifest, deadline)?;
        let (projection, catalogs) = bun::project_lock(bun_lock, &manifest, deadline)?;
        ("bun.lock", Some(projection), Some(catalogs))
    } else {
        (npm_source, npm_lock, None)
    };
    let packages = match &lock {
        None => BTreeMap::new(),
        Some(lock) => match lock.get("lockfileVersion").and_then(Value::as_u64) {
            Some(1) => legacy(lock, deadline)?,
            Some(2 | 3) => modern(lock, deadline)?,
            _ => bail!("unsupported or missing npm lockfileVersion; expected 1, 2 or 3"),
        },
    };
    let mut manifests = match &catalogs {
        Some(catalogs) => {
            let mut manifests = catalogs.capture_workspaces(&mut capture, manifest)?;
            for (directory, manifest) in &mut manifests {
                if !directory.is_empty() {
                    bun::expand_optional_peers(manifest, deadline)?;
                }
            }
            manifests
        }
        None => workspaces::capture(&mut capture, manifest, WorkspaceSelectionMode::Npm)?,
    };
    let local = if source == "bun.lock" {
        workspaces::LocalDependencies::default()
    } else {
        workspaces::capture_file_dependencies(
            &mut capture,
            &mut manifests,
            lock.as_ref(),
            &packages,
        )?
    };
    for directory in manifests.keys().filter(|directory| !directory.is_empty()) {
        capture.refuse_unsupported_dependency_authorities(directory)?;
    }
    let mut report = DependencyAdmission {
        schema_version: "franken-node/native-dependency-admission/v1".into(),
        scope: SCOPE.into(),
        packages_scanned: packages.len(),
        manifests_scanned: manifests.len(),
        inputs: Vec::new(),
        findings: Vec::new(),
        installation_checked: false,
        installed_packages_scanned: 0,
        omitted_optional_dependencies: Vec::new(),
    };
    let workspace_links = workspaces::bind_links(
        &mut capture,
        &manifests,
        lock.as_ref(),
        &packages,
        &local,
        &mut report,
    )?;
    if let Some(catalogs) = &catalogs {
        // Match raw workspace declarations BEFORE expanding the private
        // project projection. Capture still pins original manifest bytes;
        // published registry manifests never inherit these root definitions.
        catalogs.expand(&mut manifests, deadline)?;
    }
    // Root authority is immutable and independent of installed/workspace
    // overrides. Each package manager retains its own selection contract.
    let mut overrides = if source == "bun.lock" {
        declaration_selection::Overrides::capture_bun(
            manifests
                .get("")
                .and_then(Value::as_object)
                .context("captured root manifest missing")?,
            lock.as_ref()
                .and_then(Value::as_object)
                .context("captured Bun lock projection missing")?,
            deadline,
        )?
    } else {
        declaration_selection::Overrides::capture(
            manifests
                .get("")
                .context("captured root manifest missing")?,
            &mut report,
            deadline,
        )?
    };
    overrides.bind_contexts(&manifests, lock.as_ref(), &packages, deadline)?;
    package_findings(&mut report, &packages, source, &workspace_links)?;
    graph::inspect(
        lock.as_ref(),
        &packages,
        source,
        &overrides,
        &mut report,
        deadline,
    )?;
    let mut declared = 0;
    let manager = if catalogs.is_some() {
        WorkspaceSelectionMode::Bun
    } else {
        WorkspaceSelectionMode::Npm
    };
    let authority = DeclarationAuthority {
        overrides: &overrides,
        bun_workspace_links: (source == "bun.lock").then_some(&workspace_links),
        file_links: &local.links,
        local_directories: &local.directories,
    };
    for (directory, manifest) in &manifests {
        let source = workspaces::manifest_path(directory);
        if !directory.is_empty() {
            overrides.review_workspace(manifest, directory, &mut report)?;
        }
        declarations(
            &mut report,
            manifest,
            &packages,
            &source,
            &mut declared,
            deadline,
            &authority,
        )?;
        workspaces::manifest_findings(
            &mut report,
            manifest,
            &source,
            directory.is_empty().then_some(manager),
        )?;
        if !directory.is_empty() {
            capture.refuse_binary_bun_lock(&format!("{directory}/bun.lockb"))?;
            let path = format!("{directory}/bun.lock");
            if capture.read(&path, MAX_LOCK_BYTES)?.is_some() {
                report.finding(DependencyFinding {
                    code: "workspace_lockfile".into(), source: path,
                    package: manifest.get("name").and_then(Value::as_str).unwrap_or_default().into(),
                    installed_as: String::new(), package_path: Some(directory.clone()),
                    version: manifest.get("version").and_then(Value::as_str).map(str::to_owned),
                    detail: "Workspace has an independent Bun lockfile; assess it separately instead of mixing lock authorities".into(),
                })?;
            }
        }
    }
    if check_installation {
        // Metadata remains complete and conservative. Only exact native/build
        // findings on physically absent optional npm pins can proceed to the
        // complete installed gate, which independently checks required edges.
        let pending =
            omissions::Pending::capture(&capture, &packages, lock.as_ref(), source, &report)?;
        if report.requires_review() && pending.is_none() {
            report.scope.push_str(
                "; installed tree not inspected because metadata already requires review",
            );
        } else {
            installed::inspect(
                &mut capture,
                &packages,
                &manifests,
                lock.as_ref(),
                &overrides,
                &local.directories,
                &mut report,
            )?;
            if let Some(pending) = pending {
                pending.complete(&capture, &mut report)?;
            }
        }
    }
    if source == "bun.lock" {
        report.scope = report.scope.replacen("captured npm metadata",
            "captured Bun v1/v2 text-lock metadata (hoisted registry and manifest-bound workspace subset)", 1);
    }
    if catalogs.as_ref().is_some_and(bun::Catalogs::has_entries) {
        report.scope.push_str(
            "; project catalog references resolved from matching captured root/lock definitions",
        );
    }
    if !local.links.is_empty() {
        report.scope.push_str(
            "; project-contained npm file: directory links matched to captured manifests, exact locked targets and runtime dependency routes",
        );
    }
    if !overrides.is_empty() {
        report.scope.push_str(if source == "bun.lock" {
            "; captured root scalar Bun overrides/resolutions applied; contextual and source-replacement override rules require explicit review"
        } else if overrides.has_contextual_rules() {
            "; captured root and ancestor-scoped npm overrides applied along logical dependency edges (including hoisted registry aliases); version-qualified selectors use original dependency ranges; incomparable shared contexts, overlapping sibling selectors and nonregistry replacements require explicit review"
        } else {
            "; captured root scalar npm overrides applied (including explicit registry aliases); version-qualified selectors use original dependency ranges; overlapping and nonregistry source-replacement override rules require explicit review"
        });
    }
    time_remaining(deadline)?;
    report.inputs = capture.inputs.into_values().collect();
    report.findings.sort_by(|left, right| {
        (&left.source, &left.package_path, &left.package, &left.code).cmp(&(
            &right.source,
            &right.package_path,
            &right.package,
            &right.code,
        ))
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }
    fn fixture(package: Value, lock: Option<Value>) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("package.json"),
            serde_json::to_vec(&package).unwrap(),
        )
        .unwrap();
        if let Some(lock) = lock {
            fs::write(
                root.path().join("package-lock.json"),
                serde_json::to_vec(&lock).unwrap(),
            )
            .unwrap();
        }
        root
    }
    fn modern_fixture(packages: Value) -> Value {
        json!({"lockfileVersion":3,"packages":packages})
    }
    fn codes(report: &DependencyAdmission) -> Vec<&str> {
        report
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect()
    }

    #[test]
    fn empty_project_has_no_dependency_review_but_makes_no_compatibility_claim() {
        let root = fixture(json!({}), None);
        let report = inspect(root.path(), deadline()).unwrap();
        assert!(!report.requires_review());
        assert_eq!(report.packages_scanned, 0);
        assert_eq!(report.manifests_scanned, 1);
        assert!(
            report
                .scope
                .contains("not installed-content authentication")
        );
        assert_eq!(report.inputs[0].path, "package.json");
    }

    #[test]
    fn complete_ordinary_lock_identity_is_admitted_without_executing_a_package_manager() {
        let root = fixture(
            json!({"dependencies":{"ordinary":"^1"}}),
            Some(modern_fixture(json!({
                "":{}, "node_modules/ordinary":{"version":"1.2.3"}
            }))),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert!(!report.requires_review(), "{report:#?}");
        assert_eq!(report.packages_scanned, 1);
        assert_eq!(report.inputs.len(), 2);
        assert!(!root.path().join("node_modules").exists());
    }

    #[test]
    fn shrinkwrap_authority_binds_installed_identity_for_all_supported_lock_versions() {
        for version in [1, 2, 3] {
            let root = fixture(
                json!({"dependencies":{"ordinary":"^2"}}),
                Some(modern_fixture(json!({
                    "node_modules/ordinary":{"version":"1.0.0","hasInstallScript":true},
                    "node_modules/sharp":{"version":"0.33.0"}
                }))),
            );
            let selected = if version == 1 {
                json!({"lockfileVersion":1,"dependencies":{"ordinary":{"version":"2.3.4"}}})
            } else {
                json!({"lockfileVersion":version,"packages":{"node_modules/ordinary":{"version":"2.3.4"}}})
            };
            let bytes = serde_json::to_vec(&selected).unwrap();
            fs::write(root.path().join("npm-shrinkwrap.json"), &bytes).unwrap();
            fs::create_dir_all(root.path().join("node_modules/ordinary")).unwrap();
            fs::write(
                root.path().join("node_modules/ordinary/package.json"),
                r#"{"name":"ordinary","version":"2.3.4"}"#,
            )
            .unwrap();
            fs::write(
                root.path().join("node_modules/ordinary/index.js"),
                "throw Error('admission must not execute package code');",
            )
            .unwrap();

            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(!report.requires_review(), "v{version}: {report:?}");
            assert!(report.installation_checked);
            assert_eq!(report.packages_scanned, 1);
            assert_eq!(report.installed_packages_scanned, 1);
            assert!(
                !report
                    .inputs
                    .iter()
                    .any(|input| input.path == "package-lock.json")
            );
            let input = report
                .inputs
                .iter()
                .find(|input| input.path == "npm-shrinkwrap.json")
                .unwrap();
            assert_eq!(input.bytes, bytes.len());
            assert_eq!(input.sha256, hex::encode(Sha256::digest(&bytes)));

            // The ignored tree can be stale or malformed without changing
            // either the selected installation or its captured evidence.
            fs::write(root.path().join("package-lock.json"), b"not JSON\0\xff").unwrap();
            assert_eq!(
                report,
                inspect_for_execution(root.path(), deadline()).unwrap()
            );

            fs::write(
                root.path().join("node_modules/ordinary/package.json"),
                r#"{"name":"ordinary","version":"1.0.0"}"#,
            )
            .unwrap();
            let stale = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(
                stale
                    .findings
                    .iter()
                    .any(|finding| finding.code == "installed_identity_mismatch")
            );
        }
    }

    #[test]
    fn selected_shrinkwrap_findings_cannot_be_hidden_by_a_clean_package_lock() {
        let root = fixture(json!({}), Some(modern_fixture(json!({}))));
        fs::write(
            root.path().join("npm-shrinkwrap.json"),
            serde_json::to_vec(&modern_fixture(json!({
                "node_modules/sharp":{"version":"0.33.0","hasInstallScript":true}
            })))
            .unwrap(),
        )
        .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert_eq!(codes(&report), ["install_script", "native_addon"]);
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.source == "npm-shrinkwrap.json")
        );
        assert!(!report.installation_checked);
        assert_eq!(report.packages_scanned, 1);
    }

    #[test]
    fn selected_shrinkwrap_failures_never_fall_back_to_a_valid_package_lock() {
        for (selected, expected) in [
            ("not JSON", "invalid dependency JSON in npm-shrinkwrap.json"),
            (
                "[]",
                "npm-shrinkwrap.json: dependency metadata must be an object",
            ),
            (
                r#"{"lockfileVersion":3,"packages":{},"packages":{}}"#,
                "invalid dependency JSON in npm-shrinkwrap.json",
            ),
            (
                r#"{"lockfileVersion":99}"#,
                "unsupported or missing npm lockfileVersion",
            ),
            (
                r#"{"lockfileVersion":3,"packages":[]}"#,
                "modern npm lockfile requires a packages object",
            ),
        ] {
            let root = fixture(json!({}), Some(modern_fixture(json!({}))));
            fs::write(root.path().join("npm-shrinkwrap.json"), selected).unwrap();
            let error = inspect_for_execution(root.path(), deadline()).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "{selected}: {error:#}"
            );
        }
        let root = fixture(json!({}), Some(modern_fixture(json!({}))));
        std::os::unix::fs::symlink("package-lock.json", root.path().join("npm-shrinkwrap.json"))
            .unwrap();
        let error = inspect_for_execution(root.path(), deadline()).unwrap_err();
        assert!(format!("{error:#}").contains("cannot capture npm-shrinkwrap.json"));
        let root = fixture(json!({}), Some(modern_fixture(json!({}))));
        fs::create_dir(root.path().join("npm-shrinkwrap.json")).unwrap();
        let error = inspect_for_execution(root.path(), deadline()).unwrap_err();
        assert!(
            format!("{error:#}")
                .contains("npm-shrinkwrap.json: expected a bounded regular metadata file")
        );
    }

    #[test]
    fn npm_lock_precedence_does_not_choose_between_npm_and_bun_authorities() {
        for name in ["npm-shrinkwrap.json", "package-lock.json"] {
            let root = fixture(json!({}), None);
            fs::write(
                root.path().join(name),
                serde_json::to_vec(&modern_fixture(json!({}))).unwrap(),
            )
            .unwrap();
            fs::write(
                root.path().join("bun.lock"),
                r#"{"lockfileVersion":2,"workspaces":{"":{}},"packages":{}}"#,
            )
            .unwrap();
            let error = inspect_for_execution(root.path(), deadline()).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Bun and npm lockfiles are both present")
            );
        }
    }

    #[test]
    fn nested_native_addons_keep_each_location_and_version() {
        let root = fixture(
            json!({}),
            Some(modern_fixture(json!({
                "node_modules/ordinary":{"version":"1.0.0"},
                "node_modules/ordinary/node_modules/sharp":{"version":"0.32.0","optional":true},
                "node_modules/sharp":{"version":"0.33.0","dev":true}
            }))),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(report.packages_scanned, 3);
        assert_eq!(codes(&report), ["native_addon", "native_addon"]);
        assert_eq!(
            report.findings[0].package_path.as_deref(),
            Some("node_modules/ordinary/node_modules/sharp")
        );
        assert_eq!(report.findings[0].version.as_deref(), Some("0.32.0"));
        assert_eq!(report.findings[1].version.as_deref(), Some("0.33.0"));
    }

    #[test]
    fn npm_v2_uses_packages_not_its_legacy_projection() {
        let root = fixture(
            json!({}),
            Some(json!({"lockfileVersion":2,
                "packages":{"node_modules/ordinary":{"version":"1.0.0"}},
                "dependencies":{"sharp":{"version":"0.32.0"}}
            })),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(report.packages_scanned, 1);
        assert!(!report.requires_review());
    }

    #[test]
    fn legacy_tree_preserves_transitive_alias_identity() {
        let root = fixture(
            json!({}),
            Some(json!({"lockfileVersion":1,"dependencies":{
                "outer":{"version":"1.0.0","dependencies":{
                    "image":{"version":"npm:sharp@0.32.0"}
                }}
            }})),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(report.packages_scanned, 2);
        assert_eq!(codes(&report), ["native_addon"]);
        assert_eq!(report.findings[0].package, "sharp");
        assert_eq!(report.findings[0].installed_as, "image");
        assert_eq!(report.findings[0].version.as_deref(), Some("0.32.0"));
    }

    #[test]
    fn install_lifecycle_is_review_not_an_invented_native_addon() {
        let root = fixture(
            json!({}),
            Some(modern_fixture(json!({
                "node_modules/ordinary":{"version":"1.0.0","hasInstallScript":true}
            }))),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(codes(&report), ["install_script"]);
    }

    #[test]
    fn root_lifecycle_findings_follow_the_selected_package_manager() {
        let package = json!({"name":"root","scripts":{
            "preinstall":"node build.cjs", "install":"node build.cjs",
            "postinstall":"node build.cjs", "prepare":"node build.cjs",
            "preprepare":"node build.cjs", "postprepare":"node build.cjs",
            "prepublish":"node build.cjs", "prepublishOnly":"node pack.cjs",
            "prepack":"node pack.cjs", "build":"node build.cjs"
        }});
        for bun in [false, true] {
            let root = fixture(package.clone(), None);
            if bun {
                fs::write(
                    root.path().join("bun.lock"),
                    r#"{"lockfileVersion":1,"workspaces":{"":{"name":"root"}},"packages":{}}"#,
                )
                .unwrap();
            }
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            let hooks: BTreeSet<_> = report
                .findings
                .iter()
                .map(|finding| {
                    assert_eq!(finding.code, "install_script");
                    finding
                        .source
                        .strip_prefix("package.json#scripts.")
                        .unwrap()
                })
                .collect();
            let mut expected = BTreeSet::from([
                "preinstall",
                "install",
                "postinstall",
                "preprepare",
                "prepare",
                "postprepare",
            ]);
            if !bun {
                expected.insert("prepublish");
            }
            assert_eq!(hooks, expected);
            assert!(!report.installation_checked);
        }
    }

    #[test]
    fn installed_dependency_does_not_inherit_root_only_lifecycle() {
        let root = fixture(
            json!({"name":"root","dependencies":{"ordinary":"1.0.0"}}),
            Some(modern_fixture(json!({
                "":{"dependencies":{"ordinary":"1.0.0"}},
                "node_modules/ordinary":{"version":"1.0.0"}
            }))),
        );
        let installed = root.path().join("node_modules/ordinary");
        fs::create_dir_all(&installed).unwrap();
        let manifest = json!({
            "name":"ordinary", "version":"1.0.0",
            "scripts":{
                "preprepare":"node pack.cjs",
                "postprepare":"node pack.cjs",
                "prepublish":"node pack.cjs"
            }
        });
        fs::write(
            installed.join("package.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(
            report.installation_checked && !report.requires_review(),
            "{report:#?}"
        );
    }

    #[test]
    fn declaration_alias_cannot_hide_behind_stale_lock_identity() {
        let root = fixture(
            json!({"dependencies":{"image":"npm:sharp@^0.33"}}),
            Some(modern_fixture(json!({
                "node_modules/image":{"name":"ordinary","version":"1.0.0"}
            }))),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(codes(&report), ["native_addon", "unresolved_declaration"]);
        assert_eq!(report.findings[0].package, "sharp");
        assert_eq!(report.findings[0].source, "package.json#dependencies");
    }

    #[test]
    fn aliases_support_scopes_and_unspecified_versions_without_guessing_pins() {
        assert_eq!(alias("alias", Some("npm:sharp")).unwrap(), ("sharp", None));
        assert_eq!(
            alias("alias", Some("npm:@scope/name")).unwrap(),
            ("@scope/name", None)
        );
        assert_eq!(
            alias("alias", Some("npm:@scope/name@^2")).unwrap(),
            ("@scope/name", Some("^2"))
        );
        for bad in [
            "npm:",
            "npm:@scope",
            "npm:sharp@",
            "npm:foo/bar@1",
            "npm:foo@@1",
        ] {
            assert!(alias("alias", Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_dependency_section_is_reviewed_even_without_a_lock() {
        for section in SECTIONS {
            let mut package = Map::new();
            package.insert((*section).into(), json!({"ordinary":"^1"}));
            let root = fixture(Value::Object(package), None);
            let report = inspect(root.path(), deadline()).unwrap();
            if *section == "optionalDependencies" {
                assert!(!report.requires_review());
            } else {
                assert_eq!(codes(&report), ["unresolved_declaration"]);
                assert_eq!(report.findings[0].source, format!("package.json#{section}"));
            }
        }
    }

    #[test]
    fn local_links_never_follow_external_filesystem_targets() {
        let root = fixture(
            json!({}),
            Some(modern_fixture(json!({
                "node_modules/local":{"link":true,"resolved":"packages/local"},
                "packages/local":{"name":"local","version":"1.0.0","hasInstallScript":true}
            }))),
        );
        let report = inspect(root.path(), deadline()).unwrap();
        assert_eq!(codes(&report), ["install_script", "local_link"]);
        assert!(!root.path().join("packages").exists());
        for target in [
            "../outside",
            "/outside",
            "node_modules/../outside",
            "C:/outside",
        ] {
            fs::write(
                root.path().join("package-lock.json"),
                serde_json::to_vec(&modern_fixture(json!({
                    "node_modules/local":{"link":true,"resolved":target}
                })))
                .unwrap(),
            )
            .unwrap();
            assert!(inspect(root.path(), deadline()).is_err(), "{target}");
        }
    }

    #[test]
    fn malformed_metadata_never_returns_a_clean_report() {
        for lock in [
            json!({}),
            json!({"lockfileVersion":true}),
            json!({"lockfileVersion":4}),
            json!({"lockfileVersion":3,"packages":[]}),
            modern_fixture(json!({"../escape":{}})),
            modern_fixture(json!({"node_modules/a":{"version":"1","hasInstallScript":1}})),
            json!({"lockfileVersion":1,"dependencies":{"a":{"version":"1","dependencies":null}}}),
        ] {
            let root = fixture(json!({}), Some(lock));
            assert!(inspect(root.path(), deadline()).is_err());
        }
    }

    #[test]
    fn duplicate_keys_and_escaped_aliases_are_refused_recursively() {
        for source in [
            r#"{"dependencies":{"a":"1","a":"2"}}"#,
            r#"{"dependencies":{"a":"1","\u0061":"2"}}"#,
            r#"{"metadata":[{"x":1,"x":2}]}"#,
            r#"{} {}"#,
        ] {
            assert!(
                parse_unique(source.as_bytes(), deadline()).is_err(),
                "{source}"
            );
        }
        let value =
            parse_unique(br#"{"n":18446744073709551615,"custom":1.25}"#, deadline()).unwrap();
        assert_eq!(value["n"].as_u64(), Some(u64::MAX));
    }

    #[test]
    fn deadlines_json_depth_and_byte_limits_fail_without_partial_success() {
        let root = fixture(json!({}), None);
        assert!(inspect(root.path(), Instant::now()).is_err());
        let deep = format!(
            "{}0{}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(parse_unique(deep.as_bytes(), deadline()).is_err());
        fs::write(
            root.path().join("package.json"),
            vec![b' '; MAX_MANIFEST_BYTES + 1],
        )
        .unwrap();
        assert!(inspect(root.path(), deadline()).is_err());
    }

    #[test]
    fn metadata_capture_refuses_symlinks_and_nonregular_files() {
        use std::os::unix::fs::symlink;
        let root = fixture(json!({}), None);
        let target = root.path().join("actual-lock");
        fs::write(&target, r#"{"lockfileVersion":3,"packages":{}}"#).unwrap();
        symlink(&target, root.path().join("package-lock.json")).unwrap();
        assert!(inspect(root.path(), deadline()).is_err());
        let other = fixture(json!({}), None);
        fs::create_dir(other.path().join("package-lock.json")).unwrap();
        assert!(inspect(other.path(), deadline()).is_err());
    }

    #[test]
    fn utf8_names_never_panic_and_output_is_deterministic() {
        assert_eq!(name("π").unwrap(), "π");
        let root = fixture(json!({"dependencies":{"π":"1"}}), None);
        let first = inspect(root.path(), deadline()).unwrap();
        assert_eq!(first, inspect(root.path(), deadline()).unwrap());
        let bytes = fs::read(root.path().join("package.json")).unwrap();
        assert_eq!(first.inputs[0].sha256, hex::encode(Sha256::digest(&bytes)));
        assert_eq!(
            first,
            serde_json::from_value::<DependencyAdmission>(serde_json::to_value(&first).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn findings_limit_is_a_failure_not_a_truncated_approval() {
        let packages: Map<_, _> = (0..MAX_FINDINGS + 1)
            .map(|index| {
                (
                    format!("node_modules/package-{index}"),
                    json!({"version":"1.0.0","hasInstallScript":true}),
                )
            })
            .collect();
        let root = fixture(json!({}), Some(modern_fixture(Value::Object(packages))));
        assert!(
            inspect(root.path(), deadline())
                .unwrap_err()
                .to_string()
                .contains("complete-report limit")
        );
    }

    fn bun_workspace_fixture(request: &str, version: &str) -> tempfile::TempDir {
        let manifest = json!({"workspaces":["packages/*"],"dependencies":{"@local/dep":request}});
        let member = json!({"name":"@local/dep","version":version});
        let lock = json!({"lockfileVersion":2,"configVersion":0,
            "workspaces":{"":{"dependencies":{"@local/dep":request}},"packages/dep":member},
            "packages":{"@local/dep":["@local/dep@workspace:packages/dep"]}});
        let root = fixture(manifest, None);
        fs::write(
            root.path().join("bun.lock"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        fs::create_dir_all(root.path().join("packages/dep")).unwrap();
        fs::write(
            root.path().join("packages/dep/package.json"),
            serde_json::to_vec(&lock["workspaces"]["packages/dep"]).unwrap(),
        )
        .unwrap();
        fs::write(
            root.path().join("packages/dep/index.js"),
            "throw Error('must not execute');",
        )
        .unwrap();
        fs::create_dir_all(root.path().join("node_modules/@local")).unwrap();
        std::os::unix::fs::symlink(
            "../../packages/dep",
            root.path().join("node_modules/@local/dep"),
        )
        .unwrap();
        root
    }

    #[test]
    fn bun_workspace_protocol_shorthands_and_ranges_reach_staged_admission() {
        for request in [
            "workspace:*",
            "workspace:^",
            "workspace:~",
            "workspace:1.2.3",
            "workspace:^1.2",
            "workspace:~1.2.0",
            "workspace:>=1.2.0 <2",
        ] {
            let root = bun_workspace_fixture(request, "1.2.3");
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(!report.requires_review(), "{request}: {report:?}");
            assert!(report.installation_checked);
            assert_eq!(report.installed_packages_scanned, 1);
            assert!(report.scope.contains("manifest-bound workspace"));
            assert_eq!(
                report,
                inspect_for_execution(root.path(), deadline()).unwrap()
            );
        }
        for request in ["workspace:*", "workspace:^", "workspace:~"] {
            let root = bun_workspace_fixture(request, "1.2.3-beta.1+local");
            assert!(
                !inspect_for_execution(root.path(), deadline())
                    .unwrap()
                    .requires_review(),
                "{request}"
            );
        }
    }

    #[test]
    fn bun_workspace_explicit_range_mismatches_and_opaque_suffixes_require_review() {
        for (request, expected) in [
            ("workspace:^2", "dependency_version_mismatch"),
            ("workspace:<1", "dependency_version_mismatch"),
            ("workspace:", "unverifiable_dependency_version"),
            ("workspace:../dep", "unverifiable_dependency_version"),
            ("workspace:npm:other@1", "unverifiable_dependency_version"),
            ("workspace:latest", "unverifiable_dependency_version"),
        ] {
            let root = bun_workspace_fixture(request, "1.2.3");
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.code == expected
                        && finding.source == "package.json#dependencies"),
                "{request}: {report:?}"
            );
            assert!(!report.installation_checked);
        }
    }

    #[test]
    fn bun_workspace_protocol_never_selects_a_registry_namesake_or_unbound_link() {
        let manifest = json!({"dependencies":{"dep":"workspace:*"}});
        let root = fixture(manifest.clone(), None);
        let lock = json!({"lockfileVersion":2,"workspaces":{"":manifest},
            "packages":{"dep":["dep@1.2.3","",{},""]}});
        fs::write(
            root.path().join("bun.lock"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        let report = inspect(root.path(), deadline()).unwrap();
        assert!(codes(&report).contains(&"unresolved_workspace_dependency"));

        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        fs::write(
            root.path().join("packages/dep/package.json"),
            r#"{"name":"@local/dep","version":"2.0.0"}"#,
        )
        .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(codes(&report).contains(&"workspace_review"));
        assert!(codes(&report).contains(&"unresolved_workspace_dependency"));
        assert!(!report.installation_checked);
    }

    #[test]
    fn npm_lock_cannot_opt_into_bun_workspace_protocol_admission() {
        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        let lock =
            bun::parse(&fs::read(root.path().join("bun.lock")).unwrap(), deadline()).unwrap();
        let manifest: Value =
            serde_json::from_slice(&fs::read(root.path().join("package.json")).unwrap()).unwrap();
        let (projected, _) = bun::project_lock(lock, &manifest, deadline()).unwrap();
        fs::rename(
            root.path().join("bun.lock"),
            root.path().join("retained-bun-lock.txt"),
        )
        .unwrap();
        fs::write(
            root.path().join("package-lock.json"),
            serde_json::to_vec(&projected).unwrap(),
        )
        .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(report.requires_review());
        assert!(codes(&report).contains(&"unresolved_declaration"));
        assert!(!report.installation_checked);
    }

    #[test]
    fn workspace_protocol_cycles_are_checked_from_real_project_manifests() {
        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        let peer =
            json!({"name":"peer","version":"2.0.0","dependencies":{"@local/dep":"workspace:^"}});
        let mut dep = json!({"name":"@local/dep","version":"1.2.3"});
        dep["dependencies"] = json!({"peer":"workspace:~"});
        let mut lock =
            bun::parse(&fs::read(root.path().join("bun.lock")).unwrap(), deadline()).unwrap();
        lock["workspaces"]["packages/dep"] = dep.clone();
        lock["workspaces"]["packages/peer"] = peer.clone();
        lock["packages"]["peer"] = json!(["peer@workspace:packages/peer"]);
        fs::write(
            root.path().join("bun.lock"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        fs::write(
            root.path().join("packages/dep/package.json"),
            serde_json::to_vec(&dep).unwrap(),
        )
        .unwrap();
        fs::create_dir(root.path().join("packages/peer")).unwrap();
        fs::write(
            root.path().join("packages/peer/package.json"),
            serde_json::to_vec(&peer).unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink("../packages/peer", root.path().join("node_modules/peer"))
            .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(!report.requires_review(), "{report:?}");
        assert!(report.installation_checked);
        assert_eq!(report.installed_packages_scanned, 2);
    }

    #[test]
    fn independent_workspace_bun_lock_is_fingerprinted_but_never_unioned() {
        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        let path = "packages/dep/bun.lock";
        let raw = b"// independent project\n{\"lockfileVersion\":2,\"workspaces\":{\"\":{}},\"packages\":{},}\n";
        fs::write(root.path().join(path), raw).unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "workspace_lockfile" && finding.source == path)
        );
        assert!(!report.installation_checked);
        assert_eq!(report.packages_scanned, 1);
        let input = report
            .inputs
            .iter()
            .find(|input| input.path == path)
            .unwrap();
        assert_eq!(input.sha256, hex::encode(Sha256::digest(raw)));
        assert_eq!(input.bytes, raw.len());
    }

    #[test]
    fn binary_bun_authority_never_disappears_into_a_clean_empty_inventory() {
        for contents in [b"binary\0\xff".as_slice(), b"", b"{}"] {
            let root = fixture(json!({}), None);
            fs::write(root.path().join("bun.lockb"), contents).unwrap();
            let error = inspect(root.path(), deadline()).unwrap_err();
            assert!(format!("{error:#}").contains("binary Bun lockfiles are unsupported"));
            let root = bun_workspace_fixture("workspace:*", "1.2.3");
            fs::write(root.path().join("packages/dep/bun.lockb"), contents).unwrap();
            assert!(inspect_for_execution(root.path(), deadline()).is_err());
        }
    }

    #[test]
    fn unsupported_package_manager_authority_never_becomes_a_clean_inventory() {
        use crate::supply_chain::module_resolution_graph::build_canonical_module_resolution_graph;

        for authority in [
            "bun.lockb",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "yarn.lock",
            ".pnp.cjs",
            ".pnp.js",
            ".pnp.data.json",
            ".pnp.loader.mjs",
        ] {
            for contents in [b"unparsed authority\0\xff".as_slice(), b""] {
                for npm_lock in [None, Some(json!({"lockfileVersion":3,"packages":{}}))] {
                    let root = fixture(json!({}), npm_lock);
                    fs::write(root.path().join(authority), contents).unwrap();
                    assert!(
                        inspect(root.path(), deadline()).is_err(),
                        "metadata admission ignored {authority}"
                    );
                    assert!(
                        inspect_for_execution(root.path(), deadline()).is_err(),
                        "execution admission ignored {authority}"
                    );
                    assert!(
                        build_canonical_module_resolution_graph(root.path()).is_err(),
                        "runtime topology ignored {authority}"
                    );
                }
                let root = bun_workspace_fixture("workspace:*", "1.2.3");
                fs::write(root.path().join("packages/dep").join(authority), contents).unwrap();
                assert!(
                    inspect_for_execution(root.path(), deadline()).is_err(),
                    "selected workspace admission ignored {authority}"
                );
                assert!(
                    build_canonical_module_resolution_graph(root.path()).is_err(),
                    "selected workspace topology ignored {authority}"
                );
            }
        }
    }

    #[test]
    fn unsupported_authority_links_and_nonregular_entries_fail_without_following() {
        use crate::supply_chain::module_resolution_graph::build_canonical_module_resolution_graph;
        use std::os::unix::fs::symlink;

        for directory in ["", "packages/dep"] {
            for kind in ["file_link", "dangling_link", "directory", "fifo"] {
                let root = bun_workspace_fixture("workspace:*", "1.2.3");
                let authority = root.path().join(directory).join("pnpm-lock.yaml");
                match kind {
                    "file_link" => {
                        fs::write(root.path().join("unrelated.txt"), b"untouched").unwrap();
                        symlink(root.path().join("unrelated.txt"), &authority).unwrap();
                    }
                    "dangling_link" => symlink("missing-authority", &authority).unwrap(),
                    "fifo" => {
                        rustix::fs::mkfifoat(rustix::fs::CWD, &authority, Mode::RUSR | Mode::WUSR)
                            .unwrap()
                    }
                    _ => fs::create_dir(&authority).unwrap(),
                }
                assert!(inspect_for_execution(root.path(), deadline()).is_err());
                assert!(build_canonical_module_resolution_graph(root.path()).is_err());
                assert!(fs::symlink_metadata(&authority).is_ok());
                if kind == "file_link" {
                    assert_eq!(
                        fs::read(root.path().join("unrelated.txt")).unwrap(),
                        b"untouched"
                    );
                }
            }
        }
    }

    #[test]
    fn unsupported_authority_checks_stay_with_selected_project_manifests() {
        use crate::supply_chain::module_resolution_graph::build_canonical_module_resolution_graph;

        let root = fixture(json!({}), Some(json!({"lockfileVersion":3,"packages":{}})));
        fs::create_dir_all(root.path().join("examples/separate-project")).unwrap();
        fs::write(
            root.path().join("examples/separate-project/pnpm-lock.yaml"),
            b"unselected nested project",
        )
        .unwrap();
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(!report.requires_review());
        assert!(report.installation_checked);
        assert!(build_canonical_module_resolution_graph(root.path()).is_ok());

        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        assert!(
            !inspect_for_execution(root.path(), deadline())
                .unwrap()
                .requires_review()
        );
        assert!(build_canonical_module_resolution_graph(root.path()).is_ok());
    }

    #[test]
    fn workspace_protocol_still_requires_the_physical_bound_link() {
        let root = bun_workspace_fixture("workspace:*", "1.2.3");
        fs::rename(
            root.path().join("node_modules/@local/dep"),
            root.path().join("retained-workspace-link"),
        )
        .unwrap();
        fs::create_dir_all(root.path().join("packages/wrong")).unwrap();
        std::os::unix::fs::symlink(
            "../../packages/wrong",
            root.path().join("node_modules/@local/dep"),
        )
        .unwrap();
        let error = inspect_for_execution(root.path(), deadline()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("installed workspace link differs"),
            "{error:#}"
        );
    }
}
