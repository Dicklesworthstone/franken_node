//! bd-kfseq: genuine compatibility-corpus lockstep runner.
//!
//! Walks the committed compat-corpus fixture tree (one
//! manifest per Node API family, optionally with case-private projects), executes every
//! case on Bun plus the native in-process franken_engine (a fresh
//! `franken-node run --console-only` subprocess of this very binary). Release
//! mode additionally requires a distinct, identity-checked Node.js reference
//! leg, adjudicated through the N-version
//! [`crate::runtime::nversion_oracle::RuntimeOracle`]. Unanimous Node+Bun+product
//! output is a pass. When Node and Bun disagree, matching Node is a pass
//! (Node is the compatibility spec); matching only Bun stays a fail.
//!
//! The emitted `artifacts/13/compatibility_corpus_results.json` document
//! carries per-test statuses that were actually measured, a recomputable
//! `ccg_corpus_result_digest_v1` content digest binding those statuses, and
//! the `lockstep-oracle-run` provenance the close-condition L1 leg requires
//! (bd-ihusm). Gate evaluation (overall threshold, per-family floor, band
//! floors, ratchet) is computed honestly from the measured statuses — a run
//! below the bar produces a truthful `release_blocked = true` artifact, never
//! a synthesized pass.
//!
//! Fail-closed: a missing bun binary, an unreadable corpus, or any
//! infrastructure failure aborts the run without writing an artifact.
//! Behavioral outcomes (divergent output, a refused or crashed franken leg, a
//! hung case) are recorded as `fail` — `error` is reserved for infrastructure
//! and never appears in an emitted artifact.

use anyhow::{Context, Result, bail};
#[cfg(feature = "engine")]
use ed25519_dalek::{Signer as _, SigningKey};
#[cfg(feature = "engine")]
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
#[cfg(feature = "engine")]
use std::io::Write as _;
#[cfg(all(feature = "engine", target_os = "linux"))]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
#[cfg(any(feature = "engine", test))]
use std::process::Command;
#[cfg(all(feature = "engine", not(target_os = "linux")))]
use std::process::Stdio;
#[cfg(any(feature = "engine", test))]
use std::time::Duration;
#[cfg(all(feature = "engine", not(target_os = "linux")))]
use std::time::Instant;

#[cfg(all(feature = "engine", target_os = "linux"))]
#[path = "corpus_process.rs"]
mod corpus_process;
#[cfg(feature = "engine")]
use std::process::Output;

#[cfg(unix)]
use rustix::fd::OwnedFd;
#[cfg(unix)]
use rustix::fs::{
    AtFlags, Dir, FileType as DescriptorFileType, Mode, OFlags, Stat, fstat, open, openat, statat,
};

use crate::ops::close_condition::{
    COMPATIBILITY_CORPUS_ONLINE_PROVENANCE, COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
    compute_compatibility_corpus_result_digest,
    compute_compatibility_corpus_runtime_observations_digest,
};
#[cfg(all(feature = "engine", target_os = "linux"))]
use crate::ops::engine_dispatcher::InternalCorpusProcessAuthorityServer;
#[cfg(feature = "engine")]
use crate::{
    config::{
        ChildProcessExecutablePolicy, ChildProcessExecutionPolicy, ChildProcessResourceLimits,
        ChildProcessSpawnBackend, ChildProcessSpawnConfig, CliOverrides, Config, Profile,
    },
    security::impossible_default::{
        CapabilityToken, ImpossibleCapability, MAX_CHILD_PROCESS_SPAWN_TOKEN_TTL_MS,
    },
};

/// Manifest schema accepted for per-family corpus fixture directories.
pub const CORPUS_FIXTURE_SCHEMA_VERSION: &str = "compat-corpus-fixture-v1";
pub const PROJECT_CORPUS_FIXTURE_SCHEMA_VERSION: &str = "compat-corpus-fixture-v2";
/// Additional regular files owned by one project case and all project cases.
pub const MAX_PROJECT_FILES_PER_CASE: usize = 64;
pub const MAX_PROJECT_FILES_TOTAL: usize = 4_096;
/// Upper bound on total cases across every family manifest.
pub const MAX_CORPUS_TOTAL_CASES: usize = 4_096;
/// Upper bound for one family manifest read (parser-bomb defense).
pub const MAX_FAMILY_MANIFEST_BYTES: u64 = 1_048_576;
/// Upper bound for one case source read (parser-bomb defense).
pub const MAX_CASE_FILE_BYTES: usize = 262_144;
/// Upper bound on underscore-prefixed support files staged for one family.
pub const MAX_SUPPORT_FILES_PER_FAMILY: usize = 64;
/// Upper bound on support-file path/count overhead across the whole corpus.
pub const MAX_SUPPORT_FILES_TOTAL: usize = 128;
/// Upper bound on the combined support-file bytes captured in one snapshot.
pub const MAX_SUPPORT_TOTAL_BYTES: usize = 4_194_304;
/// Upper bound on all manifest, case, and support bytes held by one snapshot.
pub const MAX_CORPUS_SNAPSHOT_BYTES: usize = 134_217_728;
/// Upper bound on the retained diagnostic prefix for each runtime output
/// stream. Full-stream hashes and byte counts continue beyond this bound.
pub const MAX_LEG_OUTPUT_BYTES: usize = 1_048_576;
/// Environment override for the artifact's `generated_at_utc` (deterministic
/// test runs), mirroring the close-condition timestamp override pattern.
pub const CORPUS_TIMESTAMP_ENV: &str = "FRANKEN_NODE_CORPUS_TIMESTAMP_UTC";

const VALID_BANDS: [&str; 3] = ["core", "high-value", "edge"];
const VALID_RISK_BANDS: [&str; 4] = ["critical", "high", "medium", "low"];
const DEFAULT_OVERALL_MIN_PCT: f64 = 95.0;
const DEFAULT_FAMILY_FLOOR_PCT: f64 = 80.0;
const DEFAULT_BAND_FLOORS: [(&str, f64); 3] =
    [("core", 99.0), ("edge", 90.0), ("high-value", 95.0)];
#[cfg(feature = "engine")]
const TRACKING_REASON_MAX_CHARS: usize = 200;
#[cfg(feature = "engine")]
const NODE_NO_WARNINGS_ENV: &str = "NODE_NO_WARNINGS";
#[cfg(feature = "engine")]
const CHILD_PROCESS_FAMILY: &str = "child_process";
#[cfg(feature = "engine")]
const CORPUS_PROCESS_ALLOWED_ENV_KEY: &str = "BATCH_E_VAR";
#[cfg(feature = "engine")]
const CORPUS_PROCESS_FIXED_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
#[cfg(feature = "engine")]
const CORPUS_PROCESS_ALIASES: [&str; 6] = ["cat", "echo", "false", "printf", "sh", "true"];

/// One case entry in a family manifest.
#[derive(Clone, Debug, Deserialize)]
pub struct CorpusCaseSpec {
    pub id: String,
    pub file: String,
    /// Explicit additional files under this entry's private parent directory.
    /// Omission retains family-wide underscore helpers. An empty array selects
    /// project semantics with just the entry itself.
    #[serde(default, deserialize_with = "deserialize_project_files")]
    pub project_files: Option<Vec<String>>,
    #[serde(default)]
    pub api: Option<String>,
    #[serde(default)]
    pub requirement: Option<String>,
    pub band: String,
    pub risk_band: String,
    /// Suppress runtime-generated warnings for a fixture whose requirement is
    /// intentionally limited to guest output/exit behavior. This is opt-in so
    /// warning-bearing cases remain byte-compared by default.
    #[serde(default)]
    pub suppress_runtime_warnings: bool,
}

fn deserialize_project_files<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

/// One per-family corpus fixture manifest.
#[derive(Clone, Debug, Deserialize)]
pub struct CorpusFamilyManifest {
    pub schema_version: String,
    pub api_family: String,
    #[serde(default)]
    pub investigation_bead_id: Option<String>,
    pub cases: Vec<CorpusCaseSpec>,
}

/// A fully resolved runnable case.
#[derive(Clone, Debug)]
pub struct ResolvedCase {
    pub test_id: String,
    pub api_family: String,
    pub band: String,
    pub risk_band: String,
    pub suppress_runtime_warnings: bool,
    pub source_path: PathBuf,
    pub investigation_bead_id: Option<String>,
}

/// Immutable executable-input snapshot shared by versioning and both runtime
/// legs. All filesystem reads happen while constructing this value.
#[derive(Debug)]
pub struct CorpusSnapshot {
    manifests: Vec<SnapshotManifest>,
    cases: Vec<SnapshotCase>,
    families: BTreeMap<String, SnapshotFamily>,
}

#[derive(Debug)]
struct SnapshotManifest {
    corpus_relative_path: String,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct SnapshotCase {
    case: ResolvedCase,
    #[cfg_attr(not(feature = "engine"), allow(dead_code))]
    family_key: String,
    corpus_relative_path: String,
    #[cfg_attr(not(feature = "engine"), allow(dead_code))]
    staged_relative_path: PathBuf,
    source_bytes: Vec<u8>,
    project_files: Option<Vec<SnapshotSupportFile>>,
}

#[derive(Debug)]
struct SnapshotFamily {
    support_files: Vec<SnapshotSupportFile>,
}

#[derive(Debug)]
struct SnapshotSupportFile {
    corpus_relative_path: String,
    #[cfg_attr(not(feature = "engine"), allow(dead_code))]
    staged_relative_path: PathBuf,
    bytes: Vec<u8>,
}

/// Measured outcome for one case.
#[derive(Clone, Debug)]
pub struct CaseOutcome {
    pub test_id: String,
    pub api_family: String,
    pub band: String,
    pub risk_band: String,
    /// `pass` or `fail` — the runner never emits `error`/`skip` statuses;
    /// infrastructure failures abort the run instead (fail-closed).
    pub status: &'static str,
    /// Populated for `fail` outcomes; feeds `failing_tests_tracking`.
    pub failure_reason: Option<String>,
    pub investigation_bead_id: Option<String>,
    /// Privacy-bounded evidence from every runtime leg in the configured
    /// dyad/triad. Raw guest output is never serialized into the artifact.
    pub runtime_observations: BTreeMap<String, RuntimeLegObservation>,
}

/// One runtime leg's machine-verifiable, non-raw execution evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeLegObservation {
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub exit_code: Option<i32>,
    pub termination_kind: String,
    pub timed_out: bool,
    pub elapsed_ms: u64,
}

/// Genuine runtime versions observed before a corpus execution begins.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorpusRuntimeVersions {
    pub bun: String,
    pub node: Option<String>,
}

/// Measured corpus outcomes and the exact reference-runtime topology used to
/// produce them.
#[derive(Clone, Debug)]
pub struct CorpusRunResult {
    pub outcomes: Vec<CaseOutcome>,
    pub runtimes: CorpusRuntimeVersions,
}

impl CorpusSnapshot {
    /// Parsed case metadata captured from the same descriptor-rooted input
    /// snapshot as the executable bytes.
    pub fn resolved_cases(&self) -> impl ExactSizeIterator<Item = &ResolvedCase> {
        self.cases.iter().map(|case| &case.case)
    }
}

/// Open, parse, and capture the complete corpus through one pinned root
/// directory descriptor. No ambient pathname is reopened after the root is
/// established, and every descendant component is opened with no-follow
/// semantics before its descriptor identity is verified.
///
/// This is a bounded sequential capture, not an atomic multi-file filesystem
/// snapshot. Each opened file is checked for ordinary in-place mutation using
/// its pre/post-read descriptor fingerprint.
#[cfg(unix)]
pub fn capture_corpus(corpus_root: &Path) -> Result<CorpusSnapshot> {
    capture_corpus_with_probe(corpus_root, &mut NoopCaptureProbe)
}

/// Unsupported targets refuse before touching the corpus. A reviewed native
/// handle/reparse-point implementation is required before enabling this path.
#[cfg(not(unix))]
pub fn capture_corpus(_corpus_root: &Path) -> Result<CorpusSnapshot> {
    bail!(
        "descriptor-relative no-follow corpus capture is unavailable on this target; refusing to run"
    )
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureKind {
    Root,
    FamilyDirectory,
    Manifest,
    CaseParent,
    Case,
    SupportDirectory,
    Support,
}

#[cfg(unix)]
trait CaptureProbe {
    fn after_stat_before_open(&mut self, _kind: CaptureKind, _relative_path: &Path) -> Result<()> {
        Ok(())
    }

    fn after_open_before_read(&mut self, _kind: CaptureKind, _relative_path: &Path) -> Result<()> {
        Ok(())
    }

    fn after_first_read(&mut self, _kind: CaptureKind, _relative_path: &Path) -> Result<()> {
        Ok(())
    }

    fn after_root_open(&mut self, _corpus_root: &Path) -> Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
struct NoopCaptureProbe;

#[cfg(unix)]
impl CaptureProbe for NoopCaptureProbe {}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DescriptorIdentity {
    device: u64,
    inode: u64,
    file_type: DescriptorFileType,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DescriptorFingerprint {
    identity: DescriptorIdentity,
    size: u64,
    modified_seconds: i128,
    modified_nanoseconds: i128,
    changed_seconds: i128,
    changed_nanoseconds: i128,
}

#[cfg(unix)]
#[derive(Debug)]
struct ObservedDirectoryEntry {
    name: String,
    inode: u64,
}

#[cfg(unix)]
#[derive(Debug)]
struct OpenCorpusFamily {
    key: String,
    descriptor: OwnedFd,
}

#[cfg(unix)]
fn capture_corpus_with_probe(
    corpus_root: &Path,
    probe: &mut impl CaptureProbe,
) -> Result<CorpusSnapshot> {
    let (root_descriptor, root_identity) = open_corpus_root(corpus_root, probe)?;
    probe.after_root_open(corpus_root)?;
    let mut directory_identities = BTreeMap::from([(PathBuf::new(), root_identity)]);

    let mut open_families = Vec::new();
    for entry in read_descriptor_directory(&root_descriptor, "corpus root")? {
        let relative = PathBuf::from(&entry.name);
        let expected = stat_descriptor_entry(&root_descriptor, &entry.name, &relative)?;
        let expected_fingerprint = descriptor_fingerprint(&expected)?;
        if entry.inode != 0 && entry.inode != expected_fingerprint.identity.inode {
            bail!(
                "corpus root entry `{}` changed during corpus capture",
                entry.name
            );
        }
        match expected_fingerprint.identity.file_type {
            DescriptorFileType::Directory => {
                let descriptor = open_verified_directory(
                    &root_descriptor,
                    &entry.name,
                    &relative,
                    CaptureKind::FamilyDirectory,
                    Some(&expected),
                    probe,
                    &mut directory_identities,
                )?;
                open_families.push(OpenCorpusFamily {
                    key: entry.name,
                    descriptor,
                });
            }
            DescriptorFileType::RegularFile => {}
            DescriptorFileType::Symlink => {
                bail!(
                    "corpus root contains a symlink entry: {}",
                    corpus_root.join(entry.name).display()
                );
            }
            _ => {
                bail!(
                    "corpus root contains a nonregular entry: {}",
                    corpus_root.join(entry.name).display()
                );
            }
        }
    }

    let mut snapshot_bytes = 0usize;
    let mut project_file_count = 0usize;
    let mut manifests = Vec::with_capacity(open_families.len());
    let mut snapshot_cases = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let mut staged_paths = BTreeMap::<String, BTreeSet<PathBuf>>::new();
    let mut support_dirs = BTreeMap::<String, BTreeSet<PathBuf>>::new();

    for family in &open_families {
        let manifest_relative = Path::new(&family.key).join("manifest.json");
        let manifest_bytes = read_verified_regular_file(
            &family.descriptor,
            "manifest.json",
            &manifest_relative,
            CaptureKind::Manifest,
            MAX_FAMILY_MANIFEST_BYTES
                .try_into()
                .context("manifest byte bound does not fit usize")?,
            None,
            probe,
        )
        .with_context(|| {
            format!(
                "corpus family directory {} has no readable regular non-symlink manifest.json",
                corpus_root.join(&family.key).display()
            )
        })?;
        add_bounded_bytes(
            &mut snapshot_bytes,
            manifest_bytes.len(),
            MAX_CORPUS_SNAPSHOT_BYTES,
            "corpus executable-input snapshot",
        )?;
        let manifest: CorpusFamilyManifest =
            serde_json::from_slice(&manifest_bytes).with_context(|| {
                format!(
                    "parse corpus manifest {}",
                    corpus_root.join(&manifest_relative).display()
                )
            })?;
        validate_family_manifest(&manifest, corpus_root, &manifest_relative)?;
        manifests.push(SnapshotManifest {
            corpus_relative_path: normalized_relative_path(&manifest_relative, "corpus manifest")?,
            bytes: manifest_bytes,
        });

        for case in &manifest.cases {
            if !seen_ids.insert(case.id.clone()) {
                bail!("duplicate corpus case id `{}`", case.id);
            }
            validate_case_spec(case)?;
            let staged_relative_path = validated_case_relative_path(&case.id, &case.file)?;
            let corpus_relative_path = Path::new(&family.key).join(&staged_relative_path);
            if !seen_paths.insert(corpus_relative_path.clone()) {
                bail!(
                    "corpus case file appears twice across manifests: {}",
                    corpus_root.join(&corpus_relative_path).display()
                );
            }
            if snapshot_cases.len() >= MAX_CORPUS_TOTAL_CASES {
                bail!("corpus exceeds the {MAX_CORPUS_TOTAL_CASES}-case bound; refusing to run");
            }
            let project_files = if let Some(paths) = &case.project_files {
                project_file_count = project_file_count
                    .checked_add(paths.len())
                    .context("corpus project file count overflow")?;
                if project_file_count > MAX_PROJECT_FILES_TOTAL {
                    bail!("corpus exceeds the {MAX_PROJECT_FILES_TOTAL}-project-file limit");
                }
                let mut files = Vec::with_capacity(paths.len());
                for path in paths {
                    let staged = Path::new(path);
                    let relative = Path::new(&family.key).join(staged);
                    let bytes = read_verified_relative_file(
                        &family.descriptor,
                        staged,
                        &relative,
                        CaptureKind::SupportDirectory,
                        CaptureKind::Support,
                        MAX_CASE_FILE_BYTES,
                        probe,
                        &mut directory_identities,
                    )
                    .with_context(|| format!("capture project file {path:?} for {}", case.id))?;
                    add_bounded_bytes(
                        &mut snapshot_bytes,
                        bytes.len(),
                        MAX_CORPUS_SNAPSHOT_BYTES,
                        "corpus executable-input snapshot",
                    )?;
                    files.push(SnapshotSupportFile {
                        corpus_relative_path: normalized_relative_path(&relative, "project file")?,
                        staged_relative_path: staged.to_owned(),
                        bytes,
                    });
                }
                files.sort_by(|a, b| a.corpus_relative_path.cmp(&b.corpus_relative_path));
                Some(files)
            } else {
                None
            };
            let source_bytes = read_verified_relative_file(
                &family.descriptor,
                &staged_relative_path,
                &corpus_relative_path,
                CaptureKind::CaseParent,
                CaptureKind::Case,
                MAX_CASE_FILE_BYTES,
                probe,
                &mut directory_identities,
            )
            .with_context(|| {
                format!(
                    "corpus case `{}` fixture missing or unsafe: {}",
                    case.id,
                    corpus_root.join(&corpus_relative_path).display()
                )
            })?;
            add_bounded_bytes(
                &mut snapshot_bytes,
                source_bytes.len(),
                MAX_CORPUS_SNAPSHOT_BYTES,
                "corpus executable-input snapshot",
            )?;

            if !staged_paths
                .entry(family.key.clone())
                .or_default()
                .insert(staged_relative_path.clone())
            {
                bail!(
                    "multiple corpus cases stage to `{}` in family `{}`",
                    staged_relative_path.display(),
                    family.key
                );
            }
            let family_support_dirs = support_dirs.entry(family.key.clone()).or_default();
            if project_files.is_none() {
                family_support_dirs.insert(PathBuf::new());
                let mut support_parent = staged_relative_path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty());
                while let Some(relative_parent) = support_parent {
                    let next_parent = relative_parent
                        .parent()
                        .filter(|ancestor| !ancestor.as_os_str().is_empty());
                    family_support_dirs.insert(relative_parent.to_path_buf());
                    support_parent = next_parent;
                }
            }

            snapshot_cases.push(SnapshotCase {
                case: ResolvedCase {
                    test_id: case.id.clone(),
                    api_family: manifest.api_family.clone(),
                    band: case.band.clone(),
                    risk_band: case.risk_band.clone(),
                    suppress_runtime_warnings: case.suppress_runtime_warnings,
                    source_path: corpus_root.join(&corpus_relative_path),
                    investigation_bead_id: manifest.investigation_bead_id.clone(),
                },
                family_key: family.key.clone(),
                corpus_relative_path: normalized_relative_path(
                    &corpus_relative_path,
                    "corpus case",
                )?,
                staged_relative_path,
                source_bytes,
                project_files,
            });
        }
    }

    if snapshot_cases.is_empty() {
        bail!(
            "corpus root {} contains no family manifests",
            corpus_root.display()
        );
    }

    let mut support_total_bytes = 0usize;
    let mut support_file_count = 0usize;
    let mut families = BTreeMap::new();
    for family in &open_families {
        let family_support_dirs = support_dirs
            .remove(&family.key)
            .context("snapshot family support-directory set is missing")?;
        let family_staged_paths = staged_paths
            .get_mut(&family.key)
            .context("snapshot family staging set is missing")?;
        let mut support_files = Vec::new();
        for relative_dir in family_support_dirs {
            let corpus_relative_dir = Path::new(&family.key).join(&relative_dir);
            let support_descriptor = open_verified_relative_directory(
                &family.descriptor,
                &relative_dir,
                &corpus_relative_dir,
                CaptureKind::SupportDirectory,
                probe,
                &mut directory_identities,
            )?;
            for entry in read_descriptor_directory(
                &support_descriptor,
                &format!("corpus support directory {}", corpus_relative_dir.display()),
            )? {
                if !entry.name.starts_with('_') {
                    continue;
                }
                let staged_relative_path = relative_dir.join(&entry.name);
                let corpus_relative = Path::new(&family.key).join(&staged_relative_path);
                let expected =
                    stat_descriptor_entry(&support_descriptor, &entry.name, &corpus_relative)?;
                let fingerprint = descriptor_fingerprint(&expected)?;
                if entry.inode != 0 && entry.inode != fingerprint.identity.inode {
                    bail!(
                        "corpus support input `{}` changed during corpus capture",
                        corpus_relative.display()
                    );
                }
                match fingerprint.identity.file_type {
                    DescriptorFileType::Directory => continue,
                    DescriptorFileType::RegularFile => {}
                    _ => {
                        bail!(
                            "corpus support input is not a regular non-symlink file: {}",
                            corpus_root.join(&corpus_relative).display()
                        );
                    }
                }
                if support_files.len() >= MAX_SUPPORT_FILES_PER_FAMILY {
                    bail!(
                        "corpus family `{}` exceeds its support-file bound; maximum is {MAX_SUPPORT_FILES_PER_FAMILY}",
                        family.key,
                    );
                }
                if support_file_count >= MAX_SUPPORT_FILES_TOTAL {
                    bail!("corpus has more than {MAX_SUPPORT_FILES_TOTAL} support files");
                }
                if !family_staged_paths.insert(staged_relative_path.clone()) {
                    bail!(
                        "corpus case/support staging collision at `{}` in family `{}`",
                        staged_relative_path.display(),
                        family.key
                    );
                }
                let bytes = read_verified_regular_file(
                    &support_descriptor,
                    &entry.name,
                    &corpus_relative,
                    CaptureKind::Support,
                    MAX_CASE_FILE_BYTES,
                    Some(&expected),
                    probe,
                )?;
                support_file_count = support_file_count
                    .checked_add(1)
                    .context("corpus support-file count overflow")?;
                add_bounded_bytes(
                    &mut support_total_bytes,
                    bytes.len(),
                    MAX_SUPPORT_TOTAL_BYTES,
                    "corpus support-file snapshot",
                )?;
                add_bounded_bytes(
                    &mut snapshot_bytes,
                    bytes.len(),
                    MAX_CORPUS_SNAPSHOT_BYTES,
                    "corpus executable-input snapshot",
                )?;
                support_files.push(SnapshotSupportFile {
                    corpus_relative_path: normalized_relative_path(
                        &corpus_relative,
                        "corpus support file",
                    )?,
                    staged_relative_path,
                    bytes,
                });
            }
        }
        support_files
            .sort_by(|left, right| left.corpus_relative_path.cmp(&right.corpus_relative_path));
        families.insert(family.key.clone(), SnapshotFamily { support_files });
    }

    manifests.sort_by(|left, right| left.corpus_relative_path.cmp(&right.corpus_relative_path));
    Ok(CorpusSnapshot {
        manifests,
        cases: snapshot_cases,
        families,
    })
}

fn validate_family_manifest(
    manifest: &CorpusFamilyManifest,
    corpus_root: &Path,
    manifest_relative: &Path,
) -> Result<()> {
    let manifest_display = corpus_root.join(manifest_relative);
    if !matches!(
        manifest.schema_version.as_str(),
        CORPUS_FIXTURE_SCHEMA_VERSION | PROJECT_CORPUS_FIXTURE_SCHEMA_VERSION
    ) {
        bail!(
            "corpus manifest {} has unsupported schema_version {}",
            manifest_display.display(),
            manifest.schema_version
        );
    }
    if manifest.api_family.trim().is_empty() {
        bail!(
            "corpus manifest {} has an empty api_family",
            manifest_display.display()
        );
    }
    if manifest.cases.is_empty() {
        bail!(
            "corpus manifest {} has no cases",
            manifest_display.display()
        );
    }
    if manifest.cases.len() > MAX_CORPUS_TOTAL_CASES {
        bail!("corpus exceeds the {MAX_CORPUS_TOTAL_CASES}-case bound; refusing to run");
    }
    if manifest
        .cases
        .iter()
        .any(|case| case.project_files.is_some())
    {
        if manifest.schema_version != PROJECT_CORPUS_FIXTURE_SCHEMA_VERSION {
            bail!("project_files requires {PROJECT_CORPUS_FIXTURE_SCHEMA_VERSION}");
        }
        validate_project_layout(manifest)?;
    }
    Ok(())
}

fn validate_project_layout(manifest: &CorpusFamilyManifest) -> Result<()> {
    let mut roots = BTreeSet::new();
    for case in &manifest.cases {
        let Some(files) = &case.project_files else {
            continue;
        };
        if files.len() > MAX_PROJECT_FILES_PER_CASE {
            bail!(
                "project case {} exceeds the additional file count limit",
                case.id
            );
        }
        let entry = canonical_project_path(&case.file)?;
        let root = entry
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("project entry must have a dedicated parent directory")?;
        if !roots.insert(root) {
            bail!("multiple project cases share root {}", root.display());
        }
        let mut paths = BTreeSet::from([entry]);
        for name in files {
            let path = canonical_project_path(name)?;
            if path == root || !path.starts_with(root) {
                bail!("project file {name:?} must be below {}", root.display());
            }
            if !paths.insert(path) {
                bail!("duplicate project path {name:?} in case {}", case.id);
            }
        }
        for path in &paths {
            if path
                .ancestors()
                .skip(1)
                .any(|parent| paths.contains(parent))
            {
                bail!("project file/directory collision at {}", path.display());
            }
        }
    }
    // Validate after collecting every root, independent of manifest order.
    // A legacy case cannot cause support discovery inside a private project.
    for case in &manifest.cases {
        let entry = validated_case_relative_path(&case.id, &case.file)?;
        let own_root = case.project_files.as_ref().and(entry.parent());
        if entry
            .ancestors()
            .any(|p| Some(p) != own_root && roots.contains(p))
        {
            bail!(
                "corpus case {} overlaps another case's project root",
                case.id
            );
        }
    }
    Ok(())
}

fn canonical_project_path(name: &str) -> Result<&Path> {
    if name.is_empty()
        || name.len() > 4096
        || name.trim() != name
        || name.starts_with('-')
        || name.contains(['\\', ':'])
        || name.chars().any(char::is_control)
        || name.split('/').count() > 64
        || name.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || [".git", ".beads", ".franken-node", "franken_node.toml"]
                    .iter()
                    .any(|reserved| part.eq_ignore_ascii_case(reserved))
        })
    {
        bail!("noncanonical or reserved project file path: {name:?}");
    }
    Ok(Path::new(name))
}

fn validate_case_spec(case: &CorpusCaseSpec) -> Result<()> {
    if !VALID_BANDS.contains(&case.band.as_str()) {
        bail!(
            "corpus case `{}` has invalid band `{}` (expected one of {:?})",
            case.id,
            case.band,
            VALID_BANDS
        );
    }
    if !VALID_RISK_BANDS.contains(&case.risk_band.as_str()) {
        bail!(
            "corpus case `{}` has invalid risk_band `{}` (expected one of {:?})",
            case.id,
            case.risk_band,
            VALID_RISK_BANDS
        );
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::useless_conversion)] // rustix descriptor-id widths vary across supported Unix targets.
fn descriptor_identity(stat: &Stat) -> Result<DescriptorIdentity> {
    Ok(DescriptorIdentity {
        device: u64::try_from(stat.st_dev).context("descriptor device id does not fit u64")?,
        inode: u64::try_from(stat.st_ino).context("descriptor inode does not fit u64")?,
        file_type: DescriptorFileType::from_raw_mode(stat.st_mode),
    })
}

#[cfg(unix)]
fn descriptor_fingerprint(stat: &Stat) -> Result<DescriptorFingerprint> {
    Ok(DescriptorFingerprint {
        identity: descriptor_identity(stat)?,
        size: u64::try_from(stat.st_size).context("descriptor size is negative or too large")?,
        modified_seconds: i128::from(stat.st_mtime),
        modified_nanoseconds: i128::from(stat.st_mtime_nsec),
        changed_seconds: i128::from(stat.st_ctime),
        changed_nanoseconds: i128::from(stat.st_ctime_nsec),
    })
}

#[cfg(unix)]
fn ensure_expected_identity(expected: &Stat, opened: &Stat, relative_path: &Path) -> Result<()> {
    if descriptor_identity(expected)? != descriptor_identity(opened)? {
        bail!(
            "corpus input `{}` changed during corpus capture",
            relative_path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn stat_descriptor_entry(parent: &OwnedFd, name: &str, relative_path: &Path) -> Result<Stat> {
    statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).with_context(|| {
        format!(
            "inspect descriptor-relative corpus input `{}`",
            relative_path.display()
        )
    })
}

#[cfg(unix)]
fn directory_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[cfg(unix)]
fn regular_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[cfg(unix)]
fn open_corpus_root(
    corpus_root: &Path,
    probe: &mut impl CaptureProbe,
) -> Result<(OwnedFd, DescriptorIdentity)> {
    if corpus_root.as_os_str().is_empty() {
        bail!("corpus root path is empty");
    }
    let (mut current, mut opened_path) = if corpus_root.is_absolute() {
        (
            open("/", directory_open_flags(), Mode::empty())
                .context("open absolute filesystem root descriptor")?,
            PathBuf::from("/"),
        )
    } else {
        (
            open(".", directory_open_flags(), Mode::empty())
                .context("open current-directory descriptor")?,
            PathBuf::new(),
        )
    };

    let mut saw_component = false;
    for component in corpus_root.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                saw_component = true;
                opened_path.push(name);
                let name = name.to_str().with_context(|| {
                    format!(
                        "corpus root component is not UTF-8: {}",
                        opened_path.display()
                    )
                })?;
                let expected =
                    statat(&current, name, AtFlags::SYMLINK_NOFOLLOW).with_context(|| {
                        format!("inspect corpus root component {}", opened_path.display())
                    })?;
                if descriptor_identity(&expected)?.file_type != DescriptorFileType::Directory {
                    bail!(
                        "corpus root component is not a regular non-symlink directory: {}",
                        opened_path.display()
                    );
                }
                probe.after_stat_before_open(CaptureKind::Root, &opened_path)?;
                let next = openat(&current, name, directory_open_flags(), Mode::empty())
                    .with_context(|| {
                        format!(
                            "open no-follow corpus root component {}",
                            opened_path.display()
                        )
                    })?;
                probe.after_open_before_read(CaptureKind::Root, &opened_path)?;
                let opened = fstat(&next).with_context(|| {
                    format!(
                        "inspect opened corpus root component {}",
                        opened_path.display()
                    )
                })?;
                ensure_expected_identity(&expected, &opened, &opened_path)?;
                current = next;
            }
            Component::ParentDir | Component::Prefix(_) => {
                bail!(
                    "corpus root {} must not contain parent or prefix components",
                    corpus_root.display()
                );
            }
        }
    }
    if !saw_component && corpus_root != Path::new(".") && corpus_root != Path::new("/") {
        bail!(
            "corpus root {} has no usable components",
            corpus_root.display()
        );
    }
    let identity =
        descriptor_identity(&fstat(&current).context("inspect corpus root descriptor")?)?;
    Ok((current, identity))
}

#[cfg(unix)]
fn read_descriptor_directory(
    descriptor: &OwnedFd,
    label: &str,
) -> Result<Vec<ObservedDirectoryEntry>> {
    let mut entries = Vec::new();
    let directory = Dir::read_from(descriptor)
        .with_context(|| format!("open descriptor-backed directory iterator for {label}"))?;
    for entry in directory {
        let entry = entry.with_context(|| format!("read descriptor-backed entry from {label}"))?;
        let name = entry
            .file_name()
            .to_str()
            .with_context(|| format!("{label} contains a non-UTF-8 entry"))?;
        if name == "." || name == ".." {
            continue;
        }
        entries.push(ObservedDirectoryEntry {
            name: name.to_string(),
            inode: entry.ino(),
        });
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

#[cfg(unix)]
fn open_verified_directory(
    parent: &OwnedFd,
    name: &str,
    relative_path: &Path,
    kind: CaptureKind,
    known_expected: Option<&Stat>,
    probe: &mut impl CaptureProbe,
    directory_identities: &mut BTreeMap<PathBuf, DescriptorIdentity>,
) -> Result<OwnedFd> {
    let observed;
    let expected = match known_expected {
        Some(expected) => expected,
        None => {
            observed = stat_descriptor_entry(parent, name, relative_path)?;
            &observed
        }
    };
    if descriptor_identity(expected)?.file_type != DescriptorFileType::Directory {
        bail!(
            "corpus directory input is not a regular non-symlink directory: {}",
            relative_path.display()
        );
    }
    probe.after_stat_before_open(kind, relative_path)?;
    let descriptor =
        openat(parent, name, directory_open_flags(), Mode::empty()).with_context(|| {
            format!(
                "open descriptor-relative no-follow corpus directory `{}`",
                relative_path.display()
            )
        })?;
    probe.after_open_before_read(kind, relative_path)?;
    let opened = fstat(&descriptor).with_context(|| {
        format!(
            "inspect opened corpus directory descriptor `{}`",
            relative_path.display()
        )
    })?;
    ensure_expected_identity(expected, &opened, relative_path)?;
    let identity = descriptor_identity(&opened)?;
    if let Some(previous) = directory_identities.insert(relative_path.to_path_buf(), identity)
        && previous != identity
    {
        bail!(
            "corpus directory `{}` changed during corpus capture",
            relative_path.display()
        );
    }
    Ok(descriptor)
}

#[cfg(unix)]
fn open_verified_relative_directory(
    root: &OwnedFd,
    relative_path: &Path,
    corpus_relative_path: &Path,
    kind: CaptureKind,
    probe: &mut impl CaptureProbe,
    directory_identities: &mut BTreeMap<PathBuf, DescriptorIdentity>,
) -> Result<OwnedFd> {
    let mut current = open_verified_directory(
        root,
        ".",
        corpus_relative_path
            .components()
            .next()
            .map(|component| PathBuf::from(component.as_os_str()))
            .as_deref()
            .unwrap_or_else(|| Path::new("")),
        kind,
        None,
        probe,
        directory_identities,
    )?;
    let mut walked = PathBuf::new();
    let family_prefix = corpus_relative_path
        .components()
        .next()
        .map(|component| PathBuf::from(component.as_os_str()))
        .context("corpus-relative directory has no family component")?;
    for component in relative_path.components() {
        let Component::Normal(name) = component else {
            bail!(
                "corpus relative directory {} contains an invalid component",
                relative_path.display()
            );
        };
        walked.push(name);
        let full_relative = family_prefix.join(&walked);
        let name = name.to_str().with_context(|| {
            format!(
                "corpus directory path is not UTF-8: {}",
                full_relative.display()
            )
        })?;
        current = open_verified_directory(
            &current,
            name,
            &full_relative,
            kind,
            None,
            probe,
            directory_identities,
        )?;
    }
    Ok(current)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)] // Keep each security boundary and byte limit explicit at the call site.
fn read_verified_relative_file(
    root: &OwnedFd,
    relative_path: &Path,
    corpus_relative_path: &Path,
    directory_kind: CaptureKind,
    file_kind: CaptureKind,
    max_bytes: usize,
    probe: &mut impl CaptureProbe,
    directory_identities: &mut BTreeMap<PathBuf, DescriptorIdentity>,
) -> Result<Vec<u8>> {
    let file_name = relative_path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| {
            format!(
                "corpus file path has no UTF-8 filename: {}",
                relative_path.display()
            )
        })?;
    let parent_relative = relative_path.parent().unwrap_or_else(|| Path::new(""));
    let corpus_parent = corpus_relative_path
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let parent = open_verified_relative_directory(
        root,
        parent_relative,
        corpus_parent,
        directory_kind,
        probe,
        directory_identities,
    )?;
    read_verified_regular_file(
        &parent,
        file_name,
        corpus_relative_path,
        file_kind,
        max_bytes,
        None,
        probe,
    )
}

#[cfg(unix)]
fn read_verified_regular_file(
    parent: &OwnedFd,
    name: &str,
    relative_path: &Path,
    kind: CaptureKind,
    max_bytes: usize,
    known_expected: Option<&Stat>,
    probe: &mut impl CaptureProbe,
) -> Result<Vec<u8>> {
    let observed;
    let expected = match known_expected {
        Some(expected) => expected,
        None => {
            observed = stat_descriptor_entry(parent, name, relative_path)?;
            &observed
        }
    };
    let expected_fingerprint = descriptor_fingerprint(expected)?;
    if expected_fingerprint.identity.file_type != DescriptorFileType::RegularFile {
        bail!(
            "corpus file input is not a regular non-symlink file: {}",
            relative_path.display()
        );
    }
    let max_bytes_u64 =
        u64::try_from(max_bytes).context("corpus file byte bound does not fit u64")?;
    if expected_fingerprint.size > max_bytes_u64 {
        bail!(
            "{} exceeds the {max_bytes}-byte bound",
            relative_path.display()
        );
    }
    probe.after_stat_before_open(kind, relative_path)?;
    let descriptor =
        openat(parent, name, regular_open_flags(), Mode::empty()).with_context(|| {
            format!(
                "open descriptor-relative no-follow corpus file `{}`",
                relative_path.display()
            )
        })?;
    probe.after_open_before_read(kind, relative_path)?;
    let opened = fstat(&descriptor).with_context(|| {
        format!(
            "inspect opened corpus file descriptor `{}`",
            relative_path.display()
        )
    })?;
    ensure_expected_identity(expected, &opened, relative_path)?;
    let before_read = descriptor_fingerprint(&opened)?;
    if before_read.identity.file_type != DescriptorFileType::RegularFile {
        bail!(
            "corpus file input is not regular after open: {}",
            relative_path.display()
        );
    }

    let mut file = std::fs::File::from(descriptor);
    let mut bytes = Vec::with_capacity(
        usize::try_from(before_read.size)
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    let mut buffer = [0u8; 8_192];
    let mut invoked_first_read_probe = false;
    loop {
        let remaining = max_bytes
            .checked_add(1)
            .and_then(|bound| bound.checked_sub(bytes.len()))
            .context("corpus bounded-read length overflow")?;
        if remaining == 0 {
            break;
        }
        let read_len = remaining.min(buffer.len());
        let count = file.read(&mut buffer[..read_len]).with_context(|| {
            format!(
                "read opened corpus descriptor `{}`",
                relative_path.display()
            )
        })?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if !invoked_first_read_probe {
            probe.after_first_read(kind, relative_path)?;
            invoked_first_read_probe = true;
        }
    }
    if bytes.len() > max_bytes {
        bail!(
            "{} exceeds the {max_bytes}-byte bound",
            relative_path.display()
        );
    }
    let after_read = descriptor_fingerprint(&fstat(&file).with_context(|| {
        format!(
            "inspect corpus descriptor after read `{}`",
            relative_path.display()
        )
    })?)?;
    if before_read != after_read {
        bail!(
            "corpus input `{}` changed while it was being captured",
            relative_path.display()
        );
    }
    Ok(bytes)
}

fn validated_case_relative_path(case_id: &str, raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.contains('\0') {
        bail!("corpus case `{case_id}` has an invalid fixture path");
    }
    let relative = PathBuf::from(trimmed);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::Prefix(_)
                    | Component::RootDir
            )
        })
    {
        bail!("corpus case `{case_id}` path must stay within its family directory");
    }
    Ok(relative)
}

fn normalized_relative_path(path: &Path, label: &str) -> Result<String> {
    let mut normalized = Vec::new();
    for component in path.components() {
        let Component::Normal(component) = component else {
            bail!("{label} path {} is not canonical", path.display());
        };
        normalized.push(
            component
                .to_str()
                .with_context(|| format!("{label} path {} is not UTF-8", path.display()))?,
        );
    }
    if normalized.is_empty() {
        bail!("{label} path is empty");
    }
    Ok(normalized.join("/"))
}

fn add_bounded_bytes(total: &mut usize, added: usize, limit: usize, label: &str) -> Result<()> {
    let next = total
        .checked_add(added)
        .with_context(|| format!("{label} byte count overflow"))?;
    if next > limit {
        bail!("{label} exceeds the {limit}-byte bound");
    }
    *total = next;
    Ok(())
}

/// Content-addressed corpus version over every behavior- and evidence-relevant
/// field in the immutable snapshot. V2 uses canonical count/length framing and
/// exposes 128 digest bits.
pub fn content_addressed_corpus_version(snapshot: &CorpusSnapshot) -> Result<String> {
    let mut hasher = Sha256::new();
    let has_projects = snapshot
        .cases
        .iter()
        .any(|case| case.project_files.is_some());
    if has_projects {
        hasher.update(b"ccg_corpus_content_version_v3\0");
    } else {
        hasher.update(b"ccg_corpus_content_version_v2\0");
    }
    hasher.update(b"manifests\0");
    hash_count(&mut hasher, snapshot.manifests.len())?;
    for manifest in &snapshot.manifests {
        hash_field(&mut hasher, manifest.corpus_relative_path.as_bytes())?;
        hash_field(&mut hasher, &manifest.bytes)?;
    }
    hasher.update(b"cases\0");
    hash_count(&mut hasher, snapshot.cases.len())?;
    let mut ordered: Vec<&SnapshotCase> = snapshot.cases.iter().collect();
    ordered.sort_by(|a, b| a.case.test_id.cmp(&b.case.test_id));
    for case in ordered {
        hasher.update(b"case\0");
        hash_field(&mut hasher, case.case.test_id.as_bytes())?;
        hash_field(&mut hasher, case.corpus_relative_path.as_bytes())?;
        hash_field(&mut hasher, case.case.api_family.as_bytes())?;
        hash_field(&mut hasher, case.case.band.as_bytes())?;
        hash_field(&mut hasher, case.case.risk_band.as_bytes())?;
        match case.case.investigation_bead_id.as_deref() {
            Some(bead_id) => {
                hasher.update([1]);
                hash_field(&mut hasher, bead_id.as_bytes())?;
            }
            None => hasher.update([0]),
        }
        hash_field(&mut hasher, &case.source_bytes)?;
        if has_projects {
            match &case.project_files {
                None => hasher.update([0]),
                Some(files) => {
                    hasher.update([1]);
                    hash_count(&mut hasher, files.len())?;
                    for file in files {
                        hash_field(&mut hasher, file.corpus_relative_path.as_bytes())?;
                        hash_field(&mut hasher, &file.bytes)?;
                    }
                }
            }
        }
    }

    let support_count: usize = snapshot
        .families
        .values()
        .map(|family| family.support_files.len())
        .sum();
    hasher.update(b"supports\0");
    hash_count(&mut hasher, support_count)?;
    for family in snapshot.families.values() {
        for support in &family.support_files {
            hash_field(&mut hasher, support.corpus_relative_path.as_bytes())?;
            hash_field(&mut hasher, &support.bytes)?;
        }
    }

    let digest = hex::encode(hasher.finalize());
    let version = if has_projects { "v3" } else { "v2" };
    Ok(format!("compat-corpus-{version}-{}", &digest[..32]))
}

fn hash_count(hasher: &mut Sha256, count: usize) -> Result<()> {
    let count = u64::try_from(count).context("corpus hash count does not fit u64")?;
    hasher.update(count.to_be_bytes());
    Ok(())
}

fn hash_field(hasher: &mut Sha256, bytes: &[u8]) -> Result<()> {
    hash_count(hasher, bytes.len())?;
    hasher.update(bytes);
    Ok(())
}

/// One captured runtime leg: comparison bytes (stdout + stderr + exit marker)
/// plus the raw pieces used for failure classification.
#[cfg(feature = "engine")]
struct LegCapture {
    comparison: Vec<u8>,
    observation: RuntimeLegObservation,
    stdout_excerpt: String,
    stderr_excerpt: String,
}

#[cfg(feature = "engine")]
#[derive(Debug)]
struct PipeDrainResult {
    retained_bytes: Vec<u8>,
    sha256: String,
    total_bytes: u64,
    capture_truncated: bool,
}

#[cfg(all(feature = "engine", any(test, not(target_os = "linux"))))]
fn drain_capped(
    mut pipe: impl Read + Send + 'static,
) -> std::thread::JoinHandle<std::io::Result<PipeDrainResult>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8_192];
        let mut hasher = Sha256::new();
        let mut total_bytes = 0_u64;
        let mut capture_truncated = false;
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
                Ok(n) => {
                    hasher.update(&chunk[..n]);
                    let count = u64::try_from(n).map_err(|_| {
                        std::io::Error::other("runtime output read length does not fit u64")
                    })?;
                    total_bytes = total_bytes.checked_add(count).ok_or_else(|| {
                        std::io::Error::other("runtime output byte count overflowed u64")
                    })?;
                    let remaining = MAX_LEG_OUTPUT_BYTES.saturating_sub(buffer.len());
                    let retained = remaining.min(n);
                    buffer.extend_from_slice(&chunk[..retained]);
                    if retained < n {
                        capture_truncated = true;
                    }
                }
            }
        }
        Ok(PipeDrainResult {
            retained_bytes: buffer,
            sha256: format!("sha256:{}", hex::encode(hasher.finalize())),
            total_bytes,
            capture_truncated,
        })
    })
}

#[cfg(feature = "engine")]
fn append_comparison_field(comparison: &mut Vec<u8>, value: &[u8]) {
    comparison.extend_from_slice(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    comparison.extend_from_slice(value);
}

#[cfg(feature = "engine")]
fn runtime_comparison(
    stdout: &PipeDrainResult,
    stderr: &PipeDrainResult,
    timed_out: bool,
    exit_code: Option<i32>,
) -> Vec<u8> {
    let mut comparison = b"ccg-runtime-comparison-v2\0".to_vec();
    append_comparison_field(&mut comparison, stdout.sha256.as_bytes());
    append_comparison_field(&mut comparison, &stdout.total_bytes.to_be_bytes());
    append_comparison_field(&mut comparison, stderr.sha256.as_bytes());
    append_comparison_field(&mut comparison, &stderr.total_bytes.to_be_bytes());
    let termination = if timed_out {
        "timeout".to_string()
    } else if let Some(code) = exit_code {
        format!("exit:{code}")
    } else {
        "signal_or_unknown".to_string()
    };
    append_comparison_field(&mut comparison, termination.as_bytes());
    comparison
}

/// Apply a fixture's explicit runtime-warning policy without weakening guest
/// stderr comparison. Node and Bun warnings can embed each leg's distinct
/// sandbox path, so a case whose contract excludes those warnings can opt out.
/// Guest `console.error` and explicit stderr writes remain compared verbatim.
#[cfg(feature = "engine")]
fn configure_runtime_leg_environment(command: &mut Command, suppress_runtime_warnings: bool) {
    if suppress_runtime_warnings {
        command.env(NODE_NO_WARNINGS_ENV, "1");
    } else {
        // Do not let the operator's launch environment silently widen this
        // fixture-scoped exception to the rest of the corpus.
        command.env_remove(NODE_NO_WARNINGS_ENV);
    }
}

/// Project legs load staged sources without inheriting operator loader hooks.
/// This input policy does not sandbox arbitrary guest filesystem or network I/O.
#[cfg(feature = "engine")]
fn remove_project_loader_overrides(command: &mut Command) {
    for key in [
        "NODE_OPTIONS",
        "NODE_PATH",
        "BUN_OPTIONS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    ] {
        command.env_remove(key);
    }
}

/// Run-scoped authority material for exactly one `child_process` corpus case.
///
/// The signing key never leaves the constructor. Only the public key is kept
/// for the authenticated same-executable parent channel; the signed policy is
/// carried in the byte-identical project configuration staged into both legs.
#[cfg(feature = "engine")]
struct CorpusProcessAuthority {
    public_key_hex: String,
    config_toml: String,
}

#[cfg(feature = "engine")]
fn corpus_process_authority(
    template_config_path: &Path,
    canonical_run_root: &Path,
    case_timeout: Duration,
    policy: Profile,
) -> Result<CorpusProcessAuthority> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            template_config_path,
            canonical_run_root,
            case_timeout,
            policy,
        );
        bail!("corpus child-process authority is supported only on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        if !canonical_run_root.is_absolute()
            || canonical_run_root.canonicalize().with_context(|| {
                format!(
                    "canonicalize corpus process run root {}",
                    canonical_run_root.display()
                )
            })? != canonical_run_root
        {
            bail!(
                "corpus process run root {} must be an existing canonical absolute directory",
                canonical_run_root.display()
            );
        }

        let mut allowed_executables = BTreeMap::new();
        for alias in CORPUS_PROCESS_ALIASES {
            allowed_executables
                .insert(alias.to_string(), resolve_corpus_process_executable(alias)?);
        }

        let bubblewrap = resolve_fixed_path_executable("bwrap")?;
        let signing_key = SigningKey::generate(&mut OsRng);
        let now_ms = unix_time_millis()?;
        let timeout_ms = u64::try_from(case_timeout.as_millis()).unwrap_or(u64::MAX);
        let ttl_ms = timeout_ms
            .saturating_add(60_000)
            .clamp(60_000, MAX_CHILD_PROCESS_SPAWN_TOKEN_TTL_MS);
        // Sign the exact configuration shape the `run --policy <policy>`
        // child will authenticate. Directly deserializing the balanced init
        // template would bind the token to pre-resolution defaults and
        // admission would correctly reject it after CLI profile resolution.
        let mut config = Config::resolve(
            Some(template_config_path),
            CliOverrides {
                profile: Some(policy),
            },
        )
        .with_context(|| {
            format!(
                "resolve corpus workspace template config {} for {policy} run",
                template_config_path.display()
            )
        })?
        .config;
        // Staged corpus workspaces carry franken_node.toml inside the project
        // root, so apply_operator_source_capture_defaults enforces
        // frozen_modules = true before verifying the signed child_process
        // policy subject. Bind the exact post-default configuration shape.
        config.runtime.frozen_modules = Some(true);
        config.security.child_process_spawn = Some(ChildProcessSpawnConfig {
            token: CapabilityToken {
                token_id: format!("compat-corpus-{}", uuid::Uuid::now_v7()),
                capability: ImpossibleCapability::ChildProcessSpawn,
                issuer: "franken-node-compat-corpus-run".to_string(),
                subject: String::new(),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                signature: String::new(),
                justification:
                    "Run-scoped child_process authority for one measured compatibility case"
                        .to_string(),
            },
            backend: ChildProcessSpawnBackend::Bubblewrap,
            binary_path: bubblewrap.path,
            execution_policy: ChildProcessExecutionPolicy {
                allowed_executables,
                jailed_cwd_root: canonical_run_root.to_path_buf(),
                allow_shell: true,
                shell_executable_alias: Some("sh".to_string()),
                allowed_env_keys: BTreeSet::from([CORPUS_PROCESS_ALLOWED_ENV_KEY.to_string()]),
                fixed_env: BTreeMap::from([(
                    "PATH".to_string(),
                    CORPUS_PROCESS_FIXED_PATH.to_string(),
                )]),
                limits: ChildProcessResourceLimits {
                    max_children: 4,
                    max_executable_path_bytes: 4 * 1024,
                    max_executable_bytes: 128 * 1024 * 1024,
                    max_argv_count: 64,
                    max_argv_bytes: 16 * 1024,
                    max_env_count: 32,
                    max_env_bytes: 16 * 1024,
                    max_cwd_bytes: 4 * 1024,
                    max_prelaunch_bytes: 64 * 1024,
                    max_request_bytes: 2 * 1024 * 1024,
                    max_stdin_bytes: u64::try_from(MAX_CASE_FILE_BYTES).unwrap_or(u64::MAX),
                    max_output_bytes: u64::try_from(MAX_LEG_OUTPUT_BYTES).unwrap_or(u64::MAX),
                    max_runtime_millis: timeout_ms.clamp(1_000, 600_000),
                },
            },
        });

        let policy_subject = config
            .child_process_spawn_policy_subject()
            .context("bind corpus child-process policy subject")?;
        let opt_in = config
            .security
            .child_process_spawn
            .as_mut()
            .context("corpus child-process opt-in disappeared while signing")?;
        opt_in.token.subject = policy_subject;
        let signature = signing_key.sign(opt_in.token.content_hash().as_bytes());
        opt_in.token.signature = hex::encode(signature.to_bytes());

        Ok(CorpusProcessAuthority {
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            config_toml: config
                .to_toml()
                .context("serialize signed corpus child-process policy")?,
        })
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn is_multicall_uutils_binary(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|text| text.contains("/cargo/bin/coreutils/") || text.contains("/uutils"))
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn resolve_corpus_process_executable(alias: &str) -> Result<ChildProcessExecutablePolicy> {
    if !CORPUS_PROCESS_ALIASES.contains(&alias) {
        bail!("undeclared corpus process executable alias {alias:?}");
    }
    let resolved = resolve_fixed_path_executable(alias)?;
    // On Ubuntu 26.04, default coreutils symlinks point to multicall
    // uutils binaries that require `/proc/self/exe` basename matching; prefer
    // the companion standalone root-owned `gnu<alias>` binary when installed
    // in the same fixed system PATH.
    let executable = if is_multicall_uutils_binary(&resolved.path) {
        let gnu_alias = format!("gnu{alias}");
        resolve_fixed_path_executable(&gnu_alias).unwrap_or(resolved)
    } else {
        resolved
    };
    // Confined workers can be forbidden from executing anonymous memfds.
    // Sign an explicit named-inode grant only for these fixed system tools.
    // The host provider must independently validate the complete protected
    // path, capabilities and digest before this run's authority is issued.
    let mut policy = frankenengine_extension_host::process_spawn::ProcessSpawnPolicy::default();
    let canonical = policy
        .authorize_trusted_system_executable(&executable.path)
        .with_context(|| format!("verify protected corpus utility for alias {alias:?}"))?;
    if Path::new(&canonical) != executable.path
        || !policy
            .allowed_executables
            .get(&canonical)
            .is_some_and(|digest| hex::encode(digest) == executable.sha256)
    {
        bail!("corpus process executable changed during authorization for alias {alias:?}");
    }
    Ok(ChildProcessExecutablePolicy {
        path: executable.path,
        sha256: executable.sha256,
        trusted_system: true,
    })
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[derive(Debug)]
struct ResolvedExecutable {
    path: PathBuf,
    sha256: String,
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn resolve_fixed_path_executable(alias: &str) -> Result<ResolvedExecutable> {
    resolve_fixed_path_executable_in(alias, CORPUS_PROCESS_FIXED_PATH)
}

/// Search `search_path` for `alias`. Missing or non-executable entries are
/// skipped. An *insecure* first hit (non-root, symlink, group/world-writable)
/// is also skipped so a later uid0 system binary can still be admitted. The
/// uid0 / no-symlink / no group-write checks themselves are not relaxed.
#[cfg(all(feature = "engine", target_os = "linux"))]
fn resolve_fixed_path_executable_in(alias: &str, search_path: &str) -> Result<ResolvedExecutable> {
    let mut last_rejection: Option<String> = None;
    for directory in std::env::split_paths(search_path) {
        let candidate = directory.join(alias);
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            continue;
        }
        match admit_fixed_path_executable(alias, &candidate) {
            Ok(resolved) => return Ok(resolved),
            Err(error) => last_rejection = Some(error.to_string()),
        }
    }
    match last_rejection {
        Some(reason) => bail!(
            "required corpus executable alias `{alias}` had no secure match in fixed PATH {search_path}: {reason}"
        ),
        None => bail!(
            "required corpus executable alias `{alias}` was not found in fixed PATH {search_path}"
        ),
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn admit_fixed_path_executable(alias: &str, candidate: &Path) -> Result<ResolvedExecutable> {
    let canonical = candidate
        .canonicalize()
        .with_context(|| format!("canonicalize corpus executable {}", candidate.display()))?;
    let canonical_metadata = std::fs::symlink_metadata(&canonical)
        .with_context(|| format!("inspect corpus executable {}", canonical.display()))?;
    if !canonical_metadata.is_file()
        || canonical_metadata.file_type().is_symlink()
        || canonical_metadata.permissions().mode() & 0o111 == 0
        || canonical_metadata.uid() != 0
        || canonical_metadata.permissions().mode() & 0o022 != 0
    {
        bail!(
            "corpus executable alias `{alias}` resolved to insecure path {}",
            canonical.display()
        );
    }
    for ancestor in canonical.ancestors().skip(1) {
        let metadata = std::fs::symlink_metadata(ancestor).with_context(|| {
            format!(
                "inspect corpus executable ancestor {} for alias `{alias}`",
                ancestor.display()
            )
        })?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
        {
            bail!(
                "corpus executable alias `{alias}` has insecure ancestor {}",
                ancestor.display()
            );
        }
    }
    Ok(ResolvedExecutable {
        sha256: sha256_file(&canonical)?,
        path: canonical,
    })
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open corpus executable {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("hash corpus executable {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(feature = "engine")]
fn unix_time_millis() -> Result<u64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before Unix epoch")?;
    u64::try_from(elapsed.as_millis()).context("system time exceeds supported milliseconds")
}

#[cfg(feature = "engine")]
fn stage_identical_corpus_config_in_dirs(
    authority: &CorpusProcessAuthority,
    directories: &[&Path],
) -> Result<()> {
    for directory in directories {
        let path = directory.join("franken_node.toml");
        std::fs::write(&path, authority.config_toml.as_bytes())
            .with_context(|| format!("stage signed corpus config {}", path.display()))?;
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn configure_child_process_leg_environment(command: &mut Command) {
    command
        .env("PATH", CORPUS_PROCESS_FIXED_PATH)
        .env_remove(CORPUS_PROCESS_ALLOWED_ENV_KEY);
}

#[cfg(all(feature = "engine", unix))]
fn resolve_reference_executable(runtime: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH")
        .with_context(|| format!("PATH is unavailable while resolving {runtime}"))?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(runtime);
        if !candidate.is_file() {
            continue;
        }
        return candidate
            .canonicalize()
            .with_context(|| format!("canonicalize {runtime} executable {}", candidate.display()));
    }
    bail!("{runtime} is required for the corpus reference leg but was not found on PATH")
}

#[cfg(all(feature = "engine", not(unix)))]
fn resolve_reference_executable(runtime: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(runtime))
}

// Probe startup is supervised too: a hung --version, identity script or
// init process must not stall the corpus before its first timed case.
#[cfg(feature = "engine")]
fn run_probe(command: &mut Command) -> Result<Output> {
    #[cfg(target_os = "linux")]
    {
        corpus_process::probe(command, Duration::from_secs(10))
    }
    #[cfg(not(target_os = "linux"))]
    {
        command.output().context("execute runtime probe")
    }
}

#[cfg(feature = "engine")]
fn runtime_version(executable: &Path, runtime: &str) -> Result<String> {
    let output = run_probe(Command::new(executable).arg("--version"))
        .with_context(|| format!("{runtime} --version failed"))?;
    if !output.status.success() {
        bail!("{runtime} --version exited nonzero; cannot pin the reference runtime version");
    }
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if version.is_empty() || version.len() > 128 {
        bail!("{runtime} --version returned an invalid version string");
    }
    Ok(version)
}

#[cfg(feature = "engine")]
fn validate_node_identity(executable: &Path) -> Result<()> {
    let output = run_probe(Command::new(executable).args([
        "-e",
        "process.stdout.write(`${process.release?.name}|${typeof Bun}`)",
    ]))
    .context("execute Node.js identity probe")?;
    let identity = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || identity != "node|undefined" {
        bail!(
            "Node.js identity probe failed: expected `node|undefined`, got {:?} (exit {:?}); refusing a Bun shim or unknown executor",
            identity,
            output.status.code()
        );
    }
    Ok(())
}

#[cfg(all(feature = "engine", unix))]
fn ensure_distinct_reference_executables(bun: &Path, node: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let bun_metadata = std::fs::metadata(bun)
        .with_context(|| format!("inspect Bun executable {}", bun.display()))?;
    let node_metadata = std::fs::metadata(node)
        .with_context(|| format!("inspect Node.js executable {}", node.display()))?;
    if bun == node
        || (bun_metadata.dev() == node_metadata.dev() && bun_metadata.ino() == node_metadata.ino())
    {
        bail!(
            "node and bun reference legs resolve to the same executable; refusing degenerate triad"
        );
    }
    Ok(())
}

#[cfg(all(feature = "engine", not(unix)))]
fn ensure_distinct_reference_executables(bun: &Path, node: &Path) -> Result<()> {
    if bun == node {
        bail!(
            "node and bun reference legs resolve to the same executable; refusing degenerate triad"
        );
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn run_leg(mut command: Command, timeout: Duration) -> Result<LegCapture> {
    run_leg_after_spawn(&mut command, timeout, |_| Ok(()))
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn create_corpus_authority_socket_directory(preferred_root: &Path) -> Result<tempfile::TempDir> {
    use std::os::unix::ffi::OsStrExt as _;

    // Keep `<dir>/process-authority-<32-hex>.sock\0` below both Linux (108 B)
    // and macOS (104 B) `sockaddr_un.sun_path` limits. RCH and containerized CI
    // runners routinely supply a `TMPDIR` whose prefix alone exceeds `SUN_LEN`.
    const PREFIX: &str = "fn-pa-";
    const RANDOM_BYTES: usize = 12;
    const SOCKET_NAME_BYTES: usize = "process-authority-".len() + 32 + ".sock".len();
    const MAX_UNIX_SOCKET_PATH_BYTES: usize = 104;

    let canonical_preferred = preferred_root
        .canonicalize()
        .ok()
        .filter(|path| path.is_absolute() && path.to_str().is_some());
    let chosen_root = match canonical_preferred.as_deref() {
        Some(path) => {
            let projected_bytes = path
                .as_os_str()
                .as_bytes()
                .len()
                .saturating_add(1 + PREFIX.len() + RANDOM_BYTES + 1 + SOCKET_NAME_BYTES + 1);
            if projected_bytes < MAX_UNIX_SOCKET_PATH_BYTES {
                path
            } else {
                Path::new("/tmp")
            }
        }
        None => Path::new("/tmp"),
    };

    let mut builder = tempfile::Builder::new();
    builder
        .prefix(PREFIX)
        .rand_bytes(RANDOM_BYTES)
        .permissions(std::fs::Permissions::from_mode(0o700));
    builder.tempdir_in(chosen_root).with_context(|| {
        format!(
            "create corpus authority socket directory under {}",
            chosen_root.display()
        )
    })
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn run_leg_with_process_authority(
    mut command: Command,
    timeout: Duration,
    authority_server: InternalCorpusProcessAuthorityServer,
) -> Result<LegCapture> {
    authority_server.configure_child_command(&mut command);
    run_leg_after_spawn(&mut command, timeout, move |child_pid| {
        authority_server.serve_once(child_pid)
    })
}

#[cfg(all(feature = "engine", target_os = "linux"))]
fn run_leg_after_spawn(
    command: &mut Command,
    timeout: Duration,
    after_spawn: impl FnOnce(u32) -> Result<()>,
) -> Result<LegCapture> {
    let captured = corpus_process::capture(command, timeout, MAX_LEG_OUTPUT_BYTES, |pid| {
        after_spawn(pid).context("authenticate corpus process-authority child")
    })?;
    let timed_out = captured.timed_out;
    let exit_code = captured.status.code();
    let convert = |stream: corpus_process::CapturedStream| PipeDrainResult {
        retained_bytes: stream.retained_bytes,
        sha256: stream.sha256,
        total_bytes: stream.total_bytes,
        capture_truncated: stream.capture_truncated,
    };
    let stdout = convert(captured.stdout);
    let stderr = convert(captured.stderr);
    Ok(LegCapture {
        comparison: runtime_comparison(&stdout, &stderr, timed_out, exit_code),
        observation: RuntimeLegObservation {
            stdout_digest: stdout.sha256,
            stderr_digest: stderr.sha256,
            stdout_bytes: stdout.total_bytes,
            stderr_bytes: stderr.total_bytes,
            stdout_truncated: stdout.capture_truncated,
            stderr_truncated: stderr.capture_truncated,
            exit_code,
            termination_kind: if timed_out {
                "timed_out"
            } else if exit_code.is_some() {
                "exited"
            } else {
                "signal_or_unknown"
            }
            .to_owned(),
            timed_out,
            elapsed_ms: captured.elapsed_ms,
        },
        stdout_excerpt: sanitize_reason_excerpt(&stdout.retained_bytes),
        stderr_excerpt: sanitize_reason_excerpt(&stderr.retained_bytes),
    })
}

#[cfg(all(feature = "engine", not(target_os = "linux")))]
fn run_leg_after_spawn(
    command: &mut Command,
    timeout: Duration,
    after_spawn: impl FnOnce(u32) -> Result<()>,
) -> Result<LegCapture> {
    let supervised_started = Instant::now();
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .with_context(|| format!("spawn runtime leg {command:?}"))?;
    let stdout = child
        .stdout
        .take()
        .context("runtime leg stdout pipe unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("runtime leg stderr pipe unavailable")?;
    let stdout_thread = drain_capped(stdout);
    let stderr_thread = drain_capped(stderr);
    if let Err(error) = after_spawn(child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        let stdout = stdout_thread.join().ok().and_then(|result| result.ok());
        let stderr = stderr_thread.join().ok().and_then(|result| result.ok());
        let stdout = stdout
            .as_ref()
            .map_or(&[][..], |result| result.retained_bytes.as_slice());
        let stderr = stderr
            .as_ref()
            .map_or(&[][..], |result| result.retained_bytes.as_slice());
        let diagnostic = sanitize_reason_excerpt(if stderr.is_empty() { stdout } else { stderr });
        let context = if diagnostic.is_empty() {
            "authenticate corpus process-authority child".to_string()
        } else {
            format!("authenticate corpus process-authority child: {diagnostic}")
        };
        return Err(error).context(context);
    }

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait().context("poll runtime leg")? {
            Some(status) => break status,
            None => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().context("reap timed-out runtime leg")?;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };

    let stdout = stdout_thread
        .join()
        .map_err(|_| anyhow::anyhow!("runtime leg stdout drain thread panicked"))?
        .context("read runtime leg stdout")?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| anyhow::anyhow!("runtime leg stderr drain thread panicked"))?
        .context("read runtime leg stderr")?;

    let exit_code = status.code();
    let comparison = runtime_comparison(&stdout, &stderr, timed_out, exit_code);
    let elapsed_ms = u64::try_from(supervised_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(LegCapture {
        comparison,
        observation: RuntimeLegObservation {
            stdout_digest: stdout.sha256,
            stderr_digest: stderr.sha256,
            stdout_bytes: stdout.total_bytes,
            stderr_bytes: stderr.total_bytes,
            stdout_truncated: stdout.capture_truncated,
            stderr_truncated: stderr.capture_truncated,
            exit_code,
            termination_kind: if timed_out {
                "timed_out".to_string()
            } else if exit_code.is_some() {
                "exited".to_string()
            } else {
                "signal_or_unknown".to_string()
            },
            timed_out,
            elapsed_ms,
        },
        stdout_excerpt: sanitize_reason_excerpt(&stdout.retained_bytes),
        stderr_excerpt: sanitize_reason_excerpt(&stderr.retained_bytes),
    })
}

#[cfg(feature = "engine")]
fn sanitize_reason_excerpt(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    if let Some(index) = line.find("fix_command=") {
        line.truncate(index);
    }
    let mut cleaned: String = line
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.chars().count() > TRACKING_REASON_MAX_CHARS {
        cleaned = cleaned.chars().take(TRACKING_REASON_MAX_CHARS).collect();
    }
    cleaned
}

#[cfg(feature = "engine")]
fn create_corpus_state_home() -> Result<tempfile::TempDir> {
    let state_home = tempfile::TempDir::new().context("create corpus state home dir")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(state_home.path(), std::fs::Permissions::from_mode(0o700))
            .context("secure corpus state home dir")?;
    }
    Ok(state_home)
}

#[cfg(any(feature = "engine", test))]
const fn should_rotate_corpus_state_home(observation: &RuntimeLegObservation) -> bool {
    observation.timed_out || observation.exit_code.is_none()
}

/// Execute the full corpus. Returns per-case outcomes in corpus order.
///
/// Fail-closed preconditions: bun must be on PATH and the current binary must
/// be able to bootstrap a valid workspace via its own `init`; either failing
/// aborts before any case runs.
#[cfg(feature = "engine")]
pub fn run_corpus(
    snapshot: &CorpusSnapshot,
    case_timeout: Duration,
    require_node_reference: bool,
    policy: Profile,
) -> Result<CorpusRunResult> {
    use crate::runtime::nversion_oracle::{
        BoundaryScope, CheckOutcome, RuntimeEntry, RuntimeOracle,
    };

    if snapshot.cases.is_empty() {
        bail!("no corpus cases to run");
    }

    let current_exe =
        crate::resolve_product_cli_executable().context("resolve current executable")?;

    // Isolate protected native-session evidence in a run-scoped state home
    // outside every workspace/case root so repeated corpus sweeps never exhaust
    // the operator's global `~/.local/state/franken-node` store.
    let mut state_home = create_corpus_state_home()?;

    // Bootstrap ONE fail-closed-valid workspace template exactly as an
    // operator would (`franken-node init`), then clone it into every leg. The
    // franken leg needs this for config validation, while the reference legs
    // need the same visible filesystem scaffold so guest `readdir('.')`
    // observations compare runtime semantics rather than different sandboxes.
    let template = tempfile::TempDir::new().context("create workspace template dir")?;
    let mut init_cmd = Command::new(&current_exe);
    init_cmd
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(template.path())
        .env("XDG_STATE_HOME", state_home.path());
    #[cfg(windows)]
    init_cmd.env("LOCALAPPDATA", state_home.path());
    let init = run_probe(&mut init_cmd).context("bootstrap workspace template via init")?;
    if !init.status.success() {
        bail!(
            "workspace template init failed (exit {:?}): {}",
            init.status.code(),
            String::from_utf8_lossy(&init.stderr)
        );
    }
    preflight_snapshot_targets(snapshot, template.path())?;

    // Reference-leg availability and version pin are checked only after every
    // staged destination has passed collision preflight, so an invalid later
    // case cannot cause an earlier external runtime invocation.
    // Resolve Bun before any child-process case replaces the guest's PATH with
    // the signed fixed value. Command lookup otherwise consults that guest
    // environment at spawn time and can lose a valid Bun installed elsewhere.
    let bun_executable = resolve_reference_executable("bun")?;
    let bun_version = runtime_version(&bun_executable, "bun")?;
    let node_runtime = if require_node_reference {
        let executable = resolve_reference_executable("node")?;
        ensure_distinct_reference_executables(&bun_executable, &executable)?;
        validate_node_identity(&executable)?;
        let version = runtime_version(&executable, "node")?;
        Some((executable, version))
    } else {
        None
    };

    let mut outcomes = Vec::with_capacity(snapshot.cases.len());
    for snapshot_case in &snapshot.cases {
        let case = &snapshot_case.case;
        let family = snapshot
            .families
            .get(&snapshot_case.family_key)
            .with_context(|| {
                format!("snapshot family `{}` is missing", snapshot_case.family_key)
            })?;

        // All isolated legs live under one canonical per-case root. Process
        // authority can therefore commit one honest cwd jail into the exact
        // same TOML bytes without letting Bun's filesystem mutations reach the
        // Franken leg.
        let case_run_root = tempfile::TempDir::new().context("create per-case corpus run root")?;
        let canonical_run_root = case_run_root
            .path()
            .canonicalize()
            .context("canonicalize per-case corpus run root")?;
        let bun_dir = canonical_run_root.join("bun");
        let node_dir = node_runtime
            .as_ref()
            .map(|_| canonical_run_root.join("node"));
        let franken_dir = canonical_run_root.join("franken");
        std::fs::create_dir(&bun_dir).context("create bun leg sandbox")?;
        if let Some(node_dir) = &node_dir {
            std::fs::create_dir(node_dir).context("create node leg sandbox")?;
        }
        std::fs::create_dir(&franken_dir).context("create franken leg sandbox")?;

        copy_dir_recursive(template.path(), &bun_dir, 0)
            .context("clone workspace template into bun leg sandbox")?;
        stage_snapshot_case(snapshot_case, family, &bun_dir)
            .context("stage bun leg executable inputs")?;
        if let Some(node_dir) = &node_dir {
            copy_dir_recursive(template.path(), node_dir, 0)
                .context("clone workspace template into node leg sandbox")?;
            stage_snapshot_case(snapshot_case, family, node_dir)
                .context("stage node leg executable inputs")?;
        }
        copy_dir_recursive(template.path(), &franken_dir, 0)
            .context("clone workspace template into franken leg sandbox")?;
        stage_snapshot_case(snapshot_case, family, &franken_dir)
            .context("stage franken leg executable inputs")?;

        let process_authority = if case.api_family == CHILD_PROCESS_FAMILY {
            let authority = corpus_process_authority(
                &template.path().join("franken_node.toml"),
                &canonical_run_root,
                case_timeout,
                policy,
            )
            .with_context(|| {
                format!(
                    "provision run-scoped child-process authority for case `{}`",
                    case.test_id
                )
            })?;
            let mut directories = vec![bun_dir.as_path(), franken_dir.as_path()];
            if let Some(node_dir) = &node_dir {
                directories.push(node_dir.as_path());
            }
            stage_identical_corpus_config_in_dirs(&authority, &directories)?;
            Some(authority)
        } else {
            None
        };

        // Reference leg sandbox: same workspace scaffold as the franken leg so
        // filesystem-observing fixtures receive identical ambient inputs.
        let mut bun_cmd = Command::new(&bun_executable);
        if snapshot_case.project_files.is_some() {
            bun_cmd.arg("--no-install");
            remove_project_loader_overrides(&mut bun_cmd);
        }
        bun_cmd
            .arg(&snapshot_case.staged_relative_path)
            .current_dir(&bun_dir);
        configure_runtime_leg_environment(&mut bun_cmd, case.suppress_runtime_warnings);
        if process_authority.is_some() {
            configure_child_process_leg_environment(&mut bun_cmd);
        }

        let mut node_cmd =
            node_runtime
                .as_ref()
                .zip(node_dir.as_ref())
                .map(|((node_executable, _), node_dir)| {
                    let mut command = Command::new(node_executable);
                    if snapshot_case.project_files.is_some() {
                        command.arg("--no-global-search-paths");
                        remove_project_loader_overrides(&mut command);
                    }
                    command
                        .arg(&snapshot_case.staged_relative_path)
                        .current_dir(node_dir);
                    configure_runtime_leg_environment(&mut command, case.suppress_runtime_warnings);
                    if process_authority.is_some() {
                        configure_child_process_leg_environment(&mut command);
                    }
                    command
                });

        // Franken leg sandbox: cloned workspace template + case file.
        let mut franken_cmd = Command::new(&current_exe);
        franken_cmd
            .arg("run")
            .arg(&snapshot_case.staged_relative_path)
            .arg("--console-only")
            .arg("--policy")
            .arg(policy.to_string())
            .arg("--runtime")
            .arg("franken-engine")
            .arg("--engine-bin")
            .arg(&current_exe)
            .current_dir(&franken_dir)
            .env("XDG_STATE_HOME", state_home.path());
        #[cfg(windows)]
        franken_cmd.env("LOCALAPPDATA", state_home.path());
        if snapshot_case.project_files.is_some() {
            franken_cmd.arg("--frozen-modules");
            remove_project_loader_overrides(&mut franken_cmd);
        }
        configure_runtime_leg_environment(&mut franken_cmd, case.suppress_runtime_warnings);
        if process_authority.is_some() {
            configure_child_process_leg_environment(&mut franken_cmd);
        }

        let (bun_leg, node_leg, franken_leg) = match process_authority {
            Some(authority) => {
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (authority, bun_cmd, node_cmd, franken_cmd);
                    bail!("corpus child-process authority is supported only on Linux");
                }
                #[cfg(target_os = "linux")]
                {
                    // Run the authenticated leg first so even the CLI's
                    // operator-selected 600-second case bound cannot consume
                    // most of the deliberately capped 15-minute token TTL in
                    // the independent Bun leg.
                    let socket_directory =
                        create_corpus_authority_socket_directory(&std::env::temp_dir())?;
                    let canonical_socket_directory = socket_directory
                        .path()
                        .canonicalize()
                        .context("canonicalize corpus authority socket directory")?;
                    let server = InternalCorpusProcessAuthorityServer::bind(
                        &canonical_socket_directory,
                        authority.public_key_hex,
                    )
                    .context("bind corpus process-authority server")?;
                    let franken_leg =
                        run_leg_with_process_authority(franken_cmd, case_timeout, server)
                            .with_context(|| {
                                format!("franken leg failed to launch for case `{}`", case.test_id)
                            })?;
                    let bun_leg = run_leg(bun_cmd, case_timeout).with_context(|| {
                        format!("bun leg failed to launch for case `{}`", case.test_id)
                    })?;
                    let node_leg = node_cmd
                        .take()
                        .map(|command| {
                            run_leg(command, case_timeout).with_context(|| {
                                format!("node leg failed to launch for case `{}`", case.test_id)
                            })
                        })
                        .transpose()?;
                    (bun_leg, node_leg, franken_leg)
                }
            }
            None => {
                let bun_leg = run_leg(bun_cmd, case_timeout).with_context(|| {
                    format!("bun leg failed to launch for case `{}`", case.test_id)
                })?;
                let franken_leg = run_leg(franken_cmd, case_timeout).with_context(|| {
                    format!("franken leg failed to launch for case `{}`", case.test_id)
                })?;
                let node_leg = node_cmd
                    .take()
                    .map(|command| {
                        run_leg(command, case_timeout).with_context(|| {
                            format!("node leg failed to launch for case `{}`", case.test_id)
                        })
                    })
                    .transpose()?;
                (bun_leg, node_leg, franken_leg)
            }
        };

        // A timed-out or signal-killed native process bypasses `Drop` and leaves
        // an unfinalized pending reservation (`MAX_OUTCOME_BYTES`) in
        // `native-sessions.db`. Rotate the scratch state home after such a leg
        // so a burst of slow cases cannot exhaust `MAX_RESERVED_BYTES` and
        // poison later API families in the same corpus sweep.
        if should_rotate_corpus_state_home(&franken_leg.observation) {
            state_home = create_corpus_state_home()?;
        }

        // Adjudicate through the real N-version oracle. Node is the
        // compatibility spec; bun is a second reference. The native engine is
        // the runtime under test.
        let mut oracle = RuntimeOracle::new(&format!("ccg:{}", case.test_id), 100);
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "bun".to_string(),
                runtime_name: "bun".to_string(),
                version: bun_version.clone(),
                is_reference: true,
            })
            .map_err(|err| anyhow::anyhow!("oracle registration failed for bun: {err}"))?;
        if let (Some((_, node_version)), Some(_)) = (&node_runtime, &node_leg) {
            oracle
                .register_runtime(RuntimeEntry {
                    runtime_id: "node".to_string(),
                    runtime_name: "node".to_string(),
                    version: node_version.clone(),
                    is_reference: true,
                })
                .map_err(|err| anyhow::anyhow!("oracle registration failed for node: {err}"))?;
        }
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "franken-engine-native".to_string(),
                runtime_name: "franken-engine-native".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                is_reference: false,
            })
            .map_err(|err| anyhow::anyhow!("oracle registration failed for franken leg: {err}"))?;
        let mut outputs = BTreeMap::new();
        outputs.insert("bun".to_string(), bun_leg.comparison.clone());
        if let Some(node_leg) = &node_leg {
            outputs.insert("node".to_string(), node_leg.comparison.clone());
        }
        outputs.insert(
            "franken-engine-native".to_string(),
            franken_leg.comparison.clone(),
        );
        let check = oracle
            .run_cross_check(
                &format!("ccg:{}:check", case.test_id),
                BoundaryScope::IO,
                &snapshot_case.source_bytes,
                &outputs,
            )
            .map_err(|err| anyhow::anyhow!("oracle cross-check failed: {err}"))?;

        let observations_complete = [&bun_leg, &franken_leg]
            .into_iter()
            .chain(node_leg.iter())
            .all(|leg| {
                !leg.observation.timed_out
                    && !leg.observation.stdout_truncated
                    && !leg.observation.stderr_truncated
            });
        let oracle_agreed = matches!(check.outcome, Some(CheckOutcome::Agree { .. }));
        let agreed = lockstep_case_passed(
            observations_complete,
            oracle_agreed,
            &bun_leg,
            node_leg.as_ref(),
            &franken_leg,
        );
        let (status, failure_reason): (&'static str, Option<String>) = if agreed {
            ("pass", None)
        } else {
            (
                "fail",
                Some(classify_failure(&bun_leg, node_leg.as_ref(), &franken_leg)),
            )
        };
        let mut runtime_observations = BTreeMap::from([
            ("bun".to_string(), bun_leg.observation.clone()),
            (
                "franken-engine-native".to_string(),
                franken_leg.observation.clone(),
            ),
        ]);
        if let Some(node_leg) = &node_leg {
            runtime_observations.insert("node".to_string(), node_leg.observation.clone());
        }
        outcomes.push(CaseOutcome {
            test_id: case.test_id.clone(),
            api_family: case.api_family.clone(),
            band: case.band.clone(),
            risk_band: case.risk_band.clone(),
            status,
            failure_reason,
            investigation_bead_id: case.investigation_bead_id.clone(),
            runtime_observations,
        });
    }

    Ok(CorpusRunResult {
        outcomes,
        runtimes: CorpusRuntimeVersions {
            bun: bun_version,
            node: node_runtime.map(|(_, version)| version),
        },
    })
}

#[cfg(feature = "engine")]
fn classify_failure(bun: &LegCapture, node: Option<&LegCapture>, franken: &LegCapture) -> String {
    if bun.observation.timed_out
        || node.is_some_and(|leg| leg.observation.timed_out)
        || franken.observation.timed_out
    {
        let leg = if franken.observation.timed_out {
            "franken-engine"
        } else if node.is_some_and(|leg| leg.observation.timed_out) {
            "node reference"
        } else {
            "bun reference"
        };
        return format!("lockstep divergence: {leg} leg timed out");
    }
    if bun.observation.stdout_truncated
        || bun.observation.stderr_truncated
        || node
            .is_some_and(|leg| leg.observation.stdout_truncated || leg.observation.stderr_truncated)
        || franken.observation.stdout_truncated
        || franken.observation.stderr_truncated
    {
        let leg = if franken.observation.stdout_truncated || franken.observation.stderr_truncated {
            "franken-engine"
        } else if node
            .is_some_and(|leg| leg.observation.stdout_truncated || leg.observation.stderr_truncated)
        {
            "node reference"
        } else {
            "bun reference"
        };
        return format!("lockstep divergence: {leg} leg output exceeded the capture budget");
    }
    if let Some(node) = node
        && node.comparison != bun.comparison
    {
        if node.comparison == franken.comparison
            && node.observation.exit_code == Some(0)
            && franken.observation.exit_code == Some(0)
        {
            return "lockstep divergence: node and bun reference legs disagree (franken matched node; observations incomplete)".to_string();
        }
        return "lockstep divergence: node and bun reference legs disagree".to_string();
    }
    match (bun.observation.exit_code, franken.observation.exit_code) {
        (Some(0), Some(0)) => {
            let bun_excerpt = if bun.stdout_excerpt.is_empty() {
                String::new()
            } else {
                format!(", bun_excerpt={}", bun.stdout_excerpt)
            };
            let franken_excerpt = if franken.stdout_excerpt.is_empty() {
                String::new()
            } else {
                format!(", franken_excerpt={}", franken.stdout_excerpt)
            };
            format!(
                "lockstep divergence: output mismatch vs bun reference (bun_stdout_bytes={}, franken_stdout_bytes={}{bun_excerpt}{franken_excerpt})",
                bun.observation.stdout_bytes, franken.observation.stdout_bytes
            )
        }
        (Some(0), other) => {
            if franken.stderr_excerpt.is_empty() {
                format!(
                    "lockstep divergence: franken-engine leg refused or crashed (exit {:?}, stderr_sha256={})",
                    other, franken.observation.stderr_digest
                )
            } else {
                // Excerpt first so a later 200-char tracking cap keeps the
                // diagnostic instead of only the 71-char sha256 prefix.
                format!(
                    "lockstep divergence: franken-engine leg refused or crashed (exit {:?}, excerpt={}, stderr_sha256={})",
                    other, franken.stderr_excerpt, franken.observation.stderr_digest
                )
            }
        }
        (other, Some(0)) => format!(
            "lockstep divergence: bun reference leg exited {:?} while franken leg exited 0",
            other
        ),
        (bun_exit, franken_exit) => format!(
            "lockstep divergence: both legs failed with divergent diagnostics (bun exit {bun_exit:?}, franken exit {franken_exit:?})"
        ),
    }
}

/// Node is the compatibility spec.
///
/// Unanimous triad output is a pass. When Node and Bun disagree, matching Node
/// (byte-identical comparison, both exit 0) is a pass. Matching only Bun, or
/// matching neither, stays fail. `child_process` native-eval aborts never match
/// Node's successful exit, so they are not recategorized as pass.
#[cfg(feature = "engine")]
fn lockstep_case_passed(
    observations_complete: bool,
    oracle_agreed: bool,
    bun: &LegCapture,
    node: Option<&LegCapture>,
    franken: &LegCapture,
) -> bool {
    if !observations_complete || (!oracle_agreed && node.is_none()) {
        return false;
    }
    // Agreement proves equality, not success: matching crashes and
    // policy refusals are failures. Share the artifact admission rule.
    let mut observations = BTreeMap::from([
        (
            "bun".to_string(),
            LockstepObservationKey::from(&bun.observation),
        ),
        (
            "franken-engine-native".to_string(),
            LockstepObservationKey::from(&franken.observation),
        ),
    ]);
    if let Some(node) = node {
        observations.insert(
            "node".to_string(),
            LockstepObservationKey::from(&node.observation),
        );
    }
    let reference = node.unwrap_or(bun);
    reference.comparison == franken.comparison
        && passing_lockstep_observations_are_consistent(&observations).is_ok()
}

/// Stable class for `failing_tests_tracking`. Does not change pass/fail.
///
/// `child_process` native-eval aborts stay `fail` (do not recategorize deny as
/// pass). They are labeled `native_eval_abort` so they are not conflated with
/// other engine crashes.
fn corpus_failure_class(reason: &str, api_family: &str) -> &'static str {
    if reason.contains("timed out") {
        "timeout"
    } else if reason.contains("node and bun reference legs disagree") {
        "reference_disagree"
    } else if reason.contains("refused or crashed") {
        if api_family == "child_process" {
            "native_eval_abort"
        } else {
            "engine_crash"
        }
    } else if reason.contains("output mismatch") {
        "output_mismatch"
    } else {
        "lockstep_divergence"
    }
}

fn franken_matches_node_observation(outcome: &CaseOutcome) -> Option<bool> {
    let node = outcome.runtime_observations.get("node")?;
    let franken = outcome.runtime_observations.get("franken-engine-native")?;
    Some(
        node.stdout_digest == franken.stdout_digest
            && node.stderr_digest == franken.stderr_digest
            && node.exit_code == franken.exit_code,
    )
}

/// Timing-free fingerprint of one lockstep leg. Elapsed time is not part of
/// Node-canonical equality.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct LockstepObservationKey {
    pub(crate) stdout_digest: String,
    pub(crate) stderr_digest: String,
    pub(crate) stdout_bytes: u64,
    pub(crate) stderr_bytes: u64,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) termination_kind: String,
    pub(crate) timed_out: bool,
}

impl From<&RuntimeLegObservation> for LockstepObservationKey {
    fn from(observation: &RuntimeLegObservation) -> Self {
        Self {
            stdout_digest: observation.stdout_digest.clone(),
            stderr_digest: observation.stderr_digest.clone(),
            stdout_bytes: observation.stdout_bytes,
            stderr_bytes: observation.stderr_bytes,
            stdout_truncated: observation.stdout_truncated,
            stderr_truncated: observation.stderr_truncated,
            exit_code: observation.exit_code,
            termination_kind: observation.termination_kind.clone(),
            timed_out: observation.timed_out,
        }
    }
}

/// Node is the compatibility spec.
///
/// A passing triad row may have Bun diverge when franken matches Node
/// (both exit 0). Dyad rows still require unanimous bun+franken evidence.
/// `child_process` native-eval aborts never match Node's successful exit, so
/// they cannot become pass through this check.
pub(crate) fn passing_lockstep_observations_are_consistent(
    observations: &BTreeMap<String, LockstepObservationKey>,
) -> Result<(), String> {
    let Some(franken) = observations.get("franken-engine-native") else {
        return Err("cannot pass without franken-engine-native".to_string());
    };
    let Some(bun) = observations.get("bun") else {
        return Err("cannot pass without the bun reference".to_string());
    };
    if observations
        .keys()
        .any(|id| !matches!(id.as_str(), "bun" | "node" | "franken-engine-native"))
    {
        return Err("cannot pass with an unrecognized runtime identity".to_string());
    }
    // This also protects callers outside the outer digest verifier.
    if observations.values().any(|observation| {
        observation.timed_out || observation.stdout_truncated || observation.stderr_truncated
    }) {
        return Err("cannot pass with timed-out or truncated evidence".to_string());
    }
    let node = observations.get("node");
    let reference = node.unwrap_or(bun);
    if reference != franken {
        if node.is_some() {
            return Err("cannot pass unless franken matches the node reference".to_string());
        }
        return Err("cannot pass with divergent evidence".to_string());
    }
    if reference.exit_code != Some(0)
        || franken.exit_code != Some(0)
        || reference.termination_kind != "exited"
        || franken.termination_kind != "exited"
    {
        return Err("cannot pass without successful reference and franken exits".to_string());
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn stage_snapshot_case(case: &SnapshotCase, family: &SnapshotFamily, sandbox: &Path) -> Result<()> {
    write_staged_input(
        sandbox,
        &case.staged_relative_path,
        &case.source_bytes,
        "corpus case",
    )?;
    for support in case
        .project_files
        .as_deref()
        .unwrap_or(&family.support_files)
    {
        write_staged_input(
            sandbox,
            &support.staged_relative_path,
            &support.bytes,
            "corpus support file",
        )?;
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn write_staged_input(
    sandbox: &Path,
    relative_path: &Path,
    bytes: &[u8],
    kind: &str,
) -> Result<()> {
    let target = sandbox.join(relative_path);
    let parent = target
        .parent()
        .with_context(|| format!("{kind} target {} has no parent", target.display()))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create {kind} parent {}", parent.display()))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .with_context(|| {
            format!(
                "stage {kind} {} without overwriting an existing sandbox entry",
                target.display()
            )
        })?;
    file.write_all(bytes)
        .with_context(|| format!("write staged {kind} {}", target.display()))?;
    Ok(())
}

#[cfg(feature = "engine")]
fn preflight_snapshot_targets(snapshot: &CorpusSnapshot, template: &Path) -> Result<()> {
    for case in &snapshot.cases {
        preflight_staged_path(
            template,
            &case.staged_relative_path,
            &format!("corpus case `{}`", case.case.test_id),
        )?;
        if let Some(files) = &case.project_files {
            for file in files {
                preflight_staged_path(template, &file.staged_relative_path, "corpus project file")?;
            }
        }
    }
    for family in snapshot.families.values() {
        for support in &family.support_files {
            preflight_staged_path(
                template,
                &support.staged_relative_path,
                &format!("corpus support file `{}`", support.corpus_relative_path),
            )?;
        }
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn preflight_staged_path(template: &Path, relative_path: &Path, label: &str) -> Result<()> {
    let mut current = template.to_path_buf();
    let components: Vec<_> = relative_path.components().collect();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(component) = component else {
            bail!("{label} has a non-canonical staged path");
        };
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                let is_last = index + 1 == components.len();
                if is_last {
                    bail!(
                        "{label} would overwrite workspace template entry {}",
                        current.display()
                    );
                }
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!(
                        "{label} has a colliding workspace template parent {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("inspect {label} staging target {}", current.display())
                });
            }
        }
    }
    Ok(())
}

#[cfg(feature = "engine")]
fn copy_dir_recursive(from: &Path, to: &Path, depth: usize) -> Result<()> {
    if depth > 16 {
        bail!("workspace template nesting exceeds the copy bound");
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target, depth + 1)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
        // Symlinks in a freshly-initialized workspace template are
        // unexpected; skip rather than follow.
    }
    Ok(())
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Compare this ratio with release floors before rounding a displayed percentage.
pub fn unrounded_pass_rate_pct(passed: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let rate = (passed as f64 * 100.0) / total as f64;
    rate
}

fn pass_rate_pct(passed: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    round2((passed as f64 / total as f64) * 100.0)
}

fn aggregate<'a>(
    outcomes: &'a [CaseOutcome],
    key: impl Fn(&'a CaseOutcome) -> &'a str,
) -> BTreeMap<String, (usize, usize)> {
    let mut grouped: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for outcome in outcomes {
        let entry = grouped.entry(key(outcome).to_string()).or_insert((0, 0));
        entry.0 += 1;
        if outcome.status == "pass" {
            entry.1 += 1;
        }
    }
    grouped
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn runtime_observation_is_valid(observation: &RuntimeLegObservation) -> bool {
    let stdout_bound = u64::try_from(MAX_LEG_OUTPUT_BYTES).unwrap_or(u64::MAX);
    let stderr_bound = stdout_bound;
    let termination_is_consistent = match observation.termination_kind.as_str() {
        "timed_out" => observation.timed_out,
        "exited" => !observation.timed_out && observation.exit_code.is_some(),
        "signal_or_unknown" => !observation.timed_out && observation.exit_code.is_none(),
        _ => false,
    };
    is_sha256_digest(&observation.stdout_digest)
        && is_sha256_digest(&observation.stderr_digest)
        && observation.stdout_truncated == (observation.stdout_bytes > stdout_bound)
        && observation.stderr_truncated == (observation.stderr_bytes > stderr_bound)
        && termination_is_consistent
}

/// Release reports may tighten a charter floor. Omitted fields retain that floor.
#[derive(Debug, Serialize)]
pub struct CorpusThresholds {
    pub overall_pass_rate_min_pct: f64,
    pub per_family_pass_rate_min_pct: f64,
    pub band_pass_rate_min_pct: BTreeMap<String, f64>,
}

impl Default for CorpusThresholds {
    fn default() -> Self {
        Self {
            overall_pass_rate_min_pct: DEFAULT_OVERALL_MIN_PCT,
            per_family_pass_rate_min_pct: DEFAULT_FAMILY_FLOOR_PCT,
            band_pass_rate_min_pct: DEFAULT_BAND_FLOORS
                .into_iter()
                .map(|(band, floor)| (band.to_owned(), floor))
                .collect(),
        }
    }
}

impl CorpusThresholds {
    pub fn from_report(report: Option<&Value>) -> Result<Self> {
        let mut policy = Self::default();
        let Some(fields) = report.and_then(|doc| doc.get("thresholds")) else {
            return Ok(policy);
        };
        let fields = fields.as_object().context("thresholds must be an object")?;
        let floor = |name: &str, value: &Value, minimum: f64| -> Result<f64> {
            let percentage = value
                .as_f64()
                .filter(|v| (0.0..=100.0).contains(v))
                .with_context(|| format!("{name} must be a numeric percentage in 0..100"))?;
            Ok(percentage.max(minimum))
        };
        if let Some(value) = fields.get("overall_pass_rate_min_pct") {
            policy.overall_pass_rate_min_pct =
                floor("overall_pass_rate_min_pct", value, DEFAULT_OVERALL_MIN_PCT)?;
        }
        if let Some(value) = fields.get("per_family_pass_rate_min_pct") {
            policy.per_family_pass_rate_min_pct = floor(
                "per_family_pass_rate_min_pct",
                value,
                DEFAULT_FAMILY_FLOOR_PCT,
            )?;
        }
        if let Some(bands) = fields.get("band_pass_rate_min_pct") {
            let bands = bands
                .as_object()
                .context("band_pass_rate_min_pct must be an object")?;
            for (band, value) in bands {
                let minimum = policy
                    .band_pass_rate_min_pct
                    .entry(band.clone())
                    .or_default();
                *minimum = floor(band, value, *minimum)?;
            }
        }
        Ok(policy)
    }
}

/// Assemble the full compatibility-corpus results document from measured
/// outcomes. Pure: no subprocesses, no clock reads besides the injected
/// timestamp — unit-testable without bun.
///
/// Identity fields (`bead_id`, `title`, `section`, `trace_id`) and the
/// `proof_carrying_effects` /
/// `event_codes` blocks are carried forward from the existing artifact when
/// present so the corpus rewrite never silently drops the cross-file binding
/// the L1 verdict artifact re-checks (bd-ry7d1).
pub fn build_corpus_results_document(
    existing: Option<&Value>,
    outcomes: &[CaseOutcome],
    corpus_version: &str,
    bun_version: &str,
    generated_at_utc: &str,
    corpus_root_display: &str,
) -> Result<Value> {
    build_corpus_results_document_with_references(
        existing,
        outcomes,
        corpus_version,
        bun_version,
        None,
        generated_at_utc,
        corpus_root_display,
    )
}

/// Triad-aware results builder used by release certification. The legacy
/// builder above remains the stable Bun/product dyad entrypoint.
pub fn build_corpus_results_document_with_references(
    existing: Option<&Value>,
    outcomes: &[CaseOutcome],
    corpus_version: &str,
    bun_version: &str,
    node_version: Option<&str>,
    generated_at_utc: &str,
    corpus_root_display: &str,
) -> Result<Value> {
    if outcomes.is_empty() {
        bail!("refusing to build a corpus results document with zero outcomes");
    }
    for outcome in outcomes {
        if outcome.status != "pass" && outcome.status != "fail" {
            bail!(
                "corpus outcome `{}` has unexpected status `{}`",
                outcome.test_id,
                outcome.status
            );
        }
    }
    let mut expected_runtime_ids =
        BTreeSet::from(["bun".to_string(), "franken-engine-native".to_string()]);
    if node_version.is_some() {
        expected_runtime_ids.insert("node".to_string());
    }
    for outcome in outcomes {
        let observed_runtime_ids = outcome
            .runtime_observations
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        if observed_runtime_ids != expected_runtime_ids {
            bail!(
                "corpus outcome `{}` runtime observations {:?} do not match expected topology {:?}",
                outcome.test_id,
                observed_runtime_ids,
                expected_runtime_ids
            );
        }
        if outcome
            .runtime_observations
            .values()
            .any(|observation| !runtime_observation_is_valid(observation))
        {
            bail!(
                "corpus outcome `{}` carries a malformed runtime observation",
                outcome.test_id
            );
        }
        let has_incomplete_observation = outcome.runtime_observations.values().any(|observation| {
            observation.timed_out || observation.stdout_truncated || observation.stderr_truncated
        });
        if outcome.status == "pass" && has_incomplete_observation {
            bail!(
                "corpus outcome `{}` cannot pass with timed-out or truncated runtime evidence",
                outcome.test_id
            );
        }
        let fingerprints = outcome
            .runtime_observations
            .iter()
            .map(|(runtime_id, observation)| {
                (
                    runtime_id.clone(),
                    LockstepObservationKey::from(observation),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if outcome.status == "pass"
            && let Err(reason) = passing_lockstep_observations_are_consistent(&fingerprints)
        {
            bail!(
                "corpus outcome `{}` cannot pass with divergent runtime observations: {reason}",
                outcome.test_id
            );
        } else if outcome.status == "fail"
            && !has_incomplete_observation
            && passing_lockstep_observations_are_consistent(&fingerprints).is_ok()
        {
            bail!(
                "corpus outcome `{}` cannot fail when franken matches the node reference",
                outcome.test_id
            );
        }
    }

    let total = outcomes.len();
    let passed = outcomes.iter().filter(|o| o.status == "pass").count();
    let failed = total - passed;
    let overall_rate = pass_rate_pct(passed, total);

    let mut per_test_rows: Vec<Value> = outcomes
        .iter()
        .map(|o| {
            json!({
                "test_id": o.test_id,
                "api_family": o.api_family,
                "band": o.band,
                "risk_band": o.risk_band,
                "status": o.status,
                "runtime_observations": o.runtime_observations,
            })
        })
        .collect();
    per_test_rows.sort_by(|a, b| {
        a.get("test_id")
            .and_then(Value::as_str)
            .cmp(&b.get("test_id").and_then(Value::as_str))
    });
    let result_digest = compute_compatibility_corpus_result_digest(&per_test_rows);
    let topology = if node_version.is_some() {
        "triad"
    } else {
        "dyad"
    };
    let mut runtime_versions = BTreeMap::from([
        ("bun".to_string(), bun_version.to_string()),
        (
            "franken-engine-native".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
        ),
    ]);
    if let Some(node_version) = node_version {
        runtime_versions.insert("node".to_string(), node_version.to_string());
    }
    let runtime_observations_digest = compute_compatibility_corpus_runtime_observations_digest(
        &per_test_rows,
        COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        &result_digest,
        topology,
        &runtime_versions,
    )?;

    let family_breakdown = aggregate(outcomes, |o| o.api_family.as_str());
    let band_breakdown = aggregate(outcomes, |o| o.band.as_str());
    let api_families: Vec<Value> = family_breakdown
        .iter()
        .map(|(family, (family_total, family_passed))| {
            json!({
                "family": family,
                "total": family_total,
                "passed": family_passed,
                "pass_rate_pct": pass_rate_pct(*family_passed, *family_total),
            })
        })
        .collect();
    let bands: Vec<Value> = band_breakdown
        .iter()
        .map(|(band, (band_total, band_passed))| {
            json!({
                "band": band,
                "total": band_total,
                "passed": band_passed,
                "pass_rate_pct": pass_rate_pct(*band_passed, *band_total),
            })
        })
        .collect();

    let thresholds = CorpusThresholds::from_report(existing)?;
    let overall_min = thresholds.overall_pass_rate_min_pct;
    let family_floor = thresholds.per_family_pass_rate_min_pct;
    let band_floors = &thresholds.band_pass_rate_min_pct;
    let families_ok = family_breakdown
        .iter()
        .all(|(_, (t, p))| unrounded_pass_rate_pct(*p as u64, *t as u64) >= family_floor);
    let bands_ok = band_floors.iter().all(|(band, floor)| {
        band_breakdown
            .get(band)
            .map(|(t, p)| unrounded_pass_rate_pct(*p as u64, *t as u64))
            .unwrap_or(-1.0)
            >= *floor
    }) && band_breakdown
        .keys()
        .all(|band| band_floors.contains_key(band));
    let threshold_met = total > 0
        && unrounded_pass_rate_pct(passed as u64, total as u64) >= overall_min
        && families_ok
        && bands_ok;

    // Ratchet: only a prior GENUINE oracle run is a valid floor. When the
    // existing artifact carries authored/synthesized provenance (or none),
    // this run becomes the first genuine baseline instead of "regressing"
    // against a number nobody ever measured (bd-ihusm).
    let existing_provenance = existing
        .and_then(|doc| doc.pointer("/corpus/provenance"))
        .and_then(Value::as_str);
    let (previous_release, regression_detected) =
        if existing_provenance == Some(COMPATIBILITY_CORPUS_ONLINE_PROVENANCE) {
            let prev_rate = existing
                .and_then(|doc| doc.pointer("/totals/overall_pass_rate_pct"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let prev = json!({
                "release_version": existing
                    .and_then(|doc| doc.pointer("/corpus/franken_node_version"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
                "overall_pass_rate_pct": prev_rate,
                "corpus_version": existing
                    .and_then(|doc| doc.pointer("/corpus/corpus_version"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            });
            (prev, overall_rate < prev_rate)
        } else {
            let prev = json!({
                "release_version": env!("CARGO_PKG_VERSION"),
                "overall_pass_rate_pct": overall_rate,
                "corpus_version": corpus_version,
                "note": "first genuine lockstep-oracle-run baseline; prior committed rates \
                         were authored-fixture-expectations and are not a valid ratchet floor \
                         (bd-ihusm, bd-kfseq)",
            });
            (prev, false)
        };
    let release_blocked = !threshold_met || regression_detected;

    let mut failing_families: Vec<String> = family_breakdown
        .iter()
        .filter(|(_, (t, p))| unrounded_pass_rate_pct(*p as u64, *t as u64) < family_floor)
        .map(|(family, (t, p))| format!("{family} {:.2}%", pass_rate_pct(*p, *t)))
        .collect();
    failing_families.sort();
    let mut failing_bands: Vec<String> = band_floors
        .iter()
        .filter_map(|(band, floor)| match band_breakdown.get(band) {
            Some((t, p)) if unrounded_pass_rate_pct(*p as u64, *t as u64) >= *floor => None,
            Some((t, p)) => Some(format!(
                "{band} {:.2}% < {floor:.2}%",
                pass_rate_pct(*p, *t)
            )),
            None => Some(format!("{band} missing < {floor:.2}%")),
        })
        .chain(
            band_breakdown
                .iter()
                .filter(|(band, _)| !band_floors.contains_key(*band))
                .map(|(band, (t, _))| format!("{band} undeclared ({t} rows)")),
        )
        .collect();
    failing_bands.sort();
    let release_blocked_reason = if release_blocked {
        Some(format!(
            "genuine lockstep-oracle-run measured {overall_rate:.2}% overall \
             (required {overall_min:.2}%); families below the {family_floor:.0}% floor: [{}]; \
             bands below floor: [{}]",
            failing_families.join(", "),
            failing_bands.join(", ")
        ))
    } else {
        None
    };

    let failing_tests_tracking: Vec<Value> = outcomes
        .iter()
        .filter(|o| o.status == "fail")
        .map(|o| {
            let reason = o
                .failure_reason
                .clone()
                .unwrap_or_else(|| "behavioral divergence against lockstep oracle".to_string());
            json!({
                "test_id": o.test_id,
                "api_family": o.api_family,
                "failure_class": corpus_failure_class(&reason, &o.api_family),
                "franken_matches_node": franken_matches_node_observation(o),
                "reason": reason,
                "investigation_bead_id": o
                    .investigation_bead_id
                    .clone()
                    .unwrap_or_else(|| "bd-kfseq".to_string()),
                "investigation_status": "open",
            })
        })
        .collect();

    let mut document = Map::new();
    let carry = |key: &str, default: Value| -> Value {
        existing
            .and_then(|doc| doc.get(key))
            .cloned()
            .unwrap_or(default)
    };
    document.insert("bead_id".to_string(), carry("bead_id", json!("bd-28sz")));
    document.insert(
        "title".to_string(),
        carry(
            "title",
            json!("Concrete target gate: >=95% compatibility corpus pass"),
        ),
    );
    document.insert("section".to_string(), carry("section", json!("13")));
    document.insert(
        "trace_id".to_string(),
        carry("trace_id", json!("trace-bd-28sz-corpus-gate")),
    );
    let mut reference_runtimes = vec![json!({
        "runtime_id": "bun",
        "runtime_name": "bun",
        "version": bun_version,
        "is_reference": true,
    })];
    if let Some(node_version) = node_version {
        reference_runtimes.insert(
            0,
            json!({
                "runtime_id": "node",
                "runtime_name": "node",
                "version": node_version,
                "is_reference": true,
            }),
        );
    }
    let reproduce_node_flag = if node_version.is_some() {
        " --require-node-reference"
    } else {
        ""
    };
    let mut corpus_metadata = json!({
        "corpus_version": corpus_version,
        "franken_node_version": env!("CARGO_PKG_VERSION"),
        "lockstep_oracle_version": crate::runtime::nversion_oracle::SCHEMA_VERSION,
        "generated_at_utc": generated_at_utc,
        "result_digest": result_digest,
        "runtime_observations_schema_version": COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        "runtime_observations_digest": runtime_observations_digest,
        "provenance": COMPATIBILITY_CORPUS_ONLINE_PROVENANCE,
        "runner": "franken-node ops compat-corpus-run",
        "policy_mode": "legacy-risky",
        "reference_runtime": format!("bun {bun_version}"),
        "reference_runtimes": reference_runtimes,
        "product_runtime": {
            "runtime_id": "franken-engine-native",
            "runtime_name": "franken-engine-native",
            "version": env!("CARGO_PKG_VERSION"),
            "is_reference": false,
        },
        "lockstep_topology": topology,
        "corpus_root": corpus_root_display,
    });
    if let Some(source_revision) = crate::ops::embedded_source_revision()? {
        corpus_metadata
            .as_object_mut()
            .expect("corpus metadata is constructed as an object")
            .insert(
                "source_revision".to_string(),
                serde_json::to_value(source_revision).context("serialize source revision")?,
            );
    }
    document.insert("corpus".to_string(), corpus_metadata);
    document.insert("thresholds".to_string(), serde_json::to_value(thresholds)?);
    document.insert(
        "totals".to_string(),
        json!({
            "total_test_cases": total,
            "passed_test_cases": passed,
            "failed_test_cases": failed,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
            "overall_pass_rate_pct": overall_rate,
        }),
    );
    document.insert("bands".to_string(), Value::Array(bands));
    document.insert("api_families".to_string(), Value::Array(api_families));
    document.insert("per_test_results".to_string(), Value::Array(per_test_rows));
    document.insert(
        "failing_tests_tracking".to_string(),
        Value::Array(failing_tests_tracking),
    );
    document.insert("previous_release".to_string(), previous_release);
    document.insert(
        "ci_gate".to_string(),
        json!({
            "workflow_name": "compatibility-corpus-pass-gate",
            "workflow_path": ".github/workflows/compat-corpus-pass-gate.yml",
            "threshold_met": threshold_met,
            "release_blocked": release_blocked,
            "regression_detected": regression_detected,
            "release_blocked_reason": release_blocked_reason,
        }),
    );
    document.insert(
        "reproducibility".to_string(),
        json!({
            "deterministic_seed": "compat-corpus-generator-v1",
            "same_inputs_same_digest": true,
            "external_repro_command": format!("franken-node ops compat-corpus-run \
                --corpus-root crates/franken-node/tests/fixtures/compat_corpus \
                --out artifacts/13/compatibility_corpus_results.json{reproduce_node_flag} \
                && python3 scripts/check_compatibility_corpus_pass_gate.py --json"),
            "result_digest_algorithm": "ccg_corpus_result_digest_v1 (domain+field-separated \
                sha256 over sorted per_test_results)",
        }),
    );
    document.insert(
        "event_codes".to_string(),
        carry(
            "event_codes",
            json!(["CCG-001", "CCG-002", "CCG-003", "CCG-004"]),
        ),
    );
    if let Some(proof) = existing.and_then(|doc| doc.get("proof_carrying_effects")) {
        document.insert("proof_carrying_effects".to_string(), proof.clone());
    }

    Ok(Value::Object(document))
}

/// Resolve the artifact timestamp, honoring the deterministic override.
pub fn corpus_generated_at_utc() -> String {
    std::env::var(CORPUS_TIMESTAMP_ENV).unwrap_or_else(|_| chrono::Utc::now().to_rfc3339())
}

#[cfg(all(test, feature = "engine", unix))]
mod snapshot_staging_tests {
    use super::*;

    #[cfg(unix)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TestCapturePhase {
        AfterStatBeforeOpen,
        AfterOpenBeforeRead,
        AfterFirstRead,
        AfterRootOpen,
    }

    #[cfg(unix)]
    struct TestCaptureProbe<F>(F);

    #[cfg(unix)]
    impl<F> CaptureProbe for TestCaptureProbe<F>
    where
        F: FnMut(TestCapturePhase, CaptureKind, &Path) -> Result<()>,
    {
        fn after_stat_before_open(
            &mut self,
            kind: CaptureKind,
            relative_path: &Path,
        ) -> Result<()> {
            (self.0)(TestCapturePhase::AfterStatBeforeOpen, kind, relative_path)
        }

        fn after_open_before_read(
            &mut self,
            kind: CaptureKind,
            relative_path: &Path,
        ) -> Result<()> {
            (self.0)(TestCapturePhase::AfterOpenBeforeRead, kind, relative_path)
        }

        fn after_first_read(&mut self, kind: CaptureKind, relative_path: &Path) -> Result<()> {
            (self.0)(TestCapturePhase::AfterFirstRead, kind, relative_path)
        }

        fn after_root_open(&mut self, corpus_root: &Path) -> Result<()> {
            (self.0)(
                TestCapturePhase::AfterRootOpen,
                CaptureKind::Root,
                corpus_root,
            )
        }
    }

    fn write_test_manifest(root: &Path, case_file: &str) {
        std::fs::write(
            root.join("stream/manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": CORPUS_FIXTURE_SCHEMA_VERSION,
                "api_family": "stream",
                "investigation_bead_id": "bd-0em5z",
                "cases": [{
                    "id": "tc::stream::descriptor-capture",
                    "file": case_file,
                    "band": "core",
                    "risk_band": "critical"
                }]
            }))
            .expect("serialize test manifest"),
        )
        .expect("write test manifest");
    }

    #[cfg(unix)]
    fn write_descriptor_test_corpus_at(root: &Path, source: &[u8]) {
        std::fs::create_dir_all(root.join("stream")).expect("create descriptor-test family");
        std::fs::write(root.join("stream/case.mjs"), source).expect("write descriptor-test case");
        write_test_manifest(root, "case.mjs");
    }

    #[cfg(unix)]
    fn write_descriptor_test_corpus(source: &[u8]) -> tempfile::TempDir {
        let corpus = tempfile::TempDir::new().expect("descriptor-test tempdir");
        write_descriptor_test_corpus_at(corpus.path(), source);
        corpus
    }

    #[test]
    fn both_runtime_legs_stage_identical_frozen_nested_inputs() {
        let corpus = tempfile::TempDir::new().expect("corpus tempdir");
        let nested = corpus.path().join("stream/nested");
        std::fs::create_dir_all(&nested).expect("create nested family directory");
        let case_path = nested.join("case.mjs");
        let support_path = nested.join("_local.mjs");
        let original_case = b"import { value } from './_local.mjs'; console.log(value);\n";
        let original_support = b"export const value = 'before';\n";
        std::fs::write(&case_path, original_case).expect("write original case");
        std::fs::write(&support_path, original_support).expect("write original support");
        write_test_manifest(corpus.path(), "nested/case.mjs");
        let snapshot = capture_corpus(corpus.path()).expect("capture snapshot");

        std::fs::write(&case_path, b"console.log('after');\n").expect("mutate case");
        std::fs::write(&support_path, b"export const value = 'after';\n").expect("mutate support");

        let snapshot_case = snapshot.cases.first().expect("snapshot case");
        assert!(!snapshot_case.case.suppress_runtime_warnings);
        let family = snapshot.families.get("stream").expect("snapshot family");
        let bun_leg = tempfile::TempDir::new().expect("bun leg tempdir");
        let franken_leg = tempfile::TempDir::new().expect("franken leg tempdir");
        stage_snapshot_case(snapshot_case, family, bun_leg.path()).expect("stage bun leg");
        stage_snapshot_case(snapshot_case, family, franken_leg.path()).expect("stage franken leg");

        for (relative, expected) in [
            (Path::new("nested/case.mjs"), original_case.as_slice()),
            (Path::new("nested/_local.mjs"), original_support.as_slice()),
        ] {
            let bun_bytes = std::fs::read(bun_leg.path().join(relative)).expect("read bun input");
            let franken_bytes =
                std::fs::read(franken_leg.path().join(relative)).expect("read franken input");
            assert_eq!(bun_bytes, expected);
            assert_eq!(franken_bytes, expected);
            assert_eq!(bun_bytes, franken_bytes);
        }
    }

    #[test]
    fn runtime_warning_suppression_is_fixture_scoped_and_opt_in() {
        let mut default_command = Command::new("fixture-runtime");
        configure_runtime_leg_environment(&mut default_command, false);
        let default_warning_setting = default_command
            .get_envs()
            .find(|(key, _)| *key == std::ffi::OsStr::new(NODE_NO_WARNINGS_ENV));
        assert_eq!(
            default_warning_setting,
            Some((std::ffi::OsStr::new(NODE_NO_WARNINGS_ENV), None))
        );

        let mut suppressed_command = Command::new("fixture-runtime");
        configure_runtime_leg_environment(&mut suppressed_command, true);

        let warning_setting = suppressed_command
            .get_envs()
            .find(|(key, _)| *key == std::ffi::OsStr::new(NODE_NO_WARNINGS_ENV))
            .and_then(|(_, value)| value);
        assert_eq!(warning_setting, Some(std::ffi::OsStr::new("1")));
        assert!(
            suppressed_command
                .get_envs()
                .all(|(key, _)| key == std::ffi::OsStr::new(NODE_NO_WARNINGS_ENV)),
            "the fixture opt-out must not inject unrelated guest-visible environment"
        );
    }

    fn pipe_result(bytes: &[u8]) -> PipeDrainResult {
        PipeDrainResult {
            retained_bytes: bytes.to_vec(),
            sha256: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
            total_bytes: u64::try_from(bytes.len()).expect("fixture length fits u64"),
            capture_truncated: false,
        }
    }

    #[test]
    fn runtime_comparison_frames_streams_and_full_stream_digests() {
        let first = runtime_comparison(&pipe_result(b"a"), &pipe_result(b"bc"), false, Some(0));
        let repartitioned =
            runtime_comparison(&pipe_result(b"ab"), &pipe_result(b"c"), false, Some(0));
        assert_ne!(first, repartitioned);

        let mut prefix = vec![b'x'; MAX_LEG_OUTPUT_BYTES];
        let prefix_only = pipe_result(&prefix);
        prefix.push(b'a');
        let first_tail = pipe_result(&prefix);
        prefix.pop();
        prefix.push(b'b');
        let second_tail = pipe_result(&prefix);
        assert_ne!(
            runtime_comparison(&first_tail, &pipe_result(b""), false, Some(0)),
            runtime_comparison(&second_tail, &pipe_result(b""), false, Some(0))
        );
        assert_ne!(
            runtime_comparison(&prefix_only, &pipe_result(b""), false, Some(0)),
            runtime_comparison(&first_tail, &pipe_result(b""), false, Some(0))
        );
    }

    #[test]
    fn drain_capped_hashes_and_counts_the_full_stream_with_an_exact_prefix() {
        let mut bytes = vec![b'x'; MAX_LEG_OUTPUT_BYTES];
        bytes.extend_from_slice(b"different-tail");
        let result = drain_capped(std::io::Cursor::new(bytes.clone()))
            .join()
            .expect("drain thread")
            .expect("drain stream");
        assert_eq!(result.retained_bytes, bytes[..MAX_LEG_OUTPUT_BYTES]);
        assert_eq!(
            result.total_bytes,
            u64::try_from(bytes.len()).expect("fixture length fits u64")
        );
        assert!(result.capture_truncated);
        assert_eq!(
            result.sha256,
            format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))
        );
    }

    #[test]
    fn drain_capped_fails_closed_on_non_interrupted_read_error() {
        struct BrokenReader;

        impl Read for BrokenReader {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("planted read failure"))
            }
        }

        let error = drain_capped(BrokenReader)
            .join()
            .expect("drain thread")
            .expect_err("read failure must propagate");
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
    }

    fn crashed_leg_observation(exit_code: Option<i32>) -> RuntimeLegObservation {
        RuntimeLegObservation {
            stdout_digest:
                "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            stderr_digest:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            stdout_bytes: 0,
            stderr_bytes: 12,
            stdout_truncated: false,
            stderr_truncated: false,
            exit_code,
            termination_kind: "exited".to_string(),
            timed_out: false,
            elapsed_ms: 1,
        }
    }

    #[test]
    fn classify_failure_includes_stderr_excerpt_on_engine_crash() {
        let bun = LegCapture {
            comparison: b"ok".to_vec(),
            observation: crashed_leg_observation(Some(0)),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        let franken = LegCapture {
            comparison: b"fail".to_vec(),
            observation: crashed_leg_observation(Some(1)),
            stdout_excerpt: String::new(),
            stderr_excerpt: "TypeError: crypto.createHmac is not a function".to_string(),
        };
        let reason = classify_failure(&bun, None, &franken);
        assert!(
            reason.contains("excerpt=TypeError: crypto.createHmac is not a function"),
            "crash reasons must surface a stderr excerpt, got {reason}"
        );
        assert!(reason.contains("stderr_sha256="));
        let excerpt_at = reason.find("excerpt=").expect("excerpt marker");
        let digest_at = reason.find("stderr_sha256=").expect("digest marker");
        assert!(
            excerpt_at < digest_at,
            "excerpt must precede sha256 so tracking truncation keeps the diagnostic: {reason}"
        );
        assert!(
            !reason.contains("output mismatch vs bun"),
            "crash path must not recategorize as an output mismatch: {reason}"
        );
    }

    #[test]
    fn classify_failure_includes_stdout_excerpts_on_output_mismatch() {
        let bun = LegCapture {
            comparison: b"i1>i2>i3\n".to_vec(),
            observation: RuntimeLegObservation {
                stdout_digest:
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .to_string(),
                stderr_digest:
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_string(),
                stdout_bytes: 9,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
                exit_code: Some(0),
                termination_kind: "exited".to_string(),
                timed_out: false,
                elapsed_ms: 1,
            },
            stdout_excerpt: "i1>i2>i3".to_string(),
            stderr_excerpt: String::new(),
        };
        let franken = LegCapture {
            comparison: b"".to_vec(),
            observation: RuntimeLegObservation {
                stdout_digest:
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_string(),
                stderr_digest:
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_string(),
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
                exit_code: Some(0),
                termination_kind: "exited".to_string(),
                timed_out: false,
                elapsed_ms: 1,
            },
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        let reason = classify_failure(&bun, None, &franken);
        assert!(
            reason.contains("bun_stdout_bytes=9"),
            "mismatch reasons must include bun stdout size, got {reason}"
        );
        assert!(
            reason.contains("franken_stdout_bytes=0"),
            "mismatch reasons must include empty franken stdout, got {reason}"
        );
        assert!(
            reason.contains("bun_excerpt=i1>i2>i3"),
            "mismatch reasons must surface the bun stdout excerpt, got {reason}"
        );
        assert!(
            !reason.contains("franken_excerpt="),
            "empty franken stdout must not invent an excerpt: {reason}"
        );
        assert!(
            !reason.contains("refused or crashed"),
            "both-exit-0 mismatch must not recategorize as a crash: {reason}"
        );
        assert_eq!(corpus_failure_class(&reason, "stream"), "output_mismatch");
        assert_eq!(
            corpus_failure_class(
                "lockstep divergence: franken-engine leg refused or crashed (exit Some(1), stderr_sha256=abc)",
                "crypto"
            ),
            "engine_crash"
        );
        assert_eq!(
            corpus_failure_class(
                "lockstep divergence: franken-engine leg refused or crashed (exit Some(1), stderr_sha256=abc)",
                "child_process"
            ),
            "native_eval_abort"
        );
        assert_eq!(
            corpus_failure_class(
                "lockstep divergence: node and bun reference legs disagree",
                "net"
            ),
            "reference_disagree"
        );
    }

    fn observation_with_stdout_digest(digest: &str) -> RuntimeLegObservation {
        RuntimeLegObservation {
            stdout_digest: digest.to_string(),
            stderr_digest:
                "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            stdout_bytes: 12,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            exit_code: Some(0),
            termination_kind: "exited".to_string(),
            timed_out: false,
            elapsed_ms: 1,
        }
    }

    #[test]
    fn franken_matching_node_passes_when_bun_reference_disagrees() {
        let node_obs = observation_with_stdout_digest(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        let bun_obs = observation_with_stdout_digest(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        let node = LegCapture {
            comparison: b"node-canonical".to_vec(),
            observation: node_obs.clone(),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        let bun = LegCapture {
            comparison: b"bun-only".to_vec(),
            observation: bun_obs.clone(),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        let franken = LegCapture {
            comparison: b"node-canonical".to_vec(),
            observation: node_obs.clone(),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        assert!(
            lockstep_case_passed(true, false, &bun, Some(&node), &franken),
            "matching Node is a pass when Bun disagrees"
        );
        assert!(!lockstep_case_passed(
            false,
            false,
            &bun,
            Some(&node),
            &franken
        ));
        let incomplete_reason = classify_failure(&bun, Some(&node), &franken);
        assert!(
            incomplete_reason.contains("franken matched node"),
            "incomplete observations must not hide a Node match: {incomplete_reason}"
        );
        assert_eq!(
            corpus_failure_class(&incomplete_reason, "net"),
            "reference_disagree"
        );
        let franken_matches_bun = LegCapture {
            comparison: b"bun-only".to_vec(),
            observation: bun_obs,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        };
        assert!(
            !lockstep_case_passed(true, false, &bun, Some(&node), &franken_matches_bun),
            "matching only Bun must stay fail"
        );
        let mut crashed = franken;
        crashed.observation.exit_code = Some(1);
        assert!(
            !lockstep_case_passed(true, false, &bun, Some(&node), &crashed),
            "child_process-style abort must not recategorize as pass"
        );
        let mut runtime_observations = BTreeMap::new();
        runtime_observations.insert("bun".to_string(), bun.observation);
        runtime_observations.insert("node".to_string(), node_obs.clone());
        runtime_observations.insert("franken-engine-native".to_string(), node_obs);
        let outcome = CaseOutcome {
            test_id: "tc::net::0005".to_string(),
            api_family: "net".to_string(),
            band: "core".to_string(),
            risk_band: "critical".to_string(),
            status: "pass",
            failure_reason: None,
            investigation_bead_id: None,
            runtime_observations,
        };
        assert_eq!(franken_matches_node_observation(&outcome), Some(true));
        assert_eq!(
            corpus_failure_class(
                "lockstep divergence: node and bun reference legs disagree",
                "net"
            ),
            "reference_disagree"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_process_authority_is_exact_signed_bounded_and_staged_identically() {
        use crate::config::Profile;
        use crate::security::impossible_default::{
            ChildProcessSpawnAdmissionError, ERR_IBD_SUBJECT_MISMATCH,
            configured_child_process_spawn_admission_from_authenticated_run_key,
        };
        use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
        use frankenengine_extension_host::process_spawn::{
            ProcessSpawnPolicy, TrustedSystemSnapshot,
        };

        // Hosts without bubblewrap cannot provision the corpus process
        // authority at all — the `bwrap` alias must resolve inside the fixed
        // corpus PATH. CI images install it; remote build workers may not.
        if !["/usr/local/bin/bwrap", "/usr/bin/bwrap", "/bin/bwrap"]
            .iter()
            .any(|candidate| std::path::Path::new(candidate).is_file())
        {
            eprintln!(
                "SKIP: bubblewrap not present in the fixed corpus PATH; authority provisioning asserted on bwrap hosts"
            );
            return;
        }

        let template = tempfile::TempDir::new().expect("template tempdir");
        let mut base = Config::for_profile(Profile::Balanced);
        let synthesis = base.synthesize_init_security_defaults();
        assert!(synthesis.registry_signing_key_generated);
        std::fs::write(
            template.path().join("franken_node.toml"),
            base.to_toml().expect("serialize base config"),
        )
        .expect("write template config");

        let run_root = tempfile::TempDir::new().expect("run root");
        let canonical_run_root = run_root.path().canonicalize().expect("canonical run root");
        let bun_dir = canonical_run_root.join("bun");
        let franken_dir = canonical_run_root.join("franken");
        std::fs::create_dir(&bun_dir).expect("create bun dir");
        std::fs::create_dir(&franken_dir).expect("create franken dir");

        let authority = corpus_process_authority(
            &template.path().join("franken_node.toml"),
            &canonical_run_root,
            Duration::from_secs(30),
            Profile::LegacyRisky,
        )
        .expect("provision authority");
        stage_identical_corpus_config_in_dirs(&authority, &[&bun_dir, &franken_dir])
            .expect("stage identical configs");
        let bun_toml = std::fs::read(bun_dir.join("franken_node.toml")).expect("read bun config");
        let franken_toml =
            std::fs::read(franken_dir.join("franken_node.toml")).expect("read franken config");
        assert_eq!(bun_toml, franken_toml);
        assert_eq!(bun_toml, authority.config_toml.as_bytes());

        let parsed =
            Config::load(&bun_dir.join("franken_node.toml")).expect("load signed corpus config");
        let opt_in = parsed
            .security
            .child_process_spawn
            .as_ref()
            .expect("child-process opt-in");
        assert_eq!(opt_in.execution_policy.jailed_cwd_root, canonical_run_root);
        assert!(opt_in.execution_policy.allow_shell);
        assert_eq!(
            opt_in.execution_policy.shell_executable_alias.as_deref(),
            Some("sh")
        );
        assert_eq!(
            opt_in.execution_policy.allowed_env_keys,
            BTreeSet::from([CORPUS_PROCESS_ALLOWED_ENV_KEY.to_string()])
        );
        assert_eq!(
            opt_in.execution_policy.fixed_env.get("PATH"),
            Some(&CORPUS_PROCESS_FIXED_PATH.to_string())
        );
        assert_eq!(
            opt_in
                .execution_policy
                .allowed_executables
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["cat", "echo", "false", "printf", "sh", "true"]
        );
        assert!(resolve_corpus_process_executable("env").is_err());
        let mut protected = ProcessSpawnPolicy::jailed(&canonical_run_root).unwrap();
        let mut sealed = ProcessSpawnPolicy::jailed(&canonical_run_root).unwrap();
        for (alias, executable) in &opt_in.execution_policy.allowed_executables {
            assert!(executable.path.is_absolute());
            assert!(executable.trusted_system, "{alias} requires explicit trust");
            let canonical = protected
                .authorize_trusted_system_alias(alias.clone(), &executable.path)
                .expect("revalidate system utility");
            assert_eq!(Path::new(&canonical), executable.path);
            sealed
                .authorize_alias(alias.clone(), &executable.path)
                .unwrap();
            assert_eq!(
                sha256_file(&executable.path).expect("rehash authorized executable"),
                executable.sha256
            );
        }
        assert!(sealed.trusted_system_executables.is_empty());
        assert_eq!(sealed.allowed_executables, protected.allowed_executables);
        TrustedSystemSnapshot::capture(&protected)
            .expect("verify host ownership before confinement");
        assert_eq!(opt_in.execution_policy.limits.max_children, 4);
        assert_eq!(
            opt_in.execution_policy.limits.max_output_bytes,
            u64::try_from(MAX_LEG_OUTPUT_BYTES).expect("output bound fits u64")
        );
        assert!(
            opt_in
                .token
                .expires_at_ms
                .saturating_sub(opt_in.token.issued_at_ms)
                <= MAX_CHILD_PROCESS_SPAWN_TOKEN_TTL_MS
        );
        assert_eq!(
            opt_in.token.subject,
            parsed
                .child_process_spawn_policy_subject()
                .expect("recompute signed policy subject")
        );

        let public_key_bytes = hex::decode(&authority.public_key_hex).expect("decode public key");
        let verifying_key = VerifyingKey::from_bytes(
            &public_key_bytes
                .try_into()
                .expect("public key has exact Ed25519 length"),
        )
        .expect("parse public key");
        let signature_bytes = hex::decode(&opt_in.token.signature).expect("decode signature");
        let signature = Signature::from_slice(&signature_bytes).expect("parse signature");
        verifying_key
            .verify(opt_in.token.content_hash().as_bytes(), &signature)
            .expect("verify exact policy-bound token");
        let mut changed = parsed.clone();
        changed
            .security
            .child_process_spawn
            .as_mut()
            .unwrap()
            .execution_policy
            .allowed_executables
            .get_mut("echo")
            .unwrap()
            .trusted_system = false;
        assert!(matches!(
            configured_child_process_spawn_admission_from_authenticated_run_key(
                &changed,
                &authority.public_key_hex
            ),
            Err(ChildProcessSpawnAdmissionError::Enforcement(error))
                if error.code == ERR_IBD_SUBJECT_MISMATCH
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_fixed_path_skips_insecure_first_entry_and_admits_later_uid0() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().expect("insecure path tempdir");
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).expect("create insecure bin");
        let planted = bin.join("echo");
        std::fs::write(&planted, b"#!/bin/sh\necho pwned\n").expect("write planted echo");
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o777))
            .expect("make planted echo world-writable");

        let search = format!("{}:/usr/bin:/bin", bin.display());
        let resolved = resolve_fixed_path_executable_in("echo", &search)
            .expect("uid0 echo after skipping insecure planted first hit");
        assert_ne!(
            resolved.path, planted,
            "insecure first PATH entry must not be admitted"
        );
        assert_eq!(
            resolved.path,
            PathBuf::from("/usr/bin/echo")
                .canonicalize()
                .expect("canonicalize system echo")
        );
        assert_eq!(
            resolved.sha256,
            sha256_file(&resolved.path).expect("rehash admitted echo")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_fixed_path_fails_closed_when_every_hit_is_insecure() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().expect("insecure-only path tempdir");
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).expect("create insecure bin");
        let planted = bin.join("echo");
        std::fs::write(&planted, b"#!/bin/sh\necho pwned\n").expect("write planted echo");
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o777))
            .expect("make planted echo world-writable");

        let error = resolve_fixed_path_executable_in("echo", &bin.display().to_string())
            .expect_err("insecure-only PATH must fail closed");
        let message = error.to_string();
        assert!(
            message.contains("had no secure match"),
            "expected secure-match failure, got {message}"
        );
        assert!(
            message.contains("insecure"),
            "expected insecure rejection in {message}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_fixed_path_reports_not_found_when_alias_is_absent() {
        let tmp = tempfile::TempDir::new().expect("empty path tempdir");
        let error = resolve_fixed_path_executable_in("echo", &tmp.path().display().to_string())
            .expect_err("empty PATH must fail closed");
        let message = error.to_string();
        assert!(
            message.contains("was not found"),
            "expected not-found failure, got {message}"
        );
    }

    #[test]
    fn child_process_leg_environment_fixes_path_and_removes_ambient_fixture_key() {
        let mut command = Command::new("fixture-runtime");
        configure_child_process_leg_environment(&mut command);
        let environment = command.get_envs().collect::<BTreeMap<_, _>>();
        assert_eq!(
            environment.get(std::ffi::OsStr::new("PATH")).copied(),
            Some(Some(std::ffi::OsStr::new(CORPUS_PROCESS_FIXED_PATH)))
        );
        assert_eq!(
            environment
                .get(std::ffi::OsStr::new(CORPUS_PROCESS_ALLOWED_ENV_KEY))
                .copied(),
            Some(None)
        );
    }

    #[test]
    fn fixture_warning_policy_is_captured_from_the_manifest() {
        let corpus = tempfile::TempDir::new().expect("corpus tempdir");
        std::fs::create_dir_all(corpus.path().join("timers")).expect("create family");
        std::fs::write(
            corpus.path().join("timers/case.js"),
            "setTimeout(() => console.log('fired'), -1);\n",
        )
        .expect("write warning fixture");
        std::fs::write(
            corpus.path().join("timers/manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": CORPUS_FIXTURE_SCHEMA_VERSION,
                "api_family": "timers",
                "cases": [{
                    "id": "tc::timers::warning-policy",
                    "file": "case.js",
                    "band": "edge",
                    "risk_band": "low",
                    "suppress_runtime_warnings": true
                }]
            }))
            .expect("serialize warning manifest"),
        )
        .expect("write warning manifest");

        let snapshot = capture_corpus(corpus.path()).expect("capture warning-policy corpus");
        let case = snapshot.resolved_cases().next().expect("captured case");
        assert!(case.suppress_runtime_warnings);
    }

    #[test]
    fn aggregate_snapshot_bound_accepts_exact_limit_and_refuses_one_more_byte() {
        let mut total = MAX_CORPUS_SNAPSHOT_BYTES - 1;
        add_bounded_bytes(&mut total, 1, MAX_CORPUS_SNAPSHOT_BYTES, "test snapshot")
            .expect("exact aggregate limit succeeds");
        assert_eq!(total, MAX_CORPUS_SNAPSHOT_BYTES);
        let error = add_bounded_bytes(&mut total, 1, MAX_CORPUS_SNAPSHOT_BYTES, "test snapshot")
            .expect_err("one byte over aggregate limit refuses");
        assert!(error.to_string().contains("exceeds"));
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_rejects_case_inode_replacement_between_stat_and_open() {
        use std::cell::Cell;
        use std::rc::Rc;

        let corpus = write_descriptor_test_corpus(b"console.log('original');\n");
        let case_path = corpus.path().join("stream/case.mjs");
        let displaced_path = corpus.path().join("stream/case.before-open.mjs");
        let triggered = Rc::new(Cell::new(false));
        let probe_triggered = Rc::clone(&triggered);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if !probe_triggered.get()
                    && phase == TestCapturePhase::AfterStatBeforeOpen
                    && kind == CaptureKind::Case
                    && relative_path == Path::new("stream/case.mjs")
                {
                    std::fs::rename(&case_path, &displaced_path)
                        .context("displace case after descriptor-relative stat")?;
                    std::fs::write(&case_path, b"console.log('replacement');\n")
                        .context("replace case before descriptor-relative open")?;
                    probe_triggered.set(true);
                }
                Ok(())
            },
        );

        let error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("inode replacement must fail closed");
        assert!(triggered.get(), "the replacement probe must run");
        assert!(
            format!("{error:#}").contains("changed during corpus capture"),
            "unexpected replacement error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_rejects_symlink_substitution_before_open() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;
        use std::rc::Rc;

        let corpus = write_descriptor_test_corpus(b"console.log('original');\n");
        let outside = tempfile::TempDir::new().expect("outside tempdir");
        let outside_path = outside.path().join("outside.mjs");
        std::fs::write(&outside_path, b"console.log('outside-secret');\n")
            .expect("write outside case");
        let case_path = corpus.path().join("stream/case.mjs");
        let displaced_path = corpus.path().join("stream/case.before-symlink.mjs");
        let reached_open = Rc::new(Cell::new(false));
        let probe_reached_open = Rc::clone(&reached_open);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if kind == CaptureKind::Case && relative_path == Path::new("stream/case.mjs") {
                    if phase == TestCapturePhase::AfterStatBeforeOpen {
                        std::fs::rename(&case_path, &displaced_path)
                            .context("displace case before symlink substitution")?;
                        symlink(&outside_path, &case_path)
                            .context("substitute outside symlink before open")?;
                    } else if phase == TestCapturePhase::AfterOpenBeforeRead {
                        probe_reached_open.set(true);
                    }
                }
                Ok(())
            },
        );

        let error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("symlink substitution must fail closed");
        assert!(
            !reached_open.get(),
            "a no-follow open must reject the symlink before the opened-descriptor hook"
        );
        assert!(
            format!("{error:#}").contains("open descriptor-relative no-follow corpus file"),
            "unexpected symlink-substitution error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_reads_opened_inode_after_symlink_swap_and_restore() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;
        use std::rc::Rc;

        let original = b"console.log('opened-inode');\n";
        let corpus = write_descriptor_test_corpus(original);
        let outside = tempfile::TempDir::new().expect("outside tempdir");
        let outside_path = outside.path().join("outside.mjs");
        std::fs::write(&outside_path, b"console.log('outside-secret');\n")
            .expect("write outside case");
        let case_path = corpus.path().join("stream/case.mjs");
        let displaced_path = corpus.path().join("stream/case.opened.mjs");
        let transient_link_path = corpus.path().join("stream/case.transient-link.mjs");
        let probe_state = Rc::new(Cell::new(0_u8));
        let observed_state = Rc::clone(&probe_state);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if kind == CaptureKind::Case && relative_path == Path::new("stream/case.mjs") {
                    if probe_state.get() == 0 && phase == TestCapturePhase::AfterOpenBeforeRead {
                        std::fs::rename(&case_path, &displaced_path)
                            .context("displace case after descriptor open")?;
                        symlink(&outside_path, &case_path)
                            .context("replace ambient case path after descriptor open")?;
                        probe_state.set(1);
                    } else if probe_state.get() == 1 && phase == TestCapturePhase::AfterFirstRead {
                        std::fs::rename(&case_path, &transient_link_path)
                            .context("move transient symlink before restoring case path")?;
                        std::fs::rename(&displaced_path, &case_path)
                            .context("restore original case path after first descriptor read")?;
                        probe_state.set(2);
                    }
                }
                Ok(())
            },
        );

        // The capture detects that the ambient path changed mid-capture and
        // fails CLOSED — stricter than the older fd-authoritative design this
        // test was written against. A racing swap (even one later restored)
        // must poison the whole capture rather than be silently tolerated,
        // so a snapshot can never be built from a window where an attacker
        // briefly controlled the pathname.
        let capture_error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("a mid-capture ambient swap must fail the capture closed");
        assert_eq!(
            observed_state.get(),
            2,
            "the ambient symlink swap and restoration must both run"
        );
        assert!(
            format!("{capture_error:#}").contains("changed while it was being captured"),
            "refusal must name the mid-capture change: {capture_error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_rejects_support_inode_replacement_between_stat_and_open() {
        use std::cell::Cell;
        use std::rc::Rc;

        let corpus = write_descriptor_test_corpus(b"console.log('case');\n");
        let support_path = corpus.path().join("stream/_support.mjs");
        let displaced_path = corpus.path().join("stream/_support.before-open.mjs");
        std::fs::write(&support_path, b"export const value = 'original';\n")
            .expect("write original support");
        let triggered = Rc::new(Cell::new(false));
        let probe_triggered = Rc::clone(&triggered);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if !probe_triggered.get()
                    && phase == TestCapturePhase::AfterStatBeforeOpen
                    && kind == CaptureKind::Support
                    && relative_path == Path::new("stream/_support.mjs")
                {
                    std::fs::rename(&support_path, &displaced_path)
                        .context("displace support after descriptor-relative stat")?;
                    std::fs::write(&support_path, b"export const value = 'replacement';\n")
                        .context("replace support before descriptor-relative open")?;
                    probe_triggered.set(true);
                }
                Ok(())
            },
        );

        let error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("support inode replacement must fail closed");
        assert!(triggered.get(), "the support replacement probe must run");
        assert!(
            format!("{error:#}").contains("changed during corpus capture"),
            "unexpected support-replacement error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_keeps_root_pinned_after_ambient_root_replacement() {
        use std::cell::Cell;
        use std::rc::Rc;

        let parent = tempfile::TempDir::new().expect("parent tempdir");
        let corpus_root = parent.path().join("corpus");
        let displaced_root = parent.path().join("corpus.opened");
        let original = b"console.log('pinned-root');\n";
        write_descriptor_test_corpus_at(&corpus_root, original);
        let root_for_probe = corpus_root.clone();
        let triggered = Rc::new(Cell::new(false));
        let probe_triggered = Rc::clone(&triggered);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, observed_root: &Path| {
                if !probe_triggered.get()
                    && phase == TestCapturePhase::AfterRootOpen
                    && kind == CaptureKind::Root
                    && observed_root == root_for_probe
                {
                    std::fs::rename(&root_for_probe, &displaced_root)
                        .context("displace corpus root after descriptor open")?;
                    std::fs::create_dir_all(&root_for_probe)
                        .context("create ambient replacement corpus root")?;
                    std::fs::write(root_for_probe.join("decoy.txt"), b"ambient replacement\n")
                        .context("write replacement-root marker")?;
                    probe_triggered.set(true);
                }
                Ok(())
            },
        );

        let snapshot = capture_corpus_with_probe(&corpus_root, &mut probe)
            .expect("the pinned root descriptor remains authoritative");
        assert!(triggered.get(), "the root replacement probe must run");
        assert_eq!(
            snapshot.cases[0].source_bytes, original,
            "capture must remain under the originally opened root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_rejects_in_place_change_after_first_read() {
        use std::cell::Cell;
        use std::rc::Rc;

        let original = vec![b'x'; 16_384];
        let corpus = write_descriptor_test_corpus(&original);
        let case_path = corpus.path().join("stream/case.mjs");
        let triggered = Rc::new(Cell::new(false));
        let probe_triggered = Rc::clone(&triggered);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if !probe_triggered.get()
                    && phase == TestCapturePhase::AfterFirstRead
                    && kind == CaptureKind::Case
                    && relative_path == Path::new("stream/case.mjs")
                {
                    std::fs::write(&case_path, b"changed during descriptor read\n")
                        .context("mutate case after first descriptor read")?;
                    probe_triggered.set(true);
                }
                Ok(())
            },
        );

        let error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("in-place mutation must fail closed");
        assert!(triggered.get(), "the in-place mutation probe must run");
        assert!(
            format!("{error:#}").contains("changed while it was being captured"),
            "unexpected in-place mutation error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_capture_rejects_manifest_replacement_between_stat_and_open() {
        use std::cell::Cell;
        use std::rc::Rc;

        let corpus = write_descriptor_test_corpus(b"console.log('case');\n");
        let manifest_path = corpus.path().join("stream/manifest.json");
        let displaced_path = corpus.path().join("stream/manifest.before-open.json");
        let original_manifest = std::fs::read(&manifest_path).expect("read original manifest");
        let triggered = Rc::new(Cell::new(false));
        let probe_triggered = Rc::clone(&triggered);
        let mut probe = TestCaptureProbe(
            move |phase: TestCapturePhase, kind: CaptureKind, relative_path: &Path| {
                if !probe_triggered.get()
                    && phase == TestCapturePhase::AfterStatBeforeOpen
                    && kind == CaptureKind::Manifest
                    && relative_path == Path::new("stream/manifest.json")
                {
                    std::fs::rename(&manifest_path, &displaced_path)
                        .context("displace manifest after descriptor-relative stat")?;
                    std::fs::write(&manifest_path, &original_manifest)
                        .context("replace manifest before descriptor-relative open")?;
                    probe_triggered.set(true);
                }
                Ok(())
            },
        );

        let error = capture_corpus_with_probe(corpus.path(), &mut probe)
            .expect_err("manifest inode replacement must fail closed");
        assert!(triggered.get(), "the manifest replacement probe must run");
        assert!(
            format!("{error:#}").contains("changed during corpus capture"),
            "unexpected manifest-replacement error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_refuses_nonregular_case_and_support_inputs() {
        use std::os::unix::net::UnixListener;

        let case_corpus = tempfile::Builder::new()
            .prefix("fn-ccr-")
            .tempdir_in("/tmp")
            .expect("case corpus tempdir");
        let case_family = case_corpus.path().join("stream");
        std::fs::create_dir_all(&case_family).expect("create case family");
        let case_socket = case_family.join("case.mjs");
        let _case_listener = UnixListener::bind(&case_socket).expect("bind case socket");
        write_test_manifest(case_corpus.path(), "case.mjs");
        let error =
            capture_corpus(case_corpus.path()).expect_err("nonregular case input must refuse");
        assert!(error.to_string().contains("missing or unsafe"));

        let support_corpus = tempfile::Builder::new()
            .prefix("fn-ccr-")
            .tempdir_in("/tmp")
            .expect("support corpus tempdir");
        let support_family = support_corpus.path().join("stream");
        std::fs::create_dir_all(&support_family).expect("create support family");
        let support_case = support_family.join("case.mjs");
        std::fs::write(&support_case, b"console.log('case');\n").expect("write support case");
        let support_socket = support_family.join("_support.mjs");
        let _support_listener = UnixListener::bind(&support_socket).expect("bind support socket");
        write_test_manifest(support_corpus.path(), "case.mjs");
        let error = capture_corpus(support_corpus.path())
            .expect_err("nonregular support input must refuse");
        assert!(error.to_string().contains("not a regular non-symlink file"));
    }

    #[cfg(all(feature = "engine", target_os = "linux"))]
    #[test]
    fn corpus_authority_socket_directory_binds_with_long_tmpdir_and_owner_only_permissions() {
        use std::os::unix::ffi::OsStrExt as _;

        let short_root = tempfile::Builder::new()
            .prefix("fn-pa-t-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("create short test root");
        let long_root = short_root.path().join("long-rch-tmpdir-".repeat(6));
        std::fs::create_dir(&long_root).expect("create long preferred temporary root");
        let non_utf8_root = short_root
            .path()
            .join(std::ffi::OsStr::from_bytes(b"non-utf8-\xff"));
        assert!(non_utf8_root.to_str().is_none());

        let pubkey_hex = "11".repeat(32);
        for preferred_root in [
            short_root.path(),
            long_root.as_path(),
            non_utf8_root.as_path(),
        ] {
            let directory = create_corpus_authority_socket_directory(preferred_root)
                .expect("create private corpus authority socket directory");
            let expected_parent = if preferred_root == short_root.path() {
                short_root
                    .path()
                    .canonicalize()
                    .expect("canonical short root")
            } else {
                PathBuf::from("/tmp")
            };
            assert_eq!(directory.path().parent(), Some(expected_parent.as_path()));
            assert_eq!(
                directory
                    .path()
                    .metadata()
                    .expect("inspect corpus authority socket directory")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let canonical_dir = directory
                .path()
                .canonicalize()
                .expect("canonicalize corpus authority socket directory");
            let _server =
                InternalCorpusProcessAuthorityServer::bind(&canonical_dir, pubkey_hex.clone())
                    .expect("process-authority Unix socket must bind even under long TMPDIR");
        }
    }
}

#[cfg(all(test, feature = "engine", not(unix)))]
mod unsupported_descriptor_capture_tests {
    use super::*;

    #[test]
    fn unsupported_targets_refuse_before_resolving_the_corpus_path() {
        let error = capture_corpus(Path::new("definitely-not-a-corpus"))
            .expect_err("unsupported targets must fail closed");
        assert_eq!(
            error.to_string(),
            "descriptor-relative no-follow corpus capture is unavailable on this target; refusing to run"
        );
    }
}

#[cfg(test)]
mod lockstep_pass_policy_tests {
    use super::*;

    fn observation(stdout_nibble: char, elapsed_ms: u64) -> RuntimeLegObservation {
        RuntimeLegObservation {
            stdout_digest: format!("sha256:{}", stdout_nibble.to_string().repeat(64)),
            stderr_digest: format!("sha256:{}", "e".repeat(64)),
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            exit_code: Some(0),
            termination_kind: "exited".to_string(),
            timed_out: false,
            elapsed_ms,
        }
    }

    fn outcome(
        status: &'static str,
        observations: BTreeMap<String, RuntimeLegObservation>,
    ) -> CaseOutcome {
        CaseOutcome {
            test_id: "tc::net::0005".to_string(),
            api_family: "net".to_string(),
            band: "core".to_string(),
            risk_band: "critical".to_string(),
            status,
            failure_reason: None,
            investigation_bead_id: None,
            runtime_observations: observations,
        }
    }

    fn matching_observations(
        triad: bool,
        exit_code: Option<i32>,
    ) -> BTreeMap<String, RuntimeLegObservation> {
        let mut captured = observation('a', 1);
        captured.exit_code = exit_code;
        captured.termination_kind = if exit_code.is_some() {
            "exited"
        } else {
            "signal_or_unknown"
        }
        .into();
        let mut observations = BTreeMap::from([
            ("bun".to_string(), captured.clone()),
            ("franken-engine-native".to_string(), captured.clone()),
        ]);
        if triad {
            observations.insert("node".into(), captured);
        }
        observations
    }

    fn fingerprints(
        observations: &BTreeMap<String, RuntimeLegObservation>,
    ) -> BTreeMap<String, LockstepObservationKey> {
        observations
            .iter()
            .map(|(id, value)| (id.clone(), LockstepObservationKey::from(value)))
            .collect()
    }

    #[test]
    fn writer_rejects_matching_nonzero_or_signal_exits_as_pass() {
        for triad in [false, true] {
            for exit in [Some(-1), Some(1), Some(7), Some(137), None] {
                let result = build_corpus_results_document_with_references(
                    None,
                    &[outcome("pass", matching_observations(triad, exit))],
                    "test-corpus",
                    "1.3.14-test",
                    triad.then_some("v22.14.0"),
                    "2026-08-21T00:00:00Z",
                    "corpus",
                );
                assert!(
                    result.is_err(),
                    "matching failures passed: triad={triad} exit={exit:?}"
                );
            }
        }
    }

    #[test]
    fn writer_preserves_matching_failures_as_measured_failures() {
        for triad in [false, true] {
            for exit in [Some(1), Some(7), None] {
                let document = build_corpus_results_document_with_references(
                    None,
                    &[outcome("fail", matching_observations(triad, exit))],
                    "test-corpus",
                    "1.3.14-test",
                    triad.then_some("v22.14.0"),
                    "2026-08-21T00:00:00Z",
                    "corpus",
                )
                .expect("measured failures remain publishable");
                assert_eq!(document["totals"]["passed_test_cases"], 0);
                assert_eq!(document["totals"]["failed_test_cases"], 1);
                assert_eq!(document["per_test_results"][0]["status"], "fail");
                assert_eq!(document["ci_gate"]["release_blocked"], true);
            }
        }
    }

    #[test]
    fn pass_helper_requires_both_named_runtimes_and_no_unknown_identity() {
        for missing in ["bun", "franken-engine-native"] {
            for triad in [false, true] {
                let mut observations = matching_observations(triad, Some(0));
                observations.remove(missing);
                assert!(
                    passing_lockstep_observations_are_consistent(&fingerprints(&observations))
                        .is_err()
                );
            }
        }
        let mut observations = matching_observations(false, Some(0));
        observations.insert("unknown-runtime".into(), observation('a', 1));
        assert!(
            passing_lockstep_observations_are_consistent(&fingerprints(&observations)).is_err()
        );
        assert!(passing_lockstep_observations_are_consistent(&BTreeMap::new()).is_err());
    }

    #[test]
    fn pass_helper_rejects_incomplete_evidence_even_outside_digest_validation() {
        for triad in [false, true] {
            for field in 0..3 {
                let mut observations = matching_observations(triad, Some(0));
                for observation in observations.values_mut() {
                    match field {
                        0 => observation.timed_out = true,
                        1 => observation.stdout_truncated = true,
                        _ => observation.stderr_truncated = true,
                    }
                }
                assert!(
                    passing_lockstep_observations_are_consistent(&fingerprints(&observations))
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn pass_helper_requires_normal_termination_not_only_a_zero_code() {
        for termination in ["signal_or_unknown", "timed_out", "unknown", ""] {
            let mut observations = matching_observations(false, Some(0));
            for observation in observations.values_mut() {
                observation.termination_kind = termination.into();
            }
            assert!(
                passing_lockstep_observations_are_consistent(&fingerprints(&observations)).is_err()
            );
        }
    }

    #[test]
    fn complete_bun_failure_does_not_override_successful_node_canonical_behavior() {
        let mut observations = matching_observations(true, Some(0));
        let bun = observations.get_mut("bun").unwrap();
        bun.exit_code = Some(7);
        bun.stdout_digest = format!("sha256:{}", "b".repeat(64));
        assert!(passing_lockstep_observations_are_consistent(&fingerprints(&observations)).is_ok());
        let document = build_corpus_results_document_with_references(
            None,
            &[outcome("pass", observations)],
            "test-corpus",
            "1.3.14-test",
            Some("v22.14.0"),
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .unwrap();
        assert_eq!(document["totals"]["passed_test_cases"], 1);
    }

    #[cfg(feature = "engine")]
    fn leg(observation: RuntimeLegObservation) -> LegCapture {
        LegCapture {
            comparison: b"matching-comparison".to_vec(),
            observation,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        }
    }

    #[cfg(feature = "engine")]
    #[test]
    fn live_oracle_agreement_cannot_turn_matching_crashes_into_pass() {
        for exit in [Some(1), Some(7), None] {
            let observations = matching_observations(true, exit);
            let bun = leg(observations["bun"].clone());
            let node = leg(observations["node"].clone());
            let native = leg(observations["franken-engine-native"].clone());
            assert!(!lockstep_case_passed(true, true, &bun, None, &native));
            assert!(!lockstep_case_passed(
                true,
                true,
                &bun,
                Some(&node),
                &native
            ));
        }
    }

    #[cfg(feature = "engine")]
    #[test]
    fn live_oracle_agreement_cannot_override_a_disagreeing_node_reference() {
        let bun = leg(observation('b', 1));
        let native = leg(observation('b', 2));
        let node = leg(observation('a', 3));
        assert!(!lockstep_case_passed(
            true,
            true,
            &bun,
            Some(&node),
            &native
        ));
    }

    #[cfg(feature = "engine")]
    #[test]
    fn live_dyad_requires_successful_evidence_and_oracle_agreement() {
        let bun = leg(observation('a', 1));
        let native = leg(observation('a', 2));
        assert!(lockstep_case_passed(true, true, &bun, None, &native));
        assert!(!lockstep_case_passed(true, false, &bun, None, &native));
        assert!(!lockstep_case_passed(false, true, &bun, None, &native));
    }

    #[test]
    fn writer_accepts_triad_pass_when_franken_matches_node_and_bun_diverges() {
        let mut observations = BTreeMap::new();
        observations.insert("bun".to_string(), observation('b', 1));
        observations.insert("node".to_string(), observation('a', 2));
        observations.insert("franken-engine-native".to_string(), observation('a', 3));
        let document = build_corpus_results_document_with_references(
            None,
            &[outcome("pass", observations)],
            "compat-corpus-test",
            "1.3.14-test",
            Some("v22.14.0"),
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .expect("Node-canonical bun-split must serialize");
        assert_eq!(document["totals"]["passed_test_cases"], 1);
        assert_eq!(document["totals"]["failed_test_cases"], 0);
        assert_eq!(document["per_test_results"][0]["status"], "pass");
        assert_eq!(
            document["failing_tests_tracking"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(usize::MAX),
            0
        );
    }

    #[test]
    fn writer_accepts_unanimous_triad_pass_row() {
        // Regression: a fully-agreeing exit-0 triad row (bun == node == franken)
        // used to trip the fail-only "cannot fail when franken matches the node
        // reference" bail because the else-if lacked a status guard. Real corpus
        // runs die on their first unanimous case (tc::buffer::0001).
        let mut observations = BTreeMap::new();
        observations.insert("bun".to_string(), observation('a', 1));
        observations.insert("node".to_string(), observation('a', 2));
        observations.insert("franken-engine-native".to_string(), observation('a', 3));
        let document = build_corpus_results_document_with_references(
            None,
            &[outcome("pass", observations)],
            "compat-corpus-test",
            "1.3.14-test",
            Some("v22.14.0"),
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .expect("unanimous exit-0 triad pass must serialize");
        assert_eq!(document["totals"]["passed_test_cases"], 1);
        assert_eq!(document["totals"]["failed_test_cases"], 0);
    }

    #[test]
    fn writer_rejects_triad_fail_when_franken_matches_node() {
        let mut observations = BTreeMap::new();
        observations.insert("bun".to_string(), observation('b', 1));
        observations.insert("node".to_string(), observation('a', 2));
        observations.insert("franken-engine-native".to_string(), observation('a', 3));
        let error = build_corpus_results_document_with_references(
            None,
            &[outcome("fail", observations)],
            "compat-corpus-test",
            "1.3.14-test",
            Some("v22.14.0"),
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .expect_err("Node-canonical observations cannot serialize as fail");
        assert!(
            error
                .to_string()
                .contains("cannot fail when franken matches the node reference"),
            "got {error}"
        );
    }

    #[test]
    fn writer_rejects_dyad_pass_when_bun_diverges() {
        let mut observations = BTreeMap::new();
        observations.insert("bun".to_string(), observation('b', 1));
        observations.insert("franken-engine-native".to_string(), observation('a', 2));
        let error = build_corpus_results_document_with_references(
            None,
            &[outcome("pass", observations)],
            "compat-corpus-test",
            "1.3.14-test",
            None,
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .expect_err("dyad bun-split must stay fail-closed");
        assert!(
            error.to_string().contains("cannot pass with divergent"),
            "got {error}"
        );
    }

    #[test]
    fn writer_rejects_triad_pass_when_franken_matches_only_bun() {
        let mut observations = BTreeMap::new();
        observations.insert("bun".to_string(), observation('b', 1));
        observations.insert("node".to_string(), observation('a', 2));
        observations.insert("franken-engine-native".to_string(), observation('b', 3));
        let error = build_corpus_results_document_with_references(
            None,
            &[outcome("pass", observations)],
            "compat-corpus-test",
            "1.3.14-test",
            Some("v22.14.0"),
            "2026-08-21T00:00:00Z",
            "corpus",
        )
        .expect_err("matching only Bun must stay fail-closed");
        assert!(
            error
                .to_string()
                .contains("unless franken matches the node reference"),
            "got {error}"
        );
    }

    #[test]
    fn corpus_state_home_rotates_after_timed_out_or_signaled_franken_leg() {
        let mut exited = observation('a', 10);
        assert!(!should_rotate_corpus_state_home(&exited));

        exited.exit_code = Some(1);
        assert!(!should_rotate_corpus_state_home(&exited));

        let mut timed_out = observation('a', 10_005);
        timed_out.timed_out = true;
        timed_out.exit_code = None;
        timed_out.termination_kind = "timed_out".to_string();
        assert!(should_rotate_corpus_state_home(&timed_out));

        let mut timed_out_with_code = observation('a', 10_005);
        timed_out_with_code.timed_out = true;
        timed_out_with_code.exit_code = Some(0);
        timed_out_with_code.termination_kind = "timed_out".to_string();
        assert!(should_rotate_corpus_state_home(&timed_out_with_code));

        let mut signaled = observation('a', 42);
        signaled.exit_code = None;
        signaled.termination_kind = "signaled".to_string();
        assert!(should_rotate_corpus_state_home(&signaled));
    }
}
