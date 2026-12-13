//! Execution-backed project test validation for the native migration command.
//!
//! Each runtime receives fresh copies of its own bounded input capture for
//! every case. Captured normal exit assertions (zero by default) and exact
//! output bytes are required. Optional filesystem comparison also checks
//! persistent workspace deltas, with explicit exclusions. This does not certify
//! engine-level clean completion, release certification, deterministic replay, or an
//! OS sandbox. Trusted code retains access to ambient/external authority.

use super::dependency_admission::{self, MetadataInput};
use super::smoke_supervisor;
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, Stat, fstat, open, openat, readlinkat, statat,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[path = "workspace_effects.rs"]
pub(crate) mod workspace_effects;
pub use workspace_effects::DeltaSummary;

#[path = "test_inventory.rs"]
mod test_inventory;

#[path = "product_oracle.rs"]
pub mod product_oracle;

#[path = "native_replay.rs"]
pub mod native_replay;
use native_replay::failure_capture::FailureArchive;
pub use native_replay::failure_capture::FailureCapture;

#[cfg(test)]
#[path = "paired_validation_tests.rs"]
mod paired_tests;

#[path = "rewrite_candidate.rs"]
pub mod rewrite_candidate;

#[path = "execution_control.rs"]
mod execution_control;
use execution_control::{ExecutionControl, Origin};

#[cfg(test)]
#[path = "execution_control_tests.rs"]
mod execution_control_tests;

const MAX_ENTRIES: usize = 50_000;
const MAX_PROJECT_BYTES: usize = 256 * 1024 * 1024;
const MAX_TESTS: usize = 1024;
const MAX_PATH_BYTES: usize = 4096;
// Unstripped dev/coverage builds with `--features engine,test-support` exceed
// 512 MiB; `Invocation::identity` hashes in 64 KiB stack chunks under a
// monotonic deadline, so a 2 GiB ceiling adds zero heap pressure.
const MAX_EXECUTABLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const TOTAL_TIMEOUT: Duration = Duration::from_secs(300);
const LEG_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamObservation {
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunObservation {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: StreamObservation,
    pub stderr: StreamObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_delta: Option<DeltaSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCaseResult {
    pub test: String,
    /// Captured normal exit assertion; legacy reports require zero. This does
    /// not certify clean completion inside the engine.
    #[serde(default)]
    pub expected_exit_code: u8,
    pub status: String,
    pub reference: Option<RunObservation>,
    pub native: Option<RunObservation>,
    pub divergences: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeIdentity {
    pub executable: PathBuf,
    pub sha256: String,
    pub arguments_before_test: Vec<OsString>,
    pub arguments_after_test: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteReport {
    pub schema_version: String,
    pub scope: String,
    pub release_certification: bool,
    pub input_sha256: String,
    pub candidate_input_sha256: String,
    pub filesystem_comparison: bool,
    pub filesystem_exclusions: Vec<String>,
    pub reference_runtime: RuntimeIdentity,
    pub native_runtime: RuntimeIdentity,
    pub total_tests: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub skipped: usize,
    pub verdict: String,
    pub cases: Vec<TestCaseResult>,
    pub errors: Vec<String>,
    /// Optional operator-requested retention. Never changes the measured verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_capture: Option<FailureCapture>,
}

#[derive(Clone, PartialEq, Eq)]
enum EntryData {
    Directory,
    File(Vec<u8>),
    Link(PathBuf),
}

#[derive(Clone, PartialEq, Eq)]
struct Entry {
    mode: u32,
    data: EntryData,
}

pub(crate) struct Snapshot {
    legacy_test_discovery: bool,
    admitted_tests: OnceLock<test_inventory::Inventory>,
    entries: BTreeMap<PathBuf, Entry>,
    digest: String,
    // Local control ancestry is not project content or archived authority.
    origin: Option<Origin>,
}

fn budget(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "native validation total budget exhausted"
    );
    Ok(())
}

fn excluded_from_discovery(path: &Path) -> bool {
    path.components().any(|part| matches!(part, Component::Normal(name)
        if ["node_modules", ".git", ".migrate-backup", ".franken-node"].iter().any(|skip| name == *skip)))
}

fn is_declaration(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        })
}

fn is_test_source(path: &Path) -> bool {
    !is_declaration(path)
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ["js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts"].contains(&ext)
            })
}

fn is_test(path: &Path, legacy: bool) -> bool {
    if excluded_from_discovery(path) {
        return false;
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    let node_name = !legacy
        && path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| {
                stem == "test"
                    || stem.starts_with("test-")
                    || stem.ends_with("-test")
                    || stem.ends_with("_test")
            });
    is_test_source(path)
        && (node_name
            || name
                .strip_suffix(extension)
                .is_some_and(|stem| stem.ends_with(".test.") || stem.ends_with(".spec."))
            || path.parent().is_some_and(|parent| {
                parent.components().any(|part|
            matches!(part, Component::Normal(name) if name == "test" || name == "__tests__"))
            }))
}

fn same_file_version(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.size() == right.size()
        && left.mode() == right.mode()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn open_regular(path: &Path) -> Result<File> {
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("open {}", path.display()))?,
    );
    ensure!(
        file.metadata()?.is_file(),
        "nonregular input: {}",
        path.display()
    );
    Ok(file)
}

// Open every physical component relative to an already held directory. A
// NOFOLLOW open of the final file alone does not protect it from an ancestor
// replaced with a symlink after discovery. Reopening from the captured root
// keeps the number of live descriptors independent of the directory count.
fn capture_directory(parent: &File, relative: &Path) -> Result<File> {
    let mut directory = parent.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("captured directory path is not project-relative");
        };
        directory = File::from(
            openat(
                &directory,
                name,
                OFlags::RDONLY
                    | OFlags::DIRECTORY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .context("open captured directory without following links")?,
        );
    }
    Ok(directory)
}

fn capture_root(path: &Path) -> Result<File> {
    let filesystem_root = File::from(open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    capture_directory(
        &filesystem_root,
        path.strip_prefix("/")
            .context("captured project root must be absolute")?,
    )
}

fn same_capture_stat(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev
        && left.st_ino == right.st_ino
        && left.st_mode == right.st_mode
        && left.st_nlink == right.st_nlink
        && left.st_size == right.st_size
        && left.st_mtime == right.st_mtime
        && left.st_mtime_nsec == right.st_mtime_nsec
        && left.st_ctime == right.st_ctime
        && left.st_ctime_nsec == right.st_ctime_nsec
}

// Preserve relative link chains, including retargetable intermediate links.
// Absolute internal links are rebased without collapsing `..` across a link:
// target resolution happens against the complete captured tree, never through
// ambient paths that can change while this capture is in progress.
fn captured_link(root: &Path, relative: &Path, raw: PathBuf) -> Result<PathBuf> {
    ensure!(
        raw.as_os_str().as_encoded_bytes().len() <= MAX_PATH_BYTES,
        "workspace symlink target too long"
    );
    if raw.is_relative() {
        return Ok(raw);
    }
    let target = raw
        .strip_prefix(root)
        .context("external workspace symlink refused")?;
    let parent = relative.parent().context("symlink parent missing")?;
    let mut rebased = PathBuf::new();
    for _ in parent.components() {
        rebased.push("..");
    }
    rebased.push(target);
    if rebased.as_os_str().is_empty() {
        rebased.push(".");
    }
    Ok(rebased)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureDirectoryPhase {
    BeforeOpen,
    Opened,
}

impl Snapshot {
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn capture(root: &Path, deadline: Instant) -> Result<Self> {
        Self::capture_with_directory_observer(root, deadline, |_, _| {})
    }

    // The observer makes directory-replacement interleavings reproducible in
    // tests. Production uses a no-op and cannot change the capture protocol.
    fn capture_with_directory_observer(
        root: &Path,
        deadline: Instant,
        mut observe_directory: impl FnMut(&Path, CaptureDirectoryPhase),
    ) -> Result<Self> {
        budget(deadline)?;
        let root = root.canonicalize()?;
        let anchor =
            capture_root(&root).context("native validation project must be a directory")?;
        let root_stat = fstat(&anchor)?;
        let mut entries = BTreeMap::new();
        let mut pending = vec![(PathBuf::new(), root_stat)];
        let mut directories = BTreeMap::new();
        let mut total_bytes = 0_usize;
        while let Some((relative_directory, expected)) = pending.pop() {
            budget(deadline)?;
            observe_directory(&relative_directory, CaptureDirectoryPhase::BeforeOpen);
            let directory = capture_directory(&anchor, &relative_directory)?;
            let before_directory = fstat(&directory)?;
            ensure!(
                same_capture_stat(&expected, &before_directory),
                "workspace directory changed after discovery"
            );
            observe_directory(&relative_directory, CaptureDirectoryPhase::Opened);
            for item in Dir::read_from(&directory)? {
                budget(deadline)?;
                let item = item?;
                let name = item.file_name();
                if matches!(name.to_bytes(), b"." | b".." | b".git") {
                    continue;
                }
                ensure!(
                    entries.len() < MAX_ENTRIES,
                    "native validation entry limit exceeded"
                );
                let leaf = name.to_str().context("non-UTF-8 workspace path refused")?;
                let relative = relative_directory.join(leaf);
                let text = relative
                    .to_str()
                    .context("non-UTF-8 workspace path refused")?;
                ensure!(text.len() <= MAX_PATH_BYTES, "workspace path too long");
                let metadata = statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
                let kind = FileType::from_raw_mode(metadata.st_mode);
                let data = if kind == FileType::Symlink {
                    let raw = readlinkat(&directory, name, Vec::new())?;
                    let raw = PathBuf::from(std::ffi::OsString::from_vec(raw.into_bytes()));
                    ensure!(
                        same_capture_stat(
                            &metadata,
                            &statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)?,
                        ),
                        "workspace symlink changed during capture"
                    );
                    EntryData::Link(captured_link(&root, &relative, raw)?)
                } else if kind == FileType::Directory {
                    pending.push((relative.clone(), metadata));
                    EntryData::Directory
                } else if kind == FileType::RegularFile {
                    ensure!(
                        metadata.st_nlink == 1,
                        "hard-linked workspace files require explicit isolation"
                    );
                    let mut file = File::from(openat(
                        &directory,
                        name,
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?);
                    let before = fstat(&file)?;
                    ensure!(
                        same_capture_stat(&metadata, &before),
                        "input changed before capture"
                    );
                    let remaining = MAX_PROJECT_BYTES - total_bytes;
                    ensure!(
                        u64::try_from(before.st_size).is_ok_and(|bytes| bytes <= remaining as u64),
                        "native validation input byte limit exceeded"
                    );
                    let mut bytes = Vec::new();
                    let mut chunk = [0_u8; 65536];
                    loop {
                        budget(deadline)?;
                        let request = chunk
                            .len()
                            .min(remaining.saturating_sub(bytes.len()).saturating_add(1));
                        let read = file.read(&mut chunk[..request])?;
                        if read == 0 {
                            break;
                        }
                        ensure!(
                            bytes.len() + read <= remaining,
                            "native validation input byte limit exceeded"
                        );
                        bytes.extend_from_slice(&chunk[..read]);
                    }
                    ensure!(
                        same_capture_stat(&before, &fstat(&file)?)
                            && same_capture_stat(
                                &before,
                                &statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)?,
                            ),
                        "input changed during capture"
                    );
                    total_bytes += bytes.len();
                    EntryData::File(bytes)
                } else {
                    bail!("nonregular workspace input refused: {}", relative.display());
                };
                ensure!(
                    entries
                        .insert(
                            relative,
                            Entry {
                                // Unix mode_t is u16 on Apple platforms, u32 on Linux.
                                #[allow(clippy::useless_conversion)]
                                mode: u32::from(metadata.st_mode & 0o777),
                                data,
                            },
                        )
                        .is_none(),
                    "workspace directory changed during enumeration"
                );
            }
            ensure!(
                same_capture_stat(&before_directory, &fstat(&directory)?),
                "workspace directory changed during capture"
            );
            directories.insert(relative_directory, before_directory);
        }
        // Retargeted/renamed directories must fail even if their already-open
        // handles still yielded the original bytes. No mixed live topology is
        // admitted as a stable source snapshot, and no path is reopened through
        // an attacker-controlled ancestor while checking that topology.
        for (relative, expected) in directories {
            budget(deadline)?;
            let directory = capture_directory(&anchor, &relative)?;
            ensure!(
                same_capture_stat(&expected, &fstat(&directory)?),
                "workspace directory changed before capture completed"
            );
        }
        ensure!(
            same_capture_stat(&root_stat, &fstat(capture_root(&root)?)?),
            "workspace root changed during capture"
        );
        for (path, entry) in &entries {
            if let EntryData::Link(target) = &entry.data {
                native_replay::check_link(path, target, &entries, deadline)
                    .context("external workspace symlink or invalid captured target refused")?;
            }
        }
        let mut snapshot = Self::from_entries(entries);
        snapshot.origin = Some(Origin::Project(root));
        Ok(snapshot)
    }

    // Shared identity contract for live capture and validated replay imports.
    // Imported entries must be structurally validated before calling this.
    fn from_entries(entries: BTreeMap<PathBuf, Entry>) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"franken-node/native-validation-input/v1\0");
        for (path, entry) in &entries {
            let (kind, bytes) = match &entry.data {
                EntryData::Directory => (b'd', &b""[..]),
                EntryData::File(bytes) => (b'f', bytes.as_slice()),
                EntryData::Link(target) => (b'l', target.as_os_str().as_encoded_bytes()),
            };
            for part in [
                path.as_os_str().as_encoded_bytes(),
                &entry.mode.to_le_bytes(),
                &[kind],
                bytes,
            ] {
                hash.update((part.len() as u64).to_le_bytes());
                hash.update(part);
            }
        }
        Self {
            legacy_test_discovery: false,
            admitted_tests: OnceLock::new(),
            entries,
            digest: hex::encode(hash.finalize()),
            origin: None,
        }
    }

    fn with_entries(&self, entries: BTreeMap<PathBuf, Entry>) -> Self {
        let mut snapshot = Self::from_entries(entries);
        snapshot.origin = self.origin.clone();
        snapshot.legacy_test_discovery = self.legacy_test_discovery;
        snapshot
    }

    /// The temporary directory owns the exact bytes used for both assessments.
    fn staged_dependency_assessment(
        &self,
        expected: &[MetadataInput],
        deadline: Instant,
    ) -> Result<(tempfile::TempDir, dependency_admission::DependencyAdmission)> {
        budget(deadline)?;
        // Reuse the authoritative workspace/lockfile inspector on immutable
        // captured bytes. Checking only the expected paths would miss a newly
        // added lockfile, glob-matched workspace or native-build marker.
        let temporary = tempfile::Builder::new()
            .prefix("franken-admitted-validation-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let staged = temporary.path().join("project");
        self.stage(&staged, deadline)?;
        let observed = dependency_admission::inspect(&staged, deadline).context(
            "captured dependency metadata could not be revalidated; no runtime was resolved or executed",
        )?;
        ensure!(
            observed.inputs.as_slice() == expected,
            "dependency metadata changed after audit; no runtime was resolved or executed"
        );
        // The static audit intentionally needs no installed modules. Runtime
        // admission recomputes all metadata findings and binds actual installed
        // manifests and routes from this same private capture. Only its proven
        // optional-absence evidence can resolve a native/install finding; the
        // audited input hashes above still must match before any executable is
        // selected.
        let installed = dependency_admission::inspect_for_execution(&staged, deadline).context(
            "captured installation could not be assessed; no runtime was resolved or executed",
        )?;
        Ok((temporary, installed))
    }

    fn with_dependency_inputs<T>(
        &self,
        expected: &[MetadataInput],
        deadline: Instant,
        execute: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let control = ExecutionControl::admit(&[self])?;
        let (temporary, installed) = self.staged_dependency_assessment(expected, deadline)?;
        ensure!(
            !installed.requires_review(),
            "captured installation requires review; no runtime was resolved or executed: {}",
            installed
                .findings
                .iter()
                .map(|finding| format!("{} at {}", finding.code, finding.source))
                .collect::<Vec<_>>()
                .join("; ")
        );
        ensure!(
            installed.installation_checked,
            "captured installation assessment did not complete; no runtime was resolved or executed"
        );
        budget(deadline)?;
        control.enforce()?;
        execute(&temporary.path().join("project"))
    }

    pub(crate) fn stage(&self, destination: &Path, deadline: Instant) -> Result<()> {
        fs::create_dir(destination)?;
        for (relative, entry) in &self.entries {
            budget(deadline)?;
            let path = destination.join(relative);
            match &entry.data {
                EntryData::Directory => fs::create_dir(path)?,
                EntryData::File(bytes) => {
                    fs::write(&path, bytes)?;
                    fs::set_permissions(path, fs::Permissions::from_mode(entry.mode))?;
                }
                EntryData::Link(target) => symlink(target, path)?,
            }
        }
        for (relative, entry) in self.entries.iter().rev() {
            if matches!(entry.data, EntryData::Directory) {
                fs::set_permissions(
                    destination.join(relative),
                    fs::Permissions::from_mode(entry.mode),
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Invocation {
    executable: PathBuf,
    before: Vec<OsString>,
    after: Vec<OsString>,
}

impl Invocation {
    fn bun(executable: &Path) -> Result<Self> {
        Ok(Self {
            executable: executable
                .canonicalize()
                .context("resolve Bun executable")?,
            before: vec![],
            // Bun consumes one separator immediately after the script. Supply
            // that separator ourselves so every captured guest word survives,
            // including an initial literal "--". Identity records this prefix.
            after: vec!["--".into()],
        })
    }

    fn identity(&self, deadline: Instant) -> Result<RuntimeIdentity> {
        let mut file = open_regular(&self.executable)?;
        let before = file.metadata()?;
        ensure!(
            before.len() <= MAX_EXECUTABLE_BYTES,
            "runtime binary too large"
        );
        let mut hash = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = [0_u8; 65536];
        loop {
            budget(deadline)?;
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total += count as u64;
            ensure!(
                total <= MAX_EXECUTABLE_BYTES,
                "runtime binary grew beyond limit"
            );
            hash.update(&buffer[..count]);
        }
        ensure!(
            same_file_version(&before, &file.metadata()?),
            "runtime binary changed during hashing"
        );
        Ok(RuntimeIdentity {
            executable: self.executable.clone(),
            sha256: hex::encode(hash.finalize()),
            arguments_before_test: self.before.clone(),
            arguments_after_test: self.after.clone(),
        })
    }

    fn command(
        &self,
        test: &Path,
        workspace: &Path,
        environment: &BTreeMap<OsString, OsString>,
    ) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .args(&self.before)
            .arg(Path::new(".").join(test))
            .args(&self.after)
            .current_dir(workspace)
            .env_clear()
            .envs(environment)
            .env_remove("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK")
            .env_remove(native_replay::failure_capture::DIRECTORY_ENV);
        command
    }
}

fn node_on_path() -> Result<PathBuf> {
    for directory in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        // Never search a staged project or an implicit current-directory PATH.
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join("node");
        if let Ok(metadata) = fs::metadata(&candidate)
            && metadata.is_file()
            && metadata.mode() & 0o111 != 0
        {
            return candidate
                .canonicalize()
                .context("resolve reference Node executable");
        }
    }
    bail!(
        "project test validation requires Node on an absolute PATH entry; native success alone is not equivalence"
    )
}

fn admit_bun_executable(
    candidate: &Path,
    project: &Path,
    native: &Path,
    current: &Path,
) -> Result<PathBuf> {
    ensure!(
        candidate.is_absolute(),
        "Bun executable must be an absolute path"
    );
    let executable = candidate.canonicalize().context("resolve Bun executable")?;
    ensure!(
        !executable.starts_with(project),
        "Bun reference must be outside the measured project"
    );
    let metadata = fs::metadata(&executable)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        "Bun reference must be an executable regular file"
    );
    for excluded in [native, current] {
        let other = fs::metadata(excluded)?;
        ensure!(
            metadata.dev() != other.dev() || metadata.ino() != other.ino(),
            "Bun reference cannot alias the native runtime or validation host"
        );
    }
    Ok(executable)
}

fn bun_for_required_validation(
    project: &Path,
    native: &Path,
    selected: Option<&Path>,
) -> Result<PathBuf> {
    let project = project.canonicalize()?;
    let current = std::env::current_exe()?;
    if let Some(selected) = selected {
        // An invalid explicit selection must not silently fall back to PATH.
        return admit_bun_executable(selected, &project, native, &current);
    }
    bun_on_path(
        &std::env::var_os("PATH").unwrap_or_default(),
        &project,
        native,
        &current,
    )
}

fn bun_on_path(
    search_path: &std::ffi::OsStr,
    project: &Path,
    native: &Path,
    current: &Path,
) -> Result<PathBuf> {
    for directory in std::env::split_paths(search_path) {
        // PATH may include project-owned bin directories, relative entries or
        // a renamed copy of this host. None may select the Bun reference.
        if directory.is_absolute()
            && let Ok(executable) =
                admit_bun_executable(&directory.join("bun"), project, native, current)
        {
            return Ok(executable);
        }
    }
    bail!(
        "required lockstep needs a trusted Bun executable on an absolute PATH entry outside the project; supply --bun-bin"
    )
}

fn observe(output: &Output) -> RunObservation {
    let stream = |bytes: &[u8]| StreamObservation {
        bytes: bytes.len(),
        sha256: hex::encode(Sha256::digest(bytes)),
    };
    RunObservation {
        exit_code: output.status.code(),
        signal: output.status.signal(),
        stdout: stream(&output.stdout),
        stderr: stream(&output.stderr),
        workspace_delta: None,
    }
}

#[cfg(test)]
fn execute_suite(
    snapshot: &Snapshot,
    reference: &Invocation,
    native: &Invocation,
    deadline: Instant,
    leg_timeout: Duration,
) -> Result<SuiteReport> {
    execute_suite_pair(
        snapshot,
        snapshot,
        reference,
        native,
        deadline,
        leg_timeout,
        false,
    )
}

fn matched_tests(reference: &Snapshot, candidate: &Snapshot) -> Result<Vec<PathBuf>> {
    let tests = reference.tests()?;
    let candidate_tests = candidate.tests()?;
    ensure!(
        tests == candidate_tests,
        "test inventories differ: original has {} cases and candidate has {}; added or removed test counterparts cannot be ignored",
        tests.len(),
        candidate_tests.len()
    );
    ensure!(!tests.is_empty(), "empty test suite cannot pass");
    test_inventory::matched_execution(reference, candidate)?;
    Ok(tests)
}

fn execute_suite_pair(
    reference_snapshot: &Snapshot,
    candidate_snapshot: &Snapshot,
    reference: &Invocation,
    native: &Invocation,
    deadline: Instant,
    leg_timeout: Duration,
    compare_filesystem: bool,
) -> Result<SuiteReport> {
    let tests = matched_tests(reference_snapshot, candidate_snapshot)?;
    let control = ExecutionControl::admit(&[reference_snapshot, candidate_snapshot])?;
    let expected_exits = test_inventory::expected_exit_codes(reference_snapshot)?;
    let concurrency = test_inventory::concurrency(reference_snapshot)?;
    let mut report = SuiteReport {
        schema_version: "franken-node/native-validation-suite/v1".into(),
        scope: if compare_filesystem {
            "captured-test-process-and-workspace-delta"
        } else {
            "captured-test-process-stdout-stderr-exit"
        }
        .into(),
        release_certification: false,
        input_sha256: reference_snapshot.digest.clone(),
        candidate_input_sha256: candidate_snapshot.digest.clone(),
        filesystem_comparison: compare_filesystem,
        filesystem_exclusions: if compare_filesystem {
            workspace_effects::EXCLUSIONS
                .iter()
                .map(|path| (*path).to_owned())
                .collect()
        } else {
            Vec::new()
        },
        reference_runtime: reference.identity(deadline)?,
        native_runtime: native.identity(deadline)?,
        total_tests: tests.len(),
        passed: 0,
        failed: 0,
        errored: 0,
        skipped: tests.len(),
        verdict: "ERROR".into(),
        cases: Vec::new(),
        errors: Vec::new(),
        failure_capture: None,
    };
    let environment = std::env::vars_os().collect();
    // The manifest grants concurrency for independent cases, not shared
    // external effects. Reuse the product oracle's bounded, joined scheduler:
    // one case owns sequential runtime legs and private workspaces; immutable
    // inputs and the original deadline are borrowed, not cloned or reset.
    let completed = test_inventory::run_scheduled(&tests, concurrency, deadline, |test| {
        budget(deadline)?;
        let mut row = TestCaseResult {
            test: test.to_string_lossy().into_owned(),
            expected_exit_code: expected_exits[test],
            status: "ERROR".into(),
            reference: None,
            native: None,
            divergences: Vec::new(),
            errors: Vec::new(),
        };
        let result = (|| -> Result<()> {
            let case = tempfile::Builder::new()
                .prefix("franken-native-validation-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()?;
            let mut outputs = Vec::new();
            let mut deltas = Vec::new();
            for (name, snapshot, invocation) in [
                ("reference", reference_snapshot, reference),
                ("native", candidate_snapshot, native),
            ] {
                control.enforce()?;
                let workspace = case.path().join(name);
                snapshot.stage(&workspace, deadline)?;
                ensure!(
                    workspace.join(test).is_file(),
                    "discovered test is not a file"
                );
                let before = if compare_filesystem {
                    Some(
                        workspace_effects::observe(&workspace, deadline).with_context(|| {
                            format!("{name} initial workspace observation failed")
                        })?,
                    )
                } else {
                    None
                };
                budget(deadline)?;
                let timeout = leg_timeout.min(deadline.saturating_duration_since(Instant::now()));
                let (output, check_error) =
                    test_inventory::retain_completed_output(test_inventory::run_test_guarded(
                        snapshot,
                        invocation,
                        test,
                        &workspace,
                        &environment,
                        (timeout, DRAIN_TIMEOUT),
                        None,
                        &control,
                    ))
                    .with_context(|| format!("{name} execution failed"))?;
                let observation = if name == "reference" {
                    &mut row.reference
                } else {
                    &mut row.native
                };
                // Persist process evidence BEFORE filesystem observation so an
                // unreadable/oversized output cannot erase completed execution.
                let observation = observation.insert(observe(&output));
                if let Some(error) = check_error {
                    row.errors
                        .push(format!("{name} test checks failed: {error:#}"));
                }
                if output.status.code() != Some(i32::from(row.expected_exit_code)) {
                    row.divergences.push(format!("{name}:unsuccessful_exit"));
                }
                if let Some(before) = before {
                    let after = workspace_effects::observe(&workspace, deadline)
                        .with_context(|| format!("{name} final workspace observation failed"))?;
                    let delta = workspace_effects::delta(&before, &after);
                    observation.workspace_delta = Some(workspace_effects::summarize(&delta)?);
                    deltas.push(delta);
                }
                outputs.push(output);
            }
            if outputs[0].stdout != outputs[1].stdout {
                row.divergences.push("stdout:byte_mismatch".into());
            }
            if outputs[0].stderr != outputs[1].stderr {
                row.divergences.push("stderr:byte_mismatch".into());
            }
            if compare_filesystem && deltas[0] != deltas[1] {
                row.divergences
                    .push("filesystem:workspace_delta_mismatch".into());
            }
            Ok(())
        })();
        if let Err(error) = result {
            row.errors.push(format!("{error:#}"));
        }
        row.status = if !row.errors.is_empty() {
            "ERROR"
        } else if row.divergences.is_empty() {
            "PASS"
        } else {
            "FAIL"
        }
        .into();
        // A measured case error is a row, not a scheduler failure. Keep peer
        // observations and continue later batches while the budget permits.
        Ok(row)
    })?;
    report.errors.extend(completed.errors);
    for row in completed.rows {
        report.skipped -= 1;
        match row.status.as_str() {
            "PASS" => report.passed += 1,
            "FAIL" => report.failed += 1,
            _ => report.errored += 1,
        }
        report.cases.push(row);
    }
    // Identity checks after execution are mandatory, even when all cases agree.
    for (invocation, before) in [
        (reference, &report.reference_runtime),
        (native, &report.native_runtime),
    ] {
        match invocation.identity(deadline) {
            Ok(after) if &after == before => {}
            Ok(_) => report
                .errors
                .push("runtime executable changed during validation".into()),
            Err(error) => report
                .errors
                .push(format!("runtime identity recheck failed: {error:#}")),
        }
    }
    if let Err(error) = control.enforce() {
        report
            .errors
            .push(format!("execution control recheck failed: {error:#}"));
    }
    report.verdict = if report.errored > 0 || report.skipped > 0 || !report.errors.is_empty() {
        "ERROR"
    } else if report.failed > 0 {
        "FAIL"
    } else {
        "PASS"
    }
    .into();
    Ok(report)
}

/// Primary migrate validate/report entrypoint, reached after static prerequisites.
/// Caller-selected failure storage is reserved before runtime dispatch. Neither
/// capture errors nor an empty inventory may become a fabricated suite PASS.
pub fn run_if_present(project: &Path) -> Result<Option<SuiteReport>> {
    run_if_present_with(
        project,
        || Ok(crate::resolve_product_cli_executable()?),
        || FailureArchive::from_environment([project, project]),
    )
}

/// Inspect a private capture without resolving or launching a runtime. The
/// execution paths capture and check their own inputs again before dispatch.
pub(super) fn inspect_captured_dependency_inputs(
    project: &Path,
    expected: &[MetadataInput],
    deadline: Instant,
) -> Result<dependency_admission::DependencyAdmission> {
    let snapshot = Snapshot::capture(project, deadline)?;
    let (_temporary, installed) = snapshot.staged_dependency_assessment(expected, deadline)?;
    Ok(installed)
}

/// Validate the selected project using exactly the npm metadata admitted by
/// its preceding static audit. Input paths must be relative to this project,
/// in the order returned by dependency admission. A changed inventory or an
/// unadmitted captured installation fails before runtime resolution, including
/// when no test suite is present.
pub fn run_if_present_with_dependency_inputs(
    project: &Path,
    expected: &[MetadataInput],
) -> Result<Option<SuiteReport>> {
    run_if_present_with_bound_inputs(
        project,
        Some(expected),
        || Ok(crate::resolve_product_cli_executable()?),
        || FailureArchive::from_environment([project, project]),
    )
}

/// Honor the operator's required-lockstep migration policy using the existing
/// three-runtime oracle over one admitted immutable capture. Missing tests or
/// Bun, disagreement and execution errors never become a pair or smoke PASS.
pub fn run_product_if_present_with_dependency_inputs(
    project: &Path,
    expected: &[MetadataInput],
    bun_executable: Option<&Path>,
) -> Result<Option<product_oracle::ProductReport>> {
    run_product_if_present_with_bound_inputs(
        project,
        expected,
        || Ok(crate::resolve_product_cli_executable()?),
        |native| bun_for_required_validation(project, native, bun_executable),
        || FailureArchive::from_environment([project, project]),
    )
}

fn run_product_if_present_with_bound_inputs(
    project: &Path,
    expected: &[MetadataInput],
    native: impl FnOnce() -> Result<PathBuf>,
    bun: impl FnOnce(&Path) -> Result<PathBuf>,
    archive: impl FnOnce() -> Result<Option<FailureArchive>>,
) -> Result<Option<product_oracle::ProductReport>> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let snapshot = Snapshot::capture(project, deadline)?;
    ExecutionControl::admit(&[&snapshot])?;
    snapshot.with_dependency_inputs(expected, deadline, |_| Ok(()))?;
    if snapshot.tests()?.is_empty() {
        return Ok(None);
    }
    let archive = archive()?;
    let native = native()?;
    let bun = bun(&native)?;
    let mut report = product_oracle::run_captured(
        [project, project],
        [&snapshot, &snapshot],
        &native,
        &bun,
        deadline,
        true,
    )?;
    if let Some(archive) = archive {
        report.failure_capture = archive.finish_product(&report, &snapshot, &snapshot, deadline);
    }
    Ok(Some(report))
}

/// Run a caller's bounded smoke operation against private captured inputs whose
/// npm metadata still matches the static audit and whose installed manifests
/// and dependency routes pass execution admission. The staged tree remains
/// alive throughout the operation; subsequent changes to the live checkout
/// cannot replace its admitted inputs. A newly present suite must be measured
/// instead of falling back to smoke. This is not registry authentication.
pub fn with_captured_dependency_inputs<T>(
    project: &Path,
    expected: &[MetadataInput],
    execute: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    with_captured_dependency_inputs_until(project, expected, |staged, _| execute(staged))
}

/// The callback inherits the capture deadline; a multi-step smoke operation
/// must not obtain a fresh total budget after staging or between subprocesses.
pub fn with_captured_dependency_inputs_until<T>(
    project: &Path,
    expected: &[MetadataInput],
    execute: impl FnOnce(&Path, Instant) -> Result<T>,
) -> Result<T> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let snapshot = Snapshot::capture(project, deadline)?;
    ensure!(
        snapshot.tests()?.is_empty(),
        "test suite appeared before smoke capture; rerun validation to measure the captured tests"
    );
    snapshot.with_dependency_inputs(expected, deadline, |staged| {
        let result = execute(staged, deadline)?;
        budget(deadline)?;
        Ok(result)
    })
}

fn run_if_present_with(
    project: &Path,
    native: impl FnOnce() -> Result<PathBuf>,
    archive: impl FnOnce() -> Result<Option<FailureArchive>>,
) -> Result<Option<SuiteReport>> {
    run_if_present_with_bound_inputs(project, None, native, archive)
}

fn run_if_present_with_bound_inputs(
    project: &Path,
    expected: Option<&[MetadataInput]>,
    native: impl FnOnce() -> Result<PathBuf>,
    archive: impl FnOnce() -> Result<Option<FailureArchive>>,
) -> Result<Option<SuiteReport>> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let snapshot = Snapshot::capture(project, deadline)?;
    ExecutionControl::admit(&[&snapshot])?;
    if let Some(expected) = expected {
        snapshot.with_dependency_inputs(expected, deadline, |_| Ok(()))?;
    }
    if snapshot.tests()?.is_empty() {
        return Ok(None);
    }
    let archive = archive()?;
    run_captured_with_archive(
        (project, project),
        (&snapshot, &snapshot),
        &native()?,
        deadline,
        false,
        archive,
    )
    .map(Some)
}

/// Execute a nonempty captured project suite using an explicitly selected
/// native product binary. This also supports independent CLI/library callers
/// without incorrectly re-executing their own embedding process as a runtime.
pub fn run_project(project: &Path, native_executable: &Path) -> Result<SuiteReport> {
    run_project_comparison(project, None, native_executable, false)
}

/// Compare original inputs on Node with an optional rewritten candidate on
/// native Franken. Capture BOTH trees before execution and reject mismatched
/// test inventories. Only final workspace changes in the reported scope are
/// compared; unchanged rewritten sources are not mistaken for runtime effects.
pub fn run_project_comparison(
    project: &Path,
    migrated_project: Option<&Path>,
    native_executable: &Path,
    compare_filesystem: bool,
) -> Result<SuiteReport> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    CapturedInputs::capture(project, migrated_project, deadline)?.execute(
        native_executable,
        deadline,
        compare_filesystem,
    )
}

/// A one-use comparison of exactly the two project inventories approved by a
/// trusted caller. No runtime is resolved or executed while constructing it.
///
/// Pins use the same full-input identity as `--list-tests`: source, dependencies,
/// modes, links and the captured test manifest/settings. They do not approve
/// ambient environment, external effects, runtime binaries or a policy change.
/// The caller must obtain both digests independently of the untrusted project.
/// No Debug/Serialize/Clone: captured private bytes must not be logged or copied
/// into a reusable, indefinitely valid execution grant.
pub struct ApprovedInputs {
    inputs: CapturedInputs,
    deadline: Instant,
    failure_archive: Option<FailureArchive>,
}

impl ApprovedInputs {
    /// Capture once, check both reviewed identities, and retain those exact
    /// immutable inputs for execution. For a same-tree comparison supply the
    /// same independently trusted digest for both roles. A missing or partial
    /// approval is never inferred from the project being measured.
    pub fn capture(
        project: &Path,
        migrated_project: Option<&Path>,
        expected_input_sha256: &str,
        expected_candidate_input_sha256: &str,
    ) -> Result<Self> {
        for (role, pin) in [
            ("original", expected_input_sha256),
            ("candidate", expected_candidate_input_sha256),
        ] {
            ensure!(
                pin.len() == 64
                    && pin
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "{role} input approval must be 64 lowercase hexadecimal characters"
            );
        }
        let deadline = Instant::now() + TOTAL_TIMEOUT;
        let inputs = CapturedInputs::capture(project, migrated_project, deadline)?;
        ensure!(
            inputs.reference.digest == expected_input_sha256,
            "original captured input does not match the independently approved SHA-256; no runtime was resolved or executed"
        );
        ensure!(
            inputs.candidate_snapshot().digest == expected_candidate_input_sha256,
            "candidate captured input does not match the independently approved SHA-256; no runtime was resolved or executed"
        );
        budget(deadline)?;
        Ok(Self {
            inputs,
            deadline,
            failure_archive: None,
        })
    }

    /// Opt in to retaining an eligible failed measurement from these approved
    /// inputs. Reserve an owner-only directory before any runtime is resolved;
    /// never recapture a changed checkout or execute again to obtain evidence.
    ///
    /// The directory must be absolute, already exist, and be outside BOTH
    /// projects. It is supplied by the trusted caller, never project metadata
    /// or the ambient failure-retention environment variable. This capability
    /// is consumed with the execution approval. Dropping it, failing before
    /// measurement, or measuring PASS removes the unused reservation.
    ///
    /// Retention is best effort AFTER measurement: archive limits, incomplete
    /// runs, expired deadlines or storage failures produce UNAVAILABLE in the
    /// report's failure_capture without changing its measured verdict. A saved
    /// capsule contains sensitive source bytes, including the rejected candidate.
    pub fn retain_failures(mut self, directory: &Path) -> Result<Self> {
        budget(self.deadline)?;
        ensure!(
            self.failure_archive.is_none(),
            "failure retention was already configured"
        );
        let archive = FailureArchive::reserve(
            directory,
            [&self.inputs.reference_root, &self.inputs.candidate_root],
        )?;
        budget(self.deadline)?;
        self.failure_archive = Some(archive);
        Ok(self)
    }

    /// Run the already-approved original/candidate pair, never a second capture
    /// of live project paths. The original total deadline includes time spent
    /// holding this value; approval does not start a fresh execution allowance.
    pub fn run_pair(
        self,
        native_executable: &Path,
        compare_filesystem: bool,
    ) -> Result<SuiteReport> {
        budget(self.deadline)?;
        run_captured_with_archive(
            (&self.inputs.reference_root, &self.inputs.candidate_root),
            (&self.inputs.reference, self.inputs.candidate_snapshot()),
            native_executable,
            self.deadline,
            compare_filesystem,
            self.failure_archive,
        )
    }

    /// Require both references on the same approved original inputs. Missing
    /// or aliased Bun still fails closed; no pairwise downgrade is available.
    pub fn run_product(
        self,
        native_executable: &Path,
        bun_executable: &Path,
        compare_filesystem: bool,
    ) -> Result<product_oracle::ProductReport> {
        budget(self.deadline)?;
        let mut report = product_oracle::run_captured(
            [&self.inputs.reference_root, &self.inputs.candidate_root],
            [&self.inputs.reference, self.inputs.candidate_snapshot()],
            native_executable,
            bun_executable,
            self.deadline,
            compare_filesystem,
        )?;
        if let Some(archive) = self.failure_archive {
            report.failure_capture = archive.finish_product(
                &report,
                &self.inputs.reference,
                self.inputs.candidate_snapshot(),
                self.deadline,
            );
        }
        Ok(report)
    }
}

// Live validation and replay capture must execute exactly the same snapshots;
// do not recapture the source tree after execution to manufacture an archive.
struct CapturedInputs {
    reference_root: PathBuf,
    candidate_root: PathBuf,
    reference: Snapshot,
    candidate: Option<Snapshot>,
}

impl CapturedInputs {
    fn capture(project: &Path, migrated_project: Option<&Path>, deadline: Instant) -> Result<Self> {
        let reference_root = project.canonicalize()?;
        let candidate_root = migrated_project.unwrap_or(project).canonicalize()?;
        ensure!(
            reference_root == candidate_root
                || (!reference_root.starts_with(&candidate_root)
                    && !candidate_root.starts_with(&reference_root)),
            "distinct input projects must not be nested"
        );
        let reference = Snapshot::capture(&reference_root, deadline)?;
        ensure!(
            !reference.tests()?.is_empty(),
            "no tests discovered; an empty suite cannot pass"
        );
        let candidate = if reference_root == candidate_root {
            None
        } else {
            Some(Snapshot::capture(&candidate_root, deadline)?)
        };
        matched_tests(&reference, candidate.as_ref().unwrap_or(&reference))?;
        Ok(Self {
            reference_root,
            candidate_root,
            reference,
            candidate,
        })
    }

    fn candidate_snapshot(&self) -> &Snapshot {
        self.candidate.as_ref().unwrap_or(&self.reference)
    }

    fn execute(
        &self,
        native: &Path,
        deadline: Instant,
        compare_filesystem: bool,
    ) -> Result<SuiteReport> {
        run_captured(
            (&self.reference_root, &self.candidate_root),
            (&self.reference, self.candidate_snapshot()),
            native,
            deadline,
            compare_filesystem,
        )
    }
}

fn runtime_invocations(native_executable: &Path) -> Result<(Invocation, Invocation)> {
    let executable = native_executable.canonicalize()?;
    let native = Invocation {
        executable: executable.clone(),
        before: vec!["run".into()],
        after: vec![
            "--runtime".into(),
            "franken-engine".into(),
            "--engine-bin".into(),
            executable.into_os_string(),
            "--console-only".into(),
            // RunArgs::app_args is a trailing `last = true` operand. Captured
            // application arguments must never become product policy/runtime
            // options, even when an argument is literally `--runtime`.
            "--".into(),
        ],
    };
    let reference = Invocation {
        executable: node_on_path()?,
        before: vec![],
        after: vec![],
    };
    Ok((reference, native))
}

fn run_captured(
    projects: (&Path, &Path),
    snapshots: (&Snapshot, &Snapshot),
    native_executable: &Path,
    deadline: Instant,
    compare_filesystem: bool,
) -> Result<SuiteReport> {
    ExecutionControl::admit(&[snapshots.0, snapshots.1])?;
    let (reference, native) = runtime_invocations(native_executable)?;
    for project in [projects.0, projects.1] {
        let project = project.canonicalize()?;
        ensure!(
            !reference.executable.starts_with(&project),
            "reference runtime must be outside both measured projects"
        );
        ensure!(
            !native.executable.starts_with(&project),
            "native runtime must be outside both measured projects"
        );
    }
    execute_suite_pair(
        snapshots.0,
        snapshots.1,
        &reference,
        &native,
        deadline,
        LEG_TIMEOUT,
        compare_filesystem,
    )
}

fn run_captured_with_archive(
    projects: (&Path, &Path),
    snapshots: (&Snapshot, &Snapshot),
    native: &Path,
    deadline: Instant,
    compare_filesystem: bool,
    archive: Option<FailureArchive>,
) -> Result<SuiteReport> {
    let mut report = run_captured(projects, snapshots, native, deadline, compare_filesystem)?;
    if let Some(archive) = archive {
        report.failure_capture = archive.finish(&report, snapshots.0, snapshots.1, deadline);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> tempfile::TempDir {
        tempfile::tempdir().expect("project")
    }

    fn write(root: &Path, path: &str, source: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("directories");
        fs::write(path, source).expect("source");
    }

    fn node(candidate: bool) -> Invocation {
        Invocation {
            executable: node_on_path().expect("real Node required"),
            before: Vec::new(),
            after: if candidate {
                vec!["candidate".into()]
            } else {
                Vec::new()
            },
        }
    }

    fn admitted_dependency_inputs(root: &Path) -> Vec<MetadataInput> {
        let report = dependency_admission::inspect(root, Instant::now() + Duration::from_secs(20))
            .expect("capture admitted dependency metadata");
        assert!(!report.requires_review(), "{report:#?}");
        report.inputs
    }

    #[test]
    fn required_lockstep_empty_inventory_and_changed_inputs_never_resolve_runtimes() {
        let project = fixture();
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        let expected = admitted_dependency_inputs(project.path());
        assert!(
            run_product_if_present_with_bound_inputs(
                project.path(),
                &expected,
                || panic!("empty inventory must not resolve native"),
                |_| panic!("empty inventory must not resolve Bun"),
                || panic!("empty inventory must not allocate an archive"),
            )
            .unwrap()
            .is_none()
        );
        write(
            project.path(),
            "case.test.js",
            "throw new Error('must not execute');",
        );
        write(project.path(), "package.json", r#"{"name":"changed"}"#);
        let error = run_product_if_present_with_bound_inputs(
            project.path(),
            &expected,
            || panic!("metadata admission must precede native resolution"),
            |_| panic!("metadata admission must precede Bun resolution"),
            || panic!("metadata admission must precede archive allocation"),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("dependency metadata changed after audit"),
            "{error:#}"
        );
    }

    #[test]
    fn required_lockstep_missing_bun_does_not_run_a_pair_or_smoke() {
        let project = fixture();
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        write(
            project.path(),
            "case.test.js",
            "throw new Error('must not execute');",
        );
        let expected = admitted_dependency_inputs(project.path());
        let error = run_product_if_present_with_bound_inputs(
            project.path(),
            &expected,
            || Ok("/missing-native-must-never-execute".into()),
            |_| bail!("independently selected Bun is unavailable"),
            || Ok(None),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "independently selected Bun is unavailable"
        );
    }

    fn runtime_fixture(root: &Path, path: &str, source: &str) -> PathBuf {
        write(root, path, source);
        let path = root.join(path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn required_lockstep_bun_discovery_excludes_project_relative_and_host_aliases() {
        let root = fixture();
        let project = root.path().join("project");
        fs::create_dir(&project).unwrap();
        let host = runtime_fixture(root.path(), "host", "validation host");
        let native = runtime_fixture(root.path(), "native", "native runtime");
        let project_bun = runtime_fixture(&project, "bin/bun", "project-owned executable");
        let trusted = runtime_fixture(root.path(), "trusted/bun", "trusted reference");
        fs::create_dir(root.path().join("alias")).unwrap();
        fs::hard_link(&host, root.path().join("alias/bun")).unwrap();
        let path = std::env::join_paths([
            Path::new("relative"),
            Path::new(""),
            project_bun.parent().unwrap(),
            root.path().join("alias").as_path(),
            trusted.parent().unwrap(),
        ])
        .unwrap();
        assert_eq!(
            bun_on_path(&path, &project, &native, &host).unwrap(),
            trusted
        );
        assert!(admit_bun_executable(&project_bun, &project, &native, &host).is_err());
        assert!(admit_bun_executable(Path::new("relative/bun"), &project, &native, &host).is_err());
        let alias = root.path().join("native-symlink");
        symlink(&native, &alias).unwrap();
        assert!(admit_bun_executable(&alias, &project, &native, &host).is_err());
        let hardlink = root.path().join("native-hardlink");
        fs::hard_link(&native, &hardlink).unwrap();
        assert!(admit_bun_executable(&hardlink, &project, &native, &host).is_err());
        assert!(bun_for_required_validation(&project, &native, Some(&project_bun)).is_err());
    }

    // These Node-backed executable fixtures verify dispatch and evidence
    // plumbing, not Bun/native language compatibility. The production runner
    // still executes three distinct selected files, captures each identity and
    // requires the canonical three-runtime oracle's real observations.
    fn lockstep_runtime_fixtures(
        root: &Path,
        native_role: &str,
        bun_role: &str,
    ) -> (PathBuf, PathBuf) {
        let node = node_on_path().unwrap();
        let quoted_node = format!("'{}'", node.to_string_lossy().replace('\'', "'\\''"));
        let native = runtime_fixture(
            root,
            "native",
            &format!(
                "#!/bin/sh\n[ \"$1\" = run ] || exit 97\nshift\nentry=$1\nshift\n[ \"$1\" = --runtime ] && [ \"$2\" = franken-engine ] && [ \"$3\" = --engine-bin ] && [ \"$5\" = --console-only ] && [ \"$6\" = -- ] || exit 98\nshift 6\nexec {quoted_node} \"$entry\" {native_role} \"$@\"\n"
            ),
        );
        let bun = runtime_fixture(
            root,
            "bun",
            &format!(
                "#!/bin/sh\nentry=$1\nshift\nexec {quoted_node} \"$entry\" {bun_role} \"$@\"\n"
            ),
        );
        (native, bun)
    }

    #[test]
    fn required_lockstep_orchestration_uses_one_capture_and_all_three_real_process_legs() {
        let project = fixture();
        let runtimes = fixture();
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        write(project.path(), "leaf.cjs", "module.exports = 42;");
        write(
            project.path(),
            "case.test.cjs",
            "require('fs').writeFileSync('result.txt', String(require('./leaf.cjs'))); console.log(require('./leaf.cjs'));",
        );
        let expected = admitted_dependency_inputs(project.path());
        let (native, bun) = lockstep_runtime_fixtures(runtimes.path(), "", "");
        let report = run_product_if_present_with_bound_inputs(
            project.path(),
            &expected,
            || {
                // Mutation after admission must not replace measured sources.
                write(project.path(), "leaf.cjs", "module.exports = 999;");
                Ok(native)
            },
            |_| Ok(bun),
            || Ok(None),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.verdict, "PASS", "{report:#?}");
        assert_eq!(
            (
                report.total_tests,
                report.passed,
                report.failed,
                report.errored,
                report.skipped
            ),
            (1, 1, 0, 0, 0)
        );
        assert!(report.filesystem_comparison);
        assert!(!report.release_certification);
        assert_eq!(report.cases[0].test, "case.test.cjs");
        let expected_stdout = hex::encode(Sha256::digest(b"42\n"));
        for leg in [
            &report.cases[0].node,
            &report.cases[0].bun,
            &report.cases[0].native,
        ] {
            let leg = leg.as_ref().unwrap();
            assert_eq!(leg.stdout.sha256, expected_stdout);
            assert_eq!(leg.exit_code, Some(0));
            assert!(leg.workspace_delta.is_some());
        }
        assert!(!project.path().join("result.txt").exists());
        assert_eq!(
            fs::read_to_string(project.path().join("leaf.cjs")).unwrap(),
            "module.exports = 999;"
        );
    }

    #[test]
    fn required_lockstep_keeps_native_and_reference_divergence_verdicts() {
        for (native_role, bun_role, verdict) in
            [("native", "", "FAIL"), ("", "bun", "INCONCLUSIVE")]
        {
            let project = fixture();
            let runtimes = fixture();
            write(project.path(), "package.json", r#"{"name":"checked"}"#);
            write(
                project.path(),
                "case.test.js",
                "console.log(process.argv[2] || 'shared');",
            );
            let expected = admitted_dependency_inputs(project.path());
            let (native, bun) = lockstep_runtime_fixtures(runtimes.path(), native_role, bun_role);
            let report = run_product_if_present_with_bound_inputs(
                project.path(),
                &expected,
                || Ok(native),
                |_| Ok(bun),
                || Ok(None),
            )
            .unwrap()
            .unwrap();
            assert_eq!(report.verdict, verdict, "{report:#?}");
            assert_eq!(report.total_tests, 1);
            assert_eq!(report.passed, 0);
            assert!(
                report.cases[0].node.is_some()
                    && report.cases[0].bun.is_some()
                    && report.cases[0].native.is_some()
            );
        }
    }

    #[test]
    fn required_lockstep_refuses_native_reference_aliases_before_guest_effects() {
        let project = fixture();
        let runtimes = fixture();
        let sentinel = runtimes.path().join("guest-effect");
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        write(
            project.path(),
            "case.test.js",
            &format!(
                "require('fs').writeFileSync({}, 'must not execute');",
                serde_json::to_string(&sentinel).unwrap(),
            ),
        );
        let expected = admitted_dependency_inputs(project.path());
        let (_, bun) = lockstep_runtime_fixtures(runtimes.path(), "", "");
        for native in [node_on_path().unwrap(), bun.clone()] {
            let error = run_product_if_present_with_bound_inputs(
                project.path(),
                &expected,
                || Ok(native),
                |_| Ok(bun.clone()),
                || Ok(None),
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("native runtime must have different executable bytes"),
                "{error:#}"
            );
            assert!(!sentinel.exists());
        }
    }

    #[test]
    fn audited_dependency_installed_failures_block_suite_and_smoke_before_dispatch() {
        for (installed_manifest, code) in [
            (
                Some(r#"{"name":"ordinary","version":"1.9.0"}"#),
                "installed_identity_mismatch",
            ),
            (
                Some(
                    r#"{"name":"ordinary","version":"1.2.3","scripts":{"postinstall":"never-execute-this-hook"}}"#,
                ),
                "install_script",
            ),
            (None, "missing_installed_dependency"),
        ] {
            for has_suite in [false, true] {
                let project = fixture();
                write(
                    project.path(),
                    "package.json",
                    r#"{"name":"checked","dependencies":{"ordinary":"^1"}}"#,
                );
                write(
                    project.path(),
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{
                        "":{"dependencies":{"ordinary":"^1"}},
                        "node_modules/ordinary":{"version":"1.2.3"}
                    }}"#,
                );
                if installed_manifest.is_some() {
                    write(
                        project.path(),
                        "node_modules/ordinary/package.json",
                        r#"{"name":"ordinary","version":"1.2.3"}"#,
                    );
                    write(
                        project.path(),
                        "node_modules/ordinary/index.js",
                        "module.exports = 42;",
                    );
                }
                let expected = admitted_dependency_inputs(project.path());
                if let Some(installed_manifest) = installed_manifest {
                    write(
                        project.path(),
                        "node_modules/ordinary/package.json",
                        installed_manifest,
                    );
                }
                write(
                    project.path(),
                    if has_suite {
                        "case.test.js"
                    } else {
                        "index.js"
                    },
                    "throw new Error('unadmitted installation must not execute');",
                );
                // Static metadata is still exactly the audited clean graph.
                assert_eq!(admitted_dependency_inputs(project.path()), expected);
                let error = if has_suite {
                    run_if_present_with_bound_inputs(
                        project.path(),
                        Some(&expected),
                        || panic!("installed admission must precede runtime resolution"),
                        || panic!("installed admission must precede archive allocation"),
                    )
                    .unwrap_err()
                } else {
                    with_captured_dependency_inputs(project.path(), &expected, |_| -> Result<()> {
                        panic!("installed admission must precede smoke execution")
                    })
                    .unwrap_err()
                };
                assert!(error.to_string().contains(code), "{has_suite}: {error:#}");
                assert!(
                    error
                        .to_string()
                        .contains("no runtime was resolved or executed"),
                    "{error:#}",
                );
                let required_error = run_product_if_present_with_bound_inputs(
                    project.path(),
                    &expected,
                    || panic!("installed admission must precede native resolution"),
                    |_| panic!("installed admission must precede Bun resolution"),
                    || panic!("installed admission must precede archive allocation"),
                )
                .unwrap_err();
                assert!(
                    required_error.to_string().contains(code),
                    "{required_error:#}"
                );
                if let Some(installed_manifest) = installed_manifest {
                    assert_eq!(
                        fs::read_to_string(
                            project.path().join("node_modules/ordinary/package.json")
                        )
                        .unwrap(),
                        installed_manifest,
                    );
                } else {
                    assert!(!project.path().join("node_modules").exists());
                }
                assert!(!project.path().join(".franken-node").exists());
            }
        }
    }

    #[test]
    fn runtime_optional_assessment_cannot_authorize_a_later_installation() {
        let project = fixture();
        write(
            project.path(),
            "package.json",
            r#"{"name":"app","optionalDependencies":{"bcrypt":"1"}}"#,
        );
        write(
            project.path(),
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{
                "node_modules/bcrypt":{"version":"1.0.0","optional":true,"hasInstallScript":true}
            }}"#,
        );
        let deadline = Instant::now() + TOTAL_TIMEOUT;
        let metadata = dependency_admission::inspect(project.path(), deadline).unwrap();
        assert!(metadata.requires_review());
        let expected = &metadata.inputs;
        let observed =
            inspect_captured_dependency_inputs(project.path(), expected, deadline).unwrap();
        assert!(observed.installation_checked && !observed.requires_review());
        assert_eq!(observed.omitted_optional_dependencies.len(), 1);

        write(
            project.path(),
            "node_modules/bcrypt/package.json",
            r#"{"name":"bcrypt","version":"1.0.0"}"#,
        );
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        let result = snapshot.with_dependency_inputs(expected, deadline, |_| -> Result<()> {
            panic!("an earlier omission cannot approve different installed bytes");
        });
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("captured installation requires review")
                && error.contains("native_addon"),
            "{error}"
        );
        let changed =
            inspect_captured_dependency_inputs(project.path(), expected, deadline).unwrap();
        assert!(changed.requires_review() && changed.omitted_optional_dependencies.is_empty());

        write(
            project.path(),
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{}}"#,
        );
        let error =
            inspect_captured_dependency_inputs(project.path(), expected, deadline).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("dependency metadata changed after audit"),
            "{error:#}"
        );
    }

    #[test]
    fn bound_validation_resolves_only_proven_optional_absence_before_dispatch() {
        for state in ["optional-absent", "required-absent", "present-native"] {
            let project = fixture();
            let manifest = if state == "required-absent" {
                r#"{"name":"checked","dependencies":{"bcrypt":"1"}}"#
            } else {
                r#"{"name":"checked","optionalDependencies":{"bcrypt":"1"}}"#
            };
            write(project.path(), "package.json", manifest);
            write(
                project.path(),
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{
                    "node_modules/bcrypt":{
                        "version":"1.0.0","optional":true,"hasInstallScript":true
                    }
                }}"#,
            );
            if state == "present-native" {
                write(
                    project.path(),
                    "node_modules/bcrypt/package.json",
                    r#"{"name":"bcrypt","version":"1.0.0"}"#,
                );
            }
            let metadata = dependency_admission::inspect(
                project.path(),
                Instant::now() + Duration::from_secs(20),
            )
            .unwrap();
            assert!(metadata.requires_review());
            let result =
                with_captured_dependency_inputs(project.path(), &metadata.inputs, |staged| {
                    assert_eq!(
                        state, "optional-absent",
                        "unadmitted installation dispatched"
                    );
                    assert_ne!(staged, project.path());
                    assert!(!staged.join("node_modules").exists());
                    Ok(42)
                });
            if state == "optional-absent" {
                assert_eq!(result.unwrap(), 42);
            } else {
                let error = result.unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("captured installation requires review"),
                    "{error:#}"
                );
                let code = if state == "required-absent" {
                    "missing_installed_dependency"
                } else {
                    "native_addon"
                };
                assert!(error.to_string().contains(code), "{state}: {error:#}");
            }
        }
    }

    #[test]
    fn audited_dependency_inputs_reject_changed_bytes_before_runtime_resolution() {
        for changed in ["package.json", "package-lock.json"] {
            let project = fixture();
            write(project.path(), "package.json", r#"{"name":"checked"}"#);
            write(
                project.path(),
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{}}"#,
            );
            write(
                project.path(),
                "case.test.js",
                "throw new Error('must not execute');",
            );
            let expected = admitted_dependency_inputs(project.path());
            let replacement = if changed == "package.json" {
                r#"{"name":"changed"}"#
            } else {
                r#"{"lockfileVersion":3,"packages":{},"name":"changed"}"#
            };
            write(project.path(), changed, replacement);
            let error = run_if_present_with_bound_inputs(
                project.path(),
                Some(&expected),
                || panic!("changed metadata must precede runtime resolution"),
                || panic!("changed metadata must precede archive allocation"),
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("dependency metadata changed after audit"),
                "{changed}: {error:#}"
            );
            assert_eq!(
                fs::read_to_string(project.path().join(changed)).unwrap(),
                replacement,
            );
        }
    }

    #[test]
    fn audited_dependency_inputs_reject_added_lock_workspace_and_native_build_metadata() {
        for added in ["lock", "workspace", "native_build"] {
            let project = fixture();
            if added == "workspace" {
                write(
                    project.path(),
                    "package.json",
                    r#"{"name":"checked","workspaces":["packages/*"]}"#,
                );
                write(
                    project.path(),
                    "packages/a/package.json",
                    r#"{"name":"a","version":"1.0.0"}"#,
                );
                write(
                    project.path(),
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{
                        "packages/a":{"name":"a","version":"1.0.0"},
                        "node_modules/a":{"resolved":"packages/a","link":true}
                    }}"#,
                );
            } else {
                write(project.path(), "package.json", r#"{"name":"checked"}"#);
            }
            write(
                project.path(),
                "case.test.js",
                "throw new Error('must not execute');",
            );
            let expected = admitted_dependency_inputs(project.path());
            match added {
                "lock" => write(
                    project.path(),
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{}}"#,
                ),
                "workspace" => write(
                    project.path(),
                    "packages/b/package.json",
                    r#"{"name":"b","version":"1.0.0"}"#,
                ),
                _ => write(project.path(), "binding.gyp", "{}"),
            }
            let error = run_if_present_with_bound_inputs(
                project.path(),
                Some(&expected),
                || panic!("new metadata must precede runtime resolution"),
                || panic!("new metadata must precede archive allocation"),
            )
            .unwrap_err();
            let message = if added == "native_build" {
                "captured installation requires review"
            } else {
                "dependency metadata changed after audit"
            };
            assert!(error.to_string().contains(message), "{added}: {error:#}");
        }
    }

    #[test]
    fn audited_dependency_inputs_are_verified_before_empty_suite_fallback() {
        let project = fixture();
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        let expected = admitted_dependency_inputs(project.path());
        assert!(
            run_if_present_with_bound_inputs(
                project.path(),
                Some(&expected),
                || panic!("empty suite resolves no runtime"),
                || panic!("empty suite reserves no archive"),
            )
            .unwrap()
            .is_none()
        );
        write(
            project.path(),
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{}}"#,
        );
        assert!(
            run_if_present_with_dependency_inputs(project.path(), &expected)
                .unwrap_err()
                .to_string()
                .contains("dependency metadata changed after audit")
        );
    }

    #[test]
    fn audited_dependency_smoke_refuses_a_new_suite_inventory() {
        let project = fixture();
        write(project.path(), "package.json", r#"{"name":"checked"}"#);
        write(project.path(), "index.js", "console.log('smoke');");
        let expected = admitted_dependency_inputs(project.path());
        assert!(
            run_if_present_with_dependency_inputs(project.path(), &expected)
                .unwrap()
                .is_none()
        );
        write(
            project.path(),
            "case.test.js",
            "throw new Error('new test cannot be hidden by smoke');",
        );
        let error = with_captured_dependency_inputs(project.path(), &expected, |_| -> Result<()> {
            panic!("new test inventory must precede smoke execution")
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("test suite appeared before smoke capture")
        );
    }

    #[test]
    fn audited_dependency_smoke_callback_uses_private_captured_bytes() {
        let project = fixture();
        let manifest = r#"{"name":"checked","dependencies":{"ordinary":"^1"}}"#;
        let installed_manifest = r#"{"name":"ordinary","version":"1.2.3"}"#;
        write(project.path(), "package.json", manifest);
        write(
            project.path(),
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{
                "":{"dependencies":{"ordinary":"^1"}},
                "node_modules/ordinary":{"version":"1.2.3"}
            }}"#,
        );
        write(
            project.path(),
            "node_modules/ordinary/package.json",
            installed_manifest,
        );
        write(
            project.path(),
            "node_modules/ordinary/index.js",
            "module.exports = 42;",
        );
        write(project.path(), "index.js", "console.log('captured');");
        let expected = admitted_dependency_inputs(project.path());
        let result = with_captured_dependency_inputs(project.path(), &expected, |staged| {
            assert_ne!(staged, project.path());
            assert_eq!(
                fs::metadata(staged.parent().unwrap())?.permissions().mode() & 0o777,
                0o700,
            );
            write(project.path(), "package.json", r#"{"name":"changed"}"#);
            write(
                project.path(),
                "node_modules/ordinary/package.json",
                r#"{"name":"ordinary","version":"9.0.0"}"#,
            );
            write(
                project.path(),
                "index.js",
                "throw new Error('changed live source');",
            );
            assert_eq!(fs::read_to_string(staged.join("package.json"))?, manifest);
            assert_eq!(
                fs::read_to_string(staged.join("node_modules/ordinary/package.json"))?,
                installed_manifest,
            );
            Ok(fs::read_to_string(staged.join("index.js"))?)
        })
        .unwrap();
        assert_eq!(result, "console.log('captured');");
    }

    fn measured(root: &Path) -> SuiteReport {
        let deadline = Instant::now() + Duration::from_secs(60);
        let snapshot = Snapshot::capture(root, deadline).expect("capture");
        execute_suite(
            &snapshot,
            &node(false),
            &node(true),
            deadline,
            Duration::from_secs(10),
        )
        .expect("execute")
    }

    // All process tests name real Node executables for BOTH roles. They prove
    // the production orchestrator, not native Franken compatibility.
    #[test]
    fn matching_real_processes_have_complete_nonempty_evidence() {
        let project = fixture();
        write(project.path(), "ok.test.js", "console.log('ok');");
        let report = measured(project.path());
        assert_eq!(report.verdict, "PASS");
        assert_eq!(
            (
                report.total_tests,
                report.passed,
                report.failed,
                report.errored,
                report.skipped
            ),
            (1, 1, 0, 0, 0)
        );
        let row = &report.cases[0];
        assert_eq!(row.reference, row.native);
        assert_eq!(row.native.as_ref().unwrap().stdout.bytes, 3);
        assert!(!report.release_certification);
        assert_eq!(report.reference_runtime.executable, node(false).executable);
        let encoded = serde_json::to_vec(&report).expect("serialize");
        assert_eq!(
            serde_json::from_slice::<SuiteReport>(&encoded).unwrap(),
            report
        );
    }

    #[test]
    fn stdout_difference_blocks_the_suite() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "console.log(process.argv.includes('candidate') ? 'wrong' : 'right');",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(report.cases[0].divergences, ["stdout:byte_mismatch"]);
    }

    #[test]
    fn stderr_difference_is_not_hidden_by_equal_stdout() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "console.log('same'); console.error(process.argv.includes('candidate') ? 'wrong' : 'right');",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(report.cases[0].divergences, ["stderr:byte_mismatch"]);
    }

    #[test]
    fn matching_failed_processes_never_pass() {
        let project = fixture();
        write(project.path(), "case.test.js", "process.exit(7);");
        let report = measured(project.path());
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(
            report.cases[0].reference.as_ref().unwrap().exit_code,
            Some(7)
        );
        assert_eq!(report.cases[0].native.as_ref().unwrap().exit_code, Some(7));
        assert_eq!(report.cases[0].divergences.len(), 2);
    }

    #[test]
    fn matching_signals_never_pass() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "process.kill(process.pid,'SIGTERM');",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "FAIL");
        assert!(report.cases[0].reference.as_ref().unwrap().signal.is_some());
    }

    #[test]
    fn later_pass_does_not_erase_an_earlier_failure() {
        let project = fixture();
        write(project.path(), "a.test.js", "process.exit(3);");
        write(project.path(), "z.test.js", "console.log('ok');");
        let report = measured(project.path());
        assert_eq!(report.verdict, "FAIL");
        assert_eq!((report.passed, report.failed, report.skipped), (1, 1, 0));
        assert_eq!(report.cases[1].status, "PASS");
    }

    #[test]
    fn every_case_and_leg_starts_from_captured_bytes() {
        let project = fixture();
        write(project.path(), "value.txt", "original");
        let source = "const fs=require('fs'); console.log(fs.readFileSync('value.txt','utf8')); fs.writeFileSync('value.txt','changed');";
        write(project.path(), "a.test.js", source);
        write(project.path(), "b.test.js", source);
        let report = measured(project.path());
        assert_eq!(report.verdict, "PASS");
        for row in &report.cases {
            assert_eq!(
                row.reference.as_ref().unwrap().stdout.sha256,
                hex::encode(Sha256::digest(b"original\n"))
            );
        }
        assert_eq!(
            fs::read_to_string(project.path().join("value.txt")).unwrap(),
            "original"
        );
    }

    #[test]
    fn source_tree_changes_after_capture_do_not_change_execution() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('captured');");
        // This tests input identity, not deadline enforcement. Hashing the
        // real Node binary before and after each leg can consume the former
        // ten-second budget in an unoptimized, parallel CI test run. Keep a
        // bounded allowance while leaving the separate timeout tests strict.
        let deadline = Instant::now() + Duration::from_secs(60);
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        write(project.path(), "case.test.js", "process.exit(99);");
        let report = execute_suite(
            &snapshot,
            &node(false),
            &node(true),
            deadline,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(
            report.verdict, "PASS",
            "captured-source evidence: {report:#?}"
        );
        assert_eq!(report.cases[0].native.as_ref().unwrap().stdout.bytes, 9);
        assert_eq!(
            fs::read_to_string(project.path().join("case.test.js")).unwrap(),
            "process.exit(99);"
        );
    }

    #[test]
    fn dependencies_are_staged_without_running_vendor_tests() {
        let project = fixture();
        write(
            project.path(),
            "node_modules/pkg/index.js",
            "module.exports=42;",
        );
        write(
            project.path(),
            "node_modules/pkg/vendor.test.js",
            "process.exit(8);",
        );
        write(
            project.path(),
            "case.test.js",
            "console.log(require('pkg'));",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "PASS");
        assert_eq!(report.total_tests, 1);
    }

    #[test]
    fn exact_bytes_preserve_newline_and_invalid_utf8_differences() {
        for source in [
            "process.stdout.write(process.argv.includes('candidate') ? 'ok' : 'ok\\n');",
            "process.stdout.write(Buffer.from([process.argv.includes('candidate') ? 255 : 254]));",
            "console.log(process.argv.includes('candidate') ? 'pid=2' : 'pid=1');",
        ] {
            let project = fixture();
            write(project.path(), "case.test.js", source);
            assert_eq!(measured(project.path()).verdict, "FAIL");
        }
    }

    #[test]
    fn metacharacters_in_case_names_are_literal_arguments() {
        let project = fixture();
        write(
            project.path(),
            "case;touch NEVER.test.js",
            "console.log('literal');",
        );
        assert_eq!(measured(project.path()).verdict, "PASS");
        assert!(!project.path().join("NEVER.test.js").exists());
    }

    #[test]
    fn timeout_retains_reference_measurement_and_never_passes() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "console.log('start'); if(process.argv.includes('candidate')) setInterval(()=>{},1000);",
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        let report = execute_suite(
            &snapshot,
            &node(false),
            &node(true),
            deadline,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(report.verdict, "ERROR");
        assert_eq!(report.errored, 1);
        assert!(report.cases[0].reference.is_some());
        assert!(report.cases[0].native.is_none());
        assert!(report.cases[0].errors[0].contains("timed out"));
    }

    #[test]
    fn output_overflow_is_not_a_truncated_prefix_pass() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "process.stdout.write('x'.repeat(17*1024*1024));",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "ERROR", "{report:#?}");
        assert_eq!(report.passed, 0, "{report:#?}");
        assert!(report.cases[0].errors[0].contains("exceeds"), "{report:#?}");
    }

    #[test]
    fn infrastructure_error_does_not_erase_remaining_cases() {
        let project = fixture();
        write(
            project.path(),
            "a.test.js",
            "process.stdout.write('x'.repeat(17*1024*1024));",
        );
        write(project.path(), "b.test.js", "console.log('ok');");
        let report = measured(project.path());
        assert_eq!((report.errored, report.passed, report.skipped), (1, 1, 0));
        assert_eq!(report.verdict, "ERROR");
    }

    #[test]
    fn missing_executable_is_an_error_before_guest_execution() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "require('fs').writeFileSync('never','ran');",
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        let absent = Invocation {
            executable: project.path().join("absent"),
            before: vec![],
            after: vec![],
        };
        assert!(
            execute_suite(
                &snapshot,
                &absent,
                &node(true),
                deadline,
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(!project.path().join("never").exists());
        assert!(run_project(project.path(), &absent.executable).is_err());
    }

    #[test]
    fn empty_project_keeps_smoke_fallback_but_empty_suite_cannot_pass() {
        let project = fixture();
        write(project.path(), "index.js", "console.log('app');");
        assert!(run_if_present(project.path()).unwrap().is_none());
        let deadline = Instant::now() + Duration::from_secs(5);
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        assert!(
            execute_suite(
                &snapshot,
                &node(false),
                &node(true),
                deadline,
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn discovery_is_sorted_and_excludes_state_and_backups() {
        let project = fixture();
        for path in [
            "z.spec.mjs",
            "test/plain.js",
            "a.test.ts",
            "b.test.tsx",
            "c.spec.jsx",
            "test/types.d.ts",
            "test/types.d.mts",
            "test/types.d.cts",
            "sample.test.d.ts",
            "__tests__/nested/x.cjs",
            "node_modules/pkg/x.test.js",
            ".migrate-backup/a.test.js",
            ".franken-node/x.test.js",
            "helper.js",
            "name.test.helper.js",
        ] {
            write(project.path(), path, "//fixture");
        }
        let snapshot =
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).unwrap();
        let found: Vec<_> = snapshot
            .tests()
            .unwrap()
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            found,
            [
                "__tests__/nested/x.cjs",
                "a.test.ts",
                "b.test.tsx",
                "c.spec.jsx",
                "test/plain.js",
                "z.spec.mjs"
            ]
        );
    }

    #[test]
    fn external_symlinks_are_refused() {
        let project = fixture();
        symlink("/etc/passwd", project.path().join("external")).unwrap();
        assert!(
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err()
        );
    }

    #[test]
    fn capture_refuses_directory_retargeting_before_and_after_open() {
        for phase in [
            CaptureDirectoryPhase::BeforeOpen,
            CaptureDirectoryPhase::Opened,
        ] {
            let project = fixture();
            let outside = fixture();
            let retained = fixture();
            write(project.path(), "src/local.test.js", "console.log('local');");
            write(
                outside.path(),
                "outside-only/escaped.test.js",
                "throw new Error('external source must never be captured');",
            );
            let mut swapped = false;
            let mut visited = Vec::new();
            let captured = Snapshot::capture_with_directory_observer(
                project.path(),
                Instant::now() + Duration::from_secs(5),
                |path, observed_phase| {
                    visited.push(path.to_path_buf());
                    if path == Path::new("src") && observed_phase == phase && !swapped {
                        // Keep all original bytes. Replace exactly the directory
                        // that capture already classified as ordinary, then let
                        // the same production walker continue its next step.
                        fs::rename(project.path().join("src"), retained.path().join("src"))
                            .unwrap();
                        symlink(outside.path(), project.path().join("src")).unwrap();
                        swapped = true;
                    }
                },
            );
            assert!(swapped);
            let error = captured
                .err()
                .expect("changed ancestry must refuse capture");
            let message = format!("{error:#}");
            assert!(
                message.contains("directory") && !message.contains("outside-only"),
                "{message}"
            );
            // In the after-open cut, the held descriptor may still inspect
            // original bytes. It must never enumerate the replacement target.
            assert!(
                !visited
                    .iter()
                    .any(|path| path.starts_with("src/outside-only")),
                "external replacement was traversed: {visited:?}"
            );
            assert_eq!(
                fs::read_to_string(retained.path().join("src/local.test.js")).unwrap(),
                "console.log('local');"
            );
            assert_eq!(
                fs::read_to_string(outside.path().join("outside-only/escaped.test.js")).unwrap(),
                "throw new Error('external source must never be captured');"
            );
        }
    }

    #[test]
    fn capture_refuses_replacement_by_another_ordinary_directory() {
        let project = fixture();
        let retained = fixture();
        write(
            project.path(),
            "src/case.test.js",
            "console.log('original');",
        );
        let mut swapped = false;
        let captured = Snapshot::capture_with_directory_observer(
            project.path(),
            Instant::now() + Duration::from_secs(5),
            |path, phase| {
                if path == Path::new("src") && phase == CaptureDirectoryPhase::BeforeOpen {
                    fs::rename(project.path().join("src"), retained.path().join("src")).unwrap();
                    write(
                        project.path(),
                        "src/case.test.js",
                        "console.log('modified');",
                    );
                    swapped = true;
                }
            },
        );
        assert!(swapped);
        assert!(
            captured
                .err()
                .expect("changed directory identity must refuse capture")
                .to_string()
                .contains("workspace directory changed after discovery")
        );
    }

    #[test]
    fn capture_refuses_retargeted_project_ancestor_after_root_admission() {
        let parent = fixture();
        let outside = fixture();
        let project = parent.path().join("parent/project");
        write(&project, "local.test.js", "console.log('local');");
        write(
            outside.path(),
            "project/external.test.js",
            "throw new Error('external');",
        );
        let mut swapped = false;
        let captured = Snapshot::capture_with_directory_observer(
            &project,
            Instant::now() + Duration::from_secs(5),
            |path, phase| {
                if path.as_os_str().is_empty() && phase == CaptureDirectoryPhase::Opened {
                    fs::rename(parent.path().join("parent"), parent.path().join("retained"))
                        .unwrap();
                    symlink(outside.path(), parent.path().join("parent")).unwrap();
                    swapped = true;
                }
            },
        );
        assert!(swapped);
        let message = format!(
            "{:#}",
            captured.err().expect("retargeted root ancestry must fail")
        );
        assert!(message.contains("without following links"), "{message}");
        assert_eq!(
            fs::read_to_string(parent.path().join("retained/project/local.test.js")).unwrap(),
            "console.log('local');"
        );
    }

    #[test]
    fn capture_preserves_absolute_link_parent_steps_after_intermediate_links() {
        let project = fixture();
        write(project.path(), "first/value", "wrong lexical target");
        write(project.path(), "second/value", "actual resolved target");
        fs::create_dir(project.path().join("second/nested")).unwrap();
        symlink("../second/nested", project.path().join("first/link")).unwrap();
        symlink(
            project.path().join("first/link/../value"),
            project.path().join("alias"),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let snapshot = Snapshot::capture(project.path(), deadline).unwrap();
        let EntryData::Link(target) = &snapshot.entries[Path::new("alias")].data else {
            panic!("the captured alias must stay a link");
        };
        assert_eq!(target, Path::new("first/link/../value"));
        let staged = fixture();
        snapshot
            .stage(&staged.path().join("project"), deadline)
            .unwrap();
        assert_eq!(
            fs::read(staged.path().join("project/alias")).unwrap(),
            fs::read(project.path().join("alias")).unwrap()
        );
        assert_eq!(
            fs::read_to_string(staged.path().join("project/alias")).unwrap(),
            "actual resolved target"
        );
    }

    #[test]
    fn capture_rejects_dangling_cyclic_and_file_traversing_links() {
        for target in ["missing", "alias", "value/../value"] {
            let project = fixture();
            write(project.path(), "value", "ordinary file");
            symlink(target, project.path().join("alias")).unwrap();
            assert!(
                Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err(),
                "invalid link target must refuse: {target}"
            );
        }
    }

    #[test]
    fn symlink_into_excluded_git_is_refused() {
        let project = fixture();
        write(project.path(), ".git/config", "sensitive");
        symlink(".git/config", project.path().join("alias")).unwrap();
        assert!(
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err()
        );
    }

    #[test]
    fn internal_link_chains_preserve_retargeting_semantics() {
        let project = fixture();
        write(project.path(), "first", "first");
        write(project.path(), "second", "second");
        symlink("first", project.path().join("middle")).unwrap();
        symlink(project.path().join("middle"), project.path().join("alias")).unwrap();
        write(
            project.path(),
            "case.test.js",
            "const fs=require('fs'); fs.unlinkSync('middle'); fs.symlinkSync('second','middle'); console.log(fs.readFileSync('alias','utf8'));",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "PASS");
        assert_eq!(
            report.cases[0].native.as_ref().unwrap().stdout.sha256,
            hex::encode(Sha256::digest(b"second\n"))
        );
        assert_eq!(
            fs::read_link(project.path().join("middle")).unwrap(),
            Path::new("first")
        );
    }

    #[test]
    fn hardlinks_are_refused_rather_than_silently_changing_alias_semantics() {
        let project = fixture();
        write(project.path(), "first", "bytes");
        fs::hard_link(project.path().join("first"), project.path().join("second")).unwrap();
        assert!(
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err()
        );
    }

    #[test]
    fn special_files_cannot_block_capture() {
        // RCH/CI TMPDIR can exceed sockaddr_un's SUN_LEN before the capture
        // path sees the socket; anchor the temporary project under `/tmp`.
        let project = tempfile::Builder::new()
            .prefix("fn-vs-")
            .tempdir_in("/tmp")
            .expect("project");
        let _listener =
            std::os::unix::net::UnixListener::bind(project.path().join("socket")).unwrap();
        assert!(
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err()
        );
    }

    #[test]
    fn oversized_sparse_file_is_refused_before_allocating_its_contents() {
        let project = fixture();
        File::create(project.path().join("huge"))
            .unwrap()
            .set_len(MAX_PROJECT_BYTES as u64 + 1)
            .unwrap();
        assert!(
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).is_err()
        );
    }

    #[test]
    fn capture_identity_binds_file_content_and_permissions() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('ok');");
        fs::set_permissions(
            project.path().join("case.test.js"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let capture = || {
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5))
                .unwrap()
                .digest
        };
        let original = capture();
        assert_eq!(original, capture());
        fs::set_permissions(
            project.path().join("case.test.js"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_ne!(original, capture());
        let changed_mode = capture();
        write(project.path(), "case.test.js", "console.log('changed');");
        assert_ne!(changed_mode, capture());
    }

    #[test]
    fn deadlines_fail_before_staging_or_execution() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('ok');");
        assert!(Snapshot::capture(project.path(), Instant::now()).is_err());
        let snapshot =
            Snapshot::capture(project.path(), Instant::now() + Duration::from_secs(5)).unwrap();
        assert!(
            execute_suite(
                &snapshot,
                &node(false),
                &node(true),
                Instant::now(),
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn native_command_uses_relative_case_and_disables_degraded_fallback() {
        let invocation = Invocation {
            executable: PathBuf::from("/trusted/native"),
            before: vec!["run".into()],
            after: vec![
                "--runtime".into(),
                "franken-engine".into(),
                "--console-only".into(),
            ],
        };
        let environment = BTreeMap::from([(
            "FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK".into(),
            "1".into(),
        )]);
        let command = invocation.command(
            Path::new("tests/a.test.js"),
            Path::new("/workspace"),
            &environment,
        );
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "run",
                "./tests/a.test.js",
                "--runtime",
                "franken-engine",
                "--console-only"
            ]
        );
        assert!(command.get_envs().all(|(key, value)| key
            != "FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK"
            || value.is_none()));
    }

    #[test]
    fn primary_optional_suite_captures_the_failure_without_a_second_guest_execution() {
        let project = fixture();
        let output = fixture();
        let marker = output.path().join("executions");
        let source = format!(
            "require('fs').appendFileSync({},'run\\n'); console.log('reference');",
            serde_json::to_string(&marker).unwrap()
        );
        write(project.path(), "case.test.js", &source);
        let report = run_if_present_with(
            project.path(),
            || Ok("/bin/false".into()),
            || FailureArchive::reserve(output.path(), [project.path(), project.path()]).map(Some),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(report.total_tests, 1);
        assert_eq!(fs::read_to_string(marker).unwrap(), "run\n");
        let Some(FailureCapture::Saved {
            capsule_path,
            content_sha256,
        }) = &report.failure_capture
        else {
            panic!("{report:#?}")
        };
        let captured = native_replay::inspect(capsule_path).unwrap();
        assert_eq!(captured.content_sha256, *content_sha256);
        assert_eq!(captured.input_sha256, report.input_sha256);
        assert_eq!(captured.captured_verdict, "FAIL");
        assert_eq!(
            fs::read_to_string(project.path().join("case.test.js")).unwrap(),
            source
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["failure_capture"]["status"], "SAVED");
        assert_eq!(
            serde_json::from_value::<SuiteReport>(value).unwrap(),
            report
        );
    }

    #[test]
    fn archive_preflight_precedes_runtime_resolution_but_empty_inventory_allocates_nothing() {
        let project = fixture();
        assert!(
            run_if_present_with(
                project.path(),
                || panic!("empty suite resolves no runtime"),
                || panic!("empty suite reserves no storage")
            )
            .unwrap()
            .is_none()
        );
        write(project.path(), "case.test.js", "console.log('reference');");
        let error = run_if_present_with(
            project.path(),
            || panic!("invalid archive must precede runtime resolution"),
            || FailureArchive::reserve(project.path(), [project.path(), project.path()]).map(Some),
        )
        .unwrap_err();
        assert!(error.to_string().contains("outside"));
    }

    #[test]
    fn unrequested_retention_preserves_the_existing_report_wire_shape() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('reference');");
        let report = run_if_present_with(project.path(), || Ok("/bin/false".into()), || Ok(None))
            .unwrap()
            .unwrap();
        assert_eq!(report.verdict, "FAIL");
        assert!(report.failure_capture.is_none());
        let encoded = serde_json::to_value(&report).unwrap();
        assert!(encoded.get("failure_capture").is_none());
        assert_eq!(
            serde_json::from_value::<SuiteReport>(encoded).unwrap(),
            report
        );
    }

    #[test]
    fn incomplete_primary_failure_reports_unavailable_capture_without_losing_errors() {
        let project = fixture();
        let output = fixture();
        write(
            project.path(),
            "case.test.js",
            "process.stdout.write('x'.repeat(17*1024*1024));",
        );
        let report = run_if_present_with(
            project.path(),
            || Ok("/bin/false".into()),
            || FailureArchive::reserve(output.path(), [project.path(), project.path()]).map(Some),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.verdict, "ERROR");
        assert!(!report.cases[0].errors.is_empty());
        assert!(matches!(
            report.failure_capture,
            Some(FailureCapture::Unavailable { .. })
        ));
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[test]
    fn archive_configuration_is_not_forwarded_to_either_guest_runtime() {
        let key = native_replay::failure_capture::DIRECTORY_ENV;
        let environment = BTreeMap::from([(key.into(), "/private/captures".into())]);
        let workspace = fixture();
        write(
            workspace.path(),
            "test.js",
            &format!(
                "if(Object.hasOwn(process.env,{}))process.exit(91);console.log('clean');",
                serde_json::to_string(key).unwrap()
            ),
        );
        for invocation in [node(false), node(true)] {
            let mut command =
                invocation.command(Path::new("test.js"), workspace.path(), &environment);
            // After env_clear, env_remove can omit the mapping entirely; it
            // need not retain a tombstone in Command's explicit environment.
            assert!(
                command
                    .get_envs()
                    .all(|(name, value)| name != key || value.is_none())
            );
            let output = smoke_supervisor::run_command_with_timeout(
                &mut command,
                Duration::from_secs(5),
                DRAIN_TIMEOUT,
            )
            .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"clean\n");
        }
    }

    #[test]
    fn captured_sources_are_staged_beneath_an_owner_only_directory() {
        let project = fixture();
        write(
            project.path(),
            "case.test.js",
            "const fs=require('fs'); const p=require('path'); console.log(fs.statSync(p.dirname(process.cwd())).mode & 0o077);",
        );
        let report = measured(project.path());
        assert_eq!(report.verdict, "PASS");
        assert_eq!(
            report.cases[0].reference.as_ref().unwrap().stdout.sha256,
            hex::encode(Sha256::digest(b"0\n"))
        );
    }

    fn reviewed_hash(root: &Path) -> String {
        Snapshot::capture(root, Instant::now() + Duration::from_secs(30))
            .unwrap()
            .digest
    }

    #[test]
    fn input_approval_rejects_noncanonical_pins_before_project_access() {
        let valid = "a".repeat(64);
        for invalid in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            format!("sha256:{valid}"),
            format!(" {valid}"),
        ] {
            for (original, candidate) in [(&invalid, &valid), (&valid, &invalid)] {
                let error = ApprovedInputs::capture(
                    Path::new("/definitely/absent-approved-project"),
                    None,
                    original,
                    candidate,
                )
                .err()
                .expect("invalid approval");
                assert!(
                    error.to_string().contains("64 lowercase hexadecimal"),
                    "{error:#}"
                );
            }
        }
    }

    #[test]
    fn input_approval_requires_each_role_even_for_a_same_tree_comparison() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('approved');");
        let pin = reviewed_hash(project.path());
        let wrong = "0".repeat(64);
        for (original, candidate, role) in [(&wrong, &pin, "original"), (&pin, &wrong, "candidate")]
        {
            let error = ApprovedInputs::capture(project.path(), None, original, candidate)
                .err()
                .expect("mismatched approval");
            assert!(error.to_string().starts_with(role));
            assert!(
                error
                    .to_string()
                    .contains("no runtime was resolved or executed")
            );
        }
        ApprovedInputs::capture(project.path(), None, &pin, &pin).unwrap();
    }

    #[test]
    fn input_approval_detects_dependency_bytes_and_modes_not_only_entrypoints() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('approved');");
        write(
            project.path(),
            "node_modules/vendor/index.js",
            "module.exports=1;",
        );
        let pin = reviewed_hash(project.path());
        write(
            project.path(),
            "node_modules/vendor/index.js",
            "module.exports=2;",
        );
        assert!(ApprovedInputs::capture(project.path(), None, &pin, &pin).is_err());
        let pin = reviewed_hash(project.path());
        let path = project.path().join("case.test.js");
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode ^ 0o100)).unwrap();
        assert!(ApprovedInputs::capture(project.path(), None, &pin, &pin).is_err());
    }

    #[test]
    fn input_approval_detects_original_and_candidate_changes_independently() {
        let original = fixture();
        let candidate = fixture();
        write(original.path(), "case.test.js", "console.log('original');");
        write(
            candidate.path(),
            "case.test.js",
            "console.log('candidate');",
        );
        let original_pin = reviewed_hash(original.path());
        let candidate_pin = reviewed_hash(candidate.path());
        assert_ne!(original_pin, candidate_pin);
        ApprovedInputs::capture(
            original.path(),
            Some(candidate.path()),
            &original_pin,
            &candidate_pin,
        )
        .unwrap();
        write(
            candidate.path(),
            "case.test.js",
            "console.log('replacement');",
        );
        let error = ApprovedInputs::capture(
            original.path(),
            Some(candidate.path()),
            &original_pin,
            &candidate_pin,
        )
        .err()
        .expect("candidate changed");
        assert!(error.to_string().starts_with("candidate"));
        let candidate_pin = reviewed_hash(candidate.path());
        write(
            original.path(),
            "case.test.js",
            "console.log('later-original');",
        );
        let error = ApprovedInputs::capture(
            original.path(),
            Some(candidate.path()),
            &original_pin,
            &candidate_pin,
        )
        .err()
        .expect("original changed");
        assert!(error.to_string().starts_with("original"));
    }

    #[test]
    fn input_approval_does_not_waive_inventory_or_execution_settings_checks() {
        let original = fixture();
        let candidate = fixture();
        for root in [original.path(), candidate.path()] {
            write(root, "case.test.js", "console.log('approved');");
            write(root, "request.bin", "request");
        }
        write(
            original.path(),
            ".franken-node/migration-tests.json",
            r#"{"schema_version":"franken-node/migration-tests/v1","tests":["case.test.js"],"execution":{"case.test.js":{"stdin":"request.bin","stdin_mode":"pipe"}}}"#,
        );
        // Even independently pinned inputs must represent the SAME request.
        let error = ApprovedInputs::capture(
            original.path(),
            Some(candidate.path()),
            &reviewed_hash(original.path()),
            &reviewed_hash(candidate.path()),
        )
        .err()
        .expect("settings differ");
        assert!(error.to_string().contains("execution settings differ"));
        let empty = fixture();
        let pin = reviewed_hash(empty.path());
        assert!(ApprovedInputs::capture(empty.path(), None, &pin, &pin).is_err());
    }

    #[test]
    fn approved_pair_executes_immutable_bytes_after_both_live_trees_change() {
        let original = fixture();
        let candidate = fixture();
        write(
            original.path(),
            "case.test.js",
            "console.log('reviewed');require('fs').writeFileSync('artifact','reviewed');",
        );
        write(
            candidate.path(),
            "case.test.js",
            "console.log('candidate');",
        );
        let original_pin = reviewed_hash(original.path());
        let candidate_pin = reviewed_hash(candidate.path());
        let approved = ApprovedInputs::capture(
            original.path(),
            Some(candidate.path()),
            &original_pin,
            &candidate_pin,
        )
        .unwrap();
        write(
            original.path(),
            "case.test.js",
            "throw new Error('later original must not run');",
        );
        write(
            candidate.path(),
            "case.test.js",
            "throw new Error('later candidate must not run');",
        );
        // Deliberately failing native executable proves admission/retention,
        // not successful native FrankenEngine semantics.
        let report = approved.run_pair(Path::new("/bin/false"), true).unwrap();
        assert_eq!(report.verdict, "FAIL", "{report:#?}");
        assert_eq!(report.input_sha256, original_pin);
        assert_eq!(report.candidate_input_sha256, candidate_pin);
        let reference = report.cases[0].reference.as_ref().unwrap();
        assert_eq!(reference.exit_code, Some(0));
        assert_eq!(
            reference.stdout.sha256,
            hex::encode(Sha256::digest(b"reviewed\n"))
        );
        assert_eq!(reference.workspace_delta.as_ref().unwrap().changed_paths, 1);
        assert_eq!(report.cases[0].native.as_ref().unwrap().exit_code, Some(1));
        assert!(!original.path().join("artifact").exists());
        assert!(!candidate.path().join("artifact").exists());
        assert!(!report.release_certification);
    }

    #[test]
    fn approved_product_uses_the_frozen_input_and_keeps_reference_failure_inconclusive() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('reviewed');");
        let pin = reviewed_hash(project.path());
        let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin).unwrap();
        write(project.path(), "case.test.js", "process.exit(99);");
        // /bin/false is an explicitly failing role, never an independent
        // reference brand or successful native implementation claim.
        let runtimes = fixture();
        let native = runtime_fixture(
            runtimes.path(),
            "native-failure",
            "#!/bin/sh\nexec /bin/false\n",
        );
        let report = approved
            .run_product(&native, Path::new("/bin/false"), false)
            .unwrap();
        assert_eq!(report.verdict, "INCONCLUSIVE", "{report:#?}");
        assert_eq!(report.input_sha256, pin);
        assert_eq!(report.candidate_input_sha256, pin);
        assert_eq!(report.cases[0].node.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(
            report.cases[0].node.as_ref().unwrap().stdout.sha256,
            hex::encode(Sha256::digest(b"reviewed\n"))
        );
        assert_eq!(report.cases[0].bun.as_ref().unwrap().exit_code, Some(1));
        assert!(!report.release_certification);
    }

    #[test]
    fn approved_inputs_expire_before_runtime_resolution_without_a_fresh_deadline() {
        let project = fixture();
        write(project.path(), "case.test.js", "console.log('reviewed');");
        let pin = reviewed_hash(project.path());
        for product in [false, true] {
            let mut approved = ApprovedInputs::capture(project.path(), None, &pin, &pin).unwrap();
            approved.deadline = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            let missing = Path::new("/definitely/missing-approved-runtime");
            let error = if product {
                approved
                    .run_product(missing, missing, false)
                    .err()
                    .expect("expired")
            } else {
                approved.run_pair(missing, false).err().expect("expired")
            };
            assert!(error.to_string().contains("total budget exhausted"));
        }
    }

    fn saved_failure(report: &SuiteReport) -> (&Path, &str) {
        match report
            .failure_capture
            .as_ref()
            .expect("retention requested")
        {
            FailureCapture::Saved {
                capsule_path,
                content_sha256,
            } => (capsule_path, content_sha256),
            other => panic!("expected saved failure, got {other:?}"),
        }
    }

    #[test]
    fn approved_failure_retention_replays_the_reviewed_pair_without_recapture_or_rerun() {
        let original = fixture();
        let candidate = fixture();
        let output = fixture();
        let marker = output.path().join("executions");
        let source = format!(
            "require('fs').appendFileSync({},'once\\n');console.log('reviewed');",
            serde_json::to_string(&marker).unwrap()
        );
        let replacement = "console.log('reviewed candidate');";
        write(original.path(), "case.test.js", &source);
        write(candidate.path(), "case.test.js", replacement);
        let pins = [
            reviewed_hash(original.path()),
            reviewed_hash(candidate.path()),
        ];
        let approved =
            ApprovedInputs::capture(original.path(), Some(candidate.path()), &pins[0], &pins[1])
                .unwrap();
        write(
            original.path(),
            "case.test.js",
            "throw Error('unreviewed original');",
        );
        write(
            candidate.path(),
            "case.test.js",
            "throw Error('unreviewed candidate');",
        );
        let approved = approved.retain_failures(output.path()).unwrap();
        // A real Node reference and deliberately failing native role exercise
        // capture/reexecution, not successful FrankenEngine compatibility.
        let report = approved.run_pair(Path::new("/bin/false"), true).unwrap();
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "once\n");
        assert_eq!(report.input_sha256, pins[0]);
        assert_eq!(report.candidate_input_sha256, pins[1]);
        let (path, pin) = saved_failure(&report);
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        let summary = native_replay::inspect(path).unwrap();
        assert_eq!(summary.input_sha256, pins[0]);
        assert_eq!(summary.candidate_input_sha256, pins[1]);
        let exported = output.path().join("exported");
        native_replay::failure_capture::product::export_any(path, pin, &exported).unwrap();
        assert_eq!(
            fs::read_to_string(exported.join("original/case.test.js")).unwrap(),
            source
        );
        assert_eq!(
            fs::read_to_string(exported.join("candidate/case.test.js")).unwrap(),
            replacement
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "once\n");
        let replayed = native_replay::replay(path, pin, Path::new("/bin/false"), false).unwrap();
        assert_eq!(replayed.verdict, "REPRODUCED");
        assert_eq!(replayed.validation.verdict, "FAIL");
        assert_eq!(replayed.validation.cases, report.cases);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "once\nonce\n");
        assert_eq!(
            fs::read_to_string(original.path().join("case.test.js")).unwrap(),
            "throw Error('unreviewed original');"
        );
        assert!(!report.release_certification);
    }

    #[test]
    fn approved_retention_is_private_before_execution_and_dropped_approval_releases_it() {
        let project = fixture();
        let output = fixture();
        write(
            project.path(),
            "case.test.js",
            "console.log('not executed');",
        );
        let pin = reviewed_hash(project.path());
        let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin)
            .unwrap()
            .retain_failures(output.path())
            .unwrap();
        let entries = fs::read_dir(output.path())
            .unwrap()
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        let reservation = entries[0].path();
        assert_eq!(fs::metadata(&reservation).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(&reservation).unwrap().count(), 0);
        drop(approved);
        assert!(!reservation.exists());
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[test]
    fn approved_retention_rejects_unsafe_destinations_before_runtime_resolution() {
        let original = fixture();
        let candidate = fixture();
        let output = fixture();
        for root in [original.path(), candidate.path()] {
            write(root, "case.test.js", "void 0;");
        }
        let pins = [
            reviewed_hash(original.path()),
            reviewed_hash(candidate.path()),
        ];
        let link = output.path().join("alias");
        symlink(output.path(), &link).unwrap();
        for path in [
            PathBuf::from("relative"),
            original.path().into(),
            candidate.path().into(),
            output.path().join("absent"),
            original.path().join("case.test.js"),
            link,
        ] {
            let approved = ApprovedInputs::capture(
                original.path(),
                Some(candidate.path()),
                &pins[0],
                &pins[1],
            )
            .unwrap();
            assert!(approved.retain_failures(&path).is_err(), "{path:?}");
        }
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 1);
    }

    #[test]
    fn retention_cannot_reset_the_approval_clock_or_be_configured_twice() {
        let project = fixture();
        let first = fixture();
        let second = fixture();
        write(project.path(), "case.test.js", "void 0;");
        let pin = reviewed_hash(project.path());
        let mut expired = ApprovedInputs::capture(project.path(), None, &pin, &pin).unwrap();
        expired.deadline = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert!(
            expired
                .retain_failures(first.path())
                .err()
                .unwrap()
                .to_string()
                .contains("total budget exhausted")
        );
        assert_eq!(fs::read_dir(first.path()).unwrap().count(), 0);
        let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin).unwrap();
        let deadline = approved.deadline;
        let retained = approved.retain_failures(first.path()).unwrap();
        assert_eq!(retained.deadline, deadline);
        assert!(
            retained
                .retain_failures(second.path())
                .err()
                .unwrap()
                .to_string()
                .contains("already configured")
        );
        assert_eq!(fs::read_dir(first.path()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(second.path()).unwrap().count(), 0);
    }

    #[test]
    fn retained_approval_cleans_up_on_missing_runtime_and_expiration() {
        let project = fixture();
        let output = fixture();
        write(project.path(), "case.test.js", "void 0;");
        let pin = reviewed_hash(project.path());
        for product in [false, true] {
            for expire in [false, true] {
                let mut approved = ApprovedInputs::capture(project.path(), None, &pin, &pin)
                    .unwrap()
                    .retain_failures(output.path())
                    .unwrap();
                if expire {
                    approved.deadline = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
                }
                let missing = Path::new("/definitely/missing-retained-runtime");
                let error = if product {
                    approved.run_product(missing, missing, false).unwrap_err()
                } else {
                    approved.run_pair(missing, false).unwrap_err()
                };
                if expire {
                    assert!(error.to_string().contains("total budget exhausted"));
                }
                assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
            }
        }
    }

    #[test]
    fn successful_approved_comparisons_leave_no_failure_archive() {
        let project = fixture();
        let output = fixture();
        write(project.path(), "case.test.js", "void 0;");
        let pin = reviewed_hash(project.path());
        for product in [false, true] {
            let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin)
                .unwrap()
                .retain_failures(output.path())
                .unwrap();
            // No-op process roles prove storage lifecycle only. They do not
            // stand in for genuine Bun/Franken semantic implementations.
            if product {
                let runtimes = fixture();
                let native = runtime_fixture(
                    runtimes.path(),
                    "native-noop",
                    "#!/bin/sh\nexec /bin/true\n",
                );
                let report = approved
                    .run_product(&native, Path::new("/bin/true"), false)
                    .unwrap();
                assert_eq!(report.verdict, "PASS");
                assert!(report.failure_capture.is_none());
            } else {
                let report = approved.run_pair(Path::new("/bin/true"), false).unwrap();
                assert_eq!(report.verdict, "PASS");
                assert!(report.failure_capture.is_none());
            }
            assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn approved_product_retention_keeps_all_three_roles_and_reference_failure() {
        let project = fixture();
        let output = fixture();
        // Distinct explicitly failing role files exercise archive/replay
        // identity binding, not native/Bun compatibility.
        let runtimes = fixture();
        let native = runtime_fixture(
            runtimes.path(),
            "native-failure",
            "#!/bin/sh\nexec /bin/false\n",
        );
        write(
            project.path(),
            "case.test.js",
            "console.log('reviewed reference');",
        );
        let pin = reviewed_hash(project.path());
        let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin)
            .unwrap()
            .retain_failures(output.path())
            .unwrap();
        let report = approved
            .run_product(&native, Path::new("/bin/false"), false)
            .unwrap();
        assert_eq!(report.verdict, "INCONCLUSIVE");
        let FailureCapture::Saved {
            capsule_path,
            content_sha256,
        } = report.failure_capture.as_ref().unwrap()
        else {
            panic!("{report:#?}")
        };
        assert!(
            native_replay::inspect(capsule_path).is_err(),
            "product evidence must not become a pair capsule"
        );
        let replayed = native_replay::failure_capture::product::replay(
            capsule_path,
            content_sha256,
            &native,
            Path::new("/bin/false"),
            false,
        )
        .unwrap();
        assert_eq!(replayed.verdict, "REPRODUCED");
        assert_eq!(replayed.validation.verdict, "INCONCLUSIVE");
        assert_eq!(replayed.validation.cases, report.cases);
        assert!(!replayed.release_certification);
    }

    #[test]
    fn post_execution_retention_failure_keeps_the_measured_native_failure() {
        let project = fixture();
        let output = fixture();
        write(
            project.path(),
            "case.test.js",
            "console.log('evidence survives');",
        );
        let pin = reviewed_hash(project.path());
        let approved = ApprovedInputs::capture(project.path(), None, &pin, &pin)
            .unwrap()
            .retain_failures(output.path())
            .unwrap();
        let reservation = fs::read_dir(output.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::create_dir(reservation.join("failure.json")).unwrap();
        let report = approved.run_pair(Path::new("/bin/false"), false).unwrap();
        assert_eq!(report.verdict, "FAIL");
        assert_eq!(
            report.cases[0].reference.as_ref().unwrap().exit_code,
            Some(0)
        );
        assert_eq!(report.cases[0].native.as_ref().unwrap().exit_code, Some(1));
        assert!(matches!(
            report.failure_capture,
            Some(FailureCapture::Unavailable { .. })
        ));
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[test]
    fn incomplete_approved_execution_is_not_published_as_replayable() {
        let project = fixture();
        let output = fixture();
        write(
            project.path(),
            "case.test.js",
            "process.stdout.write('x'.repeat(17*1024*1024));",
        );
        let pin = reviewed_hash(project.path());
        let report = ApprovedInputs::capture(project.path(), None, &pin, &pin)
            .unwrap()
            .retain_failures(output.path())
            .unwrap()
            .run_pair(Path::new("/bin/false"), false)
            .unwrap();
        assert_eq!(report.verdict, "ERROR");
        assert!(matches!(
            report.failure_capture,
            Some(FailureCapture::Unavailable { .. })
        ));
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }
}
