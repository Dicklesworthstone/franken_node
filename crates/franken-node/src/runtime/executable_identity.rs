//! Bounded identities for the executables that actually run a comparison.
//!
//! An executable digest is provenance, not an attestation of its behavior.
//! Callers retain responsibility for runtime roles, operator admission, process
//! supervision and guest input. Rechecking a path detects ordinary replacement;
//! it does not turn a path-based spawn into descriptor-based execution.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

// Preserve the migration validator's cap. Unstripped engine/test-support
// binaries exceed 512 MiB; hashing uses a fixed 64 KiB buffer, not a file-sized
// allocation, and remains subject to the caller's monotonic deadline.
const MAX_EXECUTABLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 128;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ExecutableIdentity {
    /// Canonical target whose bytes and metadata were admitted.
    pub(crate) executable: PathBuf,
    /// Absolute invocation path, retained for symlink and multicall semantics.
    pub(crate) launch_path: PathBuf,
    pub(crate) sha256: String,
    /// No successful version probe is available when None. Custom ABIs stay unprobed.
    pub(crate) version: Option<String>,
    #[serde(skip)]
    metadata: Metadata,
}

fn budget(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "runtime identity deadline expired"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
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

#[cfg(not(target_os = "linux"))]
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    ensure!(
        std::fs::symlink_metadata(path)?.is_file(),
        "runtime executable must be a regular file"
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "runtime executable is not regular"
    );
    Ok(file)
}

pub(crate) fn same_file_version(left: &Metadata, right: &Metadata) -> bool {
    #[cfg(unix)]
    {
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.size() == right.size()
            && left.mode() == right.mode()
            && left.mtime() == right.mtime()
            && left.mtime_nsec() == right.mtime_nsec()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        left.is_file() == right.is_file()
            && left.len() == right.len()
            && left.permissions().readonly() == right.permissions().readonly()
            && left.modified().ok() == right.modified().ok()
            && left.created().ok() == right.created().ok()
    }
}

fn executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| {
        if !metadata.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            metadata.mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    })
}

/// Resolve against the original caller's PATH/cwd exactly once. Relative PATH
/// entries retain their original meaning when a later leg uses a staged cwd.
pub(crate) fn resolve_program(
    program: &Path,
    cwd: &Path,
    search_path: Option<&OsStr>,
) -> Result<PathBuf> {
    ensure!(
        cwd.is_absolute(),
        "runtime resolution requires an absolute cwd"
    );
    ensure!(
        !program.as_os_str().is_empty(),
        "runtime executable is empty"
    );
    let candidates = if program.is_absolute() || program.components().count() > 1 {
        vec![cwd.join(program)]
    } else {
        let search_path = search_path
            .context("PATH is unset; set PATH or supply an explicit runtime executable path")?;
        std::env::split_paths(search_path)
            .map(|directory| cwd.join(directory).join(program))
            .collect()
    };
    for candidate in candidates {
        #[cfg(windows)]
        let candidate = if candidate.extension().is_none() {
            candidate.with_extension("exe")
        } else {
            candidate
        };
        if executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    bail!(
        "runtime executable {} was not found or is not executable",
        program.display()
    )
}

impl ExecutableIdentity {
    /// The selected path must already be resolved. Keep the validator's
    /// NOFOLLOW/nonblocking regular-file open and same-file-version checks.
    pub(crate) fn capture(executable: &Path, deadline: Instant) -> Result<Self> {
        budget(deadline)?;
        ensure!(
            executable.is_absolute(),
            "runtime identity requires an absolute executable path"
        );
        let mut file = open_regular(executable)?;
        let before = file.metadata()?;
        // Open the supplied path first: direct capture must keep rejecting a
        // final symlink. Launch admission resolves aliases separately below.
        let canonical = executable
            .canonicalize()
            .context("resolve runtime identity target")?;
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
            same_file_version(&before, &file.metadata()?)
                && same_file_version(&before, &std::fs::symlink_metadata(executable)?)
                && executable.canonicalize()? == canonical,
            "runtime binary changed during hashing"
        );
        Ok(Self {
            executable: canonical,
            launch_path: executable.to_owned(),
            sha256: hex::encode(hash.finalize()),
            version: None,
            metadata: before,
        })
    }

    fn ensure_launch_binding(&self) -> Result<()> {
        ensure!(
            self.launch_path
                .canonicalize()
                .context("resolve admitted runtime launch path")?
                == self.executable,
            "runtime launch path changed after admission: {}",
            self.launch_path.display()
        );
        Ok(())
    }

    pub(crate) fn ensure_unchanged(&self, deadline: Instant) -> Result<()> {
        budget(deadline)?;
        self.ensure_launch_binding()?;
        let current = Self::capture(&self.executable, deadline)?;
        ensure!(
            self.sha256 == current.sha256 && same_file_version(&self.metadata, &current.metadata),
            "runtime executable changed after admission: {}",
            self.executable.display()
        );
        self.ensure_launch_binding()?;
        Ok(())
    }

    /// Only call for a runtime with a documented --version ABI. The caller
    /// supplies its actual bounded, containment-aware process supervisor.
    pub(crate) fn probe_version(
        &mut self,
        deadline: Instant,
        supervise: impl FnOnce(&mut Command) -> Result<Output>,
    ) -> Result<()> {
        self.ensure_unchanged(deadline)?;
        let mut command = Command::new(&self.launch_path);
        command.arg("--version").env_remove("FORCE_COLOR");
        let output = supervise(&mut command).context("probe runtime version")?;
        self.ensure_unchanged(deadline)?;
        ensure!(output.status.success(), "runtime --version exited nonzero");
        ensure!(
            output.stdout.len() <= MAX_VERSION_BYTES + 2 && output.stderr.is_empty(),
            "runtime --version returned oversized output or diagnostics"
        );
        let version = std::str::from_utf8(&output.stdout)
            .context("runtime --version did not return UTF-8")?
            .trim();
        ensure!(
            !version.is_empty()
                && version.len() <= MAX_VERSION_BYTES
                && !version.chars().any(char::is_control),
            "runtime --version returned an invalid version string"
        );
        self.version = Some(version.to_owned());
        Ok(())
    }
}

/// Finish all resolution and identity checks before any version probe or guest
/// process. A renamed, symlinked, hard-linked or copied binary is still the same
/// executor; distinct labels alone cannot establish an independent comparison.
pub(crate) fn capture_distinct(
    programs: &[(String, PathBuf)],
    cwd: &Path,
    search_path: Option<&OsStr>,
    deadline: Instant,
) -> Result<BTreeMap<String, ExecutableIdentity>> {
    let mut identities: BTreeMap<String, ExecutableIdentity> = BTreeMap::new();
    for (name, program) in programs {
        budget(deadline)?;
        ensure!(
            !identities.contains_key(name),
            "duplicate runtime label {name}"
        );
        let launch_path = resolve_program(program, cwd, search_path)?;
        let executable = launch_path
            .canonicalize()
            .with_context(|| format!("resolve runtime executable {}", launch_path.display()))?;
        let mut identity = ExecutableIdentity::capture(&executable, deadline)?;
        identity.launch_path = launch_path;
        identity.ensure_launch_binding()?;
        for (previous_name, previous) in &identities {
            ensure!(
                previous.executable != identity.executable && previous.sha256 != identity.sha256,
                "runtimes {previous_name:?} and {name:?} select the same executable; refusing self-comparison"
            );
            #[cfg(unix)]
            ensure!(
                previous.metadata.dev() != identity.metadata.dev()
                    || previous.metadata.ino() != identity.metadata.ino(),
                "runtimes {previous_name:?} and {name:?} alias the same executable"
            );
        }
        identities.insert(name.clone(), identity);
    }
    Ok(identities)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn executable(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn aliases_and_identical_copies_cannot_supply_independent_runtime_legs() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("runtime");
        executable(&original, b"#!/bin/sh\nprintf 'identity fixture\\n'\n");
        let symbolic = directory.path().join("symbolic");
        let hard = directory.path().join("hard");
        let copied = directory.path().join("copied");
        symlink(&original, &symbolic).unwrap();
        std::fs::hard_link(&original, &hard).unwrap();
        std::fs::copy(&original, &copied).unwrap();
        for other in [&original, &symbolic, &hard, &copied] {
            let error = capture_distinct(
                &[
                    ("first".into(), original.clone()),
                    ("second".into(), other.clone()),
                ],
                directory.path(),
                Some(OsStr::new("")),
                deadline(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("same executable"), "{error:#}");
        }
    }

    #[test]
    fn resolution_preserves_original_cwd_and_skips_nonexecutables() {
        let directory = tempfile::tempdir().unwrap();
        let unavailable = directory.path().join("unavailable");
        let selected = directory.path().join("bin");
        std::fs::create_dir(&unavailable).unwrap();
        std::fs::create_dir(&selected).unwrap();
        std::fs::write(unavailable.join("runtime"), "not executable").unwrap();
        executable(&selected.join("runtime"), b"#!/bin/sh\nexit 0\n");
        let resolved = resolve_program(
            Path::new("runtime"),
            directory.path(),
            Some(OsStr::new("unavailable:bin")),
        )
        .unwrap();
        assert_eq!(resolved, selected.join("runtime").canonicalize().unwrap());
        assert!(
            resolve_program(
                Path::new("missing"),
                directory.path(),
                Some(OsStr::new("bin"))
            )
            .is_err()
        );
    }

    #[test]
    fn unset_path_does_not_implicitly_admit_the_current_directory() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("runtime");
        executable(&binary, b"#!/bin/sh\nexit 0\n");
        let error = resolve_program(Path::new("runtime"), directory.path(), None).unwrap_err();
        assert!(error.to_string().contains("PATH is unset"));
        assert_eq!(
            resolve_program(&binary, directory.path(), None).unwrap(),
            binary
        );
        assert_eq!(
            resolve_program(Path::new("./runtime"), directory.path(), None).unwrap(),
            directory.path().join("./runtime")
        );
        assert_eq!(
            resolve_program(Path::new("runtime"), directory.path(), Some(OsStr::new(""))).unwrap(),
            binary
        );
    }

    #[test]
    fn admitted_launch_alias_cannot_be_retargeted() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original");
        let replacement = directory.path().join("replacement");
        executable(&original, b"#!/bin/sh\nexit 0\n");
        // Identical bytes still do not authorize changing the selected target.
        std::fs::copy(&original, &replacement).unwrap();
        let alias = directory.path().join("launcher");
        symlink(&original, &alias).unwrap();
        let identities = capture_distinct(
            &[("fixture".into(), alias.clone())],
            directory.path(),
            None,
            deadline(),
        )
        .unwrap();
        let identity = &identities["fixture"];
        assert_eq!(identity.executable, original.canonicalize().unwrap());
        assert_eq!(identity.launch_path, alias);
        identity.ensure_unchanged(deadline()).unwrap();
        std::fs::rename(&alias, directory.path().join("previous-launcher")).unwrap();
        symlink(&replacement, &alias).unwrap();
        let error = identity.ensure_unchanged(deadline()).unwrap_err();
        assert!(error.to_string().contains("launch path changed"));
    }

    #[test]
    fn captured_identity_rejects_changed_bytes_and_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("runtime");
        executable(&binary, b"#!/bin/sh\nexit 0\n");
        let captured = ExecutableIdentity::capture(&binary, deadline()).unwrap();
        captured.ensure_unchanged(deadline()).unwrap();
        std::fs::write(&binary, b"#!/bin/sh\nexit 1\n").unwrap();
        assert!(captured.ensure_unchanged(deadline()).is_err());
        let changed = ExecutableIdentity::capture(&binary, deadline()).unwrap();
        assert_ne!(captured.sha256, changed.sha256);
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(changed.ensure_unchanged(deadline()).is_err());
    }

    #[test]
    fn capture_keeps_regular_file_size_and_deadline_admission() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("runtime");
        executable(&binary, b"#!/bin/sh\nexit 0\n");
        assert!(ExecutableIdentity::capture(&binary, Instant::now()).is_err());
        assert!(ExecutableIdentity::capture(directory.path(), deadline()).is_err());
        let alias = directory.path().join("alias");
        symlink(&binary, &alias).unwrap();
        assert!(ExecutableIdentity::capture(&alias, deadline()).is_err());
        File::options()
            .write(true)
            .open(&binary)
            .unwrap()
            .set_len(MAX_EXECUTABLE_BYTES + 1)
            .unwrap();
        let error = ExecutableIdentity::capture(&binary, deadline()).unwrap_err();
        assert!(error.to_string().contains("runtime binary too large"));
    }
}
