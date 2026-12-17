//! Keep product credentials and operator control state outside guest filesystem
//! authority, even when the guest holds fs_read and fs_write.
//!
//! This is a product policy around the engine's filesystem mechanism. Install it
//! outside the effect WAL: a refusal must never become an admitted host effect.
//! Default state names, explicitly selected operator files, both operands of
//! transfers, directory descendants, and descriptor admission are checked.
//! Guest filesystem calls through this provider are serialized so one cannot
//! change an alias while another is being authorized. The engine still owns
//! descriptor-relative confinement and actual I/O. This does not establish an
//! atomic policy boundary against a separate host process changing the tree
//! between policy inspection and the engine operation. This boundary covers
//! HostIo requests; signed subprocess filesystem access has separate authority.
//!
//! Explicit filesystem write roots additionally confine guest mutations to
//! preexisting operator-selected directories. They never grant access to
//! project control files, permit moving the admitted roots, or authorize an
//! effect before its resolved destination has crossed this boundary.
//! Read-only descriptors may still read ordinary project inputs outside those
//! write roots. Each descriptor retains its admitted mutation authority so a
//! later metadata or data operation cannot turn that read into a scoped write.
//! Exact output grants cover only file contents, with an existing parent and
//! a checked leaf. Namespace and metadata operations need directory authority.

use frankenengine_extension_host::host_io::{
    FsMetaResult, FsOperation, HostIoCapability, HostIoControl, HostIoError,
    HostIoExceptionProvenance, HostIoOutcome, HostIoProvider, HostIoRequest, HostIoResponse,
};
use frankenengine_node::ops::engine_dispatcher::canonicalize_run_path;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_PATH_BYTES: usize = 4096;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_SYMLINKS: usize = 40;
const MAX_INSPECTED_ENTRIES: usize = 16_384;
const MAX_INSPECTION_TIME: Duration = Duration::from_secs(2);
const MAX_DESCRIPTORS: usize = 4096;
const WRITE_CONTROL_NAMES: &[&str] = &[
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

// The dispatcher can surface this reason in the top-level error. Never
// interpolate a guest path, request argument or file contents here.
fn denied(detail: &'static str) -> HostIoError {
    HostIoError::Denied {
        reason: format!("operator_state: {detail}"),
    }
}

fn reserved_name(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        name.eq_ignore_ascii_case(".franken-node") || name.eq_ignore_ascii_case("franken_node.toml")
    })
}

fn reserved_path(path: &Path) -> bool {
    path.components()
        .any(|part| matches!(part, Component::Normal(name) if reserved_name(name)))
}

fn write_control_name(name: &OsStr) -> bool {
    name.to_str().is_none_or(|name| {
        // Reject platform-dependent aliases (including Windows trailing-dot
        // names and alternate streams), not just the common exact spelling.
        name.ends_with(['.', ' '])
            || name.contains(':')
            || WRITE_CONTROL_NAMES
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
    })
}

/// Resolve existing operator-selected ancestors even when the selected file
/// has not been created yet. Remembering only the lexical spelling would miss
/// a future file reached through a preexisting directory symlink.
fn protected_destination(path: &Path) -> io::Result<PathBuf> {
    let mut ancestor = path;
    let mut absent = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(mut resolved) => {
                for name in absent.into_iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::symlink_metadata(ancestor) {
                    // A dangling symlink has an unproven destination; do not
                    // silently preserve its unresolved spelling as authority.
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "operator-protected path has an unresolved existing ancestor",
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                let name = ancestor.file_name().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid operator-protected path",
                    )
                })?;
                absent.push(name.to_owned());
                ancestor = ancestor.parent().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid operator-protected root",
                    )
                })?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn path_requires_directory_target(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    {
        bytes.ends_with(b"/")
            || bytes.ends_with(b"\\")
            || bytes.ends_with(b"/.")
            || bytes.ends_with(b"\\.")
    }
    #[cfg(not(windows))]
    {
        bytes.ends_with(b"/") || bytes.ends_with(b"/.")
    }
}

/// Fast path for [`protected_destination`] when `path` lies lexically below an
/// already-canonical `known_canonical_root`: inspects only relative segments
/// below `known_canonical_root` with `fs::symlink_metadata` (avoiding `O(depth)`
/// `readlink` walks from `/`), and falls back to [`protected_destination`] on
/// any symlink (including dangling symlinks), non-normal component, unexpected
/// filesystem error, or path outside `known_canonical_root`.
fn protected_destination_under_root(
    path: &Path,
    known_canonical_root: &Path,
) -> io::Result<PathBuf> {
    if path == known_canonical_root {
        return Ok(known_canonical_root.to_path_buf());
    }
    if let Ok(rel) = path.strip_prefix(known_canonical_root) {
        let mut cursor = known_canonical_root.to_path_buf();
        let mut components = rel.components();
        let mut fast_path_ok = true;
        let mut previous_is_dir = true;
        while let Some(component) = components.next() {
            if !previous_is_dir {
                fast_path_ok = false;
                break;
            }
            let Component::Normal(segment) = component else {
                fast_path_ok = false;
                break;
            };
            cursor.push(segment);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) if !meta.file_type().is_symlink() => {
                    previous_is_dir = meta.is_dir();
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    for rest in components {
                        let Component::Normal(tail_segment) = rest else {
                            fast_path_ok = false;
                            break;
                        };
                        cursor.push(tail_segment);
                    }
                    break;
                }
                _ => {
                    fast_path_ok = false;
                    break;
                }
            }
        }
        if fast_path_ok && (!path_requires_directory_target(path) || previous_is_dir) {
            return Ok(cursor);
        }
    }
    protected_destination(path)
}

#[derive(Debug, Clone, Copy)]
enum GuestDescriptor {
    /// Numeric O_RDONLY was admitted with only fs_read, regardless of path.
    ReadHandle,
    ReadOnly,
    FileContents,
    Full,
}

#[derive(Debug, Default)]
struct GuestFiles {
    descriptors: BTreeMap<u64, GuestDescriptor>,
}

/// Wrap a fresh, exclusively owned filesystem provider. Explicit protected
/// paths are absolute host paths selected by the operator, never guest input.
/// Regular files with multiple hard links fail closed: a pathname cannot prove
/// that another link is not an operator credential or control-state record.
#[derive(Debug)]
pub struct OperatorStateGatedHostIo<P> {
    inner: P,
    root: PathBuf,
    root_identity: fs::Metadata,
    protected_paths: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    write_files: BTreeSet<PathBuf>,
    write_root_ancestors: BTreeMap<PathBuf, fs::Metadata>,
    files: Mutex<GuestFiles>,
}

impl<P: HostIoProvider> OperatorStateGatedHostIo<P> {
    pub fn new(inner: P, root: &Path, protected_paths: &[PathBuf]) -> io::Result<Self> {
        // The operator namespace stays reserved even when its symlink points
        // at an otherwise ordinary directory outside that lexical namespace.
        if reserved_path(root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "guest filesystem root cannot be operator state",
            ));
        }
        let root = canonicalize_run_path(root)?;
        let root_identity = fs::metadata(&root)?;
        if !root_identity.is_dir() || reserved_path(&root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "guest filesystem root cannot be operator state",
            ));
        }
        let mut protected = Vec::with_capacity(protected_paths.len());
        for path in protected_paths {
            if !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "operator-protected paths must be absolute",
                ));
            }
            if path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "operator-protected paths must be normalized",
                ));
            }
            let canonical = protected_destination_under_root(path, &root)?;
            if root.starts_with(path) || root.starts_with(&canonical) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "guest filesystem root is inside protected operator state",
                ));
            }
            protected.push(path.clone());
            protected.push(canonical);
        }
        protected.sort();
        protected.dedup();
        Ok(Self {
            inner,
            root,
            root_identity,
            protected_paths: protected,
            write_roots: Vec::new(),
            write_files: BTreeSet::new(),
            write_root_ancestors: BTreeMap::new(),
            files: Mutex::new(GuestFiles::default()),
        })
    }

    /// Pin the existing ancestors of both directory grants and exact outputs.
    /// Empty grants retain the profile's existing filesystem behavior.
    pub fn with_write_scope(
        inner: P,
        root: &Path,
        protected_paths: &[PathBuf],
        write_roots: &BTreeSet<String>,
        write_files: &BTreeSet<String>,
    ) -> io::Result<Self> {
        let mut gate = Self::new(inner, root, protected_paths)?;
        frankenengine_node::config::validate_filesystem_write_scope(write_roots, write_files)
            .map_err(|detail| io::Error::new(io::ErrorKind::InvalidInput, detail))?;
        #[cfg(not(unix))]
        if !write_files.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exact output grants require Unix file identity and link counts",
            ));
        }
        for relative in write_roots.iter().chain(write_files) {
            let file = write_files.contains(relative);
            let directory = if file {
                relative.rsplit_once('/').map_or("", |(parent, _)| parent)
            } else {
                relative.as_str()
            };
            let role = if file {
                "output parent directory"
            } else {
                "filesystem write root"
            };
            let mut path = gate.root.clone();
            for part in Path::new(directory) {
                path.push(part);
                gate.check_operator_path(&path).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{role} reaches protected operator state"),
                    )
                })?;
                let metadata = fs::symlink_metadata(&path).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("{role} {directory:?} must already exist as an ordinary directory: {error}"),
                    )
                })?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{role} {directory:?} requires existing directories without symlink ancestors"
                        ),
                    ));
                }
                gate.write_root_ancestors.insert(path.clone(), metadata);
            }
            if file {
                let output = gate.root.join(relative);
                gate.check_output_file(&output).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "declared output must be absent or a single-link regular file outside operator state",
                    )
                })?;
                gate.write_files.insert(output);
            } else {
                gate.write_roots.push(path);
            }
        }
        gate.check_write_root_ancestors().map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "filesystem write root changed during admission",
            )
        })?;
        Ok(gate)
    }

    fn check_write_root_ancestors(&self) -> Result<(), HostIoError> {
        for (path, admitted) in &self.write_root_ancestors {
            let current = fs::symlink_metadata(path)
                .map_err(|_| denied("admitted filesystem write root is no longer available"))?;
            if !current.is_dir() || current.file_type().is_symlink() {
                return Err(denied("filesystem write root changed after admission"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if current.dev() != admitted.dev() || current.ino() != admitted.ino() {
                    return Err(denied("filesystem write root changed after admission"));
                }
            }
            #[cfg(not(unix))]
            let _ = admitted;
        }
        Ok(())
    }

    fn check_write_scope(&self, path: &Path) -> Result<(), HostIoError> {
        if self.write_roots.is_empty() && self.write_files.is_empty() {
            return Ok(());
        }
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| denied("filesystem mutation escapes the project"))?;
        if relative
            .components()
            .any(|part| matches!(part, Component::Normal(name) if write_control_name(name)))
        {
            return Err(denied(
                "scoped filesystem writes cannot mutate project control files",
            ));
        }
        if !self.write_roots.iter().any(|root| path.starts_with(root)) {
            if self.write_files.contains(path) {
                return Err(denied(
                    "individual output grants allow content writes only. This operation requires a declared write directory",
                ));
            }
            return Err(denied(
                "filesystem mutation is outside the declared write scope",
            ));
        }
        Ok(())
    }

    /// Check the final component without following links. The parent chain is
    /// pinned separately and rechecked for every request under the guest lock.
    fn check_output_file(&self, path: &Path) -> Result<(), HostIoError> {
        self.check_operator_path(path)?;
        self.check_mutated_ancestor(path)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            #[cfg(unix)]
            Ok(metadata) if metadata.is_file() => {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(denied("output file has unproven link isolation"));
                }
                Ok(())
            }
            _ => Err(denied("output file is not an ordinary file")),
        }
    }

    /// Only byte operations may use an exact grant. Namespace and metadata
    /// operations must still satisfy the directory scope on both operands.
    fn inspect_data_write(&self, raw: &str) -> Result<GuestDescriptor, HostIoError> {
        if !self.write_files.is_empty() {
            let mut spelled = self.root.clone();
            for part in Self::components(raw)? {
                spelled.push(part);
            }
            if self.write_files.contains(&spelled) {
                self.check_output_file(&spelled)?;
                return Ok(GuestDescriptor::FileContents);
            }
        }
        self.inspect_mutation(raw, false, false)?;
        Ok(GuestDescriptor::Full)
    }

    fn check_root(&self) -> Result<(), HostIoError> {
        let current = fs::symlink_metadata(&self.root)
            .map_err(|_| denied("guest filesystem root is no longer available"))?;
        if !current.is_dir() || current.file_type().is_symlink() {
            return Err(denied("guest filesystem root changed after admission"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if current.dev() != self.root_identity.dev()
                || current.ino() != self.root_identity.ino()
            {
                return Err(denied("guest filesystem root changed after admission"));
            }
        }
        #[cfg(not(unix))]
        let _ = &self.root_identity;
        Ok(())
    }

    fn check_operator_path(&self, path: &Path) -> Result<(), HostIoError> {
        if reserved_path(path)
            || self
                .protected_paths
                .iter()
                .any(|protected| path.starts_with(protected))
        {
            return Err(denied("guest access to operator state is forbidden"));
        }
        Ok(())
    }

    fn check_mutated_ancestor(&self, path: &Path) -> Result<(), HostIoError> {
        if self
            .protected_paths
            .iter()
            .any(|protected| protected.starts_with(path))
        {
            return Err(denied(
                "guest cannot mutate an ancestor of selected operator state",
            ));
        }
        Ok(())
    }

    fn check_mutation_namespace(
        &self,
        path: &Path,
        existing_directory: bool,
    ) -> Result<(), HostIoError> {
        self.check_mutated_ancestor(path)?;
        self.check_write_scope(path)?;
        if !existing_directory && self.write_roots.iter().any(|root| root.starts_with(path)) {
            return Err(denied(
                "guest cannot mutate an admitted filesystem write root or its ancestors",
            ));
        }
        Ok(())
    }

    fn components(raw: &str) -> Result<VecDeque<OsString>, HostIoError> {
        if raw.is_empty() || raw.len() > MAX_PATH_BYTES || raw.contains(['\0', '\\']) {
            return Err(denied("invalid or oversized guest filesystem path"));
        }
        let mut parts = VecDeque::new();
        for part in Path::new(raw).components() {
            match part {
                Component::Normal(name) => {
                    if reserved_name(name) {
                        return Err(denied("guest access to operator state is forbidden"));
                    }
                    parts.push_back(name.to_owned());
                }
                // The engine interprets a leading slash relative to its root.
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(denied("guest filesystem path escapes its authority"));
                }
            }
        }
        if parts.len() > MAX_PATH_COMPONENTS {
            return Err(denied("guest filesystem path exceeds inspection bounds"));
        }
        Ok(parts)
    }

    /// Follow the same root-relative, contained-link spelling as the engine,
    /// including dangling targets and intermediate link components. A missing
    /// ordinary target is delegated so the mechanism retains its ENOENT rules.
    fn inspect_path(&self, raw: &str) -> Result<(PathBuf, Option<fs::Metadata>), HostIoError> {
        let mut pending = Self::components(raw)?;
        let mut resolved = self.root.clone();
        let mut links = 0;
        let mut visited = 0;
        while let Some(part) = pending.pop_front() {
            visited += 1;
            if visited > MAX_PATH_COMPONENTS {
                return Err(denied("guest filesystem path exceeds inspection bounds"));
            }
            if part == OsStr::new("..") {
                // lint:allow-self-compare: resolved mutates across path components in the loop; guards popping above self.root
                if resolved == self.root || !resolved.pop() {
                    return Err(denied("symlink target escapes guest filesystem authority"));
                }
                continue;
            }
            let candidate = resolved.join(&part);
            self.check_operator_path(&candidate)?;
            let metadata = match fs::symlink_metadata(&candidate) {
                Ok(metadata) => metadata,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    // All remaining spellings still need the policy check,
                    // including explicitly protected files that do not exist yet.
                    resolved = candidate;
                    for part in pending {
                        match part.as_os_str() {
                            name if name == OsStr::new("..") => {
                                if resolved == self.root || !resolved.pop() {
                                    return Err(denied("symlink target escapes guest authority"));
                                }
                            }
                            name => {
                                resolved.push(name);
                                self.check_operator_path(&resolved)?;
                            }
                        }
                    }
                    return Ok((resolved, None));
                }
                Err(_) => return Err(denied("cannot inspect guest filesystem authority")),
            };
            if metadata.file_type().is_symlink() {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(denied("symlink inspection bound exceeded"));
                }
                let target = fs::read_link(&candidate)
                    .map_err(|_| denied("cannot inspect guest filesystem alias"))?;
                let relative = if target.is_absolute() {
                    resolved = self.root.clone();
                    target
                        .strip_prefix(&self.root)
                        .map_err(|_| denied("symlink target escapes guest filesystem authority"))?
                } else {
                    target.as_path()
                };
                let mut next = VecDeque::new();
                for component in relative.components() {
                    match component {
                        Component::Normal(name) => {
                            if reserved_name(name) {
                                return Err(denied("filesystem alias reaches operator state"));
                            }
                            next.push_back(name.to_owned());
                        }
                        Component::ParentDir => next.push_back(OsString::from("..")),
                        Component::CurDir => {}
                        Component::RootDir | Component::Prefix(_) => {
                            return Err(denied("invalid filesystem alias target"));
                        }
                    }
                }
                if next.len().saturating_add(pending.len()) > MAX_PATH_COMPONENTS {
                    return Err(denied("filesystem alias exceeds inspection bounds"));
                }
                next.append(&mut pending);
                pending = next;
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.is_file() && metadata.nlink() > 1 {
                    return Err(denied(
                        "multiply linked files have unproven operator-state isolation",
                    ));
                }
            }
            resolved = candidate;
            if pending.is_empty() {
                return Ok((resolved, Some(metadata)));
            }
        }
        self.check_operator_path(&resolved)?;
        let metadata = fs::metadata(&resolved)
            .map_err(|_| denied("cannot inspect guest filesystem authority"))?;
        Ok((resolved, Some(metadata)))
    }

    fn inspect_descendants(&self, path: &Path) -> Result<(), HostIoError> {
        let started = Instant::now();
        let mut pending = vec![path.to_path_buf()];
        let mut inspected = 0;
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory)
                .map_err(|_| denied("cannot prove directory mutation excludes operator state"))?
            {
                inspected += 1;
                if inspected > MAX_INSPECTED_ENTRIES || started.elapsed() > MAX_INSPECTION_TIME {
                    return Err(denied(
                        "directory mutation exceeds operator-state inspection bounds",
                    ));
                }
                let entry =
                    entry.map_err(|_| denied("cannot inspect directory mutation descendants"))?;
                self.check_operator_path(&entry.path())?;
                self.check_write_scope(&entry.path())?;
                // Never traverse a link during a recursive namespace check.
                // Moving/removing the link does not move/remove its referent.
                let kind = entry
                    .file_type()
                    .map_err(|_| denied("cannot inspect directory mutation descendants"))?;
                if kind.is_dir() {
                    pending.push(entry.path());
                }
            }
        }
        Ok(())
    }

    fn inspect_mutation(
        &self,
        raw: &str,
        descendants: bool,
        existing_directory: bool,
    ) -> Result<(), HostIoError> {
        // Check the requested namespace before following aliases, then the
        // destination even when it is absent. Otherwise a guest could install
        // or replace a parent symlink before the operator creates its file.
        let mut spelled = self.root.clone();
        for part in Self::components(raw)? {
            spelled.push(part);
        }
        self.check_mutation_namespace(&spelled, existing_directory)?;
        let (path, metadata) = self.inspect_path(raw)?;
        self.check_mutation_namespace(&path, existing_directory)?;
        if descendants && metadata.is_some_and(|metadata| metadata.is_dir()) {
            if path == self.root {
                return Err(denied(
                    "guest cannot mutate its operator-owned filesystem root",
                ));
            }
            self.inspect_descendants(&path)?;
        }
        Ok(())
    }

    fn inspect_open_descriptor(
        &self,
        raw: &str,
        arguments: &[String],
    ) -> Result<GuestDescriptor, HostIoError> {
        // Match the engine's first flags= argument and default exactly. Unknown
        // or write-capable flags keep the existing mutation admission path;
        // the engine remains responsible for flag validity and actual I/O.
        let flags = arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("flags="))
            .unwrap_or("r");
        if !matches!(flags, "r" | "rs" | "sr") {
            return self.inspect_data_write(raw);
        }
        let (path, _) = self.inspect_path(raw)?;
        let mut spelled = self.root.clone();
        for part in Self::components(raw)? {
            spelled.push(part);
        }
        // POSIX permits metadata changes through O_RDONLY descriptors. Retain
        // those operations only when both the original name and resolved target
        // crossed the same write boundary as a mutating open. Read-only inputs
        // gain no mutation authority, even when a later request supplies an
        // unrelated allowed pathname. Existing unscoped behavior is preserved.
        if self.check_mutation_namespace(&spelled, false).is_ok()
            && self.check_mutation_namespace(&path, false).is_ok()
        {
            Ok(GuestDescriptor::Full)
        } else {
            Ok(GuestDescriptor::ReadOnly)
        }
    }

    fn descriptor(arguments: &[String]) -> Result<u64, HostIoError> {
        arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("fd="))
            .and_then(|fd| fd.parse().ok())
            .ok_or_else(|| HostIoError::Fs {
                code: "EBADF".into(),
                detail: "bad file descriptor argument".into(),
            })
    }

    /// The engine appends exactly six decimal digits to the raw prefix and
    /// calls mkdir without following an existing final entry. Prove authority
    /// for that complete namespace, including candidates after collisions,
    /// rather than authorizing the prefix as if it were the mutated pathname.
    fn inspect_mkdtemp(&self, raw: &str) -> Result<(), HostIoError> {
        let mut prefix_path = self.root.clone();
        for part in Self::components(raw)? {
            prefix_path.push(part);
        }
        self.check_write_scope(&prefix_path)?;

        let first_candidate = format!("{raw}000000");
        let mut parts = Self::components(&first_candidate)?;
        let name = parts
            .pop_back()
            .ok_or_else(|| denied("invalid temporary-directory prefix"))?;
        let prefix = name
            .to_str()
            .and_then(|name| name.strip_suffix("000000"))
            .ok_or_else(|| denied("invalid temporary-directory prefix"))?;
        let mut parent_relative = PathBuf::new();
        for part in parts {
            parent_relative.push(part);
        }
        let parent_spelled = self.root.join(&parent_relative);
        let (parent_resolved, _) =
            self.inspect_path(if parent_relative.as_os_str().is_empty() {
                "."
            } else {
                parent_relative
                    .to_str()
                    .ok_or_else(|| denied("invalid temporary-directory parent"))?
            })?;
        // In particular, `out/` generates children of the admitted directory,
        // whereas `out` generates siblings and cannot borrow its authority.
        self.check_write_scope(&parent_spelled)?;
        self.check_write_scope(&parent_resolved)?;
        self.inspect_mutation(&first_candidate, false, false)?;

        let is_generated_name = |name: &str| {
            name.strip_prefix(prefix).is_some_and(|suffix| {
                suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
        };
        let contains_protected_path = |parent: &Path, protected: &Path| {
            protected
                .strip_prefix(parent)
                .ok()
                .and_then(|relative| relative.components().next())
                .and_then(|part| match part {
                    Component::Normal(name) => name.to_str(),
                    _ => None,
                })
                .is_some_and(is_generated_name)
        };
        if self
            .protected_paths
            .iter()
            .chain(&self.write_roots)
            .any(|protected| {
                contains_protected_path(&parent_spelled, protected)
                    || contains_protected_path(&parent_resolved, protected)
            })
        {
            return Err(denied(
                "temporary-directory candidates reach protected operator state or an admitted write root",
            ));
        }
        // A suffix cannot introduce ':' or a trailing-dot/space alias; those
        // are already covered above. Check the finite reserved-name set too,
        // so adding a numeric control name cannot silently weaken this proof.
        let folded_prefix = prefix.to_ascii_lowercase();
        if !self.write_roots.is_empty()
            && WRITE_CONTROL_NAMES.iter().any(|name| {
                name.strip_prefix(&folded_prefix).is_some_and(|suffix| {
                    suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_digit())
                })
            })
        {
            return Err(denied(
                "temporary-directory candidates reach project control files",
            ));
        }
        Ok(())
    }

    fn check_request(
        &self,
        request: &HostIoRequest,
        files: &GuestFiles,
    ) -> Result<Option<GuestDescriptor>, HostIoError> {
        self.check_root()?;
        self.check_write_root_ancestors()?;
        match request {
            HostIoRequest::FsRead { path } => self.inspect_path(path).map(|_| ()),
            HostIoRequest::FsWrite { path, .. } => self.inspect_data_write(path).map(|_| ()),
            HostIoRequest::FsMeta {
                operation,
                path,
                arguments,
                ..
            } => {
                use FsOperation as Op;
                match operation {
                    Op::ReadFd
                    | Op::WriteFd
                    | Op::Fsync
                    | Op::CloseFd
                    | Op::CloseReadFd
                    | Op::Fstat
                    | Op::Ftruncate
                    | Op::Fdatasync
                    | Op::Fchmod
                    | Op::Futimes => {
                        let fd = Self::descriptor(arguments)?;
                        let Some(authority) = files.descriptors.get(&fd) else {
                            return Err(HostIoError::Fs {
                                code: "EBADF".into(),
                                detail: "descriptor was not admitted through the operator-state boundary".into(),
                            });
                        };
                        let allowed = match operation {
                            Op::ReadFd | Op::Fstat | Op::CloseFd => true,
                            Op::CloseReadFd => matches!(authority, GuestDescriptor::ReadHandle),
                            Op::Fchmod | Op::Futimes => matches!(authority, GuestDescriptor::Full),
                            _ => matches!(
                                authority,
                                GuestDescriptor::FileContents | GuestDescriptor::Full
                            ),
                        };
                        if !allowed {
                            return Err(denied(
                                "descriptor lacks authority for this mutation within the declared write scope",
                            ));
                        }
                        Ok(())
                    }
                    Op::Rename | Op::CopyFile | Op::Symlink => {
                        let destination = arguments.first().ok_or_else(|| HostIoError::Fs {
                            code: "EINVAL".into(),
                            detail: "filesystem transfer requires a destination".into(),
                        })?;
                        if *operation == Op::Rename {
                            self.inspect_mutation(path, true, false)?;
                        } else {
                            self.inspect_path(path)?;
                        }
                        self.inspect_mutation(destination, *operation == Op::Rename, false)?;
                        if *operation == Op::Symlink {
                            // A relative stored target is interpreted from the link's
                            // parent, not the sandbox root. Check that spelling too.
                            let mut relative = PathBuf::new();
                            let parts = Self::components(destination)?;
                            for part in parts.iter().take(parts.len().saturating_sub(1)) {
                                relative.push(part);
                            }
                            relative.push(path);
                            self.inspect_path(
                                relative
                                    .to_str()
                                    .ok_or_else(|| denied("invalid alias spelling"))?,
                            )?;
                        }
                        Ok(())
                    }
                    Op::Open | Op::OpenRead => {
                        if files.descriptors.len() >= MAX_DESCRIPTORS {
                            return Err(denied("guest descriptor admission bound exceeded"));
                        }
                        if *operation == Op::OpenRead {
                            self.inspect_path(path)?;
                            return Ok(Some(GuestDescriptor::ReadHandle));
                        }
                        return self.inspect_open_descriptor(path, arguments).map(Some);
                    }
                    Op::Remove | Op::RemoveDir | Op::Chmod => {
                        self.inspect_mutation(path, true, false)
                    }
                    // Roots already exist; preserve recursive-mkdir without
                    // permitting their removal or relocation.
                    Op::Mkdir => self.inspect_mutation(path, false, true),
                    Op::Mkdtemp => self.inspect_mkdtemp(path),
                    Op::Read
                    | Op::Exists
                    | Op::ReadDir
                    | Op::Stat
                    | Op::Lstat
                    | Op::ReadLink
                    | Op::Access
                    | Op::Realpath => self.inspect_path(path).map(|_| ()),
                    Op::Write | Op::Append | Op::Truncate => {
                        self.inspect_data_write(path).map(|_| ())
                    }
                    Op::Unlink | Op::Utimes => self.inspect_mutation(path, false, false),
                }
            }
            _ => Ok(()),
        }?;
        Ok(None)
    }

    fn dispatch(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        perform: impl FnOnce() -> HostIoOutcome,
    ) -> HostIoOutcome {
        let capability = request.required_capability();
        if !granted.contains(&capability) {
            return Err(HostIoError::CapabilityMissing { capability });
        }
        if !matches!(
            request,
            HostIoRequest::FsRead { .. }
                | HostIoRequest::FsWrite { .. }
                | HostIoRequest::FsMeta { .. }
        ) {
            return perform();
        }
        let mut files = self
            .files
            .lock()
            .map_err(|_| denied("filesystem policy state is unavailable"))?;
        let descriptor_authority = self.check_request(request, &files)?;
        let outcome = perform();
        if let HostIoRequest::FsMeta {
            operation,
            arguments,
            ..
        } = request
        {
            match (operation, &outcome, descriptor_authority) {
                (
                    FsOperation::Open | FsOperation::OpenRead,
                    Ok(HostIoResponse::FsMeta {
                        result: FsMetaResult::Unsigned(fd),
                    }),
                    Some(authority),
                ) => {
                    files.descriptors.insert(*fd, authority);
                }
                (FsOperation::CloseFd | FsOperation::CloseReadFd, Ok(_), _) => {
                    files.descriptors.remove(&Self::descriptor(arguments)?);
                }
                _ => {}
            }
        }
        outcome
    }
}

impl<P: HostIoProvider> HostIoProvider for OperatorStateGatedHostIo<P> {
    fn name(&self) -> &str {
        "operator-state-gated-host-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.inner.filesystem_exception_provenance()
    }

    fn network_revocation(
        &self,
    ) -> Option<frankenengine_extension_host::host_io::NetworkRevocation> {
        self.inner.network_revocation()
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        self.dispatch(request, granted, || self.inner.perform(request, granted))
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        if control.checkpoint().is_err() {
            return Err(denied(
                "supervisor control refused filesystem policy inspection",
            ));
        }
        self.dispatch(request, granted, || {
            self.inner.perform_controlled(request, granted, control)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_extension_host::host_io::SandboxedHostIo;
    #[cfg(unix)]
    use frankenengine_extension_host::host_io::UnrestrictedHostIoControl;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const GRANTS: &[HostIoCapability] = &[HostIoCapability::FsRead, HostIoCapability::FsWrite];

    #[derive(Debug)]
    struct Observed {
        inner: SandboxedHostIo,
        calls: Arc<AtomicUsize>,
        controlled: Arc<AtomicUsize>,
    }

    impl HostIoProvider for Observed {
        fn name(&self) -> &str {
            "observed-real-provider"
        }

        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            self.inner.filesystem_exception_provenance()
        }

        fn perform(&self, request: &HostIoRequest, grants: &[HostIoCapability]) -> HostIoOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.perform(request, grants)
        }

        fn perform_controlled(
            &self,
            request: &HostIoRequest,
            grants: &[HostIoCapability],
            control: Arc<dyn HostIoControl>,
        ) -> HostIoOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.controlled.fetch_add(1, Ordering::SeqCst);
            self.inner.perform_controlled(request, grants, control)
        }
    }

    fn observed(
        root: &Path,
        protected: &[PathBuf],
    ) -> (OperatorStateGatedHostIo<Observed>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Observed {
            inner: SandboxedHostIo::with_root(root).unwrap(),
            calls: calls.clone(),
            controlled: Arc::new(AtomicUsize::new(0)),
        };
        (
            OperatorStateGatedHostIo::new(provider, root, protected).unwrap(),
            calls,
        )
    }

    fn read(path: &str) -> HostIoRequest {
        HostIoRequest::FsRead { path: path.into() }
    }

    fn scoped(
        root: &Path,
        roots: &[&str],
    ) -> (OperatorStateGatedHostIo<Observed>, Arc<AtomicUsize>) {
        scoped_with_protected(root, roots, &[])
    }

    fn scoped_with_protected(
        root: &Path,
        roots: &[&str],
        protected: &[PathBuf],
    ) -> (OperatorStateGatedHostIo<Observed>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Observed {
            inner: SandboxedHostIo::with_root(root).unwrap(),
            calls: calls.clone(),
            controlled: Arc::new(AtomicUsize::new(0)),
        };
        (
            OperatorStateGatedHostIo::with_write_scope(
                provider,
                root,
                protected,
                &roots.iter().map(|root| (*root).to_owned()).collect(),
                &BTreeSet::new(),
            )
            .unwrap(),
            calls,
        )
    }

    fn write(path: &str) -> HostIoRequest {
        HostIoRequest::FsWrite {
            path: path.into(),
            data: b"changed".to_vec(),
        }
    }

    fn meta(operation: FsOperation, path: &str, arguments: &[&str]) -> HostIoRequest {
        HostIoRequest::FsMeta {
            operation,
            path: path.into(),
            arguments: arguments.iter().map(|a| (*a).into()).collect(),
            data: b"changed".to_vec(),
        }
    }

    fn assert_refused<P: HostIoProvider>(
        gate: &OperatorStateGatedHostIo<P>,
        request: &HostIoRequest,
    ) {
        assert!(
            matches!(
                gate.perform(request, GRANTS),
                Err(HostIoError::Denied { reason }) if reason.starts_with("operator_state:")
            ),
            "{request:?}",
        );
    }

    #[test]
    #[cfg(unix)]
    fn exact_outputs_allow_bytes_but_never_directory_or_descriptor_metadata_authority() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::write(root.path().join("input"), b"original").unwrap();
        let gate = OperatorStateGatedHostIo::with_write_scope(
            SandboxedHostIo::with_root(root.path()).unwrap(),
            root.path(),
            &[],
            &BTreeSet::from(["out".into()]),
            &BTreeSet::from(["result".into(), "empty".into()]),
        )
        .unwrap();
        gate.perform(&write("./result"), GRANTS).unwrap();
        gate.perform(&write("out/side"), GRANTS).unwrap();
        assert!(matches!(
            gate.perform(&meta(FsOperation::Rename, "result", &["empty"]), GRANTS),
            Err(HostIoError::Denied { reason }) if reason.starts_with("operator_state:")
                && reason.contains("content writes only")
        ));
        for request in [
            write("result.bak"),
            write("result/other"),
            write("input"),
            meta(FsOperation::Unlink, "result", &[]),
            meta(FsOperation::Rename, "out/side", &["result"]),
            meta(FsOperation::Rename, "result", &["out/side"]),
            meta(FsOperation::Symlink, "input", &["empty"]),
            meta(FsOperation::Mkdir, "empty", &[]),
            meta(FsOperation::Mkdtemp, "empty", &[]),
            meta(FsOperation::Chmod, "result", &[]),
        ] {
            assert_refused(&gate, &request);
        }
        let opened = gate
            .perform(&meta(FsOperation::Open, "result", &["flags=w"]), GRANTS)
            .unwrap();
        let HostIoResponse::FsMeta {
            result: FsMetaResult::Unsigned(fd),
        } = opened
        else {
            panic!("missing descriptor");
        };
        let fd_arg = format!("fd={fd}");
        for op in [FsOperation::Fchmod, FsOperation::Futimes] {
            assert_refused(&gate, &meta(op, "out/side", &[&fd_arg]));
        }
        for op in [
            FsOperation::WriteFd,
            FsOperation::Fsync,
            FsOperation::CloseFd,
        ] {
            gate.perform(&meta(op, "", &[&fd_arg]), GRANTS).unwrap();
        }
        assert_eq!(fs::read(root.path().join("input")).unwrap(), b"original");
        assert_eq!(fs::read(root.path().join("result")).unwrap(), b"changed");
        assert!(!root.path().join("empty").exists());
    }

    #[test]
    #[cfg(unix)]
    fn exact_outputs_recheck_parent_identity_and_refuse_aliases() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        fs::create_dir(dir.join("reports")).unwrap();
        fs::write(dir.join("private"), b"original").unwrap();
        let admit = |path: &str| {
            OperatorStateGatedHostIo::with_write_scope(
                SandboxedHostIo::with_root(dir).unwrap(),
                dir,
                &[dir.join("operator.cfg")],
                &BTreeSet::new(),
                &BTreeSet::from([path.into()]),
            )
        };
        let soft = admit("soft").unwrap();
        let hard = admit("hard").unwrap();
        let nested = admit("reports/result").unwrap();
        let error = admit("missing/result.json").err().unwrap().to_string();
        assert!(
            error.contains(r#"output parent directory "missing""#),
            "{error}"
        );
        assert!(!error.contains("result.json"), "{error}");
        symlink("private", dir.join("soft")).unwrap();
        symlink("reports", dir.join("redirect")).unwrap();
        fs::hard_link(dir.join("private"), dir.join("hard")).unwrap();
        for name in [
            "soft",
            "hard",
            "redirect/x",
            "reports",
            "missing/x",
            "operator.cfg",
        ] {
            assert!(admit(name).is_err(), "{name}");
        }
        assert_refused(&soft, &write("soft"));
        assert_refused(&hard, &write("hard"));
        fs::rename(dir.join("reports"), dir.join("old")).unwrap();
        fs::create_dir(dir.join("reports")).unwrap();
        assert_refused(&nested, &write("reports/result"));
        assert_eq!(fs::read(dir.join("private")).unwrap(), b"original");
        assert!(!dir.join("reports/result").exists());
    }

    #[test]
    fn scoped_writes_support_outputs_transfers_and_owned_descriptors() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::create_dir(root.path().join("cache")).unwrap();
        fs::write(root.path().join("input.txt"), b"input").unwrap();
        let (gate, _) = scoped(root.path(), &["out", "cache"]);
        assert!(gate.perform(&read("input.txt"), GRANTS).is_ok());
        assert!(
            gate.perform(
                &meta(FsOperation::Mkdir, "out", &["recursive=true"]),
                GRANTS
            )
            .is_ok()
        );
        assert!(gate.perform(&write("out/result.txt"), GRANTS).is_ok());
        assert!(
            gate.perform(
                &meta(FsOperation::CopyFile, "input.txt", &["out/copied.txt"]),
                GRANTS
            )
            .is_ok()
        );
        assert!(
            gate.perform(
                &meta(FsOperation::Rename, "out/copied.txt", &["cache/copied.txt"]),
                GRANTS
            )
            .is_ok()
        );
        let opened = gate
            .perform(
                &meta(FsOperation::Open, "out/descriptor.txt", &["flags=w"]),
                GRANTS,
            )
            .unwrap();
        let HostIoResponse::FsMeta {
            result: FsMetaResult::Unsigned(fd),
        } = opened
        else {
            panic!("expected owned descriptor");
        };
        let fd_arg = format!("fd={fd}");
        assert!(
            gate.perform(&meta(FsOperation::WriteFd, "", &[&fd_arg]), GRANTS)
                .is_ok()
        );
        assert!(
            gate.perform(&meta(FsOperation::Fsync, "", &[&fd_arg]), GRANTS)
                .is_ok()
        );
        assert!(
            gate.perform(&meta(FsOperation::CloseFd, "", &[&fd_arg]), GRANTS)
                .is_ok()
        );
        assert_eq!(
            fs::read(root.path().join("out/result.txt")).unwrap(),
            b"changed"
        );
        assert_eq!(
            fs::read(root.path().join("out/descriptor.txt")).unwrap(),
            b"changed"
        );
        assert_eq!(
            fs::read(root.path().join("cache/copied.txt")).unwrap(),
            b"input"
        );
        assert_eq!(fs::read(root.path().join("input.txt")).unwrap(), b"input");
    }

    #[cfg(unix)]
    #[test]
    fn numeric_read_handles_never_inherit_write_scope_or_expose_operator_state() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::write(root.path().join("out/input"), b"original").unwrap();
        fs::write(root.path().join("franken_node.toml"), b"private").unwrap();
        let (gate, calls) = scoped(root.path(), &["out"]);
        let read = &[HostIoCapability::FsRead];
        let request = |operation, path: &str, argument: &str| HostIoRequest::FsMeta {
            operation,
            path: path.into(),
            arguments: vec![argument.into()],
            data: Vec::new(),
        };
        assert_refused(
            &gate,
            &request(FsOperation::OpenRead, "franken_node.toml", "flags=0"),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let HostIoResponse::FsMeta {
            result: FsMetaResult::Unsigned(fd),
        } = gate
            .perform(
                &request(FsOperation::OpenRead, "out/input", "flags=2304"),
                read,
            )
            .unwrap()
        else {
            panic!("expected numeric read handle");
        };
        let fd = format!("fd={fd}");
        let before = calls.load(Ordering::SeqCst);
        for operation in [
            FsOperation::Fchmod,
            FsOperation::Futimes,
            FsOperation::Ftruncate,
            FsOperation::Fsync,
            FsOperation::Fdatasync,
            FsOperation::WriteFd,
        ] {
            assert_refused(&gate, &meta(operation, "out/input", &[&fd, "length=0"]));
        }
        assert_eq!(calls.load(Ordering::SeqCst), before);
        assert!(matches!(
            gate.perform(&request(FsOperation::Fstat, "", &fd), read),
            Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Metadata(metadata),
            }) if metadata.is_file && metadata.size == 8
        ));
        let close = request(FsOperation::CloseReadFd, "", &fd);
        gate.perform(&close, read).unwrap();
        let after = calls.load(Ordering::SeqCst);
        assert!(matches!(
            gate.perform(&close, read),
            Err(HostIoError::Fs { code, .. }) if code == "EBADF"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), after);
        assert_eq!(
            fs::read(root.path().join("out/input")).unwrap(),
            b"original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_read_only_descriptors_read_inputs_without_importing_mutation_authority() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        let input = root.path().join("input.txt");
        fs::write(&input, b"input").unwrap();
        let original = fs::metadata(&input).unwrap();
        let (gate, calls) = scoped(root.path(), &["out"]);
        for arguments in [
            &[][..],
            &["flags=r"][..],
            &["flags=rs"][..],
            &["flags=sr"][..],
            &["flags=r", "flags=w"][..],
        ] {
            let opened = gate
                .perform_controlled(
                    &meta(FsOperation::Open, "input.txt", arguments),
                    GRANTS,
                    Arc::new(UnrestrictedHostIoControl),
                )
                .expect("a read-only input does not need a filesystem write root");
            let HostIoResponse::FsMeta {
                result: FsMetaResult::Unsigned(fd),
            } = opened
            else {
                panic!("expected a real read-only descriptor");
            };
            let fd = format!("fd={fd}");
            assert!(matches!(
                gate.perform(
                    &meta(FsOperation::ReadFd, "", &[&fd, "length=5"]),
                    GRANTS,
                ),
                Ok(HostIoResponse::FsMeta {
                    result: FsMetaResult::Bytes(bytes),
                }) if bytes == b"input",
            ));
            assert!(matches!(
                gate.perform(&meta(FsOperation::Fstat, "", &[&fd]), GRANTS),
                Ok(HostIoResponse::FsMeta {
                    result: FsMetaResult::Metadata(_),
                }),
            ));
            let before_denials = calls.load(Ordering::SeqCst);
            for operation in [
                FsOperation::WriteFd,
                FsOperation::Ftruncate,
                FsOperation::Fchmod,
                FsOperation::Futimes,
                FsOperation::Fsync,
                FsOperation::Fdatasync,
            ] {
                // An allowed pathname cannot replace the descriptor's original
                // authority, even for metadata operations on an O_RDONLY file.
                let request = meta(
                    operation,
                    "out/forged-authority.txt",
                    &[&fd, "length=0", "mode=0", "atime=0", "mtime=0"],
                );
                assert_refused(&gate, &request);
                assert!(matches!(
                    gate.perform_controlled(
                        &request,
                        GRANTS,
                        Arc::new(UnrestrictedHostIoControl),
                    ),
                    Err(HostIoError::Denied { reason }) if reason.starts_with("operator_state:"),
                ));
            }
            assert_eq!(calls.load(Ordering::SeqCst), before_denials);
            assert!(
                gate.perform(&meta(FsOperation::CloseFd, "", &[&fd]), GRANTS)
                    .is_ok(),
            );
            assert!(matches!(
                gate.perform(
                    &meta(FsOperation::ReadFd, "", &[&fd, "length=5"]),
                    GRANTS,
                ),
                Err(HostIoError::Fs { code, .. }) if code == "EBADF",
            ));
        }
        assert_eq!(fs::read(&input).unwrap(), b"input");
        let after = fs::metadata(&input).unwrap();
        assert_eq!(after.permissions().mode(), original.permissions().mode());
        assert_eq!(after.modified().unwrap(), original.modified().unwrap());
        assert_eq!(fs::read_dir(root.path().join("out")).unwrap().count(), 0);
        assert!(gate.files.lock().unwrap().descriptors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn scoped_read_only_descriptor_permissions_follow_admitted_paths() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::write(root.path().join("input.txt"), b"input").unwrap();
        fs::write(root.path().join("out/output.txt"), b"output").unwrap();
        symlink("../input.txt", root.path().join("out/input-alias")).unwrap();
        let (gate, calls) = scoped(root.path(), &["out"]);
        for (path, may_change_metadata) in [("out/output.txt", true), ("out/input-alias", false)] {
            let opened = gate
                .perform(&meta(FsOperation::Open, path, &["flags=r"]), GRANTS)
                .unwrap();
            let HostIoResponse::FsMeta {
                result: FsMetaResult::Unsigned(fd),
            } = opened
            else {
                panic!("expected a real descriptor");
            };
            let fd = format!("fd={fd}");
            let chmod = meta(FsOperation::Fchmod, "", &[&fd, "mode=256"]);
            if may_change_metadata {
                gate.perform(&chmod, GRANTS).unwrap();
                assert_eq!(
                    fs::metadata(root.path().join("out/output.txt"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o400,
                );
            } else {
                let before = calls.load(Ordering::SeqCst);
                assert_refused(&gate, &chmod);
                assert_eq!(calls.load(Ordering::SeqCst), before);
            }
            gate.perform(&meta(FsOperation::CloseFd, "", &[&fd]), GRANTS)
                .unwrap();
        }
        assert_eq!(fs::read(root.path().join("input.txt")).unwrap(), b"input");
        assert_eq!(
            fs::read(root.path().join("out/output.txt")).unwrap(),
            b"output"
        );
    }

    #[test]
    fn scoped_write_denials_precede_effects_for_every_mutation_family() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::write(root.path().join("input.txt"), b"input").unwrap();
        fs::write(root.path().join("out/output.txt"), b"output").unwrap();
        let (gate, calls) = scoped(root.path(), &["out"]);
        for path in ["input.txt", "outside", "out/../input.txt", "outbound/file"] {
            assert_refused(&gate, &write(path));
            for operation in [
                FsOperation::Write,
                FsOperation::Append,
                FsOperation::Mkdir,
                FsOperation::Open,
                FsOperation::Unlink,
                FsOperation::Remove,
                FsOperation::RemoveDir,
                FsOperation::Truncate,
                FsOperation::Chmod,
                FsOperation::Utimes,
                FsOperation::Mkdtemp,
            ] {
                assert_refused(
                    &gate,
                    &meta(operation, path, &["flags=w", "recursive=true", "mode=0"]),
                );
            }
        }
        for operation in [
            FsOperation::Rename,
            FsOperation::CopyFile,
            FsOperation::Symlink,
        ] {
            assert_refused(&gate, &meta(operation, "out/output.txt", &["input.txt"]));
        }
        assert_refused(
            &gate,
            &meta(FsOperation::Rename, "input.txt", &["out/moved.txt"]),
        );
        // A prefix matching the admitted directory would create a sibling.
        assert_refused(&gate, &meta(FsOperation::Mkdtemp, "out", &[]));
        assert_refused(
            &gate,
            &meta(FsOperation::Remove, "out", &["recursive=true"]),
        );
        assert_refused(&gate, &meta(FsOperation::Rename, "out", &["out/moved"]));
        // Read-only admission is exercised separately. Every read/write flag
        // still requires scoped mutation authority before opening the input.
        for flags in ["r+", "rs+", "sr+", "w", "w+", "a", "a+"] {
            assert_refused(
                &gate,
                &meta(FsOperation::Open, "input.txt", &[&format!("flags={flags}")]),
            );
        }
        assert_refused(
            &gate,
            &meta(FsOperation::Open, "input.txt", &["flags=w", "flags=r"]),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(root.path().join("input.txt")).unwrap(), b"input");
        assert_eq!(
            fs::read(root.path().join("out/output.txt")).unwrap(),
            b"output"
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }

    #[test]
    fn mkdtemp_preserves_generated_operator_paths_before_effects() {
        for roots in [&[][..], &["out"][..]] {
            for (suffix, occupied, descendant) in [("000000", false, false), ("000001", true, true)]
            {
                let root = tempfile::tempdir().unwrap();
                fs::create_dir(root.path().join("out")).unwrap();
                if occupied {
                    fs::create_dir(root.path().join("out/tmp-000000")).unwrap();
                }
                let destination = root
                    .path()
                    .canonicalize()
                    .unwrap()
                    .join(format!("out/tmp-{suffix}"));
                let protected = [if descendant {
                    destination.join("operator.key")
                } else {
                    destination.clone()
                }];
                let (gate, calls) = scoped_with_protected(root.path(), roots, &protected);
                assert_refused(&gate, &meta(FsOperation::Mkdtemp, "out/tmp-", &[]));
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert!(!destination.exists());
            }
        }
    }

    #[test]
    fn mkdtemp_checks_later_protected_candidates_before_any_effect() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        let protected = [root
            .path()
            .canonicalize()
            .unwrap()
            .join("out/tmp-999999/operator.key")];
        let (gate, calls) = scoped_with_protected(root.path(), &["out"], &protected);
        assert_refused(&gate, &meta(FsOperation::Mkdtemp, "out/tmp-", &[]));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read_dir(root.path().join("out")).unwrap().count(), 0);
    }

    #[test]
    fn scoped_mkdtemp_accepts_directory_prefixes_without_granting_siblings() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        let protected = [root
            .path()
            .canonicalize()
            .unwrap()
            .join("out/tmp-0000000/operator.key")];
        let (gate, calls) = scoped_with_protected(root.path(), &["out"], &protected);
        assert_refused(&gate, &meta(FsOperation::Mkdtemp, "out", &[]));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        for (prefix, expected) in [
            ("out/", "out/000000"),
            ("out/tmp-", "out/tmp-000000"),
            ("out/tmp-", "out/tmp-000001"),
        ] {
            assert_eq!(
                gate.perform(&meta(FsOperation::Mkdtemp, prefix, &[]), GRANTS),
                Ok(HostIoResponse::FsMeta {
                    result: FsMetaResult::String(expected.into()),
                }),
            );
            assert!(root.path().join(expected).is_dir());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(!root.path().join("out000000").exists());
        assert!(!root.path().join("out/tmp-0000000").exists());
    }

    #[test]
    fn scoped_writes_preserve_control_files_and_nested_root_anchors() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("out/nested")).unwrap();
        fs::create_dir_all(root.path().join("out/existing/.git")).unwrap();
        fs::write(root.path().join("out/existing/.git/config"), b"control").unwrap();
        let (gate, calls) = scoped(root.path(), &["out", "out/nested"]);
        for name in [
            ".git/config",
            ".GIT/hooks/pre-commit",
            ".hg/config",
            ".svn/state",
            ".beads/issues.jsonl",
            ".franken-node/key",
            "node_modules/pkg/index.js",
            "franken_node.toml",
            "package.json",
            "PACKAGE.JSON",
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
            "package.json.",
            "package.json ",
            "package.json:stream",
        ] {
            assert_refused(&gate, &write(&format!("out/{name}")));
        }
        for operation in [
            FsOperation::Remove,
            FsOperation::RemoveDir,
            FsOperation::Chmod,
        ] {
            assert_refused(
                &gate,
                &meta(operation, "out/nested", &["recursive=true", "mode=0"]),
            );
            assert_refused(
                &gate,
                &meta(operation, "out/existing", &["recursive=true", "mode=0"]),
            );
        }
        assert_refused(
            &gate,
            &meta(FsOperation::Rename, "out/existing", &["out/renamed"]),
        );
        assert_refused(
            &gate,
            &meta(FsOperation::Rename, "out/nested", &["out/renamed"]),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fs::read(root.path().join("out/existing/.git/config")).unwrap(),
            b"control"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_writes_reject_alias_escapes_and_changed_admitted_directories() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("parent/out")).unwrap();
        fs::create_dir(root.path().join("other")).unwrap();
        fs::write(root.path().join("other/input.txt"), b"private").unwrap();
        symlink("../../other", root.path().join("parent/out/escape")).unwrap();
        symlink(
            "../../other/absent",
            root.path().join("parent/out/dangling"),
        )
        .unwrap();
        fs::hard_link(
            root.path().join("other/input.txt"),
            root.path().join("parent/out/hardlink"),
        )
        .unwrap();
        let (gate, calls) = scoped(root.path(), &["parent/out"]);
        for path in [
            "parent/out/escape/input.txt",
            "parent/out/dangling",
            "parent/out/hardlink",
        ] {
            assert_refused(&gate, &write(path));
        }
        fs::rename(
            root.path().join("parent"),
            root.path().join("original-parent"),
        )
        .unwrap();
        symlink("original-parent", root.path().join("parent")).unwrap();
        assert_refused(&gate, &write("parent/out/after-swap.txt"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            !root
                .path()
                .join("original-parent/out/after-swap.txt")
                .exists()
        );
        assert_eq!(
            fs::read(root.path().join("other/input.txt")).unwrap(),
            b"private"
        );

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        let (gate, calls) = scoped(root.path(), &["out"]);
        fs::rename(root.path().join("out"), root.path().join("retained-out")).unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        assert_refused(&gate, &write("out/after-replacement.txt"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!root.path().join("out/after-replacement.txt").exists());
    }

    #[test]
    fn scoped_write_admission_requires_bounded_normalized_existing_directories() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("out")).unwrap();
        fs::write(root.path().join("file"), b"file").unwrap();
        for path in [
            "",
            ".",
            "..",
            "/out",
            "out/",
            "out//nested",
            "out/../out",
            "out\\nested",
            "out:stream",
            "out\n",
            "missing",
            "file",
            ".git",
            "node_modules/pkg",
            "out/package.json",
        ] {
            assert!(
                OperatorStateGatedHostIo::with_write_scope(
                    SandboxedHostIo::with_root(root.path()).unwrap(),
                    root.path(),
                    &[],
                    &BTreeSet::from([path.to_owned()]),
                    &BTreeSet::new(),
                )
                .is_err(),
                "must refuse invalid root {path:?}"
            );
        }
        let too_many = (0..=64).map(|index| format!("out/{index}")).collect();
        assert!(
            OperatorStateGatedHostIo::with_write_scope(
                SandboxedHostIo::with_root(root.path()).unwrap(),
                root.path(),
                &[],
                &too_many,
                &BTreeSet::new(),
            )
            .is_err()
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("out", root.path().join("alias")).unwrap();
            assert!(
                OperatorStateGatedHostIo::with_write_scope(
                    SandboxedHostIo::with_root(root.path()).unwrap(),
                    root.path(),
                    &[],
                    &BTreeSet::from(["alias".to_owned()]),
                    &BTreeSet::new(),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn operator_credentials_and_control_state_never_reach_the_provider() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".franken-node/keys")).unwrap();
        fs::write(
            root.path().join(".franken-node/keys/signing.key"),
            b"private key",
        )
        .unwrap();
        fs::write(
            root.path().join("franken_node.toml"),
            b"registry_signing_key = 'private'",
        )
        .unwrap();
        let (gate, calls) = observed(root.path(), &[]);
        for path in [
            ".franken-node/keys/signing.key",
            "/.franken-node/keys/signing.key",
            "./.franken-node//keys/signing.key",
            "franken_node.toml",
            ".FRANKEN-NODE/key",
            "FRANKEN_NODE.TOML",
        ] {
            assert_refused(&gate, &read(path));
            assert_refused(&gate, &write(path));
            for operation in [
                FsOperation::Stat,
                FsOperation::Exists,
                FsOperation::ReadDir,
                FsOperation::Open,
                FsOperation::Unlink,
                FsOperation::Remove,
                FsOperation::Chmod,
            ] {
                assert_refused(
                    &gate,
                    &meta(operation, path, &["flags=w", "recursive=true", "mode=0"]),
                );
            }
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "denials must precede WAL admission and the real provider",
        );
        assert_eq!(
            fs::read(root.path().join(".franken-node/keys/signing.key")).unwrap(),
            b"private key",
        );
        assert_eq!(
            fs::read(root.path().join("franken_node.toml")).unwrap(),
            b"registry_signing_key = 'private'",
        );
    }

    #[test]
    fn both_transfer_operands_and_mutated_ancestors_are_protected() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("nested/.franken-node/safe-mode")).unwrap();
        fs::write(
            root.path()
                .join("nested/.franken-node/safe-mode/state.json"),
            b"held",
        )
        .unwrap();
        fs::write(root.path().join("ordinary.txt"), b"ordinary").unwrap();
        let (gate, calls) = observed(root.path(), &[]);
        for operation in [
            FsOperation::CopyFile,
            FsOperation::Rename,
            FsOperation::Symlink,
        ] {
            assert_refused(
                &gate,
                &meta(operation, "ordinary.txt", &["nested/.franken-node/new"]),
            );
            assert_refused(
                &gate,
                &meta(
                    operation,
                    "nested/.franken-node/safe-mode/state.json",
                    &["ordinary.txt"],
                ),
            );
        }
        assert_refused(&gate, &meta(FsOperation::Rename, "nested", &["renamed"]));
        assert_refused(
            &gate,
            &meta(FsOperation::Rename, "ordinary.txt", &["nested"]),
        );
        assert_refused(
            &gate,
            &meta(FsOperation::Remove, "nested", &["recursive=true"]),
        );
        assert_refused(&gate, &meta(FsOperation::Chmod, "nested", &["mode=0"]));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fs::read(
                root.path()
                    .join("nested/.franken-node/safe-mode/state.json")
            )
            .unwrap(),
            b"held",
        );
    }

    #[test]
    fn explicit_operator_files_include_absent_names_and_parent_mutations() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("ops")).unwrap();
        fs::write(root.path().join("ops/selected.conf"), b"private config").unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let protected = [
            root_path.join("ops/selected.conf"),
            root_path.join("later/key"),
        ];
        let (gate, calls) = observed(root.path(), &protected);
        for path in ["ops/selected.conf", "later/key"] {
            assert_refused(&gate, &read(path));
            assert_refused(&gate, &write(path));
        }
        assert_refused(&gate, &meta(FsOperation::Rename, "ops", &["renamed"]));
        assert_refused(
            &gate,
            &meta(FsOperation::Remove, "ops", &["recursive=true"]),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn absent_selected_files_reserve_ancestor_names_before_creation() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("waiting")).unwrap();
        fs::create_dir(root.path().join("ordinary")).unwrap();
        fs::write(root.path().join("ordinary/source"), b"application").unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let protected = [
            root_path.join("waiting/keys/token"),
            root_path.join("uncreated/token"),
        ];
        let (gate, calls) = observed(root.path(), &protected);
        for path in ["waiting", "/waiting//keys/.", "uncreated"] {
            assert_refused(&gate, &write(path));
            for operation in [
                FsOperation::Mkdir,
                FsOperation::Open,
                FsOperation::Unlink,
                FsOperation::Remove,
                FsOperation::Chmod,
                FsOperation::Utimes,
            ] {
                assert_refused(
                    &gate,
                    &meta(operation, path, &["recursive=true", "flags=w", "mode=0"]),
                );
            }
            assert_refused(&gate, &meta(FsOperation::Rename, path, &["moved"]));
            assert_refused(&gate, &meta(FsOperation::Rename, "ordinary", &[path]));
            assert_refused(
                &gate,
                &meta(FsOperation::CopyFile, "ordinary/source", &[path]),
            );
            assert_refused(&gate, &meta(FsOperation::Symlink, "ordinary", &[path]));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(root.path().join("waiting").is_dir());
        assert!(!root.path().join("waiting/keys").exists());
        assert!(!root.path().join("uncreated").exists());

        // A reserved descendant does not turn its entire parent into a secret
        // namespace: ordinary reads and sibling writes retain engine behavior.
        assert!(gate.perform(&write("waiting/user-data"), GRANTS).is_ok());
        assert!(
            gate.perform(&meta(FsOperation::ReadDir, "waiting", &[]), GRANTS)
                .is_ok(),
        );
        assert!(matches!(
            gate.perform(&read("waiting/missing-sibling"), GRANTS),
            Err(HostIoError::Fs { code, .. }) if code == "ENOENT",
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[cfg(unix)]
    #[test]
    fn absent_selected_files_retain_existing_parent_symlink_destinations() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("private")).unwrap();
        symlink("private", root.path().join("selected-location")).unwrap();
        symlink("private", root.path().join("public-alias")).unwrap();
        let protected = [root
            .path()
            .canonicalize()
            .unwrap()
            .join("selected-location/future.key")];
        let (gate, calls) = observed(root.path(), &protected);

        for path in [
            "selected-location/future.key",
            "private/future.key",
            "public-alias/future.key",
        ] {
            assert_refused(&gate, &read(path));
            assert_refused(&gate, &write(path));
        }
        for parent in ["selected-location", "private", "public-alias"] {
            assert_refused(&gate, &meta(FsOperation::Rename, parent, &["moved"]));
            assert_refused(&gate, &meta(FsOperation::Unlink, parent, &[]));
        }
        // The trusted operator creates the file after provider construction.
        // Both its selected spelling and the resolved destination remain private.
        fs::write(root.path().join("private/future.key"), b"operator secret").unwrap();
        for path in [
            "selected-location/future.key",
            "private/future.key",
            "public-alias/future.key",
        ] {
            assert_refused(&gate, &read(path));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(gate.perform(&write("private/user-data"), GRANTS).is_ok());
        assert!(gate.perform(&write("private-extra"), GRANTS).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_selected_operator_aliases_refuse_admission() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        symlink("missing-parent", root.path().join("selected-location")).unwrap();
        let protected = [root
            .path()
            .canonicalize()
            .unwrap()
            .join("selected-location/future.key")];
        let error = OperatorStateGatedHostIo::new(
            SandboxedHostIo::with_root(root.path()).unwrap(),
            root.path(),
            &protected,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn ordinary_files_virtual_absolute_paths_and_descriptors_keep_real_behavior() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".franken-node-public")).unwrap();
        fs::write(
            root.path().join(".franken-node-public/data.txt"),
            b"ordinary",
        )
        .unwrap();
        let (gate, calls) = observed(root.path(), &[]);
        assert_eq!(
            gate.filesystem_exception_provenance(),
            HostIoExceptionProvenance::ProviderInternal,
        );
        assert_eq!(
            gate.perform(&read("/.franken-node-public/data.txt"), GRANTS)
                .unwrap(),
            HostIoResponse::FsRead {
                bytes: b"ordinary".to_vec()
            },
        );
        assert!(
            gate.perform(&write("franken_node.toml.example"), GRANTS)
                .is_ok()
        );
        let opened = gate
            .perform(
                &meta(
                    FsOperation::Open,
                    ".franken-node-public/data.txt",
                    &["flags=r"],
                ),
                GRANTS,
            )
            .unwrap();
        let HostIoResponse::FsMeta {
            result: FsMetaResult::Unsigned(fd),
        } = opened
        else {
            panic!("missing real descriptor")
        };
        let fd = format!("fd={fd}");
        assert!(matches!(
            gate.perform(
                &meta(FsOperation::ReadFd, "", &[&fd, "length=8"]),
                GRANTS,
            ),
            Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Bytes(bytes),
            }) if bytes == b"ordinary",
        ));
        assert!(
            gate.perform(&meta(FsOperation::CloseFd, "", &[&fd]), GRANTS)
                .is_ok(),
        );
        assert!(matches!(
            gate.perform(
                &meta(FsOperation::ReadFd, "", &[&fd, "length=8"]),
                GRANTS,
            ),
            Err(HostIoError::Fs { code, .. }) if code == "EBADF",
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[cfg(unix)]
    #[test]
    fn unguarded_descriptors_cannot_import_operator_authority() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("franken_node.toml"), b"private config").unwrap();
        let inner = SandboxedHostIo::with_root(root.path()).unwrap();
        let opened = inner
            .perform(
                &meta(FsOperation::Open, "franken_node.toml", &["flags=r"]),
                GRANTS,
            )
            .unwrap();
        let HostIoResponse::FsMeta {
            result: FsMetaResult::Unsigned(fd),
        } = opened
        else {
            panic!("missing real descriptor")
        };
        let gate = OperatorStateGatedHostIo::new(inner, root.path(), &[]).unwrap();
        assert!(matches!(
            gate.perform(
                &meta(
                    FsOperation::ReadFd,
                    "ordinary",
                    &[&format!("fd={fd}"), "length=20"],
                ),
                GRANTS,
            ),
            Err(HostIoError::Fs { code, .. }) if code == "EBADF",
        ));
    }

    #[cfg(unix)]
    #[test]
    fn capability_and_control_refusals_precede_filesystem_inspection() {
        #[derive(Debug)]
        struct Stopped;
        impl HostIoControl for Stopped {
            fn checkpoint(&self) -> Result<(), HostIoError> {
                Err(HostIoError::Denied {
                    reason: "stop".into(),
                })
            }
        }
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("ordinary"), b"ok").unwrap();
        let (gate, calls) = observed(root.path(), &[]);
        assert!(matches!(
            gate.perform(&read(".franken-node/secret"), &[]),
            Err(HostIoError::CapabilityMissing { .. }),
        ));
        assert!(
            gate.perform_controlled(&read("ordinary"), GRANTS, Arc::new(Stopped))
                .is_err(),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            gate.perform_controlled(
                &read("ordinary"),
                GRANTS,
                Arc::new(UnrestrictedHostIoControl),
            )
            .is_ok(),
        );
        assert_eq!(gate.inner.controlled.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn preexisting_aliases_and_destination_relative_symlinks_cannot_reach_state() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".franken-node/keys")).unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        fs::write(
            root.path().join(".franken-node/keys/token.json"),
            b"private token",
        )
        .unwrap();
        fs::write(root.path().join("ordinary"), b"ok").unwrap();
        symlink(
            ".franken-node/keys/token.json",
            root.path().join("alias.json"),
        )
        .unwrap();
        symlink("../.franken-node/keys", root.path().join("nested/hidden")).unwrap();
        symlink("ordinary", root.path().join("safe-alias")).unwrap();
        let (gate, calls) = observed(root.path(), &[]);
        assert_refused(&gate, &read("alias.json"));
        assert_refused(&gate, &read("nested/hidden/token.json"));
        assert_refused(
            &gate,
            &meta(
                FsOperation::Symlink,
                "hidden/token.json",
                &["nested/new-alias"],
            ),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            gate.perform(&read("safe-alias"), GRANTS).unwrap(),
            HostIoResponse::FsRead {
                bytes: b"ok".to_vec()
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn operator_state_root_aliases_are_refused_before_canonicalization() {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir().unwrap();
        let ordinary = parent.path().join("ordinary");
        fs::create_dir_all(ordinary.join("app")).unwrap();
        let alias = parent.path().join(".franken-node");
        symlink(&ordinary, &alias).unwrap();
        for root in [alias.clone(), alias.join("app")] {
            let error = OperatorStateGatedHostIo::new(
                SandboxedHostIo::with_root(&root).unwrap(),
                &root,
                &[],
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[cfg(unix)]
    #[test]
    fn real_directory_opens_never_admit_descriptor_mutation_authority() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("parent/.franken-node")).unwrap();
        fs::write(
            root.path().join("parent/.franken-node/private"),
            b"private state",
        )
        .unwrap();
        let root_mode = fs::metadata(root.path()).unwrap().permissions().mode();
        let parent_mode = fs::metadata(root.path().join("parent"))
            .unwrap()
            .permissions()
            .mode();
        let (gate, calls) = observed(root.path(), &[]);
        for path in [".", "parent"] {
            assert!(matches!(
                gate.perform(&meta(FsOperation::Open, path, &["flags=r"]), GRANTS),
                Err(HostIoError::Fs { code, .. }) if code == "EISDIR",
            ));
        }
        assert!(gate.files.lock().unwrap().descriptors.is_empty());
        for operation in [
            FsOperation::Fchmod,
            FsOperation::Futimes,
            FsOperation::Ftruncate,
            FsOperation::WriteFd,
        ] {
            assert!(matches!(
                gate.perform(
                    &meta(
                        operation,
                        "",
                        &["fd=3", "mode=0", "length=0", "atime=0", "mtime=0"],
                    ),
                    GRANTS,
                ),
                Err(HostIoError::Fs { code, .. }) if code == "EBADF",
            ));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            fs::metadata(root.path()).unwrap().permissions().mode(),
            root_mode,
        );
        assert_eq!(
            fs::metadata(root.path().join("parent"))
                .unwrap()
                .permissions()
                .mode(),
            parent_mode,
        );
        assert_eq!(
            fs::read(root.path().join("parent/.franken-node/private")).unwrap(),
            b"private state",
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_control_files_and_root_relocation_fail_closed() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("project");
        fs::create_dir_all(root.join(".franken-node")).unwrap();
        fs::write(root.join(".franken-node/private"), b"private token").unwrap();
        fs::hard_link(root.join(".franken-node/private"), root.join("public-name")).unwrap();
        let (gate, calls) = observed(&root, &[]);
        assert_refused(&gate, &read("public-name"));
        assert_refused(&gate, &write("public-name"));
        assert!(
            OperatorStateGatedHostIo::new(
                SandboxedHostIo::with_root(root.join(".franken-node")).unwrap(),
                &root.join(".franken-node"),
                &[],
            )
            .is_err(),
        );
        fs::rename(&root, parent.path().join("retained-project")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(root.join("ordinary"), b"replacement").unwrap();
        assert_refused(&gate, &read("ordinary"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn operator_state_gate_delegates_network_revocation_handle_to_inner_provider() {
        let root = tempfile::tempdir().unwrap();
        let inner = SandboxedHostIo::with_root(root.path()).unwrap();
        let inner_revocation = inner.network_revocation();
        let gate = OperatorStateGatedHostIo::new(inner, root.path(), &[]).unwrap();
        let delegated = gate
            .network_revocation()
            .expect("OperatorStateGatedHostIo must delegate network revocation handle");
        assert!(!inner_revocation.is_revoked());
        delegated.revoke();
        assert!(inner_revocation.is_revoked());
    }

    #[cfg(unix)]
    #[test]
    fn protected_destination_under_root_matches_canonical_and_rejects_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("project");
        let outside = parent.path().join("outside");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("franken_node.toml"), b"profile = 'balanced'").unwrap();
        fs::write(outside.join("secret.key"), b"secret").unwrap();
        let canonical_root = root.canonicalize().unwrap();
        let canonical_outside = outside.canonicalize().unwrap();

        // Existing plain file under canonical root.
        let cfg = canonical_root.join("franken_node.toml");
        assert_eq!(
            protected_destination_under_root(&cfg, &canonical_root).unwrap(),
            protected_destination(&cfg).unwrap(),
        );

        // Absent nested path under canonical root.
        let absent = canonical_root.join("sub/future_dir/credential.pem");
        assert_eq!(
            protected_destination_under_root(&absent, &canonical_root).unwrap(),
            protected_destination(&absent).unwrap(),
        );

        // Live symlink pointing outside root must resolve to the outside target.
        let alias = canonical_root.join("sub/alias");
        symlink(&outside, &alias).unwrap();
        let through_alias = alias.join("secret.key");
        assert_eq!(
            protected_destination_under_root(&through_alias, &canonical_root).unwrap(),
            canonical_outside.join("secret.key"),
        );

        // Dangling symlink under canonical root must fail closed with PermissionDenied.
        let dangling = canonical_root.join("sub/dangling");
        symlink(outside.join("missing-target"), &dangling).unwrap();
        let through_dangling = dangling.join("future.key");
        let err = protected_destination_under_root(&through_dangling, &canonical_root).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Non-directory ancestor or trailing slash on a regular file must fail closed.
        let under_file = cfg.join("child");
        assert!(protected_destination_under_root(&under_file, &canonical_root).is_err());
        let file_with_slash = PathBuf::from(format!("{}/", cfg.display()));
        assert!(protected_destination(&file_with_slash).is_err());
        assert!(protected_destination_under_root(&file_with_slash, &canonical_root).is_err());
        let file_with_dot = PathBuf::from(format!("{}/.", cfg.display()));
        assert!(protected_destination(&file_with_dot).is_err());
        assert!(protected_destination_under_root(&file_with_dot, &canonical_root).is_err());
        let dir_with_slash = PathBuf::from(format!("{}/", canonical_root.join("sub").display()));
        assert_eq!(
            protected_destination_under_root(&dir_with_slash, &canonical_root).unwrap(),
            protected_destination(&dir_with_slash).unwrap(),
        );
        let dir_with_dot = PathBuf::from(format!("{}/.", canonical_root.join("sub").display()));
        assert_eq!(
            protected_destination_under_root(&dir_with_dot, &canonical_root).unwrap(),
            protected_destination(&dir_with_dot).unwrap(),
        );

        // Path outside canonical root falls back cleanly.
        let outside_file = canonical_outside.join("future.key");
        assert_eq!(
            protected_destination_under_root(&outside_file, &canonical_root).unwrap(),
            protected_destination(&outside_file).unwrap(),
        );
    }
}
