//! Portable replay of source-graph analysis from captured observations only.
//!
//! A capsule contains source/manifest bytes, link text and negative probes. It
//! never extracts files or evaluates JavaScript. Replay requires an independent
//! capsule pin and re-runs the production scanner/resolver, rather than trusting
//! a serialized report. A self-consistent capsule is not provenance or authority.

use super::super::{MAX_CAPTURE, MAX_FILE, MAX_PROBES, validate_link_target};
#[cfg(any(feature = "engine", test))]
use super::super::{Mapping, Probe, ProbeKind};
use super::{
    CapturedModuleGraph, Entry, GraphOptions, Resolver, Result, build, error, parent,
    validate_entrypoint, validate_path,
};
#[cfg(any(feature = "engine", test))]
use super::{
    CommonJsSearch, EdgeState, ImportAttributes, LoadKind, ModuleId, ResolutionError,
    ResolutionTarget, ResolutionUrl, SourceEdge, SourceGraphReport, SourceModule, SourceSite,
    compute_input_hash,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(feature = "engine", test))]
use std::path::Path;
use std::rc::Rc;

const MAGIC: &[u8; 8] = b"FNSGCAP1";
const PREFIX_BYTES: usize = 12;
const MAX_HEADER_BYTES: usize = 8 * 1024 * 1024;
const SCHEMA: &str = "franken-node/module-source-capsule/v1";
const HASH_DOMAIN: &[u8] = b"franken-node/module-source-capsule/v1\0";
/// Maximum encoded size, checked before hashing or parsing untrusted input.
pub const MAX_CAPSULE_BYTES: usize = PREFIX_BYTES + MAX_HEADER_BYTES + MAX_CAPTURE;
/// Maximum capsule size carried inline over the authenticated parent-worker IPC
/// frame for live-disk verification without re-running tree-sitter parsing.
#[cfg(any(feature = "engine", test))]
pub(crate) const MAX_ADMITTED_WIRE_CAPSULE_BYTES: usize = 256 * 1024;

/// Count the code the scanner analyzed, excluding manifests, JSON payloads,
/// declarations and resolution-only observations. The supervisor also uses
/// this selection, minus the entrypoint, for dependency compilation.
#[cfg(any(feature = "engine", test))]
pub(crate) fn analyzed_programs(modules: &[SourceModule]) -> impl Iterator<Item = &SourceModule> {
    use super::SourceLanguage;

    modules.iter().filter(|module| {
        module.analyzed
            && matches!(
                module.source_language,
                SourceLanguage::JavaScript | SourceLanguage::TypeScript
            )
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema_version: String,
    graph_hash: String,
    entrypoint: String,
    options: GraphOptions,
    inputs: Vec<Input>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    /// Empty string is the captured root. All other paths are physical,
    /// canonical, project-relative paths, not names to extract on the host.
    path: String,
    content: Content,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Content {
    Missing,
    Directory,
    FileMetadata,
    File { bytes: usize, sha256: String },
    Symlink { target: String, sha256: String },
}

/// Deliberately not Debug/Serialize: the bytes include private project sources.
/// Callers must explicitly choose whether and where to persist this artifact.
pub struct EncodedCapsule {
    bytes: Vec<u8>,
    digest: String,
}

impl EncodedCapsule {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

fn invalid(detail: &str) -> super::ResolutionError {
    error("ERR_MODULE_CAPSULE_INVALID", detail)
}

fn limit() -> super::ResolutionError {
    error(
        "ERR_MODULE_CAPSULE_LIMIT",
        "capsule exceeds its header, input or payload bound",
    )
}

fn valid_hash(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(valid_digest)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Content commitment only. Callers must authenticate bytes independently or
/// compare against an independently retained digest before treating a capsule
/// as approved source. Computing this value grants no publisher authority.
pub fn digest(bytes: &[u8]) -> String {
    digest_parts(bytes.len(), bytes, &[])
}

fn digest_parts(length: usize, prefix: &[u8], files: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash.update(HASH_DOMAIN);
    hash.update((length as u64).to_le_bytes());
    hash.update(prefix);
    for file in files {
        hash.update(file);
    }
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn payload_length(files: &[&[u8]]) -> Result<usize> {
    files.iter().try_fold(0_usize, |len, file| {
        len.checked_add(file.len())
            .filter(|total| *total <= MAX_CAPTURE)
            .ok_or_else(limit)
    })
}

fn frame(header: &Header, files: &[&[u8]]) -> Result<Vec<u8>> {
    let payload_len = payload_length(files)?;
    let metadata =
        serde_json::to_vec(header).map_err(|_| invalid("cannot encode capsule header"))?;
    if metadata.len() > MAX_HEADER_BYTES {
        return Err(limit());
    }
    let length = u32::try_from(metadata.len()).map_err(|_| limit())?;
    let mut bytes = Vec::with_capacity(PREFIX_BYTES + metadata.len() + payload_len);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&metadata);
    for file in files {
        bytes.extend_from_slice(file);
    }
    Ok(bytes)
}

/// Seal exactly the observations retained by a completed (possibly incomplete)
/// analysis. No source pathname is reopened, including manifests and links.
/// The payload uses raw bytes, not JSON numbers/base64 or a filesystem archive.
pub fn encode(graph: &CapturedModuleGraph) -> Result<EncodedCapsule> {
    let (header, files) = capsule_parts(graph)?;
    let bytes = frame(&header, &files)?;
    Ok(EncodedCapsule {
        digest: digest(&bytes),
        bytes,
    })
}

/// Consume only a frame made from this immutable capture by the live verifier.
/// A cold capture (or a second retention attempt) still seals the inputs here.
#[cfg(unix)]
pub(crate) fn take_or_encode_for_retention(
    graph: &mut CapturedModuleGraph,
) -> Result<EncodedCapsule> {
    match graph.retention_capsule.take() {
        Some(encoded) => Ok(encoded),
        None => encode(graph),
    }
}

fn capsule_parts(graph: &CapturedModuleGraph) -> Result<(Header, Vec<&[u8]>)> {
    if graph.inputs.len() > MAX_PROBES {
        return Err(limit());
    }
    // Keep source slices in the same order as the header. Each file goes
    // straight into the final frame, including when multiple paths share bytes.
    let mut files = Vec::with_capacity(graph.inputs.len());
    let mut inputs = Vec::with_capacity(graph.inputs.len());
    for (path, entry) in &graph.inputs {
        let content = match entry.as_ref() {
            Entry::Missing => Content::Missing,
            Entry::Directory(_) => Content::Directory,
            Entry::FileMetadata { .. } => Content::FileMetadata,
            Entry::File { bytes, sha256 } => {
                files.push(bytes.as_slice());
                Content::File {
                    bytes: bytes.len(),
                    sha256: sha256.clone(),
                }
            }
            Entry::Symlink { target, sha256 } => Content::Symlink {
                target: target.clone(),
                sha256: sha256.clone(),
            },
        };
        inputs.push(Input {
            path: path.clone(),
            content,
        });
    }
    let header = Header {
        schema_version: SCHEMA.into(),
        graph_hash: graph.report.input_hash.clone(),
        entrypoint: graph.report.entrypoint.clone(),
        options: graph.report.options.clone(),
        inputs,
    };
    Ok((header, files))
}

fn parse_frame(bytes: &[u8]) -> Result<(Header, &[u8])> {
    if bytes.len() > MAX_CAPSULE_BYTES {
        return Err(limit());
    }
    if bytes.len() < PREFIX_BYTES || &bytes[..8] != MAGIC {
        return Err(invalid("invalid capsule framing"));
    }
    let length = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| invalid("invalid header length"))?,
    ) as usize;
    if length > MAX_HEADER_BYTES {
        return Err(limit());
    }
    let end = PREFIX_BYTES.checked_add(length).ok_or_else(limit)?;
    let metadata = bytes
        .get(PREFIX_BYTES..end)
        .ok_or_else(|| invalid("truncated capsule header"))?;
    let header: Header =
        serde_json::from_slice(metadata).map_err(|_| invalid("invalid capsule header JSON"))?;
    // One canonical representation prevents duplicate fields, ignored extensions
    // and alternate spellings from becoming unreviewed wire-format variants.
    let canonical = serde_json::to_vec(&header).map_err(|_| invalid("invalid capsule header"))?;
    if canonical != metadata {
        return Err(invalid("noncanonical capsule header"));
    }
    if header.schema_version != SCHEMA || !valid_hash(&header.graph_hash) {
        return Err(invalid("unsupported capsule schema or graph hash"));
    }
    Ok((header, &bytes[end..]))
}

fn recorded_resolver(header: &Header, payload: &[u8]) -> Result<Resolver> {
    if header.inputs.is_empty() || header.inputs.len() > MAX_PROBES || payload.len() > MAX_CAPTURE {
        return Err(limit());
    }
    validate_entrypoint(&header.entrypoint)?;
    let mut canonical_options = header.options.clone();
    canonical_options.canonicalize_conditions()?;
    if canonical_options != header.options {
        return Err(invalid("capsule conditions are not canonical"));
    }
    let conditions = canonical_options.conditions.unwrap_or_default();
    let mut entries = BTreeMap::<String, Rc<Entry>>::new();
    let mut previous: Option<&str> = None;
    let mut offset = 0_usize;
    let mut captured = 0_usize;
    for input in &header.inputs {
        if previous.is_some_and(|p| p >= input.path.as_str()) {
            return Err(invalid("capsule observations must be unique and sorted"));
        }
        previous = Some(&input.path);
        if input.path.is_empty() {
            if !matches!(input.content, Content::Directory) {
                return Err(invalid("capsule root must be a directory"));
            }
        } else {
            validate_path(&input.path)?;
            if !entries.get(parent(&input.path)).is_some_and(|e| e.is_dir()) {
                return Err(invalid(
                    "observation has no captured physical parent directory",
                ));
            }
        }
        let entry = match &input.content {
            Content::Missing => Entry::Missing,
            Content::Directory => Entry::Directory(None),
            Content::FileMetadata => Entry::FileMetadata { version: None },
            Content::File { bytes, sha256 } => {
                let cap = if input.path.rsplit('/').next() == Some("package.json") {
                    super::super::super::package_targets::MAX_MANIFEST_BYTES
                } else {
                    MAX_FILE
                };
                if *bytes > cap {
                    return Err(limit());
                }
                let end = offset.checked_add(*bytes).ok_or_else(limit)?;
                let source = payload
                    .get(offset..end)
                    .ok_or_else(|| invalid("truncated capsule payload"))?;
                if !valid_digest(sha256) || hex::encode(Sha256::digest(source)) != *sha256 {
                    return Err(invalid("captured file digest mismatch"));
                }
                offset = end;
                captured = captured.checked_add(source.len()).ok_or_else(limit)?;
                if captured > MAX_CAPTURE {
                    return Err(limit());
                }
                Entry::File {
                    bytes: source.to_vec(),
                    sha256: sha256.clone(),
                }
            }
            Content::Symlink { target, sha256 } => {
                if header.options.symlink_policy != super::SymlinkPolicy::Contained {
                    return Err(invalid("symlink observation violates the captured policy"));
                }
                validate_link_target(target)?;
                if !valid_digest(sha256)
                    || hex::encode(Sha256::digest(target.as_bytes())) != *sha256
                {
                    return Err(invalid("captured link digest mismatch"));
                }
                captured = captured.checked_add(target.len()).ok_or_else(limit)?;
                if captured > MAX_CAPTURE {
                    return Err(limit());
                }
                Entry::Symlink {
                    target: target.clone(),
                    sha256: sha256.clone(),
                }
            }
        };
        entries.insert(input.path.clone(), Rc::new(entry));
    }
    if !entries.get("").is_some_and(|e| e.is_dir()) || offset != payload.len() {
        return Err(invalid("missing capsule root or unclaimed payload bytes"));
    }
    Ok(Resolver {
        entries,
        manifests: BTreeMap::new(),
        scopes: BTreeMap::new(),
        packages: super::super::PackageCache::default(),
        captured,
        conditions,
        node_defaults: false,
        mappings: Vec::new(),
        symlink_policy: header.options.symlink_policy,
        sealed: true,
        observed: BTreeSet::new(),
        url_lookup: false,
    })
}

/// Verify an independently obtained capsule pin, then rerun the actual graph
/// builder entirely against its recorded inputs. No project path is accepted;
/// no directories/files/links are created, opened or extracted during replay.
/// An unrecorded probe is fatal, never invented as a missing file or read from
/// the current machine. Incomplete analysis is reproduced, not upgraded.
pub fn replay(bytes: &[u8], expected_capsule_hash: &str) -> Result<CapturedModuleGraph> {
    if !valid_hash(expected_capsule_hash) {
        return Err(error(
            "ERR_MODULE_CAPSULE_PIN_INVALID",
            "expected capsule hash must be sha256: plus 64 lowercase hexadecimal digits",
        ));
    }
    if bytes.len() > MAX_CAPSULE_BYTES {
        return Err(limit());
    }
    if digest(bytes) != expected_capsule_hash {
        return Err(error(
            "ERR_MODULE_CAPSULE_PIN_MISMATCH",
            "capsule bytes do not match the independently supplied pin",
        ));
    }
    let (header, payload) = parse_frame(bytes)?;
    let resolver = recorded_resolver(&header, payload)?;
    let graph = build(resolver, &header.entrypoint, header.options)?;
    if graph.report.input_hash != header.graph_hash
        || graph.report.probes.len() != graph.inputs.len()
    {
        return Err(error(
            "ERR_MODULE_CAPSULE_REPLAY_MISMATCH",
            "recomputed analysis differs from the captured graph or leaves unused observations",
        ));
    }
    Ok(graph)
}

#[cfg(any(feature = "engine", test))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResolutionError {
    code: String,
    detail: String,
}

#[cfg(any(feature = "engine", test))]
fn static_resolution_error_code(code: &str) -> Option<&'static str> {
    match code {
        "ERR_RUNTIME_MODULE_REQUIRED" => Some("ERR_RUNTIME_MODULE_REQUIRED"),
        "ERR_MODULE_RESOLVED_FILENAME_REQUIRED" => Some("ERR_MODULE_RESOLVED_FILENAME_REQUIRED"),
        "MODULE_NOT_FOUND" => Some("MODULE_NOT_FOUND"),
        "ERR_MODULE_NOT_FOUND" => Some("ERR_MODULE_NOT_FOUND"),
        "ERR_PACKAGE_PATH_NOT_EXPORTED" => Some("ERR_PACKAGE_PATH_NOT_EXPORTED"),
        "ERR_PACKAGE_IMPORT_NOT_DEFINED" => Some("ERR_PACKAGE_IMPORT_NOT_DEFINED"),
        "ERR_INVALID_PACKAGE_TARGET" => Some("ERR_INVALID_PACKAGE_TARGET"),
        "ERR_INVALID_PACKAGE_CONFIG" => Some("ERR_INVALID_PACKAGE_CONFIG"),
        "ERR_INVALID_MODULE_SPECIFIER" => Some("ERR_INVALID_MODULE_SPECIFIER"),
        "ERR_INVALID_URL" => Some("ERR_INVALID_URL"),
        "ERR_UNSUPPORTED_DIR_IMPORT" => Some("ERR_UNSUPPORTED_DIR_IMPORT"),
        "ERR_UNSUPPORTED_ESM_URL_SCHEME" => Some("ERR_UNSUPPORTED_ESM_URL_SCHEME"),
        _ => None,
    }
}

#[cfg(any(feature = "engine", test))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSourceEdge {
    importer: ModuleId,
    site: SourceSite,
    kind: LoadKind,
    deferred_or_conditional: bool,
    specifier: Option<String>,
    #[serde(default)]
    dirname_request: bool,
    #[serde(default)]
    normalized_dirname_request: bool,
    #[serde(default)]
    resolved_filename_request: Option<SourceSite>,
    #[serde(default)]
    resolved_filename_binding: Option<SourceSite>,
    #[serde(default)]
    commonjs_search: Option<CommonJsSearch>,
    #[serde(default)]
    import_attributes: ImportAttributes,
    conditions: Vec<String>,
    state: EdgeState,
    target: Option<ModuleId>,
    #[serde(default)]
    resolved_url: Option<ResolutionUrl>,
    error: Option<WireResolutionError>,
    mappings: Vec<Mapping>,
}

/// Bounded parent-to-worker snapshot of an already-captured frozen source graph.
/// Small capsules travel inline. For a larger capsule only its size and digest
/// accompany the report. The live reads already required of the worker supply
/// the bytes for reconstituting that commitment.
///
/// The worker never trusts this snapshot blindly: [`Self::verify_live_and_reconstruct`]
/// validates the capsule digest, canonical header, every file's SHA-256 against
/// payload bytes, recomputes `SourceGraphReport.input_hash`, and re-probes every
/// single recorded filesystem observation against the live project directory
/// under `O_NOFOLLOW | O_DIRECTORY`. Any mismatch falls back to full live
/// `source_graph::capture`.
#[cfg(any(feature = "engine", test))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmittedSourceGraphWire {
    capsule_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capsule_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reprobe_capsule_bytes: Option<usize>,
    schema_version: String,
    scope: String,
    entrypoint: String,
    resolved_entrypoint: ModuleId,
    options: GraphOptions,
    modules: Vec<SourceModule>,
    #[serde(default)]
    resolution_targets: Vec<ResolutionTarget>,
    edges: Vec<WireSourceEdge>,
    probes: Vec<Probe>,
    input_hash: String,
    fully_resolved: bool,
    runtime_completeness: bool,
    type_resolution_performed: bool,
    execution_performed: bool,
    release_certification: bool,
}

#[cfg(any(feature = "engine", test))]
impl AdmittedSourceGraphWire {
    pub(crate) fn from_graph_and_capsule(
        graph: CapturedModuleGraph,
        encoded: &EncodedCapsule,
    ) -> Option<Self> {
        use base64::Engine as _;

        let report = graph.report;
        if !report.diagnostics.is_empty()
            || report.probes.len() > MAX_PROBES
            || report.edges.len() > 1024
            || report.modules.len() > 256
            || encoded.bytes().len() > MAX_CAPSULE_BYTES
        {
            return None;
        }
        let mut edges = Vec::with_capacity(report.edges.len());
        for edge in report.edges {
            let wire_error = match edge.error {
                Some(err) => {
                    static_resolution_error_code(err.code)?;
                    Some(WireResolutionError {
                        code: err.code.to_owned(),
                        detail: err.detail,
                    })
                }
                None => None,
            };
            edges.push(WireSourceEdge {
                importer: edge.importer,
                site: edge.site,
                kind: edge.kind,
                deferred_or_conditional: edge.deferred_or_conditional,
                specifier: edge.specifier,
                dirname_request: edge.dirname_request,
                normalized_dirname_request: edge.normalized_dirname_request,
                resolved_filename_request: edge.resolved_filename_request,
                resolved_filename_binding: edge.resolved_filename_binding,
                commonjs_search: edge.commonjs_search,
                import_attributes: edge.import_attributes,
                conditions: edge.conditions,
                state: edge.state,
                target: edge.target,
                resolved_url: edge.resolved_url,
                error: wire_error,
                mappings: edge.mappings,
            });
        }
        let inline = !Self::prefer_live_inputs(encoded.bytes().len(), &report.modules);
        Some(Self {
            capsule_digest: encoded.digest().to_owned(),
            capsule_base64: inline
                .then(|| base64::engine::general_purpose::STANDARD.encode(encoded.bytes())),
            reprobe_capsule_bytes: (!inline).then_some(encoded.bytes().len()),
            schema_version: report.schema_version,
            scope: report.scope,
            entrypoint: report.entrypoint,
            resolved_entrypoint: report.resolved_entrypoint,
            options: report.options,
            modules: report.modules,
            resolution_targets: report.resolution_targets,
            edges,
            probes: report.probes,
            input_hash: report.input_hash,
            fully_resolved: report.fully_resolved,
            runtime_completeness: report.runtime_completeness,
            type_resolution_performed: report.type_resolution_performed,
            execution_performed: report.execution_performed,
            release_certification: report.release_certification,
        })
    }

    pub(crate) fn input_hash(&self) -> &str {
        &self.input_hash
    }

    /// Small modules together can require a substantial scan. Reuse the
    /// signed report and re-read their bytes instead of sending a second,
    /// base64-encoded copy of the retained capsule through the socket.
    fn prefer_live_inputs(bytes: usize, modules: &[SourceModule]) -> bool {
        const MIN_ANALYZED_BYTES: usize = 8 * 1024;
        bytes > MAX_ADMITTED_WIRE_CAPSULE_BYTES
            || analyzed_programs(modules)
                .map(|module| module.content_bytes)
                .fold(0, usize::saturating_add)
                >= MIN_ANALYZED_BYTES
    }

    /// Only a report without an inline capsule can leave the authenticated
    /// worker channel as a reusable supervisor hint. In particular, never
    /// duplicate captured source or manifest bytes in an advisory cache.
    pub(crate) fn is_probe_only(&self) -> bool {
        self.capsule_base64.is_none()
            && self.reprobe_capsule_bytes.is_some_and(|bytes| {
                (PREFIX_BYTES..=MAX_CAPSULE_BYTES).contains(&bytes)
                    && Self::prefer_live_inputs(bytes, &self.modules)
            })
    }

    pub(crate) fn entrypoint(&self) -> &str {
        &self.entrypoint
    }

    fn inline_inputs(
        capsule_base64: &str,
        capsule_digest: &str,
        report: &SourceGraphReport,
    ) -> Option<Resolver> {
        use base64::Engine as _;

        let max_b64_len = MAX_ADMITTED_WIRE_CAPSULE_BYTES
            .div_ceil(3)
            .saturating_mul(4);
        if capsule_base64.len() > max_b64_len {
            return None;
        }
        let capsule_bytes = base64::engine::general_purpose::STANDARD
            .decode(capsule_base64)
            .ok()?;
        if capsule_bytes.len() > MAX_ADMITTED_WIRE_CAPSULE_BYTES
            || digest(&capsule_bytes) != capsule_digest
        {
            return None;
        }
        let (header, payload) = parse_frame(&capsule_bytes).ok()?;
        if header.entrypoint != report.entrypoint
            || header.options != report.options
            || header.graph_hash != report.input_hash
            || header.inputs.len() != report.probes.len()
        {
            return None;
        }
        recorded_resolver(&header, payload).ok()
    }

    // Called only after authenticating the report against the supervisor's
    // independent pin. The resolver enforces path, file, link and total byte
    // bounds while opening every component relative to its pinned parent.
    fn reprobe_inputs(project: &Path, report: &SourceGraphReport) -> Option<Resolver> {
        let mut live = Resolver::new(
            project,
            report.options.conditions.as_deref().unwrap_or_default(),
            report.options.symlink_policy,
        )
        .ok()?;
        for probe in &report.probes {
            if probe.path == "." {
                continue;
            }
            if !live
                .entries
                .get(parent(&probe.path))
                .is_some_and(|entry| entry.is_dir())
            {
                return None;
            }
            // Metadata-only targets must never turn into executable source.
            live.probe_physical(&probe.path, probe.kind == ProbeKind::File, None)
                .ok()?;
        }
        // Seal before selecting an entry. No late path may be opened, even
        // if a manifest changes its package selection during handoff.
        for entry in live.entries.values_mut() {
            if entry.is_dir() {
                *entry = Rc::new(Entry::Directory(None));
            } else if matches!(entry.as_ref(), Entry::FileMetadata { .. }) {
                *entry = Rc::new(Entry::FileMetadata { version: None });
            }
        }
        live.sealed = true;
        Some(live)
    }

    pub(crate) fn verify_live_and_reconstruct(
        self,
        project: &Path,
        entrypoint: &str,
        expected_options: &GraphOptions,
        expected_graph_hash: Option<&str>,
    ) -> Option<CapturedModuleGraph> {
        self.reconstruct(
            project,
            entrypoint,
            expected_options,
            expected_graph_hash,
            false,
        )
    }

    /// Only the supervisor needs the complete forensic frame. Require a
    /// source-free report and a pin just authenticated by the hint reader.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_live_for_retention(
        self,
        project: &Path,
        entrypoint: &str,
        expected_options: &GraphOptions,
        authenticated_pin: &str,
    ) -> Option<CapturedModuleGraph> {
        if !self.is_probe_only() {
            return None;
        }
        self.reconstruct(
            project,
            entrypoint,
            expected_options,
            Some(authenticated_pin),
            true,
        )
    }

    fn reconstruct(
        self,
        project: &Path,
        entrypoint: &str,
        expected_options: &GraphOptions,
        expected_graph_hash: Option<&str>,
        retain_frame: bool,
    ) -> Option<CapturedModuleGraph> {
        if !valid_hash(&self.capsule_digest) || !valid_hash(&self.input_hash) {
            return None;
        }
        if self.schema_version != super::REPORT_SCHEMA_VERSION
            || self.scope != super::REPORT_SCOPE
            || self.runtime_completeness
            || self.type_resolution_performed
            || self.execution_performed
            || self.release_certification
            || self.probes.is_empty()
            || self.probes.len() > MAX_PROBES
            || self.edges.len() > 1024
            || self.modules.len() > 256
        {
            return None;
        }
        if expected_graph_hash.is_some_and(|pin| pin != self.input_hash) {
            return None;
        }
        if self.reprobe_capsule_bytes.is_some()
            && (!self.is_probe_only() || expected_graph_hash.is_none())
        {
            return None;
        }
        validate_entrypoint(entrypoint).ok()?;
        let mut canonical_options = expected_options.clone();
        canonical_options.canonicalize_conditions().ok()?;
        if self.entrypoint != entrypoint || self.options != canonical_options {
            return None;
        }
        let mut edges = Vec::with_capacity(self.edges.len());
        for edge in self.edges {
            let error = match edge.error {
                Some(err) => Some(ResolutionError {
                    code: static_resolution_error_code(&err.code)?,
                    detail: err.detail,
                }),
                None => None,
            };
            edges.push(SourceEdge {
                importer: edge.importer,
                site: edge.site,
                kind: edge.kind,
                deferred_or_conditional: edge.deferred_or_conditional,
                specifier: edge.specifier,
                dirname_request: edge.dirname_request,
                normalized_dirname_request: edge.normalized_dirname_request,
                resolved_filename_request: edge.resolved_filename_request,
                resolved_filename_binding: edge.resolved_filename_binding,
                commonjs_search: edge.commonjs_search,
                import_attributes: edge.import_attributes,
                conditions: edge.conditions,
                state: edge.state,
                target: edge.target,
                resolved_url: edge.resolved_url,
                error,
                mappings: edge.mappings,
            });
        }
        let mut report = SourceGraphReport {
            schema_version: self.schema_version,
            scope: self.scope,
            entrypoint: self.entrypoint,
            resolved_entrypoint: self.resolved_entrypoint,
            options: self.options,
            modules: self.modules,
            resolution_targets: self.resolution_targets,
            edges,
            diagnostics: Vec::new(),
            probes: self.probes,
            input_hash: String::new(),
            fully_resolved: self.fully_resolved,
            runtime_completeness: self.runtime_completeness,
            type_resolution_performed: self.type_resolution_performed,
            execution_performed: self.execution_performed,
            release_certification: self.release_certification,
        };
        let recomputed_hash = compute_input_hash(&report).ok()?;
        if recomputed_hash != self.input_hash {
            return None;
        }
        report.input_hash = recomputed_hash;

        let mut recorded = match (self.capsule_base64, self.reprobe_capsule_bytes) {
            (Some(payload), None) => Self::inline_inputs(&payload, &self.capsule_digest, &report)?,
            (None, Some(_)) => Self::reprobe_inputs(project, &report)?,
            _ => return None,
        };
        let (selected, _, directory_operand) =
            super::select_entrypoint(&mut recorded, entrypoint).ok()?;
        if selected != report.resolved_entrypoint.path
            || !report.resolved_entrypoint.url_suffix.is_empty()
        {
            return None;
        }
        recorded.sealed = false;
        if recorded.probes() != report.probes {
            return None;
        }

        // Bind every module and resolution target in `report` directly to its
        // SHA-256-verified capsule payload entry.
        let mut sources = BTreeMap::new();
        for module in &report.modules {
            let entry = recorded.entries.get(&module.id.path)?;
            let Entry::File { bytes, sha256 } = entry.as_ref() else {
                return None;
            };
            if bytes.len() != module.content_bytes || sha256 != &module.content_sha256 {
                return None;
            }
            if sources
                .insert(module.id.clone(), Rc::clone(entry))
                .is_some()
            {
                return None;
            }
        }
        if !sources.contains_key(&report.resolved_entrypoint) {
            return None;
        }
        for target in &report.resolution_targets {
            let entry = recorded.entries.get(&target.id.path)?;
            let Entry::File { bytes, sha256 } = entry.as_ref() else {
                return None;
            };
            if bytes.len() != target.content_bytes || sha256 != &target.content_sha256 {
                return None;
            }
        }

        let graph = CapturedModuleGraph {
            report,
            directory_operand,
            sources,
            inputs: recorded.entries,
            #[cfg(unix)]
            retention_capsule: None,
        };
        if let Some(size) = self.reprobe_capsule_bytes {
            if retain_frame {
                let encoded = encode(&graph).ok()?;
                if encoded.bytes().len() != size || encoded.digest() != self.capsule_digest {
                    return None;
                }
                #[cfg(unix)]
                return Some(CapturedModuleGraph {
                    retention_capsule: Some(encoded),
                    ..graph
                });
            }
            // These are the worker's own live observations, already checked
            // against every probe. Stream the exact retained FNSGCAP1 frame
            // into its digest without a second copy of the source payload.
            let (header, files) = capsule_parts(&graph).ok()?;
            let prefix = frame(&header, &[]).ok()?;
            if prefix.len().checked_add(payload_length(&files).ok()?)? != size
                || digest_parts(size, &prefix, &files) != self.capsule_digest
            {
                return None;
            }
            return Some(graph);
        }

        // Re-verify every single inline capsule probe against the live
        // project directory under `O_NOFOLLOW | O_DIRECTORY` and the exact
        // `symlink_policy`. Because `build()` is a pure deterministic function
        // of these inputs, exact live-disk agreement proves live `capture()`
        // would produce the identical graph.
        let mut live = Resolver::new(project, &[], canonical_options.symlink_policy).ok()?;
        let mut scratch = Vec::new();
        for (path, expected) in &graph.inputs {
            if path.is_empty() {
                if !expected.is_dir() {
                    return None;
                }
                continue;
            }
            let read_bytes = !matches!(expected.as_ref(), Entry::FileMetadata { .. });
            let observed = live
                .probe_physical(path, read_bytes, Some((expected, &mut scratch)))
                .ok()?;
            let matched = match (expected.as_ref(), observed.as_ref()) {
                (Entry::Missing, Entry::Missing)
                | (Entry::Directory(_), Entry::Directory(_))
                | (Entry::FileMetadata { .. }, Entry::FileMetadata { .. }) => true,
                // Only an exact live byte and digest match shares this allocation.
                (Entry::File { .. }, Entry::File { .. }) => Rc::ptr_eq(expected, &observed),
                (
                    Entry::Symlink {
                        target: expected_target,
                        sha256: expected_sha,
                    },
                    Entry::Symlink {
                        target: live_target,
                        sha256: live_sha,
                    },
                ) => expected_sha == live_sha && expected_target == live_target,
                _ => false,
            };
            if !matched {
                return None;
            }
        }
        if live.probes() != graph.report.probes {
            return None;
        }
        Some(graph)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EdgeState, ModuleId, capture};
    use super::*;
    use std::path::Path;

    fn put(root: &Path, path: &str, bytes: impl AsRef<[u8]>) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn simple(root: &Path) -> CapturedModuleGraph {
        put(root, "app.mjs", "export * from './dep.mjs';");
        put(root, "dep.mjs", "import './app.mjs'; export const n=1;");
        capture(root, "app.mjs", GraphOptions::default()).unwrap()
    }

    fn modify(capsule: &EncodedCapsule, edit: impl FnOnce(&mut Header)) -> Vec<u8> {
        let (mut header, payload) = parse_frame(capsule.bytes()).unwrap();
        edit(&mut header);
        frame(&header, &[payload]).unwrap()
    }

    fn failure(bytes: &[u8]) -> String {
        replay(bytes, &digest(bytes))
            .err()
            .expect("must reject capsule")
            .code
            .into()
    }

    #[test]
    fn admitted_wire_rechecks_analyzed_code_at_the_inline_boundary() {
        let root = tempfile::tempdir().unwrap();
        let name = "capture.cjs";
        let options = GraphOptions::default();
        let program = include_bytes!("../../../../scripts/captures/capture_path.js");
        for size in [8191, 8192, 8193] {
            let mut source = program.to_vec();
            source.resize(size, b' ');
            put(root.path(), name, &source);
            let graph = capture(root.path(), name, options.clone()).unwrap();
            let capsule = encode(&graph).unwrap();
            let pin = graph.report().input_hash.clone();
            assert!(capsule.bytes().len() < MAX_ADMITTED_WIRE_CAPSULE_BYTES);
            let wire = AdmittedSourceGraphWire::from_graph_and_capsule(graph, &capsule).unwrap();
            assert_eq!(wire.capsule_base64.is_some(), size < 8192);
            assert_eq!(wire.is_probe_only(), size >= 8192);
            let verify = |wire: AdmittedSourceGraphWire| {
                wire.verify_live_and_reconstruct(root.path(), name, &options, Some(&pin))
            };
            let restored = verify(wire.clone()).unwrap();
            assert_eq!(encode(&restored).unwrap().bytes(), capsule.bytes());
            if size >= 8192 {
                assert!(
                    wire.clone()
                        .verify_live_and_reconstruct(root.path(), name, &options, None)
                        .is_none()
                );
                let mut wrong_size = wire.clone();
                wrong_size.reprobe_capsule_bytes = Some(capsule.bytes().len() + 1);
                assert!(verify(wrong_size).is_none());
            }
            // Same length, different bytes. Neither transport can authorize
            // the new file against the original pin.
            source[size - 1] = b'\n';
            put(root.path(), name, source);
            assert!(verify(wire).is_none());
        }
    }

    #[test]
    fn capsule_frames_raw_files_in_probe_order_and_bounds_the_combined_size() {
        let root = tempfile::tempdir().unwrap();
        let app = b"import './z.mjs'; import './empty.mjs'; import './a.mjs';";
        let large = format!("/*{}*/", "x".repeat(256 * 1024));
        put(root.path(), "z.mjs", "export const z = 1;");
        put(root.path(), "empty.mjs", "");
        put(root.path(), "app.mjs", app);
        put(root.path(), "a.mjs", &large);
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let encoded = encode(&graph).unwrap();
        let (header, payload) = parse_frame(encoded.bytes()).unwrap();
        // The v1 payload follows physical path order, independent of discovery
        // order. Empty files have a header entry but contribute no padding.
        let expected = [large.as_bytes(), app, b"export const z = 1;"].concat();
        assert_eq!(payload, expected);
        let metadata = serde_json::to_vec(&header).unwrap();
        let mut legacy = b"FNSGCAP1".to_vec();
        legacy.extend_from_slice(&u32::try_from(metadata.len()).unwrap().to_le_bytes());
        legacy.extend_from_slice(&metadata);
        legacy.extend_from_slice(&expected);
        assert_eq!(encoded.bytes(), legacy);
        assert_eq!(encoded.digest(), digest(&legacy));
        let restored = replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(restored.report(), graph.report());
        let wire = AdmittedSourceGraphWire::from_graph_and_capsule(graph, &encoded).unwrap();
        assert!(wire.capsule_base64.is_none());
        assert_eq!(wire.reprobe_capsule_bytes, Some(legacy.len()));
        let serialized = serde_json::to_vec(&wire).unwrap();
        assert!(serialized.len() < MAX_ADMITTED_WIRE_CAPSULE_BYTES);
        let decoded: AdmittedSourceGraphWire = serde_json::from_slice(&serialized).unwrap();
        let options = GraphOptions::default();
        let pin = Some(restored.report().input_hash.as_str());
        let verify = |wire: AdmittedSourceGraphWire| {
            #[cfg(target_os = "linux")]
            let supervisor = wire.clone().verify_live_for_retention(
                root.path(),
                "app.mjs",
                &options,
                &restored.report().input_hash,
            );
            let worker = wire.verify_live_and_reconstruct(root.path(), "app.mjs", &options, pin);
            #[cfg(target_os = "linux")]
            {
                assert_eq!(supervisor.is_some(), worker.is_some());
                if let Some(mut graph) = supervisor {
                    let buffer = graph.retention_capsule.as_ref().unwrap().bytes().as_ptr();
                    let retained = take_or_encode_for_retention(&mut graph).unwrap();
                    assert_eq!(retained.bytes().as_ptr(), buffer);
                    assert_eq!(retained.bytes(), legacy);
                    assert_eq!(retained.digest(), digest(&legacy));
                    assert!(graph.retention_capsule.is_none());
                    let sealed_again = take_or_encode_for_retention(&mut graph).unwrap();
                    assert_eq!(sealed_again.bytes(), legacy);
                    assert_ne!(sealed_again.bytes().as_ptr(), retained.bytes().as_ptr());
                }
            }
            worker
        };
        let verified = verify(decoded).expect("live inputs reproduce the complete large capsule");
        #[cfg(unix)]
        assert!(verified.retention_capsule.is_none());
        assert_eq!(verified.report(), restored.report());
        assert_eq!(encode(&verified).unwrap().bytes(), legacy);
        assert!(
            wire.clone()
                .verify_live_and_reconstruct(root.path(), "app.mjs", &options, None)
                .is_none()
        );
        let mut modified = wire.clone();
        modified.capsule_digest = digest(&legacy[..legacy.len() - 1]);
        assert!(verify(modified).is_none());
        for size in [
            None,
            Some(MAX_ADMITTED_WIRE_CAPSULE_BYTES),
            Some(legacy.len() - 1),
            Some(usize::MAX),
        ] {
            let mut modified = wire.clone();
            modified.reprobe_capsule_bytes = size;
            assert!(verify(modified).is_none());
        }
        // Never admit the oversized bytes inline, even with a correct digest,
        // or interpret a mixed message as a request for fresh reads.
        use base64::Engine as _;
        let mut mixed = wire;
        mixed.capsule_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&legacy));
        assert!(verify(mixed.clone()).is_none());
        mixed.reprobe_capsule_bytes = None;
        assert!(verify(mixed).is_none());

        let chunk = vec![0_u8; 64 * 1024];
        let mut files = vec![chunk.as_slice(); MAX_CAPTURE / chunk.len()];
        files.push(b"x");
        assert_eq!(
            frame(&header, &files).unwrap_err().code,
            "ERR_MODULE_CAPSULE_LIMIT"
        );
    }

    #[test]
    fn admitted_wire_reprobes_large_packages_links_and_metadata_without_expanding_access() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path();
        put(project, "tool/package.json", r#"{"main":"./run.mjs"}"#);
        put(
            project,
            "tool/run.mjs",
            "import 'linked'; import.meta.resolve('./data.json');",
        );
        put(project, "tool/data.json", "old contents are not consumed");
        put(project, "lib/package.json", r#"{"exports":"./entry.mjs"}"#);
        let source = format!(
            "/*{}*/ export const n = 1;",
            "x".repeat(MAX_ADMITTED_WIRE_CAPSULE_BYTES)
        );
        put(project, "lib/entry.mjs", &source);
        std::fs::create_dir(project.join("node_modules")).unwrap();
        std::os::unix::fs::symlink("../lib", project.join("node_modules/linked")).unwrap();
        let options = GraphOptions {
            symlink_policy: super::super::SymlinkPolicy::Contained,
            ..GraphOptions::default()
        };
        let original = capture(project, "tool", options.clone()).unwrap();
        let encoded = encode(&original).unwrap();
        let report = original.report().clone();
        let wire = AdmittedSourceGraphWire::from_graph_and_capsule(original, &encoded).unwrap();
        assert!(wire.capsule_base64.is_none());
        let verify = || {
            wire.clone().verify_live_and_reconstruct(
                project,
                "tool",
                &options,
                Some(&report.input_hash),
            )
        };
        put(
            project,
            "tool/data.json",
            "a metadata-only target can change contents",
        );
        let restored = verify().unwrap();
        assert_eq!(restored.admitted_entrypoint(), "tool/run.mjs");
        assert_eq!(restored.report(), &report);
        assert_eq!(encode(&restored).unwrap().bytes(), encoded.bytes());
        assert!(matches!(
            restored.inputs["tool/data.json"].as_ref(),
            Entry::FileMetadata { version: None }
        ));
        assert!(
            restored
                .inputs
                .values()
                .all(|e| !matches!(e.as_ref(), Entry::Directory(Some(_))))
        );
        put(project, "lib/entry.mjs", source.replace("= 1", "= 2"));
        assert!(
            verify().is_none(),
            "equal-length transitive source replacement"
        );
        put(project, "lib/entry.mjs", &source);
        assert!(verify().is_some());
        put(project, "lib/package.json", r#"{"exports":"./other.mjs"}"#);
        assert!(verify().is_none(), "package selection changed");
        put(project, "lib/package.json", r#"{"exports":"./entry.mjs"}"#);
        assert!(verify().is_some());
        put(project, "tool.js", "throw 'newly selected sibling';");
        assert!(verify().is_none(), "a negative probe became a file");
    }

    #[test]
    fn admitted_wire_moves_module_and_edge_storage_through_reconstruction() {
        let root = tempfile::tempdir().unwrap();
        let graph = simple(root.path());
        let encoded = encode(&graph).unwrap();
        let pin = graph.report().input_hash.clone();
        let modules = graph.report().modules.as_ptr();
        let probes = graph.report().probes.as_ptr();
        let specifier = graph.report().edges[0].specifier.as_ref().unwrap().as_ptr();
        let wire = AdmittedSourceGraphWire::from_graph_and_capsule(graph, &encoded).unwrap();
        assert_eq!(wire.modules.as_ptr(), modules);
        assert_eq!(wire.probes.as_ptr(), probes);
        assert_eq!(
            wire.edges[0].specifier.as_ref().unwrap().as_ptr(),
            specifier
        );
        let restored = wire
            .verify_live_and_reconstruct(
                root.path(),
                "app.mjs",
                &GraphOptions::default(),
                Some(&pin),
            )
            .unwrap();
        assert_eq!(restored.report().modules.as_ptr(), modules);
        assert_eq!(restored.report().probes.as_ptr(), probes);
        assert_eq!(
            restored.report().edges[0]
                .specifier
                .as_ref()
                .unwrap()
                .as_ptr(),
            specifier
        );
        assert_eq!(encode(&restored).unwrap().bytes(), encoded.bytes());
    }

    #[test]
    fn directory_entry_wire_and_capsule_require_the_sealed_selection_inputs() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "nested/package.json", r#"{"main":"./lib"}"#);
        put(root.path(), "nested/lib/index.js", "module.exports=42;");
        let options = GraphOptions::default();
        let graph = capture(root.path(), "nested", options.clone()).unwrap();
        let encoded = encode(&graph).unwrap();
        let expected = graph.report().clone();
        let pin = &expected.input_hash;
        let wire = AdmittedSourceGraphWire::from_graph_and_capsule(graph, &encoded).unwrap();
        let restored = wire
            .clone()
            .verify_live_and_reconstruct(root.path(), "nested", &options, Some(pin))
            .unwrap();
        assert_eq!(restored.admitted_entrypoint(), "nested/lib/index.js");
        assert_eq!(restored.report(), &expected);

        for path in ["nested.js", "nested/lib.js"] {
            let missing = modify(&encoded, |header| {
                header.inputs.retain(|input| input.path != path);
            });
            assert_eq!(
                failure(&missing),
                "ERR_MODULE_CAPSULE_INPUT_MISSING",
                "{path}"
            );
        }
        put(root.path(), "nested.js", "module.exports=7;");
        assert!(
            wire.verify_live_and_reconstruct(root.path(), "nested", &options, Some(pin))
                .is_none()
        );
        assert_eq!(
            replay(encoded.bytes(), encoded.digest())
                .unwrap()
                .admitted_entrypoint(),
            "nested/lib/index.js"
        );
    }

    #[test]
    fn import_meta_resolve_capsule_retains_stat_and_negative_observations() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "asset.node", b"\xff\0opaque bytes");
        std::fs::create_dir(root.path().join("nested")).unwrap();
        put(
            root.path(),
            "app.mjs",
            "import.meta.resolve('./asset.node'); import.meta.resolve('./nested/missing.css');",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        let (header, _) = parse_frame(capsule.bytes()).unwrap();
        assert!(
            header.inputs.iter().any(|input| input.path == "asset.node"
                && matches!(input.content, Content::FileMetadata))
        );
        put(root.path(), "asset.node", b"different unparsed data");
        put(root.path(), "nested/missing.css", "now exists");
        assert_eq!(
            replay(capsule.bytes(), capsule.digest()).unwrap().report(),
            graph.report()
        );
        let omitted = modify(&capsule, |header| {
            header
                .inputs
                .retain(|input| input.path != "nested/missing.css")
        });
        assert_eq!(failure(&omitted), "ERR_MODULE_CAPSULE_INPUT_MISSING");
        let relabelled = modify(&capsule, |header| {
            header
                .inputs
                .iter_mut()
                .find(|input| input.path == "asset.node")
                .unwrap()
                .content = Content::Missing;
        });
        assert_eq!(failure(&relabelled), "ERR_MODULE_CAPSULE_REPLAY_MISMATCH");
    }

    #[test]
    fn resolved_filename_wire_preserves_successful_and_refused_proofs() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = 42;");
        for (target, stored) in [
            ("./dep.cjs", false),
            ("./missing.cjs", false),
            ("node:path", false),
            ("./dep.cjs", true),
            ("./missing.cjs", true),
            ("node:path", true),
        ] {
            let source = if stored {
                format!("const file = require.resolve('{target}'); require(file);")
            } else {
                format!("require(require.resolve('{target}'));")
            };
            put(root.path(), "app.cjs", source);
            let options = GraphOptions::default();
            let graph = capture(root.path(), "app.cjs", options.clone()).unwrap();
            let encoded = encode(&graph).unwrap();
            let expected = graph.report().clone();
            let wire = AdmittedSourceGraphWire::from_graph_and_capsule(graph, &encoded)
                .expect("wire records both successful filenames and explicit capture refusals");
            let pin = expected.input_hash.as_str();
            let restored = wire
                .clone()
                .verify_live_and_reconstruct(root.path(), "app.cjs", &options, Some(pin))
                .expect("unchanged snapshot must retain filename provenance");
            assert_eq!(restored.report(), &expected);
            let derived = restored
                .report()
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            assert_eq!(derived.resolved_filename_binding.is_some(), stored);
            if target == "./dep.cjs" {
                assert_eq!(derived.state, EdgeState::Resolved);
                assert_eq!(derived.specifier.as_deref(), Some("./dep.cjs"));
            } else {
                assert_eq!(derived.state, EdgeState::NonLiteral);
                assert_eq!(
                    derived.error.as_ref().unwrap().code,
                    "ERR_MODULE_RESOLVED_FILENAME_REQUIRED"
                );
                assert!(derived.target.is_none());
                assert!(!restored.report().fully_resolved);
            }
            if stored {
                let mut tampered = wire.clone();
                tampered
                    .edges
                    .iter_mut()
                    .find_map(|edge| edge.resolved_filename_binding.as_mut())
                    .unwrap()
                    .column += 1;
                assert!(
                    tampered
                        .verify_live_and_reconstruct(root.path(), "app.cjs", &options, Some(pin))
                        .is_none()
                );
                let mut omitted = wire.clone();
                omitted
                    .edges
                    .iter_mut()
                    .find(|edge| edge.resolved_filename_binding.is_some())
                    .unwrap()
                    .resolved_filename_binding = None;
                assert!(
                    omitted
                        .verify_live_and_reconstruct(root.path(), "app.cjs", &options, Some(pin))
                        .is_none()
                );
            }
            let mut tampered = wire;
            tampered
                .edges
                .iter_mut()
                .find_map(|edge| edge.resolved_filename_request.as_mut())
                .unwrap()
                .column += 1;
            assert!(
                tampered
                    .verify_live_and_reconstruct(root.path(), "app.cjs", &options, Some(pin))
                    .is_none()
            );
        }
    }

    #[test]
    fn admitted_wire_snapshot_verifies_live_disk_and_rejects_mutations() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "node_modules/bench-pkg/package.json",
            r#"{"name":"bench-pkg","version":"1.0.0","main":"index.js"}"#,
        );
        put(
            root.path(),
            "node_modules/bench-pkg/index.js",
            "const h = require('./helper.js'); module.exports = h;",
        );
        put(
            root.path(),
            "node_modules/bench-pkg/helper.js",
            "module.exports = 42;",
        );
        put(
            root.path(),
            "app.js",
            "const path = require('node:path'); const p = require('bench-pkg'); console.log(path.sep, p);",
        );
        let options = GraphOptions::default();
        let captured = capture(root.path(), "app.js", options.clone()).unwrap();
        let encoded = encode(&captured).unwrap();
        let expected = replay(encoded.bytes(), encoded.digest()).unwrap();
        let pin = expected.report().input_hash.clone();
        let wire = AdmittedSourceGraphWire::from_graph_and_capsule(captured, &encoded)
            .expect("clean graph converts to wire snapshot");

        // Exact match on unchanged live disk reconstructs identical graph.
        let reconstructed = wire
            .clone()
            .verify_live_and_reconstruct(root.path(), "app.js", &options, Some(&pin))
            .expect("unchanged live project must verify");
        assert_eq!(reconstructed.report(), expected.report());
        for module in &expected.report().modules {
            assert_eq!(
                reconstructed.source_bytes(&module.id),
                expected.source_bytes(&module.id)
            );
        }

        // Wrong pin is refused.
        assert!(
            wire.clone()
                .verify_live_and_reconstruct(
                    root.path(),
                    "app.js",
                    &options,
                    Some(&format!("sha256:{}", "0".repeat(64))),
                )
                .is_none()
        );

        // Tampered wire field fails recomputed input_hash check.
        let mut tampered = wire.clone();
        tampered.fully_resolved = !tampered.fully_resolved;
        assert!(
            tampered
                .verify_live_and_reconstruct(root.path(), "app.js", &options, Some(&pin))
                .is_none()
        );

        // Same-size replacement, truncation and growth must all invalidate the
        // live reconstruction, including after scratch held a larger file.
        for replacement in ["module.exports = 99;", "", "module.exports = 420;"] {
            put(root.path(), "node_modules/bench-pkg/helper.js", replacement);
            assert!(
                wire.clone()
                    .verify_live_and_reconstruct(root.path(), "app.js", &options, Some(&pin))
                    .is_none(),
                "accepted changed transitive source {replacement:?}"
            );
        }

        // Restoring the file succeeds again, while introducing a file at a
        // previously negative probe (package.json at project root) is detected.
        put(
            root.path(),
            "node_modules/bench-pkg/helper.js",
            "module.exports = 42;",
        );
        assert!(
            wire.clone()
                .verify_live_and_reconstruct(root.path(), "app.js", &options, Some(&pin))
                .is_some()
        );
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        assert!(
            wire.verify_live_and_reconstruct(root.path(), "app.js", &options, Some(&pin))
                .is_none()
        );
    }

    #[test]
    fn import_meta_resolve_capsule_metadata_cannot_satisfy_source_delivery() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import.meta.resolve('./dep.mjs'); import './dep.mjs';",
        );
        put(root.path(), "dep.mjs", "export const value=1;");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        let (mut header, payload) = parse_frame(capsule.bytes()).unwrap();
        let mut offset = 0;
        let mut removed = None;
        for input in &mut header.inputs {
            if let Content::File { bytes, .. } = &input.content {
                let count = *bytes;
                if input.path == "dep.mjs" {
                    removed = Some((offset, count));
                    input.content = Content::FileMetadata;
                    break;
                }
                offset += count;
            }
        }
        let (offset, count) = removed.unwrap();
        let shortened = [&payload[..offset], &payload[offset + count..]].concat();
        let bytes = frame(&header, &[&shortened]).unwrap();
        assert_eq!(failure(&bytes), "ERR_MODULE_CAPSULE_INPUT_MISSING");
    }

    #[test]
    fn capsule_replays_identical_report_and_bytes_after_source_replacement() {
        let root = tempfile::tempdir().unwrap();
        let graph = simple(root.path());
        let capsule = encode(&graph).unwrap();
        put(root.path(), "app.mjs", "import 'different';");
        put(root.path(), "dep.mjs", "throw Error('different bytes');");
        let replayed = replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(graph.report(), replayed.report());
        for module in &graph.report().modules {
            assert_eq!(
                graph.source_bytes(&module.id),
                replayed.source_bytes(&module.id)
            );
        }
        let encoded_again = encode(&replayed).unwrap();
        assert_eq!(encoded_again.bytes(), capsule.bytes());
        assert_eq!(encoded_again.digest(), capsule.digest());
        assert!(
            replayed
                .inputs
                .values()
                .all(|e| !matches!(e.as_ref(), Entry::Directory(Some(_))))
        );
    }

    #[test]
    fn static_attributes_replay_from_raw_source_and_cannot_reuse_an_older_graph_pin() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './bridge.mjs'; import data from './data.json' with {type:'json'};",
        );
        put(
            root.path(),
            "bridge.mjs",
            "export {default} from './data.json' with {'type':'json'};",
        );
        put(root.path(), "data.json", "{\"answer\":42}");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(
            graph.report().schema_version,
            "franken-node/module-source-graph/v3"
        );
        let encoded = encode(&graph).unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './bridge.mjs'; import data from './data.json' with {type:'text'};",
        );
        put(root.path(), "data.json", "{\"answer\":99}");
        let restored = replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(restored.report(), graph.report());
        assert_eq!(
            restored
                .report()
                .edges
                .iter()
                .filter(
                    |edge| edge.import_attributes.get("type").map(String::as_str) == Some("json")
                )
                .count(),
            2
        );
        let changed = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert_ne!(changed.report().input_hash, graph.report().input_hash);
        assert!(
            changed.report().edges.iter().any(|edge| edge
                .import_attributes
                .get("type")
                .map(String::as_str)
                == Some("text"))
        );
        let forged = modify(&encode(&changed).unwrap(), |header| {
            header.graph_hash = graph.report().input_hash.clone()
        });
        assert_eq!(failure(&forged), "ERR_MODULE_CAPSULE_REPLAY_MISMATCH");
        put(
            root.path(),
            "app.mjs",
            r#"import './data.json' with {type:'json','t\u0079pe':'json'};"#,
        );
        let duplicate = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(!duplicate.report().fully_resolved);
        let encoded = encode(&duplicate).unwrap();
        let replayed = replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), duplicate.report());
        assert!(
            replayed
                .report()
                .diagnostics
                .iter()
                .any(|notice| notice.code == "INVALID_IMPORT_ATTRIBUTES")
        );
    }

    #[test]
    fn incomplete_graph_preserves_missing_builtin_computed_and_parse_failures() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import 'node:fs'; import './missing.mjs'; import './broken.mjs'; import(choice);",
        );
        put(root.path(), "broken.mjs", "export const = ;");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        put(root.path(), "missing.mjs", "export const nowExists=1;");
        let replayed = replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(graph.report(), replayed.report());
        assert!(!replayed.report().fully_resolved);
        for state in [
            EdgeState::Unresolved,
            EdgeState::RuntimeRequired,
            EdgeState::NonLiteral,
        ] {
            assert!(replayed.report().edges.iter().any(|e| e.state == state));
        }
    }

    #[test]
    fn capsule_retains_consulted_manifests_links_and_negative_probes() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import 'linked';");
        put(
            root.path(),
            "pkg/package.json",
            r#"{"exports":"./index.mjs"}"#,
        );
        put(root.path(), "pkg/index.mjs", "export const n=1;");
        std::fs::create_dir(root.path().join("node_modules")).unwrap();
        std::os::unix::fs::symlink("../pkg", root.path().join("node_modules/linked")).unwrap();
        let graph = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                symlink_policy: super::super::SymlinkPolicy::Contained,
                conditions: None,
                ..GraphOptions::default()
            },
        )
        .unwrap();
        let capsule = encode(&graph).unwrap();
        put(root.path(), "pkg/package.json", r#"{"exports":null}"#);
        let replayed = replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(graph.report(), replayed.report());
        assert!(
            replayed
                .report()
                .probes
                .iter()
                .any(|p| p.link_target.as_deref() == Some("../pkg"))
        );
    }

    #[test]
    fn binary_unanalyzable_sources_are_retained_without_serialized_source_reports() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", b"\xff\x00private_source");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        let replayed = replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(graph.report(), replayed.report());
        assert_eq!(
            replayed.source_bytes(&ModuleId {
                path: "app.mjs".into(),
                url_suffix: String::new()
            }),
            Some(&b"\xff\x00private_source"[..])
        );
        assert!(
            !serde_json::to_string(replayed.report())
                .unwrap()
                .contains("private_source")
        );
    }

    #[test]
    fn resolution_only_capsules_replay_opaque_files_and_require_search_observations() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "src/app.cjs", "require.resolve('addon');");
        put(
            root.path(),
            "node_modules/addon/package.json",
            r#"{"exports":"./addon.node"}"#,
        );
        let opaque = b"\x7fELF\xff\0private_native_bytes";
        put(root.path(), "node_modules/addon/addon.node", opaque);
        let graph = capture(root.path(), "src/app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(graph.report().modules.len(), 1);
        assert_eq!(graph.report().resolution_targets.len(), 1);
        let target = &graph.report().resolution_targets[0].id;
        assert!(graph.source_bytes(target).is_none());
        assert!(
            graph
                .report()
                .probes
                .iter()
                .any(|probe| probe.path == "src/node_modules"
                    && probe.kind == super::super::super::ProbeKind::Missing)
        );
        let encoded = encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/addon/addon.node",
            b"replaced binary",
        );
        put(
            root.path(),
            "src/node_modules/addon/index.js",
            "throw Error('new nearer package');",
        );
        let replayed = replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), graph.report());
        assert!(replayed.source_bytes(target).is_none());
        assert!(
            matches!(replayed.inputs.get(&target.path).unwrap().as_ref(),
            Entry::File { bytes, .. } if bytes == opaque)
        );
        assert_eq!(encode(&replayed).unwrap().bytes(), encoded.bytes());
        assert!(
            !serde_json::to_string(replayed.report())
                .unwrap()
                .contains("private_native_bytes")
        );

        // A successful filename lookup still needs the captured negative
        // search path. Omission cannot mean absence or trigger live fallback.
        let omitted = modify(&encoded, |header| {
            header
                .inputs
                .retain(|input| input.path != "src/node_modules");
        });
        assert_eq!(failure(&omitted), "ERR_MODULE_CAPSULE_INPUT_MISSING");
        let changed_digest = modify(&encoded, |header| {
            let input = header
                .inputs
                .iter_mut()
                .find(|input| input.path == target.path)
                .unwrap();
            let Content::File { sha256, .. } = &mut input.content else {
                panic!("ordinary resolution target");
            };
            *sha256 = "0".repeat(64);
        });
        assert_eq!(failure(&changed_digest), "ERR_MODULE_CAPSULE_INVALID");
    }

    #[test]
    fn typescript_erased_dependencies_and_url_instances_replay_without_extra_reads() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import type X from '../unread'; import './dep.mts?a'; import './dep.mts?b';",
        );
        put(root.path(), "dep.mts", "export const x: number = 1;");
        let graph = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        let replayed = replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(graph.report(), replayed.report());
        assert_eq!(replayed.report().modules.len(), 3);
        assert!(replayed.report().fully_resolved);
        assert!(!replayed.report().type_resolution_performed);
    }

    #[test]
    fn independent_pin_is_required_before_header_parsing() {
        let malformed = b"not a capsule";
        assert_eq!(
            replay(malformed, "sha256:bad").err().unwrap().code,
            "ERR_MODULE_CAPSULE_PIN_INVALID"
        );
        assert_eq!(
            replay(malformed, &format!("sha256:{}", "0".repeat(64)))
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_CAPSULE_PIN_MISMATCH"
        );
        assert_eq!(failure(malformed), "ERR_MODULE_CAPSULE_INVALID");
    }

    #[test]
    fn payload_corruption_is_rejected_even_with_a_new_outer_pin() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        let mut corrupted = capsule.bytes().to_vec();
        *corrupted.last_mut().unwrap() ^= 1;
        assert_eq!(
            replay(&corrupted, capsule.digest()).err().unwrap().code,
            "ERR_MODULE_CAPSULE_PIN_MISMATCH"
        );
        assert_eq!(failure(&corrupted), "ERR_MODULE_CAPSULE_INVALID");
    }

    #[test]
    fn supplied_report_hash_is_recomputed_not_trusted() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        let corrupted = modify(&capsule, |h| {
            h.graph_hash = format!("sha256:{}", "0".repeat(64))
        });
        assert_eq!(failure(&corrupted), "ERR_MODULE_CAPSULE_REPLAY_MISMATCH");
    }

    #[test]
    fn omitted_negative_probe_is_not_invented_or_recovered_from_host() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.js", "export const value=1;");
        let graph = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
        let capsule = encode(&graph).unwrap();
        assert!(
            graph
                .report()
                .probes
                .iter()
                .any(|p| p.path == "package.json")
        );
        let omitted = modify(&capsule, |h| h.inputs.retain(|i| i.path != "package.json"));
        assert_eq!(failure(&omitted), "ERR_MODULE_CAPSULE_INPUT_MISSING");
    }

    #[test]
    fn unused_extra_observations_are_not_accepted_as_replayed_evidence() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        let extra = modify(&capsule, |h| {
            h.inputs.push(Input {
                path: "zz-unused".into(),
                content: Content::Missing,
            })
        });
        assert_eq!(failure(&extra), "ERR_MODULE_CAPSULE_REPLAY_MISMATCH");
    }

    #[test]
    fn invalid_roots_duplicate_paths_and_nonphysical_parentage_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        assert_eq!(
            failure(&modify(&capsule, |h| h.inputs[0].content = Content::Missing)),
            "ERR_MODULE_CAPSULE_INVALID"
        );
        assert_eq!(
            failure(&modify(&capsule, |h| h.inputs[1].path = String::new())),
            "ERR_MODULE_CAPSULE_INVALID"
        );
        assert_eq!(
            failure(&modify(&capsule, |h| h.inputs.push(Input {
                path: "zz/sub".into(),
                content: Content::Missing
            }))),
            "ERR_MODULE_CAPSULE_INVALID"
        );
        assert!(
            failure(&modify(&capsule, |h| h.entrypoint = "../outside".into())).starts_with("ERR_")
        );
    }

    #[test]
    fn operator_state_capsule_inputs_and_links_are_rejected_before_replay() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        let (header, payload) = parse_frame(capsule.bytes()).unwrap();
        assert!(recorded_resolver(&header, payload).is_ok());

        // An independently pinned old or malicious capsule does not grant
        // access to operator state. Refuse its recorded namespace before any
        // graph replay or source preparation, even for unused observations.
        for entrypoint in [
            ".franken-node/key.json",
            "nested/.franken-node/key.json",
            ".FRANKEN-NODE/key.json",
            "franken_node.toml",
            "nested/FRANKEN_NODE.TOML",
        ] {
            let forbidden = modify(&capsule, |header| {
                header.entrypoint = entrypoint.to_owned();
            });
            assert_eq!(failure(&forbidden), "ERR_INVALID_MODULE_SPECIFIER");
        }
        let forbidden_input = modify(&capsule, |header| {
            header.inputs.push(Input {
                path: ".franken-node".into(),
                content: Content::Directory,
            });
            header
                .inputs
                .sort_by(|left, right| left.path.cmp(&right.path));
        });
        let (header, payload) = parse_frame(&forbidden_input).unwrap();
        assert_eq!(
            recorded_resolver(&header, payload)
                .err()
                .expect("protected input")
                .code,
            "ERR_INVALID_MODULE_SPECIFIER"
        );
        assert_eq!(failure(&forbidden_input), "ERR_INVALID_MODULE_SPECIFIER");

        let forbidden_link = modify(&capsule, |header| {
            let target = ".franken-node/remotecap/trust-scan-token.json";
            header.options.symlink_policy = super::super::SymlinkPolicy::Contained;
            header.inputs.push(Input {
                path: "zz-alias.json".into(),
                content: Content::Symlink {
                    target: target.into(),
                    sha256: hex::encode(Sha256::digest(target.as_bytes())),
                },
            });
        });
        assert_eq!(failure(&forbidden_link), "ERR_INVALID_MODULE_SYMLINK");
    }

    #[test]
    fn truncation_trailing_bytes_and_unknown_schema_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        assert_eq!(
            failure(&capsule.bytes()[..10]),
            "ERR_MODULE_CAPSULE_INVALID"
        );
        assert_eq!(
            failure(&capsule.bytes()[..capsule.bytes().len() - 1]),
            "ERR_MODULE_CAPSULE_INVALID"
        );
        let mut trailing = capsule.bytes().to_vec();
        trailing.push(0);
        assert_eq!(failure(&trailing), "ERR_MODULE_CAPSULE_INVALID");
        assert_eq!(
            failure(&modify(&capsule, |h| h.schema_version = "future".into())),
            "ERR_MODULE_CAPSULE_INVALID"
        );
    }

    #[test]
    fn declared_file_and_header_bounds_are_enforced_before_allocation() {
        let root = tempfile::tempdir().unwrap();
        let capsule = encode(&simple(root.path())).unwrap();
        let huge = modify(&capsule, |h| {
            let input = h
                .inputs
                .iter_mut()
                .find(|i| matches!(i.content, Content::File { .. }))
                .unwrap();
            if let Content::File { bytes, .. } = &mut input.content {
                *bytes = usize::MAX;
            }
        });
        assert_eq!(failure(&huge), "ERR_MODULE_CAPSULE_LIMIT");
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(failure(&header), "ERR_MODULE_CAPSULE_LIMIT");
    }

    #[test]
    fn capsule_rejects_changed_or_noncanonical_additional_conditions() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const value = 1;");
        let graph = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                additional_conditions: vec!["development".into(), "react-server".into()],
                ..GraphOptions::default()
            },
        )
        .unwrap();
        let encoded = encode(&graph).unwrap();
        for conditions in [
            vec!["react-server".into(), "development".into()],
            vec!["development".into(), "development".into()],
            vec![String::new()],
            vec!["other".into()],
            Vec::new(),
        ] {
            let changed = modify(&encoded, |header| {
                header.options.additional_conditions = conditions
            });
            assert!(!failure(&changed).is_empty());
        }
    }

    #[test]
    fn capsule_identity_is_relocation_stable_but_binds_conditions_and_transitive_bytes() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = encode(&simple(a.path())).unwrap();
        let second = encode(&simple(b.path())).unwrap();
        assert_eq!(first.bytes(), second.bytes());
        let changed_options = capture(
            a.path(),
            "app.mjs",
            GraphOptions {
                conditions: Some(vec!["custom".into()]),
                ..GraphOptions::default()
            },
        )
        .unwrap();
        assert_ne!(first.digest(), encode(&changed_options).unwrap().digest());
        put(a.path(), "dep.mjs", "export const n=2;");
        let changed_source = capture(a.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert_ne!(first.digest(), encode(&changed_source).unwrap().digest());
    }
}
