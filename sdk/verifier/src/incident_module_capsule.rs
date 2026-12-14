//! Independent byte-integrity inspection of the public FNSGCAP1 wire format.
//!
//! The capsule digest is authenticated by the enclosing incident bundle or the
//! publisher's signed registration manifest. This
//! reader checks the capsule and all its recorded bytes without opening paths,
//! extracting files, importing product code or evaluating JavaScript. The graph
//! hash is bound to the signed capture. Capsule-only inspection does not
//! recompute it. An explicit source-graph report witness additionally permits
//! independent commitment recomputation and source-observation binding, without
//! claiming parser/resolver semantic reconstruction or native execution. It checks
//! that recorded package-map branch steps reach the stated target in the captured
//! manifest, including condition membership and wildcard substitution.
//! Metadata-only file
//! observations bind recorded existence, without admitting file contents or
//! supplying source bytes to execution.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{MAX_PAYLOAD_BYTES, Result, array, ct_str_eq, exact, invalid, text};
use crate::native_session::absolute_path_parts;

#[path = "incident_module_capsule_entry.rs"]
mod capsule_entry;

const FIELD: &str = ".payload.module_sources";
const MAGIC: &[u8; 8] = b"FNSGCAP1";
const PREFIX_BYTES: usize = 12;
const SCHEMA: &str = "franken-node/module-source-capsule/v1";
const HASH_DOMAIN: &[u8] = b"franken-node/module-source-capsule/v1\0";
const MAX_HEADER_BYTES: usize = 8 * 1024 * 1024;
const MAX_INPUTS: usize = 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_PATH_DEPTH: usize = 64;
const MAX_LINK_HOPS: usize = 40;
const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_CAPTURE_BYTES: usize = 32 * 1024 * 1024;

// Field order is part of this version's canonical JSON header. Do not derive
// Debug: source paths, link text and source bytes must not enter diagnostics.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema_version: String,
    graph_hash: String,
    entrypoint: String,
    options: Options,
    inputs: Vec<Input>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    symlink_policy: SymlinkPolicy,
    #[serde(default, skip_serializing_if = "is_false")]
    script_entry: bool,
    conditions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_conditions: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SymlinkPolicy {
    Reject,
    Contained,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: String,
    content: Content,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Content {
    Missing,
    Directory,
    /// Regular-file existence only; no content length, digest, or payload.
    FileMetadata,
    File {
        bytes: usize,
        sha256: String,
    },
    Symlink {
        target: String,
        sha256: String,
    },
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_hash(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(valid_digest)
}

pub(crate) fn capsule_digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(HASH_DOMAIN);
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn path_shape(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split('/').count() <= MAX_PATH_DEPTH
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && !path
            .split('/')
            .any(|part| matches!(part, ".git" | ".beads"))
}

fn valid_path(path: &str) -> bool {
    path_shape(path) && !path.split('/').any(|part| matches!(part, "" | "." | ".."))
}

fn valid_link_target(target: &str) -> bool {
    // Relative link text can contain `..`; interpreting it and proving the
    // resolved route stays in the project belongs to graph reconstruction.
    path_shape(target) && !target.starts_with('/')
}

fn canonical_conditions(values: &[String]) -> bool {
    values.len() <= 64
        && values.iter().all(|value| {
            !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
        })
        && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Byte-integrity facts from a capsule whose enclosing statement was verified.
/// No source path, link target, condition name, or source bytes are returned.
/// The recorded graph commitment is authenticated, never recomputed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceCapsuleSummary {
    pub schema_version: String,
    pub graph_input_hash: String,
    pub graph_hash_recomputed: bool,
    pub capsule_bytes: usize,
    pub payload_bytes: usize,
    pub input_count: usize,
    pub file_count: usize,
    pub metadata_file_count: usize,
    pub directory_count: usize,
    pub missing_count: usize,
    pub symlink_count: usize,
    pub symlink_policy: String,
    /// Explicit complete condition override; None means native defaults.
    pub condition_count: Option<usize>,
    pub additional_condition_count: usize,
}

/// Maximum JSON witness size, matching the producer's graph evidence budget.
pub const MAX_SOURCE_GRAPH_REPORT_BYTES: usize = 32 * 1024 * 1024;

/// An independently rehashed graph report bound to authenticated capsule bytes.
/// This checks the committed report and its recorded inputs, not whether the
/// producer's parser and resolver derived the correct dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceGraphCommitment {
    pub schema_version: &'static str,
    pub graph_input_hash: String,
    pub graph_hash_recomputed: bool,
    pub graph_semantics_reconstructed: bool,
    pub capsule_digest: String,
    pub report_sha256: String,
    pub observation_count: usize,
    pub module_count: usize,
    pub resolution_target_count: usize,
    pub edge_count: usize,
    pub diagnostic_count: usize,
    /// The authenticated producer claim; it is not an independent conclusion.
    pub declared_fully_resolved: bool,
}

// Independent wire types. Their declaration order is the v3 hash preimage;
// importing the product's resolver or serialization would erase that boundary.
// No Debug implementations: reports can contain private paths and specifiers.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphModuleId {
    path: String,
    url_suffix: String,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphSite {
    start_byte: usize,
    end_byte: usize,
    line: usize,
    column: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphLanguage {
    Javascript,
    Typescript,
    Tsx,
    Declaration,
    Json,
    Unsupported,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphModule {
    id: GraphModuleId,
    content_sha256: String,
    content_bytes: usize,
    format_hint: String,
    source_language: GraphLanguage,
    analyzed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphResolutionTarget {
    id: GraphModuleId,
    content_sha256: String,
    content_bytes: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphLoadKind {
    StaticImport,
    Reexport,
    Require,
    RequireResolve,
    ImportMetaResolve,
    DynamicImport,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphEdgeState {
    Resolved,
    Unresolved,
    RuntimeRequired,
    NonLiteral,
    TypeOnly,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum GraphSearch {
    Paths { paths: Vec<String> },
    LookupPaths,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum GraphUrl {
    File { id: GraphModuleId },
    Absolute { url: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphError {
    code: String,
    detail: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphMapKind {
    Exports,
    Imports,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphTargetKind {
    PackageRelative,
    ExternalPackage,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum GraphBranchStep {
    Condition(String),
    ArrayIndex(usize),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphSelection {
    target: String,
    target_kind: GraphTargetKind,
    matched_key: String,
    branch: Vec<GraphBranchStep>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphMapping {
    manifest: String,
    input_hash: String,
    kind: GraphMapKind,
    request: String,
    selection: GraphSelection,
}

/// Rank subpath patterns once per captured manifest. For patterns matching a
/// single request the prefixes are nested slices of the same string, as are
/// suffixes when the prefixes tie. Byte length and UTF-16 length rank such
/// patterns identically, including for non-ASCII package keys.
struct GraphPackageMap {
    value: Value,
    patterns: Vec<String>,
}

impl GraphPackageMap {
    fn new(value: Value) -> Self {
        let mut patterns: Vec<_> = value
            .as_object()
            .into_iter()
            .flat_map(|members| members.keys())
            .filter(|key| {
                key.split_once('*')
                    .is_some_and(|(_, suffix)| !suffix.contains('*'))
            })
            .cloned()
            .collect();
        patterns.sort_by_cached_key(|key| {
            std::cmp::Reverse((key.find('*').unwrap_or_default(), key.len()))
        });
        Self { value, patterns }
    }

    fn matches_key(&self, request: &str, claimed: &str) -> bool {
        if !request.contains('*') && !request.ends_with('/') && self.value.get(request).is_some() {
            return request == claimed;
        }
        self.patterns
            .iter()
            .find(|key| {
                key.split_once('*').is_some_and(|(prefix, suffix)| {
                    request.len() > prefix.len() + suffix.len()
                        && request.starts_with(prefix)
                        && request.ends_with(suffix)
                })
            })
            .is_some_and(|key| key == claimed)
    }
}

/// Verify exact-key and wildcard precedence, then follow the recorded branch.
/// The order of conditional and array alternatives is outside this check.
struct GraphManifest {
    hash: String,
    exports: GraphPackageMap,
    imports: GraphPackageMap,
    exports_main_only: bool,
    exports_mixed: bool,
}

impl GraphManifest {
    fn from_source(source: &[u8]) -> Result<Self> {
        let mut document = crate::incident_bundle::decode_evidence_json_with_limit(
            source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source),
            MAX_MANIFEST_BYTES,
        )
        .map_err(|_| invalid(FIELD, "invalid captured package manifest"))?;
        let object = document
            .as_object_mut()
            .ok_or_else(|| invalid(FIELD, "invalid captured package manifest"))?;
        let exports = object.remove("exports").unwrap_or(Value::Null);
        let imports = object.remove("imports").unwrap_or(Value::Null);
        let exports_main_only = exports
            .as_object()
            .is_none_or(|keys| keys.keys().all(|key| !key.starts_with('.')));
        let exports_mixed = !exports_main_only
            && exports
                .as_object()
                .is_some_and(|keys| keys.keys().any(|key| !key.starts_with('.')));
        let mut hash = Sha256::new();
        hash.update(b"franken-node/package-map-input/v1\0");
        hash.update((source.len() as u64).to_le_bytes());
        hash.update(source);
        Ok(Self {
            hash: format!("sha256:{}", hex::encode(hash.finalize())),
            exports: GraphPackageMap::new(exports),
            imports: GraphPackageMap::new(imports),
            exports_main_only,
            exports_mixed,
        })
    }

    fn contains_selection(&self, mapping: &GraphMapping, conditions: &[String]) -> bool {
        let selection = &mapping.selection;
        let key = selection.matched_key.as_str();
        let request = mapping.request.as_str();
        let map = match mapping.kind {
            GraphMapKind::Exports
                if !self.exports_mixed && (request == "." || request.starts_with("./")) =>
            {
                &self.exports
            }
            GraphMapKind::Imports
                if request.starts_with('#') && request != "#" && !request.ends_with('/') =>
            {
                &self.imports
            }
            _ => return false,
        };
        let mut value = if matches!(mapping.kind, GraphMapKind::Exports) && self.exports_main_only {
            if key != "." || request != "." {
                return false;
            }
            &map.value
        } else {
            if !map.matches_key(request, key) {
                return false;
            }
            let Some(value) = map.value.get(key) else {
                return false;
            };
            value
        };
        let substitution = if let Some((prefix, suffix)) = key.split_once('*') {
            let Some(matched) = request
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix(suffix))
            else {
                return false;
            };
            if suffix.contains('*') || matched.is_empty() {
                return false;
            }
            Some(matched)
        } else {
            if key != request || key.ends_with('/') {
                return false;
            }
            None
        };
        for step in &selection.branch {
            let child = match step {
                GraphBranchStep::Condition(name)
                    if name == "default" || conditions.contains(name) =>
                {
                    value.get(name)
                }
                GraphBranchStep::ArrayIndex(index) => value.get(*index),
                GraphBranchStep::Condition(_) => None,
            };
            let Some(child) = child else {
                return false;
            };
            value = child;
        }
        let Some(target) = value.as_str() else {
            return false;
        };
        match selection.target_kind {
            GraphTargetKind::PackageRelative if !target.starts_with("./") => return false,
            GraphTargetKind::ExternalPackage
                if target.starts_with("./") || !matches!(mapping.kind, GraphMapKind::Imports) =>
            {
                return false;
            }
            _ => {}
        }
        if target.len() > 16_384 {
            return false;
        }
        match substitution {
            Some(matched) => {
                let growth = target.matches('*').count().saturating_mul(matched.len());
                target.len().saturating_add(growth) <= 16_384
                    && target.replace('*', matched) == selection.target
            }
            None => target == selection.target,
        }
    }
}

fn graph_conditions<'a>(options: &'a Options, mode: &'static str) -> Vec<&'a str> {
    let mut active = options.conditions.as_ref().map_or_else(
        || vec!["node", mode],
        |values| values.iter().map(String::as_str).collect(),
    );
    if !options.additional_conditions.is_empty() {
        active.extend(options.additional_conditions.iter().map(String::as_str));
        active.sort_unstable();
        active.dedup();
    }
    active
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphEdge {
    importer: GraphModuleId,
    site: GraphSite,
    kind: GraphLoadKind,
    deferred_or_conditional: bool,
    specifier: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    dirname_request: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    normalized_dirname_request: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_filename_request: Option<GraphSite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_filename_binding: Option<GraphSite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commonjs_search: Option<GraphSearch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    import_attributes: BTreeMap<String, String>,
    conditions: Vec<String>,
    state: GraphEdgeState,
    target: Option<GraphModuleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_url: Option<GraphUrl>,
    error: Option<GraphError>,
    mappings: Vec<GraphMapping>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphDiagnostic {
    module: GraphModuleId,
    site: Option<GraphSite>,
    code: String,
    message: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GraphProbeKind {
    Missing,
    Directory,
    File,
    FileMetadata,
    Symlink,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphProbe {
    path: String,
    kind: GraphProbeKind,
    bytes: Option<usize>,
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link_target: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphReport {
    schema_version: String,
    scope: String,
    entrypoint: String,
    resolved_entrypoint: GraphModuleId,
    options: Options,
    modules: Vec<GraphModule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resolution_targets: Vec<GraphResolutionTarget>,
    edges: Vec<GraphEdge>,
    diagnostics: Vec<GraphDiagnostic>,
    probes: Vec<GraphProbe>,
    input_hash: String,
    fully_resolved: bool,
    runtime_completeness: bool,
    type_resolution_performed: bool,
    execution_performed: bool,
    release_certification: bool,
}

fn graph_id_valid(id: &GraphModuleId) -> bool {
    valid_path(&id.path)
        && id.url_suffix.len() <= MAX_PATH_BYTES
        && (id.url_suffix.is_empty() || id.url_suffix.starts_with(['?', '#']))
        && !id.url_suffix.chars().any(char::is_control)
}

/// Check the v3 inventory against the recorded loader operations. A filename
/// lookup may observe an opaque file and a URL lookup may name an absent file.
/// Neither operation contributes an executable dependency to the closure.
fn graph_authority_valid(report: &GraphReport) -> bool {
    let modules: BTreeSet<_> = report.modules.iter().map(|module| &module.id).collect();
    let locations: BTreeSet<_> = report
        .resolution_targets
        .iter()
        .map(|item| &item.id)
        .collect();
    let mut lookups = BTreeSet::new();
    let mut loads: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for edge in &report.edges {
        if edge.commonjs_search.is_some() && !matches!(edge.kind, GraphLoadKind::RequireResolve) {
            return false;
        }
        let resolved = matches!(edge.state, GraphEdgeState::Resolved);
        if !resolved {
            if edge.target.is_some() || edge.resolved_url.is_some() {
                return false;
            }
            continue;
        }
        if edge.specifier.is_none() || edge.error.is_some() {
            return false;
        }
        if matches!(edge.kind, GraphLoadKind::ImportMetaResolve) {
            if edge.resolved_url.is_none() || edge.target.is_some() {
                return false;
            }
            continue;
        }
        if edge.resolved_url.is_some() {
            return false;
        }
        if matches!(edge.commonjs_search, Some(GraphSearch::LookupPaths)) {
            if edge.target.is_some() {
                return false;
            }
            continue;
        }
        let Some(target) = &edge.target else {
            return false;
        };
        if matches!(edge.kind, GraphLoadKind::RequireResolve) {
            if !locations.contains(target) {
                return false;
            }
            lookups.insert(target);
        } else {
            if !modules.contains(target) {
                return false;
            }
            loads.entry(&edge.importer).or_default().push(target);
        }
    }
    if lookups != locations {
        return false;
    }
    let mut reached = BTreeSet::new();
    let mut pending = vec![&report.resolved_entrypoint];
    while let Some(module) = pending.pop() {
        if reached.insert(module)
            && let Some(deps) = loads.get(module)
        {
            pending.extend(deps.iter().copied());
        }
    }
    reached == modules
}

fn graph_site_valid(site: &GraphSite, source_bytes: usize) -> bool {
    site.start_byte <= site.end_byte
        && site.end_byte <= source_bytes
        && site.line > 0
        && site.column > 0
}

fn normalized_graph_request_valid(specifier: &str) -> bool {
    matches!(specifier, "." | "./")
        || specifier
            .strip_prefix("./")
            .is_some_and(|path| valid_path(path.strip_suffix('/').unwrap_or(path)))
}

type FilenameLookupTargets<'a> = BTreeSet<(&'a GraphModuleId, &'a [String])>;

/// A recorded filename lookup remains metadata. Only a separate executable
/// edge may consume its result, and that edge must bind the exact lookup site,
/// nested-call or immutable-declaration origin, and physical target. This
/// checks the graph's authority contract, not the
/// JavaScript semantics that produced its signed source-site observations.
fn resolved_filename_request_valid(
    report: &GraphReport,
    edge: &GraphEdge,
    site: &GraphSite,
    source_bytes: usize,
    lookups: &BTreeMap<(&GraphModuleId, &GraphSite), FilenameLookupTargets<'_>>,
) -> bool {
    let origin_valid = match &edge.resolved_filename_binding {
        Some(binding) => {
            graph_site_valid(binding, source_bytes)
                && binding.start_byte < site.start_byte
                && site.end_byte <= binding.end_byte
                && binding.end_byte <= edge.site.start_byte
        }
        None => edge.site.start_byte < site.start_byte && site.end_byte < edge.site.end_byte,
    };
    if report.schema_version != "franken-node/module-source-graph/v3"
        || !matches!(edge.kind, GraphLoadKind::Require)
        || !edge.deferred_or_conditional
        || edge.dirname_request
        || edge.normalized_dirname_request
        || edge.commonjs_search.is_some()
        || !edge.import_attributes.is_empty()
        || !edge.mappings.is_empty()
        || edge.resolved_url.is_some()
        || !graph_site_valid(site, source_bytes)
        || site.start_byte >= site.end_byte
        || edge.site.start_byte >= edge.site.end_byte
        || !origin_valid
    {
        return false;
    }
    let Some(metadata) = lookups.get(&(&edge.importer, site)) else {
        return false;
    };
    match edge.state {
        GraphEdgeState::Resolved => {
            let Some(target) = &edge.target else {
                return false;
            };
            edge.error.is_none()
                && target.url_suffix.is_empty()
                && edge.specifier.as_deref().is_some_and(|request| {
                    request.strip_prefix("./") == Some(target.path.as_str())
                        && valid_path(&target.path)
                })
                && metadata.contains(&(target, edge.conditions.as_slice()))
        }
        // The producer may retain a refused nested lookup for inspection.
        // It must not invent a filename or executable target for that case.
        GraphEdgeState::NonLiteral => edge.specifier.is_none() && edge.target.is_none(),
        _ => false,
    }
}

/// Rehash a separately supplied v2/v3 graph witness only after source authority
/// has been established by the caller. Object order/whitespace are transport
/// details; arrays, nulls, omitted optional fields and every schema field are
/// preserved and checked. No pathname from either input is opened.
pub(crate) fn inspect_graph_report(
    capsule_bytes: &[u8],
    report_bytes: &[u8],
) -> Result<SourceGraphCommitment> {
    if report_bytes.is_empty() || report_bytes.len() > MAX_SOURCE_GRAPH_REPORT_BYTES {
        return Err(invalid(FIELD, "source graph report exceeds its byte bound"));
    }
    let frame = verify_frame(capsule_bytes, None, None)?;
    let value = crate::incident_bundle::decode_evidence_json(report_bytes)
        .map_err(|_| invalid(FIELD, "source graph report is not unambiguous JSON"))?;
    let mut report: GraphReport = serde_json::from_value(value.clone())
        .map_err(|_| invalid(FIELD, "invalid source graph report schema"))?;
    if serde_json::to_value(&report)
        .map_err(|_| invalid(FIELD, "cannot encode source graph report"))?
        != value
    {
        return Err(invalid(
            FIELD,
            "source graph report has noncanonical fields",
        ));
    }
    let hash_domain: &[u8] = match report.schema_version.as_str() {
        "franken-node/module-source-graph/v2" => b"franken-node/module-source-graph/v2\0",
        "franken-node/module-source-graph/v3" => b"franken-node/module-source-graph/v3\0",
        _ => return Err(invalid(FIELD, "unsupported source graph report schema")),
    };
    if report.scope != "static-and-literal-module-requests"
        || report.entrypoint != frame.header.entrypoint
        || report.options != frame.header.options
        || report.input_hash != frame.header.graph_hash
        || report.runtime_completeness
        || report.type_resolution_performed
        || report.execution_performed
        || report.release_certification
        || report.modules.is_empty()
        || report.modules.len() > 256
        || report.resolution_targets.len() > 256
        || report.edges.len() > 4096
        || report.diagnostics.len() > 4096
        || report.probes.len() != frame.header.inputs.len()
    {
        return Err(invalid(
            FIELD,
            "source graph report disagrees with its capsule or scope",
        ));
    }

    let mut files = BTreeMap::new();
    let mut offset = 0;
    for (probe, input) in report.probes.iter().zip(&frame.header.inputs) {
        let path = if input.path.is_empty() {
            "."
        } else {
            &input.path
        };
        let matches = probe.path == path
            && match (&probe.kind, &input.content) {
                (GraphProbeKind::Missing, Content::Missing)
                | (GraphProbeKind::Directory, Content::Directory)
                | (GraphProbeKind::FileMetadata, Content::FileMetadata) => {
                    probe.bytes.is_none() && probe.sha256.is_none() && probe.link_target.is_none()
                }
                (GraphProbeKind::File, Content::File { bytes, sha256 }) => {
                    let end = offset + bytes;
                    files.insert(
                        input.path.as_str(),
                        (&frame.payload[offset..end], sha256.as_str()),
                    );
                    offset = end;
                    probe.bytes == Some(*bytes)
                        && probe.sha256.as_deref() == Some(sha256.as_str())
                        && probe.link_target.is_none()
                }
                (GraphProbeKind::Symlink, Content::Symlink { target, sha256 }) => {
                    probe.bytes == Some(target.len())
                        && probe.sha256.as_deref() == Some(sha256.as_str())
                        && probe.link_target.as_deref() == Some(target.as_str())
                }
                _ => false,
            };
        if !matches {
            return Err(invalid(
                FIELD,
                "source graph probes differ from captured observations",
            ));
        }
    }
    let source_matches = |id: &GraphModuleId, bytes: usize, digest: &str| {
        graph_id_valid(id)
            && files
                .get(id.path.as_str())
                .is_some_and(|(source, sha256)| source.len() == bytes && *sha256 == digest)
    };
    if report
        .modules
        .windows(2)
        .any(|pair| pair[0].id >= pair[1].id)
        || report
            .resolution_targets
            .windows(2)
            .any(|pair| pair[0].id >= pair[1].id)
        || report
            .modules
            .iter()
            .any(|module| !source_matches(&module.id, module.content_bytes, &module.content_sha256))
        || report
            .resolution_targets
            .iter()
            .any(|target| !source_matches(&target.id, target.content_bytes, &target.content_sha256))
    {
        return Err(invalid(
            FIELD,
            "source graph modules differ from captured source bytes",
        ));
    }
    let modules: BTreeMap<_, _> = report
        .modules
        .iter()
        .map(|module| (&module.id, module.content_bytes))
        .collect();
    let (entry, _) = frame.entry_file()?;
    if report.resolved_entrypoint.path != entry
        || !report.resolved_entrypoint.url_suffix.is_empty()
        || !modules.contains_key(&report.resolved_entrypoint)
    {
        return Err(invalid(
            FIELD,
            "source graph resolved entry differs from the capsule",
        ));
    }
    for module in &report.modules {
        let is_script = report.options.script_entry && module.id == report.resolved_entrypoint;
        if (module.format_hint == "script") != is_script
            || (is_script
                && (!matches!(module.source_language, GraphLanguage::Javascript)
                    || !javascript_entry_path(&module.id.path)))
        {
            return Err(invalid(FIELD, "source graph Script goal is inconsistent"));
        }
    }
    let import_conditions = graph_conditions(&report.options, "import");
    let require_conditions = graph_conditions(&report.options, "require");
    if report.schema_version == "franken-node/module-source-graph/v3"
        && !graph_authority_valid(&report)
    {
        return Err(invalid(
            FIELD,
            "source graph loader operations contradict the module inventory",
        ));
    }
    let mut manifest_paths = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    let mut filename_lookups: BTreeMap<_, FilenameLookupTargets<'_>> = BTreeMap::new();
    for edge in &report.edges {
        if matches!(edge.kind, GraphLoadKind::RequireResolve) {
            let targets = filename_lookups
                .entry((&edge.importer, &edge.site))
                .or_default();
            if matches!(edge.state, GraphEdgeState::Resolved)
                && edge.deferred_or_conditional
                && edge.resolved_filename_request.is_none()
                && edge.resolved_filename_binding.is_none()
                && edge.error.is_none()
                && edge.resolved_url.is_none()
                && edge.import_attributes.is_empty()
                && !matches!(edge.commonjs_search, Some(GraphSearch::LookupPaths))
                && let Some(target) = &edge.target
            {
                targets.insert((target, edge.conditions.as_slice()));
            }
        }
    }
    for edge in &report.edges {
        let source_bytes = modules
            .get(&edge.importer)
            .ok_or_else(|| invalid(FIELD, "source graph edge has an unrecorded importer"))?;
        if edge.resolved_filename_binding.is_some() && edge.resolved_filename_request.is_none() {
            return Err(invalid(
                FIELD,
                "source graph stored filename binding has no metadata lookup",
            ));
        }
        if let Some(site) = &edge.resolved_filename_request
            && !resolved_filename_request_valid(
                &report,
                edge,
                site,
                *source_bytes,
                &filename_lookups,
            )
        {
            return Err(invalid(
                FIELD,
                "source graph filename load lacks its exact metadata lookup and origin",
            ));
        }
        let conditions: &[&str] = if matches!(edge.state, GraphEdgeState::TypeOnly) {
            &[]
        } else if matches!(
            edge.kind,
            GraphLoadKind::Require | GraphLoadKind::RequireResolve
        ) {
            &require_conditions
        } else {
            &import_conditions
        };
        if !edge
            .conditions
            .iter()
            .map(String::as_str)
            .eq(conditions.iter().copied())
            || (matches!(edge.state, GraphEdgeState::TypeOnly) && !edge.mappings.is_empty())
        {
            return Err(invalid(
                FIELD,
                "source graph edge conditions differ from captured options",
            ));
        }
        // This marker distinguishes the exact normalized absolute spelling
        // consumed by a captured CommonJS loader from raw __dirname text.
        // Check the wire contract without claiming to reevaluate path calls or
        // resolve an incomplete graph against the auditor's filesystem.
        if edge.normalized_dirname_request
            && (report.schema_version != "franken-node/module-source-graph/v3"
                || edge.dirname_request
                || !matches!(
                    edge.kind,
                    GraphLoadKind::Require | GraphLoadKind::RequireResolve
                )
                || matches!(edge.state, GraphEdgeState::TypeOnly)
                || edge.commonjs_search.is_some()
                || !edge.import_attributes.is_empty()
                || !edge
                    .specifier
                    .as_deref()
                    .is_some_and(normalized_graph_request_valid))
        {
            return Err(invalid(
                FIELD,
                "source graph normalized dirname request is inconsistent",
            ));
        }
        if !graph_site_valid(&edge.site, *source_bytes)
            || edge.target.as_ref().is_some_and(|target| {
                !modules.contains_key(target)
                    && !report
                        .resolution_targets
                        .iter()
                        .any(|entry| &entry.id == target)
            })
        {
            return Err(invalid(
                FIELD,
                "source graph edge refers outside its source inventory",
            ));
        }
        for mapping in &edge.mappings {
            if mapping.manifest.rsplit('/').next() != Some("package.json") {
                return Err(invalid(
                    FIELD,
                    "source graph mapping has no captured manifest",
                ));
            }
            // Package-map reports retain logical lookup routes. A workspace
            // symlink can make that route differ from the physical observation.
            let physical = match manifest_paths.entry(mapping.manifest.as_str()) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let (path, source) = frame.file_at(&mapping.manifest)?;
                    if let std::collections::btree_map::Entry::Vacant(manifest) =
                        manifests.entry(path)
                    {
                        manifest.insert(GraphManifest::from_source(source)?);
                    }
                    *entry.insert(path)
                }
            };
            let manifest = &manifests[physical];
            if mapping.input_hash != manifest.hash
                || !manifest.contains_selection(mapping, &edge.conditions)
            {
                return Err(invalid(
                    FIELD,
                    "source graph mapping differs from captured manifest bytes",
                ));
            }
        }
    }
    for diagnostic in &report.diagnostics {
        let source_bytes = modules
            .get(&diagnostic.module)
            .ok_or_else(|| invalid(FIELD, "source graph diagnostic has an unrecorded module"))?;
        if diagnostic
            .site
            .as_ref()
            .is_some_and(|site| !graph_site_valid(site, *source_bytes))
        {
            return Err(invalid(
                FIELD,
                "source graph diagnostic lies outside captured source",
            ));
        }
    }
    if report.edges.windows(2).any(|pair| {
        (&pair[0].importer, pair[0].site.start_byte) > (&pair[1].importer, pair[1].site.start_byte)
    }) || report.diagnostics.windows(2).any(|pair| {
        (
            &pair[0].module,
            pair[0].site.as_ref().map(|site| site.start_byte),
            &pair[0].code,
        ) > (
            &pair[1].module,
            pair[1].site.as_ref().map(|site| site.start_byte),
            &pair[1].code,
        )
    }) || report.fully_resolved
        != (report.diagnostics.is_empty()
            && report.edges.iter().all(|edge| {
                matches!(
                    edge.state,
                    GraphEdgeState::Resolved | GraphEdgeState::TypeOnly
                )
            }))
    {
        return Err(invalid(
            FIELD,
            "source graph report ordering or resolution claim is inconsistent",
        ));
    }
    let expected = std::mem::take(&mut report.input_hash);
    let canonical = serde_json::to_vec(&report)
        .map_err(|_| invalid(FIELD, "cannot encode source graph hash preimage"))?;
    if canonical.len() > MAX_SOURCE_GRAPH_REPORT_BYTES {
        return Err(invalid(
            FIELD,
            "source graph hash preimage exceeds its byte bound",
        ));
    }
    let mut hash = Sha256::new();
    hash.update(hash_domain);
    hash.update(&canonical);
    if !ct_str_eq(
        &expected,
        &format!("sha256:{}", hex::encode(hash.finalize())),
    ) {
        return Err(invalid(
            FIELD,
            "source graph report does not match its authenticated commitment",
        ));
    }
    Ok(SourceGraphCommitment {
        schema_version: "franken-verifier/source-graph-commitment/v1",
        graph_input_hash: expected,
        graph_hash_recomputed: true,
        graph_semantics_reconstructed: false,
        capsule_digest: capsule_digest(capsule_bytes),
        report_sha256: hex::encode(Sha256::digest(report_bytes)),
        observation_count: report.probes.len(),
        module_count: report.modules.len(),
        resolution_target_count: report.resolution_targets.len(),
        edge_count: report.edges.len(),
        diagnostic_count: report.diagnostics.len(),
        declared_fully_resolved: report.fully_resolved,
    })
}

/// The caller authenticates and bounds these bytes before inspection. Incident
/// verification additionally supplies its separately captured graph commitment.
pub(crate) fn inspect_authenticated(bytes: &[u8]) -> Result<SourceCapsuleSummary> {
    verify_frame(bytes, None, None).map(|frame| frame.summary)
}

/// Inspect retained pre-entry sources against the independently authenticated
/// admission. This checks byte identity and the requested entrypoint, without
/// claiming graph reconstruction or that the worker reached guest execution.
pub(crate) fn inspect_admitted(
    bytes: &[u8],
    graph_hash: &str,
    entrypoint: &str,
) -> Result<SourceCapsuleSummary> {
    verify_frame(bytes, Some(graph_hash), Some(entrypoint)).map(|frame| frame.summary)
}

// Byte-only inspection does not require a resolvable entry: an incomplete or
// pre-entry graph remains useful authenticated forensic data.
struct VerifiedFrame<'a> {
    header: Header,
    payload: &'a [u8],
    summary: SourceCapsuleSummary,
}

impl VerifiedFrame<'_> {
    fn entry_file(&self) -> Result<(&str, &[u8])> {
        let selected = self.selected_entry()?;
        Ok((selected.physical, selected.source))
    }

    fn file_at(&self, path: &str) -> Result<(&str, &[u8])> {
        self.recorded_file(path)
    }
}

fn verify_frame<'a>(
    bytes: &'a [u8],
    graph_hash: Option<&str>,
    entrypoint: Option<&str>,
) -> Result<VerifiedFrame<'a>> {
    if bytes.len() < PREFIX_BYTES || &bytes[..8] != MAGIC {
        return Err(invalid(FIELD, "invalid source capsule framing"));
    }
    let header_length = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if header_length > MAX_HEADER_BYTES {
        return Err(invalid(
            FIELD,
            "source capsule header exceeds its byte bound",
        ));
    }
    let header_end = PREFIX_BYTES
        .checked_add(header_length)
        .ok_or_else(|| invalid(FIELD, "source capsule header length overflow"))?;
    let metadata = bytes
        .get(PREFIX_BYTES..header_end)
        .ok_or_else(|| invalid(FIELD, "truncated source capsule header"))?;
    let header: Header = serde_json::from_slice(metadata)
        .map_err(|_| invalid(FIELD, "invalid source capsule header JSON"))?;
    let canonical = serde_json::to_vec(&header)
        .map_err(|_| invalid(FIELD, "cannot encode source capsule header"))?;
    if canonical != metadata {
        return Err(invalid(FIELD, "noncanonical source capsule header"));
    }
    if header.schema_version != SCHEMA || !valid_hash(&header.graph_hash) {
        return Err(invalid(
            FIELD,
            "unsupported source capsule schema or graph hash",
        ));
    }
    if graph_hash.is_some_and(|expected| !ct_str_eq(&header.graph_hash, expected)) {
        return Err(invalid(
            FIELD,
            "source capsule graph hash disagrees with captured graph identity",
        ));
    }
    if header.entrypoint != "." && !valid_path(&header.entrypoint) {
        return Err(invalid(
            FIELD,
            "source capsule entrypoint is not canonical and project-relative",
        ));
    }
    let options = &header.options;
    if options
        .conditions
        .as_ref()
        .is_some_and(|values| !canonical_conditions(values))
        || !canonical_conditions(&options.additional_conditions)
        || options.additional_conditions.len() > 62
        || options.conditions.as_ref().map_or(2, Vec::len) + options.additional_conditions.len()
            > 64
    {
        return Err(invalid(
            FIELD,
            "source capsule conditions are not canonical or exceed their bound",
        ));
    }
    let payload = &bytes[header_end..];
    if header.inputs.is_empty()
        || header.inputs.len() > MAX_INPUTS
        || payload.len() > MAX_CAPTURE_BYTES
    {
        return Err(invalid(
            FIELD,
            "source capsule observations or payload exceed their bounds",
        ));
    }
    let mut directories = BTreeSet::new();
    let mut previous: Option<&str> = None;
    let mut offset = 0_usize;
    let mut captured_bytes = 0_usize;
    for input in &header.inputs {
        if previous.is_some_and(|path| path >= input.path.as_str()) {
            return Err(invalid(
                FIELD,
                "source capsule observations must be unique and sorted",
            ));
        }
        previous = Some(&input.path);
        if input.path.is_empty() {
            if !matches!(input.content, Content::Directory) {
                return Err(invalid(FIELD, "source capsule root must be a directory"));
            }
        } else {
            let parent = input.path.rsplit_once('/').map_or("", |(parent, _)| parent);
            if !valid_path(&input.path) || !directories.contains(parent) {
                return Err(invalid(
                    FIELD,
                    "source capsule observation has an invalid path or missing physical parent",
                ));
            }
        }
        match &input.content {
            Content::Missing | Content::FileMetadata => {}
            Content::Directory => {
                directories.insert(input.path.as_str());
            }
            Content::File { bytes, sha256 } => {
                let limit = if input.path.rsplit('/').next() == Some("package.json") {
                    MAX_MANIFEST_BYTES
                } else {
                    MAX_FILE_BYTES
                };
                if *bytes > limit {
                    return Err(invalid(FIELD, "source capsule file exceeds its byte bound"));
                }
                let end = offset
                    .checked_add(*bytes)
                    .ok_or_else(|| invalid(FIELD, "source capsule file length overflow"))?;
                let source = payload
                    .get(offset..end)
                    .ok_or_else(|| invalid(FIELD, "truncated source capsule file"))?;
                if !valid_digest(sha256) || !ct_str_eq(&hex::encode(Sha256::digest(source)), sha256)
                {
                    return Err(invalid(FIELD, "source capsule file digest mismatch"));
                }
                offset = end;
                captured_bytes = captured_bytes.checked_add(*bytes).ok_or_else(|| {
                    invalid(FIELD, "source capsule captured byte length overflow")
                })?;
            }
            Content::Symlink { target, sha256 } => {
                if options.symlink_policy != SymlinkPolicy::Contained || !valid_link_target(target)
                {
                    return Err(invalid(
                        FIELD,
                        "source capsule link violates its captured policy or path bounds",
                    ));
                }
                if !valid_digest(sha256)
                    || !ct_str_eq(&hex::encode(Sha256::digest(target.as_bytes())), sha256)
                {
                    return Err(invalid(FIELD, "source capsule link digest mismatch"));
                }
                captured_bytes = captured_bytes.checked_add(target.len()).ok_or_else(|| {
                    invalid(FIELD, "source capsule captured byte length overflow")
                })?;
            }
        }
        if captured_bytes > MAX_CAPTURE_BYTES {
            return Err(invalid(
                FIELD,
                "source capsule captured bytes exceed their bound",
            ));
        }
    }
    if !directories.contains("") || offset != payload.len() {
        return Err(invalid(
            FIELD,
            "source capsule is missing its root or contains unclaimed payload bytes",
        ));
    }
    let mut counts = [0_usize; 5];
    for input in &header.inputs {
        let kind = match &input.content {
            Content::File { .. } => 0,
            Content::FileMetadata => 1,
            Content::Directory => 2,
            Content::Missing => 3,
            Content::Symlink { .. } => 4,
        };
        counts[kind] += 1;
    }
    let summary = SourceCapsuleSummary {
        schema_version: header.schema_version.clone(),
        graph_input_hash: header.graph_hash.clone(),
        graph_hash_recomputed: false,
        capsule_bytes: bytes.len(),
        payload_bytes: payload.len(),
        input_count: header.inputs.len(),
        file_count: counts[0],
        metadata_file_count: counts[1],
        directory_count: counts[2],
        missing_count: counts[3],
        symlink_count: counts[4],
        symlink_policy: match options.symlink_policy {
            SymlinkPolicy::Reject => "reject",
            SymlinkPolicy::Contained => "contained",
        }
        .into(),
        condition_count: options.conditions.as_ref().map(Vec::len),
        additional_condition_count: options.additional_conditions.len(),
    };
    let frame = VerifiedFrame {
        header,
        payload,
        summary,
    };
    if let Some(expected) = entrypoint
        && !frame.matches_admitted_entry(expected)?
    {
        return Err(invalid(
            FIELD,
            "source capsule entrypoint disagrees with the signed admission",
        ));
    }
    Ok(frame)
}

pub(super) fn decode_sources(value: &Value) -> Result<(Vec<u8>, &str)> {
    let sources = exact(
        value,
        FIELD,
        &["capsule_base64", "capsule_digest", "graph_input_hash"],
        &[],
    )?;
    let encoded = text(&sources["capsule_base64"], FIELD)?;
    if encoded.is_empty() || encoded.len() > MAX_PAYLOAD_BYTES {
        return Err(invalid(
            FIELD,
            "source capsule encoding exceeds the native capture byte bound",
        ));
    }
    let pin = text(&sources["capsule_digest"], FIELD)?;
    let graph_hash = text(&sources["graph_input_hash"], FIELD)?;
    if !valid_hash(pin) || !valid_hash(graph_hash) {
        return Err(invalid(
            FIELD,
            "source capsule identities must be canonical SHA-256 hashes",
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| invalid(FIELD, "invalid source capsule base64 encoding"))?;
    if bytes.len() > MAX_PAYLOAD_BYTES / 4 * 3 {
        return Err(invalid(
            FIELD,
            "source capsule exceeds the native capture byte bound",
        ));
    }
    if base64::engine::general_purpose::STANDARD.encode(&bytes) != encoded {
        return Err(invalid(
            FIELD,
            "noncanonical source capsule base64 encoding",
        ));
    }
    if !ct_str_eq(&capsule_digest(&bytes), pin) {
        return Err(invalid(
            FIELD,
            "source capsule digest does not match captured bytes",
        ));
    }
    Ok((bytes, graph_hash))
}

// FrankenEngine keeps admitted JavaScript unchanged except for a leading
// hashbang (possibly preceded by a BOM), which becomes byte-for-byte spaces up
// to the first ECMAScript line terminator. Compare that result without copying
// or evaluating the source. TypeScript preparation remains engine-owned.
fn javascript_source_matches(source: &str, prepared: &str) -> bool {
    if !source
        .strip_prefix('\u{feff}')
        .unwrap_or(source)
        .starts_with("#!")
    {
        return source == prepared;
    }
    let line_end = source
        .find(['\n', '\r', '\u{2028}', '\u{2029}'])
        .unwrap_or(source.len());
    prepared.len() == source.len()
        && prepared.as_bytes()[..line_end]
            .iter()
            .all(|byte| *byte == b' ')
        && prepared.as_bytes()[line_end..] == source.as_bytes()[line_end..]
}

// The producer selects a Script goal only for a JavaScript file. A dot
// at the start of the final component alone does not give it an extension.
fn javascript_entry_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    match name.rsplit_once('.') {
        None | Some(("", _)) => true,
        Some((_, ext)) => matches!(ext, "js" | "cjs" | "mjs"),
    }
}

/// Check native entry identity, package conditions and retained UTF-8 source.
/// Admitted JavaScript must match its prepared entry bytes. TypeScript source
/// preparation and graph reconstruction still require native replay.
pub(super) fn verify_capture_binding(
    value: &Value,
    package: &Value,
    orchestrator: &Value,
) -> Result<()> {
    let (bytes, graph_hash) = decode_sources(value)?;
    let frame = verify_frame(&bytes, Some(graph_hash), None)?;
    let root = absolute_path_parts(text(&package["module_root"], FIELD)?)
        .ok_or_else(|| invalid(FIELD, "frozen capture requires an absolute module origin"))?;
    let source_file = absolute_path_parts(text(&package["source_file"], FIELD)?)
        .ok_or_else(|| invalid(FIELD, "frozen capture requires an absolute entry identity"))?;
    let entry = frame.selected_entry()?;
    // Directory inputs sign the regular file selected by their retained
    // control observations. Exact file captures keep their original spelling,
    // including file aliases in historical signed admissions.
    let signed_entry = if entry.directory_operand {
        entry.physical
    } else {
        &frame.header.entrypoint
    };
    if !source_file.starts_with(&root)
        || source_file.len() <= root.len()
        || source_file[root.len()..].join("/") != signed_entry
    {
        return Err(invalid(
            FIELD,
            "source capsule entry differs from the captured package",
        ));
    }

    let mut conditions = BTreeSet::new();
    if let Some(value) = orchestrator.get("module_conditions") {
        let values = array(value, FIELD)?;
        if values.len() > 62 {
            return Err(invalid(
                FIELD,
                "captured package conditions exceed their bound",
            ));
        }
        for value in values {
            let condition = text(value, FIELD)?;
            if condition.is_empty()
                || condition.len() > 128
                || condition.chars().any(char::is_control)
            {
                return Err(invalid(FIELD, "captured package conditions are invalid"));
            }
            conditions.insert(condition);
        }
    }
    if frame.header.options.conditions.is_some()
        || !conditions.iter().copied().eq(frame
            .header
            .options
            .additional_conditions
            .iter()
            .map(String::as_str))
    {
        return Err(invalid(
            FIELD,
            "source capsule conditions differ from captured settings",
        ));
    }

    let physical_path = entry.physical;
    let source = std::str::from_utf8(entry.source)
        .map_err(|_| invalid(FIELD, "source capsule entry is not valid UTF-8"))?;
    let package_source = text(&package["source"], FIELD)?;
    // Both CommonJS and a global Script parse under the Script grammar.
    // Only the latter lacks the wrapper. Older metadata-only evidence may
    // omit both settings, but cannot select a Script or certify empty code.
    let blank = package_source.trim().is_empty();
    let script = match (
        orchestrator.get("parse_goal"),
        orchestrator.get("commonjs_entry"),
    ) {
        (None, None) if !blank => false,
        (Some(Value::String(goal)), Some(Value::Bool(commonjs))) => match goal.as_str() {
            "Script" => !commonjs,
            "Module" if !commonjs => false,
            _ => return Err(invalid(FIELD, "invalid captured entry goal")),
        },
        _ => return Err(invalid(FIELD, "incomplete captured entry goal")),
    };
    if script != frame.header.options.script_entry
        || (script && !javascript_entry_path(physical_path))
    {
        return Err(invalid(
            FIELD,
            "source capsule entry goal differs from execution",
        ));
    }
    let declaration = [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| physical_path.ends_with(suffix));
    let typed = !declaration
        && [".ts", ".mts", ".cts"]
            .iter()
            .any(|suffix| physical_path.ends_with(suffix));
    // Both file formats preserve the exact bytes of a blank input apart
    // from the hashbang. Type-only declarations emit an explicit statement.
    // A blank package cannot rely on general TypeScript transformation or
    // contain NEL, which Rust trims but ECMAScript treats as input.
    if blank
        && ((!typed && !javascript_entry_path(physical_path))
            || package_source.contains('\u{85}')
            || !javascript_source_matches(source, package_source))
    {
        return Err(invalid(
            FIELD,
            "blank prepared entry differs from its source",
        ));
    }
    if !blank && !typed && !javascript_source_matches(source, package_source) {
        return Err(invalid(
            FIELD,
            "source capsule entry bytes differ from captured execution",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn verify(value: &Value) -> Result<()> {
    let (bytes, graph_hash) = decode_sources(value)?;
    verify_frame(&bytes, Some(graph_hash), None).map(|_| ())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    fn producer_vectors() -> Vec<Value> {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/module_source_capsules.json"
        ))
        .unwrap();
        assert_eq!(fixture["execution_performed"], false);
        fixture["vectors"].as_array().unwrap().clone()
    }

    // Exact preimage recovered from the retained producer vector (commit
    // 642ab64fd638b21f493deb2cea12c9c605257853). Its fixed v2 hash is checked
    // independently; this is not a newly executed native workload.
    fn producer_graph_report() -> Vec<u8> {
        include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json").to_vec()
    }

    fn graph_capsule() -> Vec<u8> {
        decode_sources(&producer_vectors()[2]["module_sources"])
            .unwrap()
            .0
    }

    #[test]
    fn graph_commitment_recomputes_retained_producer_preimage_without_semantic_claims() {
        let capsule = graph_capsule();
        for report in [
            producer_graph_report(),
            serde_json::to_vec(&serde_json::from_slice::<Value>(&producer_graph_report()).unwrap())
                .unwrap(),
        ] {
            let facts = inspect_graph_report(&capsule, &report).unwrap();
            assert_eq!(
                facts.graph_input_hash,
                "sha256:5a28658ea038488586da68c54c902aefcb2fa9bff17fc80fcca87abc801dedea"
            );
            assert!(facts.graph_hash_recomputed);
            assert!(!facts.graph_semantics_reconstructed);
            assert_eq!(facts.module_count, 3);
            assert_eq!(facts.edge_count, 2);
            assert_eq!(facts.observation_count, 10);
            assert_eq!(facts.capsule_digest, capsule_digest(&capsule));
            assert!(
                !inspect_authenticated(&capsule)
                    .unwrap()
                    .graph_hash_recomputed
            );
            let output = serde_json::to_string(&facts).unwrap();
            assert!(!output.contains("packages/workspace"));
            assert!(!format!("{facts:?}").contains("import 'workspace'"));
        }
    }

    #[test]
    fn graph_commitment_rejects_tampered_reordered_and_foreign_witnesses() {
        let original: Value = serde_json::from_slice(&producer_graph_report()).unwrap();
        let capsule = graph_capsule();
        let changes = [
            (
                "/schema_version",
                json!("franken-node/module-source-graph/v3"),
            ),
            ("/input_hash", json!(format!("sha256:{}", "1".repeat(64)))),
            ("/entrypoint", json!("packages/workspace/main.mjs")),
            ("/options/symlink_policy", json!("reject")),
            ("/options/conditions", json!(["node", "import"])),
            ("/modules/0/content_sha256", json!("0".repeat(64))),
            ("/modules/0/content_bytes", json!(18)),
            ("/edges/0/specifier", json!("forged-request")),
            ("/edges/0/site/end_byte", json!(20)),
            (
                "/edges/0/mappings/0/selection/target",
                json!("./forged.mjs"),
            ),
            (
                "/edges/0/mappings/0/input_hash",
                json!(format!("sha256:{}", "0".repeat(64))),
            ),
            ("/probes/3/link_target", json!("../foreign")),
            ("/fully_resolved", json!(false)),
            ("/runtime_completeness", json!(true)),
            ("/type_resolution_performed", json!(true)),
            ("/execution_performed", json!(true)),
            ("/release_certification", json!(true)),
        ];
        for (pointer, replacement) in changes {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err(),
                "{pointer}"
            );
        }
        for field in ["modules", "edges", "probes"] {
            let mut changed = original.clone();
            changed[field].as_array_mut().unwrap().reverse();
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
        }
        let foreign = decode_sources(&producer_vectors()[0]["module_sources"])
            .unwrap()
            .0;
        assert!(inspect_graph_report(&foreign, &producer_graph_report()).is_err());
    }

    fn reseal_graph_witness(value: &Value) -> (Vec<u8>, Vec<u8>) {
        let mut report: GraphReport = serde_json::from_value(value.clone()).unwrap();
        report.input_hash.clear();
        let mut hash = Sha256::new();
        let domain: &[u8] = match report.schema_version.as_str() {
            "franken-node/module-source-graph/v2" => b"franken-node/module-source-graph/v2\0",
            "franken-node/module-source-graph/v3" => b"franken-node/module-source-graph/v3\0",
            _ => panic!("unsupported test witness schema"),
        };
        hash.update(domain);
        hash.update(serde_json::to_vec(&report).unwrap());
        report.input_hash = format!("sha256:{}", hex::encode(hash.finalize()));
        let (mut header, payload) = decode(&producer_vectors()[2]["module_sources"]);
        header.graph_hash.clone_from(&report.input_hash);
        (
            frame(&serde_json::to_vec(&header).unwrap(), &payload),
            serde_json::to_vec(&report).unwrap(),
        )
    }

    // These are graph-wire mutation controls, not assertions that the retained
    // producer's parser would derive a different request from its old sources.
    // Native producer-to-reader conformance is a separate integration boundary.
    fn normalized_dirname_graph_report() -> Value {
        let mut report: Value = serde_json::from_slice(&producer_graph_report()).unwrap();
        report["schema_version"] = json!("franken-node/module-source-graph/v3");
        let edge = &mut report["edges"][0];
        edge["kind"] = json!("require");
        edge["specifier"] = json!("./packages/workspace/main.mjs");
        edge["normalized_dirname_request"] = json!(true);
        edge["conditions"] = json!(["node", "require"]);
        edge["mappings"] = json!([]);
        report
    }

    fn resolved_filename_graph_report() -> Value {
        let mut report = normalized_dirname_graph_report();
        let outer = &mut report["edges"][0];
        outer
            .as_object_mut()
            .unwrap()
            .remove("normalized_dirname_request");
        outer["deferred_or_conditional"] = json!(true);
        let mut site = outer["site"].clone();
        site["start_byte"] = json!(site["start_byte"].as_u64().unwrap() + 1);
        site["end_byte"] = json!(site["end_byte"].as_u64().unwrap() - 1);
        site["column"] = json!(site["column"].as_u64().unwrap() + 1);
        outer["resolved_filename_request"] = site.clone();
        let mut inner = outer.clone();
        inner
            .as_object_mut()
            .unwrap()
            .remove("resolved_filename_request");
        inner["kind"] = json!("require_resolve");
        inner["specifier"] = json!("workspace");
        inner["site"] = site;
        let target = inner["target"].clone();
        let module = report["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["id"] == target)
            .unwrap();
        report["resolution_targets"] = json!([{
            "id": target,
            "content_sha256": module["content_sha256"],
            "content_bytes": module["content_bytes"],
        }]);
        report["edges"].as_array_mut().unwrap().insert(1, inner);
        report
    }

    #[test]
    fn graph_commitment_binds_filename_load_to_separate_nested_lookup() {
        let source = resolved_filename_graph_report();
        let (capsule, report) = reseal_graph_witness(&source);
        let facts = inspect_graph_report(&capsule, &report).unwrap();
        assert!(facts.graph_hash_recomputed);
        assert!(!facts.graph_semantics_reconstructed);
        assert_eq!(facts.edge_count, 3);
        let mut changed: Value = serde_json::from_slice(&report).unwrap();
        changed["edges"][0]
            .as_object_mut()
            .unwrap()
            .remove("resolved_filename_request");
        assert!(inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err());
    }

    #[test]
    fn graph_commitment_rejects_resealed_filename_load_authority_substitution() {
        let source = resolved_filename_graph_report();
        for (pointer, value) in [
            (
                "/schema_version",
                json!("franken-node/module-source-graph/v2"),
            ),
            ("/edges/0/kind", json!("dynamic_import")),
            ("/edges/0/specifier", json!("./lib.js")),
            ("/edges/0/dirname_request", json!(true)),
            ("/edges/0/normalized_dirname_request", json!(true)),
            ("/edges/0/deferred_or_conditional", json!(false)),
            (
                "/edges/0/commonjs_search",
                json!({"kind":"paths","paths":[""]}),
            ),
            ("/edges/0/import_attributes", json!({"type":"json"})),
            ("/edges/0/resolved_filename_request/start_byte", json!(0)),
            ("/edges/0/resolved_filename_request/end_byte", json!(0)),
            ("/edges/0/resolved_filename_request/column", json!(999)),
            ("/edges/1/kind", json!("require")),
            ("/edges/1/deferred_or_conditional", json!(false)),
            ("/edges/1/commonjs_search", json!({"kind":"lookup_paths"})),
            ("/edges/1/import_attributes", json!({"type":"json"})),
            ("/edges/1/target", source["resolved_entrypoint"].clone()),
        ] {
            let mut changed = source.clone();
            let (parent, field) = pointer.rsplit_once('/').unwrap();
            changed.pointer_mut(parent).unwrap()[field] = value;
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(
                inspect_graph_report(&capsule, &report).is_err(),
                "{pointer}"
            );
        }
        let mut missing = source;
        missing["edges"].as_array_mut().unwrap().remove(1);
        missing
            .as_object_mut()
            .unwrap()
            .remove("resolution_targets");
        let (capsule, report) = reseal_graph_witness(&missing);
        assert!(inspect_graph_report(&capsule, &report).is_err());
    }

    fn stored_filename_graph_report() -> Value {
        let mut report = resolved_filename_graph_report();
        let lookup = json!({"start_byte":1,"end_byte":7,"line":1,"column":2});
        report["edges"][0]["site"] = json!({"start_byte":9,"end_byte":19,"line":1,"column":10});
        report["edges"][0]["resolved_filename_request"] = lookup.clone();
        report["edges"][0]["resolved_filename_binding"] =
            json!({"start_byte":0,"end_byte":8,"line":1,"column":1});
        report["edges"][1]["site"] = lookup;
        // The lookup now precedes the executable load in canonical site order.
        report["edges"].as_array_mut().unwrap().swap(0, 1);
        report
    }

    #[test]
    fn graph_commitment_binds_stored_filename_declaration_without_semantic_claims() {
        let source = stored_filename_graph_report();
        let (capsule, report) = reseal_graph_witness(&source);
        let facts = inspect_graph_report(&capsule, &report).unwrap();
        assert!(facts.graph_hash_recomputed);
        assert!(!facts.graph_semantics_reconstructed);
        assert_eq!(facts.edge_count, 3);
        // A structurally valid change still alters the authenticated preimage.
        let mut changed: Value = serde_json::from_slice(&report).unwrap();
        changed["edges"][1]["resolved_filename_binding"]["column"] = json!(2);
        assert!(inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err());
    }

    #[test]
    fn graph_commitment_rejects_resealed_stored_filename_origin_substitution() {
        let source = stored_filename_graph_report();
        for (pointer, value) in [
            (
                "/schema_version",
                json!("franken-node/module-source-graph/v2"),
            ),
            ("/edges/1/resolved_filename_binding/start_byte", json!(1)),
            ("/edges/1/resolved_filename_binding/end_byte", json!(6)),
            ("/edges/1/resolved_filename_binding/end_byte", json!(10)),
            ("/edges/1/resolved_filename_binding/end_byte", json!(20)),
            ("/edges/1/resolved_filename_binding/line", json!(0)),
            ("/edges/1/resolved_filename_binding/column", json!(0)),
            (
                "/edges/1/resolved_filename_binding",
                source["edges"][1]["site"].clone(),
            ),
            ("/edges/1/resolved_filename_request/column", json!(999)),
            ("/edges/1/site/start_byte", json!(7)),
            ("/edges/1/importer", source["edges"][1]["target"].clone()),
            ("/edges/1/kind", json!("dynamic_import")),
            ("/edges/1/deferred_or_conditional", json!(false)),
            ("/edges/0/target", source["resolved_entrypoint"].clone()),
            ("/edges/0/conditions", json!(["require"])),
            (
                "/edges/0/resolved_filename_binding",
                source["edges"][1]["resolved_filename_binding"].clone(),
            ),
        ] {
            let mut changed = source.clone();
            let (parent, field) = pointer.rsplit_once('/').unwrap();
            changed.pointer_mut(parent).unwrap()[field] = value;
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(
                inspect_graph_report(&capsule, &report).is_err(),
                "{pointer}"
            );
        }
        for marker in ["resolved_filename_binding", "resolved_filename_request"] {
            let mut changed = source.clone();
            changed["edges"][1].as_object_mut().unwrap().remove(marker);
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(
                inspect_graph_report(&capsule, &report).is_err(),
                "missing {marker}"
            );
        }
        let mut substituted = source.clone();
        substituted["edges"][1]["target"] = source["resolved_entrypoint"].clone();
        substituted["edges"][1]["specifier"] = json!("./app.mjs");
        let (capsule, report) = reseal_graph_witness(&substituted);
        assert!(inspect_graph_report(&capsule, &report).is_err());
        let mut missing = source;
        missing["edges"].as_array_mut().unwrap().remove(0);
        missing
            .as_object_mut()
            .unwrap()
            .remove("resolution_targets");
        let (capsule, report) = reseal_graph_witness(&missing);
        assert!(inspect_graph_report(&capsule, &report).is_err());
    }

    #[test]
    fn stored_filename_orphans_are_invalid_in_refused_and_legacy_reports() {
        for schema in [
            "franken-node/module-source-graph/v2",
            "franken-node/module-source-graph/v3",
        ] {
            for refused in [false, true] {
                let mut source = stored_filename_graph_report();
                source["schema_version"] = json!(schema);
                source["edges"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("resolved_filename_request");
                if refused {
                    // Keep the ordinary executable route so the refusal does
                    // not merely fail inventory reachability before this check.
                    let mut executable = source["edges"][1].clone();
                    executable
                        .as_object_mut()
                        .unwrap()
                        .remove("resolved_filename_binding");
                    source["edges"]
                        .as_array_mut()
                        .unwrap()
                        .insert(2, executable);
                    source["edges"][1]["state"] = json!("non_literal");
                    source["edges"][1]["specifier"] = Value::Null;
                    source["edges"][1]["target"] = Value::Null;
                    source["fully_resolved"] = json!(false);
                }
                let (capsule, report) = reseal_graph_witness(&source);
                let error = inspect_graph_report(&capsule, &report).err().unwrap();
                assert!(
                    error
                        .to_string()
                        .contains("stored filename binding has no metadata lookup"),
                    "schema={schema} refused={refused}: {error}"
                );
            }
        }
    }

    fn make_lookup_only_graph(report: &mut Value) {
        let target = report["edges"][0]["target"].clone();
        let location = report["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["id"] == target)
            .unwrap();
        report["resolution_targets"] = json!([{
            "id": target, "content_sha256": location["content_sha256"],
            "content_bytes": location["content_bytes"],
        }]);
        report["edges"].as_array_mut().unwrap().truncate(1);
        let entry = report["resolved_entrypoint"].clone();
        report["modules"]
            .as_array_mut()
            .unwrap()
            .retain(|module| module["id"] == entry);
    }

    #[test]
    fn full_graph_requires_executable_reachability_and_separate_filename_authority() {
        let mut lookup = normalized_dirname_graph_report();
        lookup["edges"][0]["kind"] = json!("require_resolve");
        make_lookup_only_graph(&mut lookup);
        let check = |graph: &Value| {
            let (capsule, report) = reseal_graph_witness(graph);
            inspect_graph_report(&capsule, &report).is_ok()
        };
        assert!(check(&lookup));

        // URL resolution and lookup-path discovery name no executable file.
        for (kind, extra_key, extra_value) in [
            (
                "import_meta_resolve",
                "resolved_url",
                json!({"kind":"absolute","url":"node:fs"}),
            ),
            (
                "require_resolve",
                "commonjs_search",
                json!({"kind":"lookup_paths"}),
            ),
        ] {
            let mut metadata = lookup.clone();
            metadata
                .as_object_mut()
                .unwrap()
                .remove("resolution_targets");
            let edge = &mut metadata["edges"][0];
            edge.as_object_mut()
                .unwrap()
                .remove("normalized_dirname_request");
            edge["kind"] = json!(kind);
            edge["specifier"] = json!(if kind == "import_meta_resolve" {
                "node:fs"
            } else {
                "workspace"
            });
            if kind == "import_meta_resolve" {
                edge["conditions"] = json!(["node", "import"]);
            }
            edge[extra_key] = extra_value;
            edge["target"] = Value::Null;
            assert!(check(&metadata));
        }
        let mut unresolved = lookup.clone();
        unresolved
            .as_object_mut()
            .unwrap()
            .remove("resolution_targets");
        unresolved["edges"][0]["state"] = json!("unresolved");
        unresolved["edges"][0]["target"] = Value::Null;
        unresolved["edges"][0]["error"] = json!({"code":"MODULE_NOT_FOUND","detail":"absent"});
        unresolved["fully_resolved"] = json!(false);
        assert!(check(&unresolved));

        let mut changed = lookup.clone();
        changed["edges"][0]["kind"] = json!("require");
        assert!(!check(&changed));
        let mut changed = normalized_dirname_graph_report();
        // All file digests and individual edges still match inventory, but
        // the dependency subgraph is disconnected from the entry.
        changed["edges"].as_array_mut().unwrap().remove(0);
        assert!(!check(&changed));
        let mut changed = normalized_dirname_graph_report();
        changed["edges"][0]["state"] = json!("unresolved");
        changed["fully_resolved"] = json!(false);
        assert!(!check(&changed));

        let mut cyclic = normalized_dirname_graph_report();
        let mut edge = cyclic["edges"][1].clone();
        edge["importer"] = cyclic["edges"][1]["target"].clone();
        edge["target"] = cyclic["resolved_entrypoint"].clone();
        edge["site"] = json!({"start_byte":0,"end_byte":0,"line":1,"column":1});
        cyclic["edges"].as_array_mut().unwrap().insert(1, edge);
        assert!(check(&cyclic));
    }

    #[test]
    fn graph_commitment_authenticates_normalized_commonjs_request_spelling() {
        for (kind, specifier) in [
            ("require", "./packages/workspace/main.mjs"),
            ("require_resolve", "./packages/workspace/"),
            ("require", "."),
            ("require_resolve", "./"),
        ] {
            let mut source = normalized_dirname_graph_report();
            source["edges"][0]["kind"] = json!(kind);
            source["edges"][0]["specifier"] = json!(specifier);
            if kind == "require_resolve" {
                // Filename lookup observes only the location; the dependency's
                // body and its own imports are outside the executable graph.
                make_lookup_only_graph(&mut source);
            }
            let (capsule, report) = reseal_graph_witness(&source);
            let facts = inspect_graph_report(&capsule, &report).unwrap();
            assert!(facts.graph_hash_recomputed);
            assert!(!facts.graph_semantics_reconstructed);

            // The marker and spelling are both signed-commitment inputs:
            // neither can be changed while retaining the original capsule pin.
            let authenticated: Value = serde_json::from_slice(&report).unwrap();
            let mut changed = authenticated.clone();
            changed["edges"][0]["specifier"] = json!("./substituted.cjs");
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
            let mut changed = authenticated;
            changed["edges"][0]
                .as_object_mut()
                .unwrap()
                .remove("normalized_dirname_request");
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
        }
    }

    #[test]
    fn graph_commitment_rejects_resealed_ambiguous_normalized_requests() {
        let original = normalized_dirname_graph_report();
        for (pointer, replacement) in [
            (
                "/schema_version",
                json!("franken-node/module-source-graph/v2"),
            ),
            ("/edges/0/dirname_request", json!(true)),
            ("/edges/0/kind", json!("static_import")),
            ("/edges/0/kind", json!("reexport")),
            ("/edges/0/kind", json!("dynamic_import")),
            ("/edges/0/kind", json!("import_meta_resolve")),
            ("/edges/0/state", json!("type_only")),
            ("/edges/0/specifier", Value::Null),
            ("/edges/0/specifier", json!("workspace")),
            ("/edges/0/specifier", json!("../outside.cjs")),
            ("/edges/0/specifier", json!("/absolute.cjs")),
            ("/edges/0/specifier", json!("./sub/../other.cjs")),
            ("/edges/0/specifier", json!("./sub//other.cjs")),
            ("/edges/0/specifier", json!("./.git/config")),
            ("/edges/0/specifier", json!("./.beads/issues.jsonl")),
            ("/edges/0/import_attributes", json!({"type": "json"})),
            ("/edges/0/commonjs_search", json!({"kind": "lookup_paths"})),
        ] {
            let mut changed = original.clone();
            // Optional marker fields are absent in the original wire value.
            let key = pointer.rsplit('/').next().unwrap();
            if pointer.starts_with("/edges/0/") {
                changed["edges"][0][key] = replacement;
            } else {
                changed[key] = replacement;
            }
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(
                inspect_graph_report(&capsule, &report).is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn package_branches_bind_conditions_arrays_and_wildcard_substitution() {
        let source = br##"{"exports":{"./features/*.js":[null,{"import":{"default":"./esm/*/*.mjs"}}]},"imports":{"#alias/*":"dep/*","#/*":"./constant.js"}}"##;
        let manifest =
            GraphManifest::from_source(&[b"\xef\xbb\xbf".as_slice(), source].concat()).unwrap();
        let mut mapping = json!({
            "manifest": "package.json", "input_hash": manifest.hash, "kind": "exports",
            "request": "./features/nested/name.js",
            "selection": {
                "matched_key": "./features/*.js", "target_kind": "package_relative",
                "target": "./esm/nested/name/nested/name.mjs",
                "branch": [
                    {"kind": "array_index", "value": 1},
                    {"kind": "condition", "value": "import"},
                    {"kind": "condition", "value": "default"}
                ]
            }
        });
        let matches = |m: &Value, conditions: &[&str]| {
            manifest.contains_selection(
                &serde_json::from_value(m.clone()).unwrap(),
                &conditions
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert!(matches(&mapping, &["node", "import"]));
        assert!(!matches(&mapping, &["node", "require"]));
        for (path, value) in [
            ("/request", json!("./features/.js")),
            ("/selection/branch/0/value", json!(0)),
            ("/selection/branch/1/value", json!("node")),
            ("/selection/target", json!("./esm/nested/name/*.mjs")),
            ("/selection/target_kind", json!("external_package")),
        ] {
            let mut altered = mapping.clone();
            *altered.pointer_mut(path).unwrap() = value;
            assert!(!matches(&altered, &["node", "import"]), "{path}");
        }
        mapping["kind"] = json!("imports");
        mapping["request"] = json!("#alias/core");
        mapping["selection"] = json!({
            "matched_key": "#alias/*", "branch": [],
            "target": "dep/core", "target_kind": "external_package",
        });
        assert!(matches(&mapping, &[]));

        mapping["request"] = json!("#/feature");
        mapping["selection"] = json!({
            "matched_key": "#/*", "branch": [],
            "target": "./constant.js", "target_kind": "package_relative",
        });
        assert!(matches(&mapping, &[]));
        for invalid in ["#/", "#/feature/"] {
            mapping["request"] = json!(invalid);
            assert!(!matches(&mapping, &[]));
        }
    }

    #[test]
    fn mappings_must_use_the_winning_subpath_key_even_when_it_blocks_the_request() {
        fn accepts(source: &str, kind: &str, request: &str, key: &str) -> bool {
            let manifest = GraphManifest::from_source(source.as_bytes()).unwrap();
            let mapping = serde_json::from_value(json!({
                "manifest": "package.json", "input_hash": manifest.hash, "kind": kind,
                "request": request,
                "selection": {
                    "matched_key": key, "target_kind": "package_relative",
                    "target": "./selected.js", "branch": []
                }
            }))
            .unwrap();
            manifest.contains_selection(&mapping, &[])
        }
        let exports = r#"{"exports":{
            "./*":"./selected.js","./lib/*":"./selected.js","./lib/*.js":"./selected.js",
            "./lib/internal/*":null,"./lib/private.js":null,"./lib/exact.js":"./selected.js"
        }}"#;
        assert!(accepts(
            exports,
            "exports",
            "./lib/exact.js",
            "./lib/exact.js"
        ));
        assert!(accepts(exports, "exports", "./lib/α.js", "./lib/*.js"));
        assert!(accepts(exports, "exports", "./lib/α", "./lib/*"));
        for (request, key) in [
            ("./lib/exact.js", "./lib/*.js"),
            ("./lib/private.js", "./lib/*.js"),
            ("./lib/private.js", "./*"),
            ("./lib/internal/α.js", "./lib/*.js"),
            ("./lib/α.js", "./lib/*"),
            ("./lib/α", "./*"),
        ] {
            assert!(
                !accepts(exports, "exports", request, key),
                "{request} {key}"
            );
        }
        let imports = r##"{"imports":{"#/*":"./selected.js","#/x/*":null}}"##;
        assert!(accepts(imports, "imports", "#/x", "#/*"));
        assert!(!accepts(imports, "imports", "#/x/name", "#/*"));

        let mixed = r#"{"exports":{"default":"./other.js","./x":"./selected.js"}}"#;
        assert!(!accepts(mixed, "exports", "./x", "./x"));
    }

    #[test]
    fn graph_commitment_binds_complete_observations_even_when_report_hash_is_resealed() {
        let original: Value = serde_json::from_slice(&producer_graph_report()).unwrap();
        for (pointer, replacement) in [
            ("/probes/0/path", json!("wrong-root")),
            ("/probes/1/sha256", json!("1".repeat(64))),
            ("/probes/1/bytes", json!(18)),
            ("/probes/3/link_target", json!("../foreign")),
            ("/probes/4/kind", json!("directory")),
            ("/modules/1/content_sha256", json!("2".repeat(64))),
            (
                "/resolved_entrypoint/path",
                json!("packages/workspace/main.mjs"),
            ),
            ("/edges/0/importer/path", json!("unrecorded.mjs")),
            ("/edges/0/target/path", json!("unrecorded.mjs")),
            ("/edges/0/site/start_byte", json!(20)),
            (
                "/edges/0/mappings/0/input_hash",
                json!(format!("sha256:{}", "3".repeat(64))),
            ),
            (
                "/edges/0/mappings/0/manifest",
                json!("unrecorded/package.json"),
            ),
            ("/edges/0/conditions", json!(["node", "require"])),
            ("/edges/0/mappings/0/request", json!("./other")),
            ("/edges/0/mappings/0/kind", json!("imports")),
            (
                "/edges/0/mappings/0/selection/target",
                json!("./different.mjs"),
            ),
            (
                "/edges/0/mappings/0/selection/matched_key",
                json!("./absent"),
            ),
            (
                "/edges/0/mappings/0/selection/branch",
                json!([{"kind":"array_index","value":0}]),
            ),
            ("/fully_resolved", json!(false)),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(
                inspect_graph_report(&capsule, &report).is_err(),
                "{pointer}"
            );
        }
        for remove in [true, false] {
            let mut changed = original.clone();
            let probes = changed["probes"].as_array_mut().unwrap();
            if remove {
                probes.pop();
            } else {
                probes.push(json!({"path":"z","kind":"missing","bytes":null,"sha256":null}));
            }
            let (capsule, report) = reseal_graph_witness(&changed);
            assert!(inspect_graph_report(&capsule, &report).is_err());
        }
    }

    #[test]
    fn graph_commitment_rejects_ambiguous_unknown_and_noncanonical_fields() {
        let original: Value = serde_json::from_slice(&producer_graph_report()).unwrap();
        let capsule = graph_capsule();
        let duplicate = producer_graph_report();
        let duplicate = String::from_utf8(duplicate).unwrap().replacen(
            "\"scope\":",
            "\"scope\":\"ignored\", \"scope\":",
            1,
        );
        assert!(inspect_graph_report(&capsule, duplicate.as_bytes()).is_err());
        for pointer in ["", "/options", "/modules/0", "/edges/0", "/probes/0"] {
            let mut changed = original.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unrecognized".into(), json!(true));
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
        }
        for (pointer, field, value) in [
            ("", "resolution_targets", json!([])),
            ("/edges/0", "dirname_request", json!(false)),
            ("/edges/0", "normalized_dirname_request", json!(false)),
            ("/edges/0", "resolved_url", Value::Null),
            ("/edges/0", "commonjs_search", Value::Null),
            ("/edges/0", "import_attributes", json!({})),
        ] {
            let mut changed = original.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(field.into(), value);
            assert!(
                inspect_graph_report(&capsule, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
        }
        let mut missing = original;
        missing["probes"][0]
            .as_object_mut()
            .unwrap()
            .remove("sha256");
        assert!(inspect_graph_report(&capsule, &serde_json::to_vec(&missing).unwrap()).is_err());
        assert!(
            inspect_graph_report(&capsule, &vec![b' '; MAX_SOURCE_GRAPH_REPORT_BYTES + 1]).is_err()
        );
        assert!(inspect_graph_report(&capsule, b"").is_err());
    }

    pub(crate) fn producer_sources() -> Value {
        producer_vectors()[0]["module_sources"].clone()
    }

    pub(crate) fn producer_package() -> Value {
        let source = producer_vectors()[0]["project_files"]["app.mjs"].clone();
        json!({
            "extension_id":"test",
            "source":source,
            "capabilities":["builtin"],
            "module_root":"/captured",
            "source_file":"/captured/app.mjs"
        })
    }

    fn entry_sources(
        entrypoint: &str,
        files: &[(&str, &str)],
        directories: &[&str],
        links: &[(&str, &str)],
    ) -> Value {
        let mut inputs = BTreeMap::new();
        inputs.insert("", (Content::Directory, None));
        for path in directories {
            inputs.insert(*path, (Content::Directory, None));
        }
        for (path, source) in files {
            inputs.insert(
                *path,
                (
                    Content::File {
                        bytes: source.len(),
                        sha256: hex::encode(Sha256::digest(source.as_bytes())),
                    },
                    Some(source.as_bytes()),
                ),
            );
        }
        for (path, target) in links {
            inputs.insert(
                *path,
                (
                    Content::Symlink {
                        target: (*target).into(),
                        sha256: hex::encode(Sha256::digest(target.as_bytes())),
                    },
                    None,
                ),
            );
        }
        let mut payload = Vec::new();
        let inputs = inputs
            .into_iter()
            .map(|(path, (content, source))| {
                if let Some(source) = source {
                    payload.extend_from_slice(source);
                }
                Input {
                    path: path.into(),
                    content,
                }
            })
            .collect();
        sources_from_parts(
            &Header {
                schema_version: SCHEMA.into(),
                graph_hash: format!("sha256:{}", "e".repeat(64)),
                entrypoint: entrypoint.into(),
                options: Options {
                    symlink_policy: SymlinkPolicy::Contained,
                    script_entry: false,
                    conditions: None,
                    additional_conditions: Vec::new(),
                },
                inputs,
            },
            &payload,
        )
    }

    pub(crate) fn entry_bytes_sources(entry: &str, raw: &[u8]) -> Value {
        let (mut header, _) = decode(&entry_sources(entry, &[(entry, "")], &[], &[]));
        header
            .inputs
            .iter_mut()
            .find(|input| input.path == entry)
            .unwrap()
            .content = Content::File {
            bytes: raw.len(),
            sha256: hex::encode(Sha256::digest(raw)),
        };
        sources_from_parts(&header, raw)
    }

    #[test]
    fn native_entry_binds_the_script_goal_even_when_prepared_bytes_are_identical() {
        for path in ["app.js", "app.mjs", "app.cjs", "main", ".entry"] {
            let raw = "console.log(this === globalThis)";
            let original = entry_bytes_sources(path, raw.as_bytes());
            let (mut header, bytes) = decode(&original);
            header.options.script_entry = true;
            let script = sources_from_parts(&header, &bytes);
            let package = json!({
                "module_root": "/project",
                "source_file": format!("/project/{path}"),
                "source": raw
            });
            let settings = json!({"parse_goal":"Script","commonjs_entry":false});
            verify_capture_binding(&script, &package, &settings).unwrap();
            assert!(verify_capture_binding(&original, &package, &settings).is_err());
            for other in [
                json!({}),
                json!({"parse_goal":"Script"}),
                json!({"parse_goal":"Script","commonjs_entry":true}),
                json!({"parse_goal":"Module","commonjs_entry":false}),
                json!({"parse_goal":"Script","commonjs_entry":"false"}),
                json!({"parse_goal":"Module","commonjs_entry":true}),
            ] {
                assert!(verify_capture_binding(&script, &package, &other).is_err());
            }
        }
        for path in [
            "entry.json",
            "entry.wasm",
            "entry.ts",
            ".entry.ts",
            "entry.d.ts",
        ] {
            let (mut header, bytes) = decode(&entry_bytes_sources(path, b";"));
            header.options.script_entry = true;
            let package = json!({
                "module_root": "/project",
                "source_file": format!("/project/{path}"),
                "source": ";"
            });
            assert!(
                verify_capture_binding(
                    &sources_from_parts(&header, &bytes),
                    &package,
                    &json!({"parse_goal":"Script","commonjs_entry":false}),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn graph_commitment_binds_script_only_to_the_javascript_entry() {
        let seal = |value: &Value| {
            let (_, witness) = reseal_graph_witness(value);
            let report: GraphReport = serde_json::from_slice(&witness).unwrap();
            let (mut header, payload) = decode(&producer_vectors()[2]["module_sources"]);
            header.graph_hash = report.input_hash;
            header.options = report.options;
            let capsule = frame(&serde_json::to_vec(&header).unwrap(), &payload);
            inspect_graph_report(&capsule, &witness)
        };
        let mut report: Value = serde_json::from_slice(&producer_graph_report()).unwrap();
        assert_eq!(report["modules"][0]["id"], report["resolved_entrypoint"]);
        report["options"]["script_entry"] = json!(true);
        assert!(seal(&report).is_err());
        report["modules"][0]["format_hint"] = json!("script");
        let valid = seal(&report).unwrap();
        assert!(valid.graph_hash_recomputed && !valid.graph_semantics_reconstructed);
        let mut wrong = report.clone();
        wrong["modules"][1]["format_hint"] = json!("script");
        assert!(seal(&wrong).is_err());
        wrong = report.clone();
        wrong["modules"][0]["source_language"] = json!("typescript");
        assert!(seal(&wrong).is_err());
        report["options"]
            .as_object_mut()
            .unwrap()
            .remove("script_entry");
        assert!(seal(&report).is_err());
    }

    #[test]
    fn native_entry_binding_checks_real_producer_bytes_and_portable_origins() {
        for (index, vector) in producer_vectors().into_iter().enumerate() {
            let sources = &vector["module_sources"];
            let source = vector["project_files"]["app.mjs"].as_str().unwrap();
            let settings = if index == 1 {
                json!({"module_conditions":["development","unused"]})
            } else {
                json!({})
            };
            for (root, file) in [
                ("/captured", "/captured/app.mjs"),
                ("/", "/app.mjs"),
                ("C:\\captured", "C:\\captured\\app.mjs"),
                ("\\\\host\\share", "\\\\host\\share\\app.mjs"),
            ] {
                let package = json!({"module_root":root,"source_file":file,"source":source});
                verify_capture_binding(sources, &package, &settings).unwrap();
            }
            if index == 1 {
                let package = json!({
                    "module_root":"/captured",
                    "source_file":"/captured/app.mjs",
                    "source":source
                });
                verify_capture_binding(
                    sources,
                    &package,
                    &json!({"module_conditions":["unused","development","development"]}),
                )
                .unwrap();
            }
            let (bytes, graph) = decode_sources(sources).unwrap();
            let summary = inspect_authenticated(&bytes).unwrap();
            assert_eq!(summary.graph_input_hash, graph);
            assert!(!summary.graph_hash_recomputed);
        }
    }

    #[test]
    fn native_entry_conditions_bound_raw_settings_before_set_equivalence() {
        let vector = producer_vectors()[1].clone();
        let sources = &vector["module_sources"];
        let package = json!({
            "module_root":"/captured",
            "source_file":"/captured/app.mjs",
            "source":vector["project_files"]["app.mjs"]
        });
        let mut conditions = vec!["development"; 61];
        conditions.push("unused");
        verify_capture_binding(sources, &package, &json!({"module_conditions":conditions}))
            .unwrap();
        conditions.push("development");
        let error =
            verify_capture_binding(sources, &package, &json!({"module_conditions":conditions}))
                .unwrap_err();
        assert!(error.to_string().contains("conditions exceed their bound"));
    }

    #[test]
    fn native_entry_binding_rejects_resigned_source_path_and_condition_contradictions() {
        let sources = producer_sources();
        let package = producer_package();
        for (field, value) in [
            ("source", json!("throw 'PRIVATE-DIFFERENT-SOURCE';")),
            ("module_root", json!("/PRIVATE-OTHER-PROJECT")),
            ("module_root", json!("captured")),
            ("module_root", Value::Null),
            ("source_file", json!("/captured/PRIVATE-OTHER-ENTRY.mjs")),
            ("source_file", json!("/captured-other/app.mjs")),
            ("source_file", json!("/captured/../app.mjs")),
            ("source_file", Value::Null),
        ] {
            let mut altered = package.clone();
            altered[field] = value;
            let error = verify_capture_binding(&sources, &altered, &json!({})).unwrap_err();
            assert!(!error.to_string().contains("PRIVATE-"));
        }
        for settings in [
            json!({"module_conditions":["development"]}),
            json!({"module_conditions":[""]}),
            json!({"module_conditions":null}),
            json!({"module_conditions":[1]}),
        ] {
            assert!(verify_capture_binding(&sources, &package, &settings).is_err());
        }
        let (mut header, payload) = decode(&sources);
        header.options.conditions = Some(vec!["import".into(), "node".into()]);
        let altered = sources_from_parts(&header, &payload);
        verify(&altered).unwrap();
        assert!(verify_capture_binding(&altered, &package, &json!({})).is_err());
    }

    #[test]
    fn directory_capsules_bind_the_signed_file_and_require_precedence_observations() {
        let program = "module.exports = 42;";
        let root = entry_sources(".", &[("index.js", program)], &[], &[]);
        let (mut header, data) = decode(&root);
        header.inputs.push(Input {
            path: "package.json".into(),
            content: Content::Missing,
        });
        header.inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let sources = sources_from_parts(&header, &data);
        let package = json!({"module_root":"/captured", "source_file":"/captured/index.js", "source":program});
        verify_capture_binding(&sources, &package, &json!({})).unwrap();
        let (bytes, hash) = decode_sources(&sources).unwrap();
        inspect_admitted(&bytes, hash, "index.js").unwrap();
        assert!(inspect_admitted(&bytes, hash, ".").is_err());
        assert!(verify_capture_binding(&root, &package, &json!({})).is_err());

        let files = [
            ("pkg/package.json", r#"{"main":"./lib/entry"}"#),
            ("pkg/lib/entry.js", program),
            ("pkg/index.js", program),
        ];
        let input = entry_sources("pkg", &files, &["pkg", "pkg/lib"], &[]);
        let (mut header, data) = decode(&input);
        for path in ["pkg.js", "pkg/lib/entry"] {
            header.inputs.push(Input {
                path: path.into(),
                content: Content::Missing,
            });
        }
        header.inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let sources = sources_from_parts(&header, &data);
        let package = json!({"module_root":"/captured", "source_file":"/captured/pkg/lib/entry.js", "source":program});
        verify_capture_binding(&sources, &package, &json!({})).unwrap();
        let mut wrong = package.clone();
        wrong["source_file"] = json!("/captured/pkg/index.js");
        assert!(verify_capture_binding(&sources, &wrong, &json!({})).is_err());
        for missing in ["pkg.js", "pkg/lib/entry"] {
            let mut incomplete = header.clone();
            incomplete.inputs.retain(|item| item.path != missing);
            assert!(
                verify_capture_binding(
                    &sources_from_parts(&incomplete, &data),
                    &package,
                    &json!({})
                )
                .is_err()
            );
        }
        let sibling = entry_sources("pkg", &[("pkg.js", program)], &["pkg"], &[]);
        let package =
            json!({"module_root":"/captured", "source_file":"/captured/pkg.js", "source":program});
        verify_capture_binding(&sibling, &package, &json!({})).unwrap();
    }

    #[test]
    fn directory_entry_never_grants_a_package_escape_or_metadata_only_authority() {
        let program = "module.exports = 42;";
        let package = json!({"module_root":"/captured", "source_file":"/captured/other.js", "source":program});
        let input = entry_sources(
            "pkg",
            &[
                ("other.js", program),
                ("pkg/package.json", r#"{"main":"entry.js"}"#),
            ],
            &["pkg"],
            &[("pkg/entry.js", "../other.js")],
        );
        let (mut header, data) = decode(&input);
        header.inputs.push(Input {
            path: "pkg.js".into(),
            content: Content::Missing,
        });
        header.inputs.sort_by(|a, b| a.path.cmp(&b.path));
        assert!(
            verify_capture_binding(&sources_from_parts(&header, &data), &package, &json!({}))
                .is_err()
        );
        for main in [
            "../other.js",
            ".",
            "dir/../../escape",
            ".franken-node/state",
        ] {
            let manifest = serde_json::json!({"main":main}).to_string();
            let root = entry_sources(
                ".",
                &[("package.json", &manifest), ("index.js", program)],
                &[],
                &[],
            );
            let (bytes, hash) = decode_sources(&root).unwrap();
            assert!(inspect_admitted(&bytes, hash, "index.js").is_err());
        }
        let root = entry_sources(".", &[("index.json", "{}")], &[], &[]);
        let (mut header, data) = decode(&root);
        for (path, content) in [
            ("index.js", Content::FileMetadata),
            ("package.json", Content::Missing),
        ] {
            header.inputs.push(Input {
                path: path.into(),
                content,
            });
        }
        header.inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let sources = sources_from_parts(&header, &data);
        let (bytes, hash) = decode_sources(&sources).unwrap();
        assert!(inspect_admitted(&bytes, hash, "index.json").is_err());
    }

    #[test]
    fn native_entry_links_expand_before_parent_segments_without_host_reads() {
        let source = "module.exports = 'physical target';";
        let sources = entry_sources(
            "app.cjs",
            &[
                ("entry.cjs", "module.exports = 'wrong lexical target';"),
                ("nested/entry.cjs", source),
            ],
            &["nested", "nested/deep"],
            &[("app.cjs", "alias/../entry.cjs"), ("alias", "nested/deep")],
        );
        let package = json!({
            "module_root":"/does-not-exist",
            "source_file":"/does-not-exist/app.cjs",
            "source":source
        });
        verify_capture_binding(&sources, &package, &json!({})).unwrap();
        let mut wrong = package.clone();
        wrong["source"] = json!("module.exports = 'wrong lexical target';");
        assert!(verify_capture_binding(&sources, &wrong, &json!({})).is_err());

        let chained = entry_sources(
            "linked/app.cjs",
            &[("nested/entry.cjs", source)],
            &["nested"],
            &[
                ("linked", "nested"),
                ("nested/app.cjs", "./bridge.cjs"),
                ("nested/bridge.cjs", "entry.cjs"),
            ],
        );
        let mut package = package;
        package["source_file"] = json!("/does-not-exist/linked/app.cjs");
        verify_capture_binding(&chained, &package, &json!({})).unwrap();
    }

    #[test]
    fn native_entry_uses_the_physical_source_language_through_links() {
        let raw = "export const n: number = 1;";
        let prepared = "export const n = 1;";
        let sources = entry_sources(
            "alias.js",
            &[("entry.ts", raw)],
            &[],
            &[("alias.js", "entry.ts")],
        );
        let mut package = json!({
            "module_root":"/captured",
            "source_file":"/captured/alias.js",
            "source":prepared
        });
        // A JS-spelled link does not turn a physical TypeScript source into JS.
        verify_capture_binding(&sources, &package, &json!({})).unwrap();
        let sources = entry_sources(
            "alias.ts",
            &[("entry.js", "export const n = 2;")],
            &[],
            &[("alias.ts", "entry.js")],
        );
        package["source_file"] = json!("/captured/alias.ts");
        // A TypeScript-spelled link cannot exempt physical JS from byte checks.
        assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());
    }

    #[test]
    fn native_entry_refuses_incomplete_metadata_and_nonterminating_links() {
        let source = "export default 1;";
        let sources = entry_sources("app.mjs", &[("app.mjs", source)], &[], &[]);
        let package = json!({
            "module_root":"/captured", "source_file":"/captured/app.mjs", "source":source
        });
        for content in [Content::Missing, Content::Directory, Content::FileMetadata] {
            let (mut header, _) = decode(&sources);
            header
                .inputs
                .iter_mut()
                .find(|input| input.path == "app.mjs")
                .unwrap()
                .content = content;
            let altered = sources_from_parts(&header, &[]);
            // A pre-entry forensic capsule may honestly record this state.
            verify(&altered).unwrap();
            assert!(verify_capture_binding(&altered, &package, &json!({})).is_err());
        }
        let omitted = entry_sources("app.mjs", &[], &[], &[]);
        verify(&omitted).unwrap();
        assert!(verify_capture_binding(&omitted, &package, &json!({})).is_err());
        for links in [
            vec![("app.mjs", "../outside.mjs")],
            vec![("app.mjs", "app.mjs")],
            vec![("app.mjs", "loop.mjs"), ("loop.mjs", "app.mjs")],
            vec![("app.mjs", "unknown.mjs")],
        ] {
            let linked = entry_sources("app.mjs", &[], &[], &links);
            verify(&linked).unwrap();
            assert!(verify_capture_binding(&linked, &package, &json!({})).is_err());
        }

        let package = json!({
            "module_root":"/captured",
            "source_file":"/captured/link/app.mjs",
            "source":source
        });
        for target in [
            "d/".repeat(MAX_PATH_DEPTH - 1) + "d",
            "x".repeat(MAX_PATH_BYTES),
        ] {
            let linked = entry_sources("link/app.mjs", &[], &[], &[("link", &target)]);
            verify(&linked).unwrap();
            let error = verify_capture_binding(&linked, &package, &json!({})).unwrap_err();
            assert!(error.to_string().contains("exceeds its path bound"));
        }
    }

    #[test]
    fn native_entry_link_budget_accepts_boundary_and_finite_repeated_links() {
        let source = "export default 1;";
        let mut owned = (0..MAX_LINK_HOPS)
            .map(|index| {
                (
                    format!("chain-{index}"),
                    if index + 1 == MAX_LINK_HOPS {
                        "value.mjs".into()
                    } else {
                        format!("chain-{}", index + 1)
                    },
                )
            })
            .collect::<Vec<_>>();
        let links = owned
            .iter()
            .map(|(path, target)| (path.as_str(), target.as_str()))
            .collect::<Vec<_>>();
        let sources = entry_sources("chain-0", &[("value.mjs", source)], &[], &links);
        let mut package = json!({
            "module_root":"/captured", "source_file":"/captured/chain-0", "source":source
        });
        verify_capture_binding(&sources, &package, &json!({})).unwrap();
        owned.push(("too-many".into(), "chain-0".into()));
        let links = owned
            .iter()
            .map(|(path, target)| (path.as_str(), target.as_str()))
            .collect::<Vec<_>>();
        let sources = entry_sources("too-many", &[("value.mjs", source)], &[], &links);
        package["source_file"] = json!("/captured/too-many");
        assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());

        let repeated = entry_sources(
            "link/link/value.mjs",
            &[("value.mjs", source)],
            &[],
            &[("link", ".")],
        );
        package["source_file"] = json!("/captured/link/link/value.mjs");
        verify_capture_binding(&repeated, &package, &json!({})).unwrap();
    }

    #[test]
    fn native_entry_rejects_non_utf8_bytes_even_when_digests_are_valid() {
        let cases: &[(&str, &[u8])] = &[
            ("app.mjs", b"\xff"),
            ("app.cjs", b"#!\xff"),
            ("app.js", b"\xef\xbb\xbf\xff"),
            ("app.ts", b"\xff"),
            ("app.mts", b"\xff"),
            ("app.cts", b"\xff"),
        ];
        for &(entry, raw) in cases {
            let sources = entry_bytes_sources(entry, raw);
            let package = json!({
                "module_root":"/captured",
                "source_file":format!("/captured/{entry}"),
                "source":"export default 1;"
            });
            verify(&sources).unwrap();
            let error = verify_capture_binding(&sources, &package, &json!({})).unwrap_err();
            assert!(
                error.to_string().contains("not valid UTF-8"),
                "{entry}: {error}"
            );
        }
    }

    #[test]
    fn native_javascript_entry_matches_exact_hashbang_preparation_and_retains_bom() {
        let cases = [
            ("#!x\nexport default 1;", "   \nexport default 1;"),
            ("#!x\rexport default 1;", "   \rexport default 1;"),
            ("#!x\r\nexport default 1;", "   \r\nexport default 1;"),
            (
                "#!x\u{2028}export default 1;",
                "   \u{2028}export default 1;",
            ),
            (
                "#!x\u{2029}export default 1;",
                "   \u{2029}export default 1;",
            ),
            (
                "\u{feff}#!x\nexport default 1;",
                "      \nexport default 1;",
            ),
            ("#!é\nexport default 1;", "    \nexport default 1;"),
            ("\u{feff}export default 1;", "\u{feff}export default 1;"),
            ("export default 1;", "export default 1;"),
        ];
        for entry in ["app.js", "app.mjs", "app.cjs"] {
            for (raw, prepared) in cases {
                let sources = entry_sources(entry, &[(entry, raw)], &[], &[]);
                let mut package = json!({
                    "module_root":"/captured",
                    "source_file":format!("/captured/{entry}"),
                    "source":prepared
                });
                verify_capture_binding(&sources, &package, &json!({})).unwrap();
                package["source"] = json!(format!("{prepared}// changed"));
                assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());
                if raw != prepared {
                    package["source"] = json!(raw);
                    assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());
                } else if let Some(without_bom) = raw.strip_prefix('\u{feff}') {
                    package["source"] = json!(without_bom);
                    assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());
                }
            }
        }
        assert!(javascript_source_matches("#!x", "   "));
        assert!(!javascript_source_matches("#!x", "  "));
        assert!(!javascript_source_matches("#!x", "\u{2028}"));
    }

    #[test]
    fn native_declaration_entries_do_not_receive_the_typescript_transformation_exception() {
        for entry in ["types.d.ts", "types.d.mts", "types.d.cts"] {
            let raw = "declare const n: number;";
            let sources = entry_sources(entry, &[(entry, raw)], &[], &[]);
            let mut package = json!({
                "module_root":"/captured",
                "source_file":format!("/captured/{entry}"),
                "source":raw
            });
            // Equal bytes do not prove that this declaration graph is admitted.
            verify_capture_binding(&sources, &package, &json!({})).unwrap();
            let (bytes, _) = decode_sources(&sources).unwrap();
            assert!(!inspect_authenticated(&bytes).unwrap().graph_hash_recomputed);
            package["source"] = json!("export const n = 1;");
            assert!(verify_capture_binding(&sources, &package, &json!({})).is_err());
        }
    }

    #[test]
    fn native_entry_does_not_claim_to_reproduce_typescript_preparation() {
        for (entry, raw, prepared) in [
            (
                "app.ts",
                "export const n: number = 1;",
                "export const n = 1;",
            ),
            (
                "app.mts",
                "export const n: number = 1;",
                "export const n = 1;",
            ),
            (
                "app.cts",
                "const n: number = 1; module.exports = n;",
                "const n = 1; module.exports = n;",
            ),
        ] {
            let sources = entry_sources(entry, &[(entry, raw)], &[], &[]);
            let package = json!({
                "module_root":"/captured",
                "source_file":format!("/captured/{entry}"),
                "source":prepared
            });
            verify_capture_binding(&sources, &package, &json!({})).unwrap();
            let (bytes, _) = decode_sources(&sources).unwrap();
            assert!(!inspect_authenticated(&bytes).unwrap().graph_hash_recomputed);
            let mut wrong_entry = package;
            wrong_entry["source_file"] = json!("/captured/other.ts");
            assert!(verify_capture_binding(&sources, &wrong_entry, &json!({})).is_err());
        }
    }

    fn decode(value: &Value) -> (Header, Vec<u8>) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(value["capsule_base64"].as_str().unwrap())
            .unwrap();
        let end = PREFIX_BYTES + u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        (
            serde_json::from_slice(&bytes[PREFIX_BYTES..end]).unwrap(),
            bytes[end..].to_vec(),
        )
    }

    fn sources_from_bytes(bytes: &[u8], graph_hash: &str) -> Value {
        json!({
            "capsule_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "capsule_digest": capsule_digest(bytes),
            "graph_input_hash": graph_hash,
        })
    }

    fn frame(metadata: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
        bytes.extend_from_slice(metadata);
        bytes.extend_from_slice(payload);
        bytes
    }

    fn sources_from_parts(header: &Header, payload: &[u8]) -> Value {
        sources_from_bytes(
            &frame(&serde_json::to_vec(header).unwrap(), payload),
            &header.graph_hash,
        )
    }

    // Synthetic wire-level coverage of the producer's metadata-only variant.
    // Preserve real captured file payloads, but use a separate graph commitment:
    // this fixture does not claim a successful graph reconstruction or execution.
    fn metadata_probe_parts() -> (Header, Vec<u8>) {
        let (mut header, payload) = decode(&producer_sources());
        header.graph_hash = format!("sha256:{}", "f".repeat(64));
        header.inputs.push(Input {
            path: "PRIVATE-SOURCE-SENTINEL.node".into(),
            content: Content::FileMetadata,
        });
        header
            .inputs
            .sort_by(|left, right| left.path.cmp(&right.path));
        (header, payload)
    }

    // Every capsule mutation below recomputes its capsule digest unless that
    // digest is the subject of the test. The incident tests additionally sign
    // each candidate with a valid external anchor, so neither outer protection
    // can mask an absent inner byte-integrity check.
    pub(crate) fn negative_sources() -> Vec<(&'static str, Value)> {
        let original = producer_sources();
        let (header, payload) = decode(&original);
        let raw_header = serde_json::to_vec(&header).unwrap();
        let original_bytes = frame(&raw_header, &payload);
        let mut cases = Vec::new();

        let mut malformed = original.clone();
        malformed["capsule_base64"] = json!("PRIVATE-SOURCE-SENTINEL");
        cases.push(("invalid base64", malformed));
        let mut noncanonical = original.clone();
        noncanonical["capsule_base64"] = json!(format!(
            "{}\n",
            original["capsule_base64"].as_str().unwrap()
        ));
        cases.push(("base64 whitespace", noncanonical));
        for field in ["capsule_digest", "graph_input_hash"] {
            let mut candidate = original.clone();
            candidate[field] = json!(format!("sha256:{}", "0".repeat(64)));
            cases.push((
                if field == "capsule_digest" {
                    "wrong capsule pin"
                } else {
                    "wrong graph identity"
                },
                candidate,
            ));
        }
        let mut wrong_domain = original.clone();
        wrong_domain["capsule_digest"] = json!(format!(
            "sha256:{}",
            hex::encode(Sha256::digest(&original_bytes))
        ));
        cases.push(("plain SHA-256 is not the capsule domain", wrong_domain));
        let mut wrong_magic = original_bytes.clone();
        wrong_magic[0] = b'X';
        cases.push((
            "wrong frame magic",
            sources_from_bytes(&wrong_magic, &header.graph_hash),
        ));
        let mut truncated_header = original_bytes[..PREFIX_BYTES].to_vec();
        truncated_header[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push((
            "oversized header length",
            sources_from_bytes(&truncated_header, &header.graph_hash),
        ));
        truncated_header[8..12].copy_from_slice(&100_u32.to_le_bytes());
        cases.push((
            "truncated header",
            sources_from_bytes(&truncated_header, &header.graph_hash),
        ));
        cases.push((
            "short frame",
            sources_from_bytes(b"FNSGCAP1", &header.graph_hash),
        ));
        let mut whitespace = b" ".to_vec();
        whitespace.extend_from_slice(&raw_header);
        cases.push((
            "noncanonical header",
            sources_from_bytes(&frame(&whitespace, &payload), &header.graph_hash),
        ));
        let mut duplicate = b"{\"schema_version\":\"duplicate\",".to_vec();
        duplicate.extend_from_slice(&raw_header[1..]);
        cases.push((
            "duplicate header member",
            sources_from_bytes(&frame(&duplicate, &payload), &header.graph_hash),
        ));
        let mut unknown = b"{\"unknown\":true,".to_vec();
        unknown.extend_from_slice(&raw_header[1..]);
        cases.push((
            "unknown header member",
            sources_from_bytes(&frame(&unknown, &payload), &header.graph_hash),
        ));

        let mut bad_schema = header.clone();
        bad_schema.schema_version = "franken-node/module-source-capsule/v0".into();
        cases.push((
            "historical capsule schema",
            sources_from_parts(&bad_schema, &payload),
        ));
        let mut unsafe_entry = header.clone();
        unsafe_entry.entrypoint = "../PRIVATE-SOURCE-SENTINEL".into();
        cases.push((
            "escaping entrypoint",
            sources_from_parts(&unsafe_entry, &payload),
        ));
        let mut missing_root = header.clone();
        missing_root.inputs.remove(0);
        cases.push(("missing root", sources_from_parts(&missing_root, &payload)));
        let mut bad_root = header.clone();
        bad_root.inputs[0].content = Content::Missing;
        cases.push((
            "root is not a directory",
            sources_from_parts(&bad_root, &payload),
        ));
        let mut unordered = header.clone();
        unordered.inputs.swap(0, 1);
        cases.push((
            "unsorted observations",
            sources_from_parts(&unordered, &payload),
        ));
        let mut duplicate_input = header.clone();
        duplicate_input
            .inputs
            .insert(0, duplicate_input.inputs[0].clone());
        cases.push((
            "duplicate observations",
            sources_from_parts(&duplicate_input, &payload),
        ));
        let mut too_many = header.clone();
        too_many.inputs = vec![header.inputs[0].clone(); MAX_INPUTS + 1];
        cases.push(("observation bound", sources_from_parts(&too_many, &payload)));
        let mut no_parent = header.clone();
        let directory = no_parent
            .inputs
            .iter()
            .position(|input| !input.path.is_empty() && matches!(input.content, Content::Directory))
            .unwrap();
        no_parent.inputs.remove(directory);
        cases.push((
            "missing physical parent",
            sources_from_parts(&no_parent, &payload),
        ));
        let mut unsafe_path = header.clone();
        unsafe_path.inputs[1].path = "../PRIVATE-SOURCE-SENTINEL".into();
        cases.push((
            "escaping observation",
            sources_from_parts(&unsafe_path, &payload),
        ));
        let mut long_path = header.clone();
        long_path.entrypoint = "x".repeat(MAX_PATH_BYTES + 1);
        cases.push(("path byte bound", sources_from_parts(&long_path, &payload)));
        let mut deep_path = header.clone();
        deep_path.entrypoint = vec!["x"; MAX_PATH_DEPTH + 1].join("/");
        cases.push(("path depth bound", sources_from_parts(&deep_path, &payload)));
        let mut changed_payload = payload.clone();
        *changed_payload.last_mut().unwrap() ^= 1;
        cases.push((
            "altered captured file bytes",
            sources_from_parts(&header, &changed_payload),
        ));
        let mut bad_file_hash = header.clone();
        let file = bad_file_hash
            .inputs
            .iter_mut()
            .find_map(|input| match &mut input.content {
                Content::File { sha256, .. } => Some(sha256),
                _ => None,
            })
            .unwrap();
        *file = "0".repeat(64);
        cases.push((
            "file digest mismatch",
            sources_from_parts(&bad_file_hash, &payload),
        ));
        let mut oversized_file = header.clone();
        let file = oversized_file
            .inputs
            .iter_mut()
            .find_map(|input| match &mut input.content {
                Content::File { bytes, .. } => Some(bytes),
                _ => None,
            })
            .unwrap();
        *file = MAX_FILE_BYTES + 1;
        cases.push((
            "file byte bound",
            sources_from_parts(&oversized_file, &payload),
        ));
        let mut oversized_manifest = header.clone();
        let file = oversized_manifest
            .inputs
            .iter_mut()
            .find(|input| {
                input.path.ends_with("/package.json")
                    && matches!(input.content, Content::File { .. })
            })
            .unwrap();
        let Content::File { bytes, .. } = &mut file.content else {
            panic!("producer manifest")
        };
        *bytes = MAX_MANIFEST_BYTES + 1;
        cases.push((
            "manifest byte bound",
            sources_from_parts(&oversized_manifest, &payload),
        ));
        cases.push((
            "truncated file payload",
            sources_from_parts(&header, &payload[..payload.len() - 1]),
        ));
        let mut trailing_payload = payload.clone();
        trailing_payload.extend_from_slice(b"PRIVATE-SOURCE-SENTINEL");
        cases.push((
            "unclaimed payload suffix",
            sources_from_parts(&header, &trailing_payload),
        ));
        let mut duplicate_conditions = header.clone();
        duplicate_conditions.options.conditions = Some(vec!["node".into(), "node".into()]);
        cases.push((
            "duplicate conditions",
            sources_from_parts(&duplicate_conditions, &payload),
        ));
        let mut excessive_conditions = header.clone();
        excessive_conditions.options.additional_conditions =
            (0..63).map(|i| format!("condition-{i:02}")).collect();
        cases.push((
            "condition count bound",
            sources_from_parts(&excessive_conditions, &payload),
        ));
        let mut bad_condition = header.clone();
        bad_condition.options.additional_conditions = vec!["bad\ncondition".into()];
        cases.push((
            "condition control bytes",
            sources_from_parts(&bad_condition, &payload),
        ));

        let (linked, linked_payload) = decode(&producer_vectors()[2]["module_sources"]);
        let mut forbidden_link = linked.clone();
        forbidden_link.options.symlink_policy = SymlinkPolicy::Reject;
        cases.push((
            "link policy violation",
            sources_from_parts(&forbidden_link, &linked_payload),
        ));
        let mut changed_link = linked.clone();
        let link = changed_link
            .inputs
            .iter_mut()
            .find_map(|input| match &mut input.content {
                Content::Symlink { target, .. } => Some(target),
                _ => None,
            })
            .unwrap();
        *link = "../different-package".into();
        cases.push((
            "link text digest mismatch",
            sources_from_parts(&changed_link, &linked_payload),
        ));
        let mut absolute_link = linked;
        let link = absolute_link
            .inputs
            .iter_mut()
            .find_map(|input| match &mut input.content {
                Content::Symlink { target, sha256 } => Some((target, sha256)),
                _ => None,
            })
            .unwrap();
        *link.0 = "/PRIVATE-SOURCE-SENTINEL".into();
        *link.1 = hex::encode(Sha256::digest(link.0.as_bytes()));
        cases.push((
            "absolute link with a matching digest",
            sources_from_parts(&absolute_link, &linked_payload),
        ));
        let (metadata_header, metadata_payload) = metadata_probe_parts();
        let metadata_json =
            String::from_utf8(serde_json::to_vec(&metadata_header).unwrap()).unwrap();
        for (case, replacement) in [
            (
                "metadata observation with a byte length",
                r#"{"kind":"file_metadata","bytes":0}"#,
            ),
            (
                "metadata observation with a content hash",
                concat!(
                    r#"{"kind":"file_metadata","sha256":""#,
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    r#""}"#,
                ),
            ),
            (
                "metadata observation with a link target",
                r#"{"kind":"file_metadata","target":"PRIVATE-SOURCE-SENTINEL"}"#,
            ),
        ] {
            let malformed = metadata_json.replacen(r#"{"kind":"file_metadata"}"#, replacement, 1);
            cases.push((
                case,
                sources_from_bytes(
                    &frame(malformed.as_bytes(), &metadata_payload),
                    &metadata_header.graph_hash,
                ),
            ));
        }

        let mut unclaimed_metadata = metadata_payload.clone();
        unclaimed_metadata.extend_from_slice(b"PRIVATE-SOURCE-SENTINEL");
        cases.push((
            "metadata observation cannot claim additional payload bytes",
            sources_from_parts(&metadata_header, &unclaimed_metadata),
        ));
        let mut relabeled_file = metadata_header.clone();
        relabeled_file
            .inputs
            .iter_mut()
            .rfind(|input| matches!(input.content, Content::File { .. }))
            .unwrap()
            .content = Content::FileMetadata;
        cases.push((
            "metadata observation cannot replace a retained file payload",
            sources_from_parts(&relabeled_file, &metadata_payload),
        ));
        let mut metadata_root = metadata_header.clone();
        metadata_root.inputs[0].content = Content::FileMetadata;
        cases.push((
            "metadata observation cannot be the root directory",
            sources_from_parts(&metadata_root, &metadata_payload),
        ));
        let mut metadata_parent = metadata_header.clone();
        metadata_parent
            .inputs
            .iter_mut()
            .find(|input| input.path == "node_modules")
            .unwrap()
            .content = Content::FileMetadata;
        cases.push((
            "metadata observation cannot be a physical parent directory",
            sources_from_parts(&metadata_parent, &metadata_payload),
        ));
        for (case, path) in [
            (
                "metadata observation path traversal",
                "../PRIVATE-SOURCE-SENTINEL",
            ),
            ("metadata observation duplicate path", "app.mjs"),
            (
                "metadata observation without a captured parent",
                "absent/PRIVATE-SOURCE-SENTINEL.node",
            ),
        ] {
            let mut invalid_metadata = metadata_header.clone();
            invalid_metadata
                .inputs
                .iter_mut()
                .find(|input| matches!(input.content, Content::FileMetadata))
                .unwrap()
                .path = path.into();
            invalid_metadata
                .inputs
                .sort_by(|left, right| left.path.cmp(&right.path));
            cases.push((
                case,
                sources_from_parts(&invalid_metadata, &metadata_payload),
            ));
        }
        cases
    }

    #[test]
    fn accepts_metadata_only_observations_without_consuming_source_payload() {
        let (header, payload) = metadata_probe_parts();
        // The new observation precedes actual files, so a byte-consumption
        // mistake would also break the following files' content hashes.
        assert!(matches!(header.inputs[1].content, Content::FileMetadata));
        verify(&sources_from_parts(&header, &payload)).unwrap();
        assert_eq!(
            serde_json::to_value(&header.inputs[1].content).unwrap(),
            json!({"kind": "file_metadata"})
        );
        assert_eq!(payload, decode(&producer_sources()).1);
    }

    #[test]
    fn accepts_real_producer_vectors_for_nested_packages_conditions_and_contained_links() {
        let vectors = producer_vectors();
        assert_eq!(vectors.len(), 3);
        for vector in vectors {
            let sources = &vector["module_sources"];
            verify(sources).unwrap();
            let (header, _) = decode(sources);
            assert_eq!(
                header.inputs.len() as u64,
                vector["observation_count"].as_u64().unwrap()
            );
            assert_eq!(vector["offline_graph_reconstruction_checked"], true);
        }
    }

    #[test]
    fn rejects_rehashed_malformed_capsules_without_echoing_private_sources() {
        for (case, sources) in negative_sources() {
            let error = verify(&sources).unwrap_err();
            assert!(
                matches!(error, super::super::IncidentBundleError::Structure { ref path, .. }
                if path == "$.initial_state_snapshot.native_replay.payload.module_sources"),
                "{case}: {error:?}"
            );
            assert!(
                !format!("{error:?}").contains("PRIVATE-SOURCE-SENTINEL"),
                "{case}"
            );
        }
    }

    #[test]
    fn rejects_oversized_encoding_before_decoding_or_parsing() {
        let mut sources = producer_sources();
        sources["capsule_base64"] = json!("A".repeat(MAX_PAYLOAD_BYTES + 1));
        assert!(
            matches!(verify(&sources), Err(super::super::IncidentBundleError::Structure { reason, .. })
            if reason == "source capsule encoding exceeds the native capture byte bound")
        );
    }
}
