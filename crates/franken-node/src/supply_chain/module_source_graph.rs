//! Entrypoint-wide capture of static and exact-string JavaScript/TypeScript requests.
//!
//! One resolver owns every source, manifest, link and negative probe for the
//! whole graph. This is a conservative source graph, not execution or proof of
//! all runtime dependencies: literal deferred loads are included even in dead
//! branches; exact string concatenations, templates, proven lexical constants,
//! bounded conditional strings and private literal dispatch tables add no
//! runtime lookup authority.
//! Dynamic/indirect loaders and unsupported syntax stay explicit.
//! TypeScript follows explicit runtime syntax, not tsconfig-dependent emit.
//! Whole-declaration type imports and import types are recorded but never read;
//! inline type specifiers retain their declaration's side-effect dependency.
//! Enum initializers are scanned as runtime syntax. Their execution still
//! requires engine normalization with an unchanged captured
//! dependency surface; dependency capture alone does not authorize a transform.
//! Spec: https://www.typescriptlang.org/tsconfig/verbatimModuleSyntax.html

use super::{
    Entry, Mapping, Probe, ResolutionError, ResolutionMode, Resolver, SymlinkPolicy, error,
    io_error, parent, validate_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Write};
use std::path::Path;
use std::rc::Rc;
use tree_sitter::{Node, Parser};

#[path = "module_graph_capsule.rs"]
pub mod capsule;

#[path = "module_json_syntax.rs"]
mod json_syntax;

#[path = "module_import_attributes.rs"]
mod import_attributes;

#[path = "module_source_registry.rs"]
pub mod registry;

#[path = "module_source_scan_cache.rs"]
mod scan_cache;

#[cfg(feature = "engine")]
#[path = "module_engine_resolver.rs"]
pub mod engine_resolver;

#[cfg(test)]
#[path = "module_require_resolve_tests.rs"]
mod require_resolve_tests;

#[cfg(test)]
#[path = "module_metadata_resolver_tests.rs"]
mod metadata_resolver_tests;

const MAX_MODULES: usize = 256;
const MAX_SITES: usize = 4096;
const MAX_AST_NODES: usize = 262_144;
const MAX_EVIDENCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STRING_EXPRESSION_DEPTH: usize = 64;
const MAX_STRING_EXPRESSION_NODES: usize = 4096;
const MAX_STRING_EXPRESSION_BYTES: usize = 16 * super::MAX_PATH;
const MAX_STRING_ALTERNATIVES: usize = 32;
pub(super) const REPORT_SCHEMA_VERSION: &str = "franken-node/module-source-graph/v3";
pub(super) const REPORT_SCOPE: &str = "static-and-literal-module-requests";
const HASH_DOMAIN: &[u8] = b"franken-node/module-source-graph/v3\0";
type Result<T> = std::result::Result<T, ResolutionError>;

/// Decoded static attributes are part of a request's authority, not its target
/// module identity. Keep the standalone graph independent of the engine crate.
pub type ImportAttributes = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModuleId {
    pub path: String,
    pub url_suffix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSite {
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: usize,
    pub column: usize,
}

impl SourceSite {
    fn of(node: Node<'_>) -> Self {
        Self {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            line: node.start_position().row + 1,
            column: node.start_position().column + 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadKind {
    StaticImport,
    Reexport,
    Require,
    /// CommonJS filename lookup without source preparation or load authority.
    RequireResolve,
    /// ESM URL lookup, including absent paths and non-file URL schemes.
    ImportMetaResolve,
    DynamicImport,
}

impl LoadKind {
    fn mode(self) -> ResolutionMode {
        if matches!(self, Self::Require | Self::RequireResolve) {
            ResolutionMode::Require
        } else {
            ResolutionMode::Import
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeState {
    Resolved,
    Unresolved,
    RuntimeRequired,
    NonLiteral,
    TypeOnly,
}

/// Source grammar is independent of the resolver's runtime format hint.
/// Recognizing TypeScript is not a claim that the engine can execute it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLanguage {
    #[serde(rename = "javascript")]
    JavaScript,
    #[serde(rename = "typescript")]
    TypeScript,
    Tsx,
    Declaration,
    Json,
    Unsupported,
}

impl SourceLanguage {
    fn for_module(path: &str, format: &str) -> Self {
        if [".d.ts", ".d.mts", ".d.cts"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
        {
            return Self::Declaration;
        }
        match Path::new(path).extension().and_then(|e| e.to_str()) {
            Some("ts" | "mts" | "cts") => Self::TypeScript,
            Some("tsx") => Self::Tsx,
            _ if format == "json" => Self::Json,
            _ if matches!(
                format,
                "module" | "commonjs" | "script" | "javascript_unspecified"
            ) =>
            {
                Self::JavaScript
            }
            _ => Self::Unsupported,
        }
    }
    fn is_typescript(self) -> bool {
        matches!(self, Self::TypeScript | Self::Tsx)
    }
}

/// Extra CommonJS metadata authority, distinct from ordinary filename lookup
/// and from executable require. Roots are canonical and project-relative.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommonJsSearch {
    Paths { paths: Vec<String> },
    LookupPaths,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceEdge {
    pub importer: ModuleId,
    pub site: SourceSite,
    pub kind: LoadKind,
    /// Potential loads only; the scanner does not evaluate control flow.
    pub deferred_or_conditional: bool,
    pub specifier: Option<String>,
    /// `specifier` is relative to this importer's directory, but runtime must
    /// supply the absolute string derived from its unchanged __dirname.
    #[serde(skip_serializing_if = "is_false")]
    pub dirname_request: bool,
    /// Exact normalized absolute request built by a captured native path
    /// function. The retained spelling is project-relative, unlike the raw
    /// importer-relative dirname concatenation above. Neither grants an
    /// ordinary relative request or an arbitrary absolute-path lookup.
    #[serde(skip_serializing_if = "is_false")]
    pub normalized_dirname_request: bool,
    /// Executable CommonJS load of a filename returned by the captured
    /// `require.resolve` call at this source site. The exact filename is
    /// retained as a project-relative spelling; the inner edge retains its
    /// original request, package witnesses and metadata-only authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_filename_request: Option<SourceSite>,
    /// A proved immutable const declarator holding the filename returned by
    /// `resolved_filename_request`. Without this marker, the metadata call
    /// must remain directly nested inside the executable require.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_filename_binding: Option<SourceSite>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commonjs_search: Option<CommonJsSearch>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_attributes: ImportAttributes,
    /// Explicit condition names plus node and load mode when using defaults.
    /// Built-in branches are identified by the selected mapping's witness.
    pub conditions: Vec<String>,
    pub state: EdgeState,
    pub target: Option<ModuleId>,
    /// URL metadata grants no source-delivery or execution authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_url: Option<ResolutionUrl>,
    pub error: Option<ResolutionError>,
    pub mappings: Vec<Mapping>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A relocatable file URL or an absolute URL with no loader attached. File URL
/// paths are decoded and project-relative; empty segments and a final slash are
/// meaningful URL spelling. An empty path denotes the project directory itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolutionUrl {
    File { id: ModuleId },
    Absolute { url: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceModule {
    pub id: ModuleId,
    pub content_sha256: String,
    pub content_bytes: usize,
    pub format_hint: String,
    pub source_language: SourceLanguage,
    pub analyzed: bool,
}

/// A captured ordinary file selected only for its location. Its bytes remain
/// pinned capsule inputs; no source grammar, execution format or load authority
/// follows from this observation. A separately loaded file may appear here too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionTarget {
    pub id: ModuleId,
    pub content_sha256: String,
    pub content_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceDiagnostic {
    pub module: ModuleId,
    pub site: Option<SourceSite>,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphOptions {
    pub symlink_policy: SymlinkPolicy,
    /// Execute only the selected entry as a global ECMAScript Script. This
    /// choice participates in the graph pin and the offline capsule.
    #[serde(default, skip_serializing_if = "is_false")]
    pub script_entry: bool,
    /// None uses node+import or node+require, including the module-sync and
    /// node-addons branches. Some replaces the entire set, even when empty.
    pub conditions: Option<Vec<String>>,
    /// Operator conditions added to each load's own node+import/require set.
    /// Omission preserves historical graph/capsule bytes and default routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_conditions: Vec<String>,
}

impl Default for GraphOptions {
    fn default() -> Self {
        Self {
            symlink_policy: SymlinkPolicy::Reject,
            script_entry: false,
            conditions: None,
            additional_conditions: Vec::new(),
        }
    }
}

impl GraphOptions {
    fn canonicalize_conditions(&mut self) -> Result<()> {
        if let Some(conditions) = &self.conditions {
            self.conditions = Some(Resolver::canonical_conditions(conditions)?);
        }
        if self.additional_conditions.len() > 62 {
            return Err(error(
                "ERR_INVALID_PACKAGE_CONDITIONS",
                "at most 62 additional package conditions are supported",
            ));
        }
        self.additional_conditions = Resolver::canonical_conditions(&self.additional_conditions)?;
        // The two default names plus 62 additions always fit. A replacement
        // set is identical for both modes and can exhaust the combined limit
        // even in a graph without load sites.
        if self.conditions.is_some() && !self.additional_conditions.is_empty() {
            self.active_conditions(ResolutionMode::Import)?;
        }
        Ok(())
    }

    fn active_conditions(&self, mode: ResolutionMode) -> Result<Vec<String>> {
        let mut conditions = self
            .conditions
            .clone()
            .unwrap_or_else(|| mode.default_conditions());
        if self.additional_conditions.is_empty() {
            return Ok(conditions);
        }
        conditions.extend(self.additional_conditions.iter().cloned());
        Resolver::canonical_conditions(&conditions)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceGraphReport {
    pub schema_version: String,
    pub scope: String,
    pub entrypoint: String,
    pub resolved_entrypoint: ModuleId,
    pub options: GraphOptions,
    pub modules: Vec<SourceModule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolution_targets: Vec<ResolutionTarget>,
    pub edges: Vec<SourceEdge>,
    pub diagnostics: Vec<SourceDiagnostic>,
    pub probes: Vec<Probe>,
    pub input_hash: String,
    /// True only for this scanner's declared static/literal-site scope.
    pub fully_resolved: bool,
    pub runtime_completeness: bool,
    /// Erased references are inventoried, not resolved or type-checked.
    pub type_resolution_performed: bool,
    pub execution_performed: bool,
    pub release_certification: bool,
}

/// No Debug/Serialize on the owner: private source bytes are not report data.
/// The report is read-only, so a consumer cannot relabel an incomplete capture.
pub struct CapturedModuleGraph {
    report: SourceGraphReport,
    directory_operand: bool,
    sources: BTreeMap<ModuleId, Rc<Entry>>,
    // Retain every consulted byte and negative observation for durable replay.
    // Directory descriptors are released when capture finishes.
    inputs: BTreeMap<String, Rc<Entry>>,
    // A verified supervisor hint has already sealed these exact live inputs.
    // Only retention can take the frame. It never travels in the report.
    #[cfg(unix)]
    retention_capsule: Option<capsule::EncodedCapsule>,
}

/// Source-free identity fields from a manifest retained by this graph. Missing
/// or non-string fields stay unknown; the path and digest bind the observation
/// to captured bytes even when no installed source tree is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPackageManifestIdentity {
    pub relative_path: String,
    pub sha256: String,
    pub name: Option<String>,
    pub version: Option<String>,
}

impl CapturedModuleGraph {
    pub fn report(&self) -> &SourceGraphReport {
        &self.report
    }
    /// The file operand to bind in publisher and native session evidence.
    /// Directory launches identify their selected physical file. An exact
    /// file operand retains its original spelling, including an admitted link.
    pub fn admitted_entrypoint(&self) -> &str {
        if self.directory_operand {
            &self.report.resolved_entrypoint.path
        } else {
            &self.report.entrypoint
        }
    }

    pub fn source_bytes(&self, module: &ModuleId) -> Option<&[u8]> {
        match self.sources.get(module)?.as_ref() {
            Entry::File { bytes, .. } => Some(bytes),
            _ => None,
        }
    }

    /// Package identity observations retained by this same immutable capture.
    /// Consumers can apply current trust policy without reopening manifests or
    /// trusting an unrelated installed dependency inventory.
    pub fn captured_package_manifests(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.inputs.iter().filter_map(|(path, entry)| {
            if path != "package.json" && !path.ends_with("/package.json") {
                return None;
            }
            match entry.as_ref() {
                Entry::File { bytes, .. } => Some((path.as_str(), bytes.as_slice())),
                _ => None,
            }
        })
    }

    /// Extract source-free package identity from the same immutable capture.
    /// A manifest absent from this inventory was not captured. Never consult
    /// live package metadata or substitute an invented name/version for it.
    pub fn captured_package_identities(&self) -> BTreeMap<String, CapturedPackageManifestIdentity> {
        self.captured_package_manifests()
            .map(|(path, bytes)| {
                let json = serde_json::from_slice::<serde_json::Value>(bytes).ok();
                let field = |name: &str| {
                    json.as_ref()
                        .and_then(|json| json.get(name))
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .map(str::to_owned)
                };
                (
                    path.to_owned(),
                    CapturedPackageManifestIdentity {
                        relative_path: path.to_owned(),
                        sha256: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
                        name: field("name"),
                        version: field("version"),
                    },
                )
            })
            .collect()
    }
}

#[derive(Default)]
struct Budget {
    sites: usize,
    ast_nodes: usize,
    evidence_bytes: usize,
    search_path_bytes: usize,
}

fn limit() -> ResolutionError {
    error(
        "ERR_MODULE_GRAPH_LIMIT",
        "source graph exceeds its module, syntax, site or evidence bound",
    )
}

/// Bound the exact JSON stream before forwarding any bytes beyond the limit.
/// Counting and hashing need no report-sized serialization buffer. The sink
/// receives serde's original bytes, including escapes and UTF-8, unchanged.
struct EvidenceWriter<F> {
    bytes: usize,
    max_bytes: usize,
    exceeded: bool,
    consume: F,
}

impl<F: FnMut(&[u8])> Write for EvidenceWriter<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.bytes.checked_add(bytes.len()) {
            Some(total) if !self.exceeded && total <= self.max_bytes => {
                (self.consume)(bytes);
                self.bytes = total;
                Ok(bytes.len())
            }
            _ => {
                self.exceeded = true;
                Err(io::Error::other("source graph evidence limit exceeded"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_evidence(
    value: &impl Serialize,
    max_bytes: usize,
    consume: impl FnMut(&[u8]),
) -> Result<usize> {
    let mut writer = EvidenceWriter {
        bytes: 0,
        max_bytes,
        exceeded: false,
        consume,
    };
    let serialized = serde_json::to_writer(&mut writer, value);
    if writer.exceeded {
        return Err(limit());
    }
    serialized.map_err(|e| io_error("<source graph>", e))?;
    Ok(writer.bytes)
}

impl Budget {
    fn site(&mut self) -> Result<()> {
        self.sites += 1;
        if self.sites > MAX_SITES {
            return Err(limit());
        }
        Ok(())
    }
    fn search_paths(&mut self, roots: Option<&[SearchRoot]>) -> Result<()> {
        let bytes = roots
            .unwrap_or_default()
            .iter()
            .try_fold(0_usize, |bytes, root| {
                bytes
                    .checked_add(root.text.len() + std::mem::size_of::<SearchRoot>())
                    .ok_or_else(limit)
            })?;
        let total = self
            .search_path_bytes
            .checked_add(bytes)
            .ok_or_else(limit)?;
        if total > MAX_EVIDENCE_BYTES {
            return Err(limit());
        }
        self.search_path_bytes = total;
        Ok(())
    }

    fn retain(&mut self, value: &impl Serialize) -> Result<()> {
        let remaining = MAX_EVIDENCE_BYTES
            .checked_sub(self.evidence_bytes)
            .ok_or_else(limit)?;
        let bytes = serialize_evidence(value, remaining, |_| {})?;
        // The writer has already checked the complete charge. Refused or
        // unserializable values leave the caller's budget unchanged.
        self.evidence_bytes += bytes;
        Ok(())
    }
}

/// Capture one entrypoint and its supported literal dependency closure without
/// evaluating project code. Safety/resource failures return no successful graph;
/// missing imports, runtime modules and unanalyzable code remain in the report.
pub fn capture(
    project: &Path,
    entrypoint: &str,
    mut options: GraphOptions,
) -> Result<CapturedModuleGraph> {
    validate_entrypoint(entrypoint)?;
    options.canonicalize_conditions()?;
    let resolver = Resolver::new(
        project,
        options.conditions.as_deref().unwrap_or(&[]),
        options.symlink_policy,
    )?;
    if options.conditions.is_some() {
        options.conditions = Some(resolver.conditions.clone());
    }
    build(resolver, entrypoint, options)
}

/// Only the entry operand may use the literal root marker. Every source,
/// dependency and capsule observation still uses the canonical path grammar.
fn validate_entrypoint(entrypoint: &str) -> Result<()> {
    if entrypoint == "." {
        Ok(())
    } else {
        validate_path(entrypoint)
    }
}

fn select_entrypoint(resolver: &mut Resolver, operand: &str) -> Result<(String, Rc<Entry>, bool)> {
    let logical = if operand == "." { "" } else { operand };
    let (directory, entry) = resolver.locate(logical)?;
    if entry.is_file() {
        // Preserve the probe sequence and hashes of existing file capsules.
        return Ok((directory, entry, false));
    }
    let missing = || ResolutionMode::Import.missing(operand);
    if !entry.is_dir() {
        return Err(missing());
    }
    // A named directory's .js sibling precedes package.json, matching the
    // normal run target resolver. Literal "." always means the project root.
    if !logical.is_empty() {
        let (path, sibling) = resolver.locate(&format!("{logical}.js"))?;
        if sibling.is_file() {
            return Ok((path, sibling, true));
        }
    }
    // The package's own manifest cannot redirect metadata through a link.
    // The directory is already physical; inspect its final component without
    // following it even when links in the rest of the graph are permitted.
    let manifest_path = super::join(&directory, "package.json");
    if matches!(
        resolver
            .raw_probe_with_bytes(&manifest_path, false)?
            .as_ref(),
        Entry::Symlink { .. }
    ) {
        return Err(error(
            "ERR_INVALID_PACKAGE_CONFIG",
            "directory entry manifest is a symlink",
        ));
    }
    if let Some(manifest) = resolver.manifest(&directory)?
        && let Some(main) = manifest.main.as_deref().filter(|main| !main.is_empty())
    {
        // Ordinary package imports may traverse to another project-contained
        // directory. A launch target is confined to the selected package.
        // main="." can give a sibling of the package precedence over index;
        // that sibling may be outside the project and cannot be attested.
        if main.split('/').any(|part| part == "..")
            || super::normalize(&directory, main)? == directory
        {
            return Err(error(
                "ERR_INVALID_PACKAGE_TARGET",
                "directory entry main must select a path inside the package",
            ));
        }
    }
    // Choose candidates by file type. A contained project link can still
    // leave this package: check its physical destination before reading bytes.
    let previous_lookup = std::mem::replace(&mut resolver.url_lookup, true);
    let selected = resolver.directory(&directory, ResolutionMode::Require);
    resolver.url_lookup = previous_lookup;
    let selected = selected?.ok_or_else(missing)?;
    let (physical, _) = resolver.locate_with_bytes(&selected, false)?;
    if !directory.is_empty() && !Path::new(&physical).starts_with(&directory) {
        return Err(error(
            "ERR_MODULE_OUTSIDE_PROJECT",
            "directory entry leaves the selected package",
        ));
    }
    let (_, source) = resolver.locate(&selected)?;
    Ok((physical, source, true))
}

fn build(
    mut resolver: Resolver,
    entrypoint: &str,
    options: GraphOptions,
) -> Result<CapturedModuleGraph> {
    let (path, entry, directory_operand) = select_entrypoint(&mut resolver, entrypoint)?;
    // Live and capsule-only builds share this decision. These built-ins do
    // not consume operator slots or change pins for unrelated manifests.
    resolver.node_defaults = options.conditions.is_none();
    let import_conditions = options.active_conditions(ResolutionMode::Import)?;
    let require_conditions = options.active_conditions(ResolutionMode::Require)?;
    let mut previous_mode = None;
    let first = ModuleId {
        path,
        url_suffix: String::new(),
    };
    let mut sources = BTreeMap::from([(first.clone(), entry)]);
    let mut pending = VecDeque::from([(first.clone(), None)]);
    let mut modules = Vec::new();
    let mut resolution_targets = BTreeMap::new();
    let mut url_files = BTreeSet::new();
    let mut absolute_urls = BTreeSet::new();
    // Bound the union: observing a filename and subsequently loading it does
    // not count twice, and metadata routes do not create a second module quota.
    let mut target_count = 1;
    let mut edges = Vec::new();
    let mut diagnostics = Vec::new();
    let mut require_extension_fallbacks = BTreeSet::new();
    let mut budget = Budget::default();
    let mut parser = Parser::new();
    let mut scan_cache = scan_cache::ScanCache::default();
    scan_cache.observe_module(&first.path);

    while let Some((id, first_request_mode)) = pending.pop_front() {
        let source = Rc::clone(sources.get(&id).expect("queued source is captured"));
        let Entry::File { bytes, sha256 } = source.as_ref() else {
            unreachable!("ordinary source")
        };
        let mut format_hint = resolver.format(&id.path)?;
        // The CommonJS loader treats an exact file with an unrecognized
        // extension as JavaScript. Its contents still need the engine's
        // CommonJS-first syntax detection; even a `type: module` package
        // does not select the parse goal for these require targets. Keep
        // the special JSON/TS/addon/Wasm contracts and entrypoint rules.
        let require_extension_fallback = format_hint == "unknown"
            && first_request_mode == Some(ResolutionMode::Require)
            && SourceLanguage::for_module(&id.path, &format_hint) == SourceLanguage::Unsupported;
        if require_extension_fallback {
            format_hint = "javascript_unspecified".into();
            require_extension_fallbacks.insert(id.clone());
        }
        let source_language = SourceLanguage::for_module(&id.path, &format_hint);
        if options.script_entry && id == first {
            // Choose the execution goal after classifying the original file.
            // JSON, typed inputs and unsupported formats retain their own
            // ingestion requirements. Imports keep ordinary package semantics.
            if source_language != SourceLanguage::JavaScript {
                return Err(error(
                    "ERR_MODULE_REGISTRY_FORMAT",
                    "a standalone Script entry requires a JavaScript source file",
                ));
            }
            format_hint = "script".into();
        }
        let (loads, notices, analyzed) = if require_extension_fallback {
            // The same physical file may also have unsupported import URL
            // instances. Do not put the require-specific language choice in
            // the physical-source cache or mistake those instances for source
            // mutation. CommonJS targets have no URL suffix and are scanned
            // once; ordinary source-cache identity checks remain unchanged.
            scan(&mut parser, bytes, source_language, &mut budget)?
        } else {
            scan_cache.scan(
                &mut parser,
                &id.path,
                source.as_ref(),
                source_language,
                &mut budget,
            )?
        };
        let module = SourceModule {
            id: id.clone(),
            content_sha256: sha256.clone(),
            content_bytes: bytes.len(),
            format_hint,
            source_language,
            analyzed,
        };
        budget.retain(&module)?;
        modules.push(module);
        for notice in notices {
            let diagnostic = SourceDiagnostic {
                module: id.clone(),
                site: notice.site,
                code: notice.code,
                message: notice.message.into(),
            };
            budget.retain(&diagnostic)?;
            diagnostics.push(diagnostic);
        }
        for load in loads {
            let mode = load.kind.mode();
            if !load.type_only && previous_mode != Some(mode) {
                resolver.conditions.clone_from(match mode {
                    ResolutionMode::Import => &import_conditions,
                    ResolutionMode::Require => &require_conditions,
                });
                previous_mode = Some(mode);
            }
            resolver.mappings.clear();
            let commonjs_search = load.commonjs_search(&id)?;
            let from_resolved_filename = load.resolved_filename_request.is_some();
            // Normalize the metadata operand in its original module context
            // before replacing an enclosing load with the selected filename.
            // That outer route has no dirname authority of its own.
            let mut specifier = if load.normalized_dirname_request {
                let request = load.specifier.as_deref().ok_or_else(limit)?;
                Some(normalized_dirname_specifier(&id, request)?)
            } else {
                load.specifier
            };
            let metadata_request = if from_resolved_filename {
                specifier.take()
            } else {
                None
            };
            let (metadata_search, commonjs_search) = if from_resolved_filename {
                (commonjs_search, None)
            } else {
                (None, commonjs_search)
            };
            let mut edge = SourceEdge {
                importer: id.clone(),
                site: load.site,
                kind: load.kind,
                deferred_or_conditional: !load.type_only
                    && matches!(
                        load.kind,
                        LoadKind::Require
                            | LoadKind::RequireResolve
                            | LoadKind::ImportMetaResolve
                            | LoadKind::DynamicImport
                    ),
                specifier,
                dirname_request: load.dirname_request && !from_resolved_filename,
                normalized_dirname_request: load.normalized_dirname_request
                    && !from_resolved_filename,
                resolved_filename_request: load.resolved_filename_request,
                resolved_filename_binding: load.resolved_filename_binding,
                commonjs_search,
                import_attributes: load.import_attributes,
                conditions: if load.type_only {
                    Vec::new()
                } else {
                    resolver.conditions.clone()
                },
                state: if load.type_only {
                    EdgeState::TypeOnly
                } else {
                    EdgeState::NonLiteral
                },
                target: None,
                resolved_url: None,
                error: None,
                mappings: Vec::new(),
            };
            // Type-only references grant no filesystem authority. In particular,
            // an erased outside-root path or runtime name must not be resolved.
            if let Some(request) = metadata_request
                .as_ref()
                .or(edge.specifier.as_ref())
                .filter(|_| !load.type_only)
            {
                if matches!(edge.commonjs_search, Some(CommonJsSearch::LookupPaths)) {
                    if request.starts_with("node:") || super::bare_builtin(request) {
                        edge.state = EdgeState::RuntimeRequired;
                        edge.error = Some(error(
                            "ERR_RUNTIME_MODULE_REQUIRED",
                            "builtin lookup paths require the engine's exact builtin inventory",
                        ));
                    } else {
                        super::commonjs_lookup_paths(parent(&id.path), request)?;
                        edge.state = EdgeState::Resolved;
                    }
                    budget.retain(&edge)?;
                    edges.push(edge);
                    continue;
                }
                if load.kind == LoadKind::ImportMetaResolve {
                    match resolver.resolve_url(parent(&id.path), request) {
                        Ok(url) => {
                            let fresh = match &url {
                                ResolutionUrl::File { id } => {
                                    !sources.contains_key(id)
                                        && !resolution_targets.contains_key(id)
                                        && !url_files.contains(id)
                                }
                                ResolutionUrl::Absolute { url } => !absolute_urls.contains(url),
                            };
                            if fresh {
                                if target_count >= MAX_MODULES {
                                    return Err(limit());
                                }
                                target_count += 1;
                            }
                            match &url {
                                ResolutionUrl::File { id } => {
                                    url_files.insert(id.clone());
                                }
                                ResolutionUrl::Absolute { url } => {
                                    absolute_urls.insert(url.clone());
                                }
                            }
                            edge.state = EdgeState::Resolved;
                            edge.resolved_url = Some(url);
                        }
                        Err(e) if fatal(&e) => return Err(e),
                        Err(e) => {
                            edge.state = EdgeState::Unresolved;
                            edge.error = Some(e);
                        }
                    }
                    edge.mappings = std::mem::take(&mut resolver.mappings);
                    budget.retain(&edge)?;
                    edges.push(edge);
                    continue;
                }
                let selected = match metadata_search.as_ref().or(edge.commonjs_search.as_ref()) {
                    Some(CommonJsSearch::Paths { paths }) => {
                        resolver.request_from_paths(parent(&id.path), request, paths)
                    }
                    _ => resolver.request(
                        if load.normalized_dirname_request {
                            ""
                        } else {
                            parent(&id.path)
                        },
                        request,
                        mode,
                        0,
                    ),
                };
                match selected {
                    Ok((path, url_suffix)) => {
                        let (path, source) = resolver.locate(&path)?;
                        if !source.is_file() {
                            return Err(mode.missing(&path));
                        }
                        let target = ModuleId { path, url_suffix };
                        if from_resolved_filename {
                            // The inner metadata call returns the realpath of
                            // the selected file, not its authored package or
                            // relative spelling. This separate load route is
                            // usable only as that exact rooted filename.
                            edge.specifier = Some(format!("./{}", target.path));
                        }
                        if !sources.contains_key(&target)
                            && !resolution_targets.contains_key(&target)
                            && !url_files.contains(&target)
                        {
                            if target_count >= MAX_MODULES {
                                return Err(limit());
                            }
                            target_count += 1;
                        }
                        if edge.kind == LoadKind::RequireResolve {
                            if !resolution_targets.contains_key(&target) {
                                let Entry::File { bytes, sha256 } = source.as_ref() else {
                                    unreachable!("ordinary resolution target")
                                };
                                let metadata = ResolutionTarget {
                                    id: target.clone(),
                                    content_sha256: sha256.clone(),
                                    content_bytes: bytes.len(),
                                };
                                budget.retain(&metadata)?;
                                resolution_targets.insert(target.clone(), metadata);
                            }
                        } else if !sources.contains_key(&target) {
                            scan_cache.observe_module(&target.path);
                            sources.insert(target.clone(), source);
                            pending.push_back((target.clone(), Some(mode)));
                        }
                        edge.state = EdgeState::Resolved;
                        edge.target = Some(target);
                    }
                    Err(e) if fatal(&e) => return Err(e),
                    Err(e) if from_resolved_filename => {
                        // An absent file or builtin lookup has no captured
                        // ordinary filename. Keep the outer call incomplete;
                        // never turn metadata into a guessed source permit.
                        edge.state = EdgeState::NonLiteral;
                        edge.error = Some(error(
                            "ERR_MODULE_RESOLVED_FILENAME_REQUIRED",
                            format!(
                                "{} require.resolve did not select an ordinary file: {}",
                                if edge.resolved_filename_binding.is_some() {
                                    "stored"
                                } else {
                                    "nested"
                                },
                                e.code
                            ),
                        ));
                    }
                    Err(e) => {
                        edge.state = if e.code == "ERR_RUNTIME_MODULE_REQUIRED" {
                            EdgeState::RuntimeRequired
                        } else {
                            EdgeState::Unresolved
                        };
                        edge.error = Some(e);
                    }
                }
            }
            if from_resolved_filename {
                // Package-map selection belongs to the inner metadata edge.
                // The outer edge retains only its authenticated site linkage
                // and the exact selected filename, not a second package route.
                resolver.mappings.clear();
            } else {
                edge.mappings = std::mem::take(&mut resolver.mappings);
            }
            budget.retain(&edge)?;
            edges.push(edge);
        }
    }
    // A successful require must not lend its file-format fallback to an ESM
    // route, including an import discovered after the target was scanned.
    // Node can sometimes reuse an already loaded ESM instance here, but that
    // depends on evaluation order, which this conservative graph cannot prove.
    // Refuse mixed access rather than authorizing a cold unknown-extension
    // import or erasing it from the captured dependency surface.
    if !require_extension_fallbacks.is_empty() {
        for edge in &edges {
            if !matches!(
                edge.kind,
                LoadKind::Require | LoadKind::RequireResolve | LoadKind::ImportMetaResolve
            ) && edge
                .target
                .as_ref()
                .is_some_and(|target| require_extension_fallbacks.contains(target))
            {
                budget.site()?;
                let diagnostic = SourceDiagnostic {
                    module: edge.importer.clone(),
                    site: Some(edge.site.clone()),
                    code: "UNSUPPORTED_MODULE_FORMAT",
                    message: "an unknown file extension is supported only through captured CommonJS requests; ESM access requires a separate loading contract".into(),
                };
                budget.retain(&diagnostic)?;
                diagnostics.push(diagnostic);
            }
        }
    }
    modules.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| (&a.importer, a.site.start_byte).cmp(&(&b.importer, b.site.start_byte)));
    diagnostics.sort_by(|a, b| {
        (&a.module, a.site.as_ref().map(|s| s.start_byte), a.code).cmp(&(
            &b.module,
            b.site.as_ref().map(|s| s.start_byte),
            b.code,
        ))
    });
    let probes = resolver.probes();
    budget.retain(&probes)?;
    let mut report = SourceGraphReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        scope: REPORT_SCOPE.into(),
        entrypoint: entrypoint.into(),
        resolved_entrypoint: first,
        options,
        fully_resolved: diagnostics.is_empty()
            && edges
                .iter()
                .all(|e| matches!(e.state, EdgeState::Resolved | EdgeState::TypeOnly)),
        modules,
        resolution_targets: resolution_targets.into_values().collect(),
        edges,
        diagnostics,
        probes,
        input_hash: String::new(),
        runtime_completeness: false,
        type_resolution_performed: false,
        execution_performed: false,
        release_certification: false,
    };
    report.input_hash = compute_input_hash(&report)?;
    let inputs = resolver
        .entries
        .into_iter()
        .map(|(path, entry)| {
            let entry = if entry.is_dir() {
                Rc::new(Entry::Directory(None))
            } else {
                entry
            };
            (path, entry)
        })
        .collect();
    Ok(CapturedModuleGraph {
        report,
        directory_operand,
        sources,
        inputs,
        #[cfg(unix)]
        retention_capsule: None,
    })
}

pub(super) fn compute_input_hash(report: &SourceGraphReport) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(HASH_DOMAIN);
    serialize_evidence(report, MAX_EVIDENCE_BYTES, |bytes| hash.update(bytes))?;
    Ok(format!("sha256:{}", hex::encode(hash.finalize())))
}

fn fatal(e: &ResolutionError) -> bool {
    matches!(
        e.code,
        "ERR_MODULE_CAPTURE"
            | "ERR_MODULE_INPUT_CHANGED"
            | "ERR_MODULE_OUTSIDE_PROJECT"
            | "ERR_MODULE_RESOLUTION_LIMIT"
            | "ERR_MODULE_SYMLINK_LOOP"
            | "ERR_INVALID_MODULE_SYMLINK"
            | "ERR_UNSUPPORTED_MODULE_FILE"
            | "ERR_PACKAGE_MAP_LIMIT"
            | "ERR_MODULE_CAPSULE_INPUT_MISSING"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Load {
    site: SourceSite,
    kind: LoadKind,
    specifier: Option<String>,
    dirname_request: bool,
    normalized_dirname_request: bool,
    resolved_filename_request: Option<SourceSite>,
    resolved_filename_binding: Option<SourceSite>,
    import_attributes: ImportAttributes,
    type_only: bool,
    search_paths: Option<Vec<SearchRoot>>,
    lookup_paths: bool,
}

impl Load {
    fn commonjs_search(&self, importer: &ModuleId) -> Result<Option<CommonJsSearch>> {
        if self.type_only {
            return Ok(None);
        }
        if self.lookup_paths {
            return Ok(Some(CommonJsSearch::LookupPaths));
        }
        self.search_paths
            .as_ref()
            .map(|roots| {
                let paths = roots
                    .iter()
                    .map(|root| {
                        super::normalize(
                            if root.importer_relative {
                                parent(&importer.path)
                            } else {
                                ""
                            },
                            &root.text,
                        )
                    })
                    .collect::<Result<Vec<_>>>()?;
                super::validate_search_paths(&paths)?;
                Ok(CommonJsSearch::Paths { paths })
            })
            .transpose()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchRoot {
    importer_relative: bool,
    text: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Notice {
    site: Option<SourceSite>,
    code: &'static str,
    message: &'static str,
}
type Scan = (Vec<Load>, Vec<Notice>, bool);

#[derive(Clone, Copy, PartialEq, Eq)]
enum CreateRequireFactory {
    Named,
    Namespace,
}

/// A deliberately narrow binding proof, not general JavaScript scope analysis.
/// Only immutable top-level imports and proved declarations participate. Native
/// CommonJS require and proved createRequire results may also flow through an
/// ordered chain of aliases, retaining their original importer authority.
/// Every other occurrence of their names is checked by the ordinary bounded
/// walk; shadowing, mutation and escape make the graph incomplete instead of
/// lending an unrelated function the captured importer's require authority.
/// Bundlers commonly emit `var` for immutable loaders. Those declarations also
/// need an uninterrupted initialization prelude and reads after initialization;
/// a hoisted function must not run before the loader it closes over exists.
#[derive(Default, PartialEq, Eq)]
struct CreateRequireBindings<'source> {
    factories: BTreeMap<&'source str, CreateRequireFactory>,
    commonjs_factories: BTreeMap<&'source str, usize>,
    origin_converters: BTreeMap<&'source str, CreateRequireFactory>,
    filename_aliases: BTreeMap<&'source str, CreateRequireFilename<'source>>,
    used_origin_converters: BTreeSet<&'source str>,
    used_filename_aliases: BTreeSet<&'source str>,
    loaders: BTreeSet<&'source str>,
    created_loaders: BTreeMap<&'source str, usize>,
    commonjs_aliases: BTreeSet<&'source str>,
    metadata_resolvers: BTreeMap<&'source str, MetadataResolverBinding>,
    resolver_origins: BTreeSet<usize>,
    commonjs_metadata_origin: bool,
    allowed_identifiers: BTreeSet<usize>,
    factory_members: BTreeSet<usize>,
    factory_patterns: BTreeSet<usize>,
    declarations: BTreeSet<usize>,
    mutable_bindings: BTreeMap<&'source str, LoaderInitialization>,
    filename_origin: bool,
}

#[derive(PartialEq, Eq)]
struct CreateRequireFilename<'source> {
    available_after: usize,
    declaration: usize,
    converter: Option<&'source str>,
    previous: Option<&'source str>,
}

#[derive(PartialEq, Eq)]
struct LoaderInitialization {
    declaration_name: usize,
    available_after: usize,
    in_prelude: bool,
}

#[derive(PartialEq, Eq)]
struct MetadataResolverBinding {
    kind: LoadKind,
    declaration_name: usize,
    available_after: usize,
}

impl<'source> CreateRequireBindings<'source> {
    fn discover(root: Node<'_>, source: &'source str) -> Result<Self> {
        let mut bindings = Self::default();
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            if loader_declaration(statement) {
                bindings.discover_commonjs_factories(statement, source)?;
                continue;
            }
            if statement.kind() != "import_statement" || keyword(statement, "type") {
                continue;
            }
            let imported_module = statement
                .child_by_field_name("source")
                .and_then(|node| literal(node, source));
            let origin_converter = match imported_module.as_deref() {
                Some("module" | "node:module") => false,
                Some("url" | "node:url") => true,
                _ => continue,
            };
            let mut children = statement.walk();
            for clause in statement.named_children(&mut children) {
                if clause.kind() != "import_clause" {
                    continue;
                }
                let mut parts = clause.walk();
                for part in clause.named_children(&mut parts) {
                    if part.kind() == "identifier" {
                        // Node's default export is its native module object.
                        // Prove every use exactly as for a namespace import;
                        // importing it does not grant arbitrary loader access.
                        bindings.add_import_binding(
                            part,
                            None,
                            CreateRequireFactory::Namespace,
                            origin_converter,
                            source,
                        )?;
                    } else if part.kind() == "namespace_import" {
                        if let Some(name) = part.named_child(0) {
                            bindings.add_import_binding(
                                name,
                                None,
                                CreateRequireFactory::Namespace,
                                origin_converter,
                                source,
                            )?;
                        }
                    } else if part.kind() == "named_imports" {
                        let mut specifiers = part.walk();
                        for specifier in part.named_children(&mut specifiers) {
                            if specifier.kind() != "import_specifier" || keyword(specifier, "type")
                            {
                                continue;
                            }
                            let Some(imported) = specifier.child_by_field_name("name") else {
                                continue;
                            };
                            let function = if origin_converter {
                                "fileURLToPath"
                            } else {
                                "createRequire"
                            };
                            if imported.kind() == "identifier"
                                && imported.utf8_text(source.as_bytes()) == Ok(function)
                            {
                                let local =
                                    specifier.child_by_field_name("alias").unwrap_or(imported);
                                bindings.add_import_binding(
                                    local,
                                    Some(imported),
                                    CreateRequireFactory::Named,
                                    origin_converter,
                                    source,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        if bindings.factories.is_empty() {
            bindings.discover_commonjs_aliases(root, source)?;
            bindings.discover_metadata_resolvers(root, source)?;
            bindings.prove_initialization_prelude(root);
            return Ok(bindings);
        }
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            if !loader_declaration(statement) {
                continue;
            }
            let mut declarations = statement.walk();
            for declaration in statement.named_children(&mut declarations) {
                if declaration.kind() != "variable_declarator" {
                    continue;
                }
                if bindings.discover_filename_alias(declaration, source)? {
                    continue;
                }
                let Some(name) = declaration.child_by_field_name("name") else {
                    continue;
                };
                if name.kind() != "identifier" {
                    continue;
                }
                let Some(value) = declaration.child_by_field_name("value") else {
                    continue;
                };
                let value = runtime_operand(value);
                if value.kind() != "call_expression" {
                    continue;
                }
                let Some(function) = value.child_by_field_name("function") else {
                    continue;
                };
                let Some(factory) = bindings.factory_identifier(function, source) else {
                    continue;
                };
                let Some(arguments) = value.child_by_field_name("arguments") else {
                    continue;
                };
                let mut children = arguments.walk();
                let mut arguments = arguments
                    .named_children(&mut children)
                    .filter(|node| node.kind() != "comment");
                let commonjs = factory
                    .utf8_text(source.as_bytes())
                    .is_ok_and(|name| bindings.commonjs_factories.contains_key(name));
                let own_origin = arguments.next().is_some_and(|argument| {
                    let argument = runtime_operand(argument);
                    if commonjs {
                        return argument.kind() == "identifier"
                            && argument.utf8_text(source.as_bytes()) == Ok("__filename");
                    }
                    bindings.prove_esm_origin(argument, source)
                });
                if !own_origin || arguments.next().is_some() {
                    continue;
                }
                let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling.contains('\\')
                    || bindings.factories.contains_key(spelling)
                    || bindings.loaders.contains(spelling)
                {
                    continue;
                }
                bindings.reserve_binding()?;
                bindings.loaders.insert(spelling);
                bindings
                    .created_loaders
                    .insert(spelling, declaration.end_byte());
                bindings.filename_origin |= commonjs;
                bindings.allowed_identifiers.insert(name.id());
                bindings.allowed_identifiers.insert(factory.id());
                bindings
                    .factory_members
                    .insert(runtime_operand(function).id());
                bindings.record_declaration(name, declaration, source);
            }
        }
        bindings.discover_commonjs_aliases(root, source)?;
        bindings.discover_metadata_resolvers(root, source)?;
        bindings.prove_initialization_prelude(root);
        Ok(bindings)
    }

    /// An ESM URL converter is only trusted at the exact call sites used to
    /// prove this module's filename. Its namespace cannot escape or be mutated.
    fn add_import_binding(
        &mut self,
        local: Node<'_>,
        imported: Option<Node<'_>>,
        kind: CreateRequireFactory,
        origin_converter: bool,
        source: &'source str,
    ) -> Result<()> {
        if !origin_converter {
            return self.add_factory(local, imported, kind, source);
        }
        if local.kind() != "identifier" {
            return Ok(());
        }
        let spelling = local.utf8_text(source.as_bytes()).unwrap_or("");
        if spelling.contains('\\')
            || matches!(
                spelling,
                "require" | "createRequire" | "__filename" | "eval" | "Function"
            )
            || self.factories.contains_key(spelling)
            || self.origin_converters.contains_key(spelling)
        {
            return Ok(());
        }
        self.reserve_binding()?;
        self.origin_converters.insert(spelling, kind);
        self.allowed_identifiers.insert(local.id());
        if let Some(imported) = imported {
            self.allowed_identifiers.insert(imported.id());
        }
        Ok(())
    }

    fn filename_conversion<'tree>(&self, node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
        let node = runtime_operand(node);
        if node.kind() != "call_expression" {
            return None;
        }
        let function = runtime_operand(node.child_by_field_name("function")?);
        let converter = if function.kind() == "identifier"
            && self
                .origin_converters
                .get(function.utf8_text(source.as_bytes()).ok()?)
                == Some(&CreateRequireFactory::Named)
        {
            function
        } else if named_member(function, "fileURLToPath", source) {
            let object = runtime_operand(function.child_by_field_name("object")?);
            if object.kind() != "identifier"
                || self
                    .origin_converters
                    .get(object.utf8_text(source.as_bytes()).ok()?)
                    != Some(&CreateRequireFactory::Namespace)
            {
                return None;
            }
            object
        } else {
            return None;
        };
        let arguments = node.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let mut arguments = arguments
            .named_children(&mut cursor)
            .filter(|argument| argument.kind() != "comment");
        if !arguments
            .next()
            .is_some_and(|argument| own_import_meta_property(argument, "url", source))
            || arguments.next().is_some()
        {
            return None;
        }
        Some(converter)
    }

    /// Module-owned filename strings may flow through earlier top-level const
    /// aliases, whether read directly or converted from the module URL.
    /// Activation is deferred until a createRequire origin uses the chain:
    /// unrelated URL imports and filename declarations gain no new restrictions.
    fn discover_filename_alias(
        &mut self,
        declaration: Node<'_>,
        source: &'source str,
    ) -> Result<bool> {
        if !declaration
            .parent()
            .is_some_and(|parent| keyword(parent, "const"))
        {
            return Ok(false);
        }
        let (Some(name), Some(value)) = (
            declaration.child_by_field_name("name"),
            declaration.child_by_field_name("value"),
        ) else {
            return Ok(false);
        };
        if name.kind() != "identifier" {
            return Ok(false);
        }
        let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
        if spelling.contains('\\')
            || matches!(spelling, "require" | "createRequire" | "eval" | "Function")
            || self.factories.contains_key(spelling)
            || self.origin_converters.contains_key(spelling)
            || self.filename_aliases.contains_key(spelling)
            || self.loaders.contains(spelling)
        {
            return Ok(false);
        }
        let value = runtime_operand(value);
        let previous = value.utf8_text(source.as_bytes()).unwrap_or("");
        let (converter, previous, used_identifier) =
            if own_import_meta_property(value, "filename", source) {
                (None, None, None)
            } else if let Some(converter) = self.filename_conversion(value, source) {
                (
                    Some(converter.utf8_text(source.as_bytes()).unwrap_or("")),
                    None,
                    Some(converter.id()),
                )
            } else if value.kind() == "identifier"
                && let Some(origin) = self.filename_aliases.get(previous)
                && origin.available_after <= value.start_byte()
            {
                (origin.converter, Some(previous), Some(value.id()))
            } else {
                return Ok(false);
            };
        self.reserve_binding()?;
        self.filename_aliases.insert(
            spelling,
            CreateRequireFilename {
                available_after: declaration.end_byte(),
                declaration: declaration.id(),
                converter,
                previous,
            },
        );
        self.allowed_identifiers.insert(name.id());
        if let Some(identifier) = used_identifier {
            self.allowed_identifiers.insert(identifier);
        }
        Ok(true)
    }

    fn prove_esm_origin(&mut self, node: Node<'_>, source: &'source str) -> bool {
        let node = runtime_operand(node);
        if own_import_meta_property(node, "url", source)
            || own_import_meta_property(node, "filename", source)
        {
            return true;
        }
        if let Some(converter) = self.filename_conversion(node, source) {
            self.used_origin_converters
                .insert(converter.utf8_text(source.as_bytes()).unwrap_or(""));
            self.allowed_identifiers.insert(converter.id());
            return true;
        }
        if node.kind() != "identifier" {
            return false;
        }
        let mut spelling = node.utf8_text(source.as_bytes()).unwrap_or("");
        if !self
            .filename_aliases
            .get(spelling)
            .is_some_and(|origin| origin.available_after <= node.start_byte())
        {
            return false;
        }
        self.allowed_identifiers.insert(node.id());
        // Chains point strictly backwards in source order. Each name is
        // activated at most once for the whole module, even with many loaders.
        while self.used_filename_aliases.insert(spelling) {
            let origin = &self.filename_aliases[spelling];
            self.declarations.insert(origin.declaration);
            if let Some(converter) = origin.converter {
                self.used_origin_converters.insert(converter);
            }
            let Some(previous) = origin.previous else {
                break;
            };
            spelling = previous;
        }
        true
    }

    /// An alias retains exactly this module's require origin. Only earlier
    /// loaders in top-level initializers may supply a later alias; no
    /// fixed-point inference, nested binding, property read or executable
    /// expression can manufacture another loader. Created loaders retain their
    /// own classification rather than gaining CommonJS wrapper authority. The
    /// full scan still rejects every unproved occurrence, including shadowing.
    fn discover_commonjs_aliases(&mut self, root: Node<'_>, source: &'source str) -> Result<()> {
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            if !loader_declaration(statement) {
                continue;
            }
            let mut declarations = statement.walk();
            for declaration in statement.named_children(&mut declarations) {
                if declaration.kind() != "variable_declarator" {
                    continue;
                }
                let Some(name) = declaration.child_by_field_name("name") else {
                    continue;
                };
                let Some(value) = declaration.child_by_field_name("value") else {
                    continue;
                };
                let value = runtime_operand(value);
                if name.kind() != "identifier" || value.kind() != "identifier" {
                    continue;
                }
                let origin = value.utf8_text(source.as_bytes()).unwrap_or("");
                // Factory discovery precedes this ordered alias pass. Do not
                // let a later createRequire declaration prove an earlier read
                // from its temporal dead zone, even if the name is require.
                let created = self
                    .created_loaders
                    .get(origin)
                    .is_some_and(|end| *end <= value.start_byte());
                let commonjs = self.commonjs_aliases.contains(origin)
                    || (origin == "require"
                        && !self.factories.contains_key("require")
                        && !self.loaders.contains("require"));
                if !created && !commonjs {
                    continue;
                }
                let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling == "require"
                    || spelling.contains('\\')
                    || self.factories.contains_key(spelling)
                    || self.loaders.contains(spelling)
                {
                    continue;
                }
                self.reserve_binding()?;
                if created {
                    self.created_loaders
                        .insert(spelling, declaration.end_byte());
                } else {
                    self.commonjs_aliases.insert(spelling);
                }
                self.loaders.insert(spelling);
                self.allowed_identifiers.insert(name.id());
                self.allowed_identifiers.insert(value.id());
                self.record_declaration(name, declaration, source);
            }
        }
        Ok(())
    }

    /// Extracted resolvers retain their bound origin and their metadata-only
    /// purpose. Admit ordered top-level aliases and exact one-member patterns;
    /// the ordinary scan rejects mutation, shadowing and every other escape.
    /// Loader discovery has already visited the whole source, so keep a separate
    /// ordered set here: a later loader must not authenticate an earlier read.
    fn discover_metadata_resolvers(&mut self, root: Node<'_>, source: &'source str) -> Result<()> {
        let mut available_loaders = BTreeSet::new();
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            if !loader_declaration(statement) {
                continue;
            }
            let mut declarations = statement.walk();
            for declaration in statement.named_children(&mut declarations) {
                if declaration.kind() != "variable_declarator" {
                    continue;
                }
                let Some(pattern) = declaration.child_by_field_name("name") else {
                    continue;
                };
                let Some(value) = declaration.child_by_field_name("value") else {
                    continue;
                };
                let value = runtime_operand(value);
                let pattern_name = pattern.utf8_text(source.as_bytes()).unwrap_or("");
                if pattern.kind() == "identifier"
                    && self.loaders.contains(pattern_name)
                    && self.allowed_identifiers.contains(&pattern.id())
                {
                    available_loaders.insert(pattern_name);
                    continue;
                }

                let (name, origin, kind, commonjs) = if pattern.kind() == "identifier" {
                    if let Some(binding) = value
                        .utf8_text(source.as_bytes())
                        .ok()
                        .filter(|_| value.kind() == "identifier")
                        .and_then(|name| self.metadata_resolvers.get(name))
                        .filter(|binding| binding.available_after <= value.start_byte())
                    {
                        (pattern, value, binding.kind, false)
                    } else {
                        if !named_member(value, "resolve", source) {
                            continue;
                        }
                        let Some(origin) = value.child_by_field_name("object") else {
                            continue;
                        };
                        let origin = runtime_operand(origin);
                        let Some((kind, commonjs)) =
                            self.metadata_origin(origin, source, &available_loaders)
                        else {
                            continue;
                        };
                        (pattern, origin, kind, commonjs)
                    }
                } else if pattern.kind() == "object_pattern" {
                    let mut properties = pattern.walk();
                    let mut properties = pattern
                        .named_children(&mut properties)
                        .filter(|property| property.kind() != "comment");
                    let Some(property) = properties.next() else {
                        continue;
                    };
                    if properties.next().is_some() {
                        continue;
                    }
                    let name = if property.kind() == "shorthand_property_identifier_pattern"
                        && property.utf8_text(source.as_bytes()) == Ok("resolve")
                    {
                        property
                    } else if property.kind() == "pair_pattern"
                        && property.child_by_field_name("key").is_some_and(|key| {
                            key.utf8_text(source.as_bytes()) == Ok("resolve")
                                || literal(key, source).as_deref() == Some("resolve")
                        })
                    {
                        let Some(name) = property.child_by_field_name("value") else {
                            continue;
                        };
                        if name.kind() != "identifier" {
                            continue;
                        }
                        name
                    } else {
                        continue;
                    };
                    let Some((kind, commonjs)) =
                        self.metadata_origin(value, source, &available_loaders)
                    else {
                        continue;
                    };
                    (name, value, kind, commonjs)
                } else {
                    continue;
                };
                let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling.contains('\\')
                    || matches!(
                        spelling,
                        "require" | "createRequire" | "__filename" | "eval" | "Function"
                    )
                    || self.factories.contains_key(spelling)
                    || self.loaders.contains(spelling)
                    || self.origin_converters.contains_key(spelling)
                    || self.filename_aliases.contains_key(spelling)
                    || self.metadata_resolvers.contains_key(spelling)
                {
                    continue;
                }
                self.reserve_binding()?;
                self.metadata_resolvers.insert(
                    spelling,
                    MetadataResolverBinding {
                        kind,
                        declaration_name: name.id(),
                        available_after: declaration.end_byte(),
                    },
                );
                self.allowed_identifiers.insert(name.id());
                self.resolver_origins.insert(origin.id());
                self.commonjs_metadata_origin |= commonjs;
                self.record_declaration(name, declaration, source);
            }
        }
        Ok(())
    }

    fn metadata_origin(
        &self,
        origin: Node<'_>,
        source: &str,
        available_loaders: &BTreeSet<&str>,
    ) -> Option<(LoadKind, bool)> {
        if origin.kind() == "meta_property" && keyword(origin, "import") {
            return Some((LoadKind::ImportMetaResolve, false));
        }
        if origin.kind() != "identifier" {
            return None;
        }
        let spelling = origin.utf8_text(source.as_bytes()).ok()?;
        let native = spelling == "require"
            && !self.factories.contains_key("require")
            && !self.loaders.contains("require");
        if native || available_loaders.contains(spelling) {
            Some((
                LoadKind::RequireResolve,
                native || self.commonjs_aliases.contains(spelling),
            ))
        } else {
            None
        }
    }

    /// Keep the ordinary require('node:module') edge in the graph. Only a
    /// direct builtin load into a top-level declaration proves a factory. Defaults,
    /// rest patterns, computed properties and other origins remain opaque.
    fn discover_commonjs_factories(
        &mut self,
        statement: Node<'_>,
        source: &'source str,
    ) -> Result<()> {
        let mut declarations = statement.walk();
        for declaration in statement.named_children(&mut declarations) {
            if declaration.kind() != "variable_declarator"
                || !declaration
                    .child_by_field_name("value")
                    .is_some_and(|value| commonjs_module_source(value, source))
            {
                continue;
            }
            let Some(name) = declaration.child_by_field_name("name") else {
                continue;
            };
            if name.kind() == "identifier" {
                self.add_commonjs_factory(
                    name,
                    CreateRequireFactory::Namespace,
                    declaration.end_byte(),
                    source,
                )?;
                if self.allowed_identifiers.contains(&name.id()) {
                    self.record_declaration(name, declaration, source);
                }
            } else if name.kind() == "object_pattern" {
                let mut properties = name.walk();
                for property in name.named_children(&mut properties) {
                    if property.kind() == "shorthand_property_identifier_pattern"
                        && property.utf8_text(source.as_bytes()) == Ok("createRequire")
                    {
                        self.add_commonjs_factory(
                            property,
                            CreateRequireFactory::Named,
                            declaration.end_byte(),
                            source,
                        )?;
                        if self.allowed_identifiers.contains(&property.id()) {
                            self.record_declaration(property, declaration, source);
                        }
                    } else if property.kind() == "pair_pattern"
                        && property.child_by_field_name("key").is_some_and(|key| {
                            key.utf8_text(source.as_bytes()) == Ok("createRequire")
                                || literal(key, source).as_deref() == Some("createRequire")
                        })
                        && let Some(local) = property.child_by_field_name("value")
                    {
                        self.add_commonjs_factory(
                            local,
                            CreateRequireFactory::Named,
                            declaration.end_byte(),
                            source,
                        )?;
                        if self.allowed_identifiers.contains(&local.id()) {
                            self.factory_patterns.insert(property.id());
                            self.record_declaration(local, declaration, source);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn record_declaration(&mut self, name: Node<'_>, declaration: Node<'_>, source: &'source str) {
        self.declarations.insert(declaration.id());
        if declaration
            .parent()
            .is_some_and(|parent| keyword(parent, "const"))
        {
            return;
        }
        self.mutable_bindings.insert(
            name.utf8_text(source.as_bytes()).unwrap_or(""),
            LoaderInitialization {
                declaration_name: name.id(),
                available_after: declaration.end_byte(),
                in_prelude: false,
            },
        );
    }

    /// A source-order read check alone cannot see `invoke(); var load=...;
    /// function invoke(){load('x')}`. Require mutable-syntax loaders to finish
    /// initialization before any top-level execution other than the exact
    /// proved loader declarations. Imports, directives and function declarations
    /// do not invoke local functions. Unknown initializers end the prelude too;
    /// general control-flow or effect inference is intentionally not attempted.
    fn prove_initialization_prelude(&mut self, root: Node<'_>) {
        if self.mutable_bindings.is_empty() {
            return;
        }
        let mut end = 0;
        let mut cursor = root.walk();
        for statement in root.named_children(&mut cursor) {
            if !initialization_statement(statement, |declaration| {
                self.declarations.contains(&declaration.id())
            }) {
                break;
            }
            end = statement.end_byte();
        }
        for binding in self.mutable_bindings.values_mut() {
            binding.in_prelude = binding.available_after <= end;
        }
    }

    fn initialized_use(&self, node: Node<'_>, spelling: &str) -> bool {
        self.metadata_resolvers.get(spelling).is_none_or(|binding| {
            binding.declaration_name == node.id() || node.start_byte() >= binding.available_after
        }) && self.mutable_bindings.get(spelling).is_none_or(|binding| {
            binding.in_prelude
                && (binding.declaration_name == node.id()
                    || node.start_byte() >= binding.available_after)
        })
    }

    fn add_commonjs_factory(
        &mut self,
        local: Node<'_>,
        kind: CreateRequireFactory,
        available_after: usize,
        source: &'source str,
    ) -> Result<()> {
        let spelling = local.utf8_text(source.as_bytes()).unwrap_or("");
        // Do not replace the wrapper bindings authenticating the import and
        // origin. The ordinary scan rejects the unproved declaration/use.
        if matches!(spelling, "require" | "__filename") {
            return Ok(());
        }
        self.add_factory(local, None, kind, source)?;
        if self.allowed_identifiers.contains(&local.id()) {
            self.commonjs_factories.insert(spelling, available_after);
        }
        Ok(())
    }

    fn reserve_binding(&self) -> Result<()> {
        if self.factories.len()
            + self.loaders.len()
            + self.origin_converters.len()
            + self.filename_aliases.len()
            + self.metadata_resolvers.len()
            >= MAX_SITES
        {
            return Err(limit());
        }
        Ok(())
    }

    fn add_factory(
        &mut self,
        local: Node<'_>,
        imported: Option<Node<'_>>,
        kind: CreateRequireFactory,
        source: &'source str,
    ) -> Result<()> {
        if !matches!(
            local.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) {
            return Ok(());
        }
        let spelling = local.utf8_text(source.as_bytes()).unwrap_or("");
        if spelling.contains('\\')
            || self.factories.contains_key(spelling)
            || self.origin_converters.contains_key(spelling)
        {
            return Ok(());
        }
        self.reserve_binding()?;
        self.factories.insert(spelling, kind);
        self.allowed_identifiers.insert(local.id());
        if let Some(imported) = imported {
            self.allowed_identifiers.insert(imported.id());
        }
        Ok(())
    }

    fn factory_identifier<'tree>(&self, node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
        if self.factories.is_empty() {
            return None;
        }
        let node = runtime_operand(node);
        if node.kind() == "identifier"
            && self.factories.get(node.utf8_text(source.as_bytes()).ok()?)
                == Some(&CreateRequireFactory::Named)
            && self.factory_initialized(node, source)
        {
            return Some(node);
        }
        if named_member(node, "createRequire", source) {
            let object = runtime_operand(node.child_by_field_name("object")?);
            if object.kind() == "identifier"
                && self
                    .factories
                    .get(object.utf8_text(source.as_bytes()).ok()?)
                    == Some(&CreateRequireFactory::Namespace)
                && self.factory_initialized(object, source)
            {
                return Some(object);
            }
        }
        None
    }

    fn factory_initialized(&self, node: Node<'_>, source: &str) -> bool {
        // ESM imports are initialized as module bindings. CommonJS factories
        // come from executed declarations, including const; discovery of a
        // later declaration must not prove a call from its TDZ or var hoist.
        node.utf8_text(source.as_bytes()).is_ok_and(|name| {
            self.commonjs_factories
                .get(name)
                .is_none_or(|end| node.start_byte() >= *end)
        })
    }

    fn is_loader(&self, node: Node<'_>, source: &str) -> bool {
        let node = runtime_operand(node);
        node.kind() == "identifier"
            && node
                .utf8_text(source.as_bytes())
                .is_ok_and(|name| self.loaders.contains(name))
    }

    fn metadata_resolver_kind(&self, node: Node<'_>, source: &str) -> Option<LoadKind> {
        let node = runtime_operand(node);
        if node.kind() != "identifier" {
            return None;
        }
        self.metadata_resolvers
            .get(node.utf8_text(source.as_bytes()).ok()?)
            .map(|binding| binding.kind)
    }

    fn is_resolve(&self, node: Node<'_>, source: &str) -> bool {
        if self.loaders.is_empty() {
            return false;
        }
        let node = runtime_operand(node);
        named_member(node, "resolve", source)
            && node
                .child_by_field_name("object")
                .is_some_and(|object| self.is_loader(object, source))
    }

    fn is_lookup_paths(&self, node: Node<'_>, source: &str) -> bool {
        let node = runtime_operand(node);
        named_member(node, "paths", source)
            && node.child_by_field_name("object").is_some_and(|object| {
                self.is_resolve(object, source)
                    || self.metadata_resolver_kind(object, source) == Some(LoadKind::RequireResolve)
            })
    }

    fn direct_loader_use(&self, mut node: Node<'_>, source: &str) -> bool {
        while let Some(parent) = node.parent() {
            if parent.kind() == "call_expression" {
                return parent
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == node.id());
            }
            if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id())
                || ((self.is_resolve(parent, source) || self.is_lookup_paths(parent, source))
                    && parent
                        .child_by_field_name("object")
                        .is_some_and(|object| object.id() == node.id()))
            {
                node = parent;
            } else {
                return false;
            }
        }
        false
    }
}

fn own_import_meta_property(node: Node<'_>, property: &str, source: &str) -> bool {
    let node = runtime_operand(node);
    named_member(node, property, source)
        && node.child_by_field_name("object").is_some_and(|object| {
            let object = runtime_operand(object);
            object.kind() == "meta_property"
                && object.utf8_text(source.as_bytes()) == Ok("import.meta")
        })
}

fn loader_declaration(node: Node<'_>) -> bool {
    node.kind() == "variable_declaration"
        || (node.kind() == "lexical_declaration"
            && (keyword(node, "const") || keyword(node, "let")))
}

/// True when this top-level statement can precede a proved initializer
/// without invoking a local function. Each binding proof specifies its own
/// passive variable initializers.
fn initialization_statement(
    statement: Node<'_>,
    mut declaration_is_passive: impl FnMut(Node<'_>) -> bool,
) -> bool {
    match statement.kind() {
        "import_statement"
        | "comment"
        | "empty_statement"
        | "function_declaration"
        | "generator_function_declaration" => true,
        "expression_statement" => statement
            .named_child(0)
            .is_some_and(|expression| expression.kind() == "string"),
        _ if loader_declaration(statement) => {
            let mut declarations = statement.walk();
            statement
                .named_children(&mut declarations)
                .all(|declaration| {
                    declaration.kind() == "comment" || declaration_is_passive(declaration)
                })
        }
        _ => false,
    }
}

/// Immutable primitive values may flow into module requests, but a matching
/// spelling alone is not a binding proof. Reject a name if any runtime use is
/// a second declaration, a write, or a context we cannot classify. This is
/// deliberately stricter than full lexical scope resolution: even an unrelated
/// inner shadow prevents inference for that name throughout the module. A
/// unique const may belong to a program or statement block, including function
/// bodies. Its value is available only after its initializer and inside that
/// exact lexical scope; it never supplies routes to a sibling or outer scope.
/// A program-level var or let may also supply a value when its only write
/// is a literal initializer. Deferred reads additionally need a passive prelude.
/// Private top-level function parameters may also carry a bounded union of
/// direct call arguments after the independent binding/call-site proof below.
#[derive(Default)]
struct ConstStringBindings<'source> {
    values: BTreeMap<&'source str, ConstStringValue>,
    tables: BTreeMap<&'source str, ConstModuleTable>,
}

struct ConstStringValue {
    alternatives: StringAlternatives,
    available_after: usize,
    scope_end: usize,
    eager_scope: Option<usize>,
}

/// Every normal completion of this if/else chain assigns the same lexical
/// binding. Its value is still undefined during evaluation of the condition,
/// so later reads must run in the same invocation as the assignment.
struct BranchStringBinding<'tree, 'source> {
    spelling: &'source str,
    declaration: Node<'tree>,
    branch: Node<'tree>,
    scope: Node<'tree>,
    assignments: Vec<(Node<'tree>, Node<'tree>)>,
}

fn only_branch_child<'tree>(node: Node<'tree>, budget: &mut Budget) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let mut result = None;
    for child in node.named_children(&mut cursor) {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return None;
        }
        if child.kind() != "comment" && result.replace(child).is_some() {
            return None;
        }
    }
    result
}

fn branch_string_binding<'tree, 'source>(
    statement: Node<'tree>,
    source: &'source str,
    budget: &mut Budget,
) -> Option<BranchStringBinding<'tree, 'source>> {
    let scope = statement.parent()?;
    if !matches!(scope.kind(), "program" | "statement_block")
        || statement.child_by_field_name("kind")?.kind() != "let"
    {
        return None;
    }
    let declarator = only_branch_child(statement, budget)?;
    if declarator.kind() != "variable_declarator"
        || declarator.child_by_field_name("value").is_some()
    {
        return None;
    }
    let declaration = declarator.child_by_field_name("name")?;
    if declaration.kind() != "identifier" {
        return None;
    }
    let spelling = declaration.utf8_text(source.as_bytes()).ok()?;
    let mut branch = statement.next_named_sibling()?;
    while branch.kind() == "comment" {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return None;
        }
        branch = branch.next_named_sibling()?;
    }
    if branch.kind() != "if_statement" {
        return None;
    }
    let mut arm = branch;
    let mut assignments = Vec::new();
    loop {
        let (mut body, next) = if arm.kind() == "if_statement" {
            let alternative = arm.child_by_field_name("alternative")?;
            if alternative.kind() != "else_clause" {
                return None;
            }
            (
                arm.child_by_field_name("consequence")?,
                Some(only_branch_child(alternative, budget)?),
            )
        } else {
            (arm, None)
        };
        if body.kind() == "statement_block" {
            body = only_branch_child(body, budget)?;
        }
        if body.kind() != "expression_statement" || assignments.len() >= MAX_STRING_ALTERNATIVES {
            return None;
        }
        let assignment = only_branch_child(body, budget)?;
        if assignment.kind() != "assignment_expression" {
            return None;
        }
        let left = assignment.child_by_field_name("left")?;
        if left.kind() != "identifier" || left.utf8_text(source.as_bytes()).ok()? != spelling {
            return None;
        }
        assignments.push((left, assignment.child_by_field_name("right")?));
        match next {
            Some(next) => arm = next,
            None => break,
        }
    }
    Some(BranchStringBinding {
        spelling,
        declaration,
        branch,
        scope,
        assignments,
    })
}

/// Private object and dense array literals can hold finite module choices without becoming
/// mutable loader registries. Only proved own data properties are readable;
/// the object itself must never escape, be aliased, or acquire a write path.
struct ConstModuleTable {
    properties: BTreeMap<Vec<u16>, StringAlternatives>,
    available_after: usize,
}

/// A strict private dependency router may forward finite strings to a loader.
/// Strict semantics prevent obtaining the function through legacy caller
/// reflection, including from a different module, and unmap its arguments.
/// Its binding must never escape and every syntactic call must be direct.
/// Parameter identity uses the same conservative, module-wide uniqueness and
/// mutation proof as ordinary constant request strings.
struct FiniteRequestFunction<'tree, 'source> {
    declaration_name: usize,
    body: Node<'tree>,
    available_after: usize,
    parameters: Vec<(&'source str, usize)>,
    calls: Vec<Node<'tree>>,
    strict_body: bool,
    valid: bool,
}

impl<'tree, 'source> FiniteRequestFunction<'tree, 'source> {
    fn collect(
        name: Node<'tree>,
        function: Node<'tree>,
        source: &'source str,
        budget: &mut Budget,
        parameter_count: &mut usize,
        functions: &mut BTreeMap<&'source str, Self>,
    ) -> Result<()> {
        let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
        if name.kind() != "identifier" || spelling.contains('\\') {
            return Ok(());
        }
        let Some(body) = function.child_by_field_name("body") else {
            return Ok(());
        };
        let single = function.child_by_field_name("parameter");
        let list = function
            .child_by_field_name("parameters")
            .unwrap_or(function);
        let mut parsed = Vec::new();
        let mut cursor = list.walk();
        for parameter in list.named_children(&mut cursor) {
            if parameter.kind() == "comment" || single.is_some_and(|one| one.id() != parameter.id())
            {
                continue;
            }
            budget.ast_nodes += 1;
            *parameter_count += 1;
            if budget.ast_nodes > MAX_AST_NODES || *parameter_count > MAX_SITES {
                return Err(limit());
            }
            // TS wraps each parameter, even when its annotation is absent.
            // Accept exactly an identifier with an optional erased type.
            // Defaults, this parameters, decorators and binding patterns
            // cannot be treated as positional runtime arguments here.
            let identifier = if parameter.kind() == "required_parameter" {
                if !(parameter.child_count() == 1
                    || (parameter.child_count() == 2
                        && parameter
                            .child(1)
                            .is_some_and(|n| n.kind() == "type_annotation")))
                {
                    return Ok(());
                }
                let Some(identifier) = parameter.child(0) else {
                    return Ok(());
                };
                identifier
            } else {
                parameter
            };
            if identifier.kind() != "identifier" {
                return Ok(());
            }
            parsed.push((
                identifier.utf8_text(source.as_bytes()).unwrap_or(""),
                identifier.id(),
            ));
        }
        if !parsed.is_empty() {
            if functions.len() >= MAX_SITES {
                return Err(limit());
            }
            functions.entry(spelling).or_insert(Self {
                declaration_name: name.id(),
                body,
                available_after: if function.kind() == "function_declaration" {
                    0
                } else {
                    function.end_byte()
                },
                parameters: parsed,
                calls: Vec::new(),
                strict_body: body.kind() == "statement_block"
                    && strict_directive(body, source, budget)?,
                valid: true,
            });
        }
        Ok(())
    }
}

impl<'source> ConstStringBindings<'source> {
    fn discover(
        root: Node<'_>,
        source: &'source str,
        language: SourceLanguage,
        budget: &mut Budget,
    ) -> Result<Self> {
        let mut candidates = Vec::new();
        let mut branch_candidates = Vec::new();
        let mut branch_writes = BTreeSet::new();
        let mut functions = BTreeMap::new();
        let mut strict_module = strict_directive(root, source, budget)?;
        let mut parameter_count = 0_usize;
        let mut literal_prelude_end = 0;
        let mut in_literal_prelude = true;
        let mut has_exports = false;
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            budget.ast_nodes += 1;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            // Exported hoisted functions can run during cyclic module evaluation,
            // before even the first initializer in this file. A var then reads
            // as undefined, which could select a different fallback request.
            has_exports |= statement.kind() == "export_statement";
            if in_literal_prelude {
                // TS import assignments can execute CommonJS loading here.
                in_literal_prelude = statement.kind() != "import_statement"
                    && initialization_statement(statement, |declaration| {
                        budget.ast_nodes += 1;
                        budget.ast_nodes <= MAX_AST_NODES
                            && declaration
                                .child_by_field_name("name")
                                .is_some_and(|name| name.kind() == "identifier")
                            && declaration
                                .child_by_field_name("value")
                                .is_some_and(|value| {
                                    matches!(
                                        value.kind(),
                                        "string" | "number" | "true" | "false" | "null"
                                    )
                                })
                    });
                if budget.ast_nodes > MAX_AST_NODES {
                    return Err(limit());
                }
                if in_literal_prelude {
                    literal_prelude_end = statement.end_byte();
                }
            }
            // Only a directly owned declaration can establish a private router.
            // An exported variable, mutable binding or callback argument has
            // callers whose arguments this module cannot enumerate.
            if statement.kind() == "function_declaration" {
                if let Some(name) = statement.child_by_field_name("name") {
                    FiniteRequestFunction::collect(
                        name,
                        statement,
                        source,
                        budget,
                        &mut parameter_count,
                        &mut functions,
                    )?;
                }
            } else if statement.kind() == "lexical_declaration" && keyword(statement, "const") {
                let mut cursor = statement.walk();
                for declaration in statement.named_children(&mut cursor) {
                    budget.ast_nodes += 1;
                    if budget.ast_nodes > MAX_AST_NODES {
                        return Err(limit());
                    }
                    if declaration.kind() == "variable_declarator"
                        && let Some(name) = declaration.child_by_field_name("name")
                        && let Some(function) = declaration
                            .child_by_field_name("value")
                            .map(runtime_operand)
                        && (function.kind() == "arrow_function"
                            || (function.kind() == "function_expression"
                                && function.child_by_field_name("name").is_none()))
                    {
                        // Anonymous const function expressions have the same
                        // private call-site proof as arrows. A named expression
                        // adds an internal callable binding whose recursion and
                        // escape routes require separate scope analysis.
                        FiniteRequestFunction::collect(
                            name,
                            function,
                            source,
                            budget,
                            &mut parameter_count,
                            &mut functions,
                        )?;
                    }
                }
            }
        }
        let mut call_count = 0_usize;
        // Remember the sole non-read occurrence of each name. A second
        // declaration, mutation or unknown use makes it unproved regardless of
        // which one appears first. Borrowed names and entries are bounded by
        // the shared AST budget. This combines nested-declaration discovery
        // and binding proof in one walk instead of adding a separate pass.
        let mut non_reads = BTreeMap::new();

        // This proof walk shares the capture's syntax budget. It cannot hide
        // work in a separate, unbounded traversal before the ordinary scanner.
        let mut cursor = root.walk();
        let mut type_context = vec![false];
        loop {
            budget.ast_nodes += 1;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let node = cursor.node();
            let erased = language.is_typescript()
                && (*type_context.last().expect("root context") || erased_region(node));
            if !erased
                && node.kind() == "lexical_declaration"
                && let Some(candidate) = branch_string_binding(node, source, budget)
            {
                if branch_writes.len() + candidate.assignments.len() > MAX_SITES {
                    return Err(limit());
                }
                branch_writes.extend(candidate.assignments.iter().map(|(left, _)| left.id()));
                branch_candidates.push(candidate);
            }
            if !erased
                && node.kind() == "variable_declarator"
                && let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
                && name.kind() == "identifier"
                && let Some((scope, eager_reads_only)) = const_string_scope(node)
                    .map(|scope| (scope, false))
                    .or_else(|| {
                        // CommonJS wrapper parameters can change through mapped
                        // arguments without another occurrence of their name.
                        let statement = node.parent()?;
                        (value.kind() == "string"
                            && loader_declaration(statement)
                            && statement.parent() == Some(root)
                            && !matches!(
                                name.utf8_text(source.as_bytes()),
                                Ok("require"
                                    | "module"
                                    | "exports"
                                    | "__filename"
                                    | "__dirname"
                                    | "arguments")
                            ))
                        .then_some((root, has_exports || node.end_byte() > literal_prelude_end))
                    })
                && matches!(
                    runtime_operand(value).kind(),
                    "string"
                        | "template_string"
                        | "identifier"
                        | "ternary_expression"
                        | "binary_expression"
                        | "member_expression"
                        | "subscript_expression"
                )
            {
                if candidates.len() >= MAX_SITES {
                    return Err(limit());
                }
                candidates.push((
                    name.utf8_text(source.as_bytes()).unwrap_or(""),
                    value,
                    node.end_byte(),
                    scope.end_byte(),
                    name.id(),
                    eager_reads_only,
                ));
            }
            if !erased
                && matches!(
                    node.kind(),
                    "identifier"
                        | "shorthand_property_identifier"
                        | "shorthand_property_identifier_pattern"
                )
            {
                let spelling = node.utf8_text(source.as_bytes()).unwrap_or("");
                // An escaped declaration could shadow an unescaped use. Do
                // not infer binding identity without decoding all such names.
                if spelling.contains('\\') {
                    return Ok(Self::default());
                }
                if let Some(function) = functions.get_mut(spelling)
                    && node.id() != function.declaration_name
                {
                    if let Some(call) = private_function_call(node)
                        && node.start_byte() >= function.available_after
                        && !(function.body.start_byte() <= node.start_byte()
                            && node.end_byte() <= function.body.end_byte())
                    {
                        call_count += 1;
                        if call_count > MAX_SITES {
                            return Err(limit());
                        }
                        function.calls.push(call);
                    } else {
                        // Includes export/assignment/alias/property access,
                        // shadowing and recursion through this function body.
                        function.valid = false;
                    }
                }
                if !const_string_read(node) && !branch_writes.contains(&node.id()) {
                    non_reads
                        .entry(spelling)
                        .and_modify(|id| *id = None)
                        .or_insert(Some(node.id()));
                }
            }
            if !erased && runtime_module_syntax(node, language) {
                // Dynamic import alone is legal in sloppy CommonJS. Only
                // syntax that actually requires a module parse proves strict
                // semantics; erased TypeScript regions supply no such proof.
                strict_module = true;
            }
            if cursor.goto_first_child() {
                type_context.push(erased);
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    let mut bindings = Self::default();
                    // Bound the total retained values and alias-copy work for
                    // all constants, not merely each initializer in isolation.
                    let mut inference_budget = FiniteStringBudget::default();
                    for &(
                        spelling,
                        value,
                        available_after,
                        scope_end,
                        declaration,
                        eager_reads_only,
                    ) in &candidates
                    {
                        if non_reads.get(spelling) == Some(&Some(declaration))
                            && let Some(alternatives) = finite_strings(
                                value,
                                source,
                                &bindings,
                                &mut inference_budget,
                                0,
                                None,
                            )
                        {
                            bindings.values.insert(
                                spelling,
                                ConstStringValue {
                                    alternatives,
                                    available_after,
                                    scope_end,
                                    eager_scope: eager_reads_only.then(|| root.id()),
                                },
                            );
                        }
                    }
                    let mut parameters = Vec::new();
                    let mut argument_count = 0_usize;
                    for (name, function) in functions {
                        if !function.valid
                            || function.calls.is_empty()
                            || !(strict_module || function.strict_body)
                            || non_reads.get(name) != Some(&Some(function.declaration_name))
                        {
                            continue;
                        }
                        let mut calls = Vec::new();
                        let mut valid = true;
                        for call in function.calls {
                            let Some(arguments) = call.child_by_field_name("arguments") else {
                                valid = false;
                                break;
                            };
                            let mut cursor = arguments.walk();
                            let mut values = Vec::new();
                            for argument in arguments.named_children(&mut cursor) {
                                if argument.kind() == "comment" {
                                    continue;
                                }
                                argument_count += 1;
                                if argument_count > MAX_SITES {
                                    return Err(limit());
                                }
                                if argument.kind() == "spread_element" {
                                    valid = false;
                                    break;
                                }
                                values.push(argument);
                            }
                            if !valid {
                                break;
                            }
                            calls.push(values);
                        }
                        if !valid {
                            continue;
                        }
                        for (index, (spelling, declaration)) in
                            function.parameters.into_iter().enumerate()
                        {
                            if non_reads.get(spelling) != Some(&Some(declaration)) {
                                continue;
                            }
                            let mut alternatives = BTreeSet::new();
                            let complete = calls.iter().all(|arguments| {
                                let Some(argument) = arguments.get(index) else {
                                    return false;
                                };
                                let Some(values) = finite_strings(
                                    *argument,
                                    source,
                                    &bindings,
                                    &mut inference_budget,
                                    0,
                                    None,
                                ) else {
                                    return false;
                                };
                                alternatives.extend(values);
                                alternatives.len() <= MAX_STRING_ALTERNATIVES
                            });
                            if complete {
                                parameters.push((
                                    spelling,
                                    ConstStringValue {
                                        alternatives,
                                        available_after: function.body.start_byte(),
                                        scope_end: function.body.end_byte(),
                                        eager_scope: None,
                                    },
                                ));
                            }
                        }
                    }
                    // Infer routers independently, not in declaration order:
                    // forwarding through another unproved router is opaque.
                    bindings.values.extend(parameters);
                    bindings.tables = discover_module_tables(
                        root,
                        source,
                        language,
                        budget,
                        &bindings,
                        &mut inference_budget,
                    )?;
                    for candidate in branch_candidates {
                        if non_reads.get(candidate.spelling)
                            != Some(&Some(candidate.declaration.id()))
                        {
                            continue;
                        }
                        let mut alternatives = BTreeSet::new();
                        let complete = candidate.assignments.iter().all(|(_, value)| {
                            let Some(strings) = finite_strings(
                                *value,
                                source,
                                &bindings,
                                &mut inference_budget,
                                0,
                                None,
                            ) else {
                                return false;
                            };
                            alternatives.extend(strings);
                            alternatives.len() <= MAX_STRING_ALTERNATIVES
                        });
                        if complete {
                            bindings.values.insert(
                                candidate.spelling,
                                ConstStringValue {
                                    alternatives,
                                    available_after: candidate.branch.end_byte(),
                                    scope_end: candidate.scope.end_byte(),
                                    eager_scope: Some(candidate.scope.id()),
                                },
                            );
                        }
                    }
                    // A local const may combine the proved parameter with a
                    // suffix or select an immutable table property. Retry only
                    // previously opaque declarations and
                    // retain the same aggregate inference/copy budget.
                    for (
                        spelling,
                        value,
                        available_after,
                        scope_end,
                        declaration,
                        eager_reads_only,
                    ) in candidates
                    {
                        if !bindings.values.contains_key(spelling)
                            && non_reads.get(spelling) == Some(&Some(declaration))
                            && let Some(alternatives) = finite_strings(
                                value,
                                source,
                                &bindings,
                                &mut inference_budget,
                                0,
                                None,
                            )
                        {
                            bindings.values.insert(
                                spelling,
                                ConstStringValue {
                                    alternatives,
                                    available_after,
                                    scope_end,
                                    eager_scope: eager_reads_only.then(|| root.id()),
                                },
                            );
                        }
                    }
                    return Ok(bindings);
                }
                type_context.pop();
            }
        }
    }
}

fn discover_module_tables<'source>(
    root: Node<'_>,
    source: &'source str,
    language: SourceLanguage,
    budget: &mut Budget,
    strings: &ConstStringBindings<'source>,
    inference: &mut FiniteStringBudget,
) -> Result<BTreeMap<&'source str, ConstModuleTable>> {
    let mut candidates = BTreeMap::new();
    let mut invalid = BTreeSet::new();
    let mut property_count = 0_usize;
    let mut statements = root.walk();
    for statement in root.named_children(&mut statements) {
        budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        // Exported and nested objects need an independent lifetime/escape
        // proof. A private top-level literal has no observable construction
        // hook, and a direct own string read cannot expose its receiver.
        if statement.kind() != "lexical_declaration" || !keyword(statement, "const") {
            continue;
        }
        let mut declarations = statement.walk();
        for declaration in statement.named_children(&mut declarations) {
            if declaration.kind() != "variable_declarator" {
                continue;
            }
            let (Some(name), Some(value)) = (
                declaration.child_by_field_name("name"),
                declaration.child_by_field_name("value"),
            ) else {
                continue;
            };
            let value = runtime_operand(value);
            if name.kind() != "identifier" || !matches!(value.kind(), "object" | "array") {
                continue;
            }
            let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
            if spelling.contains('\\') {
                return Ok(BTreeMap::new());
            }
            if candidates.contains_key(spelling) {
                invalid.insert(spelling);
                continue;
            }
            let mut properties = BTreeMap::new();
            let array = value.kind() == "array";
            let mut expect_element = true;
            let mut valid = true;
            let mut cursor = value.walk();
            for property in value.children(&mut cursor) {
                if array && property.kind() == "," {
                    // An elision can read an inherited value. A single trailing
                    // comma after an own element does not create an elision.
                    if expect_element {
                        valid = false;
                        break;
                    }
                    expect_element = true;
                    continue;
                }
                if !property.is_named() || property.kind() == "comment" {
                    continue;
                }
                budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
                property_count = property_count.checked_add(1).ok_or_else(limit)?;
                if budget.ast_nodes > MAX_AST_NODES || property_count > MAX_SITES {
                    return Err(limit());
                }
                let captured = (|| {
                    if properties.len() >= MAX_STRING_ALTERNATIVES {
                        return None;
                    }
                    let (key, value) = if array {
                        if !expect_element {
                            return None;
                        }
                        expect_element = false;
                        (
                            properties.len().to_string().encode_utf16().collect(),
                            property,
                        )
                    } else {
                        if property.kind() != "pair" {
                            return None;
                        }
                        let key =
                            module_table_literal_key(property.child_by_field_name("key")?, source)?;
                        // __proto__ in an object initializer is a prototype
                        // setter, not an own data property.
                        if key.iter().copied().eq("__proto__".encode_utf16())
                            || properties.contains_key(&key)
                        {
                            return None;
                        }
                        (key, property.child_by_field_name("value")?)
                    };
                    inference.copied_units = inference.copied_units.checked_sub(key.len())?;
                    let choices = finite_strings(value, source, strings, inference, 0, None)?;
                    Some((key, choices))
                })();
                let Some((key, choices)) = captured else {
                    valid = false;
                    break;
                };
                properties.insert(key, choices);
            }
            if valid && !properties.is_empty() {
                if candidates.len() >= MAX_SITES {
                    return Err(limit());
                }
                candidates.insert(
                    spelling,
                    (
                        name.id(),
                        ConstModuleTable {
                            properties,
                            available_after: declaration.end_byte(),
                        },
                    ),
                );
            }
        }
    }
    if candidates.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut references = 0_usize;
    let mut cursor = root.walk();
    let mut type_context = vec![false];
    loop {
        budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        let node = cursor.node();
        let erased = language.is_typescript()
            && (*type_context.last().expect("root context") || erased_region(node));
        if !erased
            && matches!(
                node.kind(),
                "identifier"
                    | "type_identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            )
        {
            let spelling = node.utf8_text(source.as_bytes()).unwrap_or("");
            // Escaped bindings may shadow a plain spelling in another scope.
            if spelling.contains('\\') {
                return Ok(BTreeMap::new());
            }
            if let Some((declaration, table)) = candidates.get(spelling)
                && node.id() != *declaration
            {
                references = references.checked_add(1).ok_or_else(limit)?;
                if references > MAX_SITES {
                    return Err(limit());
                }
                let proved = (|| {
                    if node.start_byte() < table.available_after {
                        return None;
                    }
                    let member = module_table_member(node)?;
                    if !immutable_filename_use(member) {
                        return None;
                    }
                    let keys = module_table_keys(member, source, strings, inference, 0)?;
                    keys.iter()
                        .all(|key| table.properties.contains_key(key))
                        .then_some(())
                })()
                .is_some();
                if !proved {
                    invalid.insert(spelling);
                }
            }
        }
        if cursor.goto_first_child() {
            type_context.push(erased);
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(candidates
                    .into_iter()
                    .filter(|(name, _)| !invalid.contains(name))
                    .map(|(name, (_, table))| (name, table))
                    .collect());
            }
            type_context.pop();
        }
    }
}

fn module_table_literal_key(node: Node<'_>, source: &str) -> Option<Vec<u16>> {
    let key = match node.kind() {
        "property_identifier" | "identifier" => {
            let key = node.utf8_text(source.as_bytes()).ok()?;
            if key.contains('\\') {
                return None;
            }
            key.to_owned()
        }
        "string" => literal(node, source)?,
        _ => return None,
    };
    (key.len() <= super::MAX_PATH).then(|| key.encode_utf16().collect())
}

fn module_table_member(mut node: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let parent = node.parent()?;
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        return (matches!(parent.kind(), "member_expression" | "subscript_expression")
            && !passive_method_optional(parent)
            && parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == node.id()))
        .then_some(parent);
    }
    None
}

fn module_table_keys(
    member: Node<'_>,
    source: &str,
    strings: &ConstStringBindings<'_>,
    budget: &mut FiniteStringBudget,
    depth: usize,
) -> Option<StringAlternatives> {
    if passive_method_optional(member) {
        return None;
    }
    match member.kind() {
        "member_expression" => {
            budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
            let key = module_table_literal_key(member.child_by_field_name("property")?, source)?;
            budget.copied_units = budget.copied_units.checked_sub(key.len())?;
            Some(BTreeSet::from([key]))
        }
        "subscript_expression" => module_table_index_keys(
            member.child_by_field_name("index")?,
            source,
            strings,
            budget,
            depth + 1,
        ),
        _ => None,
    }
}

/// JavaScript converts primitive array indices to property names. Recognize
/// only canonical unsigned decimal literals, not general numeric expressions
/// or objects with user-defined coercion. Never convert a module request itself.
fn module_table_index_keys(
    node: Node<'_>,
    source: &str,
    strings: &ConstStringBindings<'_>,
    budget: &mut FiniteStringBudget,
    depth: usize,
) -> Option<StringAlternatives> {
    if depth > MAX_STRING_EXPRESSION_DEPTH {
        return None;
    }
    match node.kind() {
        "number" => {
            budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
            let key = node.utf8_text(source.as_bytes()).ok()?;
            if key.len() > 10 || key.parse::<u32>().ok()?.to_string() != key {
                return None;
            }
            budget.copied_units = budget.copied_units.checked_sub(key.len())?;
            Some(BTreeSet::from([key.encode_utf16().collect()]))
        }
        "ternary_expression" => {
            budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
            let mut keys = module_table_index_keys(
                node.child_by_field_name("consequence")?,
                source,
                strings,
                budget,
                depth + 1,
            )?;
            keys.extend(module_table_index_keys(
                node.child_by_field_name("alternative")?,
                source,
                strings,
                budget,
                depth + 1,
            )?);
            (keys.len() <= MAX_STRING_ALTERNATIVES).then_some(keys)
        }
        _ if wrapper_operand(node).is_some() => {
            budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
            module_table_index_keys(wrapper_operand(node)?, source, strings, budget, depth + 1)
        }
        _ => finite_strings(node, source, strings, budget, depth, None),
    }
}

fn strict_directive(scope: Node<'_>, source: &str, budget: &mut Budget) -> Result<bool> {
    let mut cursor = scope.walk();
    for statement in scope.named_children(&mut cursor) {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        if matches!(statement.kind(), "comment" | "hash_bang_line") {
            continue;
        }
        if statement.kind() != "expression_statement" {
            break;
        }
        let Some(expression) = statement.named_child(0) else {
            break;
        };
        if expression.kind() != "string" {
            break;
        }
        // Escaped strings such as "use\\x20strict" are not Use Strict
        // Directives, even though their cooked values are identical.
        if matches!(
            expression.utf8_text(source.as_bytes()),
            Ok("'use strict'" | "\"use strict\"")
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn runtime_module_syntax(node: Node<'_>, language: SourceLanguage) -> bool {
    match node.kind() {
        "meta_property" => keyword(node, "import"),
        "import_statement" | "export_statement" => !language.is_typescript(),
        _ => false,
    }
}

fn private_function_call(mut node: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let parent = node.parent()?;
        if parent.kind() == "call_expression" {
            return parent
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == node.id())
                .then_some(parent);
        }
        if !wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            return None;
        }
        node = parent;
    }
    None
}

/// Only a lexical declaration directly owned by a block or the program gives
/// us a source-range scope. For-loop headers, switch clauses and destructuring
/// need their own binding model and remain opaque. Exporting a const does not
/// change the surrounding program scope or allow later mutation.
fn const_string_scope(declaration: Node<'_>) -> Option<Node<'_>> {
    let statement = declaration.parent()?;
    if statement.kind() != "lexical_declaration" || !keyword(statement, "const") {
        return None;
    }
    let mut scope = statement.parent()?;
    if scope.kind() == "export_statement" {
        scope = scope.parent()?;
    }
    matches!(scope.kind(), "program" | "statement_block").then_some(scope)
}

/// Classify expression reads, not declarations by exclusion. Unknown syntax
/// remains unproved, including nested parameter/destructuring binding forms.
fn const_string_read(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        let field_is = |field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|child| child.id() == node.id())
        };
        return match parent.kind() {
            "arguments"
            | "array"
            | "binary_expression"
            | "ternary_expression"
            | "sequence_expression"
            | "return_statement"
            | "throw_statement"
            | "expression_statement"
            | "unary_expression"
            | "await_expression"
            | "yield_expression"
            | "spread_element"
            | "template_substitution"
            | "computed_property_name"
            | "subscript_expression"
            | "if_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "switch_case"
            | "for_statement" => true,
            "object" => node.kind() == "shorthand_property_identifier",
            "call_expression" => field_is("function"),
            "new_expression" => field_is("constructor"),
            "member_expression" => field_is("object"),
            "variable_declarator" | "pair" | "required_parameter" | "optional_parameter" => {
                field_is("value")
            }
            "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment_pattern"
            | "object_assignment_pattern"
            | "for_in_statement" => field_is("right"),
            "arrow_function" => field_is("body"),
            "export_specifier" => field_is("name"),
            _ => false,
        };
    }
    false
}

/// A stored filename is a primitive value with a specific metadata origin,
/// not an ordinary inferred string. Keep its declaration separately from the
/// nested-call proof, and reuse the original lookup operand when capturing a
/// later exact identifier load. Immutable aliases inherit that origin while
/// keeping their own initialization and lexical-scope bounds.
#[derive(Clone, Copy)]
struct ResolvedFilenameValue<'tree> {
    call: Node<'tree>,
    argument: Node<'tree>,
    /// The original metadata-producing declarator, never an alias declarator.
    declaration: Node<'tree>,
    available_after: usize,
    scope_end: usize,
    alias_depth: usize,
}

#[derive(Default)]
struct ResolvedFilenameBindings<'tree, 'source> {
    values: BTreeMap<&'source str, ResolvedFilenameValue<'tree>>,
}

impl<'tree, 'source> ResolvedFilenameBindings<'tree, 'source> {
    fn discover(
        root: Node<'tree>,
        source: &'source str,
        language: SourceLanguage,
        loaders: &CreateRequireBindings<'_>,
        budget: &mut Budget,
    ) -> Result<Self> {
        let mut candidates = Vec::new();
        let mut non_reads = BTreeMap::new();
        let mut cursor = root.walk();
        let mut type_context = vec![false];
        loop {
            budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let node = cursor.node();
            let erased = language.is_typescript()
                && (*type_context.last().expect("root context") || erased_region(node));
            if !erased
                && node.kind() == "variable_declarator"
                && let Some(scope) = const_string_scope(node)
                && let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
                && name.kind() == "identifier"
                && (nested_require_resolution(value, source, loaders).is_some()
                    || runtime_operand(value).kind() == "identifier")
            {
                if candidates.len() >= MAX_SITES {
                    return Err(limit());
                }
                candidates.push((
                    name.utf8_text(source.as_bytes()).unwrap_or(""),
                    name.id(),
                    node,
                    value,
                    scope.end_byte(),
                ));
            }
            if !erased
                && matches!(
                    node.kind(),
                    "identifier"
                        | "shorthand_property_identifier"
                        | "shorthand_property_identifier_pattern"
                )
            {
                let spelling = node.utf8_text(source.as_bytes()).unwrap_or("");
                // Without decoded binding identities an escaped declaration
                // could shadow a plain use anywhere in this module.
                if spelling.contains('\\') {
                    return Ok(Self::default());
                }
                if !const_string_read(node) {
                    non_reads
                        .entry(spelling)
                        .and_modify(|id| *id = None)
                        .or_insert(Some(node.id()));
                }
            }
            if cursor.goto_first_child() {
                type_context.push(erased);
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    let mut bindings = Self::default();
                    for (name, declaration_name, declaration, initializer, scope_end) in candidates
                    {
                        // A second declaration, shadow, write or unclassified
                        // use invalidates the name throughout the module.
                        if non_reads.get(name) != Some(&Some(declaration_name)) {
                            continue;
                        }
                        let value = if let Some((call, argument)) =
                            nested_require_resolution(initializer, source, loaders)
                        {
                            ResolvedFilenameValue {
                                call,
                                argument,
                                declaration,
                                available_after: declaration.end_byte(),
                                scope_end,
                                alias_depth: 0,
                            }
                        } else {
                            // Process declarations in source order. An alias
                            // must copy a proved, already initialized primitive
                            // within the parent's scope; no fixed-point inference
                            // may turn forward references or cycles into authority.
                            let Some(origin) = bindings.get(initializer, declaration, source)
                            else {
                                continue;
                            };
                            if origin.alias_depth >= MAX_STRING_EXPRESSION_DEPTH {
                                continue;
                            }
                            ResolvedFilenameValue {
                                available_after: declaration.end_byte(),
                                scope_end,
                                alias_depth: origin.alias_depth + 1,
                                ..origin
                            }
                        };
                        bindings.values.insert(name, value);
                    }
                    return Ok(bindings);
                }
                type_context.pop();
            }
        }
    }

    fn get(
        &self,
        operand: Node<'_>,
        call: Node<'_>,
        source: &str,
    ) -> Option<ResolvedFilenameValue<'tree>> {
        let operand = runtime_operand(operand);
        if operand.kind() != "identifier" {
            return None;
        }
        let value = self
            .values
            .get(operand.utf8_text(source.as_bytes()).ok()?)?;
        (call.start_byte() >= value.available_after && call.end_byte() <= value.scope_end)
            .then_some(*value)
    }
}

/// A sloppy script can use `with` for data lookup without changing the
/// module graph. Check the *whole* script: a binding written inside the scope
/// can select a request outside it, and an earlier alias can be shadowed.
/// Do not try to resolve a call or computed access through a dynamic scope.
/// This proof runs at most once, and only for JavaScript containing `with`.
fn loader_independent_scopes(root: Node<'_>, bytes: &[u8], budget: &mut Budget) -> Result<bool> {
    let mut cursor = root.walk();
    let mut scope_end = 0;
    loop {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        let node = cursor.node();
        match node.kind() {
            "with_statement" => scope_end = scope_end.max(node.end_byte()),
            "import" | "import_statement" | "export_statement" | "meta_property" => {
                return Ok(false);
            }
            "call_expression" | "new_expression" | "subscript_expression" | "tagged_template"
                if node.start_byte() < scope_end =>
            {
                return Ok(false);
            }
            "identifier"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let Ok(name) = node.utf8_text(bytes) else {
                    return Ok(false);
                };
                if name.contains('\\')
                    || matches!(
                        name,
                        "module"
                            | "exports"
                            | "require"
                            | "createRequire"
                            | "__filename"
                            | "__dirname"
                            | "arguments"
                            | "global"
                            | "globalThis"
                            | "process"
                            | "eval"
                            | "Function"
                    )
                {
                    return Ok(false);
                }
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(true);
            }
        }
    }
}

// The tree-sitter hash_bang_line token consumes through the next LF. A
// JavaScript hashbang also ends at CR, LS or PS. Expose the first such
// boundary to both parser passes without shifting a byte range. The last
// byte is the LF so the first token on line two starts at column one.
// The graph, resolver and engine still receive the original captured bytes.
fn hashbang_parser_source(source: &str) -> Cow<'_, str> {
    let first = source.strip_prefix('\u{feff}').unwrap_or(source);
    if first.starts_with("#!") {
        let Some(end) = source.find(['\n', '\r', '\u{2028}', '\u{2029}']) else {
            return Cow::Borrowed(source);
        };
        let tail = &source[end..];
        if !tail.starts_with('\n') && !tail.starts_with("\r\n") {
            let mut input = source.to_owned();
            if tail.starts_with('\r') {
                input.replace_range(end..end + 1, "\n");
            } else {
                input.replace_range(end..end + 3, "  \n");
            }
            return Cow::Owned(input);
        }
    }
    Cow::Borrowed(source)
}

// "import { x as require }" declares a local require. A local
// "export { require as x }" reads one. Only a re-export has two
// external sides, and a shorthand import still declares a binding.
fn namespace_names(specifier: Node<'_>, from: bool) -> [Option<usize>; 2] {
    let alias = specifier.child_by_field_name("alias");
    let export = specifier.kind() == "export_specifier";
    let incoming = from
        && (export
            || (specifier.kind() == "import_specifier"
                && alias.is_some_and(|a| a.kind() == "identifier" && !a.is_missing())));
    [
        alias.filter(|_| export).map(|name| name.id()),
        if incoming {
            specifier.child_by_field_name("name").map(|name| name.id())
        } else {
            None
        },
    ]
}

fn is_external_module_name(node: Node<'_>) -> bool {
    let Some(specifier) = node.parent() else {
        return false;
    };
    let from = specifier.kind() == "import_specifier"
        || specifier
            .parent()
            .filter(|clause| clause.kind() == "export_clause")
            .and_then(|clause| clause.parent())
            .is_some_and(|statement| {
                statement.kind() == "export_statement"
                    && statement.child_by_field_name("source").is_some()
            });
    namespace_names(specifier, from).contains(&Some(node.id()))
}

// Each specifier precedes its own source. Bound the exemption to those
// names in this one statement. Keep the loader and origin-converter
// modules on their ordinary binding checks, including escaped paths.
fn external_names_before(source: Node<'_>, text: &str) -> usize {
    if source
        .utf8_text(text.as_bytes())
        .is_ok_and(|s| s.starts_with("'.") || s.starts_with("\"."))
        || literal(source, text).is_some_and(|name| {
            !matches!(name.as_str(), "module" | "node:module" | "url" | "node:url")
        })
    {
        source.start_byte()
    } else {
        0
    }
}

// tree-sitter-javascript 0.25 can split a keyword import across two
// statements, reject a keyword export, or require a semicolon after an
// anonymous default declaration. The retry must prove each replaced span
// in a clean tree. Scanning, source hashes and native execution still
// use the original bytes.
fn recover_javascript_module_names(
    parser: &mut Parser,
    tree: &tree_sitter::Tree,
    source: &str,
    budget: &mut Budget,
) -> Result<Option<tree_sitter::Tree>> {
    let root = tree.root_node();
    budget.ast_nodes = budget
        .ast_nodes
        .checked_add(root.descendant_count())
        .filter(|&n| n <= MAX_AST_NODES)
        .ok_or_else(limit)?;
    let mut aliases = Vec::new();
    let mut boundaries = Vec::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        if statement.kind() != "export_statement" || !statement.has_error() {
            continue;
        }
        if let Some(mut value) = statement.child_by_field_name("value")
            && keyword(statement, "default")
        {
            // A following call can be attached to the declaration as
            // an erroneous member expression. Follow only the left edge.
            let start = value.start_byte();
            loop {
                if matches!(
                    value.kind(),
                    "function_expression" | "generator_function" | "class"
                ) {
                    if !value.has_error()
                        && value.child_by_field_name("name").is_none()
                        && source
                            .as_bytes()
                            .get(value.end_byte())
                            .is_some_and(|b| matches!(b, b' ' | b'\t'))
                    {
                        budget.site()?;
                        boundaries.push(value.byte_range());
                    }
                    break;
                }
                let Some(child) = value.child(0).filter(|child| child.start_byte() == start) else {
                    break;
                };
                value = child;
            }
        }
    }
    // Walk the original leaves once. Even when a broken list ends up
    // outside import_statement, its tokens remain ordered. A re-export
    // can omit "as" entirely. Recovery of a run of keywords can also
    // misclassify later words as identifiers inside the same ERROR.
    let mut after_separator = false;
    let mut after_as = false;
    let mut before_as = None;
    let mut reexport_end = 0;
    let mut error_end = 0;
    let mut cursor = root.walk();
    'tokens: loop {
        let token = cursor.node();
        if token.kind() == "export_statement" && token.has_error() {
            reexport_end = token
                .child_by_field_name("source")
                .map_or(0, |s| s.start_byte());
        } else if token.is_error() {
            error_end = error_end.max(token.end_byte());
        }
        if cursor.goto_first_child() {
            continue;
        }
        if token.kind() != "comment" && !token.is_missing() {
            let range = token.byte_range();
            let raw = &source.as_bytes()[range.clone()];
            let reexport = range.start < reexport_end;
            let keyword = !raw.is_empty()
                && ((raw == token.kind().as_bytes()
                    && !matches!(token.kind(), "as" | "default" | "identifier"))
                    || (reexport && range.start < error_end && token.kind() == "identifier"))
                && raw.iter().all(u8::is_ascii_lowercase);
            if raw == b"as"
                && let Some(name) = before_as.take()
            {
                budget.site()?;
                aliases.push(name);
            }
            if (after_as || (after_separator && reexport)) && keyword {
                budget.site()?;
                aliases.push(range.clone());
            }
            before_as = (after_separator && !reexport && keyword).then_some(range);
            after_separator = matches!(raw, b"{" | b",");
            after_as = token.kind() == "as";
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'tokens;
            }
        }
    }
    if aliases.is_empty() && boundaries.is_empty() {
        return Ok(None);
    }
    let mut input = source.as_bytes().to_vec();
    for name in &aliases {
        input[name.clone()].fill(b'x');
    }
    for declaration in &boundaries {
        input[declaration.end] = b';';
    }
    let reparsed = parser.parse(&input, None).ok_or_else(|| {
        error(
            "ERR_MODULE_GRAPH_PARSER",
            "module name parser did not return a tree",
        )
    })?;
    let root = reparsed.root_node();
    if root.has_error() {
        return Ok(None);
    }
    for name in aliases {
        if !root
            .descendant_for_byte_range(name.start, name.end)
            .is_some_and(|node| {
                node.kind() == "identifier"
                    && node.byte_range() == name
                    && is_external_module_name(node)
            })
        {
            return Ok(None);
        }
    }
    for declaration in boundaries {
        if !root
            .descendant_for_byte_range(declaration.end, declaration.end + 1)
            .is_some_and(|semi| {
                semi.kind() == ";"
                    && semi.parent().is_some_and(|statement| {
                        statement.kind() == "export_statement"
                            && statement
                                .child_by_field_name("value")
                                .is_some_and(|value| value.byte_range() == declaration)
                    })
            })
        {
            return Ok(None);
        }
    }
    Ok(Some(reparsed))
}

// The scanner can misread contextual identifiers, miss ASI across a
// multiline comment or reject a lexical resource binding in a for header.
// Recover only whole tokens on the error path. The engine parses the
// original bytes, including their strictness and generator context.
fn recover_javascript_tokens(
    parser: &mut Parser,
    tree: &tree_sitter::Tree,
    source: &str,
    budget: &mut Budget,
) -> Result<Option<tree_sitter::Tree>> {
    enum Role {
        Name,
        Comment,
        UninitializedBinding {
            declaration: usize,
            pattern: std::ops::Range<usize>,
        },
        ClassField {
            star: usize,
        },
        TaggedEscape {
            start: usize,
            end: Option<usize>,
        },
        Resource {
            loop_start: usize,
            name: std::ops::Range<usize>,
        },
    }

    fn tagged_template(node: Node<'_>) -> bool {
        node.kind() == "template_string"
            && node.parent().is_some_and(|call| {
                call.kind() == "call_expression"
                    && call.child_by_field_name("arguments") == Some(node)
            })
    }

    fn following_array_assignment(declaration: Node<'_>) -> Option<Node<'_>> {
        declaration
            .next_named_sibling()
            .filter(|s| s.kind() == "expression_statement")
            .and_then(|s| s.named_child(0))
            .filter(|expr| expr.kind() == "assignment_expression")
            .and_then(|expr| expr.child_by_field_name("left"))
            .filter(|left| left.kind() == "array_pattern")
    }

    fn declaration_boundary<'tree>(
        keyword: Node<'tree>,
        name: Node<'tree>,
        token: Node<'tree>,
    ) -> Option<Node<'tree>> {
        let declaration = keyword.parent()?;
        if !matches!(
            declaration.kind(),
            "lexical_declaration" | "variable_declaration"
        ) || !matches!(
            declaration.parent()?.kind(),
            "program" | "statement_block" | "switch_case" | "switch_default"
        ) {
            return None;
        }
        let parent = name.parent()?;
        if parent.parent() != Some(declaration) {
            return None;
        }
        if token.is_missing() {
            // Some valid boundaries produce a zero-width missing semicolon
            // after an intact declarator and a separate assignment. Check
            // both siblings before borrowing the line break for the reparse.
            if token.kind() == ";"
                && token.parent() == Some(declaration)
                && token.byte_range() == (name.end_byte()..name.end_byte())
                && parent.kind() == "variable_declarator"
                && parent.child_by_field_name("name") == Some(name)
                && parent.child_by_field_name("value").is_none()
            {
                return following_array_assignment(declaration);
            }
            return None;
        }
        // The other grammar recovery discards the name inside an ERROR
        // and interprets the assignment pattern as new bindings.
        if !parent.is_error() || parent.byte_range() != name.byte_range() {
            return None;
        }
        let pattern = token.parent().filter(|n| n.kind() == "array_pattern")?;
        let binding = pattern.parent()?;
        (binding.kind() == "variable_declarator"
            && binding.parent() == Some(declaration)
            && binding.child_by_field_name("name") == Some(pattern)
            && binding.child_by_field_name("value").is_some())
        .then_some(pattern)
    }

    fn in_generator(
        mut token: Node<'_>,
        recovered_generators: &BTreeSet<usize>,
        budget: &mut Budget,
    ) -> Result<bool> {
        while let Some(parent) = token.parent() {
            let method = parent.kind() == "method_definition";
            budget.ast_nodes += if method { parent.child_count() + 1 } else { 1 };
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            match parent.kind() {
                "generator_function" | "generator_function_declaration" => return Ok(true),
                "function_declaration" | "function_expression" => return Ok(false),
                "method_definition" => {
                    return Ok(recovered_generators.contains(&parent.id()) || keyword(parent, "*"));
                }
                _ => token = parent,
            }
        }
        Ok(false)
    }

    let root = tree.root_node();
    budget.ast_nodes = budget
        .ast_nodes
        .checked_add(root.descendant_count())
        .filter(|&n| n <= MAX_AST_NODES)
        .ok_or_else(limit)?;
    let mut expected = Vec::new();
    let mut input = source.as_bytes().to_vec();
    let mut cursor = root.walk();
    let mut recovered_generators = BTreeSet::new();
    let mut implicit_semicolons = Vec::new();
    // Five preceding non-comment leaves cover "for ( await using name".
    // An error node can split the head across several unrelated parents.
    let mut previous = [root; 5];
    'tokens: loop {
        if cursor.goto_first_child() {
            continue;
        }
        let token = cursor.node();
        let range = token.byte_range();
        if token.kind() == "yield"
            && source.get(range.clone()) == Some("yield")
            && !in_generator(token, &recovered_generators, budget)?
        {
            budget.site()?;
            input[range.clone()].fill(b'x');
            expected.push((range.clone(), Role::Name));
        } else if token.is_error()
            && source
                .get(range.clone())
                .is_some_and(|s| s.starts_with("\\x") || s.starts_with("\\u"))
            && let Some(error) = token.parent().filter(Node::is_error)
        {
            // A substitution immediately after the invalid escape can split
            // the entire template across unrelated ERROR nodes. In that case
            // require the opening backtick immediately before this escape
            // and prove its role in the complete reparse below.
            let (start, end) =
                if let Some(template) = error.parent().filter(|n| tagged_template(*n)) {
                    (template.start_byte(), Some(template.end_byte()))
                } else if previous[4].kind() == "`" && previous[4].end_byte() == range.start {
                    (previous[4].start_byte(), None)
                } else {
                    return Ok(None);
                };
            // A malformed hex escape in a tagged template makes the cooked
            // segment undefined. For scanning only, use a two-byte identity
            // escape. Never consume a delimiter, substitution or line break.
            budget.site()?;
            input[range.start + 1] = b'!';
            expected.push((
                range.start..range.start + 2,
                Role::TaggedEscape { start, end },
            ));
        } else if token.kind() == "comment"
            && let Some(raw) = source.get(range.clone())
            && raw.starts_with("/*")
            && raw.ends_with("*/")
            && raw.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        {
            // Leave a line comment at the exact opening. Expose every
            // line break to the ASI scanner, with LF on the final byte
            // of CRLF, LS or PS so the next column stays unchanged.
            budget.site()?;
            let view = &mut input[range.clone()];
            view.fill(b' ');
            view[..2].copy_from_slice(b"//");
            let mut end = range.end;
            for (offset, ch) in raw.char_indices() {
                let last = match ch {
                    '\r' if raw.as_bytes().get(offset + 1) == Some(&b'\n') => continue,
                    '\n' | '\r' => offset,
                    '\u{2028}' | '\u{2029}' => offset + 2,
                    _ => continue,
                };
                view[last] = b'\n';
                end = end.min(range.start + last);
            }
            expected.push((range.start..end, Role::Comment));
        }
        if token.kind() != "comment" {
            let [lead, start, before, word, following] = previous;
            let text = |node: Node<'_>| source.get(node.byte_range());
            let for_open =
                |first: Node<'_>, second: Node<'_>| first.kind() == "for" && second.kind() == "(";
            let awaited = for_open(lead, start) && text(before) == Some("await");
            let using = (for_open(start, before) || awaited) && text(word) == Some("using");
            if (token.kind() == "[" || token.is_missing())
                && matches!(word.kind(), "let" | "var")
                && following.kind() == "identifier"
                && let Some(pattern) = declaration_boundary(word, following, token)
                && let Some(gap) = source.get(following.end_byte()..pattern.start_byte())
                && gap.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
                && gap
                    .chars()
                    .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{2028}' | '\u{2029}'))
            {
                // In `let x\n[a, x] = f()` the bracket cannot continue an
                // uninitialized declaration. Never split an initializer, a
                // for header or a same-line expression.
                budget.site()?;
                let view = &mut input[following.end_byte()..pattern.start_byte()];
                for (offset, ch) in gap.char_indices() {
                    match ch {
                        '\r' if view.get(offset + 1) != Some(&b'\n') => view[offset] = b'\n',
                        '\u{2028}' | '\u{2029}' => {
                            view[offset..offset + 3].copy_from_slice(b"  \n");
                        }
                        _ => {}
                    }
                }
                // Use the indentation when possible. A bare LF needs a
                // virtual token to preserve both line and byte coordinates.
                if gap.ends_with([' ', '\t']) {
                    input[pattern.start_byte() - 1] = b';';
                } else {
                    implicit_semicolons.push(pattern.start_byte());
                }
                expected.push((
                    following.byte_range(),
                    Role::UninitializedBinding {
                        declaration: word.start_byte(),
                        pattern: pattern.byte_range(),
                    },
                ));
            } else if token.kind() == "*"
                && matches!(following.kind(), "get" | "set")
                && text(following) == Some(following.kind())
                && let Some(method) = following.parent().filter(|method| {
                    method.kind() == "method_definition"
                        && method
                            .parent()
                            .is_some_and(|body| body.kind() == "class_body")
                })
                && source
                    .get(following.end_byte()..range.start)
                    .is_some_and(|gap| gap.contains(['\n', '\r', '\u{2028}', '\u{2029}']))
            {
                // In a class, get or set followed by a line break and *
                // is a field followed by a generator. Borrow the final byte
                // of the inert property name for ASI so even a one-byte
                // newline retains its original line and column mapping.
                budget.site()?;
                // The first tree puts the star inside an ERROR child of
                // the accessor. Preserve this method's yield tokens while
                // repairing the field boundary. Nested functions and other
                // methods still determine their own generator status.
                recovered_generators.insert(method.id());
                let end = following.end_byte() - 1;
                input[end] = b';';
                expected.push((
                    following.start_byte()..end,
                    Role::ClassField { star: range.start },
                ));
            } else if using && token.kind() == "=" {
                // A resource binding has const's lexical scope and mutability.
                // Preserve both offsets and every initializer. A line break
                // in either restricted gap cannot start a declaration.
                let head = if awaited { before } else { word };
                if source
                    .get(head.start_byte()..following.start_byte())
                    .is_none_or(|head| head.contains(['\n', '\r', '\u{2028}', '\u{2029}']))
                {
                    return Ok(None);
                }
                if awaited {
                    budget.site()?;
                    input[before.byte_range()].fill(b' ');
                }
                budget.site()?;
                input[word.byte_range()].copy_from_slice(b"const");
                expected.push((
                    word.byte_range(),
                    Role::Resource {
                        loop_start: if awaited { lead } else { start }.start_byte(),
                        name: following.byte_range(),
                    },
                ));
            } else {
                // Leave "using x of iterable" to the grammar. In contrast
                // "using of iterable" assigns to an identifier named using.
                let ordinary_using = using && !matches!(token.kind(), "of" | "in");
                let async_parameter = for_open(start, before)
                    && text(word) == Some("async")
                    && text(following) == Some("of")
                    && token.kind() == "=>";
                if ordinary_using || async_parameter {
                    budget.site()?;
                    let name = if ordinary_using { word } else { following };
                    input[name.byte_range()].fill(b'x');
                    expected.push((name.byte_range(), Role::Name));
                }
            }
            previous = [start, before, word, following, token];
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'tokens;
            }
        }
    }
    if expected.is_empty() {
        return Ok(None);
    }
    if !implicit_semicolons.is_empty() {
        let mut separated = Vec::with_capacity(input.len() + implicit_semicolons.len());
        let mut copied = 0;
        for &offset in &implicit_semicolons {
            separated.extend_from_slice(&input[copied..offset]);
            separated.push(b';');
            copied = offset;
        }
        separated.extend_from_slice(&input[copied..]);
        input = separated;
    }
    let mut reparsed = parser.parse(&input, None).ok_or_else(|| {
        error(
            "ERR_MODULE_GRAPH_PARSER",
            "token parser did not return a tree",
        )
    })?;
    // Restore the original coordinates before inspecting any roles. In
    // source order the next inserted token is always at its original offset.
    // Charge even a whole-tree visit for each edit to bound adversarial input.
    for offset in implicit_semicolons {
        let root = reparsed.root_node();
        budget.ast_nodes = budget
            .ast_nodes
            .checked_add(root.descendant_count())
            .filter(|&n| n <= MAX_AST_NODES)
            .ok_or_else(limit)?;
        let Some(separator) = root.descendant_for_byte_range(offset, offset + 1) else {
            return Ok(None);
        };
        if separator.kind() != ";" || separator.byte_range() != (offset..offset + 1) {
            return Ok(None);
        }
        reparsed.edit(&tree_sitter::InputEdit {
            start_byte: offset,
            old_end_byte: offset + 1,
            new_end_byte: offset,
            start_position: separator.start_position(),
            old_end_position: separator.end_position(),
            new_end_position: separator.start_position(),
        });
    }
    let root = reparsed.root_node();
    if root.has_error() {
        return Ok(None);
    }
    // Node identities belong to the initial parse. Validate every role
    // against the final syntax, including the generator marker itself.
    recovered_generators.clear();
    for (range, role) in expected {
        let Some(token) = root.descendant_for_byte_range(range.start, range.end) else {
            return Ok(None);
        };
        if token.byte_range() != range {
            return Ok(None);
        }
        match role {
            Role::Comment if token.kind() == "comment" => {}
            Role::UninitializedBinding {
                declaration,
                pattern,
            } if token.kind() == "identifier" => {
                let Some(binding) = token.parent().filter(|node| {
                    node.kind() == "variable_declarator"
                        && node.child_by_field_name("name") == Some(token)
                        && node.child_by_field_name("value").is_none()
                }) else {
                    return Ok(None);
                };
                let Some(decl) = binding.parent().filter(|node| {
                    node.start_byte() == declaration
                        && matches!(node.kind(), "lexical_declaration" | "variable_declaration")
                }) else {
                    return Ok(None);
                };
                if following_array_assignment(decl).is_none_or(|n| n.byte_range() != pattern) {
                    return Ok(None);
                }
            }
            Role::TaggedEscape { start, end }
                if token.kind() == "escape_sequence"
                    && token.parent().is_some_and(|parent| {
                        tagged_template(parent)
                            && parent.start_byte() == start
                            && end.is_none_or(|end| end == parent.end_byte())
                    }) => {}
            Role::ClassField { star } if token.kind() == "property_identifier" => {
                let Some(field) = token.parent().filter(|field| {
                    field.kind() == "field_definition"
                        && field.child_by_field_name("property") == Some(token)
                        && field.end_byte() == range.end
                }) else {
                    return Ok(None);
                };
                let Some(body) = field.parent().filter(|body| body.kind() == "class_body") else {
                    return Ok(None);
                };
                if !body
                    .descendant_for_byte_range(star, star + 1)
                    .is_some_and(|marker| {
                        marker.kind() == "*"
                            && marker.parent().is_some_and(|method| {
                                method.kind() == "method_definition"
                                    && method.start_byte() == star
                                    && method.parent() == Some(body)
                            })
                    })
                {
                    return Ok(None);
                }
            }
            Role::Name
                if matches!(token.kind(), "identifier" | "statement_identifier")
                    && (source.get(range) != Some("yield")
                        || !in_generator(token, &recovered_generators, budget)?) => {}
            Role::Resource { loop_start, name } if token.kind() == "const" => {
                let Some(decl) = token.parent().filter(|n| n.kind() == "lexical_declaration")
                else {
                    return Ok(None);
                };
                if !decl.parent().is_some_and(|parent| {
                    parent.kind() == "for_statement"
                        && parent.start_byte() == loop_start
                        && parent.child_by_field_name("initializer") == Some(decl)
                }) {
                    return Ok(None);
                }
                // Every resource must have a simple name and an initializer.
                // In particular a later destructuring pattern cannot borrow
                // const's more permissive binding grammar.
                budget.ast_nodes += decl.child_count();
                if budget.ast_nodes > MAX_AST_NODES {
                    return Err(limit());
                }
                let mut first = true;
                let mut children = decl.walk();
                for child in decl
                    .named_children(&mut children)
                    .filter(|n| n.kind() != "comment")
                {
                    if child.kind() != "variable_declarator"
                        || child.child_by_field_name("value").is_none()
                        || !child.child_by_field_name("name").is_some_and(|binding| {
                            binding.kind() == "identifier"
                                && (!first || binding.byte_range() == name)
                        })
                    {
                        return Ok(None);
                    }
                    first = false;
                }
                if first {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(reparsed))
}

// tree-sitter-javascript 0.25 parses [(x) = 1] = [] as an array followed
// by an error. Parentheses are legal around an assignment reference. They
// cannot turn a value into a reference or introduce a declaration binding.
// Remove only grouping tokens in the scanner's view, then prove that each
// unchanged reference occupies a target position in a complete assignment.
fn recover_grouped_references(
    parser: &mut Parser,
    tree: &tree_sitter::Tree,
    source: &str,
    budget: &mut Budget,
) -> Result<Option<tree_sitter::Tree>> {
    let root = tree.root_node();
    budget.ast_nodes = budget
        .ast_nodes
        .checked_add(root.descendant_count())
        .filter(|&n| n <= MAX_AST_NODES)
        .ok_or_else(limit)?;
    let mut cursor = root.walk();
    let mut pattern_end = 0;
    let mut groups = Vec::new();
    let mut targets = Vec::new();
    'walk: loop {
        let node = cursor.node();
        if matches!(node.kind(), "array" | "object")
            && let Some(rhs) = source[node.end_byte()..].trim_start().strip_prefix('=')
            && !rhs.starts_with(['=', '>'])
        {
            pattern_end = pattern_end.max(node.end_byte());
        }
        if node.kind() == "parenthesized_expression"
            && node.end_byte() <= pattern_end
            && !node.has_error()
            && node.parent().is_some_and(|parent| match parent.kind() {
                "array" | "spread_element" => true,
                "pair" => cursor.field_name() == Some("value"),
                "assignment_expression" => cursor.field_name() == Some("left"),
                _ => false,
            })
        {
            let mut reference = node;
            while reference.kind() == "parenthesized_expression" && reference.child_count() == 3 {
                if !source[reference.byte_range()].starts_with('(')
                    || !source[reference.byte_range()].ends_with(')')
                {
                    return Ok(None);
                }
                budget.site()?;
                groups.push(reference.byte_range());
                reference = reference.child(1).expect("three-child group");
            }
            if !matches!(
                reference.kind(),
                "identifier" | "member_expression" | "subscript_expression"
            ) {
                return Ok(None);
            }
            targets.push((reference.byte_range(), reference.kind_id()));
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    if targets.is_empty() {
        return Ok(None);
    }
    let mut input = source.as_bytes().to_vec();
    for group in groups {
        input[group.start] = b' ';
        input[group.end - 1] = b' ';
    }
    let reparsed = parser.parse(&input, None).ok_or_else(|| {
        error(
            "ERR_MODULE_GRAPH_PARSER",
            "assignment parser did not return a tree",
        )
    })?;
    let root = reparsed.root_node();
    if root.has_error() {
        return Ok(None);
    }
    for (range, kind) in targets {
        let Some(mut target) = root.descendant_for_byte_range(range.start, range.end) else {
            return Ok(None);
        };
        if target.byte_range() != range || target.kind_id() != kind {
            return Ok(None);
        }
        loop {
            budget.ast_nodes += 1;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let Some(parent) = target.parent() else {
                return Ok(None);
            };
            let field = match parent.kind() {
                "array_pattern" | "object_pattern" | "rest_pattern" => None,
                "pair_pattern" => Some("value"),
                "assignment_pattern" | "assignment_expression" => Some("left"),
                _ => return Ok(None),
            };
            if let Some(field) = field
                && parent.child_by_field_name(field) != Some(target)
            {
                return Ok(None);
            }
            if parent.kind() == "assignment_expression" {
                break;
            }
            target = parent;
        }
    }
    Ok(Some(reparsed))
}

fn scan(
    parser: &mut Parser,
    bytes: &[u8],
    language: SourceLanguage,
    budget: &mut Budget,
) -> Result<Scan> {
    let notice = |code, message| Notice {
        site: None,
        code,
        message,
    };
    if language == SourceLanguage::Json {
        return if json_syntax::valid(bytes) {
            Ok((Vec::new(), Vec::new(), true))
        } else {
            budget.site()?;
            Ok((
                Vec::new(),
                vec![notice(
                    "INVALID_JSON_MODULE",
                    "captured JSON module could not be parsed",
                )],
                false,
            ))
        };
    }
    if language == SourceLanguage::Declaration {
        budget.site()?;
        return Ok((
            Vec::new(),
            vec![notice(
                "DECLARATION_FILE_NOT_RUNTIME",
                "a declaration file is not a runtime implementation",
            )],
            false,
        ));
    }
    if language == SourceLanguage::Unsupported {
        budget.site()?;
        return Ok((
            Vec::new(),
            vec![notice(
                "UNSUPPORTED_MODULE_FORMAT",
                "source extraction does not cover this format",
            )],
            false,
        ));
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            budget.site()?;
            return Ok((
                Vec::new(),
                vec![notice(
                    "NON_UTF8_JAVASCRIPT",
                    "JavaScript source is not UTF-8",
                )],
                false,
            ));
        }
    };
    let grammar = match language {
        SourceLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        SourceLanguage::Tsx => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
    };
    parser
        .set_language(&grammar.into())
        .map_err(|e| error("ERR_MODULE_GRAPH_PARSER", e.to_string()))?;
    let input = hashbang_parser_source(text);
    // The grammar can mistake U+0000 inside a token for the end of input.
    // U+0001 has the same width and lexical role, including being illegal
    // between tokens. Use the substitute only to locate syntax. All names,
    // specifiers, digests and executable source still come from the capture.
    let input = if input.as_bytes().contains(&0) {
        Cow::Owned(input.replace('\0', "\u{1}"))
    } else {
        input
    };
    let mut tree = parser
        .parse(input.as_bytes(), None)
        .ok_or_else(|| error("ERR_MODULE_GRAPH_PARSER", "parser did not return a tree"))?;
    // Byte exclusion is only valid on the exact bytes that produced this
    // tree. In particular a successful recovery still needs the full walk.
    let original_syntax = matches!(input, Cow::Borrowed(_)) && !tree.root_node().has_error();
    let mut reexport_attributes = BTreeMap::new();
    if tree.root_node().has_error()
        && language == SourceLanguage::JavaScript
        && (text.contains("export") || text.contains("import"))
        && let Some(reparsed) = recover_javascript_module_names(parser, &tree, &input, budget)?
    {
        tree = reparsed;
    }
    if tree.root_node().has_error()
        && language == SourceLanguage::JavaScript
        && input.contains('(')
        && input.contains('=')
        && input.contains(['[', '{'])
        && let Some(reparsed) = recover_grouped_references(parser, &tree, &input, budget)?
    {
        tree = reparsed;
    }
    if tree.root_node().has_error()
        && language == SourceLanguage::JavaScript
        && (input.contains("yield")
            || input.contains("/*")
            || (input.contains('[') && (input.contains("let") || input.contains("var")))
            || (input.contains("class")
                && input.contains('*')
                && (input.contains("get") || input.contains("set")))
            || (input.contains('`') && (input.contains("\\x") || input.contains("\\u")))
            || (input.contains("for") && (input.contains("using") || input.contains("async"))))
        && let Some(reparsed) = recover_javascript_tokens(parser, &tree, &input, budget)?
    {
        tree = reparsed;
    }
    if tree.root_node().has_error() {
        match import_attributes::recover_reexports(parser, &tree, &input, text, budget) {
            Ok(Some((reparsed, attributes))) => {
                tree = reparsed;
                reexport_attributes = attributes;
            }
            Ok(None) => {}
            Err(failure) if failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES" => {
                budget.site()?;
                return Ok((
                    Vec::new(),
                    vec![notice(
                        "INVALID_IMPORT_ATTRIBUTES",
                        "static import attributes are malformed, duplicated or exceed their bounds",
                    )],
                    false,
                ));
            }
            Err(failure) => return Err(failure),
        }
    }
    if tree.root_node().has_error() {
        budget.site()?;
        let code = if language.is_typescript() {
            "TYPESCRIPT_PARSE_ERROR"
        } else {
            "JAVASCRIPT_PARSE_ERROR"
        };
        return Ok((
            Vec::new(),
            vec![notice(
                code,
                "source has syntax errors; no dependency completeness asserted",
            )],
            false,
        ));
    }
    scan_tree(
        &tree,
        text,
        language,
        budget,
        &reexport_attributes,
        original_syntax,
    )
}

/// An exclusion test for complete, already parsed JavaScript statement
/// blocks with no loader bindings. A positive spelling only means "walk".
/// Every call, identifier and diagnostic in the JavaScript visitor below
/// needs a loader or intrinsic spelling, import/export syntax, a computed
/// key, an escape, JSX or dynamic scope. Never infer a route from bytes.
///
/// The cursor visits nested or disjoint ranges in source order. Remember
/// the first obstruction in the enclosing block. Its prefix is clear, and
/// a nested block containing the obstruction also needs the full walk.
/// Thus deeply nested blocks cannot make this scan quadratic.
#[derive(Default)]
struct BlockScan {
    obstruction: Option<usize>,
}

impl BlockScan {
    fn inert(&mut self, block: Node<'_>, source: &[u8]) -> bool {
        let range = block.byte_range();
        if range.len() < 64 {
            return false;
        }
        if let Some(at) = self.obstruction
            && range.start <= at
        {
            return range.end <= at;
        }
        let bytes = &source[range.clone()];
        for (index, byte) in bytes.iter().enumerate() {
            let tail = &bytes[index..];
            let walk = match byte {
                b'[' | b'\\' | b'<' | b'`' => true,
                b'i' => tail.starts_with(b"import"),
                b'e' => tail.starts_with(b"export") || tail.starts_with(b"eval"),
                b'r' => tail.starts_with(b"require"),
                b'm' => tail.starts_with(b"module"),
                b'c' => tail.starts_with(b"createRequire"),
                b'F' => tail.starts_with(b"Function"),
                b'w' => tail.starts_with(b"with"),
                _ => false,
            };
            if walk {
                self.obstruction = Some(range.start + index);
                return false;
            }
        }
        true
    }
}

fn scan_tree(
    tree: &tree_sitter::Tree,
    text: &str,
    language: SourceLanguage,
    budget: &mut Budget,
    reexport_attributes: &BTreeMap<usize, import_attributes::ReexportAttributes>,
    original_syntax: bool,
) -> Result<Scan> {
    let bytes = text.as_bytes();
    let bindings = CreateRequireBindings::discover(tree.root_node(), text)?;
    // Any alias can make a seemingly ordinary identifier a loader, even
    // before its declaration. Include every field in this emptiness test.
    let plain_blocks = original_syntax
        && language == SourceLanguage::JavaScript
        && bindings == CreateRequireBindings::default();
    let mut blocks = BlockScan::default();
    let mut strings = ConstStringBindings::default();
    let mut strings_discovered = false;
    let mut filename_bindings = None;
    let mut attribute_bindings = None;
    let mut directory_origin_stable = None;
    let mut path_bindings = None;
    let mut function_methods = None;
    let mut isolated_scopes = None;
    let mut local_require_sites: Option<BTreeSet<usize>> = None;
    let mut loads = Vec::new();
    let mut notices = Vec::new();
    let mut cursor = tree.walk();
    // One inherited bit per cursor depth, not an ancestor scan at every node.
    // All syntax still consumes the global budget, including erased subtrees.
    let mut type_context = vec![false];
    let mut enum_context = vec![false];
    // Both cursors visit a specifier before its children. Keep only the
    // current pair of IDs instead of climbing from every identifier.
    let mut before_source = 0;
    let mut external = [None; 2];
    loop {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        let node = cursor.node();
        let erased = language.is_typescript()
            && (*type_context.last().expect("root context") || erased_region(node));
        let syntax = node.kind();
        let in_enum = *enum_context.last().expect("root context") || syntax == "enum_declaration";
        let mut issue = None;
        let mut lookup_paths = false;
        let request = match syntax {
            "import_specifier" | "export_specifier" => {
                external = namespace_names(node, node.start_byte() < before_source);
                None
            }
            "import_statement" | "export_statement" => {
                let source = node.child_by_field_name("source");
                before_source = source.map_or(0, |s| external_names_before(s, text));
                let kind = if node.kind() == "import_statement" {
                    LoadKind::StaticImport
                } else {
                    LoadKind::Reexport
                };
                source.map(|s| (kind, s))
            }
            "import_require_clause" if language.is_typescript() => {
                if !erased {
                    issue = Some((
                        "TYPESCRIPT_TRANSFORM_REQUIRED",
                        "import-equals requires a configured TypeScript transform",
                    ));
                }
                node.child_by_field_name("source")
                    .map(|s| (LoadKind::Require, s))
            }
            "call_expression"
                if local_require_sites
                    .as_ref()
                    .is_some_and(|sites| sites.contains(&node.id())) =>
            {
                // This call reads a lexical callback, not the module loader.
                // The normal cursor still visits all its children.
                budget.site()?;
                None
            }
            "call_expression" => {
                let resolve = node
                    .child_by_field_name("function")
                    .is_some_and(|f| is_require_resolve(f, text) || bindings.is_resolve(f, text));
                let kind = node.child_by_field_name("function").and_then(|f| {
                    if is_require_lookup_paths(f, text) || bindings.is_lookup_paths(f, text) {
                        lookup_paths = true;
                        Some(LoadKind::RequireResolve)
                    } else if bindings.factory_identifier(f, text).is_some() {
                        // A factory alias may itself be named `require`.
                        // The origin argument is not a module request.
                        None
                    } else if f.kind() == "import" {
                        Some(LoadKind::DynamicImport)
                    } else if is_import_meta_resolve(f, text) {
                        Some(LoadKind::ImportMetaResolve)
                    } else if let Some(kind) = bindings.metadata_resolver_kind(f, text) {
                        Some(kind)
                    } else if resolve {
                        Some(LoadKind::RequireResolve)
                    } else if is_require(f, text) || bindings.is_loader(f, text) {
                        Some(LoadKind::Require)
                    } else {
                        None
                    }
                });
                kind.map(|kind| {
                    let arg = node
                        .child_by_field_name("arguments")
                        .and_then(|a| {
                            let mut walk = a.walk();
                            let mut args = a
                                .named_children(&mut walk)
                                .filter(|n| n.kind() != "comment");
                            args.next()
                        })
                        .unwrap_or(node);
                    (kind, arg)
                })
            }
            "identifier"
            | "type_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
                if !erased && !external.contains(&Some(node.id())) =>
            {
                let spelling = node.utf8_text(bytes).unwrap_or("");
                // A formal always precedes its body in the cursor walk.
                // Ordinary require calls pay for no extra module walk.
                if spelling == "require"
                    && language == SourceLanguage::JavaScript
                    && local_require_sites.is_none()
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "formal_parameters")
                    && bindings.loaders.is_empty()
                    && bindings.factories.is_empty()
                    && bindings.metadata_resolvers.is_empty()
                {
                    local_require_sites = Some(local_require_callback_sites(
                        tree.root_node(),
                        text,
                        budget,
                    )?);
                }
                if (!bindings.commonjs_aliases.is_empty() || bindings.commonjs_metadata_origin)
                    && spelling == "arguments"
                    && commonjs_wrapper_arguments(node)
                {
                    issue = Some((
                        "MUTABLE_REQUIRE_ORIGIN",
                        "CommonJS wrapper arguments may replace the aliased require binding",
                    ));
                } else if bindings.filename_origin
                    && spelling == "arguments"
                    && commonjs_wrapper_arguments(node)
                {
                    issue = Some((
                        "MUTABLE_CREATE_REQUIRE_ORIGIN",
                        "CommonJS wrapper arguments may alias the createRequire __filename origin",
                    ));
                } else if bindings.filename_origin
                    && spelling == "__filename"
                    && !immutable_filename_use(node)
                {
                    issue = Some((
                        "MUTABLE_CREATE_REQUIRE_ORIGIN",
                        "createRequire capture requires the unchanged CommonJS __filename binding",
                    ));
                } else if !bindings.initialized_use(node, spelling) {
                    issue = Some((
                        "UNPROVED_LOADER_INITIALIZATION",
                        "loader aliases require reads after initialization; var/let bindings also need an uninterrupted initialization prelude",
                    ));
                } else if bindings.allowed_identifiers.contains(&node.id())
                    || bindings.resolver_origins.contains(&node.id())
                {
                    // Exactly the immutable import, proved declaration,
                    // factory callee or bound metadata resolver origin.
                } else if !bindings.factories.is_empty() && spelling.contains('\\') {
                    issue = Some((
                        "UNSUPPORTED_CREATE_REQUIRE_BINDING",
                        "escaped identifiers need decoded scope analysis before createRequire capture",
                    ));
                } else if !bindings.commonjs_aliases.is_empty() && spelling.contains('\\') {
                    issue = Some((
                        "UNSUPPORTED_REQUIRE_ALIAS_BINDING",
                        "escaped identifiers need decoded scope analysis before require alias capture",
                    ));
                } else if !bindings.metadata_resolvers.is_empty() && spelling.contains('\\') {
                    issue = Some((
                        "UNSUPPORTED_METADATA_RESOLVER_BINDING",
                        "escaped identifiers need decoded scope analysis before metadata resolver capture",
                    ));
                } else if bindings.used_origin_converters.contains(spelling) {
                    issue = Some((
                        "UNSUPPORTED_CREATE_REQUIRE_ORIGIN",
                        "fileURLToPath origin converters require immutable imports and exact captured origin calls",
                    ));
                } else if bindings.used_filename_aliases.contains(spelling)
                    && (!const_string_read(node)
                        || bindings
                            .filename_aliases
                            .get(spelling)
                            .is_some_and(|origin| node.start_byte() < origin.available_after))
                {
                    issue = Some((
                        "MUTABLE_CREATE_REQUIRE_ORIGIN",
                        "createRequire filename aliases require unchanged const bindings without shadowing or early reads",
                    ));
                } else if bindings.factories.contains_key(spelling) {
                    issue = Some((
                        "INDIRECT_CREATE_REQUIRE",
                        "createRequire factory must initialize a proved top-level binding from this module's unchanged origin",
                    ));
                } else if bindings.metadata_resolvers.contains_key(spelling) {
                    if !direct_callee(node, text)
                        && !bindings.direct_loader_use(node, text)
                        && !loader_typeof_probe(node)
                    {
                        issue = Some((
                            "INDIRECT_METADATA_RESOLVER",
                            "metadata resolver is shadowed, mutated or escapes its captured direct calls",
                        ));
                    }
                } else if bindings.loaders.contains(spelling) {
                    if !bindings.direct_loader_use(node, text)
                        && !loader_typeof_probe(node)
                        && !(bindings.commonjs_aliases.contains(spelling)
                            && commonjs_main_guard(node, text))
                    {
                        issue = Some(if bindings.commonjs_aliases.contains(spelling) {
                            (
                                "INDIRECT_REQUIRE_ALIAS",
                                "require alias is shadowed, mutated or escapes its captured direct calls",
                            )
                        } else {
                            (
                                "INDIRECT_CREATED_REQUIRE",
                                "created require is shadowed, mutated or escapes its captured direct calls",
                            )
                        });
                    }
                } else if spelling == "require"
                    && !local_require_sites
                        .as_ref()
                        .is_some_and(|sites| sites.contains(&node.id()))
                    && !direct_callee(node, text)
                    && !loader_typeof_probe(node)
                    && !commonjs_main_guard(node, text)
                {
                    issue = Some((
                        "INDIRECT_REQUIRE",
                        "require is bound, passed or used indirectly; scope/alias analysis is not implemented",
                    ));
                } else if spelling == "Function" {
                    if function_methods.is_none() {
                        function_methods = Some(PassiveFunctionMethods::discover(
                            tree.root_node(),
                            text,
                            language,
                            budget,
                        )?);
                    }
                    if !function_methods.as_ref().is_some_and(|methods| {
                        methods.valid && methods.allowed.contains(&node.id())
                    }) {
                        issue = Some((
                            "DYNAMIC_CODE_OR_LOADER",
                            "dynamic code or loader factory requires runtime analysis",
                        ));
                    }
                } else if spelling == "createRequire"
                    || (spelling == "eval" && !passive_intrinsic_inspection(node, text, false))
                {
                    issue = Some((
                        "DYNAMIC_CODE_OR_LOADER",
                        "dynamic code or loader factory requires runtime analysis",
                    ));
                }
                None
            }
            "member_expression" | "subscript_expression"
                if !erased
                    && named_member(node, "createRequire", text)
                    && !bindings.factory_members.contains(&node.id()) =>
            {
                issue = Some((
                    "INDIRECT_CREATE_REQUIRE",
                    "createRequire member is not a captured immutable namespace factory call",
                ));
                None
            }
            "meta_property"
                if !erased
                    && keyword(node, "import")
                    && !immutable_import_meta_use(node, text)
                    && !direct_import_meta_resolve_use(node, text)
                    && !bindings.resolver_origins.contains(&node.id()) =>
            {
                issue = Some(if bindings.loaders.is_empty() {
                    (
                        "UNPROVED_IMPORT_META_ACCESS",
                        "import.meta requires read-only origin properties or direct resolve calls; mutable, computed and escaping resolver access needs separate analysis",
                    )
                } else {
                    (
                        "MUTABLE_CREATE_REQUIRE_ORIGIN",
                        "createRequire capture requires unescaped import.meta and read-only origin members",
                    )
                });
                None
            }
            "object_pattern"
                if !erased
                    && node.parent().is_some_and(|parent| {
                        parent.kind() == "variable_declarator"
                            && parent
                                .child_by_field_name("value")
                                .is_some_and(|value| commonjs_module_source(value, text))
                    }) =>
            {
                let mut properties = node.walk();
                if node.named_children(&mut properties).any(|property| {
                    property.kind() != "comment"
                        && !bindings.allowed_identifiers.contains(&property.id())
                        && !bindings.factory_patterns.contains(&property.id())
                }) {
                    issue = Some((
                        "INDIRECT_CREATE_REQUIRE",
                        "module factory destructuring requires immutable, exact createRequire bindings",
                    ));
                }
                None
            }
            "pair_pattern"
                if !erased
                    && !bindings.factory_patterns.contains(&node.id())
                    && node.child_by_field_name("key").is_some_and(|key| {
                        key.utf8_text(bytes) == Ok("createRequire")
                            || literal(key, text).as_deref() == Some("createRequire")
                    }) =>
            {
                issue = Some((
                    "INDIRECT_CREATE_REQUIRE",
                    "destructured loader factories need a separate immutable-origin contract",
                ));
                None
            }
            "member_expression" | "subscript_expression"
                if !erased
                    && is_require(node, text)
                    && !direct_callee(node, text)
                    && !loader_typeof_probe(node) =>
            {
                issue = Some(("INDIRECT_REQUIRE", "module.require is used indirectly"));
                None
            }
            "subscript_expression"
                if !erased
                    && commonjs_module_member(node, text)
                    && node.child_by_field_name("index").is_none_or(|index| {
                        let index = runtime_operand(index);
                        // These primitive property keys cannot spell require
                        // and cannot invoke guest coercion hooks.
                        !matches!(index.kind(), "number" | "true" | "false" | "null")
                            && literal(index, text).is_none()
                    }) =>
            {
                issue = Some((
                    "INDIRECT_REQUIRE",
                    "computed module members require an exact property name to exclude hidden loader use",
                ));
                None
            }
            "with_statement" if language == SourceLanguage::JavaScript => {
                let isolated = match isolated_scopes {
                    Some(value) => value,
                    None => {
                        let value = loader_independent_scopes(tree.root_node(), bytes, budget)?;
                        isolated_scopes = Some(value);
                        value
                    }
                };
                if isolated {
                    budget.site()?;
                } else {
                    issue = Some((
                        "UNSUPPORTED_JAVASCRIPT_SURFACE",
                        "JSX or dynamic scope requires a separate analysis",
                    ));
                }
                None
            }
            "jsx_element" | "jsx_self_closing_element" | "with_statement" if !erased => {
                issue = Some((
                    "UNSUPPORTED_JAVASCRIPT_SURFACE",
                    "JSX or dynamic scope requires a separate analysis",
                ));
                None
            }
            _ => None,
        };
        if language.is_typescript() && !erased && requires_typescript_transform(node) {
            issue = Some((
                "TYPESCRIPT_TRANSFORM_REQUIRED",
                "non-erasable TypeScript or decorators require a configured transform; injected dependencies are not inferred",
            ));
        }
        if language.is_typescript() && !erased && in_enum {
            if enum_member_name(node)
                && (node.kind() != "property_identifier"
                    || !text[node.byte_range()]
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')))
            {
                issue = Some((
                    "TYPESCRIPT_TRANSFORM_REQUIRED",
                    "quoted, escaped or non-ASCII enum member names require decoded engine member bindings",
                ));
            } else if enum_helper_capture(node, text) {
                issue = Some((
                    "TYPESCRIPT_TRANSFORM_REQUIRED",
                    "enum binding may capture a normalization helper; hygienic engine normalization is required",
                ));
            }
        }
        if let Some((kind, argument)) = request {
            let mut site = SourceSite::of(node);
            let mut filename_resolution = if kind == LoadKind::Require && !erased {
                nested_require_resolution(argument, text, &bindings)
            } else {
                None
            };
            let mut resolved_filename_binding = None;
            let mut literal_argument = filename_resolution
                .map(|(_, argument)| argument)
                .unwrap_or(argument);
            let attributes = if let Some(clause) = reexport_attributes.get(&argument.start_byte()) {
                site.end_byte = site.end_byte.max(clause.end_byte);
                clause.attributes.clone()
            } else if matches!(kind, LoadKind::StaticImport | LoadKind::Reexport) {
                match import_attributes::capture(node, text, budget) {
                    Ok(attributes) => attributes,
                    Err(failure) if failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES" => {
                        issue = Some((
                            "INVALID_IMPORT_ATTRIBUTES",
                            "static import attributes are malformed, duplicated or exceed their bounds",
                        ));
                        ImportAttributes::new()
                    }
                    Err(failure) => return Err(failure),
                }
            } else if kind == LoadKind::DynamicImport {
                match import_attributes::capture_dynamic(
                    node,
                    text,
                    budget,
                    language,
                    &mut attribute_bindings,
                ) {
                    Ok(attributes) => attributes,
                    Err(failure) if failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES" => {
                        if !erased {
                            issue = Some((
                                "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED",
                                "dynamic import options require bounded literal or proved private constant objects with unique string attributes and no computed, inherited or mutable origins",
                            ));
                        }
                        ImportAttributes::new()
                    }
                    Err(failure) => return Err(failure),
                }
            } else {
                ImportAttributes::new()
            };
            let mut specifiers = request_literals(literal_argument, text, &strings);
            if specifiers.is_none() && !erased && !strings_discovered {
                // Keep ordinary literal/finite-expression graphs on their
                // existing single-walk path. Prove constants only when an
                // otherwise opaque runtime request actually needs them.
                strings = ConstStringBindings::discover(tree.root_node(), text, language, budget)?;
                strings_discovered = true;
                specifiers = request_literals(literal_argument, text, &strings);
            }
            if specifiers.is_none()
                && !erased
                && kind == LoadKind::Require
                && filename_resolution.is_none()
                && runtime_operand(argument).kind() == "identifier"
            {
                if filename_bindings.is_none() {
                    filename_bindings = Some(ResolvedFilenameBindings::discover(
                        tree.root_node(),
                        text,
                        language,
                        &bindings,
                        budget,
                    )?);
                }
                if let Some(value) = filename_bindings
                    .as_ref()
                    .and_then(|bindings| bindings.get(argument, node, text))
                {
                    // Resolve the declaration's original metadata recipe,
                    // not the later identifier's spelling or lexical context.
                    // The separate declaration witness never relaxes the
                    // strict containment rule for directly nested calls.
                    filename_resolution = Some((value.call, value.argument));
                    resolved_filename_binding = Some(SourceSite::of(value.declaration));
                    literal_argument = value.argument;
                    specifiers = request_literals(literal_argument, text, &strings);
                }
            }
            let mut search_paths = None;
            let mut dirname_request = false;
            let mut normalized_dirname_request = false;
            if specifiers.is_none()
                && !erased
                && !lookup_paths
                && matches!(kind, LoadKind::Require | LoadKind::RequireResolve)
                && let Some(requests) = capture_dirname_requests(literal_argument, text, &strings)
            {
                let stable = match directory_origin_stable {
                    Some(stable) => stable,
                    None => {
                        let stable =
                            stable_search_directory_origin(tree.root_node(), text, budget)?;
                        directory_origin_stable = Some(stable);
                        stable
                    }
                };
                if stable {
                    specifiers = Some(requests);
                    dirname_request = true;
                } else {
                    issue = Some((
                        "MUTABLE_DIRNAME_REQUEST",
                        "module-relative loads require the unchanged module-owned __dirname binding",
                    ));
                }
            }
            if specifiers.is_none()
                && !erased
                && !lookup_paths
                && matches!(kind, LoadKind::Require | LoadKind::RequireResolve)
                && runtime_operand(literal_argument).kind() == "call_expression"
            {
                if path_bindings.is_none() {
                    path_bindings = Some(PathFunctionBindings::discover(
                        tree.root_node(),
                        text,
                        budget,
                        &bindings,
                        &strings,
                    )?);
                }
                if let Some(requests) = path_bindings.as_ref().and_then(|bindings| {
                    bindings.dirname_requests(literal_argument, text, &strings)
                }) {
                    let stable = match directory_origin_stable {
                        Some(stable) => stable,
                        None => {
                            let stable =
                                stable_search_directory_origin(tree.root_node(), text, budget)?;
                            directory_origin_stable = Some(stable);
                            stable
                        }
                    };
                    if stable {
                        specifiers = Some(requests);
                        normalized_dirname_request = true;
                    } else {
                        issue = Some((
                            "MUTABLE_DIRNAME_REQUEST",
                            "path-derived loads require the unchanged module-owned dirname",
                        ));
                    }
                }
            }
            if (kind == LoadKind::RequireResolve || filename_resolution.is_some())
                && !lookup_paths
                && !erased
                && !specifiers.as_ref().is_some_and(|requests| {
                    requests
                        .iter()
                        .all(|request| request.starts_with("node:") || super::bare_builtin(request))
                })
            {
                let metadata_call = filename_resolution.map(|(call, _)| call).unwrap_or(node);
                let captured = match search_option_operands(metadata_call, text) {
                    Some(Some(operands)) => {
                        let mut roots =
                            capture_search_roots(&operands, text, &strings, path_bindings.as_ref());
                        if roots.is_none() {
                            if !strings_discovered {
                                strings = ConstStringBindings::discover(
                                    tree.root_node(),
                                    text,
                                    language,
                                    budget,
                                )?;
                                strings_discovered = true;
                            }
                            if path_bindings.is_none()
                                && operands.iter().any(|operand| {
                                    runtime_operand(*operand).kind() == "call_expression"
                                })
                            {
                                path_bindings = Some(PathFunctionBindings::discover(
                                    tree.root_node(),
                                    text,
                                    budget,
                                    &bindings,
                                    &strings,
                                )?);
                            }
                            roots = capture_search_roots(
                                &operands,
                                text,
                                &strings,
                                path_bindings.as_ref(),
                            );
                        }
                        roots.map(Some)
                    }
                    Some(None) => Some(None),
                    None => None,
                };
                if let Some(roots) = captured {
                    if (dirname_request || normalized_dirname_request) && roots.is_some() {
                        issue = Some((
                            "REQUIRE_RESOLVE_OPTIONS",
                            "dirname-derived filename lookup cannot be combined with explicit search roots",
                        ));
                        specifiers = None;
                        dirname_request = false;
                        normalized_dirname_request = false;
                    } else if roots
                        .as_ref()
                        .is_some_and(|roots| roots.iter().any(|root| root.importer_relative))
                        && !match directory_origin_stable {
                            Some(stable) => stable,
                            None => {
                                let stable =
                                    stable_search_directory_origin(tree.root_node(), text, budget)?;
                                directory_origin_stable = Some(stable);
                                stable
                            }
                        }
                    {
                        issue = Some((
                            "REQUIRE_RESOLVE_OPTIONS",
                            "search directories require unchanged module-owned dirname origins",
                        ));
                        specifiers = None;
                    } else {
                        search_paths = roots;
                    }
                } else {
                    issue = Some((
                        "REQUIRE_RESOLVE_OPTIONS",
                        "require.resolve options require a bounded literal paths array with captured strings or module dirname origins",
                    ));
                    specifiers = None;
                }
            }
            let unresolved = specifiers.is_none();
            let resolved_filename_request = if unresolved {
                if filename_resolution.is_some() {
                    // These roots belong only to the metadata operation.
                    // An unproved outer operand cannot publish them as a
                    // CommonJS search or source-loading permission.
                    search_paths = None;
                }
                resolved_filename_binding = None;
                None
            } else {
                filename_resolution.map(|(call, _)| SourceSite::of(call))
            };
            if unresolved {
                // Refused options or an unproved operand retain no normalized
                // origin authority in the diagnostic edge. Keep historical
                // raw-dirname diagnostics byte-compatible with their reports.
                normalized_dirname_request = false;
            }
            // A finite choice is a set of potential routes at the same source
            // site, not a prediction of the branch that execution will take.
            // Charge each route before publishing any scan output. An unknown
            // branch remains one opaque load, never a partially admitted set.
            for specifier in specifiers
                .into_iter()
                .flatten()
                .map(Some)
                .chain(unresolved.then_some(None))
            {
                // The engine probes relative options.paths lazily, one root
                // per metadata callback. Bare packages use the ordered vector.
                // Core modules bypass options inspection in the engine.
                let roots = if specifier.as_deref().is_some_and(|request| {
                    request.starts_with("node:") || super::bare_builtin(request)
                }) {
                    None
                } else {
                    search_paths.as_ref()
                };
                let singleton_roots = kind == LoadKind::RequireResolve
                    && specifier
                        .as_deref()
                        .is_some_and(super::commonjs_relative_request)
                    && roots.is_some_and(|roots| !roots.is_empty());
                let count = if singleton_roots {
                    roots.unwrap().len()
                } else {
                    1
                };
                for index in 0..count {
                    let selected = roots.map(|roots| {
                        if singleton_roots {
                            &roots[index..index + 1]
                        } else {
                            roots.as_slice()
                        }
                    });
                    budget.site()?;
                    budget.search_paths(selected)?;
                    loads.push(Load {
                        site: site.clone(),
                        kind,
                        specifier: specifier.clone(),
                        dirname_request,
                        normalized_dirname_request,
                        resolved_filename_request: resolved_filename_request.clone(),
                        resolved_filename_binding: resolved_filename_binding.clone(),
                        import_attributes: attributes.clone(),
                        type_only: erased,
                        search_paths: selected.map(<[SearchRoot]>::to_vec),
                        lookup_paths,
                    });
                }
            }
        }
        if let Some((code, message)) = issue {
            budget.site()?;
            notices.push(Notice {
                site: Some(SourceSite::of(node)),
                code,
                message,
            });
        }
        if plain_blocks && syntax == "statement_block" && blocks.inert(node, bytes) {
            // Tree-sitter includes this block in descendant_count. Charge the
            // remaining cursor steps, stopping at the first over-budget node.
            let remaining = node.descendant_count() - 1;
            if remaining > MAX_AST_NODES - budget.ast_nodes {
                budget.ast_nodes = MAX_AST_NODES + 1;
                return Err(limit());
            }
            budget.ast_nodes += remaining;
        } else if cursor.goto_first_child() {
            type_context.push(erased);
            enum_context.push(in_enum);
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok((loads, notices, true));
            }
            type_context.pop();
            enum_context.pop();
        }
    }
}

/// Recognize an exact metadata call at its original syntax site. A consumer
/// must either nest it directly or separately prove an immutable declaration.
/// The ordinary walk still visits the call independently, retaining metadata
/// routes and checking loader bindings for mutation, shadowing and escape.
/// Arbitrary returned strings, call/apply and expressions around the result
/// do not establish this origin. Filename aliases require the separate
/// bounded immutable-binding proof above.
fn nested_require_resolution<'tree>(
    operand: Node<'tree>,
    source: &str,
    bindings: &CreateRequireBindings<'_>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let call = runtime_operand(operand);
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if !is_require_resolve(callee, source)
        && !bindings.is_resolve(callee, source)
        && bindings.metadata_resolver_kind(callee, source) != Some(LoadKind::RequireResolve)
    {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let first = arguments
        .named_children(&mut cursor)
        .find(|argument| argument.kind() != "comment")?;
    Some((call, first))
}

/// Capture only literal option containers. The engine evaluates getters,
/// spreads and arbitrary arrays at runtime; those need authority this frozen
/// graph cannot establish. Each supported root has exactly one string value.
fn search_option_operands<'tree>(
    call: Node<'tree>,
    source: &str,
) -> Option<Option<Vec<Node<'tree>>>> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut arguments = arguments
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    arguments.next()?;
    let Some(options) = arguments.next() else {
        return Some(None);
    };
    if arguments.next().is_some() {
        return None;
    }
    let options = runtime_operand(options);
    if options.kind() != "object" {
        return None;
    }
    let mut cursor = options.walk();
    let mut members = options
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    let Some(pair) = members.next() else {
        return Some(None);
    };
    if members.next().is_some() || pair.kind() != "pair" {
        return None;
    }
    let key = pair.child_by_field_name("key")?;
    if !(key.kind() == "property_identifier" && key.utf8_text(source.as_bytes()) == Ok("paths"))
        && literal(key, source).as_deref() != Some("paths")
    {
        return None;
    }
    let array = runtime_operand(pair.child_by_field_name("value")?);
    if array.kind() != "array" {
        return None;
    }
    let mut roots = Vec::new();
    let mut cursor = array.walk();
    let mut expect_value = true;
    for child in array.children(&mut cursor) {
        match child.kind() {
            "[" | "]" | "comment" => {}
            "," if !expect_value => expect_value = true,
            "," => return None, // Elisions are runtime undefined, not roots.
            _ if !expect_value || !child.is_named() => return None,
            _ => {
                if roots.len() >= super::MAX_COMMONJS_SEARCH_PATHS {
                    return None;
                }
                roots.push(child);
                expect_value = false;
            }
        }
    }
    Some(Some(roots))
}

fn capture_search_roots(
    operands: &[Node<'_>],
    source: &str,
    strings: &ConstStringBindings<'_>,
    paths: Option<&PathFunctionBindings<'_>>,
) -> Option<Vec<SearchRoot>> {
    let mut bytes = 0_usize;
    operands
        .iter()
        .map(|&operand| {
            let root = if runtime_operand(operand).kind() == "call_expression" {
                // Node computes the absolute directory before the resolve callback.
                // Preserve the importer's origin and require one exact path per
                // array slot. A failed slot must never shorten the search list.
                let mut values = paths?.dirname_requests(operand, source, strings)?;
                if values.len() != 1 {
                    return None;
                }
                SearchRoot {
                    importer_relative: true,
                    text: values.pop()?,
                }
            } else {
                search_root(operand, source, strings)?
            };
            bytes = bytes.checked_add(root.text.len())?;
            if root.text.len() > super::MAX_PATH
                || bytes > super::MAX_COMMONJS_SEARCH_PATHS * super::MAX_PATH
            {
                return None;
            }
            Some(root)
        })
        .collect()
}

fn module_directory_origin(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    (node.kind() == "identifier" && node.utf8_text(source.as_bytes()) == Ok("__dirname"))
        || (named_member(node, "dirname", source)
            && node.child_by_field_name("object").is_some_and(|object| {
                let object = runtime_operand(object);
                object.kind() == "meta_property" && keyword(object, "import")
            }))
}

fn search_root(
    node: Node<'_>,
    source: &str,
    strings: &ConstStringBindings<'_>,
) -> Option<SearchRoot> {
    let node = runtime_operand(node);
    if module_directory_origin(node, source) {
        return Some(SearchRoot {
            importer_relative: true,
            text: String::new(),
        });
    }
    if node.kind() == "binary_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|operator| operator.utf8_text(source.as_bytes()) == Ok("+"))
        && node
            .child_by_field_name("left")
            .is_some_and(|left| module_directory_origin(left, source))
    {
        let values = request_literals(node.child_by_field_name("right")?, source, strings)?;
        let [suffix] = values.as_slice() else {
            return None;
        };
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return None;
        }
        return Some(SearchRoot {
            importer_relative: true,
            text: suffix.trim_start_matches('/').to_owned(),
        });
    }
    let values = request_literals(node, source, strings)?;
    let [value] = values.as_slice() else {
        return None;
    };
    (value.len() <= super::MAX_PATH).then(|| SearchRoot {
        importer_relative: false,
        text: value.clone(),
    })
}

#[derive(Clone, Copy)]
enum CapturedPathFunction {
    Join,
    Resolve,
}

#[derive(Clone, Copy)]
enum PathBindingKind {
    Namespace,
    Function(CapturedPathFunction),
}

struct PathFunctionBinding {
    kind: PathBindingKind,
    available_after: usize,
    scope_end: usize,
}

/// Prove only immutable bindings to Node's POSIX path functions. Namespace
/// objects and function values cannot escape or be reassigned in this module;
/// aliases, shadowing and unknown binding syntax remain unproved. The runtime
/// still checks every exact resulting request against its captured route, so
/// changing a shared builtin from another module cannot add lookup authority.
#[derive(Default)]
struct PathFunctionBindings<'source> {
    values: BTreeMap<&'source str, PathFunctionBinding>,
    declarations: BTreeSet<usize>,
    sources: BTreeSet<usize>,
    valid: bool,
}

fn normalized_dirname_specifier(importer: &ModuleId, request: &str) -> Result<String> {
    // path.join/resolve remove dot segments before filesystem lookup,
    // including before symlinks. Check every step so leaving and re-entering
    // the project cannot manufacture captured authority.
    let path = super::normalize(parent(&importer.path), request)?;
    let trailing = request.ends_with('/');
    Ok(if path.is_empty() {
        if trailing { "./" } else { "." }.to_owned()
    } else {
        format!("./{path}{}", if trailing { "/" } else { "" })
    })
}

fn path_module_source(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    if node.kind() != "call_expression"
        || !node
            .child_by_field_name("function")
            .is_some_and(|callee| is_require(callee, source))
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    let mut arguments = arguments
        .named_children(&mut cursor)
        .filter(|argument| argument.kind() != "comment");
    arguments
        .next()
        .and_then(|argument| literal(argument, source))
        .is_some_and(|name| {
            matches!(
                name.as_str(),
                "path" | "node:path" | "path/posix" | "node:path/posix"
            )
        })
        && arguments.next().is_none()
}

fn path_function_member(node: Node<'_>, source: &str) -> Option<CapturedPathFunction> {
    if named_member(node, "join", source) {
        Some(CapturedPathFunction::Join)
    } else if named_member(node, "resolve", source) {
        Some(CapturedPathFunction::Resolve)
    } else {
        None
    }
}

impl<'source> PathFunctionBindings<'source> {
    fn add(
        &mut self,
        name: Node<'_>,
        kind: PathBindingKind,
        available_after: usize,
        scope_end: usize,
        source: &'source str,
    ) -> Result<()> {
        if !matches!(
            name.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) {
            self.valid = false;
            return Ok(());
        }
        let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
        if spelling.is_empty() || spelling.contains('\\') || self.values.contains_key(spelling) {
            self.valid = false;
            return Ok(());
        }
        if self.values.len() >= MAX_SITES {
            return Err(limit());
        }
        self.values.insert(
            spelling,
            PathFunctionBinding {
                kind,
                available_after,
                scope_end,
            },
        );
        self.declarations.insert(name.id());
        Ok(())
    }

    fn discover(
        root: Node<'_>,
        source: &'source str,
        budget: &mut Budget,
        loaders: &CreateRequireBindings<'_>,
        strings: &ConstStringBindings<'_>,
    ) -> Result<Self> {
        let mut bindings = Self {
            valid: true,
            ..Self::default()
        };
        let mut cursor = root.walk();
        loop {
            budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let node = cursor.node();
            if node.kind() == "variable_declarator"
                && let Some(scope) = const_string_scope(node)
                && let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
                && path_module_source(value, source)
            {
                bindings.sources.insert(runtime_operand(value).id());
                if name.kind() == "identifier" {
                    bindings.add(
                        name,
                        PathBindingKind::Namespace,
                        node.end_byte(),
                        scope.end_byte(),
                        source,
                    )?;
                } else if name.kind() == "object_pattern" {
                    let mut members = name.walk();
                    for member in name
                        .named_children(&mut members)
                        .filter(|member| member.kind() != "comment")
                    {
                        let (key, local) =
                            if member.kind() == "shorthand_property_identifier_pattern" {
                                (member, member)
                            } else if member.kind() == "pair_pattern"
                                && let (Some(key), Some(value)) = (
                                    member.child_by_field_name("key"),
                                    member.child_by_field_name("value"),
                                )
                            {
                                (key, value)
                            } else {
                                bindings.valid = false;
                                continue;
                            };
                        let key = key.utf8_text(source.as_bytes()).unwrap_or("");
                        let kind = match key {
                            "join" => CapturedPathFunction::Join,
                            "resolve" => CapturedPathFunction::Resolve,
                            _ => {
                                bindings.valid = false;
                                continue;
                            }
                        };
                        bindings.add(
                            local,
                            PathBindingKind::Function(kind),
                            node.end_byte(),
                            scope.end_byte(),
                            source,
                        )?;
                    }
                } else {
                    bindings.valid = false;
                }
            } else if node.kind() == "import_statement"
                && !keyword(node, "type")
                && node
                    .child_by_field_name("source")
                    .and_then(|value| literal(value, source))
                    .is_some_and(|name| {
                        matches!(
                            name.as_str(),
                            "path" | "node:path" | "path/posix" | "node:path/posix"
                        )
                    })
            {
                let mut clauses = node.walk();
                for clause in node
                    .named_children(&mut clauses)
                    .filter(|clause| clause.kind() == "import_clause")
                {
                    let mut parts = clause.walk();
                    for part in clause.named_children(&mut parts) {
                        match part.kind() {
                            "identifier" => bindings.add(
                                part,
                                PathBindingKind::Namespace,
                                0,
                                root.end_byte(),
                                source,
                            )?,
                            "namespace_import" => {
                                if let Some(name) = part.named_child(0) {
                                    bindings.add(
                                        name,
                                        PathBindingKind::Namespace,
                                        0,
                                        root.end_byte(),
                                        source,
                                    )?;
                                }
                            }
                            "named_imports" => {
                                let mut names = part.walk();
                                for specifier in part.named_children(&mut names) {
                                    if specifier.kind() != "import_specifier"
                                        || keyword(specifier, "type")
                                    {
                                        continue;
                                    }
                                    let Some(name) = specifier.child_by_field_name("name") else {
                                        continue;
                                    };
                                    let kind = match name.utf8_text(source.as_bytes()).unwrap_or("")
                                    {
                                        "default" => PathBindingKind::Namespace,
                                        "join" => {
                                            PathBindingKind::Function(CapturedPathFunction::Join)
                                        }
                                        "resolve" => {
                                            PathBindingKind::Function(CapturedPathFunction::Resolve)
                                        }
                                        "posix" | "win32" => {
                                            // These exports expose native namespace objects;
                                            // an untracked alias could replace join/resolve.
                                            bindings.valid = false;
                                            continue;
                                        }
                                        _ if name.kind() == "string" => {
                                            // String-named exports can spell the same aliases.
                                            bindings.valid = false;
                                            continue;
                                        }
                                        _ => continue,
                                    };
                                    let local =
                                        specifier.child_by_field_name("alias").unwrap_or(name);
                                    bindings.declarations.insert(name.id());
                                    bindings.add(local, kind, 0, root.end_byte(), source)?;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return bindings.prove(root, source, budget, loaders, strings);
                }
            }
        }
    }

    fn prove(
        mut self,
        root: Node<'_>,
        source: &str,
        budget: &mut Budget,
        loaders: &CreateRequireBindings<'_>,
        strings: &ConstStringBindings<'_>,
    ) -> Result<Self> {
        let mut cursor = root.walk();
        loop {
            budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let node = cursor.node();
            let path_namespace = node.kind() == "call_expression"
                && node.child_by_field_name("function").is_some_and(|callee| {
                    let callee = runtime_operand(callee);
                    callee.kind() == "import"
                        || is_require(callee, source)
                        || loaders.is_loader(callee, source)
                })
                && node
                    .child_by_field_name("arguments")
                    .is_some_and(|arguments| {
                        let mut children = arguments.walk();
                        arguments
                            .named_children(&mut children)
                            .find(|argument| argument.kind() != "comment")
                            .and_then(|argument| request_literals(argument, source, strings))
                            .is_some_and(|names| {
                                names.iter().any(|name| {
                                    matches!(
                                        name.as_str(),
                                        "path" | "node:path" | "path/posix" | "node:path/posix"
                                    )
                                })
                            })
                    });
            if path_namespace && !self.sources.contains(&node.id()) {
                // A fresh inline require('path').join/resolve call is allowed.
                // Any other use can expose or replace the shared namespace.
                let allowed = path_module_source(node, source)
                    && node.parent().is_some_and(|member| {
                        path_function_member(member, source).is_some()
                            && member
                                .child_by_field_name("object")
                                .is_some_and(|object| object.id() == node.id())
                            && direct_callee(member, source)
                    });
                self.valid &= allowed;
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) {
                let name = node.utf8_text(source.as_bytes()).unwrap_or("");
                if name.contains('\\') {
                    self.valid = false;
                } else if let Some(binding) = self.values.get(name)
                    && !self.declarations.contains(&node.id())
                {
                    let within_scope = node.start_byte() >= binding.available_after
                        && node.end_byte() <= binding.scope_end;
                    let read_only = match binding.kind {
                        PathBindingKind::Function(_) => {
                            direct_callee(node, source) || loader_typeof_probe(node)
                        }
                        PathBindingKind::Namespace => Self::namespace_read(node, source),
                    };
                    self.valid &= within_scope && read_only;
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(self);
                }
            }
        }
    }

    fn namespace_read(mut node: Node<'_>, source: &str) -> bool {
        for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
            let Some(parent) = node.parent() else {
                return false;
            };
            if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
                node = parent;
                continue;
            }
            if !parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == node.id())
            {
                return false;
            }
            if ["sep", "delimiter"]
                .iter()
                .any(|name| named_member(parent, name, source))
            {
                return immutable_filename_use(parent);
            }
            return [
                "join",
                "resolve",
                "normalize",
                "isAbsolute",
                "relative",
                "dirname",
                "basename",
                "extname",
                "format",
                "parse",
                "toNamespacedPath",
                "matchesGlob",
            ]
            .iter()
            .any(|name| named_member(parent, name, source))
                && direct_callee(parent, source);
        }
        false
    }

    fn function(&self, callee: Node<'_>, source: &str) -> Option<CapturedPathFunction> {
        let callee = runtime_operand(callee);
        if callee.kind() == "identifier"
            && let PathBindingKind::Function(function) = self
                .values
                .get(callee.utf8_text(source.as_bytes()).ok()?)?
                .kind
        {
            return Some(function);
        }
        let function = path_function_member(callee, source)?;
        let object = runtime_operand(callee.child_by_field_name("object")?);
        if path_module_source(object, source)
            || (object.kind() == "identifier"
                && matches!(
                    self.values
                        .get(object.utf8_text(source.as_bytes()).ok()?)?
                        .kind,
                    PathBindingKind::Namespace
                ))
        {
            Some(function)
        } else {
            None
        }
    }

    fn dirname_requests(
        &self,
        node: Node<'_>,
        source: &str,
        strings: &ConstStringBindings<'_>,
    ) -> Option<Vec<String>> {
        if !self.valid {
            return None;
        }
        let node = runtime_operand(node);
        let function = self.function(node.child_by_field_name("function")?, source)?;
        let arguments = node.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let mut arguments = arguments
            .named_children(&mut cursor)
            .filter(|argument| argument.kind() != "comment");
        let origin = runtime_operand(arguments.next()?);
        if !module_directory_origin(origin, source) {
            return None;
        }
        let mut values = BTreeSet::from([".".to_owned()]);
        let mut copied = MAX_STRING_EXPRESSION_BYTES;
        for (index, argument) in arguments.enumerate() {
            if index >= MAX_STRING_ALTERNATIVES {
                return None;
            }
            let alternatives = request_literals(argument, source, strings)?;
            let mut joined = BTreeSet::new();
            for prefix in &values {
                for suffix in &alternatives {
                    // resolve would reset its authority at an absolute later
                    // operand. Do not infer a new origin or consult the cwd.
                    if matches!(function, CapturedPathFunction::Resolve) && suffix.starts_with('/')
                    {
                        return None;
                    }
                    let length = prefix.len().checked_add(suffix.len())?.checked_add(1)?;
                    if length > super::MAX_PATH {
                        return None;
                    }
                    copied = copied.checked_sub(length)?;
                    joined.insert(if suffix.is_empty() {
                        prefix.clone()
                    } else {
                        format!("{prefix}/{suffix}")
                    });
                    if joined.len() > MAX_STRING_ALTERNATIVES {
                        return None;
                    }
                }
            }
            values = joined;
        }
        if matches!(function, CapturedPathFunction::Resolve) {
            values = values
                .into_iter()
                .map(|value| value.trim_end_matches('/').to_owned())
                .collect();
        }
        Some(values.into_iter().collect())
    }
}

/// Keep the exact suffix spelling: a captured dirname request is not a grant
/// for an equivalent ordinary relative string, nor for every absolute path to
/// the selected module. Only bounded, immutable string suffixes are admitted.
fn capture_dirname_requests(
    node: Node<'_>,
    source: &str,
    strings: &ConstStringBindings<'_>,
) -> Option<Vec<String>> {
    fn route(suffix: String) -> Option<String> {
        (suffix.starts_with('/') && suffix.len() < super::MAX_PATH).then(|| format!(".{suffix}"))
    }
    let node = runtime_operand(node);
    // Keep the exact-literal fast path and its suffix-only budget for the
    // original two-operand form.
    if node.kind() == "binary_expression"
        && node.child_by_field_name("operator")?.kind() == "+"
        && node
            .child_by_field_name("left")
            .is_some_and(|left| module_directory_origin(left, source))
    {
        return request_literals(node.child_by_field_name("right")?, source, strings)?
            .into_iter()
            .map(route)
            .collect();
    }
    // Prove that the unchanged dirname is the first string operand on every
    // path. Only this exact AST node may stand for the relocatable prefix.
    // A later dirname, tagged template or arbitrary computed prefix is opaque.
    let mut first = node;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        first = match first.kind() {
            _ if module_directory_origin(first, source) => {
                let mut budget = FiniteStringBudget::default();
                return finite_strings(node, source, strings, &mut budget, 0, Some(first.id()))?
                    .into_iter()
                    .map(|units| route(String::from_utf16(&units).ok()?))
                    .collect();
            }
            "binary_expression" if first.child_by_field_name("operator")?.kind() == "+" => {
                runtime_operand(first.child_by_field_name("left")?)
            }
            "template_string" => {
                let part = first.named_child(0)?;
                if part.kind() != "template_substitution"
                    || part.start_byte() != first.start_byte() + 1
                {
                    return None;
                }
                let mut cursor = part.walk();
                let operand = part
                    .named_children(&mut cursor)
                    .find(|child| child.kind() != "comment")?;
                runtime_operand(operand)
            }
            _ => return None,
        };
    }
    None
}

/// A dirname origin is trusted only if every binding/write is absent. Reject
/// wrapper arguments too: sloppy CommonJS arguments can alias __dirname.
/// import.meta mutation/escape is independently rejected by the main scanner.
fn stable_search_directory_origin(
    root: Node<'_>,
    source: &str,
    budget: &mut Budget,
) -> Result<bool> {
    let mut cursor = root.walk();
    loop {
        budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        let node = cursor.node();
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let name = &source[node.byte_range()];
            if name.contains('\\')
                || (name == "__dirname" && !immutable_filename_use(node))
                || (name == "arguments" && commonjs_wrapper_arguments(node))
            {
                return Ok(false);
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(true);
            }
        }
    }
}

/// The engine's current enum lowering has fixed helper bindings. Until it
/// allocates fresh names, their capture must not change a source initializer's
/// meaning. Property accesses and string values do not bind those helpers.
fn enum_helper_capture(node: Node<'_>, source: &str) -> bool {
    let binding = match node.kind() {
        "identifier"
        | "type_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => true,
        "property_identifier" => enum_member_name(node),
        _ => false,
    };
    if !binding {
        return false;
    }
    let spelling = &source[node.byte_range()];
    let helper = |name: &str| matches!(name, "__enum" | "__enum_next" | "__value");
    if !spelling.contains('\\') {
        return helper(spelling);
    }
    // The syntax tree already validated the identifier. Reuse the bounded
    // Unicode decoder so escaped spellings cannot evade the same refusal.
    let mut units = Vec::new();
    if append_string_segment(
        spelling,
        false,
        &mut units,
        &mut StringExpressionBudget::default(),
    )
    .is_none()
    {
        return true;
    }
    String::from_utf16(&units).map_or(true, |name| helper(&name))
}

fn enum_member_name(node: Node<'_>) -> bool {
    node.is_named()
        && node.parent().is_some_and(|parent| {
            (parent.kind() == "enum_body" && !matches!(node.kind(), "enum_assignment" | "comment"))
                || (parent.kind() == "enum_assignment"
                    && parent
                        .child_by_field_name("name")
                        .is_some_and(|name| name.id() == node.id()))
        })
}

/// Only a direct anonymous keyword is a modifier. A default binding named
/// `type` (import type from './x') is an identifier and remains a runtime load.
fn keyword(node: Node<'_>, word: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|n| !n.is_named() && n.kind() == word)
}

fn erased_region(node: Node<'_>) -> bool {
    match node.kind() {
        "type_alias_declaration"
        | "interface_declaration"
        | "type_annotation"
        | "type_arguments"
        | "type_parameters"
        | "type_query"
        | "implements_clause"
        | "ambient_declaration"
        | "function_signature"
        | "method_signature"
        | "abstract_method_signature"
        | "index_signature" => true,
        "import_statement" | "export_statement" | "import_specifier" | "export_specifier" => {
            keyword(node, "type")
        }
        "public_field_definition" => keyword(node, "declare"),
        _ => node.parent().is_some_and(|p| {
            matches!(p.kind(), "as_expression" | "satisfies_expression")
                && p.named_child(0)
                    .is_some_and(|first| first.id() != node.id())
        }),
    }
}

fn requires_typescript_transform(node: Node<'_>) -> bool {
    match node.kind() {
        // Enum initializers have explicit runtime loads, all visited by the
        // ordinary walk. The engine owns their bounded
        // normalization and rescans its output before registry admission; it
        // must preserve every captured route. Prefix assertions are erased by
        // that same engine front end only for .ts/.mts/.cts, never as TSX.
        // Namespaces, legacy `module` declarations and import aliases still
        // lack a semantics-preserving normalization contract.
        "internal_module" | "module" | "import_alias" | "decorator" => true,
        "export_statement" => keyword(node, "="),
        "required_parameter" | "optional_parameter" => {
            // Engine parameter-property emission currently assigns through
            // `this`; Node's transform-mode class-field definition also bypasses
            // inherited setters and fixes initialization order. Route equality
            // alone cannot establish that missing runtime contract.
            let mut cursor = node.walk();
            keyword(node, "readonly")
                || node
                    .named_children(&mut cursor)
                    .any(|n| matches!(n.kind(), "accessibility_modifier" | "override_modifier"))
        }
        _ => false,
    }
}

/// These wrappers preserve the callable after erasure. Do not unwrap sequence,
/// conditional, assignment or other executable expressions and guess a loader.
fn wrapper_operand(node: Node<'_>) -> Option<Node<'_>> {
    if !matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "instantiation_expression"
            | "type_assertion"
    ) {
        return None;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|n| !matches!(n.kind(), "comment" | "type_arguments"))
}

fn runtime_operand(mut node: Node<'_>) -> Node<'_> {
    while let Some(inner) = wrapper_operand(node) {
        node = inner;
    }
    node
}

/// A private function can take a callback named `require`. Prove both the
/// binding and every invocation before excluding any call from the graph.
/// Restrict the body to returning the callback result or an own data field.
/// In particular a sloppy function cannot leak through caller reflection
/// during coercion, a getter, a default argument or an arbitrary callback.
fn local_require_callback_sites(
    root: Node<'_>,
    source: &str,
    budget: &mut Budget,
) -> Result<BTreeSet<usize>> {
    struct Candidate {
        declaration: usize,
        formal: usize,
        call: usize,
        field: Option<Vec<u16>>,
        called: bool,
        valid: bool,
    }

    fn primitive(node: Node<'_>) -> bool {
        matches!(node.kind(), "number" | "string" | "true" | "false" | "null")
    }

    fn candidate<'a>(
        declaration: Node<'_>,
        source: &'a str,
        budget: &mut Budget,
    ) -> Option<(&'a str, Candidate)> {
        if declaration.kind() != "function_declaration" || keyword(declaration, "async") {
            return None;
        }
        let name = declaration.child_by_field_name("name")?;
        let spelling = name.utf8_text(source.as_bytes()).ok()?;
        if matches!(
            spelling,
            "require" | "module" | "exports" | "arguments" | "eval"
        ) {
            return None;
        }
        let formal = only_branch_child(declaration.child_by_field_name("parameters")?, budget)?;
        if formal.kind() != "identifier" || formal.utf8_text(source.as_bytes()) != Ok("require") {
            return None;
        }
        let statement = only_branch_child(declaration.child_by_field_name("body")?, budget)?;
        if statement.kind() != "return_statement" {
            return None;
        }
        let result = runtime_operand(only_branch_child(statement, budget)?);
        let (call, field) = if result.kind() == "member_expression" {
            let key = module_table_literal_key(result.child_by_field_name("property")?, source)?;
            (
                runtime_operand(result.child_by_field_name("object")?),
                Some(key),
            )
        } else {
            (result, None)
        };
        if call.kind() != "call_expression" {
            return None;
        }
        let callee = runtime_operand(call.child_by_field_name("function")?);
        let args = call.child_by_field_name("arguments")?;
        if callee.kind() != "identifier"
            || callee.utf8_text(source.as_bytes()) != Ok("require")
            || args.kind() != "arguments"
        {
            return None;
        }
        let mut cursor = args.walk();
        for arg in args.named_children(&mut cursor) {
            budget.ast_nodes += 1;
            if budget.ast_nodes > MAX_AST_NODES || (arg.kind() != "comment" && !primitive(arg)) {
                return None;
            }
        }
        Some((
            spelling,
            Candidate {
                declaration: name.id(),
                formal: formal.id(),
                call: call.id(),
                field,
                called: false,
                valid: true,
            },
        ))
    }

    fn data_callback(
        call: Node<'_>,
        field: Option<&[u16]>,
        source: &str,
        budget: &mut Budget,
    ) -> Option<()> {
        let args = call.child_by_field_name("arguments")?;
        if args.kind() != "arguments" {
            return None;
        }
        let callback = runtime_operand(only_branch_child(args, budget)?);
        if callback.kind() != "arrow_function" || keyword(callback, "async") {
            return None;
        }
        if let Some(params) = callback.child_by_field_name("parameters") {
            let mut cursor = params.walk();
            for param in params.named_children(&mut cursor) {
                budget.ast_nodes += 1;
                if budget.ast_nodes > MAX_AST_NODES
                    || !matches!(param.kind(), "comment" | "identifier")
                {
                    return None;
                }
            }
        }
        let result = runtime_operand(callback.child_by_field_name("body")?);
        if result.kind() != "object" {
            return (field.is_none() && primitive(result)).then_some(());
        }
        let mut found = field.is_none();
        let mut cursor = result.walk();
        for member in result.named_children(&mut cursor) {
            budget.ast_nodes += 1;
            if budget.ast_nodes > MAX_AST_NODES {
                return None;
            }
            if member.kind() == "comment" {
                continue;
            }
            if member.kind() != "pair" || !primitive(member.child_by_field_name("value")?) {
                return None;
            }
            let key = module_table_literal_key(member.child_by_field_name("key")?, source)?;
            if key.iter().copied().eq("__proto__".encode_utf16()) {
                return None;
            }
            found |= field == Some(key.as_slice());
        }
        found.then_some(())
    }

    let mut candidates = BTreeMap::new();
    let mut cursor = root.walk();
    for declaration in root.named_children(&mut cursor) {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        if let Some((name, proof)) = candidate(declaration, source, budget) {
            if candidates.len() >= MAX_SITES {
                return Err(limit());
            }
            candidates.insert(name, proof);
        }
    }
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    // Validate all candidates in the same bounded pass, including calls
    // before hoisted declarations, exports, writes and shorthand aliases.
    let mut cursor = root.walk();
    loop {
        budget.ast_nodes += 1;
        if budget.ast_nodes > MAX_AST_NODES {
            return Err(limit());
        }
        let node = cursor.node();
        if node.kind() == "with_statement" {
            return Ok(BTreeSet::new());
        }
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let name = node.utf8_text(source.as_bytes()).unwrap_or("");
            if name.contains('\\') || matches!(name, "eval" | "arguments") {
                return Ok(BTreeSet::new());
            }
            if let Some(proof) = candidates.get_mut(name)
                && proof.declaration != node.id()
            {
                proof.called = true;
                proof.valid &= private_function_call(node)
                    .and_then(|call| data_callback(call, proof.field.as_deref(), source, budget))
                    .is_some();
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(candidates
                    .into_values()
                    .filter(|proof| proof.called && proof.valid)
                    .flat_map(|proof| [proof.formal, proof.call])
                    .collect());
            }
        }
    }
}

fn direct_callee(mut node: Node<'_>, source: &str) -> bool {
    while let Some(p) = node.parent() {
        if p.kind() == "call_expression" {
            return p
                .child_by_field_name("function")
                .is_some_and(|f| f.id() == node.id());
        }
        if wrapper_operand(p).is_some_and(|operand| operand.id() == node.id())
            || ((is_require_resolve(p, source) || is_require_lookup_paths(p, source))
                && p.child_by_field_name("object")
                    .is_some_and(|object| object.id() == node.id()))
        {
            node = p;
        } else {
            return false;
        }
    }
    false
}

/// UMD packages commonly inspect `typeof require` before a literal load.
/// `typeof` returns only a type-name string; it cannot return, store or invoke
/// the loader. Recognize only that immediate observation through transparent
/// wrappers. In particular, do not unwrap sequences, assignments, conditionals,
/// property accesses or calls: their operands may escape the loader or perform
/// a load. The normal AST walk still visits every binding, mutation and load in
/// the enclosing expression, regardless of the guard's possible outcome.
fn loader_typeof_probe(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "unary_expression" {
            return keyword(parent, "typeof")
                && parent
                    .child_by_field_name("argument")
                    .is_some_and(|argument| argument.id() == node.id());
        }
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
        } else {
            return false;
        }
    }
    false
}

/// Enter with the inert eval reference or an already identified metadata
/// property. Only eval may take the additional step to a named property.
/// Inspect the operand position so a use as a callee or assignment target
/// fails. The ordinary scan visits the other operands independently.
fn passive_intrinsic_inspection(mut node: Node<'_>, source: &str, mut metadata: bool) -> bool {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        let field_is = |field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|child| child.id() == node.id())
        };
        if !metadata
            && matches!(parent.kind(), "member_expression" | "subscript_expression")
            && field_is("object")
            && !passive_method_optional(parent)
            && ["name", "length", "prototype"]
                .iter()
                .any(|property| named_member(parent, property, source))
        {
            metadata = true;
            node = parent;
            continue;
        }
        return match parent.kind() {
            "unary_expression" => {
                field_is("argument") && (keyword(parent, "typeof") || keyword(parent, "void"))
            }
            "binary_expression" => {
                (field_is("left") || field_is("right"))
                    && parent.child_by_field_name("operator").is_some_and(|op| {
                        matches!(op.kind(), "===" | "!==") || (metadata && op.kind() == "+")
                    })
            }
            "arguments" | "return_statement" | "template_substitution" => metadata,
            "variable_declarator" => metadata && field_is("value"),
            _ => false,
        };
    }
    false
}

/// Passive Function prototype methods are invocation/inspection helpers, not
/// the dynamic Function constructor. Small npm helpers export them directly.
/// This is a syntactic source-capture exception, not proof of an untouched
/// intrinsic or a grant of execution, module-loading or code-generation authority.
/// Every other subtree remains subject to the ordinary scanner.
#[derive(Default)]
struct PassiveFunctionMethods {
    allowed: BTreeSet<usize>,
    valid: bool,
}

impl PassiveFunctionMethods {
    fn discover(
        root: Node<'_>,
        source: &str,
        language: SourceLanguage,
        budget: &mut Budget,
    ) -> Result<Self> {
        let mut result = Self {
            valid: true,
            ..Self::default()
        };
        let mut aliases = BTreeMap::<&str, (usize, usize)>::new();
        let mut declarations = BTreeSet::new();
        let mut initializers = BTreeSet::new();
        let mut mutable_initializers = Vec::new();
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            if !loader_declaration(statement) {
                continue;
            }
            let mut children = statement.walk();
            for declaration in statement.named_children(&mut children) {
                if declaration.kind() != "variable_declarator" {
                    continue;
                }
                let (Some(name), Some(value)) = (
                    declaration.child_by_field_name("name"),
                    declaration.child_by_field_name("value"),
                ) else {
                    continue;
                };
                let value = runtime_operand(value);
                let alias = value.kind() == "identifier"
                    && value.utf8_text(source.as_bytes()).ok().is_some_and(|name| {
                        aliases
                            .get(name)
                            .is_some_and(|(_, end)| *end <= value.start_byte())
                    });
                if passive_method_source(value, source).is_none() && !alias {
                    continue;
                }
                if name.kind() != "identifier" {
                    result.valid = false;
                    continue;
                }
                let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling.contains('\\')
                    || matches!(spelling, "Function" | "eval" | "require" | "createRequire")
                    || aliases.contains_key(spelling)
                {
                    result.valid = false;
                    continue;
                }
                if aliases.len() >= MAX_SITES {
                    return Err(limit());
                }
                aliases.insert(spelling, (name.id(), declaration.end_byte()));
                declarations.insert(declaration.id());
                initializers.insert(value.id());
                if !keyword(statement, "const") {
                    mutable_initializers.push(declaration.end_byte());
                }
            }
        }
        // A hoisted callback must not read a var/let helper before its
        // initializer. Use the same prelude discipline as require aliases.
        let mut prelude_end = 0;
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            let admitted = match statement.kind() {
                "import_statement"
                | "comment"
                | "empty_statement"
                | "function_declaration"
                | "generator_function_declaration" => true,
                "expression_statement" => statement
                    .named_child(0)
                    .is_some_and(|expression| expression.kind() == "string"),
                _ if loader_declaration(statement) => {
                    let mut children = statement.walk();
                    statement.named_children(&mut children).all(|declaration| {
                        declaration.kind() == "comment" || declarations.contains(&declaration.id())
                    })
                }
                _ => false,
            };
            if !admitted {
                break;
            }
            prelude_end = statement.end_byte();
        }
        result.valid &= mutable_initializers.iter().all(|end| *end <= prelude_end);

        let mut cursor = root.walk();
        let mut type_context = vec![false];
        let mut before_source = 0;
        let mut external = [None; 2];
        loop {
            budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
            if budget.ast_nodes > MAX_AST_NODES {
                return Err(limit());
            }
            let node = cursor.node();
            let erased = language.is_typescript()
                && (*type_context.last().expect("root context") || erased_region(node));
            match node.kind() {
                "import_statement" | "export_statement" => {
                    before_source = node
                        .child_by_field_name("source")
                        .map_or(0, |s| external_names_before(s, source));
                }
                "import_specifier" | "export_specifier" => {
                    external = namespace_names(node, node.start_byte() < before_source);
                }
                _ => {}
            }
            if !erased
                && matches!(
                    node.kind(),
                    "identifier"
                        | "type_identifier"
                        | "shorthand_property_identifier"
                        | "shorthand_property_identifier_pattern"
                )
                && !external.contains(&Some(node.id()))
            {
                let spelling = node.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling.contains('\\') {
                    // Escaped bindings need decoded general scope analysis.
                    result.valid = false;
                } else if spelling == "Function" {
                    if let Some(method) = passive_method_for_constructor(node, source)
                        && (initializers.contains(&method.id())
                            || passive_method_use(method, source))
                    {
                        result.allowed.insert(node.id());
                    } else if passive_function_inspection(node, source) {
                        result.allowed.insert(node.id());
                    } else {
                        result.valid = false;
                    }
                } else if let Some((declaration, available_after)) = aliases.get(spelling)
                    && node.id() != *declaration
                    && !initializers.contains(&node.id())
                {
                    result.valid &=
                        node.start_byte() >= *available_after && passive_method_use(node, source);
                }
            }
            if !erased
                && matches!(node.kind(), "member_expression" | "subscript_expression")
                && node.child_by_field_name("object").is_some_and(|object| {
                    let object = runtime_operand(object);
                    object.kind() == "identifier"
                        && object.utf8_text(source.as_bytes()).is_ok_and(|name| {
                            matches!(name, "globalThis" | "global" | "window" | "self")
                        })
                })
                && named_member(node, "Function", source)
            {
                result.valid = false;
            }
            if cursor.goto_first_child() {
                type_context.push(erased);
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(result);
                }
                type_context.pop();
            }
        }
    }
}

fn passive_function_inspection(node: Node<'_>, source: &str) -> bool {
    // 1. `typeof Function` yields a primitive string without exposing or invoking Function.
    if loader_typeof_probe(node) {
        return true;
    }
    // 2. `expr instanceof Function` (RHS only) yields a boolean without invoking Function.
    let mut cur = node;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = cur.parent() else {
            break;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == cur.id()) {
            cur = parent;
            continue;
        }
        if parent.kind() == "binary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "instanceof")
            && parent
                .child_by_field_name("right")
                .is_some_and(|right| right.id() == cur.id())
        {
            return true;
        }
        if !passive_method_optional(parent)
            && parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == cur.id())
        {
            if named_member(parent, "name", source) || named_member(parent, "length", source) {
                return passive_intrinsic_inspection(parent, source, true);
            }
            if named_member(parent, "prototype", source) {
                return passive_prototype_observation(parent, source);
            }
        }
        break;
    }
    false
}

/// Function.prototype is the same ordinary callable exposed by
/// Object.getPrototypeOf(function() {}). It has no code-generation effect.
/// A comparator may take that value directly, including inside an assertion.
/// Follow its result to a discarded call or primitive observation. Never
/// propagate this exception to a method argument, a property of the result,
/// a local alias or the constructor. The graph still scans every callee,
/// argument and function body, and the engine checks the actual calls.
fn passive_prototype_observation(mut value: Node<'_>, source: &str) -> bool {
    let mut called = false;
    let mut needs_call = false;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = value.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == value.id()) {
            value = parent;
            continue;
        }
        let field_is = |field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|operand| operand.id() == value.id())
        };
        if needs_call {
            if parent.kind() != "call_expression"
                || !field_is("function")
                || passive_method_optional(parent)
                || !parent
                    .child_by_field_name("arguments")
                    .is_some_and(|args| args.kind() == "arguments")
            {
                return false;
            }
            needs_call = false;
            called = true;
            value = parent;
            continue;
        }
        if !called
            && field_is("object")
            && !passive_method_optional(parent)
            && named_member(parent, "isPrototypeOf", source)
        {
            needs_call = true;
            value = parent;
            continue;
        }
        if parent.kind() == "arguments" {
            let Some(call) = parent.parent() else {
                return false;
            };
            if call.kind() != "call_expression"
                || passive_method_optional(call)
                || !call.child_by_field_name("function").is_some_and(|callee| {
                    matches!(
                        runtime_operand(callee).kind(),
                        "identifier" | "member_expression" | "subscript_expression"
                    ) && !passive_method_optional(runtime_operand(callee))
                })
            {
                return false;
            }
            called = true;
            value = call;
            continue;
        }
        return match parent.kind() {
            "expression_statement" => called,
            "unary_expression" => field_is("argument") && keyword(parent, "typeof"),
            // Loose equality could run coercion hooks on the prototype.
            "binary_expression" => {
                (field_is("left") || field_is("right"))
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "===" | "!=="))
            }
            _ => false,
        };
    }
    false
}

fn passive_method_optional(node: Node<'_>) -> bool {
    let mut children = node.walk();
    node.children(&mut children)
        .any(|child| matches!(child.kind(), "optional_chain" | "?."))
}

fn passive_method_member(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    !passive_method_optional(node)
        && ["call", "apply", "bind", "toString"]
            .iter()
            .any(|name| named_member(node, name, source))
}

fn passive_method_source<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let method = runtime_operand(node);
    if !passive_method_member(method, source) {
        return None;
    }
    let prototype = runtime_operand(method.child_by_field_name("object")?);
    if !named_member(prototype, "prototype", source) || passive_method_optional(prototype) {
        return None;
    }
    let constructor = runtime_operand(prototype.child_by_field_name("object")?);
    (constructor.kind() == "identifier"
        && constructor.utf8_text(source.as_bytes()) == Ok("Function"))
    .then_some(constructor)
}

fn passive_method_for_constructor<'tree>(
    mut node: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let parent = node.parent()?;
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        if !parent
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == node.id())
        {
            return None;
        }
        if passive_method_source(parent, source).is_some() {
            return Some(parent);
        }
        if !named_member(parent, "prototype", source) {
            return None;
        }
        node = parent;
    }
    None
}

fn passive_method_use(mut node: Node<'_>, source: &str) -> bool {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        if passive_method_member(parent, source)
            && parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == node.id())
        {
            node = parent;
            continue;
        }
        if parent.kind() == "call_expression"
            && !passive_method_optional(parent)
            && parent
                .child_by_field_name("function")
                .is_some_and(|callee| callee.id() == node.id())
        {
            // Do not admit property/constructor extraction from a call result,
            // including a bind result. Call results otherwise remain ordinary
            // guest values; this is not a whole-language information-flow proof.
            let mut result = parent;
            for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
                let Some(use_site) = result.parent() else {
                    return true;
                };
                if wrapper_operand(use_site).is_some_and(|operand| operand.id() == result.id()) {
                    result = use_site;
                    continue;
                }
                if use_site.kind() == "call_expression"
                    && !passive_method_optional(use_site)
                    && use_site
                        .child_by_field_name("function")
                        .is_some_and(|callee| callee.id() == result.id())
                {
                    result = use_site;
                    continue;
                }
                return !matches!(
                    use_site.kind(),
                    "member_expression" | "subscript_expression" | "new_expression"
                );
            }
            return false;
        }
        if loader_typeof_probe(node) {
            return true;
        }
        // Polyfill packages export a native method or a local implementation.
        // Require the whole selection to be a discarded module.exports
        // assignment. It cannot establish a local alias or a new call target.
        let exported = if parent.kind() == "binary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "||")
            && parent
                .child_by_field_name("left")
                .is_some_and(|left| left.id() == node.id())
            && parent
                .child_by_field_name("right")
                .is_some_and(|right| runtime_operand(right).kind() == "identifier")
            && passive_method_source(node, source).is_some()
        {
            parent
        } else {
            node
        };
        return passive_terminal_export(exported, source);
    }
    false
}

fn passive_terminal_export(mut value: Node<'_>, source: &str) -> bool {
    // The assignment result itself cannot be extracted or invoked.
    let mut assigned = false;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = value.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == value.id()) {
            value = parent;
            continue;
        }
        if assigned {
            return parent.kind() == "expression_statement";
        }
        if parent.kind() != "assignment_expression"
            || !keyword(parent, "=")
            || !parent
                .child_by_field_name("right")
                .is_some_and(|right| right.id() == value.id())
            || !parent.child_by_field_name("left").is_some_and(|left| {
                named_member(left, "exports", source)
                    && !passive_method_optional(runtime_operand(left))
                    && runtime_operand(left)
                        .child_by_field_name("object")
                        .is_some_and(|object| {
                            let object = runtime_operand(object);
                            object.kind() == "identifier"
                                && object.utf8_text(source.as_bytes()) == Ok("module")
                        })
            })
        {
            return false;
        }
        assigned = true;
        value = parent;
    }
    false
}

/// CommonJS CLI modules commonly compare their require's entry-module object
/// with their own module. Permit only that immediate strict identity observation:
/// unlike loose equality it cannot invoke an object coercion hook that exposes
/// the entry module. Aliases must already have a proved CommonJS origin;
/// createRequire results keep their separate contract. All source branches and
/// loader mutations remain scanned normally.
fn commonjs_main_guard(mut node: Node<'_>, source: &str) -> bool {
    let mut main_found = false;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        if !main_found {
            if !named_member(parent, "main", source)
                || !parent
                    .child_by_field_name("object")
                    .is_some_and(|object| object.id() == node.id())
            {
                return false;
            }
            main_found = true;
            node = parent;
            continue;
        }
        if parent.kind() != "binary_expression"
            || !parent
                .child_by_field_name("operator")
                .is_some_and(|operator| matches!(operator.kind(), "===" | "!=="))
        {
            return false;
        }
        let (Some(left), Some(right)) = (
            parent.child_by_field_name("left"),
            parent.child_by_field_name("right"),
        ) else {
            return false;
        };
        let other = if left.id() == node.id() {
            right
        } else if right.id() == node.id() {
            left
        } else {
            return false;
        };
        let other = runtime_operand(other);
        return other.kind() == "identifier" && other.utf8_text(source.as_bytes()) == Ok("module");
    }
    false
}

fn named_member(node: Node<'_>, name: &str, source: &str) -> bool {
    let node = runtime_operand(node);
    match node.kind() {
        "member_expression" => node
            .child_by_field_name("property")
            .is_some_and(|property| property.utf8_text(source.as_bytes()) == Ok(name)),
        "subscript_expression" => node
            .child_by_field_name("index")
            .and_then(|index| literal(index, source))
            .is_some_and(|property| property == name),
        _ => false,
    }
}

fn commonjs_module_source(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    if node.kind() != "call_expression"
        || !node
            .child_by_field_name("function")
            .is_some_and(|function| {
                let function = runtime_operand(function);
                function.kind() == "identifier"
                    && function.utf8_text(source.as_bytes()) == Ok("require")
            })
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    let mut arguments = arguments
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    arguments
        .next()
        .and_then(|node| literal(node, source))
        .is_some_and(|name| matches!(name.as_str(), "module" | "node:module"))
        && arguments.next().is_none()
}

/// A sloppy CommonJS wrapper maps arguments[1] to require and arguments[3] to
/// __filename. Arrow functions inherit that object, while ordinary functions
/// own theirs. Computed method names still execute in the enclosing scope.
/// Do not allow the wrapper object to escape this immutable-origin proof.
fn commonjs_wrapper_arguments(mut node: Node<'_>) -> bool {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return true;
        };
        let method_name = parent.kind() == "method_definition"
            && parent
                .child_by_field_name("name")
                .is_some_and(|name| name.id() == node.id());
        if !method_name
            && matches!(
                parent.kind(),
                "function_declaration"
                    | "function_expression"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "method_definition"
            )
        {
            return false;
        }
        node = parent;
    }
    // An unproved deeply nested reference cannot establish a separate owner.
    true
}

/// The CommonJS filename is a string, so ordinary reads may escape safely.
/// Any binding or write (including one in an unrelated nested scope) prevents
/// this deliberately narrow proof. Dynamic scopes and escaped identifiers
/// are rejected independently by the main scanner.
fn immutable_filename_use(mut node: Node<'_>) -> bool {
    let origin = node;
    if node.kind() == "shorthand_property_identifier_pattern" {
        return false;
    }
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return true;
        };
        let contains = |field: &str| {
            parent.child_by_field_name(field).is_some_and(|value| {
                value.start_byte() <= origin.start_byte() && origin.end_byte() <= value.end_byte()
            })
        };
        if matches!(
            parent.kind(),
            "import_clause" | "import_specifier" | "namespace_import"
        ) || (parent.kind() == "variable_declarator" && contains("name"))
            || (matches!(
                parent.kind(),
                "function_declaration"
                    | "function_expression"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "arrow_function"
                    | "method_definition"
            ) && (contains("name") || contains("parameters") || contains("parameter")))
            || (matches!(
                parent.kind(),
                "class_declaration" | "abstract_class_declaration" | "class"
            ) && contains("name"))
            || (parent.kind() == "catch_clause" && contains("parameter"))
            || (matches!(
                parent.kind(),
                "assignment_expression"
                    | "augmented_assignment_expression"
                    | "assignment_pattern"
                    | "object_assignment_pattern"
                    | "for_in_statement"
            ) && contains("left"))
            || parent.kind() == "update_expression"
            || (parent.kind() == "unary_expression" && keyword(parent, "delete"))
        {
            return false;
        }
        node = parent;
    }
    false
}

/// import.meta is mutable. Discarding it, inspecting its type or reading
/// its origin strings cannot transfer the object to another expression.
/// Letting it escape or assigning any of those members could make a later
/// factory call's base depend on runtime state.
fn immutable_import_meta_use(mut node: Node<'_>, source: &str) -> bool {
    let mut member_found = false;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        // Check the direct consumer. In `void f(import.meta)` the call can
        // retain the object even though the result of the call is discarded.
        if parent.kind() == "expression_statement"
            || (parent.kind() == "unary_expression"
                && (keyword(parent, "typeof") || keyword(parent, "void")))
        {
            return true;
        }
        if !parent
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == node.id())
            || !["url", "filename", "dirname"]
                .iter()
                .any(|name| named_member(parent, name, source))
        {
            return false;
        }
        node = parent;
        member_found = true;
        break;
    }
    if !member_found {
        return false;
    }
    let origin = node;
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return true;
        };
        if matches!(
            parent.kind(),
            "assignment_expression" | "augmented_assignment_expression" | "for_in_statement"
        ) && parent.child_by_field_name("left").is_some_and(|left| {
            left.start_byte() <= origin.start_byte() && origin.end_byte() <= left.end_byte()
        }) {
            return false;
        }
        if parent.kind() == "update_expression"
            || (parent.kind() == "unary_expression" && keyword(parent, "delete"))
        {
            return false;
        }
        node = parent;
    }
    false
}

fn is_import_meta_resolve(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    named_member(node, "resolve", source)
        && node.child_by_field_name("object").is_some_and(|object| {
            let object = runtime_operand(object);
            object.kind() == "meta_property" && keyword(object, "import")
        })
}

fn direct_import_meta_resolve_use(mut node: Node<'_>, source: &str) -> bool {
    for _ in 0..MAX_STRING_EXPRESSION_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            node = parent;
            continue;
        }
        return is_import_meta_resolve(parent, source)
            && (direct_callee(parent, source) || loader_typeof_probe(parent));
    }
    false
}

/// Recognize the actual CommonJS resolve member, not aliases, call/apply,
/// user-provided loaders, or arbitrary computed property expressions. Reuse
/// CommonJS conditions while preserving a separate resolution-only route.
/// Target bytes and filesystem observations are retained without treating an
/// asset's contents as executable source or granting a subsequent require.
fn is_require_lookup_paths(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    named_member(node, "paths", source)
        && node
            .child_by_field_name("object")
            .is_some_and(|object| is_require_resolve(object, source))
}

fn is_require_resolve(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    if !matches!(node.kind(), "member_expression" | "subscript_expression") {
        return false;
    }
    if !node.child_by_field_name("object").is_some_and(|object| {
        let object = runtime_operand(object);
        object.kind() == "identifier" && object.utf8_text(source.as_bytes()) == Ok("require")
    }) {
        return false;
    }
    match node.kind() {
        "member_expression" => node
            .child_by_field_name("property")
            .is_some_and(|property| property.utf8_text(source.as_bytes()) == Ok("resolve")),
        "subscript_expression" => {
            node.child_by_field_name("index")
                .and_then(|index| literal(runtime_operand(index), source))
                .as_deref()
                == Some("resolve")
        }
        _ => false,
    }
}

fn commonjs_module_member(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    matches!(node.kind(), "member_expression" | "subscript_expression")
        && node.child_by_field_name("object").is_some_and(|object| {
            let object = runtime_operand(object);
            object.kind() == "identifier" && object.utf8_text(source.as_bytes()) == Ok("module")
        })
}

fn is_require(node: Node<'_>, source: &str) -> bool {
    let node = runtime_operand(node);
    (node.kind() == "identifier" && node.utf8_text(source.as_bytes()) == Ok("require"))
        || (commonjs_module_member(node, source) && named_member(node, "require", source))
}

/// Evaluate only exact strings, without executing code, coercing a value or
/// consulting bindings. Every accepted operand is a string, so concatenation
/// and untagged template substitution cannot invoke user-defined behavior.
/// Keep UTF-16 until the complete value is assembled: surrogate halves may
/// join across operands, while a final lone surrogate is not a host path.
fn literal(node: Node<'_>, source: &str) -> Option<String> {
    let mut units = Vec::new();
    let mut budget = StringExpressionBudget::default();
    append_exact_string(node, source, &mut units, &mut budget, 0)?;
    let value = String::from_utf16(&units).ok()?;
    (value.len() <= super::MAX_PATH).then_some(value)
}

/// Enumerate only a bounded set of literal request results. Conditions are
/// never evaluated. Logical operators may select results using only the
/// truthiness/nullishness of proved primitive strings; an unproved value that
/// could contribute a result invalidates the entire set. The ordinary AST walk
/// still examines all operands for nested loads, loader mutations and dynamic
/// code, including an operand whose result is provably short-circuited.
/// Keep `literal` narrower: loader/factory identity must remain an exact
/// spelling, not a conditional expression with executable tests.
fn request_literals(
    node: Node<'_>,
    source: &str,
    bindings: &ConstStringBindings<'_>,
) -> Option<Vec<String>> {
    // Preserve the existing single-buffer path for ordinary package imports.
    if let Some(value) = literal(node, source) {
        return Some(vec![value]);
    }
    let mut budget = FiniteStringBudget::default();
    finite_strings(node, source, bindings, &mut budget, 0, None)?
        .into_iter()
        .map(|units| {
            let value = String::from_utf16(&units).ok()?;
            (value.len() <= super::MAX_PATH).then_some(value)
        })
        .collect()
}

struct FiniteStringBudget {
    expression: StringExpressionBudget,
    // Bound intermediate Cartesian-product copying independently of source
    // size and final unique values (many concatenations can deduplicate).
    copied_units: usize,
}

impl Default for FiniteStringBudget {
    fn default() -> Self {
        Self {
            expression: StringExpressionBudget::default(),
            copied_units: MAX_STRING_EXPRESSION_BYTES,
        }
    }
}

type StringAlternatives = BTreeSet<Vec<u16>>;

fn concatenate_strings(
    left: StringAlternatives,
    right: StringAlternatives,
    budget: &mut FiniteStringBudget,
) -> Option<StringAlternatives> {
    let mut result = BTreeSet::new();
    for prefix in &left {
        for suffix in &right {
            let size = prefix.len().checked_add(suffix.len())?;
            if size > super::MAX_PATH {
                return None;
            }
            budget.copied_units = budget.copied_units.checked_sub(size)?;
            let mut value = Vec::with_capacity(size);
            value.extend_from_slice(prefix);
            value.extend_from_slice(suffix);
            result.insert(value);
            if result.len() > MAX_STRING_ALTERNATIVES {
                return None;
            }
        }
    }
    Some(result)
}

/// Follow an eager read back to the block or program where its value was
/// initialized. A closure or class field can run before a textually earlier
/// assignment. Unknown ancestors cannot establish this execution order.
fn eager_string_read(
    mut node: Node<'_>,
    scope: usize,
    budget: &mut FiniteStringBudget,
) -> Option<()> {
    loop {
        budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
        node = node.parent()?;
        if node.id() == scope {
            return Some(());
        }
        match node.kind() {
            "expression_statement"
            | "await_expression"
            | "return_statement"
            | "lexical_declaration"
            | "variable_declaration"
            | "variable_declarator"
            | "export_statement"
            | "call_expression"
            | "arguments"
            | "assignment_expression"
            | "binary_expression"
            | "ternary_expression"
            | "parenthesized_expression"
            | "template_substitution"
            | "template_string"
            | "member_expression"
            | "subscript_expression"
            | "array"
            | "object"
            | "pair"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion" => {}
            _ => return None,
        }
    }
}

fn finite_strings(
    node: Node<'_>,
    source: &str,
    bindings: &ConstStringBindings<'_>,
    budget: &mut FiniteStringBudget,
    depth: usize,
    dirname_prefix: Option<usize>,
) -> Option<StringAlternatives> {
    if depth > MAX_STRING_EXPRESSION_DEPTH {
        return None;
    }
    budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
    if dirname_prefix == Some(node.id()) {
        // The caller records a separate dirname route; enumerate only the
        // suffix and never embed the producer's absolute directory.
        return Some(BTreeSet::from([Vec::new()]));
    }
    match node.kind() {
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "type_assertion" => finite_strings(
            wrapper_operand(node)?,
            source,
            bindings,
            budget,
            depth + 1,
            dirname_prefix,
        ),
        "identifier" => {
            let value = bindings
                .values
                .get(node.utf8_text(source.as_bytes()).ok()?)?;
            if node.start_byte() < value.available_after || node.end_byte() > value.scope_end {
                return None;
            }
            if let Some(scope) = value.eager_scope {
                eager_string_read(node, scope, budget)?;
            }
            let mut alternatives = BTreeSet::new();
            for units in &value.alternatives {
                budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
                budget.copied_units = budget.copied_units.checked_sub(units.len())?;
                alternatives.insert(units.clone());
            }
            Some(alternatives)
        }
        "member_expression" | "subscript_expression" => {
            let object = runtime_operand(node.child_by_field_name("object")?);
            if object.kind() != "identifier" {
                return None;
            }
            let table = bindings
                .tables
                .get(object.utf8_text(source.as_bytes()).ok()?)?;
            if node.start_byte() < table.available_after {
                return None;
            }
            let keys = module_table_keys(node, source, bindings, budget, depth)?;
            let mut alternatives = BTreeSet::new();
            for key in keys {
                for units in table.properties.get(&key)? {
                    budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
                    budget.copied_units = budget.copied_units.checked_sub(units.len())?;
                    alternatives.insert(units.clone());
                    if alternatives.len() > MAX_STRING_ALTERNATIVES {
                        return None;
                    }
                }
            }
            Some(alternatives)
        }
        "ternary_expression" => {
            let mut values = finite_strings(
                node.child_by_field_name("consequence")?,
                source,
                bindings,
                budget,
                depth + 1,
                dirname_prefix,
            )?;
            let alternative = finite_strings(
                node.child_by_field_name("alternative")?,
                source,
                bindings,
                budget,
                depth + 1,
                dirname_prefix,
            )?;
            values.extend(alternative);
            (values.len() <= MAX_STRING_ALTERNATIVES).then_some(values)
        }
        "binary_expression"
            if dirname_prefix.is_none()
                && node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| matches!(operator.kind(), "||" | "&&" | "??")) =>
        {
            // The relocatable dirname prefix is represented by an empty
            // suffix, not an actual empty runtime string. Never use that
            // representation for truthiness or nullishness decisions.
            let operator = node.child_by_field_name("operator")?.kind();
            let mut left = finite_strings(
                node.child_by_field_name("left")?,
                source,
                bindings,
                budget,
                depth + 1,
                None,
            )?;
            let evaluate_right = match operator {
                "||" => left.iter().any(Vec::is_empty),
                "&&" => left.iter().any(|value| !value.is_empty()),
                // A proved string, including the empty string, is never nullish.
                "??" => false,
                _ => return None,
            };
            if !evaluate_right {
                return Some(left);
            }
            // Retain exactly the left alternatives which short-circuit. Move
            // the existing strings rather than charging/copying them again.
            left.retain(|value| match operator {
                "||" => !value.is_empty(),
                "&&" => value.is_empty(),
                _ => false,
            });
            let right = finite_strings(
                node.child_by_field_name("right")?,
                source,
                bindings,
                budget,
                depth + 1,
                None,
            )?;
            left.extend(right);
            (left.len() <= MAX_STRING_ALTERNATIVES).then_some(left)
        }
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "+") =>
        {
            let left = finite_strings(
                node.child_by_field_name("left")?,
                source,
                bindings,
                budget,
                depth + 1,
                dirname_prefix,
            )?;
            let right = finite_strings(
                node.child_by_field_name("right")?,
                source,
                bindings,
                budget,
                depth + 1,
                dirname_prefix,
            )?;
            concatenate_strings(left, right, budget)
        }
        "string" => {
            let spelling = source.get(node.byte_range())?;
            let quote = spelling.chars().next()?;
            if !matches!(quote, '\'' | '"') || !spelling.ends_with(quote) || spelling.len() < 2 {
                return None;
            }
            let mut units = Vec::new();
            append_string_segment(
                &spelling[1..spelling.len() - 1],
                false,
                &mut units,
                &mut budget.expression,
            )?;
            Some(BTreeSet::from([units]))
        }
        "template_string" => {
            let spelling = source.get(node.byte_range())?;
            if !spelling.starts_with('`') || !spelling.ends_with('`') || spelling.len() < 2 {
                return None;
            }
            let mut values = BTreeSet::from([Vec::new()]);
            let mut start = node.start_byte() + 1;
            let mut cursor = node.walk();
            for part in node.named_children(&mut cursor) {
                budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
                match part.kind() {
                    "string_fragment" | "escape_sequence" => {}
                    "template_substitution" => {
                        values = concatenate_segment(
                            values,
                            source.get(start..part.start_byte())?,
                            budget,
                        )?;
                        let mut children = part.walk();
                        let mut expression = None;
                        for child in part.named_children(&mut children) {
                            budget.expression.nodes = budget.expression.nodes.checked_sub(1)?;
                            if child.kind() != "comment" && expression.replace(child).is_some() {
                                return None;
                            }
                        }
                        let choices = finite_strings(
                            expression?,
                            source,
                            bindings,
                            budget,
                            depth + 1,
                            dirname_prefix,
                        )?;
                        values = concatenate_strings(values, choices, budget)?;
                        start = part.end_byte();
                    }
                    _ => return None,
                }
            }
            concatenate_segment(values, source.get(start..node.end_byte() - 1)?, budget)
        }
        _ => None,
    }
}

fn concatenate_segment(
    values: StringAlternatives,
    text: &str,
    budget: &mut FiniteStringBudget,
) -> Option<StringAlternatives> {
    let mut units = Vec::new();
    append_string_segment(text, true, &mut units, &mut budget.expression)?;
    concatenate_strings(values, BTreeSet::from([units]), budget)
}

struct StringExpressionBudget {
    nodes: usize,
    bytes: usize,
}

impl Default for StringExpressionBudget {
    fn default() -> Self {
        Self {
            nodes: MAX_STRING_EXPRESSION_NODES,
            bytes: MAX_STRING_EXPRESSION_BYTES,
        }
    }
}

fn append_exact_string(
    node: Node<'_>,
    source: &str,
    units: &mut Vec<u16>,
    budget: &mut StringExpressionBudget,
    depth: usize,
) -> Option<()> {
    if depth > MAX_STRING_EXPRESSION_DEPTH {
        return None;
    }
    budget.nodes = budget.nodes.checked_sub(1)?;
    match node.kind() {
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "type_assertion" => {
            append_exact_string(wrapper_operand(node)?, source, units, budget, depth + 1)
        }
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+") =>
        {
            append_exact_string(
                node.child_by_field_name("left")?,
                source,
                units,
                budget,
                depth + 1,
            )?;
            append_exact_string(
                node.child_by_field_name("right")?,
                source,
                units,
                budget,
                depth + 1,
            )
        }
        "string" => {
            let spelling = source.get(node.byte_range())?;
            let quote = spelling.chars().next()?;
            if !matches!(quote, '\'' | '"') || !spelling.ends_with(quote) || spelling.len() < 2 {
                return None;
            }
            append_string_segment(&spelling[1..spelling.len() - 1], false, units, budget)
        }
        "template_string" => {
            let spelling = source.get(node.byte_range())?;
            if !spelling.starts_with('`') || !spelling.ends_with('`') || spelling.len() < 2 {
                return None;
            }
            let mut start = node.start_byte() + 1;
            let mut cursor = node.walk();
            for part in node.named_children(&mut cursor) {
                budget.nodes = budget.nodes.checked_sub(1)?;
                match part.kind() {
                    "string_fragment" | "escape_sequence" => {}
                    "template_substitution" => {
                        append_string_segment(
                            source.get(start..part.start_byte())?,
                            true,
                            units,
                            budget,
                        )?;
                        let mut children = part.walk();
                        let mut expression = None;
                        for child in part.named_children(&mut children) {
                            budget.nodes = budget.nodes.checked_sub(1)?;
                            if child.kind() != "comment" && expression.replace(child).is_some() {
                                return None;
                            }
                        }
                        append_exact_string(expression?, source, units, budget, depth + 1)?;
                        start = part.end_byte();
                    }
                    _ => return None,
                }
            }
            append_string_segment(source.get(start..node.end_byte() - 1)?, true, units, budget)
        }
        _ => None,
    }
}

// A small decoder fixture used below; production assembles all expression
// fragments before requiring a valid Unicode path.
#[cfg(test)]
fn decode_literal(text: &str) -> Option<String> {
    let quote = text.chars().next()?;
    if !matches!(quote, '\'' | '"' | '`') || !text.ends_with(quote) || text.len() < 2 {
        return None;
    }
    let mut units = Vec::new();
    append_string_segment(
        &text[1..text.len() - 1],
        quote == '`',
        &mut units,
        &mut StringExpressionBudget::default(),
    )?;
    let value = String::from_utf16(&units).ok()?;
    (value.len() <= super::MAX_PATH).then_some(value)
}

/// Decode a cooked string/template fragment with bounded work and storage.
/// Template CR and CRLF normalize to LF; escape-produced CR does not. Legacy
/// octal remains opaque. Code-point escapes may contain leading zeroes and
/// surrogate code units, as JavaScript permits.
fn append_string_segment(
    text: &str,
    template: bool,
    units: &mut Vec<u16>,
    budget: &mut StringExpressionBudget,
) -> Option<()> {
    budget.bytes = budget.bytes.checked_sub(text.len())?;
    super::super::string_literals::append_cooked_segment(text, template, units, super::MAX_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    #[test]
    fn directory_entry_launch_corpus_matches_selected_sources_and_replays() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../fixtures/compatibility/projects/directory-entry.corpus.json"
        ))
        .unwrap();
        for case in cases["cases"].as_array().unwrap() {
            let winner = match case["id"].as_str().unwrap() {
                "directory-root-commonjs-main" => "src/start.cjs",
                "directory-esm-package-scope" => "packages/app/src/start.js",
                "directory-package-main-index" => "app/lib/index.js",
                "directory-implicit-index" => "app/index.js",
                "directory-dotted-main" => "app/dist/worker.v2.js",
                id => panic!("missing directory entry expectation for {id}"),
            };
            let root = tempfile::tempdir().unwrap();
            for (path, source) in case["files"].as_object().unwrap() {
                put(root.path(), path, source.as_str().unwrap());
            }
            let operand = case["entry"].as_str().unwrap();
            let graph = capture(root.path(), operand, GraphOptions::default()).unwrap();
            assert_eq!(graph.report().entrypoint, operand);
            assert_eq!(graph.admitted_entrypoint(), winner);
            assert_eq!(graph.report().resolved_entrypoint.path, winner);
            assert!(graph.report().fully_resolved, "{}", case["id"]);
            let capsule = capsule::encode(&graph).unwrap();
            drop(root);
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), graph.report());
            assert_eq!(replay.admitted_entrypoint(), winner);
        }
    }

    #[test]
    fn directory_entry_pins_main_and_negative_sibling_probes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app/package.json",
            r#"{"main":"./dist/entry"}"#,
        );
        put(root.path(), "app/dist/entry/index.js", "module.exports=42;");
        put(root.path(), "app/index.js", "module.exports=0;");
        let capture_app = || capture(root.path(), "app", GraphOptions::default()).unwrap();
        let original = capture_app();
        let capsule = capsule::encode(&original).unwrap();
        assert_eq!(original.admitted_entrypoint(), "app/dist/entry/index.js");
        assert!(
            original
                .report()
                .probes
                .iter()
                .any(|probe| probe.path == "app.js"
                    && probe.kind == super::super::ProbeKind::Missing)
        );
        assert!(
            original
                .report()
                .probes
                .iter()
                .any(|probe| probe.path == "app/dist/entry.js"
                    && probe.kind == super::super::ProbeKind::Missing)
        );

        put(root.path(), "app/dist/entry.js", "module.exports=1;");
        let earlier_main = capture_app();
        assert_eq!(earlier_main.admitted_entrypoint(), "app/dist/entry.js");
        put(root.path(), "app/package.json", r#"{"main":"./index.js"}"#);
        let changed_main = capture_app();
        assert_eq!(changed_main.admitted_entrypoint(), "app/index.js");
        put(root.path(), "app.js", "module.exports=2;");
        let sibling = capture_app();
        assert_eq!(sibling.admitted_entrypoint(), "app.js");
        assert!(
            !sibling
                .report()
                .probes
                .iter()
                .any(|probe| probe.path == "app/package.json")
        );
        for changed in [earlier_main, changed_main, sibling] {
            assert_ne!(original.report().input_hash, changed.report().input_hash);
        }
        let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replay.report(), original.report());
        assert_eq!(replay.admitted_entrypoint(), "app/dist/entry/index.js");
    }

    #[test]
    fn directory_entry_rejects_unsafe_operands_main_and_manifest_links() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "outside.cjs", "module.exports=1;");
        put(root.path(), "app/index.js", "module.exports=2;");
        for operand in [
            "",
            "./",
            "app/",
            "./app",
            "../app",
            "app/../app",
            ".git",
            "app/.franken-node",
        ] {
            assert_eq!(
                capture(root.path(), operand, GraphOptions::default())
                    .err()
                    .unwrap()
                    .code,
                "ERR_INVALID_MODULE_SPECIFIER",
                "{operand:?}",
            );
        }
        for main in [
            "../outside.cjs",
            ".",
            "./",
            "dist/../index.js",
            "/outside.cjs",
        ] {
            put(
                root.path(),
                "app/package.json",
                &serde_json::json!({"main":main}).to_string(),
            );
            assert!(
                capture(root.path(), "app", GraphOptions::default()).is_err(),
                "{main}"
            );
        }
        put(root.path(), "app/package.json", r#"{"main":"./entry.cjs"}"#);
        symlink("../outside.cjs", root.path().join("app/entry.cjs")).unwrap();
        let contained = || GraphOptions {
            symlink_policy: SymlinkPolicy::Contained,
            ..Default::default()
        };
        // The target is too large for source capture. Its type alone lets
        // selection reject the package escape before reading any payload.
        let outside = std::fs::OpenOptions::new()
            .write(true)
            .open(root.path().join("outside.cjs"))
            .unwrap();
        outside.set_len(super::super::MAX_FILE as u64 + 1).unwrap();
        assert_eq!(
            capture(root.path(), "app", contained()).err().unwrap().code,
            "ERR_MODULE_OUTSIDE_PROJECT"
        );
        drop(outside);
        put(root.path(), "outside.cjs", "module.exports=1;");
        std::fs::rename(
            root.path().join("app/package.json"),
            root.path().join("manifest.json"),
        )
        .unwrap();
        symlink("../manifest.json", root.path().join("app/package.json")).unwrap();
        assert_eq!(
            capture(root.path(), "app", contained()).err().unwrap().code,
            "ERR_INVALID_PACKAGE_CONFIG"
        );

        // Existing file aliases retain their signed logical entrypoint.
        symlink("outside.cjs", root.path().join("file.cjs")).unwrap();
        let file = capture(root.path(), "file.cjs", contained()).unwrap();
        assert_eq!(file.admitted_entrypoint(), "file.cjs");
        assert_eq!(file.report().resolved_entrypoint.path, "outside.cjs");
    }

    fn graph(root: &Path) -> CapturedModuleGraph {
        capture(root, "app.mjs", GraphOptions::default()).unwrap()
    }
    fn paths(g: &CapturedModuleGraph) -> Vec<&str> {
        g.report
            .modules
            .iter()
            .map(|n| n.id.path.as_str())
            .collect()
    }

    #[test]
    fn nested_require_resolve_captures_file_closure_with_separate_metadata_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "const target='dual'; require(require.resolve(target)); require(require.resolve('./data.json')); require.resolve('./metadata-only.cjs');",
        );
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./import.mjs","require":"./require.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/require.cjs",
            "module.exports=require('./child.cjs');",
        );
        put(
            root.path(),
            "node_modules/dual/child.cjs",
            "module.exports=42;",
        );
        put(
            root.path(),
            "node_modules/dual/import.mjs",
            "export default 99;",
        );
        put(root.path(), "data.json", r#"{"answer":42}"#);
        put(
            root.path(),
            "metadata-only.cjs",
            "require('./uncaptured.cjs');",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report.fully_resolved, "{:?}", captured.report);
        assert_eq!(
            paths(&captured),
            vec![
                "app.cjs",
                "data.json",
                "node_modules/dual/child.cjs",
                "node_modules/dual/require.cjs",
            ]
        );
        let derived: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| edge.resolved_filename_request.is_some())
            .collect();
        assert_eq!(derived.len(), 2);
        for edge in derived {
            let target = edge.target.as_ref().unwrap();
            assert_eq!(edge.specifier, Some(format!("./{}", target.path)));
            assert!(edge.mappings.is_empty());
            assert!(edge.commonjs_search.is_none());
            assert!(!edge.dirname_request && !edge.normalized_dirname_request);
            assert!(captured.report.edges.iter().any(|inner| {
                inner.importer == edge.importer
                    && inner.kind == LoadKind::RequireResolve
                    && Some(&inner.site) == edge.resolved_filename_request.as_ref()
                    && inner.target == edge.target
                    && inner.site.start_byte > edge.site.start_byte
                    && inner.site.end_byte < edge.site.end_byte
            }));
        }
        assert!(
            captured
                .report
                .resolution_targets
                .iter()
                .any(|target| target.id.path == "metadata-only.cjs")
        );
        assert!(
            !captured
                .report
                .probes
                .iter()
                .any(|probe| probe.path == "uncaptured.cjs")
        );
        let encoded = capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "node_modules/dual/require.cjs",
            "require('./replacement.cjs');",
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(
            serde_json::to_value(replayed.report()).unwrap(),
            serde_json::to_value(captured.report()).unwrap()
        );
    }

    #[test]
    fn nested_require_resolve_explicit_paths_load_only_the_first_success() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "nested/app.cjs",
            "require(require.resolve('./value.cjs',{paths:['missing','first','second']}));",
        );
        put(
            root.path(),
            "first/value.cjs",
            "module.exports=require('./child.cjs');",
        );
        put(root.path(), "first/child.cjs", "module.exports=42;");
        put(
            root.path(),
            "second/value.cjs",
            "require('./not-a-dependency.cjs');",
        );
        let captured = capture(root.path(), "nested/app.cjs", GraphOptions::default()).unwrap();
        let outer = captured
            .report
            .edges
            .iter()
            .find(|edge| edge.resolved_filename_request.is_some())
            .unwrap();
        assert_eq!(outer.state, EdgeState::Resolved);
        assert_eq!(outer.specifier.as_deref(), Some("./first/value.cjs"));
        assert_eq!(
            paths(&captured),
            vec!["first/child.cjs", "first/value.cjs", "nested/app.cjs"]
        );
        let metadata: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| edge.kind == LoadKind::RequireResolve)
            .collect();
        assert_eq!(metadata.len(), 3);
        assert_eq!(metadata[0].state, EdgeState::Unresolved);
        assert_eq!(metadata[1].target, outer.target);
        assert_eq!(
            metadata[2].target.as_ref().unwrap().path,
            "second/value.cjs"
        );
        assert!(
            !captured
                .report
                .probes
                .iter()
                .any(|probe| probe.path.ends_with("not-a-dependency.cjs"))
        );
    }

    #[test]
    fn nested_require_resolve_proved_aliases_preserve_the_metadata_call_site() {
        for (entry, source) in [
            (
                "app.cjs",
                "const lookup=require.resolve; require(lookup('./dep.cjs'));",
            ),
            (
                "app.cjs",
                "const load=require; load(load.resolve('./dep.cjs'));",
            ),
            (
                "app.mjs",
                "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); load(load.resolve('./dep.cjs'));",
            ),
            (
                "app.ts",
                "const name: string='./dep.cjs'; require((require.resolve(name) as string));",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entry, source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(
                captured.report.diagnostics.is_empty(),
                "{source}: {:?}",
                captured.report
            );
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            assert_eq!(
                outer.state,
                EdgeState::Resolved,
                "{source}: {:?}",
                captured.report
            );
            assert_eq!(outer.target.as_ref().unwrap().path, "dep.cjs");
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .any(|inner| inner.kind == LoadKind::RequireResolve
                        && Some(&inner.site) == outer.resolved_filename_request.as_ref()
                        && inner.target == outer.target)
            );
        }
    }

    #[test]
    fn nested_require_resolve_module_paths_preserve_metadata_origins() {
        for (entry, source, target, normalized) in [
            (
                "nested/app.cjs",
                "require(require.resolve(__dirname + '/lib/entry.cjs'));",
                "nested/lib/entry.cjs",
                false,
            ),
            (
                "nested/app.cjs",
                "const suffix='/lib/entry.cjs'; const lookup=require.resolve; require(lookup(`${__dirname}${suffix}`));",
                "nested/lib/entry.cjs",
                false,
            ),
            (
                "nested/app.cjs",
                "const path=require('node:path'); require(require.resolve(path.join(__dirname,'lib','.','entry.cjs')));",
                "nested/lib/entry.cjs",
                true,
            ),
            (
                "nested/app.cjs",
                "const {resolve:locate}=require('node:path'); require(require.resolve(locate(__dirname,'..','root.cjs')));",
                "root.cjs",
                true,
            ),
            (
                "nested/app.cjs",
                "require(require.resolve(require('node:path').join(__dirname,'lib','entry.cjs')));",
                "nested/lib/entry.cjs",
                true,
            ),
            (
                "nested/app.mjs",
                "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); load(load.resolve(import.meta.dirname + '/lib/entry.cjs'));",
                "nested/lib/entry.cjs",
                false,
            ),
            (
                "nested/app.mjs",
                "import {join} from 'node:path'; import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); load(load.resolve(join(import.meta.dirname,'lib','entry.cjs')));",
                "nested/lib/entry.cjs",
                true,
            ),
            (
                "nested/app.cts",
                "const suffix:string='entry.cjs'; const path=require('node:path'); require((require.resolve(path.join(__dirname,'lib',suffix)) as string));",
                "nested/lib/entry.cjs",
                true,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entry, source);
            put(
                root.path(),
                "nested/lib/entry.cjs",
                "module.exports=require('./child.cjs');",
            );
            put(root.path(), "nested/lib/child.cjs", "module.exports=42;");
            put(
                root.path(),
                "root.cjs",
                "module.exports=require('./nested/lib/child.cjs');",
            );
            let captured = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(
                captured.report.diagnostics.is_empty(),
                "{source}: {:?}",
                captured.report
            );
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            assert_eq!(
                outer.state,
                EdgeState::Resolved,
                "{source}: {:?}",
                captured.report
            );
            assert_eq!(outer.specifier, Some(format!("./{target}")));
            assert_eq!(outer.target.as_ref().unwrap().path, target);
            assert!(!outer.dirname_request && !outer.normalized_dirname_request);
            assert!(outer.commonjs_search.is_none() && outer.mappings.is_empty());
            let inner = captured
                .report
                .edges
                .iter()
                .find(|edge| {
                    edge.kind == LoadKind::RequireResolve
                        && Some(&edge.site) == outer.resolved_filename_request.as_ref()
                })
                .unwrap();
            assert_eq!(inner.target, outer.target);
            assert_eq!(inner.normalized_dirname_request, normalized);
            assert_eq!(inner.dirname_request, !normalized);
            assert_eq!(inner.importer, outer.importer);
            assert_eq!(inner.conditions, outer.conditions);
            assert!(paths(&captured).contains(&"nested/lib/child.cjs"));
            let encoded = capsule::encode(&captured).unwrap();
            put(root.path(), target, "require('./mutable-replacement.cjs');");
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(
                serde_json::to_value(replayed.report()).unwrap(),
                serde_json::to_value(captured.report()).unwrap()
            );
        }
    }

    #[test]
    fn nested_require_resolve_module_paths_refuse_unproved_or_rebased_origins() {
        for source in [
            "__dirname='/tmp'; require(require.resolve(__dirname + '/dep.cjs'));",
            "function f(__dirname){require(require.resolve(__dirname + '/dep.cjs'));}",
            "const path=require('node:path'); path.join=other; require(require.resolve(path.join(__dirname,'dep.cjs')));",
            "const path=require('node:path'); observe(path); require(require.resolve(path.join(__dirname,'dep.cjs')));",
            "const {join}=require('node:path'); observe(join); require(require.resolve(join(__dirname,'dep.cjs')));",
            "const path=require('node:path'); require(require.resolve(path.join(__dirname,unknown)));",
            "const path=require('node:path'); require(require.resolve(path.resolve(__dirname,'/tmp/dep.cjs')));",
            "require(require.resolve(__dirname + '/dep.cjs',{paths:['.']}));",
            "const path=require('node:path'); require(require.resolve(path.join(__dirname,'dep.cjs'),{paths:['.']}));",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report.fully_resolved, "{source}");
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .any(|edge| edge.kind == LoadKind::Require
                        && edge.state == EdgeState::NonLiteral),
                "unproved outer load lost its refusal: {source}"
            );
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .all(|edge| edge.resolved_filename_request.is_none()),
                "{source}"
            );
            assert_eq!(paths(&captured), ["app.cjs"], "{source}");
        }
        for operand in [
            "__dirname + '/missing.cjs'",
            "require('node:path').join(__dirname,'missing.cjs')",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                &format!("require(require.resolve({operand}));"),
            );
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            assert_eq!(outer.state, EdgeState::NonLiteral);
            assert!(outer.target.is_none() && outer.specifier.is_none());
            assert!(!outer.dirname_request && !outer.normalized_dirname_request);
            assert_eq!(
                outer.error.as_ref().unwrap().code,
                "ERR_MODULE_RESOLVED_FILENAME_REQUIRED"
            );
        }
    }

    #[test]
    fn nested_require_resolve_refuses_unproved_origins_and_nonfile_results() {
        for source in [
            "require(require.resolve(unknown));",
            "require(require.resolve(unknown,{paths:['.']}));",
            "require(require.resolve('./dep.cjs',{paths:unknown}));",
            "require(require.resolve('./dep.cjs',{get paths(){return ['.'];}}));",
            "require(require.resolve.call(require,'./dep.cjs'));",
            "const resolved=require.resolve('./dep.cjs'); let alias=resolved; require(alias);",
            "require.resolve=other; require(require.resolve('./dep.cjs'));",
            "const load=require; load.resolve=other; load(load.resolve('./dep.cjs'));",
            "const lookup=require.resolve; function shadow(lookup) {require(lookup('./dep.cjs'));}",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(
                !captured.report.fully_resolved,
                "unproved metadata origin: {source}"
            );
            assert!(
                !captured.report.diagnostics.is_empty()
                    || captured
                        .report
                        .edges
                        .iter()
                        .any(|edge| edge.state == EdgeState::NonLiteral),
                "unproved metadata origin lost its refusal: {source}"
            );
        }
        for request in ["./missing.cjs", "path", "node:fs"] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                &format!("require(require.resolve({request:?}));"),
            );
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            assert_eq!(outer.state, EdgeState::NonLiteral);
            assert!(outer.specifier.is_none() && outer.target.is_none());
            assert_eq!(
                outer.error.as_ref().unwrap().code,
                "ERR_MODULE_RESOLVED_FILENAME_REQUIRED"
            );
            assert_eq!(paths(&captured), vec!["app.cjs"]);
            let encoded = capsule::encode(&captured).unwrap();
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(
                serde_json::to_value(replayed.report()).unwrap(),
                serde_json::to_value(captured.report()).unwrap()
            );
        }
    }

    #[test]
    fn stored_require_resolve_filenames_capture_separate_declaration_authority() {
        let root = tempfile::tempdir().unwrap();
        let source = "const filename=require.resolve('dual'); const data=require.resolve('./data.json'); const ignored=require.resolve('./metadata-only.cjs'); require(filename); require(filename); require(data); require(require.resolve('./direct.cjs'));";
        put(root.path(), "app.cjs", source);
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./wrong.mjs","require":"./entry.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/entry.cjs",
            "const child=require.resolve('./child.cjs'); module.exports=require(child);",
        );
        put(
            root.path(),
            "node_modules/dual/child.cjs",
            "module.exports=42;",
        );
        put(
            root.path(),
            "node_modules/dual/wrong.mjs",
            "export default 0;",
        );
        put(root.path(), "data.json", r#"{"answer":42}"#);
        put(root.path(), "direct.cjs", "module.exports=43;");
        put(
            root.path(),
            "metadata-only.cjs",
            "require('./not-a-dependency.cjs');",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report.fully_resolved, "{:?}", captured.report);
        assert_eq!(
            paths(&captured),
            [
                "app.cjs",
                "data.json",
                "direct.cjs",
                "node_modules/dual/child.cjs",
                "node_modules/dual/entry.cjs",
            ]
        );
        let stored: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| edge.resolved_filename_binding.is_some())
            .collect();
        assert_eq!(stored.len(), 4);
        for outer in stored {
            let declaration = outer.resolved_filename_binding.as_ref().unwrap();
            let lookup = outer.resolved_filename_request.as_ref().unwrap();
            assert!(declaration.start_byte < lookup.start_byte);
            assert!(lookup.start_byte < lookup.end_byte);
            // A direct initializer ends at the declarator's final byte.
            assert_eq!(lookup.end_byte, declaration.end_byte);
            assert!(declaration.end_byte <= outer.site.start_byte);
            assert_eq!(
                outer.specifier,
                Some(format!("./{}", outer.target.as_ref().unwrap().path))
            );
            assert!(!outer.dirname_request && !outer.normalized_dirname_request);
            assert!(outer.commonjs_search.is_none() && outer.mappings.is_empty());
            assert!(captured.report.edges.iter().any(|inner| inner.kind
                == LoadKind::RequireResolve
                && inner.importer == outer.importer
                && inner.site == *lookup
                && inner.target == outer.target
                && inner.resolved_filename_request.is_none()
                && inner.resolved_filename_binding.is_none()));
        }
        let nested = captured
            .report
            .edges
            .iter()
            .find(|edge| {
                edge.resolved_filename_request.is_some() && edge.resolved_filename_binding.is_none()
            })
            .unwrap();
        let lookup = nested.resolved_filename_request.as_ref().unwrap();
        assert!(
            nested.site.start_byte < lookup.start_byte && lookup.end_byte < nested.site.end_byte
        );
        assert!(
            captured
                .report
                .resolution_targets
                .iter()
                .any(|target| target.id.path == "metadata-only.cjs")
        );
        assert!(
            !captured
                .report
                .probes
                .iter()
                .any(|probe| probe.path == "not-a-dependency.cjs")
        );
        let encoded = capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "node_modules/dual/entry.cjs",
            "require('./uncaptured-replacement.cjs');",
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(
            serde_json::to_value(replayed.report()).unwrap(),
            serde_json::to_value(captured.report()).unwrap()
        );
    }

    #[test]
    fn stored_require_resolve_filenames_preserve_metadata_recipes_and_const_scope() {
        for (entry, source, target) in [
            (
                "app.cjs",
                "{const filename=require.resolve('./dep.cjs'); require(filename);}",
                "dep.cjs",
            ),
            (
                "app.cjs",
                "const filename=require.resolve('./dep.cjs'), value=require(filename);",
                "dep.cjs",
            ),
            (
                "app.cjs",
                "const filename=require.resolve('./dep.cjs'); function load(){return require(filename);} load();",
                "dep.cjs",
            ),
            (
                "app.cjs",
                "const filename=require.resolve('./dep.cjs'); console.log(filename); const info={filename}; require(filename);",
                "dep.cjs",
            ),
            (
                "app.cjs",
                "const request='./dep.cjs'; const lookup=require.resolve; const filename=lookup(request); const load=require; load(filename);",
                "dep.cjs",
            ),
            (
                "nested/app.cjs",
                "const filename=require.resolve(__dirname + '/../dep.cjs'); require(filename);",
                "dep.cjs",
            ),
            (
                "nested/app.cjs",
                "const path=require('node:path'); const filename=require.resolve(path.join(__dirname,'..','dep.cjs')); require(filename);",
                "dep.cjs",
            ),
            (
                "app.cts",
                "const request:string='./dep.cjs'; const filename:string=(require.resolve(request) as string); require((filename as string));",
                "dep.cjs",
            ),
            (
                "app.mjs",
                "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); const filename=load.resolve('./dep.cjs'); load(filename);",
                "dep.cjs",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entry, source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(
                captured.report.diagnostics.is_empty(),
                "{source}: {:?}",
                captured.report
            );
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_binding.is_some())
                .unwrap();
            assert_eq!(
                outer.state,
                EdgeState::Resolved,
                "{source}: {:?}",
                captured.report
            );
            assert_eq!(outer.target.as_ref().unwrap().path, target);
            assert_eq!(outer.specifier, Some(format!("./{target}")));
            assert!(!outer.dirname_request && !outer.normalized_dirname_request);
            assert!(outer.commonjs_search.is_none());
            let lookup = outer.resolved_filename_request.as_ref().unwrap();
            let declaration = outer.resolved_filename_binding.as_ref().unwrap();
            assert!(
                lookup.end_byte <= declaration.end_byte
                    && declaration.end_byte <= outer.site.start_byte
            );
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .any(|edge| edge.kind == LoadKind::RequireResolve
                        && edge.site == *lookup
                        && edge.target == outer.target
                        && edge.conditions == outer.conditions)
            );
        }
    }

    #[test]
    fn stored_require_resolve_filenames_select_first_success_and_keep_finite_alternatives() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "nested/app.cjs",
            "const filename=require.resolve('./value.cjs',{paths:['missing','first','second']}); require(filename); const choice=require.resolve(flag?'./one.cjs':'./two.cjs'); require(choice);",
        );
        put(
            root.path(),
            "first/value.cjs",
            "module.exports=require('./child.cjs');",
        );
        put(root.path(), "first/child.cjs", "module.exports=42;");
        put(
            root.path(),
            "second/value.cjs",
            "require('./not-selected.cjs');",
        );
        put(root.path(), "nested/one.cjs", "module.exports=1;");
        put(root.path(), "nested/two.cjs", "module.exports=2;");
        let captured = capture(root.path(), "nested/app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report.diagnostics.is_empty());
        let stored: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| edge.resolved_filename_binding.is_some())
            .collect();
        assert_eq!(stored.len(), 3);
        assert_eq!(
            stored
                .iter()
                .map(|edge| edge.target.as_ref().unwrap().path.as_str())
                .collect::<Vec<_>>(),
            ["first/value.cjs", "nested/one.cjs", "nested/two.cjs"]
        );
        let metadata: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| {
                edge.kind == LoadKind::RequireResolve
                    && Some(&edge.site) == stored[0].resolved_filename_request.as_ref()
            })
            .collect();
        assert_eq!(metadata.len(), 3);
        assert_eq!(metadata[0].state, EdgeState::Unresolved);
        assert_eq!(metadata[1].target, stored[0].target);
        assert_eq!(
            metadata[2].target.as_ref().unwrap().path,
            "second/value.cjs"
        );
        assert!(!paths(&captured).contains(&"second/value.cjs"));
        assert!(
            !captured
                .report
                .probes
                .iter()
                .any(|probe| probe.path.ends_with("not-selected.cjs"))
        );
    }

    #[test]
    fn stored_filename_aliases_retain_original_metadata_and_capsule_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "const filename=require.resolve('dual'); const first=filename; {const second=(first); require(second); require(second);} const data=require.resolve('./data.json'), selected=data; require(selected);",
        );
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"require":"./entry.cjs","import":"./wrong.mjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/entry.cjs",
            "const filename=require.resolve('./child.cjs'); const selected=filename; module.exports=require(selected);",
        );
        put(
            root.path(),
            "node_modules/dual/child.cjs",
            "module.exports=42;",
        );
        put(
            root.path(),
            "node_modules/dual/wrong.mjs",
            "export default 0;",
        );
        put(root.path(), "data.json", r#"{"answer":43}"#);
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report.fully_resolved, "{:?}", captured.report);
        assert_eq!(
            paths(&captured),
            [
                "app.cjs",
                "data.json",
                "node_modules/dual/child.cjs",
                "node_modules/dual/entry.cjs",
            ]
        );
        let aliased: Vec<_> = captured
            .report
            .edges
            .iter()
            .filter(|edge| edge.resolved_filename_binding.is_some())
            .collect();
        assert_eq!(aliased.len(), 4);
        for edge in aliased {
            let declaration = edge.resolved_filename_binding.as_ref().unwrap();
            let lookup = edge.resolved_filename_request.as_ref().unwrap();
            assert!(declaration.start_byte < lookup.start_byte);
            assert_eq!(declaration.end_byte, lookup.end_byte);
            assert!(declaration.end_byte < edge.site.start_byte);
            assert!(!edge.dirname_request && !edge.normalized_dirname_request);
            assert!(edge.commonjs_search.is_none());
            assert!(captured.report.edges.iter().any(|metadata| {
                metadata.kind == LoadKind::RequireResolve
                    && metadata.importer == edge.importer
                    && metadata.site == *lookup
                    && metadata.target == edge.target
                    && metadata.conditions == edge.conditions
            }));
        }
        let encoded = capsule::encode(&captured).unwrap();
        for path in ["app.cjs", "node_modules/dual/child.cjs"] {
            put(
                root.path(),
                path,
                "throw Error('live source must not be read');",
            );
        }
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
    }

    #[test]
    fn stored_filename_aliases_preserve_metadata_recipes_and_typed_origins() {
        for (entry, source, target) in [
            (
                "nested/app.cjs",
                "const filename=require.resolve('./value.cjs',{paths:['missing','first','second']}); const alias=filename; require(alias);",
                "first/value.cjs",
            ),
            (
                "nested/app.cjs",
                "const filename=require.resolve(__dirname + '/../dep.cjs'); const alias=filename; require(alias);",
                "dep.cjs",
            ),
            (
                "app.cts",
                "const filename:string=(require.resolve('./dep.cjs') as string); const alias:string=(filename as string); const selected:string=<string>alias; require(selected);",
                "dep.cjs",
            ),
            (
                "app.mjs",
                "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); const filename=load.resolve('./dep.cjs'); const alias=filename; load(alias);",
                "dep.cjs",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entry, source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            put(root.path(), "first/value.cjs", "module.exports=43;");
            put(root.path(), "second/value.cjs", "module.exports=99;");
            let captured = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(
                captured.report.diagnostics.is_empty(),
                "{source}: {:?}",
                captured.report
            );
            let load = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_binding.is_some())
                .unwrap();
            assert_eq!(load.state, EdgeState::Resolved, "{source}");
            assert_eq!(load.target.as_ref().unwrap().path, target, "{source}");
            assert!(load.commonjs_search.is_none());
        }
    }

    #[test]
    fn stored_filename_alias_inference_has_a_bounded_chain_depth() {
        for depth in [MAX_STRING_EXPRESSION_DEPTH, MAX_STRING_EXPRESSION_DEPTH + 1] {
            let root = tempfile::tempdir().unwrap();
            let mut source = "const alias0=require.resolve('./dep.cjs');".to_owned();
            for index in 1..=depth {
                source.push_str(&format!("const alias{index}=alias{};", index - 1));
            }
            source.push_str(&format!("require(alias{depth});"));
            put(root.path(), "app.cjs", &source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let within_limit = depth == MAX_STRING_EXPRESSION_DEPTH;
            assert_eq!(captured.report.fully_resolved, within_limit);
            let load = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.kind == LoadKind::Require)
                .unwrap();
            assert_eq!(load.resolved_filename_binding.is_some(), within_limit);
            if within_limit {
                assert_eq!(load.state, EdgeState::Resolved);
                assert_eq!(load.target.as_ref().unwrap().path, "dep.cjs");
            } else {
                assert_eq!(load.state, EdgeState::NonLiteral);
                assert!(load.target.is_none());
            }
        }
    }

    #[test]
    fn stored_require_resolve_filenames_refuse_mutable_shadowed_or_unproved_bindings() {
        for source in [
            "let filename=require.resolve('./dep.cjs'); require(filename);",
            "var filename=require.resolve('./dep.cjs'); require(filename);",
            "const filename=require.resolve('./dep.cjs'); filename='./other.cjs'; require(filename);",
            "const filename=require.resolve('./dep.cjs'); filename++; require(filename);",
            "const filename=require.resolve('./dep.cjs'); let alias=filename; require(alias);",
            "const filename=require.resolve('./dep.cjs'); const alias=filename; alias='./other.cjs'; require(alias);",
            "let filename=require.resolve('./dep.cjs'); const alias=filename; require(alias);",
            "const filename=require.resolve('./dep.cjs'); const alias=filename; filename='./other.cjs'; require(alias);",
            "const alias=filename; const filename=require.resolve('./dep.cjs'); require(alias);",
            "const filename=require.resolve('./dep.cjs'); require(alias); const alias=filename;",
            "{const filename=require.resolve('./dep.cjs');} const alias=filename; require(alias);",
            "const filename=require.resolve('./dep.cjs'); {const alias=filename;} require(alias);",
            "const filename=require.resolve('./dep.cjs'); {const alias=filename;} {const selected=alias; require(selected);}",
            "const filename=require.resolve('./dep.cjs'); const alias=filename; function f(alias){return require(alias);}",
            "const filename=require.resolve('./dep.cjs'); const alias=filename; const selected=alias; function f(filename){return require(selected);}",
            "const filename=require.resolve('./dep.cjs'); const alias=flag?filename:'./other.cjs'; require(alias);",
            "const filename=require.resolve('./dep.cjs'); const alias=filename+''; require(alias);",
            "const filename=require.resolve('./dep.cjs'); const alias=(observe(),filename); require(alias);",
            "const [filename]=[require.resolve('./dep.cjs')]; require(filename);",
            "const filename=flag?require.resolve('./dep.cjs'):require.resolve('./other.cjs'); require(filename);",
            "const filename=(require.resolve('./dep.cjs'),'./other.cjs'); require(filename);",
            "require(filename); const filename=require.resolve('./dep.cjs');",
            "{const filename=require.resolve('./dep.cjs');} require(filename);",
            "const filename=require.resolve('./dep.cjs'); {require(filename); const filename='./other.cjs';}",
            "const filename=require.resolve('./dep.cjs'); function f(filename){return require(filename);}",
            "const filename=require.resolve('./dep.cjs'); function f({filename}){return require(filename);}",
            "const filename=require.resolve('./dep.cjs'); try{}catch(filename){require(filename);}",
            "const filename=require.resolve('./dep.cjs'); const f\\u0069lename='./other.cjs'; require(filename);",
            "const filename=require.resolve(unknown,{paths:['.']}); require(filename);",
            "const filename=require.resolve('./dep.cjs',{paths:unknown}); require(filename);",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            put(root.path(), "other.cjs", "module.exports=99;");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(
                !captured.report.fully_resolved,
                "unproved binding: {source}"
            );
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .all(|edge| edge.resolved_filename_binding.is_none()),
                "{source}"
            );
            assert!(
                captured
                    .report
                    .edges
                    .iter()
                    .any(|edge| edge.kind == LoadKind::Require
                        && edge.state == EdgeState::NonLiteral),
                "{source}"
            );
        }
        for source in [
            "const filename=require.resolve('./dep.cjs'); with({filename:'./other.cjs'}){require(filename);}",
            "const filename=require.resolve('./dep.cjs'); const scope={filename:'./other.cjs'}; with(scope){require(filename);}",
            "const filename=require.resolve('./dep.cjs'); eval('require=other'); require(filename);",
            "const filename=require.resolve('./dep.cjs'); function f(){const require=other; return require(filename);}",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(root.path(), "dep.cjs", "module.exports=42;");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report.fully_resolved, "{source}");
            assert!(
                !captured.report.diagnostics.is_empty(),
                "dynamic scope/loader lost refusal: {source}"
            );
        }
        for request in ["./missing.cjs", "node:path"] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                &format!("const filename=require.resolve({request:?}); require(filename);"),
            );
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let outer = captured
                .report
                .edges
                .iter()
                .find(|edge| edge.resolved_filename_binding.is_some())
                .unwrap();
            assert_eq!(outer.state, EdgeState::NonLiteral);
            assert!(outer.target.is_none() && outer.specifier.is_none());
            assert_eq!(
                outer.error.as_ref().unwrap().code,
                "ERR_MODULE_RESOLVED_FILENAME_REQUIRED"
            );
            let encoded = capsule::encode(&captured).unwrap();
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(
                serde_json::to_value(replayed.report()).unwrap(),
                serde_json::to_value(captured.report()).unwrap()
            );
        }
    }

    // The standalone graph tool includes this source without the product's SDK
    // dev-dependency. Run the cross-crate wire contract in the default engine lane.
    #[cfg(feature = "engine")]
    #[test]
    fn verifier_sdk_recomputes_current_graph_commitments_from_real_capture_reports() {
        use ed25519_dalek::{Signer, SigningKey};
        use frankenengine_verifier_sdk::publisher_source::{
            PublisherSourceError, verify_publisher_source_with_graph_report,
        };

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"development":{"import":"./import.mjs","require":"./require.cjs"},"default":"./default.mjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/import.mjs",
            "export default 1;",
        );
        put(
            root.path(),
            "node_modules/dual/require.cjs",
            "module.exports=2;",
        );
        put(
            root.path(),
            "node_modules/dual/default.mjs",
            "export default 3;",
        );
        put(root.path(), "value.json", r#"{"answer":42}"#);
        put(root.path(), "opaque.asset", "location-only bytes");
        put(
            root.path(),
            "bridge.cjs",
            "require('dual'); require(__dirname + '/value.json'); require.resolve('./opaque.asset');",
        );
        let complete = r#"
import 'dual';
import './bridge.cjs';
import data from './value.json' with { type: 'json' };
import.meta.resolve('./absent.asset?mode=1#part');
import.meta.resolve('https://example.com/a');
"#;
        let incomplete = "import './missing.mjs'; import(loadAtRuntime);";
        let normalized = "import './path-loader.cjs';";
        put(
            root.path(),
            "path-loader.cjs",
            r#"
const path = require('node:path');
require(path.join(__dirname, '.', 'value.json'));
require.resolve(path.resolve(__dirname, 'opaque.asset'));
"#,
        );
        for (source, fully_resolved) in [(complete, true), (incomplete, false), (normalized, false)]
        {
            put(root.path(), "app.mjs", source);
            let captured = capture(
                root.path(),
                "app.mjs",
                GraphOptions {
                    additional_conditions: vec!["development".into()],
                    ..GraphOptions::default()
                },
            )
            .unwrap();
            assert_eq!(
                captured.report().fully_resolved,
                fully_resolved,
                "{:?}",
                captured.report(),
            );
            if fully_resolved {
                assert!(!captured.report().resolution_targets.is_empty());
                assert!(
                    captured
                        .report()
                        .edges
                        .iter()
                        .any(|edge| { !edge.import_attributes.is_empty() })
                );
                assert!(
                    captured
                        .report()
                        .edges
                        .iter()
                        .any(|edge| edge.dirname_request)
                );
                assert!(captured.report().edges.iter().any(|edge| {
                    matches!(edge.resolved_url, Some(ResolutionUrl::Absolute { .. }))
                }));
                assert!(
                    captured.report().edges.iter().any(|edge| {
                        matches!(edge.resolved_url, Some(ResolutionUrl::File { .. }))
                    })
                );
            }
            let encoded = capsule::encode(&captured).unwrap();
            if source == normalized {
                assert!(captured.report().diagnostics.is_empty());
                assert_eq!(
                    captured
                        .report()
                        .edges
                        .iter()
                        .filter(|edge| edge.normalized_dirname_request)
                        .count(),
                    2
                );
            }
            let report = serde_json::to_vec(captured.report()).unwrap();
            let signer = SigningKey::from_bytes(&[0x6d; 32]);
            let manifest = serde_json::to_vec(&serde_json::json!({
                "schema_version": "franken-node/extension-registration-manifest/v1",
                "name": "graph-commitment-conformance",
                "publisher_id": "conformance-publisher",
                "initial_version": {
                    "version": "1.0.0",
                    "parent_version": null,
                    "content_hash": hex::encode(Sha256::digest(encoded.bytes())),
                    "registered_at": "2026-11-10T00:00:00Z",
                    "compatible_with": [],
                },
                "tags": [],
            }))
            .unwrap();
            let signature = signer.sign(&manifest).to_bytes();
            // Verification consumes only the retained wire objects.
            put(root.path(), "app.mjs", "changed after capture");
            let verified = verify_publisher_source_with_graph_report(
                &manifest,
                &signature,
                encoded.bytes(),
                &signer.verifying_key(),
                &report,
            )
            .unwrap();
            let witness = verified.graph_report.unwrap();
            assert!(witness.graph_hash_recomputed);
            assert!(!witness.graph_semantics_reconstructed);
            assert!(!verified.capsule.graph_hash_recomputed);
            assert_eq!(witness.graph_input_hash, captured.report().input_hash);
            assert_eq!(witness.declared_fully_resolved, fully_resolved);
            assert_eq!(witness.module_count, captured.report().modules.len());
            assert_eq!(witness.edge_count, captured.report().edges.len());
            assert_eq!(witness.observation_count, captured.report().probes.len());
            let mut tampered = serde_json::to_value(captured.report()).unwrap();
            tampered["edges"][0]["specifier"] = serde_json::json!("forged-request");
            assert_eq!(
                verify_publisher_source_with_graph_report(
                    &manifest,
                    &signature,
                    encoded.bytes(),
                    &signer.verifying_key(),
                    &serde_json::to_vec(&tampered).unwrap(),
                ),
                Err(PublisherSourceError::GraphReportInvalid),
            );
        }
    }

    #[test]
    fn captured_package_identities_survive_live_metadata_mutation_and_source_retirement() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("source");
        let app_manifest = r#"{"name":"sealed-app","version":"1.2.3","type":"commonjs"}"#;
        let dependency_manifest =
            r#"{"name":"@scope/dependency","version":"4.5.6","main":"index.js"}"#;
        let nested_manifest = r#"{"name":"nested","version":"7.8.9","main":"index.js"}"#;
        put(&root, "package.json", app_manifest);
        put(
            &root,
            "app.js",
            "module.exports=require('@scope/dependency');",
        );
        put(
            &root,
            "node_modules/@scope/dependency/package.json",
            dependency_manifest,
        );
        put(
            &root,
            "node_modules/@scope/dependency/index.js",
            "module.exports=require('nested');",
        );
        put(
            &root,
            "node_modules/@scope/dependency/node_modules/nested/package.json",
            nested_manifest,
        );
        put(
            &root,
            "node_modules/@scope/dependency/node_modules/nested/index.js",
            "module.exports=42;",
        );
        let captured = capture(&root, "app.js", GraphOptions::default()).unwrap();
        let encoded = capsule::encode(&captured).unwrap();
        let identities = captured.captured_package_identities();
        for (path, name, version, manifest) in [
            ("package.json", "sealed-app", "1.2.3", app_manifest),
            (
                "node_modules/@scope/dependency/package.json",
                "@scope/dependency",
                "4.5.6",
                dependency_manifest,
            ),
            (
                "node_modules/@scope/dependency/node_modules/nested/package.json",
                "nested",
                "7.8.9",
                nested_manifest,
            ),
        ] {
            let identity = identities.get(path).expect("captured manifest identity");
            assert_eq!(identity.relative_path, path);
            assert_eq!(identity.name.as_deref(), Some(name));
            assert_eq!(identity.version.as_deref(), Some(version));
            assert_eq!(
                identity.sha256,
                format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(manifest.as_bytes()))
                )
            );
        }
        assert_eq!(captured.report().modules.len(), 3);

        // A changed installation cannot relabel the retained code or packages.
        put(
            &root,
            "package.json",
            r#"{"name":"substitute","version":"99.0.0"}"#,
        );
        put(
            &root,
            "node_modules/@scope/dependency/package.json",
            r#"{"name":"substitute-dependency","version":"99.0.0"}"#,
        );
        put(
            &root,
            "node_modules/@scope/dependency/node_modules/nested/index.js",
            "module.exports=0;",
        );
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replay.captured_package_identities(), identities);
        assert_eq!(replay.report(), captured.report());

        // Retire, rather than delete, the original source location. Both
        // source bytes and package identities must remain available offline.
        std::fs::rename(&root, directory.path().join("retired-source")).unwrap();
        assert!(!root.exists());
        let offline = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(offline.captured_package_identities(), identities);
        assert_eq!(offline.report(), captured.report());
        for module in &captured.report().modules {
            assert_eq!(
                offline.source_bytes(&module.id),
                captured.source_bytes(&module.id)
            );
        }
    }

    #[test]
    fn captured_package_identities_keep_missing_and_nonstring_fields_unknown() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "package.json",
            r#"{"type":"commonjs","name":" ","version":123}"#,
        );
        put(root.path(), "app.js", "module.exports=42;");
        let captured = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
        let identities = captured.captured_package_identities();
        let identity = identities.get("package.json").unwrap();
        assert_eq!(identity.name, None);
        assert_eq!(identity.version, None);
        assert!(identity.sha256.starts_with("sha256:"));

        let missing = tempfile::tempdir().unwrap();
        put(missing.path(), "app.js", "module.exports=42;");
        let captured = capture(missing.path(), "app.js", GraphOptions::default()).unwrap();
        assert!(
            !captured
                .captured_package_identities()
                .contains_key("package.json")
        );
        // Installing metadata after capture cannot upgrade a missing identity.
        put(
            missing.path(),
            "package.json",
            r#"{"name":"late","version":"0.0.0"}"#,
        );
        assert!(
            !captured
                .captured_package_identities()
                .contains_key("package.json")
        );
    }

    #[test]
    fn import_meta_resolve_captures_urls_without_asset_bytes_or_source_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "package.json",
            r##"{"imports":{"#asset":"assets/style.css"}}"##,
        );
        put(
            root.path(),
            "node_modules/assets/package.json",
            r#"{"exports":{"./*":{"import":"./files/*","require":"./wrong/*"}}}"#,
        );
        put(
            root.path(),
            "node_modules/assets/files/style.css",
            "not JavaScript: }",
        );
        put(root.path(), "broken.json", "{invalid JSON");
        std::fs::create_dir(root.path().join("dir")).unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
import.meta.resolve('./missing.js?rev=1#view');
import /* origin */ . meta['resolve']('./dir/');
import.meta.resolve('assets/style.css');
import.meta.resolve('#asset');
import.meta.resolve('fs');
import.meta.resolve('node:fake');
import.meta.resolve('https://EXAMPLE.com/a b?query=1#view');
import.meta.resolve('data:text/plain,hello');
import.meta.resolve('./broken.json');
if (false) { import.meta.resolve('./unused.node'); }
"#,
        );
        let captured = graph(root.path());
        assert!(
            captured.report.fully_resolved,
            "{:?}",
            captured.report.diagnostics
        );
        assert_eq!(paths(&captured), ["app.mjs"]);
        assert!(captured.report.resolution_targets.is_empty());
        assert_eq!(captured.report.edges.len(), 10);
        assert!(
            captured
                .report
                .edges
                .iter()
                .all(|edge| edge.kind == LoadKind::ImportMetaResolve
                    && edge.target.is_none()
                    && edge.resolved_url.is_some()
                    && edge.deferred_or_conditional
                    && edge.conditions == ["node", "import"])
        );
        let edge = |name: &str| {
            captured
                .report
                .edges
                .iter()
                .find(|edge| edge.specifier.as_deref() == Some(name))
                .unwrap()
        };
        assert_eq!(
            edge("./missing.js?rev=1#view").resolved_url,
            Some(ResolutionUrl::File {
                id: ModuleId {
                    path: "missing.js".into(),
                    url_suffix: "?rev=1#view".into(),
                }
            })
        );
        assert_eq!(
            edge("#asset").resolved_url,
            edge("assets/style.css").resolved_url
        );
        assert_eq!(edge("#asset").mappings.len(), 2);
        assert_eq!(
            edge("fs").resolved_url,
            Some(ResolutionUrl::Absolute {
                url: "node:fs".into()
            })
        );
        assert_eq!(
            edge("node:fake").resolved_url,
            Some(ResolutionUrl::Absolute {
                url: "node:fake".into()
            })
        );
        assert_eq!(
            edge("https://EXAMPLE.com/a b?query=1#view").resolved_url,
            Some(ResolutionUrl::Absolute {
                url: "https://example.com/a%20b?query=1#view".into()
            })
        );
        for name in ["broken.json", "node_modules/assets/files/style.css"] {
            let probe = captured
                .report
                .probes
                .iter()
                .find(|probe| probe.path == name)
                .unwrap();
            assert_eq!(probe.kind, super::super::ProbeKind::FileMetadata);
            assert_eq!(probe.bytes, None);
            assert_eq!(probe.sha256, None);
            assert!(
                captured
                    .source_bytes(&ModuleId {
                        path: name.into(),
                        url_suffix: String::new()
                    })
                    .is_none()
            );
        }
        assert!(
            !captured
                .report
                .probes
                .iter()
                .any(|probe| probe.path.contains("/wrong/"))
        );
    }

    #[test]
    fn import_meta_resolve_preserves_lexical_directory_and_missing_urls() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "real/file.css", "opaque");
        std::fs::create_dir(root.path().join("a")).unwrap();
        symlink("real", root.path().join("linkdir")).unwrap();
        symlink("real/file.css", root.path().join("linkfile")).unwrap();
        let cases = [
            ("./linkdir", "linkdir"),
            ("./linkdir/", "linkdir/"),
            ("./linkdir/missing", "linkdir/missing"),
            ("./linkdir/file.css", "real/file.css"),
            ("./linkfile/", "linkfile/"),
            ("./a//missing", "a//missing"),
            ("./a//", "a//"),
            ("./a//../missing", "a/missing"),
            ("./", ""),
            ("./missing%3Fname%23piece", "missing?name#piece"),
        ];
        let source = cases
            .iter()
            .map(|(request, _)| {
                format!(
                    "import.meta.resolve({});\n",
                    serde_json::to_string(request).unwrap()
                )
            })
            .collect::<String>();
        put(root.path(), "app.mjs", &source);
        let captured = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                symlink_policy: SymlinkPolicy::Contained,
                ..GraphOptions::default()
            },
        )
        .unwrap();
        assert!(captured.report.fully_resolved);
        for (edge, (_, expected)) in captured.report.edges.iter().zip(cases) {
            assert_eq!(
                edge.resolved_url,
                Some(ResolutionUrl::File {
                    id: ModuleId {
                        path: expected.into(),
                        url_suffix: String::new(),
                    }
                }),
                "{:?}",
                edge.specifier
            );
        }
        let capsule = capsule::encode(&captured).unwrap();
        let replayed = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(captured.report, replayed.report);
    }

    #[test]
    fn discarded_import_meta_does_not_grant_module_resolution() {
        let root = tempfile::tempdir().unwrap();
        let source = "import.meta; (import.meta); const k=typeof (import.meta); void import.meta;";
        put(root.path(), "app.mjs", source);
        let captured = graph(root.path());
        assert!(captured.report.fully_resolved, "{:?}", captured.report);
        assert!(captured.report.edges.is_empty());
        let capsule = capsule::encode(&captured).unwrap();
        let replayed = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report, captured.report);
        assert_eq!(
            replayed.source_bytes(&replayed.report.resolved_entrypoint),
            Some(source.as_bytes())
        );
    }

    #[test]
    fn import_meta_resolve_does_not_promote_dynamic_or_mutable_calls() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "const lookup=import.meta[member]; lookup('./asset');",
            "import.meta[member]('./asset');",
            "import.meta.resolve=()=>''; import.meta.resolve('./asset');",
            "import /* origin */ . meta.resolve=()=>''; import.meta.resolve('./asset');",
            "const origin=import.meta; origin.resolve('./asset');",
            "void consume(import.meta);",
            "typeof (alias=import.meta);",
            "import.meta; const alias=(import.meta);",
            "void (import.meta.url = 'file:///other.js');",
            "typeof import.meta[someKey];",
        ] {
            put(root.path(), "app.mjs", source);
            let captured = graph(root.path());
            assert!(!captured.report.fully_resolved, "{source}");
            assert!(
                captured
                    .report
                    .diagnostics
                    .iter()
                    .any(|notice| notice.code == "UNPROVED_IMPORT_META_ACCESS"),
                "{source}"
            );
        }
        put(root.path(), "app.mjs", "import.meta.resolve(runtimeName);");
        let captured = graph(root.path());
        assert_eq!(captured.report.edges[0].kind, LoadKind::ImportMetaResolve);
        assert_eq!(captured.report.edges[0].state, EdgeState::NonLiteral);
        for request in ["file:///outside.js", "/outside.js"] {
            put(
                root.path(),
                "app.mjs",
                &format!("import.meta.resolve({request:?});"),
            );
            let captured = graph(root.path());
            assert_eq!(
                captured.report.edges[0].error.as_ref().unwrap().code,
                "ERR_UNSUPPORTED_MODULE_SPECIFIER"
            );
            assert!(captured.report.edges[0].resolved_url.is_none());
        }
    }

    #[test]
    fn import_meta_resolve_cannot_escape_and_reenter_the_synthetic_url_root() {
        let root = tempfile::tempdir().unwrap();
        for request in [
            "../__franken_node_captured_project__/asset",
            "./%2e%2e/__franken_node_captured_project__/asset",
            "./a/../../__franken_node_captured_project__/asset",
        ] {
            put(
                root.path(),
                "app.mjs",
                &format!("import.meta.resolve({request:?});"),
            );
            assert_eq!(
                capture(root.path(), "app.mjs", GraphOptions::default())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_OUTSIDE_PROJECT",
                "{request}"
            );
        }
    }

    #[test]
    fn import_meta_resolve_observation_cannot_bypass_source_byte_limits() {
        let root = tempfile::tempdir().unwrap();
        let large = std::fs::File::create(root.path().join("large.js")).unwrap();
        large.set_len(super::super::MAX_FILE as u64 + 1).unwrap();
        put(root.path(), "app.mjs", "import.meta.resolve('./large.js');");
        let captured = graph(root.path());
        assert!(captured.report.fully_resolved);
        assert_eq!(paths(&captured), ["app.mjs"]);
        assert!(capsule::encode(&captured).unwrap().bytes().len() < 8192);
        put(
            root.path(),
            "app.mjs",
            "import.meta.resolve('./large.js'); import './large.js';",
        );
        assert_eq!(
            capture(root.path(), "app.mjs", GraphOptions::default())
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_RESOLUTION_LIMIT"
        );
        for source in [
            "import.meta.resolve('./value.mjs'); import './value.mjs';",
            "import './value.mjs'; import.meta.resolve('./value.mjs');",
        ] {
            put(root.path(), "value.mjs", "export const value=1;");
            put(root.path(), "app.mjs", source);
            let captured = graph(root.path());
            assert!(captured.report.fully_resolved);
            assert_eq!(paths(&captured), ["app.mjs", "value.mjs"]);
            let probe = captured
                .report
                .probes
                .iter()
                .find(|probe| probe.path == "value.mjs")
                .unwrap();
            assert_eq!(probe.kind, super::super::ProbeKind::File);
            let capsule = capsule::encode(&captured).unwrap();
            assert_eq!(
                captured.report,
                capsule::replay(capsule.bytes(), capsule.digest())
                    .unwrap()
                    .report
            );
        }
    }

    #[test]
    fn import_meta_resolve_shares_the_existing_total_target_bound() {
        let root = tempfile::tempdir().unwrap();
        let urls = (0..MAX_MODULES - 2)
            .map(|index| format!("import.meta.resolve('node:opaque{index}');\n"))
            .collect::<String>();
        put(root.path(), "dep.mjs", "export const value=1;");
        put(
            root.path(),
            "app.mjs",
            &format!("{urls}import './dep.mjs'; import.meta.resolve('./dep.mjs');"),
        );
        assert!(graph(root.path()).report.fully_resolved);
        put(
            root.path(),
            "app.mjs",
            &format!("{urls}import './dep.mjs'; import.meta.resolve('./missing');"),
        );
        assert_eq!(
            capture(root.path(), "app.mjs", GraphOptions::default())
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn require_custom_extensions_capture_package_entrypoints_and_nested_sources() {
        for package_type in ["commonjs", "module", ""] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "package.json",
                &serde_json::json!({"type": package_type}).to_string(),
            );
            put(
                root.path(),
                "app.cjs",
                "require('./value.fixture'); require('legacy'); require('mapped');",
            );
            put(
                root.path(),
                "value.fixture",
                "module.exports = require('./nested.cjs');",
            );
            put(root.path(), "nested.cjs", "module.exports = 42;");
            put(
                root.path(),
                "node_modules/legacy/package.json",
                r#"{"type":"module","main":"entry.bundle"}"#,
            );
            put(
                root.path(),
                "node_modules/legacy/entry.bundle",
                "module.exports = 7;",
            );
            put(
                root.path(),
                "node_modules/mapped/package.json",
                r#"{"exports":{"require":"./entry.fixture","import":"./wrong.mjs"}}"#,
            );
            // Capture does not predict a JavaScript parse goal. The engine
            // must detect this require-ESM case from the same pinned bytes.
            put(
                root.path(),
                "node_modules/mapped/entry.fixture",
                "export const answer = 42;",
            );
            put(
                root.path(),
                "node_modules/mapped/wrong.mjs",
                "throw Error('wrong condition');",
            );
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(captured.report().fully_resolved, "{:?}", captured.report());
            assert_eq!(captured.report().modules.len(), 5);
            assert_eq!(captured.report().edges.len(), 4);
            for path in [
                "value.fixture",
                "node_modules/legacy/entry.bundle",
                "node_modules/mapped/entry.fixture",
            ] {
                let module = captured
                    .report()
                    .modules
                    .iter()
                    .find(|m| m.id.path == path)
                    .unwrap();
                assert_eq!(module.format_hint, "javascript_unspecified");
                assert_eq!(module.source_language, SourceLanguage::JavaScript);
                assert!(module.analyzed);
            }
            assert!(
                !captured
                    .report()
                    .probes
                    .iter()
                    .any(|p| p.path.ends_with("wrong.mjs"))
            );
            let pin = captured.report().input_hash.clone();
            // An engine-independent registry cannot guess the parse goal.
            assert_eq!(
                registry::PinnedModuleRegistry::new(captured, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_FORMAT"
            );
        }
    }

    #[test]
    fn require_custom_extension_capsules_replay_without_original_sources() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("project");
        put(&root, "app.cjs", "require('./value.fixture');");
        put(
            &root,
            "value.fixture",
            "module.exports = require('./nested.cjs');",
        );
        put(&root, "nested.cjs", "module.exports = 42;");
        let captured = capture(&root, "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().fully_resolved);
        let encoded = capsule::encode(&captured).unwrap();
        let moved = temporary.path().join("relocated");
        std::fs::rename(&root, &moved).unwrap();
        put(&moved, "value.fixture", "require('./uncaptured.cjs');");
        put(&moved, "uncaptured.cjs", "throw Error('not captured');");
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        for module in &captured.report().modules {
            assert_eq!(
                replayed.source_bytes(&module.id),
                captured.source_bytes(&module.id)
            );
        }
        assert_eq!(capsule::encode(&replayed).unwrap().bytes(), encoded.bytes());
    }

    #[test]
    fn custom_extension_requires_never_authorize_esm_routes_or_entrypoints() {
        for source in [
            "import './value.fixture';",
            "import('./value.fixture');",
            "export * from './value.fixture';",
            "require('./value.fixture'); import('./value.fixture');",
            "import('./value.fixture'); require('./value.fixture');",
            "require('./value.fixture'); import('./value.fixture?variant');",
            "import('./value.fixture?variant'); require('./value.fixture');",
            // The importer is discovered after value.fixture was scanned.
            "require('./value.fixture'); require('./late.cjs');",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(root.path(), "value.fixture", "module.exports = 42;");
            put(root.path(), "late.cjs", "import('./value.fixture');");
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{source}");
            assert!(
                captured
                    .report()
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "UNSUPPORTED_MODULE_FORMAT"),
                "{source}"
            );
            let pin = captured.report().input_hash.clone();
            assert_eq!(
                registry::PinnedModuleRegistry::new(captured, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.fixture", "module.exports = 42;");
        let captured = capture(root.path(), "app.fixture", GraphOptions::default()).unwrap();
        assert!(!captured.report().fully_resolved);
        assert_eq!(
            captured.report().modules[0].source_language,
            SourceLanguage::Unsupported
        );
    }

    #[test]
    fn custom_extension_fallback_keeps_special_formats_and_invalid_source_refusals() {
        for (name, contents, diagnostic) in [
            (
                "addon.node",
                "module.exports = 42;",
                "UNSUPPORTED_MODULE_FORMAT",
            ),
            (
                "binary.wasm",
                "module.exports = 42;",
                "UNSUPPORTED_MODULE_FORMAT",
            ),
            (
                "view.tsx",
                "export const view = <div />;",
                "UNSUPPORTED_JAVASCRIPT_SURFACE",
            ),
            (
                "types.d.ts",
                "export declare const value: number;",
                "DECLARATION_FILE_NOT_RUNTIME",
            ),
            (
                "bad.fixture",
                "module.exports = ;",
                "JAVASCRIPT_PARSE_ERROR",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", &format!("require('./{name}');"));
            put(root.path(), name, contents);
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{name}");
            assert!(
                captured
                    .report()
                    .diagnostics
                    .iter()
                    .any(|d| d.code == diagnostic),
                "{name}: {:?}",
                captured.report()
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('./binary.fixture');");
        std::fs::write(root.path().join("binary.fixture"), [0xff, 0x00]).unwrap();
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            captured
                .report()
                .diagnostics
                .iter()
                .any(|d| d.code == "NON_UTF8_JAVASCRIPT")
        );
        put(root.path(), "app.cjs", "require('./not-inferred');");
        put(root.path(), "not-inferred.fixture", "module.exports = 42;");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_eq!(captured.report().edges[0].state, EdgeState::Unresolved);
        assert!(
            !captured
                .report()
                .probes
                .iter()
                .any(|p| p.path == "not-inferred.fixture")
        );
    }

    #[test]
    fn streamed_evidence_preserves_serialized_bytes_counts_and_hashes() {
        for value in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!({
                "escapes": "quote \" backslash \\ newline \n tab \t nul \u{0000}",
                "unicode": "café 🦀 \u{2028}",
                "numbers": [u64::MAX, i64::MIN, -0.0, 1.25e100],
                "nested": [{"conditions": ["node", "import"]}, false],
            }),
        ] {
            let expected = serde_json::to_vec(&value).unwrap();
            let mut actual = Vec::new();
            let mut hash = Sha256::new();
            hash.update(HASH_DOMAIN);
            let count = serialize_evidence(&value, expected.len(), |bytes| {
                actual.extend_from_slice(bytes);
                hash.update(bytes);
            })
            .unwrap();
            let mut expected_hash = Sha256::new();
            expected_hash.update(HASH_DOMAIN);
            expected_hash.update(&expected);
            assert_eq!(actual, expected);
            assert_eq!(count, expected.len());
            assert_eq!(hash.finalize(), expected_hash.finalize());
        }
    }

    #[test]
    fn streamed_evidence_enforces_exact_bound_before_forwarding() {
        // Escaped JSON length, not input text length, consumes the bound.
        let value = "\"\u{0000}café\n";
        let encoded = serde_json::to_vec(value).unwrap();
        for max_bytes in [0, 1, encoded.len() - 1] {
            let mut forwarded = Vec::new();
            let error = serialize_evidence(&value, max_bytes, |bytes| {
                forwarded.extend_from_slice(bytes);
            })
            .unwrap_err();
            assert_eq!(error.code, "ERR_MODULE_GRAPH_LIMIT");
            assert!(forwarded.len() <= max_bytes);
            assert_eq!(forwarded, encoded[..forwarded.len()]);
        }
        for max_bytes in [encoded.len(), encoded.len() + 1] {
            assert_eq!(
                serialize_evidence(&value, max_bytes, |_| {}).unwrap(),
                encoded.len()
            );
        }
    }

    #[test]
    fn retained_evidence_rejections_leave_all_budget_counters_unchanged() {
        let value = serde_json::json!({"path": "quote\"-café.mjs", "sites": [1, 2, 3]});
        let bytes = serde_json::to_vec(&value).unwrap().len();
        let mut exact = Budget {
            sites: 17,
            ast_nodes: 31,
            evidence_bytes: MAX_EVIDENCE_BYTES - bytes,
            ..Budget::default()
        };
        exact.retain(&value).unwrap();
        assert_eq!(exact.evidence_bytes, MAX_EVIDENCE_BYTES);
        assert_eq!((exact.sites, exact.ast_nodes), (17, 31));
        for before in [
            MAX_EVIDENCE_BYTES - bytes + 1,
            MAX_EVIDENCE_BYTES,
            usize::MAX,
        ] {
            let mut budget = Budget {
                sites: 17,
                ast_nodes: 31,
                evidence_bytes: before,
                ..Budget::default()
            };
            assert_eq!(
                budget.retain(&value).unwrap_err().code,
                "ERR_MODULE_GRAPH_LIMIT"
            );
            assert_eq!(
                (budget.sites, budget.ast_nodes, budget.evidence_bytes),
                (17, 31, before)
            );
        }
    }

    #[test]
    fn streamed_evidence_preserves_serialization_errors_without_budget_charge() {
        struct FailingValue;
        impl Serialize for FailingValue {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let mut sequence = serializer.serialize_seq(Some(2))?;
                sequence.serialize_element("serialized prefix")?;
                Err(serde::ser::Error::custom("invalid evidence value"))
            }
        }
        let mut budget = Budget {
            sites: 17,
            ast_nodes: 31,
            evidence_bytes: 53,
            ..Budget::default()
        };
        let error = budget.retain(&FailingValue).unwrap_err();
        assert_eq!(error.code, "ERR_MODULE_CAPTURE");
        assert!(error.detail.contains("invalid evidence value"));
        assert_eq!(
            (budget.sites, budget.ast_nodes, budget.evidence_bytes),
            (17, 31, 53)
        );
    }

    #[test]
    fn streamed_evidence_writer_rejects_overflow_without_forwarding() {
        let forwarded = std::cell::Cell::new(0_usize);
        let mut writer = EvidenceWriter {
            bytes: usize::MAX - 1,
            max_bytes: usize::MAX,
            exceeded: false,
            consume: |bytes: &[u8]| forwarded.set(forwarded.get() + bytes.len()),
        };
        assert!(writer.write_all(b"abc").is_err());
        assert_eq!(writer.bytes, usize::MAX - 1);
        assert_eq!(forwarded.get(), 0);
        assert!(writer.exceeded);
        // A rejected writer cannot resume emitting a partial JSON document.
        assert!(writer.write_all(b"x").is_err());
        assert_eq!(forwarded.get(), 0);
    }

    #[test]
    fn streamed_graph_hash_matches_materialized_formula_and_replays_captured_bytes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './café.mjs'; import 'node:path'; import './missing.mjs';",
        );
        put(root.path(), "café.mjs", "export const value = 'captured';");
        let captured = graph(root.path());
        assert!(!captured.report().fully_resolved);
        let mut report = captured.report().clone();
        let actual_pin = std::mem::take(&mut report.input_hash);
        let encoded = serde_json::to_vec(&report).unwrap();
        let mut hash = Sha256::new();
        hash.update(HASH_DOMAIN);
        hash.update(&encoded);
        assert_eq!(
            actual_pin,
            format!("sha256:{}", hex::encode(hash.finalize()))
        );
        let mut streamed = Vec::new();
        serialize_evidence(&report, MAX_EVIDENCE_BYTES, |bytes| {
            streamed.extend_from_slice(bytes);
        })
        .unwrap();
        assert_eq!(streamed, encoded);

        let capsule = super::capsule::encode(&captured).unwrap();
        put(root.path(), "café.mjs", "export const value = 'changed';");
        put(
            root.path(),
            "missing.mjs",
            "export const newlyPresent = true;",
        );
        assert_ne!(graph(root.path()).report().input_hash, actual_pin);
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
    }

    #[test]
    #[ignore = "manual serialization-only comparison; not a Node/Bun runtime benchmark"]
    fn evidence_serialization_manual_comparison() {
        use std::hint::black_box;
        use std::time::Instant;

        let root = tempfile::tempdir().unwrap();
        let entry = (0..MAX_MODULES - 1)
            .map(|index| format!("import './mod-{index:03}.mjs';\n"))
            .collect::<String>();
        let shared = (0..15)
            .map(|index| format!("import './mod-{index:03}.mjs';\n"))
            .collect::<String>();
        put(root.path(), "app.mjs", &entry);
        for index in 0..MAX_MODULES - 1 {
            put(root.path(), &format!("mod-{index:03}.mjs"), &shared);
        }
        let captured = graph(root.path());
        let mut report = captured.report().clone();
        report.input_hash.clear();
        assert_eq!(report.modules.len(), MAX_MODULES);
        assert_eq!(report.edges.len(), 4080);
        let bytes = serde_json::to_vec(&report).unwrap().len();

        let materialized = || {
            let start = Instant::now();
            let encoded = serde_json::to_vec(black_box(&report)).unwrap();
            let mut hash = Sha256::new();
            hash.update(HASH_DOMAIN);
            hash.update(&encoded);
            let digest = black_box(hash.finalize());
            (start.elapsed(), encoded.capacity(), digest)
        };
        let streamed = || {
            let start = Instant::now();
            let mut hash = Sha256::new();
            hash.update(HASH_DOMAIN);
            let count = serialize_evidence(black_box(&report), MAX_EVIDENCE_BYTES, |part| {
                hash.update(part);
            })
            .unwrap();
            let digest = black_box(hash.finalize());
            (start.elapsed(), count, digest)
        };
        let mut materialized_samples = Vec::new();
        let mut streamed_samples = Vec::new();
        let mut max_capacity = 0;
        for sample in 0..24 {
            // Alternate order to avoid assigning all early/cold samples to
            // one implementation. Timings never determine test acceptance.
            let (old, new) = if sample % 2 == 0 {
                (materialized(), streamed())
            } else {
                let new = streamed();
                (materialized(), new)
            };
            assert_eq!(old.2, new.2);
            assert_eq!(new.1, bytes);
            max_capacity = max_capacity.max(old.1);
            materialized_samples.push(old.0.as_micros());
            streamed_samples.push(new.0.as_micros());
        }
        materialized_samples.sort_unstable();
        streamed_samples.sort_unstable();
        eprintln!(
            "serialization-only comparison: report_bytes={bytes}, samples=24, \
             materialized_max_buffer_capacity={max_capacity}, \
             materialized_median_us={}, streamed_median_us={}; \
             this does not measure native execution or Node/Bun parity",
            materialized_samples[12], streamed_samples[12]
        );
    }

    #[test]
    fn static_import_reexport_cycles_and_diamonds_capture_each_identity_once() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; export * from './b.mjs';",
        );
        put(root.path(), "a.mjs", "export {x} from './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(
            root.path(),
            "shared.mjs",
            "import './app.mjs'; export const x=1;",
        );
        let g = graph(root.path());
        assert_eq!(paths(&g), ["a.mjs", "app.mjs", "b.mjs", "shared.mjs"]);
        assert_eq!(g.report.edges.len(), 5);
        assert!(g.report.fully_resolved);
        assert!(!g.report.runtime_completeness);
    }

    #[test]
    fn mixed_import_and_require_use_their_own_conditions() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import 'dual'; import './bridge.cjs';",
        );
        put(root.path(), "bridge.cjs", "module.exports=require('dual');");
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./esm.mjs","require":"./cjs.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/esm.mjs",
            "export default 1;",
        );
        put(
            root.path(),
            "node_modules/dual/cjs.cjs",
            "module.exports=1;",
        );
        let g = graph(root.path());
        assert_eq!(g.report.modules.len(), 4);
        assert!(g.report.fully_resolved);
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| !e.mappings.is_empty())
                .count(),
            2
        );
    }

    #[test]
    fn script_entry_commits_the_goal_and_preserves_import_formats_and_bytes() {
        let root = tempfile::tempdir().unwrap();
        let source = "var answer = 42; import('./helper.js');";
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        put(root.path(), "entry.js", source);
        put(root.path(), "helper.js", "export const total = 42;");
        let ordinary = capture(root.path(), "entry.js", GraphOptions::default()).unwrap();
        let script = GraphOptions {
            script_entry: true,
            ..GraphOptions::default()
        };
        let captured = capture(root.path(), "entry.js", script.clone()).unwrap();
        assert!(captured.report.fully_resolved);
        assert_eq!(ordinary.report.edges, captured.report.edges);
        assert_ne!(ordinary.report.input_hash, captured.report.input_hash);
        let capsule = capsule::encode(&captured).unwrap();
        put(root.path(), "entry.js", "throw 'not part of the capture';");
        let restored = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(restored.report, captured.report);
        assert!(restored.report.options.script_entry);
        assert_eq!(
            restored.source_bytes(&restored.report.resolved_entrypoint),
            Some(source.as_bytes())
        );
        assert_eq!(restored.report.modules.len(), 2);
        for module in &restored.report.modules {
            let expected = if module.id == restored.report.resolved_entrypoint {
                "script"
            } else {
                "module"
            };
            assert_eq!(module.format_hint, expected);
        }
        for (name, text) in [("data.json", "{}"), ("typed.ts", "const n: number = 1;")] {
            put(root.path(), name, text);
            let error = capture(root.path(), name, script.clone())
                .err()
                .expect("a Script flag cannot recategorize typed data");
            assert_eq!(error.code, "ERR_MODULE_REGISTRY_FORMAT");
        }
    }

    #[test]
    fn node_builtins_follow_manifest_order_and_replay_with_all_operator_slots() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        put(dir, "app.mjs", "import '#rates'; import './cart.cjs';");
        put(
            dir,
            "cart.cjs",
            "require.resolve('billing'); require('billing'); require('#rates');",
        );
        put(
            dir,
            "package.json",
            r##"{"imports":{"#rates":{"node-addons":"billing","default":"./old.cjs"}}}"##,
        );
        put(
            dir,
            "node_modules/billing/package.json",
            r#"{"exports":{"module-sync":{"require":"./c.cjs","import":"./e.mjs"},"default":"./old.cjs"}}"#,
        );
        for name in ["c.cjs", "e.mjs", "old.cjs"] {
            put(dir, &format!("node_modules/billing/{name}"), "");
        }
        put(dir, "old.cjs", "");
        let mut encoded = Vec::new();
        for count in [0, 62] {
            let g = capture(
                dir,
                "app.mjs",
                GraphOptions {
                    additional_conditions: (0..count).map(|i| format!("test-{i}")).collect(),
                    ..GraphOptions::default()
                },
            )
            .unwrap();
            assert!(g.report.fully_resolved);
            assert_eq!(
                paths(&g),
                [
                    "app.mjs",
                    "cart.cjs",
                    "node_modules/billing/c.cjs",
                    "node_modules/billing/e.mjs"
                ]
            );
            assert_eq!(g.report.edges.len(), 5);
            for edge in &g.report.edges {
                assert_eq!(edge.conditions.len(), count + 2);
                let expected = match edge.specifier.as_deref().unwrap() {
                    "#rates" => &["node-addons", "module-sync"][..],
                    "billing" => &["module-sync"][..],
                    "./cart.cjs" => continue,
                    other => panic!("unexpected dependency {other}"),
                };
                assert_eq!(edge.mappings.len(), expected.len());
                for (mapping, name) in edge.mappings.iter().zip(expected) {
                    assert_eq!(
                        mapping.selection.branch[0],
                        super::super::BranchStep::Condition((*name).into())
                    );
                }
                assert_eq!(
                    edge.target.as_ref().unwrap().path,
                    if edge.importer.path == "app.mjs" {
                        "node_modules/billing/e.mjs"
                    } else {
                        "node_modules/billing/c.cjs"
                    }
                );
            }
            encoded.push((capsule::encode(&g).unwrap(), g));
        }
        for conditions in [vec![], vec!["node".into(), "require".into()]] {
            let explicit = capture(
                dir,
                "app.mjs",
                GraphOptions {
                    conditions: Some(conditions),
                    ..GraphOptions::default()
                },
            )
            .unwrap();
            assert!(explicit.report.fully_resolved);
            assert_eq!(
                paths(&explicit),
                [
                    "app.mjs",
                    "cart.cjs",
                    "node_modules/billing/old.cjs",
                    "old.cjs"
                ]
            );
            encoded.push((capsule::encode(&explicit).unwrap(), explicit));
        }
        put(
            dir,
            "node_modules/billing/package.json",
            r#"{"exports":{"default":"./old.cjs","module-sync":"./e.mjs"}}"#,
        );
        let changed = graph(dir);
        assert!(changed.report.fully_resolved);
        assert_eq!(
            paths(&changed),
            ["app.mjs", "cart.cjs", "node_modules/billing/old.cjs"]
        );
        for (capsule, original) in encoded {
            let restored = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(original.report(), restored.report());
            assert_ne!(original.report.input_hash, changed.report.input_hash);
        }
    }

    #[test]
    fn selecting_node_addons_never_admits_native_code_or_silently_uses_fallback() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        put(dir, "app.mjs", "import 'billing';");
        put(
            dir,
            "node_modules/billing/package.json",
            r#"{"exports":{"node-addons":"./addon.node","default":"./ok.mjs"}}"#,
        );
        put(dir, "node_modules/billing/addon.node", "module.exports=1;");
        put(dir, "node_modules/billing/ok.mjs", "");
        let g = graph(dir);
        assert!(!g.report.fully_resolved);
        assert_eq!(paths(&g), ["app.mjs", "node_modules/billing/addon.node"]);
        assert_eq!(g.report.diagnostics[0].code, "UNSUPPORTED_MODULE_FORMAT");
    }

    #[test]
    fn additional_conditions_preserve_import_require_branches_and_offline_identity() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import 'dual'; import './bridge.cjs';",
        );
        put(root.path(), "bridge.cjs", "module.exports=require('dual');");
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"development":{"import":"./dev.mjs","require":"./dev.cjs"},"import":"./prod.mjs","require":"./prod.cjs"}}"#,
        );
        for name in ["dev.mjs", "dev.cjs", "prod.mjs", "prod.cjs"] {
            put(root.path(), &format!("node_modules/dual/{name}"), "");
        }
        let default = graph(root.path());
        let default_options = serde_json::to_string(&default.report.options).unwrap();
        assert_eq!(
            default_options,
            r#"{"symlink_policy":"reject","conditions":null}"#
        );
        assert!(paths(&default).contains(&"node_modules/dual/prod.mjs"));
        assert!(paths(&default).contains(&"node_modules/dual/prod.cjs"));

        let custom = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                additional_conditions: vec![
                    "unused".into(),
                    "development".into(),
                    "development".into(),
                ],
                ..GraphOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            custom.report.options.additional_conditions,
            ["development", "unused"]
        );
        assert_ne!(custom.report.input_hash, default.report.input_hash);
        assert!(paths(&custom).contains(&"node_modules/dual/dev.mjs"));
        assert!(paths(&custom).contains(&"node_modules/dual/dev.cjs"));
        assert!(!paths(&custom).contains(&"node_modules/dual/prod.mjs"));
        for edge in &custom.report.edges {
            assert!(edge.conditions.iter().any(|condition| condition == "node"));
            assert!(
                edge.conditions
                    .iter()
                    .any(|condition| condition == "development")
            );
            let (present, absent) = if edge.kind == LoadKind::Require {
                ("require", "import")
            } else {
                ("import", "require")
            };
            assert!(edge.conditions.iter().any(|condition| condition == present));
            assert!(!edge.conditions.iter().any(|condition| condition == absent));
        }
        let canonical = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                additional_conditions: vec!["development".into(), "unused".into()],
                ..GraphOptions::default()
            },
        )
        .unwrap();
        assert_eq!(custom.report(), canonical.report());
        let encoded = capsule::encode(&custom).unwrap();
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":"./prod.mjs"}"#,
        );
        let restored = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(custom.report(), restored.report());
    }

    #[test]
    fn additional_conditions_validate_even_without_dependency_edges() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const value = 1;");
        let overflow = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                conditions: Some((0..64).map(|i| format!("c{i}")).collect()),
                additional_conditions: vec!["another".into()],
                ..GraphOptions::default()
            },
        );
        assert_eq!(
            overflow.err().unwrap().code,
            "ERR_INVALID_PACKAGE_CONDITIONS"
        );
        for additional_conditions in [
            vec![String::new()],
            vec!["bad\nname".into()],
            vec!["x".repeat(129)],
            vec!["condition".into(); 63],
        ] {
            let error = capture(
                root.path(),
                "app.mjs",
                GraphOptions {
                    additional_conditions,
                    ..GraphOptions::default()
                },
            )
            .err()
            .unwrap();
            assert_eq!(error.code, "ERR_INVALID_PACKAGE_CONDITIONS");
        }
    }

    #[test]
    fn literals_are_decoded_but_comments_and_string_decoys_are_not_edges() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "// import 'missing'\nconst s=\"require('missing')\"; import './li\\u0062.mjs'; import(`./other.mjs`);",
        );
        put(root.path(), "lib.mjs", "export default 1;");
        put(root.path(), "other.mjs", "");
        let g = graph(root.path());
        assert_eq!(g.report.edges.len(), 2);
        assert!(g.report.fully_resolved);
        assert_eq!(g.report.edges[1].kind, LoadKind::DynamicImport);
    }

    #[test]
    fn block_scan_matches_full_walk_on_commander_and_verifier_sdk() {
        for (path, count, first, last) in [
            (
                "tests/fixtures/migrate_corpora/commander_command_v12_1_0.js",
                10,
                "node:events",
                "./suggestSimilar",
            ),
            (
                "sdk/verifier/bindings/javascript/franken_verifier.mjs",
                5,
                "node:child_process",
                "node:fs",
            ),
        ] {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let text = std::fs::read_to_string(root.join(path)).unwrap();
            let (loads, notices, analyzed) = compare_block_walks(&text);
            assert!(analyzed && notices.is_empty(), "{path}: {notices:?}");
            assert_eq!(loads.len(), count, "{path}");
            assert_eq!(loads[0].specifier.as_deref(), Some(first));
            assert_eq!(loads[count - 1].specifier.as_deref(), Some(last));
        }
    }

    fn compare_block_walks(text: &str) -> Scan {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(text, None).unwrap();
        assert!(!tree.root_node().has_error());
        let walk = |original, used| {
            let mut budget = Budget {
                ast_nodes: used,
                ..Budget::default()
            };
            let result = scan_tree(
                &tree,
                text,
                SourceLanguage::JavaScript,
                &mut budget,
                &BTreeMap::new(),
                original,
            );
            (
                result,
                budget.ast_nodes,
                budget.sites,
                budget.search_path_bytes,
            )
        };
        let full = walk(false, 0);
        assert_eq!(walk(true, 0), full);
        let exact = MAX_AST_NODES - full.1;
        assert_eq!(walk(true, exact), walk(false, exact));
        for start in [exact + 1, MAX_AST_NODES - 8] {
            let fast = walk(true, start);
            assert_eq!(fast, walk(false, start));
            assert_eq!(fast.0.unwrap_err().code, "ERR_MODULE_GRAPH_LIMIT");
        }
        full.0.unwrap()
    }

    #[test]
    fn block_scan_preserves_loader_aliases_and_nested_diagnostics() {
        let plain =
            "const label = record.name.trim(); record.total += label.length + record.entries;";
        for (binding, call, specifier) in [
            ("", "require('./direct.cjs')", "./direct.cjs"),
            ("", "module['re' + 'quire']('./computed')", "./computed"),
            ("", "import('./dynamic.mjs')", "./dynamic.mjs"),
            ("", "require.resolve('./entry.js')", "./entry.js"),
            ("const fetcher = require;", "fetcher('./a')", "./a"),
            ("const locate = require.resolve;", "locate('./b')", "./b"),
        ] {
            let text = format!(
                "{binding} function load(record) {{ if (record.left) {{ {plain} }}
                 if (record.right) {{ {plain} return {call}; }} {{ {plain} }} }}"
            );
            let (loads, _, _) = compare_block_walks(&text);
            assert_eq!(loads.len(), 1, "{text}");
            assert_eq!(loads[0].specifier.as_deref(), Some(specifier));
        }
        for body in [
            "return eval(record.code);",
            "return Function(record.code);",
            "return createRequire(record.name);",
            r#"return record["create\x52equire"];"#,
            "return module[record.method];",
            "return import.meta;",
            "return <Widget />;",
            "return require;",
        ] {
            let text = format!("function decode(record) {{ {plain} {body} }}");
            let (_, notices, _) = compare_block_walks(&text);
            assert!(!notices.is_empty(), "{body}");
        }
    }

    #[test]
    fn block_scan_advances_past_each_obstruction_in_source_order() {
        let inner =
            "const name = record.name.trim(); record.total += name.length + record.entries;";
        let text = format!(
            "{{ {{ {inner} }} {{ {inner} eval(record.code); }} {{ {inner} }} }}
             {{ {inner} require('./tail'); }}"
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&text, None).unwrap();
        let root = tree.root_node();
        let group = root.named_child(0).unwrap();
        let mut blocks = BlockScan::default();
        assert!(!blocks.inert(group, text.as_bytes()));
        assert_eq!(blocks.obstruction, text.find("eval"));
        for index in 0..3 {
            assert_eq!(
                blocks.inert(group.named_child(index).unwrap(), text.as_bytes()),
                index != 1
            );
        }
        assert!(!blocks.inert(root.named_child(1).unwrap(), text.as_bytes()));
        assert_eq!(blocks.obstruction, text.find("require"));
        let (loads, notices, _) = compare_block_walks(&text);
        assert_eq!(loads[0].specifier.as_deref(), Some("./tail"));
        assert_eq!(notices[0].code, "DYNAMIC_CODE_OR_LOADER");
    }

    #[test]
    fn computed_module_require_captures_exact_loader_names() {
        for (language, source) in [
            (
                SourceLanguage::JavaScript,
                "module['require']('./dep.cjs');",
            ),
            (
                SourceLanguage::JavaScript,
                r#"module["requ\u0069re"]('./dep.cjs');"#,
            ),
            (
                SourceLanguage::JavaScript,
                "((module)['re' + 'quire'])('./dep.cjs');",
            ),
            (
                SourceLanguage::JavaScript,
                "module[`re${'quire'}`]('./dep.cjs');",
            ),
            (
                SourceLanguage::TypeScript,
                "((module as Module)['require'] as Loader)('./dep.cjs');",
            ),
            (
                SourceLanguage::TypeScript,
                "module[('re' + 'quire') as string]!('./dep.cjs');",
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 1, "{source}: {loads:?}");
            assert_eq!(loads[0].kind, LoadKind::Require, "{source}");
            assert_eq!(loads[0].specifier.as_deref(), Some("./dep.cjs"), "{source}");
        }
    }

    #[test]
    fn computed_module_require_does_not_hide_loader_escape_or_mutation() {
        for source in [
            "const load = module['require']; load('./hidden.cjs');",
            "save(module['require']);",
            "module['require'] = replacement;",
            "delete module['require'];",
            "module['re' + 'quire'].call(module, './hidden.cjs');",
            "module['require']['apply'](module, ['./hidden.cjs']);",
            "module['require'].resolve('./hidden.cjs');",
            "(module['require'] as Loader).call(module, './hidden.cjs');",
            "typeof (module['require'] = replacement);",
            "typeof (0, module['require']);",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "INDIRECT_REQUIRE"),
                "computed spelling cannot conceal indirect loader use: {source}: {notices:?}"
            );
        }
    }

    #[test]
    fn computed_module_require_keeps_missing_and_unknown_requests_incomplete() {
        let root = tempfile::tempdir().unwrap();
        for (source, state) in [
            ("module['require'](request);", EdgeState::NonLiteral),
            ("module['require']('./absent.cjs');", EdgeState::Unresolved),
        ] {
            put(root.path(), "app.cjs", source);
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{source}");
            assert_eq!(captured.report().edges.len(), 1, "{source}");
            assert_eq!(
                captured.report().edges[0].kind,
                LoadKind::Require,
                "{source}"
            );
            assert_eq!(captured.report().edges[0].state, state, "{source}");
        }
    }

    #[test]
    fn computed_module_members_require_exact_names_but_preserve_dynamic_exports() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "const method='require'; module[method]('./hidden.cjs');",
            "module[flag ? 'require' : 'other']('./hidden.cjs');",
            "module[selectMethod()]('./hidden.cjs');",
            "const load=module[method]; load('./hidden.cjs');",
            "typeof module[method];",
            "(module as Module)[method]('./hidden.cjs');",
        ] {
            put(root.path(), "app.cts", source);
            let captured = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{source}");
            assert!(
                captured
                    .report()
                    .diagnostics
                    .iter()
                    .any(|notice| notice.code == "INDIRECT_REQUIRE"),
                "unknown member may expose the loader: {source}: {:?}",
                captured.report()
            );
        }
        for source in [
            "module['exports'] = {answer: 42}; console.log(module['id']);",
            "module['ex' + 'ports'][name] = 42; console.log(module.id);",
            "module.exports[name] = module['exports'][name];",
            "module[0]; module[1n]; module[(2)]; module[true]; module[false]; module[null];",
        ] {
            put(root.path(), "app.cjs", source);
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(
                captured.report().fully_resolved,
                "{source}: {:?}",
                captured.report()
            );
            assert!(captured.report().edges.is_empty(), "{source}");
        }
    }

    fn scan_string_request(expression: &str, language: SourceLanguage) -> Option<String> {
        let mut values = scan_string_requests(expression, language);
        assert_eq!(values.len(), 1, "{expression}: {values:?}");
        values.pop().unwrap()
    }

    fn scan_string_requests(expression: &str, language: SourceLanguage) -> Vec<Option<String>> {
        let source = format!("require({expression});");
        scan_source_requests(&source, language)
    }

    fn scan_source_requests(source: &str, language: SourceLanguage) -> Vec<Option<String>> {
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            language,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed, "{source}: {notices:?}");
        assert!(notices.is_empty(), "{source}: {notices:?}");
        loads.into_iter().map(|load| load.specifier).collect()
    }

    #[test]
    fn module_dispatch_tables_capture_own_finite_properties_and_string_aliases() {
        for (source, language, expected) in [
            (
                "const table={dev:'./dev.cjs'}; let key='dev'; require(table[key]);",
                SourceLanguage::JavaScript,
                vec!["./dev.cjs"],
            ),
            (
                "const prefix='./'; const table=[prefix+'dev.cjs', /* prod */ './prod.cjs',]; require(table[0]); require.resolve(table[flag ? 1 : '0']); import(table['1']);",
                SourceLanguage::JavaScript,
                vec!["./dev.cjs", "./dev.cjs", "./prod.cjs", "./prod.cjs"],
            ),
            (
                "const table=['./one.cjs','./two.cjs'] as const; require(table[(1 as const)]);",
                SourceLanguage::TypeScript,
                vec!["./two.cjs"],
            ),
            (
                "const targets={dev:'./dev.cjs',prod:'./prod.cjs'}; const key=active?'dev':'prod'; const selected=targets[key]; const alias=selected; require(alias); require.resolve(targets.dev); import(targets['prod']);",
                SourceLanguage::JavaScript,
                vec!["./dev.cjs", "./prod.cjs", "./dev.cjs", "./prod.cjs"],
            ),
            (
                "const prefix='./'; const parts={prefix,suffix:'.cjs',leaf:flag?'one':'two'}; require(parts.prefix+parts.leaf+parts.suffix);",
                SourceLanguage::JavaScript,
                vec![],
            ),
            (
                "const prefix='./'; const parts={prefix:prefix,suffix:'.cjs',leaf:flag?'one':'two'}; require(parts.prefix+parts.leaf+parts.suffix);",
                SourceLanguage::JavaScript,
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "'use strict'; const targets={dev:'./dev.cjs',prod:'./prod.cjs'}; function load(kind){return require(targets[kind]);} load('dev'); load('prod');",
                SourceLanguage::JavaScript,
                vec!["./dev.cjs", "./prod.cjs"],
            ),
            (
                "const targets={one:'./one.cjs',two:'./two.cjs'} as const; const key=('one' as const); require((targets as Record<string,string>)[key]);",
                SourceLanguage::TypeScript,
                vec!["./one.cjs"],
            ),
            (
                "const targets={'d\\u0065v':'./dev.cjs','☃':'./snow.cjs'}; require(targets.dev); require(targets['☃']);",
                SourceLanguage::JavaScript,
                vec!["./dev.cjs", "./snow.cjs"],
            ),
        ] {
            let actual = scan_source_requests(source, language);
            if expected.is_empty() {
                assert_eq!(actual, [None], "shorthand needs a separate object proof");
            } else {
                assert_eq!(
                    actual,
                    expected
                        .into_iter()
                        .map(|value| Some(value.to_owned()))
                        .collect::<Vec<_>>(),
                    "{source}",
                );
            }
        }
    }

    #[test]
    fn module_dispatch_tables_refuse_mutation_aliases_escape_and_unproved_keys() {
        for interference in [
            "table.dev='./other.cjs';",
            "if(false){table.dev='./other.cjs';}",
            "function later(){table.dev='./other.cjs';}",
            "table['dev'] += '.cjs';",
            "table.dev++;",
            "delete table.dev;",
            "([table.dev]=values);",
            "({value:table.dev}=values);",
            "for(table.dev of values){}",
            "table={dev:'./other.cjs'};",
            "const alias=table;",
            "save(table);",
            "module.exports=table;",
            "export {table};",
            "Object.assign(table,{dev:'./other.cjs'});",
            "Object.defineProperty(table,'dev',{get(){return './other.cjs'}});",
            "Object.setPrototypeOf(table,other);",
            "Object.keys(table);",
            "Reflect.get(table,'dev');",
            "const {dev}=table;",
            "function nested(table){}",
            "function nested({table}){}",
            "const nested=table=>0;",
            "try{}catch(table){}",
            "{ const table={dev:'./other.cjs'}; }",
            "table[unknown];",
            "table.missing;",
            "table.__proto__;",
            "table.constructor;",
            "table?.dev;",
            "table.d\\u0065v;",
        ] {
            let source =
                format!("const table={{dev:'./dev.cjs'}}; {interference} require(table.dev);");
            assert_eq!(
                scan_source_requests(&source, SourceLanguage::JavaScript),
                [None],
                "unproved table must not retain a partial route: {source}",
            );
        }
        for source in [
            "let table={dev:'./dev.cjs'}; require(table.dev);",
            "const table={get dev(){return './dev.cjs'}}; require(table.dev);",
            "const table={...other,dev:'./dev.cjs'}; require(table.dev);",
            "const table={dev:'./one.cjs','dev':'./two.cjs'}; require(table.dev);",
            "const table={dev:'./one.cjs','d\\u0065v':'./two.cjs'}; require(table.dev);",
            "const table={['dev']:'./dev.cjs'}; require(table.dev);",
            "const table={__proto__:null,dev:'./dev.cjs'}; require(table.dev);",
            "const table={'__pr\\u006fto__':'./proto.cjs',dev:'./dev.cjs'}; require(table.dev);",
            "const table={dev:unknown}; require(table.dev);",
            "const table=Object.freeze({dev:'./dev.cjs'}); require(table.dev);",
            "const table=[,'./dev.cjs']; require(table[0]);",
            "const table=['./dev.cjs',,]; require(table[0]);",
            "const table=[...paths,'./dev.cjs']; require(table[0]);",
            "const table=['./dev.cjs']; require(table[1]);",
            "const table=['./dev.cjs']; require(table[flag ? 0 : 1]);",
            "const table=['./dev.cjs']; require(table[unknown]);",
            "const table=['./dev.cjs']; table[0]='./other.cjs'; require(table[0]);",
            "const table=['./dev.cjs']; table.push('./other.cjs'); require(table[0]);",
            "const table=['./dev.cjs']; consume(table); require(table[0]);",
            "const table=['./dev.cjs']; require(table.length);",
            "const table=['./dev.cjs']; require(table.constructor);",
            "require(table.dev); const table={dev:'./dev.cjs'};",
            "const table={dev:name}; const name='./dev.cjs'; require(table.dev);",
            "const name='./dev.cjs'; const table={dev:name}; name='./other.cjs'; require(table.dev);",
            "const table={dev:'./dev.cjs'}; let key='dev'; key=runtime; require(table[key]);",
            "const table={dev:'./dev.cjs'}; require(table[flag?'dev':'missing']);",
            "const table={dev:'./dev.cjs'}; require(table[()=>'dev']);",
            "const table={dev:'./dev.cjs'}; require(table[(sideEffect(),'dev')]);",
            "function nested(){const table={dev:'./dev.cjs'}; return require(table.dev);}",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                [None],
                "{source}",
            );
        }
    }

    #[test]
    fn module_dispatch_tables_bound_properties_choices_copy_work_and_graph_sites() {
        let properties = (0..MAX_STRING_ALTERNATIVES)
            .map(|index| format!("p{index}:'./dep-{index:02}.cjs'"))
            .collect::<Vec<_>>()
            .join(",");
        let mut keys = format!("'p{}'", MAX_STRING_ALTERNATIVES - 1);
        for index in (0..MAX_STRING_ALTERNATIVES - 1).rev() {
            keys = format!("flag?'p{index}':({keys})");
        }
        let source = format!("const table={{{properties}}}; require(table[{keys}]);");
        assert_eq!(
            scan_source_requests(&source, SourceLanguage::JavaScript),
            (0..MAX_STRING_ALTERNATIVES)
                .map(|index| Some(format!("./dep-{index:02}.cjs")))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            scan_source_requests(
                &format!("const table={{{properties},extra:'./extra.cjs'}}; require(table.p0);"),
                SourceLanguage::JavaScript,
            ),
            [None],
        );
        let choices = |prefix: &str| {
            let mut value = format!("'./{prefix}-16.cjs'");
            for index in (0..16).rev() {
                value = format!("flag?'./{prefix}-{index:02}.cjs':({value})");
            }
            value
        };
        assert_eq!(
            scan_source_requests(
                &format!(
                    "const table={{a:{},b:{}}}; require(table[flag?'a':'b']);",
                    choices("a"),
                    choices("b")
                ),
                SourceLanguage::JavaScript,
            ),
            [None],
            "the union of property values also shares the finite-choice bound",
        );
        let large_properties = (0..20)
            .map(|index| format!("p{index}:'{}'", "x".repeat(super::super::MAX_PATH)))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            scan_source_requests(
                &format!("const table={{{large_properties}}}; require(table.p0);"),
                SourceLanguage::JavaScript,
            ),
            [None],
        );
        let source = "const table={a:'./one.cjs',b:'./two.cjs'}; require(table[flag?'a':'b']);";
        for mut budget in [
            Budget {
                ast_nodes: MAX_AST_NODES - 1,
                ..Budget::default()
            },
            Budget {
                sites: MAX_SITES - 1,
                ..Budget::default()
            },
        ] {
            assert_eq!(
                scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut budget
                )
                .unwrap_err()
                .code,
                "ERR_MODULE_GRAPH_LIMIT",
            );
        }
    }

    #[test]
    fn module_dispatch_tables_keep_exact_routes_capsule_bytes_and_missing_dependencies() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = "const table={one:'./one.cjs',optional:'optional'}; const targets=['./one.cjs','./two.cjs']; require(table.one); require(targets[flag?0:1]); try{require(table.optional)}catch(error){}";
        put(root.path(), "app.cjs", source);
        put(root.path(), "one.cjs", "module.exports='one';");
        put(root.path(), "two.cjs", "module.exports='two';");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert_eq!(
            graph
                .report()
                .edges
                .iter()
                .filter(|edge| edge.state == EdgeState::Unresolved)
                .count(),
            1,
        );
        assert_eq!(paths(&graph), ["app.cjs", "one.cjs", "two.cjs"]);
        let pin = graph.report().input_hash.clone();
        let original_report = serde_json::to_value(graph.report()).unwrap();
        let encoded = capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "one.cjs",
            "throw Error('live source reopened');",
        );
        put(
            root.path(),
            "two.cjs",
            "throw Error('live source reopened');",
        );
        put(
            root.path(),
            "node_modules/optional/index.js",
            "module.exports='newly installed';",
        );
        let restored = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(
            serde_json::to_value(restored.report()).unwrap(),
            original_report
        );
        let registry = PinnedModuleRegistry::new(restored, &pin).unwrap();
        let entry = registry.entrypoint();
        let one = registry
            .lookup(Some(entry), "./one.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(one.source(), "module.exports='one';");
        for (referrer, request, style) in [
            (Some(entry), "./uncaptured.cjs", RequestStyle::Require),
            (Some(entry), "./one.cjs", RequestStyle::Import),
            (Some(one.id()), "./two.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(referrer, request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE",
            );
        }
        assert_eq!(
            registry
                .lookup(Some(entry), "optional", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND",
        );
        let changed = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_ne!(changed.report().input_hash, pin);
    }

    #[test]
    fn module_dispatch_tables_refuse_capsules_with_older_incomplete_analysis() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "const table={dep:'./dep.cjs'}; require(table.dep);",
        );
        put(root.path(), "dep.cjs", "module.exports=42;");
        for retain_dependency in [false, true] {
            let mut graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let current_pin = graph.report().input_hash.clone();
            // Reproduce the earlier scanner's opaque request, without changing
            // its source bytes. A capsule pin authenticates that old analysis;
            // it cannot silently authorize the newly inferred dependency.
            assert_eq!(graph.report.edges.len(), 1);
            let edge = &mut graph.report.edges[0];
            edge.state = EdgeState::NonLiteral;
            edge.specifier = None;
            edge.target = None;
            edge.mappings.clear();
            graph.report.fully_resolved = false;
            graph
                .report
                .modules
                .retain(|module| module.id.path == "app.cjs");
            graph.sources.retain(|id, _| id.path == "app.cjs");
            if !retain_dependency {
                graph.report.probes.retain(|probe| probe.path != "dep.cjs");
                graph.inputs.remove("dep.cjs");
            }
            graph.report.input_hash.clear();
            graph.report.input_hash = compute_input_hash(&graph.report).unwrap();
            assert_ne!(graph.report.input_hash, current_pin);
            let encoded = capsule::encode(&graph).unwrap();
            assert_eq!(
                capsule::replay(encoded.bytes(), encoded.digest())
                    .err()
                    .unwrap()
                    .code,
                if retain_dependency {
                    "ERR_MODULE_CAPSULE_REPLAY_MISMATCH"
                } else {
                    "ERR_MODULE_CAPSULE_INPUT_MISSING"
                },
                "even a self-consistent capsule cannot upgrade its retained analysis",
            );
        }
    }

    #[test]
    fn const_request_strings_capture_prior_primitives_through_all_load_consumers() {
        for (source, language, expected) in [
            (
                "const prefix='./', leaf='dep', suffix='.cjs'; const target=prefix+leaf+suffix; const alias=(target); require(alias); require.resolve(target); import(target);",
                SourceLanguage::JavaScript,
                vec!["./dep.cjs", "./dep.cjs", "./dep.cjs"],
            ),
            (
                "const leaf=flag?'one':'two'; const target=`./${leaf}.cjs`; require(target);",
                SourceLanguage::JavaScript,
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "const target='./dep.cjs'; const load=require; function nested(){return load(target);} console.log(target.length, {target});",
                SourceLanguage::JavaScript,
                vec!["./dep.cjs"],
            ),
            (
                "import {createRequire as make} from 'node:module'; const load=make(import.meta.url); const target='./dep.cjs'; load(target); load.resolve(target);",
                SourceLanguage::JavaScript,
                vec!["node:module", "./dep.cjs", "./dep.cjs"],
            ),
            (
                "type target = string; const target=('./dep.cjs' as const); require((target satisfies string)!); export {target};",
                SourceLanguage::TypeScript,
                vec!["./dep.cjs"],
            ),
            (
                "const prefix=<string>'./'; const leaf=<string>(flag?'one.cjs':'two.cjs'); const target=<string>(prefix+leaf); require(<string>target); require.resolve(<string>target); import(<string>target);",
                SourceLanguage::TypeScript,
                vec![
                    "./one.cjs",
                    "./two.cjs",
                    "./one.cjs",
                    "./two.cjs",
                    "./one.cjs",
                    "./two.cjs",
                ],
            ),
            (
                "const high='\\uD83D', low='\\uDE00'; const target='./'+high+low+'.cjs'; require(target);",
                SourceLanguage::JavaScript,
                vec!["./😀.cjs"],
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                expected
                    .into_iter()
                    .map(|value| Some(value.to_owned()))
                    .collect::<Vec<_>>(),
                "{source}",
            );
        }
    }

    #[test]
    fn lexical_const_request_strings_capture_function_blocks_and_exports() {
        for (source, language, expected) in [
            (
                "{const target='./dep.cjs'; require(target); require.resolve(target);}",
                SourceLanguage::JavaScript,
                vec!["./dep.cjs", "./dep.cjs"],
            ),
            (
                "function nested(){const target='./dep.cjs'; return require(target);}",
                SourceLanguage::JavaScript,
                vec!["./dep.cjs"],
            ),
            (
                "const prefix='./'; function nested(){const leaf=flag?'one':'two'; const target=`${prefix}${leaf}.cjs`; return ()=>require(target);}",
                SourceLanguage::JavaScript,
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "const loader={load(){const target='./dep.cjs'; return require(target);}};",
                SourceLanguage::JavaScript,
                vec!["./dep.cjs"],
            ),
            (
                "async function load(){const target='./dep.mjs'; return import(target);}",
                SourceLanguage::JavaScript,
                vec!["./dep.mjs"],
            ),
            (
                "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); function nested(){const target='./dep.cjs'; return load(target);}",
                SourceLanguage::JavaScript,
                vec!["node:module", "./dep.cjs"],
            ),
            (
                "export const target='./dep.mjs'; import(target);",
                SourceLanguage::JavaScript,
                vec!["./dep.mjs"],
            ),
            (
                "function load(){type target=string; const target=('./dep.cjs' as const); return require((target satisfies string)!);}",
                SourceLanguage::TypeScript,
                vec!["./dep.cjs"],
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                expected
                    .into_iter()
                    .map(|value| Some(value.to_owned()))
                    .collect::<Vec<_>>(),
                "{source}",
            );
        }
    }

    #[test]
    fn lexical_const_request_strings_never_escape_scope_or_skip_binding_proof() {
        for source in [
            "{const target='./dep.cjs';} require(target);",
            "{const target='./dep.cjs';} {require(target);}",
            "function first(){const target='./dep.cjs';} function second(){return require(target);}",
            "function nested(){const target='./dep.cjs';} require(target);",
            "{const target='./dep.cjs';} const alias=target; require(alias);",
            "{require(target); const target='./dep.cjs';}",
            "function nested(){const first=second; const second='./dep.cjs'; return require(first);}",
            "function nested(){const target='./dep.cjs'; target='./other.cjs'; return require(target);}",
            "function nested(target){{const target='./dep.cjs'; return require(target);}}",
            "function nested(){const target='./dep.cjs'; function shadow(target){} return require(target);}",
            "function nested(){const target=flag?'./dep.cjs':unknown; return require(target);}",
            "function first(){const target='./dep.cjs'; return require(target);} function second(){const target='./other.cjs';}",
            "for(const target of ['./dep.cjs']){require(target);}",
            "switch(flag){case 1: const target='./dep.cjs'; require(target);}",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "unproved lexical binding: {source}",
            );
        }
    }

    #[test]
    fn private_dependency_routers_capture_all_direct_finite_calls() {
        for (source, expected) in [
            (
                "function load(name){return require(name);} load('./one.cjs'); load('./two.cjs');",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "const prefix='./'; function load(leaf){const target=prefix+leaf+'.cjs'; return require(target);} load(flag?'one':'two');",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "function locate(name,unused){return require.resolve(name);} locate('./asset.txt',{}); (locate)('./second.txt',unknown);",
                vec!["./asset.txt", "./second.txt"],
            ),
            (
                "async function load(name){return import(name);} load('./one.mjs'); load('./two.mjs');",
                vec!["./one.mjs", "./two.mjs"],
            ),
            (
                "function locate(name){return import.meta.resolve(name);} locate('./asset.txt');",
                vec!["./asset.txt"],
            ),
            (
                "const local=require; function load(name){return local(name);} module.exports=()=>load('./one.cjs');",
                vec!["./one.cjs"],
            ),
            (
                "import {createRequire} from 'node:module'; const local=createRequire(import.meta.url); function load(name){return local(name);} load('./one.cjs');",
                vec!["node:module", "./one.cjs"],
            ),
            (
                "load('./one.cjs'); function load(name){return require(name);} load('./one.cjs');",
                vec!["./one.cjs"],
            ),
        ] {
            assert_eq!(
                scan_source_requests(
                    &format!("'use strict'; {source}"),
                    SourceLanguage::JavaScript
                ),
                expected
                    .into_iter()
                    .map(|value| Some(value.into()))
                    .collect::<Vec<_>>(),
                "{source}",
            );
        }
    }

    #[test]
    fn private_arrow_and_typed_routers_capture_only_observed_call_arguments() {
        for (source, language) in [
            (
                "'use strict'; const load = name => require(name); load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "export {}; const load = async (unused, name) => import(name); load(1,'./one.cjs'); load(2,'./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const load = (name) => {'use strict';return require.resolve(name)}; load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "'use strict'; const load = (name: string): Promise<unknown> => import(name); load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::TypeScript,
            ),
            (
                "'use strict'; function load(n: number,name: string) {return require(name)} load(1,'./one.cjs'); load(2,'./two.cjs');",
                SourceLanguage::TypeScript,
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                vec![Some("./one.cjs".into()), Some("./two.cjs".into())],
                "{source}"
            );
        }
        for source in [
            "load('./early.cjs'); const load = name => require(name);",
            "let load = name => require(name); load('./one.cjs');",
            "const load = name => require(name); exports.load = load; load('./one.cjs');",
            "const load = name => require(name); load('./one.cjs'); load(unknown);",
            "const load = (name='./default.cjs') => require(name); load();",
            "const load = name => require(name); function later(name){} load('./one.cjs');",
            "export const load = name => require(name); load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(
                    &format!("'use strict'; {source}"),
                    SourceLanguage::JavaScript
                ),
                vec![None],
                "{source}"
            );
        }
        for source in [
            "function load(this: unknown, name: string){return require(name)} load('./one.cjs');",
            "const load = (name: string = './default.cjs') => require(name); load('./one.cjs');",
            "const load = (name?: string) => require(name); load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(
                    &format!("'use strict'; {source}"),
                    SourceLanguage::TypeScript
                ),
                vec![None],
                "{source}"
            );
        }
    }

    #[test]
    fn private_function_expression_routers_capture_only_observed_call_arguments() {
        for (source, language) in [
            (
                "'use strict'; const load=function(name){return require(name);}; load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const load=function(name){'use strict';return require.resolve(name);}; load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "export {}; const load=async function(unused,name){return import(name);}; load(1,'./one.cjs'); load(2,'./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "export {}; const load=function(name){return import.meta.resolve(name);}; load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "'use strict'; const load=(function(name){return require(name);}); load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "'use strict'; const load=(function(name: string){return require(name);} satisfies Loader); load('./one.cjs'); load('./two.cjs');",
                SourceLanguage::TypeScript,
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                vec![Some("./one.cjs".into()), Some("./two.cjs".into())],
                "{source}",
            );
        }
    }

    #[test]
    fn private_function_expression_router_proof_rejects_unknown_authority() {
        for source in [
            "load('./early.cjs'); const load=function(name){return require(name);};",
            "let load=function(name){return require(name);}; load('./one.cjs');",
            "var load=function(name){return require(name);}; load('./one.cjs');",
            "const load=function recursive(name){return require(name);}; load('./one.cjs');",
            "const load=function(name){return require(name);}; module.exports=load; load('./one.cjs');",
            "export const load=function(name){return require(name);}; load('./one.cjs');",
            "const load=function(name){return require(name);}; const alias=load; load('./one.cjs');",
            "const load=function(name){return require(name);}; load.call(null,'./one.cjs');",
            "const load=function(name){return require(name);}; load.apply(null,['./one.cjs']);",
            "const load=function(name){return require(name);}; new load('./one.cjs');",
            "const load=function(name){return require(name);}; load('./one.cjs'); load(unknown);",
            "const load=function(name){return require(name);}; invoke(); var target='./one.cjs'; function invoke(){load(target||'./hidden.cjs');}",
            "const load=function(name){return require(name);}; load('./one.cjs'); load();",
            "const load=function(name){return require(name);}; load(...['./one.cjs']);",
            "const load=function(name){name='./hidden.cjs';return require(name);}; load('./one.cjs');",
            "const load=function(name){load(name);return require(name);}; load('./one.cjs');",
            "const load=function(name){return require(name);}; function shadow(load){} load('./one.cjs');",
            "const load=function(name){return require(name);}; function shadow(name){} load('./one.cjs');",
            "const load=function(name='./default.cjs'){return require(name);}; load();",
            "const load=function(...names){return require(names[0]);}; load('./one.cjs');",
            "function outer(){const load=function(name){return require(name);};load('./one.cjs');}",
            "const load=function(name){return require(name);};",
        ] {
            assert_eq!(
                scan_source_requests(
                    &format!("'use strict'; {source}"),
                    SourceLanguage::JavaScript,
                ),
                vec![None],
                "unproved function expression: {source}",
            );
        }
        for source in [
            "const load=function(name){return require(name);}; load('./one.cjs');",
            "const load=function(name){'use\\x20strict';return require(name);}; load('./one.cjs');",
            "const load=function(name){arguments[0]='./hidden.cjs';return require(name);}; load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "sloppy function expression was inferred: {source}",
            );
        }
    }

    #[test]
    fn private_dependency_router_proof_refuses_escape_mutation_and_unknown_calls() {
        for source in [
            "function load(name){return require(name);} module.exports=load; load('./one.cjs');",
            "function load(name){return require(name);} export {load}; load('./one.cjs');",
            "export function load(name){return require(name);} load('./one.cjs');",
            "function load(name){return require(name);} const alias=load; load('./one.cjs');",
            "function load(name){return require(name);} load.call(null,'./one.cjs');",
            "function load(name){return require(name);} new load('./one.cjs');",
            "function load(name){return require(name);} load=other; load('./one.cjs');",
            "function load(name){return require(name);} function other(load){} load('./one.cjs');",
            "function load(name){return require(name);} load('./one.cjs'); load(unknown);",
            "function load(name){return require(name);} load('./one.cjs'); load();",
            "function load(name){return require(name);} load('./one.cjs',...rest);",
            "function load(name){return require(name);} load(...['./one.cjs']);",
            "function load(name){name='./hidden.cjs'; return require(name);} load('./one.cjs');",
            "function load(name){function shadow(name){} return require(name);} load('./one.cjs');",
            "function load(name){load(name); return require(name);} load('./one.cjs');",
            "function load(name){return require(name);} function forward(value){return load(value);} forward('./one.cjs');",
            "function load(name='./hidden.cjs'){return require(name);} load('./one.cjs');",
            "function load(...name){return require(name);} load('./one.cjs');",
            "function load({name}){return require(name);} load({name:'./one.cjs'});",
            "const load=function named(name){return require(name);}; load('./one.cjs');",
            "function load(name){return require(name);}",
            "function load(name){return require(name);} load('./one.cjs'); require(name);",
            "function load(name){return require(name);} function other(name){} load('./one.cjs');",
            "function load(name){return require(name);} load(flag?'./one.cjs':unknown);",
        ] {
            let requests = scan_source_requests(
                &format!("'use strict'; {source}"),
                SourceLanguage::JavaScript,
            );
            assert!(
                requests.contains(&None),
                "unproved router: {source}: {requests:?}"
            );
            if !source.ends_with("require(name);") {
                assert!(
                    requests.iter().all(Option::is_none),
                    "partial router: {source}: {requests:?}"
                );
            }
        }
    }

    #[test]
    fn private_dependency_routers_bound_union_copy_work_and_analysis() {
        let mut source = "'use strict'; function load(name){return require(name);}".to_owned();
        for index in 0..MAX_STRING_ALTERNATIVES {
            source.push_str(&format!("load('./variant-{index:02}.cjs');"));
        }
        assert_eq!(
            scan_source_requests(&source, SourceLanguage::JavaScript).len(),
            MAX_STRING_ALTERNATIVES
        );
        source.push_str("load('./overflow.cjs');");
        assert_eq!(
            scan_source_requests(&source, SourceLanguage::JavaScript),
            vec![None]
        );

        let source = "function load(name){return require(name);} load('./dep.cjs');";
        assert_eq!(
            scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget {
                    ast_nodes: MAX_AST_NODES - 1,
                    ..Budget::default()
                }
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT",
        );
        let oversized = format!(
            "function load(name){{return require(name);}}{}",
            "load('./dep.cjs');".repeat(MAX_SITES + 1)
        );
        assert_eq!(
            scan(
                &mut Parser::new(),
                oversized.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default()
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT",
        );
    }

    #[test]
    fn private_dependency_routers_respect_callsite_scope_and_reflection_boundaries() {
        let scoped = "'use strict'; function load(name){return require(name);} {const prefix='./'; const target=prefix+'one.cjs'; load(target);}";
        assert_eq!(
            scan_source_requests(scoped, SourceLanguage::JavaScript),
            vec![Some("./one.cjs".into())]
        );
        for source in [
            "function load(name){return require(name);} load(target); const target='./late.cjs';",
            "function load(name){return require(name);} {const target='./hidden.cjs';} load(target);",
            "function load(name){return require(name);} function forward(){const target='./one.cjs';} load(target);",
            "function* load(name){yield require(name);} load('./one.cjs');",
            "function load(name){return require(name);} const exported={load}; load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(
                    &format!("'use strict'; {source}"),
                    SourceLanguage::JavaScript
                ),
                vec![None],
                "{source}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=42;");
        for reflection in [
            "eval(\"load('./unknown.cjs')\");",
            "Function(\"return load\")();",
        ] {
            put(
                root.path(),
                "app.cjs",
                &format!(
                    "'use strict'; function load(name){{return require(name);}} load('./dep.cjs'); {reflection}",
                ),
            );
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{reflection}");
            assert!(
                captured
                    .report()
                    .diagnostics
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_CODE_OR_LOADER"),
                "{reflection}"
            );
            let pin = captured.report().input_hash.clone();
            assert_eq!(
                registry::PinnedModuleRegistry::new(captured, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE"
            );
        }
    }

    #[test]
    fn private_dependency_routers_require_actual_strict_semantics() {
        for source in [
            "function load(name){'use strict';return require(name);} load('./one.cjs');",
            "/*comment*/ 'another directive'; 'use strict'; function load(name){return require(name);} load('./one.cjs');",
            "function load(name){return require(name);} export const result=load('./one.cjs');",
            "function load(name){return require(name);} export default load('./one.cjs');",
            "export {}; function load(name){return require(name);} load('./one.cjs');",
            "function load(name){return require(name);} const here=import.meta.url; load('./one.cjs');",
            "function load(name){'use strict'; arguments[0]='./hidden.cjs'; return require(name);} load('./one.cjs');",
            "function load(name){'use strict'; (()=>arguments[0]='./hidden.cjs')(); return require(name);} load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![Some("./one.cjs".into())],
                "{source}"
            );
        }
        assert_eq!(
            scan_source_requests(
                "import './side.mjs'; function load(name){return require(name);} load('./one.cjs');",
                SourceLanguage::JavaScript,
            ),
            vec![Some("./side.mjs".into()), Some("./one.cjs".into())]
        );
        for source in [
            "function load(name){return require(name);} load('./one.cjs');",
            "'use\\x20strict'; function load(name){return require(name);} load('./one.cjs');",
            "function load(name){'use\\x20strict';return require(name);} load('./one.cjs');",
            "0; 'use strict'; function load(name){return require(name);} load('./one.cjs');",
            "('use strict'); function load(name){return require(name);} load('./one.cjs');",
            "function load(name){0; 'use strict';return require(name);} load('./one.cjs');",
            "function reflect(){return arguments.callee.caller;} function load(name){reflect(); return require(name);} load('./one.cjs');",
            "const key='caller'; function reflect(){return reflect[key];} function load(name){reflect();return require(name);} load('./one.cjs');",
            "function reflect(){const {caller}=reflect;return caller;} function load(name){reflect();return require(name);} load('./one.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "sloppy function was inferred: {source}"
            );
        }
        assert_eq!(
            scan_source_requests(
                "import('./side.mjs'); function load(name){return require(name);} load('./one.cjs');",
                SourceLanguage::JavaScript,
            ),
            vec![Some("./side.mjs".into()), None]
        );
    }

    #[test]
    fn private_dependency_routers_follow_node_strict_caller_and_arguments_semantics() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "allowed.cjs", "module.exports=17;");
        put(
            root.path(),
            "hidden.cjs",
            "console.log('hidden'); module.exports=99;",
        );
        for reflection in [
            "const key='caller'; return reflect[key];",
            "const {caller}=reflect; return caller;",
        ] {
            put(
                root.path(),
                "reflect.cjs",
                &format!("module.exports=function reflect(){{{reflection}}};",),
            );
            for (directive, strict) in [
                ("", false),
                ("'use strict';", true),
                ("'use\\x20strict';", false),
            ] {
                let source = format!(
                    r#"
const reflect=require('./reflect.cjs');
function load(request) {{
    {directive}
    const caller=reflect();
    if(caller && request==='./allowed.cjs') caller('./hidden.cjs');
    return require(request);
}}
console.log(load('./allowed.cjs'));
"#
                );
                put(root.path(), "app.cjs", &source);
                let reference = std::process::Command::new("node")
                    .env_remove("NODE_OPTIONS")
                    .env_remove("NODE_PATH")
                    .env_remove("FORCE_COLOR")
                    .env("NO_COLOR", "1")
                    .arg(root.path().join("app.cjs"))
                    .output()
                    .unwrap();
                assert!(reference.status.success(), "{reference:?}");
                assert_eq!(
                    reference.stdout,
                    if strict {
                        b"17\n".as_slice()
                    } else {
                        b"hidden\n17\n".as_slice()
                    }
                );
                let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
                assert_eq!(graph.report().fully_resolved, strict, "{source}");
                assert_eq!(graph.report().modules.len(), if strict { 3 } else { 2 });
                assert!(!paths(&graph).contains(&"hidden.cjs"));
            }
        }
        let source = "function load(name){'use strict';arguments[0]='./hidden.cjs';return require(name);} console.log(load('./allowed.cjs'));";
        put(root.path(), "app.cjs", source);
        let reference = std::process::Command::new("node")
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .arg(root.path().join("app.cjs"))
            .output()
            .unwrap();
        assert!(reference.status.success(), "{reference:?}");
        assert_eq!(reference.stdout, b"17\n");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(paths(&graph), ["allowed.cjs", "app.cjs"]);
    }

    #[test]
    fn private_function_expression_routers_follow_node_strict_reflection_and_arguments() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "allowed.cjs", "module.exports=17;");
        put(
            root.path(),
            "hidden.cjs",
            "console.log('hidden'); module.exports=99;",
        );
        put(
            root.path(),
            "reflect.cjs",
            "module.exports=function reflect(){return reflect.caller;};",
        );
        for (directive, strict) in [("", false), ("'use strict';", true)] {
            let source = format!(
                r#"
const reflect=require('./reflect.cjs');
const load=function(request) {{
    {directive}
    const caller=reflect();
    if(caller && request==='./allowed.cjs') caller('./hidden.cjs');
    arguments[0]='./hidden.cjs';
    return require(request);
}};
console.log(load('./allowed.cjs'));
"#,
            );
            put(root.path(), "app.cjs", &source);
            let reference = std::process::Command::new("node")
                .env_remove("NODE_OPTIONS")
                .env_remove("NODE_PATH")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .arg(root.path().join("app.cjs"))
                .output()
                .unwrap();
            assert!(reference.status.success(), "{reference:?}");
            assert_eq!(
                reference.stdout,
                if strict {
                    b"17\n".as_slice()
                } else {
                    b"hidden\n99\n".as_slice()
                },
            );
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert_eq!(graph.report().fully_resolved, strict, "{source}");
            assert_eq!(graph.report().modules.len(), if strict { 3 } else { 2 });
            assert!(!paths(&graph).contains(&"hidden.cjs"));
        }
    }

    #[test]
    fn private_dependency_router_capsules_preserve_origin_absence_and_route_purpose() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "module.exports=require('router-kit');",
        );
        put(
            root.path(),
            "node_modules/router-kit/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        let package_source = r#"
'use strict';
const load = function(name) { return require(name); };
const locate = function(asset) { return require.resolve(asset); };
load('./one.cjs'); load('./two.cjs');
try { load('optional-router-addon'); } catch(error) {}
locate('./asset.cjs');
"#;
        put(
            root.path(),
            "node_modules/router-kit/index.cjs",
            package_source,
        );
        put(
            root.path(),
            "node_modules/router-kit/one.cjs",
            "module.exports=17;",
        );
        put(
            root.path(),
            "node_modules/router-kit/two.cjs",
            "module.exports=25;",
        );
        put(
            root.path(),
            "node_modules/router-kit/asset.cjs",
            "throw new Error('metadata only');",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        assert_eq!(graph.report().modules.len(), 4);
        assert_eq!(graph.report().resolution_targets.len(), 1);
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        std::fs::rename(
            root.path().join("node_modules"),
            root.path().join("original_modules"),
        )
        .unwrap();
        put(
            root.path(),
            "node_modules/optional-router-addon/index.js",
            "module.exports=999;",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), graph.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "router-kit",
                RequestStyle::Require,
            )
            .unwrap();
        assert_eq!(package.source(), package_source);
        for (request, source) in [
            ("./one.cjs", "module.exports=17;"),
            ("./two.cjs", "module.exports=25;"),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(package.id()), request, RequestStyle::Require)
                    .unwrap()
                    .source(),
                source
            );
        }
        assert_eq!(
            registry
                .lookup(
                    Some(package.id()),
                    "optional-router-addon",
                    RequestStyle::Require
                )
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for (from, request, style) in [
            (registry.entrypoint(), "./one.cjs", RequestStyle::Require),
            (package.id(), "./one.cjs", RequestStyle::Import),
            (package.id(), "./asset.cjs", RequestStyle::Require),
            (package.id(), "./uncaptured.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(from), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn branch_selected_requests_capture_all_exhaustive_choices() {
        for (source, language, choices) in [
            (
                "function load(fast, small) { const prefix='./'; let name; if(fast){ name=prefix+'native'; } else if(small) name='./small'; else {name='./portable';} const file=name+'.cjs'; return require(file); }",
                SourceLanguage::JavaScript,
                vec!["./native.cjs", "./portable.cjs", "./small.cjs"],
            ),
            (
                "let name: string; /* selection */ if(mode) name='./a.mjs'; else name='./b.mjs'; console.log((await import(name)).default);",
                SourceLanguage::TypeScript,
                vec!["./a.mjs", "./b.mjs"],
            ),
            (
                "const choices={portable:'./portable',fast:'./fast'}; let name; if(mode) { name=choices.fast; } else { name=choices.portable; } require.resolve(name);",
                SourceLanguage::JavaScript,
                vec!["./fast", "./portable"],
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                choices
                    .into_iter()
                    .map(|choice| Some(choice.to_owned()))
                    .collect::<Vec<_>>(),
                "{source}"
            );
        }
    }

    #[test]
    fn branch_selected_requests_refuse_partial_initialization_writes_and_early_reads() {
        for source in [
            "let name; if(mode) name='./a'; require(name);",
            "let name; if(mode) name='./a'; else if(other) name='./b'; require(name);",
            "let name; if(mode) name='./a'; else name=unknown; require(name);",
            "let name; if(mode) { name='./a'; sideEffect(); } else name='./b'; require(name);",
            "let name; if(mode) name='./a'; else other='./b'; require(name);",
            "let name; if(mode) name='./a'; else name+='./b'; require(name);",
            "let name; if(mode) name='./a'; else name='./b'; if(false) name='./hidden'; require(name);",
            "let name; if(mode) name='./a'; else name='./b'; function mutate(){({name}=input);} require(name);",
            "let name; if(mode) name='./a'; else name='./b'; for(name of input){} require(name);",
            "let name; if(mode) name='./a'; else name='./b'; function shadow(name){} require(name);",
            "let name; if(early()) name='./a'; else name='./b'; function early(){ return require(name || './hidden'); }",
            "let name; if(early()) name='./a'; else name='./b'; class Early { field=require(name || './hidden'); }",
            "let name; if(mode) name='./a'; else name='./b'; setTimeout(()=>require(name),0);",
            "{let name; if(mode) name='./a'; else name='./b';} require(name);",
            "var name; if(mode) name='./a'; else name='./b'; require(name);",
            "let name; if(mode) name='./a'; else name='./b'; n\\u0061me='./hidden'; require(name);",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                [None],
                "{source}"
            );
        }
        let mut source = "let name; ".to_owned();
        for index in 0..MAX_STRING_ALTERNATIVES {
            source.push_str(&format!("if(f{index}) name='./{index}'; else "));
        }
        source.push_str("name='./last'; require(name);");
        assert_eq!(
            scan_source_requests(&source, SourceLanguage::JavaScript),
            [None]
        );
    }

    #[test]
    fn branch_selected_requests_replay_both_node_routes_without_live_sources() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};

        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('adapter-kit');");
        put(
            root.path(),
            "node_modules/adapter-kit/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/adapter-kit/index.cjs",
            r#"
let request;
if (process.argv[2] === 'fast') { request = './native.cjs'; }
else { request = './portable.cjs'; }
console.log(require(request));
"#,
        );
        for name in ["native", "portable"] {
            put(
                root.path(),
                &format!("node_modules/adapter-kit/{name}.cjs"),
                &format!("module.exports='{name}';"),
            );
        }
        for (mode, expected) in [("fast", "native"), ("small", "portable")] {
            let output = std::process::Command::new("node")
                .current_dir(root.path())
                .args(["app.cjs", mode])
                .env_remove("NODE_OPTIONS")
                .env_remove("NODE_PATH")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap().trim_end(),
                expected
            );
        }
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            graph.report().fully_resolved,
            "{:?}",
            graph.report().diagnostics
        );
        assert_eq!(graph.report().modules.len(), 4);
        let pin = graph.report().input_hash.clone();
        let encoded = super::capsule::encode(&graph).unwrap();
        std::fs::rename(
            root.path().join("node_modules"),
            root.path().join("retired_modules"),
        )
        .unwrap();
        put(
            root.path(),
            "app.cjs",
            "throw Error('live entry reopened');",
        );
        let replayed = super::capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), graph.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "adapter-kit",
                RequestStyle::Require,
            )
            .unwrap();
        for name in ["native", "portable"] {
            let request = format!("./{name}.cjs");
            let target = registry
                .lookup(Some(package.id()), &request, RequestStyle::Require)
                .unwrap();
            assert_eq!(target.source(), format!("module.exports='{name}';"));
        }
        for (from, request, style) in [
            (registry.entrypoint(), "./native.cjs", RequestStyle::Require),
            (package.id(), "./native.cjs", RequestStyle::Import),
            (package.id(), "./unknown.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(from), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn sloppy_yield_and_comment_boundaries_preserve_the_loader_site() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = 42;");
        for prefix in [
            "var f = yield => yield;",
            "var f = (yield) => 1;",
            "yield = 1;",
            "var o = { method(yield) { return yield; } };",
            "var f = yield => 1; function* g() { yield f(2); }",
        ] {
            for separator in ["\n", "\r", "\r\n", "\u{2028}", "\u{2029}"] {
                let source = format!("{prefix} ''/*α{separator}*/'';require('./dep.cjs');");
                put(root.path(), "app.cjs", &source);
                let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
                let report = graph.report();
                assert!(report.fully_resolved, "{source}: {:?}", report.diagnostics);
                let [edge] = report.edges.as_slice() else {
                    panic!("expected one dependency for {source}");
                };
                assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
                assert_eq!(edge.site.start_byte, source.find("require").unwrap());
                assert_eq!((edge.site.line, edge.site.column), (2, 6));
                assert_eq!(edge.state, EdgeState::Resolved);
                let app = report
                    .modules
                    .iter()
                    .find(|m| m.id.path == "app.cjs")
                    .unwrap();
                assert_eq!(
                    app.content_sha256,
                    hex::encode(Sha256::digest(source.as_bytes()))
                );
                let capsule = capsule::encode(&graph).unwrap();
                let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
                assert_eq!(replay.report(), report);
            }
        }
    }

    #[test]
    fn class_generator_boundaries_and_tagged_escapes_keep_every_request() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = 42;");
        for source in [
            "class C { get\n *items(){ yield require('./dep.cjs'); } }",
            "class C { static set\r\n *items(){ yield require('./dep.cjs'); } }",
            "class C { set\n *items(){ yield 0; yield* require('./dep.cjs'); } }",
            "class C { get\n *[require('./dep.cjs')]() {} }",
            r#"tag`\xg`; require('./dep.cjs');"#,
            r#"tag`\u{g`; require('./dep.cjs');"#,
            r#"tag`\u00g${require('./dep.cjs')}`;"#,
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{source} {:?}", report.diagnostics);
            let [edge] = report.edges.as_slice() else {
                panic!("expected one dependency for {source}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
            let prefix = source.split_once("require").unwrap().0;
            assert_eq!(edge.site.start_byte, prefix.len());
            assert_eq!(edge.site.line, prefix.split('\n').count());
            assert_eq!(
                edge.site.column,
                prefix.rsplit('\n').next().unwrap().len() + 1
            );
            assert_eq!(edge.state, EdgeState::Resolved);
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn for_header_tokens_keep_loader_sites_in_the_original_source() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = null;");
        for source in [
            "for (using x = require('./dep.cjs');;) break;",
            "for (using /*α*/ of = null, y = require('./dep.cjs');;) break;",
            "async function f(){for (await /*α*/ using x = require('./dep.cjs');;) break;}",
            "for (using x = null;;) { for (using y of []) {} require('./dep.cjs'); break; }",
            "for (using x = null; require('./dep.cjs');) {}",
            "for (using x = null;; require('./dep.cjs')) break;",
            "let using; for (using = require('./dep.cjs');;) break;",
            "let using = {}; for (using['x'] = require('./dep.cjs');;) break;",
            "let using; for (using of [require('./dep.cjs')]) {}",
            "for (async of => require('./dep.cjs');;) break;",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{source}: {:?}", report.diagnostics);
            let [edge] = report.edges.as_slice() else {
                panic!("expected exactly one dependency for {source}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(edge.site.start_byte, source.find("require").unwrap());
            assert_eq!(edge.state, EdgeState::Resolved);
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn declaration_asi_preserves_assignment_edges_coordinates_and_capsule() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = ['head', 'tail'];");
        for separator in ["\n", "\r", "\r\n", "\u{2028}", "\u{2029}"] {
            for indent in ["", "    "] {
                let call = "require('./dep.cjs')";
                let source = format!(
                    "class Options {{ parse(args) {{ let argv{separator}{indent}[args, argv] = {call};\n\
                     var extra{separator}{indent}[args, extra] = {call}; return argv; }} }}"
                );
                put(root.path(), "app.cjs", &source);
                let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
                let report = graph.report();
                assert!(report.fully_resolved, "{source}: {:?}", report.diagnostics);
                assert_eq!(report.edges.len(), 2);
                for (index, edge) in report.edges.iter().enumerate() {
                    let start = source.match_indices(call).nth(index).unwrap().0;
                    let lhs = if index == 0 {
                        "[args, argv] = "
                    } else {
                        "[args, extra] = "
                    };
                    assert_eq!(edge.site.start_byte, start);
                    assert_eq!(&source[start..edge.site.end_byte], call);
                    assert_eq!(edge.site.line, 2 + 2 * index);
                    assert_eq!(edge.site.column, indent.len() + lhs.len() + 1);
                    assert_eq!(edge.state, EdgeState::Resolved);
                }
                let app = report
                    .modules
                    .iter()
                    .find(|m| m.id.path == "app.cjs")
                    .unwrap();
                assert_eq!(
                    app.content_sha256,
                    hex::encode(Sha256::digest(source.as_bytes()))
                );
                let capsule = capsule::encode(&graph).unwrap();
                let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
                assert_eq!(replay.report(), report);
            }
        }
    }

    #[test]
    fn declaration_asi_preserves_subparser_assignment_and_checked_loads() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "defaults.json", r#"{"limit":8}"#);
        // A declaration repeated in the first position of a destructuring
        // assignment yields a missing ";" rather than an ERROR identifier.
        // Exercise both shapes in the same class and pin the original sites.
        let source = r#"class Parser {
    call(parser, args) {
        let subnamespace
        [subnamespace, args] = parser.parse_known_args(args, undefined)
        for (let [key, value] of Object.entries(subnamespace)) { this[key] = value }
        return require("./defaults.json")
    }
    parse(args) {
        let remaining
        [args, remaining] = this.parse_known_args(args, undefined)
        if (remaining.length) this.error(remaining)
        return args
    }
}"#;
        put(root.path(), "args.cjs", source);
        let graph = capture(root.path(), "args.cjs", GraphOptions::default()).unwrap();
        let report = graph.report();
        assert!(report.fully_resolved, "{:?}", report.diagnostics);
        assert_eq!(report.edges.len(), 1);
        let site = &report.edges[0].site;
        assert_eq!(site.line, 6);
        assert_eq!(
            &source[site.start_byte..site.end_byte],
            r#"require("./defaults.json")"#
        );
        let capsule = capsule::encode(&graph).unwrap();
        let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replay.report(), report);

        for call in ["eval(args)", "class FileType extends Function {}"] {
            put(root.path(), "args.cjs", &format!("{source}\n{call}"));
            let graph = capture(root.path(), "args.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(!report.fully_resolved);
            assert_eq!(report.edges.len(), 1);
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "DYNAMIC_CODE_OR_LOADER")
            );
        }
    }

    #[test]
    fn declaration_asi_never_repairs_invalid_headers_or_hides_dynamic_loads() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "let a [a] = pair;",
            "var a\t[a] = pair;",
            "const a\n[a] = pair;",
            "for (let a\n [a] = pair; ; ) break;",
            "let a\n  [a] = ;",
            "let a\n  [a] = pair; const broken = ;",
            "let a\n[a] = require(name);",
            "let a\n  [a = import(path)] = pair;",
            "let a\n  [a] = pair; eval(code);",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
        }
    }

    #[test]
    fn token_recovery_cannot_hide_active_syntax_or_exceed_the_scan_budget() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "class C { get *items(){} }",
            "class C { set\n *items(){ yield require(request); } }",
            "class C { get\n *items(){ yield = 1; require('./dep.cjs'); } }",
            "class C { static get\n *[eval(source)](){} }",
            "class C { get\n *items(){ yield import(path); } }",
            r#"const untagged = `\u00g`;"#,
            r#"tag`\xg`; eval(source);"#,
            r#"tag`\u{0${require(request)}`;"#,
            r#"tag`\xAg${import(path)}`;"#,
            r#"tag`\u{g`; let broken = ;"#,
            "var f = yield => require(name);",
            "var f = (yield) => eval(code);",
            "var f = yield => 1; Function('return 0')();",
            "var f = yield => import(name);",
            "var f = yield => 1; function* g() { yield require(name); }",
            "var f = yield => 1; var o = { *g() { yield* require(name); } };",
            "var f = yield => 1; function* g() { yield = 1; }",
            "var f = yield => ;",
            "''/*\n*/''; require(name);",
            "''/*\u{2028}*/''; let broken = ;",
            "''/* no line break */'';",
            "/* yield */ + ;",
            "for (using x = require(name);;) break;",
            "for (using x = null; eval(code);) break;",
            "for (using x = null;; Function(code)()) break;",
            "for (using x = null;;) { import(name); break; }",
            "async function f(){for (await using x = null, y = require(name);;) break;}",
            "for (using x = null, {y} = obj;;) break;",
            "for (using x = null, [y] = obj;;) break;",
            "for (using x = null, y;;) break;",
            "for (using\nx = null;;) break;",
            "async function f(){for (await/*\n*/using x = null;;) break;}",
            "for (using.x = require(name);;) break;",
            "for (async of => import(name);;) break;",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        for source in [
            "var f = yield => 1;",
            "''/*\u{2028}*/'';",
            "for (using x = null;;) break;",
            "for (using = 1;;) break;",
            "for (async of => {};;) break;",
            "let arg\n[arg] = f();",
        ] {
            let tree = parser.parse(source, None).unwrap();
            assert!(tree.root_node().has_error());
            for mut budget in [
                Budget {
                    ast_nodes: MAX_AST_NODES - 1,
                    ..Budget::default()
                },
                Budget {
                    sites: MAX_SITES,
                    ..Budget::default()
                },
            ] {
                let recovered = recover_javascript_tokens(&mut parser, &tree, source, &mut budget);
                assert!(recovered.is_err());
            }
        }
    }

    #[test]
    fn grouped_references_keep_target_bytes_loader_edges_and_replay() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports = 42;");
        for assignment in [
            "[(x) = 1] = [];",
            "({a: (x) = 1} = {});",
            "[...((holder.x))] = [];",
            "({... (holder['x'])} = {});",
            "[(x), (holder.x) = 2] = [1];",
        ] {
            let source = format!("var x, holder = {{}}; {assignment} require('./dep.cjs');");
            put(root.path(), "app.cjs", &source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{source}: {:?}", report.diagnostics);
            let [edge] = report.edges.as_slice() else {
                panic!("expected one dependency for {source}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(edge.site.start_byte, source.find("require").unwrap());
            assert_eq!(edge.state, EdgeState::Resolved);
            let app = report
                .modules
                .iter()
                .find(|m| m.id.path == "app.cjs")
                .unwrap();
            assert_eq!(
                app.content_sha256,
                hex::encode(Sha256::digest(source.as_bytes()))
            );
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn grouped_references_refuse_values_bindings_loaders_and_exhausted_scans() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "let [(x)] = [1];",
            "const {a: (x)} = {};",
            "[(x = 1)] = [];",
            "[(x + 1)] = [];",
            "[(x)] = []; let broken = ;",
            "[(require)] = [replacement]; require(name);",
            "[(x) = require(name)] = [];",
            "[...(holder[import(name)])] = [];",
            "({a: (x) = eval(code)} = {});",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let source = "[(x)] = [1];";
        let tree = parser.parse(source, None).unwrap();
        for mut budget in [
            Budget {
                ast_nodes: MAX_AST_NODES - 1,
                ..Budget::default()
            },
            Budget {
                sites: MAX_SITES,
                ..Budget::default()
            },
        ] {
            assert!(recover_grouped_references(&mut parser, &tree, source, &mut budget).is_err());
        }
    }

    #[test]
    fn import_names_keep_their_edges_source_bytes_and_alias_roles() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "dep.mjs",
            "const x=42;export {x as if,x as import,x as export,x as delete,x as typeof,x as return,x as continue,x as require,x as eval,x as Function};",
        );
        for clause in [
            "import { if as predicate }",
            "import { import as read }",
            "import { export as write }",
            "import { delete as remove }",
            "import { typeof as inspect }",
            "import { return as finish }",
            "import { continue as resume }",
            "import { if /* unit */ as predicate, import as read, export as write }",
            "import { require as data, eval as amount, Function as total }",
            "export { if as predicate, import as read, export as write }",
            "export { if, import, eval as amount }",
            "export { if,delete,typeof,return,continue,import }",
            "export { require as data, eval as amount, Function as total }",
            "export { if /* π */, import, export, require, eval, Function }",
        ] {
            let prefix =
                "/* π */ const text = 'import { if as name }', list = [1,true,null,false];\n";
            let source = format!("{prefix}{clause} from './dep.mjs';");
            put(root.path(), "app.mjs", &source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{clause}: {:?}", report.diagnostics);
            let app = report
                .modules
                .iter()
                .find(|m| m.id.path == "app.mjs")
                .unwrap();
            assert_eq!(
                app.content_sha256,
                hex::encode(Sha256::digest(source.as_bytes()))
            );
            let [edge] = report.edges.as_slice() else {
                panic!("expected exactly one dependency for {clause}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.mjs"));
            assert_eq!(edge.site.start_byte, prefix.len());
            assert_eq!(edge.state, EdgeState::Resolved);
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn import_names_cannot_cover_local_loaders_calls_or_broken_syntax() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "dep.mjs",
            "const x=42; export { x as if, x as eval };",
        );
        for source in [
            "import { if as require } from './dep.mjs'; require(name);",
            "import { eval as require } from './dep.mjs'; require(name);",
            "import { if as Function } from './dep.mjs'; Function(name);",
            "import { if as choice } from './dep.mjs'; eval(code);",
            "import { if as choice } from './dep.mjs'; import(name);",
            "import { if as choice } from './dep.mjs'; let broken = ;",
            "import { if as } from './dep.mjs';",
            "import { if as return } from './dep.mjs';",
            "import { if as x as y } from './dep.mjs';",
            "import { import as x() } from './dep.mjs';",
            "import { if as x export as y } from './dep.mjs';",
            "export { if as local };",
            "export { require as local }; import {if as x} from './dep.mjs';",
            "export { if } from './dep.mjs'; export { require };",
            "export { if } from './dep.mjs'; export { eval as e };",
            "export { if } from './dep.mjs'; export { if };",
            "export { if } from './dep.mjs'; import { require } from './dep.mjs';",
            "export { createRequire } from 'node:module';",
            "export { createRequire as make } from 'mod\\x75le';",
            "import { createRequire as make } from 'node:module'; make(other);",
        ] {
            put(root.path(), "app.mjs", source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let code = "import {if as choice, export as publish} from './dep.mjs';";
        let tree = parser.parse(code, None).unwrap();
        assert!(tree.root_node().has_error());
        for mut budget in [
            Budget {
                ast_nodes: MAX_AST_NODES - 1,
                ..Budget::default()
            },
            Budget {
                sites: MAX_SITES - 1,
                ..Budget::default()
            },
        ] {
            assert!(
                recover_javascript_module_names(&mut parser, &tree, code, &mut budget).is_err()
            );
        }
    }

    #[test]
    fn export_names_keep_original_module_bytes_and_edges() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.mjs", "export const x = 42;");
        let import = "import { x } from './dep.mjs';";
        for prefix in [
            "export {x as if, x as import, x as export, x as eval, x as require}; ",
            "export {x as Function, x as createRequire, x as arguments}; ",
            "export default function* () {} if (true) { void 0; } ",
            "export default class {} if (true) { void 0; } ",
            "export default function () {} console.log(42); ",
        ] {
            let source = format!("{prefix}{import}");
            put(root.path(), "app.mjs", &source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{prefix}: {:?}", report.diagnostics);
            let app = report
                .modules
                .iter()
                .find(|m| m.id.path == "app.mjs")
                .unwrap();
            assert_eq!(
                app.content_sha256,
                hex::encode(Sha256::digest(source.as_bytes()))
            );
            let [edge] = report.edges.as_slice() else {
                panic!("expected exactly one dependency for {prefix}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.mjs"));
            assert_eq!(edge.site.start_byte, prefix.len());
            assert_eq!(edge.state, EdgeState::Resolved);
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn export_names_never_hide_errors_local_references_or_dynamic_loads() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "var x = 42; export {x as y as if};",
            "var x = 42; export {x as if x as export};",
            "var x = 42; export {x as if}; let broken = ;",
            "export default (function(){}) if (true) {}",
            "export default function* () { yield import(name); } if (true) {}",
            "export default function () {} require(name);",
            "export default class {} if (true) { import(name); }",
            "var x = require(name); export {x as if};",
            "var x = 42; export {x as eval}; eval(code);",
            "export {eval as harmless};",
            "export {Function as harmless};",
            "export {require as harmless};",
            "export {createRequire as harmless};",
            "import { helper as require } from './dep.mjs'; require(name);",
        ] {
            put(root.path(), "app.mjs", source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let code = "var x = 42; export { x as if };";
        let tree = parser.parse(code, None).unwrap();
        let mut exhausted = Budget {
            ast_nodes: MAX_AST_NODES - 1,
            ..Budget::default()
        };
        assert!(recover_javascript_module_names(&mut parser, &tree, code, &mut exhausted).is_err());
        let mut full = Budget {
            sites: MAX_SITES,
            ..Budget::default()
        };
        assert!(recover_javascript_module_names(&mut parser, &tree, code, &mut full).is_err());
    }

    #[test]
    fn hashbang_boundaries_keep_original_bytes_and_dependency_sites() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=42;");
        let call = "require('./dep.cjs')";
        let mut pins = BTreeSet::new();
        for ending in ["\n", "\r", "\r\n", "\u{2028}", "\u{2029}"] {
            let prefix = format!("#! 🧪 require('./ignored.cjs'){ending}");
            let source = format!("{prefix}{call};");
            put(root.path(), "app.cjs", &source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(
                report.fully_resolved,
                "{ending:?}: {:?}",
                report.diagnostics
            );
            assert!(pins.insert(report.input_hash.clone()));
            let entry = report
                .modules
                .iter()
                .find(|m| m.id.path == "app.cjs")
                .unwrap();
            assert_eq!(entry.content_bytes, source.len());
            assert_eq!(
                entry.content_sha256,
                hex::encode(Sha256::digest(source.as_bytes()))
            );
            let [edge] = report.edges.as_slice() else {
                panic!("expected one runtime edge after {ending:?}");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(edge.state, EdgeState::Resolved);
            assert_eq!(edge.site.start_byte, prefix.len());
            assert_eq!(&source[edge.site.start_byte..edge.site.end_byte], call);
            assert_eq!((edge.site.line, edge.site.column), (2, 1));
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn embedded_nul_keeps_the_captured_bytes_and_following_edge() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=42;");
        let call = "require('./dep.cjs')";
        let mut hashes = BTreeSet::new();
        for ch in ['\0', '\u{1}'] {
            let prefix = format!("#! runtime\rconst s='λ{ch}'; /* {ch} */ /[{ch}]/.test(s); ");
            let source = format!("{prefix}{call};");
            put(root.path(), "app.cjs", &source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.fully_resolved, "{:?}", report.diagnostics);
            assert!(hashes.insert(report.input_hash.clone()));
            let entry = report
                .modules
                .iter()
                .find(|m| m.id.path == "app.cjs")
                .unwrap();
            assert_eq!(
                entry.content_sha256,
                hex::encode(Sha256::digest(source.as_bytes()))
            );
            let [edge] = report.edges.as_slice() else {
                panic!("expected exactly the load after the literal");
            };
            assert_eq!(edge.specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(edge.state, EdgeState::Resolved);
            assert_eq!(edge.site.start_byte, prefix.len());
            assert_eq!(&source[edge.site.start_byte..edge.site.end_byte], call);
            let capsule = capsule::encode(&graph).unwrap();
            let replay = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replay.report(), report);
        }
    }

    #[test]
    fn embedded_nul_cannot_hide_a_denial_or_turn_into_a_filename() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep\u{1}.cjs", "module.exports=42;");
        for source in [
            "const s='\0'; require('./missing.cjs');",
            "/*\0*/ eval('1');",
            "require('./dep\0.cjs');",
            "let a\0b=1;",
            "const s='\0'; const = 1;",
            "const s='\0;",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source:?}");
        }
    }

    #[test]
    fn hashbang_cannot_consume_dynamic_code_or_a_missing_dependency() {
        let root = tempfile::tempdir().unwrap();
        for script in [
            "#! interpreter\rrequire(compute());",
            "#! interpreter\u{2028}eval(source);",
            "#! interpreter\u{2029}require('./missing.cjs');",
            "#! interpreter\r{\n",
        ] {
            put(root.path(), "app.cjs", script);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{script:?}");
        }
        for script in ["#! no terminator", "#!\ntext", "// #! comment\rtext", ""] {
            assert!(matches!(hashbang_parser_source(script), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn data_only_with_scopes_are_analyzed_once_and_keep_the_original_budget() {
        let script = b"var total=0; with ({x:20}) { with ({y:22}) { total=x+y; } }";
        let mut budget = Budget::default();
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            script,
            SourceLanguage::JavaScript,
            &mut budget,
        )
        .unwrap();
        assert!(analyzed && notices.is_empty(), "{notices:?}");
        assert!(loads.is_empty());
        assert_eq!(budget.sites, 2);
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(script, None).unwrap();
        assert_eq!(budget.ast_nodes, 2 * tree.root_node().descendant_count());
        let mut exhausted = Budget {
            ast_nodes: MAX_AST_NODES - 1,
            ..Budget::default()
        };
        assert!(loader_independent_scopes(tree.root_node(), script, &mut exhausted).is_err());
    }

    #[test]
    fn with_scopes_cannot_change_a_load_before_inside_or_after_the_scope() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=1;");
        for source in [
            "const m = require('./dep.cjs'); with({x:1}) { x++; }",
            "with({x:1}) { x++; } import('./dep.cjs');",
            "with({x:1}) { x++; } module.require('./dep.cjs');",
            "with({x:1}) { x++; } const probe = typeof require;",
            r"with({x:1}) { x++; } const f = requ\u0069re;",
            "with({x:1}) { x++; } const load = arguments[1];",
            "with({x:1}) { x++; } const indirect = globalThis;",
            "with({x:1}) { x++; } const fn = Function;",
            "with({x:1}) { x++; } const indirect = eval;",
            "with({x:1}) { with({y:2}) { x+y; } invoke(); }",
            "with({x:1}) { const obj = new Loader(); }",
            "with({x:1}) { value = scope[key]; }",
            "with({x:1}) { tag`computed`; }",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
            assert!(
                graph
                    .report()
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "UNSUPPORTED_JAVASCRIPT_SURFACE"),
                "{source}: {:?}",
                graph.report().diagnostics
            );
            let pin = graph.report().input_hash.clone();
            let refusal = registry::PinnedModuleRegistry::new(graph, &pin)
                .err()
                .unwrap();
            assert_eq!(refusal.code, "ERR_MODULE_REGISTRY_INCOMPLETE", "{source}");
        }
    }

    #[test]
    fn branch_selected_requests_keep_dynamic_scope_refusals() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "a.cjs", "module.exports='a';");
        put(root.path(), "b.cjs", "module.exports='b';");
        for (operation, code) in [
            ("eval(source);", "DYNAMIC_CODE_OR_LOADER"),
            (
                "with (settings) { observe(); }",
                "UNSUPPORTED_JAVASCRIPT_SURFACE",
            ),
        ] {
            put(
                root.path(),
                "app.cjs",
                &format!(
                    "let name; if(flag) name='./a.cjs'; else name='./b.cjs'; {operation} require(name);"
                ),
            );
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{operation}");
            assert!(
                graph
                    .report()
                    .diagnostics
                    .iter()
                    .any(|notice| notice.code == code)
            );
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                registry::PinnedModuleRegistry::new(graph, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE"
            );
        }
    }

    #[test]
    fn single_assignment_request_strings_require_proved_initialization_and_binding() {
        for source in [
            "observe(); var target='./dep.cjs'; function observe(){ require(target || './other.cjs'); }",
            "let ignored=observe(), target='./dep.cjs'; function observe(){ require(target); }",
            "new Watch(); var target='./dep.cjs'; class Deferred { field = require(target || './other.cjs'); }",
            "observe(); var target='./dep.cjs'; const observeLater=()=>require(target);",
            "function before(){ require(target); } var target='./dep.cjs'; before();",
            "var target='./dep.cjs'; function shadow(target){} require(target);",
            "let target='./dep.cjs'; ({target}=runtime); require(target);",
            "if (enabled) { var target='./dep.cjs'; } require(target);",
            "var target='./dep.cjs'; export function read(){ return require(target || './other.cjs'); }",
            "var exports='./dep.cjs'; arguments[0]=runtime; require(exports);",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "{source}",
            );
        }
        for (source, language) in [
            (
                "'use strict'; var prefix='./', stem='dep'; let suffix='.cjs'; require(prefix+stem+suffix);",
                SourceLanguage::JavaScript,
            ),
            (
                "runSetup(); var target='./dep.cjs'; module.exports=require(target);",
                SourceLanguage::JavaScript,
            ),
            (
                "export function before(){} var target='./dep.cjs'; require(target);",
                SourceLanguage::JavaScript,
            ),
            (
                "let target: string='./dep.cjs'; function load(){return require(target);} load();",
                SourceLanguage::TypeScript,
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, language),
                vec![Some("./dep.cjs".to_owned())],
                "{source}",
            );
        }
    }

    #[test]
    fn single_assignment_request_strings_capture_and_replay_package_dependencies() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "console.log(require('adapter-kit'));",
        );
        put(
            root.path(),
            "node_modules/adapter-kit/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/adapter-kit/index.cjs",
            "'use strict'; require('./setup.cjs'); var prefix='./', adapter='native'; let suffix='.cjs'; const request=prefix+adapter+suffix; module.exports=require(request);",
        );
        put(
            root.path(),
            "node_modules/adapter-kit/setup.cjs",
            "module.exports=true;",
        );
        put(
            root.path(),
            "node_modules/adapter-kit/native.cjs",
            "module.exports=42;",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(graph.report().modules.len(), 4);
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/adapter-kit/native.cjs",
            "module.exports=999;",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "adapter-kit",
                RequestStyle::Require,
            )
            .unwrap();
        assert_eq!(
            registry
                .lookup(Some(package.id()), "./native.cjs", RequestStyle::Require)
                .unwrap()
                .source(),
            "module.exports=42;",
        );
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "./native.cjs",
                    RequestStyle::Require
                )
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ROUTE",
        );
    }

    #[test]
    fn const_request_strings_reject_shadowing_mutation_and_unknown_bindings() {
        for interference in [
            "target='./other.cjs';",
            "target += '.cjs';",
            "++target;",
            "(target)='./other.cjs';",
            "[target]=values;",
            "({target}=values);",
            "({key:target}=values);",
            "({target='./other.cjs'}=values);",
            "for(target of values){}",
            "for(target in values){}",
            "{ const target='./other.cjs'; }",
            "{ let target; }",
            "function nested(target){}",
            "function nested({target}){}",
            "function nested(...target){}",
            "function nested(target='./other.cjs'){}",
            "const nested=target=>0;",
            "const nested=({target})=>0;",
            "const nested=function target(){};",
            "const nested=class target{};",
            "try{}catch(target){}",
            "try{}catch({target}){}",
            "function nested(){var target;}",
            "function nested(targ\\u0065t){}",
        ] {
            let source = format!("const target='./dep.cjs'; {interference} require(target);");
            assert_eq!(
                scan_source_requests(&source, SourceLanguage::JavaScript),
                vec![None],
                "unproved binding: {source}",
            );
        }
        for source in [
            "let target='./dep.cjs'; target=runtimeName; require(target);",
            "var target='./dep.cjs'; ({target}=config); require(target);",
            "const target=runtimeName; require(target);",
            "const target=getName(); require(target);",
            "const target=names.path; require(target);",
            "const {target}=names; require(target);",
            "const targ\\u0065t='./dep.cjs'; require(target);",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "{source}",
            );
        }
    }

    #[test]
    fn const_request_strings_keep_choices_atomic_and_bindings_in_source_order() {
        for source in [
            "require(target); const target='./dep.cjs';",
            "const first=second; const second='./dep.cjs'; require(first);",
            "const target=target; require(target);",
            "function nested(){return require(target);} const target='./dep.cjs'; nested();",
            "const target='./dep.cjs'; function nested(target){} const alias=target; require(alias);",
            "const target=flag?'./dep.cjs':unknown; require(target);",
            "const target='./dep.cjs'; require(flag?target:unknown);",
            "const target=flag?'./dep.cjs':('./other.cjs', './dep.cjs'); require(target);",
            "const target=flag?'./dep.cjs':1; require(target);",
            "const target=flag?'./dep.cjs':'\\uD800'; require(target);",
            "const target='./dep.cjs'; const alias=target; target='./other.cjs'; require(alias);",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "partial or reordered inference: {source}",
            );
        }
    }

    #[test]
    fn const_request_strings_preserve_literal_edges_and_dynamic_code_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=42;");
        put(
            root.path(),
            "app.cjs",
            "const target='./dep.cjs'; function nested(target){} require('./dep.cjs'); require(target);",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_eq!(paths(&graph), ["app.cjs", "dep.cjs"]);
        assert_eq!(graph.report().edges[0].state, EdgeState::Resolved);
        assert_eq!(graph.report().edges[1].state, EdgeState::NonLiteral);
        assert!(!graph.report().fully_resolved);
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(graph, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE",
        );
        for dynamic in ["eval('target');", "Function('return 1');", "with(scope){}"] {
            put(
                root.path(),
                "app.cjs",
                &format!("const target='./dep.cjs'; {dynamic} require(target);"),
            );
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{dynamic}");
            assert!(!graph.report().diagnostics.is_empty(), "{dynamic}");
        }
    }

    #[test]
    fn const_request_strings_bound_alternatives_and_total_alias_copy_work() {
        let variants = (0..MAX_STRING_ALTERNATIVES)
            .map(|index| format!("./variant-{index:02}.cjs"))
            .collect::<Vec<_>>();
        let mut expression = format!("'{}'", variants.last().unwrap());
        for value in variants.iter().rev().skip(1) {
            expression = format!("flag ? '{value}' : ({expression})");
        }
        assert_eq!(
            scan_source_requests(
                &format!("const target={expression}; require(target);"),
                SourceLanguage::JavaScript,
            ),
            variants.into_iter().map(Some).collect::<Vec<_>>(),
        );
        assert_eq!(
            scan_source_requests(
                &format!("const target=flag?'./overflow.cjs':({expression}); require(target);"),
                SourceLanguage::JavaScript,
            ),
            vec![None],
        );
        let path = "a".repeat(super::super::MAX_PATH);
        let mut source = format!("const name0='{path}';");
        for index in 1..=MAX_STRING_EXPRESSION_BYTES / path.len() + 1 {
            source.push_str(&format!("const name{index}=name{};", index - 1));
        }
        let last = MAX_STRING_EXPRESSION_BYTES / path.len() + 1;
        source.push_str(&format!("require(name{last});"));
        assert_eq!(
            scan_source_requests(&source, SourceLanguage::JavaScript),
            vec![None]
        );
        assert_eq!(
            scan_source_requests(
                &format!(
                    "const target='{}'; require(target);",
                    "é".repeat(super::super::MAX_PATH)
                ),
                SourceLanguage::JavaScript,
            ),
            vec![None],
        );
    }

    #[test]
    fn const_request_strings_share_capture_syntax_and_site_limits() {
        let source = "const target=flag?'./one.cjs':'./two.cjs'; require(target);";
        for mut budget in [
            Budget {
                ast_nodes: MAX_AST_NODES - 1,
                ..Budget::default()
            },
            Budget {
                sites: MAX_SITES - 1,
                ..Budget::default()
            },
        ] {
            assert_eq!(
                scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut budget
                )
                .unwrap_err()
                .code,
                "ERR_MODULE_GRAPH_LIMIT",
            );
        }
        let mut source = (0..=MAX_SITES)
            .map(|index| format!("const target{index}='./dep.cjs';"))
            .collect::<String>();
        source.push_str("require(target0);");
        assert_eq!(
            scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT",
        );
    }

    #[test]
    fn const_request_routes_preserve_capsule_sources_absence_context_and_pin() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = "const name='pkg'; const optional='optional'; require(name); try{require(optional)}catch(error){}";
        put(root.path(), "app.cjs", source);
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        let package_source = "const leaf=flag?'one':'two'; const target=`./${leaf}.cjs`; module.exports=require(target);";
        put(root.path(), "node_modules/pkg/index.cjs", package_source);
        put(root.path(), "node_modules/pkg/one.cjs", "module.exports=1;");
        put(root.path(), "node_modules/pkg/two.cjs", "module.exports=2;");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().diagnostics.is_empty());
        assert_eq!(captured.report().modules.len(), 4);
        assert_eq!(captured.report().edges.len(), 4);
        assert!(
            !captured.report().fully_resolved,
            "captured optional absence stays explicit"
        );
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "app.cjs",
            "throw new Error('live entry changed');",
        );
        put(
            root.path(),
            "node_modules/pkg/index.cjs",
            "throw new Error('live package changed');",
        );
        put(
            root.path(),
            "node_modules/pkg/one.cjs",
            "module.exports=100;",
        );
        put(
            root.path(),
            "node_modules/pkg/extra.cjs",
            "module.exports=999;",
        );
        put(
            root.path(),
            "node_modules/optional/index.js",
            "module.exports='new live package';",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Require)
            .unwrap();
        assert_eq!(entry.source(), source);
        let package = registry
            .lookup(Some(entry.id()), "pkg", RequestStyle::Require)
            .unwrap();
        assert_eq!(package.source(), package_source);
        for (request, expected) in [
            ("./one.cjs", "module.exports=1;"),
            ("./two.cjs", "module.exports=2;"),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(package.id()), request, RequestStyle::Require)
                    .unwrap()
                    .source(),
                expected
            );
        }
        assert_eq!(
            registry
                .lookup(Some(entry.id()), "optional", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND",
        );
        for (from, request, style) in [
            (entry.id(), "./one.cjs", RequestStyle::Require),
            (package.id(), "./one.cjs", RequestStyle::Import),
            (package.id(), "./extra.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(from), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE",
            );
        }
        put(root.path(), "app.cjs", source);
        put(root.path(), "node_modules/pkg/index.cjs", package_source);
        let changed = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_ne!(changed.report().input_hash, pin);
        assert!(PinnedModuleRegistry::new(changed, &pin).is_err());
    }

    #[test]
    fn lexical_const_npm_graph_replays_sources_absence_and_exact_routes() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "module.exports=require('scoped-fixture');",
        );
        put(
            root.path(),
            "node_modules/scoped-fixture/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        let package_source = r#"
const prefix='./';
function load(flag) {
    const leaf=flag?'one':'two';
    { const target=prefix+leaf+'.cjs'; return require(target); }
}
function lookup() { const selected='./one.cjs'; return require.resolve(selected); }
function optional() {
    const absent='optional-addon';
    try { return require(absent); } catch(error) { return error.code; }
}
module.exports={load,lookup,optional};
"#;
        put(
            root.path(),
            "node_modules/scoped-fixture/index.cjs",
            package_source,
        );
        put(
            root.path(),
            "node_modules/scoped-fixture/one.cjs",
            "module.exports=41;",
        );
        put(
            root.path(),
            "node_modules/scoped-fixture/two.cjs",
            "module.exports=42;",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().diagnostics.is_empty());
        assert_eq!(captured.report().modules.len(), 4);
        assert_eq!(captured.report().edges.len(), 5);
        assert!(
            !captured.report().fully_resolved,
            "optional absence remains explicit"
        );
        let pin = captured.report().input_hash.clone();
        let encoded = super::capsule::encode(&captured).unwrap();
        std::fs::rename(
            root.path().join("node_modules"),
            root.path().join("original_packages"),
        )
        .unwrap();
        put(
            root.path(),
            "node_modules/scoped-fixture/index.js",
            "throw new Error('live package');",
        );
        put(
            root.path(),
            "node_modules/optional-addon/index.js",
            "module.exports=999;",
        );

        let replayed = super::capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        assert_eq!(registry.summary().routes, 4);
        assert_eq!(registry.summary().missing_routes, 1);
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "scoped-fixture",
                RequestStyle::Require,
            )
            .unwrap();
        assert_eq!(package.source(), package_source);
        for (request, expected) in [
            ("./one.cjs", "module.exports=41;"),
            ("./two.cjs", "module.exports=42;"),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(package.id()), request, RequestStyle::Require)
                    .unwrap()
                    .source(),
                expected
            );
        }
        assert_eq!(
            registry
                .lookup(Some(package.id()), "optional-addon", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for (importer, request, style) in [
            (registry.entrypoint(), "./one.cjs", RequestStyle::Require),
            (package.id(), "./one.cjs", RequestStyle::Import),
            (package.id(), "./extra.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(importer), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        let changed = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_eq!(
            PinnedModuleRegistry::new(changed, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_PIN_MISMATCH"
        );
    }

    #[test]
    fn commonjs_require_const_aliases_capture_exact_calls_and_resolve_routes() {
        for (source, language) in [
            (
                "const load=require; load('./dep.cjs'); load.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const first=(require), second=((first)); const third=second; third('./' + 'dep.cjs'); third['res' + 'olve'](`./${'dep'}.cjs`);",
                SourceLanguage::JavaScript,
            ),
            (
                "const load=require; function nested(){return load('./dep.cjs');} const later=()=>load.resolve('./dep.cjs'); if(typeof load==='function') nested(); function ownArguments(){return arguments.length;}",
                SourceLanguage::JavaScript,
            ),
            (
                "const load=require; load?.('./dep.cjs'); load?.resolve?.('./dep.cjs'); function ownArguments(){return {[arguments.length](){return arguments.length;}};}",
                SourceLanguage::JavaScript,
            ),
            (
                "type load=unknown; interface next {} const load: Loader=(require as Loader); const next: Loader=load!; (next as Loader)('./dep.cjs'); (next.resolve as Resolver)('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 2, "{source}: {loads:?}");
            for (load, kind) in loads
                .into_iter()
                .zip([LoadKind::Require, LoadKind::RequireResolve])
            {
                assert_eq!(load.kind, kind, "{source}");
                assert_eq!(load.specifier.as_deref(), Some("./dep.cjs"), "{source}");
                assert!(!load.type_only);
            }
        }
    }

    #[test]
    fn single_assignment_loader_declarations_capture_bundled_npm_requests() {
        for (source, language) in [
            (
                "var load=require, next=load; next('./dep.cjs'); next.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "'use strict'; function unused(){} let load=require; const next=load; function run(){return next('./dep.cjs');} next.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire} from 'module'; var __require = /* @__PURE__ */ createRequire(import.meta.url); try{__require.resolve('./dep.cjs'); __require('./dep.cjs');}catch(error){}",
                SourceLanguage::JavaScript,
            ),
            (
                "import * as mod from 'node:module'; let local=mod.createRequire(import.meta.url); var next=local; next('./dep.cjs'); next['resolve']('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "var mod=require('node:module'), local=mod.createRequire(__filename), next=local; next('./dep.cjs'); next.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "let {createRequire:make}=require('node:module'); var local=make(__filename); let next=local; next('./dep.cjs'); next.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire as make} from 'node:module'; var local: Loader=(make(import.meta.url) as Loader); let next: Loader=local!; (next as Loader)('./dep.cjs'); next.resolve('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            let requests: Vec<_> = loads
                .iter()
                .filter(|load| load.specifier.as_deref() == Some("./dep.cjs"))
                .collect();
            assert_eq!(requests.len(), 2, "{source}: {loads:?}");
            assert!(requests.iter().all(|load| !load.type_only));
            assert_eq!(
                requests
                    .iter()
                    .filter(|load| load.kind == LoadKind::Require)
                    .count(),
                1
            );
            assert_eq!(
                requests
                    .iter()
                    .filter(|load| load.kind == LoadKind::RequireResolve)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn single_assignment_loaders_reject_mutation_shadowing_escape_and_early_execution() {
        for declaration in ["var", "let"] {
            for body in [
                "load=other;",
                "load+=other;",
                "load++;",
                "({load}=other);",
                "for(load of values){}",
                "for(load in values){}",
                "load.resolve=other;",
                "Object.assign(load,{resolve:other});",
                "Object.defineProperty(load,'resolve',{value:other});",
                "const escaped={load};",
                "consume(load);",
                "export {load};",
                "function shadow(load){load('./outside.cjs');}",
                "{let load=other; load('./outside.cjs');}",
                "try{}catch(load){load('./outside.cjs');}",
                "var load;",
                "load.call(null,'./dep.cjs');",
                "load.apply(null,['./dep.cjs']);",
                "const resolve=load.resolve; resolve.call(null,'./dep.cjs');",
                "require=other;",
                "arguments[1]=other;",
                "(()=>{arguments[1]=other;})();",
                "eval('load=other');",
                "function shadow(lo\\u0061d){}",
            ] {
                let source = format!("{declaration} load=require; {body} load('./dep.cjs');");
                let (_, notices, analyzed) = scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut Budget::default(),
                )
                .unwrap();
                assert!(analyzed, "{source}: {notices:?}");
                assert!(
                    !notices.is_empty(),
                    "unproved loader became complete: {source}"
                );
            }
            for source in [
                format!("load('./dep.cjs'); {declaration} load=require;"),
                format!("function run(){{load('./dep.cjs');}} {declaration} load=require; run();"),
                format!("run(); {declaration} load=require; function run(){{load('./dep.cjs');}}"),
                format!(
                    "const value=run(); {declaration} load=require; function run(){{load('./dep.cjs');}}"
                ),
                format!(
                    "{declaration} load=require, value=run(); function run(){{load('./dep.cjs');}}"
                ),
                format!("{declaration} first=second, second=require; first('./dep.cjs');"),
                format!("{declaration} load; load=require; load('./dep.cjs');"),
                format!("function nested(){{{declaration} load=require; load('./dep.cjs');}}"),
            ] {
                let (_, notices, analyzed) = scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut Budget::default(),
                )
                .unwrap();
                assert!(analyzed, "{source}: {notices:?}");
                assert!(
                    !notices.is_empty(),
                    "unproved initialization became complete: {source}"
                );
            }
            let factory = "import {createRequire as make} from 'node:module';";
            for body in [
                format!("{declaration} load=make(import.meta.url); load=other; load('./dep.cjs');"),
                format!(
                    "run(); {declaration} load=make(import.meta.url); function run(){{load('./dep.cjs');}}"
                ),
                format!(
                    "{declaration} load=make(import.meta.url); import.meta.url='file:///other.mjs'; load('./dep.cjs');"
                ),
                format!("{declaration} load=make('/other.mjs'); load('./dep.cjs');"),
                format!(
                    "{declaration} load=make(import.meta.url); function shadow(make){{}} load('./dep.cjs');"
                ),
            ] {
                let source = format!("{factory}{body}");
                let (_, notices, analyzed) = scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut Budget::default(),
                )
                .unwrap();
                assert!(analyzed, "{source}: {notices:?}");
                assert!(
                    !notices.is_empty(),
                    "unproved factory became complete: {source}"
                );
            }
        }
    }

    #[test]
    fn single_assignment_factories_cannot_hoist_initialization_or_hide_executable_defaults() {
        for factory in ["const", "let", "var"] {
            for loader in ["const", "let", "var"] {
                for source in [
                    format!(
                        "{loader} load=make(__filename); {factory} {{createRequire:make}}=require('node:module'); load('./dep.cjs');"
                    ),
                    format!(
                        "{loader} load=mod.createRequire(__filename); {factory} mod=require('node:module'); load('./dep.cjs');"
                    ),
                    format!(
                        "{factory} {{createRequire:make, missing=invoke()}}=require('node:module'); {loader} load=make(__filename); function invoke(){{return load('./dep.cjs');}} load('./dep.cjs');"
                    ),
                ] {
                    let (_, notices, analyzed) = scan(
                        &mut Parser::new(),
                        source.as_bytes(),
                        SourceLanguage::JavaScript,
                        &mut Budget::default(),
                    )
                    .unwrap();
                    assert!(analyzed, "{source}: {notices:?}");
                    assert!(
                        !notices.is_empty(),
                        "unproved factory initialization became complete: {source}"
                    );
                }
            }
        }
    }

    #[test]
    fn bundled_loader_graph_replays_exact_sources_missing_packages_and_route_authority() {
        use super::registry::{ModuleKind, PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        // fdir 6.5.0's Rolldown prelude uses var, then resolve + require for
        // an optional package. Capture both operations without running either.
        let source = "import {createRequire} from 'node:module'; var load=createRequire(import.meta.url), next=load; next.resolve('matcher'); next('matcher'); try{next('optional')}catch(error){}";
        put(root.path(), "app.mjs", source);
        put(
            root.path(),
            "node_modules/matcher/package.json",
            r#"{"exports":{"require":"./index.cjs","import":"./wrong.mjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/matcher/index.cjs",
            "var load=require; module.exports=load('./leaf.cjs');",
        );
        put(
            root.path(),
            "node_modules/matcher/leaf.cjs",
            "module.exports=42;",
        );
        put(
            root.path(),
            "node_modules/matcher/wrong.mjs",
            "throw Error('wrong conditions');",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        assert_eq!(
            paths(&graph),
            [
                "app.mjs",
                "node_modules/matcher/index.cjs",
                "node_modules/matcher/leaf.cjs"
            ]
        );
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        std::fs::rename(
            root.path().join("node_modules"),
            root.path().join("original_packages"),
        )
        .unwrap();
        put(root.path(), "app.mjs", "throw Error('live entry changed');");
        put(
            root.path(),
            "node_modules/optional/index.js",
            "module.exports='new';",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), graph.report());
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            replayed,
            &pin,
            |module, _, _| match (module.source_language, module.format_hint.as_str()) {
                (SourceLanguage::JavaScript, "commonjs") => Ok(ModuleKind::CommonJs),
                (SourceLanguage::JavaScript, "module") => Ok(ModuleKind::EsModule),
                _ => Err(error("ERR_TEST_MODULE_KIND", "unexpected fixture format")),
            },
            |specifier, style| {
                Ok(
                    (specifier == "node:module" && style == RequestStyle::Import)
                        .then_some("node:module"),
                )
            },
        )
        .unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Import)
            .unwrap();
        assert_eq!(entry.source(), source);
        let package = registry
            .lookup(Some(entry.id()), "matcher", RequestStyle::Require)
            .unwrap();
        assert_eq!(
            package.source(),
            "var load=require; module.exports=load('./leaf.cjs');"
        );
        assert_eq!(
            registry
                .lookup(Some(package.id()), "./leaf.cjs", RequestStyle::Require)
                .unwrap()
                .source(),
            "module.exports=42;"
        );
        assert_eq!(
            registry
                .lookup(Some(entry.id()), "optional", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for (from, request, style) in [
            (entry.id(), "matcher", RequestStyle::Import),
            (entry.id(), "./leaf.cjs", RequestStyle::Require),
            (package.id(), "optional", RequestStyle::Require),
            (package.id(), "./new.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(from), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        put(
            root.path(),
            "app.mjs",
            "var load=require; load=other; load('matcher');",
        );
        let mutable = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let mutable_pin = mutable.report().input_hash.clone();
        assert_eq!(
            PinnedModuleRegistry::new(mutable, &mutable_pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }

    #[test]
    fn commonjs_require_aliases_refuse_shadowing_mutation_and_escaped_origins() {
        for body in [
            "load=replacement;",
            "load.resolve=replacement;",
            "Object.assign(load, {resolve:replacement});",
            "const escaped={load};",
            "consume(load);",
            "export {load};",
            "let next=load; next=other; next('./dep.cjs');",
            "function nested(){const next=load; next('./dep.cjs');}",
            "function shadow(load){load('./dep.cjs');}",
            "const shadow=(load)=>load('./dep.cjs');",
            "function load(){}",
            "{const load=replacement; load('./dep.cjs');}",
            "try {} catch(load) {load('./dep.cjs');}",
            "const {load}=replacement;",
            "({load}=replacement);",
            "for(load of values){}",
            "load.call(null, './dep.cjs');",
            "load.apply(null, ['./dep.cjs']);",
            "const resolve=load.resolve; resolve.call(null,'./dep.cjs');",
            "const options={paths:['other']}; load.resolve('./dep.cjs', options);",
            "load[property]('./dep.cjs');",
            "eval('require=replacement');",
            "(eval)('load=replacement');",
            "with(context){load('./dep.cjs');}",
            "require=replacement;",
            "function shadow(require){}",
            "arguments[1]=replacement;",
            "const escapedArguments=arguments;",
            "(()=>{arguments[1]=replacement;})();",
            "lo\\u0061d=replacement;",
            "function shadow(lo\\u0061d){}",
            "\\u0072equire=replacement;",
        ] {
            let source = format!("const load=require; {body} load('./dep.cjs');");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                !notices.is_empty(),
                "unproved alias became complete: {source}"
            );
        }
        for source in [
            "let load; load=require; load('./dep.cjs');",
            "var load; load=require; load('./dep.cjs');",
            "const first=second; const second=require; first('./dep.cjs');",
            "const load=(0, require); load('./dep.cjs');",
            "const load=condition ? require : other; load('./dep.cjs');",
            "const load=module.require; load('./dep.cjs');",
            "const {load}=require; load('./dep.cjs');",
            "function nested(){const load=require; load('./dep.cjs');}",
            "import {createRequire as require} from 'node:module'; const load=require; load('./dep.cjs');",
            "import {createRequire} from 'node:module'; const load=require; const require=createRequire(import.meta.url); load('./dep.cjs');",
            "({[arguments[1]=replacement](){}}); const load=require; load('./dep.cjs');",
            "class Example {[arguments[1]=replacement](){}} const load=require; load('./dep.cjs');",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                !notices.is_empty(),
                "unsupported alias became complete: {source}"
            );
        }
    }

    #[test]
    fn commonjs_require_aliases_preserve_nonliteral_requests_and_binding_bounds() {
        let source =
            "const load=require; const next=load; next(request); next.resolve(`./${name}.cjs`);";
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed);
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(loads.len(), 2);
        assert_eq!(
            loads.iter().map(|load| load.kind).collect::<Vec<_>>(),
            [LoadKind::Require, LoadKind::RequireResolve]
        );
        assert!(loads.iter().all(|load| load.specifier.is_none()));

        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", source);
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!captured.report().fully_resolved);
        assert!(
            captured
                .report()
                .edges
                .iter()
                .all(|edge| edge.state == EdgeState::NonLiteral)
        );
        let pin = captured.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(captured, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );

        let source = (0..=MAX_SITES)
            .map(|index| format!("const load{index}=require;"))
            .collect::<String>();
        let failure = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap_err();
        assert_eq!(failure.code, "ERR_MODULE_GRAPH_LIMIT");
    }

    #[test]
    fn commonjs_require_alias_capsules_preserve_importer_routes_and_optional_absence() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = "const load=require; const next=load; next('pkg'); next('./value.cjs'); try{next('optional')}catch(error){}";
        put(root.path(), "app.cjs", source);
        put(root.path(), "value.cjs", "module.exports=42;");
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/pkg/index.cjs",
            "const read=require; module.exports=read('./value.cjs');",
        );
        put(
            root.path(),
            "node_modules/pkg/value.cjs",
            "module.exports=17;",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().diagnostics.is_empty());
        assert_eq!(captured.report().edges.len(), 4);
        assert!(
            !captured.report().fully_resolved,
            "missing optional route remains explicit"
        );
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "value.cjs",
            "throw new Error('live source changed');",
        );
        put(
            root.path(),
            "node_modules/pkg/value.cjs",
            "throw new Error('live package changed');",
        );
        put(
            root.path(),
            "node_modules/optional/index.js",
            "module.exports='new live dependency';",
        );
        put(root.path(), "uncaptured.cjs", "module.exports=99;");
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Require)
            .unwrap();
        assert_eq!(entry.source(), source);
        let local = registry
            .lookup(Some(entry.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(local.source(), "module.exports=42;");
        let package = registry
            .lookup(Some(entry.id()), "pkg", RequestStyle::Require)
            .unwrap();
        let nested = registry
            .lookup(Some(package.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(nested.source(), "module.exports=17;");
        assert_ne!(nested.id(), local.id());
        assert_eq!(registry.summary().missing_routes, 1);
        assert_eq!(
            registry
                .lookup(Some(entry.id()), "optional", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for (importer, specifier, style) in [
            (entry.id(), "./uncaptured.cjs", RequestStyle::Require),
            (entry.id(), "./value.cjs", RequestStyle::Import),
            (package.id(), "pkg", RequestStyle::Require),
            (package.id(), "optional", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(importer), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE",
                "{importer} {specifier} {style:?}"
            );
        }
    }

    #[test]
    fn create_require_immutable_named_namespace_and_typescript_bindings_capture_direct_routes() {
        for (source, language) in [
            (
                "import {createRequire} from 'node:module'; const require=createRequire(import.meta.url); require('./dep.cjs'); require.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire as make} from 'module'; const local=make(import.meta.url); local('./dep' + '.cjs'); local['res' + 'olve']('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import * as mod from 'node:module'; const local=mod.createRequire(import.meta.url); if (typeof local === 'function') local('./dep.cjs'); local.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import mod from 'node:module'; const local=mod.createRequire(import.meta.url); local('./dep.cjs'); local.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import mod from 'module'; const local=(mod['createRequire']((import.meta).url)); (local)('./dep.cjs'); (local.resolve)('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import mod from 'node:module'; const local: Loader=mod.createRequire(import.meta.url as string); (local!)('./dep.cjs'); (local.resolve as Resolver)('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
            (
                "import * as module from 'module'; const local=(module['createRequire']((import.meta).url)); (local)('./dep.cjs'); (local.resolve)('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire as make} from 'node:module'; const local: Loader=(make((import.meta.url as string))) as Loader; (local!)('./dep.cjs'); (local.resolve as Resolver)('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
            (
                "import {createRequire as require} from 'node:module'; const local=require(import.meta.url); local('./dep.cjs'); local.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire as make} from 'node:module'; const first=make(import.meta.url), second=make(import.meta.url); first('./dep.cjs'); second.resolve('./dep.cjs'); console.log(import.meta.dirname, import.meta.filename, import.meta.url);",
                SourceLanguage::JavaScript,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 3, "{source}: {loads:?}");
            assert_eq!(loads[0].kind, LoadKind::StaticImport);
            for (load, kind) in loads[1..]
                .iter()
                .zip([LoadKind::Require, LoadKind::RequireResolve])
            {
                assert_eq!(load.kind, kind, "{source}");
                assert_eq!(load.specifier.as_deref(), Some("./dep.cjs"), "{source}");
                assert!(!load.type_only);
            }
        }
    }

    #[test]
    fn create_require_file_url_origins_capture_exact_commonjs_routes() {
        for (imports, initializer, language) in [
            (
                "import {fileURLToPath} from 'node:url';",
                "const local=make(fileURLToPath(import.meta.url));",
                SourceLanguage::JavaScript,
            ),
            (
                "import {fileURLToPath as toPath} from 'url';",
                "const __filename=toPath(import.meta.url); const local=make(__filename);",
                SourceLanguage::JavaScript,
            ),
            (
                "import * as urls from 'node:url';",
                "const filename=urls.fileURLToPath(import.meta.url), next=filename; const local=make(next); console.log(filename, {next});",
                SourceLanguage::JavaScript,
            ),
            (
                "import urls from 'url';",
                "const local=make(urls['fileURLToPath']((import.meta).url));",
                SourceLanguage::JavaScript,
            ),
            (
                "import {fileURLToPath as toPath} from 'node:url';",
                "const filename=toPath(import.meta.url), next=filename; var local=make(next);",
                SourceLanguage::JavaScript,
            ),
            (
                "import {fileURLToPath as toPath} from 'node:url';",
                "const filename: string=toPath(import.meta.url as string); const local: Loader=make(filename as string);",
                SourceLanguage::TypeScript,
            ),
        ] {
            let source = format!(
                "import {{createRequire as make}} from 'node:module'; {imports} {initializer} \
                 local('./dep.cjs'); local.resolve('./asset.cjs');"
            );
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 4, "{source}: {loads:?}");
            assert_eq!(loads[0].kind, LoadKind::StaticImport);
            assert_eq!(loads[1].kind, LoadKind::StaticImport);
            assert_eq!(loads[2].kind, LoadKind::Require);
            assert_eq!(loads[2].specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(loads[3].kind, LoadKind::RequireResolve);
            assert_eq!(loads[3].specifier.as_deref(), Some("./asset.cjs"));
        }
    }

    #[test]
    fn create_require_meta_filename_origins_capture_exact_commonjs_routes() {
        for (initializer, language) in [
            (
                "const local=make(import.meta.filename);",
                SourceLanguage::JavaScript,
            ),
            (
                "const local=make((import.meta)['file'+'name']);",
                SourceLanguage::JavaScript,
            ),
            (
                "const filename=import.meta.filename, next=filename; const local=make(next); console.log(filename, {next});",
                SourceLanguage::JavaScript,
            ),
            (
                "const __filename=import.meta.filename, origin=__filename; var local=make(origin);",
                SourceLanguage::JavaScript,
            ),
            (
                "const filename: string=import.meta.filename; const next=(filename as string)!; const local: Loader=make(next satisfies string);",
                SourceLanguage::TypeScript,
            ),
            (
                "const local: Loader=make((import.meta.filename as string)!);",
                SourceLanguage::TypeScript,
            ),
        ] {
            let source = format!(
                "import {{createRequire as make}} from 'node:module'; {initializer} \
                 local('./dep.cjs'); local.resolve('./asset.cjs');"
            );
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 3, "{source}: {loads:?}");
            assert_eq!(loads[0].kind, LoadKind::StaticImport);
            assert_eq!(loads[1].kind, LoadKind::Require);
            assert_eq!(loads[1].specifier.as_deref(), Some("./dep.cjs"));
            assert_eq!(loads[2].kind, LoadKind::RequireResolve);
            assert_eq!(loads[2].specifier.as_deref(), Some("./asset.cjs"));
        }
    }

    #[test]
    fn create_require_meta_filename_origins_reject_mutation_shadowing_and_other_bases() {
        let imports = "import {createRequire as make} from 'node:module';";
        for initializer in [
            "const local=make(import.meta.dirname);",
            "const local=make(import.meta.filename+'/other.mjs');",
            "const local=make(import.meta[key]);",
            "const local=make(filename); const filename=import.meta.filename;",
            "const filename=next, next=import.meta.filename; const local=make(filename);",
            "let filename=import.meta.filename; const local=make(filename);",
            "var filename=import.meta.filename; const local=make(filename);",
            "const {filename}=import.meta; const local=make(filename);",
            "{const filename=import.meta.filename; const local=make(filename);}",
        ] {
            let source = format!("{imports} {initializer} local('./dep.cjs');");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && !notices.is_empty(), "{source}: {notices:?}");
        }
        for mutation in [
            "import.meta.filename='/other.mjs';",
            "import.meta['filename']='/other.mjs';",
            "delete import.meta.filename;",
            "import.meta.filename++;",
            "({value:import.meta.filename}=other);",
            "for(import.meta.filename of other){}",
            "Object.assign(import.meta, {filename:'/other.mjs'});",
            "Object.defineProperty(import.meta, 'filename', {get(){return '/other.mjs';}});",
            "const escaped=import.meta;",
            "filename='/other.mjs';",
            "next='/other.mjs';",
            "({filename}=other);",
            "function shadow(filename){}",
            "function shadow(next){}",
            "try{}catch(filename){}",
            "function shadow(file\\u006eame){}",
        ] {
            let source = format!(
                "{imports} const filename=import.meta.filename, next=filename; \
                 const local=make(next); {mutation} local('./dep.cjs');"
            );
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && !notices.is_empty(), "{source}: {notices:?}");
        }
    }

    #[test]
    fn create_require_meta_filename_capsules_preserve_nested_origins_and_pins() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './nested%20space/bridge.mjs?one#tag'; import './nested%20space/bridge.mjs?two#tag';",
        );
        let bridge = "import {createRequire} from 'node:module'; \
            const filename=import.meta.filename, origin=filename; \
            const local=createRequire(origin); local('./dep.cjs'); local.resolve('./asset.json');";
        put(root.path(), "nested space/bridge.mjs", bridge);
        put(root.path(), "nested space/dep.cjs", "module.exports=42;");
        put(root.path(), "nested space/asset.json", "{\"answer\":7}");
        put(root.path(), "dep.cjs", "throw new Error('wrong origin');");
        let captured = graph(root.path());
        assert!(
            captured.report().diagnostics.is_empty(),
            "{:?}",
            captured.report()
        );
        assert_eq!(captured.report().modules.len(), 4);
        assert_eq!(captured.report().resolution_targets.len(), 1);
        let require_edges: Vec<_> = captured
            .report()
            .edges
            .iter()
            .filter(|edge| edge.kind == LoadKind::Require)
            .collect();
        assert_eq!(require_edges.len(), 2);
        for edge in require_edges {
            assert_eq!(edge.state, EdgeState::Resolved);
            assert_eq!(edge.conditions, ["node", "require"]);
            assert_eq!(edge.target.as_ref().unwrap().path, "nested space/dep.cjs");
            assert!(matches!(
                edge.importer.url_suffix.as_str(),
                "?one#tag" | "?two#tag"
            ));
        }
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "nested space/bridge.mjs",
            "throw new Error('live bridge');",
        );
        put(
            root.path(),
            "nested space/dep.cjs",
            "throw new Error('live dependency');",
        );
        put(root.path(), "nested space/asset.json", "null");
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let dependency = ModuleId {
            path: "nested space/dep.cjs".into(),
            url_suffix: String::new(),
        };
        assert_eq!(
            replayed.source_bytes(&dependency),
            Some(b"module.exports=42;".as_slice())
        );
        assert!(!replayed.report().execution_performed);
        assert!(!replayed.report().runtime_completeness);
    }

    #[test]
    fn create_require_file_url_origins_reject_unproved_binding_and_origin_changes() {
        let imports = "import {createRequire as make} from 'node:module'; \
            import {fileURLToPath as toPath} from 'node:url';";
        for initializer in [
            "const local=make(toPath('file:///other.mjs'));",
            "const local=make(toPath(new URL(import.meta.url)));",
            "const local=make(toPath(import.meta.url, {windows:false}));",
            "const local=make(toPath(...[import.meta.url]));",
            "const local=make((0,toPath)(import.meta.url));",
            "const local=make(toPath.call(null, import.meta.url));",
            "const convert=toPath; const local=make(convert(import.meta.url));",
            "const local=make(filename); const filename=toPath(import.meta.url);",
            "let filename=toPath(import.meta.url); const local=make(filename);",
            "var filename=toPath(import.meta.url); const local=make(filename);",
            "{ const filename=toPath(import.meta.url); const local=make(filename); }",
        ] {
            let source = format!("{imports} {initializer} local('./dep.cjs');");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && !notices.is_empty(), "{source}: {notices:?}");
        }
        for mutation in [
            "toPath=other;",
            "function shadow(toPath){}",
            "const escaped=toPath;",
            "filename=other;",
            "filename+='x';",
            "filename++;",
            "({filename}=other);",
            "for(filename of other){}",
            "function shadow(filename){}",
            "import.meta.url='file:///other.mjs';",
            "Object.assign(import.meta, {url:'file:///other.mjs'});",
            "function shadow(file\\u006eame){}",
            "function shadow(toPa\\u0074h){}",
        ] {
            let source = format!(
                "{imports} const filename=toPath(import.meta.url); const local=make(filename); \
                 {mutation} local('./dep.cjs');"
            );
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && !notices.is_empty(), "{source}: {notices:?}");
        }
        for mutation in [
            "urls.fileURLToPath=other;",
            "urls['fileURLToPath']=other;",
            "Object.assign(urls, {fileURLToPath:other});",
            "Object.defineProperty(urls, 'fileURLToPath', {value:other});",
            "const escaped=urls;",
            "function shadow(urls){}",
        ] {
            let source = format!(
                "import {{createRequire as make}} from 'node:module'; import * as urls from 'node:url'; \
                 const local=make(urls.fileURLToPath(import.meta.url)); {mutation} local('./dep.cjs');"
            );
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && !notices.is_empty(), "{source}: {notices:?}");
        }
        let source = "import {createRequire as make} from 'node:module'; \
            import {fileURLToPath as toPath} from './untrusted.mjs'; \
            const local=make(toPath(import.meta.url)); local('./dep.cjs');";
        let (_, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed && !notices.is_empty(), "{notices:?}");
    }

    #[test]
    fn unused_file_url_origin_candidates_do_not_restrict_ordinary_url_code() {
        let source = "import {createRequire as make} from 'node:module'; \
            import {fileURLToPath as toPath} from 'node:url'; \
            const filename=toPath(import.meta.url); const local=make(import.meta.url); \
            function display(filename){return filename;} \
            console.log(display(filename), toPath('file:///another.mjs')); local('./dep.cjs');";
        let (_, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed && notices.is_empty(), "{notices:?}");

        // An inactive conversion is still an arbitrary initializer for the
        // existing var/let loader prelude proof; it must not become a grant.
        let source = source.replace("const local=", "var local=");
        let (_, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed);
        assert!(
            notices
                .iter()
                .any(|notice| notice.code == "UNPROVED_LOADER_INITIALIZATION"),
            "{notices:?}"
        );
    }

    #[test]
    fn create_require_commonjs_factories_capture_exact_filename_routes() {
        for (source, language) in [
            (
                "const {createRequire}=require('node:module'); const local=createRequire(__filename); local('./dep.cjs'); local.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const {'createRequire':make}=require('module'); const local=make((__filename)); local('./dep' + '.cjs'); local['resolve']('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const mod=require('node:module'); const local=(mod.createRequire)(__filename); local('./dep.cjs'); local.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const mod=(require)('module'); const local=mod['cre' + 'ateRequire'](__filename); (local)('./dep.cjs'); (local.resolve)('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const {createRequire:make}=(require as Loader)('node:module'); const local: Loader=make(__filename as string) as Loader; (local!)('./dep.cjs'); (local.resolve as Resolver)('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
            (
                "const {createRequire:make}=require('node:module'); const first=make(__filename), second=make(__filename); first('./dep.cjs'); second.resolve('./dep.cjs'); console.log(__filename); function origin(){return __filename;} function ownArguments(){return arguments.length;} const metadata={__filename};",
                SourceLanguage::JavaScript,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 3, "{source}: {loads:?}");
            assert!(matches!(
                loads[0].specifier.as_deref(),
                Some("module" | "node:module")
            ));
            for (load, kind) in loads.iter().zip([
                LoadKind::Require,
                LoadKind::Require,
                LoadKind::RequireResolve,
            ]) {
                assert_eq!(load.kind, kind, "{source}");
                assert!(!load.type_only);
            }
            for load in &loads[1..] {
                assert_eq!(load.specifier.as_deref(), Some("./dep.cjs"), "{source}");
            }
        }
    }

    #[test]
    fn create_require_commonjs_origin_factory_and_require_bindings_remain_immutable() {
        let factory = "const {createRequire:make}=require('node:module');";
        let loader = "const local=make(__filename); local('./dep.cjs');";
        for mutation in [
            "__filename='/other.cjs';",
            "__filename += '/other.cjs';",
            "var __filename;",
            "let __filename='/other.cjs';",
            "const __filename='/other.cjs';",
            "function __filename(){}",
            "function shadow(__filename){}",
            "const shadow=(__filename)=>0;",
            "try {} catch(__filename) {}",
            "({__filename}=value);",
            "({value:__filename}=value);",
            "[__filename]=value;",
            "for(__filename of values){}",
            "for(__filename in values){}",
            "__filename++;",
            "delete __filename;",
            "const {__filename}=value;",
            "arguments[3]='/other.cjs';",
            "const wrapper=arguments;",
            "(()=>{arguments[3]='/other.cjs';})();",
            "function shadow(require){}",
            "require=replacement;",
            "const escaped={make};",
            "consume(make);",
            "make=other;",
            "function shadow(make){}",
            "local=other;",
            "local.resolve=other;",
            "const escapedLoader={local};",
            "function shadow(local){}",
        ] {
            let source = format!("{factory}{loader}{mutation}");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                !notices.is_empty(),
                "mutable binding became complete: {source}"
            );
        }
        for source in [
            "const {createRequire:make}=require('node:module'); const local=make(__dirname); local('./dep.cjs');",
            "const {createRequire:make}=require('node:module'); const local=make('/other.cjs'); local('./dep.cjs');",
            "const {createRequire:make}=require('node:module'); const origin=__filename; const local=make(origin); local('./dep.cjs');",
            "const {createRequire:make}=require('node:module'); const local=make(__filename, extra); local('./dep.cjs');",
            "let {createRequire:make}=require('node:module'); make=other; const local=make(__filename); local('./dep.cjs');",
            "const {createRequire:make=other}=require('node:module'); const local=make(__filename); local('./dep.cjs');",
            "const {['createRequire']:make}=require('node:module'); const local=make(__filename); local('./dep.cjs');",
            "const {[property]:make}=require('node:module'); const local=make(__filename); local('./dep.cjs');",
            "const {...mod}=require('node:module'); const local=mod.createRequire(__filename); local('./dep.cjs');",
            "const {createRequire:require}=require('node:module'); const local=require(__filename); local('./dep.cjs');",
            "const {createRequire:__filename}=require('node:module'); const local=__filename(__filename); local('./dep.cjs');",
            "const {createRequire:make}=require('lookalike'); const local=make(__filename); local('./dep.cjs');",
            "function nested(){const {createRequire:make}=require('node:module'); const local=make(__filename); local('./dep.cjs');}",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                !notices.is_empty(),
                "unproved factory became complete: {source}"
            );
        }
        for import in [
            "import mod from 'node:module'; const local=mod.createRequire(import.meta.url);",
            "const mod=require('node:module'); const local=mod.createRequire(__filename);",
        ] {
            for mutation in [
                "mod.createRequire=other;",
                "mod['createRequire']=other;",
                "Object.assign(mod, {createRequire:other});",
                "Object.defineProperty(mod, 'createRequire', {value:other});",
                "const alias=mod;",
                "consume(mod);",
                "function shadow(mod){}",
            ] {
                let source = format!("{import}{mutation}local('./dep.cjs');");
                let (_, notices, analyzed) = scan(
                    &mut Parser::new(),
                    source.as_bytes(),
                    SourceLanguage::JavaScript,
                    &mut Budget::default(),
                )
                .unwrap();
                assert!(analyzed, "{source}: {notices:?}");
                assert!(
                    !notices.is_empty(),
                    "mutable namespace became complete: {source}"
                );
            }
        }
    }

    #[test]
    fn create_require_typescript_runtime_binding_names_are_not_erased() {
        let factory = "const {createRequire:make}=require('node:module');";
        let loader = "const local=make(__filename); local('./dep.cjs');";
        for binding in [
            "class __filename {}",
            "abstract class __filename {}",
            "const Example=class __filename {};",
            "class make {}",
            "class local {}",
            "function * __filename() {}",
            "function shadow(__filename: string) {}",
            "const shadow=(__filename: string)=>0;",
        ] {
            let source = format!("{factory}{binding}{loader}");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                notices.iter().any(|notice| matches!(
                    notice.code,
                    "MUTABLE_CREATE_REQUIRE_ORIGIN"
                        | "INDIRECT_CREATE_REQUIRE"
                        | "INDIRECT_CREATED_REQUIRE"
                )),
                "runtime binding must not be treated as an erased type: {source}: {notices:?}"
            );
        }
        let source = format!(
            "type __filename=string; interface make {{}} type local=unknown; {factory}{loader}"
        );
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::TypeScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed);
        assert!(
            notices.is_empty(),
            "type-only names do not replace runtime bindings: {notices:?}"
        );
        assert_eq!(loads.len(), 2);
    }

    #[test]
    fn create_require_factory_forms_replay_nested_require_conditions_from_captured_bytes() {
        for (entrypoint, factory, origin) in [
            (
                "nested/app.mjs",
                "import mod from 'node:module';",
                "mod.createRequire(import.meta.url)",
            ),
            (
                "nested/app.mjs",
                "import {createRequire as make} from 'node:module'; import {fileURLToPath as toPath} from 'node:url'; const filename=toPath(import.meta.url), origin=filename;",
                "make(origin)",
            ),
            (
                "nested/app.mjs",
                "import {createRequire} from 'node:module'; import * as urls from 'node:url';",
                "createRequire(urls.fileURLToPath(import.meta.url))",
            ),
            (
                "nested/app.cjs",
                "const {createRequire}=require('node:module');",
                "createRequire(__filename)",
            ),
            (
                "nested/app.cjs",
                "const {createRequire:make}=require('module');",
                "make(__filename)",
            ),
            (
                "nested/app.cjs",
                "const mod=require('node:module');",
                "mod.createRequire(__filename)",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let source = format!(
                "{factory} const local={origin}; local('dual'); local.resolve('./asset.cjs');"
            );
            put(root.path(), entrypoint, &source);
            put(
                root.path(),
                "nested/asset.cjs",
                "throw new Error('resolve-only asset');",
            );
            put(
                root.path(),
                "node_modules/dual/package.json",
                r#"{"exports":{"import":"./imported.mjs","require":"./required.cjs"}}"#,
            );
            put(
                root.path(),
                "node_modules/dual/required.cjs",
                "module.exports=42;",
            );
            put(
                root.path(),
                "node_modules/dual/imported.mjs",
                "export default 0;",
            );
            let captured = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            assert!(
                captured.report().diagnostics.is_empty(),
                "{:?}",
                captured.report()
            );
            let dependency = captured
                .report()
                .edges
                .iter()
                .find(|edge| edge.specifier.as_deref() == Some("dual"))
                .unwrap();
            assert_eq!(dependency.kind, LoadKind::Require);
            assert_eq!(dependency.state, EdgeState::Resolved);
            assert_eq!(dependency.importer.path, entrypoint);
            assert_eq!(
                dependency.target.as_ref().unwrap().path,
                "node_modules/dual/required.cjs"
            );
            assert!(captured.report().edges.iter().any(|edge| {
                edge.specifier.as_deref() == Some("./asset.cjs")
                    && edge.kind == LoadKind::RequireResolve
                    && edge
                        .target
                        .as_ref()
                        .is_some_and(|target| target.path == "nested/asset.cjs")
            }));
            assert_eq!(captured.report().resolution_targets.len(), 1);
            assert!(
                captured
                    .source_bytes(&captured.report().resolution_targets[0].id)
                    .is_none()
            );
            assert!(
                !captured
                    .report()
                    .modules
                    .iter()
                    .any(|module| module.id.path == "node_modules/dual/imported.mjs")
            );
            let capsule = super::capsule::encode(&captured).unwrap();
            put(root.path(), entrypoint, "throw new Error('changed entry');");
            put(
                root.path(),
                "node_modules/dual/package.json",
                r#"{"exports":{}}"#,
            );
            put(
                root.path(),
                "node_modules/dual/required.cjs",
                "module.exports=0;",
            );
            put(
                root.path(),
                "nested/asset.cjs",
                "throw new Error('changed asset');",
            );
            let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            assert_eq!(replayed.report(), captured.report());
            assert_eq!(
                replayed.source_bytes(&replayed.report().resolved_entrypoint),
                Some(source.as_bytes()),
            );
            assert_eq!(
                replayed.source_bytes(dependency.target.as_ref().unwrap()),
                Some(b"module.exports=42;".as_slice()),
            );
        }
    }

    #[test]
    fn create_require_rejects_factory_loader_and_origin_mutation_shadowing_and_escape() {
        let import = "import {createRequire as make} from 'node:module';";
        let binding = "const local=make(import.meta.url);";
        for body in [
            "let local=make(import.meta.url); local=other; local('./dep.cjs');",
            "function initialize(){ const local=make(import.meta.url); local('./dep.cjs'); }",
            "const local=make('./other.mjs'); local('./dep.cjs');",
            "const local=make(import.meta.dirname); local('./dep.cjs');",
            "const local=make(new URL('./other.mjs', import.meta.url)); local('./dep.cjs');",
            "const origin=import.meta.url; const local=make(origin); local('./dep.cjs');",
            "const local=make(import.meta.url, 'extra'); local('./dep.cjs');",
            "const local=make(...[import.meta.url]); local('./dep.cjs');",
            "const local=make(); local('./dep.cjs');",
            "const local=(0, make)(import.meta.url); local('./dep.cjs');",
            "const local=condition ? make(import.meta.url) : other; local('./dep.cjs');",
            "const alias=make; const local=alias(import.meta.url); local('./dep.cjs');",
            "function shadow(make){const local=make(import.meta.url); local('./dep.cjs');}",
        ] {
            let source = format!("{import}{body}");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                !notices.is_empty(),
                "unsupported factory became complete: {source}"
            );
        }
        for body in [
            "make=other;",
            "const exportedFactory={make};",
            "export {make};",
            "function shadow(make){}",
            "function shadow(local){local('./dep.cjs');}",
            "{const local=other; local('./dep.cjs');}",
            "try {} catch(local) {local('./dep.cjs');}",
            "local=other;",
            "local.resolve=other;",
            "Object.defineProperty(local, 'resolve', {value:other});",
            "let alias=local; consume(alias);",
            "const escaped={local};",
            "export {local};",
            "consume(local);",
            "local.call(null, './dep.cjs');",
            "const resolve=local.resolve; resolve.call(null,'./dep.cjs');",
            "const options={paths:['other']}; local.resolve('./dep.cjs', options);",
            "function shadow(lo\\u0063al){local('./dep.cjs');}",
            "import.meta.url='file:///other.mjs';",
            "import.meta.url += '/other.mjs';",
            "delete import.meta.url;",
            "import.meta.url++;",
            "({value:import.meta.url}={value:'file:///other.mjs'});",
            "for(import.meta.url of values){}",
            "const escapedOrigin=import.meta;",
            "Object.assign(import.meta, {url:'file:///other.mjs'});",
            "Object.defineProperty(import.meta, 'url', {get:other});",
            "console.log(import.meta[property]);",
        ] {
            let source = format!("{import}{binding}{body}local('./dep.cjs');");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                !notices.is_empty(),
                "unsafe binding became complete: {source}"
            );
        }
        for source in [
            "import * as mod from 'node:module'; const local=mod.createRequire(other); local('./dep.cjs');",
            "import * as mod from 'node:module'; const local=mod.createRequire(import.meta.url); consume(mod); local('./dep.cjs');",
            "import * as mod from 'node:module'; const local=mod.createRequire(import.meta.url); function shadow(mod){} local('./dep.cjs');",
            "import mod from 'node:module'; const local=mod.createRequire(other); local('./dep.cjs');",
            "const {createRequire:make}=require('node:module'); const local=make(__dirname); local('./dep.cjs');",
            "const {createRequire}=require('node:module'); const local=createRequire(__filename); createRequire=other; local('./dep.cjs');",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                !notices.is_empty(),
                "unsupported factory became complete: {source}"
            );
        }
    }

    #[test]
    fn create_require_keeps_dynamic_requests_nonliteral_and_bounds_binding_discovery() {
        let source = "import {createRequire} from 'node:module'; const local=createRequire(import.meta.url); local(request); local.resolve(`./${name}.cjs`);";
        let (loads, notices, _) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(notices.is_empty());
        assert_eq!(loads.len(), 3);
        assert_eq!(
            loads[1..].iter().map(|load| load.kind).collect::<Vec<_>>(),
            [LoadKind::Require, LoadKind::RequireResolve]
        );
        assert!(loads[1..].iter().all(|load| load.specifier.is_none()));

        let factories = (0..MAX_SITES)
            .map(|index| format!("createRequire as make{index}"))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!(
            "import {{{factories}}} from 'node:module'; const local=make0(import.meta.url);"
        );
        let failure = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap_err();
        assert_eq!(failure.code, "ERR_MODULE_GRAPH_LIMIT");
    }

    #[test]
    fn create_require_captured_query_origins_replay_exact_commonjs_routes_after_live_changes() {
        use super::registry::{ModuleKind, PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './bridge.mjs?one#tag'; import './bridge.mjs?two#tag'; import 'dual';",
        );
        let bridge = "import {createRequire as make} from 'node:module'; const local=make(import.meta.url); local('dual'); local.resolve('./asset.cjs');";
        put(root.path(), "bridge.mjs", bridge);
        put(
            root.path(),
            "asset.cjs",
            "throw new Error('resolve does not execute');",
        );
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./esm.mjs","require":"./cjs.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/esm.mjs",
            "export default 'import';",
        );
        put(
            root.path(),
            "node_modules/dual/cjs.cjs",
            "module.exports='require';",
        );
        let captured = graph(root.path());
        assert!(
            captured.report().diagnostics.is_empty(),
            "{:?}",
            captured.report()
        );
        assert!(
            captured
                .report()
                .modules
                .iter()
                .all(|module| module.analyzed)
        );
        assert_eq!(
            captured
                .report()
                .edges
                .iter()
                .filter(|edge| edge.kind == LoadKind::Require)
                .count(),
            2
        );
        assert_eq!(
            captured
                .report()
                .edges
                .iter()
                .filter(|edge| edge.kind == LoadKind::RequireResolve)
                .count(),
            2
        );
        assert_eq!(captured.report().resolution_targets.len(), 1);
        assert!(!captured.report().execution_performed);
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "bridge.mjs",
            "throw new Error('live bridge changed');",
        );
        put(
            root.path(),
            "asset.cjs",
            "throw new Error('live asset changed');",
        );
        put(
            root.path(),
            "node_modules/dual/cjs.cjs",
            "module.exports='live replacement';",
        );
        put(
            root.path(),
            "uncaptured.cjs",
            "module.exports='unapproved';",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            replayed,
            &pin,
            |module, _, _| {
                Ok(if module.format_hint == "commonjs" {
                    ModuleKind::CommonJs
                } else {
                    ModuleKind::EsModule
                })
            },
            |specifier, _| {
                Ok(match specifier {
                    "module" | "node:module" => Some("node:module"),
                    _ => None,
                })
            },
        )
        .ok()
        .unwrap();
        let entry = registry.entrypoint();
        let imported = registry
            .lookup(Some(entry), "dual", RequestStyle::Import)
            .unwrap();
        assert_eq!(imported.source(), "export default 'import';");
        assert!(
            registry
                .lookup(Some(entry), "dual", RequestStyle::Require)
                .is_err()
        );
        let mut bridge_ids = Vec::new();
        for (request, suffix) in [
            ("./bridge.mjs?one#tag", "?one#tag"),
            ("./bridge.mjs?two#tag", "?two#tag"),
        ] {
            let loaded = registry
                .lookup(Some(entry), request, RequestStyle::Import)
                .unwrap();
            assert_eq!(loaded.source(), bridge);
            assert_eq!(loaded.origin().url_suffix, suffix);
            bridge_ids.push(loaded.id().to_owned());
            let required = registry
                .lookup(Some(loaded.id()), "dual", RequestStyle::Require)
                .unwrap();
            assert_eq!(required.source(), "module.exports='require';");
            let asset = registry
                .lookup_resolution(Some(loaded.id()), "./asset.cjs")
                .unwrap();
            assert_eq!(asset.origin().path, "asset.cjs");
            assert!(
                registry
                    .lookup(Some(loaded.id()), "./asset.cjs", RequestStyle::Require)
                    .is_err()
            );
            assert!(
                registry
                    .lookup(Some(loaded.id()), "dual", RequestStyle::Import)
                    .is_err()
            );
            assert!(
                registry
                    .lookup(Some(loaded.id()), "./uncaptured.cjs", RequestStyle::Require)
                    .is_err()
            );
            assert!(
                registry
                    .lookup(
                        Some(loaded.id()),
                        "./asset.cjs?uncaptured",
                        RequestStyle::Require
                    )
                    .is_err()
            );
        }
        assert_ne!(bridge_ids[0], bridge_ids[1]);
    }

    #[test]
    fn exact_string_loads_capture_and_replay_only_their_pinned_routes() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = r#"
const value = require(('./value' + '.cjs'));
const resolved = require['re' + 'solve'](`./${'other'}.cjs`);
import(`./${'dynamic' + '.mjs'}`);
const fromPackage = require('string-' + 'fixture');
"#;
        put(root.path(), "app.cjs", source);
        put(root.path(), "value.cjs", "module.exports = 42;");
        put(
            root.path(),
            "other.cjs",
            "throw new Error('resolve does not execute');",
        );
        put(root.path(), "dynamic.mjs", "export default 7;");
        put(
            root.path(),
            "node_modules/string-fixture/package.json",
            r#"{"exports":"./index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/string-fixture/index.cjs",
            "module.exports = require('./' + 'value.cjs');",
        );
        put(
            root.path(),
            "node_modules/string-fixture/value.cjs",
            "module.exports = 17;",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().fully_resolved, "{:?}", captured.report());
        assert!(!captured.report().execution_performed);
        assert_eq!(
            paths(&captured),
            [
                "app.cjs",
                "dynamic.mjs",
                "node_modules/string-fixture/index.cjs",
                "node_modules/string-fixture/value.cjs",
                "value.cjs",
            ]
        );
        assert_eq!(
            captured
                .report()
                .edges
                .iter()
                .map(|edge| edge.specifier.as_deref().unwrap())
                .collect::<Vec<_>>(),
            [
                "./value.cjs",
                "./other.cjs",
                "./dynamic.mjs",
                "string-fixture",
                "./value.cjs",
            ]
        );
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "value.cjs",
            "throw new Error('live source changed');",
        );
        put(root.path(), "uncaptured.cjs", "module.exports = 99;");
        put(
            root.path(),
            "node_modules/string-fixture/value.cjs",
            "throw new Error('live package changed');",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Require)
            .unwrap();
        assert_eq!(
            entry.source(),
            source,
            "capture must not rewrite guest code"
        );
        let value = registry
            .lookup(Some(entry.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(value.source(), "module.exports = 42;");
        let package = registry
            .lookup(Some(entry.id()), "string-fixture", RequestStyle::Require)
            .unwrap();
        let package_value = registry
            .lookup(Some(package.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(package_value.source(), "module.exports = 17;");
        assert!(
            registry
                .lookup_resolution(Some(entry.id()), "./other.cjs")
                .is_ok()
        );
        assert!(
            registry
                .lookup(Some(entry.id()), "./dynamic.mjs", RequestStyle::Import)
                .is_ok()
        );
        for (specifier, style) in [
            ("./uncaptured.cjs", RequestStyle::Require),
            ("./value.cjs", RequestStyle::Import),
            ("./other.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(entry.id()), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn exact_string_values_preserve_cooked_escapes_and_cross_operand_utf16() {
        for (expression, expected) in [
            (
                "( /* prefix */ './' + ('li' + 'b.cjs') /* suffix */ )",
                "./lib.cjs",
            ),
            ("`./${'lib'}.cjs`", "./lib.cjs"),
            ("`./${`${'li'}b`}.cjs`", "./lib.cjs"),
            (r#"`./\${literal}.cjs`"#, "./${literal}.cjs"),
            (r#"'./\uD83D' + '\uDE00.cjs'"#, "./😀.cjs"),
            (r#"`./${'\u{D83D}'}${'\u{DE00}'}.cjs`"#, "./😀.cjs"),
            (r#"'./\u{00000061}.cjs'"#, "./a.cjs"),
            ("`./a\r\nb\rc.cjs`", "./a\nb\nc.cjs"),
            (r#"`./a\rb.cjs`"#, "./a\rb.cjs"),
            ("`./a\\\r\nb.cjs`", "./ab.cjs"),
            (r#"'./\x61' + '\u0062' + '\u{63}.cjs'"#, "./abc.cjs"),
        ] {
            assert_eq!(
                scan_string_request(expression, SourceLanguage::JavaScript).as_deref(),
                Some(expected),
                "{expression:?}"
            );
        }
        for expression in [r#"'./\uD800.cjs'"#, r#"'./\uDC00' + '\uD800.cjs'"#] {
            assert!(scan_string_request(expression, SourceLanguage::JavaScript).is_none());
        }
    }

    #[test]
    fn exact_string_typescript_wrappers_preserve_runtime_string_values() {
        for expression in [
            "('./value.cjs' as const)",
            "('./value.cjs' satisfies string)",
            "('./value.cjs')!",
            "('./' as string) + ('value.cjs' as const)",
            "`./${('value' as const)}.cjs`",
            "<string>'./value.cjs'",
            "<string>(<unknown>'./value.cjs')",
            "(<string /* type */>'./') + (<const>'value.cjs')",
            "`./${<string>'value'}.cjs`",
        ] {
            assert_eq!(
                scan_string_request(expression, SourceLanguage::TypeScript).as_deref(),
                Some("./value.cjs"),
                "{expression}"
            );
        }
    }

    #[test]
    fn prefix_asserted_request_operands_keep_static_proof_and_loader_kinds() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=1;");
        put(
            root.path(),
            "app.cts",
            "const target=<string>'./dep.cjs'; require(<string>'./dep.cjs'); require.resolve(<string>target); import(<string>('./'+'dep.cjs'));",
        );
        let graph = typed_graph(root.path(), "app.cts");
        assert!(graph.report.fully_resolved, "{:?}", graph.report);
        assert_eq!(
            graph
                .report
                .edges
                .iter()
                .map(|edge| (edge.kind, edge.specifier.as_deref(), edge.state))
                .collect::<Vec<_>>(),
            vec![
                (LoadKind::Require, Some("./dep.cjs"), EdgeState::Resolved),
                (
                    LoadKind::RequireResolve,
                    Some("./dep.cjs"),
                    EdgeState::Resolved
                ),
                (
                    LoadKind::DynamicImport,
                    Some("./dep.cjs"),
                    EdgeState::Resolved
                ),
            ]
        );
        for source in [
            "require(<string>unknown); require.resolve(<string>unknown); import(<string>unknown);",
            "require(<string>(touch(), './dep.cjs'));",
            "require(<string>(flag ? './dep.cjs' : unknown));",
            "require(<string>1);",
            "const target=<string>unknown; require(target);",
            "const target='./dep.cjs'; function f(target: string){return require(<string>target);}",
        ] {
            put(root.path(), "app.cts", source);
            let graph = typed_graph(root.path(), "app.cts");
            assert!(!graph.report.fully_resolved, "{source}: {:?}", graph.report);
            assert!(!graph.report.edges.is_empty(), "{source}");
            assert!(
                graph
                    .report
                    .edges
                    .iter()
                    .all(|edge| edge.state == EdgeState::NonLiteral),
                "{source}: {:?}",
                graph.report
            );
            assert_eq!(paths(&graph), ["app.cts"], "{source}");
        }
    }

    #[test]
    fn exact_string_capture_rejects_coercion_bindings_and_result_side_effects() {
        for expression in [
            "'./' + name",
            "`./${name}.cjs`",
            "'./' + 1",
            "`./${1}.cjs`",
            "flag ? './one.cjs' : unknown",
            "unknown || './two.cjs'",
            "(touch(), './value.cjs')",
            "(name = './value.cjs')",
            "('./value.cjs').toString()",
            "String.raw`./value.cjs`",
            "tag`./value.cjs`",
            "['./value.cjs'][0]",
            "`./${{toString() { touch(); return 'value'; }}}.cjs`",
        ] {
            assert!(
                scan_string_request(expression, SourceLanguage::JavaScript).is_none(),
                "runtime behavior must stay unresolved: {expression}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require(('./ignored.cjs', './value.cjs')); require('./' + name);",
        );
        put(
            root.path(),
            "ignored.cjs",
            "throw new Error('not a captured route');",
        );
        put(
            root.path(),
            "value.cjs",
            "throw new Error('not a captured route');",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!captured.report().fully_resolved);
        assert_eq!(paths(&captured), ["app.cjs"]);
        assert!(
            captured
                .report()
                .edges
                .iter()
                .all(|edge| edge.state == EdgeState::NonLiteral)
        );
        let pin = captured.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(captured, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }

    #[test]
    fn conditional_strings_enumerate_nested_choices_products_and_templates() {
        for (expression, expected) in [
            (
                "flag ? './one.cjs' : './two.cjs'",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "true ? './one.cjs' : (other ? './two.cjs' : './three.cjs')",
                vec!["./one.cjs", "./three.cjs", "./two.cjs"],
            ),
            (
                "'./' + (flag ? 'a' : 'b') + (other ? '.cjs' : '.mjs')",
                vec!["./a.cjs", "./a.mjs", "./b.cjs", "./b.mjs"],
            ),
            (
                "`./${flag ? 'a' : 'b'}${other ? '.cjs' : '.mjs'}`",
                vec!["./a.cjs", "./a.mjs", "./b.cjs", "./b.mjs"],
            ),
            (
                "(touch(), flag) ? './one.cjs' : './two.cjs'",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "'./' + (flag ? '\\uD83D' : '\\uD83D') + '\\uDE00.cjs'",
                vec!["./😀.cjs"],
            ),
            (
                "flag ? './same.cjs' : (other ? './same.cjs' : './same.cjs')",
                vec!["./same.cjs"],
            ),
        ] {
            assert_eq!(
                scan_string_requests(expression, SourceLanguage::JavaScript),
                expected
                    .into_iter()
                    .map(|value| Some(value.to_owned()))
                    .collect::<Vec<_>>(),
                "{expression}"
            );
        }
        assert_eq!(
            scan_string_requests(
                "(flag ? './one.cjs' as const : ('./two.cjs' satisfies string))!",
                SourceLanguage::TypeScript,
            ),
            vec![Some("./one.cjs".into()), Some("./two.cjs".into())]
        );
    }

    #[test]
    fn logical_request_strings_preserve_short_circuit_results() {
        for (expression, expected) in [
            ("'' || './fallback.cjs'", vec!["./fallback.cjs"]),
            ("'./one.cjs' || './unused.cjs'", vec!["./one.cjs"]),
            ("'' && './unused.cjs'", vec![""]),
            ("'ready' && './one.cjs'", vec!["./one.cjs"]),
            ("'' ?? './unused.cjs'", vec![""]),
            ("'./one.cjs' ?? './unused.cjs'", vec!["./one.cjs"]),
            (
                "(flag ? '' : './one.cjs') || './fallback.cjs'",
                vec!["./fallback.cjs", "./one.cjs"],
            ),
            (
                "(flag ? '' : 'ready') && (other ? './one.cjs' : './two.cjs')",
                vec!["", "./one.cjs", "./two.cjs"],
            ),
            (
                "(flag ? '' : './one.cjs') ?? './unused.cjs'",
                vec!["", "./one.cjs"],
            ),
            (
                "((flag ? '' : 'ready') && './one.cjs') || './two.cjs'",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "`./${(flag ? 'one' : '') || 'two'}.cjs`",
                vec!["./one.cjs", "./two.cjs"],
            ),
            ("'0' && './one.cjs'", vec!["./one.cjs"]),
            (r#"'\uD800' && './one.cjs'"#, vec!["./one.cjs"]),
            ("'./one.cjs' || unknown", vec!["./one.cjs"]),
            ("'' && unknown", vec![""]),
            ("'' ?? unknown", vec![""]),
        ] {
            assert_eq!(
                scan_string_requests(expression, SourceLanguage::JavaScript),
                expected
                    .into_iter()
                    .map(|value| Some(value.to_owned()))
                    .collect::<Vec<_>>(),
                "{expression}"
            );
        }
        assert_eq!(
            scan_string_requests(
                "((flag ? './one.cjs' as const : '') || ('./two.cjs' satisfies string))!",
                SourceLanguage::TypeScript,
            ),
            vec![Some("./one.cjs".to_owned()), Some("./two.cjs".to_owned())]
        );
    }

    #[test]
    fn logical_request_strings_use_proved_bindings_and_private_parameters() {
        for (source, expected) in [
            (
                "const option=flag?'./one.cjs':''; const target=option||'./two.cjs'; const load=require; load(target); load.resolve(target); import(target); import.meta.resolve(target);",
                vec![
                    "./one.cjs",
                    "./two.cjs",
                    "./one.cjs",
                    "./two.cjs",
                    "./one.cjs",
                    "./two.cjs",
                    "./one.cjs",
                    "./two.cjs",
                ],
            ),
            (
                "function load(name){'use strict'; const target=name||'./two.cjs'; return require(target);} load('./one.cjs'); load('');",
                vec!["./one.cjs", "./two.cjs"],
            ),
            (
                "const option=flag?'ready':''; const target=(option&&'./one.cjs')||'./two.cjs'; require(target);",
                vec!["./one.cjs", "./two.cjs"],
            ),
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                expected
                    .into_iter()
                    .map(|value| Some(value.to_owned()))
                    .collect::<Vec<_>>(),
                "{source}"
            );
        }
        for source in [
            "let target=runtimeName; require(target||'./two.cjs');",
            "const target='./one.cjs'; target=other; require(target||'./two.cjs');",
            "const target='./one.cjs'; function load(target){return require(target||'./two.cjs');}",
            "require(target||'./two.cjs'); const target='./one.cjs';",
            "{const target='./one.cjs';} require(target||'./two.cjs');",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "{source}"
            );
        }
    }

    #[test]
    fn logical_request_strings_refuse_unknown_result_branches_and_coercion() {
        for expression in [
            "unknown || './one.cjs'",
            "unknown && './one.cjs'",
            "unknown ?? './one.cjs'",
            "'' || unknown",
            "'ready' && unknown",
            "(flag ? './one.cjs' : '') || unknown",
            "(flag ? '' : 'ready') && unknown",
            "false || './one.cjs'",
            "0 && './one.cjs'",
            "null ?? './one.cjs'",
            "({toString(){return './one.cjs';}}) || './two.cjs'",
            "'' || (touch(), './one.cjs')",
            "'ready' && (target='./one.cjs')",
            "'' || './one.cjs'.toString()",
            "'' || '\\uD800'",
        ] {
            assert_eq!(
                scan_string_requests(expression, SourceLanguage::JavaScript),
                vec![None],
                "{expression}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require((flag ? './one.cjs' : '') || unknown);",
        );
        put(root.path(), "one.cjs", "module.exports=1;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert_eq!(paths(&graph), ["app.cjs"]);
        assert_eq!(graph.report().edges.len(), 1);
        assert_eq!(graph.report().edges[0].state, EdgeState::NonLiteral);
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(graph, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }

    #[test]
    fn logical_requests_keep_short_circuited_loads_and_unsafe_code_visible() {
        for (expression, expected) in [
            ("'./one.cjs' || require('./nested.cjs')", "./one.cjs"),
            ("'' && require('./nested.cjs')", ""),
            ("'' ?? require('./nested.cjs')", ""),
        ] {
            assert_eq!(
                scan_string_requests(expression, SourceLanguage::JavaScript),
                vec![Some(expected.to_owned()), Some("./nested.cjs".to_owned())],
                "{expression}"
            );
        }
        let (loads, _, _) = scan(
            &mut Parser::new(),
            b"require('./one.cjs' || import(unknown));",
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(
            loads
                .iter()
                .any(|load| { load.kind == LoadKind::DynamicImport && load.specifier.is_none() })
        );
        for source in [
            "require('./one.cjs' || eval('target'));",
            "require('' && Function('return target'));",
            "require('./one.cjs' ?? (require=replacement));",
        ] {
            let (_, notices, _) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(
                !notices.is_empty(),
                "short circuit concealed unsafe code: {source}"
            );
        }
    }

    #[test]
    fn logical_strings_do_not_prove_loader_identity_or_dirname_truthiness() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        for operator in ["||", "&&", "??"] {
            let source = format!("'./one.cjs' {operator} './two.cjs';");
            let tree = parser.parse(source.as_bytes(), None).unwrap();
            let expression = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .named_child(0)
                .unwrap();
            assert!(literal(expression, &source).is_none(), "{source}");

            for source in [
                format!("__dirname {operator} '/fallback';"),
                format!("__dirname + ('' {operator} '/fallback');"),
            ] {
                let tree = parser.parse(source.as_bytes(), None).unwrap();
                let expression = tree
                    .root_node()
                    .named_child(0)
                    .unwrap()
                    .named_child(0)
                    .unwrap();
                let prefix = expression.child_by_field_name("left").unwrap();
                assert_eq!(prefix.utf8_text(source.as_bytes()).unwrap(), "__dirname");
                assert!(
                    finite_strings(
                        expression,
                        &source,
                        &ConstStringBindings::default(),
                        &mut FiniteStringBudget::default(),
                        0,
                        Some(prefix.id()),
                    )
                    .is_none(),
                    "{source}"
                );
            }
        }
        for source in [
            "require((__dirname||'')+'/value.cjs');",
            "require(`${__dirname||''}/value.cjs`);",
            "require(__dirname+'/' + (''||'value.cjs'));",
        ] {
            assert_eq!(
                scan_source_requests(source, SourceLanguage::JavaScript),
                vec![None],
                "{source}"
            );
        }
        // A separate suffix expression is a genuine string and can be proved
        // without assigning truthiness to the relocatable dirname marker.
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            b"require(__dirname + ('' || '/value.cjs'));",
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed && notices.is_empty());
        assert_eq!(loads.len(), 1);
        assert!(loads[0].dirname_request);
        assert_eq!(loads[0].specifier.as_deref(), Some("./value.cjs"));
    }

    #[test]
    fn logical_request_unions_obey_route_and_expression_budgets() {
        fn choices(values: &[String]) -> String {
            if values.len() == 1 {
                return format!("'{}'", values[0]);
            }
            let middle = values.len() / 2;
            format!(
                "(flag ? {} : {})",
                choices(&values[..middle]),
                choices(&values[middle..])
            )
        }
        let paths = (0..MAX_STRING_ALTERNATIVES)
            .map(|index| format!("./variant-{index:02}.cjs"))
            .collect::<Vec<_>>();
        let split = paths.len() / 2;
        let mut left = paths[..split].to_vec();
        left.push(String::new());
        let expression = format!("{} || {}", choices(&left), choices(&paths[split..]));
        assert_eq!(
            scan_string_requests(&expression, SourceLanguage::JavaScript),
            paths.iter().cloned().map(Some).collect::<Vec<_>>()
        );
        let mut right = paths[split..].to_vec();
        right.push("./overflow.cjs".into());
        assert_eq!(
            scan_string_requests(
                &format!("{} || {}", choices(&left), choices(&right)),
                SourceLanguage::JavaScript
            ),
            vec![None]
        );
        let mut work_overflow = "''".to_owned();
        for _ in 0..12 {
            work_overflow = format!("({work_overflow}+{work_overflow})");
        }
        for expression in [
            format!(
                "(flag ? './one.cjs' : '') || '{}'",
                "x".repeat(super::super::MAX_PATH + 1)
            ),
            format!(
                "'ready' && {}'x'{}",
                "(".repeat(MAX_STRING_EXPRESSION_DEPTH + 1),
                ")".repeat(MAX_STRING_EXPRESSION_DEPTH + 1)
            ),
            format!("({work_overflow}) || './fallback.cjs'"),
            format!(
                "'' || '{}'",
                "\\\n".repeat(MAX_STRING_EXPRESSION_BYTES / 2 + 1)
            ),
        ] {
            assert_eq!(
                scan_string_requests(&expression, SourceLanguage::JavaScript),
                vec![None]
            );
        }
        let mut budget = Budget {
            sites: MAX_SITES - 1,
            ..Budget::default()
        };
        assert_eq!(
            scan(
                &mut Parser::new(),
                b"require((flag ? './one.cjs' : '') || './two.cjs');",
                SourceLanguage::JavaScript,
                &mut budget,
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn conditional_strings_never_publish_a_known_subset_of_an_unknown_choice() {
        for expression in [
            "flag ? './one.cjs' : name",
            "flag ? name : './one.cjs'",
            "flag ? './one.cjs' : 1",
            "flag ? './one.cjs' : ('./' + name)",
            "flag ? './one.cjs' : (touch(), './two.cjs')",
            "flag ? './one.cjs' : (name = './two.cjs')",
            "flag ? './one.cjs' : './two.cjs'.toString()",
            "`./${flag ? 'one' : {toString() { return 'two'; }}}.cjs`",
            "flag ? './one.cjs' : '\\uD800'",
        ] {
            assert_eq!(
                scan_string_requests(expression, SourceLanguage::JavaScript),
                vec![None],
                "{expression}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require(flag ? './one.cjs' : name);",
        );
        put(root.path(), "one.cjs", "module.exports = 1;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_eq!(paths(&graph), ["app.cjs"]);
        assert!(!graph.report().fully_resolved);
        assert_eq!(graph.report().edges.len(), 1);
        assert_eq!(graph.report().edges[0].state, EdgeState::NonLiteral);
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(graph, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }

    #[test]
    fn conditional_strings_obey_unique_route_copy_work_and_existing_expression_limits() {
        fn choices(values: &[String]) -> String {
            if values.len() == 1 {
                return format!("'{}'", values[0]);
            }
            let middle = values.len() / 2;
            format!(
                "(flag ? {} : {})",
                choices(&values[..middle]),
                choices(&values[middle..])
            )
        }
        let paths = (0..MAX_STRING_ALTERNATIVES)
            .map(|index| format!("./variant-{index:02}.cjs"))
            .collect::<Vec<_>>();
        assert_eq!(
            scan_string_requests(&choices(&paths), SourceLanguage::JavaScript),
            paths.iter().cloned().map(Some).collect::<Vec<_>>()
        );
        let mut too_many = paths.clone();
        too_many.push("./overflow.cjs".into());
        assert_eq!(
            scan_string_requests(&choices(&too_many), SourceLanguage::JavaScript),
            vec![None]
        );
        let duplicates = vec!["./same.cjs".to_owned(); 128];
        assert_eq!(
            scan_string_requests(&choices(&duplicates), SourceLanguage::JavaScript),
            vec![Some("./same.cjs".into())]
        );
        let path_at_limit = "a".repeat(super::super::MAX_PATH);
        let depth_overflow = format!(
            "{}flag ? 'a' : 'b'{}",
            "(".repeat(MAX_STRING_EXPRESSION_DEPTH + 1),
            ")".repeat(MAX_STRING_EXPRESSION_DEPTH + 1)
        );
        let product_overflow = std::iter::repeat_n("(flag ? 'a' : 'b')", 6)
            .collect::<Vec<_>>()
            .join("+");
        let copy_overflow = format!("'{path_at_limit}' + {}", choices(&vec![String::new(); 128]));
        let mut work_overflow = "(flag ? '' : '')".to_owned();
        for _ in 0..11 {
            work_overflow = format!("({work_overflow}+{work_overflow})");
        }
        // Distinct empty-source choices cannot spend unbounded copy work on
        // the same long prefix. Repeated concatenation also has an independent
        // work budget even when every final alternative is identical.
        let copy_overflow = format!("({copy_overflow}){}", "+''".repeat(17));
        for expression in [
            format!("flag ? '{path_at_limit}x' : 'b'"),
            format!(
                "flag ? '{}' : 'b'",
                "é".repeat(super::super::MAX_PATH / 2 + 1)
            ),
            format!(
                "flag ? 'a' : '{}'",
                "\\\n".repeat(MAX_STRING_EXPRESSION_BYTES / 2 + 1)
            ),
            depth_overflow,
            product_overflow,
            copy_overflow,
            work_overflow,
        ] {
            assert_eq!(
                scan_string_requests(&expression, SourceLanguage::JavaScript),
                vec![None],
                "bounded expression with {} bytes",
                expression.len()
            );
        }
        let source = "require(flag ? './one.cjs' : './two.cjs');";
        let mut budget = Budget {
            sites: MAX_SITES - 1,
            ..Budget::default()
        };
        assert_eq!(
            scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut budget
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn conditional_request_tests_keep_nested_loads_and_loader_mutation_visible() {
        for (source, expected_kind) in [
            (
                "require(flag ? './one.cjs' : './two.cjs');",
                LoadKind::Require,
            ),
            (
                "require.resolve(flag ? './one.cjs' : './two.cjs');",
                LoadKind::RequireResolve,
            ),
            (
                "const load = require; load(flag ? './one.cjs' : './two.cjs');",
                LoadKind::Require,
            ),
            (
                "import(flag ? './one.cjs' : './two.cjs');",
                LoadKind::DynamicImport,
            ),
            (
                "import {createRequire} from 'node:module'; const load = createRequire(import.meta.url); load(flag ? './one.cjs' : './two.cjs');",
                LoadKind::Require,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            let choices = loads
                .iter()
                .filter(|load| load.kind == expected_kind)
                .collect::<Vec<_>>();
            assert_eq!(choices.len(), 2, "{source}: {loads:?}");
            assert_eq!(choices[0].site, choices[1].site);
            assert_eq!(choices[0].specifier.as_deref(), Some("./one.cjs"));
            assert_eq!(choices[1].specifier.as_deref(), Some("./two.cjs"));
        }
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            b"require(require('./guard.cjs') ? './one.cjs' : './two.cjs');",
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed && notices.is_empty());
        assert_eq!(loads.len(), 3);
        assert_eq!(loads[2].specifier.as_deref(), Some("./guard.cjs"));
        for source in [
            "require((require = replacement) ? './one.cjs' : './two.cjs');",
            "require(eval('flag') ? './one.cjs' : './two.cjs');",
        ] {
            let (_, notices, _) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(
                !notices.is_empty(),
                "condition concealed unsafe code: {source}"
            );
        }
        let (loads, _, _) = scan(
            &mut Parser::new(),
            b"require(import(name) ? './one.cjs' : './two.cjs');",
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(
            loads
                .iter()
                .any(|load| load.kind == LoadKind::DynamicImport && load.specifier.is_none())
        );
    }

    #[test]
    fn conditional_package_routes_remain_pinned_during_capsule_replay() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = "module.exports = require(flag ? './production.cjs' : './development.cjs');";
        put(root.path(), "app.cjs", "require('conditional-package');");
        put(
            root.path(),
            "node_modules/conditional-package/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/conditional-package/index.cjs",
            source,
        );
        put(
            root.path(),
            "node_modules/conditional-package/production.cjs",
            "module.exports = 1;",
        );
        put(
            root.path(),
            "node_modules/conditional-package/development.cjs",
            "module.exports = 2;",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert!(!graph.report().runtime_completeness);
        assert_eq!(graph.report().modules.len(), 4);
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/conditional-package/production.cjs",
            "throw new Error('live drift');",
        );
        put(
            root.path(),
            "node_modules/conditional-package/development.cjs",
            "throw new Error('live drift');",
        );
        put(
            root.path(),
            "node_modules/conditional-package/uncaptured.cjs",
            "module.exports = 3;",
        );
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), graph.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "conditional-package",
                RequestStyle::Require,
            )
            .unwrap();
        assert_eq!(package.source(), source);
        for (specifier, expected) in [
            ("./production.cjs", "module.exports = 1;"),
            ("./development.cjs", "module.exports = 2;"),
        ] {
            let module = registry
                .lookup(Some(package.id()), specifier, RequestStyle::Require)
                .unwrap();
            assert_eq!(module.source(), expected);
        }
        for (specifier, style) in [
            ("./uncaptured.cjs", RequestStyle::Require),
            ("./production.cjs", RequestStyle::Import),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(package.id()), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn exact_string_evaluation_bounds_depth_work_and_final_utf8_bytes() {
        let at_limit = "x".repeat(super::super::MAX_PATH);
        assert_eq!(
            scan_string_request(&format!("'{at_limit}'"), SourceLanguage::JavaScript),
            Some(at_limit.clone())
        );
        for expression in [
            format!("'{at_limit}' + 'x'"),
            format!("'{}'", "é".repeat(super::super::MAX_PATH / 2 + 1)),
            format!(
                "{}'x'{}",
                "(".repeat(MAX_STRING_EXPRESSION_DEPTH + 1),
                ")".repeat(MAX_STRING_EXPRESSION_DEPTH + 1)
            ),
            format!("'{}'", "\\\n".repeat(MAX_STRING_EXPRESSION_BYTES / 2 + 1)),
        ] {
            assert!(scan_string_request(&expression, SourceLanguage::JavaScript).is_none());
        }
        // A balanced tree has shallow recursion and an empty result, but its
        // many operands must still consume the expression work budget.
        let mut many_empty_strings = "''".to_owned();
        for _ in 0..12 {
            many_empty_strings = format!("({many_empty_strings}+{many_empty_strings})");
        }
        assert!(scan_string_request(&many_empty_strings, SourceLanguage::JavaScript).is_none());
        let at_depth = format!(
            "{}'x'{}",
            "(".repeat(MAX_STRING_EXPRESSION_DEPTH),
            ")".repeat(MAX_STRING_EXPRESSION_DEPTH)
        );
        assert_eq!(
            scan_string_request(&at_depth, SourceLanguage::JavaScript).as_deref(),
            Some("x")
        );
    }

    #[test]
    fn computed_loads_and_mutable_loader_aliases_never_look_complete() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import(name); let load; load=require; load('hidden'); const f=eval;",
        );
        let g = graph(root.path());
        assert_eq!(g.report.edges[0].state, EdgeState::NonLiteral);
        assert!(
            g.report
                .diagnostics
                .iter()
                .any(|d| d.code == "INDIRECT_REQUIRE")
        );
        assert!(
            g.report
                .diagnostics
                .iter()
                .any(|d| d.code == "DYNAMIC_CODE_OR_LOADER")
        );
        assert!(!g.report.fully_resolved);
    }

    #[test]
    fn loader_typeof_probes_are_observations_without_lookup_authority() {
        for (language, source) in [
            (SourceLanguage::JavaScript, "typeof require;"),
            (SourceLanguage::JavaScript, "typeof (((require)));"),
            (
                SourceLanguage::JavaScript,
                "typeof (/* before */ require /* after */);",
            ),
            (SourceLanguage::JavaScript, "typeof module.require;"),
            (SourceLanguage::JavaScript, "typeof ((module).require);"),
            (SourceLanguage::JavaScript, "typeof module['require'];"),
            (
                SourceLanguage::JavaScript,
                "typeof ((module)['re' + 'quire']);",
            ),
            (SourceLanguage::TypeScript, "typeof (require as Loader);"),
            (
                SourceLanguage::TypeScript,
                "typeof (require satisfies Loader);",
            ),
            (SourceLanguage::TypeScript, "typeof require!;"),
            (
                SourceLanguage::TypeScript,
                "typeof ((module as Module).require as Loader);",
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(loads.is_empty(), "{source}: {loads:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
        }
    }

    #[test]
    fn commonjs_main_guards_accept_only_entry_identity_comparisons() {
        for (source, language) in [
            ("if(require.main===module){}", SourceLanguage::JavaScript),
            ("if(module!==require.main){}", SourceLanguage::JavaScript),
            ("require['main']===module;", SourceLanguage::JavaScript),
            ("module!==require['ma'+'in'];", SourceLanguage::JavaScript),
            ("((require).main)===((module));", SourceLanguage::JavaScript),
            (
                "Object.prototype[Symbol.toPrimitive]=function(){leaked=this; return 1;}; module=1; require.main===module;",
                SourceLanguage::JavaScript,
            ),
            (
                "const load=require; const next=load; if(next.main===module){} if(module!==load.main){}",
                SourceLanguage::JavaScript,
            ),
            (
                "((require as Loader).main) === (module satisfies Module);",
                SourceLanguage::TypeScript,
            ),
        ] {
            assert!(
                scan_source_requests(source, language).is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn commonjs_main_guards_refuse_object_escape_writes_shadowing_and_created_loaders() {
        for source in [
            "const main=require.main;",
            "save(require.main);",
            "require.main.require('./hidden.cjs');",
            "require.main.filename;",
            "require.main();",
            "require.main=module;",
            "require.main++;",
            "delete require.main;",
            "[require.main]=values;",
            "for(require.main of values){}",
            "require.main===other;",
            "require.main==module;",
            "module!=require.main;",
            "const load=require; load.main==module;",
            "Object.prototype[Symbol.toPrimitive]=function(){leaked=this; return 1;}; module=1; require.main==module;",
            "Object.prototype[Symbol.toPrimitive]=function(){leaked=this; return 1;}; module=1; module!=require.main;",
            "require.main===(module, other);",
            "require.main===(module=other);",
            "require[name]===module;",
            "module.require.main===module;",
            "const load=require; load.main=module;",
            "const load=require; const main=load.main;",
            "const load=require; function nested(load){return load.main===module;}",
            "function nested(require){return require.main===module;}",
            "import {createRequire as make} from 'node:module'; const load=make(import.meta.url); load.main===module;",
            "const {createRequire:make}=require('node:module'); const load=make(__filename); load.main===module;",
            "import {createRequire as require} from 'node:module'; require.main===module;",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                notices.iter().any(|notice| matches!(
                    notice.code,
                    "INDIRECT_REQUIRE"
                        | "INDIRECT_REQUIRE_ALIAS"
                        | "INDIRECT_CREATED_REQUIRE"
                        | "INDIRECT_CREATE_REQUIRE"
                )),
                "unproved main observation: {source}: {notices:?}",
            );
        }
    }

    #[test]
    fn commonjs_main_guards_refuse_loose_coercion_before_module_authorization() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('./child.cjs');");
        for (operator, expected, admitted) in [
            ("==", "true object .\n", false),
            ("!=", "false object .\n", false),
            ("===", "false undefined undefined\n", true),
            ("!==", "true undefined undefined\n", true),
        ] {
            let source = format!(
                "let leaked; Object.prototype[Symbol.toPrimitive]=function(){{leaked=this; return 1;}}; \
                 module=1; const compared=require.main{operator}module; \
                 console.log(compared, typeof leaked, leaked && leaked.id);"
            );
            put(root.path(), "child.cjs", &source);
            let reference = std::process::Command::new("node")
                .arg(root.path().join("app.cjs"))
                .current_dir(root.path())
                .env_remove("NODE_OPTIONS")
                .env_remove("NODE_PATH")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .output()
                .expect("Node is required for the independent entry-module coercion oracle");
            assert!(reference.status.success(), "{operator}: {reference:?}");
            assert!(reference.stderr.is_empty(), "{operator}: {reference:?}");
            assert_eq!(reference.stdout, expected.as_bytes(), "{operator}");
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert_eq!(graph.report().fully_resolved, admitted, "{operator}");
            let pin = graph.report().input_hash.clone();
            let registry = registry::PinnedModuleRegistry::new(graph, &pin);
            if admitted {
                assert!(registry.is_ok(), "{operator}");
            } else {
                assert_eq!(
                    registry.err().unwrap().code,
                    "ERR_MODULE_REGISTRY_INCOMPLETE",
                    "{operator}"
                );
            }
        }
    }

    #[test]
    fn commonjs_main_guards_preserve_unresolved_loads_and_bounded_proof_work() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=42;");
        put(
            root.path(),
            "app.cjs",
            "if(require.main===module){require('./dep.cjs');} else {require(runtimeName);}",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        assert_eq!(graph.report().edges.len(), 2);
        assert_eq!(graph.report().edges[0].state, EdgeState::Resolved);
        assert_eq!(graph.report().edges[1].state, EdgeState::NonLiteral);
        assert!(!graph.report().fully_resolved);
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            registry::PinnedModuleRegistry::new(graph, &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );

        let source = format!(
            "{}require{}.main===module;",
            "(".repeat(MAX_STRING_EXPRESSION_DEPTH + 1),
            ")".repeat(MAX_STRING_EXPRESSION_DEPTH + 1)
        );
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed);
        assert!(loads.is_empty());
        assert!(
            notices
                .iter()
                .any(|notice| notice.code == "INDIRECT_REQUIRE")
        );
    }

    #[test]
    fn commonjs_main_guards_match_node_and_preserve_both_frozen_branches() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let entry_source = r#"
const load=require;
if(require.main===module){console.log('entry', require('./cli.cjs'));}
console.log('package', load('guarded'));
if(module!==load.main){throw new Error('entry identity differs');}
"#;
        let package_source = r#"
const load=require;
if(load.main===module){module.exports=load('./cli.cjs');}
else{module.exports=load('./library.cjs');}
"#;
        put(root.path(), "app.cjs", entry_source);
        put(root.path(), "cli.cjs", "module.exports='cli';");
        put(
            root.path(),
            "node_modules/guarded/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/guarded/index.cjs",
            package_source,
        );
        put(
            root.path(),
            "node_modules/guarded/cli.cjs",
            "throw new Error('package is not the entry');",
        );
        put(
            root.path(),
            "node_modules/guarded/library.cjs",
            "module.exports='library';",
        );
        let reference = std::process::Command::new("node")
            .arg(root.path().join("app.cjs"))
            .current_dir(root.path())
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .output()
            .expect("Node is required for the independent CommonJS entry oracle");
        assert!(reference.status.success(), "{reference:?}");
        assert!(reference.stderr.is_empty(), "{reference:?}");
        assert_eq!(reference.stdout, b"entry cli\npackage library\n");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(captured.report().fully_resolved, "{:?}", captured.report());
        assert!(!captured.report().execution_performed);
        assert_eq!(captured.report().modules.len(), 5);
        assert_eq!(captured.report().edges.len(), 4);
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        for path in [
            "app.cjs",
            "node_modules/guarded/index.cjs",
            "node_modules/guarded/library.cjs",
        ] {
            put(root.path(), path, "throw new Error('live source changed');");
        }
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Require)
            .unwrap();
        assert_eq!(entry.source(), entry_source);
        let package = registry
            .lookup(Some(entry.id()), "guarded", RequestStyle::Require)
            .unwrap();
        assert_eq!(package.source(), package_source);
        for (request, expected) in [
            ("./library.cjs", "module.exports='library';"),
            ("./cli.cjs", "throw new Error('package is not the entry');"),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(package.id()), request, RequestStyle::Require)
                    .unwrap()
                    .source(),
                expected
            );
        }
        for (from, request, style) in [
            (entry.id(), "./library.cjs", RequestStyle::Require),
            (package.id(), "./library.cjs", RequestStyle::Import),
            (package.id(), "./uncaptured.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(from), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn passive_function_methods_accept_exact_reads_and_proved_local_aliases() {
        // ECMA-262 20.2.3: these methods invoke/inspect existing functions;
        // selecting one is not a call to the Function constructor.
        for source in [
            "module.exports = Function.prototype.call;",
            "module.exports = Function.prototype.apply;",
            "module.exports = Function.prototype.bind;",
            "module.exports = (Function.prototype.bind || implementation);",
            "module.exports = Function.prototype.toString;",
            "module['exports'] = ((Function['prototype']['c' + 'all']));",
            "console.log(typeof Function.prototype.call);",
            "Function.prototype.call.call(function(a,b){return a+b}, null, 40, 2);",
            "Function.prototype.apply.call(function(a,b){return a+b}, null, [40,2]);",
            "Function.prototype.bind.call(function(a,b){return a+b}, null, 40)(2);",
            "Function.prototype.toString.call(function add(a,b){return a+b});",
            "const invoke = Function.prototype.call; invoke.call(fn, null, 42);",
            "const invoke = Function.prototype.call; const alias = invoke; module.exports = alias;",
            "'use strict'; var invoke = Function.prototype.call; var alias = invoke; module.exports = alias;",
            "interface Types { Function: Function; } const invoke = (Function.prototype.call as Callable); (invoke as Callable).call(fn, null);",
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                loads.is_empty(),
                "a method read creates no module request: {source}"
            );
            assert!(notices.is_empty(), "{source}: {notices:?}");
        }
    }

    #[test]
    fn passive_function_methods_refuse_codegen_mutation_shadowing_and_escape() {
        for source in [
            "Function('return 1')();",
            "new Function('return 1');",
            "module.exports = Function;",
            "module.exports = Function.prototype;",
            "const prototype = Function.prototype; prototype.call(fn);",
            "Function.prototype.constructor('return 1')();",
            "(Function.prototype.call).constructor('return 1')();",
            "Function.prototype.call['con' + 'structor']('return 1')();",
            "Function.prototype.call.bind(fn).constructor('return 1')();",
            "Function.prototype.call.bind(fn)().constructor('return 1')();",
            "(module.exports = Function.prototype.call).constructor('return 1')();",
            "module.exports = Function.prototype[method];",
            "module.exports = Function.prototype.call[method];",
            "Function.prototype.call = replacement;",
            "delete Function.prototype.call;",
            "Function.prototype.call++;",
            "([Function.prototype.call] = values);",
            "({value: Function.prototype.call} = record);",
            "for (Function.prototype.call of values) {}",
            "const Function = replacement; module.exports = Function.prototype.call;",
            "function nested(Function) { return typeof Function.prototype.call; }",
            "globalThis.Function = replacement; module.exports = Function.prototype.call;",
            "const invoke = Function.prototype.call; invoke = replacement;",
            "let invoke = Function.prototype.call; invoke++;",
            "const invoke = Function.prototype.call; ({invoke} = record);",
            "const invoke = Function.prototype.call; invoke.call = replacement;",
            "const invoke = Function.prototype.call; function nested(invoke) { invoke(); }",
            "const invoke = Function.prototype.call; invoke.constructor('return 1')();",
            "const invoke = Function.prototype.call; save(invoke);",
            "const invoke = Function.prototype.call; function escape() { return invoke; }",
            "const invoke = Function.prototype.call; module.exports = {invoke};",
            "const alias = invoke; const invoke = Function.prototype.call; module.exports = alias;",
            "early(); var invoke = Function.prototype.call; function early() { invoke.call(fn); }",
            r"const invoke = Function.prototype.call; const \u0069nvoke = replacement;",
            "module.exports = Function?.prototype.call;",
            "module.exports = Function.prototype?.call;",
            "Function.prototype.call?.(fn);",
            "save(Function.prototype.call);",
            "const selected = Function.prototype.bind || fallback; module.exports = selected;",
            "select(Function.prototype.bind || fallback);",
            "(module.exports = Function.prototype.bind || fallback)();",
            "module.exports = Function.prototype.bind || chooseFallback();",
            "module.exports = (Function.prototype.bind || fallback).prototype;",
        ] {
            let (_, notices, _) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_CODE_OR_LOADER"),
                "unproved Function use became admissible: {source}: {notices:?}",
            );
        }
    }

    #[test]
    fn passive_function_methods_preserve_actual_and_unbounded_module_requests() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "value.cjs", "module.exports = 42;");
        put(
            root.path(),
            "app.cjs",
            "Function.prototype.call.call(function() { return require('./value.cjs'); }, null);",
        );
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            captured.report().fully_resolved,
            "{:?}",
            captured.report().diagnostics
        );
        assert_eq!(paths(&captured), ["app.cjs", "value.cjs"]);
        assert_eq!(captured.report().edges.len(), 1);
        assert_eq!(captured.report().edges[0].kind, LoadKind::Require);
        assert_eq!(captured.report().edges[0].state, EdgeState::Resolved);

        for source in [
            "module.exports = Function.prototype.call; require(name);",
            "Function.prototype.call.call(function() { return import(name); }, null);",
            "Function.prototype.call.call(require, null, './value.cjs');",
            "Function.prototype.call.call(eval, null, 'require(name)');",
            "Function.prototype.call.call(Function, null, 'return require(name)');",
        ] {
            put(root.path(), "app.cjs", source);
            let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!captured.report().fully_resolved, "{source}");
            assert!(
                !captured.report().diagnostics.is_empty()
                    || captured
                        .report()
                        .edges
                        .iter()
                        .any(|edge| edge.state == EdgeState::NonLiteral),
                "method recognition must not hide an unproved loader: {source}",
            );
        }
    }

    #[test]
    fn passive_eval_inspections_accept_metadata_but_no_dynamic_code_or_alias() {
        for source in [
            "console.log(typeof (eval), void eval, eval === eval, null !== (eval));",
            "const arity = eval['length']; console.log(eval.name, arity, (eval).prototype);",
            "if (eval.length !== 1) throw Error('arity ' + eval.length);",
            "function probe() { return eval['name']; }",
        ] {
            let (requests, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert!(requests.is_empty(), "{source}");
        }

        for source in [
            "typeof eval('code');",
            "typeof (0, eval)('code');",
            "eval === eval('code');",
            "eval == 'code';",
            "const saved = eval;",
            "let eval = 2; typeof eval;",
            "function f(eval) { return typeof eval; }",
            "consume(eval);",
            "throw new Error('inert ' + eval);",
            "eval.name = 'code';",
            "delete eval.length;",
            "eval.prototype++;",
            "eval.prototype('code');",
            "eval.prototype.constructor('code');",
            "eval['call'](null, 'code');",
            "typeof eval[key];",
            "eval?.name === 'eval';",
            "typeof createRequire;",
        ] {
            let (_, notices, _) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(
                notices.iter().any(|d| d.code == "DYNAMIC_CODE_OR_LOADER"),
                "{source}: {notices:?}"
            );
        }
    }

    #[test]
    fn passive_function_inspections_admit_readonly_checks_and_reject_coercion_or_escape() {
        for source in [
            "console.log(typeof Function);",
            "console.log(typeof (Function));",
            "function f() {} console.log(f instanceof Function);",
            "console.log(typeof Function.prototype);",
            "function f() {} console.log(Object.getPrototypeOf(f) === Function.prototype);",
            "function f() {} console.log(Function.prototype !== Object.getPrototypeOf(f));",
            "const n = Function.length; console.log(n + (Function)['name']);",
            "function info() { return Function.name; } console.log(info());",
            "console.log(Function.prototype.isPrototypeOf(Number));",
            "compare((Function['prototype']['isPrototypeOf'])(Object), true);",
            "checks.same(Object.getPrototypeOf(Date), Function.prototype, 'Date');",
            "console.log(Object.is((Function['prototype']), Object.getPrototypeOf(Math.abs)));",
            "if (compare(Function.prototype, value) === true) { use(value); }",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                notices.is_empty(),
                "passive read-only Function inspection should be admitted: {source}: {notices:?}"
            );
        }

        for source in [
            "function f() {} console.log(Object.getPrototypeOf(f) == Function.prototype);",
            "function f() {} console.log(Object.getPrototypeOf(f) != Function.prototype);",
            "console.log(Function instanceof Object);",
            "const proto = Function.prototype; console.log(proto === Function.prototype);",
            "console.log(Function.prototype.constructor === Function);",
            "console.log(Function === Function);",
            "Function.name = 'F';",
            "Reflect.set(Function, 'length', 42);",
            "const copy = Function?.name;",
            "console.log(Function[method]);",
            "Function.length.constructor('return 42');",
            "const proto = identity(Function.prototype);",
            "identity(Function.prototype).constructor('return 42');",
            "identity(Function.prototype)();",
            "identity?.(Function.prototype);",
            "new Factory(Function.prototype);",
            "check(...Function.prototype);",
            "check([Function.prototype]);",
            "check((0, Function.prototype));",
            "compare(Function.prototype, Function);",
            "compare(Function.prototype, eval);",
            "compare(Function.prototype, globalThis.Function);",
            "check(Function.prototype.isPrototypeOf);",
            "check(Function.prototype.isPrototypeOf?.(Number));",
            "check(Function.prototype.isPrototypeOf.call(Object, Number));",
            "Function.prototype.isPrototypeOf(Number).constructor('return 42');",
            "function local(Function) { compare(Function.prototype, {}); }",
            "function shadowed(Function) { return typeof Function; }",
            "const Function = 1; console.log(typeof Function);",
        ] {
            let (_, notices, _) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_CODE_OR_LOADER"),
                "unsafe Function use must remain rejected: {source}: {notices:?}"
            );
        }
    }

    fn put_passive_function_package(root: &Path) {
        put(
            root,
            "node_modules/function-helpers/package.json",
            r#"{
            "name":"function-helpers",
            "exports":{"./call":"./call.cjs","./apply":"./apply.cjs",
                "./bind":"./bind.cjs","./toString":"./toString.cjs"}
        }"#,
        );
        // Same direct export shape as the real call-bind-apply-helpers package:
        // https://github.com/ljharb/call-bind-apply-helpers/blob/main/functionCall.js
        for method in ["call", "apply", "bind", "toString"] {
            put(
                root,
                &format!("node_modules/function-helpers/{method}.cjs"),
                &format!("'use strict';\nmodule.exports = Function.prototype.{method};\n"),
            );
        }
        put(
            root,
            "app.cjs",
            r#"
const call = require('function-helpers/call');
const apply = require('function-helpers/apply');
const bind = require('function-helpers/bind');
const inspect = require('function-helpers/toString');
function add(a, b) { return this.base + a + b; }
const receiver = {base: 10};
console.log(call.call(add, receiver, 20, 12),
    apply.call(add, receiver, [20, 12]),
    bind.call(add, receiver, 20)(12),
    inspect.call(add).startsWith('function add'));
"#,
        );
    }

    #[test]
    fn passive_function_methods_admit_real_package_export_shape_without_new_authority() {
        let root = tempfile::tempdir().unwrap();
        put_passive_function_package(root.path());
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            captured.report().fully_resolved,
            "{:?}",
            captured.report().diagnostics
        );
        assert_eq!(captured.report().modules.len(), 5);
        assert_eq!(captured.report().edges.len(), 4);
        assert!(
            captured.report().edges.iter().all(|edge| {
                edge.kind == LoadKind::Require && edge.state == EdgeState::Resolved
            })
        );
        assert!(!captured.report().runtime_completeness);
        assert!(!captured.report().execution_performed);
        assert!(!captured.report().release_certification);
        let pin = captured.report().input_hash.clone();
        assert!(registry::PinnedModuleRegistry::new(captured, &pin).is_ok());
    }

    #[test]
    fn passive_function_methods_package_observation_matches_live_node() {
        let root = tempfile::tempdir().unwrap();
        put_passive_function_package(root.path());
        let output = match std::process::Command::new("node")
            .arg("app.cjs")
            .current_dir(root.path())
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .output()
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("live Node observation not run: node is not installed");
                return;
            }
            Err(error) => panic!("failed to execute live Node observation: {error}"),
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"42 42 42 true\n");
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn terminal_function_polyfill_exports_keep_fallback_dependencies_and_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "'use strict'; var fallback=require('./implementation.cjs'); module.exports=Function.prototype.bind || fallback;",
        );
        put(
            root.path(),
            "implementation.cjs",
            "module.exports = function fallback() {};",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(graph.report().modules.len(), 2);
        assert_eq!(
            graph.report().edges[0].specifier.as_deref(),
            Some("./implementation.cjs")
        );
        put(
            root.path(),
            "implementation.cjs",
            "module.exports = require(chosenAtRuntime);",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert!(
            graph
                .report()
                .edges
                .iter()
                .any(|edge| edge.state == EdgeState::NonLiteral)
        );
    }

    #[test]
    fn passive_function_methods_bound_reference_proof_work() {
        let source = format!(
            "Function.prototype.call{}(fn);",
            ".call".repeat(MAX_STRING_EXPRESSION_DEPTH + 1)
        );
        let (_, notices, _) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(
            notices
                .iter()
                .any(|notice| notice.code == "DYNAMIC_CODE_OR_LOADER")
        );
        let mut budget = Budget {
            ast_nodes: MAX_AST_NODES - 1,
            ..Budget::default()
        };
        assert_eq!(
            scan(
                &mut Parser::new(),
                b"module.exports = Function.prototype.call;",
                SourceLanguage::JavaScript,
                &mut budget
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
        assert_eq!(budget.ast_nodes, MAX_AST_NODES + 1);
    }

    #[test]
    fn loader_typeof_probes_do_not_hide_bindings_mutation_or_loader_escape() {
        for source in [
            "typeof (require = replacement);",
            "typeof (other, require);",
            "typeof (condition ? require : other);",
            "typeof (() => require);",
            "typeof save(require);",
            "typeof require.call(null, './hidden.cjs');",
            "typeof (module.require = replacement);",
            "typeof (0, module.require);",
            "typeof save(module.require);",
            "function guarded(require) { return typeof require; }",
            "const require = replacement; typeof require;",
            "function require() {} typeof require;",
            "try {} catch (require) { typeof require; }",
            "let load; load = require as Loader; typeof require; load('./hidden.cjs');",
            "const load = typeof require === 'function' ? require : fallback;",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "INDIRECT_REQUIRE"),
                "a type probe cannot establish loader identity for {source}: {notices:?}"
            );
        }
    }

    #[test]
    fn local_require_callbacks_keep_external_edges_sites_and_capsule_bytes() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"
            const first = require('./one.cjs');
            const a = read(() => ({ value: 7 }));
            function read(require) { return require('./unreachable.cjs').value; }
            function run(require) { return (require)('other', true); }
            const b = run(name => 'local');
            const c = read((name) => ({ 'value': 'other', extra: false }));
            const last = require('./two.cjs');
        "#;
        put(root.path(), "app.cjs", source);
        put(root.path(), "one.cjs", "module.exports = 1;");
        put(root.path(), "two.cjs", "module.exports = 2;");
        put(
            root.path(),
            "unreachable.cjs",
            "throw new Error('not a dependency');",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let report = graph.report();
        assert!(report.fully_resolved, "{:?}", report.diagnostics);
        assert_eq!(paths(&graph), ["app.cjs", "one.cjs", "two.cjs"]);
        assert!(
            !report
                .probes
                .iter()
                .any(|probe| probe.path == "unreachable.cjs")
        );
        assert_eq!(report.edges.len(), 2);
        for (edge, path) in report.edges.iter().zip(["./one.cjs", "./two.cjs"]) {
            assert_eq!(edge.specifier.as_deref(), Some(path));
            assert_eq!(
                edge.site.start_byte,
                source.find(&format!("require('{path}')")).unwrap()
            );
            assert_eq!(edge.kind, LoadKind::Require);
            assert_eq!(edge.state, EdgeState::Resolved);
        }
        let encoded = capsule::encode(&graph).unwrap();
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replay.report(), report);
        assert_eq!(
            replay.source_bytes(&report.resolved_entrypoint),
            Some(source.as_bytes())
        );
    }

    #[test]
    fn local_require_callback_proof_rejects_escape_rebinding_and_active_code() {
        let declaration = "function read(require){return require('./inner.cjs').value;}";
        for extra in [
            "read(require);",
            "read(x => ({ value: x }));",
            "read((name = other()) => ({value: 1}));",
            "read(() => ({get value(){return 1;}}));",
            "read(() => ({other: 1}));",
            "read(() => ({__proto__: null, value: 1}));",
            "read(() => ({value: 1, ...other}));",
            "read(() => ({[key]: 1}));",
            "read(() => ({value: 1}), 2);",
            "read.call(null, loader);",
            "read = other;",
            "consume(read);",
            "const table = { read };",
            "module.exports = read;",
            "export { read };",
            "function nested(read) { return read; }",
            "function read(other) {}",
            "consume(r\\u0065ad);",
            "with (scope) { read(other); }",
            "eval('read(require)');",
            "consume(arguments);",
        ] {
            let source = format!("{declaration} read(() => ({{value:42}})); {extra}");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{extra}: {notices:?}");
            assert!(
                notices.iter().any(|n| n.code == "INDIRECT_REQUIRE"),
                "{extra}: {notices:?}"
            );
        }
        for source in [
            "function read(require){return require('./a');}",
            "function read(require){return require.resolve('./a');} read(() => 1);",
            "function read(require){require=load;return require('a');} read(() => 1);",
            "function read(require){return require(x());} read(() => 1);",
            "function read(require){return require(...items);} read(() => 1);",
            "function read(require){return require;} read(() => 1);",
        ] {
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}");
            assert!(
                notices.iter().any(|n| n.code == "INDIRECT_REQUIRE"),
                "{source}: {notices:?}"
            );
        }
    }

    #[test]
    fn local_require_callbacks_keep_real_stream_routes_and_scan_limits() {
        let source = b"const a=require('stream'); const b=require('node:stream'); function local(require){return require('stream').marker;} local(()=>({marker:'local'}));";
        let mut budget = Budget::default();
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source,
            SourceLanguage::JavaScript,
            &mut budget,
        )
        .unwrap();
        assert!(analyzed && notices.is_empty(), "{notices:?}");
        assert_eq!(loads.len(), 2);
        assert_eq!(loads[0].specifier.as_deref(), Some("stream"));
        assert_eq!(loads[1].specifier.as_deref(), Some("node:stream"));
        for mut short in [
            Budget {
                sites: MAX_SITES - 2,
                ..Budget::default()
            },
            Budget {
                ast_nodes: MAX_AST_NODES - budget.ast_nodes + 1,
                ..Budget::default()
            },
        ] {
            let error = scan(
                &mut Parser::new(),
                source,
                SourceLanguage::JavaScript,
                &mut short,
            )
            .err()
            .expect("bounded callback proof");
            assert_eq!(error.code, "ERR_MODULE_GRAPH_LIMIT");
        }
    }

    #[test]
    fn loader_typeof_probes_preserve_guarded_literal_and_computed_requests() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
if (typeof require === 'function') { require('./live.cjs'); }
if (typeof require === 'undefined') { require('./other.cjs'); }
const loadedType = typeof require('./live.cjs');
if (typeof module.require === 'function') { module.require('./other.cjs'); }
"#,
        );
        put(root.path(), "live.cjs", "module.exports = 1;");
        put(root.path(), "other.cjs", "module.exports = 2;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            graph.report().fully_resolved,
            "{:?}",
            graph.report().diagnostics
        );
        assert_eq!(graph.report().edges.len(), 4);
        assert!(
            graph
                .report()
                .edges
                .iter()
                .all(|edge| edge.kind == LoadKind::Require && edge.state == EdgeState::Resolved)
        );
        assert_eq!(paths(&graph), ["app.cjs", "live.cjs", "other.cjs"]);

        // A guard is not branch evaluation or permission to infer a name.
        put(
            root.path(),
            "app.cjs",
            "if (typeof require === 'function') require(name);",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert_eq!(graph.report().edges.len(), 1);
        assert_eq!(graph.report().edges[0].state, EdgeState::NonLiteral);
        put(
            root.path(),
            "app.cjs",
            "if (typeof require === 'undefined') require('./absent.cjs');",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert_eq!(graph.report().edges[0].state, EdgeState::Unresolved);
    }

    // A UMD-style npm wrapper tests the host loader before using a literal
    // dependency. The wrapper itself is ordinary guest code, never rewritten
    // or evaluated by source capture.
    const UMD_PACKAGE: &str = r#"
(function(factory) {
  if (typeof module === 'object' && typeof module.exports === 'object'
      && typeof (require) === 'function') {
    module.exports = factory(require('./value.cjs'));
  } else {
    throw new Error('CommonJS loader is unavailable');
  }
})(function(value) { return { answer: value + 2 }; });
"#;

    fn put_umd_package(root: &Path) {
        put(
            root,
            "app.cjs",
            "console.log('umd', require('guarded-package').answer);",
        );
        put(
            root,
            "node_modules/guarded-package/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(root, "node_modules/guarded-package/index.cjs", UMD_PACKAGE);
        put(
            root,
            "node_modules/guarded-package/value.cjs",
            "module.exports = 40;",
        );
    }

    #[test]
    fn umd_loader_probes_preserve_exact_pinned_sources_and_capsule_routes() {
        use super::registry::{PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        put_umd_package(root.path());
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(
            graph.report().fully_resolved,
            "{:?}",
            graph.report().diagnostics
        );
        assert!(!graph.report().execution_performed);
        assert_eq!(graph.report().edges.len(), 2);
        assert_eq!(graph.report().modules.len(), 3);
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/guarded-package/value.cjs",
            "module.exports = -1;",
        );
        let restored = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(restored.report(), graph.report());
        let registry = PinnedModuleRegistry::new(restored, &pin).unwrap();
        let package = registry
            .lookup(
                Some(registry.entrypoint()),
                "guarded-package",
                RequestStyle::Require,
            )
            .unwrap();
        assert_eq!(package.source(), UMD_PACKAGE);
        let value = registry
            .lookup(Some(package.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(value.source(), "module.exports = 40;");
        assert_eq!(
            registry
                .lookup(
                    Some(package.id()),
                    "./not-captured.cjs",
                    RequestStyle::Require
                )
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ROUTE"
        );
    }

    #[cfg(feature = "engine")]
    #[test]
    fn umd_loader_probes_execute_frozen_npm_packages_in_both_native_lanes() {
        use super::engine_resolver::CapturedEngineResolver;
        use frankenengine_engine::ast::ParseGoal;
        use frankenengine_engine::baseline_interpreter::LaneChoice;
        use frankenengine_engine::capability::RuntimeCapability;
        use frankenengine_engine::execution_orchestrator::{
            ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
        };
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, ModuleResolver, ResolutionContext,
        };
        use frankenengine_engine::runtime_config::RuntimeConfig;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        put_umd_package(root.path());
        let reference = std::process::Command::new("node")
            .arg("app.cjs")
            .current_dir(root.path())
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .output()
            .expect("Node is required as the native UMD package test's reference runtime");
        assert!(
            reference.status.success(),
            "{}",
            String::from_utf8_lossy(&reference.stderr)
        );
        assert_eq!(reference.stdout, b"umd 42\n");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let capsule = super::capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/guarded-package/index.cjs",
            "throw new Error('live package source must not be opened');",
        );
        put(
            root.path(),
            "node_modules/guarded-package/value.cjs",
            "module.exports = -1;",
        );

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let restored = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
            let resolver = Arc::new(CapturedEngineResolver::new(restored, &pin).ok().unwrap());
            let policy = Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
            ])));
            let context = ResolutionContext::new("umd-trace", "umd-decision", "umd-policy");
            let entry = resolver
                .resolve(&resolver.entry_request(), &context, policy.as_ref())
                .unwrap();
            let installed = resolver.execution_resolver(root.path(), policy).unwrap();
            let mut engine = ExecutionOrchestrator::try_new_lab_with_runtime_config(
                OrchestratorConfig {
                    force_lane: Some(lane),
                    parse_goal: ParseGoal::Script,
                    commonjs_entry: true,
                    ..OrchestratorConfig::default()
                },
                RuntimeConfig::default(),
            )
            .unwrap();
            let package = ExtensionPackage {
                extension_id: "captured-umd-package".into(),
                source: "throw new Error('uncaptured source must not execute');".into(),
                source_file: Some(root.path().join("app.cjs").display().to_string()),
                module_root: None,
                capabilities: vec!["module_load".into(), "builtin".into()],
                version: "1.0.0".into(),
                metadata: BTreeMap::new(),
            };
            let result = engine
                .execute_resolved_entry_with_resolver(&package, &entry, installed)
                .expect("a loader type probe must not prevent a frozen UMD package from executing");
            let output = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(output.as_bytes(), reference.stdout, "{lane:?}");
        }
    }

    #[test]
    fn runtime_modules_and_missing_files_remain_distinct_while_other_edges_continue() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import 'node:fs'; import './absent.mjs'; import './ok.mjs';",
        );
        put(root.path(), "ok.mjs", "");
        let g = graph(root.path());
        assert_eq!(
            g.report.edges.iter().map(|e| e.state).collect::<Vec<_>>(),
            [
                EdgeState::RuntimeRequired,
                EdgeState::Unresolved,
                EdgeState::Resolved
            ]
        );
        assert_eq!(paths(&g), ["app.mjs", "ok.mjs"]);
        assert!(!g.report.fully_resolved);
    }

    #[test]
    fn syntax_errors_and_unsupported_formats_preserve_source_without_claiming_analysis() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './broken.mjs'; import './addon.node';",
        );
        put(root.path(), "broken.mjs", "export const = ;");
        put(root.path(), "addon.node", "not executable");
        let g = graph(root.path());
        assert_eq!(g.report.diagnostics.len(), 2);
        assert_eq!(g.report.modules.iter().filter(|n| n.analyzed).count(), 1);
        assert!(!g.report.fully_resolved);
    }

    #[test]
    fn json_modules_are_data_not_javascript_dependency_text() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './data.json';");
        put(root.path(), "data.json", r#"{"text":"require('missing')"}"#);
        let g = graph(root.path());
        assert!(g.report.fully_resolved);
        assert_eq!(g.report.edges.len(), 1);
    }

    #[test]
    fn one_capture_keeps_cached_source_and_negative_probes_across_all_edges() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './cached.mjs'; import './missing.mjs';",
        );
        put(root.path(), "cached.mjs", "export const captured=1;");
        let mut resolver = Resolver::new(root.path(), &[], SymlinkPolicy::Reject).unwrap();
        resolver.locate("cached.mjs").unwrap();
        resolver.locate("missing.mjs").unwrap();
        put(root.path(), "cached.mjs", "import './never-captured.mjs';");
        put(root.path(), "missing.mjs", "export const late=1;");
        let g = build(resolver, "app.mjs", GraphOptions::default()).unwrap();
        let id = ModuleId {
            path: "cached.mjs".into(),
            url_suffix: String::new(),
        };
        assert_eq!(g.source_bytes(&id).unwrap(), b"export const captured=1;");
        assert_eq!(g.report.edges[1].state, EdgeState::Unresolved);
        assert_eq!(g.report.edges.len(), 2);
    }

    #[test]
    fn graph_hash_is_relocatable_and_binds_transitive_bytes_and_query_suffixes() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for root in [a.path(), b.path()] {
            put(
                root,
                "app.mjs",
                "import './lib.mjs?one'; import './lib.mjs?two';",
            );
            put(root, "lib.mjs", "export default 1;");
        }
        let first = graph(a.path());
        assert_eq!(first.report.input_hash, graph(b.path()).report.input_hash);
        assert_eq!(first.report.modules.len(), 3);
        put(b.path(), "lib.mjs", "export default 2;");
        assert_ne!(first.report.input_hash, graph(b.path()).report.input_hash);
    }

    #[test]
    fn equivalent_esm_url_spellings_share_registry_identity_across_capsule_replay() {
        let root = tempfile::tempdir().unwrap();
        let raw = "./state.mjs?mode=a b#café";
        let serialized = "./state.mjs?mode=a%20b#caf%C3%A9";
        let different = "./state.mjs?mode=a%20b#caf%c3%a9";
        put(
            root.path(),
            "app.mjs",
            &format!("import {raw:?}; import {serialized:?}; import {different:?};"),
        );
        put(root.path(), "state.mjs", "export const state = {};");
        let captured = graph(root.path());
        assert!(captured.report().fully_resolved);
        assert_eq!(captured.report().modules.len(), 3);
        assert_eq!(captured.report().edges.len(), 3);
        assert_eq!(
            captured.report().edges[0].target,
            captured.report().edges[1].target
        );
        assert_ne!(
            captured.report().edges[0].target,
            captured.report().edges[2].target
        );
        assert_eq!(
            captured.report().edges[0]
                .target
                .as_ref()
                .unwrap()
                .url_suffix,
            "?mode=a%20b#caf%C3%A9"
        );
        let pin = captured.report().input_hash.clone();
        let capsule = capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "state.mjs",
            "throw new Error('source changed');",
        );
        let replayed = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(captured.report(), replayed.report());
        let registry = registry::PinnedModuleRegistry::new(replayed, &pin).unwrap();
        let first = registry
            .lookup(
                Some(registry.entrypoint()),
                raw,
                registry::RequestStyle::Import,
            )
            .unwrap();
        let alias = registry
            .lookup(
                Some(registry.entrypoint()),
                serialized,
                registry::RequestStyle::Import,
            )
            .unwrap();
        let distinct = registry
            .lookup(
                Some(registry.entrypoint()),
                different,
                registry::RequestStyle::Import,
            )
            .unwrap();
        assert_eq!(first.id(), alias.id());
        assert_ne!(first.id(), distinct.id());
        assert_eq!(first.source(), "export const state = {};");
        assert_eq!(registry.summary().modules, 3);
        assert_eq!(registry.summary().routes, 3);
    }

    #[test]
    fn contained_workspace_importer_uses_physical_dependency_context() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import 'workspace';");
        put(
            root.path(),
            "packages/workspace/package.json",
            r#"{"main":"main.cjs"}"#,
        );
        put(
            root.path(),
            "packages/workspace/main.cjs",
            "require('dep');",
        );
        put(
            root.path(),
            "packages/workspace/node_modules/dep/index.js",
            "",
        );
        std::fs::create_dir_all(root.path().join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            "../packages/workspace",
            root.path().join("node_modules/workspace"),
        )
        .unwrap();
        assert!(capture(root.path(), "app.mjs", GraphOptions::default()).is_err());
        let g = capture(
            root.path(),
            "app.mjs",
            GraphOptions {
                symlink_policy: SymlinkPolicy::Contained,
                conditions: None,
                ..GraphOptions::default()
            },
        )
        .unwrap();
        assert!(g.report.fully_resolved);
        assert!(paths(&g).contains(&"packages/workspace/node_modules/dep/index.js"));
    }

    #[test]
    fn safety_failures_do_not_return_partial_graphs() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import '../outside.mjs';");
        let e = capture(root.path(), "app.mjs", GraphOptions::default())
            .err()
            .unwrap();
        assert_eq!(e.code, "ERR_MODULE_OUTSIDE_PROJECT");
    }

    #[test]
    fn source_and_site_bounds_refuse_truncated_success() {
        let root = tempfile::tempdir().unwrap();
        let imports = (0..MAX_MODULES)
            .map(|i| format!("import './m{i}.mjs';"))
            .collect::<String>();
        put(root.path(), "app.mjs", &imports);
        for i in 0..MAX_MODULES {
            put(root.path(), &format!("m{i}.mjs"), "");
        }
        assert_eq!(
            capture(root.path(), "app.mjs", GraphOptions::default())
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
        put(
            root.path(),
            "app.mjs",
            &"import './m0.mjs';".repeat(MAX_SITES + 1),
        );
        assert_eq!(
            capture(root.path(), "app.mjs", GraphOptions::default())
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn escaped_js_literals_preserve_utf16_and_refuse_computed_or_legacy_octal() {
        assert_eq!(
            decode_literal(r#"'./\x61\u0062\u{63}.mjs'"#).as_deref(),
            Some("./abc.mjs")
        );
        assert_eq!(
            decode_literal(r#"'./\uD83D\uDE00.mjs'"#).as_deref(),
            Some("./😀.mjs")
        );
        assert!(decode_literal(r#"'./\uD800.mjs'"#).is_none());
        assert!(decode_literal(r#"'./\141.mjs'"#).is_none());
    }

    #[test]
    fn graph_report_does_not_serialize_source_and_snapshot_survives_later_mutation() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "const private_source_marker='secret';",
        );
        let g = graph(root.path());
        put(root.path(), "app.mjs", "changed after capture");
        assert!(
            std::str::from_utf8(g.source_bytes(&g.report.resolved_entrypoint).unwrap())
                .unwrap()
                .contains("private_source_marker")
        );
        assert!(
            !serde_json::to_string(g.report())
                .unwrap()
                .contains("private_source_marker")
        );
        assert!(g.report.fully_resolved);
    }

    fn typed_graph(root: &Path, entry: &str) -> CapturedModuleGraph {
        capture(root, entry, GraphOptions::default()).unwrap()
    }

    #[test]
    fn typescript_mts_cts_and_javascript_switch_grammars_per_captured_module() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import './a.mts'; import './b.cts'; import './plain.mjs'; const n: number = 1;",
        );
        put(root.path(), "a.mts", "export const n: number = 2;");
        put(
            root.path(),
            "b.cts",
            "const n: number = require('./data.json'); module.exports=n;",
        );
        put(root.path(), "plain.mjs", "export const n = 3;");
        put(root.path(), "data.json", "1");
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.modules.len(), 5);
        assert_eq!(
            g.report
                .modules
                .iter()
                .filter(|m| m.source_language == SourceLanguage::TypeScript)
                .count(),
            3
        );
        assert!(!g.report.type_resolution_performed);
    }

    #[test]
    fn whole_type_declarations_never_probe_erased_paths_or_runtime_modules() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import type {T} from '../outside'; export type {U} from './absent.d.ts'; type S = import('node:fs').Stats;",
        );
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges.len(), 3);
        assert!(g.report.edges.iter().all(|e| e.state == EdgeState::TypeOnly
            && e.conditions.is_empty()
            && e.target.is_none()
            && !e.deferred_or_conditional));
        assert!(
            g.report
                .probes
                .iter()
                .all(|p| !p.path.contains("absent") && !p.path.contains("outside"))
        );
        assert_eq!(paths(&g), ["app.ts"]);
    }

    #[test]
    fn inline_type_specifiers_preserve_empty_runtime_imports_and_reexports() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import {type T} from './side.mts'; export {type T} from './side.mts'; import type from './side.mts';",
        );
        put(
            root.path(),
            "side.mts",
            "export type T = string; export default 1;",
        );
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges.len(), 3);
        assert!(
            g.report
                .edges
                .iter()
                .all(|e| e.state == EdgeState::Resolved)
        );
        assert_eq!(paths(&g), ["app.ts", "side.mts"]);
    }

    #[test]
    fn nested_import_types_are_erased_without_erasing_adjacent_runtime_expressions() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            r#"
type T = typeof import('type-a');
interface Shape { value: import('type-b').Value; }
let p: Promise<typeof import('type-c')> = import('./live.mts');
const v = p as Promise<typeof import('type-d')>;
const ok = v satisfies Promise<typeof import('type-e')>;
type Factory = typeof require;
interface Names { eval: Function; }
"#,
        );
        put(root.path(), "live.mts", "export const value: number = 1;");
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::TypeOnly)
                .count(),
            5
        );
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::Resolved)
                .count(),
            1
        );
        assert_eq!(paths(&g), ["app.ts", "live.mts"]);
    }

    #[test]
    fn ambient_module_imports_have_no_runtime_lookup_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "declare module 'virtual' { import X from '../outside'; export {X}; } declare namespace N { type T = import('types').T; } const live: number = 1;",
        );
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges.len(), 2);
        assert!(
            g.report
                .edges
                .iter()
                .all(|e| e.state == EdgeState::TypeOnly)
        );
    }

    #[test]
    fn import_equals_uses_require_conditions_and_reports_transform_boundary() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cts",
            "import dep = require('dual'); export = dep;",
        );
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./wrong.mjs","require":"./right.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/right.cjs",
            "module.exports=1;",
        );
        let g = typed_graph(root.path(), "app.cts");
        assert!(!g.report.fully_resolved);
        assert_eq!(g.report.edges.len(), 1, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges[0].kind, LoadKind::Require);
        assert_eq!(
            g.report.edges[0].target.as_ref().unwrap().path,
            "node_modules/dual/right.cjs"
        );
        assert!(
            g.report
                .diagnostics
                .iter()
                .all(|d| d.code == "TYPESCRIPT_TRANSFORM_REQUIRED")
        );
    }

    #[test]
    fn type_only_import_equals_does_not_request_transform_or_require_a_package() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cts",
            "import type Shape = require('absent'); const x: number = 1;",
        );
        let g = typed_graph(root.path(), "app.cts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges.len(), 1);
        assert_eq!(g.report.edges[0].state, EdgeState::TypeOnly);
    }

    #[test]
    fn tsx_retains_explicit_edges_but_does_not_invent_implicit_jsx_dependencies() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.tsx",
            "import type {Props} from 'types'; import {X} from './component.ts'; export const view = <X>{import('./deferred.ts')}</X>;",
        );
        put(root.path(), "component.ts", "export const X: any = null;");
        put(root.path(), "deferred.ts", "export default 1;");
        let g = typed_graph(root.path(), "app.tsx");
        assert!(!g.report.fully_resolved);
        assert_eq!(paths(&g), ["app.tsx", "component.ts", "deferred.ts"]);
        assert!(
            g.report
                .diagnostics
                .iter()
                .any(|d| d.code == "UNSUPPORTED_JAVASCRIPT_SURFACE")
        );
        assert!(
            !g.report
                .probes
                .iter()
                .any(|p| p.path.contains("jsx-runtime"))
        );
    }

    #[test]
    fn enum_initializers_capture_runtime_dependencies() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "enum E { A = require('./value.cjs') }",
            "export enum E { A = require('./value.cjs') }",
            "const enum E { A = require('./value.cjs') }",
            "function value() { enum E { A = require('./value.cjs') } return E.A; }",
        ] {
            put(root.path(), "app.ts", source);
            put(root.path(), "value.cjs", "module.exports=1;");
            let g = typed_graph(root.path(), "app.ts");
            assert!(
                g.report.fully_resolved,
                "{source}: {:?}",
                g.report.diagnostics
            );
            assert_eq!(paths(&g), ["app.ts", "value.cjs"], "{source}");
            assert_eq!(g.report.edges.len(), 1, "{source}");
            assert_eq!(g.report.edges[0].kind, LoadKind::Require);
            assert_eq!(g.report.edges[0].state, EdgeState::Resolved);
            assert_eq!(g.report.edges[0].specifier.as_deref(), Some("./value.cjs"));
            assert!(g.report.edges[0].deferred_or_conditional);
            assert!(!g.report.runtime_completeness);
            assert!(!g.report.execution_performed);
            let pin = g.report.input_hash.clone();
            assert_eq!(
                registry::PinnedModuleRegistry::new(g, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_FORMAT",
                "capture must not enable a transform-free TypeScript registry"
            );
        }
    }

    #[test]
    fn enum_normalization_helper_captures_keep_routes_but_block_admission() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "value.cjs", "module.exports=1;");
        for source in [
            "const __value=1;\nenum E { A=__value, Loaded=require('./value.cjs') }",
            "const __enum=1;\nenum E { A=__enum, Loaded=require('./value.cjs') }",
            "const __enum_next=1;\nenum E { A=__enum_next, Loaded=require('./value.cjs') }",
            "enum E { __enum=1, Loaded=require('./value.cjs') }",
            "enum E { __enum_next=1, Loaded=require('./value.cjs') }",
            "enum E { __value=1, A=__value, Loaded=require('./value.cjs') }",
            r"const __value=1;
enum E { A=\u005f_value, Loaded=require('./value.cjs') }",
            r"const __enum=1;
enum E { A=__enu\u006d, Loaded=require('./value.cjs') }",
            r"const __enum_next=1;
enum E { A=\u{5f}_enum_next, Loaded=require('./value.cjs') }",
        ] {
            put(root.path(), "app.ts", source);
            let g = typed_graph(root.path(), "app.ts");
            assert!(!g.report.fully_resolved, "{source}");
            assert_eq!(paths(&g), ["app.ts", "value.cjs"], "{source}");
            assert_eq!(g.report.edges.len(), 1, "{source}");
            assert_eq!(g.report.edges[0].state, EdgeState::Resolved);
            assert!(
                g.report.diagnostics.iter().any(|d| {
                    d.code == "TYPESCRIPT_TRANSFORM_REQUIRED"
                        && d.message.contains("normalization helper")
                }),
                "{source}: {:?}",
                g.report.diagnostics
            );
        }
    }

    #[test]
    fn enum_member_names_need_the_engines_exact_binding_contract() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "value.cjs", "module.exports=1;");
        for source in [
            "enum E { 'A'=1, B=A+1, Loaded=require('./value.cjs') }",
            "enum E { \"A\"=1, B=A+1, Loaded=require('./value.cjs') }",
            r"enum E { \u0041=1, B=A+1, Loaded=require('./value.cjs') }",
            r"enum E { \u{41}=1, B=A+1, Loaded=require('./value.cjs') }",
            "enum E { Å=1, B=Å+1, Loaded=require('./value.cjs') }",
        ] {
            put(root.path(), "app.ts", source);
            let g = typed_graph(root.path(), "app.ts");
            assert!(!g.report.fully_resolved, "{source}");
            assert_eq!(paths(&g), ["app.ts", "value.cjs"], "{source}");
            assert_eq!(g.report.edges.len(), 1, "{source}");
            assert_eq!(g.report.edges[0].state, EdgeState::Resolved);
            assert!(
                g.report.diagnostics.iter().any(|d| {
                    d.code == "TYPESCRIPT_TRANSFORM_REQUIRED"
                        && d.message.contains("decoded engine member bindings")
                }),
                "{source}: {:?}",
                g.report.diagnostics
            );
        }
    }

    #[test]
    fn enum_hygiene_guard_ignores_properties_strings_outer_bindings_and_erased_types() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "value.cjs", "module.exports=1;");
        for source in [
            "const __enum=1, __enum_next=2, __value=3;\nenum E { A=require('./value.cjs') }",
            "enum E { A=({__value:1}).__value, B='__enum', C='__enum_next', Loaded=require('./value.cjs') }",
            "enum E { /* __enum __enum_next __value */ A=require('./value.cjs') }",
            "declare enum __enum { __value=1 }\nenum E { A=require('./value.cjs') }",
            "enum E { A=1 as import('type-only').__value, Loaded=require('./value.cjs') }",
            "enum E { A=require('./value.cjs') }\nconst __value=1;",
        ] {
            put(root.path(), "app.ts", source);
            let g = typed_graph(root.path(), "app.ts");
            assert!(
                g.report.fully_resolved,
                "{source}: {:?}",
                g.report.diagnostics
            );
            assert_eq!(paths(&g), ["app.ts", "value.cjs"], "{source}");
            assert_eq!(
                g.report
                    .edges
                    .iter()
                    .filter(|e| e.state == EdgeState::Resolved)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn enum_type_references_are_erased_but_runtime_choices_are_captured() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            r#"
enum Values {
    Selected = require(flag ? './left.cjs' : './right.cjs'),
    Typed = 1 as import('../outside').Count,
}
declare namespace Ambient { const value: typeof import('ambient-only'); }
"#,
        );
        put(root.path(), "left.cjs", "module.exports=1;");
        put(root.path(), "right.cjs", "module.exports=2;");
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(paths(&g), ["app.ts", "left.cjs", "right.cjs"]);
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::TypeOnly)
                .count(),
            2
        );
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::Resolved)
                .count(),
            2
        );
        assert!(
            g.report
                .probes
                .iter()
                .all(|p| { !p.path.contains("outside") && !p.path.contains("ambient-only") })
        );
    }

    #[test]
    fn enums_do_not_hide_unbounded_loads_or_dynamic_code() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "enum E { A = require(request) }",
            "enum E { A = import(request) }",
            "enum E { A = eval('require(request)') }",
            "enum E { A = ((load) => load('./hidden.cjs'))(require) }",
            "enum E { A = require('./missing.cjs') }",
        ] {
            put(root.path(), "app.ts", source);
            let g = typed_graph(root.path(), "app.ts");
            assert!(!g.report.fully_resolved, "{source}");
            assert!(
                !g.report.diagnostics.is_empty()
                    || g.report
                        .edges
                        .iter()
                        .any(|e| matches!(e.state, EdgeState::NonLiteral | EdgeState::Unresolved)),
                "unsupported runtime surface lost its evidence: {source}"
            );
        }
    }

    #[test]
    fn unconfigured_typescript_transforms_keep_real_loads_and_block_admission() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "namespace N { export const x = require('./value.cjs'); }",
            "class C { constructor(public value = require('./value.cjs')) {} }",
            "namespace N { export class C { constructor(public value = require('./value.cjs')) {} } }",
            "module N { export const x = require('./value.cjs'); }",
        ] {
            put(root.path(), "app.ts", source);
            put(root.path(), "value.cjs", "module.exports=1;");
            let g = typed_graph(root.path(), "app.ts");
            assert!(!g.report.fully_resolved, "{source}");
            assert!(
                paths(&g).contains(&"value.cjs"),
                "{source}: {:?}",
                g.report.diagnostics
            );
            assert!(
                g.report
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "TYPESCRIPT_TRANSFORM_REQUIRED")
            );
        }
    }

    #[test]
    fn declaration_files_are_not_accepted_as_runtime_implementations() {
        let root = tempfile::tempdir().unwrap();
        for path in ["types.d.ts", "types.d.mts", "types.d.cts"] {
            put(root.path(), path, "export interface T { value: string }");
            let g = typed_graph(root.path(), path);
            assert!(!g.report.fully_resolved);
            assert_eq!(
                g.report.modules[0].source_language,
                SourceLanguage::Declaration
            );
            assert!(!g.report.modules[0].analyzed);
            assert_eq!(g.report.diagnostics[0].code, "DECLARATION_FILE_NOT_RUNTIME");
        }
    }

    #[test]
    fn typescript_does_not_enable_tsconfig_aliases_or_js_to_ts_substitution() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import './helper.js'; import './helper'; import '@app/helper';",
        );
        put(root.path(), "helper.ts", "export default 1;");
        put(
            root.path(),
            "tsconfig.json",
            r#"{"compilerOptions":{"paths":{"@app/*":["./*"]}}}"#,
        );
        let g = typed_graph(root.path(), "app.ts");
        assert!(!g.report.fully_resolved);
        assert_eq!(g.report.edges.len(), 3);
        assert!(
            g.report
                .edges
                .iter()
                .all(|e| e.state == EdgeState::Unresolved)
        );
        assert_eq!(paths(&g), ["app.ts"]);
        assert!(!g.report.probes.iter().any(|p| p.path == "tsconfig.json"));
    }

    #[test]
    fn erased_references_consume_the_same_global_site_budget() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            &"import type {T} from 'types';".repeat(MAX_SITES + 1),
        );
        assert_eq!(
            capture(root.path(), "app.ts", GraphOptions::default())
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn typescript_syntax_does_not_relax_the_javascript_grammar() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './typed.ts'; import './not-typed.js';",
        );
        put(root.path(), "typed.ts", "export const n: number = 1;");
        put(root.path(), "not-typed.js", "export const n: number = 1;");
        let g = graph(root.path());
        assert!(!g.report.fully_resolved);
        assert_eq!(g.report.diagnostics.len(), 1);
        assert_eq!(g.report.diagnostics[0].code, "JAVASCRIPT_PARSE_ERROR");
        assert_eq!(g.report.diagnostics[0].module.path, "not-typed.js");
    }

    #[test]
    fn type_references_bind_source_spelling_not_unread_type_dependency_contents() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "import type {T} from './types.d.ts'; const private_value: number = 1;",
        );
        put(root.path(), "types.d.ts", "export interface T {}");
        let first = typed_graph(root.path(), "app.ts");
        put(
            root.path(),
            "types.d.ts",
            "export interface T {changed: true}",
        );
        assert_eq!(
            first.report.input_hash,
            typed_graph(root.path(), "app.ts").report.input_hash
        );
        put(
            root.path(),
            "app.ts",
            "import type {T} from './different.d.ts';",
        );
        assert_ne!(
            first.report.input_hash,
            typed_graph(root.path(), "app.ts").report.input_hash
        );
        assert!(
            std::str::from_utf8(
                first
                    .source_bytes(&first.report.resolved_entrypoint)
                    .unwrap()
            )
            .unwrap()
            .contains("private_value")
        );
        assert!(
            !serde_json::to_string(first.report())
                .unwrap()
                .contains("private_value")
        );
    }

    #[test]
    fn transparent_typed_loader_calls_preserve_all_explicit_runtime_dependencies() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cts",
            r#"
(require as Loader)('./dep.cjs');
(require satisfies Loader)('./dep.cjs');
require!('./dep.cjs');
(module.require as Loader)('./dep.cjs');
((module as Module).require)('./dep.cjs');
(/* before */ require /* after */)('./dep.cjs');
"#,
        );
        put(root.path(), "dep.cjs", "module.exports=1;");
        let g = typed_graph(root.path(), "app.cts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(g.report.edges.len(), 6);
        assert!(
            g.report
                .edges
                .iter()
                .all(|e| e.kind == LoadKind::Require && e.state == EdgeState::Resolved)
        );
    }

    #[test]
    fn typed_call_operand_and_type_query_have_separate_lookup_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "(require as typeof import('../type-only').load)('./dep.cjs');",
        );
        put(root.path(), "dep.cjs", "module.exports=1;");
        let g = typed_graph(root.path(), "app.ts");
        assert!(g.report.fully_resolved, "{:?}", g.report.diagnostics);
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::Resolved)
                .count(),
            1
        );
        assert_eq!(
            g.report
                .edges
                .iter()
                .filter(|e| e.state == EdgeState::TypeOnly)
                .count(),
            1
        );
    }

    #[test]
    fn executable_loader_wrappers_and_mutable_aliases_are_not_treated_as_direct_calls() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.ts",
            "let load; load = require as Loader; load('hidden'); (other, require)('hidden');",
        );
        let g = typed_graph(root.path(), "app.ts");
        assert!(!g.report.fully_resolved);
        assert!(g.report.edges.is_empty());
        assert!(
            g.report
                .diagnostics
                .iter()
                .any(|d| d.code == "INDIRECT_REQUIRE")
        );
    }

    #[test]
    fn angle_assertions_preserve_runtime_requests_and_erase_type_only_requests() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dep.cjs", "module.exports=1;");
        put(root.path(), "dep.mjs", "export const value=1;");
        let common_js = "const value=<import('types').Value>(<unknown>require('./dep.cjs')); (<Loader>require)(<string>'./dep.cjs');";
        for (entry, source) in [
            ("app.ts", common_js),
            ("app.cts", common_js),
            (
                "app.mts",
                "import {value} from './dep.mjs'; const typed=<import('types').Value>(<unknown>value); export {value} from './dep.mjs';",
            ),
        ] {
            put(root.path(), entry, source);
            let graph = typed_graph(root.path(), entry);
            assert!(graph.report.fully_resolved, "{entry}: {:?}", graph.report);
            assert_eq!(
                graph
                    .report
                    .edges
                    .iter()
                    .filter(|edge| edge.state == EdgeState::Resolved)
                    .count(),
                2
            );
            assert_eq!(
                graph
                    .report
                    .edges
                    .iter()
                    .filter(|edge| edge.state == EdgeState::TypeOnly)
                    .count(),
                1
            );
            assert!(
                !graph
                    .report
                    .probes
                    .iter()
                    .any(|probe| probe.path.contains("types"))
            );
            let pin = graph.report.input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(graph.report, replayed.report);
            assert_eq!(
                registry::PinnedModuleRegistry::new(replayed, &pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_FORMAT"
            );
        }
        // This capture records explicit static routes without proving that
        // an ESM runtime supplies a CommonJS loader. A prefix assertion must
        // preserve that existing boundary rather than change the evidence.
        for source in [
            "const value=require('./dep.cjs');",
            "const value=<number>require('./dep.cjs');",
        ] {
            put(root.path(), "app.mts", source);
            let graph = typed_graph(root.path(), "app.mts");
            assert!(graph.report.fully_resolved, "{source}: {:?}", graph.report);
            assert!(!graph.report.runtime_completeness);
            assert_eq!(graph.report.edges.len(), 1);
            let edge = &graph.report.edges[0];
            assert_eq!(
                (edge.kind, edge.specifier.as_deref(), edge.state),
                (LoadKind::Require, Some("./dep.cjs"), EdgeState::Resolved)
            );
        }
        for (entry, source) in [
            ("app.tsx", "require(<string>'./dep.cjs');"),
            ("app.js", "require(<string>'./dep.cjs');"),
            ("app.tsx", "const value=<number>require('./dep.cjs');"),
            ("app.tsx", "const value=<X>{require('./dep.cjs')}</X>;"),
            ("app.js", "const value=<number>require('./dep.cjs');"),
        ] {
            put(root.path(), entry, source);
            assert!(
                !typed_graph(root.path(), entry).report.fully_resolved,
                "{entry}: {source}"
            );
        }
    }

    #[test]
    fn created_require_const_aliases_preserve_factory_and_loader_origins() {
        for (source, language) in [
            (
                "import {createRequire} from 'node:module'; const require=createRequire(import.meta.url); const load=require; load('./dep.cjs'); load.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import {createRequire as require} from 'node:module'; const first=require(import.meta.url), second=first, third=(second); third('./dep.cjs'); third['res'+'olve']('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "import * as mod from 'node:module'; const first=mod.createRequire(import.meta.url); const second=first; function nested(){return second('./dep.cjs');} const later=()=>second.resolve('./dep.cjs'); console.log(typeof arguments);",
                SourceLanguage::JavaScript,
            ),
            (
                "import mod from 'module'; const first: Loader=mod.createRequire(import.meta.url as string); const second: Loader=first!; const third=(second as Loader); third?.('./dep.cjs'); (third.resolve satisfies Resolver)('./dep.cjs');",
                SourceLanguage::TypeScript,
            ),
            (
                "const {createRequire}=require('node:module'); const first=createRequire(__filename), second=first; const third=second; third('./dep.cjs'); third.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
            (
                "const mod=require('module'); const first=mod.createRequire(__filename); const second=(first); if(typeof second==='function') second('./dep.cjs'); second.resolve('./dep.cjs');",
                SourceLanguage::JavaScript,
            ),
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                language,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(notices.is_empty(), "{source}: {notices:?}");
            let dependencies: Vec<_> = loads
                .iter()
                .filter(|load| load.specifier.as_deref() == Some("./dep.cjs"))
                .collect();
            assert_eq!(dependencies.len(), 2, "{source}: {loads:?}");
            assert_eq!(
                dependencies
                    .iter()
                    .map(|load| load.kind)
                    .collect::<Vec<_>>(),
                [LoadKind::Require, LoadKind::RequireResolve]
            );
            assert!(dependencies.iter().all(|load| !load.type_only));
        }
    }

    #[test]
    fn created_require_aliases_refuse_forward_mutable_and_escaping_bindings() {
        let factory = "import {createRequire as make} from 'node:module';";
        for body in [
            "const load=local; const local=make(import.meta.url); load('./dep.cjs');",
            "const first=second, second=make(import.meta.url); first('./dep.cjs');",
            "const local=make(import.meta.url); const first=second, second=local; first('./dep.cjs');",
            "const local=make(import.meta.url); let load=local; load=other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=(0,local); load('./dep.cjs');",
            "const local=make(import.meta.url); const load=flag?local:other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; load=other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; local=other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; load.resolve=other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; Object.assign(load,{resolve:other}); load('./dep.cjs');",
            "const local=make(import.meta.url); function nested(){const load=local; load('./dep.cjs');}",
            "const local=make(import.meta.url); const load=local; function shadow(load){load('./dep.cjs');}",
            "const local=make(import.meta.url); const load=local; function shadow(local){load('./dep.cjs');}",
            "const local=make(import.meta.url); const load=local; try{}catch(load){load('./dep.cjs');}",
            "const local=make(import.meta.url); const load=local; const {load}=other; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; ({load}=other); load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; const escaped={load}; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; consume(load); load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; export {load}; load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; load.call(null,'./dep.cjs');",
            "const local=make(import.meta.url); const load=local; const resolve=load.resolve; resolve.call(null,'./dep.cjs');",
            "const local=make(import.meta.url); const load=local; const options={paths:['other']}; load.resolve('./dep.cjs',options);",
            "const local=make(import.meta.url); const load=local; function shadow(lo\\u0061d){} load('./dep.cjs');",
            "const local=make(import.meta.url); const lo\\u0061d=local; lo\\u0061d('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; eval('load=other'); load('./dep.cjs');",
            "const local=make(import.meta.url); const load=local; import.meta.url='file:///other.mjs'; load('./dep.cjs');",
        ] {
            let source = format!("{factory}{body}");
            let (_, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                !notices.is_empty(),
                "unproved created-loader alias became complete: {source}"
            );
        }
    }

    #[test]
    fn created_require_aliases_keep_nonliteral_requests_and_binding_limits() {
        let source = "import {createRequire} from 'node:module'; const local=createRequire(import.meta.url); const next=local; next(request); next.resolve(`./${name}.cjs`);";
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed);
        assert!(notices.is_empty(), "{notices:?}");
        let requests: Vec<_> = loads
            .iter()
            .filter(|load| matches!(load.kind, LoadKind::Require | LoadKind::RequireResolve))
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests.iter().map(|load| load.kind).collect::<Vec<_>>(),
            [LoadKind::Require, LoadKind::RequireResolve]
        );
        assert!(requests.iter().all(|load| load.specifier.is_none()));

        let mut source = String::from(
            "import {createRequire} from 'node:module'; const local=createRequire(import.meta.url);",
        );
        for index in 0..MAX_SITES {
            source.push_str(&format!("const load{index}=local;"));
        }
        let failure = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap_err();
        assert_eq!(failure.code, "ERR_MODULE_GRAPH_LIMIT");
    }

    #[test]
    fn created_require_alias_capsules_keep_importer_routes_and_negative_probes() {
        use super::registry::{ModuleKind, PinnedModuleRegistry, RequestStyle};
        let root = tempfile::tempdir().unwrap();
        let source = "import {createRequire} from 'node:module'; const require=createRequire(import.meta.url); const load=require; load('pkg'); load('./value.cjs'); try{load('optional')}catch(error){}";
        put(root.path(), "app.mjs", source);
        put(root.path(), "value.cjs", "module.exports=42;");
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"main":"index.cjs"}"#,
        );
        put(
            root.path(),
            "node_modules/pkg/index.cjs",
            "const {createRequire}=require('node:module'); const local=createRequire(__filename); const read=local; module.exports=read('./value.cjs');",
        );
        put(
            root.path(),
            "node_modules/pkg/value.cjs",
            "module.exports=17;",
        );
        let captured = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(captured.report().diagnostics.is_empty());
        assert_eq!(captured.report().edges.len(), 6);
        let pin = captured.report().input_hash.clone();
        let capsule = super::capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "value.cjs",
            "throw new Error('live source changed');",
        );
        put(
            root.path(),
            "node_modules/pkg/value.cjs",
            "throw new Error('live package changed');",
        );
        put(
            root.path(),
            "node_modules/optional/index.js",
            "module.exports='new live dependency';",
        );
        put(root.path(), "uncaptured.cjs", "module.exports=99;");
        let replayed = super::capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        assert_eq!(replayed.report(), captured.report());
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            replayed,
            &pin,
            |module, _, _| {
                Ok(if module.format_hint == "commonjs" {
                    ModuleKind::CommonJs
                } else {
                    ModuleKind::EsModule
                })
            },
            |specifier, _| {
                Ok(match specifier {
                    "module" | "node:module" => Some("node:module"),
                    _ => None,
                })
            },
        )
        .unwrap();
        let entry = registry
            .lookup(None, registry.entrypoint(), RequestStyle::Import)
            .unwrap();
        let local = registry
            .lookup(Some(entry.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(local.source(), "module.exports=42;");
        let package = registry
            .lookup(Some(entry.id()), "pkg", RequestStyle::Require)
            .unwrap();
        let nested = registry
            .lookup(Some(package.id()), "./value.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(nested.source(), "module.exports=17;");
        assert_ne!(nested.id(), local.id());
        assert_eq!(registry.summary().missing_routes, 1);
        assert_eq!(
            registry
                .lookup(Some(entry.id()), "optional", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for (importer, specifier, style) in [
            (entry.id(), "./uncaptured.cjs", RequestStyle::Require),
            (entry.id(), "./value.cjs", RequestStyle::Import),
            (package.id(), "optional", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(importer), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }
}
