//! Pinned, closed-world source delivery for an engine module resolver.
//!
//! Admission consumes a captured (or replayed) graph and an independent graph
//! pin. Lookup thereafter has no filesystem, parser, environment or network
//! dependency. A module may request only the exact importer/style/specifier
//! routes captured for it. This is source delivery, not capability admission:
//! engine consumers must authorize every lookup through ModulePolicyHook.

use super::{
    CapturedModuleGraph, CommonJsSearch, EdgeState, ImportAttributes, LoadKind, ModuleId,
    ResolutionError, ResolutionUrl, SourceLanguage, error,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

type Result<T> = std::result::Result<T, ResolutionError>;
const ID_DOMAIN: &[u8] = b"franken-node/sealed-module-id/v1\0";
const BUILTIN_ID_DOMAIN: &[u8] = b"franken-node/sealed-native-builtin/v1\0";
const URL_ID_DOMAIN: &[u8] = b"franken-node/sealed-resolution-url/v1\0";
type ImporterRoutes =
    BTreeMap<RequestStyle, BTreeMap<String, BTreeMap<ImportAttributes, RegisteredTarget>>>;
type ExplicitResolutionRoutes =
    BTreeMap<String, BTreeMap<String, BTreeMap<Vec<String>, RegisteredTarget>>>;
type LookupPathRoutes = BTreeMap<String, BTreeMap<String, LookupPathTarget>>;
static EMPTY_IMPORT_ATTRIBUTES: ImportAttributes = ImportAttributes::new();

#[derive(Debug, Clone, PartialEq, Eq)]
enum LookupPathTarget {
    Builtin { id: String },
    Directories,
}

/// Directory disclosure and builtin null are separate from filename lookup.
/// Neither variant grants executable source-delivery authority.
pub enum RegisteredLookupPaths<'a> {
    Builtin(&'a RegisteredResolution),
    Directories(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStyle {
    Import,
    Require,
    /// CommonJS filename lookup; this grants no source-delivery authority.
    RequireResolve,
    /// ESM URL lookup; the target need not be an existing executable file.
    ImportMetaResolve,
}

/// How a source request was proven at capture time. These routes have
/// separate authority even when they share a project-relative spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceRequestOrigin {
    Literal,
    Dirname,
    NormalizedDirname,
    ResolvedFilename,
}

impl RequestStyle {
    fn for_load(kind: LoadKind) -> Self {
        match kind {
            LoadKind::Require => Self::Require,
            LoadKind::RequireResolve => Self::RequireResolve,
            LoadKind::ImportMetaResolve => Self::ImportMetaResolve,
            LoadKind::StaticImport | LoadKind::Reexport | LoadKind::DynamicImport => Self::Import,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    EsModule,
    CommonJs,
    /// Standalone ECMAScript Script with a global environment.
    Script,
    /// Original captured JSON text; the engine creates its value intrinsically.
    Json,
    /// Engine-owned terminal descriptor; it has no captured source file.
    NativeBuiltin,
}

impl ModuleKind {
    pub fn entry_style(self) -> RequestStyle {
        match self {
            Self::EsModule => RequestStyle::Import,
            Self::CommonJs | Self::Script | Self::Json | Self::NativeBuiltin => {
                RequestStyle::Require
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RegisteredTarget {
    Module {
        id: String,
    },
    /// A captured require or dynamic import that deterministically yields no
    /// module, including a package-map refusal. This is a terminal failure,
    /// never an invitation to probe the live host.
    Missing {
        error: ResolutionError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisteredDependency {
    pub specifier: String,
    #[serde(skip_serializing_if = "super::is_false")]
    pub dirname_request: bool,
    #[serde(skip_serializing_if = "super::is_false")]
    pub normalized_dirname_request: bool,
    #[serde(skip_serializing_if = "super::is_false")]
    pub resolved_filename_request: bool,
    pub style: RequestStyle,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub import_attributes: ImportAttributes,
    pub target: RegisteredTarget,
}

/// Immutable registered source. Debug and serialization intentionally omit
/// source text; engine adapters copy it only after their policy hook succeeds.
pub struct RegisteredModule {
    id: String,
    origin: ModuleId,
    kind: ModuleKind,
    source: Arc<str>,
    source_sha256: String,
    dependencies: Vec<RegisteredDependency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionKind {
    File,
    /// A recognized Node name, independent of executable native providers.
    Builtin,
}

/// Pinned filename identity only. This type cannot carry executable source,
/// dependencies, syntax, or a prepared module record.
pub struct RegisteredResolution {
    id: String,
    origin: ModuleId,
    kind: ResolutionKind,
}

impl RegisteredResolution {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn origin(&self) -> &ModuleId {
        &self.origin
    }
    pub fn kind(&self) -> ResolutionKind {
        self.kind
    }
}

/// A captured URL result, independent of both filename lookup and loading.
/// File locations are relative to the sealed project so execution can relocate
/// them without reading the host. Absolute URLs never imply fetch authority.
pub struct RegisteredUrlResolution {
    id: String,
    target: ResolutionUrl,
}

impl RegisteredUrlResolution {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn target(&self) -> &ResolutionUrl {
        &self.target
    }
}

impl RegisteredModule {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn origin(&self) -> &ModuleId {
        &self.origin
    }
    pub fn kind(&self) -> ModuleKind {
        self.kind
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }
    pub fn dependencies(&self) -> &[RegisteredDependency] {
        &self.dependencies
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistrySummary {
    pub schema_version: &'static str,
    pub graph_input_hash: String,
    pub entrypoint: String,
    pub modules: usize,
    pub routes: usize,
    pub missing_routes: usize,
    pub resolution_targets: usize,
    pub resolution_routes: usize,
    pub missing_resolution_routes: usize,
    pub url_resolution_targets: usize,
    pub url_resolution_routes: usize,
    pub missing_url_resolution_routes: usize,
    pub execution_performed: bool,
    pub policy_admission_performed: bool,
}

/// A borrowed, resolved route. This is data, not a policy permit. Consumers
/// must authorize every yielded route, including routes to an already visited
/// module, before deduplicating module outputs.
pub struct RegisteredRequest<'a> {
    pub referrer: Option<&'a str>,
    pub specifier: &'a str,
    pub dirname_request: bool,
    pub normalized_dirname_request: bool,
    pub resolved_filename_request: bool,
    pub style: RequestStyle,
    pub import_attributes: &'a ImportAttributes,
    pub module: &'a RegisteredModule,
}

/// Lazy breadth-first route traversal. Only modules are queued, once each;
/// high fan-in therefore retains O(modules), not O(routes), traversal state.
/// Request strings and sources are borrowed from the immutable registry.
/// Dropping the iterator stops traversal immediately after a policy denial.
pub struct ReachableRequests<'a> {
    registry: &'a PinnedModuleRegistry,
    entry: Option<RegisteredRequest<'a>>,
    pending: VecDeque<&'a RegisteredModule>,
    scheduled: BTreeSet<&'a str>,
    current: Option<(&'a RegisteredModule, usize)>,
    failed: bool,
}

impl<'a> Iterator for ReachableRequests<'a> {
    type Item = Result<RegisteredRequest<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        if let Some(entry) = self.entry.take() {
            return Some(Ok(entry));
        }
        loop {
            if self.current.is_none() {
                self.current = self.pending.pop_front().map(|module| (module, 0));
            }
            let (importer, index) = self.current?;
            let Some(dependency) = importer.dependencies.get(index) else {
                self.current = None;
                continue;
            };
            self.current = Some((importer, index + 1));
            if let Err(error) = validate_specifier(&dependency.specifier) {
                self.failed = true;
                return Some(Err(error));
            }
            let target = match &dependency.target {
                RegisteredTarget::Module { id } => id,
                RegisteredTarget::Missing { error } => {
                    // A complete eager walk cannot deliver an absent module.
                    // Runtime require/import() evaluates this route only if
                    // reached, where the engine exposes its catchable failure.
                    self.failed = true;
                    return Some(Err(error.clone()));
                }
            };
            let Some(module) = self.registry.modules.get(target) else {
                // Admission normally makes this impossible. Do not turn an
                // inconsistent graph into a truncated successful traversal.
                self.failed = true;
                return Some(Err(invalid_graph()));
            };
            if self.scheduled.insert(module.id()) {
                self.pending.push_back(module);
            }
            return Some(Ok(RegisteredRequest {
                referrer: Some(importer.id()),
                specifier: &dependency.specifier,
                dirname_request: dependency.dirname_request,
                normalized_dirname_request: dependency.normalized_dirname_request,
                resolved_filename_request: dependency.resolved_filename_request,
                style: dependency.style,
                import_attributes: &dependency.import_attributes,
                module,
            }));
        }
    }
}

impl std::iter::FusedIterator for ReachableRequests<'_> {}

/// Thread-transferable immutable data, NOT an authorization decision or an
/// evaluation cache. Engine policy must be checked again even on a cache hit.
/// Canonical IDs are opaque and graph-scoped, never host paths to reopen.
pub struct PinnedModuleRegistry {
    summary: RegistrySummary,
    modules: BTreeMap<String, RegisteredModule>,
    // Split the key so BTreeMap's borrowed lookup can use &str directly.
    // A tuple of owned strings allocated on every successful load.
    routes: BTreeMap<String, ImporterRoutes>,
    dirname_routes: BTreeMap<String, ImporterRoutes>,
    normalized_dirname_routes: BTreeMap<String, ImporterRoutes>,
    resolved_filename_routes: BTreeMap<String, ImporterRoutes>,
    // Purpose is structural: these names never enter executable route lookup
    // or breadth-first dependency traversal, even when their target is loaded
    // elsewhere in the graph.
    resolutions: BTreeMap<String, RegisteredResolution>,
    resolution_routes: BTreeMap<String, BTreeMap<String, RegisteredTarget>>,
    dirname_resolution_routes: BTreeMap<String, BTreeMap<String, RegisteredTarget>>,
    normalized_dirname_resolution_routes: BTreeMap<String, BTreeMap<String, RegisteredTarget>>,
    explicit_resolution_routes: ExplicitResolutionRoutes,
    lookup_path_routes: LookupPathRoutes,
    url_resolutions: BTreeMap<String, RegisteredUrlResolution>,
    url_resolution_routes: BTreeMap<String, BTreeMap<String, RegisteredTarget>>,
}

/// The shared closure check admits only captured routes and engine-recognized
/// terminal outcomes. It does not parse, transform or authorize execution.
pub(super) struct ValidatedSourceClosure {
    builtin_targets: BTreeMap<(ModuleId, RequestStyle, String), (String, &'static str)>,
    missing_builtin_resolutions: BTreeMap<(ModuleId, String), ResolutionError>,
}

impl PinnedModuleRegistry {
    pub fn new(graph: CapturedModuleGraph, independent_graph_pin: &str) -> Result<Self> {
        Self::new_with_kind_resolver(
            graph,
            independent_graph_pin,
            |module, _, _| match (module.source_language, module.format_hint.as_str()) {
                (SourceLanguage::JavaScript, "module") => Ok(ModuleKind::EsModule),
                (SourceLanguage::JavaScript, "commonjs") => Ok(ModuleKind::CommonJs),
                (SourceLanguage::JavaScript, "script") => Ok(ModuleKind::Script),
                _ => Err(error(
                    "ERR_MODULE_REGISTRY_FORMAT",
                    format!(
                        "module {:?} needs engine format detection or transformation",
                        module.id.path
                    ),
                )),
            },
            |_, _| Ok(None),
        )
    }

    /// Validate the pin and complete source closure before source preparation.
    /// Export and publisher admission use this same check, without imposing a
    /// second parser budget on the later, profile-governed native execution.
    pub(super) fn validate_source_closure<B>(
        graph: &CapturedModuleGraph,
        independent_graph_pin: &str,
        native_builtin: B,
    ) -> Result<ValidatedSourceClosure>
    where
        B: Fn(&str, RequestStyle) -> Result<Option<&'static str>>,
    {
        let digest = independent_graph_pin.strip_prefix("sha256:").unwrap_or("");
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(error(
                "ERR_MODULE_REGISTRY_PIN",
                "an independent canonical source-graph pin is required",
            ));
        }
        if independent_graph_pin != graph.report().input_hash {
            return Err(error(
                "ERR_MODULE_REGISTRY_PIN_MISMATCH",
                "captured graph differs from reviewed source graph",
            ));
        }
        let report = graph.report();
        // A stored-filename marker is provenance, never an independent grant.
        // Reject malformed markers even when the graph is otherwise refused
        // or belongs to an older schema that cannot represent this authority.
        for edge in &report.edges {
            if let Some(binding) = &edge.resolved_filename_binding {
                let site = edge
                    .resolved_filename_request
                    .as_ref()
                    .ok_or_else(invalid_graph)?;
                let source = graph
                    .source_bytes(&edge.importer)
                    .ok_or_else(invalid_graph)?;
                if report.schema_version != "franken-node/module-source-graph/v3"
                    || !resolved_filename_sites_valid(&edge.site, site, Some(binding), source.len())
                {
                    return Err(invalid_graph());
                }
            }
        }
        // Private imports are scoped to the importing package. Two modules
        // may spell the same alias while their captured manifests select
        // different native providers; never coalesce these route decisions.
        let mut builtin_targets =
            BTreeMap::<(ModuleId, RequestStyle, String), (String, &'static str)>::new();
        let mut missing_builtin_resolutions =
            BTreeMap::<(ModuleId, String), ResolutionError>::new();
        let mut has_missing_routes = false;
        let mut has_lookup_path_routes = false;
        let incomplete_with = |detail: String| {
            let base = "source delivery requires a closed, analyzed graph with engine-approved terminal requirements";
            if detail.is_empty() {
                error("ERR_MODULE_REGISTRY_INCOMPLETE", base)
            } else {
                error(
                    "ERR_MODULE_REGISTRY_INCOMPLETE",
                    format!("{base} ({detail})"),
                )
            }
        };
        if !report.diagnostics.is_empty() {
            let mut parts = Vec::new();
            for diag in report.diagnostics.iter().take(3) {
                let path = bounded_diagnostic_token(&diag.module.path, 160);
                if let Some(site) = &diag.site {
                    parts.push(format!("{} at {}:{}", diag.code, path, site.line));
                } else {
                    parts.push(format!("{} in {}", diag.code, path));
                }
            }
            let extra = report.diagnostics.len().saturating_sub(parts.len());
            let detail = if extra > 0 {
                format!("diagnostics: {} (+{extra} more)", parts.join(", "))
            } else {
                format!("diagnostics: {}", parts.join(", "))
            };
            return Err(incomplete_with(detail));
        }
        if let Some(unanalyzed) = report.modules.iter().find(|m| !m.analyzed) {
            return Err(incomplete_with(format!(
                "unanalyzed module: {}",
                bounded_diagnostic_token(&unanalyzed.id.path, 160)
            )));
        }
        // A filename load is supported only by its exact metadata operation
        // and nested-call or immutable-declaration provenance, not by another
        // resolve call that happens to name a file.
        // Index the proof once so admission remains bounded by graph size.
        let resolved_filename_origins: BTreeSet<_> = report
            .edges
            .iter()
            .filter(|edge| {
                edge.kind == LoadKind::RequireResolve
                    && edge.state == EdgeState::Resolved
                    && edge.deferred_or_conditional
                    && edge.resolved_filename_request.is_none()
                    && edge.resolved_filename_binding.is_none()
                    && edge.error.is_none()
                    && edge.resolved_url.is_none()
                    && edge.import_attributes.is_empty()
                    && !matches!(edge.commonjs_search, Some(CommonJsSearch::LookupPaths))
            })
            .filter_map(|edge| {
                edge.target.as_ref().map(|target| {
                    (
                        &edge.importer,
                        edge.site.start_byte,
                        edge.site.end_byte,
                        edge.site.line,
                        edge.site.column,
                        target,
                        &edge.conditions,
                    )
                })
            })
            .collect();
        for edge in &report.edges {
            if let Some(site) = &edge.resolved_filename_request {
                if edge.state != EdgeState::Resolved {
                    return Err(incomplete_with(format!(
                        "unproven resolved filename in {}:{}",
                        bounded_diagnostic_token(&edge.importer.path, 160),
                        edge.site.line,
                    )));
                }
                let target = edge.target.as_ref().ok_or_else(invalid_graph)?;
                let source = graph
                    .source_bytes(&edge.importer)
                    .ok_or_else(invalid_graph)?;
                if report.schema_version != "franken-node/module-source-graph/v3"
                    || edge.kind != LoadKind::Require
                    || !edge.deferred_or_conditional
                    || edge.dirname_request
                    || edge.normalized_dirname_request
                    || edge.commonjs_search.is_some()
                    || !edge.import_attributes.is_empty()
                    || !edge.mappings.is_empty()
                    || edge.resolved_url.is_some()
                    || edge.error.is_some()
                    || !target.url_suffix.is_empty()
                    || edge.specifier.as_deref() != Some(format!("./{}", target.path).as_str())
                    || !resolved_filename_sites_valid(
                        &edge.site,
                        site,
                        edge.resolved_filename_binding.as_ref(),
                        source.len(),
                    )
                    || !resolved_filename_origins.contains(&(
                        &edge.importer,
                        site.start_byte,
                        site.end_byte,
                        site.line,
                        site.column,
                        target,
                        &edge.conditions,
                    ))
                {
                    return Err(invalid_graph());
                }
                super::validate_path(&target.path)?;
            }
            if edge.normalized_dirname_request {
                if report.schema_version != "franken-node/module-source-graph/v3"
                    || edge.dirname_request
                    || !matches!(edge.kind, LoadKind::Require | LoadKind::RequireResolve)
                    || edge.commonjs_search.is_some()
                    || !edge.import_attributes.is_empty()
                    || edge.state == EdgeState::TypeOnly
                {
                    return Err(invalid_graph());
                }
                let request = edge.specifier.as_deref().ok_or_else(invalid_graph)?;
                if !matches!(request, "." | "./") {
                    let path = request.strip_prefix("./").ok_or_else(invalid_graph)?;
                    super::validate_path(path.strip_suffix('/').unwrap_or(path))?;
                }
            }
            if edge.dirname_request
                && (!matches!(edge.kind, LoadKind::Require | LoadKind::RequireResolve)
                    || edge.commonjs_search.is_some()
                    || !edge
                        .specifier
                        .as_deref()
                        .is_some_and(|request| request.starts_with("./"))
                    || !edge.import_attributes.is_empty()
                    || edge.state == EdgeState::TypeOnly)
            {
                return Err(invalid_graph());
            }
            if let Some(search) = &edge.commonjs_search {
                if edge.kind != LoadKind::RequireResolve
                    || edge.state == EdgeState::TypeOnly
                    || !edge.import_attributes.is_empty()
                {
                    return Err(invalid_graph());
                }
                match search {
                    CommonJsSearch::Paths { paths } => {
                        super::super::validate_search_paths(paths)?;
                    }
                    CommonJsSearch::LookupPaths => {
                        if edge.target.is_some()
                            || edge.resolved_url.is_some()
                            || !edge.mappings.is_empty()
                            || !matches!(
                                edge.state,
                                EdgeState::Resolved | EdgeState::RuntimeRequired
                            )
                            || (edge.state == EdgeState::Resolved && edge.error.is_some())
                        {
                            return Err(invalid_graph());
                        }
                        has_lookup_path_routes = true;
                    }
                }
            }
            super::import_attributes::validate(&edge.import_attributes)?;
            if !edge.import_attributes.is_empty()
                && !matches!(
                    edge.kind,
                    LoadKind::StaticImport | LoadKind::Reexport | LoadKind::DynamicImport
                )
            {
                return Err(invalid_graph());
            }
            if edge.kind == LoadKind::ImportMetaResolve {
                if edge.target.is_some()
                    || (edge.state == EdgeState::Resolved) != edge.resolved_url.is_some()
                    || !matches!(edge.state, EdgeState::Resolved | EdgeState::Unresolved)
                {
                    return Err(invalid_graph());
                }
            } else if edge.resolved_url.is_some() {
                return Err(invalid_graph());
            }
            match edge.state {
                EdgeState::Resolved | EdgeState::TypeOnly => {}
                EdgeState::RuntimeRequired
                    if edge.target.is_none()
                        && edge.error.as_ref().is_some_and(|failure| {
                            failure.code == "ERR_RUNTIME_MODULE_REQUIRED"
                        }) =>
                {
                    let request = edge.specifier.as_deref().ok_or_else(|| {
                        incomplete_with(format!(
                            "missing runtime specifier at {}:{}",
                            bounded_diagnostic_token(&edge.importer.path, 160),
                            edge.site.line
                        ))
                    })?;
                    let style = RequestStyle::for_load(edge.kind);
                    if matches!(
                        edge.commonjs_search.as_ref(),
                        Some(CommonJsSearch::LookupPaths)
                    ) {
                        match native_builtin(request, style) {
                            Ok(Some(name)) => {
                                builtin_targets.insert(
                                    (edge.importer.clone(), style, request.to_owned()),
                                    (native_builtin_id(&report.input_hash, name), name),
                                );
                            }
                            // A source-only registry cannot classify builtin names.
                            // Only an engine-confirmed unknown reserved name has
                            // ordinary directories instead of builtin null.
                            Ok(None) => {
                                return Err(incomplete_with(format!(
                                    "unsupported native builtin '{}' requested by {}:{}",
                                    bounded_diagnostic_token(request, 120),
                                    bounded_diagnostic_token(&edge.importer.path, 160),
                                    edge.site.line
                                )));
                            }
                            Err(failure)
                                if request.starts_with("node:")
                                    && failure.code == "MODULE_NOT_FOUND" => {}
                            Err(failure) => return Err(failure),
                        }
                        continue;
                    }
                    let provider = if request.starts_with('#') {
                        // Capture has already selected this exact imports
                        // target and bound its manifest, conditions and branch
                        // to the graph pin. Preserve the original request in
                        // the route; the provider name is not a new load permit.
                        let mapping = edge
                            .mappings
                            .last()
                            .filter(|mapping| {
                                style == RequestStyle::Import
                                    && mapping.kind == super::super::MapKind::Imports
                                    && mapping.request == request
                                    && mapping.selection.target_kind
                                        == super::super::TargetKind::ExternalPackage
                                    && super::super::bare_builtin(&mapping.selection.target)
                            })
                            .ok_or_else(|| {
                                incomplete_with(format!(
                                    "unresolved private builtin mapping '{}' in {}:{}",
                                    bounded_diagnostic_token(request, 120),
                                    bounded_diagnostic_token(&edge.importer.path, 160),
                                    edge.site.line
                                ))
                            })?;
                        mapping.selection.target.as_str()
                    } else {
                        request
                    };
                    let name = match native_builtin(provider, style) {
                        Ok(Some(name)) => name,
                        Ok(None) => {
                            let target_desc = if provider == request {
                                format!("'{}'", bounded_diagnostic_token(request, 120))
                            } else {
                                format!(
                                    "'{}' (via '{}')",
                                    bounded_diagnostic_token(provider, 120),
                                    bounded_diagnostic_token(request, 120)
                                )
                            };
                            return Err(incomplete_with(format!(
                                "unsupported native builtin {target_desc} requested by {}:{}",
                                bounded_diagnostic_token(&edge.importer.path, 160),
                                edge.site.line
                            )));
                        }
                        Err(failure)
                            if style == RequestStyle::RequireResolve
                                && failure.code == "MODULE_NOT_FOUND" =>
                        {
                            // A reserved node: name is decided by the engine's
                            // exact name inventory, never by filesystem fallback.
                            // Preserve this catchable metadata outcome separately
                            // from executable native-provider admission.
                            missing_builtin_resolutions
                                .insert((edge.importer.clone(), request.to_owned()), failure);
                            has_missing_routes = true;
                            continue;
                        }
                        Err(failure) => return Err(failure),
                    };
                    builtin_targets.insert(
                        (edge.importer.clone(), style, request.to_owned()),
                        (native_builtin_id(&report.input_hash, name), name),
                    );
                }
                EdgeState::Unresolved
                    if edge.target.is_none()
                        && edge.specifier.is_some()
                        && matches!(
                            (edge.kind, edge.error.as_ref().map(|failure| failure.code)),
                            (
                                LoadKind::Require | LoadKind::RequireResolve,
                                Some("MODULE_NOT_FOUND")
                            ) | (
                                LoadKind::DynamicImport | LoadKind::ImportMetaResolve,
                                Some("ERR_MODULE_NOT_FOUND"),
                            ) | (
                                LoadKind::Require
                                    | LoadKind::RequireResolve
                                    | LoadKind::DynamicImport
                                    | LoadKind::ImportMetaResolve,
                                Some(
                                    "ERR_PACKAGE_PATH_NOT_EXPORTED"
                                        | "ERR_PACKAGE_IMPORT_NOT_DEFINED"
                                ),
                            )
                        ) =>
                {
                    // Optional require/import() dependencies are ordinary
                    // control flow. Capture has sealed the negative probes
                    // and package-map inputs too; preserve the exact result
                    // without claiming resolution or predicting a catch.
                    // Static imports and reexports still require a real target.
                    has_missing_routes = true;
                }
                _ => {
                    let state_name = match edge.state {
                        EdgeState::Resolved => "resolved",
                        EdgeState::Unresolved => "unresolved",
                        EdgeState::RuntimeRequired => "runtime_required",
                        EdgeState::NonLiteral => "non_literal",
                        EdgeState::TypeOnly => "type_only",
                    };
                    let kind_name = match edge.kind {
                        LoadKind::StaticImport => "static_import",
                        LoadKind::Reexport => "reexport",
                        LoadKind::Require => "require",
                        LoadKind::RequireResolve => "require_resolve",
                        LoadKind::ImportMetaResolve => "import_meta_resolve",
                        LoadKind::DynamicImport => "dynamic_import",
                    };
                    let mut detail = format!("{state_name} {kind_name}");
                    if let Some(specifier) = edge.specifier.as_deref() {
                        detail
                            .push_str(&format!(" '{}'", bounded_diagnostic_token(specifier, 120)));
                    }
                    if let Some(failure) = edge.error.as_ref() {
                        detail.push_str(&format!(" ({})", failure.code));
                    }
                    detail.push_str(&format!(
                        " in {}:{}",
                        bounded_diagnostic_token(&edge.importer.path, 160),
                        edge.site.line
                    ));
                    return Err(incomplete_with(detail));
                }
            }
        }
        // The captured report remains truthful: runtime requirements are not
        // source files and never make its fully_resolved flag true.
        if !report.fully_resolved
            && builtin_targets.is_empty()
            && !has_missing_routes
            && !has_lookup_path_routes
        {
            return Err(incomplete_with(
                "source graph is not fully resolved".to_owned(),
            ));
        }
        Ok(ValidatedSourceClosure {
            builtin_targets,
            missing_builtin_resolutions,
        })
    }

    /// Engine-owned preparation may assign a runtime kind to captured source.
    /// The ordinary constructor remains transform-free. Crucially, pins and
    /// graph completeness are checked BEFORE the callback sees source bytes.
    /// The callback cannot rewrite identities, routes, source bytes or pins.
    /// A separate engine callback may admit an exact captured builtin load as
    /// a source-free terminal. Static imports, reexports, dynamic imports and
    /// CommonJS requires retain their captured importer and request style.
    /// This never changes the report or admits unknown/computed runtime loads.
    pub(super) fn new_with_kind_resolver<F, B>(
        graph: CapturedModuleGraph,
        independent_graph_pin: &str,
        kind_of: F,
        native_builtin: B,
    ) -> Result<Self>
    where
        F: FnMut(&super::SourceModule, &str, &super::SourceGraphReport) -> Result<ModuleKind>,
        B: Fn(&str, RequestStyle) -> Result<Option<&'static str>>,
    {
        let validated =
            Self::validate_source_closure(&graph, independent_graph_pin, native_builtin)?;
        Self::new_with_validated_closure_and_kind_resolver(graph, validated, kind_of)
    }

    pub(super) fn new_with_validated_closure_and_kind_resolver<F>(
        graph: CapturedModuleGraph,
        validated: ValidatedSourceClosure,
        mut kind_of: F,
    ) -> Result<Self>
    where
        F: FnMut(&super::SourceModule, &str, &super::SourceGraphReport) -> Result<ModuleKind>,
    {
        let ValidatedSourceClosure {
            builtin_targets,
            missing_builtin_resolutions,
        } = validated;
        let report = graph.report();
        let identities: BTreeMap<_, _> = report
            .modules
            .iter()
            .map(|module| &module.id)
            .chain(report.resolution_targets.iter().map(|target| &target.id))
            .map(|id| (id.clone(), canonical_id(&report.input_hash, id)))
            .collect();
        let mut resolutions = BTreeMap::new();
        for target in &report.resolution_targets {
            let Some(super::Entry::File { bytes, sha256 }) = graph
                .inputs
                .get(&target.id.path)
                .map(|entry| entry.as_ref())
            else {
                return Err(invalid_graph());
            };
            if !target.id.url_suffix.is_empty()
                || target.content_sha256 != *sha256
                || target.content_bytes != bytes.len()
            {
                return Err(invalid_graph());
            }
            let id = identities
                .get(&target.id)
                .ok_or_else(invalid_graph)?
                .clone();
            if resolutions
                .insert(
                    id.clone(),
                    RegisteredResolution {
                        id,
                        origin: target.id.clone(),
                        kind: ResolutionKind::File,
                    },
                )
                .is_some()
            {
                return Err(invalid_graph());
            }
        }
        let mut url_resolutions = BTreeMap::<String, RegisteredUrlResolution>::new();
        for target in report
            .edges
            .iter()
            .filter_map(|edge| edge.resolved_url.as_ref())
        {
            validate_url_target(target)?;
            let id = url_target_id(&report.input_hash, target);
            if let Some(previous) = url_resolutions.get(&id) {
                if previous.target() != target {
                    return Err(invalid_graph());
                }
            } else {
                url_resolutions.insert(
                    id.clone(),
                    RegisteredUrlResolution {
                        id,
                        target: target.clone(),
                    },
                );
            }
        }
        let mut modules = BTreeMap::new();
        let mut shared_sources = BTreeMap::<String, Arc<str>>::new();
        for module in &report.modules {
            let bytes = graph.source_bytes(&module.id).ok_or_else(invalid_graph)?;
            let text = std::str::from_utf8(bytes).map_err(|_| invalid_graph())?;
            let kind = kind_of(module, text, report)?;
            let source = if let Some(existing) = shared_sources.get(&module.id.path) {
                if existing.as_ref() != text {
                    return Err(invalid_graph());
                }
                Arc::clone(existing)
            } else {
                let source: Arc<str> = Arc::from(text);
                shared_sources.insert(module.id.path.clone(), Arc::clone(&source));
                source
            };
            let id = identities
                .get(&module.id)
                .ok_or_else(invalid_graph)?
                .clone();
            if modules
                .insert(
                    id.clone(),
                    RegisteredModule {
                        id,
                        origin: module.id.clone(),
                        kind,
                        source,
                        source_sha256: module.content_sha256.clone(),
                        dependencies: Vec::new(),
                    },
                )
                .is_some()
            {
                return Err(invalid_graph());
            }
        }
        for ((_, style, _), (id, name)) in &builtin_targets {
            if *style == RequestStyle::RequireResolve {
                resolutions
                    .entry(id.clone())
                    .or_insert_with(|| RegisteredResolution {
                        id: id.clone(),
                        origin: ModuleId {
                            path: (*name).to_owned(),
                            url_suffix: String::new(),
                        },
                        kind: ResolutionKind::Builtin,
                    });
                continue;
            }
            modules
                .entry(id.clone())
                .or_insert_with(|| RegisteredModule {
                    id: id.clone(),
                    origin: ModuleId {
                        path: (*name).to_owned(),
                        url_suffix: String::new(),
                    },
                    kind: ModuleKind::NativeBuiltin,
                    source: Arc::from(""),
                    source_sha256: hex::encode(Sha256::digest([])),
                    dependencies: Vec::new(),
                });
        }
        let mut routes = BTreeMap::<String, ImporterRoutes>::new();
        let mut dirname_routes = BTreeMap::<String, ImporterRoutes>::new();
        let mut normalized_dirname_routes = BTreeMap::<String, ImporterRoutes>::new();
        let mut resolved_filename_routes = BTreeMap::<String, ImporterRoutes>::new();
        let mut resolution_routes = BTreeMap::<String, BTreeMap<String, RegisteredTarget>>::new();
        let mut dirname_resolution_routes =
            BTreeMap::<String, BTreeMap<String, RegisteredTarget>>::new();
        let mut normalized_dirname_resolution_routes =
            BTreeMap::<String, BTreeMap<String, RegisteredTarget>>::new();
        let mut explicit_resolution_routes = ExplicitResolutionRoutes::new();
        let mut lookup_path_routes = LookupPathRoutes::new();
        let mut url_resolution_routes =
            BTreeMap::<String, BTreeMap<String, RegisteredTarget>>::new();
        let mut route_count = 0;
        let mut missing_routes = 0;
        let mut resolution_route_count = 0;
        let mut missing_resolution_routes = 0;
        let mut url_resolution_route_count = 0;
        let mut missing_url_resolution_routes = 0;
        for edge in &report.edges {
            if edge.state == EdgeState::TypeOnly {
                continue;
            }
            let importer = identities.get(&edge.importer).ok_or_else(invalid_graph)?;
            let specifier = edge.specifier.as_ref().ok_or_else(invalid_graph)?;
            let style = RequestStyle::for_load(edge.kind);
            if matches!(
                edge.commonjs_search.as_ref(),
                Some(CommonJsSearch::LookupPaths)
            ) {
                if !modules.contains_key(importer) {
                    return Err(invalid_graph());
                }
                let target =
                    match builtin_targets.get(&(edge.importer.clone(), style, specifier.clone())) {
                        Some((id, _)) => LookupPathTarget::Builtin { id: id.clone() },
                        None => LookupPathTarget::Directories,
                    };
                let requests = lookup_path_routes.entry(importer.clone()).or_default();
                if let Some(previous) = requests.get(specifier) {
                    if previous != &target {
                        return Err(invalid_graph());
                    }
                    continue;
                }
                resolution_route_count += 1;
                requests.insert(specifier.clone(), target);
                continue;
            }
            if style == RequestStyle::ImportMetaResolve {
                if !modules.contains_key(importer) {
                    return Err(invalid_graph());
                }
                let target = if let Some(url) = &edge.resolved_url {
                    let id = url_target_id(&report.input_hash, url);
                    if !url_resolutions.contains_key(&id) {
                        return Err(invalid_graph());
                    }
                    RegisteredTarget::Module { id }
                } else {
                    RegisteredTarget::Missing {
                        error: edge.error.clone().ok_or_else(invalid_graph)?,
                    }
                };
                let requests = url_resolution_routes.entry(importer.clone()).or_default();
                if let Some(previous) = requests.get(specifier) {
                    if previous != &target {
                        return Err(invalid_graph());
                    }
                    continue;
                }
                missing_url_resolution_routes +=
                    usize::from(matches!(target, RegisteredTarget::Missing { .. }));
                url_resolution_route_count += 1;
                requests.insert(specifier.clone(), target);
                continue;
            }
            let target = match edge.state {
                EdgeState::RuntimeRequired
                    if style == RequestStyle::RequireResolve
                        && missing_builtin_resolutions
                            .contains_key(&(edge.importer.clone(), specifier.clone())) =>
                {
                    RegisteredTarget::Missing {
                        error: missing_builtin_resolutions
                            .get(&(edge.importer.clone(), specifier.clone()))
                            .ok_or_else(invalid_graph)?
                            .clone(),
                    }
                }
                EdgeState::RuntimeRequired => RegisteredTarget::Module {
                    id: builtin_targets
                        .get(&(edge.importer.clone(), style, specifier.clone()))
                        .ok_or_else(invalid_graph)?
                        .0
                        .clone(),
                },
                EdgeState::Unresolved => RegisteredTarget::Missing {
                    error: edge.error.clone().ok_or_else(invalid_graph)?,
                },
                _ => RegisteredTarget::Module {
                    id: identities
                        .get(edge.target.as_ref().ok_or_else(invalid_graph)?)
                        .ok_or_else(invalid_graph)?
                        .clone(),
                },
            };
            if style == RequestStyle::RequireResolve {
                if let RegisteredTarget::Module { id } = &target
                    && !resolutions.contains_key(id)
                {
                    return Err(invalid_graph());
                }
                if !modules.contains_key(importer) {
                    return Err(invalid_graph());
                }
                if let Some(CommonJsSearch::Paths { paths }) = &edge.commonjs_search {
                    let by_paths = explicit_resolution_routes
                        .entry(importer.clone())
                        .or_default()
                        .entry(specifier.clone())
                        .or_default();
                    if let Some(previous) = by_paths.get(paths) {
                        if previous != &target {
                            return Err(invalid_graph());
                        }
                        continue;
                    }
                    missing_resolution_routes +=
                        usize::from(matches!(target, RegisteredTarget::Missing { .. }));
                    resolution_route_count += 1;
                    by_paths.insert(paths.clone(), target);
                    continue;
                }
                let selected_routes = if edge.dirname_request {
                    &mut dirname_resolution_routes
                } else if edge.normalized_dirname_request {
                    &mut normalized_dirname_resolution_routes
                } else {
                    &mut resolution_routes
                };
                let by_specifier = selected_routes.entry(importer.clone()).or_default();
                if let Some(previous) = by_specifier.get(specifier) {
                    if previous != &target {
                        return Err(invalid_graph());
                    }
                    continue;
                }
                missing_resolution_routes +=
                    usize::from(matches!(target, RegisteredTarget::Missing { .. }));
                resolution_route_count += 1;
                by_specifier.insert(specifier.clone(), target);
                continue;
            }
            if let RegisteredTarget::Module { id } = &target
                && !modules.contains_key(id)
            {
                return Err(invalid_graph());
            }
            let selected_routes = if edge.dirname_request {
                &mut dirname_routes
            } else if edge.normalized_dirname_request {
                &mut normalized_dirname_routes
            } else if edge.resolved_filename_request.is_some() {
                &mut resolved_filename_routes
            } else {
                &mut routes
            };
            let by_attributes = selected_routes
                .entry(importer.clone())
                .or_default()
                .entry(style)
                .or_default()
                .entry(specifier.clone())
                .or_default();
            if let Some(previous) = by_attributes.get(&edge.import_attributes) {
                if previous != &target {
                    return Err(invalid_graph());
                }
                continue;
            }
            by_attributes.insert(edge.import_attributes.clone(), target.clone());
            route_count += 1;
            missing_routes += usize::from(matches!(target, RegisteredTarget::Missing { .. }));
            modules
                .get_mut(importer)
                .ok_or_else(invalid_graph)?
                .dependencies
                .push(RegisteredDependency {
                    specifier: specifier.clone(),
                    dirname_request: edge.dirname_request,
                    normalized_dirname_request: edge.normalized_dirname_request,
                    resolved_filename_request: edge.resolved_filename_request.is_some(),
                    style,
                    import_attributes: edge.import_attributes.clone(),
                    target,
                });
        }
        let entrypoint = identities
            .get(&report.resolved_entrypoint)
            .ok_or_else(invalid_graph)?
            .clone();
        let summary = RegistrySummary {
            schema_version: "franken-node/sealed-module-registry/v3",
            graph_input_hash: report.input_hash.clone(),
            entrypoint,
            modules: modules.len(),
            routes: route_count,
            missing_routes,
            resolution_targets: resolutions.len(),
            resolution_routes: resolution_route_count,
            missing_resolution_routes,
            url_resolution_targets: url_resolutions.len(),
            url_resolution_routes: url_resolution_route_count,
            missing_url_resolution_routes,
            execution_performed: false,
            policy_admission_performed: false,
        };
        Ok(Self {
            summary,
            modules,
            routes,
            dirname_routes,
            normalized_dirname_routes,
            resolved_filename_routes,
            resolutions,
            resolution_routes,
            dirname_resolution_routes,
            normalized_dirname_resolution_routes,
            explicit_resolution_routes,
            lookup_path_routes,
            url_resolutions,
            url_resolution_routes,
        })
    }

    pub fn summary(&self) -> &RegistrySummary {
        &self.summary
    }
    pub fn entrypoint(&self) -> &str {
        &self.summary.entrypoint
    }
    pub fn entry_style(&self) -> RequestStyle {
        self.modules[&self.summary.entrypoint].kind.entry_style()
    }

    /// Immutable module inventory for preparing bounded engine-side caches.
    /// Enumeration, like lookup, confers no policy or execution authority.
    pub fn modules(&self) -> impl ExactSizeIterator<Item = &RegisteredModule> {
        self.modules.values()
    }

    /// Source-free identities selected by captured filename lookups.
    pub fn resolutions(&self) -> impl ExactSizeIterator<Item = &RegisteredResolution> {
        self.resolutions.values()
    }

    /// Source-free URL results. A file URL can describe an absent path or a
    /// directory; this inventory must never become an executable-source cache.
    pub fn url_resolutions(&self) -> impl ExactSizeIterator<Item = &RegisteredUrlResolution> {
        self.url_resolutions.values()
    }

    /// Resolve only an exact captured import.meta.resolve route. Filename
    /// lookup and executable import routes cannot lend their authority here.
    pub fn lookup_url_resolution(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredUrlResolution> {
        validate_specifier(specifier)?;
        let importer = referrer.ok_or_else(|| {
            error(
                "ERR_MODULE_REGISTRY_ENTRY",
                "URL lookup requires a captured source referrer",
            )
        })?;
        if !self.modules.contains_key(importer) {
            return Err(error(
                "ERR_MODULE_REGISTRY_REFERRER",
                "referrer does not belong to this sealed graph",
            ));
        }
        let target = self
            .url_resolution_routes
            .get(importer)
            .and_then(|requests| requests.get(specifier))
            .ok_or_else(|| {
                error(
                    "ERR_MODULE_REGISTRY_ROUTE",
                    "URL lookup was not captured for this importer",
                )
            })?;
        match target {
            RegisteredTarget::Module { id } => {
                self.url_resolutions.get(id).ok_or_else(invalid_graph)
            }
            RegisteredTarget::Missing { error } => Err(error.clone()),
        }
    }

    /// Resolve only an exact captured require.resolve route. A matching load
    /// route, canonical target ID, other referrer, or alternate spelling cannot
    /// substitute for that captured request. The result grants no load permit.
    pub fn lookup_resolution(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredResolution> {
        self.lookup_filename(referrer, specifier, false, false)
    }

    /// Look up a proved dirname-derived filename request by its captured
    /// relative suffix. The embedding adapter must separately prove the
    /// runtime absolute dirname; this result never grants executable loading.
    pub fn lookup_dirname_resolution(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredResolution> {
        self.lookup_filename(referrer, specifier, true, false)
    }

    /// Select only the exact normalized project-relative path captured from a
    /// native path function. The embedding adapter authenticates the absolute
    /// project prefix; this lookup remains separate from executable loading.
    pub fn lookup_normalized_dirname_resolution(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredResolution> {
        self.lookup_filename(referrer, specifier, false, true)
    }

    fn lookup_filename(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        dirname_request: bool,
        normalized_dirname_request: bool,
    ) -> Result<&RegisteredResolution> {
        if dirname_request && normalized_dirname_request {
            return Err(invalid_graph());
        }
        validate_specifier(specifier)?;
        let importer = referrer.ok_or_else(|| {
            error(
                "ERR_MODULE_REGISTRY_ENTRY",
                "filename lookup requires a captured source referrer",
            )
        })?;
        if !self.modules.contains_key(importer) {
            return Err(error(
                "ERR_MODULE_REGISTRY_REFERRER",
                "referrer does not belong to this sealed graph",
            ));
        }
        let routes = if dirname_request {
            &self.dirname_resolution_routes
        } else if normalized_dirname_request {
            &self.normalized_dirname_resolution_routes
        } else {
            &self.resolution_routes
        };
        let target = routes
            .get(importer)
            .and_then(|requests| requests.get(specifier))
            .ok_or_else(|| {
                error(
                    "ERR_MODULE_REGISTRY_ROUTE",
                    "filename lookup was not captured for this importer",
                )
            })?;
        match target {
            RegisteredTarget::Module { id } => self.resolutions.get(id).ok_or_else(invalid_graph),
            RegisteredTarget::Missing { error } => Err(error.clone()),
        }
    }

    /// Explicit search roots retain their order and remain a distinct authority
    /// from ordinary require.resolve, including an empty root vector.
    pub fn lookup_resolution_from_paths(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        paths: &[String],
    ) -> Result<&RegisteredResolution> {
        validate_specifier(specifier)?;
        super::super::validate_search_paths(paths)?;
        let importer = self.metadata_importer(referrer)?;
        let target = self
            .explicit_resolution_routes
            .get(importer)
            .and_then(|requests| requests.get(specifier))
            .and_then(|requests| requests.get(paths))
            .ok_or_else(|| {
                error(
                    "ERR_MODULE_REGISTRY_ROUTE",
                    "ordered filename search roots were not captured for this importer",
                )
            })?;
        match target {
            RegisteredTarget::Module { id } => self.resolutions.get(id).ok_or_else(invalid_graph),
            RegisteredTarget::Missing { error } => Err(error.clone()),
        }
    }

    /// Return only captured directory metadata. Enumeration cannot authorize
    /// an ordinary filename lookup, a new root vector, or a module load.
    pub fn lookup_paths(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<RegisteredLookupPaths<'_>> {
        validate_specifier(specifier)?;
        let importer = self.metadata_importer(referrer)?;
        let target = self
            .lookup_path_routes
            .get(importer)
            .and_then(|requests| requests.get(specifier))
            .ok_or_else(|| {
                error(
                    "ERR_MODULE_REGISTRY_ROUTE",
                    "lookup directories were not captured for this importer",
                )
            })?;
        match target {
            LookupPathTarget::Builtin { id } => self
                .resolutions
                .get(id)
                .map(RegisteredLookupPaths::Builtin)
                .ok_or_else(invalid_graph),
            LookupPathTarget::Directories => {
                let module = self.modules.get(importer).ok_or_else(invalid_graph)?;
                Ok(RegisteredLookupPaths::Directories(
                    super::super::commonjs_lookup_paths(
                        super::parent(&module.origin.path),
                        specifier,
                    )?,
                ))
            }
        }
    }

    pub fn has_commonjs_search_routes(&self) -> bool {
        !self.explicit_resolution_routes.is_empty() || !self.lookup_path_routes.is_empty()
    }

    fn metadata_importer<'a>(&self, referrer: Option<&'a str>) -> Result<&'a str> {
        let importer = referrer.ok_or_else(|| {
            error(
                "ERR_MODULE_REGISTRY_ENTRY",
                "CommonJS metadata requires a captured source referrer",
            )
        })?;
        if !self.modules.contains_key(importer) {
            return Err(error(
                "ERR_MODULE_REGISTRY_REFERRER",
                "referrer does not belong to this sealed graph",
            ));
        }
        Ok(importer)
    }

    /// Data lookup only. This never confers an execution/capability permit.
    /// With no referrer, only the exact entrypoint ID and its admitted style
    /// are accepted. With a referrer, even a known target's canonical ID cannot
    /// bypass the recorded importer/style/specifier route.
    pub fn lookup(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        style: RequestStyle,
    ) -> Result<&RegisteredModule> {
        self.lookup_with_attributes(referrer, specifier, style, &EMPTY_IMPORT_ATTRIBUTES)
    }

    /// Select a route by its complete decoded attribute map. A typed import
    /// cannot authorize an untyped request, including after the target is cached.
    pub fn lookup_with_attributes(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        style: RequestStyle,
        import_attributes: &ImportAttributes,
    ) -> Result<&RegisteredModule> {
        self.lookup_source(
            referrer,
            specifier,
            style,
            import_attributes,
            SourceRequestOrigin::Literal,
        )
    }

    /// Select only the dirname-origin CommonJS table. Ordinary relative
    /// requests, filename metadata and other importers cannot borrow it.
    /// Native embedders must first verify the installed absolute origin.
    pub fn lookup_dirname(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredModule> {
        self.lookup_source(
            referrer,
            specifier,
            RequestStyle::Require,
            &EMPTY_IMPORT_ATTRIBUTES,
            SourceRequestOrigin::Dirname,
        )
    }

    /// Normalized native-path results never borrow ordinary relative or raw
    /// dirname-concatenation authority, including after their target is cached.
    pub fn lookup_normalized_dirname(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredModule> {
        self.lookup_source(
            referrer,
            specifier,
            RequestStyle::Require,
            &EMPTY_IMPORT_ATTRIBUTES,
            SourceRequestOrigin::NormalizedDirname,
        )
    }

    /// Select only a captured require(require.resolve(...)) filename load.
    /// The installed adapter must authenticate its exact absolute spelling.
    pub fn lookup_resolved_filename(
        &self,
        referrer: Option<&str>,
        specifier: &str,
    ) -> Result<&RegisteredModule> {
        self.lookup_source(
            referrer,
            specifier,
            RequestStyle::Require,
            &EMPTY_IMPORT_ATTRIBUTES,
            SourceRequestOrigin::ResolvedFilename,
        )
    }

    pub(super) fn has_resolved_filename_request(&self, referrer: &str, specifier: &str) -> bool {
        self.resolved_filename_routes
            .get(referrer)
            .and_then(|styles| styles.get(&RequestStyle::Require))
            .and_then(|requests| requests.get(specifier))
            .is_some_and(|attributes| attributes.contains_key(&EMPTY_IMPORT_ATTRIBUTES))
    }

    /// Route existence only, including captured missing targets. The rooted
    /// adapter uses this to select the authenticated spelling before lookup;
    /// neither target delivery nor policy authorization is cached here.
    pub(super) fn has_normalized_dirname_request(
        &self,
        referrer: &str,
        specifier: &str,
        style: RequestStyle,
    ) -> bool {
        match style {
            RequestStyle::Require => self
                .normalized_dirname_routes
                .get(referrer)
                .and_then(|styles| styles.get(&style))
                .and_then(|requests| requests.get(specifier))
                .is_some_and(|attributes| attributes.contains_key(&EMPTY_IMPORT_ATTRIBUTES)),
            RequestStyle::RequireResolve => self
                .normalized_dirname_resolution_routes
                .get(referrer)
                .is_some_and(|requests| requests.contains_key(specifier)),
            _ => false,
        }
    }

    pub(super) fn source_origin(&self, referrer: Option<&str>) -> Result<&ModuleId> {
        let importer = self.metadata_importer(referrer)?;
        let module = self.modules.get(importer).ok_or_else(invalid_graph)?;
        if module.kind() == ModuleKind::NativeBuiltin {
            return Err(invalid_graph());
        }
        Ok(module.origin())
    }

    fn lookup_source(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        style: RequestStyle,
        import_attributes: &ImportAttributes,
        origin: SourceRequestOrigin,
    ) -> Result<&RegisteredModule> {
        validate_specifier(specifier)?;
        super::import_attributes::validate(import_attributes)?;
        if matches!(
            style,
            RequestStyle::RequireResolve | RequestStyle::ImportMetaResolve
        ) {
            return Err(error(
                "ERR_MODULE_REGISTRY_ROUTE",
                "metadata lookup cannot deliver executable source",
            ));
        }
        let id = match referrer {
            None if specifier == self.entrypoint()
                && style == self.entry_style()
                && import_attributes.is_empty()
                && origin == SourceRequestOrigin::Literal =>
            {
                self.entrypoint()
            }
            None => {
                return Err(error(
                    "ERR_MODULE_REGISTRY_ENTRY",
                    "only the sealed entrypoint may be requested without a referrer",
                ));
            }
            Some(importer) => {
                if !self.modules.contains_key(importer) {
                    return Err(error(
                        "ERR_MODULE_REGISTRY_REFERRER",
                        "referrer does not belong to this sealed graph",
                    ));
                }
                let routes = match origin {
                    SourceRequestOrigin::Literal => &self.routes,
                    SourceRequestOrigin::Dirname => &self.dirname_routes,
                    SourceRequestOrigin::NormalizedDirname => &self.normalized_dirname_routes,
                    SourceRequestOrigin::ResolvedFilename => &self.resolved_filename_routes,
                };
                let target = routes
                    .get(importer)
                    .and_then(|styles| styles.get(&style))
                    .and_then(|specifiers| specifiers.get(specifier))
                    .and_then(|attributes| attributes.get(import_attributes))
                    .ok_or_else(|| {
                        error(
                            "ERR_MODULE_REGISTRY_ROUTE",
                            "module request was not captured for this importer, load style and attributes",
                        )
                    })?;
                match target {
                    RegisteredTarget::Module { id } => id.as_str(),
                    RegisteredTarget::Missing { error } => return Err(error.clone()),
                }
            }
        };
        self.modules.get(id).ok_or_else(invalid_graph)
    }

    /// Borrowed breadth-first routes with O(modules) retained traversal state.
    /// Initial request validation happens before the iterator is returned.
    /// Every distinct incoming route is yielded, including cycle back-edges.
    pub fn walk_requests<'a>(
        &'a self,
        referrer: Option<&'a str>,
        specifier: &'a str,
        style: RequestStyle,
    ) -> Result<ReachableRequests<'a>> {
        self.walk_requests_with_attributes(referrer, specifier, style, &EMPTY_IMPORT_ATTRIBUTES)
    }

    /// Traverse complete request identities without allocating request strings
    /// or attribute maps at each edge. Target identity deduplication is separate.
    pub fn walk_requests_with_attributes<'a>(
        &'a self,
        referrer: Option<&'a str>,
        specifier: &'a str,
        style: RequestStyle,
        import_attributes: &'a ImportAttributes,
    ) -> Result<ReachableRequests<'a>> {
        self.walk_source_requests(
            referrer,
            specifier,
            style,
            import_attributes,
            SourceRequestOrigin::Literal,
        )
    }

    pub(super) fn walk_source_requests<'a>(
        &'a self,
        referrer: Option<&'a str>,
        specifier: &'a str,
        style: RequestStyle,
        import_attributes: &'a ImportAttributes,
        origin: SourceRequestOrigin,
    ) -> Result<ReachableRequests<'a>> {
        let module = self.lookup_source(referrer, specifier, style, import_attributes, origin)?;
        Ok(ReachableRequests {
            registry: self,
            entry: Some(RegisteredRequest {
                referrer,
                specifier,
                dirname_request: origin == SourceRequestOrigin::Dirname,
                normalized_dirname_request: origin == SourceRequestOrigin::NormalizedDirname,
                resolved_filename_request: origin == SourceRequestOrigin::ResolvedFilename,
                style,
                import_attributes,
                module,
            }),
            pending: VecDeque::from([module]),
            scheduled: BTreeSet::from([module.id()]),
            current: None,
            failed: false,
        })
    }

    /// Deterministic breadth-first requests, not evaluation order. Each route
    /// is included once, even when the target was already reached by another
    /// importer. An engine adapter must authorize those edges BEFORE deduping
    /// its returned module list, so diamond/cycle edges cannot bypass policy.
    /// Consumers that can stop on denial should use `walk_requests` instead
    /// of allocating this complete owned projection.
    /// The final three tuple fields preserve dirname and resolved-filename
    /// authority; consumers must not relabel them as ordinary relative loads.
    #[allow(clippy::type_complexity)]
    pub fn reachable_requests(
        &self,
        referrer: Option<&str>,
        specifier: &str,
        style: RequestStyle,
    ) -> Result<
        Vec<(
            Option<String>,
            String,
            RequestStyle,
            ImportAttributes,
            bool,
            bool,
            bool,
        )>,
    > {
        self.walk_requests(referrer, specifier, style)?
            .map(|request| {
                request.map(|request| {
                    (
                        request.referrer.map(str::to_owned),
                        request.specifier.to_owned(),
                        request.style,
                        request.import_attributes.clone(),
                        request.dirname_request,
                        request.normalized_dirname_request,
                        request.resolved_filename_request,
                    )
                })
            })
            .collect()
    }
}

fn validate_specifier(specifier: &str) -> Result<()> {
    if specifier.is_empty() || specifier.len() > 4096 || specifier.chars().any(char::is_control) {
        return Err(error(
            "ERR_MODULE_REGISTRY_REQUEST",
            "invalid module request",
        ));
    }
    Ok(())
}

fn bounded_diagnostic_token(raw: &str, max_chars: usize) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(max_chars));
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if ch.is_control() {
            sanitized.push(' ');
        } else {
            sanitized.push(ch);
        }
    }
    if truncated {
        sanitized.push_str("...");
    }
    sanitized
}

fn invalid_graph() -> ResolutionError {
    error(
        "ERR_MODULE_REGISTRY_GRAPH",
        "captured source graph has inconsistent module identities or routes",
    )
}

fn resolved_filename_sites_valid(
    outer: &super::SourceSite,
    lookup: &super::SourceSite,
    binding: Option<&super::SourceSite>,
    source_bytes: usize,
) -> bool {
    let valid = |site: &super::SourceSite| {
        site.start_byte < site.end_byte
            && site.end_byte <= source_bytes
            && site.line > 0
            && site.column > 0
    };
    valid(outer)
        && valid(lookup)
        && match binding {
            Some(declaration) => {
                valid(declaration)
                    && declaration.start_byte < lookup.start_byte
                    && lookup.end_byte <= declaration.end_byte
                    && declaration.end_byte <= outer.start_byte
            }
            None => outer.start_byte < lookup.start_byte && lookup.end_byte < outer.end_byte,
        }
}

fn validate_url_target(target: &ResolutionUrl) -> Result<()> {
    match target {
        ResolutionUrl::File { id } => {
            if id.path.starts_with('/')
                || id.path.contains('\\')
                || id.path.chars().any(char::is_control)
                || id.path.split('/').any(|part| matches!(part, "." | ".."))
                || (!id.url_suffix.is_empty()
                    && !id.url_suffix.starts_with('?')
                    && !id.url_suffix.starts_with('#'))
                || id.url_suffix.chars().any(char::is_control)
            {
                return Err(invalid_graph());
            }
        }
        ResolutionUrl::Absolute { url } => {
            let parsed = url::Url::parse(url).map_err(|_| invalid_graph())?;
            // File URLs need a sealed project-relative location. A literal
            // absolute file URL cannot bypass the capture's root boundary.
            if parsed.scheme() == "file" || parsed.as_str() != url {
                return Err(invalid_graph());
            }
        }
    }
    Ok(())
}

fn url_target_id(graph_hash: &str, target: &ResolutionUrl) -> String {
    match target {
        ResolutionUrl::File { id } => canonical_id(graph_hash, id),
        ResolutionUrl::Absolute { url } => {
            let mut digest = Sha256::new();
            digest.update(URL_ID_DOMAIN);
            for part in [graph_hash, url] {
                digest.update((part.len() as u64).to_le_bytes());
                digest.update(part.as_bytes());
            }
            format!("franken-captured-url:{}", hex::encode(digest.finalize()))
        }
    }
}

fn native_builtin_id(graph_hash: &str, name: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(BUILTIN_ID_DOMAIN);
    for part in [graph_hash, name] {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part.as_bytes());
    }
    format!(
        "franken-captured-builtin:{}",
        hex::encode(digest.finalize())
    )
}

fn canonical_id(graph_hash: &str, id: &ModuleId) -> String {
    let mut digest = Sha256::new();
    digest.update(ID_DOMAIN);
    for part in [graph_hash, &id.path, &id.url_suffix] {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part.as_bytes());
    }
    format!("franken-captured:{}", hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::super::{GraphOptions, capsule, capture};
    use super::*;
    use std::path::Path;

    fn put(root: &Path, path: &str, source: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    fn registry(root: &Path, entry: &str) -> PinnedModuleRegistry {
        let graph = capture(root, entry, GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        PinnedModuleRegistry::new(graph, &pin).ok().unwrap()
    }
    fn entry(registry: &PinnedModuleRegistry) -> &RegisteredModule {
        registry
            .lookup(None, registry.entrypoint(), registry.entry_style())
            .ok()
            .unwrap()
    }

    #[test]
    fn resolved_filename_loads_keep_separate_caller_and_purpose_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require(require.resolve('pkg')); require.resolve('./metadata-only.cjs'); require('./side.cjs');",
        );
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"exports":{".":"./lib/main.cjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/pkg/lib/main.cjs",
            "module.exports = 42;",
        );
        put(
            root.path(),
            "metadata-only.cjs",
            "require('./never-captured.cjs');",
        );
        put(root.path(), "side.cjs", "module.exports = 'side';");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = captured.report().input_hash.clone();
        let encoded = capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "node_modules/pkg/lib/main.cjs",
            "throw Error('changed');",
        );
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let registry = PinnedModuleRegistry::new(replay, &pin).ok().unwrap();
        assert_eq!(registry.summary().modules, 3);
        assert_eq!(registry.summary().resolution_targets, 2);
        let importer = registry.entrypoint();
        let canonical_request = "./node_modules/pkg/lib/main.cjs";
        let loaded = registry
            .lookup_resolved_filename(Some(importer), canonical_request)
            .unwrap();
        assert_eq!(loaded.source(), "module.exports = 42;");
        assert_eq!(
            registry
                .lookup_resolution(Some(importer), "pkg")
                .unwrap()
                .id(),
            loaded.id()
        );
        let side = registry
            .lookup(Some(importer), "./side.cjs", RequestStyle::Require)
            .unwrap();
        for (caller, request) in [
            (importer, "./metadata-only.cjs"),
            (importer, "./side.cjs"),
            (side.id(), canonical_request),
            (loaded.id(), canonical_request),
            (importer, "./node_modules/pkg/lib/./main.cjs"),
        ] {
            assert_eq!(
                registry
                    .lookup_resolved_filename(Some(caller), request)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        for request in [canonical_request, "pkg"] {
            assert_eq!(
                registry
                    .lookup(Some(importer), request, RequestStyle::Require)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        assert!(
            registry
                .lookup_dirname(Some(importer), canonical_request)
                .is_err()
        );
        assert!(
            registry
                .lookup_normalized_dirname(Some(importer), canonical_request)
                .is_err()
        );
        assert!(
            registry
                .lookup_resolution(Some(importer), canonical_request)
                .is_err()
        );
        let routes = registry
            .reachable_requests(None, importer, RequestStyle::Require)
            .unwrap();
        assert_eq!(routes.len(), 3);
        let derived = routes
            .iter()
            .find(|route| route.1 == canonical_request)
            .unwrap();
        assert!(!derived.4 && !derived.5 && derived.6);
        assert!(
            entry(&registry)
                .dependencies()
                .iter()
                .any(|dependency| dependency.resolved_filename_request)
        );
    }

    #[test]
    fn resolved_filename_provenance_is_checked_before_source_preparation() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require(require.resolve('./dep.cjs')); require('./other.cjs');",
        );
        put(root.path(), "dep.cjs", "module.exports = 1;");
        put(root.path(), "other.cjs", "module.exports = 2;");
        for mutation in 0..10 {
            let mut graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let index = graph
                .report
                .edges
                .iter()
                .position(|edge| edge.resolved_filename_request.is_some())
                .unwrap();
            let edge = &mut graph.report.edges[index];
            match mutation {
                0 => edge.resolved_filename_request.as_mut().unwrap().column += 1,
                1 => edge.specifier = Some("./other.cjs".to_owned()),
                2 => {
                    edge.target.as_mut().unwrap().path = "other.cjs".to_owned();
                    edge.specifier = Some("./other.cjs".to_owned());
                }
                3 => edge.dirname_request = true,
                4 => edge.normalized_dirname_request = true,
                5 => edge.conditions.push("uncaptured".to_owned()),
                6 => {
                    edge.resolved_filename_request.as_mut().unwrap().start_byte =
                        edge.site.start_byte
                }
                7 => edge.deferred_or_conditional = false,
                8 => {
                    graph
                        .report
                        .edges
                        .iter_mut()
                        .find(|edge| edge.kind == LoadKind::RequireResolve)
                        .unwrap()
                        .deferred_or_conditional = false;
                }
                _ => graph
                    .report
                    .edges
                    .retain(|edge| edge.kind != LoadKind::RequireResolve),
            }
            let prepared = std::cell::Cell::new(false);
            let failure = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(true);
                    Ok(ModuleKind::CommonJs)
                },
                |_, _| Ok(None),
            )
            .err()
            .unwrap();
            assert_eq!(
                failure.code, "ERR_MODULE_REGISTRY_GRAPH",
                "mutation {mutation}"
            );
            assert!(
                !prepared.get(),
                "mutation {mutation} reached source preparation"
            );
        }
    }

    #[test]
    fn stored_resolved_filenames_replay_with_exact_caller_and_load_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "const filename = require.resolve('./dep.cjs'); require(filename); require(filename); require.resolve('./metadata-only.cjs'); require('./side.cjs');",
        );
        put(root.path(), "dep.cjs", "module.exports = 42;");
        put(
            root.path(),
            "metadata-only.cjs",
            "require('./not-captured.cjs');",
        );
        put(root.path(), "side.cjs", "module.exports = 'side';");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = captured.report().input_hash.clone();
        let stored: Vec<_> = captured
            .report()
            .edges
            .iter()
            .filter(|edge| edge.resolved_filename_binding.is_some())
            .collect();
        assert_eq!(stored.len(), 2);
        assert_eq!(
            stored[0].resolved_filename_binding,
            stored[1].resolved_filename_binding
        );
        assert_eq!(
            stored[0].resolved_filename_request,
            stored[1].resolved_filename_request
        );
        let encoded = capsule::encode(&captured).unwrap();
        put(
            root.path(),
            "dep.cjs",
            "throw Error('live source replaced');",
        );
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let registry = PinnedModuleRegistry::new(replay, &pin).ok().unwrap();
        let caller = registry.entrypoint();
        let loaded = registry
            .lookup_resolved_filename(Some(caller), "./dep.cjs")
            .unwrap();
        assert_eq!(loaded.source(), "module.exports = 42;");
        assert_eq!(
            loaded.id(),
            registry
                .lookup_resolution(Some(caller), "./dep.cjs")
                .unwrap()
                .id()
        );
        assert_eq!(registry.summary().modules, 3);
        assert!(
            registry
                .lookup(Some(caller), "./dep.cjs", RequestStyle::Require)
                .is_err()
        );
        assert!(
            registry
                .lookup_resolved_filename(Some(caller), "./metadata-only.cjs")
                .is_err()
        );
        assert!(
            registry
                .lookup_resolved_filename(Some(loaded.id()), "./dep.cjs")
                .is_err()
        );
        let side = registry
            .lookup(Some(caller), "./side.cjs", RequestStyle::Require)
            .unwrap();
        assert!(
            registry
                .lookup_resolved_filename(Some(side.id()), "./dep.cjs")
                .is_err()
        );
    }

    #[test]
    fn stored_filename_provenance_rejects_missing_reordered_or_substituted_origins() {
        let root = tempfile::tempdir().unwrap();
        let source = "const filename = require.resolve('./dep.cjs'); require(filename); require('./other.cjs');";
        put(root.path(), "app.cjs", source);
        put(root.path(), "dep.cjs", "module.exports = 1;");
        put(root.path(), "other.cjs", "module.exports = 2;");
        for mutation in 0..16 {
            let mut graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let index = graph
                .report
                .edges
                .iter()
                .position(|edge| edge.resolved_filename_binding.is_some())
                .unwrap();
            let edge = &mut graph.report.edges[index];
            let lookup = edge.resolved_filename_request.clone().unwrap();
            let binding = edge.resolved_filename_binding.clone().unwrap();
            match mutation {
                0 => edge.resolved_filename_binding = None,
                1 => edge.resolved_filename_request = None,
                2 => {
                    edge.resolved_filename_binding.as_mut().unwrap().start_byte = lookup.start_byte
                }
                3 => {
                    edge.resolved_filename_binding.as_mut().unwrap().end_byte = lookup.end_byte - 1
                }
                4 => {
                    edge.resolved_filename_binding.as_mut().unwrap().end_byte =
                        edge.site.start_byte + 1
                }
                5 => edge.resolved_filename_binding.as_mut().unwrap().line = 0,
                6 => edge.resolved_filename_binding.as_mut().unwrap().column = 0,
                7 => edge.resolved_filename_binding.as_mut().unwrap().end_byte = source.len() + 1,
                8 => edge.resolved_filename_request.as_mut().unwrap().column += 1,
                9 => {
                    edge.target.as_mut().unwrap().path = "other.cjs".to_owned();
                    edge.specifier = Some("./other.cjs".to_owned());
                }
                10 => edge.conditions.push("uncaptured".to_owned()),
                11 => graph
                    .report
                    .edges
                    .retain(|edge| edge.kind != LoadKind::RequireResolve),
                12 => edge.importer.path = "other.cjs".to_owned(),
                13 => {
                    graph.report.schema_version = "franken-node/module-source-graph/v2".to_owned()
                }
                14 => {
                    graph
                        .report
                        .edges
                        .iter_mut()
                        .find(|edge| edge.kind == LoadKind::RequireResolve)
                        .unwrap()
                        .resolved_filename_binding = Some(binding);
                }
                _ => edge.deferred_or_conditional = false,
            }
            let prepared = std::cell::Cell::new(false);
            let failure = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(true);
                    Ok(ModuleKind::CommonJs)
                },
                |_, _| Ok(None),
            )
            .err()
            .unwrap();
            assert_eq!(
                failure.code, "ERR_MODULE_REGISTRY_GRAPH",
                "mutation {mutation}"
            );
            assert!(
                !prepared.get(),
                "mutation {mutation} reached source preparation"
            );
        }
    }

    #[test]
    fn orphan_filename_bindings_are_invalid_even_in_refused_or_legacy_graphs() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('./dep.cjs');");
        put(root.path(), "dep.cjs", "module.exports = 1;");
        for legacy in [false, true] {
            for refused in [false, true] {
                let mut graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
                let pin = graph.report().input_hash.clone();
                let edge = &mut graph.report.edges[0];
                edge.resolved_filename_binding = Some(edge.site.clone());
                if refused {
                    edge.state = EdgeState::NonLiteral;
                    edge.target = None;
                    edge.specifier = None;
                }
                if legacy {
                    graph.report.schema_version = "franken-node/module-source-graph/v2".to_owned();
                }
                let failure =
                    PinnedModuleRegistry::validate_source_closure(&graph, &pin, |_, _| Ok(None))
                        .err()
                        .unwrap();
                assert_eq!(
                    failure.code, "ERR_MODULE_REGISTRY_GRAPH",
                    "legacy={legacy} refused={refused}"
                );
            }
        }
    }

    #[test]
    fn missing_or_builtin_resolved_filename_loads_remain_incomplete() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "require(require.resolve('./missing.cjs'));",
            "require(require.resolve('node:path'));",
            "const filename = require.resolve('./missing.cjs'); require(filename);",
            "const filename = require.resolve('node:path'); require(filename);",
        ] {
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let failure = PinnedModuleRegistry::validate_source_closure(&graph, &pin, |_, _| {
                Ok(Some("node:path"))
            })
            .err()
            .unwrap();
            assert_eq!(failure.code, "ERR_MODULE_REGISTRY_INCOMPLETE", "{source}");
        }
    }

    #[test]
    fn source_closure_admission_preserves_native_and_sealed_missing_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('node:path'); try { require('optional-addon'); } catch (error) {} require('./side.cjs');",
        );
        put(root.path(), "side.cjs", "module.exports = 42;");
        let captured = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let capsule = capsule::encode(&captured).unwrap();
        let graph = capsule::replay(capsule.bytes(), capsule.digest()).unwrap();
        let pin = graph.report().input_hash.clone();
        let provider = |specifier: &str, _: RequestStyle| {
            Ok((specifier == "node:path").then_some("node:path"))
        };
        let closure =
            PinnedModuleRegistry::validate_source_closure(&graph, &pin, provider).unwrap();
        assert!(!graph.report().fully_resolved);
        assert_eq!(closure.builtin_targets.len(), 1);
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            graph,
            &pin,
            |_, _, _| Ok(ModuleKind::CommonJs),
            provider,
        )
        .ok()
        .unwrap();
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "node:path",
                    RequestStyle::Require
                )
                .unwrap()
                .kind(),
            ModuleKind::NativeBuiltin
        );
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "optional-addon",
                    RequestStyle::Require
                )
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "optional-addon",
                    RequestStyle::Import
                )
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ROUTE"
        );
    }

    #[test]
    fn source_closure_admission_refuses_unknown_routes_before_source_preparation() {
        let root = tempfile::tempdir().unwrap();
        for source in [
            "import 'node:unimplemented';",
            "import 'node:path'; import './missing.mjs';",
            "import 'node:path'; import(request);",
            "import 'node:path'; const broken = ;",
        ] {
            put(root.path(), "app.mjs", source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                PinnedModuleRegistry::validate_source_closure(&graph, &pin, |specifier, _| Ok(
                    (specifier == "node:path").then_some("node:path")
                ))
                .err()
                .unwrap()
                .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
            assert_eq!(
                PinnedModuleRegistry::validate_source_closure(
                    &graph,
                    &format!("sha256:{}", "0".repeat(64)),
                    |_, _| panic!("pin must precede provider selection")
                )
                .err()
                .unwrap()
                .code,
                "ERR_MODULE_REGISTRY_PIN_MISMATCH"
            );
        }
    }

    #[test]
    fn incomplete_registry_errors_surface_actionable_diagnostics_and_unsupported_builtins() {
        let root = tempfile::tempdir().unwrap();
        let cases = [
            (
                "app.mjs",
                "import 'node:unimplemented';",
                "unsupported native builtin 'node:unimplemented' requested by app.mjs:1",
            ),
            (
                "app.mjs",
                "import './missing.mjs';",
                "unresolved static_import './missing.mjs' (ERR_MODULE_NOT_FOUND) in app.mjs:1",
            ),
            (
                "app.mjs",
                "import(request);",
                "non_literal dynamic_import in app.mjs:1",
            ),
            (
                "app.cjs",
                "const f = Function('return 1');\nconst g = eval;\nconst h = Function('return 2');\nconst k = eval;",
                "diagnostics: DYNAMIC_CODE_OR_LOADER at app.cjs:1, DYNAMIC_CODE_OR_LOADER at app.cjs:2, DYNAMIC_CODE_OR_LOADER at app.cjs:3 (+1 more)",
            ),
        ];
        for (file, source, expected_fragment) in cases {
            put(root.path(), file, source);
            let graph = capture(root.path(), file, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let failure =
                PinnedModuleRegistry::validate_source_closure(&graph, &pin, |specifier, _| {
                    Ok((specifier == "node:path").then_some("node:path"))
                })
                .err()
                .expect("incomplete graph must fail closed");
            assert_eq!(failure.code, "ERR_MODULE_REGISTRY_INCOMPLETE", "{source}");
            assert!(
                failure.detail.starts_with(
                    "source delivery requires a closed, analyzed graph with engine-approved terminal requirements"
                ),
                "base message changed: {}",
                failure.detail
            );
            assert!(
                failure.detail.contains(expected_fragment),
                "expected {:?} in {:?}",
                expected_fragment,
                failure.detail
            );
        }
    }

    #[test]
    fn complete_attribute_maps_distinguish_routes_before_engine_format_admission() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
import first from './dep.mjs' with {color:'red',type:'json'};
import second from './dep.mjs' with {type:'json',color:'red'};
import third from './dep.mjs' with {color:'blue',type:'json'};
import('./dep.mjs', {with:{type:'json',color:'red'}});
import('./dep.mjs', {with:{color:'blue',type:'json'}});
"#,
        );
        put(root.path(), "dep.mjs", "export default 42;");
        // The registry preserves request authority. The engine subsequently
        // rejects these unsupported attributes and the non-JSON format.
        let registry = registry(root.path(), "app.mjs");
        assert_eq!(registry.summary().routes, 2);
        assert_eq!(entry(&registry).dependencies().len(), 2);
        let red = ImportAttributes::from([
            ("color".into(), "red".into()),
            ("type".into(), "json".into()),
        ]);
        let blue = ImportAttributes::from([
            ("color".into(), "blue".into()),
            ("type".into(), "json".into()),
        ]);
        let first = registry
            .lookup_with_attributes(
                Some(registry.entrypoint()),
                "./dep.mjs",
                RequestStyle::Import,
                &red,
            )
            .unwrap();
        let second = registry
            .lookup_with_attributes(
                Some(registry.entrypoint()),
                "./dep.mjs",
                RequestStyle::Import,
                &blue,
            )
            .unwrap();
        assert!(std::ptr::eq(first, second));
        for attributes in [
            ImportAttributes::new(),
            ImportAttributes::from([("type".into(), "json".into())]),
        ] {
            assert_eq!(
                registry
                    .lookup_with_attributes(
                        Some(registry.entrypoint()),
                        "./dep.mjs",
                        RequestStyle::Import,
                        &attributes
                    )
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        let requests = registry
            .reachable_requests(None, registry.entrypoint(), RequestStyle::Import)
            .unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].3, red);
        assert_eq!(requests[2].3, blue);
    }

    #[test]
    fn independent_pin_is_required_and_mismatch_precedes_graph_admission() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import 'missing';");
        for pin in ["", "sha256:x", &format!("sha256:{}", "A".repeat(64))] {
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            assert_eq!(
                PinnedModuleRegistry::new(graph, pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_PIN"
            );
        }
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert_eq!(
            PinnedModuleRegistry::new(graph, &format!("sha256:{}", "0".repeat(64)))
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_PIN_MISMATCH"
        );
    }

    #[test]
    fn incomplete_and_runtime_required_graphs_are_not_source_load_authority() {
        for source in [
            "import 'missing';",
            "import 'node:fs';",
            "require(variable);",
            "const x = ;",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE"
            );
        }
    }

    #[test]
    fn approved_builtin_imports_reexports_and_requires_keep_exact_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
            import { join } from 'node:path';
            export { basename } from 'path/posix';
            import('node:path/win32');
            import { encode } from 'node:querystring';
            import './consumer.cjs';
        "#,
        );
        put(
            root.path(),
            "consumer.cjs",
            "module.exports = require('path');",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        let pin = graph.report().input_hash.clone();
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            graph,
            &pin,
            |module, _, _| {
                Ok(if module.id.path.ends_with(".cjs") {
                    ModuleKind::CommonJs
                } else {
                    ModuleKind::EsModule
                })
            },
            |specifier, _| {
                Ok(match specifier {
                    "path" | "node:path" => Some("node:path"),
                    "path/posix" => Some("node:path/posix"),
                    "node:path/win32" => Some("node:path/win32"),
                    "node:querystring" => Some("node:querystring"),
                    _ => None,
                })
            },
        )
        .ok()
        .unwrap();
        assert_eq!(registry.summary().modules, 6);
        assert_eq!(registry.summary().routes, 6);
        assert_eq!(registry.summary().missing_routes, 0);
        let path = registry
            .lookup(
                Some(registry.entrypoint()),
                "node:path",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        let consumer = registry
            .lookup(
                Some(registry.entrypoint()),
                "./consumer.cjs",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        let required = registry
            .lookup(Some(consumer.id()), "path", RequestStyle::Require)
            .ok()
            .unwrap();
        assert_eq!(path.id(), required.id());
        let posix = registry
            .lookup(
                Some(registry.entrypoint()),
                "path/posix",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        let win32 = registry
            .lookup(
                Some(registry.entrypoint()),
                "node:path/win32",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        assert_ne!(path.id(), posix.id());
        assert_ne!(path.id(), win32.id());
        assert_ne!(posix.id(), win32.id());
        for module in [path, posix, win32] {
            assert_eq!(module.kind(), ModuleKind::NativeBuiltin);
            assert!(module.source().is_empty());
            assert!(module.dependencies().is_empty());
        }
        for (referrer, specifier, style) in [
            (registry.entrypoint(), "node:path", RequestStyle::Require),
            (registry.entrypoint(), "path", RequestStyle::Import),
            (
                registry.entrypoint(),
                "node:path/posix",
                RequestStyle::Import,
            ),
            (consumer.id(), "path", RequestStyle::Import),
            (consumer.id(), "node:path", RequestStyle::Require),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(referrer), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE",
                "{referrer} {specifier} {style:?}"
            );
        }
        let requests = registry
            .reachable_requests(None, registry.entrypoint(), RequestStyle::Import)
            .unwrap();
        assert_eq!(requests.len(), 7);
    }

    #[test]
    fn package_import_builtin_aliases_remain_scoped_pinned_and_closed() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "package.json",
            r##"{"imports":{"#shared":{"import":"path/posix","default":"events"},"#core/*":"*"}}"##,
        );
        put(
            root.path(),
            "app.mjs",
            "import '#shared'; export { basename } from '#shared'; import('#core/buffer'); import 'pkg';",
        );
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r##"{"exports":"./index.mjs","imports":{"#shared":"path/win32"}}"##,
        );
        put(
            root.path(),
            "node_modules/pkg/index.mjs",
            "import '#shared';",
        );
        put(
            root.path(),
            "node_modules/path/index.js",
            "throw new Error('builtin shadow');",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        assert!(
            !graph
                .report()
                .probes
                .iter()
                .any(|probe| probe.path.starts_with("node_modules/path"))
        );
        let aliases = graph
            .report()
            .edges
            .iter()
            .filter(|edge| {
                edge.specifier
                    .as_deref()
                    .is_some_and(|specifier| specifier.starts_with('#'))
            })
            .collect::<Vec<_>>();
        assert_eq!(aliases.len(), 4);
        assert!(aliases.iter().all(|edge| {
            edge.state == EdgeState::RuntimeRequired
                && edge.target.is_none()
                && edge.mappings.len() == 1
        }));
        let encoded = capsule::encode(&graph).unwrap();
        let admit = |graph, pin: &str| {
            PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                pin,
                |_, _, _| Ok(ModuleKind::EsModule),
                |specifier, style| {
                    if style != RequestStyle::Import {
                        return Ok(None);
                    }
                    Ok(match specifier {
                        "path/posix" => Some("node:path/posix"),
                        "path/win32" => Some("node:path/win32"),
                        "buffer" => Some("node:buffer"),
                        _ => None,
                    })
                },
            )
        };
        let registry = admit(graph, &pin).ok().unwrap();
        assert_eq!(registry.summary().modules, 5);
        assert_eq!(registry.summary().routes, 4);
        let package = registry
            .lookup(Some(registry.entrypoint()), "pkg", RequestStyle::Import)
            .unwrap();
        let root_alias = registry
            .lookup(Some(registry.entrypoint()), "#shared", RequestStyle::Import)
            .unwrap();
        let nested_alias = registry
            .lookup(Some(package.id()), "#shared", RequestStyle::Import)
            .unwrap();
        assert_eq!(root_alias.origin().path, "node:path/posix");
        assert_eq!(nested_alias.origin().path, "node:path/win32");
        assert_ne!(root_alias.id(), nested_alias.id());
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "#core/buffer",
                    RequestStyle::Import
                )
                .unwrap()
                .origin()
                .path,
            "node:buffer"
        );
        for (importer, specifier, style) in [
            (registry.entrypoint(), "#shared", RequestStyle::Require),
            (registry.entrypoint(), "path/posix", RequestStyle::Import),
            (
                registry.entrypoint(),
                "node:path/posix",
                RequestStyle::Import,
            ),
            (registry.entrypoint(), "#core/events", RequestStyle::Import),
            (package.id(), "#core/buffer", RequestStyle::Import),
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
        put(
            root.path(),
            "package.json",
            r##"{"imports":{"#shared":"events","#core/*":"*"}}"##,
        );
        let changed = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert_ne!(changed.report().input_hash, pin);
        assert_eq!(
            admit(changed, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_PIN_MISMATCH"
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = admit(replayed, &pin).ok().unwrap();
        assert_eq!(restored.summary(), registry.summary());
        assert_eq!(
            restored
                .lookup(Some(restored.entrypoint()), "#shared", RequestStyle::Import)
                .unwrap()
                .id(),
            root_alias.id()
        );
    }

    #[test]
    fn builtin_import_admission_still_rejects_unapproved_and_computed_loads() {
        use std::cell::Cell;
        for source in [
            "import 'node:fs';",
            "export * from 'node:fs';",
            "import('node:fs');",
            "import(variable);",
            "import 'node:path'; import(variable);",
            "require('node:path'); require(variable);",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.mjs", source);
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let prepared = Cell::new(false);
            let result = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(true);
                    Ok(ModuleKind::EsModule)
                },
                |specifier, _| Ok((specifier == "node:path").then_some("node:path")),
            );
            assert_eq!(
                result.err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
            assert!(!prepared.get(), "source preparation ran for {source}");
        }
    }

    #[test]
    fn captured_missing_require_routes_are_terminal_without_invented_modules() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
            try { module.exports = require('optional-addon'); }
            catch (error) { module.exports = require('./fallback.cjs'); }
            try { require.resolve('optional-addon'); } catch (error) {}
        "#,
        );
        put(root.path(), "fallback.cjs", "module.exports = 42;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        let pin = graph.report().input_hash.clone();
        let r = PinnedModuleRegistry::new(graph, &pin).ok().unwrap();
        assert_eq!(r.summary().graph_input_hash, pin);
        assert_eq!(r.summary().modules, 2);
        assert_eq!(r.summary().routes, 2);
        assert_eq!(r.summary().missing_routes, 1);
        assert_eq!(entry(&r).dependencies().len(), 2);
        assert!(matches!(
            entry(&r).dependencies()[0].target,
            RegisteredTarget::Missing { .. }
        ));
        for _ in 0..2 {
            let missing = r
                .lookup(
                    Some(r.entrypoint()),
                    "optional-addon",
                    RequestStyle::Require,
                )
                .err()
                .unwrap();
            assert_eq!(missing.code, "MODULE_NOT_FOUND");
        }
        assert_eq!(
            r.lookup(
                Some(r.entrypoint()),
                "./fallback.cjs",
                RequestStyle::Require
            )
            .ok()
            .unwrap()
            .source(),
            "module.exports = 42;"
        );
        for (specifier, style) in [
            ("optional-addon", RequestStyle::Import),
            ("different-addon", RequestStyle::Require),
            ("././fallback.cjs", RequestStyle::Require),
        ] {
            assert_eq!(
                r.lookup(Some(r.entrypoint()), specifier, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        let fallback = r
            .lookup(
                Some(r.entrypoint()),
                "./fallback.cjs",
                RequestStyle::Require,
            )
            .ok()
            .unwrap();
        assert_eq!(
            r.lookup(Some(fallback.id()), "optional-addon", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ROUTE"
        );
        let mut walk = r
            .walk_requests(None, r.entrypoint(), r.entry_style())
            .unwrap();
        assert!(walk.next().unwrap().is_ok());
        assert_eq!(walk.next().unwrap().err().unwrap().code, "MODULE_NOT_FOUND");
        assert!(walk.next().is_none());
        assert!(walk.next().is_none());
    }

    #[test]
    fn captured_package_map_errors_keep_exact_routes_and_survive_replay() {
        for (entrypoint, source, style) in [
            (
                "app.cjs",
                "try { require('pkg/private'); } catch (e) {} try { require.resolve('#optional'); } catch (e) {} require('./fallback.cjs');",
                RequestStyle::Require,
            ),
            (
                "app.mjs",
                "import('pkg/private').catch(e => e.code); import('#optional').catch(e => e.code); import './fallback.cjs';",
                RequestStyle::Import,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entrypoint, source);
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#present":"./fallback.cjs"}}"##,
            );
            put(root.path(), "fallback.cjs", "module.exports = 42;");
            put(
                root.path(),
                "node_modules/pkg/package.json",
                r#"{"exports":{".":"./index.cjs"}}"#,
            );
            put(
                root.path(),
                "node_modules/pkg/private.cjs",
                "throw new Error('private source');",
            );
            let graph = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved);
            assert!(graph.report().diagnostics.is_empty());
            assert_eq!(graph.report().modules.len(), 2);
            assert!(
                !graph
                    .report()
                    .probes
                    .iter()
                    .any(|probe| probe.path.ends_with("private.cjs"))
            );
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let registry = PinnedModuleRegistry::new(graph, &pin).ok().unwrap();
            assert_eq!(
                registry.summary().missing_routes,
                if style == RequestStyle::Require { 1 } else { 2 }
            );
            assert_eq!(
                registry.summary().missing_resolution_routes,
                usize::from(style == RequestStyle::Require)
            );

            // The host now admits both requests, but the reviewed registry
            // and replay capsule must retain their original package failures.
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#optional":"./fallback.cjs"}}"##,
            );
            put(
                root.path(),
                "node_modules/pkg/package.json",
                r#"{"exports":{"./private":"./private.cjs"}}"#,
            );
            let changed = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            assert!(changed.report().fully_resolved);
            assert_ne!(changed.report().input_hash, pin);
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let restored = PinnedModuleRegistry::new(replayed, &pin).ok().unwrap();
            for registry in [&registry, &restored] {
                for (request, expected) in [
                    ("pkg/private", "ERR_PACKAGE_PATH_NOT_EXPORTED"),
                    ("#optional", "ERR_PACKAGE_IMPORT_NOT_DEFINED"),
                ] {
                    let resolution_only = style == RequestStyle::Require && request == "#optional";
                    let failure = if resolution_only {
                        registry
                            .lookup_resolution(Some(registry.entrypoint()), request)
                            .err()
                            .unwrap()
                    } else {
                        registry
                            .lookup(Some(registry.entrypoint()), request, style)
                            .err()
                            .unwrap()
                    };
                    assert_eq!(failure.code, expected);
                    if resolution_only {
                        assert_eq!(
                            registry
                                .lookup(Some(registry.entrypoint()), request, style)
                                .err()
                                .unwrap()
                                .code,
                            "ERR_MODULE_REGISTRY_ROUTE"
                        );
                    }
                    let other_style = if style == RequestStyle::Import {
                        RequestStyle::Require
                    } else {
                        RequestStyle::Import
                    };
                    assert_eq!(
                        registry
                            .lookup(Some(registry.entrypoint()), request, other_style)
                            .err()
                            .unwrap()
                            .code,
                        "ERR_MODULE_REGISTRY_ROUTE"
                    );
                }
                assert_eq!(
                    registry
                        .lookup(Some(registry.entrypoint()), "#uncaptured", style)
                        .err()
                        .unwrap()
                        .code,
                    "ERR_MODULE_REGISTRY_ROUTE"
                );
            }
        }
    }

    #[test]
    fn replayed_missing_require_stays_absent_after_an_install_or_source_change() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('./optional.cjs');");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let graph_pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        put(root.path(), "optional.cjs", "module.exports = 99;");
        put(root.path(), "app.cjs", "require('./new.cjs');");
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert!(!replayed.report().fully_resolved);
        let r = PinnedModuleRegistry::new(replayed, &graph_pin)
            .ok()
            .unwrap();
        assert_eq!(entry(&r).source(), "require('./optional.cjs');");
        assert_eq!(
            r.lookup(
                Some(r.entrypoint()),
                "./optional.cjs",
                RequestStyle::Require
            )
            .err()
            .unwrap()
            .code,
            "MODULE_NOT_FOUND"
        );
        assert_eq!(
            r.lookup(Some(r.entrypoint()), "./new.cjs", RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ROUTE"
        );
        let current = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert_ne!(current.report().input_hash, graph_pin);
    }

    #[test]
    fn captured_missing_dynamic_imports_keep_importer_and_load_style_boundaries() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import('./optional.mjs'); import './nested/app.mjs';",
        );
        put(root.path(), "nested/app.mjs", "import('./optional.mjs');");
        put(
            root.path(),
            "nested/optional.mjs",
            "export const answer = 42;",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        let registry = PinnedModuleRegistry::new(graph, &pin).ok().unwrap();
        assert_eq!(registry.summary().modules, 3);
        assert_eq!(registry.summary().routes, 3);
        assert_eq!(registry.summary().missing_routes, 1);
        assert_eq!(
            registry
                .lookup(
                    Some(registry.entrypoint()),
                    "./optional.mjs",
                    RequestStyle::Import
                )
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_NOT_FOUND"
        );
        let nested = registry
            .lookup(
                Some(registry.entrypoint()),
                "./nested/app.mjs",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        assert_eq!(
            registry
                .lookup(Some(nested.id()), "./optional.mjs", RequestStyle::Import)
                .ok()
                .unwrap()
                .source(),
            "export const answer = 42;"
        );
        for (request, style) in [
            ("./optional.mjs", RequestStyle::Require),
            ("./uncaptured.mjs", RequestStyle::Import),
        ] {
            assert_eq!(
                registry
                    .lookup(Some(registry.entrypoint()), request, style)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        let mut walk = registry
            .walk_requests(None, registry.entrypoint(), RequestStyle::Import)
            .unwrap();
        assert!(walk.next().unwrap().is_ok());
        assert_eq!(
            walk.next().unwrap().err().unwrap().code,
            "ERR_MODULE_NOT_FOUND"
        );
        assert!(walk.next().is_none());
    }

    #[test]
    fn replayed_dynamic_import_absence_cannot_reopen_an_installed_dependency() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import('optional-package');");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "node_modules/optional-package/package.json",
            r#"{"main":"index.mjs"}"#,
        );
        put(
            root.path(),
            "node_modules/optional-package/index.mjs",
            "export const answer = 99;",
        );
        let live = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(live.report().fully_resolved);
        assert_ne!(live.report().input_hash, pin);
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert!(!replayed.report().fully_resolved);
        let registry = PinnedModuleRegistry::new(replayed, &pin).ok().unwrap();
        assert_eq!(registry.summary().modules, 1);
        assert_eq!(registry.summary().missing_routes, 1);
        for _ in 0..2 {
            assert_eq!(
                registry
                    .lookup(
                        Some(registry.entrypoint()),
                        "optional-package",
                        RequestStyle::Import
                    )
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_NOT_FOUND"
            );
        }
    }

    #[test]
    fn only_observed_lazy_module_not_found_is_an_admissible_negative_route() {
        for source in [
            "import './absent.mjs';",
            "export * from './absent.mjs';",
            "import('./absent.mjs'); import './absent.mjs';",
            "import 'pkg/private';",
            "export * from 'pkg/private';",
            "import '#optional';",
            "import('broken');",
            "import('node:unknown');",
            "import(variable);",
            "require('broken');",
            "require('node:unknown');",
            "require(variable);",
            "require('./optional.cjs'); import './absent.mjs';",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            put(
                root.path(),
                "node_modules/pkg/package.json",
                r#"{"exports":{".":"./index.cjs"}}"#,
            );
            put(root.path(), "node_modules/broken/package.json", "{invalid");
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                PinnedModuleRegistry::new(graph, &pin)
                    .err()
                    .unwrap_or_else(|| panic!("unexpectedly admitted {source}"))
                    .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
        }
    }

    #[test]
    fn formats_requiring_detection_or_transforms_are_not_guessed() {
        for (name, source) in [
            ("app.js", "const x=1;"),
            ("app.ts", "const x: number=1;"),
            ("app.mts", "export const x: number=1;"),
            ("app.json", "{}"),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), name, source);
            let graph = capture(root.path(), name, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_FORMAT",
                "{name}"
            );
        }
    }

    #[test]
    fn explicit_package_type_supplies_the_javascript_module_kind() {
        for (kind, expected) in [
            ("module", ModuleKind::EsModule),
            ("commonjs", ModuleKind::CommonJs),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "package.json",
                &format!(r#"{{"type":"{kind}"}}"#),
            );
            put(root.path(), "app.js", "const x=1;");
            assert_eq!(entry(&registry(root.path(), "app.js")).kind(), expected);
        }
    }

    #[test]
    fn only_exact_entrypoint_and_admitted_entry_style_are_accepted_without_referrer() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.cjs';");
        put(root.path(), "dep.cjs", "module.exports=1;");
        let r = registry(root.path(), "app.mjs");
        assert_eq!(
            r.lookup(None, r.entrypoint(), RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ENTRY"
        );
        let dep = r
            .lookup(Some(r.entrypoint()), "./dep.cjs", RequestStyle::Import)
            .ok()
            .unwrap();
        assert_eq!(
            r.lookup(None, dep.id(), RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ENTRY"
        );
        assert!(r.lookup(None, "app.mjs", RequestStyle::Import).is_err());
    }

    #[test]
    fn canonical_target_and_equivalent_path_spellings_cannot_bypass_a_route() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const x=1;");
        let r = registry(root.path(), "app.mjs");
        let dep = r
            .lookup(Some(r.entrypoint()), "./dep.mjs", RequestStyle::Import)
            .ok()
            .unwrap();
        for request in [dep.id(), "././dep.mjs", "dep.mjs", "./dep.mjs ", "node:fs"] {
            assert_eq!(
                r.lookup(Some(r.entrypoint()), request, RequestStyle::Import)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE",
                "{request}"
            );
        }
        assert!(
            r.lookup(Some("app.mjs"), "./dep.mjs", RequestStyle::Import)
                .is_err()
        );
        assert!(
            r.lookup(Some(r.entrypoint()), "", RequestStyle::Import)
                .is_err()
        );
    }

    #[test]
    fn import_and_require_routes_keep_their_selected_package_branches() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import 'pkg'; require('pkg');");
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"exports":{"import":"./i.mjs","require":"./r.cjs"}}"#,
        );
        put(root.path(), "node_modules/pkg/i.mjs", "export const x=1;");
        put(root.path(), "node_modules/pkg/r.cjs", "module.exports=2;");
        let r = registry(root.path(), "app.mjs");
        let i = r
            .lookup(Some(r.entrypoint()), "pkg", RequestStyle::Import)
            .ok()
            .unwrap();
        let c = r
            .lookup(Some(r.entrypoint()), "pkg", RequestStyle::Require)
            .ok()
            .unwrap();
        assert_ne!(i.id(), c.id());
        assert_eq!(i.kind(), ModuleKind::EsModule);
        assert_eq!(c.kind(), ModuleKind::CommonJs);
        assert_eq!(entry(&r).dependencies().len(), 2);
    }

    #[test]
    fn nested_versions_are_selected_by_exact_captured_referrer() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('a'); require('dep');");
        put(
            root.path(),
            "node_modules/a/package.json",
            r#"{"main":"app.cjs"}"#,
        );
        put(root.path(), "node_modules/a/app.cjs", "require('dep');");
        for (path, value) in [
            ("node_modules/dep", "outer"),
            ("node_modules/a/node_modules/dep", "inner"),
        ] {
            put(
                root.path(),
                &format!("{path}/package.json"),
                r#"{"main":"app.cjs"}"#,
            );
            put(
                root.path(),
                &format!("{path}/app.cjs"),
                &format!("module.exports='{value}';"),
            );
        }
        let r = registry(root.path(), "app.cjs");
        let a = r
            .lookup(Some(r.entrypoint()), "a", RequestStyle::Require)
            .ok()
            .unwrap();
        let inner = r
            .lookup(Some(a.id()), "dep", RequestStyle::Require)
            .ok()
            .unwrap();
        let outer = r
            .lookup(Some(r.entrypoint()), "dep", RequestStyle::Require)
            .ok()
            .unwrap();
        assert_ne!(inner.id(), outer.id());
        assert!(inner.source().contains("inner"));
        assert!(outer.source().contains("outer"));
    }

    #[test]
    fn loaded_bytes_never_reopen_mutated_or_unavailable_project_paths() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const secret='original';");
        let r = registry(root.path(), "app.mjs");
        put(root.path(), "dep.mjs", "throw Error('changed');");
        let hidden = root.path().join("hidden");
        std::fs::create_dir(&hidden).unwrap();
        std::fs::rename(root.path().join("dep.mjs"), hidden.join("dep.mjs")).unwrap();
        let loaded = r
            .lookup(Some(r.entrypoint()), "./dep.mjs", RequestStyle::Import)
            .ok()
            .unwrap();
        assert_eq!(loaded.source(), "export const secret='original';");
        assert!(
            !serde_json::to_string(r.summary())
                .unwrap()
                .contains("original")
        );
    }

    #[test]
    fn replay_produces_identical_registry_without_live_filesystem_authority() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const secret=1;");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let live = PinnedModuleRegistry::new(graph, &pin).ok().unwrap();
        std::fs::rename(root.path().join("app.mjs"), root.path().join("changed.mjs")).unwrap();
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = PinnedModuleRegistry::new(replay, &pin).ok().unwrap();
        assert_eq!(live.summary(), restored.summary());
        assert_eq!(entry(&live).source(), entry(&restored).source());
    }

    #[test]
    fn graph_scoped_ids_prevent_cross_capture_referrer_reuse() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const x=1;");
        let before = registry(root.path(), "app.mjs");
        put(root.path(), "dep.mjs", "export const x=2;");
        let after = registry(root.path(), "app.mjs");
        assert_ne!(before.entrypoint(), after.entrypoint());
        assert_eq!(
            after
                .lookup(Some(before.entrypoint()), "./dep.mjs", RequestStyle::Import)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_REFERRER"
        );
    }

    #[test]
    fn url_instances_remain_distinct_while_identical_source_storage_is_shared() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './dep.mjs?one'; import './dep.mjs?two';",
        );
        put(root.path(), "dep.mjs", "export const x=1;");
        let r = registry(root.path(), "app.mjs");
        let one = r
            .lookup(Some(r.entrypoint()), "./dep.mjs?one", RequestStyle::Import)
            .ok()
            .unwrap();
        let two = r
            .lookup(Some(r.entrypoint()), "./dep.mjs?two", RequestStyle::Import)
            .ok()
            .unwrap();
        assert_ne!(one.id(), two.id());
        assert!(Arc::ptr_eq(&one.source, &two.source));
        assert_ne!(one.origin().url_suffix, two.origin().url_suffix);
    }

    #[test]
    fn cyclic_and_diamond_edges_are_retained_for_per_edge_authorization() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; import './b.mjs';",
        );
        put(root.path(), "a.mjs", "import './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(root.path(), "shared.mjs", "import './app.mjs';");
        let r = registry(root.path(), "app.mjs");
        let requests = r
            .reachable_requests(None, r.entrypoint(), RequestStyle::Import)
            .unwrap();
        assert_eq!(r.summary().modules, 4);
        assert_eq!(requests.len(), 6);
        assert_eq!(
            requests
                .iter()
                .filter(|(_, s, ..)| s == "./shared.mjs")
                .count(),
            2
        );
    }

    #[test]
    fn duplicate_load_sites_do_not_expand_identical_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('./d.cjs'); require('./d.cjs');",
        );
        put(root.path(), "d.cjs", "module.exports=1;");
        let r = registry(root.path(), "app.cjs");
        assert_eq!(r.summary().routes, 1);
        assert_eq!(entry(&r).dependencies().len(), 1);
        assert!(
            r.lookup(Some(r.entrypoint()), "./d.cjs", RequestStyle::Import)
                .is_err()
        );
    }

    #[test]
    fn registry_is_send_sync_and_has_no_live_directory_or_rc_dependencies() {
        fn check<T: Send + Sync>() {}
        check::<PinnedModuleRegistry>();
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "module.exports=1;");
        let r = registry(root.path(), "app.cjs");
        assert_eq!(
            std::thread::spawn(move || entry(&r).source().to_owned())
                .join()
                .unwrap(),
            "module.exports=1;"
        );
    }

    #[test]
    fn borrowed_walk_preserves_breadth_first_order_and_resolved_targets() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; import './b.mjs';",
        );
        put(root.path(), "a.mjs", "import './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(root.path(), "shared.mjs", "import './app.mjs';");
        let r = registry(root.path(), "app.mjs");
        let mut walk = r
            .walk_requests(None, r.entrypoint(), r.entry_style())
            .unwrap();
        let mut order = Vec::new();
        for request in walk.by_ref() {
            let request = request.unwrap();
            let looked_up = r
                .lookup_with_attributes(
                    request.referrer,
                    request.specifier,
                    request.style,
                    request.import_attributes,
                )
                .unwrap();
            assert!(std::ptr::eq(looked_up, request.module));
            order.push((
                request.referrer.map(str::to_owned),
                request.specifier.to_owned(),
                request.style,
                request.import_attributes.clone(),
                request.dirname_request,
                request.normalized_dirname_request,
                request.resolved_filename_request,
            ));
        }
        assert_eq!(
            order,
            r.reachable_requests(None, r.entrypoint(), r.entry_style())
                .unwrap()
        );
        assert_eq!(
            order
                .iter()
                .map(|(_, specifier, _, _, _, _, _)| specifier.as_str())
                .collect::<Vec<_>>(),
            vec![
                r.entrypoint(),
                "./a.mjs",
                "./b.mjs",
                "./shared.mjs",
                "./shared.mjs",
                "./app.mjs"
            ]
        );
        assert!(walk.next().is_none());
        assert!(walk.next().is_none());
    }

    #[test]
    fn high_fan_in_walk_queues_modules_not_all_incoming_edges() {
        let root = tempfile::tempdir().unwrap();
        let width = 24;
        let leaves = (0..width)
            .map(|i| format!("import './leaf{i}.mjs';"))
            .collect::<String>();
        let roots = (0..width)
            .map(|i| format!("import './parent{i}.mjs';"))
            .collect::<String>();
        put(root.path(), "app.mjs", &roots);
        for i in 0..width {
            put(root.path(), &format!("parent{i}.mjs"), &leaves);
            put(
                root.path(),
                &format!("leaf{i}.mjs"),
                "export const value=1;",
            );
        }
        let r = registry(root.path(), "app.mjs");
        assert_eq!(r.summary().routes, width + width * width);
        assert_eq!(r.modules().len(), 1 + 2 * width);
        let mut walk = r
            .walk_requests(None, r.entrypoint(), r.entry_style())
            .unwrap();
        let mut count = 0;
        while let Some(request) = walk.next() {
            request.unwrap();
            count += 1;
            assert!(walk.pending.len() <= r.summary().modules);
            assert!(walk.scheduled.len() <= r.summary().modules);
        }
        assert_eq!(count, 1 + width + width * width);
    }

    #[test]
    fn borrowed_walk_validates_the_start_and_can_stop_before_expansion() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const value=1;");
        let r = registry(root.path(), "app.mjs");
        assert_eq!(
            r.walk_requests(Some("outside"), "./dep.mjs", RequestStyle::Import)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_REFERRER"
        );
        assert_eq!(
            r.walk_requests(None, r.entrypoint(), RequestStyle::Require)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_ENTRY"
        );
        let mut walk = r
            .walk_requests(None, r.entrypoint(), r.entry_style())
            .unwrap();
        assert_eq!(walk.next().unwrap().unwrap().module.id(), r.entrypoint());
        assert_eq!(walk.scheduled.len(), 1);
        assert!(walk.current.is_none());
    }

    #[test]
    fn inconsistent_traversal_fails_once_instead_of_truncating_successfully() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const value=1;");
        let mut r = registry(root.path(), "app.mjs");
        let entry_id = r.entrypoint().to_owned();
        r.modules.get_mut(&entry_id).unwrap().dependencies[0].target = RegisteredTarget::Module {
            id: "missing".into(),
        };
        let mut walk = r
            .walk_requests(None, r.entrypoint(), r.entry_style())
            .unwrap();
        assert!(walk.next().unwrap().is_ok());
        assert_eq!(
            walk.next().unwrap().err().unwrap().code,
            "ERR_MODULE_REGISTRY_GRAPH"
        );
        assert!(walk.next().is_none());
        assert!(walk.next().is_none());
    }

    #[test]
    fn native_terminal_admission_is_explicit_for_every_captured_load_style() {
        use std::cell::Cell;

        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('path'); import('path');");
        for admit_import in [false, true] {
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let prepared = Cell::new(0);
            let result = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(prepared.get() + 1);
                    Ok(ModuleKind::CommonJs)
                },
                |specifier, style| {
                    Ok(
                        (specifier == "path" && (style == RequestStyle::Require || admit_import))
                            .then_some("node:path"),
                    )
                },
            );
            if !admit_import {
                assert_eq!(result.err().unwrap().code, "ERR_MODULE_REGISTRY_INCOMPLETE");
                assert_eq!(prepared.get(), 0);
                continue;
            }
            let registry = result.ok().unwrap();
            assert_eq!(prepared.get(), 1);
            assert_eq!(registry.summary().modules, 2);
            assert_eq!(registry.summary().routes, 2);
            let required = registry
                .lookup(Some(registry.entrypoint()), "path", RequestStyle::Require)
                .unwrap();
            let imported = registry
                .lookup(Some(registry.entrypoint()), "path", RequestStyle::Import)
                .unwrap();
            assert_eq!(required.id(), imported.id());
            assert_eq!(required.kind(), ModuleKind::NativeBuiltin);
            assert_eq!(
                registry
                    .lookup(
                        Some(registry.entrypoint()),
                        "node:path",
                        RequestStyle::Import
                    )
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
    }

    #[test]
    fn engine_preparation_cannot_run_before_pin_and_closed_graph_admission() {
        use std::cell::Cell;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mts", "import './missing.mjs';");
        let calls = Cell::new(0);
        for mismatch in [true, false] {
            let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
            let pin = if mismatch {
                format!("sha256:{}", "0".repeat(64))
            } else {
                graph.report().input_hash.clone()
            };
            let result = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    calls.set(calls.get() + 1);
                    Ok(ModuleKind::EsModule)
                },
                |_, _| Ok(None),
            );
            assert_eq!(
                result.err().unwrap().code,
                if mismatch {
                    "ERR_MODULE_REGISTRY_PIN_MISMATCH"
                } else {
                    "ERR_MODULE_REGISTRY_INCOMPLETE"
                }
            );
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn resolution_only_files_never_become_executable_routes_or_dependencies() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
            require.resolve('./asset.node');
            require.resolve('./invalid.json');
            require.resolve('./invalid.cjs');
            require.resolve('./nested.cjs');
            require.resolve('./both.cjs');
            require('./both.cjs');
        "#,
        );
        std::fs::write(root.path().join("asset.node"), [0, 255, 128, 1]).unwrap();
        put(root.path(), "invalid.json", "{not json");
        put(root.path(), "invalid.cjs", "function { invalid syntax");
        put(
            root.path(),
            "nested.cjs",
            "require('uncaptured-package'); throw Error('never run');",
        );
        put(root.path(), "both.cjs", "module.exports = 42;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        assert_eq!(graph.report().modules.len(), 2);
        assert_eq!(graph.report().resolution_targets.len(), 5);
        let pin = graph.report().input_hash.clone();
        let registry = PinnedModuleRegistry::new(graph, &pin).ok().unwrap();
        assert_eq!(registry.summary().modules, 2);
        assert_eq!(registry.summary().routes, 1);
        assert_eq!(registry.summary().resolution_targets, 5);
        assert_eq!(registry.summary().resolution_routes, 5);
        assert_eq!(registry.summary().missing_resolution_routes, 0);
        let entry = registry.entrypoint();
        for name in ["asset.node", "invalid.json", "invalid.cjs", "nested.cjs"] {
            let request = format!("./{name}");
            let metadata = registry.lookup_resolution(Some(entry), &request).unwrap();
            assert_eq!(metadata.origin().path, name);
            assert_eq!(metadata.kind(), ResolutionKind::File);
            for style in [
                RequestStyle::Require,
                RequestStyle::Import,
                RequestStyle::RequireResolve,
            ] {
                assert_eq!(
                    registry
                        .lookup(Some(entry), &request, style)
                        .err()
                        .unwrap()
                        .code,
                    "ERR_MODULE_REGISTRY_ROUTE"
                );
            }
            assert_eq!(
                registry
                    .lookup_resolution(Some(entry), metadata.id())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
            assert_eq!(
                registry
                    .lookup_resolution(None, &request)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ENTRY"
            );
        }
        let both = registry
            .lookup(Some(entry), "./both.cjs", RequestStyle::Require)
            .unwrap();
        assert_eq!(both.source(), "module.exports = 42;");
        assert_eq!(
            registry
                .lookup_resolution(Some(entry), "./both.cjs")
                .unwrap()
                .id(),
            both.id()
        );
        for (referrer, request) in [
            (entry, "././asset.node"),
            (entry, "uncaptured-package"),
            (both.id(), "./asset.node"),
        ] {
            assert_eq!(
                registry
                    .lookup_resolution(Some(referrer), request)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        let walk = registry
            .reachable_requests(None, entry, RequestStyle::Require)
            .unwrap();
        assert_eq!(walk.len(), 2);
        assert_eq!(walk[1].1, "./both.cjs");
    }

    #[test]
    fn filename_builtin_names_are_separate_from_executable_native_providers() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
            require.resolve('fs');
            require.resolve('node:fs');
            try { require.resolve('node:not-real'); } catch (error) {}
        "#,
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            graph,
            &pin,
            |_, _, _| Ok(ModuleKind::CommonJs),
            |specifier, style| {
                assert_eq!(style, RequestStyle::RequireResolve);
                match specifier {
                    "fs" | "node:fs" => Ok(Some("node:fs")),
                    "node:not-real" => Err(error("MODULE_NOT_FOUND", "unknown reserved name")),
                    _ => Ok(None),
                }
            },
        )
        .ok()
        .unwrap();
        assert_eq!(registry.summary().modules, 1);
        assert_eq!(registry.summary().routes, 0);
        assert_eq!(registry.summary().resolution_targets, 1);
        assert_eq!(registry.summary().resolution_routes, 3);
        assert_eq!(registry.summary().missing_resolution_routes, 1);
        let entry = registry.entrypoint();
        let bare = registry.lookup_resolution(Some(entry), "fs").unwrap();
        let prefixed = registry.lookup_resolution(Some(entry), "node:fs").unwrap();
        assert_eq!(bare.kind(), ResolutionKind::Builtin);
        assert_eq!(bare.origin().path, "node:fs");
        assert_eq!(bare.id(), prefixed.id());
        assert_eq!(
            registry
                .lookup_resolution(Some(entry), "node:not-real")
                .err()
                .unwrap()
                .code,
            "MODULE_NOT_FOUND"
        );
        for name in ["fs", "node:fs", "node:not-real"] {
            assert_eq!(
                registry
                    .lookup(Some(entry), name, RequestStyle::Require)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_ROUTE"
            );
        }
        assert_eq!(
            registry
                .reachable_requests(None, entry, RequestStyle::Require)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn url_resolution_routes_replay_without_source_or_filename_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
            import './shared.mjs';
            import.meta.resolve('./shared.mjs');
            import.meta.resolve('./missing//asset.json?one#frag');
            import.meta.resolve('./assets/');
            import.meta.resolve('fs');
            import.meta.resolve('node:fs');
            import.meta.resolve('node:not-real');
            import.meta.resolve('https://EXAMPLE.com:443/a/../asset');
            try { import.meta.resolve('missing-package'); } catch (error) {}
        "#,
        );
        put(root.path(), "shared.mjs", "export const value = 42;");
        std::fs::create_dir(root.path().join("assets")).unwrap();
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        put(
            root.path(),
            "app.mjs",
            "throw Error('live source changed');",
        );
        put(root.path(), "missing/asset.json", "{}");
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert_eq!(replay.report(), graph.report());
        let registry = PinnedModuleRegistry::new(replay, &pin).ok().unwrap();
        let entry = registry.entrypoint();
        assert_eq!(registry.summary().modules, 2);
        assert_eq!(registry.summary().routes, 1);
        assert_eq!(registry.summary().resolution_routes, 0);
        assert_eq!(registry.summary().url_resolution_targets, 6);
        assert_eq!(registry.summary().url_resolution_routes, 8);
        assert_eq!(registry.summary().missing_url_resolution_routes, 1);
        let shared = registry
            .lookup(Some(entry), "./shared.mjs", RequestStyle::Import)
            .unwrap();
        assert_eq!(
            registry
                .lookup_url_resolution(Some(entry), "./shared.mjs")
                .unwrap()
                .id(),
            shared.id(),
        );
        assert_eq!(
            registry
                .lookup_url_resolution(Some(entry), "./missing//asset.json?one#frag")
                .unwrap()
                .target(),
            &ResolutionUrl::File {
                id: ModuleId {
                    path: "missing//asset.json".into(),
                    url_suffix: "?one#frag".into(),
                },
            },
        );
        assert_eq!(
            registry
                .lookup_url_resolution(Some(entry), "./assets/")
                .unwrap()
                .target(),
            &ResolutionUrl::File {
                id: ModuleId {
                    path: "assets/".into(),
                    url_suffix: String::new()
                },
            },
        );
        for (request, expected) in [
            ("fs", "node:fs"),
            ("node:fs", "node:fs"),
            ("node:not-real", "node:not-real"),
            (
                "https://EXAMPLE.com:443/a/../asset",
                "https://example.com/asset",
            ),
        ] {
            let metadata = registry
                .lookup_url_resolution(Some(entry), request)
                .unwrap();
            assert_eq!(
                metadata.target(),
                &ResolutionUrl::Absolute {
                    url: expected.into()
                }
            );
            assert!(
                registry
                    .lookup_url_resolution(Some(entry), metadata.id())
                    .is_err()
            );
            assert!(
                registry
                    .lookup_url_resolution(Some(shared.id()), request)
                    .is_err()
            );
            assert!(registry.lookup_url_resolution(None, request).is_err());
            assert!(registry.lookup_resolution(Some(entry), request).is_err());
            for style in [
                RequestStyle::Import,
                RequestStyle::Require,
                RequestStyle::ImportMetaResolve,
            ] {
                assert!(registry.lookup(Some(entry), request, style).is_err());
            }
        }
        assert_eq!(
            registry
                .lookup_url_resolution(Some(entry), "missing-package")
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_NOT_FOUND",
        );
        assert_eq!(
            registry
                .reachable_requests(None, entry, RequestStyle::Import)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn malformed_url_metadata_and_changed_purpose_fail_before_source_preparation() {
        use std::cell::Cell;
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import.meta.resolve('./missing.json');",
        );
        let bad = [
            ResolutionUrl::File {
                id: ModuleId {
                    path: "../escape".into(),
                    url_suffix: String::new(),
                },
            },
            ResolutionUrl::File {
                id: ModuleId {
                    path: "/absolute".into(),
                    url_suffix: String::new(),
                },
            },
            ResolutionUrl::File {
                id: ModuleId {
                    path: "a\\b".into(),
                    url_suffix: String::new(),
                },
            },
            ResolutionUrl::File {
                id: ModuleId {
                    path: "missing.json".into(),
                    url_suffix: "/extra".into(),
                },
            },
            ResolutionUrl::Absolute {
                url: "file:///outside".into(),
            },
            ResolutionUrl::Absolute {
                url: "HTTPS://EXAMPLE.COM/".into(),
            },
        ];
        for target in bad {
            let mut graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            graph.report.edges[0].resolved_url = Some(target);
            let prepared = Cell::new(false);
            let result = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(true);
                    Ok(ModuleKind::EsModule)
                },
                |_, _| Ok(None),
            );
            assert_eq!(result.err().unwrap().code, "ERR_MODULE_REGISTRY_GRAPH");
            assert!(!prepared.get());
        }
        let mut graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        graph.report.edges[0].kind = LoadKind::StaticImport;
        assert_eq!(
            PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_GRAPH",
        );
    }

    #[test]
    fn resolution_metadata_is_checked_before_any_source_preparation() {
        use std::cell::Cell;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require.resolve('./asset.node');");
        std::fs::write(root.path().join("asset.node"), [0, 255, 128, 1]).unwrap();
        for corrupt_hash in [false, true] {
            let mut graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            if corrupt_hash {
                graph.report.resolution_targets[0].content_sha256 = "00".repeat(32);
            } else {
                graph.report.resolution_targets[0].content_bytes += 1;
            }
            let prepared = Cell::new(false);
            let result = PinnedModuleRegistry::new_with_kind_resolver(
                graph,
                &pin,
                |_, _, _| {
                    prepared.set(true);
                    Ok(ModuleKind::CommonJs)
                },
                |_, _| Ok(None),
            );
            assert_eq!(result.err().unwrap().code, "ERR_MODULE_REGISTRY_GRAPH");
            assert!(!prepared.get());
        }
    }
}
