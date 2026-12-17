//! FrankenEngine ModuleResolver implementation over a pinned source registry.
//!
//! This implements the real sibling engine trait, not a lookalike interface.
//! Source selection is closed-world; the supplied engine policy runs on every
//! delivered candidate, including cache hits and traversed cycle back-edges.
//! Exact captured requests for engine-supported native builtin objects become
//! source-free terminal descriptors. No builtin fallback, live I/O or evaluation
//! happens here. Source preparation uses the sibling engine front end.

#[path = "module_engine_preparation.rs"]
mod preparation;
pub use preparation::ModulePreparationSummary;
pub use preparation::detect_kind_with_options;
use preparation::{PreparedSources, SourcePreparer};

use super::registry::{
    ModuleKind, PinnedModuleRegistry, RegisteredLookupPaths, RegisteredModule,
    RegisteredResolution, RegisteredTarget, RegistrySummary, RequestStyle, ResolutionKind,
    SourceRequestOrigin,
};
use super::{
    CapturedModuleGraph, ModuleId, ResolutionError as CaptureError, ResolutionUrl, SourceLanguage,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::import_attributes::ImportAttributes as EngineImportAttributes;
use frankenengine_engine::module_compatibility_matrix::CompatibilityMode;
use frankenengine_engine::module_resolver::{
    CapabilityPolicyHook, ExecutionModuleResolver, ImportStyle, MetadataResolutionOutcome,
    ModuleDependency, ModuleMetadata, ModuleMetadataTarget, ModulePolicyHook, ModuleProvenance,
    ModuleRecord, ModuleRequest, ModuleResolver, ModuleSourceKind, ModuleSourceLocation,
    ModuleSyntax, NativeBuiltinModule, ResolutionContext, ResolutionError, ResolutionErrorCode,
    ResolutionEvent, ResolutionOutcome, ResolutionResult, ResolvedModule, ResolvedModuleMetadata,
    SharedModuleRecord, SharedResolutionOutcome, SharedResolvedModule, node_builtin_specifier,
    validate_import_attributes, validate_metadata_import_attributes,
};
use frankenengine_engine::parser::ParserOptions;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

const MAX_CHAIN_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SHARED_RECORD_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONTEXT_BYTES: usize = 1024;

/// Bound the operator-selected source paths before expanding captured identities.
pub const MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS: usize = 32;

/// Source-free binding of one captured file to all its admitted identities.
/// The hash describes the captured file bytes, not a caller-selected substitute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedModuleRestriction {
    pub source_path: String,
    pub source_sha256: String,
    pub denied_module_ids: Vec<String>,
}

/// Identity-only parent projection. It contains no executable source or
/// resolver, and does not claim that source preparation would succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedModuleRestrictionProjection {
    pub graph_input_hash: String,
    pub restrictions: Vec<CapturedModuleRestriction>,
    pub known_referrers: BTreeSet<String>,
}

/// Observe a successful source authorization without changing its policy.
/// Metadata-only requests and denied loads do not notify this observer.
pub type ModuleAuthorizationObserver =
    Arc<dyn Fn(&ModuleRequest, &ModuleRecord, &ResolutionContext) + Send + Sync>;

/// Source-free per-module provenance and capability-import summary extracted
/// from a sealed [`CapturedEngineResolver`] for per-package runtime attribution
/// (`bd-reality-20260923-26n9r.15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedModuleAttributionSpec {
    pub id: String,
    pub origin_path: String,
    pub source_sha256: String,
    pub builtin_specifiers: BTreeSet<String>,
    pub uses_global_fetch: bool,
    pub uses_process_env: bool,
    pub uses_global_crypto: bool,
}

/// An embedding resolver, not an evaluator or a policy grant. It can be passed
/// directly as &dyn FrankenEngine ModuleResolver. Syntax detection and source
/// normalization use the engine; linking and evaluation remain engine work.
pub struct CapturedEngineResolver {
    registry: PinnedModuleRegistry,
    chain_source_budget: usize,
    // One small cell per admitted module, not an unbounded request-key cache.
    // Cache content identity only. Authorization and request/event context are
    // always fresh. No duplicate source strings are retained by this cache.
    content_hashes: BTreeMap<String, OnceLock<ContentHash>>,
    // Native execution can borrow a sealed engine record instead of copying
    // its source before every evaluation-cache lookup. URL instances may share
    // a physical capture but have different identities, so bound their total
    // retained source allocation as well as the registry-bounded slot count.
    // A full cache falls back to an ephemeral record without refusing a load.
    shared_records: BTreeMap<String, OnceLock<Option<Arc<SharedModuleRecord>>>>,
    shared_record_source_budget: usize,
    retained_shared_source_bytes: AtomicUsize,
    prepared_sources: PreparedSources,
    #[cfg(test)]
    hash_computations: std::sync::atomic::AtomicUsize,
}

impl CapturedEngineResolver {
    /// Check that the captured graph has a closed native request surface.
    /// Supported builtins and sealed optional-dependency failures are terminal
    /// routes, not missing source. This uses exactly the constructor's closure
    /// rules and builtin inventory, without parsing under an unrelated budget.
    /// Source preparation, per-request policy and execution remain separate.
    pub fn validate_source_closure(
        graph: &CapturedModuleGraph,
        independent_graph_pin: &str,
    ) -> Result<(), CaptureError> {
        PinnedModuleRegistry::validate_source_closure(
            graph,
            independent_graph_pin,
            native_builtin_provider,
        )
        .map(|_| ())
    }

    pub fn new(
        graph: CapturedModuleGraph,
        independent_graph_pin: &str,
    ) -> Result<Self, CaptureError> {
        Self::new_with_parser_options(graph, independent_graph_pin, ParserOptions::default())
    }

    /// Preserve the caller's parser limits during captured source preparation.
    /// Neither these options nor preparation change the graph's load authority.
    pub fn new_with_parser_options(
        graph: CapturedModuleGraph,
        independent_graph_pin: &str,
        parser_options: ParserOptions,
    ) -> Result<Self, CaptureError> {
        let validated = match PinnedModuleRegistry::validate_source_closure(
            &graph,
            independent_graph_pin,
            native_builtin_provider,
        ) {
            Ok(validated) => validated,
            Err(err) => {
                if err.code == "ERR_MODULE_REGISTRY_INCOMPLETE"
                    && let Some(parse_err) =
                        Self::confirm_engine_parse_error(&graph, &parser_options)
                {
                    return Err(parse_err);
                }
                return Err(err);
            }
        };
        let mut preparer = SourcePreparer::with_parser_options(parser_options);
        preparer.precompute_parallel(&graph);
        let registry = PinnedModuleRegistry::new_with_validated_closure_and_kind_resolver(
            graph,
            validated,
            |module, source, report| preparer.prepare(module, source, report),
        )?;
        let mut resolver = Self::from_registry(registry);
        resolver.prepared_sources = preparer.finish();
        Ok(resolver)
    }

    /// Refine only a pin-checked closure refusal. An explicit JS module must
    /// parse before any imports can link. Beyond that entry, only inspect
    /// diagnosed sources when every edge resolved and the diagnostics all
    /// concern syntax or dynamic code (e.g. a strict binding named `eval`).
    /// A successful parse never authorizes a load.
    fn confirm_engine_parse_error(
        graph: &CapturedModuleGraph,
        parser_options: &ParserOptions,
    ) -> Option<CaptureError> {
        let report = graph.report();
        if report.diagnostics.is_empty()
            || !report.diagnostics.iter().all(|diag| {
                matches!(
                    diag.code,
                    "JAVASCRIPT_PARSE_ERROR" | "DYNAMIC_CODE_OR_LOADER"
                )
            })
            || !report
                .edges
                .iter()
                .all(|edge| edge.state == super::EdgeState::Resolved)
        {
            let entry = &report.resolved_entrypoint;
            if !report
                .edges
                .iter()
                .any(|edge| &edge.importer == entry && edge.state != super::EdgeState::Resolved)
                && !report.diagnostics.iter().any(|diag| &diag.module == entry)
            {
                return None;
            }
            let module = report.modules.iter().find(|module| &module.id == entry)?;
            if module.source_language != SourceLanguage::JavaScript
                || module.format_hint != "module"
            {
                return None;
            }
            let source = std::str::from_utf8(graph.source_bytes(entry)?).ok()?;
            return preparation::confirmed_module_early_error(source, parser_options);
        }
        let mut checked_modules = BTreeSet::new();
        for diag in &report.diagnostics {
            if !checked_modules.insert(&diag.module) {
                continue;
            }
            let module = report.modules.iter().find(|m| m.id == diag.module)?;
            if module.source_language != SourceLanguage::JavaScript {
                continue;
            }
            let bytes = graph.source_bytes(&diag.module)?;
            let source = std::str::from_utf8(bytes).ok()?;
            let explicit = match module.format_hint.as_str() {
                "module" => Some(ModuleKind::EsModule),
                "commonjs" => Some(ModuleKind::CommonJs),
                "script" => Some(ModuleKind::Script),
                _ => None,
            };
            if let Err(parse_err) = detect_kind_with_options(source, explicit, parser_options)
                && matches!(
                    parse_err.code,
                    "ERR_MODULE_ENGINE_PARSE" | "ERR_MODULE_ENGINE_PARSE_LIMIT"
                )
            {
                return Some(parse_err);
            }
        }
        None
    }

    /// Lightweight construction for best-effort non-frozen runtime attribution.
    /// When every captured module is plain JavaScript or JSON, skips full
    /// engine front-end parsing/normalization (since [`Self::module_attribution_specs`]
    /// only consumes graph-level identities, builtin edges, and raw source
    /// text) while preserving `max_source_bytes` bounds and falling back to
    /// [`Self::new_with_parser_options`] whenever any module requires
    /// TypeScript normalization.
    pub fn for_best_effort_attribution(
        graph: CapturedModuleGraph,
        independent_graph_pin: &str,
        parser_options: ParserOptions,
    ) -> Result<Self, CaptureError> {
        let all_plain_js_or_json = graph.report().modules.iter().all(|module| {
            matches!(
                module.source_language,
                SourceLanguage::JavaScript | SourceLanguage::Json
            )
        });
        if !all_plain_js_or_json {
            return Self::new_with_parser_options(graph, independent_graph_pin, parser_options);
        }
        let max_source_bytes = parser_options.budget.max_source_bytes;
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            graph,
            independent_graph_pin,
            |module, source, _report| {
                let source_bytes = u64::try_from(source.len()).unwrap_or(u64::MAX);
                if source_bytes > max_source_bytes {
                    return Err(super::error(
                        "ERR_SOURCE_TOO_LARGE",
                        format!(
                            "captured source {} exceeds max_source_bytes ({max_source_bytes})",
                            module.id.path
                        ),
                    ));
                }
                Ok(match module.source_language {
                    SourceLanguage::Json => ModuleKind::Json,
                    _ if module.format_hint == "module" => ModuleKind::EsModule,
                    _ if module.format_hint == "script" => ModuleKind::Script,
                    _ => ModuleKind::CommonJs,
                })
            },
            native_builtin_provider,
        )?;
        Ok(Self::from_registry(registry))
    }

    pub fn from_registry(registry: PinnedModuleRegistry) -> Self {
        let content_hashes = registry
            .modules()
            .map(|module| (module.id().to_owned(), OnceLock::new()))
            .collect();
        let shared_records = registry
            .modules()
            .map(|module| (module.id().to_owned(), OnceLock::new()))
            .collect();
        Self {
            registry,
            chain_source_budget: MAX_CHAIN_SOURCE_BYTES,
            content_hashes,
            shared_records,
            shared_record_source_budget: MAX_SHARED_RECORD_SOURCE_BYTES,
            retained_shared_source_bytes: AtomicUsize::new(0),
            prepared_sources: PreparedSources::default(),
            #[cfg(test)]
            hash_computations: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn summary(&self) -> &RegistrySummary {
        self.registry.summary()
    }

    /// Return per-module source identity and resolved builtin-import edges for
    /// every workspace module in the sealed registry (excluding synthetic
    /// terminal `NativeBuiltin` descriptors).
    pub fn module_attribution_specs(&self) -> Vec<CapturedModuleAttributionSpec> {
        let builtin_paths: BTreeMap<&str, &str> = self
            .registry
            .modules()
            .filter(|module| module.kind() == ModuleKind::NativeBuiltin)
            .map(|module| (module.id(), module.origin().path.as_str()))
            .collect();
        self.registry
            .modules()
            .filter(|module| module.kind() != ModuleKind::NativeBuiltin)
            .map(|module| {
                let mut builtin_specifiers = BTreeSet::new();
                for dep in module.dependencies() {
                    if let RegisteredTarget::Module { id } = &dep.target
                        && let Some(builtin) = builtin_paths.get(id.as_str())
                    {
                        builtin_specifiers.insert((*builtin).to_owned());
                    } else if let Some(builtin) = node_builtin_specifier(&dep.specifier)
                        .or_else(|| lowering_only_cjs_builtin_specifier(&dep.specifier))
                    {
                        builtin_specifiers.insert(builtin.to_owned());
                    }
                }
                let prepared = self.prepared_sources.source(module);
                CapturedModuleAttributionSpec {
                    id: module.id().to_owned(),
                    origin_path: module.origin().path.clone(),
                    source_sha256: module.source_sha256().to_owned(),
                    builtin_specifiers,
                    uses_global_fetch: prepared.contains("fetch("),
                    uses_process_env: prepared.contains("process.env"),
                    uses_global_crypto: prepared.contains("crypto."),
                }
            })
            .collect()
    }

    /// Bind source-file restrictions without invoking engine parsing or
    /// lowering in a supervisor process. Registry identities depend only on
    /// the validated graph pin and captured path/suffix, not prepared syntax.
    /// Format hints are used only while building this private inventory; no
    /// executable resolver or format classification escapes the projection.
    /// The supervised executor must still prepare and validate its sources.
    pub fn project_counterfactual_source_restrictions(
        graph: CapturedModuleGraph,
        independent_graph_pin: &str,
        source_paths: &[String],
    ) -> Result<CapturedModuleRestrictionProjection, CaptureError> {
        let registry = PinnedModuleRegistry::new_with_kind_resolver(
            graph,
            independent_graph_pin,
            |module, _, _| {
                Ok(match module.source_language {
                    SourceLanguage::Json => ModuleKind::Json,
                    _ if module.format_hint == "module" => ModuleKind::EsModule,
                    _ if module.format_hint == "script" => ModuleKind::Script,
                    _ => ModuleKind::CommonJs,
                })
            },
            native_builtin_provider,
        )?;
        let restrictions = Self::source_restrictions_from_registry(&registry, source_paths)?;
        Ok(CapturedModuleRestrictionProjection {
            graph_input_hash: registry.summary().graph_input_hash.clone(),
            restrictions,
            known_referrers: registry
                .modules()
                .filter(|module| module.kind() != ModuleKind::NativeBuiltin)
                .map(|module| module.id().to_owned())
                .collect(),
        })
    }

    /// Expand exact, canonical captured source paths to a sorted identity set
    /// suitable for an immutable engine deny-list. Query/fragment instances,
    /// filename metadata and captured file URLs selecting the same source path
    /// are included; literal request spellings never become policy entries.
    ///
    /// Selection requires executable source in this registry. Metadata-only
    /// observations, builtins and every instance of the entry file are refused.
    /// Paths identify captured files, not package names or content-equivalent
    /// files at another path. This method opens no paths and prepares no source.
    pub fn counterfactual_source_restrictions(
        &self,
        source_paths: &[String],
    ) -> Result<Vec<CapturedModuleRestriction>, CaptureError> {
        Self::source_restrictions_from_registry(&self.registry, source_paths)
    }

    fn source_restrictions_from_registry(
        registry: &PinnedModuleRegistry,
        source_paths: &[String],
    ) -> Result<Vec<CapturedModuleRestriction>, CaptureError> {
        if source_paths.is_empty() || source_paths.len() > MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS {
            return Err(super::error(
                "ERR_MODULE_COUNTERFACTUAL_TARGET",
                "source restrictions require 1..=32 unique captured source paths",
            ));
        }
        let entry_path = registry
            .modules()
            .find(|module| module.id() == registry.entrypoint())
            .map(|module| module.origin().path.as_str())
            .ok_or_else(|| {
                super::error(
                    "ERR_MODULE_COUNTERFACTUAL_TARGET",
                    "source restriction has no captured entry identity",
                )
            })?;
        let mut targets: BTreeMap<&str, (Option<&str>, BTreeSet<String>)> = BTreeMap::new();
        for path in source_paths {
            // Reuse the capture's project-relative byte/depth/path contract;
            // silently normalizing a selector would change what was requested.
            super::super::validate_path(path).map_err(|_| {
                super::error(
                    "ERR_MODULE_COUNTERFACTUAL_TARGET",
                    "source restrictions require canonical project-relative file paths",
                )
            })?;
            if path == entry_path {
                return Err(super::error(
                    "ERR_MODULE_COUNTERFACTUAL_TARGET",
                    "source restrictions cannot deny the captured entry file or its aliases",
                ));
            }
            if targets.insert(path, (None, BTreeSet::new())).is_some() {
                return Err(super::error(
                    "ERR_MODULE_COUNTERFACTUAL_TARGET",
                    "source restrictions must not repeat a captured source path",
                ));
            }
        }
        for module in registry.modules() {
            if module.kind() == ModuleKind::NativeBuiltin {
                continue;
            }
            if let Some((source_sha256, ids)) = targets.get_mut(module.origin().path.as_str()) {
                if source_sha256.is_some_and(|hash| hash != module.source_sha256()) {
                    return Err(super::error(
                        "ERR_MODULE_COUNTERFACTUAL_TARGET",
                        "captured source instances disagree on their file identity",
                    ));
                }
                *source_sha256 = Some(module.source_sha256());
                ids.insert(module.id().to_owned());
            }
        }
        for target in registry.resolutions() {
            if target.kind() == ResolutionKind::File
                && let Some((_, ids)) = targets.get_mut(target.origin().path.as_str())
            {
                ids.insert(target.id().to_owned());
            }
        }
        for target in registry.url_resolutions() {
            if let ResolutionUrl::File { id } = target.target()
                && let Some((_, ids)) = targets.get_mut(id.path.as_str())
            {
                ids.insert(target.id().to_owned());
            }
        }
        targets
            .into_iter()
            .map(|(path, (source_sha256, ids))| {
                let source_sha256 = source_sha256.ok_or_else(|| {
                    super::error(
                        "ERR_MODULE_COUNTERFACTUAL_TARGET",
                        "source restrictions require captured executable source; unknown, builtin and metadata-only targets are not eligible",
                    )
                })?;
                Ok(CapturedModuleRestriction {
                    source_path: path.to_owned(),
                    source_sha256: source_sha256.to_owned(),
                    denied_module_ids: ids.into_iter().collect(),
                })
            })
            .collect()
    }

    /// Source-free evidence for files needing engine preparation. Explicit
    /// JavaScript on the unchanged fast path has no preparation report.
    pub fn preparation_reports(&self) -> impl Iterator<Item = &ModulePreparationSummary> {
        self.prepared_sources.summaries()
    }

    pub fn entry_request(&self) -> ModuleRequest {
        ModuleRequest::new(
            self.registry.entrypoint(),
            engine_style(self.registry.entry_style()),
        )
        .with_compatibility_mode(CompatibilityMode::NodeCompat)
    }

    /// Return `Ok(true)` iff the sealed graph consists solely of a single
    /// CommonJS entrypoint plus `Require` edges to `ModuleKind::NativeBuiltin`
    /// targets, at least one of those targets is a lowering-only core builtin
    /// (`node:cluster`; `node:net` and `node:tls` graduated to first-class
    /// `NativeBuiltinModule` providers in sibling `franken_engine@ed33d8b56`),
    /// no file/URL metadata routes are present, and every builtin dependency is
    /// authorized by `policy`.
    ///
    /// When `Ok(true)` is returned, `EngineDispatcher` can execute the
    /// pre-captured entry source with `module_root = None` and
    /// `module_resolver = None` so `lowering_pipeline` lowers `cluster`
    /// inline without exposing any live disk module loader.
    pub fn authorize_closed_world_lowering_only_entry(
        &self,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<bool> {
        let mut non_builtins = self
            .registry
            .modules()
            .filter(|module| module.kind() != ModuleKind::NativeBuiltin);
        let Some(entry_module) = non_builtins.next() else {
            return Ok(false);
        };
        if non_builtins.next().is_some() || entry_module.kind() != ModuleKind::CommonJs {
            return Ok(false);
        }
        if self
            .registry
            .resolutions()
            .any(|target| target.kind() == ResolutionKind::File)
            || self.registry.url_resolutions().next().is_some()
            || self.registry.has_commonjs_search_routes()
        {
            return Ok(false);
        }
        let builtins_by_id: BTreeMap<&str, &RegisteredModule> = self
            .registry
            .modules()
            .filter(|module| module.kind() == ModuleKind::NativeBuiltin)
            .map(|module| (module.id(), module))
            .collect();
        let mut has_lowering_only_builtin = false;
        let mut edges = Vec::with_capacity(entry_module.dependencies().len());
        for dep in entry_module.dependencies() {
            if dep.style != RequestStyle::Require {
                return Ok(false);
            }
            let RegisteredTarget::Module { id } = &dep.target else {
                return Ok(false);
            };
            let Some(&target_module) = builtins_by_id.get(id.as_str()) else {
                return Ok(false);
            };
            let origin_path = target_module.origin().path.as_str();
            if NativeBuiltinModule::from_specifier(origin_path).is_none() {
                if lowering_only_cjs_builtin_specifier(origin_path).is_some() {
                    has_lowering_only_builtin = true;
                } else {
                    return Ok(false);
                }
            }
            edges.push((dep, target_module));
        }
        if !has_lowering_only_builtin {
            return Ok(false);
        }
        for (dep, target_module) in edges {
            let mut request = ModuleRequest::new(&dep.specifier, ImportStyle::Require)
                .with_import_attributes(engine_attributes(&dep.import_attributes))
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            request.referrer = Some(entry_module.id().to_owned());
            let origin_path = target_module.origin().path.as_str();
            let record = if let Some(builtin) = NativeBuiltinModule::from_specifier(origin_path) {
                builtin.record(target_module.id())
            } else {
                let canonical = lowering_only_cjs_builtin_specifier(origin_path)
                    .expect("validated lowering-only builtin above");
                ModuleRecord {
                    id: target_module.id().to_owned(),
                    syntax: ModuleSyntax::CommonJs,
                    source: String::new(),
                    typed_hostcall_annotations: None,
                    dependencies: Vec::new(),
                    required_capabilities: BTreeSet::from([
                        RuntimeCapability::ModuleLoad,
                        RuntimeCapability::Builtin,
                    ]),
                    provenance: ModuleProvenance {
                        kind: ModuleSourceKind::BuiltIn,
                        origin: canonical.to_owned(),
                    },
                }
            };
            self.authorize(&request, &record, context, policy)?;
        }
        Ok(true)
    }

    /// Install this immutable registry for native runtime loads. The absolute
    /// root supplies guest-visible origins; constructing metadata opens no files.
    /// Authorization remains a per-request decision, including cache hits.
    pub fn execution_resolver(
        self: &Arc<Self>,
        project_root: &Path,
        policy: Arc<dyn ModulePolicyHook + Send + Sync>,
    ) -> Result<ExecutionModuleResolver, CaptureError> {
        let locations = self.execution_source_locations(project_root)?;
        Ok(ExecutionModuleResolver::new(
            self.registry.entrypoint(),
            Arc::new(RootedCapturedEngineResolver {
                inner: Arc::clone(self),
                root: project_root.to_owned(),
                authorization_observer: None,
            }),
            policy,
        )
        .with_source_locations(locations))
    }

    /// Install an explicit immutable capability policy that the engine can
    /// seal with delivered-module inputs, including finalized failure prefixes.
    /// Source locations and request authorization are identical to the generic
    /// installation. The optional observer retains runtime attribution after
    /// successful authorization without replacing or widening the sealed policy.
    /// Custom decision-making hooks must keep using [`Self::execution_resolver`].
    pub fn execution_replayable_resolver(
        self: &Arc<Self>,
        project_root: &Path,
        policy: CapabilityPolicyHook,
        observer: Option<ModuleAuthorizationObserver>,
    ) -> Result<ExecutionModuleResolver, CaptureError> {
        let locations = self.execution_source_locations(project_root)?;
        Ok(ExecutionModuleResolver::new_replayable(
            self.registry.entrypoint(),
            Arc::new(RootedCapturedEngineResolver {
                inner: Arc::clone(self),
                root: project_root.to_owned(),
                authorization_observer: observer,
            }),
            policy,
        )
        .with_source_locations(locations))
    }

    fn execution_source_locations(
        &self,
        project_root: &Path,
    ) -> Result<BTreeMap<String, ModuleSourceLocation>, CaptureError> {
        if !project_root.is_absolute() {
            return Err(super::error(
                "ERR_MODULE_ENGINE_SOURCE_LOCATION",
                "native module origins require an absolute project root",
            ));
        }
        let mut locations = BTreeMap::new();
        let origins = self
            .registry
            .modules()
            .filter(|module| module.kind() != ModuleKind::NativeBuiltin)
            .map(|module| (module.id(), module.origin()))
            .chain(
                self.registry
                    .resolutions()
                    .filter(|target| target.kind() == ResolutionKind::File)
                    .map(|target| (target.id(), target.origin())),
            );
        for (id, origin) in origins {
            if locations.contains_key(id) {
                continue;
            }
            let filename = project_root.join(&origin.path);
            let mut url = url::Url::from_file_path(&filename)
                .map_err(|_| {
                    super::error(
                        "ERR_MODULE_ENGINE_SOURCE_LOCATION",
                        "captured module origin cannot be represented as a file URL",
                    )
                })?
                .to_string();
            url.push_str(&origin.url_suffix);
            locations.insert(id.to_owned(), ModuleSourceLocation { filename, url });
        }
        for target in self.registry.url_resolutions() {
            let ResolutionUrl::File { id: origin } = target.target() else {
                continue;
            };
            if locations.contains_key(target.id()) {
                continue;
            }
            let mut url = url::Url::from_directory_path(project_root).map_err(|_| {
                super::error(
                    "ERR_MODULE_ENGINE_SOURCE_LOCATION",
                    "captured URL origin requires an absolute project directory",
                )
            })?;
            if !origin.path.is_empty() {
                // PathBuf normalizes empty components. URL lookup preserves
                // them for absent paths and directories, so encode each decoded
                // segment directly and retain inner and terminal separators.
                url.path_segments_mut()
                    .map_err(|_| {
                        super::error(
                            "ERR_MODULE_ENGINE_SOURCE_LOCATION",
                            "captured URL origin has no hierarchical path",
                        )
                    })?
                    .pop_if_empty()
                    .extend(origin.path.split('/'));
            }
            let mut url = url.to_string();
            url.push_str(&origin.url_suffix);
            locations.insert(
                target.id().to_owned(),
                ModuleSourceLocation {
                    filename: project_root.join(&origin.path),
                    url,
                },
            );
        }
        Ok(locations)
    }

    fn filename_metadata(&self, target: &RegisteredResolution) -> ModuleMetadata {
        ModuleMetadata {
            id: target.id().to_owned(),
            target: ModuleMetadataTarget::Filename,
            required_capabilities: BTreeSet::from([RuntimeCapability::ModuleLoad]),
            provenance: ModuleProvenance {
                kind: match target.kind() {
                    ResolutionKind::File => ModuleSourceKind::Workspace,
                    ResolutionKind::Builtin => ModuleSourceKind::BuiltIn,
                },
                origin: match target.kind() {
                    ResolutionKind::File => format!(
                        "franken-node-source-graph:{}",
                        self.registry.summary().graph_input_hash
                    ),
                    ResolutionKind::Builtin => target.origin().path.clone(),
                },
            },
        }
    }

    fn validate_commonjs_metadata(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
    ) -> ResolutionResult<()> {
        self.validate_request(request, context)?;
        if request.style != ImportStyle::Require || !request.import_attributes.is_empty() {
            return Err(denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                "CommonJS search metadata requires an attribute-free require request",
                request,
                context,
                None,
            ));
        }
        Ok(())
    }

    fn lookup_paths_at_root(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
        root: Option<&Path>,
    ) -> ResolutionResult<Option<Vec<String>>> {
        self.validate_commonjs_metadata(request, context)?;
        let selected = self
            .registry
            .lookup_paths(request.referrer.as_deref(), &request.specifier)
            .map_err(|error| registry_error(error, request, context))?;
        let directories = match selected {
            RegisteredLookupPaths::Builtin(target) => {
                metadata_outcome(request, self.filename_metadata(target), context, policy)?;
                return Ok(None);
            }
            RegisteredLookupPaths::Directories(paths) => paths,
        };
        let mut result = Vec::with_capacity(directories.len());
        for directory in directories {
            let directory = match root {
                Some(root) => {
                    let path = if directory.is_empty() {
                        root.to_owned()
                    } else {
                        root.join(directory)
                    };
                    path.to_str()
                        .ok_or_else(|| {
                            denied(
                                ResolutionErrorCode::UnsupportedSpecifier,
                                "lookup directory cannot be represented as a guest string",
                                request,
                                context,
                                None,
                            )
                        })?
                        .to_owned()
                }
                None => directory,
            };
            let metadata = ModuleMetadata {
                id: directory.clone(),
                target: ModuleMetadataTarget::Filename,
                required_capabilities: BTreeSet::from([RuntimeCapability::ModuleLoad]),
                provenance: ModuleProvenance {
                    kind: ModuleSourceKind::Workspace,
                    origin: format!(
                        "franken-node-source-graph:{}",
                        self.registry.summary().graph_input_hash
                    ),
                },
            };
            // Authorize the actual string before disclosure. A denial returns
            // no partially authorized list, including on repeated requests.
            metadata_outcome(request, metadata, context, policy)?;
            result.push(directory);
        }
        Ok(Some(result))
    }

    fn validate_request(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
    ) -> ResolutionResult<()> {
        request.import_attributes.validate().map_err(|failure| {
            denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                &failure.to_string(),
                request,
                context,
                None,
            )
        })?;
        if request.compatibility_mode != CompatibilityMode::NodeCompat {
            return Err(denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                "captured node-resolution choices cannot be relabelled as native or Bun resolution",
                request,
                context,
                None,
            ));
        }
        if [&context.trace_id, &context.decision_id, &context.policy_id]
            .iter()
            .any(|value| {
                value.is_empty()
                    || value.len() > MAX_CONTEXT_BYTES
                    || value.chars().any(char::is_control)
            })
        {
            return Err(denied(
                ResolutionErrorCode::PolicyDenied,
                "bounded nonempty trace, decision and policy identities are required",
                request,
                context,
                None,
            ));
        }
        Ok(())
    }

    fn lookup<'a>(
        &'a self,
        request: &ModuleRequest,
        context: &ResolutionContext,
    ) -> ResolutionResult<&'a RegisteredModule> {
        self.registry
            .lookup_with_attributes(
                request.referrer.as_deref(),
                &request.specifier,
                source_style(request.style),
                request.import_attributes.as_map(),
            )
            .map_err(|error| registry_error(error, request, context))
    }

    fn record(
        &self,
        module: &RegisteredModule,
        request: &ModuleRequest,
        context: &ResolutionContext,
    ) -> ResolutionResult<ModuleRecord> {
        let syntax = match module.kind() {
            ModuleKind::EsModule => ModuleSyntax::EsModule,
            ModuleKind::CommonJs => ModuleSyntax::CommonJs,
            ModuleKind::Script => ModuleSyntax::Script,
            ModuleKind::Json => ModuleSyntax::Json,
            ModuleKind::NativeBuiltin => {
                return NativeBuiltinModule::from_specifier(&module.origin().path)
                    .map(|builtin| builtin.record(module.id()))
                    .ok_or_else(|| {
                        denied(
                            ResolutionErrorCode::UnsupportedSpecifier,
                            "lowering-only core module has no runtime module object",
                            request,
                            context,
                            None,
                        )
                    });
            }
        };
        Ok(ModuleRecord {
            id: module.id().to_owned(),
            syntax,
            // The policy receives this candidate record, as required by the
            // engine contract. It is not returned to a caller before approval.
            source: self.prepared_sources.source(module).to_owned(),
            // `module_engine_preparation` refuses any TS capability-intent
            // annotations (`ERR_MODULE_ENGINE_CAPABILITY_METADATA`), so `None`
            // preserves canonical legacy record hashes and fail-closed replay.
            typed_hostcall_annotations: None,
            dependencies: module
                .dependencies()
                .iter()
                .map(|d| {
                    ModuleDependency::new(&d.specifier, engine_style(d.style))
                        .with_import_attributes(engine_attributes(&d.import_attributes))
                })
                .collect(),
            required_capabilities: BTreeSet::from([RuntimeCapability::ModuleLoad]),
            provenance: ModuleProvenance {
                // Captured installed code is NOT claimed to be authenticated
                // registry content. Workspace means captured project material.
                kind: ModuleSourceKind::Workspace,
                origin: format!(
                    "franken-node-source-graph:{}",
                    self.registry.summary().graph_input_hash
                ),
            },
        })
    }

    fn authorize(
        &self,
        request: &ModuleRequest,
        record: &ModuleRecord,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<()> {
        validate_import_attributes(request.style, record.syntax, &request.import_attributes)
            .map_err(|failure| {
                denied(
                    ResolutionErrorCode::UnsupportedSpecifier,
                    &failure.to_string(),
                    request,
                    context,
                    Some(&record.id),
                )
            })?;
        policy.authorize(request, record, context).map_err(|error| {
            denied(
                // A policy refusal never means a captured file was absent.
                // Hooks may use any resolver error code; normalize the origin
                // here so a misleading ModuleNotFound cannot become a guest
                // catch and optional-dependency fallback in the interpreter.
                ResolutionErrorCode::PolicyDenied,
                &format!("{}: {}", error.code.stable_code(), error.message),
                request,
                context,
                Some(&record.id),
            )
        })
    }

    fn outcome(
        &self,
        request: &ModuleRequest,
        record: ModuleRecord,
        context: &ResolutionContext,
    ) -> ResolutionOutcome {
        // Every record reaching this private method was constructed from the
        // sealed registry. Its complete canonical form is immutable for this
        // resolver's lifetime; caller-owned returned copies never enter here.
        // Compute only after authorization, outside the policy callback, so
        // denial does not populate the cache and reentrant policies cannot
        // deadlock on an initializing cell. Use the actual engine hash API.
        let compute = || {
            #[cfg(test)]
            self.hash_computations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            record.canonical_hash()
        };
        let content_hash = match self.content_hashes.get(&record.id) {
            Some(slot) => *slot.get_or_init(compute),
            None => compute(),
        };
        ResolutionOutcome {
            module: ResolvedModule {
                request_specifier: request.specifier.clone(),
                canonical_specifier: record.id.clone(),
                record,
                content_hash,
                probe_sequence: Vec::new(),
            },
            event: event(context, "allow", ""),
        }
    }

    fn shared_outcome(
        &self,
        request: &ModuleRequest,
        record: Arc<SharedModuleRecord>,
        context: &ResolutionContext,
    ) -> SharedResolutionOutcome {
        let compute = || {
            #[cfg(test)]
            self.hash_computations.fetch_add(1, Ordering::Relaxed);
            record.canonical_hash()
        };
        let content_hash = match self.content_hashes.get(&record.id) {
            Some(slot) => *slot.get_or_init(compute),
            None => compute(),
        };
        SharedResolutionOutcome {
            module: SharedResolvedModule {
                request_specifier: request.specifier.clone(),
                canonical_specifier: record.id.clone(),
                record,
                content_hash,
                probe_sequence: Vec::new(),
            },
            event: event(context, "allow", ""),
        }
    }

    fn resolve_shared_module(
        &self,
        module: &RegisteredModule,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<SharedResolutionOutcome> {
        let slot = self.shared_records.get(module.id());
        if let Some(Some(record)) = slot.and_then(OnceLock::get) {
            self.authorize(request, record.record(), context, policy)?;
            return Ok(self.shared_outcome(request, Arc::clone(record), context));
        }
        let candidate = Arc::new(SharedModuleRecord::new(
            self.record(module, request, context)?,
        ));
        self.authorize(request, candidate.record(), context, policy)?;
        // Identity caching is shared across relative/dirname aliases and roots;
        // every request is authorized with its actual runtime spelling first.
        let record = slot
            .and_then(|slot| {
                slot.get_or_init(|| {
                    let bytes = candidate.source.capacity();
                    self.retained_shared_source_bytes
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |retained| {
                            retained
                                .checked_add(bytes)
                                .filter(|total| *total <= self.shared_record_source_budget)
                        })
                        .ok()
                        .map(|_| Arc::clone(&candidate))
                })
                .as_ref()
            })
            .map(Arc::clone)
            .unwrap_or(candidate);
        Ok(self.shared_outcome(request, record, context))
    }
}

impl ModuleResolver for CapturedEngineResolver {
    fn resolve_metadata(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        self.validate_request(request, context)?;
        validate_metadata_import_attributes(&request.import_attributes).map_err(|failure| {
            denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                &failure.to_string(),
                request,
                context,
                None,
            )
        })?;
        let metadata = match request.style {
            ImportStyle::Require => {
                let target = self
                    .registry
                    .lookup_resolution(request.referrer.as_deref(), &request.specifier)
                    .map_err(|error| registry_error(error, request, context))?;
                self.filename_metadata(target)
            }
            ImportStyle::Import => {
                let target = self
                    .registry
                    .lookup_url_resolution(request.referrer.as_deref(), &request.specifier)
                    .map_err(|error| registry_error(error, request, context))?;
                ModuleMetadata {
                    id: target.id().to_owned(),
                    target: match target.target() {
                        ResolutionUrl::File { .. } => ModuleMetadataTarget::SourceUrl,
                        ResolutionUrl::Absolute { url } => {
                            ModuleMetadataTarget::AbsoluteUrl(url.clone())
                        }
                    },
                    required_capabilities: BTreeSet::from([RuntimeCapability::ModuleLoad]),
                    provenance: ModuleProvenance {
                        // This provenance describes the sealed workspace
                        // observation, not an authenticated external provider.
                        kind: ModuleSourceKind::Workspace,
                        origin: format!(
                            "franken-node-source-graph:{}",
                            self.registry.summary().graph_input_hash
                        ),
                    },
                }
            }
        };
        metadata_outcome(request, metadata, context, policy)
    }

    fn resolve_require_metadata_from_paths(
        &self,
        request: &ModuleRequest,
        paths: &[String],
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        self.validate_commonjs_metadata(request, context)?;
        // The engine ignores options for recognized builtins. Source capture
        // records that ordinary metadata route, never a search-root fallback.
        if request.specifier.starts_with("node:")
            || node_builtin_specifier(&request.specifier).is_some()
        {
            return self.resolve_metadata(request, context, policy);
        }
        let target = self
            .registry
            .lookup_resolution_from_paths(request.referrer.as_deref(), &request.specifier, paths)
            .map_err(|error| registry_error(error, request, context))?;
        metadata_outcome(request, self.filename_metadata(target), context, policy)
    }

    fn require_lookup_paths(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Option<Vec<String>>> {
        self.lookup_paths_at_root(request, context, policy, None)
    }

    fn resolve_shared(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<SharedResolutionOutcome> {
        self.validate_request(request, context)?;
        let module = self.lookup(request, context)?;
        self.resolve_shared_module(module, request, context, policy)
    }

    fn resolve(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<ResolutionOutcome> {
        self.validate_request(request, context)?;
        let module = self.lookup(request, context)?;
        let record = self.record(module, request, context)?;
        self.authorize(request, &record, context, policy)?;
        Ok(self.outcome(request, record, context))
    }

    fn resolve_chain(
        &self,
        entry_request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Vec<ResolutionOutcome>> {
        self.resolve_chain_at(entry_request, context, policy, None, None)
    }
}

impl CapturedEngineResolver {
    fn resolve_chain_at(
        &self,
        entry_request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
        root: Option<&Path>,
        absolute_request: Option<&CapturedAbsoluteRequest>,
    ) -> ResolutionResult<Vec<ResolutionOutcome>> {
        self.validate_request(entry_request, context)?;
        let requests = self
            .registry
            .walk_source_requests(
                entry_request.referrer.as_deref(),
                absolute_request.map_or(entry_request.specifier.as_str(), |request| {
                    request.specifier.as_str()
                }),
                source_style(entry_request.style),
                entry_request.import_attributes.as_map(),
                absolute_request.map_or(SourceRequestOrigin::Literal, |request| request.origin),
            )
            .map_err(|error| registry_error(error, entry_request, context))?;
        let mut outcomes: Vec<ResolutionOutcome> = Vec::new();
        let mut positions = BTreeMap::<String, usize>::new();
        let mut source_bytes = 0_usize;
        for route in requests {
            let route = route.map_err(|error| registry_error(error, entry_request, context))?;
            let specifier = if route.dirname_request
                || route.normalized_dirname_request
                || route.resolved_filename_request
            {
                let root = root.ok_or_else(|| {
                    denied(
                        ResolutionErrorCode::UnsupportedSpecifier,
                        "absolute source traversal requires an installed execution root",
                        entry_request,
                        context,
                        None,
                    )
                })?;
                if route.resolved_filename_request {
                    resolved_filename_runtime_specifier(root, route.specifier)
                        .map_err(|error| registry_error(error, entry_request, context))?
                } else if route.normalized_dirname_request {
                    normalized_dirname_runtime_specifier(root, route.specifier)
                        .map_err(|error| registry_error(error, entry_request, context))?
                } else {
                    let origin = self
                        .registry
                        .source_origin(route.referrer)
                        .map_err(|error| registry_error(error, entry_request, context))?;
                    dirname_runtime_specifier(root, origin, route.specifier)
                        .map_err(|error| registry_error(error, entry_request, context))?
                }
            } else {
                route.specifier.to_owned()
            };
            let mut request = ModuleRequest::new(specifier, engine_style(route.style))
                .with_import_attributes(engine_attributes(route.import_attributes))
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            request.referrer = route.referrer.map(str::to_owned);
            let module = route.module;
            if let Some(&position) = positions.get(module.id()) {
                // Cached source is not cached authorization. Checking this edge
                // precedes output deduplication, even for a cycle's back-edge.
                self.authorize(&request, &outcomes[position].module.record, context, policy)?;
                continue;
            }
            source_bytes = source_bytes
                .checked_add(self.prepared_sources.source(module).len())
                .ok_or_else(|| {
                    denied(
                        ResolutionErrorCode::UnsupportedSpecifier,
                        "resolved-chain source budget exceeded",
                        &request,
                        context,
                        Some(module.id()),
                    )
                })?;
            if source_bytes > self.chain_source_budget {
                return Err(denied(
                    ResolutionErrorCode::UnsupportedSpecifier,
                    "resolved-chain source budget exceeded",
                    &request,
                    context,
                    Some(module.id()),
                ));
            }
            let record = self.record(module, &request, context)?;
            self.authorize(&request, &record, context, policy)?;
            positions.insert(module.id().to_owned(), outcomes.len());
            outcomes.push(self.outcome(&request, record, context));
        }
        // Any error above drops all prepared outputs. This is traversal order,
        // not an ESM instantiation/evaluation order or a linkage certificate.
        Ok(outcomes)
    }
}

/// Per-execution path presentation, independent of the immutable registry.
/// One resolver/capsule may run under different roots concurrently. This
/// adapter does no filesystem lookup and never changes a captured caller.
struct RootedCapturedEngineResolver {
    inner: Arc<CapturedEngineResolver>,
    root: PathBuf,
    authorization_observer: Option<ModuleAuthorizationObserver>,
}

struct ObservedModulePolicy<'a> {
    inner: &'a dyn ModulePolicyHook,
    observer: Option<&'a ModuleAuthorizationObserver>,
}

impl ModulePolicyHook for ObservedModulePolicy<'_> {
    fn authorize(
        &self,
        request: &ModuleRequest,
        record: &ModuleRecord,
        context: &ResolutionContext,
    ) -> ResolutionResult<()> {
        self.inner.authorize(request, record, context)?;
        if let Some(observer) = self.observer {
            observer(request, record, context);
        }
        Ok(())
    }

    fn authorize_metadata(
        &self,
        request: &ModuleRequest,
        metadata: &ModuleMetadata,
        context: &ResolutionContext,
    ) -> ResolutionResult<()> {
        self.inner.authorize_metadata(request, metadata, context)
    }
}

struct CapturedAbsoluteRequest {
    specifier: String,
    origin: SourceRequestOrigin,
}

impl RootedCapturedEngineResolver {
    fn absolute_request(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        style: RequestStyle,
    ) -> ResolutionResult<Option<CapturedAbsoluteRequest>> {
        if !Path::new(&request.specifier).is_absolute() {
            return Ok(None);
        }
        let invalid = || {
            denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                "absolute module requests require an exact captured source origin",
                request,
                context,
                None,
            )
        };
        if request.style != ImportStyle::Require
            || !request.import_attributes.as_map().is_empty()
            || request.specifier.len() > 2 * super::super::MAX_PATH
        {
            return Err(invalid());
        }
        let origin = self
            .inner
            .registry
            .source_origin(request.referrer.as_deref())
            .map_err(|error| registry_error(error, request, context))?;
        let importer = request.referrer.as_deref().ok_or_else(invalid)?;
        // Filename metadata uses the installed source location verbatim. A
        // lexical equivalent, another caller or metadata-only capture cannot
        // obtain this separate executable route, even after a cache hit.
        if style == RequestStyle::Require
            && let Ok(relative) = Path::new(&request.specifier).strip_prefix(&self.root)
            && let Some(relative) = relative.to_str()
        {
            let specifier = format!("./{relative}");
            if self
                .inner
                .registry
                .has_resolved_filename_request(importer, &specifier)
                && resolved_filename_runtime_specifier(&self.root, &specifier)
                    .is_ok_and(|filename| filename == request.specifier)
            {
                return Ok(Some(CapturedAbsoluteRequest {
                    specifier,
                    origin: SourceRequestOrigin::ResolvedFilename,
                }));
            }
        }
        let root = normalized_dirname_runtime_specifier(&self.root, ".")
            .map_err(|error| registry_error(error, request, context))?;
        let captured = |specifier: &str| {
            self.inner
                .registry
                .has_normalized_dirname_request(importer, specifier, style)
                && normalized_dirname_runtime_specifier(&self.root, specifier)
                    .is_ok_and(|absolute| absolute == request.specifier)
        };
        // A normalized path may cross to a sibling of its importer, but the
        // exact project-relative spelling must have been captured for this
        // caller and purpose. No lexical equivalent or live lookup is used.
        if request.specifier == root {
            for specifier in [".", "./"] {
                if captured(specifier) {
                    return Ok(Some(CapturedAbsoluteRequest {
                        specifier: specifier.to_owned(),
                        origin: SourceRequestOrigin::NormalizedDirname,
                    }));
                }
            }
        }
        let prefix = if root == "/" {
            "/".to_owned()
        } else {
            format!("{root}/")
        };
        if let Some(suffix) = request.specifier.strip_prefix(&prefix) {
            let specifier = format!("./{suffix}");
            if captured(&specifier) {
                return Ok(Some(CapturedAbsoluteRequest {
                    specifier,
                    origin: SourceRequestOrigin::NormalizedDirname,
                }));
            }
        }
        let filename = self.root.join(&origin.path);
        let directory = filename
            .parent()
            .and_then(Path::to_str)
            .ok_or_else(invalid)?;
        let suffix = request
            .specifier
            .strip_prefix(directory)
            .filter(|suffix| suffix.starts_with('/'))
            .ok_or_else(invalid)?;
        let relative = format!(".{suffix}");
        // Resolve no filesystem entry here. Validate each path step before
        // exact route lookup, including reserved operator-state components.
        super::super::normalize(super::parent(&origin.path), &relative)
            .map_err(|error| registry_error(error, request, context))?;
        Ok(Some(CapturedAbsoluteRequest {
            specifier: relative,
            origin: SourceRequestOrigin::Dirname,
        }))
    }

    fn captured_paths(
        &self,
        request: &ModuleRequest,
        paths: &[String],
        context: &ResolutionContext,
    ) -> ResolutionResult<Vec<String>> {
        let invalid = || {
            denied(
                ResolutionErrorCode::UnsupportedSpecifier,
                "search directories must remain inside the captured project",
                request,
                context,
                None,
            )
        };
        if paths.len() > super::super::MAX_COMMONJS_SEARCH_PATHS {
            return Err(invalid());
        }
        paths
            .iter()
            .map(|hint| {
                if hint.len() > 2 * super::super::MAX_PATH {
                    return Err(invalid());
                }
                let path = Path::new(hint);
                let relative = if path.is_absolute() {
                    path.strip_prefix(&self.root)
                        .map_err(|_| invalid())?
                        .to_str()
                        .ok_or_else(invalid)?
                } else {
                    hint.as_str()
                };
                // Check every parent step: escaping and then re-entering the
                // project cannot manufacture captured authority.
                super::super::normalize("", relative)
                    .map_err(|error| registry_error(error, request, context))
            })
            .collect()
    }
}

impl ModuleResolver for RootedCapturedEngineResolver {
    fn resolve(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<ResolutionOutcome> {
        let observed_policy = ObservedModulePolicy {
            inner: policy,
            observer: self.authorization_observer.as_ref(),
        };
        let policy = &observed_policy;
        self.inner.validate_request(request, context)?;
        let Some(derived) = self.absolute_request(request, context, RequestStyle::Require)? else {
            return self.inner.resolve(request, context, policy);
        };
        let module = match derived.origin {
            SourceRequestOrigin::ResolvedFilename => self
                .inner
                .registry
                .lookup_resolved_filename(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::NormalizedDirname => self
                .inner
                .registry
                .lookup_normalized_dirname(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::Dirname => self
                .inner
                .registry
                .lookup_dirname(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::Literal => Err(super::error(
                "ERR_MODULE_REGISTRY_ROUTE",
                "invalid absolute request origin",
            )),
        }
        .map_err(|error| registry_error(error, request, context))?;
        let record = self.inner.record(module, request, context)?;
        self.inner.authorize(request, &record, context, policy)?;
        Ok(self.inner.outcome(request, record, context))
    }

    fn resolve_shared(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<SharedResolutionOutcome> {
        let observed_policy = ObservedModulePolicy {
            inner: policy,
            observer: self.authorization_observer.as_ref(),
        };
        let policy = &observed_policy;
        self.inner.validate_request(request, context)?;
        let Some(derived) = self.absolute_request(request, context, RequestStyle::Require)? else {
            return self.inner.resolve_shared(request, context, policy);
        };
        let module = match derived.origin {
            SourceRequestOrigin::ResolvedFilename => self
                .inner
                .registry
                .lookup_resolved_filename(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::NormalizedDirname => self
                .inner
                .registry
                .lookup_normalized_dirname(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::Dirname => self
                .inner
                .registry
                .lookup_dirname(request.referrer.as_deref(), &derived.specifier),
            SourceRequestOrigin::Literal => Err(super::error(
                "ERR_MODULE_REGISTRY_ROUTE",
                "invalid absolute request origin",
            )),
        }
        .map_err(|error| registry_error(error, request, context))?;
        self.inner
            .resolve_shared_module(module, request, context, policy)
    }

    fn resolve_metadata(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        self.inner.validate_request(request, context)?;
        let Some(derived) =
            self.absolute_request(request, context, RequestStyle::RequireResolve)?
        else {
            return self.inner.resolve_metadata(request, context, policy);
        };
        self.inner.validate_commonjs_metadata(request, context)?;
        let target = match derived.origin {
            SourceRequestOrigin::NormalizedDirname => {
                self.inner.registry.lookup_normalized_dirname_resolution(
                    request.referrer.as_deref(),
                    &derived.specifier,
                )
            }
            SourceRequestOrigin::Dirname => self
                .inner
                .registry
                .lookup_dirname_resolution(request.referrer.as_deref(), &derived.specifier),
            _ => Err(super::error(
                "ERR_MODULE_REGISTRY_ROUTE",
                "source load cannot grant filename metadata",
            )),
        }
        .map_err(|error| registry_error(error, request, context))?;
        metadata_outcome(
            request,
            self.inner.filename_metadata(target),
            context,
            policy,
        )
    }

    fn resolve_require_metadata_from_paths(
        &self,
        request: &ModuleRequest,
        paths: &[String],
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        self.inner.validate_commonjs_metadata(request, context)?;
        if request.specifier.starts_with("node:")
            || node_builtin_specifier(&request.specifier).is_some()
        {
            return self.inner.resolve_metadata(request, context, policy);
        }
        let paths = self.captured_paths(request, paths, context)?;
        self.inner
            .resolve_require_metadata_from_paths(request, &paths, context, policy)
    }

    fn require_lookup_paths(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Option<Vec<String>>> {
        self.inner
            .lookup_paths_at_root(request, context, policy, Some(&self.root))
    }

    fn resolve_chain(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Vec<ResolutionOutcome>> {
        let observed_policy = ObservedModulePolicy {
            inner: policy,
            observer: self.authorization_observer.as_ref(),
        };
        let policy = &observed_policy;
        let derived = self.absolute_request(request, context, RequestStyle::Require)?;
        self.inner
            .resolve_chain_at(request, context, policy, Some(&self.root), derived.as_ref())
    }
}

fn resolved_filename_runtime_specifier(
    root: &Path,
    specifier: &str,
) -> Result<String, CaptureError> {
    let suffix = specifier.strip_prefix("./").ok_or_else(|| {
        super::error(
            "ERR_MODULE_REGISTRY_ROUTE",
            "invalid resolved filename request",
        )
    })?;
    super::super::validate_path(suffix)?;
    root.join(suffix)
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            super::error(
                "ERR_MODULE_ENGINE_SOURCE_LOCATION",
                "resolved filename is not UTF-8",
            )
        })
}

fn normalized_dirname_runtime_specifier(
    root: &Path,
    specifier: &str,
) -> Result<String, CaptureError> {
    // Native path functions normalize their dirname operand as well. The
    // presentation root can contain trailing separators or lexical parents;
    // collapse those without inspecting any directory or following links.
    let mut directory = PathBuf::new();
    for component in root.components() {
        if component == std::path::Component::ParentDir {
            directory.pop();
        } else {
            directory.push(component.as_os_str());
        }
    }
    let root = directory.to_str().ok_or_else(|| {
        super::error(
            "ERR_MODULE_ENGINE_SOURCE_LOCATION",
            "execution root is not UTF-8",
        )
    })?;
    if specifier == "." {
        return Ok(root.to_owned());
    }
    let suffix = specifier.strip_prefix("./").ok_or_else(|| {
        super::error(
            "ERR_MODULE_REGISTRY_ROUTE",
            "invalid normalized dirname request",
        )
    })?;
    if !suffix.is_empty() {
        super::super::validate_path(suffix.strip_suffix('/').unwrap_or(suffix))?;
    }
    // Preserve a terminal separator, but avoid the double slash produced by
    // raw dirname concatenation when an execution is rooted directly at '/'.
    Ok(format!(
        "{}{suffix}",
        if root == "/" {
            "/".to_owned()
        } else {
            format!("{root}/")
        }
    ))
}

fn dirname_runtime_specifier(
    root: &Path,
    origin: &ModuleId,
    specifier: &str,
) -> Result<String, CaptureError> {
    let suffix = specifier
        .strip_prefix('.')
        .filter(|suffix| suffix.starts_with('/'))
        .ok_or_else(|| super::error("ERR_MODULE_REGISTRY_ROUTE", "invalid dirname request"))?;
    let filename = root.join(&origin.path);
    let directory = filename.parent().and_then(Path::to_str).ok_or_else(|| {
        super::error(
            "ERR_MODULE_ENGINE_SOURCE_LOCATION",
            "module origin is not UTF-8",
        )
    })?;
    Ok(format!("{directory}{suffix}"))
}

fn metadata_outcome(
    request: &ModuleRequest,
    metadata: ModuleMetadata,
    context: &ResolutionContext,
    policy: &dyn ModulePolicyHook,
) -> ResolutionResult<MetadataResolutionOutcome> {
    // A fresh metadata policy operation: no executable record, source
    // preparation, evaluation cache or filesystem is consulted.
    policy
        .authorize_metadata(request, &metadata, context)
        .map_err(|failure| {
            denied(
                ResolutionErrorCode::PolicyDenied,
                &format!("{}: {}", failure.code.stable_code(), failure.message),
                request,
                context,
                Some(&metadata.id),
            )
        })?;
    Ok(MetadataResolutionOutcome {
        module: ResolvedModuleMetadata {
            request_specifier: request.specifier.clone(),
            canonical_specifier: metadata.id.clone(),
            metadata,
            probe_sequence: Vec::new(),
        },
        event: event(context, "allow", ""),
    })
}

fn lowering_only_cjs_builtin_specifier(specifier: &str) -> Option<&'static str> {
    // `net`/`node:net` and `tls`/`node:tls` graduated to first-class
    // `NativeBuiltinModule::{Net, Tls}` providers in `franken_engine@ed33d8b56`.
    // Only `cluster` remains lowering-only for single-file closed-world CJS.
    match specifier {
        "cluster" | "node:cluster" => Some("node:cluster"),
        _ => None,
    }
}

fn native_builtin_provider(
    specifier: &str,
    style: RequestStyle,
) -> Result<Option<&'static str>, CaptureError> {
    if style == RequestStyle::RequireResolve {
        if let Some(name) = node_builtin_specifier(specifier) {
            return Ok(Some(name));
        }
        if specifier.starts_with("node:") {
            return Err(super::error(
                "MODULE_NOT_FOUND",
                "reserved Node name is absent from the engine builtin inventory",
            ));
        }
        return Ok(None);
    }
    if let Some(canonical) =
        NativeBuiltinModule::from_specifier(specifier).map(NativeBuiltinModule::canonical_specifier)
    {
        return Ok(Some(canonical));
    }
    if style == RequestStyle::Require {
        return Ok(lowering_only_cjs_builtin_specifier(specifier));
    }
    Ok(None)
}

fn engine_attributes(attributes: &super::ImportAttributes) -> EngineImportAttributes {
    EngineImportAttributes::new(attributes.clone())
        .expect("captured attribute maps obey the shared engine bounds")
}

fn source_style(style: ImportStyle) -> RequestStyle {
    match style {
        ImportStyle::Import => RequestStyle::Import,
        ImportStyle::Require => RequestStyle::Require,
    }
}
fn engine_style(style: RequestStyle) -> ImportStyle {
    match style {
        RequestStyle::Import | RequestStyle::ImportMetaResolve => ImportStyle::Import,
        RequestStyle::Require | RequestStyle::RequireResolve => ImportStyle::Require,
    }
}

fn bounded(value: &str, max: usize) -> String {
    let mut end = value.len().min(max);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn event(context: &ResolutionContext, outcome: &str, code: &str) -> ResolutionEvent {
    ResolutionEvent {
        trace_id: bounded(&context.trace_id, MAX_CONTEXT_BYTES),
        decision_id: bounded(&context.decision_id, MAX_CONTEXT_BYTES),
        policy_id: bounded(&context.policy_id, MAX_CONTEXT_BYTES),
        component: "captured_module_resolver".into(),
        event: "module_resolution".into(),
        outcome: outcome.into(),
        error_code: code.into(),
    }
}

fn denied(
    code: ResolutionErrorCode,
    message: &str,
    request: &ModuleRequest,
    context: &ResolutionContext,
    canonical: Option<&str>,
) -> Box<ResolutionError> {
    let event = event(context, "deny", code.stable_code());
    Box::new(ResolutionError {
        code,
        message: bounded(message, 4096),
        trace_id: event.trace_id.clone(),
        decision_id: event.decision_id.clone(),
        policy_id: event.policy_id.clone(),
        request_specifier: bounded(&request.specifier, 4096),
        canonical_specifier: canonical.map(str::to_owned),
        source_kind: canonical.map(|_| ModuleSourceKind::Workspace),
        probe_sequence: Vec::new(),
        event,
    })
}

fn registry_error(
    error: CaptureError,
    request: &ModuleRequest,
    context: &ResolutionContext,
) -> Box<ResolutionError> {
    let code = match error.code {
        "ERR_MODULE_REGISTRY_REFERRER" => ResolutionErrorCode::InvalidReferrer,
        // Only admitted, captured lookup failures become guest control flow.
        // Keep package-map failures distinct from absence. The engine retains
        // CommonJS throws versus dynamic-import rejections; unknown routes and
        // runtime policy denials never become optional-dependency fallback.
        "MODULE_NOT_FOUND" | "ERR_MODULE_NOT_FOUND" => ResolutionErrorCode::ModuleNotFound,
        "ERR_PACKAGE_PATH_NOT_EXPORTED" => ResolutionErrorCode::PackagePathNotExported,
        "ERR_PACKAGE_IMPORT_NOT_DEFINED" => ResolutionErrorCode::PackageImportNotDefined,
        "ERR_MODULE_REGISTRY_ROUTE" => ResolutionErrorCode::UnsupportedSpecifier,
        "ERR_MODULE_REGISTRY_REQUEST" if request.specifier.is_empty() => {
            ResolutionErrorCode::EmptySpecifier
        }
        _ => ResolutionErrorCode::UnsupportedSpecifier,
    };
    denied(
        code,
        &format!("{}: {}", error.code, error.detail),
        request,
        context,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::super::{EdgeState, GraphOptions, capsule, capture};
    use super::*;
    use frankenengine_engine::module_resolver::{AllowAllPolicy, CapabilityPolicyHook};
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    fn put(root: &Path, path: &str, source: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    fn resolver(root: &Path) -> CapturedEngineResolver {
        let graph = capture(root, "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        CapturedEngineResolver::new(graph, &pin).ok().unwrap()
    }
    fn context() -> ResolutionContext {
        ResolutionContext::new("trace", "decision", "policy")
    }
    fn granted() -> CapabilityPolicyHook {
        CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]))
    }

    #[test]
    fn source_restrictions_cover_query_instances_filename_metadata_and_file_urls_offline() {
        use sha2::Digest;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("original");
        put(
            &root,
            "app.mjs",
            r#"
import first from './dep.mjs?first#one';
import second from './dep.mjs?second#two';
import same from './same.mjs';
import literal from './literal%3F%23.mjs';
import './metadata.cjs';
import.meta.resolve('./dep.mjs?location#metadata');
export default [first, second, same, literal];
"#,
        );
        let source = "export default 'captured-private-source';";
        for path in ["dep.mjs", "same.mjs", "literal?#.mjs"] {
            put(&root, path, source);
        }
        put(&root, "metadata.cjs", "require.resolve('./dep.mjs');");
        let graph = capture(&root, "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let capsule = capsule::encode(&graph).unwrap();
        let r = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let hash_computations = r.hash_computations.load(Ordering::Relaxed);
        std::fs::rename(&root, parent.path().join("archived")).unwrap();

        let restrictions = r
            .counterfactual_source_restrictions(&["dep.mjs".into()])
            .unwrap();
        assert_eq!(
            r.hash_computations.load(Ordering::Relaxed),
            hash_computations
        );
        assert_eq!(restrictions.len(), 1);
        let projected = CapturedEngineResolver::project_counterfactual_source_restrictions(
            capsule::replay(capsule.bytes(), capsule.digest()).unwrap(),
            &pin,
            &["dep.mjs".into()],
        )
        .unwrap();
        assert_eq!(projected.graph_input_hash, pin);
        assert_eq!(projected.restrictions, restrictions);
        assert_eq!(
            projected.known_referrers,
            r.module_attribution_specs()
                .into_iter()
                .map(|module| module.id)
                .collect()
        );
        let restriction = &restrictions[0];
        assert_eq!(restriction.source_path, "dep.mjs");
        assert_eq!(
            restriction.source_sha256,
            hex::encode(sha2::Sha256::digest(source.as_bytes()))
        );
        assert_eq!(restriction.denied_module_ids.len(), 4);
        assert!(
            restriction
                .denied_module_ids
                .windows(2)
                .all(|ids| ids[0] < ids[1])
        );
        assert!(!format!("{restriction:?}").contains("captured-private-source"));
        let allowed = granted();
        let entry = r.resolve(&r.entry_request(), &context(), &allowed).unwrap();
        let request = |specifier: &str| {
            ModuleRequest::new(specifier, ImportStyle::Import)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let mut policy = allowed.clone();
        policy.denied_specifiers = restriction.denied_module_ids.iter().cloned().collect();
        for specifier in ["./dep.mjs?first#one", "./dep.mjs?second#two"] {
            let request = request(specifier);
            let original = r.resolve_shared(&request, &context(), &allowed).unwrap();
            assert!(
                restriction
                    .denied_module_ids
                    .contains(&original.module.record.id)
            );
            assert!(!policy.denied_specifiers.contains(specifier));
            assert_eq!(
                r.resolve_shared(&request, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
                "a warmed source record must still consult the identity restriction",
            );
        }
        let metadata_owner = r
            .resolve(&request("./metadata.cjs"), &context(), &allowed)
            .unwrap();
        let filename = ModuleRequest::new("./dep.mjs", ImportStyle::Require)
            .with_referrer(metadata_owner.module.record.id)
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        let url = request("./dep.mjs?location#metadata");
        for request in [&filename, &url] {
            let original = r.resolve_metadata(request, &context(), &allowed).unwrap();
            assert!(
                restriction
                    .denied_module_ids
                    .contains(&original.module.metadata.id)
            );
            assert!(!policy.denied_specifiers.contains(&request.specifier));
            assert_eq!(
                r.resolve_metadata(request, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
            );
        }
        let same = r
            .resolve(&request("./same.mjs"), &context(), &policy)
            .unwrap();
        assert_eq!(same.module.record.source, source);
        assert!(
            !restriction
                .denied_module_ids
                .contains(&same.module.record.id)
        );
        let selected = r
            .counterfactual_source_restrictions(&["same.mjs".into(), "dep.mjs".into()])
            .unwrap();
        assert_eq!(
            selected
                .iter()
                .map(|target| target.source_path.as_str())
                .collect::<Vec<_>>(),
            ["dep.mjs", "same.mjs"]
        );
        assert_eq!(selected[0].source_sha256, selected[1].source_sha256);
        assert!(
            selected[0]
                .denied_module_ids
                .iter()
                .all(|id| !selected[1].denied_module_ids.contains(id))
        );
        let literal = r
            .counterfactual_source_restrictions(&["literal?#.mjs".into()])
            .unwrap();
        let original = r
            .resolve(&request("./literal%3F%23.mjs"), &context(), &allowed)
            .unwrap();
        assert!(
            literal[0]
                .denied_module_ids
                .contains(&original.module.record.id)
        );
        assert!(
            r.counterfactual_source_restrictions(&["literal%3F%23.mjs".into()])
                .is_err()
        );
        assert!(
            !root.exists(),
            "identity expansion must not reopen the original tree"
        );
    }

    #[test]
    fn source_restrictions_deny_every_admitted_commonjs_alias_without_denying_equal_bytes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('./lib/dep.cjs'); require('./lib/../lib/dep.cjs'); require(require.resolve('./lib/dep.cjs')); require('./lib/same.cjs'); require('./bridge.cjs');",
        );
        put(root.path(), "bridge.cjs", "require('./lib/dep.cjs');");
        put(root.path(), "lib/dep.cjs", "module.exports = 42;");
        put(root.path(), "lib/same.cjs", "module.exports = 42;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let r = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let targets = r
            .counterfactual_source_restrictions(&["lib/dep.cjs".into()])
            .unwrap();
        let allowed = granted();
        let entry = r.resolve(&r.entry_request(), &context(), &allowed).unwrap();
        let request = |specifier: &str, referrer: &str| {
            ModuleRequest::new(specifier, ImportStyle::Require)
                .with_referrer(referrer)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let bridge = r
            .resolve(
                &request("./bridge.cjs", &entry.module.record.id),
                &context(),
                &allowed,
            )
            .unwrap();
        let mut policy = allowed;
        policy.denied_specifiers = targets[0].denied_module_ids.iter().cloned().collect();
        let installed = r
            .execution_replayable_resolver(root.path(), policy.clone(), None)
            .unwrap();
        assert_eq!(installed.capture_policy(), Some(&policy));
        let absolute = root.path().join("lib/dep.cjs").display().to_string();
        for request in [
            request("./lib/dep.cjs", &entry.module.record.id),
            request("./lib/../lib/dep.cjs", &entry.module.record.id),
            request(&absolute, &entry.module.record.id),
            request("./lib/dep.cjs", &bridge.module.record.id),
        ] {
            assert!(!policy.denied_specifiers.contains(&request.specifier));
            assert_eq!(
                installed
                    .resolve_shared(&request, &context())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
            );
        }
        assert_eq!(
            installed
                .resolve(
                    &request("./lib/same.cjs", &entry.module.record.id),
                    &context()
                )
                .unwrap()
                .module
                .record
                .source,
            "module.exports = 42;",
        );
    }

    #[test]
    fn source_restrictions_refuse_entry_instances_metadata_only_and_noncanonical_selectors() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './app.mjs?copy#entry'; import './dep.mjs'; import './metadata.cjs'; import.meta.resolve('./absent.mjs'); import.meta.resolve('node:fs');",
        );
        put(root.path(), "dep.mjs", "export default 42;");
        put(
            root.path(),
            "metadata.cjs",
            "require.resolve('./metadata-only.mjs');",
        );
        put(
            root.path(),
            "metadata-only.mjs",
            "throw 'not an executable capture';",
        );
        let r = resolver(root.path());
        assert!(
            r.module_attribution_specs()
                .iter()
                .filter(|module| module.origin_path == "app.mjs")
                .count()
                > 1
        );
        for path in [
            "",
            "app.mjs",
            "./app.mjs",
            "app.mjs?copy#entry",
            "./dep.mjs",
            "../dep.mjs",
            "folder/../dep.mjs",
            "folder/./dep.mjs",
            "folder//dep.mjs",
            "/dep.mjs",
            "dep.mjs/",
            "dep.mjs?copy",
            "dep.mjs#fragment",
            "dep\\mjs",
            "file:///dep.mjs",
            "node:fs",
            "fs",
            ".git/dep.mjs",
            ".franken-node/dep.mjs",
            "metadata-only.mjs",
            "absent.mjs",
            "not-captured.mjs",
            "dep\0.mjs",
            "dep\n.mjs",
        ] {
            assert_eq!(
                r.counterfactual_source_restrictions(&[path.into()])
                    .unwrap_err()
                    .code,
                "ERR_MODULE_COUNTERFACTUAL_TARGET",
                "{path:?}"
            );
        }
        assert!(r.counterfactual_source_restrictions(&[]).is_err());
        assert!(
            r.counterfactual_source_restrictions(&["dep.mjs".into(), "dep.mjs".into()])
                .is_err()
        );
        assert!(
            r.counterfactual_source_restrictions(&["x".repeat(4097)])
                .is_err()
        );
        assert!(
            r.counterfactual_source_restrictions(&[format!("{}dep.mjs", "a/".repeat(64))])
                .is_err()
        );
        let over_limit = (0..=MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS)
            .map(|index| format!("dep{index}.mjs"))
            .collect::<Vec<_>>();
        assert!(r.counterfactual_source_restrictions(&over_limit).is_err());
    }

    #[test]
    fn source_restrictions_accept_the_bounded_population_in_canonical_order() {
        let root = tempfile::tempdir().unwrap();
        let paths = (0..MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS)
            .map(|index| format!("dep{index:02}.mjs"))
            .collect::<Vec<_>>();
        put(
            root.path(),
            "app.mjs",
            &paths
                .iter()
                .map(|path| format!("import './{path}';\n"))
                .collect::<String>(),
        );
        for path in &paths {
            put(root.path(), path, "export default 42;");
        }
        let r = resolver(root.path());
        let mut reverse = paths.clone();
        reverse.reverse();
        let selected = r.counterfactual_source_restrictions(&reverse).unwrap();
        assert_eq!(selected.len(), MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS);
        assert_eq!(
            selected
                .iter()
                .map(|target| &target.source_path)
                .collect::<Vec<_>>(),
            paths.iter().collect::<Vec<_>>()
        );
        assert!(
            selected
                .iter()
                .all(|target| target.denied_module_ids.len() == 1)
        );
        assert_eq!(
            selected
                .iter()
                .flat_map(|target| &target.denied_module_ids)
                .collect::<BTreeSet<_>>()
                .len(),
            MAX_COUNTERFACTUAL_SOURCE_RESTRICTIONS,
        );
    }

    #[test]
    fn source_projection_matches_prepared_typescript_without_preparing_in_parent() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mts",
            "import { value } from './dep.mts?one'; import './dep.mts?two'; export default value;",
        );
        let source = "export const value: number = 42;";
        put(root.path(), "dep.mts", source);
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let capsule = capsule::encode(&graph).unwrap();
        let projected = CapturedEngineResolver::project_counterfactual_source_restrictions(
            graph,
            &pin,
            &["dep.mts".into()],
        )
        .unwrap();
        assert_eq!(projected.restrictions[0].denied_module_ids.len(), 2);

        let mut too_small = ParserOptions::default();
        too_small.budget.max_source_bytes = 1;
        assert!(
            CapturedEngineResolver::new_with_parser_options(
                capsule::replay(capsule.bytes(), capsule.digest()).unwrap(),
                &pin,
                too_small,
            )
            .is_err(),
            "identity projection must not establish execution admission"
        );
        let prepared = CapturedEngineResolver::new(
            capsule::replay(capsule.bytes(), capsule.digest()).unwrap(),
            &pin,
        )
        .ok()
        .unwrap();
        assert_eq!(
            projected.restrictions,
            prepared
                .counterfactual_source_restrictions(&["dep.mts".into()])
                .unwrap()
        );
        assert_eq!(
            projected.known_referrers,
            prepared
                .module_attribution_specs()
                .into_iter()
                .map(|module| module.id)
                .collect()
        );
        assert!(prepared.preparation_reports().count() >= 2);
        assert!(!format!("{projected:?}").contains(source));
    }

    #[test]
    fn replayable_installation_seals_exact_policy_inputs_and_preserves_attribution() {
        use frankenengine_engine::module_resolver::{ModuleReplayEvent, ModuleReplayLimits};
        use std::sync::Mutex;

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('./dep.cjs'); require('./blocked.cjs'); require.resolve('./metadata.cjs');",
        );
        put(root.path(), "dep.cjs", "module.exports = 42;");
        put(root.path(), "blocked.cjs", "module.exports = 'blocked';");
        put(
            root.path(),
            "metadata.cjs",
            "throw 'metadata must not execute';",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let resolver = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let mut policy = granted();
        policy.denied_specifiers.insert("./blocked.cjs".into());
        let context = context();
        let entry = resolver
            .resolve(&resolver.entry_request(), &context, &policy)
            .unwrap();
        let request = |specifier: &str| {
            ModuleRequest::new(specifier, ImportStyle::Require)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let dep = request("./dep.cjs");
        let original = resolver.resolve(&dep, &context, &policy).unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let tracker = Arc::clone(&observed);
        let observer: ModuleAuthorizationObserver = Arc::new(move |request, record, context| {
            tracker.lock().unwrap().push((
                request.clone(),
                record.id.clone(),
                record.canonical_hash(),
                context.clone(),
            ));
        });
        let plain = resolver
            .execution_replayable_resolver(root.path(), policy.clone(), None)
            .unwrap();
        let attributed = resolver
            .execution_replayable_resolver(root.path(), policy.clone(), Some(observer))
            .unwrap();
        let generic = resolver
            .execution_resolver(root.path(), Arc::new(policy.clone()))
            .unwrap();
        assert!(
            generic.capture_policy().is_none(),
            "custom hooks remain unsealed"
        );
        assert_eq!(attributed.capture_policy(), Some(&policy));
        for id in [&entry.module.record.id, &original.module.record.id] {
            assert_eq!(attributed.source_location(id), generic.source_location(id));
        }
        let limits = ModuleReplayLimits {
            max_source_bytes: 1024 * 1024,
            max_graph_bytes: 4 * 1024 * 1024,
            max_events: 16,
        };
        let (plain, plain_capture) = plain.start_replay_capture(&entry, limits).unwrap();
        let (attributed, attributed_capture) =
            attributed.start_replay_capture(&entry, limits).unwrap();
        for name in ["app.cjs", "dep.cjs", "blocked.cjs", "metadata.cjs"] {
            std::fs::rename(
                root.path().join(name),
                root.path().join(format!("saved-{name}")),
            )
            .unwrap();
        }
        for installed in [&plain, &attributed] {
            let first = installed.resolve_shared(&dep, &context).unwrap();
            assert_eq!(first.module.content_hash, original.module.content_hash);
            assert_eq!(installed.resolve(&dep, &context).unwrap(), original);
            let cached = installed.resolve_shared(&dep, &context).unwrap();
            assert!(Arc::ptr_eq(&first.module.record, &cached.module.record));
            installed
                .resolve_metadata(&request("./metadata.cjs"), &context)
                .unwrap();
            assert_eq!(
                installed
                    .resolve(&request("./blocked.cjs"), &context)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
            );
        }
        let captured = attributed_capture.finish().unwrap();
        assert_eq!(captured, plain_capture.finish().unwrap());
        assert_eq!(captured.policy, Some(policy));
        assert_eq!(captured.entry, entry);
        assert_eq!(captured.events.len(), 5);
        for event in &captured.events {
            let authorizations = match event {
                ModuleReplayEvent::Load { authorizations, .. }
                | ModuleReplayEvent::Metadata { authorizations, .. }
                | ModuleReplayEvent::LookupPaths { authorizations, .. } => authorizations,
            };
            assert!(
                !authorizations.is_empty(),
                "observer must retain engine policy recording"
            );
        }
        let expected = (
            dep,
            original.module.record.id,
            original.module.content_hash,
            context,
        );
        assert_eq!(*observed.lock().unwrap(), vec![expected; 3]);
        assert!(!root.path().join("dep.cjs").exists());
        assert!(!root.path().join("metadata.cjs").exists());
    }

    #[test]
    #[cfg(unix)]
    fn resolved_filename_requests_relocate_exactly_and_reauthorize_cached_cycles() {
        let source = tempfile::tempdir().unwrap();
        put(
            source.path(),
            "app.cjs",
            "require(require.resolve('./dep.cjs')); require.resolve('./metadata.cjs');",
        );
        put(
            source.path(),
            "dep.cjs",
            "require(require.resolve('./app.cjs')); module.exports = 42;",
        );
        put(source.path(), "metadata.cjs", "require('not-captured');");
        let graph = capture(source.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let inner = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let entry = inner.entry_request();
        assert!(inner.resolve_chain(&entry, &context(), &granted()).is_err());
        put(
            source.path(),
            "dep.cjs",
            "throw Error('live source was reopened');",
        );
        for destination in [
            PathBuf::from("/"),
            source.path().join("unopened root"),
            source.path().join("unused/../literal root"),
        ] {
            let rooted = RootedCapturedEngineResolver {
                inner: Arc::clone(&inner),
                root: destination.clone(),
                authorization_observer: None,
            };
            let request = |specifier: String| {
                ModuleRequest::new(specifier, ImportStyle::Require)
                    .with_referrer(entry.specifier.clone())
                    .with_compatibility_mode(CompatibilityMode::NodeCompat)
            };
            let filename = destination.join("dep.cjs").to_str().unwrap().to_owned();
            let derived = request(filename.clone());
            let policy = ChangingPolicy {
                allowed: Cell::new(true),
                calls: Cell::new(0),
            };
            let metadata = rooted
                .resolve_metadata(&request("./dep.cjs".to_owned()), &context(), &policy)
                .unwrap();
            let first = rooted
                .resolve_shared(&derived, &context(), &policy)
                .unwrap();
            let repeated = rooted
                .resolve_shared(&derived, &context(), &policy)
                .unwrap();
            assert!(Arc::ptr_eq(&first.module.record, &repeated.module.record));
            assert_eq!(first.module.record.id, metadata.module.metadata.id);
            assert!(first.module.record.source.contains("module.exports = 42"));
            assert_eq!(first.module.request_specifier, filename);
            assert_eq!(
                rooted
                    .resolve(&derived, &context(), &policy)
                    .unwrap()
                    .module
                    .record
                    .id,
                first.module.record.id
            );
            policy.allowed.set(false);
            assert_eq!(
                rooted
                    .resolve_shared(&derived, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied
            );
            assert_eq!(policy.calls.get(), 5);
            for invalid in [
                request("./dep.cjs".to_owned()),
                request(
                    destination
                        .join("metadata.cjs")
                        .to_str()
                        .unwrap()
                        .to_owned(),
                ),
                request(format!("{}/./dep.cjs", destination.display())),
                request(format!("{}//dep.cjs", destination.display())),
                derived
                    .clone()
                    .with_referrer(first.module.record.id.clone()),
                ModuleRequest {
                    style: ImportStyle::Import,
                    ..derived.clone()
                },
            ] {
                assert!(
                    rooted
                        .resolve_shared(&invalid, &context(), &AllowAllPolicy)
                        .is_err(),
                    "{}",
                    invalid.specifier
                );
            }
            assert!(
                rooted
                    .resolve_metadata(&derived, &context(), &AllowAllPolicy)
                    .is_err()
            );
            let chain = rooted
                .resolve_chain(&entry, &context(), &granted())
                .unwrap();
            assert_eq!(chain.len(), 2);
            assert_eq!(chain[1].module.request_specifier, filename);
            let mut denial = granted();
            denial
                .denied_specifiers
                .insert(destination.join("app.cjs").to_str().unwrap().to_owned());
            assert_eq!(
                rooted
                    .resolve_chain(&entry, &context(), &denial)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied
            );
        }
    }

    #[test]
    fn dirname_chain_authorizes_relocated_cycle_edges_before_deduplication() {
        struct Observe(RefCell<Vec<String>>);
        impl ModulePolicyHook for Observe {
            fn authorize(
                &self,
                request: &ModuleRequest,
                _: &ModuleRecord,
                _: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.0.borrow_mut().push(request.specifier.clone());
                Ok(())
            }
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require(__dirname+'/dep.cjs');");
        put(root.path(), "dep.cjs", "require(__dirname+'/app.cjs');");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let inner = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let entry = inner.entry_request();
        assert!(inner.resolve_chain(&entry, &context(), &granted()).is_err());
        let destination = root.path().join("unopened destination");
        assert!(!destination.exists());
        let rooted = RootedCapturedEngineResolver {
            inner,
            root: destination.clone(),
            authorization_observer: None,
        };
        let observe = Observe(RefCell::new(Vec::new()));
        let outcomes = rooted.resolve_chain(&entry, &context(), &observe).unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(
            *observe.0.borrow(),
            vec![
                entry.specifier.clone(),
                destination.join("dep.cjs").display().to_string(),
                destination.join("app.cjs").display().to_string(),
            ]
        );
        let mut denial = granted();
        denial
            .denied_specifiers
            .insert(destination.join("app.cjs").display().to_string());
        assert_eq!(
            rooted
                .resolve_chain(&entry, &context(), &denial)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
    }

    #[test]
    #[cfg(unix)]
    fn dirname_requests_preserve_the_root_directory_separator() {
        let source = tempfile::tempdir().unwrap();
        put(
            source.path(),
            "app.cjs",
            "require(__dirname+'/dep.cjs'); require.resolve(__dirname+'/asset.txt');",
        );
        put(source.path(), "dep.cjs", "module.exports=42;");
        put(source.path(), "asset.txt", "metadata only");
        let graph = capture(source.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let inner = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let entry = inner.entry_request();
        // No file in the execution root is read. The engine supplies '/' as
        // dirname for '/app.cjs', so concatenating '/dep.cjs' yields '//dep.cjs'.
        let rooted = RootedCapturedEngineResolver {
            inner,
            root: PathBuf::from("/"),
            authorization_observer: None,
        };
        let request = |specifier: &str| {
            ModuleRequest::new(specifier, ImportStyle::Require)
                .with_referrer(entry.specifier.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let resolved = rooted
            .resolve_shared(&request("//dep.cjs"), &context(), &granted())
            .unwrap();
        assert_eq!(resolved.module.request_specifier, "//dep.cjs");
        assert_eq!(
            rooted
                .resolve_metadata(&request("//asset.txt"), &context(), &granted())
                .unwrap()
                .module
                .request_specifier,
            "//asset.txt"
        );
        assert!(
            rooted
                .resolve_shared(&request("/dep.cjs"), &context(), &granted())
                .is_err()
        );
        assert!(
            rooted
                .resolve_metadata(&request("/asset.txt"), &context(), &granted())
                .is_err()
        );
        let chain = rooted
            .resolve_chain(&entry, &context(), &granted())
            .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].module.request_specifier, "//dep.cjs");
    }

    #[test]
    #[cfg(unix)]
    fn normalized_path_requests_relocate_to_root_and_authorize_cycle_back_edges() {
        struct Observe(RefCell<Vec<String>>);
        impl ModulePolicyHook for Observe {
            fn authorize(
                &self,
                request: &ModuleRequest,
                _: &ModuleRecord,
                _: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.0.borrow_mut().push(request.specifier.clone());
                Ok(())
            }
        }
        let source = tempfile::tempdir().unwrap();
        put(
            source.path(),
            "app.cjs",
            r#"
const path=require('node:path');
require(path.join(__dirname,'nested','dep.cjs'));
require.resolve(path.resolve(__dirname,'asset.txt'));
"#,
        );
        put(
            source.path(),
            "nested/dep.cjs",
            "const path=require('node:path'); require(path.resolve(__dirname,'..','app.cjs'));",
        );
        put(source.path(), "asset.txt", "metadata only");
        let graph = capture(source.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let inner = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let entry = inner.entry_request();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        assert!(inner.resolve_chain(&entry, &context(), &policy).is_err());
        let request = |specifier: &str| {
            ModuleRequest::new(specifier, ImportStyle::Require)
                .with_referrer(entry.specifier.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let lexical_root = RootedCapturedEngineResolver {
            inner: Arc::clone(&inner),
            root: PathBuf::from("/unopened/./discard/../"),
            authorization_observer: None,
        };
        assert!(
            lexical_root
                .resolve_shared(&request("/unopened/nested/dep.cjs"), &context(), &policy)
                .is_ok()
        );
        assert!(
            lexical_root
                .resolve_shared(
                    &request("/unopened/discard/../nested/dep.cjs"),
                    &context(),
                    &policy
                )
                .is_err()
        );
        let rooted = RootedCapturedEngineResolver {
            inner,
            root: PathBuf::from("/"),
            authorization_observer: None,
        };
        let loaded = rooted
            .resolve_shared(&request("/nested/dep.cjs"), &context(), &policy)
            .unwrap();
        assert_eq!(loaded.module.request_specifier, "/nested/dep.cjs");
        assert_eq!(
            rooted
                .resolve_metadata(&request("/asset.txt"), &context(), &policy)
                .unwrap()
                .module
                .request_specifier,
            "/asset.txt"
        );
        for uncaptured in ["//nested/dep.cjs", "/nested/./dep.cjs", "./nested/dep.cjs"] {
            assert!(
                rooted
                    .resolve_shared(&request(uncaptured), &context(), &policy)
                    .is_err()
            );
        }
        assert!(
            rooted
                .resolve_metadata(&request("//asset.txt"), &context(), &policy)
                .is_err()
        );
        let observe = Observe(RefCell::new(Vec::new()));
        let chain = rooted.resolve_chain(&entry, &context(), &observe).unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(
            *observe.0.borrow(),
            vec![
                entry.specifier.clone(),
                "node:path".into(),
                "/nested/dep.cjs".into(),
                "node:path".into(),
                "/app.cjs".into(),
            ]
        );
        let mut deny = policy;
        deny.denied_specifiers.insert("/app.cjs".into());
        assert_eq!(
            rooted
                .resolve_chain(&entry, &context(), &deny)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
    }

    #[test]
    fn native_builtin_terminals_keep_original_pin_and_exact_commonjs_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('buffer'); require('node:buffer'); require('./side.cjs');",
        );
        put(root.path(), "side.cjs", "require('events');");
        put(
            root.path(),
            "node_modules/buffer/index.js",
            "throw new Error('shadowed builtin');",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        assert_eq!(graph.report().modules.len(), 2);
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        assert_eq!(resolver.summary().graph_input_hash, pin);
        assert_eq!(resolver.summary().modules, 4);
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let request = |name: &str, style| {
            ModuleRequest::new(name, style)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let bare = resolver
            .resolve(
                &request("buffer", ImportStyle::Require),
                &context(),
                &policy,
            )
            .unwrap();
        let prefixed = resolver
            .resolve(
                &request("node:buffer", ImportStyle::Require),
                &context(),
                &policy,
            )
            .unwrap();
        assert_eq!(bare.module.record, prefixed.module.record);
        assert_eq!(
            bare.module.content_hash,
            bare.module.record.canonical_hash()
        );
        assert_eq!(
            NativeBuiltinModule::from_record(&bare.module.record),
            Some(NativeBuiltinModule::Buffer)
        );
        assert!(bare.module.record.source.is_empty());
        assert!(bare.module.record.dependencies.is_empty());
        assert_eq!(
            resolver
                .resolve(&request("buffer", ImportStyle::Import), &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
        assert_eq!(
            resolver
                .resolve(
                    &request("events", ImportStyle::Require),
                    &context(),
                    &policy
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
        assert_eq!(
            resolver
                .resolve(
                    &request("buffer", ImportStyle::Require),
                    &context(),
                    &granted()
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(
            resolver
                .resolve_chain(&resolver.entry_request(), &context(), &policy)
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn native_builtin_hash_cache_does_not_retain_a_policy_grant() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('buffer');");
        let resolver = resolver_entry(root.path(), "app.cjs");
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let request = ModuleRequest::new("buffer", ImportStyle::Require)
            .with_referrer(entry.module.record.id)
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        let first = resolver.resolve(&request, &context(), &policy).unwrap();
        policy.allowed.set(false);
        assert_eq!(
            resolver
                .resolve(&request, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        policy.allowed.set(true);
        assert_eq!(
            first.module.record,
            resolver
                .resolve(&request, &context(), &policy)
                .unwrap()
                .module
                .record
        );
        assert_eq!(policy.calls.get(), 4);
    }

    #[test]
    fn path_esm_terminals_keep_distinct_facades_and_per_request_policy() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import 'node:path'; import 'path/posix'; import('node:path/win32');",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(!graph.report().fully_resolved);
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        assert_eq!(resolver.summary().graph_input_hash, pin);
        assert_eq!(resolver.summary().modules, 4);
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let request = |specifier: &str, style| {
            ModuleRequest::new(specifier, style)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let path_request = request("node:path", ImportStyle::Import);
        let path = resolver
            .resolve(&path_request, &context(), &policy)
            .unwrap();
        policy.allowed.set(false);
        assert_eq!(
            resolver
                .resolve(&path_request, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        policy.allowed.set(true);
        assert_eq!(
            resolver
                .resolve(&path_request, &context(), &policy)
                .unwrap()
                .module
                .record,
            path.module.record
        );
        for (specifier, native) in [
            ("path/posix", NativeBuiltinModule::PathPosix),
            ("node:path/win32", NativeBuiltinModule::PathWin32),
        ] {
            let delivered = resolver
                .resolve(
                    &request(specifier, ImportStyle::Import),
                    &context(),
                    &policy,
                )
                .unwrap();
            assert_eq!(
                NativeBuiltinModule::from_record(&delivered.module.record),
                Some(native)
            );
            assert_ne!(delivered.module.record.id, path.module.record.id);
            assert!(delivered.module.record.source.is_empty());
        }
        for (specifier, style) in [
            ("node:path", ImportStyle::Require),
            ("path", ImportStyle::Import),
            ("node:path/posix", ImportStyle::Import),
        ] {
            assert_eq!(
                resolver
                    .resolve(&request(specifier, style), &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(policy.calls.get(), 6);
    }

    #[test]
    fn native_builtin_esm_terminals_preserve_pins_and_exact_import_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
            import 'buffer';
            export { join } from 'node:path';
            import('node:events');
            import { nextTick } from 'node:process';
        "#,
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(!graph.report().fully_resolved);
        assert!(graph.report().diagnostics.is_empty());
        assert_eq!(graph.report().modules.len(), 1);
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        assert_eq!(resolver.summary().graph_input_hash, pin);
        assert_eq!(resolver.summary().modules, 5);
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let request = |name: &str, style| {
            ModuleRequest::new(name, style)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        for (name, native) in [
            ("buffer", NativeBuiltinModule::Buffer),
            ("node:path", NativeBuiltinModule::Path),
            ("node:events", NativeBuiltinModule::Events),
            ("node:process", NativeBuiltinModule::Process),
        ] {
            let delivered = resolver
                .resolve(&request(name, ImportStyle::Import), &context(), &policy)
                .unwrap();
            assert_eq!(
                NativeBuiltinModule::from_record(&delivered.module.record),
                Some(native)
            );
            assert_eq!(
                delivered.module.content_hash,
                delivered.module.record.canonical_hash()
            );
            assert!(delivered.module.record.source.is_empty());
            assert!(delivered.module.record.dependencies.is_empty());
        }
        // A supported provider is not authority to invent another route or
        // load style, even when an alias selects the same cached descriptor.
        for (name, style) in [
            ("buffer", ImportStyle::Require),
            ("node:buffer", ImportStyle::Import),
            ("events", ImportStyle::Import),
            ("node:process", ImportStyle::Require),
            ("process", ImportStyle::Import),
        ] {
            assert_eq!(
                resolver
                    .resolve(&request(name, style), &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(
            resolver
                .resolve(
                    &request("buffer", ImportStyle::Import),
                    &context(),
                    &granted()
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
    }

    #[test]
    fn filesystem_builtin_routes_share_descriptors_without_granting_io() {
        for (file, source, style) in [
            (
                "app.cjs",
                "require('fs'); require('node:fs'); require('fs/promises'); require('node:fs/promises');",
                ImportStyle::Require,
            ),
            (
                "app.mjs",
                "import 'fs'; import 'node:fs'; import 'fs/promises'; import('node:fs/promises');",
                ImportStyle::Import,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), file, source);
            put(
                root.path(),
                "node_modules/fs/index.js",
                "throw new Error('shadowed builtin');",
            );
            let graph = capture(root.path(), file, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let resolver = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
            assert_eq!(resolver.summary().graph_input_hash, pin);
            assert_eq!(resolver.summary().modules, 3);
            let policy = CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
            ]));
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &policy)
                .unwrap();
            for (bare, native) in [
                ("fs", NativeBuiltinModule::Fs),
                ("fs/promises", NativeBuiltinModule::FsPromises),
            ] {
                let request = |specifier: &str| {
                    ModuleRequest::new(specifier, style)
                        .with_referrer(entry.module.record.id.clone())
                        .with_compatibility_mode(CompatibilityMode::NodeCompat)
                };
                let resolved = resolver
                    .resolve(&request(bare), &context(), &policy)
                    .unwrap();
                let alias = resolver
                    .resolve(&request(&format!("node:{bare}")), &context(), &policy)
                    .unwrap();
                assert_eq!(resolved.module.record, alias.module.record);
                assert_eq!(
                    NativeBuiltinModule::from_record(&resolved.module.record),
                    Some(native)
                );
                assert_eq!(
                    resolved.module.content_hash,
                    resolved.module.record.canonical_hash()
                );
                assert_eq!(
                    resolved.module.record.required_capabilities,
                    BTreeSet::from([RuntimeCapability::ModuleLoad, RuntimeCapability::Builtin,])
                );
                assert!(resolved.module.record.source.is_empty());
                assert!(resolved.module.record.dependencies.is_empty());
                assert_eq!(
                    resolver
                        .resolve(&request(bare), &context(), &granted())
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::PolicyDenied
                );
            }
        }
    }

    #[test]
    fn package_import_alias_delivers_fs_provider_without_granting_io() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r##"{"imports":{"#fs":"fs"}}"##);
        put(root.path(), "app.mjs", "import '#fs';");
        let resolver = resolver(root.path());
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let request = |specifier: &str| {
            ModuleRequest::new(specifier, ImportStyle::Import)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let resolved = resolver
            .resolve(&request("#fs"), &context(), &policy)
            .unwrap();
        assert_eq!(
            NativeBuiltinModule::from_record(&resolved.module.record),
            Some(NativeBuiltinModule::Fs)
        );
        assert_eq!(
            resolved.module.content_hash,
            resolved.module.record.canonical_hash()
        );
        assert_eq!(
            resolved.module.record.required_capabilities,
            BTreeSet::from([RuntimeCapability::ModuleLoad, RuntimeCapability::Builtin])
        );
        assert!(resolved.module.record.source.is_empty());
        assert!(resolved.module.record.dependencies.is_empty());
        assert_eq!(
            resolver
                .resolve(&request("#fs"), &context(), &granted())
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(
            resolver
                .resolve(&request("fs"), &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
    }

    #[test]
    fn captured_stream_submodules_preserve_descriptors_routes_and_offline_replay() {
        for (entrypoint, style, source) in [
            (
                "app.cjs",
                ImportStyle::Require,
                "require('stream/consumers'); require('node:stream/consumers'); \
                 require('stream/web'); require('node:stream/web');",
            ),
            (
                "app.mjs",
                ImportStyle::Import,
                "import 'stream/consumers'; import 'node:stream/consumers'; \
                 import 'stream/web'; import 'node:stream/web';",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entrypoint, source);
            let graph = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            put(
                root.path(),
                entrypoint,
                "throw new Error('live source was reopened');",
            );
            let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let restored = CapturedEngineResolver::new(replay, &pin).ok().unwrap();
            let policy = CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
            ]));
            let before = live
                .resolve_chain(&live.entry_request(), &context(), &policy)
                .unwrap();
            assert_eq!(
                before,
                restored
                    .resolve_chain(&restored.entry_request(), &context(), &policy)
                    .unwrap()
            );
            assert_eq!(live.summary().modules, 3);
            let entry = live
                .resolve(&live.entry_request(), &context(), &policy)
                .unwrap();
            let request = |specifier: &str, request_style| {
                ModuleRequest::new(specifier, request_style)
                    .with_referrer(entry.module.record.id.clone())
                    .with_compatibility_mode(CompatibilityMode::NodeCompat)
            };
            for (bare, native) in [
                ("stream/consumers", NativeBuiltinModule::StreamConsumers),
                ("stream/web", NativeBuiltinModule::StreamWeb),
            ] {
                let delivered = live
                    .resolve(&request(bare, style), &context(), &policy)
                    .unwrap();
                let alias = live
                    .resolve(
                        &request(&format!("node:{bare}"), style),
                        &context(),
                        &policy,
                    )
                    .unwrap();
                assert_eq!(delivered.module.record, alias.module.record);
                assert_eq!(
                    NativeBuiltinModule::from_record(&delivered.module.record),
                    Some(native)
                );
                assert_eq!(
                    delivered.module.content_hash,
                    delivered.module.record.canonical_hash()
                );
                assert!(delivered.module.record.source.is_empty());
                assert!(delivered.module.record.dependencies.is_empty());
                assert_eq!(
                    delivered.module.record.required_capabilities,
                    BTreeSet::from([RuntimeCapability::ModuleLoad, RuntimeCapability::Builtin])
                );
                assert_eq!(
                    live.resolve(&request(bare, style), &context(), &granted())
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::PolicyDenied
                );
                let other_style = match style {
                    ImportStyle::Import => ImportStyle::Require,
                    ImportStyle::Require => ImportStyle::Import,
                };
                assert_eq!(
                    live.resolve(&request(bare, other_style), &context(), &policy)
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::UnsupportedSpecifier
                );
            }
            for uncaptured in ["stream", "node:stream/promises", "fs", "node:fs"] {
                assert_eq!(
                    live.resolve(&request(uncaptured, style), &context(), &policy)
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::UnsupportedSpecifier
                );
            }
        }
    }

    #[test]
    fn captured_http_providers_preserve_descriptors_routes_and_offline_replay() {
        for (entrypoint, style, source) in [
            (
                "app.cjs",
                ImportStyle::Require,
                "require('http'); require('node:http'); \
                 require('https'); require('node:https');",
            ),
            (
                "app.mjs",
                ImportStyle::Import,
                "import 'http'; import 'node:http'; import '#transport'; \
                 import 'https'; import 'node:https'; import '#secure';",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#transport":"http","#secure":"https"}}"##,
            );
            put(root.path(), entrypoint, source);
            for name in ["http", "https"] {
                put(
                    root.path(),
                    &format!("node_modules/{name}/index.js"),
                    "throw new Error('a package must not shadow the native provider');",
                );
            }
            let graph = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            put(
                root.path(),
                entrypoint,
                "throw new Error('live entry was reopened');",
            );
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#transport":"worker_threads","#secure":"worker_threads"}}"##,
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let restored = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
            let policy = CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
            ]));
            assert_eq!(live.summary().modules, 3);
            assert_eq!(
                live.resolve_chain(&live.entry_request(), &context(), &policy)
                    .unwrap(),
                restored
                    .resolve_chain(&restored.entry_request(), &context(), &policy)
                    .unwrap()
            );
            let entry = restored
                .resolve(&restored.entry_request(), &context(), &policy)
                .unwrap();
            let request = |specifier: &str, request_style| {
                ModuleRequest::new(specifier, request_style)
                    .with_referrer(entry.module.record.id.clone())
                    .with_compatibility_mode(CompatibilityMode::NodeCompat)
            };
            let mut provider_ids = BTreeSet::new();
            for (bare, mapped, native) in [
                ("http", "#transport", NativeBuiltinModule::Http),
                ("https", "#secure", NativeBuiltinModule::Https),
            ] {
                let delivered = restored
                    .resolve_shared(&request(bare, style), &context(), &policy)
                    .unwrap();
                provider_ids.insert(delivered.module.record.id.clone());
                assert_eq!(
                    NativeBuiltinModule::from_record(delivered.module.record.record()),
                    Some(native)
                );
                assert_eq!(
                    delivered.module.content_hash,
                    delivered.module.record.canonical_hash()
                );
                assert_eq!(
                    delivered.module.record.required_capabilities,
                    BTreeSet::from([RuntimeCapability::ModuleLoad, RuntimeCapability::Builtin])
                );
                assert!(delivered.module.record.source.is_empty());
                assert!(delivered.module.record.dependencies.is_empty());
                let mut aliases = vec![format!("node:{bare}")];
                if style == ImportStyle::Import {
                    aliases.push(mapped.to_string());
                }
                for alias in aliases {
                    let loaded = restored
                        .resolve_shared(&request(&alias, style), &context(), &policy)
                        .unwrap();
                    assert!(Arc::ptr_eq(&delivered.module.record, &loaded.module.record));
                    assert_eq!(loaded.module.request_specifier, alias);
                    assert_eq!(loaded.module.content_hash, delivered.module.content_hash);
                    // Reusing a native descriptor does not cache its authority.
                    assert_eq!(
                        restored
                            .resolve_shared(&request(&alias, style), &context(), &granted())
                            .unwrap_err()
                            .code,
                        ResolutionErrorCode::PolicyDenied
                    );
                }
                let other_style = match style {
                    ImportStyle::Import => ImportStyle::Require,
                    ImportStyle::Require => ImportStyle::Import,
                };
                assert_eq!(
                    restored
                        .resolve_shared(&request(bare, other_style), &context(), &policy)
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::UnsupportedSpecifier
                );
            }
            assert_eq!(
                provider_ids.len(),
                2,
                "HTTP and HTTPS keep distinct providers"
            );
            for uncaptured in ["fs", "node:fs", "net", "node:tls"] {
                assert_eq!(
                    restored
                        .resolve_shared(&request(uncaptured, style), &context(), &policy)
                        .unwrap_err()
                        .code,
                    ResolutionErrorCode::UnsupportedSpecifier
                );
            }
        }
    }

    #[test]
    fn unsupported_builtin_providers_and_indirect_loaders_remain_refused() {
        // A single-assignment string and a literal builtin metadata request
        // can name one exact terminal. Both still need an engine provider.
        for (file, source, specifier) in [
            ("app.cjs", "let name='buffer'; require(name);", "buffer"),
            (
                "app.cjs",
                "require.resolve('buffer', {paths: ['/tmp']});",
                "buffer",
            ),
            ("app.mjs", "let name='buffer'; import(name);", "buffer"),
            (
                "app.mjs",
                "let name = 'node:path'; import(name);",
                "node:path",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), file, source);
            let graph = capture(root.path(), file, GraphOptions::default()).unwrap();
            let report = graph.report();
            assert!(report.diagnostics.is_empty(), "{source}");
            assert_eq!(report.edges.len(), 1, "{source}");
            assert_eq!(report.edges[0].specifier.as_deref(), Some(specifier));
            assert_eq!(report.edges[0].state, EdgeState::RuntimeRequired);
            let pin = report.input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            assert_eq!(resolver.summary().graph_input_hash, pin);
        }
        // A computed request cannot establish a builtin terminal. Its
        // absolute search path must be rejected before registry creation.
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require.resolve(input, {paths: ['/tmp']});",
        );
        let refused = capture(root.path(), "app.cjs", GraphOptions::default())
            .err()
            .expect("an absolute search path must not enter the graph");
        assert_eq!(refused.code, "ERR_INVALID_MODULE_SPECIFIER");
        assert_eq!(refused.detail, "unsupported path spelling");

        for (file, source) in [
            ("app.cjs", "require('worker_threads');"),
            ("app.cjs", "require('node:unknown');"),
            ("app.cjs", "let name='buffer'; name=input; require(name);"),
            ("app.cjs", "require.resolve(input, {paths: ['./local']});"),
            ("app.cjs", "require('#builtin');"),
            ("app.mjs", "import 'node:worker_threads';"),
            ("app.mjs", "import('node:unknown');"),
            ("app.mjs", "let name='buffer'; name=input; import(name);"),
            (
                "app.mjs",
                "let name = 'node:path'; name=input; import(name);",
            ),
            ("app.mjs", "import '#path';"),
            ("app.mjs", "import '#workers';"),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#builtin":"buffer","#path":"node:path","#workers":"worker_threads"}}"##,
            );
            put(root.path(), file, source);
            let graph = capture(root.path(), file, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
        }
    }

    #[test]
    fn builtin_terminal_admission_never_changes_the_generic_registry_contract() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('buffer');");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }

    #[test]
    fn native_builtin_routes_and_descriptors_survive_closed_capsule_replay() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('buffer'); require('node:crypto'); require('zlib');",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        put(root.path(), "app.cjs", "require('events');");
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        assert!(!replayed.report().fully_resolved);
        let restored = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        assert_eq!(
            live.resolve_chain(&live.entry_request(), &context(), &policy)
                .unwrap(),
            restored
                .resolve_chain(&restored.entry_request(), &context(), &policy)
                .unwrap()
        );
    }

    #[test]
    fn create_require_routes_keep_native_factory_conditions_and_frozen_origins() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import { value } from './bridge.mjs?revision=1#captured'; export { value };",
        );
        let bridge_source = "import { createRequire } from 'node:module'; \
            const localRequire = createRequire(import.meta.url); \
            export const value = localRequire('dual'); localRequire.resolve('dual');";
        put(root.path(), "bridge.mjs", bridge_source);
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"require":"./required.cjs","import":"./imported.mjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/dual/required.cjs",
            "module.exports = 42;",
        );
        put(
            root.path(),
            "node_modules/dual/imported.mjs",
            "export default 'wrong branch';",
        );
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        put(root.path(), "bridge.mjs", "throw new Error('live bridge');");
        put(
            root.path(),
            "node_modules/dual/required.cjs",
            "throw new Error('live package');",
        );
        put(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{}}"#,
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let resolver = Arc::new(CapturedEngineResolver::new(replayed, &pin).ok().unwrap());
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        let bridge = resolver
            .resolve(
                &ModuleRequest::new("./bridge.mjs?revision=1#captured", ImportStyle::Import)
                    .with_referrer(entry.module.record.id.clone())
                    .with_compatibility_mode(CompatibilityMode::NodeCompat),
                &context(),
                &policy,
            )
            .unwrap();
        assert_eq!(bridge.module.record.source, bridge_source);
        let request = |specifier: &str, style| {
            ModuleRequest::new(specifier, style)
                .with_referrer(bridge.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let factory = resolver
            .resolve(
                &request("node:module", ImportStyle::Import),
                &context(),
                &policy,
            )
            .unwrap();
        assert_eq!(
            NativeBuiltinModule::from_record(&factory.module.record),
            Some(NativeBuiltinModule::Module)
        );
        assert!(factory.module.record.source.is_empty());
        let required = resolver
            .resolve(&request("dual", ImportStyle::Require), &context(), &policy)
            .unwrap();
        assert_eq!(required.module.record.syntax, ModuleSyntax::CommonJs);
        assert_eq!(required.module.record.source, "module.exports = 42;");
        for (name, style) in [
            ("dual", ImportStyle::Import),
            ("module", ImportStyle::Import),
            ("node:module", ImportStyle::Require),
        ] {
            assert_eq!(
                resolver
                    .resolve(&request(name, style), &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        let installed = resolver
            .execution_resolver(root.path(), Arc::new(policy))
            .unwrap();
        let origin = installed.source_location(&bridge.module.record.id).unwrap();
        assert_eq!(origin.filename, root.path().join("bridge.mjs"));
        assert!(origin.url.ends_with("/bridge.mjs?revision=1#captured"));
        let changing = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        resolver
            .resolve(
                &request("dual", ImportStyle::Require),
                &context(),
                &changing,
            )
            .unwrap();
        changing.allowed.set(false);
        assert_eq!(
            resolver
                .resolve(
                    &request("dual", ImportStyle::Require),
                    &context(),
                    &changing
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(changing.calls.get(), 2);
    }

    #[test]
    fn real_engine_trait_returns_exact_sources_and_engine_canonical_hashes() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let resolver = resolver(root.path());
        let engine: &dyn ModuleResolver = &resolver;
        let out = engine
            .resolve(&resolver.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(out.module.record.source, "export const answer=42;");
        assert_eq!(out.module.record.syntax, ModuleSyntax::EsModule);
        assert_eq!(out.module.content_hash, out.module.record.canonical_hash());
        assert_eq!(
            out.module.record.required_capabilities,
            BTreeSet::from([RuntimeCapability::ModuleLoad])
        );
        assert_eq!(out.event.policy_id, "policy");
        assert_eq!(out.event.outcome, "allow");
    }

    #[test]
    fn real_engine_capability_and_specifier_denials_remain_load_bearing() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const x=1;");
        let r = resolver(root.path());
        let request = r.entry_request();
        let denied = r
            .resolve(
                &request,
                &context(),
                &CapabilityPolicyHook::new(BTreeSet::new()),
            )
            .unwrap_err();
        assert_eq!(denied.code, ResolutionErrorCode::PolicyDenied);
        assert_eq!(denied.request_specifier, request.specifier);
        assert_eq!(
            denied.canonical_specifier.as_deref(),
            Some(request.specifier.as_str())
        );
        assert!(
            r.resolve(
                &request,
                &context(),
                &granted().deny_specifier(&request.specifier)
            )
            .is_err()
        );
        assert!(r.resolve(&request, &context(), &granted()).is_ok());
    }

    #[test]
    fn missing_dynamic_imports_remain_distinct_from_unknown_or_denied_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import('./optional.mjs'); import('./present.mjs');",
        );
        put(root.path(), "present.mjs", "export const answer = 42;");
        let resolver = resolver(root.path());
        let request = |specifier: &str, style| {
            ModuleRequest::new(specifier, style)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        for _ in 0..2 {
            let missing = resolver
                .resolve(
                    &request("./optional.mjs", ImportStyle::Import),
                    &context(),
                    &granted(),
                )
                .unwrap_err();
            assert_eq!(missing.code, ResolutionErrorCode::ModuleNotFound);
            assert!(missing.message.starts_with("ERR_MODULE_NOT_FOUND:"));
        }
        for route in [
            request("./optional.mjs", ImportStyle::Require),
            request("./uncaptured.mjs", ImportStyle::Import),
        ] {
            assert_eq!(
                resolver
                    .resolve(&route, &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        let present = request("./present.mjs", ImportStyle::Import);
        assert!(resolver.resolve(&present, &context(), &granted()).is_ok());
        assert_eq!(
            resolver
                .resolve(
                    &present,
                    &context(),
                    &granted().deny_specifier("./present.mjs")
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(
            resolver
                .resolve_chain(&resolver.entry_request(), &context(), &granted())
                .unwrap_err()
                .code,
            ResolutionErrorCode::ModuleNotFound
        );
    }

    #[test]
    fn captured_package_errors_keep_typed_engine_codes_and_route_boundaries() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('pkg/private'); require('#optional'); import('pkg/private'); import('#optional'); require('./present.cjs');",
        );
        put(
            root.path(),
            "package.json",
            r##"{"imports":{"#present":"./present.cjs"}}"##,
        );
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"exports":{".":"./index.cjs"}}"#,
        );
        put(root.path(), "present.cjs", "module.exports = 42;");
        let resolver = resolver_entry(root.path(), "app.cjs");
        let request = |specifier: &str, style| {
            ModuleRequest::new(specifier, style)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        for style in [ImportStyle::Require, ImportStyle::Import] {
            for (specifier, expected, node_code) in [
                (
                    "pkg/private",
                    ResolutionErrorCode::PackagePathNotExported,
                    "ERR_PACKAGE_PATH_NOT_EXPORTED",
                ),
                (
                    "#optional",
                    ResolutionErrorCode::PackageImportNotDefined,
                    "ERR_PACKAGE_IMPORT_NOT_DEFINED",
                ),
            ] {
                let error = resolver
                    .resolve(&request(specifier, style), &context(), &granted())
                    .unwrap_err();
                assert_eq!(error.code, expected);
                assert!(error.message.starts_with(node_code));
            }
            assert_eq!(
                resolver
                    .resolve(&request("#uncaptured", style), &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(
            resolver
                .resolve(
                    &request("./present.cjs", ImportStyle::Require),
                    &context(),
                    &granted().deny_specifier("./present.cjs")
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
    }

    struct ChangingPolicy {
        allowed: Cell<bool>,
        calls: Cell<usize>,
    }
    impl ModulePolicyHook for ChangingPolicy {
        fn authorize_metadata(
            &self,
            request: &ModuleRequest,
            metadata: &ModuleMetadata,
            context: &ResolutionContext,
        ) -> ResolutionResult<()> {
            self.calls.set(self.calls.get() + 1);
            if self.allowed.get() {
                Ok(())
            } else {
                Err(denied(
                    ResolutionErrorCode::PolicyDenied,
                    "metadata policy revoked",
                    request,
                    context,
                    Some(&metadata.id),
                ))
            }
        }

        fn authorize(
            &self,
            request: &ModuleRequest,
            record: &ModuleRecord,
            context: &ResolutionContext,
        ) -> ResolutionResult<()> {
            self.calls.set(self.calls.get() + 1);
            if self.allowed.get() {
                Ok(())
            } else {
                Err(denied(
                    ResolutionErrorCode::PolicyDenied,
                    "policy revoked",
                    request,
                    context,
                    Some(&record.id),
                ))
            }
        }
    }

    #[test]
    fn cached_sources_never_cache_a_previous_policy_allow() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const x=1;");
        let r = resolver(root.path());
        let request = r.entry_request();
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let mut first = r.resolve(&request, &context(), &policy).unwrap();
        first.module.record.source = "mutated caller copy".into();
        policy.allowed.set(false);
        assert_eq!(
            r.resolve(&request, &context(), &policy).unwrap_err().code,
            ResolutionErrorCode::PolicyDenied
        );
        policy.allowed.set(true);
        assert_eq!(
            r.resolve(&request, &context(), &policy)
                .unwrap()
                .module
                .record
                .source,
            "export const x=1;"
        );
        assert_eq!(policy.calls.get(), 3);
    }

    #[test]
    fn metadata_lookup_has_no_source_preparation_record_hash_or_cached_policy_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
            require.resolve('./asset.node');
            require.resolve('./invalid.json');
            require.resolve('./invalid.ts');
            require.resolve('crypto');
            require.resolve('node:crypto');
            try { require.resolve('node:not-real'); } catch (error) {}
        "#,
        );
        std::fs::write(root.path().join("asset.node"), [0, 255, 128, 1]).unwrap();
        put(root.path(), "invalid.json", "{ invalid JSON");
        put(root.path(), "invalid.ts", "namespace { invalid TypeScript");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        assert_eq!(resolver.summary().modules, 1);
        assert_eq!(resolver.summary().routes, 0);
        assert_eq!(resolver.preparation_reports().count(), 0);
        let request = |name: &str| {
            ModuleRequest::new(name, ImportStyle::Require)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let first = resolver
            .resolve_metadata(&request("./asset.node"), &context(), &policy)
            .unwrap();
        assert_eq!(
            first.module.metadata.required_capabilities,
            BTreeSet::from([RuntimeCapability::ModuleLoad])
        );
        assert_eq!(
            first.module.metadata.provenance.kind,
            ModuleSourceKind::Workspace
        );
        let mut returned = first.module.metadata;
        returned.id = "caller replacement".into();
        policy.allowed.set(false);
        assert_eq!(
            resolver
                .resolve_metadata(&request("./asset.node"), &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        policy.allowed.set(true);
        let repeated = resolver
            .resolve_metadata(&request("./asset.node"), &context(), &policy)
            .unwrap();
        assert_ne!(repeated.module.metadata.id, returned.id);
        assert_eq!(policy.calls.get(), 3);
        for name in ["./invalid.json", "./invalid.ts", "crypto", "node:crypto"] {
            // Builtin-name lookup needs no Builtin execution capability.
            let metadata = resolver
                .resolve_metadata(&request(name), &context(), &granted())
                .unwrap();
            assert_eq!(metadata.module.request_specifier, name);
            assert_eq!(
                resolver
                    .resolve_shared(&request(name), &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        let builtin = resolver
            .resolve_metadata(&request("crypto"), &context(), &granted())
            .unwrap();
        assert_eq!(
            builtin.module.metadata.provenance.kind,
            ModuleSourceKind::BuiltIn
        );
        assert_eq!(builtin.module.metadata.provenance.origin, "node:crypto");
        assert_eq!(
            resolver
                .resolve_metadata(&request("node:not-real"), &context(), &granted())
                .unwrap_err()
                .code,
            ResolutionErrorCode::ModuleNotFound
        );
        assert_eq!(
            resolver
                .resolve_metadata(
                    &request("./asset.node"),
                    &context(),
                    &granted().deny_specifier("./asset.node")
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        let legacy = EdgePolicy {
            deny_referrer: None,
            calls: RefCell::new(Vec::new()),
        };
        assert_eq!(
            resolver
                .resolve_metadata(&request("./asset.node"), &context(), &legacy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert!(legacy.calls.borrow().is_empty());
        for invalid in [
            ModuleRequest {
                style: ImportStyle::Import,
                ..request("./asset.node")
            },
            request("././asset.node"),
            request("node:fs"),
            request("./asset.node").with_compatibility_mode(CompatibilityMode::BunCompat),
        ] {
            assert_eq!(
                resolver
                    .resolve_metadata(&invalid, &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(resolver.hash_computations.load(Ordering::Relaxed), 0);
        assert_eq!(
            resolver
                .retained_shared_source_bytes
                .load(Ordering::Relaxed),
            0
        );
        assert!(
            resolver
                .shared_records
                .values()
                .all(|slot| slot.get().is_none())
        );
    }

    #[test]
    fn url_metadata_preserves_locations_and_rechecks_policy_without_materializing_sources() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
            import.meta.resolve('./missing//file.json?query#fragment');
            import.meta.resolve('./assets/');
            import.meta.resolve('./');
            import.meta.resolve('./literal%25%23%3F.bin');
            import.meta.resolve('node:not-real');
            import.meta.resolve('https://EXAMPLE.com:443/a/../asset');
        "#,
        );
        std::fs::create_dir(root.path().join("assets")).unwrap();
        std::fs::write(root.path().join("literal%#?.bin"), [0, 255, 128]).unwrap();
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let resolver = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let installed = resolver
            .execution_resolver(root.path(), Arc::new(granted()))
            .unwrap();
        let request = |name: &str| {
            ModuleRequest::new(name, ImportStyle::Import)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let base = url::Url::from_directory_path(root.path())
            .unwrap()
            .to_string();
        for (name, suffix) in [
            (
                "./missing//file.json?query#fragment",
                "missing//file.json?query#fragment",
            ),
            ("./assets/", "assets/"),
            ("./", ""),
            ("./literal%25%23%3F.bin", "literal%25%23%3F.bin"),
        ] {
            let result = resolver
                .resolve_metadata(&request(name), &context(), &granted())
                .unwrap();
            assert_eq!(
                result.module.metadata.target,
                ModuleMetadataTarget::SourceUrl
            );
            assert_eq!(
                installed
                    .source_location(&result.module.metadata.id)
                    .unwrap()
                    .url,
                format!("{base}{suffix}"),
            );
            assert_eq!(
                resolver
                    .resolve_shared(&request(name), &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier,
            );
            let filename_request = ModuleRequest {
                style: ImportStyle::Require,
                ..request(name)
            };
            assert_eq!(
                resolver
                    .resolve_metadata(&filename_request, &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier,
            );
        }
        for (name, url) in [
            ("node:not-real", "node:not-real"),
            (
                "https://EXAMPLE.com:443/a/../asset",
                "https://example.com/asset",
            ),
        ] {
            let result = resolver
                .resolve_metadata(&request(name), &context(), &granted())
                .unwrap();
            assert_eq!(
                result.module.metadata.target,
                ModuleMetadataTarget::AbsoluteUrl(url.into())
            );
            assert_eq!(
                result.module.metadata.provenance.kind,
                ModuleSourceKind::Workspace
            );
            assert!(
                installed
                    .source_location(&result.module.metadata.id)
                    .is_none()
            );
        }
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let request = request("./missing//file.json?query#fragment");
        resolver
            .resolve_metadata(&request, &context(), &policy)
            .unwrap();
        policy.allowed.set(false);
        assert_eq!(
            resolver
                .resolve_metadata(&request, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied,
        );
        assert_eq!(policy.calls.get(), 2);
        assert_eq!(resolver.summary().modules, 1);
        assert_eq!(resolver.summary().routes, 0);
        assert_eq!(resolver.preparation_reports().count(), 0);
        assert_eq!(resolver.hash_computations.load(Ordering::Relaxed), 0);
        assert_eq!(
            resolver
                .retained_shared_source_bytes
                .load(Ordering::Relaxed),
            0
        );
        assert!(
            resolver
                .shared_records
                .values()
                .all(|slot| slot.get().is_none())
        );
    }

    #[test]
    fn native_and_bun_mode_requests_cannot_relabel_captured_node_choices() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const x=1;");
        let r = resolver(root.path());
        for mode in [CompatibilityMode::Native, CompatibilityMode::BunCompat] {
            let request = r.entry_request().with_compatibility_mode(mode);
            assert_eq!(
                r.resolve(&request, &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
            assert!(
                r.resolve_chain(&request, &context(), &AllowAllPolicy)
                    .is_err()
            );
        }
    }

    #[test]
    fn unknown_referrers_and_uncaptured_routes_fail_even_under_allow_all() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.cjs';");
        put(root.path(), "dep.cjs", "module.exports=1;");
        let r = resolver(root.path());
        let request = ModuleRequest::new("./dep.cjs", ImportStyle::Import)
            .with_compatibility_mode(CompatibilityMode::NodeCompat)
            .with_referrer("app.mjs");
        assert_eq!(
            r.resolve(&request, &context(), &AllowAllPolicy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::InvalidReferrer
        );
        for specifier in ["node:fs", "./unseen.mjs", "././dep.cjs"] {
            let mut request = request.clone();
            request.referrer = Some(r.entry_request().specifier);
            request.specifier = specifier.into();
            assert_eq!(
                r.resolve(&request, &context(), &AllowAllPolicy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
    }

    #[test]
    fn import_require_branches_and_captured_dependency_records_are_engine_native() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import 'p'; require('p');");
        put(
            root.path(),
            "node_modules/p/package.json",
            r#"{"exports":{"import":"./i.mjs","require":"./r.cjs"}}"#,
        );
        put(root.path(), "node_modules/p/i.mjs", "export const x=1;");
        put(root.path(), "node_modules/p/r.cjs", "module.exports=2;");
        let r = resolver(root.path());
        let out = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(
            out.module.record.dependencies,
            vec![
                ModuleDependency::new("p", ImportStyle::Import),
                ModuleDependency::new("p", ImportStyle::Require)
            ]
        );
        let request = ModuleRequest::new("p", ImportStyle::Require)
            .with_referrer(out.module.record.id)
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        assert_eq!(
            r.resolve(&request, &context(), &granted())
                .unwrap()
                .module
                .record
                .syntax,
            ModuleSyntax::CommonJs
        );
    }

    #[test]
    fn static_json_attributes_share_data_records_without_sharing_route_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
import data from './data.json' with {type:'json'};
import consumer from './consumer.cjs';
import.meta.resolve('./data.json');
"#,
        );
        put(
            root.path(),
            "consumer.cjs",
            "module.exports=require('./data.json');",
        );
        put(root.path(), "data.json", "\u{feff}{\"answer\":42}");
        let r = resolver(root.path());
        let attributes =
            EngineImportAttributes::new(BTreeMap::from([("type".into(), "json".into())])).unwrap();
        let entry = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert!(
            entry.module.record.dependencies.contains(
                &ModuleDependency::new("./data.json", ImportStyle::Import)
                    .with_import_attributes(attributes.clone())
            )
        );
        let request = |specifier: &str, style, referrer: &str| {
            ModuleRequest::new(specifier, style)
                .with_referrer(referrer)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let typed = request("./data.json", ImportStyle::Import, &entry.module.record.id)
            .with_import_attributes(attributes.clone());
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let first = r.resolve_shared(&typed, &context(), &policy).unwrap();
        assert_eq!(first.module.record.syntax, ModuleSyntax::Json);
        assert_eq!(first.module.record.source, "\u{feff}{\"answer\":42}");
        let again = r.resolve_shared(&typed, &context(), &policy).unwrap();
        assert!(Arc::ptr_eq(&first.module.record, &again.module.record));
        let consumer = r
            .resolve(
                &request(
                    "./consumer.cjs",
                    ImportStyle::Import,
                    &entry.module.record.id,
                ),
                &context(),
                &granted(),
            )
            .unwrap();
        let required = request(
            "./data.json",
            ImportStyle::Require,
            &consumer.module.record.id,
        );
        let from_require = r.resolve_shared(&required, &context(), &policy).unwrap();
        assert!(Arc::ptr_eq(
            &first.module.record,
            &from_require.module.record
        ));
        assert_eq!(first.module.content_hash, from_require.module.content_hash);

        // An exact typed route and an initialized value do not approve another
        // request to the same specifier, importer or canonical data identity.
        for rejected in [
            request("./data.json", ImportStyle::Import, &entry.module.record.id),
            typed.clone().with_import_attributes(
                EngineImportAttributes::new(BTreeMap::from([("type".into(), "text".into())]))
                    .unwrap(),
            ),
            typed.clone().with_import_attributes(
                EngineImportAttributes::new(BTreeMap::from([
                    ("type".into(), "json".into()),
                    ("extra".into(), "yes".into()),
                ]))
                .unwrap(),
            ),
            required.with_import_attributes(attributes.clone()),
            r.entry_request().with_import_attributes(attributes.clone()),
        ] {
            assert_eq!(
                r.resolve_shared(&rejected, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(policy.calls.get(), 3);
        assert_eq!(
            r.resolve_metadata(&typed, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
        assert_eq!(policy.calls.get(), 3);
        policy.allowed.set(false);
        assert_eq!(
            r.resolve_shared(&typed, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(policy.calls.get(), 4);

        struct AttributePolicy(RefCell<Vec<(String, ImportStyle, EngineImportAttributes)>>);
        impl ModulePolicyHook for AttributePolicy {
            fn authorize(
                &self,
                request: &ModuleRequest,
                _: &ModuleRecord,
                _: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.0.borrow_mut().push((
                    request.specifier.clone(),
                    request.style,
                    request.import_attributes.clone(),
                ));
                Ok(())
            }
        }
        let edges = AttributePolicy(RefCell::new(Vec::new()));
        assert_eq!(
            r.resolve_chain(&r.entry_request(), &context(), &edges)
                .unwrap()
                .len(),
            3
        );
        let calls = edges.0.borrow();
        let json_calls = calls
            .iter()
            .filter(|(specifier, _, _)| specifier == "./data.json")
            .collect::<Vec<_>>();
        assert_eq!(json_calls.len(), 2);
        assert!(
            json_calls
                .iter()
                .any(|(_, style, attrs)| *style == ImportStyle::Import && *attrs == attributes)
        );
        assert!(
            json_calls
                .iter()
                .any(|(_, style, attrs)| *style == ImportStyle::Require && attrs.is_empty())
        );
    }

    #[test]
    fn captured_attributes_cannot_reclassify_javascript_on_shared_cache_hits() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            r#"
import './plain.mjs';
import './plain.mjs' with {type:'json'};
import './plain.mjs' with {purpose:'configuration'};
"#,
        );
        put(root.path(), "plain.mjs", "export default 42;");
        let r = resolver(root.path());
        let request = ModuleRequest::new("./plain.mjs", ImportStyle::Import)
            .with_referrer(r.entry_request().specifier)
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let plain = r.resolve_shared(&request, &context(), &policy).unwrap();
        assert_eq!(plain.module.record.syntax, ModuleSyntax::EsModule);
        for map in [
            BTreeMap::from([("type".into(), "json".into())]),
            BTreeMap::from([("purpose".into(), "configuration".into())]),
        ] {
            let attributed = request
                .clone()
                .with_import_attributes(EngineImportAttributes::new(map).unwrap());
            assert_eq!(
                r.resolve_shared(&attributed, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
            assert_eq!(
                r.resolve(&attributed, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(policy.calls.get(), 1);
        assert!(
            r.resolve_chain(&r.entry_request(), &context(), &granted())
                .is_err()
        );
    }

    struct EdgePolicy {
        deny_referrer: Option<String>,
        calls: RefCell<Vec<(Option<String>, String)>>,
    }
    impl ModulePolicyHook for EdgePolicy {
        fn authorize(
            &self,
            request: &ModuleRequest,
            record: &ModuleRecord,
            context: &ResolutionContext,
        ) -> ResolutionResult<()> {
            self.calls
                .borrow_mut()
                .push((request.referrer.clone(), request.specifier.clone()));
            if self.deny_referrer.is_some() && request.referrer == self.deny_referrer {
                return Err(denied(
                    ResolutionErrorCode::PolicyDenied,
                    "this incoming edge is denied",
                    request,
                    context,
                    Some(&record.id),
                ));
            }
            Ok(())
        }
    }

    #[test]
    fn resolve_chain_checks_diamond_and_cycle_edges_before_output_deduplication() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; import './b.mjs';",
        );
        put(root.path(), "a.mjs", "import './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(root.path(), "shared.mjs", "import './app.mjs';");
        let r = resolver(root.path());
        let policy = EdgePolicy {
            deny_referrer: None,
            calls: RefCell::new(Vec::new()),
        };
        let outputs = r
            .resolve_chain(&r.entry_request(), &context(), &policy)
            .unwrap();
        assert_eq!(outputs.len(), 4);
        assert_eq!(policy.calls.borrow().len(), 6);
        let b = r
            .registry
            .lookup(
                Some(r.registry.entrypoint()),
                "./b.mjs",
                RequestStyle::Import,
            )
            .ok()
            .unwrap();
        let denied_edge = EdgePolicy {
            deny_referrer: Some(b.id().into()),
            calls: RefCell::new(Vec::new()),
        };
        let error = r
            .resolve_chain(&r.entry_request(), &context(), &denied_edge)
            .unwrap_err();
        assert_eq!(error.code, ResolutionErrorCode::PolicyDenied);
        assert_eq!(error.request_specifier, "./shared.mjs");
        assert_eq!(
            denied_edge
                .calls
                .borrow()
                .iter()
                .filter(|(_, s)| s == "./shared.mjs")
                .count(),
            2
        );
    }

    #[test]
    fn chain_cannot_expose_partial_outputs_or_unbounded_duplicate_source_bytes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './dep.mjs?1'; import './dep.mjs?2';",
        );
        put(root.path(), "dep.mjs", "export const x=1;");
        let mut r = resolver(root.path());
        let first_size = entry_source_size(&r);
        r.chain_source_budget = first_size + "export const x=1;".len();
        let error = r
            .resolve_chain(&r.entry_request(), &context(), &granted())
            .unwrap_err();
        assert!(error.message.contains("source budget"));
        assert!(
            r.resolve(&r.entry_request(), &context(), &granted())
                .is_ok()
        );
    }
    fn entry_source_size(r: &CapturedEngineResolver) -> usize {
        r.registry
            .lookup(None, r.registry.entrypoint(), r.registry.entry_style())
            .ok()
            .unwrap()
            .source()
            .len()
    }

    #[test]
    fn policy_context_is_current_and_oversized_error_evidence_is_bounded() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const secret=1;");
        let r = resolver(root.path());
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let updated = ResolutionContext::new("new-trace", "new-decision", "new-policy");
        assert_eq!(
            r.resolve(&r.entry_request(), &updated, &policy)
                .unwrap()
                .event
                .policy_id,
            "new-policy"
        );
        let bad = ResolutionContext::new("x".repeat(100_000), "d", "p");
        let error = r.resolve(&r.entry_request(), &bad, &policy).unwrap_err();
        assert!(error.trace_id.len() <= MAX_CONTEXT_BYTES);
        assert_eq!(policy.calls.get(), 1);
        assert!(!serde_json::to_string(&error).unwrap().contains("secret"));
    }

    #[test]
    fn replayed_capsule_is_loadable_with_no_live_project_and_identical_record_identity() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const retained=7;");
        let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let before = live
            .resolve(&live.entry_request(), &context(), &granted())
            .unwrap();
        std::fs::rename(root.path().join("app.mjs"), root.path().join("moved.mjs")).unwrap();
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let replay = CapturedEngineResolver::new(replay, &pin).ok().unwrap();
        assert_eq!(
            before,
            replay
                .resolve(&replay.entry_request(), &context(), &granted())
                .unwrap()
        );
    }

    #[test]
    fn engine_resolver_is_shareable_but_does_not_serialize_private_sources() {
        fn assert_shared<T: Send + Sync>() {}
        assert_shared::<CapturedEngineResolver>();
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const private_source=1;");
        let r = std::sync::Arc::new(resolver(root.path()));
        let copy = std::sync::Arc::clone(&r);
        let out = std::thread::spawn(move || {
            copy.resolve(&copy.entry_request(), &context(), &granted())
                .unwrap()
        })
        .join()
        .unwrap();
        assert!(out.module.record.source.contains("private_source"));
        assert!(
            !serde_json::to_string(r.summary())
                .unwrap()
                .contains("private_source")
        );
    }

    #[test]
    fn canonical_hash_is_computed_once_without_caching_policy_or_caller_mutations() {
        use std::sync::atomic::Ordering;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let r = resolver(root.path());
        let request = r.entry_request();
        let policy = ChangingPolicy {
            allowed: Cell::new(false),
            calls: Cell::new(0),
        };
        assert!(r.resolve(&request, &context(), &policy).is_err());
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 0);
        policy.allowed.set(true);
        let mut first = r.resolve(&request, &context(), &policy).unwrap();
        let expected_hash = first.module.content_hash;
        first.module.record.source = "changed".into();
        first.module.record.dependencies.clear();
        first.module.record.required_capabilities.clear();
        first.module.record.provenance.origin = "changed".into();
        first.module.record.syntax = ModuleSyntax::CommonJs;
        for i in 0..20 {
            let current = ResolutionContext::new(format!("trace-{i}"), "decision", "policy");
            let out = r.resolve(&request, &current, &policy).unwrap();
            assert_eq!(out.module.content_hash, expected_hash);
            assert_eq!(out.module.content_hash, out.module.record.canonical_hash());
            assert_eq!(out.event.trace_id, format!("trace-{i}"));
        }
        policy.allowed.set(false);
        assert!(r.resolve(&request, &context(), &policy).is_err());
        assert_eq!(policy.calls.get(), 23);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn concurrent_resolves_share_one_canonical_hash_computation() {
        use std::sync::atomic::Ordering;
        use std::sync::{Arc, Barrier};
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let r = Arc::new(resolver(root.path()));
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let r = Arc::clone(&r);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let out = r
                        .resolve(&r.entry_request(), &context(), &granted())
                        .unwrap();
                    assert_eq!(out.module.content_hash, out.module.record.canonical_hash());
                    out.module.content_hash
                })
            })
            .collect();
        let hashes: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert!(hashes.iter().all(|hash| hash == &hashes[0]));
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn shared_records_reuse_source_but_refresh_policy_and_event_context() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let r = resolver(root.path());
        let request = r.entry_request();
        let policy = ChangingPolicy {
            allowed: Cell::new(false),
            calls: Cell::new(0),
        };
        assert!(r.resolve_shared(&request, &context(), &policy).is_err());
        assert!(r.shared_records.values().all(|cell| cell.get().is_none()));
        assert_eq!(r.retained_shared_source_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 0);

        policy.allowed.set(true);
        let first = r.resolve_shared(&request, &context(), &policy).unwrap();
        let mut owned = r.resolve(&request, &context(), &policy).unwrap();
        owned.module.record.source = "mutated tooling snapshot".into();
        owned.module.record.dependencies.clear();
        for index in 0..8 {
            let current = ResolutionContext::new(
                format!("trace-{index}"),
                format!("decision-{index}"),
                "current-policy",
            );
            let next = r.resolve_shared(&request, &current, &policy).unwrap();
            assert!(Arc::ptr_eq(&first.module.record, &next.module.record));
            assert_eq!(next.module.record.source, "export const answer=42;");
            assert_eq!(next.module.content_hash, first.module.content_hash);
            assert_eq!(
                next.module.content_hash,
                next.module.record.canonical_hash()
            );
            assert_eq!(next.event.trace_id, current.trace_id);
            assert_eq!(next.event.decision_id, current.decision_id);
            assert_eq!(next.event.policy_id, current.policy_id);
        }
        policy.allowed.set(false);
        assert_eq!(
            r.resolve_shared(&request, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied,
        );
        assert_eq!(policy.calls.get(), 12);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 1);
        assert_eq!(
            r.retained_shared_source_bytes.load(Ordering::Relaxed),
            first.module.record.source.capacity(),
        );
    }

    #[test]
    fn shared_record_hits_cannot_authorize_an_uncaptured_route_or_importer() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; import './b.mjs';",
        );
        put(root.path(), "a.mjs", "import './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(root.path(), "shared.mjs", "export const shared=42;");
        let r = resolver(root.path());
        let entry_id = r.entry_request().specifier;
        let route = |name: &str, referrer: &str| {
            ModuleRequest::new(name, ImportStyle::Import)
                .with_referrer(referrer)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let a = r
            .resolve_shared(&route("./a.mjs", &entry_id), &context(), &granted())
            .unwrap();
        let b = r
            .resolve_shared(&route("./b.mjs", &entry_id), &context(), &granted())
            .unwrap();
        let from_a = route("./shared.mjs", &a.module.record.id);
        let from_b = route("./shared.mjs", &b.module.record.id);
        let policy = EdgePolicy {
            deny_referrer: Some(b.module.record.id.clone()),
            calls: RefCell::new(Vec::new()),
        };
        let shared = r.resolve_shared(&from_a, &context(), &policy).unwrap();
        assert_eq!(
            r.resolve_shared(&from_b, &context(), &policy)
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied,
        );
        assert_eq!(policy.calls.borrow().len(), 2);
        let other_edge = r.resolve_shared(&from_b, &context(), &granted()).unwrap();
        assert!(Arc::ptr_eq(
            &shared.module.record,
            &other_edge.module.record
        ));
        for rejected in [
            route("./shared.mjs", &entry_id),
            ModuleRequest {
                style: ImportStyle::Require,
                ..from_a.clone()
            },
            ModuleRequest {
                compatibility_mode: CompatibilityMode::BunCompat,
                ..from_a.clone()
            },
            route("./shared.mjs", "unknown-importer"),
        ] {
            assert!(
                r.resolve_shared(&rejected, &context(), &AllowAllPolicy)
                    .is_err()
            );
        }
    }

    #[test]
    fn shared_native_aliases_reuse_descriptors_without_retaining_capability_grants() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "require('buffer'); require('node:buffer');",
        );
        let r = resolver_entry(root.path(), "app.cjs");
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let request = |name: &str| {
            ModuleRequest::new(name, ImportStyle::Require)
                .with_referrer(r.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let bare = r
            .resolve_shared(&request("buffer"), &context(), &policy)
            .unwrap();
        let prefixed = r
            .resolve_shared(&request("node:buffer"), &context(), &policy)
            .unwrap();
        assert!(Arc::ptr_eq(&bare.module.record, &prefixed.module.record));
        assert_eq!(
            NativeBuiltinModule::from_record(prefixed.module.record.record()),
            Some(NativeBuiltinModule::Buffer)
        );
        assert_eq!(bare.module.request_specifier, "buffer");
        assert_eq!(prefixed.module.request_specifier, "node:buffer");
        assert_eq!(r.retained_shared_source_bytes.load(Ordering::Relaxed), 0);
        for name in ["buffer", "node:buffer"] {
            assert_eq!(
                r.resolve_shared(&request(name), &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
            );
        }
    }

    #[test]
    fn concurrent_shared_resolves_retain_one_source_and_hash_once() {
        use std::sync::Barrier;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let r = Arc::new(resolver(root.path()));
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let r = Arc::clone(&r);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    r.resolve_shared(&r.entry_request(), &context(), &granted())
                        .unwrap()
                })
            })
            .collect();
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        let first = &outcomes[0].module;
        for outcome in &outcomes {
            assert!(Arc::ptr_eq(&first.record, &outcome.module.record));
            assert_eq!(first.content_hash, outcome.module.content_hash);
        }
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 1);
        assert_eq!(
            r.retained_shared_source_bytes.load(Ordering::Relaxed),
            first.record.source.capacity()
        );
    }

    #[test]
    fn shared_record_source_budget_bounds_duplicate_url_instances_without_refusing_them() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './value.mjs?one'; import './value.mjs?two'; import './value.mjs?three';",
        );
        let source = "export const value=42;";
        put(root.path(), "value.mjs", source);
        let mut r = resolver(root.path());
        r.shared_record_source_budget = source.len();
        let request = |suffix: &str| {
            ModuleRequest::new(format!("./value.mjs?{suffix}"), ImportStyle::Import)
                .with_referrer(r.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        let one = r
            .resolve_shared(&request("one"), &context(), &granted())
            .unwrap();
        let two = r
            .resolve_shared(&request("two"), &context(), &granted())
            .unwrap();
        let three = r
            .resolve_shared(&request("three"), &context(), &granted())
            .unwrap();
        assert_ne!(one.module.record.id, two.module.record.id);
        assert_ne!(two.module.record.id, three.module.record.id);
        for (suffix, first, retained) in [
            ("one", one, true),
            ("two", two, false),
            ("three", three, false),
        ] {
            let again = r
                .resolve_shared(&request(suffix), &context(), &granted())
                .unwrap();
            assert_eq!(
                Arc::ptr_eq(&first.module.record, &again.module.record),
                retained
            );
            assert_eq!(first.module.record.source, source);
            assert_eq!(first.module.content_hash, again.module.content_hash);
            assert_eq!(
                again.module.content_hash,
                again.module.record.canonical_hash()
            );
        }
        assert_eq!(
            r.retained_shared_source_bytes.load(Ordering::Relaxed),
            source.len()
        );
        assert_eq!(
            r.shared_records
                .values()
                .filter(|slot| matches!(slot.get(), Some(Some(_))))
                .count(),
            1
        );
        assert_eq!(
            r.shared_records
                .values()
                .filter(|slot| matches!(slot.get(), Some(None)))
                .count(),
            2
        );
    }

    #[test]
    fn reentrant_policy_initializes_shared_records_without_caching_authorization() {
        struct Reentrant<'a> {
            resolver: &'a CapturedEngineResolver,
            nested: RefCell<Option<Arc<SharedModuleRecord>>>,
            calls: Cell<usize>,
        }
        impl ModulePolicyHook for Reentrant<'_> {
            fn authorize(
                &self,
                request: &ModuleRequest,
                _: &ModuleRecord,
                context: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.calls.set(self.calls.get() + 1);
                let nested = self
                    .resolver
                    .resolve_shared(request, context, &AllowAllPolicy)?;
                *self.nested.borrow_mut() = Some(nested.module.record);
                Ok(())
            }
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "export const answer=42;");
        let r = resolver(root.path());
        let policy = Reentrant {
            resolver: &r,
            nested: RefCell::new(None),
            calls: Cell::new(0),
        };
        for _ in 0..2 {
            let outcome = r
                .resolve_shared(&r.entry_request(), &context(), &policy)
                .unwrap();
            assert!(Arc::ptr_eq(
                &outcome.module.record,
                policy.nested.borrow().as_ref().unwrap()
            ));
        }
        assert_eq!(policy.calls.get(), 2);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 1);
        assert_eq!(
            r.retained_shared_source_bytes.load(Ordering::Relaxed),
            "export const answer=42;".len()
        );
    }

    #[test]
    fn streamed_chains_reuse_hashes_but_reauthorize_every_route_on_every_call() {
        use std::sync::atomic::Ordering;
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './a.mjs'; import './b.mjs';",
        );
        put(root.path(), "a.mjs", "import './shared.mjs';");
        put(root.path(), "b.mjs", "import './shared.mjs';");
        put(root.path(), "shared.mjs", "import './app.mjs';");
        let r = resolver(root.path());
        let policy = EdgePolicy {
            deny_referrer: None,
            calls: RefCell::new(Vec::new()),
        };
        for _ in 0..3 {
            let out = r
                .resolve_chain(&r.entry_request(), &context(), &policy)
                .unwrap();
            assert_eq!(out.len(), 4);
            for module in out {
                assert_eq!(
                    module.module.content_hash,
                    module.module.record.canonical_hash()
                );
            }
        }
        assert_eq!(policy.calls.borrow().len(), 18);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn entry_denial_does_not_prepare_or_hash_the_rest_of_the_graph() {
        use std::sync::atomic::Ordering;
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mjs", "import './dep.mjs';");
        put(root.path(), "dep.mjs", "export const value=1;");
        let r = resolver(root.path());
        let policy = ChangingPolicy {
            allowed: Cell::new(false),
            calls: Cell::new(0),
        };
        assert!(
            r.resolve_chain(&r.entry_request(), &context(), &policy)
                .is_err()
        );
        assert_eq!(policy.calls.get(), 1);
        assert_eq!(r.hash_computations.load(Ordering::Relaxed), 0);
        assert!(r.content_hashes.values().all(|cell| cell.get().is_none()));
    }

    fn resolver_entry(root: &Path, entry: &str) -> CapturedEngineResolver {
        let graph = capture(root, entry, GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        CapturedEngineResolver::new(graph, &pin).ok().unwrap()
    }

    #[test]
    fn unmarked_javascript_uses_engine_commonjs_body_and_module_syntax_detection() {
        for (source, syntax) in [
            ("module.exports=42;", ModuleSyntax::CommonJs),
            ("return;", ModuleSyntax::CommonJs),
            ("export const answer=42;", ModuleSyntax::EsModule),
            ("const module=42;", ModuleSyntax::EsModule),
            ("const exports=42;", ModuleSyntax::EsModule),
            ("const __filename=42;", ModuleSyntax::EsModule),
            ("const __dirname=42;", ModuleSyntax::EsModule),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.js", source);
            let r = resolver_entry(root.path(), "app.js");
            let out = r
                .resolve(&r.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(out.module.record.syntax, syntax, "{source}");
            assert_eq!(out.module.record.source, source);
            assert_eq!(r.preparation_reports().count(), 1);
        }
    }

    #[test]
    fn installed_unmarked_npm_entry_keeps_its_captured_route_and_detected_format() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "module.exports=require('pkg');");
        put(
            root.path(),
            "node_modules/pkg/package.json",
            r#"{"name":"pkg","main":"index.js"}"#,
        );
        for (source, syntax) in [
            ("module.exports=42;", ModuleSyntax::CommonJs),
            ("export const answer=42;", ModuleSyntax::EsModule),
        ] {
            put(root.path(), "node_modules/pkg/index.js", source);
            let r = resolver_entry(root.path(), "app.cjs");
            let out = r
                .resolve_chain(&r.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(out.len(), 2);
            assert_eq!(out[1].module.record.syntax, syntax);
            assert_eq!(out[1].module.record.source, source);
            assert_eq!(out[1].module.request_specifier, "pkg");
        }
    }

    #[test]
    fn configured_parser_options_admit_token_heavy_captured_source() {
        let root = tempfile::tempdir().unwrap();
        let source = format!("module.exports=[{}0];", "0,".repeat(40_000));
        put(root.path(), "app.js", &source);
        let graph = || capture(root.path(), "app.js", GraphOptions::default()).unwrap();
        let pin = graph().report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph(), &pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_ENGINE_PARSE_LIMIT"
        );
        let mut options = ParserOptions::default();
        options.budget.max_token_count = 100_000;
        let r = CapturedEngineResolver::new_with_parser_options(graph(), &pin, options)
            .ok()
            .unwrap();
        let out = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(out.module.record.source, source);
        assert_eq!(out.module.record.syntax, ModuleSyntax::CommonJs);
        assert_eq!(r.summary().graph_input_hash, pin);
    }

    #[test]
    fn explicit_typescript_formats_use_the_shared_engine_normalizer() {
        use frankenengine_engine::ts_normalization::prepare_source_entry_for_public_entrypoints;
        for (path, source, syntax) in [
            (
                "app.mts",
                "export const answer: number = 42;",
                ModuleSyntax::EsModule,
            ),
            (
                "app.cts",
                "const answer: number = 42; module.exports=answer;",
                ModuleSyntax::CommonJs,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), path, source);
            let r = resolver_entry(root.path(), path);
            let out = r
                .resolve(&r.entry_request(), &context(), &granted())
                .unwrap();
            let expected = prepare_source_entry_for_public_entrypoints(
                source,
                path,
                "captured-module-preparation",
                &r.summary().graph_input_hash,
                "franken-node.engine-source-preparation.v1",
            )
            .unwrap();
            assert_eq!(out.module.record.source, expected.prepared_source);
            assert_eq!(out.module.record.syntax, syntax);
            assert_eq!(out.module.content_hash, out.module.record.canonical_hash());
            let report = r.preparation_reports().next().unwrap();
            assert_eq!(report.source_ingestion, expected.source_ingestion);
            assert!(report.normalization_witness.is_some());
            assert_eq!(report.path, path);
        }
    }

    #[test]
    fn typescript_nested_dirname_filename_recipes_survive_normalization_and_replay() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("typed project");
        let nested = "require(require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs')))";
        let source = format!(
            r#"
import type {{ Missing }} from '../missing-types.d.ts';
const path = require('node:path');
const answer: number = {nested};
module.exports = answer;
"#
        );
        put(&root, "src/app.cts", &source);
        put(&root, "lib/value.cjs", "module.exports = 42;");
        let graph = capture(&root, "src/app.cts", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        assert!(
            !graph
                .report()
                .probes
                .iter()
                .any(|probe| probe.path.contains("missing-types"))
        );
        let module = graph
            .report()
            .modules
            .iter()
            .find(|module| module.id.path == "src/app.cts")
            .unwrap();
        for altered in [
            source.replace(
                nested,
                "require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs'))",
            ),
            source.replace("'value.cjs'", "'other.cjs'"),
        ] {
            assert_eq!(
                SourcePreparer::default()
                    .prepare(module, &altered, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
        }
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        assert_eq!(entry.module.record.syntax, ModuleSyntax::CommonJs);
        assert_ne!(entry.module.record.source, source);
        assert!(!entry.module.record.source.contains("import type"));
        assert!(!entry.module.record.source.contains(": number"));
        assert_eq!(
            entry.module.record.dependencies,
            vec![
                ModuleDependency::new("node:path", ImportStyle::Require),
                ModuleDependency::new("./lib/value.cjs", ImportStyle::Require),
            ]
        );
        assert!(
            resolver
                .preparation_reports()
                .find(|report| report.path == "src/app.cts")
                .unwrap()
                .normalization_witness
                .is_some()
        );
        std::fs::rename(&root, parent.path().join("original-project")).unwrap();
        put(
            &root,
            "src/app.cts",
            "throw Error('live typed entry was reopened');",
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = Arc::new(CapturedEngineResolver::new(replayed, &pin).ok().unwrap());
        assert_eq!(
            entry,
            restored
                .resolve(&restored.entry_request(), &context(), &policy)
                .unwrap()
        );
        assert_eq!(
            resolver.preparation_reports().collect::<Vec<_>>(),
            restored.preparation_reports().collect::<Vec<_>>()
        );
        let destination = parent.path().join("unopened runtime");
        let request = ModuleRequest::new(
            destination.join("lib/value.cjs").to_str().unwrap(),
            ImportStyle::Require,
        )
        .with_referrer(restored.entry_request().specifier)
        .with_compatibility_mode(CompatibilityMode::NodeCompat);
        let rooted = RootedCapturedEngineResolver {
            inner: restored,
            root: destination,
            authorization_observer: None,
        };
        let metadata = rooted
            .resolve_metadata(&request, &context(), &policy)
            .unwrap();
        let loaded = rooted
            .resolve_shared(&request, &context(), &policy)
            .unwrap();
        assert_eq!(loaded.module.record.id, metadata.module.metadata.id);
        assert_eq!(loaded.module.record.source, "module.exports = 42;");
    }

    #[test]
    fn typescript_stored_filename_loads_preserve_frozen_routes_after_normalization() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("typed project");
        let source = r#"
import type { Missing } from '../unread-types.d.ts';
const path = require('node:path');
const filename: string = require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs'));
module.exports = require(filename as string);
"#;
        put(&root, "src/app.cts", source);
        put(&root, "lib/value.cjs", "module.exports = 42;");
        let graph = capture(&root, "src/app.cts", GraphOptions::default()).unwrap();
        assert!(graph.report().diagnostics.is_empty());
        assert!(
            !graph
                .report()
                .probes
                .iter()
                .any(|probe| probe.path.contains("unread-types"))
        );
        let module = graph
            .report()
            .modules
            .iter()
            .find(|module| module.id.path == "src/app.cts")
            .unwrap();
        for altered in [
            source.replace("const filename", "let filename"),
            source.replace("'value.cjs'", "'other.cjs'"),
        ] {
            assert!(
                SourcePreparer::default()
                    .prepare(module, &altered, graph.report())
                    .is_err()
            );
        }
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        assert_eq!(entry.module.record.syntax, ModuleSyntax::CommonJs);
        assert!(!entry.module.record.source.contains("import type"));
        assert!(!entry.module.record.source.contains(": string"));
        assert!(!entry.module.record.source.contains("as string"));
        assert_eq!(
            entry.module.record.dependencies,
            vec![
                ModuleDependency::new("node:path", ImportStyle::Require),
                ModuleDependency::new("./lib/value.cjs", ImportStyle::Require),
            ]
        );
        std::fs::rename(&root, parent.path().join("original-project")).unwrap();
        put(
            &root,
            "src/app.cts",
            "throw Error('live typed entry was reopened');",
        );
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
        assert_eq!(
            entry,
            restored
                .resolve(&restored.entry_request(), &context(), &policy)
                .unwrap()
        );
        assert_eq!(
            resolver.preparation_reports().collect::<Vec<_>>(),
            restored.preparation_reports().collect::<Vec<_>>()
        );
    }

    #[test]
    fn typescript_angle_assertions_keep_shared_preparation_and_frozen_routes() {
        use frankenengine_engine::ts_normalization::prepare_source_entry_for_public_entrypoints;

        for (path, source, syntax, dependency, dependency_source, style) in [
            (
                "app.cts",
                "const answer=<import('unread-types').Value>(<unknown>(<Loader>require)(<string>'./seed.cjs')); module.exports=answer;",
                ModuleSyntax::CommonJs,
                "./seed.cjs",
                "module.exports=42;",
                ImportStyle::Require,
            ),
            (
                "app.mts",
                "import {seed} from './seed.mjs'; export const answer=<number><unknown>seed;",
                ModuleSyntax::EsModule,
                "./seed.mjs",
                "export const seed=42;",
                ImportStyle::Import,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), path, source);
            put(root.path(), &dependency[2..], dependency_source);
            let graph = capture(root.path(), path, GraphOptions::default()).unwrap();
            assert!(
                graph.report().fully_resolved,
                "{:?}",
                graph.report().diagnostics
            );
            assert!(
                !graph
                    .report()
                    .probes
                    .iter()
                    .any(|probe| probe.path.contains("unread-types"))
            );
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            let prepared = prepare_source_entry_for_public_entrypoints(
                source,
                path,
                "captured-module-preparation",
                &pin,
                "franken-node.engine-source-preparation.v1",
            )
            .unwrap();
            assert_eq!(entry.module.record.source, prepared.prepared_source);
            assert_eq!(entry.module.record.syntax, syntax);
            assert_eq!(
                entry.module.record.dependencies,
                vec![ModuleDependency::new(dependency, style)]
            );
            let summary = resolver.preparation_reports().next().unwrap();
            assert_eq!(summary.source_ingestion, prepared.source_ingestion);
            assert_eq!(
                summary.normalization_witness,
                prepared
                    .normalization_output
                    .map(|normalization| normalization.witness)
            );
            assert!(summary.normalization_witness.is_some());

            put(
                root.path(),
                path,
                "throw new Error('live typed entry was reopened');",
            );
            put(
                root.path(),
                &dependency[2..],
                "throw new Error('live dependency was reopened');",
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let restored = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
            assert_eq!(
                entry,
                restored
                    .resolve(&restored.entry_request(), &context(), &granted())
                    .unwrap()
            );
            assert_eq!(
                resolver.preparation_reports().collect::<Vec<_>>(),
                restored.preparation_reports().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn typescript_angle_assertions_preserve_dependency_and_parser_limits() {
        let root = tempfile::tempdir().unwrap();
        let source = "module.exports=<number>(<Loader>require)('./seed.cjs');";
        put(root.path(), "app.cts", source);
        put(root.path(), "seed.cjs", "module.exports=42;");
        let graph = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
        let module = graph
            .report()
            .modules
            .iter()
            .find(|module| module.id.path == "app.cts")
            .unwrap();
        for changed in [
            "module.exports=<number>42;",
            "module.exports=<number>(<Loader>require)('./uncaptured.cjs');",
        ] {
            assert_eq!(
                SourcePreparer::default()
                    .prepare(module, changed, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
        }
        let pin = graph.report().input_hash.clone();
        let mut options = ParserOptions::default();
        options.budget.max_token_count = 1;
        assert_eq!(
            CapturedEngineResolver::new_with_parser_options(graph, &pin, options)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_ENGINE_PARSE_LIMIT"
        );
    }

    #[test]
    fn typescript_enums_keep_normalization_witnesses_and_module_routes() {
        use frankenengine_engine::ts_normalization::prepare_source_entry_for_public_entrypoints;

        let root = tempfile::tempdir().unwrap();
        let source = r#"
enum State { Ready = require('./seed.cjs'), Next = Ready + 1 }
enum Label { Ready = 'ready', Done = 'done' }
module.exports = { State, Label, offset: require('./offset.cjs') };
"#;
        put(root.path(), "app.cts", source);
        put(root.path(), "seed.cjs", "module.exports = 40;");
        put(root.path(), "offset.cjs", "module.exports = 1;");
        let graph = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
        assert!(
            graph.report().fully_resolved,
            "{:?}",
            graph.report().diagnostics
        );
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &granted())
            .unwrap();
        let expected = prepare_source_entry_for_public_entrypoints(
            source,
            "app.cts",
            "captured-module-preparation",
            &pin,
            "franken-node.engine-source-preparation.v1",
        )
        .unwrap();
        assert_eq!(entry.module.record.source, expected.prepared_source);
        assert_eq!(entry.module.record.syntax, ModuleSyntax::CommonJs);
        assert_eq!(resolver.summary().graph_input_hash, pin);
        assert_eq!(
            entry.module.record.dependencies,
            vec![
                ModuleDependency::new("./seed.cjs", ImportStyle::Require),
                ModuleDependency::new("./offset.cjs", ImportStyle::Require),
            ]
        );
        let prepared = resolver.preparation_reports().next().unwrap();
        assert_eq!(prepared.source_ingestion, expected.source_ingestion);
        assert_eq!(
            prepared.normalization_witness,
            expected.normalization_output.map(|o| o.witness)
        );
        assert!(prepared.normalization_witness.is_some());

        put(
            root.path(),
            "app.cts",
            "throw new Error('live TypeScript was reopened');",
        );
        put(root.path(), "seed.cjs", "module.exports = 0;");
        let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = CapturedEngineResolver::new(replayed, &pin).ok().unwrap();
        assert_eq!(
            entry,
            restored
                .resolve(&restored.entry_request(), &context(), &granted())
                .unwrap()
        );
        assert_eq!(
            resolver.preparation_reports().collect::<Vec<_>>(),
            restored.preparation_reports().collect::<Vec<_>>()
        );
    }

    #[test]
    fn typescript_enums_cannot_add_or_erase_captured_loads() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cts",
            "enum State { Ready = require('./seed.cjs') }\nmodule.exports=State;\n",
        );
        put(root.path(), "seed.cjs", "module.exports = 42;");
        let graph = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        let module = graph
            .report()
            .modules
            .iter()
            .find(|module| module.id.path == "app.cts")
            .unwrap();
        for altered in [
            "enum State { Ready = 42 }\nmodule.exports=State;\n",
            "enum State { Ready = require('./seed.cjs'), Other = require('./uncaptured.cjs') }\nmodule.exports=State;\n",
        ] {
            assert_eq!(
                SourcePreparer::default()
                    .prepare(module, altered, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
        }
    }

    #[test]
    fn typescript_enum_expansion_obeys_the_callers_parser_budget() {
        let root = tempfile::tempdir().unwrap();
        let source = "export enum State { Ready, Done = 7, Later }\n";
        put(root.path(), "app.mts", source);
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        let pin = graph.report().input_hash.clone();
        let mut options = ParserOptions::default();
        options.budget.max_source_bytes = u64::try_from(source.len()).unwrap();
        assert_eq!(
            CapturedEngineResolver::new_with_parser_options(graph, &pin, options)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_ENGINE_PARSE_LIMIT"
        );
    }

    #[test]
    fn unsupported_typescript_transforms_remain_outside_engine_admission() {
        for source in [
            "namespace Values { export const value: number = 42; }\nmodule.exports=Values;\n",
            "namespace Values { export class Box {} }\nmodule.exports=Values;\n",
            "class Value { constructor(public value: number) {} }\nmodule.exports=Value;\n",
            "const __value=42;\nenum Values { Value=__value }\nmodule.exports=Values;\n",
            "enum Values { 'Value'=41, Next=Value+1 }\nmodule.exports=Values;\n",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cts", source);
            let graph = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved, "{source}");
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
        }
    }

    #[test]
    fn normalized_typescript_type_only_imports_do_not_gain_load_authority() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mts",
            "import type { Missing } from './absent.d.ts'; export const answer: number = 42;",
        );
        let r = resolver_entry(root.path(), "app.mts");
        let out = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert!(out.module.record.dependencies.is_empty());
        assert!(!out.module.record.source.contains("absent.d.ts"));
        let request = ModuleRequest::new("./absent.d.ts", ImportStyle::Import)
            .with_referrer(out.module.record.id)
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        assert_eq!(
            r.resolve(&request, &context(), &granted())
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
    }

    #[test]
    fn url_instances_share_preparation_but_keep_distinct_engine_identities() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mjs",
            "import './dep.mts?one'; import './dep.mts?two';",
        );
        put(root.path(), "dep.mts", "export const answer: number = 42;");
        let r = resolver(root.path());
        let out = r
            .resolve_chain(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(r.preparation_reports().count(), 1);
        assert_eq!(out[1].module.record.source, out[2].module.record.source);
        assert_ne!(out[1].module.content_hash, out[2].module.content_hash);
        assert_ne!(
            out[1].module.canonical_specifier,
            out[2].module.canonical_specifier
        );
    }

    #[test]
    fn engine_preparation_rejects_added_or_removed_runtime_dependency_routes() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mts",
            "import './side.mjs'; export const answer: number=42;",
        );
        put(root.path(), "side.mjs", "export const effect=1;");
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        let module = graph
            .report()
            .modules
            .iter()
            .find(|m| m.id.path == "app.mts")
            .unwrap();
        for transformed_input in [
            "export const answer: number=42;",
            "import './side.mjs'; import './new.mjs'; export const answer: number=42;",
        ] {
            let mut preparer = SourcePreparer::default();
            assert_eq!(
                preparer
                    .prepare(module, transformed_input, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
        }
    }

    #[test]
    fn typed_capability_obligations_are_not_erased_at_the_module_boundary() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.mts",
            "hostcall<\"network.fetch\">('https://example.invalid');",
        );
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_ENGINE_CAPABILITY_METADATA"
        );
    }

    #[test]
    fn typescript_preparation_cannot_exchange_filename_lookup_and_executable_loading() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "asset.cjs", "module.exports = 42;");
        let metadata =
            "const value: string = require.resolve('./asset.cjs'); module.exports = value;";
        let executable = "const value: string = require('./asset.cjs'); module.exports = value;";
        for (captured_source, altered) in [(metadata, executable), (executable, metadata)] {
            put(root.path(), "app.cts", captured_source);
            let graph = capture(root.path(), "app.cts", GraphOptions::default()).unwrap();
            let entry = graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == "app.cts")
                .unwrap();
            assert_eq!(
                SourcePreparer::default()
                    .prepare(entry, altered, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            if captured_source == metadata {
                assert!(entry.module.record.dependencies.is_empty());
                assert!(entry.module.record.source.contains("require.resolve"));
            } else {
                assert_eq!(
                    entry.module.record.dependencies,
                    [ModuleDependency::new("./asset.cjs", ImportStyle::Require)]
                );
            }
        }
    }

    #[test]
    fn typescript_preparation_cannot_exchange_url_lookup_and_executable_import() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "asset.mjs", "export default 42;");
        let metadata =
            "const value: unknown = import.meta.resolve('./asset.mjs'); export default value;";
        let executable = "const value: unknown = import('./asset.mjs'); export default value;";
        for (captured_source, altered) in [(metadata, executable), (executable, metadata)] {
            put(root.path(), "app.mts", captured_source);
            let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
            let entry = graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == "app.mts")
                .unwrap();
            assert_eq!(
                SourcePreparer::default()
                    .prepare(entry, altered, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT",
            );
        }
    }

    #[test]
    fn prepared_source_replay_never_reopens_the_original_project() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mts", "export const answer: number=42;");
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let before = live
            .resolve(&live.entry_request(), &context(), &granted())
            .unwrap();
        put(root.path(), "app.mts", "throw new Error('changed');");
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = CapturedEngineResolver::new(replay, &pin).ok().unwrap();
        assert_eq!(
            before,
            restored
                .resolve(&restored.entry_request(), &context(), &granted())
                .unwrap()
        );
        assert_eq!(
            live.preparation_reports().collect::<Vec<_>>(),
            restored.preparation_reports().collect::<Vec<_>>()
        );
    }

    #[test]
    fn chain_budget_is_applied_to_delivered_engine_prepared_bytes() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.mts", "export const answer: number = 42;");
        let mut r = resolver_entry(root.path(), "app.mts");
        let out = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        r.chain_source_budget = out.module.record.source.len();
        assert!(
            r.resolve_chain(&r.entry_request(), &context(), &granted())
                .is_ok()
        );
        r.chain_source_budget -= 1;
        assert!(
            r.resolve_chain(&r.entry_request(), &context(), &granted())
                .is_err()
        );
    }

    #[test]
    fn hashbang_uses_engine_preparation_without_changing_the_graph_pin() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "#!/usr/bin/env node\nmodule.exports=42;",
        );
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let r = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let out = r
            .resolve(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(r.summary().graph_input_hash, pin);
        assert_eq!(out.module.record.syntax, ModuleSyntax::CommonJs);
        assert!(!out.module.record.source.contains("#!"));
        assert!(out.module.record.source.ends_with("module.exports=42;"));
        let report = r.preparation_reports().next().unwrap();
        assert!(report.source_ingestion.normalization_applied);
        assert!(report.normalization_witness.is_none());
    }

    #[test]
    fn package_scoped_typescript_uses_engine_normalization_and_detection() {
        use frankenengine_engine::ts_normalization::prepare_source_entry_for_public_entrypoints;
        for (manifest, source, syntax) in [
            (
                r#"{"type":"module"}"#,
                "export const answer: number=42;",
                ModuleSyntax::EsModule,
            ),
            (
                r#"{"type":"commonjs"}"#,
                "const answer: number=42; module.exports=answer;",
                ModuleSyntax::CommonJs,
            ),
            (
                "{}",
                "export const answer: number=42;",
                ModuleSyntax::EsModule,
            ),
            (
                "{}",
                "const answer: number=42; module.exports=answer;",
                ModuleSyntax::CommonJs,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "package.json", manifest);
            put(root.path(), "app.ts", source);
            let r = resolver_entry(root.path(), "app.ts");
            let out = r
                .resolve(&r.entry_request(), &context(), &granted())
                .unwrap();
            let expected = prepare_source_entry_for_public_entrypoints(
                source,
                "app.ts",
                "captured-module-preparation",
                &r.summary().graph_input_hash,
                "franken-node.engine-source-preparation.v1",
            )
            .unwrap();
            assert_eq!(out.module.record.syntax, syntax);
            assert_eq!(out.module.record.source, expected.prepared_source);
            assert_eq!(out.module.content_hash, out.module.record.canonical_hash());
            assert_eq!(r.preparation_reports().count(), 1);
            let prepared = r.preparation_reports().next().unwrap();
            assert_eq!(prepared.source_ingestion, expected.source_ingestion);
            assert!(prepared.normalization_witness.is_some());
        }
    }

    #[test]
    fn explicit_commonjs_typescript_scope_cannot_be_relabelled_as_esm() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r#"{"type":"commonjs"}"#);
        put(root.path(), "app.ts", "export const answer: number=42;");
        let graph = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_ENGINE_PARSE"
        );
    }

    #[test]
    fn typed_url_instances_share_preparation_and_reauthorize_cached_loads() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        put(
            root.path(),
            "app.mjs",
            "import './dep.ts?one'; import './dep.ts?two';",
        );
        put(root.path(), "dep.ts", "export const answer: number=42;");
        let r = resolver(root.path());
        let policy = ChangingPolicy {
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        let out = r
            .resolve_chain(&r.entry_request(), &context(), &policy)
            .unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(r.preparation_reports().count(), 1);
        assert_eq!(out[1].module.record.source, out[2].module.record.source);
        assert_ne!(out[1].module.content_hash, out[2].module.content_hash);
        assert_ne!(out[1].module.record.id, out[2].module.record.id);
        let request = ModuleRequest::new("./dep.ts?one", ImportStyle::Import)
            .with_referrer(out[0].module.record.id.clone())
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        policy.allowed.set(false);
        assert_eq!(
            r.resolve(&request, &context(), &policy).unwrap_err().code,
            ResolutionErrorCode::PolicyDenied
        );
        assert_eq!(policy.calls.get(), 4);
    }

    #[test]
    fn typed_package_scope_survives_capsule_replay_after_manifest_mutation() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        put(root.path(), "app.ts", "export const answer: number=42;");
        let graph = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        let encoded = capsule::encode(&graph).unwrap();
        let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let before = live
            .resolve(&live.entry_request(), &context(), &granted())
            .unwrap();
        put(root.path(), "package.json", r#"{"type":"commonjs"}"#);
        put(
            root.path(),
            "app.ts",
            "const answer: number=0; module.exports=answer;",
        );
        let changed = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let changed_pin = changed.report().input_hash.clone();
        assert_ne!(pin, changed_pin);
        let fresh = CapturedEngineResolver::new(changed, &changed_pin)
            .ok()
            .unwrap();
        assert_eq!(
            fresh
                .resolve(&fresh.entry_request(), &context(), &granted())
                .unwrap()
                .module
                .record
                .syntax,
            ModuleSyntax::CommonJs
        );
        let replay = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
        let restored = CapturedEngineResolver::new(replay, &pin).ok().unwrap();
        assert_eq!(
            before,
            restored
                .resolve(&restored.entry_request(), &context(), &granted())
                .unwrap()
        );
        assert_eq!(
            live.preparation_reports().collect::<Vec<_>>(),
            restored.preparation_reports().collect::<Vec<_>>()
        );
    }

    #[test]
    fn typed_runtime_routes_cannot_gain_or_lose_dependencies() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        put(
            root.path(),
            "app.ts",
            "import type { Missing } from './absent.d.ts'; import './side.mjs'; export const answer: number=42;",
        );
        put(root.path(), "side.mjs", "export const effect=1;");
        let graph = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let module = graph
            .report()
            .modules
            .iter()
            .find(|m| m.id.path == "app.ts")
            .unwrap();
        for altered in [
            "export const answer: number=42;",
            "import './side.mjs'; import './new.mjs'; export const answer: number=42;",
        ] {
            assert_eq!(
                SourcePreparer::default()
                    .prepare(module, altered, graph.report())
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT"
            );
        }
        let pin = graph.report().input_hash.clone();
        let r = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let out = r
            .resolve_chain(&r.entry_request(), &context(), &granted())
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].module.record.dependencies,
            vec![ModuleDependency::new("./side.mjs", ImportStyle::Import)]
        );
        assert!(!out[0].module.record.source.contains("absent.d.ts"));
        let request = ModuleRequest::new("./absent.d.ts", ImportStyle::Import)
            .with_referrer(out[0].module.record.id.clone())
            .with_compatibility_mode(CompatibilityMode::NodeCompat);
        assert_eq!(
            r.resolve(&request, &context(), &granted())
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
    }

    #[test]
    fn typed_host_capability_intents_remain_non_erasable() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "package.json", r#"{"type":"module"}"#);
        put(
            root.path(),
            "app.ts",
            "hostcall<\"network.fetch\">('https://example.invalid');",
        );
        let graph = capture(root.path(), "app.ts", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_ENGINE_CAPABILITY_METADATA"
        );
    }

    #[test]
    fn syntax_detection_does_not_bypass_indirect_loader_capture_restrictions() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.js", "const require=42;");
        let graph = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }
    fn execute_captured_graph_for_test(
        root: &Path,
        entrypoint: &str,
        lane: frankenengine_engine::baseline_interpreter::LaneChoice,
        after_capture: impl FnOnce(),
    ) -> frankenengine_engine::execution_orchestrator::OrchestratorResult {
        execute_captured_graph_with_policy_for_test(
            root,
            entrypoint,
            lane,
            Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
                RuntimeCapability::Timer,
            ]))),
            after_capture,
        )
        .expect("the actual sibling runtime executes product-captured sources")
    }

    fn execute_captured_graph_with_policy_for_test(
        root: &Path,
        entrypoint: &str,
        lane: frankenengine_engine::baseline_interpreter::LaneChoice,
        policy: Arc<dyn ModulePolicyHook + Send + Sync>,
        after_capture: impl FnOnce(),
    ) -> Result<
        frankenengine_engine::execution_orchestrator::OrchestratorResult,
        frankenengine_engine::execution_orchestrator::OrchestratorError,
    > {
        let graph = capture(root, entrypoint, GraphOptions::default()).unwrap();
        execute_module_graph_with_policy_for_test(root, graph, lane, policy, after_capture)
    }

    fn execute_module_graph_with_policy_for_test(
        root: &Path,
        graph: CapturedModuleGraph,
        lane: frankenengine_engine::baseline_interpreter::LaneChoice,
        policy: Arc<dyn ModulePolicyHook + Send + Sync>,
        after_capture: impl FnOnce(),
    ) -> Result<
        frankenengine_engine::execution_orchestrator::OrchestratorResult,
        frankenengine_engine::execution_orchestrator::OrchestratorError,
    > {
        use frankenengine_engine::ast::ParseGoal;
        use frankenengine_engine::execution_orchestrator::{
            ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
        };

        let pin = graph.report().input_hash.clone();
        let resolver = Arc::new(CapturedEngineResolver::new(graph, &pin).ok().unwrap());
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), policy.as_ref())
            .unwrap();
        let installed = resolver.execution_resolver(root, policy).unwrap();
        after_capture();
        let commonjs = entry.module.record.syntax == ModuleSyntax::CommonJs;
        let mut engine = ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                parse_goal: if commonjs {
                    ParseGoal::Script
                } else {
                    ParseGoal::Module
                },
                commonjs_entry: commonjs,
                ..OrchestratorConfig::default()
            },
            frankenengine_engine::runtime_config::RuntimeConfig::default(),
        )
        .unwrap();
        let package = ExtensionPackage {
            extension_id: "captured-product-graph-test".into(),
            source: "throw new Error('uncaptured entry was executed');".into(),
            source_file: Some("/unopened/captured-product-graph-test.js".into()),
            module_root: None,
            capabilities: vec!["module_load".into(), "builtin".into(), "timer".into()],
            version: "1.0.0".into(),
            metadata: BTreeMap::new(),
        };
        engine.execute_resolved_entry_with_resolver(&package, &entry, installed)
    }

    fn node_reference_output(root: &Path, entrypoint: &str) -> String {
        let reference = std::process::Command::new("node")
            .arg(root.join(entrypoint))
            .current_dir(root)
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .output()
            .expect("Node is required for the independent runtime oracle");
        assert!(reference.status.success(), "{reference:?}");
        assert!(reference.stderr.is_empty(), "{reference:?}");
        String::from_utf8(reference.stdout).unwrap()
    }

    #[test]
    fn native_resolved_filename_loads_match_node_after_complete_project_replacement() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (esm, stored) in [(false, false), (true, false), (false, true), (true, true)] {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("project with spaces");
                let (entrypoint, prefix, loader) = if esm {
                    (
                        "app.mjs",
                        "import {createRequire} from 'node:module'; const local = createRequire(import.meta.url);",
                        "local",
                    )
                } else {
                    ("app.cjs", "", "require")
                };
                let loads = if stored {
                    format!(
                        r#"
const filename = {loader}.resolve('pkg');
const first = {loader}(filename);
const second = {loader}(filename);
const choice = {loader}.resolve('choice', {{paths:['./first','./second']}});
console.log(first === second, first.value, first.leaf);
console.log({loader}(choice));
"#
                    )
                } else {
                    format!(
                        r#"
const first = {loader}({loader}.resolve('pkg'));
const second = {loader}({loader}.resolve('pkg'));
console.log(first === second, first.value, first.leaf);
console.log({loader}({loader}.resolve('choice', {{paths:['./first','./second']}})));
"#
                    )
                };
                put(
                    &root,
                    entrypoint,
                    &format!(
                        r#"
{prefix}
{loads}
console.log({loader}.resolve('./metadata-only.cjs').endsWith('/metadata-only.cjs'));
"#
                    ),
                );
                put(
                    &root,
                    "node_modules/pkg/package.json",
                    r#"{"exports":{".":{"import":"./wrong.mjs","require":"./lib/main.cjs"}}}"#,
                );
                put(
                    &root,
                    "node_modules/pkg/lib/main.cjs",
                    "module.exports = {value:42, leaf:require('./leaf.cjs')};",
                );
                put(
                    &root,
                    "node_modules/pkg/lib/leaf.cjs",
                    "module.exports = 'leaf';",
                );
                put(
                    &root,
                    "node_modules/pkg/wrong.mjs",
                    "throw Error('wrong resolution conditions');",
                );
                put(
                    &root,
                    "first/node_modules/choice/package.json",
                    r#"{"main":"index.cjs"}"#,
                );
                put(
                    &root,
                    "first/node_modules/choice/index.cjs",
                    "module.exports = 'first';",
                );
                put(
                    &root,
                    "second/node_modules/choice/package.json",
                    r#"{"main":"index.cjs"}"#,
                );
                put(
                    &root,
                    "second/node_modules/choice/index.cjs",
                    "require('must-not-be-captured');",
                );
                put(
                    &root,
                    "metadata-only.cjs",
                    "require('must-not-be-captured'); function { invalid",
                );
                let reference = node_reference_output(&root, entrypoint);
                assert_eq!(reference, "true 42 leaf\nfirst\ntrue\n");
                let graph = capture(&root, entrypoint, GraphOptions::default()).unwrap();
                assert!(graph.report().diagnostics.is_empty());
                assert_eq!(graph.report().modules.len(), 4);
                assert!(
                    graph
                        .report()
                        .modules
                        .iter()
                        .all(|module| !module.id.path.starts_with("second/"))
                );
                let encoded = capsule::encode(&graph).unwrap();
                std::fs::rename(&root, parent.path().join("original-project")).unwrap();
                put(
                    &root,
                    entrypoint,
                    "throw Error('live replacement was reopened');",
                );
                let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
                let result = execute_module_graph_with_policy_for_test(
                    &root,
                    replayed,
                    lane,
                    Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                        RuntimeCapability::ModuleLoad,
                        RuntimeCapability::Builtin,
                    ]))),
                    || {},
                )
                .expect("nested and stored filename loads execute only captured sources");
                let actual = result
                    .console_output
                    .iter()
                    .map(|line| line.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                assert_eq!(actual, reference, "{lane:?}, esm={esm}, stored={stored}");
            }
        }
    }

    #[test]
    fn native_nested_dirname_filename_loads_match_node_after_project_replacement() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("project with spaces");
            put(
                &root,
                "src/app.cjs",
                r#"
const path = require('node:path');
const raw = require(require.resolve(__dirname + '/../lib/value.cjs'));
const joined = require(require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs')));
const resolved = require(require.resolve(path.resolve(__dirname, '../lib/value.cjs')));
console.log(raw === joined, joined === resolved, raw.answer, raw.leaf);
console.log(require.resolve(path.join(__dirname, 'metadata-only.cjs')).endsWith('/src/metadata-only.cjs'));
"#,
            );
            put(
                &root,
                "lib/value.cjs",
                "module.exports = {answer:42, leaf:require(require.resolve(__dirname + '/leaf.cjs'))};",
            );
            put(&root, "lib/leaf.cjs", "module.exports = 'leaf';");
            put(
                &root,
                "src/metadata-only.cjs",
                "require('never-captured'); function { invalid",
            );
            let reference = node_reference_output(&root, "src/app.cjs");
            assert_eq!(reference, "true true 42 leaf\ntrue\n");
            let graph = capture(&root, "src/app.cjs", GraphOptions::default()).unwrap();
            assert!(graph.report().diagnostics.is_empty());
            assert_eq!(graph.report().modules.len(), 3);
            assert_eq!(
                graph
                    .report()
                    .edges
                    .iter()
                    .filter(|edge| edge.resolved_filename_request.is_some())
                    .count(),
                4
            );
            let encoded = capsule::encode(&graph).unwrap();
            std::fs::rename(&root, parent.path().join("original-project")).unwrap();
            put(
                &root,
                "src/app.cjs",
                "throw Error('live replacement was reopened');",
            );
            assert!(!root.join("lib/value.cjs").exists());
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let result = execute_module_graph_with_policy_for_test(
                &root,
                replayed,
                lane,
                Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Builtin,
                ]))),
                || {},
            )
            .expect("nested dirname and path lookups load only captured source");
            let actual = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(actual, reference, "{lane:?}");
        }
    }

    #[test]
    fn native_filename_loads_reauthorize_after_metadata_and_cache_hits() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        struct RevokeFilename {
            filename: String,
            metadata: AtomicUsize,
            loads: AtomicUsize,
        }
        impl ModulePolicyHook for RevokeFilename {
            fn authorize_metadata(
                &self,
                _: &ModuleRequest,
                _: &ModuleMetadata,
                _: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.metadata.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            fn authorize(
                &self,
                request: &ModuleRequest,
                record: &ModuleRecord,
                context: &ResolutionContext,
            ) -> ResolutionResult<()> {
                if request.specifier == self.filename
                    && self.loads.fetch_add(1, Ordering::Relaxed) > 0
                {
                    return Err(denied(
                        ResolutionErrorCode::PolicyDenied,
                        "resolved filename revoked after the first load",
                        request,
                        context,
                        Some(&record.id),
                    ));
                }
                Ok(())
            }
        }

        for (lane, stored) in [
            (LaneChoice::QuickJs, false),
            (LaneChoice::V8, false),
            (LaneChoice::QuickJs, true),
            (LaneChoice::V8, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let source = if stored {
                r#"
const path = require('node:path');
const filename = require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs'));
console.log(require(filename));
try { require(filename); }
catch (error) { console.log('caught', error.code); }
"#
            } else {
                r#"
const path = require('node:path');
console.log(require(require.resolve(path.join(__dirname, '..', 'lib', 'value.cjs'))));
try { require(require.resolve(__dirname + '/../lib/value.cjs')); }
catch (error) { console.log('caught', error.code); }
"#
            };
            put(root.path(), "src/app.cjs", source);
            put(root.path(), "lib/value.cjs", "module.exports = 42;");
            let policy = Arc::new(RevokeFilename {
                filename: root
                    .path()
                    .join("lib/value.cjs")
                    .to_str()
                    .unwrap()
                    .to_owned(),
                metadata: AtomicUsize::new(0),
                loads: AtomicUsize::new(0),
            });
            let failure = execute_captured_graph_with_policy_for_test(
                root.path(),
                "src/app.cjs",
                lane,
                policy.clone(),
                || {},
            )
            .expect_err("a metadata permit and cached value cannot bypass a later load denial");
            assert_eq!(
                policy.metadata.load(Ordering::Relaxed),
                if stored { 1 } else { 2 },
                "{lane:?}"
            );
            assert_eq!(policy.loads.load(Ordering::Relaxed), 2, "{lane:?}");
            let detail = failure.to_string();
            assert!(
                detail.contains("closed-world module resolution refused"),
                "{lane:?}: {detail}"
            );
            assert!(
                detail.contains("resolved filename revoked after the first load"),
                "{lane:?}: {detail}"
            );
        }
    }

    #[test]
    fn native_metadata_only_npm_assets_match_node_after_complete_project_replacement() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for esm in [false, true] {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("project with spaces");
                let (entrypoint, prefix, loader) = if esm {
                    (
                        "app.mjs",
                        "import {createRequire} from 'node:module'; const local = createRequire(import.meta.url);",
                        "local",
                    )
                } else {
                    ("app.cjs", "", "require")
                };
                put(
                    &root,
                    entrypoint,
                    &format!(
                        r#"
{prefix}
console.log({loader}.resolve('asset-kit').endsWith('/node_modules/asset-kit/native.node'));
console.log({loader}.resolve('./broken.json').endsWith('/broken.json'));
console.log({loader}.resolve('./unparsed.cjs').endsWith('/unparsed.cjs'));
console.log({loader}.resolve('./typed.ts').endsWith('/typed.ts'));
console.log('builtins', {loader}.resolve('crypto'), {loader}.resolve('node:crypto'), {loader}.resolve('node:test'));
try {{ {loader}.resolve('node:not-real'); }}
catch (error) {{ console.log('missing', error.code); }}
try {{ {loader}.resolve('asset-kit/private'); }}
catch (error) {{ console.log('private', error.code); }}
console.log('value', {loader}('./value.cjs'));
"#
                    ),
                );
                put(
                    &root,
                    "node_modules/asset-kit/package.json",
                    r#"{"exports":{".":{"import":"./wrong.mjs","require":"./native.node"}}}"#,
                );
                std::fs::write(
                    root.join("node_modules/asset-kit/native.node"),
                    [0, 255, 128, 1],
                )
                .unwrap();
                put(
                    &root,
                    "node_modules/asset-kit/wrong.mjs",
                    "throw Error('wrong lookup mode');",
                );
                put(&root, "broken.json", "{ invalid JSON");
                put(
                    &root,
                    "unparsed.cjs",
                    "require('must-not-be-traversed'); function { invalid",
                );
                put(&root, "typed.ts", "namespace { invalid TypeScript");
                put(&root, "value.cjs", "module.exports = 42;");
                let reference = node_reference_output(&root, entrypoint);
                assert_eq!(
                    reference,
                    "true\ntrue\ntrue\ntrue\nbuiltins crypto node:crypto node:test\nmissing MODULE_NOT_FOUND\nprivate ERR_PACKAGE_PATH_NOT_EXPORTED\nvalue 42\n"
                );
                let graph = capture(&root, entrypoint, GraphOptions::default()).unwrap();
                assert_eq!(graph.report().modules.len(), 2);
                assert_eq!(graph.report().resolution_targets.len(), 4);
                assert!(graph.report().diagnostics.is_empty());
                let encoded = capsule::encode(&graph).unwrap();
                std::fs::rename(&root, parent.path().join("original-project")).unwrap();
                put(
                    &root,
                    entrypoint,
                    "throw Error('live replacement was reopened');",
                );
                let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
                assert_eq!(replayed.report(), graph.report());
                let capabilities = if esm {
                    BTreeSet::from([RuntimeCapability::ModuleLoad, RuntimeCapability::Builtin])
                } else {
                    BTreeSet::from([RuntimeCapability::ModuleLoad])
                };
                let result = execute_module_graph_with_policy_for_test(
                    &root,
                    replayed,
                    lane,
                    Arc::new(CapabilityPolicyHook::new(capabilities)),
                    || {},
                )
                .expect("filename metadata uses the real engine without loading target bytes");
                let actual = result
                    .console_output
                    .iter()
                    .map(|line| line.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                assert_eq!(actual, reference, "{lane:?}, esm={esm}");
            }
        }
    }

    #[test]
    fn native_import_meta_resolve_matches_node_after_project_replacement() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("project with spaces");
            put(
                &root,
                "app.mjs",
                r#"
import { locate } from './lib/paths.mjs';
console.log('child', locate().endsWith('/lib/absent.json'));
console.log(import.meta.resolve('./missing//asset.json?x#y').endsWith('/missing//asset.json?x#y'));
console.log(import.meta.resolve('./assets/').endsWith('/assets/'));
console.log(import.meta.resolve('./payload%25%23%3F.bin').endsWith('/payload%25%23%3F.bin'));
console.log(import.meta.resolve('choice').endsWith('/node_modules/choice/import.json?mode=import#pick'));
console.log('names', import.meta.resolve('fs'), import.meta.resolve('node:fs'), import.meta.resolve('node:not-real'));
console.log('url', import.meta.resolve('https://EXAMPLE.com:443/a/../asset?q#f'));
try { import.meta.resolve('missing-package'); }
catch (error) { console.log('missing', error.code); }
try { import.meta.resolve('choice/private'); }
catch (error) { console.log('private', error.code); }
"#,
            );
            put(
                &root,
                "lib/paths.mjs",
                "export function locate() { return import.meta.resolve('./absent.json'); }",
            );
            put(
                &root,
                "node_modules/choice/package.json",
                r#"{"exports":{".":{"import":"./import.json?mode=import#pick","require":"./wrong.cjs"}}}"#,
            );
            put(&root, "node_modules/choice/import.json", "{ invalid JSON");
            put(
                &root,
                "node_modules/choice/wrong.cjs",
                "throw Error('wrong conditions');",
            );
            std::fs::create_dir(root.join("assets")).unwrap();
            std::fs::write(root.join("payload%#?.bin"), [0, 255, 128, 1]).unwrap();
            let reference = node_reference_output(&root, "app.mjs");
            assert_eq!(
                reference,
                "child true\ntrue\ntrue\ntrue\ntrue\nnames node:fs node:fs node:not-real\nurl https://example.com/asset?q#f\nmissing ERR_MODULE_NOT_FOUND\nprivate ERR_PACKAGE_PATH_NOT_EXPORTED\n"
            );
            let graph = capture(&root, "app.mjs", GraphOptions::default()).unwrap();
            assert_eq!(graph.report().modules.len(), 2);
            assert!(graph.report().resolution_targets.is_empty());
            assert!(graph.report().diagnostics.is_empty());
            let encoded = capsule::encode(&graph).unwrap();
            std::fs::rename(&root, parent.path().join("original-project")).unwrap();
            put(
                &root,
                "app.mjs",
                "throw Error('live replacement was reopened');",
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report(), graph.report());
            let result = execute_module_graph_with_policy_for_test(
                &root,
                replayed,
                lane,
                Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                ]))),
                || {},
            )
            .expect("URL metadata executes through the real engine without loading target bytes");
            let actual = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(actual, reference, "{lane:?}");
        }
    }

    #[test]
    fn native_extracted_metadata_resolvers_keep_child_origins_after_replay() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("project with spaces");
            put(
                &root,
                "app.mjs",
                r#"
import { locateUrl, locateFile } from './lib/paths.mjs';
import locateCommonJs from './lib/paths.cjs';
console.log('url', locateUrl().endsWith('/lib/url.bin'));
console.log('created', locateFile().endsWith('/lib/file.bin'));
console.log('commonjs', locateCommonJs().endsWith('/lib/common.bin'));
"#,
            );
            put(
                &root,
                "lib/paths.mjs",
                r#"
import { createRequire } from 'node:module';
const local = createRequire(import.meta.url);
const lookup = local.resolve;
const { resolve: locate } = import.meta;
const next = locate;
export function locateUrl() { return next('./url.bin'); }
export function locateFile() { return lookup('./file.bin'); }
"#,
            );
            put(
                &root,
                "lib/paths.cjs",
                r#"
const { resolve: lookup } = require;
const next = lookup;
module.exports = function locateCommonJs() { return next('./common.bin'); };
"#,
            );
            for path in ["lib/url.bin", "lib/file.bin", "lib/common.bin"] {
                std::fs::write(root.join(path), [0, 255, 128, 1]).unwrap();
            }
            let reference = node_reference_output(&root, "app.mjs");
            assert_eq!(reference, "url true\ncreated true\ncommonjs true\n");
            let graph = capture(&root, "app.mjs", GraphOptions::default()).unwrap();
            assert!(
                graph.report().diagnostics.is_empty(),
                "{:?}",
                graph.report()
            );
            assert_eq!(graph.report().modules.len(), 3);
            assert_eq!(graph.report().resolution_targets.len(), 2);
            let encoded = capsule::encode(&graph).unwrap();
            std::fs::rename(&root, parent.path().join("original-project")).unwrap();
            put(
                &root,
                "app.mjs",
                "throw Error('ambient replacement was opened');",
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report(), graph.report());
            let result = execute_module_graph_with_policy_for_test(
                &root,
                replayed,
                lane,
                Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Builtin,
                ]))),
                || {},
            )
            .expect("bound resolver aliases execute using their captured child module origins");
            let actual = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(actual, reference, "{lane:?}");
        }
    }

    #[test]
    fn native_json_dependencies_ignore_guest_parser_and_share_identity_after_replay() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("json project");
            put(
                &root,
                "app.cjs",
                r#"
JSON.parse = function() { throw new Error('guest JSON.parse must not run'); };
const first = require('data-kit');
const second = require('./node_modules/data-kit/payload.json');
first.counter = 7;
console.log(first === second, second.counter, first.answer, first.__proto__.safe, first.list.length);
console.log('parser', typeof JSON.parse);
"#,
            );
            put(
                &root,
                "node_modules/data-kit/package.json",
                r#"{"exports":"./payload.json"}"#,
            );
            put(
                &root,
                "node_modules/data-kit/payload.json",
                "\u{feff}{\"answer\":1,\"answer\":42,\"__proto__\":{\"safe\":\"yes\"},\"list\":[1,2,3],\"code\":\"require('uncaptured-package')\"}",
            );
            let reference = node_reference_output(&root, "app.cjs");
            assert_eq!(reference, "true 7 42 yes 3\nparser function\n");
            let graph = capture(&root, "app.cjs", GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved, "{:?}", graph.report());
            assert_eq!(graph.report().modules.len(), 2);
            assert_eq!(graph.report().edges.len(), 2);
            let encoded = capsule::encode(&graph).unwrap();
            std::fs::rename(&root, parent.path().join("original-project")).unwrap();
            put(
                &root,
                "app.cjs",
                "throw Error('ambient replacement was opened');",
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report(), graph.report());
            let result = execute_module_graph_with_policy_for_test(
                &root,
                replayed,
                lane,
                Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                ]))),
                || {},
            )
            .expect("native JSON bypasses mutable guest parsing and retains cached value identity");
            let actual = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(actual, reference, "{lane:?}");
        }
    }

    #[test]
    fn native_static_json_imports_and_reexports_match_node_in_both_cache_orders_after_replay() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for commonjs_first in [false, true] {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("typed json project");
                let loads = if commonjs_first {
                    "import common from './consumer.cjs';\nimport data from 'data-kit' with {type:'json'};"
                } else {
                    "import data from 'data-kit' with {type:'json'};\nimport common from './consumer.cjs';"
                };
                put(
                    &root,
                    "app.mjs",
                    &format!(
                        r#"
import './poison.cjs';
{loads}
import * as namespace from 'data-kit' with {{type:'json'}};
import {{default as forwarded}} from './bridge.mjs';
console.log(data === common, data === forwarded, data === namespace.default);
console.log(data.counter, data.answer, data.__proto__.safe, Object.keys(namespace).join(','));
"#
                    ),
                );
                put(
                    &root,
                    "poison.cjs",
                    "JSON.parse=function(){throw Error('guest JSON.parse must not run');};",
                );
                put(
                    &root,
                    "consumer.cjs",
                    "const value=require('data-kit'); value.counter=7; module.exports=value;",
                );
                put(
                    &root,
                    "bridge.mjs",
                    "export {default} from 'data-kit' with {'type':'json'};",
                );
                put(
                    &root,
                    "node_modules/data-kit/package.json",
                    r#"{"exports":{"import":"./payload.json","require":"./payload.json"}}"#,
                );
                put(
                    &root,
                    "node_modules/data-kit/payload.json",
                    "\u{feff}{\"answer\":1,\"answer\":42,\"__proto__\":{\"safe\":\"yes\"}}",
                );
                let reference = node_reference_output(&root, "app.mjs");
                assert_eq!(reference, "true true true\n7 42 yes default\n");
                let graph = capture(&root, "app.mjs", GraphOptions::default()).unwrap();
                assert!(graph.report().fully_resolved, "{:?}", graph.report());
                assert_eq!(
                    graph
                        .report()
                        .modules
                        .iter()
                        .filter(
                            |module| module.source_language == super::super::SourceLanguage::Json
                        )
                        .count(),
                    1
                );
                let encoded = capsule::encode(&graph).unwrap();
                std::fs::rename(&root, parent.path().join("original-project")).unwrap();
                put(
                    &root,
                    "app.mjs",
                    "throw Error('ambient replacement was opened');",
                );
                put(
                    &root,
                    "node_modules/data-kit/package.json",
                    r#"{"exports":"./wrong.cjs"}"#,
                );
                put(
                    &root,
                    "node_modules/data-kit/wrong.cjs",
                    "throw Error('replacement package');",
                );
                let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
                assert_eq!(replayed.report(), graph.report());
                let result = execute_module_graph_with_policy_for_test(
                    &root,
                    replayed,
                    lane,
                    Arc::new(granted()),
                    || {},
                )
                .expect("typed imports, reexports and require share native captured JSON data");
                let actual = result
                    .console_output
                    .iter()
                    .map(|line| line.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                assert_eq!(
                    actual, reference,
                    "{lane:?}, commonjs first: {commonjs_first}"
                );
            }
        }
    }

    #[test]
    fn native_dynamic_json_imports_match_node_in_both_cache_orders_after_replay() {
        use frankenengine_engine::baseline_interpreter::{InterpreterError, LaneChoice};
        use frankenengine_engine::execution_orchestrator::OrchestratorError;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for commonjs_first in [false, true] {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("dynamic json project");
                let loads = if commonjs_first {
                    "const common=require('data-kit'); const namespace=await import('data-kit', {with:{type:'json'}});"
                } else {
                    "const namespace=await import('data-kit', {with:{type:'json'}}); const common=require('data-kit');"
                };
                put(
                    &root,
                    "app.mjs",
                    &format!(
                        r#"
import {{createRequire}} from 'node:module';
const require=createRequire(import.meta.url);
JSON.parse=function(){{throw Error('guest parser must not run');}};
{loads}
common.counter=7;
const again=await import('./node_modules/data-kit/payload.json', {{'with':{{'type':'json'}}}});
console.log(namespace.default === common, again.default === common);
console.log(namespace.default.answer, namespace.default.counter, Object.keys(namespace).join(','));
"#
                    ),
                );
                put(
                    &root,
                    "node_modules/data-kit/package.json",
                    r#"{"exports":{"import":"./payload.json","require":"./payload.json"}}"#,
                );
                put(
                    &root,
                    "node_modules/data-kit/payload.json",
                    r#"{"answer":42}"#,
                );
                let reference = node_reference_output(&root, "app.mjs");
                assert_eq!(reference, "true true\n42 7 default\n");
                let graph = capture(&root, "app.mjs", GraphOptions::default()).unwrap();
                let report = graph.report();
                assert!(report.diagnostics.is_empty(), "{report:?}");
                assert_eq!(report.edges.len(), 4);
                assert_eq!(
                    report
                        .edges
                        .iter()
                        .filter(|edge| edge.state == EdgeState::RuntimeRequired)
                        .count(),
                    1
                );
                for edge in &report.edges {
                    if edge.specifier.as_deref() == Some("node:module") {
                        assert_eq!(edge.state, EdgeState::RuntimeRequired);
                    } else {
                        assert_eq!(edge.state, EdgeState::Resolved);
                        assert_eq!(
                            edge.target.as_ref().unwrap().path,
                            "node_modules/data-kit/payload.json"
                        );
                    }
                }
                CapturedEngineResolver::validate_source_closure(&graph, &report.input_hash)
                    .expect("all JSON edges and the native createRequire provider must be present");
                let encoded = capsule::encode(&graph).unwrap();
                std::fs::rename(&root, parent.path().join("original-project")).unwrap();
                put(&root, "app.mjs", "throw Error('ambient replacement');");
                put(
                    &root,
                    "node_modules/data-kit/payload.json",
                    r#"{"answer":0}"#,
                );
                let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
                assert_eq!(replayed.report(), graph.report());
                // Authenticating a graph does not grant createRequire. A
                // module-load-only policy must still deny the native bridge.
                let denied = execute_module_graph_with_policy_for_test(
                    &root,
                    replayed,
                    lane,
                    Arc::new(granted()),
                    || {},
                )
                .expect_err("node:module needs the builtin capability");
                assert!(
                    matches!(
                        denied.primary_error(),
                        OrchestratorError::Interpreter(InterpreterError::ModuleLoweringFailed {
                            specifier, error
                        }) if specifier == "node:module" && error.contains("missing capabilities [builtin]")
                    ),
                    "{denied}"
                );
                let result = execute_module_graph_with_policy_for_test(
                    &root,
                    capsule::replay(encoded.bytes(), encoded.digest()).unwrap(),
                    lane,
                    Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                        RuntimeCapability::ModuleLoad,
                        RuntimeCapability::Builtin,
                    ]))),
                    || {},
                )
                .expect("dynamic JSON imports execute from the authenticated captured graph");
                let actual = result
                    .console_output
                    .iter()
                    .map(|line| line.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                assert_eq!(
                    actual, reference,
                    "{lane:?}, commonjs first: {commonjs_first}"
                );
            }
        }
    }

    #[test]
    fn native_required_custom_extensions_match_node_after_source_changes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for package_type in [None, Some("commonjs"), Some("module")] {
                let root = tempfile::tempdir().unwrap();
                if let Some(package_type) = package_type {
                    put(
                        root.path(),
                        "package.json",
                        &format!(r#"{{"type":"{package_type}"}}"#),
                    );
                }
                put(
                    root.path(),
                    "app.cjs",
                    r#"
const direct = require('./direct.fixture');
const again = require('./direct.fixture');
const main = require('main-kit');
const exported = require('exports-kit');
const esm = require('./esm.source');
console.log(direct.answer, direct === again, main, exported, esm.answer,
    esm === require('./esm.source'));
console.log(require.resolve('./direct.fixture').endsWith('/direct.fixture'));
"#,
                );
                put(
                    root.path(),
                    "direct.fixture",
                    "console.log('direct-once'); module.exports = { answer: require('./seed.cjs') + 2 };",
                );
                put(root.path(), "seed.cjs", "module.exports = 40;");
                put(
                    root.path(),
                    "esm.source",
                    "export { answer } from './seed.mjs';",
                );
                put(root.path(), "seed.mjs", "export const answer = 45;");
                put(
                    root.path(),
                    "node_modules/main-kit/package.json",
                    r#"{"main":"entry.generated"}"#,
                );
                put(
                    root.path(),
                    "node_modules/main-kit/entry.generated",
                    "module.exports = 43;",
                );
                put(
                    root.path(),
                    "node_modules/exports-kit/package.json",
                    r#"{"exports":"./entry.bundle"}"#,
                );
                put(
                    root.path(),
                    "node_modules/exports-kit/entry.bundle",
                    "module.exports = 44;",
                );

                // The reference chooses CommonJS or synchronous ESM from the
                // required source even inside an explicitly typed package.
                let reference = node_reference_output(root.path(), "app.cjs");
                assert_eq!(reference, "direct-once\n42 true 43 44 45 true\ntrue\n");
                let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                    for path in [
                        "app.cjs",
                        "direct.fixture",
                        "seed.cjs",
                        "esm.source",
                        "seed.mjs",
                        "node_modules/main-kit/entry.generated",
                        "node_modules/exports-kit/entry.bundle",
                    ] {
                        put(
                            root.path(),
                            path,
                            "throw new Error('live custom-extension source reopened');",
                        );
                    }
                    put(root.path(), "package.json", r#"{"type":"module"}"#);
                    put(
                        root.path(),
                        "node_modules/main-kit/package.json",
                        r#"{"main":"uncaptured.cjs"}"#,
                    );
                    put(
                        root.path(),
                        "node_modules/exports-kit/package.json",
                        r#"{"exports":"./uncaptured.cjs"}"#,
                    );
                });
                assert_eq!(
                    result
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    reference.lines().collect::<Vec<_>>(),
                    "{lane:?}, package type {package_type:?}"
                );
            }
        }
    }

    #[test]
    fn native_custom_extension_capsule_replay_uses_original_sources() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "console.log(require('capsule-kit').answer);",
            );
            put(
                root.path(),
                "node_modules/capsule-kit/package.json",
                r#"{"exports":"./entry.fixture"}"#,
            );
            put(
                root.path(),
                "node_modules/capsule-kit/entry.fixture",
                "module.exports = { answer: require('./answer.source') };",
            );
            put(
                root.path(),
                "node_modules/capsule-kit/answer.source",
                "module.exports = 42;",
            );
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "42\n");
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            for path in [
                "app.cjs",
                "node_modules/capsule-kit/entry.fixture",
                "node_modules/capsule-kit/answer.source",
            ] {
                put(
                    root.path(),
                    path,
                    "throw new Error('capsule replay reopened live source');",
                );
            }
            put(
                root.path(),
                "node_modules/capsule-kit/package.json",
                r#"{"exports":"./uncaptured.cjs"}"#,
            );
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report().input_hash, pin);
            let result = execute_module_graph_with_policy_for_test(
                root.path(),
                replayed,
                lane,
                Arc::new(granted()),
                || {},
            )
            .expect("replayed custom-extension sources execute through the actual engine");
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                reference.lines().collect::<Vec<_>>(),
                "{lane:?}"
            );
        }
    }

    #[test]
    fn native_required_custom_extensions_preserve_module_policy_denials() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for source in ["module.exports = 42;", "export const answer = 42;"] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "app.cjs",
                    "console.log(require('./value.fixture'));",
                );
                put(root.path(), "value.fixture", source);
                let failure = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    "app.cjs",
                    lane,
                    Arc::new(granted().deny_specifier("./value.fixture")),
                    || {},
                )
                .expect_err("a captured custom-extension file cannot bypass its runtime policy");
                let detail = failure.to_string();
                assert!(
                    detail.contains("closed-world module resolution refused"),
                    "{lane:?}: {detail}"
                );
                assert!(detail.contains("./value.fixture"), "{lane:?}: {detail}");
                assert!(detail.contains("policy"), "{lane:?}: {detail}");
            }
        }
    }

    #[test]
    fn custom_extension_capture_does_not_authorize_imports_or_special_formats() {
        for (entrypoint, source, target) in [
            ("app.mjs", "import './value.fixture';", "value.fixture"),
            (
                "app.mjs",
                "export * from './value.fixture';",
                "value.fixture",
            ),
            ("app.cjs", "import('./value.fixture');", "value.fixture"),
            (
                "app.cjs",
                "require('./value.fixture'); import('./value.fixture');",
                "value.fixture",
            ),
            ("app.cjs", "require('./value.node');", "value.node"),
            ("app.cjs", "require('./value.wasm');", "value.wasm"),
            ("app.cjs", "require('./value.tsx');", "value.tsx"),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), entrypoint, source);
            put(root.path(), target, "module.exports = 42;");
            let graph = capture(root.path(), entrypoint, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            assert!(
                CapturedEngineResolver::new(graph, &pin).is_err(),
                "{source}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "entry.fixture", "module.exports = 42;");
        let graph = capture(root.path(), "entry.fixture", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(CapturedEngineResolver::new(graph, &pin).is_err());

        let root = tempfile::tempdir().unwrap();
        put(root.path(), "app.cjs", "require('./view.jsx');");
        put(root.path(), "view.jsx", "module.exports = <div />;");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert!(CapturedEngineResolver::new(graph, &pin).is_err());
    }

    #[test]
    fn native_frozen_typescript_angle_assertions_match_node_package_execution() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, load) in [
                (
                    "app.cts",
                    "const seed=(<Loader>require)(<string>'assertion-kit');",
                ),
                ("app.mts", "import {seed} from 'assertion-kit';"),
            ] {
                let root = tempfile::tempdir().unwrap();
                let source = format!(
                    r#"
{load}
const numbers=<Array<number>>[seed, 2];
const raw: unknown={{ value: numbers[0] + numbers[1] }};
const identity=<T>(value: T): T => value;
console.log((<{{value:number}}>raw).value, typeof (<number><unknown>'7'),
    (<(value:number)=>number>((value)=>value+1))(identity(seed)));
"#
                );
                put(root.path(), entrypoint, &source);
                put(
                    root.path(),
                    "node_modules/assertion-kit/package.json",
                    r#"{"exports":{"import":"./value.mjs","require":"./value.cjs"}}"#,
                );
                put(
                    root.path(),
                    "node_modules/assertion-kit/value.cjs",
                    "module.exports=40;",
                );
                put(
                    root.path(),
                    "node_modules/assertion-kit/value.mjs",
                    "export const seed=40;",
                );
                // Node >= 22.7 supports `--experimental-transform-types` for prefix
                // assertions; older Node releases reject that flag, in which case
                // Bun executes the identical untouched `.cts`/`.mts` source tree.
                let mut reference = std::process::Command::new("node")
                    .args(["--no-warnings", "--experimental-transform-types"])
                    .arg(root.path().join(entrypoint))
                    .current_dir(root.path())
                    .env_remove("NODE_OPTIONS")
                    .env_remove("NODE_PATH")
                    .env_remove("FORCE_COLOR")
                    .env("NO_COLOR", "1")
                    .output()
                    .unwrap();
                if !reference.status.success()
                    && String::from_utf8_lossy(&reference.stderr)
                        .contains("bad option: --experimental-transform-types")
                {
                    reference = std::process::Command::new("bun")
                        .arg(root.path().join(entrypoint))
                        .current_dir(root.path())
                        .env_remove("NODE_OPTIONS")
                        .env_remove("NODE_PATH")
                        .env_remove("FORCE_COLOR")
                        .env("NO_COLOR", "1")
                        .output()
                        .expect(
                            "Bun fallback required when Node lacks --experimental-transform-types",
                        );
                }
                assert!(reference.status.success(), "{reference:?}");
                assert!(reference.stderr.is_empty(), "{reference:?}");
                let expected = String::from_utf8(reference.stdout).unwrap();
                assert_eq!(expected, "42 string 41\n");
                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    for path in [
                        entrypoint,
                        "node_modules/assertion-kit/value.cjs",
                        "node_modules/assertion-kit/value.mjs",
                    ] {
                        put(
                            root.path(),
                            path,
                            "throw new Error('uncaptured source was reopened');",
                        );
                    }
                    put(
                        root.path(),
                        "node_modules/assertion-kit/package.json",
                        r#"{"exports":"./uncaptured.js"}"#,
                    );
                });
                assert_eq!(
                    result
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    expected.lines().collect::<Vec<_>>(),
                    "{entrypoint}: {lane:?}"
                );
            }
        }
    }

    #[test]
    fn native_typescript_angle_assertions_do_not_bypass_module_policy() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cts",
                "console.log(<number>(<Loader>require)('./seed.cjs'));",
            );
            put(root.path(), "seed.cjs", "module.exports=42;");
            let error = execute_captured_graph_with_policy_for_test(
                root.path(),
                "app.cts",
                lane,
                Arc::new(granted().deny_specifier("./seed.cjs")),
                || {},
            )
            .expect_err("type erasure cannot authorize a module load");
            let detail = error.to_string();
            assert!(
                detail.contains("closed-world module resolution refused"),
                "{lane:?}: {detail}"
            );
            assert!(detail.contains("./seed.cjs"), "{lane:?}: {detail}");
            assert!(detail.contains("policy"), "{lane:?}: {detail}");
        }
    }

    #[test]
    fn native_frozen_typescript_enums_keep_package_exports_and_captured_source() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, load) in [
                ("app.cjs", "const { Count, Label } = require('enum-kit');"),
                ("app.mjs", "import { Count, Label } from 'enum-kit';"),
            ] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    entrypoint,
                    &format!(
                        r#"
{load}
console.log(Count.Start, Count.Next, Count.Combined, Count[40], Count[41]);
console.log(Label.Ready, Label.Done, Label[Label.Ready]);
Count.Next = 99;
console.log(Count.Next);
"#
                    ),
                );
                put(
                    root.path(),
                    "node_modules/enum-kit/package.json",
                    r#"{
    "exports": { "import": "./index.mts", "require": "./index.cts" }
}"#,
                );
                put(
                    root.path(),
                    "node_modules/enum-kit/index.cts",
                    r#"
enum Count { Start = require('./seed.cjs'), Next = Start + 1, Combined = Start | Next }
enum Label { Ready = 'ready', Done = 'done' }
module.exports = { Count, Label };
"#,
                );
                put(
                    root.path(),
                    "node_modules/enum-kit/index.mts",
                    r#"
import { seed } from './seed.mjs';
export enum Count { Start = seed, Next = Start + 1, Combined = Start | Next }
export enum Label { Ready = 'ready', Done = 'done' }
"#,
                );
                put(
                    root.path(),
                    "node_modules/enum-kit/seed.cjs",
                    "module.exports = 40;",
                );
                put(
                    root.path(),
                    "node_modules/enum-kit/seed.mjs",
                    "export const seed = 40;",
                );

                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    for path in [
                        entrypoint,
                        "node_modules/enum-kit/index.cts",
                        "node_modules/enum-kit/index.mts",
                        "node_modules/enum-kit/seed.cjs",
                        "node_modules/enum-kit/seed.mjs",
                    ] {
                        put(
                            root.path(),
                            path,
                            "throw new Error('uncaptured source was reopened');",
                        );
                    }
                    put(
                        root.path(),
                        "node_modules/enum-kit/package.json",
                        r#"{
                        "exports": "./uncaptured.cjs"
                    }"#,
                    );
                });
                assert_eq!(
                    result
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    ["40 41 41 Start Combined", "ready done undefined", "99"],
                    "{lane:?}: {entrypoint}"
                );
            }
        }
    }

    #[test]
    fn native_typescript_enum_initializers_do_not_bypass_module_policy() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cts",
                "enum Count { Start = require('./seed.cjs') }\nconsole.log(Count.Start);\n",
            );
            put(root.path(), "seed.cjs", "module.exports = 40;");
            let error = execute_captured_graph_with_policy_for_test(
                root.path(),
                "app.cts",
                lane,
                Arc::new(granted().deny_specifier("./seed.cjs")),
                || {},
            )
            .expect_err("normalizing an enum cannot authorize its initializer's module load");
            let message = error.to_string();
            assert!(
                message.contains("closed-world module resolution refused"),
                "{lane:?}: {message}"
            );
            assert!(message.contains("./seed.cjs"), "{lane:?}: {message}");
            assert!(message.contains("policy"), "{lane:?}: {message}");
        }
    }

    #[test]
    fn captured_conditional_requests_authorize_only_captured_choices_and_styles() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            "module.exports = function(flag) { \
             return require(flag ? './first.cjs' : './second.cjs'); };",
        );
        for name in ["first", "second", "uncaptured"] {
            put(root.path(), &format!("{name}.cjs"), "module.exports = 42;");
        }
        let resolver = resolver_entry(root.path(), "app.cjs");
        let policy = granted();
        let entry = resolver
            .resolve(&resolver.entry_request(), &context(), &policy)
            .unwrap();
        assert_eq!(entry.module.record.dependencies.len(), 2);
        let request = |specifier: &str, style| {
            ModuleRequest::new(specifier, style)
                .with_referrer(entry.module.record.id.clone())
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        for specifier in ["./first.cjs", "./second.cjs"] {
            resolver
                .resolve(
                    &request(specifier, ImportStyle::Require),
                    &context(),
                    &policy,
                )
                .unwrap();
            assert_eq!(
                resolver
                    .resolve(
                        &request(specifier, ImportStyle::Import),
                        &context(),
                        &policy
                    )
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert_eq!(
            resolver
                .resolve(
                    &request("./uncaptured.cjs", ImportStyle::Require),
                    &context(),
                    &policy,
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::UnsupportedSpecifier
        );
    }

    #[test]
    fn captured_conditional_branch_policy_is_checked_when_the_branch_loads() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for denied in [false, true] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "app.cjs",
                    &format!(
                        "function choose(flag) {{ \
                         try {{ return require(flag ? './denied.cjs' : './allowed.cjs'); }} \
                         catch (error) {{ return 'policy refusal became catchable'; }} \
                         }} console.log(choose({denied}));"
                    ),
                );
                put(root.path(), "allowed.cjs", "module.exports = 'allowed';");
                put(root.path(), "denied.cjs", "module.exports = 'forbidden';");
                let policy = granted().deny_specifier("./denied.cjs");
                let result = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    "app.cjs",
                    lane,
                    Arc::new(policy),
                    || {},
                );
                if denied {
                    let error = result.expect_err("captured choices do not grant module authority");
                    let message = error.to_string();
                    assert!(
                        message.contains("closed-world module resolution refused"),
                        "{lane:?}: {message}"
                    );
                    assert!(message.contains("./denied.cjs"), "{lane:?}: {message}");
                    assert!(message.contains("policy"), "{lane:?}: {message}");
                } else {
                    let result =
                        result.expect("an unselected denied alternative does not block execution");
                    assert_eq!(
                        result
                            .console_output
                            .iter()
                            .map(|entry| entry.message.as_str())
                            .collect::<Vec<_>>(),
                        ["allowed"],
                        "{lane:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn captured_branch_selected_package_loads_match_node_after_source_retirement() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", "require('platform-kit');");
            put(
                root.path(),
                "node_modules/platform-kit/package.json",
                r#"{"main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/platform-kit/index.cjs",
                r#"
function common(mode) {
    let request;
    if (mode) { request = './fast.cjs'; } else { request = './portable.cjs'; }
    return require(request);
}
function moduleFor(mode) {
    let entry;
    if (mode) entry = './fast.mjs'; else entry = './portable.mjs';
    return import(entry);
}
console.log(common(true).name, common(false).name, common(true) === common(true));
moduleFor(false).then(function(portable) {
    console.log(portable.default);
    return moduleFor(true);
}).then(function(fast) { console.log(fast.default); });
"#,
            );
            for name in ["fast", "portable"] {
                put(
                    root.path(),
                    &format!("node_modules/platform-kit/{name}.cjs"),
                    &format!("module.exports={{name:'{name}'}};"),
                );
                put(
                    root.path(),
                    &format!("node_modules/platform-kit/{name}.mjs"),
                    &format!("export default '{name}-esm';"),
                );
            }
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "fast portable true\nportable-esm\nfast-esm\n");
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved);
            assert_eq!(graph.report().modules.len(), 6);
            let encoded = capsule::encode(&graph).unwrap();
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
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report(), graph.report());
            let result = execute_module_graph_with_policy_for_test(
                root.path(),
                replayed,
                lane,
                Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Timer,
                ]))),
                || {},
            )
            .expect("captured package executes after retirement");
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|line| line.message.as_str())
                    .collect::<Vec<_>>(),
                reference.lines().collect::<Vec<_>>(),
                "{lane:?}"
            );
        }
    }

    #[test]
    fn captured_module_dispatch_tables_match_node_for_npm_loads_and_metadata() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "const choose = require('dispatch-kit'); console.log(choose(true)); console.log(choose(false));",
            );
            put(
                root.path(),
                "node_modules/dispatch-kit/package.json",
                r#"{"main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/dispatch-kit/index.cjs",
                r#"
const targets = {production:'./production.cjs',development:'./development.cjs'};
const assets = {first:'./assets/first.cjs',second:'./assets/second.cjs'};
module.exports = function(enabled) {
    const key = enabled ? 'production' : 'development';
    const target = targets[key];
    const selected = require(target);
    const repeated = require(targets[enabled ? 'production' : 'development']);
    const asset = require.resolve(assets[enabled ? 'first' : 'second']);
    return selected.name + ':' + (selected === repeated) + ':' +
        asset.endsWith(enabled ? 'assets/first.cjs' : 'assets/second.cjs');
};
"#,
            );
            for name in ["production", "development"] {
                put(
                    root.path(),
                    &format!("node_modules/dispatch-kit/{name}.cjs"),
                    &format!("module.exports = {{ name: '{name}' }};"),
                );
            }
            for name in ["first", "second"] {
                put(
                    root.path(),
                    &format!("node_modules/dispatch-kit/assets/{name}.cjs"),
                    "throw new Error('table metadata lookup must not execute an asset');",
                );
            }
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "production:true:true\ndevelopment:true:true\n");
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                for path in [
                    "app.cjs",
                    "node_modules/dispatch-kit/index.cjs",
                    "node_modules/dispatch-kit/production.cjs",
                    "node_modules/dispatch-kit/development.cjs",
                    "node_modules/dispatch-kit/assets/first.cjs",
                    "node_modules/dispatch-kit/assets/second.cjs",
                ] {
                    put(
                        root.path(),
                        path,
                        "throw new Error('live dispatch source reopened');",
                    );
                }
                put(
                    root.path(),
                    "node_modules/dispatch-kit/package.json",
                    r#"{"main":"uncaptured.cjs"}"#,
                );
            });
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                reference.lines().collect::<Vec<_>>(),
                "{lane:?}",
            );
        }
    }

    #[test]
    fn captured_module_dispatch_tables_match_node_for_created_require_and_import() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "nested/app.mjs",
                r#"
import { createRequire } from 'node:module';
const local = createRequire(import.meta.url);
const targets = {one:'./first',two:'./second'};
const suffixes = {cjs:'.cjs',esm:'.mjs'};
const optional = {name:'./optional.cjs'};
function chooseCommonJs(enabled) {
    const target = targets[enabled ? 'one' : 'two'];
    return local(target + suffixes.cjs);
}
function chooseEsm(enabled) {
    return import(targets[enabled ? 'one' : 'two'] + suffixes.esm);
}
console.log(chooseCommonJs(true), chooseCommonJs(false));
try { local(optional.name); }
catch (error) { console.log(error.code); }
chooseEsm(true).then(function(first) {
    return chooseEsm(true).then(function(repeated) {
        console.log(first.default, first === repeated);
        return chooseEsm(false);
    });
}).then(function(second) { console.log(second.default); });
"#,
            );
            for (name, value) in [("first", 41), ("second", 42)] {
                put(
                    root.path(),
                    &format!("nested/{name}.cjs"),
                    &format!("module.exports={value};"),
                );
                put(
                    root.path(),
                    &format!("nested/{name}.mjs"),
                    &format!("export default '{name}';"),
                );
                put(
                    root.path(),
                    &format!("{name}.cjs"),
                    "throw Error('wrong createRequire origin');",
                );
            }
            let reference = node_reference_output(root.path(), "nested/app.mjs");
            assert_eq!(reference, "41 42\nMODULE_NOT_FOUND\nfirst true\nsecond\n");
            let graph = capture(root.path(), "nested/app.mjs", GraphOptions::default()).unwrap();
            let encoded = capsule::encode(&graph).unwrap();
            let replayed = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            assert_eq!(replayed.report(), graph.report());
            let policy = Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
                RuntimeCapability::Timer,
            ])));
            let result = execute_module_graph_with_policy_for_test(
                root.path(),
                replayed,
                lane,
                policy,
                || {
                    for path in [
                        "nested/app.mjs",
                        "nested/first.cjs",
                        "nested/second.cjs",
                        "nested/first.mjs",
                        "nested/second.mjs",
                    ] {
                        put(
                            root.path(),
                            path,
                            "throw Error('live dispatch source reopened');",
                        );
                    }
                    put(
                        root.path(),
                        "nested/optional.cjs",
                        "module.exports='newly installed';",
                    );
                },
            )
            .expect("both native lanes execute only replayed dispatch routes and bytes");
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                reference.lines().collect::<Vec<_>>(),
                "{lane:?}",
            );
        }
    }

    #[test]
    fn captured_module_dispatch_tables_preserve_branch_policy_checks() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for denied in [false, true] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "app.cjs",
                    &format!(
                        "const targets={{allowed:'./allowed.cjs',denied:'./denied.cjs'}}; \
                         function choose(flag) {{ \
                         try {{ return require(targets[flag?'denied':'allowed']); }} \
                         catch(error) {{ return 'policy refusal became catchable'; }} \
                         }} console.log(choose({denied}));"
                    ),
                );
                put(root.path(), "allowed.cjs", "module.exports='allowed';");
                put(root.path(), "denied.cjs", "module.exports='forbidden';");
                let result = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    "app.cjs",
                    lane,
                    Arc::new(granted().deny_specifier("./denied.cjs")),
                    || {},
                );
                if denied {
                    let message = result
                        .expect_err("captured table choices grant no policy authority")
                        .to_string();
                    assert!(
                        message.contains("closed-world module resolution refused"),
                        "{lane:?}: {message}"
                    );
                    assert!(message.contains("./denied.cjs"), "{lane:?}: {message}");
                    assert!(message.contains("policy"), "{lane:?}: {message}");
                } else {
                    let result = result.expect("an unselected denied table choice is not executed");
                    assert_eq!(
                        result
                            .console_output
                            .iter()
                            .map(|entry| entry.message.as_str())
                            .collect::<Vec<_>>(),
                        ["allowed"],
                        "{lane:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn captured_conditional_npm_loads_match_node_without_reopening_sources() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "const choose = require('conditional-kit'); \
                 console.log(choose(true)); console.log(choose(false));",
            );
            put(
                root.path(),
                "node_modules/conditional-kit/package.json",
                r#"{"main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/conditional-kit/index.cjs",
                r#"
module.exports = function(enabled) {
    const selected = require(enabled ? './production.cjs' : './development.cjs');
    const repeated = require(`./${enabled ? 'production' : 'development'}.cjs`);
    const asset = require.resolve('./assets/' + (enabled ? 'first' : 'second') + '.cjs');
    return selected.name + ':' + (selected === repeated) + ':' +
        asset.endsWith(enabled ? 'assets/first.cjs' : 'assets/second.cjs');
};
"#,
            );
            for name in ["production", "development"] {
                put(
                    root.path(),
                    &format!("node_modules/conditional-kit/{name}.cjs"),
                    &format!("module.exports = {{ name: '{name}' }};"),
                );
            }
            for name in ["first", "second"] {
                put(
                    root.path(),
                    &format!("node_modules/conditional-kit/assets/{name}.cjs"),
                    "throw new Error('require.resolve must not evaluate either asset');",
                );
            }
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "production:true:true\ndevelopment:true:true\n");
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                for path in [
                    "app.cjs",
                    "node_modules/conditional-kit/index.cjs",
                    "node_modules/conditional-kit/production.cjs",
                    "node_modules/conditional-kit/development.cjs",
                ] {
                    put(
                        root.path(),
                        path,
                        "throw new Error('live source reopened');",
                    );
                }
                put(
                    root.path(),
                    "node_modules/conditional-kit/package.json",
                    r#"{"main":"uncaptured.cjs"}"#,
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_conditional_created_require_and_import_match_node() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "nested/app.mjs",
                r#"
import { createRequire } from 'node:module';
const local = createRequire(import.meta.url);
function chooseCommonJs(enabled) {
    return local(enabled ? './first.cjs' : './second.cjs');
}
function chooseEsm(enabled) {
    return import(`./${enabled ? 'first' : 'second'}.mjs`);
}
console.log(chooseCommonJs(true), chooseCommonJs(false));
chooseEsm(true).then(function(first) {
    console.log(first.default);
    return chooseEsm(false);
}).then(function(second) {
    console.log(second.default);
});
"#,
            );
            for (name, value) in [("first", 41), ("second", 42)] {
                put(
                    root.path(),
                    &format!("nested/{name}.cjs"),
                    &format!("module.exports = {value};"),
                );
                put(
                    root.path(),
                    &format!("nested/{name}.mjs"),
                    &format!("export default '{name}';"),
                );
                // The createRequire origin must remain the captured nested
                // module, not the root where other modules could exist.
                put(
                    root.path(),
                    &format!("{name}.cjs"),
                    "throw new Error('wrong createRequire origin');",
                );
            }
            let reference = node_reference_output(root.path(), "nested/app.mjs");
            assert_eq!(reference, "41 42\nfirst\nsecond\n");
            let result =
                execute_captured_graph_for_test(root.path(), "nested/app.mjs", lane, || {
                    for path in [
                        "nested/app.mjs",
                        "nested/first.cjs",
                        "nested/second.cjs",
                        "nested/first.mjs",
                        "nested/second.mjs",
                    ] {
                        put(
                            root.path(),
                            path,
                            "throw new Error('live conditional source reopened');",
                        );
                    }
                });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_conditional_optional_dependency_stays_missing_after_installation() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const { createRequire } = require('node:module');
const local = createRequire(__filename);
const load = local;
const present = './present.cjs';
const optional = './optional.cjs';
function choose(installed) {
    try { return load(installed ? present : optional); }
    catch (error) { return error.code; }
}
console.log(choose(true), choose(false));
"#,
            );
            put(root.path(), "present.cjs", "module.exports = 42;");
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "42 MODULE_NOT_FOUND\n");
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                put(
                    root.path(),
                    "optional.cjs",
                    "module.exports = 'uncaptured installation';",
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_package_errors_match_node_after_package_maps_change() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
try { require('pkg/private'); } catch (error) { console.log('require-export', error.name, error.code, error instanceof TypeError); }
try { require.resolve('pkg/private'); } catch (error) { console.log('resolve-export', error.name, error.code, error instanceof TypeError); }
try { require('#optional'); } catch (error) { console.log('require-import', error.name, error.code, error instanceof TypeError); }
try { require.resolve('#optional'); } catch (error) { console.log('resolve-import', error.name, error.code, error instanceof TypeError); }
import('pkg/private').catch(error => console.log('dynamic-export', error.name, error.code, error instanceof TypeError));
import('#optional').catch(error => console.log('dynamic-import', error.name, error.code, error instanceof TypeError));
console.log(require('./fallback.cjs'));
"#,
            );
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
                "throw new Error('must not execute newly exported source');",
            );
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(
                reference,
                concat!(
                    "require-export Error ERR_PACKAGE_PATH_NOT_EXPORTED false\n",
                    "resolve-export Error ERR_PACKAGE_PATH_NOT_EXPORTED false\n",
                    "require-import TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED true\n",
                    "resolve-import TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED true\n",
                    "42\n",
                    "dynamic-export Error ERR_PACKAGE_PATH_NOT_EXPORTED false\n",
                    "dynamic-import TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED true\n",
                )
            );
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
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
            });
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                reference.lines().collect::<Vec<_>>(),
                "{lane:?}"
            );
        }
    }

    #[test]
    fn captured_constant_request_bindings_match_node_after_live_source_changes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const name = 'mode-kit';
const load = require;
const choose = load(name);
const path = name + '/production.cjs';
console.log(choose(true), choose(false));
console.log(require.resolve(path).endsWith('/node_modules/mode-kit/production.cjs'));
"#,
            );
            put(
                root.path(),
                "node_modules/mode-kit/package.json",
                r#"{"name":"mode-kit","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/mode-kit/index.cjs",
                r#"
const prefix = './';
const production = prefix + 'production.cjs';
const development = prefix + 'development.cjs';
module.exports = function(flag) {
    return require(flag ? production : development);
};
"#,
            );
            put(
                root.path(),
                "node_modules/mode-kit/production.cjs",
                "module.exports = 42;",
            );
            put(
                root.path(),
                "node_modules/mode-kit/development.cjs",
                "module.exports = 7;",
            );
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(reference, "42 7\ntrue\n");
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                for path in [
                    "app.cjs",
                    "node_modules/mode-kit/index.cjs",
                    "node_modules/mode-kit/production.cjs",
                    "node_modules/mode-kit/development.cjs",
                ] {
                    put(
                        root.path(),
                        path,
                        "throw new Error('live source must not execute');",
                    );
                }
                put(
                    root.path(),
                    "node_modules/mode-kit/package.json",
                    r#"{"main":"missing.cjs"}"#,
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn private_dependency_routers_execute_captured_packages_and_reject_uncaptured_routes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import adapters from 'router-kit';
console.log(adapters[0], adapters[1], adapters[2]);
async function importAdapter(request) { return import(request); }
console.log((await importAdapter('./adapter.mjs')).default);
"#,
            );
            put(
                root.path(),
                "node_modules/router-kit/package.json",
                r#"{"main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/router-kit/index.cjs",
                r#"
'use strict';
function loadAdapter(specifier) { return require(specifier); }
function locateAdapter(assetName) { return require.resolve(assetName); }
const one=loadAdapter('./one.cjs'), two=loadAdapter('./two.cjs');
let optional;
try { optional=loadAdapter('optional-router-addon'); }
catch(error) { optional=error.code; }
console.log(locateAdapter('./template.txt').endsWith('/template.txt'));
module.exports=[one,two,optional];
"#,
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
                "node_modules/router-kit/template.txt",
                "not executable",
            );
            put(root.path(), "adapter.mjs", "export default 42;");
            let reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(reference, "true\n17 25 MODULE_NOT_FOUND\n42\n");
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                for path in [
                    "app.mjs",
                    "node_modules/router-kit/index.cjs",
                    "node_modules/router-kit/one.cjs",
                    "node_modules/router-kit/two.cjs",
                    "adapter.mjs",
                ] {
                    put(
                        root.path(),
                        path,
                        "throw new Error('live replacement must not execute');",
                    );
                }
                put(
                    root.path(),
                    "node_modules/optional-router-addon/index.js",
                    "module.exports=999;",
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }

        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "app.cjs",
            r#"
'use strict';
function load(name) { return require(name); }
function locate(asset) { return require.resolve(asset); }
load('./dep.cjs'); locate('./asset.cjs');
"#,
        );
        put(root.path(), "dep.cjs", "module.exports=42;");
        put(
            root.path(),
            "asset.cjs",
            "throw new Error('metadata-only source');",
        );
        let resolver = resolver_entry(root.path(), "app.cjs");
        let request = |name: &str, style| {
            ModuleRequest::new(name, style)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat)
        };
        assert!(
            resolver
                .resolve(
                    &request("./dep.cjs", ImportStyle::Require),
                    &context(),
                    &granted(),
                )
                .is_ok()
        );
        assert_eq!(
            resolver
                .resolve(
                    &request("./dep.cjs", ImportStyle::Require),
                    &context(),
                    &granted().deny_specifier("./dep.cjs"),
                )
                .unwrap_err()
                .code,
            ResolutionErrorCode::PolicyDenied
        );
        for route in [
            request("./uncaptured.cjs", ImportStyle::Require),
            request("./asset.cjs", ImportStyle::Require),
            request("./dep.cjs", ImportStyle::Import),
        ] {
            assert_eq!(
                resolver
                    .resolve(&route, &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier
            );
        }
        assert!(
            resolver
                .resolve_metadata(
                    &request("./asset.cjs", ImportStyle::Require),
                    &context(),
                    &granted(),
                )
                .is_ok()
        );
    }

    #[test]
    fn captured_commonjs_main_guards_keep_entry_identity_across_packages() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const load = require;
console.log(require.main === module, load.main === module);
const kit = require('main-kit');
console.log(kit.main, kit.alias, kit.nonmain);
"#,
            );
            put(
                root.path(),
                "node_modules/main-kit/package.json",
                r#"{"name":"main-kit","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/main-kit/index.cjs",
                r#"
const load = require;
if (require.main === module) { console.log('entry only'); }
else { console.log('loaded as dependency'); }
exports.main = require.main === module;
exports.alias = load.main === module;
exports.nonmain = module !== require.main;
"#,
            );
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(
                reference,
                "true true\nloaded as dependency\nfalse false true\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                for path in ["app.cjs", "node_modules/main-kit/index.cjs"] {
                    put(
                        root.path(),
                        path,
                        "throw new Error('uncaptured code must not execute');",
                    );
                }
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_crypto_zlib_packages_match_node_without_live_source_access() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        // These are ordinary module values crossing a package boundary, not
        // source-pattern hostcalls. A captured package must be able to extract
        // methods while preserving the native module's realm-wide identity.
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, imports) in [
                (
                    "app.cjs",
                    "const load = require; const next = load; \
                     const crypto = next('crypto'); const zlib = next('node:zlib'); \
                     const pbkdf2Sync = crypto.pbkdf2Sync; const kit = next('archive-kit');",
                ),
                (
                    "app.mjs",
                    "import crypto, { pbkdf2Sync } from 'crypto'; \
                     import zlib from 'node:zlib'; import kit from 'archive-kit';",
                ),
            ] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "node_modules/archive-kit/package.json",
                    r#"{"name":"archive-kit","version":"1.0.0","main":"index.cjs"}"#,
                );
                put(
                    root.path(),
                    "node_modules/archive-kit/index.cjs",
                    r#"
const crypto = require('node:crypto');
const zlib = require('zlib');
const derive = crypto.pbkdf2Sync;
const compare = crypto.timingSafeEqual;
const compress = zlib.gzipSync;
const decompress = zlib.gunzipSync;
module.exports = {
    crypto: crypto,
    zlib: zlib,
    digest: function(value) { return derive(value, 'salt', 1000, 16, 'sha256').toString('hex'); },
    authenticate: function(value) {
        const key = derive(value, 'auth', 1000, 16, 'sha256');
        return key.toString('hex') + ':' + compare(key, Buffer.from(key));
    },
    pack: function(value) { return compress(value); },
    unpack: function(value) { return decompress(value).toString('utf8'); }
};
"#,
                );
                let source = format!(
                    r#"{imports}
const savedPbkdf2Sync = pbkdf2Sync;
console.log(crypto === kit.crypto, zlib === kit.zlib, pbkdf2Sync === kit.crypto.pbkdf2Sync);
console.log(kit.digest('abc'));
console.log(kit.authenticate('payload'));
console.log(kit.unpack(kit.pack('frozen npm archive')));
// An independently produced gzip member prevents a paired implementation
// error in compression and decompression from making the roundtrip pass.
console.log(kit.unpack(Buffer.from('1f8b08000000000000034b4c4a0600c241243503000000', 'hex')));
crypto.pbkdf2Sync = function() {{ return 'shared mutation'; }};
console.log(kit.crypto.pbkdf2Sync(), savedPbkdf2Sync('abc', 'salt', 1000, 16, 'sha256').toString('hex'));
import('node:zlib').then(function(again) {{
    console.log(again.default === zlib, again.gunzipSync === kit.zlib.gunzipSync);
}});
"#
                );
                put(root.path(), entrypoint, &source);
                let reference = node_reference_output(root.path(), entrypoint);
                assert!(reference.starts_with("true true true\n"));
                assert!(reference.contains("\nfrozen npm archive\nabc\n"));
                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    put(
                        root.path(),
                        entrypoint,
                        "throw new Error('live entry must not execute');",
                    );
                    put(
                        root.path(),
                        "node_modules/archive-kit/index.cjs",
                        "throw new Error('live npm package must not execute');",
                    );
                    put(
                        root.path(),
                        "node_modules/archive-kit/package.json",
                        r#"{"main":"missing.cjs"}"#,
                    );
                });
                let actual = result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(
                    actual,
                    reference.lines().collect::<Vec<_>>(),
                    "{entrypoint} through {lane:?}"
                );
            }
        }
    }

    #[test]
    fn captured_http_packages_share_native_objects_after_live_source_changes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, imports) in [
                (
                    "app.cjs",
                    "const http = require('http'); const https = require('node:https'); \
                     const request = http.request; const secureRequest = https.request; \
                     const kit = require('http-kit');",
                ),
                (
                    "app.mjs",
                    "import http, { request } from '#transport'; \
                     import https, { request as secureRequest } from 'node:https'; \
                     import kit from 'http-kit';",
                ),
            ] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "package.json",
                    r##"{"imports":{"#transport":"http"}}"##,
                );
                put(
                    root.path(),
                    "node_modules/http-kit/package.json",
                    r#"{"name":"http-kit","main":"index.cjs"}"#,
                );
                put(
                    root.path(),
                    "node_modules/http-kit/index.cjs",
                    r#"
const http = require('node:http');
const https = require('https');
module.exports = {
    http: http,
    https: https,
    originalRequest: http.request,
    callHttp: function() { return http.request(); },
    callSecure: function() { return https.get(); }
};
"#,
                );
                put(
                    root.path(),
                    entrypoint,
                    &format!(
                        r#"{imports}
console.log(http === kit.http, https === kit.https, http !== https, request === kit.originalRequest);
const plain = new http.Agent();
const secure = new https.Agent();
console.log(plain instanceof http.Agent, secure instanceof https.Agent, secure instanceof http.Agent,
    plain.protocol, plain.defaultPort, secure.protocol, secure.defaultPort);
console.log(request.name, request.length, secureRequest.name, secureRequest.length,
    http.STATUS_CODES[200], http.METHODS.includes('POST'));
http.request = function() {{ return 'changed'; }};
https.get = function() {{ return 'secure-changed'; }};
console.log(kit.callHttp(), kit.callSecure(), request === kit.originalRequest);
import('node:https').then(function(again) {{ console.log(again.default === https); }});
"#
                    ),
                );
                let reference = node_reference_output(root.path(), entrypoint);
                assert_eq!(
                    reference,
                    "true true true true\ntrue true true http: 80 https: 443\nrequest 3 request 0 OK true\nchanged secure-changed true\ntrue\n"
                );
                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    put(
                        root.path(),
                        entrypoint,
                        "throw new Error('live HTTP entry was reopened');",
                    );
                    put(
                        root.path(),
                        "node_modules/http-kit/index.cjs",
                        "throw new Error('live HTTP package was reopened');",
                    );
                    put(
                        root.path(),
                        "node_modules/http-kit/package.json",
                        r#"{"main":"missing.cjs"}"#,
                    );
                    put(
                        root.path(),
                        "package.json",
                        r##"{"imports":{"#transport":"worker_threads"}}"##,
                    );
                });
                let actual = result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(
                    actual,
                    reference.lines().collect::<Vec<_>>(),
                    "{entrypoint} through {lane:?}"
                );
                assert!(result.host_effect_transcript.is_empty());
            }
        }
    }

    #[test]
    fn captured_http_modules_do_not_grant_network_authority() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (name, tag) in [
                ("http", "builtin:HttpRequest"),
                ("https", "builtin:HttpsRequest"),
            ] {
                for (entrypoint, source) in [
                    (
                        "app.cjs",
                        format!(
                            "const request = require('{name}').request; request('{name}://127.0.0.1:9/');"
                        ),
                    ),
                    (
                        "app.mjs",
                        format!(
                            "import {{ request }} from 'node:{name}'; request('{name}://127.0.0.1:9/');"
                        ),
                    ),
                ] {
                    let root = tempfile::tempdir().unwrap();
                    put(root.path(), entrypoint, &source);
                    let result = execute_captured_graph_with_policy_for_test(
                        root.path(),
                        entrypoint,
                        lane,
                        Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                            RuntimeCapability::ModuleLoad,
                            RuntimeCapability::Builtin,
                        ]))),
                        || {},
                    );
                    let error =
                        result.expect_err("native module loading cannot grant network_egress");
                    let detail = error.to_string();
                    assert!(
                        detail.contains("capability denied") && detail.contains(tag),
                        "{entrypoint} through {lane:?} must retain the exact network operation denial: {detail}"
                    );
                }
            }
        }
    }

    #[test]
    fn captured_crypto_module_does_not_grant_entropy_authority() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, source) in [
                (
                    "app.cjs",
                    "const crypto = require('crypto'); const random = crypto.randomBytes; \
                     random(8); console.log('ENTROPY_MUST_NOT_BE_GRANTED');",
                ),
                (
                    "app.mjs",
                    "import { randomBytes } from 'node:crypto'; \
                     randomBytes(8); console.log('ENTROPY_MUST_NOT_BE_GRANTED');",
                ),
            ] {
                let root = tempfile::tempdir().unwrap();
                put(root.path(), entrypoint, source);
                let result = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    entrypoint,
                    lane,
                    Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
                        RuntimeCapability::ModuleLoad,
                        RuntimeCapability::Builtin,
                    ]))),
                    || {},
                );
                let error = result.expect_err("importing crypto must not grant random_read");
                let detail = error.to_string();
                assert!(
                    detail.contains("random_read"),
                    "{entrypoint} through {lane:?} must retain a typed entropy denial: {detail}"
                );
            }
        }
    }

    #[test]
    fn captured_file_url_origin_keeps_encoded_query_identity_and_runtime_policy() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for deny_dependency in [false, true] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "app.mjs",
                    "import value from './nested%20space/app.mjs?copy#part'; console.log(value);",
                );
                put(
                    root.path(),
                    "nested space/app.mjs",
                    r#"
import {createRequire as make} from 'node:module';
import {fileURLToPath as toPath} from 'node:url';
const __filename = toPath(import.meta.url), origin = __filename;
const local = make(origin);
export default local('./dep.cjs');
"#,
                );
                put(root.path(), "nested space/dep.cjs", "module.exports=42;");
                put(root.path(), "dep.cjs", "throw new Error('wrong origin');");
                assert_eq!(node_reference_output(root.path(), "app.mjs"), "42\n");
                let mut policy = CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Builtin,
                ]));
                if deny_dependency {
                    policy = policy.deny_specifier("./dep.cjs");
                }
                let result = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    "app.mjs",
                    lane,
                    Arc::new(policy),
                    || {
                        for path in ["app.mjs", "nested space/app.mjs", "nested space/dep.cjs"] {
                            put(
                                root.path(),
                                path,
                                "throw new Error('live source reopened');",
                            );
                        }
                    },
                );
                if deny_dependency {
                    let error =
                        result.expect_err("converted filenames never grant dependency authority");
                    let detail = error.to_string();
                    assert!(
                        detail.contains("closed-world module resolution refused"),
                        "{lane:?}: {detail}"
                    );
                    assert!(
                        detail.contains("./dep.cjs") && detail.contains("policy"),
                        "{lane:?}: {detail}"
                    );
                } else {
                    let result =
                        result.expect("the current captured filename remains the only origin");
                    assert_eq!(
                        result
                            .console_output
                            .iter()
                            .map(|line| line.message.as_str())
                            .collect::<Vec<_>>(),
                        ["42"],
                        "{lane:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn captured_meta_filename_origins_execute_replayed_sources_and_enforce_policy() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for deny_dependency in [false, true] {
                let root = tempfile::tempdir().unwrap();
                put(
                    root.path(),
                    "app.mjs",
                    "import first from './nested%20space/bridge.mjs?one#part'; \
                     import second from './nested%20space/bridge.mjs?two#part'; \
                     console.log(first.answer, second.answer, first===second);",
                );
                put(
                    root.path(),
                    "nested space/bridge.mjs",
                    "import {createRequire as make} from 'node:module'; \
                     const filename=import.meta.filename, origin=filename; \
                     const local=make(origin); export default local('./dep.cjs');",
                );
                put(
                    root.path(),
                    "nested space/dep.cjs",
                    "module.exports={answer:42};",
                );
                put(root.path(), "dep.cjs", "throw new Error('wrong origin');");
                let reference = node_reference_output(root.path(), "app.mjs");
                assert_eq!(reference, "42 42 true\n");
                let captured = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
                let capsule = super::super::capsule::encode(&captured).unwrap();
                let replayed = super::super::capsule::replay(capsule.bytes(), capsule.digest())
                    .expect("the original filename routes replay without consulting live sources");
                let mut policy = CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Builtin,
                ]));
                if deny_dependency {
                    policy = policy.deny_specifier("./dep.cjs");
                }
                let result = execute_module_graph_with_policy_for_test(
                    root.path(),
                    replayed,
                    lane,
                    Arc::new(policy),
                    || {
                        for path in ["app.mjs", "nested space/bridge.mjs", "nested space/dep.cjs"] {
                            put(
                                root.path(),
                                path,
                                "throw new Error('live source reopened');",
                            );
                        }
                    },
                );
                if deny_dependency {
                    let failure =
                        result.expect_err("a module filename does not grant load authority");
                    let detail = failure.to_string();
                    assert!(
                        detail.contains("closed-world module resolution refused")
                            && detail.contains("./dep.cjs")
                            && detail.contains("policy"),
                        "{lane:?}: {detail}"
                    );
                } else {
                    let actual =
                        result.expect("native execution uses the exact captured filename origin");
                    assert_eq!(
                        actual
                            .console_output
                            .iter()
                            .map(|line| line.message.as_str())
                            .collect::<Vec<_>>(),
                        reference.lines().collect::<Vec<_>>(),
                        "{lane:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn captured_create_require_factory_forms_execute_through_native_engine() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (entrypoint, factory, origin) in [
                (
                    "nested/app.mjs",
                    "import mod from 'node:module';",
                    "mod.createRequire(import.meta.url)",
                ),
                (
                    "nested/app.mjs",
                    "import {createRequire} from 'node:module';",
                    "createRequire(import.meta.filename)",
                ),
                (
                    "nested/app.mjs",
                    "import mod from 'node:module'; const filename=import.meta.filename, origin=filename;",
                    "mod.createRequire(origin)",
                ),
                (
                    "nested/app.mjs",
                    "import {createRequire as make} from 'node:module'; import {fileURLToPath} from 'node:url';",
                    "make(fileURLToPath(import.meta.url))",
                ),
                (
                    "nested/app.mjs",
                    "import {createRequire as make} from 'node:module'; import {fileURLToPath as toPath} from 'url'; const __filename=toPath(import.meta.url), origin=__filename;",
                    "make(origin)",
                ),
                (
                    "nested/app.mjs",
                    "import {createRequire} from 'node:module'; import * as urls from 'node:url';",
                    "createRequire(urls.fileURLToPath(import.meta.url))",
                ),
                (
                    "nested/app.mjs",
                    "import {createRequire} from 'node:module'; import urls from 'node:url'; const filename=urls.fileURLToPath(import.meta.url);",
                    "createRequire(filename)",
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
                    "{factory} const local={origin}; const alias=local, again=alias; \
                     const suffix='.cjs', dependency='./dep'+suffix; \
                     const packageName='du'+'al', asset='./asset'+suffix; \
                     console.log(alias(dependency), again(packageName).answer, \
                         alias(packageName)===again(packageName), again(packageName).resolved); \
                     console.log(again.resolve(asset));"
                );
                put(root.path(), entrypoint, &source);
                put(root.path(), "nested/dep.cjs", "module.exports=42;");
                put(root.path(), "dep.cjs", "throw new Error('wrong origin');");
                put(
                    root.path(),
                    "nested/asset.cjs",
                    "throw new Error('resolve must not evaluate');",
                );
                put(
                    root.path(),
                    "node_modules/dual/package.json",
                    r#"{"exports":{"import":"./imported.mjs","require":"./required.cjs"}}"#,
                );
                put(
                    root.path(),
                    "node_modules/dual/required.cjs",
                    "const {createRequire}=require('node:module'); \
                     const local=createRequire(__filename); const alias=local; \
                     const suffix='.cjs', value='./value'+suffix, asset='./asset'+suffix; \
                     module.exports={answer:alias(value), \
                         resolved:alias.resolve(asset).endsWith('/dual/asset.cjs')};",
                );
                put(
                    root.path(),
                    "node_modules/dual/value.cjs",
                    "module.exports=7;",
                );
                put(
                    root.path(),
                    "node_modules/dual/asset.cjs",
                    "throw new Error('nested resolve must not evaluate');",
                );
                put(
                    root.path(),
                    "nested/value.cjs",
                    "throw new Error('nested alias used entrypoint origin');",
                );
                put(
                    root.path(),
                    "node_modules/dual/imported.mjs",
                    "export default -1;",
                );
                let reference = node_reference_output(root.path(), entrypoint);
                assert_eq!(
                    reference,
                    format!(
                        "42 7 true true\n{}\n",
                        root.path().join("nested/asset.cjs").display()
                    )
                );
                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    put(
                        root.path(),
                        entrypoint,
                        "throw new Error('live entry reopened');",
                    );
                    put(
                        root.path(),
                        "nested/dep.cjs",
                        "throw new Error('live dependency reopened');",
                    );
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
                        "node_modules/dual/value.cjs",
                        "module.exports=-1;",
                    );
                });
                let actual = result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(
                    actual,
                    reference.lines().collect::<Vec<_>>(),
                    "{lane:?}: {factory}"
                );
            }
        }
    }

    #[test]
    fn native_commonjs_core_objects_execute_across_captured_package_boundaries() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
                const b=require('buffer');
                const again=require('node:buffer');
                const events=require('events');
                const qs=require('querystring');
                const url=require('url');
                const os=require('os');
                const timers=require('timers');
                const perf=require('perf_hooks');
                const nested=require('fixture');
                console.log(b===again,b.Buffer.from('ok').toString(),nested.same(b));
                const emitter=new events.EventEmitter();
                let total=0;
                emitter.on('value',function(v){total+=v;});
                emitter.emit('value',42);
                console.log(total,qs.stringify({a:42}),new url.URL('https://example.com/a').pathname);
                console.log(os.EOL==='\n',timers.setTimeout===setTimeout,perf.performance===performance);
            "#,
            );
            put(
                root.path(),
                "node_modules/fixture/package.json",
                r#"{"main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/fixture/index.cjs",
                "module.exports={same:function(value){return require('buffer')===value;}};",
            );
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                put(
                    root.path(),
                    "node_modules/fixture/index.cjs",
                    "throw new Error('uncaptured package was reopened');",
                );
            });
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                vec!["true ok true", "42 a=42 /a", "true true true"]
            );
        }
    }

    #[test]
    fn captured_path_namespaces_preserve_native_identity_and_complete_windows_methods() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const path = require('path/posix');
const child = require('path-user');
const windows = require('node:path/win32');
console.log(child.path === path, windows.posix === path, path.win32 === windows);
console.log(child.make('file.txt'), windows.resolve('C:\\base', '..', 'out'));
path.join = function() { return 'shared mutation'; };
console.log(child.make('ignored'), require('node:path').join('ignored'));
"#,
            );
            put(
                root.path(),
                "node_modules/path-user/package.json",
                r#"{"name":"path-user","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/path-user/index.cjs",
                r#"
const path = require('node:path');
module.exports = { path: path, make: function(value) { return path.join('root', value); } };
"#,
            );
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let captured = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            assert_eq!(captured.summary().modules, 5);
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {
                put(
                    root.path(),
                    "node_modules/path-user/index.cjs",
                    "throw new Error('uncaptured path consumer was reopened');",
                );
            });
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                [
                    "true true true",
                    "root/file.txt C:\\out",
                    "shared mutation shared mutation",
                ]
            );
        }
    }

    #[test]
    fn captured_package_import_builtin_aliases_match_node_across_package_scopes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "package.json",
                r##"{"imports":{"#shared":{"import":"path/posix","default":"events"},"#core/*":"*"}}"##,
            );
            put(
                root.path(),
                "app.mjs",
                r#"
import localPath from '#shared';
import directPath from 'path/posix';
import packagePath, { basename } from 'alias-user';
import { Buffer } from '#core/buffer';
console.log(localPath === directPath, localPath === packagePath, Buffer.from('ok').toString());
console.log(localPath.join('root', 'file.txt'), packagePath.join('root', 'file.txt'));
console.log(basename('C:\\root\\file.txt'));
import('#shared').then(loaded => { console.log(loaded.default === localPath); });
"#,
            );
            put(
                root.path(),
                "node_modules/alias-user/package.json",
                r##"{"exports":"./index.mjs","imports":{"#shared":"path/win32"}}"##,
            );
            put(
                root.path(),
                "node_modules/alias-user/index.mjs",
                "export { default, basename } from '#shared';",
            );
            let reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(
                reference,
                "true false ok\nroot/file.txt root\\file.txt\nfile.txt\ntrue\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "package.json",
                    r##"{"imports":{"#shared":"events","#core/*":"*"}}"##,
                );
                put(
                    root.path(),
                    "node_modules/alias-user/package.json",
                    r##"{"exports":"./index.mjs","imports":{"#shared":"buffer"}}"##,
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_path_esm_facades_share_commonjs_objects_across_packages() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import path, { join, win32 } from 'node:path';
import * as namespace from 'path';
import windows, { posix, join as windowsJoin } from 'path/win32';
import * as canonical from 'path/posix';
import * as prefixed from 'node:path/posix';
import consumer from 'path-user';
console.log(path === consumer.path, windows === consumer.windows,
    path.win32 === windows, windows.posix === path,
    canonical === prefixed, canonical !== namespace);
console.log(join('root', 'file.txt'), windowsJoin('C:\\root', '..', 'out'));
console.log(win32 === windows, posix === path,
    Object.getPrototypeOf(canonical) === null, Object.isExtensible(canonical));
path.join = function() { return 'shared mutation'; };
console.log(join('one', 'two'), path.join('ignored'), consumer.path.join('ignored'));
import('path').then(function(again) {
    console.log(again === namespace, again.default === path,
        again.join === join, again !== canonical);
});
"#,
            );
            put(
                root.path(),
                "node_modules/path-user/package.json",
                r#"{"name":"path-user","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/path-user/index.cjs",
                "module.exports = { path: require('path'), windows: require('node:path/win32') };",
            );
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let captured = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            assert_eq!(captured.summary().modules, 5);
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "node_modules/path-user/index.cjs",
                    "throw new Error('uncaptured path consumer was reopened');",
                );
            });
            assert_eq!(
                result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>(),
                [
                    "true true true true true true",
                    "root/file.txt C:\\out",
                    "true true true false",
                    "one/two shared mutation shared mutation",
                    "true true true true",
                ]
            );
        }
    }

    #[test]
    fn native_esm_core_objects_execute_across_captured_npm_package_boundaries() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import buffer, { Buffer } from 'node:buffer';
import * as namespace from 'buffer';
import { encoded, emit, packageBuffer, PackageBuffer, packagePath, join } from 'esm-core-user';
console.log(encoded('ok'), packageBuffer === buffer, PackageBuffer === Buffer);
console.log(emit(42), Object.prototype.toString.call(namespace), namespace.default === buffer);
console.log(join('root', 'file.txt'), packagePath.join === join);
import('node:buffer').then(loaded => {
    console.log(loaded === namespace, loaded.default === packageBuffer, loaded.Buffer === Buffer);
});
"#,
            );
            put(
                root.path(),
                "node_modules/esm-core-user/package.json",
                r#"{"name":"esm-core-user","type":"module","exports":"./index.mjs"}"#,
            );
            put(
                root.path(),
                "node_modules/esm-core-user/index.mjs",
                r#"
import { Buffer } from 'buffer';
import EventEmitter from 'node:events';
export { default as packageBuffer, Buffer as PackageBuffer } from 'node:buffer';
export * from './path-exports.mjs';
export function encoded(text) { return Buffer.from(text).toString('hex'); }
export function emit(value) {
    const emitter = new EventEmitter();
    let result = 0;
    emitter.on('value', function(item) { result = item; });
    emitter.emit('value', value);
    return result;
}
"#,
            );
            put(
                root.path(),
                "node_modules/esm-core-user/path-exports.mjs",
                r#"
export { default as packagePath, join } from 'node:path';
"#,
            );
            let reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(
                reference,
                "6f6b true true\n42 [object Module] true\nroot/file.txt true\ntrue true true\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "node_modules/esm-core-user/index.mjs",
                    "throw new Error('uncaptured ESM package was reopened');",
                );
                put(
                    root.path(),
                    "node_modules/esm-core-user/path-exports.mjs",
                    "throw new Error('uncaptured reexport was reopened');",
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_esm_native_utility_exports_match_node_across_commonjs_packages() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import querystring, { stringify, parse } from 'node:querystring';
import url, { URL, URLSearchParams } from 'url';
import os, { platform, EOL } from 'node:os';
import timers, { setTimeout as schedule, clearTimeout as cancel } from 'timers';
import hooks, { performance as clock } from 'node:perf_hooks';
import common from 'utility-core-user';
console.log(querystring === common.querystring, url === common.url,
    os === common.os, timers === common.timers, hooks === common.hooks);
console.log(stringify({space: 'a b', count: 2}), parse('a=42&b=x%20y').b);
console.log(new URL('https://example.test/a?x=1').pathname, new URLSearchParams('x=a+b').get('x'));
console.log(typeof platform(), EOL === '\n' || EOL === '\r\n', os.platform === platform);
const pending = schedule(function() { throw new Error('cancelled timer ran'); }, 10000);
cancel(pending);
console.log(timers.setTimeout === schedule, cancel === clearTimeout,
    hooks.performance === clock, typeof clock.now(), Number.isFinite(clock.now()));
"#,
            );
            put(
                root.path(),
                "node_modules/utility-core-user/package.json",
                r#"{"name":"utility-core-user","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/utility-core-user/index.cjs",
                r#"
module.exports = {
    querystring: require('querystring'),
    url: require('node:url'),
    os: require('os'),
    timers: require('node:timers'),
    hooks: require('perf_hooks')
};
"#,
            );
            let reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(
                reference,
                "true true true true true\nspace=a%20b&count=2 x y\n/a a b\nstring true true\ntrue true true number true\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "node_modules/utility-core-user/index.cjs",
                    "throw new Error('uncaptured builtin consumer was reopened');",
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_web_stream_consumers_match_node_across_npm_and_frozen_sources() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import consumers, { text, json, buffer, arrayBuffer, blob } from 'node:stream/consumers';
import web, { ReadableStream, WritableStream, TransformStream } from 'stream/web';
import * as namespace from 'node:stream/web';
import common from 'stream-body-user';
const staticOk = consumers === common.consumers
    && web === common.web
    && ReadableStream === common.web.ReadableStream
    && namespace.default === web
    && consumers.text === text
    && consumers.json === json
    && consumers.buffer === buffer
    && consumers.arrayBuffer === arrayBuffer
    && consumers.blob === blob
    && web.WritableStream === WritableStream
    && web.TransformStream === TransformStream;
const verifyStatic = staticOk ? function() {} : null;
verifyStatic();
console.log('esm-stream-identity-ok');
import('stream/web').then(function(dynamic) {
    const verifyDynamic = (dynamic === namespace && dynamic.ReadableStream === ReadableStream)
        ? function() {}
        : null;
    verifyDynamic();
    console.log('dynamic-stream-identity-ok');
});
"#,
            );
            put(
                root.path(),
                "app.cjs",
                r#"
const consumers = require('node:stream/consumers');
const { text, json, buffer, arrayBuffer, blob } = consumers;
const web = require('stream/web');
const webNs = require('node:stream/web');
const { ReadableStream, WritableStream, TransformStream } = web;
const common = require('stream-body-user');
console.log(consumers === common.consumers, web === common.web,
    ReadableStream === common.web.ReadableStream, webNs === web);
function chunks(values) {
    return new ReadableStream({start(controller) {
        for (const value of values) controller.enqueue(value);
        controller.close();
    }});
}
async function run() {
    console.log(await text(chunks([
        new Uint8Array([0x73, 0x6e, 0x6f, 0x77, 0x20, 0xe2]),
        new Uint8Array([0x98, 0x83])
    ])));
    console.log((await json(chunks(['{"answer":', '42}']))).answer);
    const collected = await buffer(chunks([new Uint8Array([104]), new Uint8Array([105])]));
    const binary = await arrayBuffer(chunks([new Uint8Array([7, 8])]));
    const collectedBlob = await blob(chunks(['body']));
    console.log(common.Buffer.isBuffer(collected), collected.toString(),
        new Uint8Array(binary).join(','), await collectedBlob.text());
    const fromBlob = new common.Blob(['shared']).stream();
    const fromNode = common.Readable.toWeb(common.Readable.from(['node']));
    console.log(fromBlob instanceof ReadableStream, fromNode instanceof ReadableStream,
        await text(fromBlob), await text(fromNode));
    const received = [];
    await chunks(['a', 'b']).pipeThrough(new TransformStream({
        transform(value, controller) { controller.enqueue(value.toUpperCase()); }
    })).pipeTo(new WritableStream({write(value) { received.push(value); }}));
    console.log(received.join(''));
    console.log(consumers.text === text, consumers.json === json,
        consumers.buffer === buffer, consumers.blob === blob);
}
run();
"#,
            );
            put(
                root.path(),
                "node_modules/stream-body-user/package.json",
                r#"{"name":"stream-body-user","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/stream-body-user/index.cjs",
                r#"
const bytes = require('node:buffer');
module.exports = {
    consumers: require('stream/consumers'),
    web: require('node:stream/web'),
    Buffer: bytes.Buffer,
    Blob: bytes.Blob,
    Readable: require('node:stream').Readable
};
"#,
            );
            let esm_reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(
                esm_reference,
                "esm-stream-identity-ok\ndynamic-stream-identity-ok\n"
            );
            let cjs_reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(
                cjs_reference,
                "true true true true\nsnow ☃\n42\ntrue hi 7,8 body\ntrue true shared node\nAB\ntrue true true true\n"
            );
            for (entrypoint, reference) in
                [("app.mjs", &esm_reference), ("app.cjs", &cjs_reference)]
            {
                put(
                    root.path(),
                    "node_modules/stream-body-user/package.json",
                    r#"{"name":"stream-body-user","main":"index.cjs"}"#,
                );
                put(
                    root.path(),
                    "node_modules/stream-body-user/index.cjs",
                    r#"
const bytes = require('node:buffer');
module.exports = {
    consumers: require('stream/consumers'),
    web: require('node:stream/web'),
    Buffer: bytes.Buffer,
    Blob: bytes.Blob,
    Readable: require('node:stream').Readable
};
"#,
                );
                let result = execute_captured_graph_for_test(root.path(), entrypoint, lane, || {
                    put(
                        root.path(),
                        entrypoint,
                        "throw new Error('live entry was reopened');",
                    );
                    put(
                        root.path(),
                        "node_modules/stream-body-user/index.cjs",
                        "throw new Error('live npm consumer was reopened');",
                    );
                    put(
                        root.path(),
                        "node_modules/stream-body-user/package.json",
                        r#"{"exports":{}}"#,
                    );
                });
                let actual = result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(
                    actual,
                    reference.lines().collect::<Vec<_>>(),
                    "{entrypoint} through {lane:?}"
                );
            }
        }
    }

    #[test]
    fn cached_stream_factories_reauthorize_denied_alias_imports() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for name in ["stream/consumers", "stream/web"] {
                let root = tempfile::tempdir().unwrap();
                let alias = format!("node:{name}");
                let source = format!(
                    "const core = require('{name}'); \
                     import('{alias}').then(\
                         function() {{ console.log('cached module bypassed policy'); }}, \
                         function() {{ console.log('policy denial became catchable'); }}\
                     );"
                );
                put(root.path(), "app.cjs", &source);
                let mut policy = CapabilityPolicyHook::new(BTreeSet::from([
                    RuntimeCapability::ModuleLoad,
                    RuntimeCapability::Builtin,
                ]));
                policy.denied_specifiers.insert(alias.clone());
                let error = execute_captured_graph_with_policy_for_test(
                    root.path(),
                    "app.cjs",
                    lane,
                    Arc::new(policy),
                    || {},
                )
                .expect_err("a retained native factory must still authorize every public route");
                let message = error.to_string();
                assert!(
                    message.contains("closed-world module resolution refused"),
                    "{lane:?}: {message}"
                );
                assert!(message.contains(&alias), "{lane:?}: {message}");
                assert!(message.contains("policy"), "{lane:?}: {message}");
            }
        }
    }

    #[test]
    fn captured_mixed_builtin_imports_share_defaults_and_distinct_path_namespaces() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import * as path from 'path';
import * as pathAlias from 'node:path';
import * as posix from 'node:path/posix';
import * as windows from 'path/win32';
import buffer from 'node:buffer';
import events from 'events';
import common from 'mixed-core-user';
console.log(path === pathAlias, path !== posix, path.default === posix.default);
console.log(common.path === path.default, common.posix === posix.default, common.windows === windows.default);
console.log(path.default.win32 === windows.default, windows.default.posix === posix.default);
console.log(common.buffer === buffer, common.events === events, events === events.EventEmitter);
"#,
            );
            put(
                root.path(),
                "node_modules/mixed-core-user/package.json",
                r#"{"name":"mixed-core-user","main":"index.cjs"}"#,
            );
            put(
                root.path(),
                "node_modules/mixed-core-user/index.cjs",
                r#"
module.exports = {
    path: require('node:path'),
    posix: require('path/posix'),
    windows: require('node:path/win32'),
    buffer: require('buffer'),
    events: require('node:events')
};
"#,
            );
            let reference = node_reference_output(root.path(), "app.mjs");
            assert_eq!(
                reference,
                "true true true\ntrue true true\ntrue true\ntrue true true\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "node_modules/mixed-core-user/index.cjs",
                    "throw new Error('uncaptured CommonJS package was reopened');",
                );
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_builtin_namespaces_preserve_declared_exports_after_commonjs_mutation() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const path = require('path');
path.captureOnly = 'package extension';
import('node:path').then(namespace => {
    const join = namespace.join;
    console.log(Object.prototype.hasOwnProperty.call(namespace, 'captureOnly'),
        namespace.default === path, namespace.default.captureOnly);
    path.join = function() { return 'changed'; };
    return import('path').then(alias => {
        console.log(alias === namespace, alias.join === join,
            alias.join('a', 'b'), path.join('a', 'b'));
    });
});
"#,
            );
            let reference = node_reference_output(root.path(), "app.cjs");
            assert_eq!(
                reference,
                "false true package extension\ntrue true a/b changed\n"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.cjs", lane, || {});
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(actual, reference.lines().collect::<Vec<_>>(), "{lane:?}");
        }
    }

    #[test]
    fn captured_native_namespaces_match_node_write_and_reflection_semantics() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
import * as namespace from 'node:buffer';
const original = namespace.Buffer;
const descriptor = Object.getOwnPropertyDescriptor(namespace, 'Buffer');
function failure(action) {
    try { action(); return 'no error'; } catch (error) { return error.name; }
}
console.log(Object.getPrototypeOf(namespace) === null, Object.isExtensible(namespace),
    Object.isSealed(namespace), Object.isFrozen(namespace));
console.log(descriptor.value === original, descriptor.writable,
    descriptor.enumerable, descriptor.configurable);
console.log(Reflect.set(namespace, 'Buffer', original),
    Reflect.set(namespace, 'newExport', 1), namespace.Buffer === original);
console.log(failure(function() { namespace.Buffer = 7; }),
    Reflect.defineProperty(namespace, 'Buffer', {value: original}),
    Reflect.defineProperty(namespace, 'Buffer', {
        value: original, writable: true, enumerable: true, configurable: false
    }), Object.defineProperty(namespace, 'Buffer', {value: original}) === namespace);
console.log(Reflect.defineProperty(namespace, 'Buffer', {value: 7}),
    Reflect.defineProperty(namespace, 'Buffer', {writable: false}),
    Reflect.defineProperty(namespace, 'Buffer', {get: function() { return original; }}),
    Reflect.defineProperty(namespace, 'Buffer', {enumerable: false}),
    Reflect.defineProperty(namespace, 'Buffer', {configurable: true}));
console.log(failure(function() { Object.defineProperty(namespace, 'Buffer', {value: 7}); }),
    Reflect.deleteProperty(namespace, 'Buffer'), Reflect.deleteProperty(namespace, 'missing'));
const receiver = {};
const inherited = Object.create(namespace);
const proxy = new Proxy(namespace, {});
console.log(Reflect.set(namespace, 'Buffer', 7, receiver),
    Reflect.set(namespace, 'missing', 7, receiver), Object.keys(receiver).length);
console.log(Reflect.set(inherited, 'Buffer', 7), Reflect.set(inherited, 'missing', 7),
    inherited.Buffer === original, Object.keys(inherited).length);
Object.defineProperty(inherited, 'Buffer', {value: 7, writable: true});
console.log(Reflect.set(inherited, 'Buffer', 8), inherited.Buffer, namespace.Buffer === original);
console.log(Reflect.set(proxy, 'Buffer', original), Reflect.set({}, 'Buffer', original, proxy),
    Reflect.set({}, 'Buffer', original, namespace));
console.log(Reflect.set(proxy, 'Buffer', 7),
    Reflect.defineProperty(proxy, 'Buffer', {value: original}),
    Reflect.defineProperty(proxy, 'Buffer', {value: 7}),
    Reflect.deleteProperty(proxy, 'Buffer'), Reflect.deleteProperty(proxy, 'missing'));
"#,
            );
            let reference = node_reference_output(root.path(), "app.mjs");
            // Node 20/22 LTS follows ES2024 OrdinarySet receiver forwarding on
            // Module Namespace Exotic Objects, while Node 25+ (V8 13.6+, TC39
            // PR #3274) and franken_engine return false unconditionally from
            // ModuleNamespaceExoticObject.[[Set]].
            let expected_es2024 = "true false true false\ntrue true true false\nfalse false true\nTypeError true true true\nfalse false false false false\nTypeError false true\ntrue true 2\ntrue true false 2\ntrue 8 true\ntrue true false\nfalse true false false true\n";
            let expected_es2025 = "true false true false\ntrue true true false\nfalse false true\nTypeError true true true\nfalse false false false false\nTypeError false true\nfalse false 0\nfalse false true 0\ntrue 8 true\nfalse true false\nfalse true false false true\n";
            assert!(
                reference == expected_es2024 || reference == expected_es2025,
                "unexpected host Node namespace reflection output:\n{reference}"
            );
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {});
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                actual,
                expected_es2025.lines().collect::<Vec<_>>(),
                "{lane:?}"
            );
        }
    }

    #[test]
    fn captured_builtin_cached_default_cannot_bypass_import_policy() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                r#"
const buffer = require('buffer');
console.log(buffer.Buffer.from('cached').toString());
import('node:buffer').then(
    function() { console.log('forbidden alias was loaded'); },
    function() { console.log('policy refusal became a guest exception'); }
);
"#,
            );
            let mut policy = CapabilityPolicyHook::new(BTreeSet::from([
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Builtin,
                RuntimeCapability::Timer,
            ]));
            policy.denied_specifiers.insert("node:buffer".into());
            let error = execute_captured_graph_with_policy_for_test(
                root.path(),
                "app.cjs",
                lane,
                Arc::new(policy),
                || {},
            )
            .expect_err("cached native objects never retain an import authorization");
            let message = error.to_string();
            assert!(
                message.contains("closed-world module resolution refused"),
                "{lane:?}: {message}"
            );
            assert!(message.contains("node:buffer"), "{lane:?}: {message}");
            assert!(message.contains("policy"), "{lane:?}: {message}");
        }
    }

    #[test]
    fn native_commonjs_uses_captured_npm_json_sources_and_original_filenames() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            put(
                root,
                "app.cjs",
                "const a=require('fixture'); const b=require('fixture'); console.log(a.answer, a===b); console.log(__filename); console.log(__dirname);",
            );
            put(
                root,
                "node_modules/fixture/package.json",
                r#"{"exports":[null,"./index.cjs"]}"#,
            );
            put(
                root,
                "node_modules/fixture/index.cjs",
                "module.exports=require('./answer.json');",
            );
            put(root, "node_modules/fixture/answer.json", r#"{"answer":42}"#);
            let result = execute_captured_graph_for_test(root, "app.cjs", lane, || {
                put(root, "app.cjs", "throw new Error('changed entry');");
                put(
                    root,
                    "node_modules/fixture/index.cjs",
                    "throw new Error('changed dependency');",
                );
                put(root, "node_modules/fixture/answer.json", r#"{"answer":99}"#);
            });
            let lines = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                lines,
                vec![
                    "42 true".to_string(),
                    root.join("app.cjs").display().to_string(),
                    root.display().to_string(),
                ]
            );
        }
    }

    #[test]
    fn native_optional_dynamic_import_rejection_matches_node_after_installation_changes() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                r#"
                console.log('start');
                if (false) import('never-installed');
                import('optional-package').catch(error => {
                    console.log(error.code);
                    return import('./fallback.mjs');
                }).then(fallback => console.log(fallback.answer));
            "#,
            );
            put(root.path(), "fallback.mjs", "export const answer = 42;");
            let reference = std::process::Command::new("node")
                .arg(root.path().join("app.mjs"))
                .current_dir(root.path())
                .env_remove("NODE_OPTIONS")
                .env_remove("NODE_PATH")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .output()
                .expect("Node is required for the independent runtime oracle");
            assert!(reference.status.success(), "{reference:?}");
            let reference_output = String::from_utf8(reference.stdout).unwrap();
            assert_eq!(reference_output, "start\nERR_MODULE_NOT_FOUND\n42\n");
            let result = execute_captured_graph_for_test(root.path(), "app.mjs", lane, || {
                put(
                    root.path(),
                    "node_modules/optional-package/package.json",
                    r#"{"main":"index.mjs"}"#,
                );
                put(
                    root.path(),
                    "node_modules/optional-package/index.mjs",
                    "throw new Error('uncaptured installation was loaded');",
                );
                put(root.path(), "fallback.mjs", "export const answer = 99;");
            });
            let actual = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                actual,
                reference_output.lines().collect::<Vec<_>>(),
                "{lane:?}"
            );
        }
    }

    #[test]
    fn native_esm_preserves_captured_query_origins_after_files_change() {
        use frankenengine_engine::baseline_interpreter::LaneChoice;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("project with spaces");
            put(
                &root,
                "app.mjs",
                "import { answer, originUrl } from './side.mjs?one#tag'; console.log(answer, originUrl); console.log(import.meta.url);",
            );
            put(
                &root,
                "side.mjs",
                "export const answer=42; export const originUrl=import.meta.url;",
            );
            let result = execute_captured_graph_for_test(&root, "app.mjs", lane, || {
                put(
                    &root,
                    "side.mjs",
                    "throw new Error('changed ESM dependency');",
                );
            });
            let lines = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                lines,
                vec![
                    format!(
                        "42 {}?one#tag",
                        url::Url::from_file_path(root.join("side.mjs")).unwrap()
                    ),
                    url::Url::from_file_path(root.join("app.mjs"))
                        .unwrap()
                        .to_string(),
                ]
            );
        }
    }

    #[test]
    fn lowering_only_cjs_builtins_admit_closed_graph_and_refuse_runtime_object_or_esm() {
        let builtin_granted = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        for (specifier, source) in [
            (
                "cluster",
                "const cluster = require('cluster'); console.log(cluster.isPrimary);",
            ),
            (
                "node:cluster",
                "const cluster = require('node:cluster'); console.log(cluster.isPrimary);",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).unwrap();
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(
                resolver
                    .authorize_closed_world_lowering_only_entry(&context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
                "{specifier} must fail closed without RuntimeCapability::Builtin"
            );
            assert!(
                resolver
                    .authorize_closed_world_lowering_only_entry(&context(), &builtin_granted)
                    .unwrap(),
                "{specifier} single-file CJS entry should qualify for closed-world lowering-only execution"
            );
            let mut runtime_req = ModuleRequest::new(specifier, ImportStyle::Require)
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            runtime_req.referrer = Some(entry.module.record.id);
            assert_eq!(
                resolver
                    .resolve_shared(&runtime_req, &context(), &builtin_granted)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::UnsupportedSpecifier,
                "{specifier}"
            );
        }

        // A multi-file project combining a relative module with require('cluster')
        // must NOT qualify for the single-module lowering-only fast path.
        let multi_root = tempfile::tempdir().unwrap();
        put(
            multi_root.path(),
            "app.cjs",
            "const helper = require('./helper.cjs'); const cluster = require('cluster'); console.log(helper, cluster.isPrimary);",
        );
        put(multi_root.path(), "helper.cjs", "module.exports = 1;");
        let multi_graph = capture(multi_root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let multi_pin = multi_graph.report().input_hash.clone();
        let multi_resolver = CapturedEngineResolver::new(multi_graph, &multi_pin).unwrap();
        assert!(
            !multi_resolver
                .authorize_closed_world_lowering_only_entry(&context(), &builtin_granted)
                .unwrap()
        );

        let esm_root = tempfile::tempdir().unwrap();
        put(esm_root.path(), "app.mjs", "import 'node:cluster';");
        let esm_graph = capture(esm_root.path(), "app.mjs", GraphOptions::default()).unwrap();
        let esm_pin = esm_graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(esm_graph, &esm_pin)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE",
            "node:cluster remains lowering-only and must refuse ESM import"
        );
    }

    #[test]
    fn native_net_and_tls_builtins_resolve_in_cjs_multifile_and_esm() {
        let builtin_granted = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        for (specifier, canonical, expected_builtin, source) in [
            (
                "net",
                "node:net",
                NativeBuiltinModule::Net,
                "const net = require('net'); console.log(net.isIP('127.0.0.1'));",
            ),
            (
                "node:tls",
                "node:tls",
                NativeBuiltinModule::Tls,
                "const tls = require('node:tls'); console.log(Array.isArray(tls.rootCertificates));",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.cjs", source);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).unwrap();
            // Native builtins bypass the single-file lowering-only fallback and
            // execute directly through the engine's ExecutionModuleResolver.
            assert!(
                !resolver
                    .authorize_closed_world_lowering_only_entry(&context(), &builtin_granted)
                    .unwrap(),
                "{specifier} should route through native NativeBuiltinModule, not lowering-only"
            );
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            let mut runtime_req = ModuleRequest::new(specifier, ImportStyle::Require)
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            runtime_req.referrer = Some(entry.module.record.id);
            assert_eq!(
                resolver
                    .resolve_shared(&runtime_req, &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
                "{specifier} must fail closed without RuntimeCapability::Builtin"
            );
            let resolved = resolver
                .resolve_shared(&runtime_req, &context(), &builtin_granted)
                .unwrap();
            assert_eq!(
                NativeBuiltinModule::from_record(resolved.module.record.record()),
                Some(expected_builtin)
            );
            assert_eq!(
                resolved.module.record.record().provenance.origin,
                format!("franken-engine/native-builtin/v1:{canonical}")
            );
        }

        // ESM `import` for both bare (`net`/`tls`) and `node:`-prefixed
        // (`node:net`/`node:tls`) specifiers captures, enforces the builtin
        // capability gate, and resolves natively as `NativeBuiltinModule`.
        for (specifier, canonical, expected_builtin) in [
            ("net", "node:net", NativeBuiltinModule::Net),
            ("node:net", "node:net", NativeBuiltinModule::Net),
            ("tls", "node:tls", NativeBuiltinModule::Tls),
            ("node:tls", "node:tls", NativeBuiltinModule::Tls),
        ] {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.mjs",
                &format!("import m from '{specifier}'; console.log(typeof m);"),
            );
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).unwrap();
            let entry = resolver
                .resolve(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            let mut esm_req = ModuleRequest::new(specifier, ImportStyle::Import)
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            esm_req.referrer = Some(entry.module.record.id);
            assert_eq!(
                resolver
                    .resolve_shared(&esm_req, &context(), &granted())
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied,
                "ESM {specifier} must fail closed without RuntimeCapability::Builtin"
            );
            let resolved = resolver
                .resolve_shared(&esm_req, &context(), &builtin_granted)
                .unwrap();
            assert_eq!(
                NativeBuiltinModule::from_record(resolved.module.record.record()),
                Some(expected_builtin)
            );
            assert_eq!(
                resolved.module.record.record().provenance.origin,
                format!("franken-engine/native-builtin/v1:{canonical}")
            );
        }
    }

    #[test]
    fn module_entry_early_errors_precede_linking_but_cannot_rescue_the_graph() {
        let root = tempfile::tempdir().unwrap();
        let load = |name| capture(root.path(), name, GraphOptions::default()).unwrap();
        for source in [
            "import { x, y as x } from './missing.js';",
            "if (true) { import x from './missing.js'; }",
            "import './missing.js'; with ({}) {}",
        ] {
            put(root.path(), "entry.mjs", source);
            let graph = load("entry.mjs");
            let pin = graph.report().input_hash.clone();
            assert!(!graph.report().fully_resolved, "{source}");
            assert_eq!(
                CapturedEngineResolver::validate_source_closure(&graph, &pin)
                    .unwrap_err()
                    .code,
                "ERR_MODULE_REGISTRY_INCOMPLETE"
            );
            let wrong_pin = format!("sha256:{}", "0".repeat(64));
            assert_eq!(
                CapturedEngineResolver::new(load("entry.mjs"), &wrong_pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_PIN_MISMATCH"
            );
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_ENGINE_PARSE",
                "{source}"
            );
        }

        put(
            root.path(),
            "entry.mjs",
            "import './missing.js'; with ({}) {}",
        );
        let graph = load("entry.mjs");
        let pin = graph.report().input_hash.clone();
        let mut options = ParserOptions::default();
        options.budget.max_source_bytes = 4;
        assert_eq!(
            CapturedEngineResolver::new_with_parser_options(graph, &pin, options)
                .err()
                .unwrap()
                .code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );

        // A missing file, an unresolved runtime request and an error in a
        // different file cannot be used to manufacture an entry syntax error.
        put(root.path(), "bad.mjs", "export const = 1;");
        for source in [
            "import './missing.js';",
            "import './missing.js'; import './bad.mjs';",
            "import(runtimeName);",
        ] {
            put(root.path(), "entry.mjs", source);
            let graph = load("entry.mjs");
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE",
                "{source}"
            );
        }
    }

    #[test]
    fn confirmed_javascript_syntax_errors_surface_engine_parse_error_after_pin_validation() {
        for source in [
            "var 123 = 1;",
            "var break = 1;",
            "const = 1;",
            "\"use strict\";\nvar eval = 1;",
            "\"use strict\";\n(eval) => {};",
            "\"use strict\";\nfor (var eval = 1 in {}) {}",
        ] {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "broken.js", source);
            let graph = capture(root.path(), "broken.js", GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();

            // Pin mismatch must still fail before engine parse confirmation.
            let bad_pin = format!("sha256:{}", "0".repeat(64));
            let bad_graph = capture(root.path(), "broken.js", GraphOptions::default()).unwrap();
            assert_eq!(
                CapturedEngineResolver::new(bad_graph, &bad_pin)
                    .err()
                    .unwrap()
                    .code,
                "ERR_MODULE_REGISTRY_PIN_MISMATCH",
                "{source}"
            );

            // Confirmed syntax error must surface ERR_MODULE_ENGINE_PARSE rather than
            // masking the SyntaxError behind ERR_MODULE_REGISTRY_INCOMPLETE.
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_ENGINE_PARSE",
                "{source}"
            );
        }

        // Dynamic code / loader refusal must remain ERR_MODULE_REGISTRY_INCOMPLETE.
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "dyn.js", "eval('1+1');");
        let graph = capture(root.path(), "dyn.js", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_INCOMPLETE"
        );
    }
}
