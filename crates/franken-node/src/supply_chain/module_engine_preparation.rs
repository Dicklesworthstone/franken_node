//! Engine-owned preparation of captured source, with no new load authority.
//!
//! Ordinary explicitly typed JavaScript keeps the zero-transform path. Source
//! requiring syntax detection, hashbang handling or TypeScript normalization
//! goes through the actual FrankenEngine front end exactly once per physical
//! source. Original graph pins and routes remain authoritative.
//! JSON dependencies reached through require or attributed static imports retain their original
//! text and use the engine's native JSON syntax. They never enter JavaScript
//! normalization or source-format detection. Static attributes remain part of
//! every dependency route; dynamic JSON options require a separate contract.

use super::super::{
    Budget, CapturedModuleGraph, CommonJsSearch, EdgeState, ImportAttributes, LoadKind, ModuleId,
    SourceGraphReport, SourceLanguage, SourceModule, error, normalized_dirname_specifier, scan,
};
use super::{CaptureError, ModuleKind, RegisteredModule, RequestStyle};
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParseErrorCode, ParserOptions};
use frankenengine_engine::ts_normalization::{
    SourceIngestionSummary, SourceMapEntry, TsNormalizationWitness,
    prepare_source_entry_for_public_entrypoints,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, CaptureError>;
type Routes = BTreeSet<(
    String,
    RequestStyle,
    ImportAttributes,
    Option<CommonJsSearch>,
    bool,
    bool,
    bool,
    bool,
)>;
const MAX_PREPARED_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PREPARED_METADATA_BYTES: usize = 32 * 1024 * 1024;
const MAX_PRECOMPUTED_BYTES: usize = 32 * 1024 * 1024;

/// Source-free engine preparation evidence. A report identifies an original
/// physical source; its URL instances still have separate graph-scoped IDs.
/// Preparation does not mean that execution or policy admission succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModulePreparationSummary {
    pub path: String,
    pub kind: ModuleKind,
    pub prepared_source_bytes: usize,
    pub source_ingestion: SourceIngestionSummary,
    pub normalization_witness: Option<TsNormalizationWitness>,
    pub source_map: Vec<SourceMapEntry>,
}

struct PreparedModule {
    // URL instances borrow one physical preparation via PreparedSources.
    source: Option<Box<str>>,
    summary: ModulePreparationSummary,
    language: SourceLanguage,
    format_hint: String,
    original_sha256: String,
    routes: Routes,
}

/// Only immutable Send+Sync data survives admission. The parser, construction
/// budgets and temporary route indexes are dropped by SourcePreparer::finish.
#[derive(Default)]
pub(super) struct PreparedSources {
    modules: BTreeMap<String, PreparedModule>,
}

impl PreparedSources {
    pub(super) fn source<'a>(&'a self, module: &'a RegisteredModule) -> &'a str {
        self.modules
            .get(&module.origin().path)
            .and_then(|prepared| prepared.source.as_deref())
            .unwrap_or_else(|| module.source())
    }

    pub(super) fn summaries(&self) -> impl Iterator<Item = &ModulePreparationSummary> {
        self.modules.values().map(|module| &module.summary)
    }
}

struct EnginePreparationOutput {
    kind: ModuleKind,
    // None selects the exact captured text. An empty replacement is distinct.
    replacement: Option<String>,
    source_ingestion: SourceIngestionSummary,
    normalization_witness: Option<TsNormalizationWitness>,
    source_map: Vec<SourceMapEntry>,
}

impl EnginePreparationOutput {
    /// Count retained allocation capacities, including source maps and witness
    /// strings. A small normalized program may still have a large line map.
    /// Saturating arithmetic makes an unrepresentable charge exceed any budget.
    fn metadata_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(self.source_ingestion.original_source_hash.capacity())
            .saturating_add(self.source_ingestion.normalized_source_hash.capacity())
            .saturating_add(
                self.source_map
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SourceMapEntry>()),
            );
        if let Some(witness) = &self.normalization_witness {
            for value in [
                &witness.trace_id,
                &witness.decision_id,
                &witness.policy_id,
                &witness.source_hash,
                &witness.normalized_hash,
                &witness.compiler_options_hash,
            ] {
                bytes = bytes.saturating_add(value.capacity());
            }
            bytes =
                bytes.saturating_add(witness.decisions.capacity().saturating_mul(
                    std::mem::size_of::<
                        frankenengine_engine::ts_normalization::NormalizationDecision,
                    >(),
                ));
            for decision in &witness.decisions {
                bytes = bytes
                    .saturating_add(decision.step.capacity())
                    .saturating_add(decision.detail.capacity());
            }
            bytes = bytes.saturating_add(witness.capability_intents.capacity().saturating_mul(
                std::mem::size_of::<frankenengine_engine::ts_normalization::CapabilityIntent>(),
            ));
            for intent in &witness.capability_intents {
                bytes = bytes
                    .saturating_add(intent.symbol.capacity())
                    .saturating_add(intent.capability.capacity());
            }
        }
        bytes
    }
}

struct PrecomputedPreparation {
    result: Result<EnginePreparationOutput>,
    bytes: usize,
}

/// One caller and up to three helpers. Never start the next batch before
/// charging the current batch in input order. After an oversized result,
/// retain smaller results that still fit from the already running batch.
fn prepare_batches<T: Sync, R: Send>(
    candidates: &[T],
    prepare: impl Fn(&T) -> R + Sync,
    mut retain: impl FnMut(&T, R) -> bool,
) {
    const WIDTH: usize = 4;
    let prepare = &prepare;
    std::thread::scope(|scope| {
        // A single batch needs no queues. Pass the results back via join.
        if candidates.len() <= WIDTH {
            let Some((first, rest)) = candidates.split_first() else {
                return;
            };
            let handles: Vec<_> = rest
                .iter()
                .map(|item| std::thread::Builder::new().spawn_scoped(scope, move || prepare(item)))
                .collect();
            retain(first, prepare(first));
            for (item, handle) in rest.iter().zip(handles) {
                let result = match handle {
                    Ok(handle) => handle.join().ok(),
                    Err(_) => Some(prepare(item)),
                };
                if let Some(result) = result {
                    retain(item, result);
                }
            }
            return;
        }

        // Each helper has exactly one outstanding source at a time. Both
        // queues have room for that item so unwinding never strands a sender.
        let workers: Vec<_> = (1..WIDTH)
            .map(|_| {
                let (submit, jobs) = std::sync::mpsc::sync_channel::<&T>(1);
                let (send, results) = std::sync::mpsc::sync_channel(1);
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        for item in jobs {
                            if send.send(prepare(item)).is_err() {
                                break;
                            }
                        }
                    })
                    .ok()
                    .map(|handle| (submit, results, handle))
            })
            .collect();
        for batch in candidates.chunks(WIDTH) {
            let Some((first, rest)) = batch.split_first() else {
                break;
            };
            for (item, worker) in rest.iter().zip(&workers) {
                if let Some((submit, ..)) = worker {
                    let _ = submit.send(item);
                }
            }
            let mut more = retain(first, prepare(first));
            for (item, worker) in rest.iter().zip(&workers) {
                let result = match worker {
                    // A panicked helper disconnects its queues. Leave its
                    // missing work to authoritative sequential preparation.
                    Some((_, results, _)) => results.recv().ok(),
                    None => Some(prepare(item)),
                };
                if let Some(result) = result {
                    more &= retain(item, result);
                }
            }
            if !more {
                break;
            }
        }
        for (submit, _, handle) in workers.into_iter().flatten() {
            drop(submit);
            let _ = handle.join();
        }
    });
}

fn compute_engine_preparation(
    source: &str,
    module_path: &str,
    source_language: SourceLanguage,
    explicit: Option<ModuleKind>,
    graph_input_hash: &str,
    parser_options: &ParserOptions,
) -> Result<EnginePreparationOutput> {
    let prepared = prepare_source_entry_for_public_entrypoints(
        source,
        module_path,
        "captured-module-preparation",
        graph_input_hash,
        "franken-node.engine-source-preparation.v1",
    )
    .map_err(|_| {
        error(
            "ERR_MODULE_ENGINE_NORMALIZATION",
            "the engine could not normalize captured source",
        )
    })?;
    if prepared.source_ingestion.ts_capability_intent_count != 0 {
        // ModuleRecord has no slot for a TS capability-intent witness.
        // Never erase hostcall annotations while dropping their authority
        // obligations. A future ingestion contract can transport them.
        return Err(error(
            "ERR_MODULE_ENGINE_CAPABILITY_METADATA",
            "typed capability intents require an engine ingestion witness contract",
        ));
    }
    if source_language == SourceLanguage::JavaScript
        && prepared.source_ingestion.source_language
            != frankenengine_engine::ts_normalization::SourceLanguage::JavaScript
    {
        // The public engine API also accepts an inferred TS/hostcall DSL.
        // A Node-mode .js capture must not silently switch languages just
        // because an engine heuristic recognizes type-like source text.
        return Err(error(
            "ERR_MODULE_ENGINE_SOURCE_LANGUAGE",
            "JavaScript source cannot be implicitly reclassified as TypeScript",
        ));
    }
    let normalized = prepared.prepared_source;
    if normalized.len() > MAX_PREPARED_SOURCE_BYTES {
        return Err(preparation_limit());
    }
    // Release the normalizer's duplicate text before parsing. The registry
    // supplies the same immutable bytes used to compute this result.
    let (normalization_witness, source_map) = prepared
        .normalization_output
        .map(|output| (Some(output.witness), output.source_map))
        .unwrap_or_default();
    let replacement = (normalized != source).then_some(normalized);
    let kind = detect_kind_with_options(
        replacement.as_deref().unwrap_or(source),
        explicit,
        parser_options,
    )?;
    let output = EnginePreparationOutput {
        kind,
        replacement,
        source_ingestion: prepared.source_ingestion,
        normalization_witness,
        source_map,
    };
    if output.metadata_bytes() > MAX_PREPARED_METADATA_BYTES {
        return Err(preparation_limit());
    }
    Ok(output)
}

pub(super) struct SourcePreparer {
    prepared: PreparedSources,
    expected: Option<ExpectedRoutes>,
    precomputed: BTreeMap<String, PrecomputedPreparation>,
    precomputed_bytes: usize,
    parser: tree_sitter::Parser,
    parser_options: ParserOptions,
    scan_budget: Budget,
    retained_bytes: usize,
    retained_metadata_bytes: usize,
}

impl Default for SourcePreparer {
    fn default() -> Self {
        Self::with_parser_options(ParserOptions::default())
    }
}

impl SourcePreparer {
    pub(super) fn with_parser_options(parser_options: ParserOptions) -> Self {
        Self {
            prepared: PreparedSources::default(),
            expected: None,
            precomputed: BTreeMap::new(),
            precomputed_bytes: 0,
            parser: tree_sitter::Parser::new(),
            parser_options,
            scan_budget: Budget::default(),
            retained_bytes: 0,
            retained_metadata_bytes: 0,
        }
    }

    pub(super) fn finish(self) -> PreparedSources {
        self.prepared
    }

    /// Precompute pure engine preparation in batches of at most four modules.
    /// The cache includes normalized sources, maps and witnesses in its bound;
    /// saturation stops speculation and leaves later work to ordinary prepare.
    /// Results and errors are consumed in exact `report.modules` order, so
    /// cache capacity and thread availability cannot change admission.
    pub(super) fn precompute_parallel(&mut self, graph: &CapturedModuleGraph) {
        self.precompute_parallel_with_budget(graph, MAX_PRECOMPUTED_BYTES);
    }

    fn precompute_parallel_with_budget(&mut self, graph: &CapturedModuleGraph, cache_limit: usize) {
        let report = graph.report();
        if report.modules.len() < 2 || self.precomputed_bytes >= cache_limit {
            return;
        }
        let max_source_bytes = self.parser_options.budget.max_source_bytes;
        let mut seen_paths = BTreeSet::<&str>::new();
        let mut candidates: Vec<(&str, &str, SourceLanguage, Option<ModuleKind>)> = Vec::new();
        for module in &report.modules {
            if !seen_paths.insert(module.id.path.as_str()) {
                continue;
            }
            if module.source_language == SourceLanguage::Json {
                continue;
            }
            let Some(bytes) = graph.source_bytes(&module.id) else {
                continue;
            };
            let Ok(source) = std::str::from_utf8(bytes) else {
                continue;
            };
            let Ok(source_bytes) = u64::try_from(source.len()) else {
                continue;
            };
            if source_bytes > max_source_bytes {
                continue;
            }
            let Ok(explicit) = captured_kind(module) else {
                continue;
            };
            let has_hashbang = source
                .strip_prefix('\u{feff}')
                .unwrap_or(source)
                .starts_with("#!");
            if module.source_language == SourceLanguage::JavaScript
                && !has_hashbang
                && explicit.is_some()
            {
                continue;
            }
            candidates.push((
                module.id.path.as_str(),
                source,
                module.source_language,
                explicit,
            ));
        }
        if candidates.len() < 2 {
            return;
        }
        let graph_input_hash = report.input_hash.as_str();
        prepare_batches(
            &candidates,
            |&(path, source, lang, explicit)| {
                compute_engine_preparation(
                    source,
                    path,
                    lang,
                    explicit,
                    graph_input_hash,
                    &self.parser_options,
                )
            },
            |(path, ..), result| {
                let bytes = std::mem::size_of::<PrecomputedPreparation>()
                    .saturating_add(path.len())
                    .saturating_add(match &result {
                        Ok(output) => output.metadata_bytes().saturating_add(
                            output.replacement.as_ref().map_or(0, String::capacity),
                        ),
                        Err(error) => error.detail.capacity(),
                    });
                let total = self.precomputed_bytes.saturating_add(bytes);
                if total > cache_limit {
                    return false;
                }
                if !self.precomputed.contains_key(*path) {
                    self.precomputed
                        .insert((*path).to_owned(), PrecomputedPreparation { result, bytes });
                    self.precomputed_bytes = total;
                }
                self.precomputed_bytes < cache_limit
            },
        );
    }

    /// Called only after independent pin and closed-graph admission.
    pub(super) fn prepare(
        &mut self,
        module: &SourceModule,
        source: &str,
        report: &SourceGraphReport,
    ) -> Result<ModuleKind> {
        // Bound the original UTF-8 source before normalization can erase type
        // declarations or a zero-transform path can return. The normalized
        // source remains subject to the parser budget below as well.
        let source_bytes = u64::try_from(source.len())
            .map_err(|_| parser_failure(ParseErrorCode::SourceTooLarge))?;
        if source_bytes > self.parser_options.budget.max_source_bytes {
            return Err(parser_failure(ParseErrorCode::SourceTooLarge));
        }
        let explicit = captured_kind(module)?;
        let has_hashbang = source
            .strip_prefix('\u{feff}')
            .unwrap_or(source)
            .starts_with("#!");
        if module.source_language == SourceLanguage::JavaScript
            && !has_hashbang
            && let Some(kind) = explicit
        {
            return Ok(kind);
        }

        if self.expected.is_none() {
            self.expected = Some(expected_routes(report)?);
        }
        let index = self.expected.as_ref().ok_or_else(invalid_preparation)?;
        let expected = index
            .modules
            .get(&module.id)
            .ok_or_else(invalid_preparation)?;
        if module.source_language == SourceLanguage::Json {
            if !index.json_admitted.contains(&module.id) || !expected.is_empty() {
                return Err(error(
                    "ERR_MODULE_ENGINE_JSON_IMPORT",
                    "captured JSON requires require() or static imports with type=json; entrypoints, untyped imports and dynamic JSON are not admitted",
                ));
            }
            // The graph has already validated and pinned the original JSON.
            // Its value belongs to the engine's intrinsic JSON loader, not to
            // JavaScript source normalization or the guest-visible JSON object.
            // Retain no transformed copy and invent no JS-ingestion report.
            return Ok(ModuleKind::Json);
        }
        if let Some(prepared) = self.prepared.modules.get(&module.id.path) {
            if prepared.language != module.source_language
                || prepared.format_hint != module.format_hint
                || prepared.original_sha256 != module.content_sha256
                || &prepared.routes != expected
            {
                return Err(invalid_preparation());
            }
            return Ok(prepared.summary.kind);
        }

        let output = match self.precomputed.remove(&module.id.path) {
            Some(precomputed) => {
                self.precomputed_bytes -= precomputed.bytes;
                precomputed.result?
            }
            None => compute_engine_preparation(
                source,
                &module.id.path,
                module.source_language,
                explicit,
                &report.input_hash,
                &self.parser_options,
            )?,
        };
        let metadata_bytes = output.metadata_bytes();
        let EnginePreparationOutput {
            kind,
            replacement,
            source_ingestion,
            normalization_witness,
            source_map,
        } = output;
        let routes = if let Some(normalized) = replacement.as_deref() {
            // Reuse the production graph scanner without a Resolver or any
            // filesystem authority. A transform cannot add a dependency or
            // erase a runtime side-effect dependency from a reviewed graph.
            let prepared_routes = scanned_routes(
                &mut self.parser,
                normalized,
                SourceLanguage::JavaScript,
                &module.id,
                &mut self.scan_budget,
            )?;
            if expected.iter().any(|route| route.6) {
                // A derived load's wire request is its physical filename;
                // the scanner instead retains the originating lookup recipe
                // and whether its value is nested or stored in a const binding.
                // Normalization may move source offsets, so compare those
                // recipes from the pinned original bytes with the prepared
                // source. Never re-resolve a package or consult the live host.
                let original_routes = scanned_routes(
                    &mut self.parser,
                    source,
                    module.source_language,
                    &module.id,
                    &mut self.scan_budget,
                )?;
                if !original_routes.iter().any(|route| route.6)
                    || original_routes != prepared_routes
                    || !original_routes
                        .iter()
                        .filter(|route| !route.6)
                        .eq(expected.iter().filter(|route| !route.6))
                {
                    return Err(error(
                        "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT",
                        "engine normalization changed a captured filename lookup or load recipe",
                    ));
                }
                expected.clone()
            } else {
                prepared_routes
            }
        } else {
            expected.clone()
        };
        if &routes != expected {
            return Err(error(
                "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT",
                "engine normalization changed the captured runtime dependency routes",
            ));
        }
        let retained_metadata_bytes = self
            .retained_metadata_bytes
            .checked_add(metadata_bytes)
            .filter(|bytes| *bytes <= MAX_PREPARED_METADATA_BYTES)
            .ok_or_else(preparation_limit)?;
        let prepared_source_bytes = replacement.as_deref().unwrap_or(source).len();
        if replacement.is_some() {
            self.retained_bytes = self
                .retained_bytes
                .checked_add(prepared_source_bytes)
                .filter(|bytes| *bytes <= MAX_PREPARED_SOURCE_BYTES)
                .ok_or_else(preparation_limit)?;
        }
        self.retained_metadata_bytes = retained_metadata_bytes;
        self.prepared.modules.insert(
            module.id.path.clone(),
            PreparedModule {
                source: replacement.map(String::into_boxed_str),
                summary: ModulePreparationSummary {
                    path: module.id.path.clone(),
                    kind,
                    prepared_source_bytes,
                    source_ingestion,
                    normalization_witness,
                    source_map,
                },
                language: module.source_language,
                format_hint: module.format_hint.clone(),
                original_sha256: module.content_sha256.clone(),
                routes,
            },
        );
        Ok(kind)
    }
}

/// Format selection uses only captured metadata and physical source identity.
/// In particular, .ts inherits its captured package scope, while .mts/.cts are
/// explicit. An absent or legacy unknown hint is not evidence of an unmarked
/// package: only the resolver's typescript_unspecified observation permits
/// syntax detection. JSON additionally requires graph-wide attributed-route
/// admission above. JSX, declarations and addons need other contracts.
fn captured_kind(module: &SourceModule) -> Result<Option<ModuleKind>> {
    match (module.source_language, module.format_hint.as_str()) {
        (SourceLanguage::JavaScript, "module") => Ok(Some(ModuleKind::EsModule)),
        (SourceLanguage::JavaScript, "commonjs") => Ok(Some(ModuleKind::CommonJs)),
        (SourceLanguage::JavaScript, "script") => Ok(Some(ModuleKind::Script)),
        (SourceLanguage::JavaScript, "javascript_unspecified") => Ok(None),
        (SourceLanguage::Json, "json") if module.id.path.ends_with(".json") => {
            Ok(Some(ModuleKind::Json))
        }
        (SourceLanguage::TypeScript, _) if module.id.path.ends_with(".mts") => {
            Ok(Some(ModuleKind::EsModule))
        }
        (SourceLanguage::TypeScript, _) if module.id.path.ends_with(".cts") => {
            Ok(Some(ModuleKind::CommonJs))
        }
        (SourceLanguage::TypeScript, "module") if module.id.path.ends_with(".ts") => {
            Ok(Some(ModuleKind::EsModule))
        }
        (SourceLanguage::TypeScript, "commonjs") if module.id.path.ends_with(".ts") => {
            Ok(Some(ModuleKind::CommonJs))
        }
        (SourceLanguage::TypeScript, "typescript_unspecified")
            if module.id.path.ends_with(".ts") =>
        {
            Ok(None)
        }
        _ => Err(error(
            "ERR_MODULE_REGISTRY_FORMAT",
            "engine preparation requires a captured JavaScript, TypeScript or JSON module format",
        )),
    }
}

struct ExpectedRoutes {
    modules: BTreeMap<ModuleId, Routes>,
    json_admitted: BTreeSet<ModuleId>,
}

fn scanned_routes(
    parser: &mut tree_sitter::Parser,
    source: &str,
    language: SourceLanguage,
    module: &ModuleId,
    budget: &mut Budget,
) -> Result<Routes> {
    let (loads, notices, analyzed) = scan(parser, source.as_bytes(), language, budget)?;
    if !analyzed || !notices.is_empty() {
        return Err(error(
            "ERR_MODULE_ENGINE_DEPENDENCY_DRIFT",
            "prepared source no longer has a closed analyzable dependency surface",
        ));
    }
    let mut routes = Routes::new();
    for load in loads {
        if load.type_only {
            if matches!(language, SourceLanguage::JavaScript) {
                return Err(invalid_preparation());
            }
            continue;
        }
        let search = load.commonjs_search(module)?;
        let specifier = load.specifier.ok_or_else(invalid_preparation)?;
        let specifier = if load.normalized_dirname_request {
            normalized_dirname_specifier(module, &specifier)?
        } else {
            specifier
        };
        routes.insert((
            specifier,
            request_style(load.kind),
            load.import_attributes,
            search,
            load.dirname_request,
            load.normalized_dirname_request,
            load.resolved_filename_request.is_some(),
            load.resolved_filename_binding.is_some(),
        ));
    }
    Ok(routes)
}

fn expected_routes(report: &SourceGraphReport) -> Result<ExpectedRoutes> {
    let mut routes: BTreeMap<_, _> = report
        .modules
        .iter()
        .map(|module| (module.id.clone(), Routes::new()))
        .collect();
    // Index incoming JSON modes together with outgoing routes once, rather
    // than rescanning all edges for every data file or alias. Never collapse
    // require and import based on a shared physical path or content hash.
    let mut json_admitted: BTreeSet<_> = report
        .modules
        .iter()
        .filter(|module| {
            module.source_language == SourceLanguage::Json
                && module.id != report.resolved_entrypoint
        })
        .map(|module| module.id.clone())
        .collect();
    let mut required = BTreeSet::new();
    for edge in &report.edges {
        if edge.state == EdgeState::TypeOnly {
            continue;
        }
        let importer = routes
            .get_mut(&edge.importer)
            .ok_or_else(invalid_preparation)?;
        let specifier = edge.specifier.as_ref().ok_or_else(invalid_preparation)?;
        importer.insert((
            specifier.clone(),
            request_style(edge.kind),
            edge.import_attributes.clone(),
            edge.commonjs_search.clone(),
            edge.dirname_request,
            edge.normalized_dirname_request,
            edge.resolved_filename_request.is_some(),
            edge.resolved_filename_binding.is_some(),
        ));
        if matches!(
            edge.kind,
            LoadKind::RequireResolve | LoadKind::ImportMetaResolve
        ) {
            continue;
        }
        if let Some(target) = &edge.target {
            let admitted = (edge.kind == LoadKind::Require && edge.import_attributes.is_empty())
                || (matches!(
                    edge.kind,
                    LoadKind::StaticImport | LoadKind::Reexport | LoadKind::DynamicImport
                ) && edge.import_attributes.len() == 1
                    && edge.import_attributes.get("type").map(String::as_str) == Some("json"));
            if admitted {
                required.insert(target.clone());
            } else {
                json_admitted.remove(target);
            }
        }
    }
    json_admitted.retain(|id| required.contains(id));
    Ok(ExpectedRoutes {
        modules: routes,
        json_admitted,
    })
}

fn request_style(kind: LoadKind) -> RequestStyle {
    match kind {
        LoadKind::Require => RequestStyle::Require,
        LoadKind::RequireResolve => RequestStyle::RequireResolve,
        LoadKind::ImportMetaResolve => RequestStyle::ImportMetaResolve,
        LoadKind::StaticImport | LoadKind::Reexport | LoadKind::DynamicImport => {
            RequestStyle::Import
        }
    }
}

/// Node's syntax detection asks whether source parses as a CommonJS function
/// body, not as a Script (which would wrongly reject top-level return). The
/// standard wrapper parameters also expose lexical redeclaration conflicts.
/// Only detection uses this wrapper; delivered source is never wrapped here.
/// All grammar and early-error decisions belong to the actual engine parser.
#[cfg(test)]
fn detect_kind(source: &str, explicit: Option<ModuleKind>) -> Result<ModuleKind> {
    detect_kind_with_options(source, explicit, &ParserOptions::default())
}

/// Share the captured-module parser's bounded format detection with native
/// entrypoint execution. Callers retain the original source for ingestion.
pub fn detect_kind_with_options(
    source: &str,
    explicit: Option<ModuleKind>,
    options: &ParserOptions,
) -> Result<ModuleKind> {
    if matches!(explicit, Some(ModuleKind::Json | ModuleKind::NativeBuiltin)) {
        return Err(error(
            "ERR_MODULE_REGISTRY_FORMAT",
            "native JSON and builtin descriptors cannot enter JavaScript format detection",
        ));
    }
    let parser = CanonicalEs2020Parser;
    if explicit == Some(ModuleKind::Script) {
        return parser
            .parse_module_file_with_options(source, ParseGoal::Script, options)
            .map(|_| ModuleKind::Script)
            .map_err(|failure| parser_failure(failure.code));
    }
    if explicit != Some(ModuleKind::EsModule) {
        let wrapper = format!(
            "(function(exports, require, module, __filename, __dirname) {{\n{source}\n}});"
        );
        // ParserInput accepts owned String and &str, not &String. Moving the
        // temporary wrapper also avoids another full source-buffer copy.
        match parser.parse_with_options(wrapper, ParseGoal::Script, options) {
            Ok(_) => return Ok(ModuleKind::CommonJs),
            Err(failure)
                if matches!(
                    failure.code,
                    ParseErrorCode::InvalidGoal
                        | ParseErrorCode::InvalidSyntax
                        | ParseErrorCode::UnsupportedSyntax
                        | ParseErrorCode::StrictModeWithStatement
                        | ParseErrorCode::AwaitOutsideAsync
                ) => {}
            // Resource/input failure is not evidence of ESM syntax. In
            // particular, a source may fit a module budget while its CommonJS
            // wrapper does not. Retrying would silently select another format.
            Err(failure) => return Err(parser_failure(failure.code)),
        }
    }
    if explicit != Some(ModuleKind::CommonJs) {
        return parser
            .parse_module_file_with_options(source, ParseGoal::Module, options)
            .map(|_| ModuleKind::EsModule)
            .map_err(|failure| parser_failure(failure.code));
    }
    Err(parser_failure(ParseErrorCode::InvalidGoal))
}

/// A link failure may coincide with an early error in the entry module.
/// A grammar violation or an unbound local export precedes dependency
/// resolution. A parser limit, unsupported feature or unknown goal proves
/// nothing about that ordering.
pub(super) fn confirmed_module_early_error(
    source: &str,
    options: &ParserOptions,
) -> Option<CaptureError> {
    use frankenengine_engine::static_semantics::{StaticErrorKind, analyze};

    let failure = match CanonicalEs2020Parser.parse_module_file_with_options(
        source,
        ParseGoal::Module,
        options,
    ) {
        Err(failure) => failure,
        Ok(tree) => {
            let has_exports = tree.body.iter().any(|statement| {
                matches!(statement, frankenengine_engine::ast::Statement::Export(_))
            });
            let unbound = has_exports
                && analyze(&tree)
                    .errors
                    .iter()
                    .any(|error| error.kind == StaticErrorKind::UndeclaredExport);
            return unbound.then(|| parser_failure(ParseErrorCode::InvalidSyntax));
        }
    };
    matches!(
        failure.code,
        ParseErrorCode::InvalidSyntax
            | ParseErrorCode::StrictModeWithStatement
            | ParseErrorCode::AwaitOutsideAsync
            | ParseErrorCode::InvalidClassElementName
    )
    .then(|| parser_failure(failure.code))
}

fn parser_failure(code: ParseErrorCode) -> CaptureError {
    if matches!(
        code,
        ParseErrorCode::SourceTooLarge | ParseErrorCode::BudgetExceeded
    ) {
        return error(
            "ERR_MODULE_ENGINE_PARSE_LIMIT",
            "engine source-format detection exceeded its parser budget",
        );
    }
    error(
        "ERR_MODULE_ENGINE_PARSE",
        "captured source is not accepted by the engine in its selected module format",
    )
}

fn invalid_preparation() -> CaptureError {
    error(
        "ERR_MODULE_ENGINE_PREPARATION",
        "captured source preparation is inconsistent with the sealed graph",
    )
}

fn preparation_limit() -> CaptureError {
    error(
        "ERR_MODULE_ENGINE_PREPARATION_LIMIT",
        "engine-prepared source or normalization metadata exceeds its retained budget",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_engine::parser::ParserBudget;

    #[test]
    fn preparation_reuses_helpers_and_drains_partial_batches_in_order() {
        let inputs: Vec<_> = (0..129).collect();
        let mut results = Vec::new();
        let mut threads = std::collections::HashSet::new();
        prepare_batches(
            &inputs,
            |&value| (std::thread::current().id(), value * value),
            |&input, (id, square)| {
                threads.insert(id);
                results.push((input, square));
                true
            },
        );
        assert!(threads.contains(&std::thread::current().id()));
        assert!(threads.len() <= 4, "started {} threads", threads.len());
        assert_eq!(results.len(), 129);
        for (index, (input, square)) in results.into_iter().enumerate() {
            assert_eq!(input, index);
            assert_eq!(square, index * index);
        }
    }

    #[test]
    fn saturated_preparation_finishes_only_the_current_batch() {
        let started = std::sync::Mutex::new(Vec::new());
        let mut visited = Vec::new();
        prepare_batches(
            &(0..13).collect::<Vec<_>>(),
            |&input| started.lock().unwrap().push(input),
            |&input, ()| {
                visited.push(input);
                input != 5
            },
        );
        let mut started = started.into_inner().unwrap();
        started.sort_unstable();
        assert_eq!(started, (0..8).collect::<Vec<_>>());
        assert_eq!(visited, started);
    }

    #[test]
    fn a_failed_preparation_worker_cannot_supply_or_shift_a_later_result() {
        let caller = std::thread::current().id();
        let mut results = Vec::new();
        prepare_batches(
            &(0..14).collect::<Vec<_>>(),
            |&input| {
                if input == 5 && std::thread::current().id() != caller {
                    panic!("interrupted speculative preparation");
                }
                input
            },
            |&input, result| {
                results.push((input, result));
                true
            },
        );
        // A failed spawn runs inline. Otherwise the disconnected helper's
        // column must be absent and prepared by the ordinary admission path.
        let inline = results.iter().any(|&(input, _)| input == 5);
        let expected: Vec<_> = (0..14)
            .filter(|&i| inline || !matches!(i, 5 | 9 | 13))
            .map(|i| (i, i))
            .collect();
        assert_eq!(results, expected);
    }

    fn source_budget(bytes: usize) -> ParserOptions {
        ParserOptions {
            budget: ParserBudget {
                max_source_bytes: u64::try_from(bytes).unwrap(),
                ..ParserBudget::default()
            },
            ..ParserOptions::default()
        }
    }

    fn source_module(path: &str, language: SourceLanguage, format: &str) -> SourceModule {
        SourceModule {
            id: ModuleId {
                path: path.into(),
                url_suffix: String::new(),
            },
            content_sha256: String::new(),
            content_bytes: 0,
            format_hint: format.into(),
            source_language: language,
            analyzed: true,
        }
    }

    #[test]
    fn stored_filename_recipes_preserve_their_origin_when_type_offsets_change() {
        let module = ModuleId {
            path: "src/app.cts".into(),
            url_suffix: String::new(),
        };
        let routes = |source: &str, language| {
            scanned_routes(
                &mut tree_sitter::Parser::new(),
                source,
                language,
                &module,
                &mut Budget::default(),
            )
        };
        let typed = routes(
            r#"
import type { Missing } from '../unread-types.d.ts';
const filename: string = require.resolve('./value.cjs');
module.exports = require(filename as string);
"#,
            SourceLanguage::TypeScript,
        )
        .unwrap();
        let prepared = routes(
            "const filename = require.resolve('./value.cjs'); module.exports = require(filename);",
            SourceLanguage::JavaScript,
        )
        .unwrap();
        assert_eq!(typed, prepared);
        assert_eq!(
            prepared.iter().filter(|route| route.6 && route.7).count(),
            1
        );
        let nested = routes(
            "module.exports = require(require.resolve('./value.cjs'));",
            SourceLanguage::JavaScript,
        )
        .unwrap();
        assert_ne!(
            prepared, nested,
            "normalization cannot replace a stored proof with a nested proof"
        );
        assert!(routes(
            "let filename = require.resolve('./value.cjs'); module.exports = require(filename);",
            SourceLanguage::JavaScript,
        ).is_err(), "normalization cannot turn an immutable filename into a mutable value");
    }

    #[test]
    fn captured_typescript_scope_selects_the_engine_parse_goal() {
        for (path, format, expected) in [
            ("app.ts", "module", Some(ModuleKind::EsModule)),
            ("app.ts", "commonjs", Some(ModuleKind::CommonJs)),
            ("app.ts", "typescript_unspecified", None),
            ("app.mts", "module", Some(ModuleKind::EsModule)),
            ("app.cts", "commonjs", Some(ModuleKind::CommonJs)),
        ] {
            let module = source_module(path, SourceLanguage::TypeScript, format);
            assert_eq!(captured_kind(&module).unwrap(), expected);
        }
    }

    #[test]
    fn unknown_scope_and_non_runtime_languages_cannot_enter_ts_preparation() {
        for (path, language, format) in [
            ("app.ts", SourceLanguage::TypeScript, "unknown"),
            (
                "app.ts",
                SourceLanguage::TypeScript,
                "javascript_unspecified",
            ),
            ("app.tsx", SourceLanguage::Tsx, "module"),
            ("app.d.ts", SourceLanguage::Declaration, "module"),
            ("app.json", SourceLanguage::Json, "module"),
        ] {
            let module = source_module(path, language, format);
            assert_eq!(
                captured_kind(&module).unwrap_err().code,
                "ERR_MODULE_REGISTRY_FORMAT"
            );
        }
    }

    #[test]
    fn file_modules_without_statements_keep_their_goal_and_source_budget() {
        for source in ["", " ", "\r\n\t", "\u{feff}", "/* empty */"] {
            assert_eq!(
                detect_kind_with_options(
                    source,
                    Some(ModuleKind::EsModule),
                    &source_budget(source.len()),
                )
                .unwrap(),
                ModuleKind::EsModule
            );
            assert_eq!(detect_kind(source, None).unwrap(), ModuleKind::CommonJs);
        }
        assert_eq!(
            detect_kind_with_options(" \t", Some(ModuleKind::EsModule), &source_budget(1))
                .unwrap_err()
                .code,
            "ERR_MODULE_ENGINE_PARSE_LIMIT"
        );
    }

    #[test]
    fn wrapper_budget_failure_cannot_relabel_commonjs_as_a_module() {
        let source = "const value=42;";
        let options = source_budget(source.len());
        // Establish that the tempting fallback would succeed. The wrapper
        // exceeds this exact source budget, which is not a syntax decision.
        assert!(
            CanonicalEs2020Parser
                .parse_with_options(source, ParseGoal::Module, &options)
                .is_ok()
        );
        for explicit in [None, Some(ModuleKind::CommonJs)] {
            assert_eq!(
                detect_kind_with_options(source, explicit, &options)
                    .unwrap_err()
                    .code,
                "ERR_MODULE_ENGINE_PARSE_LIMIT"
            );
        }
        assert_eq!(
            detect_kind_with_options(source, Some(ModuleKind::EsModule), &options).unwrap(),
            ModuleKind::EsModule
        );
    }

    #[test]
    fn explicit_module_budget_failure_is_distinct_and_source_free() {
        let source = "export const private_name=42;";
        let failure = detect_kind_with_options(
            source,
            Some(ModuleKind::EsModule),
            &source_budget(source.len() - 1),
        )
        .unwrap_err();
        assert_eq!(failure.code, "ERR_MODULE_ENGINE_PARSE_LIMIT");
        assert!(!failure.detail.contains("private_name"));
    }

    fn assert_original_typescript_budget(source: &str) -> String {
        use super::super::super::{GraphOptions, capture};
        use super::super::CapturedEngineResolver;

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(root.path(), "payload.mts", source);
        put_json_fixture(root.path(), "app.mjs", "import './payload.mts';");
        assert!(source.len() > 256);
        for entry in ["payload.mts", "app.mjs"] {
            let graph = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved);
            let pin = graph.report().input_hash.clone();
            CapturedEngineResolver::new_with_parser_options(
                graph,
                &pin,
                source_budget(source.len()),
            )
            .expect("the same graph must be admitted at the inclusive original byte limit");
            for bytes in [256, source.len() - 1] {
                let graph = capture(root.path(), entry, GraphOptions::default()).unwrap();
                let failure = CapturedEngineResolver::new_with_parser_options(
                    graph,
                    &pin,
                    source_budget(bytes),
                )
                .err()
                .expect("the original TypeScript input exceeds the budget");
                assert_eq!(failure.code, "ERR_MODULE_ENGINE_PARSE_LIMIT", "{entry}");
                assert!(!failure.detail.contains("private_padding"));
            }
        }
        let normalized = prepare_source_entry_for_public_entrypoints(
            source,
            "payload.mts",
            "source-byte-regression",
            "source-byte-regression",
            "source-byte-regression",
        )
        .unwrap()
        .prepared_source;
        assert!(!normalized.contains("private_padding"));
        assert!(normalized.contains("export const value = 1;"));
        normalized
    }

    #[test]
    fn typescript_erasure_cannot_hide_an_oversized_entry_or_dependency() {
        // Type-only imports disappear entirely. A check on normalized text
        // alone would accept both the entrypoint and transitive module.
        let source = format!(
            "import type {{ {} }} from './absent.d.ts';\nexport const value = 1;\n",
            "private_padding".repeat(512)
        );
        let normalized = assert_original_typescript_budget(&source);
        assert!(normalized.len() < 256);
        assert_eq!(
            detect_kind_with_options(&normalized, Some(ModuleKind::EsModule), &source_budget(256))
                .unwrap(),
            ModuleKind::EsModule
        );
    }

    #[test]
    fn typescript_erased_alias_keeps_offsets_and_original_byte_limit() {
        // The type eraser blanks declarations in place to keep source offsets.
        let source = format!(
            "type PrivatePadding = \"{}\";\nexport const value = 1;\n",
            "private_padding".repeat(512)
        );
        let normalized = assert_original_typescript_budget(&source);
        assert_eq!(normalized.find("export const"), source.find("export const"));
        assert_eq!(
            detect_kind_with_options(&normalized, Some(ModuleKind::EsModule), &source_budget(256))
                .unwrap_err()
                .code,
            "ERR_MODULE_ENGINE_PARSE_LIMIT"
        );
    }

    #[test]
    fn original_source_byte_budget_is_inclusive_and_counts_utf8_for_every_kind() {
        use super::super::super::{GraphOptions, capture};

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(root.path(), "app.cjs", "require('./input.json');");
        for (path, source, expected) in [
            (
                "input.mts",
                "export const value: string = \"é😀\";\n",
                ModuleKind::EsModule,
            ),
            (
                "input.mjs",
                "export const value = \"é😀\";\n",
                ModuleKind::EsModule,
            ),
            ("input.json", "{\"value\":\"é😀\"}", ModuleKind::Json),
        ] {
            put_json_fixture(root.path(), path, source);
            let entry = if expected == ModuleKind::Json {
                "app.cjs"
            } else {
                path
            };
            let graph = capture(root.path(), entry, GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved);
            let module = graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == path)
                .unwrap();
            let mut preparer = SourcePreparer::with_parser_options(source_budget(source.len()));
            assert_eq!(
                preparer.prepare(module, source, graph.report()).unwrap(),
                expected
            );
            // Repeated preparation must also preserve the inclusive boundary.
            assert_eq!(
                preparer.prepare(module, source, graph.report()).unwrap(),
                expected
            );
            for limit in [source.len() - 1, source.chars().count()] {
                let failure = SourcePreparer::with_parser_options(source_budget(limit))
                    .prepare(module, source, graph.report())
                    .unwrap_err();
                assert_eq!(
                    failure.code, "ERR_MODULE_ENGINE_PARSE_LIMIT",
                    "{path}: {limit}"
                );
            }
        }
    }

    #[test]
    fn syntax_fallback_preserves_explicit_commonjs_boundaries() {
        let source = "export const answer=42;";
        assert_eq!(detect_kind(source, None).unwrap(), ModuleKind::EsModule);
        assert_eq!(
            detect_kind(source, Some(ModuleKind::CommonJs))
                .unwrap_err()
                .code,
            "ERR_MODULE_ENGINE_PARSE"
        );
        assert_eq!(
            detect_kind("return 42;", None).unwrap(),
            ModuleKind::CommonJs
        );
    }

    #[test]
    fn native_json_preserves_captured_text_without_reconstructing_values_or_code() {
        use super::super::super::{GraphOptions, capture};
        use super::super::CapturedEngineResolver;
        use frankenengine_engine::capability::RuntimeCapability;
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, ModuleResolver, ModuleSyntax, ResolutionContext,
        };

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(root.path(), "app.cjs", "require('./data.json');");
        let policy = CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]));
        for text in [
            "null",
            "false",
            "-0",
            "9007199254740993",
            r#"{"same":1,"same":2,"__proto__":{"value":7}}"#,
            r#"{"text":"\"); require('unseen'); //","type":"const x: number = 1"}"#,
            r#"["line\nfeed","slash\\","\u0000","\ud83d\ude00"]"#,
            "{\"unicode\":\"é\u{2028}\u{2029}😀\"}",
            "\u{feff}{\"answer\":42}",
        ] {
            put_json_fixture(root.path(), "data.json", text);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved);
            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            let outcomes = resolver
                .resolve_chain(
                    &resolver.entry_request(),
                    &ResolutionContext::new("trace", "decision", "policy"),
                    &policy,
                )
                .unwrap();
            assert_eq!(outcomes.len(), 2);
            let record = &outcomes[1].module.record;
            assert_eq!(record.syntax, ModuleSyntax::Json);
            // The engine receives the original JSON, including duplicate keys,
            // numeric spelling and escapes, without a generated JavaScript wrapper.
            assert_eq!(record.source, text);
            assert!(record.dependencies.is_empty());
            assert_eq!(outcomes[1].module.content_hash, record.canonical_hash());
            assert_eq!(resolver.preparation_reports().count(), 0);
        }
    }

    #[test]
    fn native_data_kinds_cannot_enter_javascript_format_detection() {
        for kind in [ModuleKind::Json, ModuleKind::NativeBuiltin] {
            let failure =
                detect_kind_with_options("{}", Some(kind), &source_budget(0)).unwrap_err();
            assert_eq!(failure.code, "ERR_MODULE_REGISTRY_FORMAT");
        }
    }

    fn put_json_fixture(root: &std::path::Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn require_json_dependency_uses_engine_record_and_preserves_the_original_pin() {
        use super::super::super::{GraphOptions, capture};
        use super::super::CapturedEngineResolver;
        use frankenengine_engine::capability::RuntimeCapability;
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, ModuleResolver, ModuleSyntax, ResolutionContext,
        };
        use sha2::{Digest, Sha256};

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(
            root.path(),
            "app.cjs",
            "module.exports=require('./data.json');",
        );
        let json = r#"{"answer":42}"#;
        put_json_fixture(root.path(), "data.json", json);
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved);
        let pin = graph.report().input_hash.clone();
        let original_hash = hex::encode(Sha256::digest(json.as_bytes()));
        assert_eq!(
            graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == "data.json")
                .unwrap()
                .content_sha256,
            original_hash
        );
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]));
        let outcomes = resolver
            .resolve_chain(
                &resolver.entry_request(),
                &ResolutionContext::new("trace", "decision", "policy"),
                &policy,
            )
            .unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[1].module.record.syntax, ModuleSyntax::Json);
        assert_eq!(outcomes[1].module.record.source, json);
        assert_eq!(
            hex::encode(Sha256::digest(outcomes[1].module.record.source.as_bytes())),
            original_hash
        );
        assert!(outcomes[1].module.record.dependencies.is_empty());
        assert_eq!(
            outcomes[1].module.content_hash,
            outcomes[1].module.record.canonical_hash()
        );
        assert_eq!(resolver.summary().graph_input_hash, pin);
        assert_eq!(resolver.preparation_reports().count(), 0);
        assert!(!resolver.summary().execution_performed);
        assert!(!resolver.summary().policy_admission_performed);
    }

    #[test]
    fn untyped_json_imports_or_entrypoints_cannot_borrow_an_admitted_route() {
        use super::super::super::{GraphOptions, capture};
        use super::super::CapturedEngineResolver;

        for source in [
            "import value from './data.json';",
            "import('./data.json');",
            "export { default } from './data.json';",
            "require('./data.json'); import('./data.json');",
            "import('./data.json'); require('./data.json');",
            "require('./data.json'); import('./data.json?other');",
            "import value from './data.json' with {type:'json'}; import './data.json';",
            "import value from './data.json' with {type:'json'}; export {default} from './data.json';",
            "import value from './data.json' with {type:'json'}; import('./data.json');",
            "import value from './data.json' with {type:'text'};",
            "import value from './data.json' with {type:'json', extra:'unsupported'};",
            "import('./data.json', {with:{type:'text'}});",
            "import('./data.json', {with:{type:'json', extra:'unsupported'}});",
            "import('./data.json', {with:{type:'json'}}); import('./data.json');",
            "import('./data.json'); import('./data.json', {with:{type:'json'}});",
        ] {
            let root = tempfile::tempdir().unwrap();
            put_json_fixture(root.path(), "app.mjs", source);
            put_json_fixture(root.path(), "data.json", "{}");
            let graph = capture(root.path(), "app.mjs", GraphOptions::default()).unwrap();
            assert!(graph.report().fully_resolved, "{source}");
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_ENGINE_JSON_IMPORT",
                "{source}"
            );
        }
        let root = tempfile::tempdir().unwrap();
        put_json_fixture(root.path(), "data.json", "{}");
        let graph = capture(root.path(), "data.json", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_ENGINE_JSON_IMPORT"
        );
    }

    #[test]
    fn static_and_dynamic_json_routes_survive_typescript_normalization_with_exact_attributes() {
        use super::super::super::{GraphOptions, capture};
        use super::super::CapturedEngineResolver;
        use frankenengine_engine::capability::RuntimeCapability;
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, ModuleResolver, ModuleSyntax, ResolutionContext,
        };

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(
            root.path(),
            "app.mts",
            r#"
import data from './data.json' with {type:'json'};
export {default as forwarded} from './data.json' with {'type':'json'};
const pending = import('./data.json', {with:{type:'json'}});
const answer: number=data.answer;
export {answer};
"#,
        );
        let json = "\u{feff}{\"answer\":42}";
        put_json_fixture(root.path(), "data.json", json);
        let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
        assert!(graph.report().fully_resolved, "{:?}", graph.report());
        let pin = graph.report().input_hash.clone();
        let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
        let policy = CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]));
        let records = resolver
            .resolve_chain(
                &resolver.entry_request(),
                &ResolutionContext::new("trace", "decision", "policy"),
                &policy,
            )
            .unwrap();
        assert_eq!(records.len(), 2);
        let entry = &records[0].module.record;
        assert_eq!(entry.syntax, ModuleSyntax::EsModule);
        assert!(!entry.source.contains(": number"));
        assert!(entry.source.contains("with {type:'json'}"));
        assert!(entry.source.contains("with {'type':'json'}"));
        assert!(entry.dependencies.iter().all(
            |dependency| dependency.import_attributes.get("type") == Some("json")
                && dependency.import_attributes.len() == 1
        ));
        assert_eq!(entry.dependencies.len(), 1);
        assert_eq!(records[1].module.record.syntax, ModuleSyntax::Json);
        assert_eq!(records[1].module.record.source, json);
        assert_eq!(resolver.summary().graph_input_hash, pin);
        let reports = resolver.preparation_reports().collect::<Vec<_>>();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].path, "app.mts");
        assert!(reports[0].normalization_witness.is_some());
    }

    #[test]
    fn invalid_json_and_transform_free_registry_keep_their_existing_barriers() {
        use super::super::super::{GraphOptions, capture, registry::PinnedModuleRegistry};
        use super::super::CapturedEngineResolver;

        let root = tempfile::tempdir().unwrap();
        put_json_fixture(root.path(), "app.cjs", "require('./data.json');");
        for json in ["{} trailing", "{\"a\":1,}", "// comment\n{}"] {
            put_json_fixture(root.path(), "data.json", json);
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            assert!(!graph.report().fully_resolved);
            let pin = graph.report().input_hash.clone();
            assert_eq!(
                CapturedEngineResolver::new(graph, &pin).err().unwrap().code,
                "ERR_MODULE_REGISTRY_INCOMPLETE"
            );
        }
        put_json_fixture(root.path(), "data.json", "{}");
        let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
        let pin = graph.report().input_hash.clone();
        assert_eq!(
            PinnedModuleRegistry::new(graph, &pin).err().unwrap().code,
            "ERR_MODULE_REGISTRY_FORMAT"
        );
    }

    mod json_graph {
        use super::super::super::super::{GraphOptions, capsule, capture};
        use super::super::super::CapturedEngineResolver;
        use super::{put_json_fixture as put, *};
        use frankenengine_engine::capability::RuntimeCapability;
        use frankenengine_engine::module_compatibility_matrix::CompatibilityMode;
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, ImportStyle, ModulePolicyHook, ModuleRecord, ModuleRequest,
            ModuleResolver, ModuleSyntax, ResolutionContext, ResolutionErrorCode, ResolutionResult,
        };
        use std::cell::Cell;

        fn granted() -> CapabilityPolicyHook {
            CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]))
        }
        fn context() -> ResolutionContext {
            ResolutionContext::new("trace", "decision", "policy")
        }
        fn resolver(root: &std::path::Path, entry: &str) -> CapturedEngineResolver {
            let graph = capture(root, entry, GraphOptions::default()).unwrap();
            let pin = graph.report().input_hash.clone();
            CapturedEngineResolver::new(graph, &pin).ok().unwrap()
        }

        #[test]
        fn npm_json_extension_index_main_and_manifest_routes_are_engine_loadable() {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "package.json", r#"{"type":"commonjs"}"#);
            put(
                root.path(),
                "app.cjs",
                "require('./value'); require('./data-dir'); require('data-package'); require('./package.json');",
            );
            put(root.path(), "value.json", r#"{"source":"extension"}"#);
            put(root.path(), "data-dir/index.json", r#"{"source":"index"}"#);
            put(
                root.path(),
                "node_modules/data-package/package.json",
                r#"{"main":"value.json"}"#,
            );
            put(
                root.path(),
                "node_modules/data-package/value.json",
                r#"{"source":"package"}"#,
            );
            let resolver = resolver(root.path(), "app.cjs");
            for (request, expected) in [
                ("./value", r#"{"source":"extension"}"#),
                ("./data-dir", r#"{"source":"index"}"#),
                ("data-package", r#"{"source":"package"}"#),
                ("./package.json", r#"{"type":"commonjs"}"#),
            ] {
                let request = ModuleRequest::new(request, ImportStyle::Require)
                    .with_referrer(resolver.entry_request().specifier)
                    .with_compatibility_mode(CompatibilityMode::NodeCompat);
                let outcome = resolver.resolve(&request, &context(), &granted()).unwrap();
                assert_eq!(outcome.module.record.source, expected);
                assert_eq!(outcome.module.record.syntax, ModuleSyntax::Json);
                assert_eq!(
                    outcome.module.content_hash,
                    outcome.module.record.canonical_hash()
                );
            }
            assert_eq!(resolver.preparation_reports().count(), 0);
        }

        struct ChangingPolicy {
            allow: Cell<bool>,
            calls: Cell<usize>,
        }
        impl ModulePolicyHook for ChangingPolicy {
            fn authorize(
                &self,
                request: &ModuleRequest,
                record: &ModuleRecord,
                context: &ResolutionContext,
            ) -> ResolutionResult<()> {
                self.calls.set(self.calls.get() + 1);
                let capabilities = if self.allow.get() {
                    BTreeSet::from([RuntimeCapability::ModuleLoad])
                } else {
                    BTreeSet::new()
                };
                CapabilityPolicyHook::new(capabilities).authorize(request, record, context)
            }
        }

        #[test]
        fn shared_json_in_a_cycle_retains_original_data_and_rechecks_each_load() {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "require('./dep.cjs'); require('./value.json'); require('./value');",
            );
            put(
                root.path(),
                "dep.cjs",
                "require('./app.cjs'); module.exports=require('./value.json');",
            );
            put(root.path(), "value.json", r#"{"private_label":42}"#);
            let resolver = resolver(root.path(), "app.cjs");
            let policy = ChangingPolicy {
                allow: Cell::new(true),
                calls: Cell::new(0),
            };
            let outputs = resolver
                .resolve_chain(&resolver.entry_request(), &context(), &policy)
                .unwrap();
            assert_eq!(outputs.len(), 3);
            assert_eq!(policy.calls.get(), 6); // Entry plus five captured incoming routes.
            assert_eq!(resolver.preparation_reports().count(), 0);
            let request = ModuleRequest::new("./value.json", ImportStyle::Require)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            let mut before = resolver.resolve(&request, &context(), &policy).unwrap();
            let expected_hash = before.module.content_hash;
            before.module.record.source = "caller mutation".into();
            policy.allow.set(false);
            assert_eq!(
                resolver
                    .resolve(&request, &context(), &policy)
                    .unwrap_err()
                    .code,
                ResolutionErrorCode::PolicyDenied
            );
            policy.allow.set(true);
            let now = ResolutionContext::new("new-trace", "new-decision", "new-policy");
            let after = resolver.resolve(&request, &now, &policy).unwrap();
            assert_eq!(after.module.content_hash, expected_hash);
            assert_eq!(after.module.record.source, r#"{"private_label":42}"#);
            assert_eq!(after.module.record.syntax, ModuleSyntax::Json);
            assert_eq!(after.event.trace_id, "new-trace");
            assert_eq!(policy.calls.get(), 9);
            assert_eq!(resolver.preparation_reports().count(), 0);
            // Knowing the data module's ID is not authority for another route.
            let invented = ModuleRequest::new("./not-captured.json", ImportStyle::Require)
                .with_referrer(resolver.entry_request().specifier)
                .with_compatibility_mode(CompatibilityMode::NodeCompat);
            let preparations_before = resolver.preparation_reports().cloned().collect::<Vec<_>>();
            let failure = resolver.resolve(&invented, &now, &policy).unwrap_err();
            assert_eq!(failure.code, ResolutionErrorCode::UnsupportedSpecifier);
            assert!(failure.message.starts_with("ERR_MODULE_REGISTRY_ROUTE:"));
            assert_eq!(policy.calls.get(), 9);
            assert_eq!(
                resolver.preparation_reports().cloned().collect::<Vec<_>>(),
                preparations_before
            );
        }

        #[test]
        fn contained_json_aliases_and_capsule_replay_preserve_physical_identity() {
            use super::super::super::super::super::SymlinkPolicy;
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "require('./alias.json'); require('./value.json');",
            );
            put(root.path(), "value.json", r#"{"original":true}"#);
            std::os::unix::fs::symlink("value.json", root.path().join("alias.json")).unwrap();
            let graph = capture(
                root.path(),
                "app.cjs",
                GraphOptions {
                    symlink_policy: SymlinkPolicy::Contained,
                    ..GraphOptions::default()
                },
            )
            .unwrap();
            assert_eq!(graph.report().modules.len(), 2);
            let pin = graph.report().input_hash.clone();
            let encoded = capsule::encode(&graph).unwrap();
            let live = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            let before = live
                .resolve_chain(&live.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(before.len(), 2);
            assert_eq!(before[1].module.record.syntax, ModuleSyntax::Json);
            assert_eq!(before[1].module.record.source, r#"{"original":true}"#);
            assert_eq!(live.preparation_reports().count(), 0);
            put(root.path(), "value.json", r#"{"replacement":true}"#);
            std::fs::rename(root.path().join("app.cjs"), root.path().join("moved.cjs")).unwrap();
            let graph = capsule::replay(encoded.bytes(), encoded.digest()).unwrap();
            let restored = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            assert_eq!(
                before,
                restored
                    .resolve_chain(&restored.entry_request(), &context(), &granted())
                    .unwrap()
            );
            assert_eq!(
                live.preparation_reports().collect::<Vec<_>>(),
                restored.preparation_reports().collect::<Vec<_>>()
            );
            assert_eq!(
                before,
                live.resolve_chain(&live.entry_request(), &context(), &granted())
                    .unwrap()
            );
        }

        #[test]
        fn native_json_does_not_consume_javascript_preparation_budget() {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "app.cjs",
                "require('./a.json'); require('./b.json');",
            );
            put(root.path(), "a.json", "{}");
            put(root.path(), "b.json", "[]");
            let graph = capture(root.path(), "app.cjs", GraphOptions::default()).unwrap();
            let a = graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == "a.json")
                .unwrap();
            let b = graph
                .report()
                .modules
                .iter()
                .find(|module| module.id.path == "b.json")
                .unwrap();
            let mut options = source_budget(2);
            options.budget.max_token_count = 0;
            options.budget.max_recursion_depth = 0;
            let mut preparer = SourcePreparer::with_parser_options(options);
            preparer.retained_bytes = MAX_PREPARED_SOURCE_BYTES;
            assert_eq!(
                preparer.prepare(a, "{}", graph.report()).unwrap(),
                ModuleKind::Json
            );
            assert_eq!(
                preparer.prepare(a, "{}", graph.report()).unwrap(),
                ModuleKind::Json
            );
            assert_eq!(
                preparer.prepare(b, "[]", graph.report()).unwrap(),
                ModuleKind::Json
            );
            assert!(preparer.prepared.modules.is_empty());
            assert_eq!(preparer.retained_bytes, MAX_PREPARED_SOURCE_BYTES);
            assert_eq!(preparer.finish().summaries().count(), 0);
        }

        #[test]
        fn chain_budget_counts_original_json_bytes_exactly() {
            let root = tempfile::tempdir().unwrap();
            let app = "require('./value.json');";
            let json = r#"{"escaped":"\"\\"}"#;
            put(root.path(), "app.cjs", app);
            put(root.path(), "value.json", json);
            let mut resolver = resolver(root.path(), "app.cjs");
            let outputs = resolver
                .resolve_chain(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            let delivered: usize = outputs
                .iter()
                .map(|outcome| outcome.module.record.source.len())
                .sum();
            assert_eq!(delivered, app.len() + json.len());
            resolver.chain_source_budget = delivered - 1;
            let failure = resolver
                .resolve_chain(&resolver.entry_request(), &context(), &granted())
                .unwrap_err();
            assert!(failure.message.contains("source budget"));
            resolver.chain_source_budget = delivered;
            assert_eq!(
                outputs,
                resolver
                    .resolve_chain(&resolver.entry_request(), &context(), &granted())
                    .unwrap()
            );
        }

        #[test]
        fn typed_commonjs_can_require_json_without_gaining_type_only_loads() {
            for entry in ["app.cts", "app.ts"] {
                let root = tempfile::tempdir().unwrap();
                put(root.path(), "package.json", r#"{"type":"commonjs"}"#);
                put(
                    root.path(),
                    entry,
                    "import type { Missing } from './absent.d.ts'; const data=require('./value.json'); const answer: number=data.answer; module.exports=answer;",
                );
                put(root.path(), "value.json", r#"{"answer":42}"#);
                let resolver = resolver(root.path(), entry);
                let outputs = resolver
                    .resolve_chain(&resolver.entry_request(), &context(), &granted())
                    .unwrap();
                assert_eq!(outputs.len(), 2);
                assert_eq!(outputs[0].module.record.syntax, ModuleSyntax::CommonJs);
                assert_eq!(outputs[1].module.record.syntax, ModuleSyntax::Json);
                assert_eq!(outputs[1].module.record.source, r#"{"answer":42}"#);
                assert!(!outputs[0].module.record.source.contains("absent.d.ts"));
                assert!(!outputs[0].module.record.source.contains(": number"));
                assert_eq!(outputs[0].module.record.dependencies.len(), 1);
                assert_eq!(
                    outputs[0].module.record.dependencies[0].specifier,
                    "./value.json"
                );
                assert_eq!(resolver.preparation_reports().count(), 1);
            }
        }

        #[test]
        fn precompute_parallel_matches_sequential_for_multi_file_js_and_preserves_errors() {
            let root = tempfile::tempdir().unwrap();
            put(
                root.path(),
                "node_modules/bench-pkg/package.json",
                r#"{"name":"bench-pkg","version":"1.0.0","main":"index.js"}"#,
            );
            put(
                root.path(),
                "node_modules/bench-pkg/index.js",
                "const a = require('./a.js'); const b = require('./b.js'); module.exports = a + b;",
            );
            put(
                root.path(),
                "node_modules/bench-pkg/a.js",
                "module.exports = 20;",
            );
            put(
                root.path(),
                "node_modules/bench-pkg/b.js",
                "module.exports = 22;",
            );
            put(
                root.path(),
                "app.js",
                "const v = require('bench-pkg'); module.exports = v;",
            );
            let graph = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
            assert_eq!(graph.report().modules.len(), 4);
            let pin = graph.report().input_hash.clone();

            // Verify parallel precomputation populates every unmarked .js module
            // and agrees identically with fresh sequential preparation.
            let mut parallel = SourcePreparer::default();
            parallel.precompute_parallel(&graph);
            assert_eq!(parallel.precomputed.len(), 4);
            let mut sequential = SourcePreparer::default();
            for module in &graph.report().modules {
                let source = std::str::from_utf8(graph.source_bytes(&module.id).unwrap()).unwrap();
                let par_kind = parallel.prepare(module, source, graph.report()).unwrap();
                let seq_kind = sequential.prepare(module, source, graph.report()).unwrap();
                assert_eq!(par_kind, seq_kind);
                assert_eq!(par_kind, ModuleKind::CommonJs);
            }
            assert_eq!(
                parallel.finish().summaries().collect::<Vec<_>>(),
                sequential.finish().summaries().collect::<Vec<_>>()
            );

            // End-to-end resolver path uses precompute_parallel cleanly.
            let res = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            let outputs = res
                .resolve_chain(&res.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(outputs.len(), 4);
            assert!(
                outputs
                    .iter()
                    .all(|outcome| outcome.module.record.syntax == ModuleSyntax::CommonJs)
            );

            // Parser-budget errors in parallel-precomputed modules still surface deterministically.
            let mut limited = ParserOptions::default();
            limited.budget.max_token_count = 1;
            let limited_graph = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
            let limited_pin = limited_graph.report().input_hash.clone();
            let mut limited_prep = SourcePreparer::with_parser_options(limited.clone());
            limited_prep.precompute_parallel(&limited_graph);
            assert_eq!(limited_prep.precomputed.len(), 4);
            assert!(limited_prep.precomputed.values().all(|cached| {
                cached
                    .result
                    .as_ref()
                    .is_err_and(|err| err.code == "ERR_MODULE_ENGINE_PARSE_LIMIT")
            }));
            let failure = CapturedEngineResolver::new_with_parser_options(
                limited_graph,
                &limited_pin,
                limited,
            )
            .err()
            .unwrap();
            assert_eq!(failure.code, "ERR_MODULE_ENGINE_PARSE_LIMIT");
        }

        #[test]
        fn preparation_retains_only_changed_text_and_preserves_the_original_registry_bytes() {
            use sha2::{Digest, Sha256};

            let root = tempfile::tempdir().unwrap();
            let app = "require('./large.js'); require('./blank.js'); require('./bin.js');";
            let large = format!("/*{}*/ module.exports = 42;", "x".repeat(128 * 1024));
            let bin = "#!/bin/js\r\nmodule.exports = 7;";
            let rewritten = "         \r\nmodule.exports = 7;";
            put(root.path(), "app.js", app);
            put(root.path(), "large.js", &large);
            put(root.path(), "blank.js", "");
            put(root.path(), "bin.js", bin);
            let graph = capture(root.path(), "app.js", GraphOptions::default()).unwrap();
            let mut preparer = SourcePreparer::default();
            preparer.precompute_parallel_with_budget(&graph, 64 * 1024);
            assert_eq!(preparer.precomputed.len(), 4);
            assert!(preparer.precomputed_bytes < large.len());
            for module in &graph.report().modules {
                let path = &module.id.path;
                let original =
                    std::str::from_utf8(graph.source_bytes(&module.id).unwrap()).unwrap();
                let expected = (path == "bin.js").then_some(rewritten);
                let cached = preparer.precomputed[path].result.as_ref().unwrap();
                assert_eq!(cached.replacement.as_deref(), expected, "{path}");
                assert_eq!(
                    preparer.prepare(module, original, graph.report()).unwrap(),
                    ModuleKind::CommonJs
                );
                let prepared = &preparer.prepared.modules[path];
                assert_eq!(prepared.source.as_deref(), expected);
                assert_eq!(
                    prepared.summary.prepared_source_bytes,
                    expected.unwrap_or(original).len()
                );
            }
            assert_eq!(preparer.retained_bytes, rewritten.len());
            assert_eq!(preparer.precomputed_bytes, 0);

            let pin = graph.report().input_hash.clone();
            let resolver = CapturedEngineResolver::new(graph, &pin).ok().unwrap();
            assert_eq!(resolver.summary().graph_input_hash, pin);
            let chain = resolver
                .resolve_chain(&resolver.entry_request(), &context(), &granted())
                .unwrap();
            assert_eq!(chain.len(), 4);
            let source_hash = |text: &str| format!("sha256:{}", hex::encode(Sha256::digest(text)));
            for module in resolver.registry.modules() {
                let path = module.origin().path.as_str();
                let (captured, delivered) = match path {
                    "app.js" => (app, app),
                    "large.js" => (large.as_str(), large.as_str()),
                    "blank.js" => ("", ""),
                    "bin.js" => (bin, rewritten),
                    other => panic!("unexpected registered module {other}"),
                };
                assert_eq!(module.source(), captured, "{path}");
                let outcome = chain
                    .iter()
                    .find(|outcome| outcome.module.record.id == module.id())
                    .expect("every dependency must resolve by its pinned identity");
                assert_eq!(outcome.module.record.source, delivered, "{path}");
                let ingestion = &preparer.prepared.modules[path].summary.source_ingestion;
                assert_eq!(
                    ingestion.original_source_hash,
                    source_hash(captured),
                    "{path}"
                );
                assert_eq!(
                    ingestion.normalized_source_hash,
                    source_hash(delivered),
                    "{path}"
                );
            }
            let sources: BTreeSet<_> = chain
                .iter()
                .map(|outcome| outcome.module.record.source.as_str())
                .collect();
            assert_eq!(
                sources,
                BTreeSet::from([app, large.as_str(), "", rewritten])
            );
        }

        #[test]
        fn empty_replacement_does_not_restore_original_text() {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "app.js", "module.exports = 42;");
            let mut resolver = resolver(root.path(), "app.js");
            let module = resolver.registry.modules().next().unwrap();
            assert_eq!(
                resolver.prepared_sources.source(module),
                "module.exports = 42;"
            );
            // Exercise the storage boundary directly. Today's TS normalizer
            // emits a semicolon for a file containing only type declarations.
            let prepared = resolver.prepared_sources.modules.get_mut("app.js").unwrap();
            prepared.source = Some("".into());
            assert_eq!(resolver.prepared_sources.source(module), "");
        }

        #[test]
        fn bounded_precomputation_preserves_typed_sources_maps_and_failure_order() {
            let root = tempfile::tempdir().unwrap();
            put(root.path(), "package.json", r#"{"type":"module"}"#);
            let mut entry = String::new();
            for index in 0..9 {
                entry.push_str(&format!("import './dep{index}.ts';\n"));
                put(
                    root.path(),
                    &format!("dep{index}.ts"),
                    &format!("{}export const value: number = {index};", "\n".repeat(64)),
                );
            }
            put(root.path(), "app.mts", &entry);
            let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
            assert_eq!(graph.report().modules.len(), 10);

            let mut complete = SourcePreparer::default();
            complete.precompute_parallel(&graph);
            assert_eq!(complete.precomputed.len(), 10);
            let limit = complete
                .precomputed
                .values()
                .map(|value| value.bytes)
                .max()
                .unwrap()
                * 2;
            assert!(complete.precomputed_bytes > limit);
            let mut bounded = SourcePreparer::default();
            bounded.precompute_parallel_with_budget(&graph, limit);
            assert!(!bounded.precomputed.is_empty());
            assert!(bounded.precomputed.len() < 10);
            assert!(bounded.precomputed_bytes <= limit);
            // Saturation stops later batches; those modules are prepared only
            // when their ordinary graph-order admission is reached.
            assert!(!bounded.precomputed.contains_key("dep8.ts"));

            let mut sequential = SourcePreparer::default();
            for module in &graph.report().modules {
                let source = std::str::from_utf8(graph.source_bytes(&module.id).unwrap()).unwrap();
                let expected = sequential.prepare(module, source, graph.report()).unwrap();
                assert_eq!(
                    bounded.prepare(module, source, graph.report()).unwrap(),
                    expected
                );
                assert_eq!(
                    complete.prepare(module, source, graph.report()).unwrap(),
                    expected
                );
                let original = &sequential.prepared.modules[&module.id.path];
                for actual in [&bounded, &complete] {
                    let actual = &actual.prepared.modules[&module.id.path];
                    assert_eq!(actual.source, original.source);
                    assert_eq!(actual.summary, original.summary);
                }
            }
            assert!(bounded.precomputed.is_empty());
            assert_eq!(bounded.precomputed_bytes, 0);
            assert_eq!(complete.precomputed_bytes, 0);

            let mut options = ParserOptions::default();
            options.budget.max_token_count = 1;
            let first = &graph.report().modules[0];
            let source = std::str::from_utf8(graph.source_bytes(&first.id).unwrap()).unwrap();
            let expected = SourcePreparer::with_parser_options(options.clone())
                .prepare(first, source, graph.report())
                .unwrap_err();
            assert_eq!(expected.code, "ERR_MODULE_ENGINE_PARSE_LIMIT");
            for budget in [0, 1, MAX_PRECOMPUTED_BYTES] {
                let mut preparer = SourcePreparer::with_parser_options(options.clone());
                preparer.precompute_parallel_with_budget(&graph, budget);
                assert!(preparer.precomputed_bytes <= budget);
                assert_eq!(
                    preparer.prepare(first, source, graph.report()).unwrap_err(),
                    expected
                );
            }
        }

        #[test]
        fn normalization_maps_have_an_aggregate_budget_even_when_source_does_not_expand() {
            let root = tempfile::tempdir().unwrap();
            let source = format!("{}export const answer: number = 42;", "\n".repeat(64));
            put(root.path(), "app.mts", &source);
            let graph = capture(root.path(), "app.mts", GraphOptions::default()).unwrap();
            let module = &graph.report().modules[0];
            let output = compute_engine_preparation(
                &source,
                "app.mts",
                SourceLanguage::TypeScript,
                Some(ModuleKind::EsModule),
                &graph.report().input_hash,
                &ParserOptions::default(),
            )
            .unwrap();
            let normalized = output
                .replacement
                .as_deref()
                .expect("erase type annotation");
            assert!(normalized.len() <= source.len());
            assert!(!output.source_map.is_empty());
            let charge = output.metadata_bytes();
            assert!(charge > normalized.len());
            assert!(charge < MAX_PREPARED_METADATA_BYTES);

            let mut exact = SourcePreparer::default();
            exact.retained_metadata_bytes = MAX_PREPARED_METADATA_BYTES - charge;
            assert_eq!(
                exact.prepare(module, &source, graph.report()).unwrap(),
                ModuleKind::EsModule
            );
            assert_eq!(exact.retained_metadata_bytes, MAX_PREPARED_METADATA_BYTES);
            // Repeated URL instances reuse the same physical preparation and
            // cannot consume its metadata budget twice.
            assert_eq!(
                exact.prepare(module, &source, graph.report()).unwrap(),
                ModuleKind::EsModule
            );
            assert_eq!(exact.retained_metadata_bytes, MAX_PREPARED_METADATA_BYTES);

            let mut overflow = SourcePreparer::default();
            overflow.retained_metadata_bytes = MAX_PREPARED_METADATA_BYTES - charge + 1;
            assert_eq!(
                overflow
                    .prepare(module, &source, graph.report())
                    .unwrap_err()
                    .code,
                "ERR_MODULE_ENGINE_PREPARATION_LIMIT"
            );
            assert!(overflow.prepared.modules.is_empty());
            assert_eq!(overflow.retained_bytes, 0);
            assert_eq!(
                overflow.retained_metadata_bytes,
                MAX_PREPARED_METADATA_BYTES - charge + 1
            );
        }
    }
}
