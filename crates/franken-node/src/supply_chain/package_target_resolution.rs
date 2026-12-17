//! Ordered, captured package exports/imports target selection.
//!
//! Implements the package-map selection boundary from Node's ESM resolution
//! specification, not filesystem resolution or module execution. In particular,
//! external imports targets still require package lookup, and a selected local
//! target still requires existence, realpath, format and policy checks.
//!
//! Spec: https://nodejs.org/api/esm.html#resolution-algorithm-specification
//! Fixtures compare against Node's public resolvers, never its implementation.

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

pub const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_MEMBERS: usize = 4096;
const MAX_NODES: usize = 65_536;
const MAX_DEPTH: usize = 64;
const MAX_SPECIFIER_BYTES: usize = 4096;
const MAX_TARGET_BYTES: usize = 16_384;
const INPUT_DOMAIN: &[u8] = b"franken-node/package-map-input/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapKind {
    Exports,
    Imports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    PackageRelative,
    ExternalPackage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BranchStep {
    Condition(String),
    ArrayIndex(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub target: String,
    pub target_kind: TargetKind,
    pub matched_key: String,
    pub branch: Vec<BranchStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolutionError {
    pub code: &'static str,
    pub detail: String,
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ResolutionError {}

type Result<T> = std::result::Result<T, ResolutionError>;

fn error(code: &'static str, detail: impl Into<String>) -> ResolutionError {
    ResolutionError {
        code,
        detail: detail.into(),
    }
}

fn config(detail: impl Into<String>) -> ResolutionError {
    error("ERR_INVALID_PACKAGE_CONFIG", detail)
}

fn bound() -> ResolutionError {
    error(
        "ERR_PACKAGE_MAP_LIMIT",
        "package-map deterministic resource limit exceeded",
    )
}

/// Ordinary serde_json::Value may sort object keys, which changes conditional
/// exports semantics. Preserve source order without depending on a Cargo feature
/// selected by unrelated downstream users. Duplicate keys are refused, including
/// duplicates spelled using JSON escapes, rather than silently overwritten.
#[derive(Clone)]
enum OrderedValue {
    Null,
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
    Invalid,
}

impl<'de> Deserialize<'de> for OrderedValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct OrderedVisitor;
        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = OrderedValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded JSON with unique object keys")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::Null)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::Invalid)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::Invalid)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::Invalid)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::Invalid)
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::String(value.to_owned()))
            }
            fn visit_string<E: de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(OrderedValue::String(value))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut input: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = input.next_element()? {
                    if values.len() == MAX_MEMBERS {
                        return Err(de::Error::custom("package-map array member limit exceeded"));
                    }
                    values.push(value);
                }
                Ok(OrderedValue::Array(values))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut input: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some(key) = input.next_key::<String>()? {
                    if values.len() == MAX_MEMBERS {
                        return Err(de::Error::custom(
                            "package-map object member limit exceeded",
                        ));
                    }
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate package JSON key"));
                    }
                    values.push((key, input.next_value()?));
                }
                Ok(OrderedValue::Object(values))
            }
        }
        deserializer.deserialize_any(OrderedVisitor)
    }
}

/// One immutable manifest capture. No caller can replace its maps after pinning.
/// Debug intentionally does not dump package metadata or private import targets.
#[derive(Clone)]
pub struct PackageMap {
    exports: Option<OrderedValue>,
    imports: Option<OrderedValue>,
    exports_index: PackageMapIndex,
    imports_index: PackageMapIndex,
    input_hash: String,
}

/// Resolver metadata from the same bounded, duplicate-checked document as its
/// ordered maps. Keep it separate so map-only consumers retain no extra fields.
pub(super) struct PackageMetadata {
    pub(super) name: Option<String>,
    pub(super) main: Option<String>,
    pub(super) package_type: Option<String>,
    pub(super) exports: bool,
    pub(super) imports: bool,
}

#[derive(Clone, Copy, Default)]
enum ObjectShape {
    #[default]
    Conditions,
    Subpaths,
    Mixed,
}

#[derive(Clone)]
struct IndexedPattern {
    member: usize,
    prefix_bytes: usize,
    suffix_bytes: usize,
    specificity: (usize, usize),
}

/// Positions into the original ordered object, never reordered target values.
/// Capture pays for key classification and pattern precedence once; every
/// dependency edge then uses a logarithmic exact lookup or ranked patterns.
#[derive(Clone, Default)]
struct PackageMapIndex {
    shape: ObjectShape,
    exact: Vec<usize>,
    patterns: Vec<IndexedPattern>,
}

impl PackageMapIndex {
    fn new(value: Option<&OrderedValue>) -> Self {
        let Some(OrderedValue::Object(members)) = value else {
            return Self::default();
        };
        let mut index = Self::default();
        let mut subpaths = 0;
        for (member, (key, _)) in members.iter().enumerate() {
            subpaths += usize::from(key.starts_with('.'));
            if let Some((prefix, suffix)) = key.split_once('*') {
                if !suffix.contains('*') {
                    index.patterns.push(IndexedPattern {
                        member,
                        prefix_bytes: prefix.len(),
                        suffix_bytes: suffix.len(),
                        specificity: (
                            prefix.encode_utf16().count() + 1,
                            key.encode_utf16().count(),
                        ),
                    });
                }
            } else if !key.ends_with('/') {
                index.exact.push(member);
            }
        }
        index.shape = if subpaths == 0 {
            ObjectShape::Conditions
        } else if subpaths == members.len() {
            ObjectShape::Subpaths
        } else {
            ObjectShape::Mixed
        };
        index
            .exact
            .sort_unstable_by(|a, b| members[*a].0.cmp(&members[*b].0));
        // Stable sorting preserves source order when specificity ties. Byte
        // offsets slice UTF-8, while precedence follows Node's UTF-16 lengths.
        index
            .patterns
            .sort_by_key(|pattern| std::cmp::Reverse(pattern.specificity));
        index
    }

    fn match_request<'a>(
        &self,
        members: &'a [(String, OrderedValue)],
        request: &'a str,
    ) -> Option<(&'a str, &'a OrderedValue, Option<&'a str>)> {
        if !request.contains('*')
            && !request.ends_with('/')
            && let Ok(position) = self
                .exact
                .binary_search_by(|&member| members[member].0.as_str().cmp(request))
        {
            let (key, target) = &members[self.exact[position]];
            return Some((key, target, None));
        }
        for pattern in &self.patterns {
            let (key, target) = &members[pattern.member];
            let prefix = &key[..pattern.prefix_bytes];
            let suffix = &key[key.len() - pattern.suffix_bytes..];
            if request.len() > pattern.prefix_bytes + pattern.suffix_bytes
                && request.starts_with(prefix)
                && request.ends_with(suffix)
            {
                return Some((
                    key,
                    target,
                    Some(&request[pattern.prefix_bytes..request.len() - pattern.suffix_bytes]),
                ));
            }
        }
        None
    }
}

impl fmt::Debug for PackageMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageMap")
            .field("input_hash", &self.input_hash)
            .finish_non_exhaustive()
    }
}

impl PackageMap {
    pub fn parse(source: &str) -> Result<Self> {
        Ok(Self::from_document(source, Self::document(source)?))
    }

    /// Capture maps and resolver metadata with one JSON parse. Map-only callers
    /// deliberately keep their existing semantics for unrelated field types.
    pub(super) fn parse_manifest(source: &str) -> Result<(Self, PackageMetadata)> {
        let members = Self::document(source)?;
        let field = |key: &str| -> Result<Option<String>> {
            match members.iter().find(|(name, _)| name == key).map(|(_, v)| v) {
                None | Some(OrderedValue::Null) => Ok(None),
                Some(OrderedValue::String(value)) => Ok(Some(value.clone())),
                _ => Err(config(format!("{key} must be a string"))),
            }
        };
        // Preserve the resolver's error precedence regardless of source key
        // order. Full-document syntax and resource checks have already run.
        let metadata = PackageMetadata {
            name: field("name")?,
            main: field("main")?,
            package_type: field("type")?,
            exports: members
                .iter()
                .any(|(key, value)| key == "exports" && !matches!(value, OrderedValue::Null)),
            imports: members
                .iter()
                .any(|(key, value)| key == "imports" && !matches!(value, OrderedValue::Null)),
        };
        Ok((Self::from_document(source, members), metadata))
    }

    fn document(source: &str) -> Result<Vec<(String, OrderedValue)>> {
        if source.len() > MAX_MANIFEST_BYTES {
            return Err(bound());
        }
        // Node and the native engine accept one leading UTF-8 BOM. Strip it
        // only for JSON parsing: its bytes still count toward the original
        // limit and from_document pins the complete captured source.
        let json = source.strip_prefix('\u{feff}').unwrap_or(source);
        let document: OrderedValue =
            serde_json::from_str(json).map_err(|e| config(e.to_string()))?;
        let mut pending = vec![(&document, 0_usize)];
        let mut count = 0_usize;
        while let Some((value, depth)) = pending.pop() {
            count += 1;
            if count > MAX_NODES || depth > MAX_DEPTH {
                return Err(bound());
            }
            match value {
                OrderedValue::Object(members) => {
                    pending.extend(members.iter().map(|(_, v)| (v, depth + 1)))
                }
                OrderedValue::Array(values) => {
                    pending.extend(values.iter().map(|v| (v, depth + 1)))
                }
                _ => {}
            }
        }
        let OrderedValue::Object(members) = document else {
            return Err(config("manifest must be an object"));
        };
        Ok(members)
    }

    fn from_document(source: &str, members: Vec<(String, OrderedValue)>) -> Self {
        let mut exports = None;
        let mut imports = None;
        for (key, value) in members {
            match key.as_str() {
                "exports" => exports = Some(value),
                "imports" => imports = Some(value),
                _ => {}
            }
        }
        let mut hash = Sha256::new();
        hash.update(INPUT_DOMAIN);
        hash.update((source.len() as u64).to_le_bytes());
        hash.update(source.as_bytes());
        let exports_index = PackageMapIndex::new(exports.as_ref());
        let imports_index = PackageMapIndex::new(imports.as_ref());
        Self {
            exports,
            imports,
            exports_index,
            imports_index,
            input_hash: format!("sha256:{}", hex::encode(hash.finalize())),
        }
    }

    /// Exact manifest-input identity, NOT the older lossy graph projection hash.
    /// Whitespace changes also change this pin. Query conditions remain explicit.
    pub fn input_hash(&self) -> &str {
        &self.input_hash
    }

    pub fn select(
        &self,
        kind: MapKind,
        specifier: &str,
        conditions: &[String],
    ) -> Result<Selection> {
        self.select_for_resolution(kind, specifier, conditions, false)
    }

    /// Graph capture can opt into Node's built-in conditions. Standalone
    /// selection (including migration's cross-build comparison) stays literal.
    pub(super) fn select_for_resolution(
        &self,
        kind: MapKind,
        specifier: &str,
        conditions: &[String],
        node_defaults: bool,
    ) -> Result<Selection> {
        if specifier.is_empty()
            || specifier.len() > MAX_SPECIFIER_BYTES
            || specifier.chars().any(char::is_control)
        {
            return Err(error(
                "ERR_INVALID_MODULE_SPECIFIER",
                "invalid or oversized package-map request",
            ));
        }
        if conditions.len() > 64
            || conditions
                .iter()
                .any(|c| c.is_empty() || c.len() > 128 || c.chars().any(char::is_control))
        {
            return Err(error(
                "ERR_INVALID_PACKAGE_CONDITIONS",
                "conditions must be bounded nonempty strings",
            ));
        }
        // Avoid allocating an index for the usual node + mode pair. Keep
        // logarithmic lookup for large caller sets and wide condition maps.
        let index = (conditions.len() > 4).then(|| {
            conditions
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
        });
        let active = |name: &str| {
            (node_defaults && matches!(name, "module-sync" | "node-addons"))
                || match &index {
                    Some(names) => names.contains(name),
                    None => conditions.iter().any(|given| given == name),
                }
        };
        let missing = match kind {
            MapKind::Exports => "ERR_PACKAGE_PATH_NOT_EXPORTED",
            MapKind::Imports => "ERR_PACKAGE_IMPORT_NOT_DEFINED",
        };
        let (key, target, pattern) = match kind {
            MapKind::Exports => {
                if specifier != "." && !specifier.starts_with("./") {
                    return Err(error(
                        "ERR_INVALID_MODULE_SPECIFIER",
                        "export request must be . or a ./ subpath",
                    ));
                }
                let exports = match &self.exports {
                    None | Some(OrderedValue::Null) => {
                        return Err(error(
                            "ERR_PACKAGE_MAP_ABSENT",
                            "no exports map; legacy main resolution is outside this selector",
                        ));
                    }
                    Some(value) => value,
                };
                match exports {
                    OrderedValue::Object(members) => match self.exports_index.shape {
                        ObjectShape::Mixed => {
                            return Err(config("exports cannot mix condition and subpath keys"));
                        }
                        ObjectShape::Conditions if specifier == "." => (".", exports, None),
                        ObjectShape::Subpaths => self
                            .exports_index
                            .match_request(members, specifier)
                            .ok_or_else(|| error(missing, "subpath has no export mapping"))?,
                        ObjectShape::Conditions => {
                            return Err(error(
                                missing,
                                "main-only exports do not expose this subpath",
                            ));
                        }
                    },
                    OrderedValue::String(_) | OrderedValue::Array(_) if specifier == "." => {
                        (".", exports, None)
                    }
                    _ => return Err(error(missing, "subpath has no export mapping")),
                }
            }
            MapKind::Imports => {
                // Node 24.14+ allows "#/" as a prefix for private aliases.
                // A trailing slash still invalidates the request, even if a
                // wildcard mapping could return a file without using its match.
                if !specifier.starts_with('#') || specifier == "#" || specifier.ends_with('/') {
                    return Err(error(
                        "ERR_INVALID_MODULE_SPECIFIER",
                        "import request must be a nonempty # name",
                    ));
                }
                let Some(OrderedValue::Object(members)) = &self.imports else {
                    return Err(error(missing, "no imports mapping for this request"));
                };
                self.imports_index
                    .match_request(members, specifier)
                    .ok_or_else(|| error(missing, "request has no import mapping"))?
            }
        };
        let mut branch = Vec::new();
        match select_target(target, pattern, kind, &active, &mut branch)? {
            Resolved::Target(target, target_kind, branch) => Ok(Selection {
                target,
                target_kind,
                matched_key: key.to_owned(),
                branch,
            }),
            Resolved::Blocked => Err(error(
                missing,
                "selected mapping explicitly blocks this request",
            )),
            Resolved::Unmatched => Err(error(missing, "no active condition selects a target")),
        }
    }
}

// Keep the original linear selector as a test-only differential reference.
// Production lookups use the capture-local index and never scan exact keys.
#[cfg(test)]
fn match_map<'a>(
    members: &'a [(String, OrderedValue)],
    request: &'a str,
) -> Option<(&'a str, &'a OrderedValue, Option<&'a str>)> {
    if !request.contains('*')
        && !request.ends_with('/')
        && let Some((key, target)) = members.iter().find(|(key, _)| key == request)
    {
        return Some((key, target, None));
    }
    let mut best = None;
    let mut rank = (0, 0);
    for (key, target) in members {
        let Some((prefix, suffix)) = key.split_once('*') else {
            continue;
        };
        if suffix.contains('*')
            || !request.starts_with(prefix)
            || !request.ends_with(suffix)
            || request.len() <= prefix.len() + suffix.len()
        {
            continue;
        }
        let candidate_rank = (
            prefix.encode_utf16().count() + 1,
            key.encode_utf16().count(),
        );
        if best.is_none() || candidate_rank > rank {
            rank = candidate_rank;
            best = Some((
                key.as_str(),
                target,
                Some(&request[prefix.len()..request.len() - suffix.len()]),
            ));
        }
    }
    best
}

enum Resolved {
    Target(String, TargetKind, Vec<BranchStep>),
    Blocked,
    Unmatched,
}

fn is_array_index(key: &str) -> bool {
    key.parse::<u32>()
        .is_ok_and(|value| value != u32::MAX && value.to_string() == key)
}

fn select_target(
    target: &OrderedValue,
    pattern: Option<&str>,
    kind: MapKind,
    active: &impl Fn(&str) -> bool,
    branch: &mut Vec<BranchStep>,
) -> Result<Resolved> {
    match target {
        OrderedValue::Null => Ok(Resolved::Blocked),
        OrderedValue::Invalid => Err(error(
            "ERR_INVALID_PACKAGE_TARGET",
            "target must be a string, condition object, array or null",
        )),
        OrderedValue::String(value) => {
            if value.len() > MAX_TARGET_BYTES {
                return Err(bound());
            }
            let target_kind = if let Some(relative) = value.strip_prefix("./") {
                validate_segments(
                    relative,
                    "ERR_INVALID_PACKAGE_TARGET",
                    SegmentStage::PatternInput,
                )?;
                TargetKind::PackageRelative
            } else {
                if kind != MapKind::Imports || !external_package_request(value) {
                    return Err(error(
                        "ERR_INVALID_PACKAGE_TARGET",
                        "exports targets must start with ./; imports may select an external package request",
                    ));
                }
                TargetKind::ExternalPackage
            };
            let result = if let Some(matched) = pattern {
                validate_segments(
                    matched,
                    "ERR_INVALID_MODULE_SPECIFIER",
                    SegmentStage::PatternInput,
                )?;
                let size = value
                    .len()
                    .checked_add(
                        value
                            .matches('*')
                            .count()
                            .checked_mul(matched.len())
                            .ok_or_else(bound)?,
                    )
                    .ok_or_else(bound)?;
                if size > MAX_TARGET_BYTES {
                    return Err(bound());
                }
                value.replace('*', matched)
            } else {
                value.clone()
            };
            if result.len() > MAX_TARGET_BYTES {
                return Err(bound());
            }
            if target_kind == TargetKind::ExternalPackage {
                // PACKAGE_RESOLVE parses the bare package name before its URL
                // subpath. A malformed name is terminal even inside an array.
                // Check after substitution: the capture may supply the name.
                let mut parts = result.split('/');
                let name = parts.next().unwrap_or_default();
                if name.starts_with('.')
                    || (name.starts_with('@')
                        && (name.len() == 1 || parts.next().is_none_or(str::is_empty)))
                {
                    return Err(error(
                        "ERR_INVALID_MODULE_SPECIFIER",
                        "invalid external package name",
                    ));
                }
                let segments = if result.starts_with('@') { 2 } else { 1 };
                if result
                    .split('/')
                    .take(segments)
                    .any(|part| part.contains('%'))
                {
                    return Err(error(
                        "ERR_INVALID_MODULE_SPECIFIER",
                        "percent encoding is not permitted in external package names",
                    ));
                }
            }
            // A pattern may split a percent escape across '*'. Materialize
            // before checking URL syntax; a malformed selected URL cannot
            // masquerade as an invalid original target and select an array
            // fallback. Recheck reserved segments too, so substitution cannot
            // assemble traversal or a nested node_modules target.
            validate_segments(
                result.strip_prefix("./").unwrap_or(&result),
                "ERR_INVALID_MODULE_SPECIFIER",
                SegmentStage::MaterializedTarget,
            )?;
            Ok(Resolved::Target(result, target_kind, branch.clone()))
        }
        OrderedValue::Object(members) => {
            if members.iter().any(|(key, _)| is_array_index(key)) {
                return Err(config("numeric condition keys are not permitted"));
            }
            for (condition, value) in members {
                if condition == "default" || active(condition) {
                    branch.push(BranchStep::Condition(condition.clone()));
                    let result = select_target(value, pattern, kind, active, branch);
                    branch.pop();
                    match result? {
                        Resolved::Unmatched => {}
                        selected => return Ok(selected),
                    }
                }
            }
            Ok(Resolved::Unmatched)
        }
        OrderedValue::Array(values) => {
            // Node's executable resolvers continue past null array entries,
            // remembering the last explicit null or invalid-target error if
            // no file is selected. An unmatched condition changes neither.
            // This differs from a null condition value, which terminates that
            // condition object. The live import/require oracle covers both;
            // do not infer array behavior from the documentation's abbreviated
            // "first non-undefined" pseudocode.
            if values.is_empty() {
                return Ok(Resolved::Blocked);
            }
            let mut fallback = Ok(Resolved::Unmatched);
            for (index, value) in values.iter().enumerate() {
                branch.push(BranchStep::ArrayIndex(index));
                let result = select_target(value, pattern, kind, active, branch);
                branch.pop();
                match result {
                    Ok(Resolved::Target(target, kind, path)) => {
                        return Ok(Resolved::Target(target, kind, path));
                    }
                    Ok(Resolved::Blocked) => fallback = Ok(Resolved::Blocked),
                    Ok(Resolved::Unmatched) => {}
                    Err(e) if e.code == "ERR_INVALID_PACKAGE_TARGET" => fallback = Err(e),
                    Err(e) => return Err(e),
                }
            }
            fallback
        }
    }
}

fn external_package_request(value: &str) -> bool {
    let path = value.split(['?', '#']).next().unwrap_or_default();
    if path.is_empty()
        || path.starts_with(['/', '\\'])
        || path.starts_with("../")
        || path.contains(':')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return false;
    }
    // A final slash is a directory URL request. Keep it for package resolution,
    // including its terminal error if the caller tries to load the directory.
    // A malformed first component is diagnosed after wildcard substitution.
    let mut parts = path.strip_suffix('/').unwrap_or(path).split('/');
    let name = parts.next().unwrap_or_default();
    !name.eq_ignore_ascii_case("node_modules")
        && !parts.any(|part| {
            part.is_empty()
                || part == "."
                || part == ".."
                || part.eq_ignore_ascii_case("node_modules")
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegmentStage {
    PatternInput,
    MaterializedTarget,
}

/// Reserved segments are checked independently in the original target and
/// wildcard capture, even when the target ignores the capture. Those inputs
/// are not URLs yet: '%' may be completed by substitution or never used.
/// Only the final target requires a valid UTF-8 URL path without encoded
/// separators. Its query/fragment bytes remain module-identity suffixes.
fn validate_segments(value: &str, code: &'static str, stage: SegmentStage) -> Result<()> {
    if value.contains('\\') || value.chars().any(char::is_control) {
        return Err(error(
            code,
            "backslashes and control characters are not supported in package targets",
        ));
    }
    let path = if stage == SegmentStage::MaterializedTarget {
        value.split(['?', '#']).next().unwrap_or_default()
    } else {
        value
    };
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut remaining = bytes.clone();
            let high = remaining.next().and_then(|b| char::from(b).to_digit(16));
            let low = remaining.next().and_then(|b| char::from(b).to_digit(16));
            if let (Some(high), Some(low)) = (high, low) {
                let decoded_byte = (high * 16 + low) as u8;
                if stage == SegmentStage::MaterializedTarget
                    && matches!(decoded_byte, b'/' | b'\\' | 0)
                {
                    return Err(error(code, "encoded separators or NUL are not permitted"));
                }
                decoded.push(decoded_byte);
                bytes = remaining;
                continue;
            }
            if stage == SegmentStage::MaterializedTarget {
                return Err(error(code, "invalid percent encoding"));
            }
        }
        decoded.push(byte);
    }
    if stage == SegmentStage::MaterializedTarget && std::str::from_utf8(&decoded).is_err() {
        return Err(error(code, "non-UTF-8 URL path"));
    }
    for part in decoded.split(|byte| matches!(byte, b'/' | b'\\')) {
        if part == b"." || part == b".." || part.eq_ignore_ascii_case(b"node_modules") {
            return Err(error(
                code,
                "package target contains a forbidden path segment",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(
        source: &str,
        kind: MapKind,
        request: &str,
        conditions: &[&str],
    ) -> Result<Selection> {
        PackageMap::parse(source)?.select(
            kind,
            request,
            &conditions
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn indexed_lookup_matches_linear_selection_across_key_orders_and_unicode() {
        let keys = [
            "./z",
            "./a",
            "./a/",
            "./*",
            "./a*",
            "./a*.js",
            "./a/*",
            "./a/*.js",
            "./a**b",
            "./é*",
            "./é*.js",
            "./😀*",
            "./😀*.js",
        ];
        let requests = [
            "./z",
            "./a",
            "./a/",
            "./",
            "./abc",
            "./abc.js",
            "./a/b.js",
            "./a/*.js",
            "./a**b",
            "./é",
            "./éclair.js",
            "./😀value.js",
            "./😀",
            "./unknown",
            "./unknown/",
            "./../private",
        ];
        for reversed in [false, true] {
            for rotation in 0..keys.len() {
                let mut members: Vec<_> = keys
                    .iter()
                    .cycle()
                    .skip(rotation)
                    .take(keys.len())
                    .enumerate()
                    .map(|(position, key)| {
                        (
                            (*key).to_owned(),
                            OrderedValue::String(format!("./target-{position}.js")),
                        )
                    })
                    .collect();
                if reversed {
                    members.reverse();
                }
                let value = OrderedValue::Object(members);
                let index = PackageMapIndex::new(Some(&value));
                let OrderedValue::Object(members) = &value else {
                    unreachable!();
                };
                for request in requests {
                    let expected = match_map(members, request);
                    let actual = index.match_request(members, request);
                    assert_eq!(
                        actual.as_ref().map(|(key, _, matched)| (*key, *matched)),
                        expected.as_ref().map(|(key, _, matched)| (*key, *matched)),
                        "rotation={rotation} reversed={reversed} request={request}"
                    );
                    if let (Some((_, actual, _)), Some((_, expected, _))) = (actual, expected) {
                        assert!(std::ptr::eq(actual, expected), "selected target changed");
                    }
                }
            }
        }
    }

    #[test]
    fn large_indexes_preserve_targets_condition_order_and_clone_identity() {
        let exports = (0..1024)
            .rev()
            .map(|i| {
                format!(r#""./item-{i}":{{"default":"./default-{i}.js","node":"./node-{i}.js"}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        let imports = (0..1024)
            .rev()
            .map(|i| format!(r##""#item-{i}":"./private-{i}.js""##))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!(r#"{{"exports":{{{exports}}},"imports":{{{imports}}}}}"#);
        let map = PackageMap::parse(&source).unwrap();
        let cloned = map.clone();
        assert_eq!(map.input_hash(), cloned.input_hash());
        for map in [&map, &cloned] {
            for i in 0..1024 {
                let selected = map
                    .select(MapKind::Exports, &format!("./item-{i}"), &["node".into()])
                    .unwrap();
                assert_eq!(selected.target, format!("./default-{i}.js"));
                assert_eq!(selected.matched_key, format!("./item-{i}"));
                assert_eq!(selected.branch, [BranchStep::Condition("default".into())]);
                let selected = map
                    .select(MapKind::Imports, &format!("#item-{i}"), &[])
                    .unwrap();
                assert_eq!(selected.target, format!("./private-{i}.js"));
                assert_eq!(selected.matched_key, format!("#item-{i}"));
            }
        }
    }

    #[test]
    fn indexing_preserves_query_local_errors_and_does_not_validate_inactive_targets() {
        let source = r##"{
            "exports": {".": "./main.js", "node": "../invalid.js"},
            "imports": {
                "#ok": {"default": "./ok.js", "node": {"0": "../invalid.js"}},
                "#bad": {"0": "./bad.js"}
            }
        }"##;
        let map = PackageMap::parse(source).unwrap();
        assert_eq!(
            map.select(MapKind::Imports, "#ok", &["node".into()])
                .unwrap()
                .target,
            "./ok.js"
        );
        assert_eq!(
            map.select(MapKind::Imports, "#bad", &[]).unwrap_err(),
            config("numeric condition keys are not permitted")
        );
        assert_eq!(
            map.select(MapKind::Exports, ".", &[]).unwrap_err(),
            config("exports cannot mix condition and subpath keys")
        );
        assert_eq!(
            map.select(MapKind::Exports, "invalid", &[])
                .unwrap_err()
                .code,
            "ERR_INVALID_MODULE_SPECIFIER"
        );
        assert_eq!(
            map.select(MapKind::Exports, ".", &["".into()])
                .unwrap_err()
                .code,
            "ERR_INVALID_PACKAGE_CONDITIONS"
        );
    }

    #[test]
    fn insertion_order_not_alphabetical_order_controls_condition_selection() {
        let first = r#"{"exports":{"node":"./native.js","default":"./fallback.js"}}"#;
        let second = r#"{"exports":{"default":"./fallback.js","node":"./native.js"}}"#;
        assert_eq!(
            select(first, MapKind::Exports, ".", &["node"])
                .unwrap()
                .target,
            "./native.js"
        );
        assert_eq!(
            select(second, MapKind::Exports, ".", &["node"])
                .unwrap()
                .target,
            "./fallback.js"
        );
        assert_ne!(
            PackageMap::parse(first).unwrap().input_hash(),
            PackageMap::parse(second).unwrap().input_hash()
        );
    }

    #[test]
    fn nested_conditions_continue_only_when_a_branch_is_unmatched() {
        let source = r#"{"exports":{"node":{"import":"./esm.js","require":"./cjs.cjs"},"default":"./other.js"}}"#;
        let result = select(source, MapKind::Exports, ".", &["require", "node"]).unwrap();
        assert_eq!(result.target, "./cjs.cjs");
        assert_eq!(
            result.branch,
            [
                BranchStep::Condition("node".into()),
                BranchStep::Condition("require".into())
            ]
        );
        assert_eq!(
            select(source, MapKind::Exports, ".", &["node"])
                .unwrap()
                .target,
            "./other.js"
        );
        assert_eq!(
            select(
                r#"{"exports":{"node":null,"default":"./other.js"}}"#,
                MapKind::Exports,
                ".",
                &["node"]
            )
            .unwrap_err()
            .code,
            "ERR_PACKAGE_PATH_NOT_EXPORTED"
        );
    }

    #[test]
    fn exact_paths_and_longest_pattern_prefix_then_suffix_win() {
        let source = r#"{"exports":{"./*":"./wide/*.js","./feature/*":"./feature/*.js","./feature/*.json":"./json/*.json","./feature/private/*":null,"./feature/exact":"./exact.js"}}"#;
        for (request, target) in [
            ("./feature/exact", "./exact.js"),
            ("./feature/a.json", "./json/a.json"),
            ("./feature/a/b", "./feature/a/b.js"),
            ("./z", "./wide/z.js"),
        ] {
            assert_eq!(
                select(source, MapKind::Exports, request, &[])
                    .unwrap()
                    .target,
                target
            );
        }
        assert_eq!(
            select(source, MapKind::Exports, "./feature/private/a", &[])
                .unwrap_err()
                .code,
            "ERR_PACKAGE_PATH_NOT_EXPORTED"
        );
    }

    #[test]
    fn arrays_continue_past_null_and_keep_the_last_fallback_outcome() {
        let result = select(
            r#"{"exports":["../invalid",{"browser":"./browser.js"},"./ok.js"]}"#,
            MapKind::Exports,
            ".",
            &["node"],
        )
        .unwrap();
        assert_eq!(result.target, "./ok.js");
        assert_eq!(result.branch, [BranchStep::ArrayIndex(2)]);

        for (source, index) in [
            (r#"{"exports":[null,"./ok.js"]}"#, 1),
            (r#"{"exports":["../bad",null,"./ok.js"]}"#, 2),
            (r#"{"exports":[[],"./ok.js"]}"#, 1),
        ] {
            let result = select(source, MapKind::Exports, ".", &[]).unwrap();
            assert_eq!(result.target, "./ok.js", "{source}");
            assert_eq!(result.branch, [BranchStep::ArrayIndex(index)], "{source}");
        }
        for (source, code) in [
            (
                r#"{"exports":[null,"../bad"]}"#,
                "ERR_INVALID_PACKAGE_TARGET",
            ),
            (
                r#"{"exports":["../bad",null]}"#,
                "ERR_PACKAGE_PATH_NOT_EXPORTED",
            ),
        ] {
            assert_eq!(
                select(source, MapKind::Exports, ".", &[]).unwrap_err().code,
                code,
                "{source}"
            );
        }
        assert_eq!(
            select(
                r#"{"exports":["../bad",{"browser":"./browser.js"}]}"#,
                MapKind::Exports,
                ".",
                &[]
            )
            .unwrap_err()
            .code,
            "ERR_INVALID_PACKAGE_TARGET"
        );
        assert_eq!(
            select(
                r#"{"exports":[{"0":"./bad.js"},"./ok.js"]}"#,
                MapKind::Exports,
                ".",
                &[]
            )
            .unwrap_err()
            .code,
            "ERR_INVALID_PACKAGE_CONFIG"
        );
    }

    #[test]
    fn selected_missing_file_is_not_an_array_fallback_or_a_filesystem_probe() {
        assert_eq!(
            select(
                r#"{"exports":["./missing.js","./existing.js"]}"#,
                MapKind::Exports,
                ".",
                &[]
            )
            .unwrap()
            .target,
            "./missing.js"
        );
    }

    #[test]
    fn inactive_arrays_allow_enclosing_conditions_to_continue_without_stale_witnesses() {
        for array in [
            r#"[{"browser":"./browser.js"}]"#,
            r#"[[{"browser":"./browser.js"}],{"custom":"./custom.js"}]"#,
            r#"[{},{}]"#,
        ] {
            for (kind, field, request) in [
                (MapKind::Exports, "exports", "."),
                (MapKind::Imports, "imports", "#local"),
            ] {
                let target = format!(r#"{{"node":{array},"default":"./fallback.js"}}"#);
                let target = if kind == MapKind::Imports {
                    format!(r##"{{"#local":{target}}}"##)
                } else {
                    target
                };
                let source = format!(r#"{{"{field}":{target}}}"#);
                let result = select(&source, kind, request, &["node"]).unwrap();
                assert_eq!(result.target, "./fallback.js", "{source}");
                assert_eq!(result.branch, [BranchStep::Condition("default".into())]);
            }
        }
    }

    #[test]
    fn inactive_array_branches_do_not_erase_explicit_blocks_or_invalid_targets() {
        for (array, code) in [
            ("[]", "ERR_PACKAGE_PATH_NOT_EXPORTED"),
            (
                r#"[null,{"browser":"./b.js"}]"#,
                "ERR_PACKAGE_PATH_NOT_EXPORTED",
            ),
            (
                r#"[[],{"browser":"./b.js"}]"#,
                "ERR_PACKAGE_PATH_NOT_EXPORTED",
            ),
            (
                r#"["../bad",{"browser":"./b.js"}]"#,
                "ERR_INVALID_PACKAGE_TARGET",
            ),
            (
                r#"["../bad",null,{"browser":"./b.js"}]"#,
                "ERR_PACKAGE_PATH_NOT_EXPORTED",
            ),
        ] {
            let source = format!(r#"{{"exports":{{"node":{array},"default":"./fallback.js"}}}}"#);
            assert_eq!(
                select(&source, MapKind::Exports, ".", &["node"])
                    .unwrap_err()
                    .code,
                code,
                "{source}"
            );
        }
    }

    #[test]
    fn imports_keep_local_and_external_targets_distinct() {
        let source = r##"{"imports":{"#local/*":"./src/*.js","#dep":{"node":"@scope/dep/sub","default":"./shim.js"},"#private":null}}"##;
        assert_eq!(
            select(source, MapKind::Imports, "#local/a", &[])
                .unwrap()
                .target,
            "./src/a.js"
        );
        let external = select(source, MapKind::Imports, "#dep", &["node"]).unwrap();
        assert_eq!(external.target, "@scope/dep/sub");
        assert_eq!(external.target_kind, TargetKind::ExternalPackage);
        assert_eq!(
            select(source, MapKind::Imports, "#private", &[])
                .unwrap_err()
                .code,
            "ERR_PACKAGE_IMPORT_NOT_DEFINED"
        );
    }

    #[test]
    fn external_aliases_allow_url_escapes_only_in_the_package_subpath() {
        for target in [
            "pkg%20name/data.js",
            "@sc%20ope/pkg/data.js",
            "@scope/pkg%20name/data.js",
        ] {
            let source =
                serde_json::json!({"imports":{"#data":[target,"./fallback.js"]}}).to_string();
            assert_eq!(
                select(&source, MapKind::Imports, "#data", &[])
                    .unwrap_err()
                    .code,
                "ERR_INVALID_MODULE_SPECIFIER",
            );
        }
        let patterned = r##"{"imports":{"#load/*":["@scope/*/entry.js","./fallback.js"]}}"##;
        assert_eq!(
            select(patterned, MapKind::Imports, "#load/a%20b", &[])
                .unwrap_err()
                .code,
            "ERR_INVALID_MODULE_SPECIFIER",
        );
        // Bare package targets remain invalid in exports, where fallback is allowed.
        let exports = r#"{"exports":["pkg%20name/data.js","./fallback.js"]}"#;
        assert_eq!(
            select(exports, MapKind::Exports, ".", &[]).unwrap().target,
            "./fallback.js",
        );
        for target in [
            "pkg/%2Ffile",
            "pkg/%5cfile",
            "pkg/%2e%2e/file",
            "pkg/%6eode_modules/file",
            "pkg/invalid%ZZ",
        ] {
            let source =
                serde_json::json!({"imports":{"#data":[target,"./fallback.js"]}}).to_string();
            assert_eq!(
                select(&source, MapKind::Imports, "#data", &[])
                    .unwrap_err()
                    .code,
                "ERR_INVALID_MODULE_SPECIFIER",
            );
        }
    }

    #[test]
    fn raw_and_encoded_traversal_and_dependency_segments_are_refused() {
        for target in [
            "../escape.js",
            "/absolute.js",
            "./a/../escape.js",
            "./%2e%2e/x",
            "./node_modules/x",
            "./%6eode_modules/x",
            "./a\\b",
        ] {
            let source = serde_json::json!({"exports":target}).to_string();
            assert!(
                select(&source, MapKind::Exports, ".", &[]).is_err(),
                "{target}"
            );
        }
        for request in ["./../x", "./%2e%2e/x", "./NODE_MODULES/x", "./a%2fb"] {
            assert_eq!(
                select(
                    r#"{"exports":{"./*":"./src/*"}}"#,
                    MapKind::Exports,
                    request,
                    &[]
                )
                .unwrap_err()
                .code,
                "ERR_INVALID_MODULE_SPECIFIER"
            );
        }
    }

    #[test]
    fn duplicate_keys_and_mixed_export_maps_are_not_silently_reinterpreted() {
        for source in [
            r#"{"exports":"./a","exports":"./b"}"#,
            r#"{"exports":{"node":"./a","n\u006fde":"./b"}}"#,
            "[]",
            "{",
            "{} trailing",
        ] {
            assert_eq!(
                PackageMap::parse(source).unwrap_err().code,
                "ERR_INVALID_PACKAGE_CONFIG"
            );
        }
        assert_eq!(
            select(
                r#"{"exports":{".":"./a","default":"./b"}}"#,
                MapKind::Exports,
                ".",
                &[]
            )
            .unwrap_err()
            .code,
            "ERR_INVALID_PACKAGE_CONFIG"
        );
    }

    #[test]
    fn missing_maps_unexported_subpaths_and_invalid_import_requests_are_distinct() {
        assert_eq!(
            select("{}", MapKind::Exports, ".", &[]).unwrap_err().code,
            "ERR_PACKAGE_MAP_ABSENT"
        );
        assert_eq!(
            select(r#"{"exports":null}"#, MapKind::Exports, ".", &[])
                .unwrap_err()
                .code,
            "ERR_PACKAGE_MAP_ABSENT"
        );
        assert_eq!(
            select("{}", MapKind::Imports, "#x", &[]).unwrap_err().code,
            "ERR_PACKAGE_IMPORT_NOT_DEFINED"
        );
        assert_eq!(
            select(
                r#"{"exports":"./index.js"}"#,
                MapKind::Exports,
                "./private",
                &[]
            )
            .unwrap_err()
            .code,
            "ERR_PACKAGE_PATH_NOT_EXPORTED"
        );
        assert_eq!(
            select("{}", MapKind::Imports, "#/missing", &[])
                .unwrap_err()
                .code,
            "ERR_PACKAGE_IMPORT_NOT_DEFINED"
        );
        for request in ["#", "#/", "#mapped/", "#/nested/", "bare", ""] {
            assert_eq!(
                select("{}", MapKind::Imports, request, &[])
                    .unwrap_err()
                    .code,
                "ERR_INVALID_MODULE_SPECIFIER"
            );
        }
    }

    #[test]
    fn wildcard_substitution_is_literal_complete_and_bounded() {
        assert_eq!(
            select(
                r#"{"exports":{"./*":"./*/copy/*.js"}}"#,
                MapKind::Exports,
                "./$x",
                &[]
            )
            .unwrap()
            .target,
            "./$x/copy/$x.js"
        );
        let source =
            serde_json::json!({"exports":{"./*":format!("./{}", "*".repeat(100))}}).to_string();
        let request = format!("./{}", "a".repeat(4000));
        assert_eq!(
            select(&source, MapKind::Exports, &request, &[])
                .unwrap_err()
                .code,
            "ERR_PACKAGE_MAP_LIMIT"
        );
    }

    #[test]
    fn percent_escapes_materialize_after_pattern_substitution() {
        for (pattern, request, expected) in [
            ("./%*", "61.cjs", "./%61.cjs"),
            ("./%6*", "1.cjs", "./%61.cjs"),
            ("./%*/*", "61", "./%61/61"),
        ] {
            for (kind, key, specifier) in [
                (MapKind::Exports, "exports", format!("./{request}")),
                (MapKind::Imports, "imports", format!("#data/{request}")),
            ] {
                let source = serde_json::json!({(key): {
                    (if kind == MapKind::Exports { "./*" } else { "#data/*" }):
                        [pattern, "./fallback.cjs"]
                }})
                .to_string();
                let selected = select(&source, kind, &specifier, &[]).unwrap();
                assert_eq!(selected.target, expected);
                assert_eq!(selected.branch, [BranchStep::ArrayIndex(0)]);
            }
        }
    }

    #[test]
    fn malformed_materialized_urls_and_assembled_traversal_never_select_a_fallback() {
        for (target, capture) in [
            ("./%*", "ZZ"),
            ("./%*", "2fsecret.cjs"),
            ("./%*", "5csecret.cjs"),
            ("./%*", "00secret.cjs"),
            ("./%*", "ff"),
            ("./%ZZ", "unused"),
            ("./%2e%2*", "e/secret.cjs"),
            ("./.%*", "2e/secret.cjs"),
            ("./node_*", "modules/secret.cjs"),
        ] {
            let source =
                serde_json::json!({"exports": {"./*": [target, "./fallback.cjs"]}}).to_string();
            assert_eq!(
                select(&source, MapKind::Exports, &format!("./{capture}"), &[])
                    .unwrap_err()
                    .code,
                "ERR_INVALID_MODULE_SPECIFIER",
                "{target:?} with {capture:?}"
            );
        }
        // A syntactically invalid target remains an ordinary alternatives
        // fallback. Errors introduced by substitution must not be relabelled
        // as errors in that original target.
        let selected = select(
            r#"{"exports":{"./*":["./../outside.cjs","./constant.cjs"]}}"#,
            MapKind::Exports,
            "./value",
            &[],
        )
        .unwrap();
        assert_eq!(selected.target, "./constant.cjs");
        assert_eq!(selected.branch, [BranchStep::ArrayIndex(1)]);
    }

    #[test]
    fn unused_pattern_bytes_are_not_decoded_as_a_file_url() {
        for capture in ["%", "%2f", "%5c", "%00", "%ff"] {
            let selected = select(
                r#"{"exports":{"./*":"./constant.cjs"}}"#,
                MapKind::Exports,
                &format!("./{capture}"),
                &[],
            )
            .unwrap();
            assert_eq!(selected.target, "./constant.cjs");
        }
        for capture in ["..", "%2e%2e", "%6eode_modules", "a%2f..%2fb"] {
            assert_eq!(
                select(
                    r#"{"exports":{"./*":"./constant.cjs"}}"#,
                    MapKind::Exports,
                    &format!("./{capture}"),
                    &[],
                )
                .unwrap_err()
                .code,
                "ERR_INVALID_MODULE_SPECIFIER"
            );
        }
        let selected = select(
            r#"{"exports":{"./*":"./constant.cjs?raw=*"}}"#,
            MapKind::Exports,
            "./%",
            &[],
        )
        .unwrap();
        assert_eq!(selected.target, "./constant.cjs?raw=%");
    }

    #[test]
    fn one_leading_manifest_bom_preserves_metadata_maps_and_exact_input_pin() {
        let plain = r##"{"name":"fixture","main":"entry.cjs","type":"module","exports":{"import":"./import.mjs","default":"./require.cjs"},"imports":{"#local":"./local.mjs"}}"##;
        let source = format!("\u{feff}{plain}");
        let (map, metadata) = PackageMap::parse_manifest(&source).unwrap();
        assert_eq!(metadata.name.as_deref(), Some("fixture"));
        assert_eq!(metadata.main.as_deref(), Some("entry.cjs"));
        assert_eq!(metadata.package_type.as_deref(), Some("module"));
        assert!(metadata.exports && metadata.imports);
        assert_eq!(
            map.select(MapKind::Exports, ".", &["import".into()])
                .unwrap()
                .target,
            "./import.mjs"
        );
        assert_eq!(
            map.select(MapKind::Imports, "#local", &[]).unwrap().target,
            "./local.mjs"
        );
        assert_eq!(
            map.input_hash(),
            PackageMap::parse(&source).unwrap().input_hash()
        );
        assert_ne!(
            map.input_hash(),
            PackageMap::parse(plain).unwrap().input_hash()
        );
    }

    #[test]
    fn manifest_bom_does_not_relax_byte_limits_json_syntax_or_duplicate_refusal() {
        let mut bounded = "\u{feff}{}".to_owned();
        bounded.push_str(&" ".repeat(MAX_MANIFEST_BYTES - bounded.len()));
        PackageMap::parse(&bounded).unwrap();
        bounded.push(' ');
        assert_eq!(
            PackageMap::parse(&bounded).unwrap_err().code,
            "ERR_PACKAGE_MAP_LIMIT"
        );
        for source in [
            "\u{feff}\u{feff}{}",
            " \u{feff}{}",
            "\u{feff}{",
            "\u{feff}{}x",
            "\u{feff}{\"exports\":\"./a\",\"exports\":\"./b\"}",
            "\u{feff}{\"exports\":{\"node\":\"./a\",\"n\\u006fde\":\"./b\"}}",
        ] {
            assert_eq!(
                PackageMap::parse(source).unwrap_err().code,
                "ERR_INVALID_PACKAGE_CONFIG",
                "{source:?}"
            );
        }
    }

    #[test]
    fn parse_and_query_budgets_fail_without_partial_selection() {
        assert_eq!(
            PackageMap::parse(&" ".repeat(MAX_MANIFEST_BYTES + 1))
                .unwrap_err()
                .code,
            "ERR_PACKAGE_MAP_LIMIT"
        );
        let source = format!("{{\"exports\":{}null{}}}", "[".repeat(70), "]".repeat(70));
        assert_eq!(
            PackageMap::parse(&source).unwrap_err().code,
            "ERR_PACKAGE_MAP_LIMIT"
        );
        let source = serde_json::json!({"exports":vec!["./a"; MAX_MEMBERS + 1]}).to_string();
        assert!(PackageMap::parse(&source).is_err());
        let map = PackageMap::parse(r#"{"exports":"./a"}"#).unwrap();
        assert_eq!(
            map.select(MapKind::Exports, ".", &vec!["x".into(); 65])
                .unwrap_err()
                .code,
            "ERR_INVALID_PACKAGE_CONDITIONS"
        );
    }

    #[test]
    fn manifest_metadata_and_maps_share_the_original_ordered_capture() {
        let mut source = r##"{
            "na\u006de":"@scope/fixture",
            "main":"./entry\u002ecjs",
            "type":"commonjs",
            "exports":{
                ".":{"require":"./entry.cjs","default":"./entry.mjs"},
                "./feature/*":"./lib/*.mjs"
            },
            "imports":{"#private":{"node":"./private.mjs","default":"./wrong.mjs"}},
            "unrelated":{"description":"private metadata","values":[true,1,null]}
        }"##
        .to_owned();
        let standalone = PackageMap::parse(&source).unwrap();
        let (map, metadata) = PackageMap::parse_manifest(&source).unwrap();
        assert_eq!(map.input_hash(), standalone.input_hash());
        assert_eq!(metadata.name.as_deref(), Some("@scope/fixture"));
        assert_eq!(metadata.main.as_deref(), Some("./entry.cjs"));
        assert_eq!(metadata.package_type.as_deref(), Some("commonjs"));
        assert!(metadata.exports);
        for (kind, request, conditions, target) in [
            (
                MapKind::Exports,
                ".",
                &["require", "node"][..],
                "./entry.cjs",
            ),
            (
                MapKind::Exports,
                ".",
                &["import", "node"][..],
                "./entry.mjs",
            ),
            (
                MapKind::Exports,
                "./feature/item",
                &[][..],
                "./lib/item.mjs",
            ),
            (MapKind::Imports, "#private", &["node"][..], "./private.mjs"),
        ] {
            let conditions: Vec<_> = conditions.iter().map(|value| (*value).to_owned()).collect();
            let selected = map.select(kind, request, &conditions).unwrap();
            assert_eq!(selected.target, target);
            assert_eq!(
                selected,
                standalone.select(kind, request, &conditions).unwrap()
            );
        }
        source.push(' ');
        assert_ne!(
            map.input_hash(),
            PackageMap::parse_manifest(&source).unwrap().0.input_hash()
        );
        source.clear();
        assert_eq!(metadata.name.as_deref(), Some("@scope/fixture"));
        assert_eq!(
            map.select(MapKind::Exports, ".", &[]).unwrap().target,
            "./entry.mjs"
        );
    }

    #[test]
    fn manifest_metadata_keeps_strict_types_and_resolver_error_precedence() {
        for (source, first_invalid_field) in [
            (r#"{"name":false}"#, "name"),
            (r#"{"main":42}"#, "main"),
            (r#"{"type":[]}"#, "type"),
            (r#"{"type":true,"main":[],"name":{}}"#, "name"),
            (r#"{"type":true,"main":[],"name":null}"#, "main"),
            (r#"{"type":true,"main":null,"name":"fixture"}"#, "type"),
        ] {
            // The public map selector still ignores metadata field types.
            assert!(PackageMap::parse(source).is_ok(), "{source}");
            let failure = PackageMap::parse_manifest(source).err().unwrap();
            assert_eq!(failure.code, "ERR_INVALID_PACKAGE_CONFIG");
            assert_eq!(
                failure.detail,
                format!("{first_invalid_field} must be a string")
            );
        }
        for source in ["{}", r#"{"name":null,"main":null,"type":null}"#] {
            let (_, metadata) = PackageMap::parse_manifest(source).unwrap();
            assert!(metadata.name.is_none());
            assert!(metadata.main.is_none());
            assert!(metadata.package_type.is_none());
        }
    }

    #[test]
    fn manifest_exports_presence_does_not_add_eager_target_validation() {
        for (source, exports) in [
            (r#"{"main":"./legacy.cjs"}"#, false),
            (r#"{"exports":null,"main":"./legacy.cjs"}"#, false),
            (r#"{"exports":false}"#, true),
            (r#"{"exports":42}"#, true),
            (r#"{"exports":[]}"#, true),
            (
                r#"{"exports":{".":"./entry.cjs","default":"./other.cjs"}}"#,
                true,
            ),
        ] {
            let standalone = PackageMap::parse(source).unwrap();
            let (map, metadata) = PackageMap::parse_manifest(source).unwrap();
            assert_eq!(metadata.exports, exports, "{source}");
            assert_eq!(map.input_hash(), standalone.input_hash());
            assert_eq!(
                map.select(MapKind::Exports, ".", &[]),
                standalone.select(MapKind::Exports, ".", &[]),
                "{source}"
            );
        }
    }

    #[test]
    fn manifest_document_failures_precede_metadata_type_errors() {
        let sources = [
            r#"{"name":false,"unrelated":{"x":1,"x":2}}"#.to_owned(),
            r#"{"name":false,"na\u006de":"duplicate"}"#.to_owned(),
            r#"{"name":false} trailing"#.to_owned(),
            format!(
                "{{\"name\":false,\"unrelated\":{}null{}}}",
                "[".repeat(MAX_DEPTH + 1),
                "]".repeat(MAX_DEPTH + 1)
            ),
            format!(
                "{{\"name\":false,\"unrelated\":\"{}\"}}",
                "x".repeat(MAX_MANIFEST_BYTES)
            ),
        ];
        for source in sources {
            let expected = PackageMap::parse(&source).err().unwrap();
            let actual = PackageMap::parse_manifest(&source).err().unwrap();
            assert_eq!(actual, expected);
            assert_ne!(actual.detail, "name must be a string");
        }
    }

    #[test]
    fn captures_bind_exact_input_bytes_and_cannot_be_mutated_by_later_sources() {
        let mut source = r#"{"exports":{"import":"./a.js","require":"./b.cjs"}}"#.to_owned();
        let map = PackageMap::parse(&source).unwrap();
        let repeated = PackageMap::parse(&source).unwrap();
        assert_eq!(map.input_hash(), repeated.input_hash());
        source.push(' ');
        assert_ne!(
            map.input_hash(),
            PackageMap::parse(&source).unwrap().input_hash()
        );
        source.clear();
        assert_eq!(
            map.select(MapKind::Exports, ".", &["import".into()])
                .unwrap()
                .target,
            "./a.js"
        );
        assert!(!format!("{map:?}").contains("./a.js"));
    }
}
